use crate::storage::FingerprintProtection;

pub struct FingerprintGuard;

const BASE_INIT_SCRIPT: &str = r#"(function() {
    // Capture raw IPC transport inside private closure before isolating WebView2 / Tauri bridge globals
    const rawPost = (window.chrome && window.chrome.webview && typeof window.chrome.webview.postMessage === 'function')
        ? window.chrome.webview.postMessage.bind(window.chrome.webview)
        : (window.ipc && typeof window.ipc.postMessage === 'function'
            ? window.ipc.postMessage.bind(window.ipc)
            : null);

    const proto = (window.location && window.location.protocol) || '';
    if (proto !== 'velo:') {
        try {
            if (window.chrome && 'webview' in window.chrome) {
                delete window.chrome.webview;
            }
            if (window.chrome && Object.getPrototypeOf(window.chrome) && 'webview' in Object.getPrototypeOf(window.chrome)) {
                delete Object.getPrototypeOf(window.chrome).webview;
            }
            if (window.chrome && window.chrome.webview !== undefined) {
                Object.defineProperty(window.chrome, 'webview', { value: undefined, configurable: true });
            }
        } catch (_) {}
        try {
            for (const marker of ['ipc', '__TAURI__', '__TAURI_INTERNALS__']) {
                if (marker in window) {
                    try { delete window[marker]; } catch (_) {}
                    try {
                        if (window[marker] !== undefined) {
                            Object.defineProperty(window, marker, { value: undefined, configurable: true });
                        }
                    } catch (_) {}
                }
            }
        } catch (_) {}
    }

    function postIpc(payload) {
        try {
            if (typeof rawPost === 'function') {
                rawPost(JSON.stringify(payload));
            }
        } catch (_) {}
    }

    const onFullscreenChange = () => {
        const isFs = Boolean(document.fullscreenElement || document.webkitFullscreenElement);
        postIpc({ kind: 'set_fullscreen', fullscreen: isFs });
    };
    document.addEventListener('fullscreenchange', onFullscreenChange, true);
    document.addEventListener('webkitfullscreenchange', onFullscreenChange, true);

    // Open links in a background tab on Middle-Click or Ctrl+Click without switching away from current tab
    function findLinkHref(target) {
        try {
            const a = target && typeof target.closest === 'function' ? target.closest('a[href]') : null;
            if (!a) return null;
            const raw = (a.getAttribute('href') || '').trim();
            if (!raw || raw.startsWith('#') || raw.toLowerCase().startsWith('javascript:')) return null;
            const hrefVal = typeof a.href === 'string'
                ? a.href
                : (a.href && typeof a.href.baseVal === 'string' ? a.href.baseVal : raw);
            const resolved = new URL(hrefVal || raw, window.location.href);
            if (resolved.protocol === 'http:' || resolved.protocol === 'https:' || (proto === 'file:' && resolved.protocol === 'file:')) {
                return resolved.href;
            }
        } catch (_) {}
        return null;
    }

    window.addEventListener('mousedown', (e) => {
        if (!e.isTrusted) return;
        if (e.button === 1 && findLinkHref(e.target)) {
            e.preventDefault();
        }
    }, true);

    window.addEventListener('auxclick', (e) => {
        if (!e.isTrusted) return;
        if (e.button === 1) {
            const href = findLinkHref(e.target);
            if (href) {
                e.preventDefault();
                e.stopPropagation();
                postIpc({ kind: 'open_background_tab', url: href });
            }
        }
    }, true);

    window.addEventListener('click', (e) => {
        if (!e.isTrusted) return;
        if (e.button === 0 && (e.ctrlKey || e.metaKey)) {
            const href = findLinkHref(e.target);
            if (href) {
                e.preventDefault();
                e.stopPropagation();
                postIpc({ kind: 'open_background_tab', url: href });
            }
        }
    }, true);

    if (window === window.top) {
        const syncMeta = () => {
            postIpc({
                kind: 'page_meta',
                title: document.title || '',
                url: window.location.href || ''
            });
        };
        window.addEventListener('DOMContentLoaded', syncMeta);
        window.addEventListener('load', syncMeta);
        window.addEventListener('popstate', syncMeta);
        window.addEventListener('hashchange', syncMeta);
    }

    // Per-tab volume manager: wraps HTMLMediaElement.volume/play & real-time Web Audio destination gain
    let tabVol = 1;
    const rawVol = new WeakMap();
    const mediaRefs = new Set();
    const mediaSeen = new WeakSet();
    const gainRefs = new Set();
    const ctxGains = new WeakMap();
    const hasWeakRef = typeof WeakRef === 'function';

    function trackRef(set, seen, obj) {
        if (!obj || (seen && seen.has(obj))) return;
        if (seen) seen.add(obj);
        set.add(hasWeakRef ? new WeakRef(obj) : obj);
    }

    function forEachLive(set, fn) {
        for (const item of Array.from(set)) {
            const obj = hasWeakRef ? item.deref() : item;
            if (!obj) {
                set.delete(item);
                continue;
            }
            fn(obj, item);
        }
    }

    const mediaProto = typeof HTMLMediaElement === 'function' ? HTMLMediaElement.prototype : null;
    const volDesc = mediaProto ? Object.getOwnPropertyDescriptor(mediaProto, 'volume') : null;
    const nativeVolGet = volDesc && volDesc.get;
    const nativeVolSet = volDesc && volDesc.set;
    const nativePlay = mediaProto && typeof mediaProto.play === 'function' ? mediaProto.play : null;
    const elBoostGains = new WeakMap();
    let boostCtx = null;

    function isSafeForMediaBoost(el) {
        try {
            if (!el || el.mediaKeys) return false;
            const src = (el.currentSrc || el.src || '').trim();
            if (!src || src.startsWith('blob:') || src.startsWith('data:') || Boolean(el.crossOrigin)) {
                return true;
            }
            const parsed = new URL(src, window.location.href);
            return parsed.origin === window.location.origin;
        } catch (_) {
            return false;
        }
    }

    function ensureBoostGain(el) {
        let bg = elBoostGains.get(el);
        if (bg) return bg;
        if (!isSafeForMediaBoost(el)) return null;
        try {
            const Ctor = window['Audio' + 'Context'] || window['webkitAudio' + 'Context'];
            if (typeof Ctor !== 'function') return null;
            if (!boostCtx) boostCtx = new Ctor();
            if (boostCtx.state === 'suspended' && typeof boostCtx.resume === 'function') {
                boostCtx.resume().catch(() => {});
            }
            const srcNode = boostCtx.createMediaElementSource(el);
            bg = boostCtx.createGain();
            bg.gain.value = tabVol;
            if (nativeConnect) {
                nativeConnect.call(srcNode, bg);
                nativeConnect.call(bg, boostCtx.destination);
            } else {
                srcNode.connect(bg);
                bg.connect(boostCtx.destination);
            }
            elBoostGains.set(el, bg);
            return bg;
        } catch (_) {
            return null;
        }
    }

    function syncMediaEl(el) {
        if (!el || !nativeVolGet || !nativeVolSet) return;
        trackRef(mediaRefs, mediaSeen, el);
        let raw = rawVol.get(el);
        if (raw === undefined) {
            try { raw = nativeVolGet.call(el); } catch (_) { return; }
            if (typeof raw !== 'number' || !Number.isFinite(raw)) raw = 1;
            rawVol.set(el, raw);
        }
        if (tabVol > 1.001) {
            try {
                if (Math.abs(nativeVolGet.call(el) - raw) > 0.002) {
                    nativeVolSet.call(el, raw);
                }
            } catch (_) {}
            const bg = ensureBoostGain(el);
            if (bg) {
                try { bg.gain.value = tabVol; } catch (_) {}
            }
            return;
        }
        const existingBg = elBoostGains.get(el);
        if (existingBg) {
            try { existingBg.gain.value = 1; } catch (_) {}
        }
        const scaled = tabVol >= 0.999 ? raw : Math.max(0, Math.min(1, raw * tabVol));
        try {
            if (Math.abs(nativeVolGet.call(el) - scaled) > 0.002) {
                nativeVolSet.call(el, scaled);
            }
        } catch (_) {}
    }

    if (mediaProto && nativeVolGet && nativeVolSet && volDesc.configurable) {
        Object.defineProperty(mediaProto, 'volume', {
            configurable: true,
            enumerable: volDesc.enumerable,
            get: function() {
                if (rawVol.has(this)) return rawVol.get(this);
                return nativeVolGet.call(this);
            },
            set: function(v) {
                const num = Number(v);
                if (!Number.isFinite(num)) {
                    nativeVolSet.call(this, v);
                    return;
                }
                const clamped = Math.max(0, Math.min(1, num));
                const scaled = tabVol >= 0.999 ? clamped : Math.max(0, Math.min(1, clamped * tabVol));
                nativeVolSet.call(this, scaled);
                rawVol.set(this, clamped);
                trackRef(mediaRefs, mediaSeen, this);
            }
        });
    }

    if (mediaProto && nativePlay) {
        mediaProto.play = function() {
            syncMediaEl(this);
            return nativePlay.apply(this, arguments);
        };
    }

    const audioNodeProto = typeof AudioNode === 'function' ? AudioNode.prototype : null;
    const nativeConnect = audioNodeProto && typeof audioNodeProto.connect === 'function' ? audioNodeProto.connect : null;
    const nativeDisconnect = audioNodeProto && typeof audioNodeProto.disconnect === 'function' ? audioNodeProto.disconnect : null;

    function getMasterGain(ctx) {
        if (!ctx || !nativeConnect) return null;
        if (typeof ctx.startRendering === 'function') return null;
        let g = ctxGains.get(ctx);
        if (!g && typeof ctx.createGain === 'function') {
            try {
                g = ctx.createGain();
                g.gain.value = tabVol;
                nativeConnect.call(g, ctx.destination);
                ctxGains.set(ctx, g);
                trackRef(gainRefs, null, g);
            } catch (_) {
                return null;
            }
        }
        return g || null;
    }

    if (audioNodeProto && nativeConnect) {
        audioNodeProto.connect = function(dest) {
            if (typeof AudioDestinationNode === 'function' && dest instanceof AudioDestinationNode) {
                const g = getMasterGain(dest.context);
                if (g && this !== g) {
                    const args = Array.prototype.slice.call(arguments);
                    args[0] = g;
                    return nativeConnect.apply(this, args);
                }
            }
            return nativeConnect.apply(this, arguments);
        };
    }

    if (audioNodeProto && nativeDisconnect) {
        audioNodeProto.disconnect = function(dest) {
            if (typeof AudioDestinationNode === 'function' && dest instanceof AudioDestinationNode) {
                const g = ctxGains.get(dest.context);
                if (g && this !== g) {
                    const args = Array.prototype.slice.call(arguments);
                    args[0] = g;
                    return nativeDisconnect.apply(this, args);
                }
            }
            return nativeDisconnect.apply(this, arguments);
        };
    }

    function walkMediaRoots(root) {
        if (!root || typeof root.querySelectorAll !== 'function') return;
        try {
            const media = root.querySelectorAll('audio,video');
            for (let i = 0; i < media.length; i++) syncMediaEl(media[i]);
            const all = root.querySelectorAll('*');
            for (let i = 0; i < all.length; i++) {
                if (all[i].shadowRoot) walkMediaRoots(all[i].shadowRoot);
            }
        } catch (_) {}
    }

    function applyTabVolume(pct) {
        const clamped = Math.max(0, Math.min(200, Number(pct)));
        if (!Number.isFinite(clamped)) return;
        tabVol = clamped / 100;
        walkMediaRoots(document);
        forEachLive(mediaRefs, (el) => syncMediaEl(el));
        forEachLive(gainRefs, (g) => {
            try { g.gain.value = tabVol; } catch (_) {}
        });
        try {
            for (let i = 0; i < window.frames.length; i++) {
                try { window.frames[i].postMessage({ __tptTabVolume: clamped }, '*'); } catch (_) {}
            }
        } catch (_) {}
    }

    window.addEventListener('message', (e) => {
        const isTop = window === window.top;
        const trustedSrc = isTop
            ? (e.source === window)
            : (e.source === window || e.source === window.parent || e.source === window.top);
        if (!trustedSrc) return;
        const d = e && e.data;
        if (d && typeof d === 'object' && typeof d.__tptTabVolume === 'number') {
            applyTabVolume(d.__tptTabVolume);
        }
    });

    // Top-frame login submission detector (never runs in cross-origin iframes)
    if (window === window.top && (proto === 'https:' || proto === 'http:')) {
        let lastCredSig = '';
        let lastCredAt = 0;

        function isVisibleInput(el) {
            if (!el || el.disabled || el.type === 'hidden') return false;
            return el.offsetWidth > 0 || el.offsetHeight > 0 || el.offsetParent !== null;
        }

        function findNearestUsername(pwEl, scope) {
            const root = scope || document;
            const inputs = Array.from(root.querySelectorAll('input'));
            const pwIdx = inputs.indexOf(pwEl);
            const isUserType = (inp) => {
                const t = (inp.type || 'text').toLowerCase();
                return t === 'email' || t === 'text' || t === 'tel';
            };
            const upper = pwIdx >= 0 ? pwIdx : inputs.length;
            for (let i = upper - 1; i >= 0; i--) {
                const inp = inputs[i];
                if (isUserType(inp) && isVisibleInput(inp) && inp.value && inp.value.trim()) {
                    return inp.value.trim();
                }
            }
            return '';
        }

        function captureCredentialFromScope(scope) {
            try {
                const root = scope || document;
                const pws = Array.from(root.querySelectorAll('input[type="password"]'));
                const pwEl = pws.find((el) => el && el.value && el.value.length > 0 && isVisibleInput(el))
                    || pws.find((el) => el && el.value && el.value.length > 0);
                if (!pwEl) return;
                const password = pwEl.value;
                const username = findNearestUsername(pwEl, pwEl.form || root);
                const origin = window.location.origin;
                if (!origin || !password) return;
                const sig = `${origin}|${username}|${password}`;
                const now = Date.now();
                if (sig === lastCredSig && now - lastCredAt < 1500) return;
                lastCredSig = sig;
                lastCredAt = now;
                postIpc({
                    kind: 'credential_submitted',
                    origin,
                    username,
                    password
                });
            } catch (_) {}
        }

        document.addEventListener('submit', (e) => {
            if (!e || !e.isTrusted) return;
            captureCredentialFromScope(e.target);
        }, true);

        document.addEventListener('keyup', (e) => {
            if (e && e.isTrusted && e.key === 'Enter' && e.target && e.target.type === 'password') {
                captureCredentialFromScope(e.target.form || document);
            }
        }, true);

        document.addEventListener('click', (e) => {
            if (!e || !e.isTrusted) return;
            const btn = e.target && typeof e.target.closest === 'function'
                ? e.target.closest('button[type="submit"], input[type="submit"], button:not([type])')
                : null;
            if (!btn) return;
            const form = btn.form || (typeof btn.closest === 'function' ? btn.closest('form') : null);
            if (!btn.hasAttribute('type') && !form) return;
            captureCredentialFromScope(form || document);
        }, true);
    }
})();"#;

const FP_PROTECTION_BODY: &str = r#"
    function resolveContextLocation() {
        let cur = window;
        for (let i = 0; i < 6; i++) {
            try {
                const loc = cur.location;
                const p = (loc && loc.protocol) || '';
                if (p === 'https:' || p === 'http:') {
                    return {
                        proto: p,
                        host: (loc.hostname || '').toLowerCase(),
                        origin: loc.origin || ''
                    };
                }
                if ((p === 'about:' || !p) && cur.parent && cur.parent !== cur) {
                    cur = cur.parent;
                    continue;
                }
                return { proto: p, host: '', origin: '' };
            } catch (_) {
                return { proto: '', host: '', origin: '' };
            }
        }
        return { proto: '', host: '', origin: '' };
    }

    const ctx = resolveContextLocation();
    if (ctx.proto !== 'https:' && ctx.proto !== 'http:') return;
    const host = ctx.host;
    const isExempt = /^(accounts|myaccount|ogs|drive|docs|mail|classroom|calendar|meet|sites|keep|contacts|photos|play)\.(google|youtube)\.com$/i.test(host)
        || host.endsWith('.accounts.google.com')
        || /(^|\.)(youtube\.com|youtube-nocookie\.com|youtubekids\.com|jnn-pa\.googleapis\.com)$/i.test(host)
        || /^(appleid|idmsa)\.apple\.com$/i.test(host)
        || /(^|\.)(x\.com|twitter\.com|twimg\.com|arkoselabs\.com|funcaptcha\.com|challenges\.cloudflare\.com|microsoft\.com|live\.com|microsoftonline\.com|office\.com|office365\.com|outlook\.com|sharepoint\.com|msauth\.net|msftauth\.net|msidentity\.com)$/i.test(host);
    if (isExempt) return;

    function fnv1a(str) {
        let h = 2166136261 >>> 0;
        for (let i = 0; i < str.length; i++) {
            h ^= str.charCodeAt(i);
            h = Math.imul(h, 16777619);
        }
        return h >>> 0;
    }

    const originSeed = fnv1a(ctx.origin || host || 'opaque');
    let rngState = (SEED_LO ^ SEED_HI ^ originSeed) >>> 0;
    if (rngState === 0) rngState = 0x9e3779b9;
    function mulberry32() {
        rngState = (rngState + 0x6D2B79F5) >>> 0;
        let t = Math.imul(rngState ^ (rngState >>> 15), 1 | rngState);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    }
    const NOISE_POINTS = [];
    for (let i = 0; i < 16; i++) {
        NOISE_POINTS.push({ u: mulberry32(), v: mulberry32(), delta: mulberry32() > 0.5 ? 1 : -1, ch: i % 3 });
    }
    GL_PRESET_INIT

    // Complexity gates keep solid-fill / constant readback tests untouched
    function hasComplexPixels(data, len) {
        if (!data || len < 1024) return false;
        const pixels = (len / 4) | 0;
        if (pixels < 256) return false;
        const colors = new Set();
        const step = Math.max(1, Math.floor(pixels / 64));
        for (let p = 0; p < pixels; p += step) {
            const idx = p * 4;
            const packed = ((data[idx] << 24) | (data[idx + 1] << 16) | (data[idx + 2] << 8) | data[idx + 3]) >>> 0;
            colors.add(packed);
            if (colors.size >= 8) return true;
        }
        return false;
    }

    function hasComplexAudio(data) {
        if (!data || data.length < 32) return false;
        const distinct = new Set();
        const step = Math.max(1, Math.floor(data.length / 64));
        for (let i = 0; i < data.length; i += step) {
            const v = data[i];
            if (v !== 0 && Number.isFinite(v)) {
                distinct.add(Math.round(v * 1e5));
                if (distinct.size >= 8) return true;
            }
        }
        return false;
    }

    let farbleReadTick = 0;
    function farblePixels(data, len) {
        const pixels = (len / 4) | 0;
        if (pixels <= 0) return;
        const tick = ++farbleReadTick;
        let touched = 0;
        for (let i = 0; i < NOISE_POINTS.length && touched < 8; i++) {
            const p = NOISE_POINTS[i];
            const px = (Math.floor(p.u * pixels) + tick * 13) % pixels;
            const idx = px * 4;
            if (idx + 3 < len && data[idx + 3] > 0) {
                const c = idx + p.ch;
                const v = data[c];
                data[c] = v === 255 ? 254 : (v === 0 ? 1 : v + p.delta);
                touched++;
            }
        }
    }

    const patchedWindows = new WeakSet();
    const nativeToStringMap = new WeakMap();

    function patchWindow(win) {
        if (!win) return;
        try {
            if (patchedWindows.has(win)) return;
            patchedWindows.add(win);
        } catch (_) {
            return;
        }

        const winFn = win.Function;
        const origToString = winFn && winFn.prototype && winFn.prototype.toString;
        if (typeof origToString !== 'function') return;

        function setMeta(fn, name, length) {
            try {
                if (typeof Object.setPrototypeOf === 'function' && winFn && winFn.prototype) {
                    Object.setPrototypeOf(fn, winFn.prototype);
                }
                if (typeof name === 'string') {
                    Object.defineProperty(fn, 'name', {
                        value: name,
                        writable: false,
                        enumerable: false,
                        configurable: true,
                    });
                }
                if (typeof length === 'number') {
                    Object.defineProperty(fn, 'length', {
                        value: length,
                        writable: false,
                        enumerable: false,
                        configurable: true,
                    });
                }
            } catch (_) {}
        }

        const maskedToString = ({
            toString() {
                const mapped = nativeToStringMap.get(this);
                if (mapped !== undefined) return mapped;
                return origToString.call(this);
            }
        }).toString;
        setMeta(maskedToString, 'toString', origToString.length);
        nativeToStringMap.set(maskedToString, origToString.call(origToString));
        try {
            const tsDesc = Object.getOwnPropertyDescriptor(winFn.prototype, 'toString');
            Object.defineProperty(winFn.prototype, 'toString', {
                value: maskedToString,
                writable: tsDesc ? tsDesc.writable : true,
                enumerable: tsDesc ? tsDesc.enumerable : false,
                configurable: tsDesc ? tsDesc.configurable : true,
            });
        } catch (_) {}

        function wrapMethod(protoObj, prop, makeWrapper) {
            if (!protoObj) return;
            try {
                const desc = Object.getOwnPropertyDescriptor(protoObj, prop);
                const orig = desc && desc.value;
                if (typeof orig !== 'function') return;
                const handler = makeWrapper(orig);
                const wrapped = ({
                    [prop]() {
                        return handler.apply(this, arguments);
                    }
                })[prop];
                setMeta(wrapped, orig.name, orig.length);
                nativeToStringMap.set(wrapped, origToString.call(orig));
                Object.defineProperty(protoObj, prop, {
                    value: wrapped,
                    writable: desc.writable,
                    enumerable: desc.enumerable,
                    configurable: desc.configurable,
                });
            } catch (_) {}
        }

        const c2dProto = win.CanvasRenderingContext2D && win.CanvasRenderingContext2D.prototype;
        const origGetImageData = c2dProto && c2dProto.getImageData;
        const doc = win.document;

        function farbleCanvas(canvas) {
            if (!canvas || !origGetImageData || !doc) return null;
            try {
                if (typeof win.HTMLCanvasElement === 'function' && !(canvas instanceof win.HTMLCanvasElement)) {
                    return null;
                }
                const w = canvas.width;
                const h = canvas.height;
                if (w < 16 || h < 16 || w * h > 4000000) return null;
                const c2d = canvas.getContext('2d');
                let clone = null;
                let cloneCtx = null;
                let readCtx = c2d;
                if (!readCtx) {
                    clone = doc.createElement('canvas');
                    clone.width = w;
                    clone.height = h;
                    cloneCtx = clone.getContext('2d');
                    if (!cloneCtx) return null;
                    cloneCtx.drawImage(canvas, 0, 0);
                    readCtx = cloneCtx;
                }
                const img = origGetImageData.call(readCtx, 0, 0, w, h);
                if (!hasComplexPixels(img.data, img.data.length)) return null;
                farblePixels(img.data, img.data.length);
                if (!clone) {
                    clone = doc.createElement('canvas');
                    clone.width = w;
                    clone.height = h;
                    cloneCtx = clone.getContext('2d');
                    if (!cloneCtx) return null;
                }
                cloneCtx.putImageData(img, 0, 0);
                return clone;
            } catch (_) {
                return null;
            }
        }

        if (win.HTMLCanvasElement && win.HTMLCanvasElement.prototype) {
            wrapMethod(win.HTMLCanvasElement.prototype, 'toDataURL', (orig) => function toDataURL() {
                const f = farbleCanvas(this);
                return orig.apply(f || this, arguments);
            });
            wrapMethod(win.HTMLCanvasElement.prototype, 'toBlob', (orig) => function toBlob() {
                const f = farbleCanvas(this);
                return orig.apply(f || this, arguments);
            });
        }
        if (win.OffscreenCanvas && win.OffscreenCanvas.prototype) {
            wrapMethod(win.OffscreenCanvas.prototype, 'convertToBlob', (orig) => function convertToBlob() {
                let target = this;
                try {
                    if (this instanceof win.OffscreenCanvas && this.width >= 16 && this.height >= 16 && this.width * this.height <= 4000000) {
                        const w = this.width;
                        const h = this.height;
                        const ctx = this.getContext('2d');
                        let clone = null;
                        let cloneCtx = null;
                        let readCtx = ctx;
                        if (!readCtx) {
                            clone = new win.OffscreenCanvas(w, h);
                            cloneCtx = clone.getContext('2d');
                            if (cloneCtx) {
                                cloneCtx.drawImage(this, 0, 0);
                                readCtx = cloneCtx;
                            }
                        }
                        if (readCtx && typeof readCtx.getImageData === 'function') {
                            const img = readCtx.getImageData(0, 0, w, h);
                            if (hasComplexPixels(img.data, img.data.length)) {
                                farblePixels(img.data, img.data.length);
                                if (!clone) {
                                    clone = new win.OffscreenCanvas(w, h);
                                    cloneCtx = clone.getContext('2d');
                                }
                                if (cloneCtx) {
                                    cloneCtx.putImageData(img, 0, 0);
                                    target = clone;
                                }
                            }
                        }
                    }
                } catch (_) {}
                return orig.apply(target, arguments);
            });
        }
        if (c2dProto && typeof origGetImageData === 'function') {
            wrapMethod(c2dProto, 'getImageData', (orig) => function getImageData() {
                const img = orig.apply(this, arguments);
                try {
                    if (img && img.width >= 16 && img.height >= 16 && hasComplexPixels(img.data, img.data.length)) {
                        farblePixels(img.data, img.data.length);
                    }
                } catch (_) {}
                return img;
            });
        }

        for (const glCtor of [win.WebGLRenderingContext, win.WebGL2RenderingContext]) {
            if (!glCtor || !glCtor.prototype) continue;
            wrapMethod(glCtor.prototype, 'readPixels', (orig) => function readPixels(x, y, width, height, format, type, pixels) {
                orig.apply(this, arguments);
                try {
                    if (width >= 16 && height >= 16 && format === 0x1908 && type === 0x1401 && pixels && typeof win.Uint8Array === 'function' && pixels instanceof win.Uint8Array && pixels.length >= width * height * 4 && hasComplexPixels(pixels, pixels.length)) {
                        farblePixels(pixels, pixels.length);
                    }
                } catch (_) {}
            });
            wrapMethod(glCtor.prototype, 'getParameter', (orig) => function getParameter(pname) {
                const val = orig.apply(this, arguments);
                if (pname === 0x9245) return gpuPreset.vendor;
                if (pname === 0x9246) return gpuPreset.renderer;
                return val;
            });
        }

        if (win.GPUAdapter && win.GPUAdapter.prototype) {
            const maskAdapterInfo = (raw) => {
                if (!raw || typeof raw !== 'object') return raw;
                try {
                    const out = Object.create(Object.getPrototypeOf(raw));
                    for (const [k, v] of [
                        ['vendor', gpuPreset.wgVendor],
                        ['architecture', gpuPreset.wgArch],
                        ['device', ''],
                        ['description', gpuPreset.wgDesc],
                        ['subgroupMinSize', raw.subgroupMinSize],
                        ['subgroupMaxSize', raw.subgroupMaxSize],
                        ['isFallbackAdapter', Boolean(raw.isFallbackAdapter)],
                    ]) {
                        if (v !== undefined) {
                            Object.defineProperty(out, k, { value: v, enumerable: true, configurable: true });
                        }
                    }
                    return out;
                } catch (_) {
                    return raw;
                }
            };
            try {
                const desc = Object.getOwnPropertyDescriptor(win.GPUAdapter.prototype, 'info');
                const origGet = desc && desc.get;
                if (typeof origGet === 'function') {
                    const wrappedGet = Object.getOwnPropertyDescriptor({
                        get info() {
                            return maskAdapterInfo(origGet.call(this));
                        }
                    }, 'info').get;
                    setMeta(wrappedGet, origGet.name, 0);
                    nativeToStringMap.set(wrappedGet, origToString.call(origGet));
                    Object.defineProperty(win.GPUAdapter.prototype, 'info', {
                        get: wrappedGet,
                        enumerable: desc.enumerable,
                        configurable: desc.configurable,
                    });
                }
            } catch (_) {}
            wrapMethod(win.GPUAdapter.prototype, 'requestAdapterInfo', (orig) => function requestAdapterInfo() {
                const p = orig.apply(this, arguments);
                return p && typeof p.then === 'function' ? p.then(maskAdapterInfo) : p;
            });
        }

        if (win.AudioBuffer && win.AudioBuffer.prototype) {
            const audioSeen = typeof WeakSet === 'function' ? new WeakSet() : null;
            wrapMethod(win.AudioBuffer.prototype, 'getChannelData', (orig) => function getChannelData() {
                const data = orig.apply(this, arguments);
                try {
                    if (data && (!audioSeen || !audioSeen.has(data))) {
                        if (hasComplexAudio(data)) {
                            if (audioSeen) audioSeen.add(data);
                            for (let i = 0; i < NOISE_POINTS.length; i++) {
                                const p = NOISE_POINTS[i];
                                const idx = Math.floor(p.v * data.length);
                                if (idx >= 0 && idx < data.length) {
                                    data[idx] += p.delta * 1e-7;
                                }
                            }
                        }
                    }
                } catch (_) {}
                return data;
            });
            wrapMethod(win.AudioBuffer.prototype, 'copyFromChannel', (orig) => function copyFromChannel(destination) {
                orig.apply(this, arguments);
                try {
                    if (destination && hasComplexAudio(destination)) {
                        for (let i = 0; i < NOISE_POINTS.length; i++) {
                            const p = NOISE_POINTS[i];
                            const idx = Math.floor(p.v * destination.length);
                            if (idx >= 0 && idx < destination.length) {
                                destination[idx] += p.delta * 1e-7;
                            }
                        }
                    }
                } catch (_) {}
            });
        }
        if (win.AnalyserNode && win.AnalyserNode.prototype) {
            wrapMethod(win.AnalyserNode.prototype, 'getFloatFrequencyData', (orig) => function getFloatFrequencyData(arr) {
                orig.apply(this, arguments);
                try {
                    if (arr && hasComplexAudio(arr)) {
                        for (let i = 0; i < 8 && i < NOISE_POINTS.length; i++) {
                            const idx = Math.floor(NOISE_POINTS[i].u * arr.length);
                            if (idx >= 0 && idx < arr.length) {
                                arr[idx] += NOISE_POINTS[i].delta * 1e-4;
                            }
                        }
                    }
                } catch (_) {}
            });
        }

        if (win.HTMLIFrameElement && win.HTMLIFrameElement.prototype) {
            for (const prop of ['contentWindow', 'contentDocument']) {
                try {
                    const desc = Object.getOwnPropertyDescriptor(win.HTMLIFrameElement.prototype, prop);
                    const origGet = desc && desc.get;
                    if (typeof origGet !== 'function') continue;
                    const wrappedGet = Object.getOwnPropertyDescriptor({
                        get [prop]() {
                            const val = origGet.call(this);
                            try {
                                const cw = prop === 'contentWindow' ? val : (val && val.defaultView);
                                if (cw && cw.document) patchWindow(cw);
                            } catch (_) {}
                            return val;
                        }
                    }, prop).get;
                    setMeta(wrappedGet, origGet.name, 0);
                    nativeToStringMap.set(wrappedGet, origToString.call(origGet));
                    Object.defineProperty(win.HTMLIFrameElement.prototype, prop, {
                        get: wrappedGet,
                        enumerable: desc.enumerable,
                        configurable: desc.configurable,
                    });
                } catch (_) {}
            }
        }
    }

    patchWindow(window);
"#;

const FP_SCRAMBLE_GL_PRESET: &str = r#"
    const GL_PRESETS = [
        { vendor: 'Google Inc. (Intel)', renderer: 'ANGLE (Intel, Intel(R) UHD Graphics 630 (0x00003E9B) Direct3D11 vs_5_0 ps_5_0, D3D11)', wgVendor: 'intel', wgArch: 'gen-9', wgDesc: 'Intel(R) UHD Graphics 630' },
        { vendor: 'Google Inc. (Intel)', renderer: 'ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x00009A49) Direct3D11 vs_5_0 ps_5_0, D3D11)', wgVendor: 'intel', wgArch: 'gen-12lp', wgDesc: 'Intel(R) Iris(R) Xe Graphics' },
        { vendor: 'Google Inc. (NVIDIA)', renderer: 'ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 (0x00002184) Direct3D11 vs_5_0 ps_5_0, D3D11)', wgVendor: 'nvidia', wgArch: 'turing', wgDesc: 'NVIDIA GeForce GTX 1660' },
        { vendor: 'Google Inc. (NVIDIA)', renderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 (0x00002504) Direct3D11 vs_5_0 ps_5_0, D3D11)', wgVendor: 'nvidia', wgArch: 'ampere', wgDesc: 'NVIDIA GeForce RTX 3060' },
        { vendor: 'Google Inc. (NVIDIA)', renderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 (0x00002882) Direct3D11 vs_5_0 ps_5_0, D3D11)', wgVendor: 'nvidia', wgArch: 'ada', wgDesc: 'NVIDIA GeForce RTX 4060' },
        { vendor: 'Google Inc. (AMD)', renderer: 'ANGLE (AMD, AMD Radeon RX 6600 (0x000073FF) Direct3D11 vs_5_0 ps_5_0, D3D11)', wgVendor: 'amd', wgArch: 'rdna2', wgDesc: 'AMD Radeon RX 6600' },
    ];
    const gpuPreset = GL_PRESETS[(((SEED_LO ^ SEED_HI ^ originSeed) >>> 0) % GL_PRESETS.length)];
"#;

const FP_RESIST_GL_PRESET: &str = r#"
    const gpuPreset = {
        vendor: 'Google Inc. (Intel)',
        renderer: 'ANGLE (Intel, Intel(R) UHD Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)',
        wgVendor: 'intel',
        wgArch: 'gen-9',
        wgDesc: 'Intel(R) UHD Graphics',
    };
"#;

impl FingerprintGuard {
    /// Builds the minimal trusted-IPC init script without any JS-level fingerprint overrides.
    pub fn build_init_script(session_seed: u64) -> String {
        Self::build_init_script_with_mode(session_seed, FingerprintProtection::Off)
    }

    pub fn build_init_script_with_mode(session_seed: u64, mode: FingerprintProtection) -> String {
        let gl_preset_init = match mode {
            FingerprintProtection::Off => return BASE_INIT_SCRIPT.to_string(),
            FingerprintProtection::Scramble => FP_SCRAMBLE_GL_PRESET,
            FingerprintProtection::Resist => FP_RESIST_GL_PRESET,
        };
        let seed_lo = (session_seed & 0xffff_ffff) as u32;
        let seed_hi = ((session_seed >> 32) & 0xffff_ffff) as u32;
        let body = FP_PROTECTION_BODY
            .replace("GL_PRESET_INIT", gl_preset_init)
            .replace("SEED_LO", &seed_lo.to_string())
            .replace("SEED_HI", &seed_hi.to_string());
        format!("{BASE_INIT_SCRIPT}\n(function() {{\n{body}\n}})();")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_init_script_has_no_js_fingerprint_overrides() {
        let script = FingerprintGuard::build_init_script(42);
        for forbidden in [
            "HTMLCanvasElement",
            "CanvasRenderingContext2D",
            "AudioContext",
            "AudioBuffer",
            "WebGLRenderingContext",
            "WebGL2RenderingContext",
            "hardwareConcurrency",
            "deviceMemory",
            "userAgentData",
            "Intl.DateTimeFormat",
            "Screen.prototype",
            "devicePixelRatio",
            "Function.prototype",
            "new Proxy(",
        ] {
            assert!(
                !script.contains(forbidden),
                "init script must not override {forbidden}"
            );
        }
    }

    #[test]
    fn test_init_script_keeps_ipc_isolation_and_trusted_browser_handlers() {
        let script = FingerprintGuard::build_init_script(42);
        assert!(script.contains("delete window.chrome.webview"));
        assert!(script.contains("'ipc', '__TAURI__', '__TAURI_INTERNALS__'"));
        assert!(!script.contains("chrome-extension:"));
        assert!(script.contains("e.isTrusted"));
        assert!(script.contains("e.source === window"));
        assert!(!script.contains("addEventListener('keydown'"));
        assert!(script.contains("open_background_tab"));
        assert!(script.contains("set_fullscreen"));
        assert!(script.contains("page_meta"));
    }

    #[test]
    fn test_webgl_readpixels_guards_rgba_ubyte_and_svg_href_handled() {
        let base = FingerprintGuard::build_init_script(7);
        assert!(base.contains("a.href.baseVal"));

        let resist =
            FingerprintGuard::build_init_script_with_mode(7, FingerprintProtection::Resist);
        assert!(resist.contains("format === 0x1908 && type === 0x1401"));
    }

    #[test]
    fn test_scramble_and_resist_modes_emit_expected_protections_and_seed_variation() {
        let scramble_a =
            FingerprintGuard::build_init_script_with_mode(101, FingerprintProtection::Scramble);
        let scramble_b =
            FingerprintGuard::build_init_script_with_mode(202, FingerprintProtection::Scramble);
        assert_ne!(scramble_a, scramble_b);
        assert!(scramble_a.contains("GL_PRESETS"));
        assert!(scramble_a.contains("GPUAdapter"));
        assert!(scramble_a.contains("getParameter"));
        assert!(!scramble_a.contains("ANGLE (Intel, Intel(R) UHD Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"));

        let resist =
            FingerprintGuard::build_init_script_with_mode(101, FingerprintProtection::Resist);
        assert!(resist.contains("ANGLE (Intel, Intel(R) UHD Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"));
        assert!(!resist.contains("GL_PRESETS"));

        for (label, script) in [("scramble", &scramble_a), ("resist", &resist)] {
            for expected in [
                "delete window.chrome.webview",
                "hasComplexPixels",
                "farbleReadTick",
                "hasComplexAudio",
                "patchWindow",
                "contentWindow",
                "nativeToStringMap",
                "HTMLCanvasElement",
                "OffscreenCanvas",
                "convertToBlob",
                "WebGLRenderingContext",
                "AudioBuffer",
                "copyFromChannel",
                "isExempt",
                "youtube\\.com",
                "jnn-pa\\.googleapis\\.com",
            ] {
                assert!(script.contains(expected), "{label} missing {expected}");
            }
            for forbidden in [
                "Navigator.prototype",
                "Screen.prototype",
                "getTimezoneOffset",
                "Intl.DateTimeFormat",
                "devicePixelRatio",
                "Performance.prototype",
                "getBoundingClientRect",
                "new Proxy(",
            ] {
                assert!(
                    !script.contains(forbidden),
                    "{label} must not override {forbidden} in JS"
                );
            }
            assert!(script.contains("Object.setPrototypeOf"), "{label} missing setPrototypeOf");
            assert!(script.contains("get [prop]()"), "{label} missing concise getter");
            for constructible in [
                "function toString()",
                "wrappedGet = function()",
            ] {
                assert!(
                    !script.contains(constructible),
                    "{label} must not use constructible {constructible}"
                );
            }
        }
    }

    #[test]
    fn test_webgl_canvas_farbling_and_credential_capture_guards() {
        let base = FingerprintGuard::build_init_script(42);
        assert!(base.contains("if (!e || !e.isTrusted) return;"));
        assert!(base.contains("if (!btn.hasAttribute('type') && !form) return;"));

        let scramble =
            FingerprintGuard::build_init_script_with_mode(42, FingerprintProtection::Scramble);
        let resist =
            FingerprintGuard::build_init_script_with_mode(42, FingerprintProtection::Resist);
        for script in [&scramble, &resist] {
            assert!(script.contains("cloneCtx.drawImage(canvas, 0, 0)"));
            assert!(script.contains("cloneCtx.drawImage(this, 0, 0)"));
        }

        // Syntax-check all emitted JS scripts with `node --check` and verify runtime behavior if node is present.
        if let Ok(ver) = std::process::Command::new("node").arg("--version").output() {
            if ver.status.success() {
                let tmp_dir = std::env::temp_dir().join(format!(
                    "tpt_privacy_js_check_{}",
                    std::process::id()
                ));
                let _ = std::fs::remove_dir_all(&tmp_dir);
                std::fs::create_dir_all(&tmp_dir).unwrap();
                for (name, script) in [
                    ("off.js", &base),
                    ("scramble.js", &scramble),
                    ("resist.js", &resist),
                ] {
                    let p = tmp_dir.join(name);
                    std::fs::write(&p, script).unwrap();
                    let chk = std::process::Command::new("node")
                        .arg("--check")
                        .arg(&p)
                        .output()
                        .unwrap();
                    assert!(
                        chk.status.success(),
                        "node --check failed for {name}: {}",
                        String::from_utf8_lossy(&chk.stderr)
                    );
                }

                // Runtime VM check covering WebGL canvas farbling + credential capture trust/form rules.
                let harness = format!(
                    r#"
const assert = require('assert');
const posted = [];
const docListeners = {{}};
const winListeners = {{}};
const pwInput = {{ type: 'password', value: 's3cr3t', disabled: false, offsetWidth: 100, offsetHeight: 20, offsetParent: {{}}, form: null }};
const formObj = {{ querySelectorAll: (s) => s.includes('password') ? [pwInput] : [] }};
pwInput.form = formObj;
const makePixels = () => {{
  const data = new Uint8ClampedArray(32 * 32 * 4);
  for (let p = 0; p < 32 * 32; p++) {{
    const i = p * 4;
    data[i] = (p * 7) & 255; data[i+1] = (p * 13) & 255; data[i+2] = (p * 29) & 255; data[i+3] = 255;
  }}
  return data;
}};
function CanvasRenderingContext2D(canvas) {{ this._canvas = canvas; }}
CanvasRenderingContext2D.prototype.drawImage = function(src) {{ this._canvas._pixels = new Uint8ClampedArray(src._pixels); }};
CanvasRenderingContext2D.prototype.getImageData = function() {{ return {{ width: this._canvas.width, height: this._canvas.height, data: new Uint8ClampedArray(this._canvas._pixels) }}; }};
CanvasRenderingContext2D.prototype.putImageData = function(img) {{ this._canvas._pixels = new Uint8ClampedArray(img.data); }};
function HTMLCanvasElement() {{ this.width = 32; this.height = 32; this._isWebGL = false; this._pixels = makePixels(); }}
HTMLCanvasElement.prototype.getContext = function(t) {{ if (t === '2d' && !this._isWebGL) return new CanvasRenderingContext2D(this); return null; }};
HTMLCanvasElement.prototype.toDataURL = function() {{ return Array.from(this._pixels).join(','); }};
HTMLCanvasElement.prototype.toBlob = function(cb) {{ cb(Array.from(this._pixels).join(',')); }};
function OffscreenCanvas(w, h) {{ this.width = w; this.height = h; this._isWebGL = false; this._pixels = makePixels(); }}
OffscreenCanvas.prototype.getContext = function(t) {{
  if (t === '2d' && !this._isWebGL) {{
    const self = this;
    return {{
      drawImage(src) {{ self._pixels = new Uint8ClampedArray(src._pixels); }},
      getImageData() {{ return {{ width: self.width, height: self.height, data: new Uint8ClampedArray(self._pixels) }}; }},
      putImageData(img) {{ self._pixels = new Uint8ClampedArray(img.data); }}
    }};
  }}
  return null;
}};
OffscreenCanvas.prototype.convertToBlob = function() {{ return Promise.resolve(Array.from(this._pixels).join(',')); }};
const documentObj = {{
  title: 'Test',
  addEventListener: (ev, fn) => {{ (docListeners[ev] = docListeners[ev] || []).push(fn); }},
  querySelectorAll: (s) => s.includes('password') ? [pwInput] : [],
  createElement: (tag) => tag === 'canvas' ? new HTMLCanvasElement() : {{}},
}};
const windowObj = {{
  location: {{ protocol: 'https:', hostname: 'example.com', origin: 'https://example.com', href: 'https://example.com/' }},
  chrome: {{ webview: {{ postMessage: (m) => posted.push(JSON.parse(m)) }} }},
  addEventListener: (ev, fn) => {{ (winListeners[ev] = winListeners[ev] || []).push(fn); }},
  document: documentObj,
  frames: [],
  Function,
  Uint8Array,
  HTMLCanvasElement,
  CanvasRenderingContext2D,
  OffscreenCanvas,
}};
windowObj.window = windowObj;
windowObj.top = windowObj;
global.window = windowObj;
global.document = documentObj;
{resist}

// 1) WebGL HTMLCanvasElement toDataURL / toBlob are farbled
const glCanvas = new HTMLCanvasElement();
glCanvas._isWebGL = true;
const rawPixels = Array.from(glCanvas._pixels).join(',');
const outUrl = glCanvas.toDataURL();
assert.notStrictEqual(outUrl, rawPixels, 'WebGL toDataURL must be farbled');
let blobOut = null;
glCanvas.toBlob((b) => {{ blobOut = b; }});
assert.notStrictEqual(blobOut, rawPixels, 'WebGL toBlob must be farbled');

// 2) WebGL OffscreenCanvas convertToBlob is farbled
const glOff = new OffscreenCanvas(32, 32);
glOff._isWebGL = true;
glOff.convertToBlob().then((res) => {{
  assert.notStrictEqual(res, rawPixels, 'WebGL OffscreenCanvas convertToBlob must be farbled');
}});

// 3) Untrusted submit does not fire credential_submitted
docListeners.submit.forEach((fn) => fn({{ isTrusted: false, target: formObj }}));
assert.strictEqual(posted.length, 0, 'untrusted submit must be ignored');

// 4) button:not([type]) outside form does not fire credential_submitted
const looseBtn = {{ tagName: 'BUTTON', form: null, hasAttribute: () => false, closest: (sel) => sel === 'form' ? null : looseBtn }};
docListeners.click.forEach((fn) => fn({{ isTrusted: true, target: looseBtn }}));
assert.strictEqual(posted.length, 0, 'button:not([type]) outside form must be ignored');

// 5) button:not([type]) inside form DOES fire credential_submitted
const formBtn = {{ tagName: 'BUTTON', form: formObj, hasAttribute: () => false, closest: (sel) => sel === 'form' ? formObj : formBtn }};
docListeners.click.forEach((fn) => fn({{ isTrusted: true, target: formBtn }}));
assert.strictEqual(posted.length, 1, 'button:not([type]) inside form must capture');
assert.strictEqual(posted[0].kind, 'credential_submitted');

// 6) Trusted submit captures (with different password to bypass 1500ms dedup)
pwInput.value = 's3cr3t2';
docListeners.submit.forEach((fn) => fn({{ isTrusted: true, target: formObj }}));
assert.strictEqual(posted.length, 2, 'trusted submit must capture');
"#
                );
                let harness_path = tmp_dir.join("harness.js");
                std::fs::write(&harness_path, harness).unwrap();
                let run = std::process::Command::new("node")
                    .arg(&harness_path)
                    .output()
                    .unwrap();
                let _ = std::fs::remove_dir_all(&tmp_dir);
                assert!(
                    run.status.success(),
                    "node runtime verification failed:\nstdout: {}\nstderr: {}",
                    String::from_utf8_lossy(&run.stdout),
                    String::from_utf8_lossy(&run.stderr)
                );
            }
        }
    }
}
