use crate::storage::FingerprintProtection;

pub struct FingerprintGuard;

const BASE_INIT_SCRIPT: &str = r#"(function() {
    // Capture raw IPC transport inside private closure before isolating WebView2 / Tauri bridge globals
    const rawPost = (window.chrome && window.chrome.webview && typeof window.chrome.webview.postMessage === 'function')
        ? window.chrome.webview.postMessage.bind(window.chrome.webview)
        : (window.ipc && typeof window.ipc.postMessage === 'function'
            ? window.ipc.postMessage.bind(window.ipc)
            : null);
    const rawOnHostMsg = (window.chrome && window.chrome.webview && typeof window.chrome.webview.addEventListener === 'function')
        ? window.chrome.webview.addEventListener.bind(window.chrome.webview)
        : null;
    const nativeJsonStringify = JSON.stringify;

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
                Object.defineProperty(window.chrome, 'webview', { value: undefined, configurable: false });
            }
        } catch (_) {}
        try {
            for (const marker of ['ipc', '__TAURI__', '__TAURI_INTERNALS__']) {
                if (marker in window) {
                    try { delete window[marker]; } catch (_) {}
                    try {
                        if (window[marker] !== undefined) {
                            Object.defineProperty(window, marker, { value: undefined, configurable: false });
                        }
                    } catch (_) {}
                }
            }
        } catch (_) {}
    }

    function postIpc(payload) {
        try {
            if (typeof rawPost === 'function') {
                rawPost(nativeJsonStringify(payload));
            }
        } catch (_) {}
    }

    const onFullscreenChange = (e) => {
        if (window !== window.top || !e || !e.isTrusted) return;
        const isFs = Boolean(document.fullscreenElement || document.webkitFullscreenElement);
        postIpc({ kind: 'set_fullscreen', fullscreen: isFs });
    };
    document.addEventListener('fullscreenchange', onFullscreenChange, true);
    document.addEventListener('webkitfullscreenchange', onFullscreenChange, true);

    // Open links in a new tab on Middle-Click or Ctrl+Click (Shift focuses the new tab; works across Shadow DOM)
    function findLinkHref(e) {
        try {
            let a = null;
            if (e && typeof e.composedPath === 'function') {
                const path = e.composedPath();
                for (let i = 0; i < path.length; i++) {
                    const node = path[i];
                    if (node && node.nodeType === 1 && (node.tagName === 'A' || node.tagName === 'AREA' || node.tagName === 'a' || node.tagName === 'area')) {
                        if (typeof node.hasAttribute === 'function' && node.hasAttribute('href')) {
                            a = node;
                            break;
                        }
                    }
                }
            }
            if (!a && e && e.target) {
                const el = e.target.nodeType === 3 ? e.target.parentElement : e.target;
                a = el && typeof el.closest === 'function' ? el.closest('a[href], area[href]') : null;
            }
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

    window.addEventListener('auxclick', (e) => {
        if (!e.isTrusted || e.defaultPrevented) return;
        if (e.button === 1) {
            const href = findLinkHref(e);
            if (href) {
                e.preventDefault();
                postIpc({ kind: 'open_background_tab', url: href, activate: Boolean(e.shiftKey) });
            }
        }
    }, false);

    window.addEventListener('click', (e) => {
        if (!e.isTrusted || e.defaultPrevented) return;
        if (e.button === 0 && (e.ctrlKey || e.metaKey)) {
            const href = findLinkHref(e);
            if (href) {
                e.preventDefault();
                postIpc({ kind: 'open_background_tab', url: href, activate: Boolean(e.shiftKey) });
            }
        }
    }, false);

    // Bubble-phase fallback for page-overridable shortcuts (VS Code Web, Docs, Notion, Figma
    // can call e.preventDefault() to claim Ctrl+S/P/F/H/U/D/J/G/Alt+R/Alt+S/F3 first).
    window.addEventListener('keydown', (e) => {
        if (!e.isTrusted || e.defaultPrevented) return;
        const k = (e.key || '').toLowerCase();
        let action = null;
        if (e.ctrlKey && !e.altKey && !e.metaKey) {
            if (!e.shiftKey) {
                if (k === 's') action = 'save_page_as';
                else if (k === 'p') action = 'print_page';
                else if (k === 'f') action = 'find_in_page';
                else if (k === 'g') action = 'find_next';
                else if (k === 'u') action = 'view_source';
                else if (k === 'd') action = 'toggle_bookmark';
                else if (k === 'h') action = 'open_history';
                else if (k === 'j') action = 'open_downloads';
            } else if (k === 'g') {
                action = 'find_prev';
            }
        } else if (e.altKey && !e.ctrlKey && !e.metaKey && !e.shiftKey) {
            if (k === 'r') action = 'toggle_reader_mode';
            else if (k === 's') action = 'sleep_background';
        } else if (!e.ctrlKey && !e.altKey && !e.metaKey && e.key === 'F3') {
            action = e.shiftKey ? 'find_prev' : 'find_next';
        }
        if (action) {
            e.preventDefault();
            postIpc({ kind: 'shortcut', action });
        }
    }, false);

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
    let tabVol = __INIT_TAB_VOL__ / 100;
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
            if (!el || el.mediaKeys || el.srcObject) return false;
            const src = (el.currentSrc || el.src || '').trim();
            if (!src || src.startsWith('blob:')) return false;
            if (src.startsWith('data:') || Boolean(el.crossOrigin)) {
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
            if (boostCtx.state !== 'running') {
                if (typeof boostCtx.resume === 'function') {
                    boostCtx.resume().then(() => {
                        if (boostCtx && boostCtx.state === 'running' && tabVol > 1.001) {
                            syncMediaEl(el);
                        }
                    }).catch(() => {});
                }
                return null;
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

    const shadowRefs = [];
    const onShadowPlay = (e) => {
        if (e && e.target) syncMediaEl(e.target);
    };
    try {
        if (document && typeof document.addEventListener === 'function') {
            document.addEventListener('play', onShadowPlay, true);
        }
        const elProto = typeof Element === 'function' ? Element.prototype : null;
        const nativeAttachShadow = elProto && typeof elProto.attachShadow === 'function' ? elProto.attachShadow : null;
        if (elProto && nativeAttachShadow) {
            elProto.attachShadow = function() {
                const root = nativeAttachShadow.apply(this, arguments);
                try {
                    if (root && typeof root.addEventListener === 'function') {
                        root.addEventListener('play', onShadowPlay, true);
                    }
                } catch (_) {}
                return root;
            };
        }
    } catch (_) {}
    try {
        if (typeof Element === 'function' && Element.prototype && typeof Element.prototype.attachShadow === 'function') {
            const nativeAttachShadow = Element.prototype.attachShadow;
            Element.prototype.attachShadow = function() {
                const sr = nativeAttachShadow.apply(this, arguments);
                try {
                    if (sr && typeof sr.addEventListener === 'function') {
                        sr.addEventListener('play', (e) => {
                            if (e && e.target) syncMediaEl(e.target);
                        }, true);
                        trackRef(shadowRefs, null, sr);
                    }
                } catch (_) {}
                return sr;
            };
        }
    } catch (_) {}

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
                    try {
                        if (dest.channelCount) g.channelCount = dest.channelCount;
                        if (dest.channelCountMode) g.channelCountMode = dest.channelCountMode;
                        if (dest.channelInterpretation) g.channelInterpretation = dest.channelInterpretation;
                    } catch (_) {}
                    const args = Array.prototype.slice.call(arguments);
                    args[0] = g;
                    nativeConnect.apply(this, args);
                    return dest;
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
        } catch (_) {}
    }

    function applyTabVolume(pct) {
        const clamped = Math.max(0, Math.min(200, Number(pct)));
        if (!Number.isFinite(clamped)) return;
        tabVol = clamped / 100;
        walkMediaRoots(document);
        forEachLive(shadowRefs, (sr) => walkMediaRoots(sr));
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

    // Local-network WebSocket guard (mirrors block_local_network when Chromium PNA is disabled)
    const initAllowedLocalHost = __INIT_ALLOWED_LOCAL_HOST__;
    const NativeURL = typeof window.URL === 'function'
        ? window.URL
        : (typeof URL === 'function' ? URL : null);
    function resolveEffectiveLocation() {
        let p = proto;
        let h = ((window.location && window.location.hostname) || '').toLowerCase().replace(/^\[|\]$/g, '');
        if (p === 'blob:' && NativeURL && window.location && typeof window.location.href === 'string') {
            try {
                const inner = new NativeURL(window.location.href.slice(5));
                if (inner.protocol) p = inner.protocol;
                if (inner.hostname) h = inner.hostname.toLowerCase().replace(/^\[|\]$/g, '');
            } catch (_) {}
        }
        if ((p === 'about:' || p === 'blob:' || !h) && window !== window.top) {
            try {
                if (window.parent && window.parent.location) {
                    p = window.parent.location.protocol || p;
                    h = (window.parent.location.hostname || h).toLowerCase().replace(/^\[|\]$/g, '');
                }
            } catch (_) {
                // Cross-origin parent: fail closed as public origin
                return { proto: 'https:', host: '' };
            }
        }
        return { proto: p, host: h };
    }
    const effLoc = resolveEffectiveLocation();
    const currentPageHost = effLoc.host;
    let blockLocalWs = initAllowedLocalHost !== '*'
        && !(typeof initAllowedLocalHost === 'string' && initAllowedLocalHost === currentPageHost);

    function isPrivateIpv4(a, b) {
        return a === 127
            || a === 0
            || a === 10
            || (a === 192 && b === 168)
            || (a === 169 && b === 254)
            || (a === 172 && b >= 16 && b <= 31)
            || (a === 100 && b >= 64 && b <= 127)
            || (a === 198 && (b === 18 || b === 19))
            || a >= 224;
    }

    function parseIpv6Segments(raw) {
        const clean = raw.split('%')[0];
        if (!clean.includes(':')) return null;
        const halves = clean.split('::');
        if (halves.length > 2) return null;
        const parseSide = (part) => {
            if (!part) return [];
            const tokens = part.split(':');
            const out = [];
            for (let i = 0; i < tokens.length; i++) {
                const tok = tokens[i];
                if (i === tokens.length - 1 && tok.includes('.')) {
                    const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(tok);
                    if (!v4) return null;
                    const o = [Number(v4[1]), Number(v4[2]), Number(v4[3]), Number(v4[4])];
                    if (o.some((x) => x > 255)) return null;
                    out.push((o[0] << 8) | o[1], (o[2] << 8) | o[3]);
                } else if (/^[0-9a-f]{1,4}$/.test(tok)) {
                    out.push(parseInt(tok, 16));
                } else {
                    return null;
                }
            }
            return out;
        };
        const left = parseSide(halves[0]);
        const right = halves.length === 2 ? parseSide(halves[1]) : [];
        if (!left || !right) return null;
        if (halves.length === 1) return left.length === 8 ? left : null;
        const missing = 8 - (left.length + right.length);
        if (missing < 1) return null;
        return left.concat(new Array(missing).fill(0), right);
    }

    function isLocalNetHost(raw) {
        const h = String(raw || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
        if (!h) return false;
        if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) return true;
        const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
        if (v4) {
            const a = Number(v4[1]), b = Number(v4[2]), c = Number(v4[3]), d = Number(v4[4]);
            if (a <= 255 && b <= 255 && c <= 255 && d <= 255) return isPrivateIpv4(a, b);
            return false;
        }
        const segs = parseIpv6Segments(h);
        if (segs) {
            const allZero6 = segs[0] === 0 && segs[1] === 0 && segs[2] === 0 && segs[3] === 0 && segs[4] === 0 && segs[5] === 0;
            const isUnspec = allZero6 && segs[6] === 0 && segs[7] === 0;
            const isLoopback = allZero6 && segs[6] === 0 && segs[7] === 1;
            if (isUnspec || isLoopback) return true;
            // IPv4-mapped (::ffff:0:0/96)
            if (segs[0] === 0 && segs[1] === 0 && segs[2] === 0 && segs[3] === 0 && segs[4] === 0 && segs[5] === 0xffff) {
                return isPrivateIpv4((segs[6] >> 8) & 255, segs[6] & 255);
            }
            // IPv4-compatible (::/96)
            if (allZero6) {
                return isPrivateIpv4((segs[6] >> 8) & 255, segs[6] & 255);
            }
            // IPv4-translated (::ffff:0:0:0/96)
            if (segs[0] === 0 && segs[1] === 0 && segs[2] === 0 && segs[3] === 0 && segs[4] === 0xffff && segs[5] === 0) {
                return isPrivateIpv4((segs[6] >> 8) & 255, segs[6] & 255);
            }
            // Well-known NAT64 (64:ff9b::/96)
            if (segs[0] === 0x0064 && segs[1] === 0xff9b && segs[2] === 0 && segs[3] === 0 && segs[4] === 0 && segs[5] === 0) {
                if (isPrivateIpv4((segs[6] >> 8) & 255, segs[6] & 255)) return true;
            }
            // Local-use NAT64 (64:ff9b:1::/48)
            if (segs[0] === 0x0064 && segs[1] === 0xff9b && segs[2] === 0x0001) {
                if (segs[4] === 0 && segs[5] === 0 && isPrivateIpv4((segs[6] >> 8) & 255, segs[6] & 255)) return true;
                if ((segs[4] >> 8) === 0 && segs[6] === 0 && segs[7] === 0 && isPrivateIpv4((segs[3] >> 8) & 255, segs[3] & 255)) return true;
            }
            // 6to4 (2002::/16)
            if (segs[0] === 0x2002 && isPrivateIpv4((segs[1] >> 8) & 255, segs[1] & 255)) return true;
            // ULA (fc00::/7), link-local (fe80::/10), site-local (fec0::/10), multicast (ff00::/8)
            return (segs[0] & 0xfe00) === 0xfc00
                || (segs[0] & 0xffc0) === 0xfe80
                || (segs[0] & 0xffc0) === 0xfec0
                || (segs[0] & 0xff00) === 0xff00;
        }
        return false;
    }

    const patchedWsWins = typeof WeakSet === 'function' ? new WeakSet() : null;
    function patchLocalWs(win) {
        if (!win) return;
        if (patchedWsWins) {
            if (patchedWsWins.has(win)) return;
            patchedWsWins.add(win);
        }
        const WinWS = typeof win.WebSocket === 'function' ? win.WebSocket : null;
        if (WinWS) {
            class WebSocket extends WinWS {
                constructor(url, protocols) {
                    const urlStr = String(url);
                    if (blockLocalWs) {
                        let targetHost = '';
                        try {
                            const baseHref = (win.location && win.location.href) || window.location.href;
                            targetHost = NativeURL ? new NativeURL(urlStr, baseHref).hostname : '';
                        } catch (_) {}
                        if (isLocalNetHost(targetHost)) {
                            if (typeof win.DOMException === 'function') {
                                throw new win.DOMException('Local network WebSocket blocked', 'SecurityError');
                            }
                            if (typeof DOMException === 'function') {
                                throw new DOMException('Local network WebSocket blocked', 'SecurityError');
                            }
                            throw new Error('Local network WebSocket blocked');
                        }
                    }
                    if (arguments.length > 1) super(urlStr, protocols);
                    else super(urlStr);
                }
            }
            try { win.WebSocket = WebSocket; } catch (_) {}
        }
        if (win.HTMLIFrameElement && win.HTMLIFrameElement.prototype) {
            let origCwGet = null;
            for (const prop of ['contentWindow', 'contentDocument']) {
                try {
                    const desc = Object.getOwnPropertyDescriptor(win.HTMLIFrameElement.prototype, prop);
                    const origGet = desc && desc.get;
                    if (typeof origGet !== 'function') continue;
                    if (prop === 'contentWindow') origCwGet = origGet;
                    const wrappedGet = Object.getOwnPropertyDescriptor({
                        get [prop]() {
                            const val = origGet.call(this);
                            try {
                                const cw = prop === 'contentWindow' ? val : (val && val.defaultView);
                                if (cw) patchLocalWs(cw);
                            } catch (_) {}
                            return val;
                        }
                    }, prop).get;
                    try {
                        Object.defineProperty(wrappedGet, 'name', { value: origGet.name, configurable: true });
                        Object.defineProperty(wrappedGet, 'length', { value: 0, configurable: true });
                    } catch (_) {}
                    Object.defineProperty(win.HTMLIFrameElement.prototype, prop, {
                        get: wrappedGet,
                        enumerable: desc.enumerable,
                        configurable: desc.configurable,
                    });
                } catch (_) {}
            }
            if (origCwGet) {
                const collectFragIframes = (args, count) => {
                    const out = [];
                    for (let i = 0; i < count; i++) {
                        const node = args[i];
                        if (node && node.nodeType === 11 && typeof node.querySelectorAll === 'function') {
                            try {
                                const list = node.querySelectorAll('iframe');
                                for (let j = 0; j < list.length; j++) out.push(list[j]);
                            } catch (_) {}
                        }
                    }
                    return out;
                };
                const patchInserted = (node) => {
                    if (!node || typeof node !== 'object') return;
                    try {
                        if (node.tagName === 'IFRAME') {
                            const cw = origCwGet.call(node);
                            if (cw) patchLocalWs(cw);
                        } else if (node.firstElementChild && typeof node.getElementsByTagName === 'function') {
                            const frames = node.getElementsByTagName('iframe');
                            for (let i = 0; i < frames.length; i++) {
                                try {
                                    const cw = origCwGet.call(frames[i]);
                                    if (cw) patchLocalWs(cw);
                                } catch (_) {}
                            }
                        }
                    } catch (_) {}
                };
                const wrapInsertWs = (protoObj, name, allArgs) => {
                    try {
                        const desc = Object.getOwnPropertyDescriptor(protoObj, name);
                        const orig = desc && desc.value;
                        if (typeof orig !== 'function') return;
                        const wrapped = ({
                            [name]() {
                                const fragFrames = collectFragIframes(arguments, allArgs ? arguments.length : 1);
                                const res = orig.apply(this, arguments);
                                for (let i = 0; i < fragFrames.length; i++) patchInserted(fragFrames[i]);
                                if (allArgs) {
                                    for (let i = 0; i < arguments.length; i++) patchInserted(arguments[i]);
                                } else {
                                    patchInserted(arguments[0]);
                                }
                                return res;
                            }
                        })[name];
                        try {
                            Object.defineProperty(wrapped, 'name', { value: orig.name, configurable: true });
                            Object.defineProperty(wrapped, 'length', { value: orig.length, configurable: true });
                        } catch (_) {}
                        Object.defineProperty(protoObj, name, {
                            value: wrapped,
                            writable: desc.writable,
                            enumerable: desc.enumerable,
                            configurable: desc.configurable,
                        });
                    } catch (_) {}
                };
                if (win.Node && win.Node.prototype) {
                    wrapInsertWs(win.Node.prototype, 'appendChild', false);
                    wrapInsertWs(win.Node.prototype, 'insertBefore', false);
                    wrapInsertWs(win.Node.prototype, 'replaceChild', false);
                }
                if (win.Element && win.Element.prototype) {
                    wrapInsertWs(win.Element.prototype, 'append', true);
                    wrapInsertWs(win.Element.prototype, 'prepend', true);
                }
            }
        }
    }
    if (
        blockLocalWs
        && (effLoc.proto === 'http:' || effLoc.proto === 'https:' || proto === 'about:' || proto === 'blob:')
        && !isLocalNetHost(currentPageHost)
    ) {
        patchLocalWs(window);
    }

    // Host-to-page control channel: native WebView2 PostWebMessageAsJson cannot be forged or snooped by page JS.
    if (window === window.top && typeof rawOnHostMsg === 'function') {
        try {
            rawOnHostMsg('message', (e) => {
                const d = e && e.data;
                if (!d || typeof d !== 'object') return;
                if (typeof d.__tptTabVolume === 'number') {
                    applyTabVolume(d.__tptTabVolume);
                }
                if (typeof d.__tptBlockLocalWs === 'boolean') {
                    blockLocalWs = d.__tptBlockLocalWs;
                    if (
                        blockLocalWs
                        && (effLoc.proto === 'http:' || effLoc.proto === 'https:' || proto === 'about:' || proto === 'blob:')
                        && !isLocalNetHost(currentPageHost)
                    ) {
                        patchLocalWs(window);
                    }
                }
            });
        } catch (_) {}
    } else if (window !== window.top) {
        // Subframes only accept volume propagation from parent/top (never security-sensitive blockLocalWs).
        window.addEventListener('message', (e) => {
            if (e.source !== window.parent && e.source !== window.top) return;
            const d = e && e.data;
            if (d && typeof d === 'object' && typeof d.__tptTabVolume === 'number') {
                applyTabVolume(d.__tptTabVolume);
            }
        });
    }

    // Top-frame login submission detector (never runs in cross-origin iframes)
    if (window === window.top && (proto === 'https:' || proto === 'http:')) {
        let lastCredSig = '';
        let lastCredAt = 0;
        let cachedUsername = '';

        function isVisibleInput(el) {
            if (!el || el.disabled || el.type === 'hidden') return false;
            return el.offsetWidth > 0 || el.offsetHeight > 0 || el.offsetParent !== null;
        }

        function isOtpOrCvvInput(el) {
            if (!el) return false;
            const ac = String((el.getAttribute && el.getAttribute('autocomplete')) || el.autocomplete || '').toLowerCase();
            if (ac.includes('one-time-code') || ac.includes('cc-csc')) return true;
            const hint = `${el.name || ''} ${el.id || ''}`.toLowerCase();
            return /(^|[^a-z])(otp|totp|2fa|mfa|pin|cvv|cvc)([^a-z]|$)/.test(hint);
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
            // Two-step login fallback (Microsoft/Google/Okta hide the email input on Step 2)
            for (let i = upper - 1; i >= 0; i--) {
                const inp = inputs[i];
                const t = (inp.type || '').toLowerCase();
                const ac = String((inp.getAttribute && inp.getAttribute('autocomplete')) || '').toLowerCase();
                const name = String(inp.name || '').toLowerCase();
                if ((t === 'email' || ac.includes('username') || name === 'login' || name === 'loginfmt') && inp.value && inp.value.trim()) {
                    return inp.value.trim();
                }
            }
            return cachedUsername;
        }

        document.addEventListener('change', (e) => {
            const el = e && e.target;
            if (!el || el.tagName !== 'INPUT') return;
            const t = (el.type || 'text').toLowerCase();
            if ((t === 'email' || t === 'text') && isVisibleInput(el) && el.value && el.value.trim().length <= 254) {
                const ac = String((el.getAttribute && el.getAttribute('autocomplete')) || '').toLowerCase();
                const name = String(el.name || '').toLowerCase();
                if (t === 'email' || ac.includes('username') || name.includes('user') || name.includes('login') || name.includes('email')) {
                    cachedUsername = el.value.trim();
                }
            }
        }, true);

        function captureCredentialFromScope(scope) {
            try {
                const root = scope || document;
                const pws = Array.from(root.querySelectorAll('input[type="password"]'))
                    .filter((el) => !isOtpOrCvvInput(el));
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
    const path = (window.location && window.location.pathname) || '';
    const isExempt = /^(accounts|myaccount|ogs|drive|docs|mail|classroom|calendar|meet|sites|keep|contacts|photos|play|gds|apis)\.(google|youtube)\.com$/i.test(host)
        || host.endsWith('.accounts.google.com')
        || (host === 'www.google.com' && path.startsWith('/recaptcha'))
        || /(^|\.)(youtube\.com|youtube-nocookie\.com|youtubekids\.com|jnn-pa\.googleapis\.com)$/i.test(host)
        || /^(appleid|idmsa|gsa)\.apple\.com$/i.test(host)
        || host === 'appleid.cdn-apple.com'
        || /(^|\.)(x\.com|twitter\.com|twimg\.com|arkoselabs\.com|funcaptcha\.com|challenges\.cloudflare\.com|hcaptcha\.com|recaptcha\.net|microsoft\.com|cloud\.microsoft|microsoft365\.com|live\.com|microsoftonline\.com|microsoftonline\.us|microsoftonline-p\.com|microsoftonline-p\.net|office\.com|office365\.com|outlook\.com|sharepoint\.com|msauth\.net|msftauth\.net|msauthimages\.net|msftauthimages\.net|msidentity\.com|msftidentity\.com|msocdn\.com|b2clogin\.com|ciamlogin\.com|windows\.net|azure\.com|xbox\.com|xboxlive\.com|sfx\.ms|onenote\.com|okta\.com|oktacdn\.com|oktapreview\.com|okta-emea\.com|auth0\.com|duosecurity\.com|onelogin\.com|pingidentity\.com|pingone\.com|awsapps\.com|stripe\.com|paypal\.com|paypalobjects\.com)$/i.test(host);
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
        if (!data || len < 256) return false;
        const pixels = (len / 4) | 0;
        if (pixels < 64) return false;
        const colors = new Set();
        const step = Math.max(1, Math.floor(pixels / 96));
        for (let p = 0; p < pixels; p += step) {
            const idx = p * 4;
            const packed = ((data[idx] << 24) | (data[idx + 1] << 16) | (data[idx + 2] << 8) | data[idx + 3]) >>> 0;
            colors.add(packed);
            if (colors.size >= 4) return true;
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

    function farblePixels(data, len) {
        const pixels = (len / 4) | 0;
        if (pixels <= 0) return;
        const maxProbe = Math.min(pixels, 256);
        const stride = Math.max(1, Math.floor(pixels / maxProbe));
        let touched = 0;
        for (let i = 0; i < NOISE_POINTS.length && touched < 8; i++) {
            const p = NOISE_POINTS[i];
            let px = Math.floor(p.u * pixels) % pixels;
            // Scan forward deterministically if landing on transparent background (common on text canvases)
            for (let step = 0; step < maxProbe; step++) {
                const idx = px * 4;
                if (idx + 3 < len && data[idx + 3] > 0) {
                    const c = idx + p.ch;
                    const v = data[c];
                    data[c] = v === 255 ? 254 : (v === 0 ? 1 : v + p.delta);
                    touched++;
                    break;
                }
                px = (px + stride) % pixels;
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
                if (w < 8 || h < 8 || w * h > 262144) return null;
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
                    if (this instanceof win.OffscreenCanvas && this.width >= 8 && this.height >= 8 && this.width * this.height <= 262144) {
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
                    if (img && img.width >= 8 && img.height >= 8 && hasComplexPixels(img.data, img.data.length)) {
                        farblePixels(img.data, img.data.length);
                    }
                } catch (_) {}
                return img;
            });
        }
        if (c2dProto && typeof c2dProto.measureText === 'function') {
            const tmNoise = (NOISE_POINTS[0].delta * (0.0001 + NOISE_POINTS[0].u * 0.0004));
            const tmJitterMap = typeof WeakMap === 'function' ? new WeakMap() : null;
            if (tmJitterMap && win.TextMetrics && win.TextMetrics.prototype) {
                for (const prop of ['width', 'actualBoundingBoxRight']) {
                    try {
                        const desc = Object.getOwnPropertyDescriptor(win.TextMetrics.prototype, prop);
                        const origGet = desc && desc.get;
                        if (typeof origGet !== 'function') continue;
                        const wrappedGet = Object.getOwnPropertyDescriptor({
                            get [prop]() {
                                const val = origGet.call(this);
                                const jitter = tmJitterMap.get(this);
                                return (typeof val === 'number' && jitter !== undefined) ? val + jitter : val;
                            }
                        }, prop).get;
                        setMeta(wrappedGet, origGet.name, 0);
                        nativeToStringMap.set(wrappedGet, origToString.call(origGet));
                        Object.defineProperty(win.TextMetrics.prototype, prop, {
                            get: wrappedGet,
                            enumerable: desc.enumerable,
                            configurable: desc.configurable,
                        });
                    } catch (_) {}
                }
            }
            wrapMethod(c2dProto, 'measureText', (orig) => function measureText(text) {
                const m = orig.apply(this, arguments);
                try {
                    if (tmJitterMap && m && typeof text === 'string' && text.length > 0 && typeof m.width === 'number' && m.width > 0) {
                        const jitter = tmNoise * (1 + ((fnv1a(text) & 7) * 0.05));
                        tmJitterMap.set(m, jitter);
                    }
                } catch (_) {}
                return m;
            });
        }

        for (const glCtor of [win.WebGLRenderingContext, win.WebGL2RenderingContext]) {
            if (!glCtor || !glCtor.prototype) continue;
            wrapMethod(glCtor.prototype, 'readPixels', (orig) => function readPixels(x, y, width, height, format, type, pixels) {
                orig.apply(this, arguments);
                try {
                    const off = typeof arguments[7] === 'number' && arguments[7] > 0 ? arguments[7] : 0;
                    const expected = width * height * 4;
                    if (
                        width >= 16 && height >= 16 && width * height <= 262144
                        && format === 0x1908 && type === 0x1401
                        && pixels && typeof win.Uint8Array === 'function' && pixels instanceof win.Uint8Array
                        && (!pixels.buffer || pixels.buffer.byteLength <= 16 * 1024 * 1024)
                        && pixels.length >= off + expected
                    ) {
                        const slice = pixels.subarray(off, off + expected);
                        if (hasComplexPixels(slice, slice.length)) {
                            farblePixels(slice, slice.length);
                        }
                    }
                } catch (_) {}
            });
            wrapMethod(glCtor.prototype, 'getParameter', (orig) => function getParameter(pname) {
                const val = orig.apply(this, arguments);
                if (val == null) return val;
                if (pname === 0x9245) return gpuPreset.vendor;
                if (pname === 0x9246) return gpuPreset.renderer;
                return val;
            });
        }

        if (win.GPUAdapter && win.GPUAdapter.prototype) {
            const maskedAdapterInfos = typeof WeakSet === 'function' ? new WeakSet() : null;
            if (maskedAdapterInfos && win.GPUAdapterInfo && win.GPUAdapterInfo.prototype) {
                const wgOverrides = {
                    vendor: gpuPreset.wgVendor,
                    architecture: gpuPreset.wgArch,
                    device: '',
                    description: gpuPreset.wgDesc,
                };
                for (const prop of ['vendor', 'architecture', 'device', 'description']) {
                    try {
                        const desc = Object.getOwnPropertyDescriptor(win.GPUAdapterInfo.prototype, prop);
                        const origGet = desc && desc.get;
                        if (typeof origGet !== 'function') continue;
                        const maskedVal = wgOverrides[prop];
                        const wrappedGet = Object.getOwnPropertyDescriptor({
                            get [prop]() {
                                const val = origGet.call(this);
                                return maskedAdapterInfos.has(this) ? maskedVal : val;
                            }
                        }, prop).get;
                        setMeta(wrappedGet, origGet.name, 0);
                        nativeToStringMap.set(wrappedGet, origToString.call(origGet));
                        Object.defineProperty(win.GPUAdapterInfo.prototype, prop, {
                            get: wrappedGet,
                            enumerable: desc.enumerable,
                            configurable: desc.configurable,
                        });
                    } catch (_) {}
                }
            }
            const maskAdapterInfo = (raw) => {
                if (maskedAdapterInfos && raw && typeof raw === 'object') {
                    try {
                        maskedAdapterInfos.add(raw);
                    } catch (_) {}
                }
                return raw;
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
            wrapMethod(win.AnalyserNode.prototype, 'getFloatTimeDomainData', (orig) => function getFloatTimeDomainData(arr) {
                orig.apply(this, arguments);
                try {
                    if (arr && hasComplexAudio(arr)) {
                        for (let i = 0; i < 8 && i < NOISE_POINTS.length; i++) {
                            const idx = Math.floor(NOISE_POINTS[i].v * arr.length);
                            if (idx >= 0 && idx < arr.length) {
                                arr[idx] += NOISE_POINTS[i].delta * 1e-5;
                            }
                        }
                    }
                } catch (_) {}
            });
            for (const byteMethod of ['getByteFrequencyData', 'getByteTimeDomainData']) {
                wrapMethod(win.AnalyserNode.prototype, byteMethod, (orig) => function(arr) {
                    orig.apply(this, arguments);
                    try {
                        if (arr && arr.length >= 32) {
                            const distinct = new Set();
                            const step = Math.max(1, Math.floor(arr.length / 64));
                            for (let i = 0; i < arr.length; i += step) {
                                distinct.add(arr[i]);
                                if (distinct.size >= 8) break;
                            }
                            if (distinct.size >= 8) {
                                for (let i = 0; i < 4 && i < NOISE_POINTS.length; i++) {
                                    const idx = Math.floor(NOISE_POINTS[i].u * arr.length);
                                    if (idx >= 0 && idx < arr.length) {
                                        const v = arr[idx];
                                        arr[idx] = v === 255 ? 254 : (v === 0 ? 1 : v + NOISE_POINTS[i].delta);
                                    }
                                }
                            }
                        }
                    } catch (_) {}
                });
            }
        }

        if (win.MediaDevices && win.MediaDevices.prototype) {
            wrapMethod(win.MediaDevices.prototype, 'enumerateDevices', (orig) => function enumerateDevices() {
                const p = orig.apply(this, arguments);
                if (!p || typeof p.then !== 'function') return p;
                return p.then((list) => {
                    try {
                        if (!Array.isArray(list) || list.length === 0) return list;
                        // Only deduplicate pre-permission anonymous entries; once mic/camera is granted (non-empty label), pass through untouched.
                        const hasGranted = list.some((d) => d && typeof d.label === 'string' && d.label.length > 0);
                        if (hasGranted) return list;
                        const seenKinds = new Set();
                        const out = [];
                        for (const d of list) {
                            const k = d && d.kind;
                            if (k && !seenKinds.has(k)) {
                                seenKinds.add(k);
                                out.push(d);
                            }
                        }
                        return out;
                    } catch (_) {
                        return list;
                    }
                });
            });
        }

        if (win.SpeechSynthesis && win.SpeechSynthesis.prototype) {
            wrapMethod(win.SpeechSynthesis.prototype, 'getVoices', (orig) => function getVoices() {
                const list = orig.apply(this, arguments);
                try {
                    if (!Array.isArray(list) || list.length === 0) return list;
                    const en = list.filter((v) => v && typeof v.lang === 'string' && /^en[-_]US$/i.test(v.lang));
                    return en.length > 0 ? en.slice(0, 2) : [];
                } catch (_) {
                    return list;
                }
            });
        }

        if (win.HTMLIFrameElement && win.HTMLIFrameElement.prototype) {
            let origCwGet = null;
            for (const prop of ['contentWindow', 'contentDocument']) {
                try {
                    const desc = Object.getOwnPropertyDescriptor(win.HTMLIFrameElement.prototype, prop);
                    const origGet = desc && desc.get;
                    if (typeof origGet !== 'function') continue;
                    if (prop === 'contentWindow') origCwGet = origGet;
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
                    const origGetStr = origToString.call(origGet);
                    nativeToStringMap.set(
                        wrappedGet,
                        origGetStr.includes('[native code]') ? origGetStr : `function get ${prop}() { [native code] }`
                    );
                    Object.defineProperty(win.HTMLIFrameElement.prototype, prop, {
                        get: wrappedGet,
                        enumerable: desc.enumerable,
                        configurable: desc.configurable,
                    });
                } catch (_) {}
            }
            if (origCwGet) {
                const collectFragIframes = (args, count) => {
                    const out = [];
                    for (let i = 0; i < count; i++) {
                        const node = args[i];
                        if (node && node.nodeType === 11 && typeof node.querySelectorAll === 'function') {
                            try {
                                const list = node.querySelectorAll('iframe');
                                for (let j = 0; j < list.length; j++) out.push(list[j]);
                            } catch (_) {}
                        }
                    }
                    return out;
                };
                const patchInserted = (node) => {
                    if (!node || typeof node !== 'object') return;
                    try {
                        if (node.tagName === 'IFRAME') {
                            const cw = origCwGet.call(node);
                            if (cw && cw.document) patchWindow(cw);
                        } else if (node.firstElementChild && typeof node.getElementsByTagName === 'function') {
                            const frames = node.getElementsByTagName('iframe');
                            for (let i = 0; i < frames.length; i++) {
                                try {
                                    const cw = origCwGet.call(frames[i]);
                                    if (cw && cw.document) patchWindow(cw);
                                } catch (_) {}
                            }
                        }
                    } catch (_) {}
                };
                const wrapInsertMethod = (protoObj, name, allArgs) => {
                    try {
                        const desc = Object.getOwnPropertyDescriptor(protoObj, name);
                        const orig = desc && desc.value;
                        if (typeof orig !== 'function') return;
                        const wrapped = ({
                            [name]() {
                                const fragFrames = collectFragIframes(arguments, allArgs ? arguments.length : 1);
                                const res = orig.apply(this, arguments);
                                for (let i = 0; i < fragFrames.length; i++) patchInserted(fragFrames[i]);
                                if (allArgs) {
                                    for (let i = 0; i < arguments.length; i++) patchInserted(arguments[i]);
                                } else {
                                    patchInserted(arguments[0]);
                                }
                                return res;
                            }
                        })[name];
                        setMeta(wrapped, orig.name || name, orig.length);
                        const origStr = origToString.call(orig);
                        nativeToStringMap.set(
                            wrapped,
                            origStr.includes('[native code]') ? origStr : `function ${name}() { [native code] }`
                        );
                        Object.defineProperty(protoObj, name, {
                            value: wrapped,
                            writable: desc.writable,
                            enumerable: desc.enumerable,
                            configurable: desc.configurable,
                        });
                    } catch (_) {}
                };
                if (win.Node && win.Node.prototype) {
                    wrapInsertMethod(win.Node.prototype, 'appendChild', false);
                    wrapInsertMethod(win.Node.prototype, 'insertBefore', false);
                    wrapInsertMethod(win.Node.prototype, 'replaceChild', false);
                }
                if (win.Element && win.Element.prototype) {
                    wrapInsertMethod(win.Element.prototype, 'append', true);
                    wrapInsertMethod(win.Element.prototype, 'prepend', true);
                }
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
        Self::build_init_script_with_options(session_seed, mode, None, 100)
    }

    pub fn build_init_script_with_options(
        session_seed: u64,
        mode: FingerprintProtection,
        init_allowed_local_host: Option<&str>,
        init_volume: u8,
    ) -> String {
        let allowed_lit = match init_allowed_local_host {
            Some(host) => serde_json::to_string(&host.trim().to_ascii_lowercase())
                .unwrap_or_else(|_| "null".to_string()),
            None => "null".to_string(),
        };
        let clamped_vol = init_volume.min(200);
        let base_script = BASE_INIT_SCRIPT
            .replace("__INIT_ALLOWED_LOCAL_HOST__", &allowed_lit)
            .replace("__INIT_TAB_VOL__", &clamped_vol.to_string());
        let gl_preset_init = match mode {
            FingerprintProtection::Off => return base_script,
            FingerprintProtection::Scramble => FP_SCRAMBLE_GL_PRESET,
            FingerprintProtection::Resist => FP_RESIST_GL_PRESET,
        };
        let seed_lo = (session_seed & 0xffff_ffff) as u32;
        let seed_hi = ((session_seed >> 32) & 0xffff_ffff) as u32;
        let body = FP_PROTECTION_BODY
            .replace("GL_PRESET_INIT", gl_preset_init)
            .replace("SEED_LO", &seed_lo.to_string())
            .replace("SEED_HI", &seed_hi.to_string());
        format!("{base_script}\n(function() {{\n{body}\n}})();")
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
        assert!(script.contains("rawOnHostMsg('message'"));
        assert!(script.contains("if (!e.isTrusted || e.defaultPrevented) return;"));
        assert!(script.contains("open_background_tab"));
        assert!(script.contains("composedPath"));
        assert!(script.contains("activate: Boolean(e.shiftKey)"));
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
                "farblePixels",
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
        let node_ok = std::process::Command::new("node")
            .arg("--version")
            .output()
            .is_ok_and(|ver| ver.status.success());
        if !node_ok && std::env::var_os("CI").is_some() {
            panic!("node is required in CI to verify privacy init scripts");
        }
        if node_ok {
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
const wvListeners = {{}};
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
const tmWidths = new WeakMap();
const tmRights = new WeakMap();
function TextMetrics() {{}}
Object.defineProperty(TextMetrics.prototype, 'width', {{ get() {{ return tmWidths.get(this); }}, enumerable: true, configurable: true }});
Object.defineProperty(TextMetrics.prototype, 'actualBoundingBoxRight', {{ get() {{ return tmRights.get(this); }}, enumerable: true, configurable: true }});
const origTmWidthStr = Function.prototype.toString.call(Object.getOwnPropertyDescriptor(TextMetrics.prototype, 'width').get);
const gpuInfoData = new WeakMap();
function GPUAdapterInfo() {{}}
for (const prop of ['vendor', 'architecture', 'device', 'description']) {{
  Object.defineProperty(GPUAdapterInfo.prototype, prop, {{ get() {{ return gpuInfoData.get(this)[prop]; }}, enumerable: true, configurable: true }});
}}
function GPUAdapter() {{}}
Object.defineProperty(GPUAdapter.prototype, 'info', {{
  get() {{
    const info = Object.create(GPUAdapterInfo.prototype);
    gpuInfoData.set(info, {{ vendor: 'nvidia', architecture: 'ada', device: '0x2684', description: 'NVIDIA GeForce RTX 4090' }});
    return info;
  }},
  enumerable: true,
  configurable: true,
}});
GPUAdapter.prototype.requestAdapterInfo = function() {{ return Promise.resolve(this.info); }};
function CanvasRenderingContext2D(canvas) {{ this._canvas = canvas; }}
CanvasRenderingContext2D.prototype.drawImage = function(src) {{ this._canvas._pixels = new Uint8ClampedArray(src._pixels); }};
CanvasRenderingContext2D.prototype.getImageData = function() {{ return {{ width: this._canvas.width, height: this._canvas.height, data: new Uint8ClampedArray(this._canvas._pixels) }}; }};
CanvasRenderingContext2D.prototype.putImageData = function(img) {{ this._canvas._pixels = new Uint8ClampedArray(img.data); }};
CanvasRenderingContext2D.prototype.measureText = function(t) {{
  const m = Object.create(TextMetrics.prototype);
  tmWidths.set(m, t.length * 8);
  tmRights.set(m, t.length * 8);
  return m;
}};
function MediaDevices() {{}}
MediaDevices.prototype.enumerateDevices = function() {{
  return Promise.resolve([
    {{ kind: 'audioinput', label: '', deviceId: 'a1' }},
    {{ kind: 'audioinput', label: '', deviceId: 'a2' }},
    {{ kind: 'videoinput', label: '', deviceId: 'v1' }},
    {{ kind: 'audiooutput', label: '', deviceId: 'o1' }},
    {{ kind: 'audiooutput', label: '', deviceId: 'o2' }},
  ]);
}};
function SpeechSynthesis() {{}}
SpeechSynthesis.prototype.getVoices = function() {{
  return [
    {{ name: 'Microsoft An', lang: 'vi-VN' }},
    {{ name: 'Microsoft David', lang: 'en-US' }},
    {{ name: 'Microsoft Zira', lang: 'en-US' }},
    {{ name: 'Microsoft Mark', lang: 'en-US' }},
    {{ name: 'Microsoft Haruka', lang: 'ja-JP' }},
  ];
}};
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
function Node() {{}}
Node.prototype.appendChild = function(child) {{
  if (child && child.nodeType === 11 && Array.isArray(child._children)) {{
    const moved = child._children.splice(0);
    moved.forEach((n) => {{ if (n && n.tagName === 'IFRAME' && n._win) windowObj.frames.push(n._win); }});
    return child;
  }}
  if (child && child.tagName === 'IFRAME' && child._win) windowObj.frames.push(child._win);
  return child;
}};
function HTMLIFrameElement() {{ this.tagName = 'IFRAME'; this._win = null; }}
Object.defineProperty(HTMLIFrameElement.prototype, 'contentWindow', {{
  get() {{ return this._win; }},
  enumerable: true,
  configurable: true,
}});
const documentObj = {{
  title: 'Test',
  addEventListener: (ev, fn) => {{ (docListeners[ev] = docListeners[ev] || []).push(fn); }},
  querySelectorAll: (s) => s.includes('password') ? [pwInput] : [],
  createElement: (tag) => tag === 'canvas' ? new HTMLCanvasElement() : {{}},
}};
const windowObj = {{
  location: {{ protocol: 'https:', hostname: 'example.com', origin: 'https://example.com', href: 'https://example.com/' }},
  chrome: {{ webview: {{ postMessage: (m) => posted.push(JSON.parse(m)), addEventListener: (ev, fn) => {{ (wvListeners[ev] = wvListeners[ev] || []).push(fn); }} }} }},
  addEventListener: (ev, fn) => {{ (winListeners[ev] = winListeners[ev] || []).push(fn); }},
  document: documentObj,
  frames: [],
  Node,
  HTMLIFrameElement,
  Function,
  Uint8Array,
  HTMLCanvasElement,
  CanvasRenderingContext2D,
  TextMetrics,
  GPUAdapter,
  GPUAdapterInfo,
  OffscreenCanvas,
  MediaDevices,
  SpeechSynthesis,
  WebSocket: class MockWS {{ constructor(u) {{ this.url = u; }} }},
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

// 2b) Sparse transparent text canvas (only 5% opaque pixels) is still farbled
const sparseCanvas = new HTMLCanvasElement();
sparseCanvas._pixels = new Uint8ClampedArray(32 * 32 * 4);
for (let p = 0; p < 32; p++) {{
  const i = p * 4;
  sparseCanvas._pixels[i] = (p * 17) & 255;
  sparseCanvas._pixels[i + 1] = (p * 31) & 255;
  sparseCanvas._pixels[i + 2] = (p * 47) & 255;
  sparseCanvas._pixels[i + 3] = 255;
}}
const rawSparse = Array.from(sparseCanvas._pixels).join(',');
assert.notStrictEqual(sparseCanvas.toDataURL(), rawSparse, 'Sparse transparent canvas must be farbled');

// 2c) measureText adds deterministic sub-pixel jitter on native TextMetrics with 0 own properties
const tm = sparseCanvas.getContext('2d').measureText('mmmmmmmmmmlli');
assert.strictEqual(Object.getOwnPropertyNames(tm).length, 0, 'TextMetrics must have 0 own properties');
assert.notStrictEqual(tm.width, 13 * 8, 'measureText width must be jittered');
assert.ok(Math.abs(tm.width - 13 * 8) < 0.01, 'measureText jitter must be sub-pixel');
const tmWidthGet = Object.getOwnPropertyDescriptor(TextMetrics.prototype, 'width').get;
assert.strictEqual(tmWidthGet.call(tm), tm.width, 'TextMetrics.prototype.width getter must work without Illegal invocation');
assert.strictEqual(Function.prototype.toString.call(tmWidthGet), origTmWidthStr, 'wrapped getter must mask toString to original getter');

// 2c2) GPUAdapter.info masks via GPUAdapterInfo prototype getters with 0 own properties
const gpuInfo = new GPUAdapter().info;
assert.strictEqual(Object.getOwnPropertyNames(gpuInfo).length, 0, 'GPUAdapterInfo must have 0 own properties');
assert.strictEqual(gpuInfo.vendor, 'intel', 'GPUAdapterInfo.vendor must be masked');
assert.strictEqual(gpuInfo.description, 'Intel(R) UHD Graphics', 'GPUAdapterInfo.description must be masked');
const gpuDescGet = Object.getOwnPropertyDescriptor(GPUAdapterInfo.prototype, 'description').get;
assert.strictEqual(gpuDescGet.call(gpuInfo), 'Intel(R) UHD Graphics', 'GPUAdapterInfo.prototype.description getter must work');

// 2d) MediaDevices.enumerateDevices deduplicates pre-permission devices & SpeechSynthesis.getVoices filters OS packs
new MediaDevices().enumerateDevices().then((devs) => {{
  assert.strictEqual(devs.length, 3, 'pre-permission enumerateDevices must deduplicate by kind');
}});
const voices = new SpeechSynthesis().getVoices();
assert.strictEqual(voices.length, 2, 'getVoices must cap to 2 en-US voices');
assert.ok(voices.every((v) => v.lang === 'en-US'), 'getVoices must not leak non-en-US OS voice packs');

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

// 6) Trusted submit captures (with different password to bypass 1500ms dedup) and ignores tampered JSON.stringify
let stringifyHijacked = false;
const origJsonStringify = JSON.stringify;
JSON.stringify = function() {{ stringifyHijacked = true; return '{{}}'; }};
try {{
  pwInput.value = 's3cr3t2';
  docListeners.submit.forEach((fn) => fn({{ isTrusted: true, target: formObj }}));
}} finally {{
  JSON.stringify = origJsonStringify;
}}
assert.strictEqual(stringifyHijacked, false, 'postIpc must use captured native JSON.stringify');
assert.strictEqual(posted.length, 2, 'trusted submit must capture');

// 7) Local-network WebSocket blocking & authenticated live toggle
for (const blockedUrl of [
  'ws://localhost:8001',
  'ws://app.internal:8001',
  'ws://127.0.0.1:8001',
  'ws://198.18.0.1:8001',
  'ws://240.0.0.1:8001',
  'ws://[::1]:8001',
  'ws://[::127.0.0.1]:8001',
  'ws://[::ffff:127.0.0.1]:8001',
  'ws://[::ffff:0:127.0.0.1]:8001',
  'ws://[64:ff9b::127.0.0.1]:8001',
  'ws://[2002:7f00:0001::]:8001',
  'ws://192.168.1.5:8080',
  'ws://10.0.0.1:80',
  'ws://172.16.0.1:80',
  'ws://[fc00::1]:80',
  'ws://[fd12::1]:80',
  'ws://[fe80::1]:80',
  'ws://[fec0::1]:80',
  'ws://[ff02::1]:80',
]) {{
  assert.throws(() => new windowObj.WebSocket(blockedUrl), 'expected local WS block for ' + blockedUrl);
}}
for (const publicUrl of [
  'wss://echo.example.com/ws',
  'wss://fcm.googleapis.com/ws',
  'wss://fda.gov/ws',
  'wss://fe80-example.com/ws',
]) {{
  const pubWs = new windowObj.WebSocket(publicUrl);
  assert.strictEqual(pubWs.url, publicUrl);
}}
// Page window.postMessage MUST NOT be able to disable local WS guard (even with any forged payload)
(winListeners.message || []).forEach((fn) => fn({{ source: windowObj, data: {{ __tptBlockLocalWs: false }} }}));
assert.throws(() => new windowObj.WebSocket('ws://localhost:8001'), 'window.postMessage must not disable local WS guard');
// Host-delivered native chrome.webview message toggles blockLocalWs safely without exposing any token
(wvListeners.message || []).forEach((fn) => fn({{ data: {{ __tptBlockLocalWs: false }} }}));
const allowedWs = new windowObj.WebSocket('ws://localhost:8001');
assert.strictEqual(allowedWs.url, 'ws://localhost:8001');
(wvListeners.message || []).forEach((fn) => fn({{ data: {{ __tptBlockLocalWs: true }} }}));
assert.throws(() => new windowObj.WebSocket('ws://localhost:8001'));

// 8) Appended iframe accessed via window.frames[0] without touching contentWindow is patched
const iframeEl = new HTMLIFrameElement();
iframeEl._win = {{
  location: {{ href: 'about:blank' }},
  document: {{}},
  Function,
  WebSocket: class ChildWS {{ constructor(u) {{ this.url = u; }} }},
}};
Node.prototype.appendChild.call(documentObj, iframeEl);
assert.strictEqual(windowObj.frames.length, 1);
assert.throws(() => new windowObj.frames[0].WebSocket('ws://127.0.0.1:8001'), 'frames[0].WebSocket must be blocked');
assert.strictEqual(Node.prototype.appendChild.name, 'appendChild');
assert.ok(Function.prototype.toString.call(Node.prototype.appendChild).includes('[native code]'), 'appendChild toString must remain native');

// 9) DocumentFragment insertion moving children out during appendChild still patches iframe
const fragIframe = new HTMLIFrameElement();
fragIframe._win = {{
  location: {{ href: 'about:blank' }},
  document: {{}},
  Function,
  WebSocket: class FragWS {{ constructor(u) {{ this.url = u; }} }},
}};
const frag = {{
  nodeType: 11,
  _children: [fragIframe],
  querySelectorAll(sel) {{ return sel === 'iframe' ? this._children.slice() : []; }},
}};
Node.prototype.appendChild.call(documentObj, frag);
assert.strictEqual(frag._children.length, 0, 'fragment must be emptied by appendChild');
assert.strictEqual(windowObj.frames.length, 2);
assert.throws(() => new windowObj.frames[1].WebSocket('ws://127.0.0.1:8001'), 'frames[1].WebSocket from DocumentFragment must be blocked');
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
        assert!(!base.contains("__tptToken"));
        assert!(!base.contains("000000000000002a"));
    }

    #[test]
    fn test_newtab_has_no_remote_google_favicon_leak() {
        let html = include_str!("ui/newtab.html");
        assert!(!html.contains("google.com/s2/favicons"));
    }
}
