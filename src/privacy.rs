pub struct FingerprintGuard;

impl FingerprintGuard {
    pub fn build_init_script(session_seed: u64) -> String {
        let seed_lo = (session_seed & 0xFFFF_FFFF) as u32;
        let seed_hi = ((session_seed >> 32) & 0xFFFF_FFFF) as u32;

        format!(
            r#"(function() {{
    // Capture raw IPC transport inside private closure before isolating WebView2 / Tauri bridge globals
    const rawPost = (window.chrome && window.chrome.webview && typeof window.chrome.webview.postMessage === 'function')
        ? window.chrome.webview.postMessage.bind(window.chrome.webview)
        : (window.ipc && typeof window.ipc.postMessage === 'function'
            ? window.ipc.postMessage.bind(window.ipc)
            : null);

    const proto = (window.location && window.location.protocol) || '';
    if (proto === 'https:' || proto === 'http:') {{
        try {{
            if (window.chrome && 'webview' in window.chrome) {{
                delete window.chrome.webview;
            }}
            if (window.chrome && Object.getPrototypeOf(window.chrome) && 'webview' in Object.getPrototypeOf(window.chrome)) {{
                delete Object.getPrototypeOf(window.chrome).webview;
            }}
            for (const marker of ['ipc', '__TAURI__', '__TAURI_INTERNALS__']) {{
                if (marker in window) {{
                    try {{ delete window[marker]; }} catch (_) {{}}
                    try {{
                        if (window[marker] !== undefined) {{
                            Object.defineProperty(window, marker, {{ value: undefined, configurable: true }});
                        }}
                    }} catch (_) {{}}
                }}
            }}
        }} catch (_) {{}}
    }}

    function postIpc(payload) {{
        try {{
            if (typeof rawPost === 'function') {{
                rawPost(JSON.stringify(payload));
            }}
        }} catch (_) {{}}
    }}

    // Global Browser Keyboard Shortcut Forwarder & Title Observer
    window.addEventListener('keydown', (e) => {{
        if (!e.isTrusted) return;
        const key = (e.key || '').toLowerCase();
        const code = e.code || '';
        const fire = (action) => {{
            e.preventDefault();
            e.stopPropagation();
            postIpc({{ kind: 'shortcut', action }});
        }};
        if (e.ctrlKey && !e.altKey) {{
            if (key === 't' || code === 'KeyT') fire('new_tab');
            else if (key === 'w' || code === 'KeyW') fire('close_tab');
            else if (key === 'l' || code === 'KeyL') fire('focus_address');
            else if (key === 'r' || code === 'KeyR') fire('reload');
            else if (key === 'd' || code === 'KeyD') fire('toggle_bookmark');
            else if (e.key === 'Tab' || code === 'Tab') fire(e.shiftKey ? 'prev_tab' : 'next_tab');
            else if (!e.shiftKey && key >= '1' && key <= '9') fire('tab_' + key);
            else if (!e.shiftKey && /^Digit[1-9]$/.test(code)) fire('tab_' + code.slice(5));
        }} else if (e.altKey && !e.ctrlKey) {{
            if (key === 's' || code === 'KeyS') fire('sleep_background');
            else if (e.key === 'ArrowLeft') fire('back');
            else if (e.key === 'ArrowRight') fire('forward');
        }} else if (e.key === 'F5') {{
            fire('reload');
        }} else if (e.key === 'F11') {{
            fire('toggle_fullscreen');
        }}
    }}, true);

    const onFullscreenChange = () => {{
        const isFs = Boolean(document.fullscreenElement || document.webkitFullscreenElement);
        postIpc({{ kind: 'set_fullscreen', fullscreen: isFs }});
    }};
    document.addEventListener('fullscreenchange', onFullscreenChange, true);
    document.addEventListener('webkitfullscreenchange', onFullscreenChange, true);

    // Open links in a background tab on Middle-Click or Ctrl+Click without switching away from current tab
    function findLinkHref(target) {{
        try {{
            const a = target && typeof target.closest === 'function' ? target.closest('a[href]') : null;
            if (!a) return null;
            const raw = (a.getAttribute('href') || '').trim();
            if (!raw || raw.startsWith('#') || raw.toLowerCase().startsWith('javascript:')) return null;
            const resolved = new URL(a.href || raw, window.location.href);
            if (resolved.protocol === 'http:' || resolved.protocol === 'https:') {{
                return resolved.href;
            }}
        }} catch (_) {{}}
        return null;
    }}

    window.addEventListener('mousedown', (e) => {{
        if (!e.isTrusted) return;
        if (e.button === 1 && findLinkHref(e.target)) {{
            e.preventDefault();
        }}
    }}, true);

    window.addEventListener('auxclick', (e) => {{
        if (!e.isTrusted) return;
        if (e.button === 1) {{
            const href = findLinkHref(e.target);
            if (href) {{
                e.preventDefault();
                e.stopPropagation();
                postIpc({{ kind: 'open_background_tab', url: href }});
            }}
        }}
    }}, true);

    window.addEventListener('click', (e) => {{
        if (!e.isTrusted) return;
        if (e.button === 0 && (e.ctrlKey || e.metaKey)) {{
            const href = findLinkHref(e.target);
            if (href) {{
                e.preventDefault();
                e.stopPropagation();
                postIpc({{ kind: 'open_background_tab', url: href }});
            }}
        }}
    }}, true);

    if (window === window.top) {{
        const syncMeta = () => {{
            postIpc({{
                kind: 'page_meta',
                title: document.title || '',
                url: window.location.href || ''
            }});
        }};
        window.addEventListener('DOMContentLoaded', syncMeta);
        window.addEventListener('load', syncMeta);
        window.addEventListener('popstate', syncMeta);
        window.addEventListener('hashchange', syncMeta);
    }}

    // Keep Google OAuth / BotGuard login flows unmodified
    const host = ((window.location && window.location.hostname) || '').toLowerCase();
    const isAuthHost = /^(accounts|myaccount|ogs)\.(google|youtube)\.com$/i.test(host) || host.endsWith('.accounts.google.com');
    if (isAuthHost) return;

    // 1. Proxy-based Native Function Stealth & Function.prototype.toString cloaking
    const maskedFns = new WeakMap();
    const origToString = Function.prototype.toString;
    const markNative = (fn, name) => {{
        if (typeof fn === 'function') {{
            maskedFns.set(fn, `function ${{name || fn.name || ''}}() {{ [native code] }}`);
        }}
        return fn;
    }};
    const wrapProxy = (origFn, onApply, name) => {{
        if (typeof origFn !== 'function') return origFn;
        const wrapped = new Proxy(origFn, {{
            apply(target, thisArg, args) {{
                return onApply(target, thisArg, args);
            }}
        }});
        return markNative(wrapped, name || origFn.name || '');
    }};
    const wrapMethod = (protoObj, prop, onApply) => {{
        if (!protoObj || typeof protoObj[prop] !== 'function') return;
        const orig = protoObj[prop];
        const desc = Object.getOwnPropertyDescriptor(protoObj, prop);
        const proxy = wrapProxy(orig, onApply, prop);
        Object.defineProperty(protoObj, prop, {{
            value: proxy,
            writable: desc ? Boolean(desc.writable) : true,
            configurable: desc ? Boolean(desc.configurable) : true,
            enumerable: desc ? Boolean(desc.enumerable) : true
        }});
    }};
    const wrapGetter = (targetObj, prop, getValue) => {{
        try {{
            const desc = Object.getOwnPropertyDescriptor(targetObj, prop);
            if (desc && typeof desc.get === 'function') {{
                const proxyGetter = wrapProxy(
                    desc.get,
                    (target, thisArg, args) => {{
                        const nativeVal = Reflect.apply(target, thisArg, args);
                        return getValue(nativeVal, thisArg);
                    }},
                    `get ${{prop}}`
                );
                Object.defineProperty(targetObj, prop, {{
                    get: proxyGetter,
                    set: desc.set,
                    configurable: true,
                    enumerable: Boolean(desc.enumerable)
                }});
            }} else {{
                const getterStub = wrapProxy(
                    () => undefined,
                    () => getValue(undefined, targetObj),
                    `get ${{prop}}`
                );
                Object.defineProperty(targetObj, prop, {{
                    get: getterStub,
                    configurable: true,
                    enumerable: true
                }});
            }}
        }} catch (_) {{}}
    }};

    try {{
        const customToString = wrapProxy(
            origToString,
            (target, thisArg, args) => {{
                if (typeof thisArg === 'function' && maskedFns.has(thisArg)) {{
                    return maskedFns.get(thisArg);
                }}
                return Reflect.apply(target, thisArg, args);
            }},
            'toString'
        );
        Object.defineProperty(Function.prototype, 'toString', {{
            value: customToString,
            configurable: true,
            writable: true,
            enumerable: false
        }});
    }} catch (_) {{}}

    const SEED_LO = {seed_lo} >>> 0;
    const SEED_HI = {seed_hi} >>> 0;

    function prngByte(index) {{
        let x = (SEED_LO ^ ((index * 0x9E3779B9) >>> 0) ^ SEED_HI) >>> 0;
        x ^= x << 13;
        x ^= x >>> 17;
        x ^= x << 5;
        return (x & 1) === 0 ? 1 : -1;
    }}

    // 2. Canvas & Audio Deterministic Session Noise
    try {{
        const origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
        wrapMethod(CanvasRenderingContext2D.prototype, 'getImageData', (target, thisArg, args) => {{
            const imageData = Reflect.apply(target, thisArg, args);
            try {{
                const data = imageData && imageData.data;
                if (data && data.length > 0) {{
                    const step = Math.max(4, Math.floor(data.length / 64) * 4);
                    for (let i = 0; i < data.length; i += step) {{
                        const delta = prngByte(i);
                        data[i] = Math.max(0, Math.min(255, data[i] + delta));
                    }}
                }}
            }} catch (_) {{}}
            return imageData;
        }});

        function cloneWithCanvasNoise(canvas) {{
            try {{
                if (!canvas || canvas.width === 0 || canvas.height === 0) return canvas;
                const clone = document.createElement('canvas');
                clone.width = canvas.width;
                clone.height = canvas.height;
                const ctx = clone.getContext('2d');
                if (!ctx) return canvas;
                ctx.drawImage(canvas, 0, 0);
                const w = Math.min(16, canvas.width);
                const h = Math.min(16, canvas.height);
                const img = origGetImageData.call(ctx, 0, 0, w, h);
                for (let i = 0; i < img.data.length; i += 16) {{
                    img.data[i] = Math.max(0, Math.min(255, img.data[i] + prngByte(i)));
                }}
                ctx.putImageData(img, 0, 0);
                return clone;
            }} catch (_) {{
                return canvas;
            }}
        }}

        wrapMethod(HTMLCanvasElement.prototype, 'toDataURL', (target, thisArg, args) => {{
            const noisy = cloneWithCanvasNoise(thisArg);
            return Reflect.apply(target, noisy, args);
        }});
    }} catch (_) {{}}

    try {{
        const audioNoisedSet = new WeakSet();
        if (typeof AudioBuffer !== 'undefined' && AudioBuffer.prototype) {{
            wrapMethod(AudioBuffer.prototype, 'getChannelData', (target, thisArg, args) => {{
                const channelData = Reflect.apply(target, thisArg, args);
                try {{
                    if (!audioNoisedSet.has(thisArg) && channelData && channelData.length > 0) {{
                        audioNoisedSet.add(thisArg);
                        const step = Math.max(1, Math.floor(channelData.length / 64));
                        for (let i = 0; i < channelData.length; i += step) {{
                            channelData[i] += prngByte(i) * 1e-7;
                        }}
                    }}
                }} catch (_) {{}}
                return channelData;
            }});
        }}
    }} catch (_) {{}}

    // 3. WebGL Vendor/Renderer Masking
    try {{
        const patchWebGL = (Ctor) => {{
            if (typeof Ctor === 'undefined' || !Ctor.prototype) return;
            wrapMethod(Ctor.prototype, 'getParameter', (target, thisArg, args) => {{
                const param = args[0];
                if (param === 37445) return 'Google Inc. (NVIDIA)';
                if (param === 37446) return 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)';
                return Reflect.apply(target, thisArg, args);
            }});
        }};
        if (typeof WebGLRenderingContext !== 'undefined') patchWebGL(WebGLRenderingContext);
        if (typeof WebGL2RenderingContext !== 'undefined') patchWebGL(WebGL2RenderingContext);
    }} catch (_) {{}}

    // 4. Navigator & Client Hints Spoofing (zero Microsoft Edge / WebView2 brands)
    try {{
        const navProto = Object.getPrototypeOf(navigator) || Navigator.prototype;
        wrapGetter(navProto, 'hardwareConcurrency', () => 8);
        wrapGetter(navProto, 'deviceMemory', () => 8);
        wrapGetter(navProto, 'webdriver', () => false);

        const uaMatch = /Chrome\/(\d+(?:\.\d+)*)/.exec(navigator.userAgent || '');
        const fullVer = uaMatch ? uaMatch[1] : '131.0.0.0';
        const major = fullVer.split('.')[0] || '131';
        const cleanBrands = [
            {{ brand: 'Chromium', version: major }},
            {{ brand: 'Not-A.Brand', version: '99' }},
            {{ brand: 'Google Chrome', version: major }}
        ];
        const cleanFullVersionList = [
            {{ brand: 'Chromium', version: fullVer }},
            {{ brand: 'Not-A.Brand', version: '99.0.0.0' }},
            {{ brand: 'Google Chrome', version: fullVer }}
        ];
        const origUAData = navigator.userAgentData;
        const baseProto = origUAData ? Object.getPrototypeOf(origUAData) : Object.prototype;
        const cleanUAData = Object.create(baseProto || Object.prototype);
        Object.defineProperties(cleanUAData, {{
            brands: {{ value: cleanBrands, enumerable: true, configurable: true }},
            mobile: {{ value: false, enumerable: true, configurable: true }},
            platform: {{ value: 'Windows', enumerable: true, configurable: true }},
            toJSON: {{
                value: wrapProxy(
                    origUAData && typeof origUAData.toJSON === 'function'
                        ? origUAData.toJSON
                        : function toJSON() {{}},
                    () => ({{ brands: cleanBrands, mobile: false, platform: 'Windows' }}),
                    'toJSON'
                ),
                enumerable: false,
                configurable: true
            }},
            getHighEntropyValues: {{
                value: wrapProxy(
                    origUAData && typeof origUAData.getHighEntropyValues === 'function'
                        ? origUAData.getHighEntropyValues
                        : function getHighEntropyValues() {{}},
                    (_target, _thisArg, args) => {{
                        const hints = Array.isArray(args[0]) ? args[0] : [];
                        const all = {{
                            architecture: 'x86',
                            bitness: '64',
                            brands: cleanBrands,
                            formFactors: ['Desktop'],
                            fullVersionList: cleanFullVersionList,
                            mobile: false,
                            model: '',
                            platform: 'Windows',
                            platformVersion: '15.0.0',
                            uaFullVersion: fullVer,
                            wow64: false
                        }};
                        const res = {{
                            brands: cleanBrands,
                            mobile: false,
                            platform: 'Windows'
                        }};
                        for (const k of hints) {{
                            if (Object.prototype.hasOwnProperty.call(all, k)) {{
                                res[k] = all[k];
                            }}
                        }}
                        return Promise.resolve(res);
                    }},
                    'getHighEntropyValues'
                ),
                enumerable: false,
                configurable: true
            }}
        }});
        wrapGetter(navProto, 'userAgentData', () => cleanUAData);
    }} catch (_) {{}}

    // 5. Screen Normalization (standardized 1920x1080 viewport & DPR 1)
    try {{
        if (typeof Screen !== 'undefined' && Screen.prototype) {{
            wrapGetter(Screen.prototype, 'width', () => 1920);
            wrapGetter(Screen.prototype, 'height', () => 1080);
            wrapGetter(Screen.prototype, 'availWidth', () => 1920);
            wrapGetter(Screen.prototype, 'availHeight', () => 1040);
        }}
        wrapGetter(window, 'devicePixelRatio', () => 1);
    }} catch (_) {{}}
}})();"#,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fingerprint_guard_script_covers_proxy_stealth_and_spoofing() {
        let script_a = FingerprintGuard::build_init_script(0x1234_5678_9ABC_DEF0);
        let script_b = FingerprintGuard::build_init_script(0xFEDC_BA98_7654_3210);

        // Deterministic per-session seed changes output
        assert_ne!(script_a, script_b);

        // Proxy + native toString stealth
        assert!(script_a.contains("new Proxy("));
        assert!(script_a.contains("Function.prototype"));
        assert!(script_a.contains("[native code]"));

        // Canvas & Audio noise
        assert!(script_a.contains("HTMLCanvasElement.prototype"));
        assert!(script_a.contains("toDataURL"));
        assert!(script_a.contains("CanvasRenderingContext2D.prototype"));
        assert!(script_a.contains("getImageData"));
        assert!(script_a.contains("AudioBuffer.prototype"));
        assert!(script_a.contains("getChannelData"));

        // WebGL masking
        assert!(script_a.contains("WebGLRenderingContext"));
        assert!(script_a.contains("WebGL2RenderingContext"));
        assert!(script_a.contains("37445"));
        assert!(script_a.contains("37446"));
        assert!(script_a.contains("Google Inc. (NVIDIA)"));
        assert!(script_a.contains("GeForce RTX 3060"));

        // Navigator & Client Hints + Screen normalization
        assert!(script_a.contains("hardwareConcurrency"));
        assert!(script_a.contains("deviceMemory"));
        assert!(script_a.contains("webdriver"));
        assert!(script_a.contains("userAgentData"));
        assert!(script_a.contains("getHighEntropyValues"));
        assert!(script_a.contains("Screen.prototype"));
        assert!(script_a.contains("1920"));
        assert!(script_a.contains("1080"));
        assert!(script_a.contains("devicePixelRatio"));
    }

    #[test]
    fn test_init_script_keeps_ipc_isolation_and_trusted_browser_handlers() {
        let script = FingerprintGuard::build_init_script(42);
        assert!(script.contains("delete window.chrome.webview"));
        assert!(script.contains("'ipc', '__TAURI__', '__TAURI_INTERNALS__'"));
        assert!(script.contains("if (!e.isTrusted) return;"));
        assert!(script.contains("open_background_tab"));
        assert!(script.contains("set_fullscreen"));
        assert!(script.contains("page_meta"));
        assert!(script.contains("shortcut"));
    }
}
