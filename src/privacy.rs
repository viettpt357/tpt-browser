pub struct FingerprintGuard;

impl FingerprintGuard {
    pub fn build_init_script(session_seed: u64) -> String {
        let seed_lo = (session_seed & 0xFFFF_FFFF) as u32;
        let seed_hi = ((session_seed >> 32) & 0xFFFF_FFFF) as u32;

        format!(
            r#"(function() {{
    // Capture raw IPC transport inside private closure before hiding WebView2 markers on external web origins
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
            if ('ipc' in window) {{
                try {{ delete window.ipc; }} catch (_) {{}}
                try {{
                    if (window.ipc !== undefined) {{
                        Object.defineProperty(window, 'ipc', {{ value: undefined, configurable: true }});
                    }}
                }} catch (_) {{}}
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

    // Preserve 100% unmodified native prototypes & canvas hashes on Google Auth / BotGuard login pages
    const host = ((window.location && window.location.hostname) || '').toLowerCase();
    const isAuthHost = /^(accounts|myaccount|ogs)\.(google|youtube)\.com$/i.test(host) || host.endsWith('.accounts.google.com');
    if (isAuthHost) return;

    // Native Function.prototype.toString cloaking for all wrapped methods/getters
    const maskedFns = new WeakMap();
    const origToString = Function.prototype.toString;
    const markNative = (fn, name) => {{
        if (typeof fn === 'function') {{
            maskedFns.set(fn, `function ${{name || fn.name || ''}}() {{ [native code] }}`);
        }}
        return fn;
    }};
    try {{
        const customToString = markNative(function toString() {{
            if (typeof this === 'function' && maskedFns.has(this)) {{
                return maskedFns.get(this);
            }}
            return origToString.apply(this, arguments);
        }}, 'toString');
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

    // 1. Navigator & Hardware Normalization
    try {{
        const navProto = Object.getPrototypeOf(navigator) || Navigator.prototype;
        const defineNavProp = (prop, value) => {{
            try {{
                const getter = markNative(function() {{ return value; }}, `get ${{prop}}`);
                Object.defineProperty(navProto, prop, {{
                    get: getter,
                    configurable: true,
                    enumerable: true
                }});
            }} catch (_) {{}}
        }};
        defineNavProp('hardwareConcurrency', 8);
        defineNavProp('deviceMemory', 8);
        defineNavProp('doNotTrack', '1');
        defineNavProp('globalPrivacyControl', true);
        if (navigator.webdriver === true) {{
            defineNavProp('webdriver', false);
        }}

        if ('getBattery' in navProto) {{
            try {{
                Object.defineProperty(navProto, 'getBattery', {{
                    value: undefined,
                    configurable: true
                }});
            }} catch (_) {{}}
        }}
    }} catch (_) {{}}

    // 2. Canvas 2D Protection (toDataURL, toBlob, getImageData)
    try {{
        const origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
        CanvasRenderingContext2D.prototype.getImageData = markNative(function getImageData(sx, sy, sw, sh) {{
            const imageData = origGetImageData.apply(this, arguments);
            try {{
                const data = imageData.data;
                const step = Math.max(4, Math.floor(data.length / 64) * 4);
                for (let i = 0; i < data.length; i += step) {{
                    const delta = prngByte(i);
                    data[i] = Math.max(0, Math.min(255, data[i] + delta));
                }}
            }} catch (_) {{}}
            return imageData;
        }}, 'getImageData');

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

        const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
        HTMLCanvasElement.prototype.toDataURL = markNative(function toDataURL() {{
            const noisy = cloneWithCanvasNoise(this);
            return origToDataURL.apply(noisy, arguments);
        }}, 'toDataURL');

        const origToBlob = HTMLCanvasElement.prototype.toBlob;
        HTMLCanvasElement.prototype.toBlob = markNative(function toBlob() {{
            const noisy = cloneWithCanvasNoise(this);
            return origToBlob.apply(noisy, arguments);
        }}, 'toBlob');
    }} catch (_) {{}}

    // 3. WebGL Protection (getParameter & readPixels)
    try {{
        const patchWebGL = (Proto) => {{
            if (typeof Proto === 'undefined' || !Proto.prototype) return;
            const origGetParameter = Proto.prototype.getParameter;
            Proto.prototype.getParameter = markNative(function getParameter(param) {{
                // UNMASKED_VENDOR_WEBGL (0x9245 = 37445)
                if (param === 37445) return 'Google Inc. (Intel)';
                // UNMASKED_RENDERER_WEBGL (0x9246 = 37446)
                if (param === 37446) return 'ANGLE (Intel, Intel(R) UHD Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)';
                return origGetParameter.apply(this, arguments);
            }}, 'getParameter');

            if (typeof Proto.prototype.readPixels === 'function') {{
                const origReadPixels = Proto.prototype.readPixels;
                Proto.prototype.readPixels = markNative(function readPixels() {{
                    const res = origReadPixels.apply(this, arguments);
                    try {{
                        const pixels = arguments[6];
                        if (pixels && typeof pixels.length === 'number') {{
                            for (let i = 0; i < pixels.length; i += 32) {{
                                pixels[i] = (pixels[i] + prngByte(i)) & 0xFF;
                            }}
                        }}
                    }} catch (_) {{}}
                    return res;
                }}, 'readPixels');
            }}
        }};
        if (typeof WebGLRenderingContext !== 'undefined') patchWebGL(WebGLRenderingContext);
        if (typeof WebGL2RenderingContext !== 'undefined') patchWebGL(WebGL2RenderingContext);
    }} catch (_) {{}}

    // 4. AudioContext Protection (AudioBuffer.getChannelData & AnalyserNode.getFloatFrequencyData)
    try {{
        const audioNoisedSet = new WeakSet();
        if (typeof AudioBuffer !== 'undefined' && AudioBuffer.prototype.getChannelData) {{
            const origGetChannelData = AudioBuffer.prototype.getChannelData;
            AudioBuffer.prototype.getChannelData = markNative(function getChannelData() {{
                const channelData = origGetChannelData.apply(this, arguments);
                try {{
                    if (!audioNoisedSet.has(this) && channelData && channelData.length > 0) {{
                        audioNoisedSet.add(this);
                        const step = Math.max(1, Math.floor(channelData.length / 64));
                        for (let i = 0; i < channelData.length; i += step) {{
                            channelData[i] += prngByte(i) * 1e-7;
                        }}
                    }}
                }} catch (_) {{}}
                return channelData;
            }}, 'getChannelData');
        }}

        if (typeof AnalyserNode !== 'undefined' && AnalyserNode.prototype.getFloatFrequencyData) {{
            const origGetFloatFreq = AnalyserNode.prototype.getFloatFrequencyData;
            AnalyserNode.prototype.getFloatFrequencyData = markNative(function getFloatFrequencyData(array) {{
                const res = origGetFloatFreq.apply(this, arguments);
                try {{
                    if (array && array.length > 0) {{
                        for (let i = 0; i < array.length; i += 16) {{
                            array[i] += prngByte(i) * 1e-7;
                        }}
                    }}
                }} catch (_) {{}}
                return res;
            }}, 'getFloatFrequencyData');
        }}
    }} catch (_) {{}}

    // 5. WebRTC Leak Mitigation (RTCPeerConnection / webkitRTCPeerConnection)
    try {{
        const OrigPeerConnection = window.RTCPeerConnection || window.webkitRTCPeerConnection;
        if (typeof OrigPeerConnection === 'function') {{
            const isPrivateCandidate = (candStr) => {{
                if (!candStr || typeof candStr !== 'string') return false;
                return /(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|fe80:[0-9a-fA-F:]+|[a-zA-Z0-9-]+\.local)/i.test(candStr);
            }};

            const WrappedPeerConnection = markNative(function RTCPeerConnection(config, constraints) {{
                const safeConfig = Object.assign({{}}, config || {{}});
                const pc = new OrigPeerConnection(safeConfig, constraints);

                const origAddIceCandidate = pc.addIceCandidate.bind(pc);
                pc.addIceCandidate = markNative(function addIceCandidate(candidate) {{
                    if (candidate && candidate.candidate && isPrivateCandidate(candidate.candidate)) {{
                        return Promise.resolve();
                    }}
                    return origAddIceCandidate(candidate);
                }}, 'addIceCandidate');

                const origAddEventListener = pc.addEventListener.bind(pc);
                pc.addEventListener = markNative(function addEventListener(type, listener, options) {{
                    if (type === 'icecandidate' && typeof listener === 'function') {{
                        const wrappedListener = function(event) {{
                            if (event && event.candidate && isPrivateCandidate(event.candidate.candidate)) {{
                                return;
                            }}
                            return listener.apply(this, arguments);
                        }};
                        return origAddEventListener(type, wrappedListener, options);
                    }}
                    return origAddEventListener(type, listener, options);
                }}, 'addEventListener');

                let userOnIceCandidate = null;
                Object.defineProperty(pc, 'onicecandidate', {{
                    get: markNative(() => userOnIceCandidate, 'get onicecandidate'),
                    set: markNative((fn) => {{
                        if (typeof fn !== 'function') {{
                            userOnIceCandidate = null;
                            return;
                        }}
                        userOnIceCandidate = function(event) {{
                            if (event && event.candidate && isPrivateCandidate(event.candidate.candidate)) {{
                                return;
                            }}
                            return fn.apply(this, arguments);
                        }};
                        origAddEventListener('icecandidate', userOnIceCandidate);
                    }}, 'set onicecandidate'),
                    configurable: true,
                    enumerable: true
                }});

                return pc;
            }}, 'RTCPeerConnection');
            WrappedPeerConnection.prototype = OrigPeerConnection.prototype;
            window.RTCPeerConnection = WrappedPeerConnection;
            if ('webkitRTCPeerConnection' in window) {{
                window.webkitRTCPeerConnection = WrappedPeerConnection;
            }}
        }}
    }} catch (_) {{}}
}})();"#,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fingerprint_guard_script_covers_all_five_protection_pillars_and_shortcuts() {
        let script_a = FingerprintGuard::build_init_script(0x1234_5678_9ABC_DEF0);
        let script_b = FingerprintGuard::build_init_script(0xFEDC_BA98_7654_3210);

        // Deterministic per-session seed embedded
        assert_ne!(script_a, script_b);

        // 1. Canvas 2D protection
        assert!(script_a.contains("HTMLCanvasElement.prototype.toDataURL"));
        assert!(script_a.contains("HTMLCanvasElement.prototype.toBlob"));
        assert!(script_a.contains("CanvasRenderingContext2D.prototype.getImageData"));

        // 2. WebGL protection
        assert!(script_a.contains("WebGLRenderingContext"));
        assert!(script_a.contains("WebGL2RenderingContext"));
        assert!(script_a.contains("37445"));
        assert!(script_a.contains("37446"));
        assert!(script_a.contains("readPixels"));

        // 3. AudioContext protection
        assert!(script_a.contains("AudioBuffer.prototype.getChannelData"));
        assert!(script_a.contains("AnalyserNode.prototype.getFloatFrequencyData"));

        // 4. Navigator & Hardware normalization
        assert!(script_a.contains("hardwareConcurrency"));
        assert!(script_a.contains("deviceMemory"));
        assert!(script_a.contains("getBattery"));
        assert!(script_a.contains("doNotTrack"));
        assert!(script_a.contains("globalPrivacyControl"));
        assert!(script_a.contains("webdriver"));

        // 5. WebRTC leak mitigation
        assert!(script_a.contains("RTCPeerConnection"));
        assert!(script_a.contains("webkitRTCPeerConnection"));

        // 6. Keyboard shortcut forwarding
        assert!(script_a.contains("shortcut"));
    }

    #[test]
    fn test_webrtc_leak_mitigation_filters_local_icecandidate_events() {
        let script = FingerprintGuard::build_init_script(42);
        assert!(script.contains("onicecandidate"));
        assert!(script.contains("icecandidate"));
        assert!(script.contains("delete window.ipc"));
        assert!(script.contains("if (!e.isTrusted) return;"));
    }
}
