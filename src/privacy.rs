pub struct FingerprintGuard;

impl FingerprintGuard {
    /// Builds the minimal trusted-IPC init script without any JS-level fingerprint overrides.
    pub fn build_init_script(_session_seed: u64) -> String {
        r#"(function() {
    // Capture raw IPC transport inside private closure before isolating WebView2 / Tauri bridge globals
    const rawPost = (window.chrome && window.chrome.webview && typeof window.chrome.webview.postMessage === 'function')
        ? window.chrome.webview.postMessage.bind(window.chrome.webview)
        : (window.ipc && typeof window.ipc.postMessage === 'function'
            ? window.ipc.postMessage.bind(window.ipc)
            : null);

    const proto = (window.location && window.location.protocol) || '';
    if (proto === 'https:' || proto === 'http:') {
        try {
            if (window.chrome && 'webview' in window.chrome) {
                delete window.chrome.webview;
            }
            if (window.chrome && Object.getPrototypeOf(window.chrome) && 'webview' in Object.getPrototypeOf(window.chrome)) {
                delete Object.getPrototypeOf(window.chrome).webview;
            }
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
            const resolved = new URL(a.href || raw, window.location.href);
            if (resolved.protocol === 'http:' || resolved.protocol === 'https:') {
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
})();"#
        .to_string()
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
        assert!(!script.contains("addEventListener('keydown'"));
        assert!(script.contains("open_background_tab"));
        assert!(script.contains("set_fullscreen"));
        assert!(script.contains("page_meta"));
    }
}
