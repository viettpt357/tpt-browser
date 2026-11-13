pub struct FingerprintGuard;

impl FingerprintGuard {
    pub fn build_init_script(_session_seed: u64) -> String {
        r#"(function() {
    // Capture raw IPC transport inside private closure before hiding WebView2 markers on external web origins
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
            if ('ipc' in window) {
                try { delete window.ipc; } catch (_) {}
                try {
                    if (window.ipc !== undefined) {
                        Object.defineProperty(window, 'ipc', { value: undefined, configurable: true });
                    }
                } catch (_) {}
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

    // Global Browser Keyboard Shortcut Forwarder & Title Observer
    window.addEventListener('keydown', (e) => {
        if (!e.isTrusted) return;
        const key = (e.key || '').toLowerCase();
        const code = e.code || '';
        const fire = (action) => {
            e.preventDefault();
            e.stopPropagation();
            postIpc({ kind: 'shortcut', action });
        };
        if (e.ctrlKey && !e.altKey) {
            if (key === 't' || code === 'KeyT') fire('new_tab');
            else if (key === 'w' || code === 'KeyW') fire('close_tab');
            else if (key === 'l' || code === 'KeyL') fire('focus_address');
            else if (key === 'r' || code === 'KeyR') fire('reload');
            else if (key === 'd' || code === 'KeyD') fire('toggle_bookmark');
            else if (e.key === 'Tab' || code === 'Tab') fire(e.shiftKey ? 'prev_tab' : 'next_tab');
            else if (!e.shiftKey && key >= '1' && key <= '9') fire('tab_' + key);
            else if (!e.shiftKey && /^Digit[1-9]$/.test(code)) fire('tab_' + code.slice(5));
        } else if (e.altKey && !e.ctrlKey) {
            if (key === 's' || code === 'KeyS') fire('sleep_background');
            else if (e.key === 'ArrowLeft') fire('back');
            else if (e.key === 'ArrowRight') fire('forward');
        } else if (e.key === 'F5') {
            fire('reload');
        } else if (e.key === 'F11') {
            fire('toggle_fullscreen');
        }
    }, true);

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
    fn test_init_script_preserves_all_native_browser_apis() {
        let script = FingerprintGuard::build_init_script(0x1234_5678_9ABC_DEF0);

        // Must NOT rewrite or cloak any built-in browser APIs or prototypes
        for forbidden in [
            "Function.prototype.toString",
            "Navigator.prototype",
            "Object.defineProperty(navProto",
            "HTMLCanvasElement.prototype",
            "CanvasRenderingContext2D.prototype",
            "WebGLRenderingContext",
            "WebGL2RenderingContext",
            "AudioBuffer.prototype",
            "AnalyserNode.prototype",
            "RTCPeerConnection",
            "webkitRTCPeerConnection",
            "hardwareConcurrency",
            "deviceMemory",
            "getBattery",
            "webdriver",
        ] {
            assert!(
                !script.contains(forbidden),
                "init script must not rewrite native API ({forbidden})"
            );
        }
    }

    #[test]
    fn test_init_script_keeps_ipc_isolation_and_trusted_browser_handlers() {
        let script = FingerprintGuard::build_init_script(42);
        assert!(script.contains("delete window.chrome.webview"));
        assert!(script.contains("delete window.ipc"));
        assert!(script.contains("if (!e.isTrusted) return;"));
        assert!(script.contains("open_background_tab"));
        assert!(script.contains("set_fullscreen"));
        assert!(script.contains("page_meta"));
        assert!(script.contains("shortcut"));
    }
}
