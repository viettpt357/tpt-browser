use std::collections::HashSet;

use crate::url_cleaner::extract_host;

pub const BLOCKED_DOMAINS: &[&str] = &[
    // Ad networks & exchanges
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "tpc.googlesyndication.com",
    "partner.googleadservices.com",
    "imasdk.googleapis.com",
    "fundingchoicesmessages.google.com",
    "2mdn.net",
    "s0.2mdn.net",
    "taboola.com",
    "outbrain.com",
    "amazon-adsystem.com",
    "criteo.com",
    "criteo.net",
    "adnxs.com",
    "rubiconproject.com",
    "pubmatic.com",
    "openx.net",
    "media.net",
    "popads.net",
    "popcash.net",
    "smartadserver.com",
    "mopub.com",
    "advertising.com",
    "bidswitch.net",
    "casalemedia.com",
    "indexww.com",
    "sharethrough.com",
    "teads.tv",
    "zemanta.com",
    "revcontent.com",
    "mgid.com",
    "adskeeper.co.uk",
    "adform.net",
    "adroll.com",
    "adsrvr.org",
    "serving-sys.com",
    "yieldmo.com",
    "3lift.com",
    "triplelift.com",
    "ad.yieldmanager.com",
    "admob.com",
    "ads.youtube.com",
    "doubleverify.com",
    "moatads.com",
    "adsafeprotected.com",
    "adsystem.com",
    "adzerk.net",
    "buysellads.com",
    "carbonads.com",
    "carbonads.net",
    "servedby-buysellads.com",
    "applovin.com",
    "vungle.com",
    "chartboost.com",
    "inmobi.com",
    "smaato.net",
    "adcolony.com",
    "ironsrc.com",
    "tapjoy.com",
    "fyber.com",
    "bat.bing.com",
    "ads.yahoo.com",
    "gemini.yahoo.com",
    "analytics.yahoo.com",
    "advertising.yahoo.com",
    "adthrive.com",
    "mediavine.com",
    "raptive.com",
    "ezoic.net",
    "ezojs.com",
    "freestar.com",
    "pubgalaxy.com",
    "setupad.com",
    "monetizer101.com",
    "primis.tech",
    "connatix.com",
    "vidazoo.com",
    "aniview.com",
    "lkqd.net",
    "spotxchange.com",
    "springserve.com",
    "telaria.com",
    "tremorhub.com",
    "beachfront.com",
    "undertone.com",
    "kargo.com",
    "sonobi.com",
    "sovrn.com",
    "lijit.com",
    "gumgum.com",
    "seedtag.com",
    "nativo.com",
    "dianomi.com",
    "stackadapt.com",
    "thetradedesk.com",
    // Popunder & aggressive ad networks
    "propellerads.com",
    "onclickads.net",
    "exoclick.com",
    "realsrv.com",
    "juicyads.com",
    "trafficjunky.net",
    "hilltopads.net",
    "adsterra.com",
    "effectivegatecpm.com",
    "highperformanceformat.com",
    "profitablecpmrate.com",
    "acscdn.com",
    "clickadu.com",
    "pushground.com",
    "richpush.co",
    "evadav.com",
    "adcash.com",
    "yllix.com",
    "admaven.com",
    "popmyads.com",
    "revenuehits.com",
    // Analytics, DMPs & trackers
    "google-analytics.com",
    "googletagmanager.com",
    "googletagservices.com",
    "hotjar.com",
    "hotjar.io",
    "mixpanel.com",
    "mxpnl.com",
    "segment.io",
    "segment.com",
    "clarity.ms",
    "fullstory.com",
    "amplitude.com",
    "connect.facebook.net",
    "pixel.facebook.com",
    "analytics.tiktok.com",
    "scorecardresearch.com",
    "quantserve.com",
    "quantcount.com",
    "nr-data.net",
    "newrelic.com",
    "mouseflow.com",
    "luckyorange.com",
    "crazyegg.com",
    "heapanalytics.com",
    "chartbeat.com",
    "chartbeat.net",
    "kissmetrics.com",
    "matomo.cloud",
    "hs-analytics.net",
    "hs-scripts.com",
    "hsforms.com",
    "bugsnag.com",
    "browser.sentry-cdn.com",
    "omtrdc.net",
    "2o7.net",
    "demdex.net",
    "pardot.com",
    "bluekai.com",
    "krxd.net",
    "rlcdn.com",
    "agkn.com",
    "exelator.com",
    "eyeota.net",
    "mathtag.com",
    "turn.com",
    "bidr.io",
    "adsymptotic.com",
    "crwdcntrl.net",
    "lotame.com",
    "tapad.com",
    "skimlinks.com",
    "skimresources.com",
    "viglink.com",
    "datadoghq-browser-agent.com",
    "logrocket.com",
    "lr-ingest.io",
    "pendo.io",
    "optimizely.com",
    "vwo.com",
    "visualwebsiteoptimizer.com",
    "abtasty.com",
    "adjust.com",
    "appsflyer.com",
    "kochava.com",
    "singular.net",
    "tenjin.io",
    "mc.yandex.ru",
    "hm.baidu.com",
    "pos.baidu.com",
    "cpro.baidu.com",
    // Fingerprinting & cross-site ID scripts
    "fpjs.io",
    "fpjscdn.net",
    "fingerprintjs.com",
    "openfpcdn.io",
    "online-metrix.net",
    "threatmetrix.com",
    "bluecava.com",
    "iovation.com",
    // Social trackers & notifications
    "ads.linkedin.com",
    "tr.snapchat.com",
    "ad.twitter.com",
    "analytics.twitter.com",
    "t.co",
    "ads-api.twitter.com",
    "pixel.infolinks.com",
    "cdn.onesignal.com",
    "onesignal.com",
];

pub const BLOCKED_URL_PATTERNS: &[&str] = &[
    "/pagead/",
    "/api/stats/ads",
    "/ptracking",
    "/get_midroll_info",
    "/youtubei/v1/player/ad_break",
    "/youtubei/v1/ads/",
    "/ads/ga-audiences",
    "/fbevents.js",
    "/gtm.js",
    "/analytics.js",
    "/adsbygoogle.js",
    "/gpt.js",
    "/prebid.js",
    "/adserver.js",
    "/adframe",
    "/adunit",
    "/adserve/",
    "/adserver/",
    "/popunder",
    "/ads/",
    "/advertisement/",
    "/banner/",
    "/track",
    "/telemetry",
    "/collect?",
    "/pixel?",
    "/beacon?",
    "/log?",
    "ad_id=",
    "bannerid=",
    "campaign_id=",
    "click_id=",
    "ad_type=",
    "adformat=",
    "sponsored=",
];

pub struct ShieldEngine {
    domains: Vec<&'static str>,
    patterns: Vec<&'static str>,
}

impl ShieldEngine {
    pub fn new() -> Self {
        Self {
            domains: BLOCKED_DOMAINS.to_vec(),
            patterns: BLOCKED_URL_PATTERNS.to_vec(),
        }
    }

    pub fn host_matches_rule(host: &str, rule_domain: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let rule = rule_domain.trim_end_matches('.').to_ascii_lowercase();
        if host == rule {
            return true;
        }
        host.len() > rule.len()
            && host.ends_with(&rule)
            && host.as_bytes()[host.len() - rule.len() - 1] == b'.'
    }

    pub fn is_host_disabled(page_host: Option<&str>, disabled_hosts: &HashSet<String>) -> bool {
        let Some(host) = page_host else {
            return false;
        };
        disabled_hosts
            .iter()
            .any(|disabled| Self::host_matches_rule(host, disabled))
    }

    pub fn should_block_url(
        &self,
        raw_url: &str,
        page_host: Option<&str>,
        disabled_hosts: &HashSet<String>,
    ) -> bool {
        if Self::is_host_disabled(page_host, disabled_hosts) {
            return false;
        }

        let Some(target_host) = extract_host(raw_url) else {
            return false;
        };

        if self
            .domains
            .iter()
            .any(|&domain| Self::host_matches_rule(&target_host, domain))
        {
            return true;
        }

        let lower_url = raw_url.to_ascii_lowercase();
        self.patterns.iter().any(|&pat| lower_url.contains(pat))
    }

    pub fn build_shield_script(&self, shield_enabled: bool) -> String {
        if !shield_enabled {
            return "/* Velo Shield paused for this site */".to_string();
        }

        let domains_json =
            serde_json::to_string(&self.domains).unwrap_or_else(|_| "[]".to_string());
        let patterns_json =
            serde_json::to_string(&self.patterns).unwrap_or_else(|_| "[]".to_string());

        format!(
            r#"(function() {{
    const rawPost = (window.chrome && window.chrome.webview && typeof window.chrome.webview.postMessage === 'function')
        ? window.chrome.webview.postMessage.bind(window.chrome.webview)
        : (window.ipc && typeof window.ipc.postMessage === 'function'
            ? window.ipc.postMessage.bind(window.ipc)
            : null);

    const host = ((window.location && window.location.hostname) || '').toLowerCase();
    const isAuthHost = /^(accounts|myaccount|ogs)\.(google|youtube)\.com$/i.test(host) || host.endsWith('.accounts.google.com');
    if (isAuthHost) return;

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

    const BLOCKED_DOMAINS = {domains_json};
    const BLOCKED_PATTERNS = {patterns_json};

    function notifyBlocked(blockedUrl) {{
        try {{
            if (typeof rawPost === 'function') {{
                rawPost(JSON.stringify({{
                    kind: 'ad_blocked',
                    url: String(blockedUrl || '').slice(0, 512)
                }}));
            }}
        }} catch (_) {{}}
    }}

    function hostMatches(host, domain) {{
        if (!host) return false;
        const h = host.toLowerCase();
        return h === domain || (h.length > domain.length && h.endsWith('.' + domain));
    }}

    function shouldBlockUrl(rawUrl) {{
        if (!rawUrl || typeof rawUrl !== 'string') return false;
        const trimmed = rawUrl.trim();
        if (!trimmed || trimmed.startsWith('data:') || trimmed.startsWith('blob:') || trimmed.startsWith('velo:')) {{
            return false;
        }}
        try {{
            const parsed = new URL(trimmed, window.location.href);
            const host = (parsed.hostname || '').toLowerCase();
            for (let i = 0; i < BLOCKED_DOMAINS.length; i++) {{
                if (hostMatches(host, BLOCKED_DOMAINS[i])) return true;
            }}
            const full = parsed.href.toLowerCase();
            for (let i = 0; i < BLOCKED_PATTERNS.length; i++) {{
                if (full.includes(BLOCKED_PATTERNS[i])) return true;
            }}
        }} catch (_) {{}}
        return false;
    }}

    // 1. Intercept window.fetch
    if (typeof window.fetch === 'function') {{
        const origFetch = window.fetch.bind(window);
        window.fetch = markNative(function fetch(input, init) {{
            try {{
                const url = typeof input === 'string' ? input : (input && input.url ? input.url : '');
                if (shouldBlockUrl(url)) {{
                    notifyBlocked(url);
                    return Promise.resolve(new Response('', {{ status: 204, statusText: 'Blocked by Velo Shield' }}));
                }}
            }} catch (_) {{}}
            return origFetch(input, init);
        }}, 'fetch');
    }}

    // 2. Intercept XMLHttpRequest.prototype.open & send
    if (typeof XMLHttpRequest !== 'undefined') {{
        const blockedXhrs = new WeakSet();
        const origOpen = XMLHttpRequest.prototype.open;
        const origSend = XMLHttpRequest.prototype.send;
        XMLHttpRequest.prototype.open = markNative(function open(method, url) {{
            try {{
                if (shouldBlockUrl(String(url || ''))) {{
                    blockedXhrs.add(this);
                    notifyBlocked(url);
                }} else {{
                    blockedXhrs.delete(this);
                }}
            }} catch (_) {{}}
            return origOpen.apply(this, arguments);
        }}, 'open');
        XMLHttpRequest.prototype.send = markNative(function send() {{
            if (blockedXhrs.has(this)) {{
                try {{ this.abort(); }} catch (_) {{}}
                return;
            }}
            return origSend.apply(this, arguments);
        }}, 'send');
    }}

    // 3. Intercept navigator.sendBeacon
    if (typeof navigator !== 'undefined' && typeof navigator.sendBeacon === 'function') {{
        const origBeacon = navigator.sendBeacon.bind(navigator);
        navigator.sendBeacon = markNative(function sendBeacon(url, data) {{
            if (shouldBlockUrl(String(url || ''))) {{
                notifyBlocked(url);
                return true;
            }}
            return origBeacon(url, data);
        }}, 'sendBeacon');
    }}

    // 4. Intercept <script src>, <img src>, <iframe src> via setAttribute and DOM insertion
    const origSetAttr = Element.prototype.setAttribute;
    Element.prototype.setAttribute = markNative(function setAttribute(name, value) {{
        try {{
            if (name && name.toLowerCase() === 'src') {{
                const tag = (this.tagName || '').toUpperCase();
                if ((tag === 'SCRIPT' || tag === 'IFRAME' || tag === 'IMG') && shouldBlockUrl(String(value || ''))) {{
                    notifyBlocked(value);
                    return;
                }}
            }}
        }} catch (_) {{}}
        return origSetAttr.apply(this, arguments);
    }}, 'setAttribute');

    function sanitizeNode(node) {{
        try {{
            if (!node || !node.tagName) return false;
            const tag = node.tagName.toUpperCase();
            if (tag === 'SCRIPT' || tag === 'IFRAME' || tag === 'IMG') {{
                const src = node.src || (node.getAttribute && node.getAttribute('src')) || '';
                if (shouldBlockUrl(src)) {{
                    notifyBlocked(src);
                    return true;
                }}
            }}
        }} catch (_) {{}}
        return false;
    }}

    const origAppendChild = Node.prototype.appendChild;
    Node.prototype.appendChild = markNative(function appendChild(child) {{
        if (sanitizeNode(child)) {{
            return child;
        }}
        return origAppendChild.apply(this, arguments);
    }}, 'appendChild');

    const origInsertBefore = Node.prototype.insertBefore;
    Node.prototype.insertBefore = markNative(function insertBefore(newNode, referenceNode) {{
        if (sanitizeNode(newNode)) {{
            return newNode;
        }}
        return origInsertBefore.apply(this, arguments);
    }}, 'insertBefore');

    // 4b. Anti-adblock bait & popup defusal
    try {{
        window.canRunAds = true;
        window.isAdBlockActive = false;
        window.adblock = false;
        if (!window.adsbygoogle) {{
            window.adsbygoogle = {{ loaded: true, push: function() {{}} }};
        }}
        if (typeof window.open === 'function') {{
            const origOpen = window.open.bind(window);
            window.open = markNative(function open(url) {{
                if (url && shouldBlockUrl(String(url))) {{
                    notifyBlocked(url);
                    return null;
                }}
                return origOpen.apply(window, arguments);
            }}, 'open');
        }}
    }} catch (_) {{}}

    // 4c. YouTube ad-slot JSON pruning (strips adPlacements / playerAds / adSlots)
    if (host === 'youtube.com' || host.endsWith('.youtube.com')) {{
        const pruneYtAds = (obj) => {{
            try {{
                if (obj && typeof obj === 'object') {{
                    if ('adPlacements' in obj) delete obj.adPlacements;
                    if ('playerAds' in obj) delete obj.playerAds;
                    if ('adSlots' in obj) delete obj.adSlots;
                    if ('adBreakHeartbeatParams' in obj) delete obj.adBreakHeartbeatParams;
                }}
            }} catch (_) {{}}
            return obj;
        }};
        try {{
            const origParse = JSON.parse;
            JSON.parse = markNative(function parse() {{
                return pruneYtAds(origParse.apply(this, arguments));
            }}, 'parse');
            if (typeof Response !== 'undefined' && Response.prototype && typeof Response.prototype.json === 'function') {{
                const origRespJson = Response.prototype.json;
                Response.prototype.json = markNative(function json() {{
                    return origRespJson.apply(this, arguments).then(pruneYtAds);
                }}, 'json');
            }}
        }} catch (_) {{}}
    }}

    // 5. Cosmetic Filtering CSS + Throttled DOM MutationObserver
    const COSMETIC_SELECTORS = [
        '.adsbygoogle',
        'ins.adsbygoogle',
        '[id^="div-gpt-ad"]',
        '[id^="google_ads_iframe"]',
        '[id*="google_ads"]',
        '.ad-slot',
        '.ad-banner',
        '.ad-container',
        '.ad-wrapper',
        '[class*="ad-banner"]',
        '[class*="ad_banner"]',
        '.advertisement',
        '[aria-label="Advertisement"]',
        '.sponsored',
        '.sponsored-content',
        '.taboola-widget',
        '[id^="taboola-"]',
        '.OUTBRAIN',
        '[data-ad-slot]',
        '[data-ad-client]',
        'amp-ad',
        'amp-embed',
        '.ytp-ad-overlay-container',
        '.ytp-ad-message-container',
        'ytd-ad-slot-renderer',
        'ytd-in-feed-ad-layout-renderer',
        'ytd-promoted-sparkles-web-renderer',
        'ytd-promoted-video-renderer',
        'ytd-display-ad-renderer',
        'ytd-companion-slot-renderer',
        'ytd-action-companion-ad-renderer',
        'ytd-player-legacy-desktop-watch-ads-renderer',
        'ytd-banner-promo-renderer',
        'ytd-statement-banner-renderer',
        'ytd-enforcement-message-view-model',
        '#player-ads'
    ];

    function injectCosmeticCss() {{
        try {{
            const root = document.head || document.documentElement;
            if (!root || document.getElementById('__velo_cosmetic_style')) return;
            const style = document.createElement('style');
            style.id = '__velo_cosmetic_style';
            style.textContent = COSMETIC_SELECTORS.join(', ') + ' {{ display: none !important; visibility: hidden !important; height: 0 !important; min-height: 0 !important; pointer-events: none !important; }}';
            root.appendChild(style);
        }} catch (_) {{}}
    }}

    function sweepAdNodes() {{
        try {{
            injectCosmeticCss();
            // Auto-skip & fast-forward video ads if present
            const adPlayer = document.querySelector('.html5-video-player.ad-showing video');
            if (adPlayer && Number.isFinite(adPlayer.duration) && adPlayer.duration > 0) {{
                adPlayer.muted = true;
                if (adPlayer.currentTime < adPlayer.duration - 0.1) {{
                    adPlayer.currentTime = adPlayer.duration;
                }}
            }}
            const skipBtn = document.querySelector('.ytp-ad-skip-button, .ytp-ad-skip-button-modern, .ytp-skip-ad-button, .yt-spec-button-shape-next--ad-skip');
            if (skipBtn && typeof skipBtn.click === 'function') {{
                skipBtn.click();
            }}
        }} catch (_) {{}}
    }}

    if (document.readyState === 'loading') {{
        document.addEventListener('DOMContentLoaded', sweepAdNodes, {{ once: true }});
    }} else {{
        sweepAdNodes();
    }}

    let sweepScheduled = false;
    const observer = new MutationObserver(() => {{
        if (sweepScheduled) return;
        sweepScheduled = true;
        setTimeout(() => {{
            sweepScheduled = false;
            sweepAdNodes();
        }}, 120);
    }});
    const startObserver = () => {{
        if (document.documentElement) {{
            injectCosmeticCss();
            observer.observe(document.documentElement, {{ childList: true, subtree: true }});
        }} else {{
            setTimeout(startObserver, 25);
        }}
    }};
    startObserver();
}})();"#,
        )
    }
}

impl Default for ShieldEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_blocks_ad_networks_and_subdomains() {
        let engine = ShieldEngine::new();
        let disabled = HashSet::new();
        assert!(engine.should_block_url(
            "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
            Some("news.com"),
            &disabled
        ));
        assert!(engine.should_block_url(
            "https://securepubads.g.doubleclick.net/tag/js/gpt.js",
            Some("news.com"),
            &disabled
        ));
        assert!(engine.should_block_url(
            "https://cdn.taboola.com/libtrc/impl.js",
            Some("news.com"),
            &disabled
        ));
        assert!(engine.should_block_url(
            "https://widgets.outbrain.com/outbrain.js",
            Some("news.com"),
            &disabled
        ));
        assert!(engine.should_block_url(
            "https://c.amazon-adsystem.com/aax2/apstag.js",
            Some("news.com"),
            &disabled
        ));
        assert!(engine.should_block_url(
            "https://static.criteo.net/js/ld/publishertag.js",
            Some("news.com"),
            &disabled
        ));
        assert!(engine.should_block_url(
            "https://ib.adnxs.com/ut/v3",
            Some("news.com"),
            &disabled
        ));
        assert!(engine.should_block_url(
            "https://fastlane.rubiconproject.com/a/api/fastlane.json",
            Some("news.com"),
            &disabled
        ));
        assert!(engine.should_block_url(
            "https://ads.pubmatic.com/AdServer/js/pwt.js",
            Some("news.com"),
            &disabled
        ));
        assert!(engine.should_block_url(
            "https://us-u.openx.net/w/1.0/jstag",
            Some("news.com"),
            &disabled
        ));
    }

    #[test]
    fn test_blocks_analytics_trackers_and_fingerprinting_scripts() {
        let engine = ShieldEngine::new();
        let disabled = HashSet::new();
        for url in [
            "https://www.google-analytics.com/analytics.js",
            "https://www.googletagmanager.com/gtm.js?id=GTM-123",
            "https://static.hotjar.com/c/hotjar-123.js",
            "https://api-js.mixpanel.com/track/",
            "https://cdn.segment.com/analytics.js/v1/key/analytics.min.js",
            "https://www.clarity.ms/tag/xyz",
            "https://edge.fullstory.com/s/fs.js",
            "https://api2.amplitude.com/2/httpapi",
            "https://connect.facebook.net/en_US/fbevents.js",
            "https://analytics.tiktok.com/i18n/pixel/events.js",
            "https://openfpcdn.io/fingerprintjs/v4",
            "https://api.fpjs.io/",
            "https://h.online-metrix.net/fp/check.js",
            "https://sync.bluecava.com/js/bc.js",
        ] {
            assert!(
                engine.should_block_url(url, Some("example.com"), &disabled),
                "expected {url} to be blocked"
            );
        }
    }

    #[test]
    fn test_does_not_false_positive_on_legitimate_domains_or_substring_hosts() {
        let engine = ShieldEngine::new();
        let disabled = HashSet::new();
        for url in [
            "https://github.com/rust-lang/rust",
            "https://accounts.google.com/ServiceLogin",
            "https://mail.google.com/mail/u/0/",
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
            "https://mygoogle-analytics.com/app.js",
            "https://notdoubleclick.net/index.html",
        ] {
            assert!(
                !engine.should_block_url(url, Some("example.com"), &disabled),
                "expected {url} NOT to be blocked"
            );
        }
    }

    #[test]
    fn test_respects_per_site_disabled_shield_hosts() {
        let engine = ShieldEngine::new();
        let mut disabled = HashSet::new();
        disabled.insert("example.com".to_string());

        assert!(!engine.should_block_url(
            "https://www.google-analytics.com/analytics.js",
            Some("example.com"),
            &disabled
        ));
        assert!(!engine.should_block_url(
            "https://www.google-analytics.com/analytics.js",
            Some("sub.example.com"),
            &disabled
        ));
        assert!(engine.should_block_url(
            "https://www.google-analytics.com/analytics.js",
            Some("other.com"),
            &disabled
        ));
    }

    #[test]
    fn test_build_shield_script_contains_network_hooks_and_cosmetic_css() {
        let engine = ShieldEngine::new();
        let script = engine.build_shield_script(true);
        assert!(script.contains("window.fetch"));
        assert!(script.contains("XMLHttpRequest.prototype.open"));
        assert!(script.contains("navigator.sendBeacon"));
        assert!(script.contains(".adsbygoogle"));
        assert!(script.contains("div-gpt-ad"));
        assert!(script.contains("ad_blocked"));

        let disabled_script = engine.build_shield_script(false);
        assert!(!disabled_script.contains("XMLHttpRequest.prototype.open"));
    }

    #[test]
    fn test_youtube_skip_selector_has_no_invalid_space() {
        let engine = ShieldEngine::new();
        let script = engine.build_shield_script(true);
        assert!(script.contains(".yt-spec-button-shape-next--ad-skip"));
        assert!(!script.contains(". yt-spec-button-shape-next--ad-skip"));
    }

    #[test]
    fn test_legitimate_prebid_and_adserver_documentation_urls_not_blocked() {
        let engine = ShieldEngine::new();
        let disabled = HashSet::new();
        assert!(!engine.should_block_url(
            "https://crates.io/crates/prebid",
            Some("crates.io"),
            &disabled
        ));
        assert!(!engine.should_block_url(
            "https://en.wikipedia.org/wiki/Adserver",
            Some("en.wikipedia.org"),
            &disabled
        ));
    }
}
