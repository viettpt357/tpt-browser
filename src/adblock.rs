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
    "/track.js",
    "/tracking.js",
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
    domain_set: HashSet<&'static str>,
    patterns: Vec<&'static str>,
}

fn contains_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    let n = needle.as_bytes();
    !n.is_empty()
        && haystack
            .as_bytes()
            .windows(n.len())
            .any(|window| window.eq_ignore_ascii_case(n))
}

impl ShieldEngine {
    pub fn new() -> Self {
        Self {
            domain_set: BLOCKED_DOMAINS.iter().copied().collect(),
            patterns: BLOCKED_URL_PATTERNS.to_vec(),
        }
    }

    pub fn host_matches_rule(host: &str, rule_domain: &str) -> bool {
        let host = host.trim_end_matches('.');
        let rule = rule_domain.trim_end_matches('.');
        if host.eq_ignore_ascii_case(rule) {
            return true;
        }
        host.len() > rule.len()
            && host.as_bytes()[host.len() - rule.len() - 1] == b'.'
            && host[host.len() - rule.len()..].eq_ignore_ascii_case(rule)
    }

    pub fn is_host_disabled(page_host: Option<&str>, disabled_hosts: &HashSet<String>) -> bool {
        let Some(host) = page_host else {
            return false;
        };
        disabled_hosts
            .iter()
            .any(|disabled| Self::host_matches_rule(host, disabled))
    }

    fn host_in_domain_set(&self, target_host: &str) -> bool {
        let trimmed = target_host.trim_end_matches('.');
        let mut stack_buf = [0u8; 256];
        let owned: String;
        let lower: &str = if !trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            trimmed
        } else if trimmed.len() <= stack_buf.len() {
            let slice = &mut stack_buf[..trimmed.len()];
            slice.copy_from_slice(trimmed.as_bytes());
            slice.make_ascii_lowercase();
            // Input started as valid UTF-8 and ASCII case-folding preserves UTF-8 validity.
            std::str::from_utf8(slice).unwrap_or("")
        } else {
            owned = trimmed.to_ascii_lowercase();
            &owned
        };

        let mut suffix = lower;
        loop {
            if self.domain_set.contains(suffix) {
                return true;
            }
            let Some(dot) = suffix.find('.') else {
                return false;
            };
            suffix = &suffix[dot + 1..];
        }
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

        if self.host_in_domain_set(&target_host) {
            return true;
        }

        self.patterns
            .iter()
            .any(|&pat| contains_ascii_ignore_case(raw_url, pat))
    }

    pub fn build_shield_script(&self, shield_enabled: bool) -> String {
        if !shield_enabled {
            return "/* Velo Shield paused for this site */".to_string();
        }

        // Network/request and popup blocking run natively via WebView2 WebResourceRequested and
        // navigation/new-window handlers. Avoid overriding any native JS browser APIs so page
        // prototypes remain 100% genuine and fingerprint-integrity checks pass.
        r#"(function() {
    const host = ((window.location && window.location.hostname) || '').toLowerCase();
    const isAuthHost = /^(accounts|myaccount|ogs)\.(google|youtube)\.com$/i.test(host) || host.endsWith('.accounts.google.com');
    if (isAuthHost) return;

    // Cosmetic Filtering CSS + Throttled DOM MutationObserver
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

    function injectCosmeticCss() {
        try {
            const root = document.head || document.documentElement;
            if (!root || document.getElementById('__velo_cosmetic_style')) return;
            const style = document.createElement('style');
            style.id = '__velo_cosmetic_style';
            style.textContent = COSMETIC_SELECTORS.join(', ') + ' { display: none !important; visibility: hidden !important; height: 0 !important; min-height: 0 !important; pointer-events: none !important; }';
            root.appendChild(style);
        } catch (_) {}
    }

    const isYouTube = /(^|\.)youtube\.com$/i.test(host);

    function sweepAdNodes() {
        try {
            injectCosmeticCss();
            if (!isYouTube || document.hidden) return;
            // Fast live HTMLCollection check avoids expensive full-DOM selector scans on every mutation
            const adContainers = document.getElementsByClassName('ad-showing');
            if (!adContainers || adContainers.length === 0) return;
            const adPlayer = document.querySelector('.html5-video-player.ad-showing video');
            if (adPlayer && Number.isFinite(adPlayer.duration) && adPlayer.duration > 0) {
                adPlayer.muted = true;
                if (adPlayer.currentTime < adPlayer.duration - 0.1) {
                    adPlayer.currentTime = adPlayer.duration;
                }
            }
            const skipBtn = document.querySelector('.ytp-ad-skip-button, .ytp-ad-skip-button-modern, .ytp-skip-ad-button, .yt-spec-button-shape-next--ad-skip');
            if (skipBtn && typeof skipBtn.click === 'function') {
                skipBtn.click();
            }
        } catch (_) {}
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', sweepAdNodes, { once: true });
    } else {
        sweepAdNodes();
    }
    window.addEventListener('load', injectCosmeticCss, { once: true });

    if (isYouTube) {
        let sweepScheduled = false;
        const observer = new MutationObserver(() => {
            if (sweepScheduled || document.hidden) return;
            if (!document.getElementsByClassName('ad-showing').length) return;
            sweepScheduled = true;
            setTimeout(() => {
                sweepScheduled = false;
                sweepAdNodes();
            }, 350);
        });
        const startObserver = () => {
            if (document.documentElement) {
                injectCosmeticCss();
                observer.observe(document.documentElement, { childList: true, subtree: true });
            } else {
                setTimeout(startObserver, 50);
            }
        };
        startObserver();
    }
})();"#
        .to_string()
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
    fn test_build_shield_script_uses_cosmetic_css_without_rewriting_native_apis() {
        let engine = ShieldEngine::new();
        let script = engine.build_shield_script(true);

        for forbidden in [
            "Function.prototype.toString",
            "window.fetch",
            "XMLHttpRequest.prototype",
            "navigator.sendBeacon",
            "Element.prototype.setAttribute",
            "Node.prototype.appendChild",
            "Node.prototype.insertBefore",
            "window.open",
            "JSON.parse",
            "Response.prototype.json",
            "canRunAds",
            "isAdBlockActive",
        ] {
            assert!(
                !script.contains(forbidden),
                "shield script must not rewrite native API or inject bait ({forbidden})"
            );
        }

        assert!(script.contains(".adsbygoogle"));
        assert!(script.contains("div-gpt-ad"));

        let disabled_script = engine.build_shield_script(false);
        assert!(!disabled_script.contains("COSMETIC_SELECTORS"));
    }

    #[test]
    fn test_youtube_skip_selector_has_no_invalid_space() {
        let engine = ShieldEngine::new();
        let script = engine.build_shield_script(true);
        assert!(script.contains(".yt-spec-button-shape-next--ad-skip"));
        assert!(!script.contains(". yt-spec-button-shape-next--ad-skip"));
        assert!(script.contains("getElementsByClassName('ad-showing')"));
        assert!(script.contains("document.hidden"));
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

    #[test]
    fn test_legitimate_track_paths_not_blocked_while_track_js_is() {
        let engine = ShieldEngine::new();
        let disabled = HashSet::new();
        assert!(!engine.should_block_url(
            "https://open.spotify.com/track/4cOdK2wGLETKBW3PvgPWqT",
            Some("open.spotify.com"),
            &disabled
        ));
        assert!(!engine.should_block_url(
            "https://www.ups.com/track?tracknum=1Z999",
            Some("www.ups.com"),
            &disabled
        ));
        assert!(engine.should_block_url(
            "https://cdn.example.com/track.js?v=1",
            Some("example.com"),
            &disabled
        ));
        assert!(engine.should_block_url(
            "https://Sub.DoubleClick.NET/pagead/view",
            Some("example.com"),
            &disabled
        ));
    }

    #[test]
    fn test_blocklist_constants_are_lowercase_ascii() {
        for &d in BLOCKED_DOMAINS {
            assert!(!d.ends_with('.'), "domain should not end with dot: {d}");
            assert!(!d.bytes().any(|b| b.is_ascii_uppercase()), "domain must be lowercase: {d}");
        }
        for &p in BLOCKED_URL_PATTERNS {
            assert!(!p.bytes().any(|b| b.is_ascii_uppercase()), "pattern must be lowercase: {p}");
        }
    }
}
