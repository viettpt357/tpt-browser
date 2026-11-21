use std::collections::HashSet;

use crate::url_cleaner::extract_host;

pub const BLOCKED_DOMAINS: &[&str] = &[
    // Ad networks & exchanges
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "imasdk.googleapis.com",
    "fundingchoicesmessages.google.com",
    "2mdn.net",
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
    "xandr.com",
    "mediamath.com",
    "flashtalking.com",
    "freewheel.tv",
    "fwmrm.net",
    "innovid.com",
    "spotx.tv",
    "stickyadstv.com",
    "teads.com",
    "tremorvideo.com",
    "tribalfusion.com",
    "unrulymedia.com",
    "zedo.com",
    "zeotap.com",
    "zergnet.com",
    "rtbhouse.com",
    "creativecdn.com",
    "simpli.fi",
    "pulsepoint.com",
    "quantcast.com",
    "permutive.com",
    "omnitagjs.com",
    "onetag-sys.com",
    "optad360.com",
    "adpushup.com",
    "adkernel.com",
    "adlightning.com",
    "admixer.net",
    "adtelligent.com",
    "c1exchange.com",
    "colossusssp.com",
    "contextweb.com",
    "conversantmedia.com",
    "cpmstar.com",
    "deepintent.com",
    "deployads.com",
    "districtm.io",
    "emxdgt.com",
    "engageya.com",
    "epom.com",
    "everesttech.net",
    "exponential.com",
    "extremereach.io",
    "improvedigital.com",
    "indexexchange.com",
    "infolinks.com",
    "justpremium.com",
    "jwpltx.com",
    "kevel.co",
    "liveintent.com",
    "lockerdome.com",
    "loopme.com",
    "marfeel.com",
    "fastclick.net",
    "mediago.io",
    "mintegral.com",
    "mobfox.com",
    "monetate.net",
    "mookie1.com",
    "rtmark.net",
    "nativeads.com",
    "nextmillennium.io",
    "ntv.io",
    "ogury.com",
    "outbrainimg.com",
    "owneriq.net",
    "pixfuture.com",
    "plista.com",
    "postrelease.com",
    "pubmine.com",
    "pubnative.net",
    "rhythmone.com",
    "richaudience.com",
    "samba.tv",
    "sitescout.com",
    "smartclip.net",
    "somoaudience.com",
    "sortable.com",
    "steelhousemedia.com",
    "sulvo.com",
    "truoptik.com",
    "tubemogul.com",
    "valueclick.com",
    "venatusmedia.com",
    "vertoz.com",
    "vibrantmedia.com",
    "vidoomy.com",
    "visx.net",
    "weborama.fr",
    "yieldlab.net",
    "yieldlove.com",
    "yieldoptimizer.com",
    "yoc.com",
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
    "ad-maven.com",
    "ad4game.com",
    "adblade.com",
    "adbooth.com",
    "adglare.net",
    "adhitz.com",
    "adreactor.com",
    "adsnative.com",
    "adspyglass.com",
    "adverten.com",
    "bidvertiser.com",
    "clickaine.com",
    "clickdealer.com",
    "clicksor.com",
    "clksite.com",
    "dolohen.com",
    "ero-advertising.com",
    "galaksion.com",
    "go2cloud.org",
    "hilltopads.com",
    "histats.com",
    "inpagepush.com",
    "izooto.com",
    "juicyads.me",
    "kadam.net",
    "madadsmedia.com",
    "mondiad.com",
    "notix.io",
    "oclasrv.com",
    "onclasrv.com",
    "onclkds.com",
    "onclickmax.com",
    "plugrush.com",
    "popads.media",
    "popunder.net",
    "propellerclick.com",
    "propush.me",
    "pushengage.com",
    "pushnami.com",
    "pushowl.com",
    "pushcrew.com",
    "pushwoosh.com",
    "richads.com",
    "rollerads.com",
    "runative.com",
    "trafficfactory.biz",
    "trafficforce.com",
    "traffichaus.com",
    "trafficstars.com",
    "traforama.com",
    "twinrdsrv.com",
    "voluum.com",
    "voluumtrk.com",
    "wigetmedia.com",
    "zeropark.com",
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
    "6sense.com",
    "ab180.co",
    "airbridge.io",
    "albacross.com",
    "analytics.google.com",
    "app-measurement.com",
    "firebaselogging.googleapis.com",
    "firebaselogging-pa.googleapis.com",
    "attributionapp.com",
    "bkrtx.com",
    "braze.com",
    "api.branch.io",
    "api2.branch.io",
    "cdn.branch.io",
    "browsee.io",
    "c3tag.com",
    "cquotient.com",
    "clearbit.com",
    "clearbitjs.com",
    "clickagy.com",
    "clickcease.com",
    "clicktale.net",
    "clicky.com",
    "getclicky.com",
    "cnzz.com",
    "comscore.com",
    "voicefive.com",
    "connexity.net",
    "contentsquare.net",
    "contentsquare.com",
    "conviva.com",
    "count.ly",
    "cxense.com",
    "browser-intake-datadoghq.com",
    "browser-intake-datadoghq.eu",
    "browser-intake-us3-datadoghq.com",
    "browser-intake-us5-datadoghq.com",
    "decibelinsight.net",
    "demandbase.com",
    "dyntrk.com",
    "ensighten.com",
    "eulerian.net",
    "evergage.com",
    "extreme-dm.com",
    "usefathom.com",
    "flurry.com",
    "freshmarketer.com",
    "gemius.pl",
    "getrockerbox.com",
    "rockerbox.com",
    "glassboxdigital.io",
    "gostats.com",
    "heap.io",
    "track.hubspot.com",
    "id5-sync.com",
    "indicative.com",
    "infinity-tracking.com",
    "inspectlet.com",
    "instana.io",
    "iteratively.com",
    "jitsu.com",
    "keen.io",
    "static-tracking.klaviyo.com",
    "a.klaviyo.com",
    "leadforensics.com",
    "leadfeeder.com",
    "liadm.com",
    "tr.line.me",
    "linksynergy.com",
    "localytics.com",
    "loggly.com",
    "logentries.com",
    "logrocket.io",
    "lytics.io",
    "marketo.net",
    "marketo.com",
    "matheranalytics.com",
    "matomo.org",
    "medallia.com",
    "ml314.com",
    "moengage.com",
    "monsido.com",
    "mparticle.com",
    "rudderlabs.com",
    "rudderstack.com",
    "mxptint.net",
    "narrative.io",
    "navegg.com",
    "netmng.com",
    "netratings.com",
    "nexac.com",
    "omappapi.com",
    "optinmonster.com",
    "oribi.io",
    "parsely.com",
    "piwik.pro",
    "posthog.com",
    "pippio.com",
    "prfct.co",
    "ptengine.com",
    "siteintercept.qualtrics.com",
    "q.quora.com",
    "raygun.io",
    "alb.reddit.com",
    "events.reddit.com",
    "events.redditmedia.com",
    "mousestats.com",
    "richrelevance.com",
    "rollbar.com",
    "sail-horizon.com",
    "sail-personalize.com",
    "scarabresearch.com",
    "sc-analytics.appspot.com",
    "semasio.net",
    "sift.com",
    "siftscience.com",
    "siteimproveanalytics.com",
    "siteimproveanalytics.io",
    "smartlook.com",
    "snowplowanalytics.com",
    "socdm.com",
    "events.split.io",
    "statcounter.com",
    "stats.wp.com",
    "pixel.wp.com",
    "sumo.com",
    "sumome.com",
    "survicate.com",
    "tealiumiq.com",
    "tiqcdn.com",
    "analytics-sg.tiktok.com",
    "business-api.tiktok.com",
    "mon.tiktokv.com",
    "ads.tiktok.com",
    "log.byteoversea.com",
    "mon-va.byteoversea.com",
    "trackcmp.net",
    "trackjs.com",
    "treasuredata.com",
    "truconversion.com",
    "tvsquared.com",
    "tynt.com",
    "userleap.com",
    "usermaven.com",
    "userpilot.io",
    "userreplay.net",
    "userzoom.com",
    "usabilla.com",
    "webtrends.com",
    "webtrekk.net",
    "woopra.com",
    "wt-safetag.com",
    "xiti.com",
    "an.yandex.ru",
    "ads.yandex.ru",
    "bs.yandex.ru",
    "metrika.yandex.ru",
    "yottaa.net",
    "ws.zoominfo.com",
    "ads.pinterest.com",
    "ct.pinterest.com",
    "trk.pinterest.com",
    "log.pinterest.com",
    "analytics.pinterest.com",
    "snap.licdn.com",
    "an.facebook.com",
    "udc.yahoo.com",
    "log.fc.yahoo.com",
    "comet.yahoo.com",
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
    "ads-api.twitter.com",
    "onesignal.com",
];

pub const BLOCKED_SUBDOMAIN_LABELS: &[&str] = &[
    "ad",
    "ads",
    "adserver",
    "adservice",
    "adsystem",
    "adverts",
    "advertising",
    "analytics",
    "banner",
    "banners",
    "beacon",
    "beacons",
    "clicktrack",
    "clicktracker",
    "metrics",
    "pixel",
    "pixels",
    "popads",
    "popunder",
    "telemetry",
    "tracker",
    "trackers",
    "tracking",
];

pub const BLOCKED_URL_PATTERNS: &[&str] = &[
    "/pagead/",
    "/api/stats/ads",
    "/api/stats/atr",
    "/api/stats/qoe?adformat=",
    "/ptracking",
    "/get_midroll_info",
    "/youtubei/v1/player/ad_break",
    "/youtubei/v1/ads/",
    "/youtubei/v1/log_event",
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
    "/pagead/lvz",
    "/pagead/interaction",
    "/pagead/adview",
    "/pagead/conversion",
    "/pcs/activeview",
    "/gampad/ads",
    "/vast.xml",
    "/vmap.xml",
    "ad_tag=",
    "vast_url=",
    "/pubads_impl",
    "/show_ads.js",
    "/show_ads_impl",
    "/adsbygoogle",
    "/prebid-",
    "/prebid/",
    "/apstag.js",
    "/ats.js",
    "/outbrain.js",
    "/taboola.js",
    "/popunder.",
    "/popads.",
    "/adblock-detect",
    "/fuckadblock",
    "/blockadblock",
    "/adframe.",
    "/adscript",
    "/adloader",
    "/admanager",
    "/adnetwork",
    "/adprovider",
    "/adclient",
    "/adsense",
    "/adview",
    "/adclick",
    "/sponsored/",
    "/affiliates/track",
    "/gtag/js",
    "/gtag/collect",
    "/g/collect?",
    "/j/collect?",
    "/mp/collect?",
    "/tr?id=",
    "/pixel.gif",
    "/pixel.png",
    "/pixel.js",
    "/pixel/",
    "/1x1.gif",
    "/clear.gif",
    "/beacon.js",
    "/beacon.gif",
    "/beacon/",
    "/tracker.js",
    "/tracker.min.js",
    "/analytics.min.js",
    "/telemetry.",
    "/telemetry/",
    "/matomo.js",
    "/matomo.php",
    "/piwik.js",
    "/piwik.php",
    "/plausible.js",
    "/clarity.js",
    "/hotjar-",
    "/fullstory.js",
    "/sentry-cdn.",
    "/fingerprint.js",
    "/fingerprint2.js",
    "/fp.min.js",
    "/obtp.js",
    "/bat.js",
    "/uwt.js",
    "/twq.js",
    "/scevent.min.js",
    "/insight.min.js",
    "/quant.js",
    "/scorecardresearch",
    "ad_unit=",
    "ad_slot=",
    "ad_channel=",
    "ad_network=",
    "ad_position=",
    "ad_space=",
    "ad_zone=",
    "zoneid=",
];

pub const BLOCKED_THIRD_PARTY_PATTERNS: &[&str] = &[
    "/track?",
    "/track/",
    "/events?",
    "/events/",
    "/event?",
    "/collect?",
    "/collect/",
    "/metric?",
    "/metric/",
    "/metrics?",
    "/metrics/",
    "/logger?",
    "/logger/",
    "/impression?",
    "/impression/",
    "/impressions/",
    "/click?",
    "/clicks/",
    "/ping?",
    "/ping/",
    "/stats?",
    "/stats/",
    "/counter?",
    "/analytics/",
    "/usersync",
    "/usync",
    "/csync",
    "/idsync",
    "/cookie_sync",
    "/cookiesync",
    "/pixel?",
    "/pixel/",
    "/pixel.",
    "/beacon?",
    "/beacon/",
    "/beacon.",
    "/ad.",
    "/ad?",
    "/ads?",
    "/adv/",
    "/banners/",
    "/pop.",
    "/popup.",
    "/popup/",
    "/popup?",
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

fn extract_path_and_query(raw_url: &str) -> &str {
    let trimmed = raw_url.trim();
    let Some(scheme_end) = trimmed.find("://") else {
        return "";
    };
    let after_scheme = &trimmed[scheme_end + 3..];
    match after_scheme.find(['/', '?']) {
        Some(idx) => &after_scheme[idx..],
        None => "/",
    }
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

    pub fn registrable_domain(host: &str) -> &str {
        let host = host.trim().trim_end_matches('.');
        let mut dots = [0usize; 3];
        let mut dot_count = 0usize;
        for (i, b) in host.bytes().enumerate() {
            if b == b'.' {
                if dot_count < 3 {
                    dots[dot_count] = i;
                } else {
                    dots[0] = dots[1];
                    dots[1] = dots[2];
                    dots[2] = i;
                }
                dot_count += 1;
            }
        }
        if dot_count <= 1 {
            return host;
        }
        let last_dot = if dot_count == 2 { dots[1] } else { dots[2] };
        let prev_dot = if dot_count == 2 { dots[0] } else { dots[1] };
        let tld = &host[last_dot + 1..];
        let sld = &host[prev_dot + 1..last_dot];
        let is_two_level_cctld = tld.len() == 2 && Self::is_two_level_cctld_sld(tld, sld);

        if is_two_level_cctld {
            if dot_count >= 3 {
                &host[dots[0] + 1..]
            } else {
                host
            }
        } else {
            &host[prev_dot + 1..]
        }
    }

    fn is_two_level_cctld_sld(tld: &str, sld: &str) -> bool {
        const UNIVERSAL: &[&str] = &[
            "co", "com", "org", "net", "gov", "govt", "gob", "edu", "ac", "mil",
        ];
        if UNIVERSAL.iter().any(|&u| sld.eq_ignore_ascii_case(u)) {
            return true;
        }
        const PAIRS: &[(&str, &str)] = &[
            ("jp", "ne"), ("jp", "or"), ("jp", "go"), ("jp", "ed"), ("jp", "gr"), ("jp", "lg"), ("jp", "ad"),
            ("kr", "ne"), ("kr", "or"), ("kr", "go"), ("kr", "re"), ("kr", "pe"), ("kr", "hs"), ("kr", "ms"), ("kr", "es"), ("kr", "sc"), ("kr", "kg"),
            ("uk", "me"), ("uk", "ltd"), ("uk", "plc"), ("uk", "sch"), ("uk", "nhs"), ("uk", "mod"),
            ("au", "asn"), ("au", "id"),
            ("in", "res"), ("in", "ernet"), ("in", "nic"), ("in", "firm"), ("in", "gen"), ("in", "ind"),
            ("th", "go"), ("th", "or"), ("th", "in"), ("th", "mi"),
            ("id", "go"), ("id", "or"), ("id", "web"), ("id", "sch"), ("id", "biz"), ("id", "my"),
            ("nz", "geek"), ("nz", "gen"), ("nz", "kiwi"), ("nz", "maori"), ("nz", "iwi"), ("nz", "cri"), ("nz", "school"),
            ("at", "or"), ("at", "gv"),
            ("es", "nom"),
            ("fr", "tm"), ("fr", "asso"), ("fr", "nom"),
            ("za", "web"), ("za", "nom"), ("za", "alt"),
        ];
        PAIRS
            .iter()
            .any(|&(t, s)| tld.eq_ignore_ascii_case(t) && sld.eq_ignore_ascii_case(s))
    }

    pub fn has_blocked_subdomain_label(target_host: &str) -> bool {
        let trimmed = target_host.trim().trim_end_matches('.');
        if trimmed.eq_ignore_ascii_case("pixel.google.com") {
            return false;
        }
        let reg = Self::registrable_domain(trimmed);
        if trimmed.len() <= reg.len() {
            return false;
        }
        let prefix = trimmed[..trimmed.len() - reg.len()].trim_end_matches('.');
        prefix.split('.').any(|label| {
            BLOCKED_SUBDOMAIN_LABELS
                .iter()
                .any(|&blocked| label.eq_ignore_ascii_case(blocked))
        })
    }

    pub fn is_third_party(target_host: &str, page_host: &str) -> bool {
        !Self::registrable_domain(target_host)
            .eq_ignore_ascii_case(Self::registrable_domain(page_host))
    }

    pub fn is_auth_exempt_host(host: Option<&str>) -> bool {
        let Some(h) = host else {
            return false;
        };
        let lower = h.trim().trim_end_matches('.').to_ascii_lowercase();
        if lower == "bat.bing.com"
            || lower.ends_with(".bat.bing.com")
            || matches!(
                lower.as_str(),
                "ad.twitter.com" | "analytics.twitter.com" | "ads-api.twitter.com"
            )
        {
            return false;
        }
        matches!(
            lower.as_str(),
            "accounts.google.com"
                | "myaccount.google.com"
                | "ogs.google.com"
                | "accounts.youtube.com"
                | "appleid.apple.com"
                | "idmsa.apple.com"
        ) || lower.ends_with(".accounts.google.com")
            || [
                "x.com",
                "twitter.com",
                "twimg.com",
                "arkoselabs.com",
                "funcaptcha.com",
                "challenges.cloudflare.com",
                "microsoft.com",
                "live.com",
                "microsoftonline.com",
                "office.com",
                "office365.com",
                "outlook.com",
                "sharepoint.com",
                "onenote.com",
                "msauth.net",
                "msftauth.net",
                "msidentity.com",
                "sfx.ms",
                "windows.net",
                "azure.com",
                "xbox.com",
                "bing.com",
                "msn.com",
            ]
            .iter()
            .any(|d| Self::host_matches_rule(&lower, d))
    }

    pub fn is_auth_popup_host(host: Option<&str>) -> bool {
        let Some(h) = host else {
            return false;
        };
        let lower = h.trim().trim_end_matches('.').to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "accounts.google.com"
                | "myaccount.google.com"
                | "accounts.youtube.com"
                | "appleid.apple.com"
                | "idmsa.apple.com"
                | "login.live.com"
                | "login.microsoftonline.com"
                | "fpt.live.com"
                | "www.facebook.com"
                | "m.facebook.com"
                | "access.line.me"
                | "id.zalo.me"
        ) || lower.ends_with(".accounts.google.com")
    }

    pub fn should_allow_native_popup(
        popup_url: &str,
        opener_host: Option<&str>,
        has_explicit_size: bool,
    ) -> bool {
        let trimmed = popup_url.trim();
        let is_blank = trimmed.is_empty() || trimmed.eq_ignore_ascii_case("about:blank");
        if is_blank {
            return has_explicit_size || Self::is_auth_exempt_host(opener_host);
        }
        let popup_host = extract_host(trimmed);
        if Self::is_auth_popup_host(popup_host.as_deref()) {
            return true;
        }
        has_explicit_size
            && (Self::is_auth_exempt_host(popup_host.as_deref())
                || Self::is_auth_exempt_host(opener_host))
    }

    fn should_block_request(
        &self,
        raw_url: &str,
        page_host: Option<&str>,
        disabled_hosts: &HashSet<String>,
        apply_third_party_patterns: bool,
    ) -> bool {
        if Self::is_host_disabled(page_host, disabled_hosts)
            || Self::is_auth_exempt_host(page_host)
        {
            return false;
        }

        let Some(target_host) = extract_host(raw_url) else {
            return false;
        };

        if Self::is_auth_exempt_host(Some(&target_host)) {
            return false;
        }

        if self.host_in_domain_set(&target_host)
            || Self::has_blocked_subdomain_label(&target_host)
        {
            return true;
        }

        let path_query = extract_path_and_query(raw_url);
        if self
            .patterns
            .iter()
            .any(|&pat| contains_ascii_ignore_case(path_query, pat))
        {
            return true;
        }

        if apply_third_party_patterns
            && page_host.is_some_and(|ph| Self::is_third_party(&target_host, ph))
        {
            return BLOCKED_THIRD_PARTY_PATTERNS
                .iter()
                .any(|&pat| contains_ascii_ignore_case(path_query, pat));
        }

        false
    }

    pub fn should_block_url(
        &self,
        raw_url: &str,
        page_host: Option<&str>,
        disabled_hosts: &HashSet<String>,
    ) -> bool {
        self.should_block_request(raw_url, page_host, disabled_hosts, true)
    }

    pub fn should_block_navigation(
        &self,
        nav_url: &str,
        tab_host: Option<&str>,
        disabled_hosts: &HashSet<String>,
    ) -> bool {
        let target_host = extract_host(nav_url);
        if Self::is_host_disabled(tab_host, disabled_hosts)
            || Self::is_host_disabled(target_host.as_deref(), disabled_hosts)
        {
            return false;
        }
        self.should_block_request(nav_url, tab_host, disabled_hosts, false)
    }

    pub fn build_shield_script(&self, shield_enabled: bool) -> String {
        if !shield_enabled {
            return "/* TPT Shield paused for this site */".to_string();
        }

        const COSMETIC_CSS: &str = concat!(
            ".adsbygoogle, ",
            "ins.adsbygoogle, ",
            "[id^=\"div-gpt-ad\"], ",
            "[id^=\"google_ads_iframe\"], ",
            "[id*=\"google_ads\"], ",
            "iframe[src*=\"doubleclick.net\"], ",
            "iframe[src*=\"googlesyndication.com\"], ",
            "iframe[src*=\"adnxs.com\"], ",
            "iframe[src*=\"taboola.com\"], ",
            "iframe[src*=\"outbrain.com\"], ",
            "iframe[src*=\"amazon-adsystem.com\"], ",
            "iframe[src*=\"criteo.\"], ",
            ".ad-slot, ",
            ".ad-banner, ",
            ".ad-container, ",
            ".ad-wrapper, ",
            "[class*=\"ad-banner\"], ",
            "[class*=\"ad_banner\"], ",
            ".advertisement, ",
            "[aria-label=\"Advertisement\"], ",
            ".sponsored, ",
            ".sponsored-content, ",
            ".taboola-widget, ",
            "[id^=\"taboola-\"], ",
            ".OUTBRAIN, ",
            "[id^=\"mgid\"], ",
            "[class*=\"mgid\"], ",
            ".revcontent, ",
            "[id^=\"rc-widget\"], ",
            ".zergnet-widget, ",
            ".connatix, ",
            ".primis-ad, ",
            ".adthrive-ad, ",
            ".mediavine-ad, ",
            ".ezoic-ad, ",
            "[data-ad-slot], ",
            "[data-ad-client], ",
            "amp-ad, ",
            "amp-embed, ",
            "amp-sticky-ad, ",
            "amp-auto-ads, ",
            ".ytp-ad-overlay-container, ",
            ".ytp-ad-message-container, ",
            ".ytp-ad-player-overlay, ",
            ".ytp-ad-player-overlay-layout, ",
            ".ytp-ad-action-interstitial, ",
            ".ytp-ad-image-overlay, ",
            ".ytp-ad-text-overlay, ",
            "ytd-ad-slot-renderer, ",
            "ytd-in-feed-ad-layout-renderer, ",
            "ytd-promoted-sparkles-web-renderer, ",
            "ytd-promoted-video-renderer, ",
            "ytd-compact-promoted-video-renderer, ",
            "ytd-display-ad-renderer, ",
            "ytd-companion-slot-renderer, ",
            "ytd-action-companion-ad-renderer, ",
            "ytd-player-legacy-desktop-watch-ads-renderer, ",
            "ytd-video-masthead-ad-v3-renderer, ",
            "ytd-search-pyv-renderer, ",
            "ytd-banner-promo-renderer, ",
            "ytd-statement-banner-renderer, ",
            "ytd-enforcement-message-view-model, ",
            "ytd-engagement-panel-section-list-renderer[target-id=\"engagement-panel-ads\"], ",
            "#player-ads, ",
            "#masthead-ad",
            " { display: none !important; visibility: hidden !important; height: 0 !important; min-height: 0 !important; pointer-events: none !important; }"
        );

        // Network/request and popup blocking run natively via WebView2 WebResourceRequested and
        // navigation/new-window handlers. Avoid overriding any native JS browser APIs so page
        // prototypes remain 100% genuine and fingerprint-integrity checks pass.
        r#"(function() {
    const host = ((window.location && window.location.hostname) || '').toLowerCase();
    const isAuthHost = /^(accounts|myaccount|ogs)\.(google|youtube)\.com$/i.test(host) || host.endsWith('.accounts.google.com') || /^(appleid|idmsa)\.apple\.com$/i.test(host) || /(^|\.)(x\.com|twitter\.com|twimg\.com|arkoselabs\.com|funcaptcha\.com|challenges\.cloudflare\.com|microsoft\.com|live\.com|microsoftonline\.com|office\.com|office365\.com|outlook\.com|sharepoint\.com|onenote\.com|msauth\.net|msftauth\.net|msidentity\.com|sfx\.ms|windows\.net|azure\.com|xbox\.com|bing\.com|msn\.com)$/i.test(host);
    if (isAuthHost) return;

    function injectCosmeticCss() {
        try {
            const root = document.head || document.documentElement;
            if (!root || document.getElementById('__velo_cosmetic_style')) return;
            const style = document.createElement('style');
            style.id = '__velo_cosmetic_style';
            style.textContent = '__COSMETIC_CSS__';
            root.appendChild(style);
        } catch (_) {}
    }

    const isYouTube = /(^|\.)youtube\.com$/i.test(host);

    function stripAnchorPings() {
        try {
            const pingLinks = document.querySelectorAll('a[ping]');
            for (let i = 0; i < pingLinks.length; i++) {
                pingLinks[i].removeAttribute('ping');
            }
        } catch (_) {}
    }

    function sweepAdNodes() {
        try {
            injectCosmeticCss();
            if (!isYouTube) return;
            // Fast live HTMLCollection check avoids expensive full-DOM selector scans on every mutation
            const adContainers = document.getElementsByClassName('ad-showing');
            const interrupting = document.getElementsByClassName('ad-interrupting');
            if ((!adContainers || adContainers.length === 0) && (!interrupting || interrupting.length === 0)) return;
            const adPlayer = document.querySelector('.html5-video-player.ad-showing video, .html5-video-player.ad-interrupting video');
            if (adPlayer && Number.isFinite(adPlayer.duration) && adPlayer.duration > 0) {
                adPlayer.muted = true;
                adPlayer.playbackRate = 16;
                if (adPlayer.currentTime < adPlayer.duration - 0.1) {
                    adPlayer.currentTime = adPlayer.duration;
                }
            }
            const skipBtn = document.querySelector('.ytp-ad-skip-button, .ytp-ad-skip-button-modern, .ytp-skip-ad-button, .yt-spec-button-shape-next--ad-skip, .ytp-ad-overlay-close-button');
            if (skipBtn && typeof skipBtn.click === 'function') {
                skipBtn.click();
            }
        } catch (_) {}
    }

    function initCosmeticAndPings() {
        injectCosmeticCss();
        stripAnchorPings();
        if (isYouTube) sweepAdNodes();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initCosmeticAndPings, { once: true });
    } else {
        initCosmeticAndPings();
    }
    window.addEventListener('load', () => {
        injectCosmeticCss();
        stripAnchorPings();
    }, { once: true });

    if (isYouTube) {
        let sweepScheduled = false;
        const observer = new MutationObserver(() => {
            if (sweepScheduled) return;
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
        .replacen("__COSMETIC_CSS__", COSMETIC_CSS, 1)
    }

    /// Built-in YouTube NonStop extension script: keeps visibility active, heartbeats `_lact`,
    /// and auto-dismisses "Video paused. Continue watching?" dialogs.
    pub fn build_yt_nonstop_script(&self, enabled: bool) -> &'static str {
        if !enabled {
            return "/* TPT YouTube NonStop disabled */";
        }

        r#"(function() {
    const host = ((window.location && window.location.hostname) || '').toLowerCase();
    const isAuthHost = /^(accounts|myaccount|ogs)\.(google|youtube)\.com$/i.test(host) || host.endsWith('.accounts.google.com') || /^(appleid|idmsa)\.apple\.com$/i.test(host) || /(^|\.)(x\.com|twitter\.com|twimg\.com|arkoselabs\.com|funcaptcha\.com|challenges\.cloudflare\.com|microsoft\.com|live\.com|microsoftonline\.com|office\.com|office365\.com|outlook\.com|sharepoint\.com|onenote\.com|msauth\.net|msftauth\.net|msidentity\.com|sfx\.ms|windows\.net|azure\.com|xbox\.com|bing\.com|msn\.com)$/i.test(host);
    if (isAuthHost || !/(^|\.)(youtube\.com|youtu\.be)$/i.test(host)) return;

    try { Object.defineProperty(document, 'hidden', { get: () => false, configurable: true }); } catch (_) {}
    try { Object.defineProperty(document, 'webkitHidden', { get: () => false, configurable: true }); } catch (_) {}
    try { Object.defineProperty(document, 'visibilityState', { get: () => 'visible', configurable: true }); } catch (_) {}

    const blockVisibilityEvent = (e) => {
        try { e.stopImmediatePropagation(); } catch (_) {}
    };
    document.addEventListener('visibilitychange', blockVisibilityEvent, true);
    document.addEventListener('webkitvisibilitychange', blockVisibilityEvent, true);
    window.addEventListener('visibilitychange', blockVisibilityEvent, true);
    window.addEventListener('webkitvisibilitychange', blockVisibilityEvent, true);

    const refreshLact = () => {
        try { window._lact = Date.now(); } catch (_) {}
    };
    refreshLact();
    setInterval(() => {
        refreshLact();
        if (document.getElementsByTagName('yt-confirm-dialog-renderer').length || document.getElementsByTagName('ytmusic-you-there-renderer').length) {
            dismissYouThere();
        }
    }, 5000);

    let lastUserInputAt = 0;
    const markUserInput = (e) => {
        if (e && e.isTrusted === false) return;
        lastUserInputAt = Date.now();
    };
    document.addEventListener('pointerdown', markUserInput, true);
    document.addEventListener('mousedown', markUserInput, true);
    document.addEventListener('click', (e) => {
        if (e && e.isTrusted && e.target && e.target.closest && e.target.closest('.ytp-play-button')) {
            lastUserInputAt = Date.now();
        }
    }, true);
    document.addEventListener('keydown', (e) => {
        if (!e || e.isTrusted === false) return;
        if (e.key === ' ' || e.code === 'Space' || e.key === 'k' || e.key === 'K' || e.key === 'MediaPlayPause') {
            lastUserInputAt = Date.now();
        }
    }, true);

    function resumeVideos() {
        const videos = document.getElementsByTagName('video');
        for (let i = 0; i < videos.length; i++) {
            const v = videos[i];
            if (v && v.paused && !v.ended) {
                try {
                    const p = v.play();
                    if (p && typeof p.catch === 'function') p.catch(() => {});
                } catch (_) {}
            }
        }
    }

    function dismissYouThere() {
        try {
            const candidates = document.querySelectorAll(
                'tp-yt-paper-dialog:not([aria-hidden="true"]) yt-confirm-dialog-renderer, yt-confirm-dialog-renderer, ytmusic-you-there-renderer'
            );
            let dismissed = false;
            for (let i = 0; i < candidates.length; i++) {
                const dlg = candidates[i];
                const paper = dlg.closest && dlg.closest('tp-yt-paper-dialog');
                if (paper && paper.getAttribute('aria-hidden') === 'true') continue;
                if (dlg.getClientRects().length === 0) continue;
                const btn = dlg.querySelector('#confirm-button button, yt-button-renderer#confirm-button, ytmusic-you-there-renderer button, button');
                if (btn && typeof btn.click === 'function') {
                    btn.click();
                    dismissed = true;
                }
            }
            if (dismissed) {
                refreshLact();
                resumeVideos();
            }
            return dismissed;
        } catch (_) {
            return false;
        }
    }

    document.addEventListener('pause', (e) => {
        const video = e.target;
        if (!video || video.tagName !== 'VIDEO' || video.ended) return;
        if (Date.now() - lastUserInputAt <= 1200) return;
        setTimeout(() => {
            if (dismissYouThere() && video.paused && !video.ended) {
                try {
                    const p = video.play();
                    if (p && typeof p.catch === 'function') p.catch(() => {});
                } catch (_) {}
            }
        }, 80);
    }, true);
})();"#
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
        assert!(!script.contains("COSMETIC_SELECTORS.join"));
        let sweep_body = script.split("function sweepAdNodes()").nth(1).unwrap_or("");
        let sweep_section = sweep_body.split("function initCosmeticAndPings()").next().unwrap_or("");
        assert!(!sweep_section.contains("stripAnchorPings"));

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
        assert!(!script.contains("document.hidden"));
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
        let mut domain_set = HashSet::with_capacity(BLOCKED_DOMAINS.len());
        for &d in BLOCKED_DOMAINS {
            assert!(!d.ends_with('.'), "domain should not end with dot: {d}");
            assert!(!d.bytes().any(|b| b.is_ascii_uppercase()), "domain must be lowercase: {d}");
            assert!(domain_set.insert(d), "duplicate domain in BLOCKED_DOMAINS: {d}");
        }
        for &d in BLOCKED_DOMAINS {
            let mut rest = d;
            while let Some(dot) = rest.find('.') {
                let parent = &rest[dot + 1..];
                assert!(
                    !domain_set.contains(parent),
                    "redundant subdomain {d} in BLOCKED_DOMAINS (parent {parent} already present)"
                );
                rest = parent;
            }
        }
        let mut pat_set = HashSet::with_capacity(BLOCKED_URL_PATTERNS.len());
        for &p in BLOCKED_URL_PATTERNS {
            assert!(!p.bytes().any(|b| b.is_ascii_uppercase()), "pattern must be lowercase: {p}");
            assert!(pat_set.insert(p), "duplicate pattern in BLOCKED_URL_PATTERNS: {p}");
        }
        let mut label_set = HashSet::with_capacity(BLOCKED_SUBDOMAIN_LABELS.len());
        for &l in BLOCKED_SUBDOMAIN_LABELS {
            assert!(label_set.insert(l), "duplicate label in BLOCKED_SUBDOMAIN_LABELS: {l}");
        }
    }

    #[test]
    fn test_auth_host_exemptions_match_subdomains_and_navigation() {
        let engine = ShieldEngine::new();
        let disabled = HashSet::new();
        assert!(ShieldEngine::is_auth_exempt_host(Some("accounts.google.com")));
        assert!(ShieldEngine::is_auth_exempt_host(Some("SignIn.Accounts.Google.com")));
        assert!(ShieldEngine::is_auth_exempt_host(Some("accounts.youtube.com")));
        assert!(!ShieldEngine::is_auth_exempt_host(Some("doubleclick.net")));

        assert!(!engine.should_block_url(
            "https://www.google-analytics.com/analytics.js",
            Some("signin.accounts.google.com"),
            &disabled
        ));
        assert!(!engine.should_block_navigation(
            "https://accounts.google.com/o/oauth2/auth?utm_source=x",
            Some("example.com"),
            &disabled
        ));
    }

    #[test]
    fn test_allows_microsoft_sites_and_login_flows() {
        let engine = ShieldEngine::new();
        let disabled = HashSet::new();

        assert!(!engine.should_block_url(
            "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            Some("www.microsoft.com"),
            &disabled
        ));
        assert!(!engine.should_block_url(
            "https://fpt.live.com/collect?id=123",
            Some("login.live.com"),
            &disabled
        ));
        assert!(!engine.should_block_url(
            "https://browser.events.data.microsoft.com/OneCollector/1.0/",
            Some("account.microsoft.com"),
            &disabled
        ));
        assert!(engine.should_block_url(
            "https://bat.bing.com/bat.js",
            Some("news.com"),
            &disabled
        ));
        assert!(engine.should_block_url(
            "https://www.clarity.ms/tag/xyz",
            Some("news.com"),
            &disabled
        ));
    }

    #[test]
    fn test_allows_x_twitter_login_oauth_and_challenges() {
        let engine = ShieldEngine::new();
        let disabled = HashSet::new();

        for url in [
            "https://api.x.com/1.1/onboarding/task.json",
            "https://x.com/i/api/1.1/jot/client_event.json",
            "https://api.twitter.com/1.1/onboarding/sso_init.json",
            "https://analytics.twitter.com/i/adsct?p_id=Twitter",
            "https://client-api.arkoselabs.com/fc/gc/?token=abc",
            "https://challenges.cloudflare.com/turnstile/v0/api.js",
            "https://t.co/xyz",
        ] {
            assert!(
                !engine.should_block_url(url, Some("x.com"), &disabled),
                "expected {url} on x.com NOT to be blocked"
            );
        }

        // Third-party Twitter ad/analytics beacons remain blocked on unrelated sites.
        assert!(engine.should_block_url(
            "https://analytics.twitter.com/i/adsct",
            Some("news.com"),
            &disabled
        ));
        // Shortened t.co links should still navigate cleanly from any site.
        assert!(!engine.should_block_navigation(
            "https://t.co/abc123",
            Some("google.com"),
            &disabled
        ));

        // OAuth popups keep window.opener via native WebView2 popup while regular links stay tabs.
        assert!(ShieldEngine::should_allow_native_popup(
            "https://accounts.google.com/o/oauth2/v2/auth",
            Some("x.com"),
            true
        ));
        assert!(ShieldEngine::should_allow_native_popup(
            "https://appleid.apple.com/auth/authorize",
            Some("x.com"),
            false
        ));
        assert!(ShieldEngine::should_allow_native_popup(
            "https://www.facebook.com/v18.0/dialog/oauth",
            Some("shopee.vn"),
            false
        ));
        assert!(ShieldEngine::should_allow_native_popup(
            "https://id.zalo.me/account/login",
            Some("shopee.vn"),
            false
        ));
        assert!(ShieldEngine::should_allow_native_popup(
            "about:blank",
            Some("x.com"),
            true
        ));
        assert!(!ShieldEngine::should_allow_native_popup(
            "https://github.com/rust-lang/rust",
            Some("x.com"),
            false
        ));
    }

    #[test]
    fn test_cname_tracker_subdomains_blocked_while_legitimate_root_domains_allowed() {
        let engine = ShieldEngine::new();
        let disabled = HashSet::new();

        for url in [
            "https://ads.news.com/banner.js",
            "https://telemetry.app.io/v1/report",
            "https://pixel.shop.co.uk/event.gif",
        ] {
            assert!(
                engine.should_block_url(url, Some("news.com"), &disabled),
                "expected first-party/CNAME tracker subdomain {url} to be blocked"
            );
        }

        for url in [
            "https://tracker.gg/valorant",
            "https://beacon.dev/docs",
            "https://ads.ne.jp/plan",
            "https://metrics.or.jp/report",
            "https://ads.go.kr/portal",
            "https://analytics.gob.mx/stats",
            "https://stats.me.uk/home",
        ] {
            assert!(
                !engine.should_block_url(url, Some("google.com"), &disabled),
                "expected registrable root domain {url} NOT to be blocked"
            );
        }

        assert!(engine.should_block_url(
            "https://pixel.shop.ne.jp/event.gif",
            Some("shop.ne.jp"),
            &disabled
        ));
        assert!(engine.should_block_url(
            "https://tracker.ad.io/pixel.js",
            Some("ad.io"),
            &disabled
        ));
    }

    #[test]
    fn test_third_party_patterns_block_trackers_without_breaking_first_party_or_navigations() {
        let engine = ShieldEngine::new();
        let disabled = HashSet::new();

        for url in [
            "https://collector.thirdparty.io/track?id=1",
            "https://sync.adtech.io/usersync",
        ] {
            assert!(
                engine.should_block_url(url, Some("example.com"), &disabled),
                "expected third-party tracker {url} to be blocked"
            );
        }

        assert!(!engine.should_block_url(
            "https://open.spotify.com/track/123",
            Some("open.spotify.com"),
            &disabled
        ));
        assert!(!engine.should_block_navigation(
            "https://open.spotify.com/track/123",
            Some("example.com"),
            &disabled
        ));
    }

    #[test]
    fn test_new_filter_constants_are_lowercase_ascii() {
        for &label in BLOCKED_SUBDOMAIN_LABELS {
            assert!(
                !label.bytes().any(|b| b.is_ascii_uppercase()),
                "subdomain label must be lowercase: {label}"
            );
        }
        for &pat in BLOCKED_THIRD_PARTY_PATTERNS {
            assert!(
                !pat.bytes().any(|b| b.is_ascii_uppercase()),
                "third-party pattern must be lowercase: {pat}"
            );
        }
    }

    #[test]
    fn test_yt_nonstop_script_prevents_youtube_pausing() {
        let engine = ShieldEngine::new();
        let enabled = engine.build_yt_nonstop_script(true);
        assert!(enabled.contains("visibilityState"));
        assert!(enabled.contains("visibilitychange"));
        assert!(enabled.contains("_lact"));
        assert!(enabled.contains("yt-confirm-dialog-renderer"));
        assert!(enabled.contains("ytmusic-you-there-renderer"));

        let disabled = engine.build_yt_nonstop_script(false);
        assert!(disabled.contains("disabled"));
        assert!(!disabled.contains("_lact"));
    }
}
