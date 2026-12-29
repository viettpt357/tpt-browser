use std::collections::HashSet;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use crate::url_cleaner::extract_host;
use crate::vpn::{NetShieldCategory, NetShieldChecker, NetShieldMode};

pub const FILTER_LIST_URLS: &[&str] = &[
    "https://easylist.to/easylist/easylist.txt",
    "https://easylist.to/easylist/easyprivacy.txt",
    "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters.txt",
    "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/quick-fixes.txt",
    "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/privacy.txt",
    "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/badware.txt",
    "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/unbreak.txt",
    "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/annoyances-others.txt",
    "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=1&mimetype=plaintext",
    "https://filters.adtidy.org/extension/ublock/filters/2_without_easylist.txt",
    "https://raw.githubusercontent.com/abpvn/abpvn/master/filter/abpvn_ublock.txt",
    "https://raw.githubusercontent.com/bigdargon/hostsVN/master/filters/adservers-all.txt",
];
const FILTER_CACHE_FILENAME: &str = "engine_v3.dat";
const FILTER_CACHE_SHA256_FILENAME: &str = "engine_v3.dat.sha256";
const FILTER_REFRESH_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_FILTER_CACHE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_FILTER_DOWNLOAD_BYTES: usize = 32 * 1024 * 1024;
static CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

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
    "bugsnag.com",
    "browser.sentry-cdn.com",
    "omtrdc.net",
    "2o7.net",
    "demdex.net",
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
    "bluecava.com",
    "probe.1ms.dog",
    "probe.dog.1msapp.com",
    // Social trackers & notifications
    "ads.linkedin.com",
    "tr.snapchat.com",
    "ad.twitter.com",
    "analytics.twitter.com",
    "ads-api.twitter.com",
    "onesignal.com",
    // Vietnamese & regional ad networks
    "admicro.vn",
    "admicro1.vcmedia.vn",
    "admicro2.vcmedia.vn",
    "admicro3.vcmedia.vn",
    "admicro4.vcmedia.vn",
    "admicro5.vcmedia.vn",
    "admicro6.vcmedia.vn",
    "eclick.vn",
    "polyad.net",
    "adtima.vn",
    "adtima-static.zadn.vn",
    "adx.zing.vn",
    "24h-ad.24hstatic.com",
    "24h-ipad-ad.24hstatic.com",
    "ad-us.24hstatic.com",
    "ants.vn",
    "e-vcdn.anthill.vn",
    "ambientdigitalgroup.com",
    "ambientplatform.vn",
    "novanet.vn",
    "adbro.me",
    "blueseed.tv",
    "yomedia.vn",
    "adtrue.com",
    "qc.coccoc.com",
    "adx.coccoc.com",
    "adnetwork.vn",
    "aanetwork.vn",
    "adflex.vn",
    "adfly.vn",
    "masoffer.com",
    "urekamedia.vn",
    "adasiaholdings.com",
    "anymind360.com",
    "genieesspv.jp",
    "mgid.vn",
    "adskeeper.com",
    "exosrv.com",
    "magsrv.com",
    "pemsrv.com",
    "tsyndicate.com",
    "monetag.com",
    "propu.sh",
    "onclickalgo.com",
    "alwingulla.com",
    "profitablegatecpm.com",
    "topcreativeformat.com",
    "a-ads.com",
];

pub const BLOCKED_SUBDOMAIN_LABELS: &[(&str, NetShieldCategory)] = &[
    ("ads", NetShieldCategory::Ad),
    ("adserver", NetShieldCategory::Ad),
    ("adservice", NetShieldCategory::Ad),
    ("adsystem", NetShieldCategory::Ad),
    ("adverts", NetShieldCategory::Ad),
    ("advertising", NetShieldCategory::Ad),
    ("beacon", NetShieldCategory::Tracker),
    ("beacons", NetShieldCategory::Tracker),
    ("clicktrack", NetShieldCategory::Tracker),
    ("clicktracker", NetShieldCategory::Tracker),
    ("popads", NetShieldCategory::Ad),
    ("popunder", NetShieldCategory::Ad),
];

pub const BLOCKED_URL_PATTERNS: &[&str] = &[
    "/pagead/",
    "/api/stats/ads",
    "/api/stats/qoe?adformat=",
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
    "/advertisement/",
    "/track.js",
    "/tracking.js",
    "/pixel?",
    "/beacon?",
    "bannerid=",
    "click_id=",
    "ad_type=",
    "adformat=",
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
    "/popads.",
    "/adblock-detect",
    "/fuckadblock",
    "/blockadblock",
    "/adscript",
    "/adloader",
    "/admanager",
    "/adnetwork",
    "/adprovider",
    "/adclient",
    "/adsense",
    "/adview",
    "/adclick",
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
    "/1x1.gif",
    "/clear.gif",
    "/beacon.js",
    "/beacon.gif",
    "/beacon/",
    "/tracker.js",
    "/tracker.min.js",
    "/analytics.min.js",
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
];

pub const BLOCKED_THIRD_PARTY_PATTERNS: &[&str] = &[
    "/impression?",
    "/impression/",
    "/impressions/",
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
    "/ads?",
];

pub const MALWARE_DOMAINS: &[&str] = &[
    // Cryptojacking & browser-mining scripts
    "coinhive.com",
    "coin-hive.com",
    "authedmine.com",
    "crypto-loot.com",
    "cryptoloot.pro",
    "jsecoin.com",
    "minero.cc",
    "webminepool.com",
    "ppoi.org",
    "coinimp.com",
    "monerominer.rocks",
    "coinerra.com",
    "browsermine.com",
    "mineralt.io",
    "coinblind.com",
    "webmine.cz",
    "crypto-webminer.com",
    "minemytraffic.com",
    "cryptonoter.com",
    "gridcash.net",
    "ad-miner.com",
    "minecrunch.co",
    "cloudcoins.co",
    "inwemo.com",
    "ledhenone.com",
    "sparechange.io",
    "veritrol.com",
    "wmcdp.io",
    // Known malware, ransomware, dropper & exploit domains
    "reasedoper.pw",
    "mataharirama.xyz",
    "listat.biz",
    "lmodr.biz",
    "jyhfuqoh.info",
    "mutuza.win",
    "nafdev.com",
    "cookiescript.info",
    "cookiescriptcdn.com",
    "dridex.net",
    "emotet.org",
    "magecart.io",
    "malware.wicar.org",
];

pub const TRACKER_DOMAINS: &[&str] = &[
    "bat.bing.com",
    "analytics.yahoo.com",
    "histats.com",
    "voluum.com",
    "voluumtrk.com",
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
    "bugsnag.com",
    "browser.sentry-cdn.com",
    "omtrdc.net",
    "2o7.net",
    "demdex.net",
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
    "bs.yandex.ru",
    "metrika.yandex.ru",
    "yottaa.net",
    "ws.zoominfo.com",
    "ct.pinterest.com",
    "trk.pinterest.com",
    "log.pinterest.com",
    "analytics.pinterest.com",
    "snap.licdn.com",
    "an.facebook.com",
    "udc.yahoo.com",
    "log.fc.yahoo.com",
    "comet.yahoo.com",
    "fpjs.io",
    "fpjscdn.net",
    "fingerprintjs.com",
    "openfpcdn.io",
    "bluecava.com",
    "probe.1ms.dog",
    "probe.dog.1msapp.com",
    "tr.snapchat.com",
    "analytics.twitter.com",
    "onesignal.com",
];

pub struct ShieldEngine {
    domain_set: HashSet<&'static str>,
    malware_domain_set: HashSet<&'static str>,
    tracker_domain_set: HashSet<&'static str>,
    engine: RwLock<Option<Arc<adblock::Engine>>>,
    refreshing: AtomicBool,
    netshield_mode: AtomicU8,
    proxy_port: AtomicU16,
    proxy_auth: RwLock<Option<String>>,
    netshield_ads_blocked: AtomicU64,
    netshield_trackers_blocked: AtomicU64,
    netshield_malware_blocked: AtomicU64,
}

fn netshield_mode_to_u8(mode: NetShieldMode) -> u8 {
    match mode {
        NetShieldMode::Off => 0,
        NetShieldMode::MalwareOnly => 1,
        NetShieldMode::AdsTrackersMalware => 2,
    }
}

fn netshield_mode_from_u8(val: u8) -> NetShieldMode {
    match val {
        1 => NetShieldMode::MalwareOnly,
        2 => NetShieldMode::AdsTrackersMalware,
        _ => NetShieldMode::Off,
    }
}

fn normalize_netshield_host(host: &str) -> String {
    let trimmed = host.trim().trim_end_matches('.');
    let without_port = if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((inner, after)) = rest.split_once(']') {
            if after.is_empty()
                || after
                    .strip_prefix(':')
                    .is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit()))
            {
                inner
            } else {
                trimmed
            }
        } else {
            trimmed
        }
    } else if let Some((h, port)) = trimmed.split_once(':') {
        if !h.contains(':') && !port.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) {
            h
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    without_port
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_loopback_netshield_host(clean_lower: &str) -> bool {
    clean_lower == "localhost"
        || clean_lower.ends_with(".localhost")
        || clean_lower.parse::<IpAddr>().is_ok_and(|ip| match ip {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => {
                v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
        })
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
    let before_frag = after_scheme.split('#').next().unwrap_or(after_scheme);
    match before_frag.find(['/', '?']) {
        Some(idx) => &before_frag[idx..],
        None => "/",
    }
}

struct RefreshResetGuard<'a> {
    refreshing: &'a AtomicBool,
    on_updated: Option<Box<dyn Fn() + Send + 'static>>,
}

impl Drop for RefreshResetGuard<'_> {
    fn drop(&mut self) {
        self.refreshing.store(false, Ordering::SeqCst);
        if let Some(cb) = self.on_updated.take() {
            cb();
        }
    }
}

impl ShieldEngine {
    pub fn new() -> Self {
        Self {
            domain_set: BLOCKED_DOMAINS.iter().copied().collect(),
            malware_domain_set: MALWARE_DOMAINS.iter().copied().collect(),
            tracker_domain_set: TRACKER_DOMAINS.iter().copied().collect(),
            engine: RwLock::new(None),
            refreshing: AtomicBool::new(false),
            netshield_mode: AtomicU8::new(netshield_mode_to_u8(NetShieldMode::Off)),
            proxy_port: AtomicU16::new(0),
            proxy_auth: RwLock::new(None),
            netshield_ads_blocked: AtomicU64::new(0),
            netshield_trackers_blocked: AtomicU64::new(0),
            netshield_malware_blocked: AtomicU64::new(0),
        }
    }

    pub fn set_netshield_mode(&self, mode: NetShieldMode) {
        self.netshield_mode
            .store(netshield_mode_to_u8(mode), Ordering::Relaxed);
    }

    pub fn netshield_mode(&self) -> NetShieldMode {
        netshield_mode_from_u8(self.netshield_mode.load(Ordering::Relaxed))
    }

    pub fn set_proxy_port(&self, port: Option<u16>) {
        self.proxy_port.store(port.unwrap_or(0), Ordering::Relaxed);
    }

    pub fn proxy_port(&self) -> Option<u16> {
        let port = self.proxy_port.load(Ordering::Relaxed);
        (port != 0).then_some(port)
    }

    pub fn set_proxy_auth(&self, auth: Option<String>) {
        if let Ok(mut guard) = self.proxy_auth.write() {
            *guard = auth;
        }
    }

    pub fn proxy_auth(&self) -> Option<String> {
        self.proxy_auth.read().ok().and_then(|g| g.clone())
    }

    pub fn record_netshield_block(&self, category: NetShieldCategory) {
        match category {
            NetShieldCategory::Ad => {
                self.netshield_ads_blocked.fetch_add(1, Ordering::Relaxed);
            }
            NetShieldCategory::Tracker => {
                self.netshield_trackers_blocked
                    .fetch_add(1, Ordering::Relaxed);
            }
            NetShieldCategory::Malware => {
                self.netshield_malware_blocked
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn netshield_counts(&self) -> (u64, u64, u64) {
        (
            self.netshield_ads_blocked.load(Ordering::Relaxed),
            self.netshield_trackers_blocked.load(Ordering::Relaxed),
            self.netshield_malware_blocked.load(Ordering::Relaxed),
        )
    }

    pub fn netshield_checker(self: &Arc<Self>) -> NetShieldChecker {
        let shield = Arc::clone(self);
        Arc::new(move |host, mode| shield.classify_netshield_host(host, mode))
    }

    pub fn netshield_domain_sets(&self) -> (HashSet<String>, HashSet<String>, HashSet<String>) {
        (
            self.malware_domain_set.iter().map(|s| (*s).to_string()).collect(),
            self.tracker_domain_set.iter().map(|s| (*s).to_string()).collect(),
            self.domain_set.iter().map(|s| (*s).to_string()).collect(),
        )
    }

    pub fn status_flags(&self) -> (bool, bool) {
        let loaded = self.engine.read().ok().is_some_and(|g| g.is_some());
        let updating = self.refreshing.load(Ordering::Relaxed);
        (loaded, updating)
    }

    fn compile_filter_lists(lists: Vec<String>) -> Option<adblock::Engine> {
        let mut filter_set = adblock::FilterSet::new(false);
        let mut added_any = false;
        for text in lists {
            if !text.trim().is_empty() {
                filter_set.add_filter_list(text, adblock::lists::ParseOptions::default());
                added_any = true;
            }
        }
        added_any.then(|| adblock::Engine::new_with_filter_set(filter_set))
    }

    pub fn load_from_filter_lists_text(&self, lists: &[&str]) -> bool {
        let owned: Vec<String> = lists.iter().map(|s| (*s).to_string()).collect();
        let Some(eng) = Self::compile_filter_lists(owned) else {
            return false;
        };
        if let Ok(mut guard) = self.engine.write() {
            *guard = Some(Arc::new(eng));
            true
        } else {
            false
        }
    }

    pub fn load_cached_engine(&self, filters_dir: &Path) -> bool {
        let path = filters_dir.join(FILTER_CACHE_FILENAME);
        let sha_path = filters_dir.join(FILTER_CACHE_SHA256_FILENAME);
        let Ok(meta) = std::fs::metadata(&path) else {
            return false;
        };
        if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_FILTER_CACHE_BYTES {
            return false;
        }
        let Some(expected_hex) = std::fs::read_to_string(&sha_path)
            .ok()
            .and_then(|s| crate::updater::parse_sha256_file(&s))
        else {
            return false;
        };
        let Ok(bytes) = std::fs::read(&path) else {
            return false;
        };
        if crate::updater::sha256_hex(&bytes) != expected_hex {
            return false;
        }
        let mut eng = adblock::Engine::default();
        if eng.deserialize(&bytes).is_err() {
            return false;
        }
        if let Ok(mut guard) = self.engine.write() {
            *guard = Some(Arc::new(eng));
            true
        } else {
            false
        }
    }

    fn cache_is_fresh(filters_dir: &Path) -> bool {
        let path = filters_dir.join(FILTER_CACHE_FILENAME);
        std::fs::metadata(path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|mtime| SystemTime::now().duration_since(mtime).ok())
            .is_some_and(|age| age < FILTER_REFRESH_INTERVAL)
    }

    fn build_curl_args(url: &str, proxy_port: Option<u16>, use_stdin_auth: bool) -> Vec<String> {
        let is_https = url
            .trim()
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("https://"));
        let proto = if is_https { "=https" } else { "=http,https" };
        let mut args = vec![
            "--compressed".to_string(),
            "-fsSL".to_string(),
            "--proto".to_string(),
            proto.to_string(),
            "--proto-redir".to_string(),
            proto.to_string(),
            "--max-time".to_string(),
            "25".to_string(),
            "--max-filesize".to_string(),
            "15728640".to_string(),
        ];
        if let Some(port) = proxy_port.filter(|&p| p != 0) {
            args.push("--proxy".to_string());
            args.push(format!("http://127.0.0.1:{port}"));
            args.push("--noproxy".to_string());
            args.push(String::new());
            if use_stdin_auth {
                args.push("-K".to_string());
                args.push("-".to_string());
            }
        }
        args.push("--".to_string());
        args.push(url.to_string());
        args
    }

    fn build_curl_command(
        url: &str,
        proxy_port: Option<u16>,
        use_stdin_auth: bool,
    ) -> Option<std::process::Command> {
        let curl_path = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("WINDIR"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
            .join("System32")
            .join("curl.exe");
        if !curl_path.is_file() {
            return None;
        }
        let mut cmd = std::process::Command::new(curl_path);
        cmd.args(Self::build_curl_args(url, proxy_port, use_stdin_auth));
        if proxy_port.is_some_and(|p| p != 0) {
            cmd.env_remove("NO_PROXY");
            cmd.env_remove("no_proxy");
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        Some(cmd)
    }

    fn fetch_url_via_system_curl(
        url: &str,
        proxy_port: Option<u16>,
        proxy_auth: Option<&str>,
    ) -> Option<String> {
        let trimmed = url.trim();
        let is_http = trimmed
            .get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
            || trimmed
                .get(..8)
                .is_some_and(|s| s.eq_ignore_ascii_case("https://"));
        if !is_http || trimmed.chars().any(char::is_control) {
            return None;
        }
        let use_stdin_auth = proxy_port.is_some_and(|p| p != 0)
            && proxy_auth
                .is_some_and(|a| !a.is_empty() && !a.chars().any(|c| c.is_control() || c == '"' || c == '\\'));
        let mut cmd = Self::build_curl_command(trimmed, proxy_port, use_stdin_auth)?;
        if use_stdin_auth {
            cmd.stdin(std::process::Stdio::piped());
        }
        cmd.stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        let mut child = cmd.spawn().ok()?;
        if use_stdin_auth {
            if let (Some(auth), Some(mut stdin)) = (proxy_auth, child.stdin.take()) {
                let _ = std::io::Write::write_all(
                    &mut stdin,
                    format!("proxy-user = \"{auth}\"\n").as_bytes(),
                );
            }
        }
        let mut stdout = child.stdout.take()?;
        let mut buf = Vec::new();
        let read_ok = std::io::Read::take(&mut stdout, (MAX_FILTER_DOWNLOAD_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .is_ok();
        drop(stdout);
        if !read_ok || buf.len() > MAX_FILTER_DOWNLOAD_BYTES {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        let status = child.wait().ok()?;
        if !status.success() || buf.is_empty() {
            return None;
        }
        Some(String::from_utf8_lossy(&buf).into_owned())
    }

    fn apply_downloaded_filter_lists(
        &self,
        filters_dir: &Path,
        downloaded: Vec<String>,
        expected_count: usize,
    ) -> bool {
        // Require >=80% quorum when replacing an active engine or persisting the 24h cache.
        let min_quorum = expected_count.saturating_mul(4).div_ceil(5).max(1);
        let downloaded_len = downloaded.len();
        let has_quorum = downloaded_len >= min_quorum;
        if self.status_flags().0 && !has_quorum {
            return false;
        }
        let Some(eng) = Self::compile_filter_lists(downloaded) else {
            return false;
        };
        let serialized = has_quorum.then(|| eng.serialize());
        {
            let Ok(mut guard) = self.engine.write() else {
                return false;
            };
            if guard.is_some() && !has_quorum {
                return false;
            }
            *guard = Some(Arc::new(eng));
        }
        if let Some(serialized) = serialized {
            if std::fs::create_dir_all(filters_dir).is_ok() {
                let target = filters_dir.join(FILTER_CACHE_FILENAME);
                let sha_target = filters_dir.join(FILTER_CACHE_SHA256_FILENAME);
                let tmp = Self::next_cache_tmp_path(filters_dir);
                let sha_hex = crate::updater::sha256_hex(&serialized);
                if std::fs::write(&tmp, &serialized).is_err() || std::fs::rename(&tmp, &target).is_err() {
                    let _ = std::fs::remove_file(&tmp);
                } else {
                    let _ = std::fs::write(&sha_target, sha_hex);
                }
            }
        }
        true
    }

    pub fn spawn_background_refresh(
        self: &Arc<Self>,
        filters_dir: PathBuf,
        force: bool,
        on_updated: Option<Box<dyn Fn() + Send + 'static>>,
    ) {
        if !force && self.status_flags().0 && Self::cache_is_fresh(&filters_dir) {
            return;
        }
        if self
            .refreshing
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let shield = Arc::clone(self);
        std::thread::spawn(move || {
            let _guard = RefreshResetGuard {
                refreshing: &shield.refreshing,
                on_updated,
            };
            let proxy_port = shield.proxy_port();
            let proxy_auth = shield.proxy_auth();
            let next_idx = std::sync::atomic::AtomicUsize::new(0);
            let worker_count = 4.min(FILTER_LIST_URLS.len());
            let downloaded: Vec<String> = std::thread::scope(|s| {
                let next_idx_ref = &next_idx;
                let proxy_auth_ref = proxy_auth.as_deref();
                let handles: Vec<_> = (0..worker_count)
                    .map(|_| {
                        s.spawn(move || {
                            let mut out = Vec::new();
                            loop {
                                let i = next_idx_ref.fetch_add(1, Ordering::Relaxed);
                                if i >= FILTER_LIST_URLS.len() {
                                    break;
                                }
                                if let Some(text) = Self::fetch_url_via_system_curl(
                                    FILTER_LIST_URLS[i],
                                    proxy_port,
                                    proxy_auth_ref,
                                ) {
                                    out.push(text);
                                }
                            }
                            out
                        })
                    })
                    .collect();
                let mut all = Vec::new();
                for h in handles {
                    if let Ok(part) = h.join() {
                        all.extend(part);
                    }
                }
                all
            });
            let _ = shield.apply_downloaded_filter_lists(
                &filters_dir,
                downloaded,
                FILTER_LIST_URLS.len(),
            );
        });
    }

    pub fn host_matches_rule(host: &str, rule_domain: &str) -> bool {
        let host = host.trim_end_matches('.');
        let rule = rule_domain.trim_end_matches('.');
        if host.is_empty() || rule.is_empty() {
            return false;
        }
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

    fn set_matches_host(set: &HashSet<&'static str>, target_host: &str) -> bool {
        let trimmed = target_host.trim().trim_end_matches('.');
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
            if set.contains(suffix) {
                return true;
            }
            let Some(dot) = suffix.find('.') else {
                return false;
            };
            suffix = &suffix[dot + 1..];
        }
    }

    fn host_in_domain_set(&self, target_host: &str) -> bool {
        Self::set_matches_host(&self.domain_set, target_host)
    }

    pub fn registrable_domain(host: &str) -> &str {
        let host = host.trim().trim_end_matches('.');
        if host.parse::<IpAddr>().is_ok() {
            return host;
        }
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

    fn classify_subdomain_label(target_host: &str) -> Option<NetShieldCategory> {
        let trimmed = target_host.trim().trim_end_matches('.');
        if trimmed.eq_ignore_ascii_case("pixel.google.com") {
            return None;
        }
        let reg = Self::registrable_domain(trimmed);
        if trimmed.len() <= reg.len() {
            return None;
        }
        let prefix = trimmed[..trimmed.len() - reg.len()].trim_end_matches('.');
        for label in prefix.split('.') {
            if let Some(&(_, cat)) = BLOCKED_SUBDOMAIN_LABELS
                .iter()
                .find(|&&(entry, _)| label.eq_ignore_ascii_case(entry))
            {
                return Some(cat);
            }
        }
        None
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
                "ad.twitter.com"
                    | "analytics.twitter.com"
                    | "ads-api.twitter.com"
                    | "adservice.google.com"
                    | "analytics.google.com"
                    | "fundingchoicesmessages.google.com"
                    | "imasdk.googleapis.com"
                    | "firebaselogging.googleapis.com"
                    | "firebaselogging-pa.googleapis.com"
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
                | "drive.google.com"
                | "docs.google.com"
                | "mail.google.com"
                | "classroom.google.com"
                | "calendar.google.com"
                | "meet.google.com"
                | "sites.google.com"
                | "keep.google.com"
                | "contacts.google.com"
                | "photos.google.com"
                | "play.google.com"
                | "clients1.google.com"
                | "clients2.google.com"
                | "clients3.google.com"
                | "clients4.google.com"
                | "clients5.google.com"
                | "clients6.google.com"
        ) || lower.ends_with(".accounts.google.com")
            || [
                "x.com",
                "twitter.com",
                "twimg.com",
                "arkoselabs.com",
                "funcaptcha.com",
                "challenges.cloudflare.com",
                "hcaptcha.com",
                "recaptcha.net",
                "googleusercontent.com",
                "usercontent.google.com",
                "gstatic.com",
                "googleapis.com",
                "microsoft.com",
                "cloud.microsoft",
                "microsoft365.com",
                "live.com",
                "microsoftonline.com",
                "microsoftonline.us",
                "microsoftonline.de",
                "microsoftonline.cn",
                "microsoftonline-p.com",
                "microsoftonline-p.net",
                "autologon.microsoftazuread-sso.com",
                "b2clogin.com",
                "b2clogin.cn",
                "b2clogin.us",
                "ciamlogin.com",
                "office.com",
                "office365.com",
                "outlook.com",
                "sharepoint.com",
                "onenote.com",
                "msauth.net",
                "msftauth.net",
                "msauthimages.net",
                "msftauthimages.net",
                "msidentity.com",
                "msftidentity.com",
                "msocdn.com",
                "msocsp.com",
                "sfx.ms",
                "windows.net",
                "azure.com",
                "xbox.com",
                "xboxlive.com",
                "bing.com",
                "msn.com",
                "okta.com",
                "oktacdn.com",
                "oktapreview.com",
                "okta-emea.com",
                "auth0.com",
                "duosecurity.com",
                "onelogin.com",
                "pingidentity.com",
                "pingone.com",
                "awsapps.com",
                "appleid.cdn-apple.com",
                "gsa.apple.com",
                "gds.google.com",
                "stripe.com",
                "paypal.com",
                "paypalobjects.com",
            ]
            .iter()
            .any(|d| Self::host_matches_rule(&lower, d))
    }

    fn is_auth_popup_host_lower(lower: &str) -> bool {
        matches!(
            lower,
            "accounts.google.com"
                | "accounts.youtube.com"
                | "gds.google.com"
                | "appleid.apple.com"
                | "idmsa.apple.com"
                | "login.live.com"
                | "account.live.com"
                | "login.microsoftonline.com"
                | "login.microsoftonline.us"
                | "login.partner.microsoftonline.cn"
                | "login.microsoft.com"
                | "account.microsoft.com"
                | "login.windows.net"
                | "sts.windows.net"
                | "login.xboxlive.com"
                | "sisu.xboxlive.com"
                | "fpt.live.com"
                | "www.facebook.com"
                | "m.facebook.com"
                | "access.line.me"
                | "id.zalo.me"
                | "github.com"
                | "discord.com"
                | "steamcommunity.com"
        ) || lower.ends_with(".accounts.google.com")
            || lower.ends_with(".login.microsoftonline.com")
            || [
                "b2clogin.com",
                "b2clogin.us",
                "ciamlogin.com",
                "okta.com",
                "oktapreview.com",
                "okta-emea.com",
                "auth0.com",
                "onelogin.com",
                "pingidentity.com",
                "pingone.com",
                "duosecurity.com",
            ]
            .iter()
            .any(|d| Self::host_matches_rule(lower, d))
    }

    pub fn is_auth_popup_host(host: Option<&str>) -> bool {
        let Some(h) = host else {
            return false;
        };
        let lower = h.trim().trim_end_matches('.').to_ascii_lowercase();
        Self::is_auth_popup_host_lower(&lower)
    }

    fn is_oauth_or_login_path(url: &str) -> bool {
        let lower = url.trim().to_ascii_lowercase();
        let path_only = lower
            .split_once("://")
            .and_then(|(_, rest)| rest.find('/').map(|idx| &rest[idx..]))
            .map(|p| p.split(['?', '#']).next().unwrap_or(p))
            .unwrap_or("");
        [
            "/o/oauth",
            "/oauth",
            "/auth/",
            "/authorize",
            "/connect/authorize",
            "/dialog/oauth",
            "/account/login",
            "/signin",
            "/sign-in",
            "/servicelogin",
            "/login",
            "/log-in",
            "/sso",
            "/federated",
            "/v3/signin",
            "/wsfed",
            "/saml",
            "/adfs/",
            "/ppsecure/",
            "/me.srf",
            "/consent/",
            "/proofs/",
            "/oidc",
            "/openid",
            "/idp/",
            "/realms/",
            "/webauthn",
            "/passkey",
            "/fido",
            "/session/new",
            "/checkoutnow",
        ]
        .iter()
        .any(|marker| path_only.contains(marker))
    }

    pub fn should_allow_native_popup(
        popup_url: &str,
        opener_host: Option<&str>,
        has_explicit_size: bool,
    ) -> bool {
        let trimmed = popup_url.trim();
        let is_blank = trimmed.is_empty() || trimmed.eq_ignore_ascii_case("about:blank");
        if is_blank {
            return has_explicit_size && Self::is_auth_exempt_host(opener_host);
        }
        let Some(popup_host) = extract_host(trimmed) else {
            return false;
        };
        if matches!(
            popup_host.to_ascii_lowercase().as_str(),
            "www.facebook.com" | "m.facebook.com" | "github.com" | "discord.com" | "steamcommunity.com"
        ) {
            return Self::is_oauth_or_login_path(trimmed);
        }
        if Self::is_auth_popup_host(Some(popup_host.as_str())) {
            return has_explicit_size || Self::is_oauth_or_login_path(trimmed);
        }
        has_explicit_size && Self::is_oauth_or_login_path(trimmed)
    }

    fn is_core_auth_or_challenge_host(host: Option<&str>) -> bool {
        host.is_some_and(|h| {
            let lower = h.trim().trim_end_matches('.').to_ascii_lowercase();
            Self::is_auth_popup_host_lower(&lower)
                || [
                    "challenges.cloudflare.com",
                    "arkoselabs.com",
                    "funcaptcha.com",
                    "hcaptcha.com",
                    "recaptcha.net",
                    "msauth.net",
                    "msftauth.net",
                    "msauthimages.net",
                    "msftauthimages.net",
                    "msidentity.com",
                    "msftidentity.com",
                    "oktacdn.com",
                    "appleid.cdn-apple.com",
                ]
                .iter()
                .any(|d| Self::host_matches_rule(&lower, d))
        })
    }

    fn next_cache_tmp_path(filters_dir: &Path) -> PathBuf {
        let seq = CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        filters_dir.join(format!(
            "{FILTER_CACHE_FILENAME}.{}.{seq}.tmp",
            std::process::id()
        ))
    }

    /// Prevents EasyPrivacy/ABPVN rules from blocking YouTube playback heartbeats and
    /// BotGuard attestation endpoints (which triggers YouTube error `282054944`),
    /// while still allowing ad endpoints to be blocked.
    fn is_youtube_playback_exempt(&self, target_host: &str, path_query: &str) -> bool {
        let is_jnn = Self::host_matches_rule(target_host, "jnn-pa.googleapis.com");
        let is_google_root = target_host.eq_ignore_ascii_case("www.google.com");
        let is_youtube = !is_jnn
            && !is_google_root
            && (Self::host_matches_rule(target_host, "youtube.com")
                || Self::host_matches_rule(target_host, "youtube-nocookie.com")
                || Self::host_matches_rule(target_host, "youtubekids.com"));
        if !is_jnn && !is_google_root && !is_youtube {
            return false;
        }
        if self.host_in_domain_set(target_host) {
            return false;
        }
        if is_jnn {
            return true;
        }
        let lower = path_query.to_ascii_lowercase();
        if is_google_root {
            return lower.starts_with("/js/th/");
        }
        if lower.contains("/youtubei/v1/player/ad_break")
            || lower.contains("/youtubei/v1/ads/")
            || lower.contains("/api/stats/ads")
            || lower.contains("adformat=")
            || lower.contains("/get_midroll_info")
            || lower.contains("/pagead/")
        {
            return false;
        }
        [
            "/api/jnn/",
            "/api/stats/atr",
            "/api/stats/delayplay",
            "/api/stats/playback",
            "/api/stats/watchtime",
            "/api/stats/qoe",
            "/ad_companion",
            "/ptracking",
            "/youtubei/v1/log_event",
            "/youtubei/v1/att/",
            "/youtubei/v1/player",
            "/youtubei/v1/next",
            "/youtubei/v1/get_watch",
            "/generate_204",
        ]
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    }

    pub fn classify_netshield_host(
        &self,
        host: &str,
        mode: NetShieldMode,
    ) -> Option<NetShieldCategory> {
        self.classify_netshield_host_inner(host, mode, false)
    }

    fn classify_netshield_host_inner(
        &self,
        host: &str,
        mode: NetShieldMode,
        is_document: bool,
    ) -> Option<NetShieldCategory> {
        if mode == NetShieldMode::Off {
            return None;
        }
        let clean = normalize_netshield_host(host);
        self.classify_netshield_clean_host(&clean, mode, is_document)
    }

    fn classify_netshield_clean_host(
        &self,
        clean: &str,
        mode: NetShieldMode,
        is_document: bool,
    ) -> Option<NetShieldCategory> {
        if mode == NetShieldMode::Off || clean.is_empty() || is_loopback_netshield_host(clean) {
            return None;
        }

        if Self::set_matches_host(&self.malware_domain_set, clean) {
            return Some(NetShieldCategory::Malware);
        }
        if mode == NetShieldMode::MalwareOnly {
            return None;
        }

        if Self::is_core_auth_or_challenge_host(Some(clean))
            || Self::is_auth_exempt_host(Some(clean))
        {
            return None;
        }
        if Self::set_matches_host(&self.tracker_domain_set, clean) {
            return Some(NetShieldCategory::Tracker);
        }
        if Self::set_matches_host(&self.domain_set, clean) {
            return Some(NetShieldCategory::Ad);
        }
        if !is_document {
            if let Some(cat) = Self::classify_subdomain_label(clean) {
                return Some(cat);
            }
        }
        if let Some(engine) = self.engine.read().ok().and_then(|g| g.clone()) {
            let url = if clean.contains(':') {
                format!("https://[{clean}]/")
            } else {
                format!("https://{clean}/")
            };
            let req_type = if is_document { "document" } else { "other" };
            if let Ok(req) = adblock::request::Request::new(&url, &url, req_type, "get") {
                let res = engine.check_network_request(&req);
                if res.should_block() {
                    return Some(NetShieldCategory::Ad);
                }
            }
        }
        None
    }

    fn classify_blocked_url_category(
        &self,
        target_host: &str,
        path_query: &str,
    ) -> NetShieldCategory {
        if Self::set_matches_host(&self.tracker_domain_set, target_host) {
            return NetShieldCategory::Tracker;
        }
        if Self::set_matches_host(&self.domain_set, target_host) {
            return NetShieldCategory::Ad;
        }
        if let Some(cat) = Self::classify_subdomain_label(target_host) {
            return cat;
        }
        if [
            "track",
            "pixel",
            "beacon",
            "telemetry",
            "collect",
            "analytics",
            "metric",
            "fingerprint",
            "sync",
            "gtm",
            "fbevents",
        ]
        .iter()
        .any(|kw| contains_ascii_ignore_case(path_query, kw))
        {
            NetShieldCategory::Tracker
        } else {
            NetShieldCategory::Ad
        }
    }

    fn evaluate_request(
        &self,
        raw_url: &str,
        page_host: Option<&str>,
        disabled_hosts: &HashSet<String>,
        apply_third_party_patterns: bool,
        request_type: &str,
        method: &str,
    ) -> (bool, Option<NetShieldCategory>) {
        let Some(target_host) = extract_host(raw_url) else {
            return (false, None);
        };
        let clean_target = normalize_netshield_host(&target_host);
        if is_loopback_netshield_host(&clean_target) {
            return (false, None);
        }

        let mode = self.netshield_mode();
        if mode != NetShieldMode::Off
            && self.classify_netshield_clean_host(&clean_target, NetShieldMode::MalwareOnly, false)
                == Some(NetShieldCategory::Malware)
        {
            return (true, Some(NetShieldCategory::Malware));
        }

        if Self::is_host_disabled(page_host, disabled_hosts) {
            // Respect per-site Shield disable (MalwareOnly was already checked above).
            return (false, None);
        }

        if Self::is_auth_exempt_host(page_host) {
            return (false, None);
        }

        let path_query = extract_path_and_query(raw_url);
        if Self::is_core_auth_or_challenge_host(Some(&target_host))
            || self.is_youtube_playback_exempt(&target_host, path_query)
        {
            return (false, None);
        }

        let tag_netshield = mode == NetShieldMode::AdsTrackersMalware;

        if let Some(engine) = self.engine.read().ok().and_then(|g| g.clone()) {
            let source_url = page_host
                .map(|h| format!("https://{h}/"))
                .unwrap_or_default();
            if let Ok(req) = adblock::request::Request::new(raw_url, &source_url, request_type, method)
            {
                let res = engine.check_network_request(&req);
                if res.should_block() {
                    let cat = tag_netshield.then(|| {
                        self.classify_blocked_url_category(&target_host, path_query)
                    });
                    return (true, cat);
                }
                if res.exception.is_some() {
                    return (false, None);
                }
            }
        }

        if Self::is_auth_exempt_host(Some(&target_host)) {
            return (false, None);
        }

        if request_type != "document" {
            if Self::set_matches_host(&self.tracker_domain_set, &target_host) {
                return (
                    true,
                    tag_netshield.then_some(NetShieldCategory::Tracker),
                );
            }

            if self.host_in_domain_set(&target_host) {
                return (true, tag_netshield.then_some(NetShieldCategory::Ad));
            }

            if let Some(sub_cat) = Self::classify_subdomain_label(&target_host) {
                return (true, tag_netshield.then_some(sub_cat));
            }

            let is_third_party = page_host.is_some_and(|ph| Self::is_third_party(&target_host, ph));

            if path_query != "/" {
                let path_lower: std::borrow::Cow<'_, str> =
                    if path_query.bytes().any(|b| b.is_ascii_uppercase()) {
                        std::borrow::Cow::Owned(path_query.to_ascii_lowercase())
                    } else {
                        std::borrow::Cow::Borrowed(path_query)
                    };
                if BLOCKED_URL_PATTERNS
                    .iter()
                    .any(|&pat| path_lower.contains(pat))
                {
                    let cat = tag_netshield
                        .then(|| self.classify_blocked_url_category(&target_host, path_query));
                    return (true, cat);
                }

                if apply_third_party_patterns
                    && is_third_party
                    && BLOCKED_THIRD_PARTY_PATTERNS
                        .iter()
                        .any(|&pat| path_lower.contains(pat))
                {
                    let cat = tag_netshield
                        .then(|| self.classify_blocked_url_category(&target_host, path_query));
                    return (true, cat);
                }
            }
        }

        (false, None)
    }

    pub fn evaluate_url_with_context(
        &self,
        raw_url: &str,
        page_host: Option<&str>,
        disabled_hosts: &HashSet<String>,
        request_type: &str,
        method: &str,
    ) -> (bool, Option<NetShieldCategory>) {
        self.evaluate_request(raw_url, page_host, disabled_hosts, true, request_type, method)
    }

    fn should_block_request(
        &self,
        raw_url: &str,
        page_host: Option<&str>,
        disabled_hosts: &HashSet<String>,
        apply_third_party_patterns: bool,
        request_type: &str,
        method: &str,
    ) -> bool {
        self.evaluate_request(
            raw_url,
            page_host,
            disabled_hosts,
            apply_third_party_patterns,
            request_type,
            method,
        )
        .0
    }

    pub fn should_block_url_with_context(
        &self,
        raw_url: &str,
        page_host: Option<&str>,
        disabled_hosts: &HashSet<String>,
        request_type: &str,
        method: &str,
    ) -> bool {
        self.should_block_request(raw_url, page_host, disabled_hosts, true, request_type, method)
    }

    pub fn should_block_url(
        &self,
        raw_url: &str,
        page_host: Option<&str>,
        disabled_hosts: &HashSet<String>,
    ) -> bool {
        self.should_block_request(raw_url, page_host, disabled_hosts, true, "other", "get")
    }

    pub fn should_block_navigation(
        &self,
        nav_url: &str,
        tab_host: Option<&str>,
        disabled_hosts: &HashSet<String>,
    ) -> bool {
        let target_host = extract_host(nav_url);
        let mode = self.netshield_mode();
        if mode != NetShieldMode::Off
            && target_host.as_deref().is_some_and(|th| {
                self.classify_netshield_host(th, NetShieldMode::MalwareOnly)
                    == Some(NetShieldCategory::Malware)
            })
        {
            return true;
        }
        if Self::is_host_disabled(tab_host, disabled_hosts)
            || Self::is_host_disabled(target_host.as_deref(), disabled_hosts)
        {
            if mode == NetShieldMode::AdsTrackersMalware {
                if let Some(th) = target_host.as_deref() {
                    if self
                        .classify_netshield_host_inner(th, NetShieldMode::AdsTrackersMalware, true)
                        .is_some()
                    {
                        return true;
                    }
                }
            }
            return false;
        }
        self.should_block_request(nav_url, tab_host, disabled_hosts, false, "document", "get")
    }

    pub fn cosmetic_css_for_url(
        &self,
        page_url: &str,
        disabled_hosts: &HashSet<String>,
    ) -> Option<String> {
        let trimmed = page_url.trim();
        let is_http = trimmed.get(..7).is_some_and(|s| s.eq_ignore_ascii_case("http://"))
            || trimmed.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("https://"));
        if !is_http {
            return None;
        }
        let host = extract_host(trimmed)?;
        let is_youtube = Self::host_matches_rule(&host, "youtube.com")
            || Self::host_matches_rule(&host, "youtube-nocookie.com")
            || Self::host_matches_rule(&host, "youtubekids.com");
        if is_youtube
            || Self::is_host_disabled(Some(&host), disabled_hosts)
            || Self::is_auth_exempt_host(Some(&host))
        {
            return None;
        }

        let engine = self.engine.read().ok().and_then(|g| g.clone())?;
        let resources = engine.url_cosmetic_resources(trimmed);

        fn has_balanced_parens(s: &str) -> bool {
            let mut depth: i32 = 0;
            let mut quote: Option<char> = None;
            let mut escaped = false;
            for ch in s.chars() {
                if escaped {
                    escaped = false;
                    continue;
                }
                if ch == '\\' && quote.is_some() {
                    escaped = true;
                    continue;
                }
                if let Some(q) = quote {
                    if ch == q {
                        quote = None;
                    }
                    continue;
                }
                match ch {
                    '\'' | '"' => quote = Some(ch),
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth < 0 {
                            return false;
                        }
                    }
                    _ => {}
                }
            }
            depth == 0 && quote.is_none()
        }

        let mut is_batchable: Vec<String> = Vec::new();
        let mut standalone: Vec<String> = Vec::new();
        for s in resources.hide_selectors {
            let t = s.trim();
            if t.is_empty()
                || t.contains(['{', '}', '\0', '\r', '\n', '\\'])
                || t.contains("/*")
                || !has_balanced_parens(t)
            {
                continue;
            }
            // CSS Selectors Level 4 forbids pseudo-elements (::before, ::after, etc.) inside :is().
            if t.contains("::") {
                standalone.push(t.to_string());
            } else {
                is_batchable.push(t.to_string());
            }
        }
        is_batchable.sort();
        standalone.sort();

        let mut css = String::new();
        for chunk in is_batchable.chunks(64) {
            // Wrap in forgiving `:is(...)` so one unsupported selector cannot invalidate the other 63.
            css.push_str(":is(");
            css.push_str(&chunk.join(", "));
            css.push_str(") { display: none !important; visibility: hidden !important; height: 0 !important; min-height: 0 !important; pointer-events: none !important; }\n");
        }
        for sel in standalone {
            css.push_str(&sel);
            css.push_str(" { display: none !important; visibility: hidden !important; height: 0 !important; min-height: 0 !important; pointer-events: none !important; }\n");
        }

        fn is_safe_cosmetic_style(style: &str) -> bool {
            if style.is_empty()
                || style.contains(['{', '}', '\0', '\r', '\n', '\\'])
                || style.contains("/*")
            {
                return false;
            }
            let lower = style.to_ascii_lowercase();
            if lower.contains("url(")
                || lower.contains("image-set(")
                || lower.contains("src(")
                || lower.contains("@import")
                || lower.contains("expression(")
                || lower.contains("javascript:")
            {
                return false;
            }
            let mut has_decl = false;
            for decl in style.split(';') {
                let d = decl.trim();
                if d.is_empty() {
                    continue;
                }
                let Some((prop, val)) = d.split_once(':') else {
                    return false;
                };
                let prop_l = prop.trim().to_ascii_lowercase();
                let val_t = val.trim();
                if val_t.is_empty() {
                    return false;
                }
                if !matches!(
                    prop_l.as_str(),
                    "display"
                        | "visibility"
                        | "opacity"
                        | "height"
                        | "min-height"
                        | "max-height"
                        | "width"
                        | "min-width"
                        | "max-width"
                        | "overflow"
                        | "overflow-x"
                        | "overflow-y"
                        | "pointer-events"
                        | "position"
                        | "z-index"
                        | "margin"
                        | "padding"
                        | "top"
                        | "left"
                        | "right"
                        | "bottom"
                        | "color"
                        | "background-color"
                ) {
                    return false;
                }
                has_decl = true;
            }
            has_decl
        }

        let mut action_rules: Vec<String> = resources
            .procedural_actions
            .into_iter()
            .filter_map(|raw| {
                let parsed: adblock::cosmetic_filter_cache::ProceduralOrActionFilter =
                    serde_json::from_str(&raw).ok()?;
                let (sel, style) = parsed.as_css()?;
                let sel_t = sel.trim();
                let style_t = style.trim();
                if sel_t.is_empty()
                    || sel_t.contains(['{', '}', '\0', '\r', '\n', '\\'])
                    || sel_t.contains("/*")
                    || !has_balanced_parens(sel_t)
                    || !is_safe_cosmetic_style(style_t)
                {
                    None
                } else {
                    Some(format!("{sel_t} {{ {style_t} }}\n"))
                }
            })
            .collect();
        action_rules.sort();
        for rule in action_rules {
            css.push_str(&rule);
        }

        (!css.is_empty()).then_some(css)
    }

    pub fn build_cosmetic_injection_script(
        &self,
        page_url: &str,
        disabled_hosts: &HashSet<String>,
    ) -> Option<String> {
        let css = self.cosmetic_css_for_url(page_url, disabled_hosts)?;
        let css_json = serde_json::to_string(&css).ok()?;
        Some(format!(
            "(function(){{try{{var r=document.head||document.documentElement;if(!r)return;var s=document.getElementById('__velo_adblock_cosmetic');if(!s){{s=document.createElement('style');s.id='__velo_adblock_cosmetic';r.appendChild(s);}}var c={css_json};if(s.textContent!==c){{s.textContent=c;}}}}catch(_){{}}}})();"
        ))
    }

    /// Built-in YouTube-only ad-payload pruning and anti-adblock neutralization scriptlet.
    /// Scoped strictly to YouTube hosts (excluding auth hosts) before touching any JS APIs so
    /// all other websites retain 100% native browser prototypes.
    pub fn build_youtube_adblock_script(&self, shield_enabled: bool) -> &'static str {
        if !shield_enabled {
            return "/* TPT YouTube Adblock scriptlet paused */";
        }

        r##"(function() {
    let host = ((window.location && window.location.hostname) || '').toLowerCase();
    if (!host) {
        try {
            let win = window;
            for (let i = 0; i < 4 && !host && win && win.parent && win.parent !== win; i++) {
                win = win.parent;
                host = ((win.location && win.location.hostname) || '').toLowerCase();
            }
        } catch (_) {}
    }
    const isAuthHost = /^(accounts|myaccount|ogs|studio)\.(google|youtube)\.com$/i.test(host) || host.endsWith('.accounts.google.com');
    const isYouTube = /(^|\.)(youtube\.com|youtube-nocookie\.com|youtubekids\.com)$/i.test(host);
    if (!isYouTube || isAuthHost) return;

    const hasOwn = Object.prototype.hasOwnProperty;
    const fnToString = Function.prototype.toString;
    const origJsonParse = JSON.parse;
    const origJsonStringify = JSON.stringify;
    const origThen = (window.Promise && Promise.prototype && typeof Promise.prototype.then === 'function')
        ? Promise.prototype.then
        : null;
    const noop = function() {};
    const prunedObjects = typeof WeakSet === 'function' ? new WeakSet() : null;

    try {
        if (window.google_ad_status === undefined) {
            window.google_ad_status = 1;
        }
    } catch (_) {}

    function prunePlayerObj(obj, includePlayerAds) {
        try {
            if (!obj || typeof obj !== 'object') return;
            if (hasOwn.call(obj, 'adPlacements')) {
                try { delete obj.adPlacements; } catch (_) {}
            }
            if (includePlayerAds && hasOwn.call(obj, 'playerAds')) {
                try { delete obj.playerAds; } catch (_) {}
            }
            if (hasOwn.call(obj, 'adSlots')) {
                try { delete obj.adSlots; } catch (_) {}
            }
        } catch (_) {}
    }

    function pruneReelEntries(entries) {
        try {
            if (!Array.isArray(entries)) return;
            for (let i = entries.length - 1; i >= 0; i--) {
                const entry = entries[i];
                if (entry && entry.command && entry.command.reelWatchEndpoint && entry.command.reelWatchEndpoint.adClientParams && entry.command.reelWatchEndpoint.adClientParams.isAd) {
                    entries.splice(i, 1);
                }
            }
        } catch (_) {}
    }

    function pruneContainer(obj, includePlayerAds) {
        if (!obj || typeof obj !== 'object') return;
        prunePlayerObj(obj, includePlayerAds);
        if (obj.playerResponse && typeof obj.playerResponse === 'object') {
            prunePlayerObj(obj.playerResponse, includePlayerAds);
        }
        const prefetched = obj.endpoint && obj.endpoint.watchEndpoint
            && obj.endpoint.watchEndpoint.unserializedPrefetchData
            && obj.endpoint.watchEndpoint.unserializedPrefetchData.playerResponse;
        if (prefetched && typeof prefetched === 'object') {
            prunePlayerObj(prefetched, true);
        }
        if (Array.isArray(obj.entries)) {
            pruneReelEntries(obj.entries);
        }
        if (obj.reelWatchSequenceResponse && Array.isArray(obj.reelWatchSequenceResponse.entries)) {
            pruneReelEntries(obj.reelWatchSequenceResponse.entries);
        }
    }

    function pruneYouTubeAds(data, includePlayerAds) {
        try {
            if (!data || typeof data !== 'object') return data;
            if (prunedObjects && prunedObjects.has(data)) return data;
            if (Array.isArray(data)) {
                const limit = Math.min(data.length, 16);
                for (let i = 0; i < limit; i++) {
                    pruneContainer(data[i], includePlayerAds);
                }
            } else {
                pruneContainer(data, includePlayerAds);
            }
            if (prunedObjects) prunedObjects.add(data);
        } catch (_) {}
        return data;
    }

    function replaceAdKeysInText(text) {
        if (typeof text !== 'string') return text;
        if (!text.includes('"adPlacements"') && !text.includes('"adSlots"')) return text;
        return text.replace(/"adPlacements"/g, '"no_ads"').replace(/"adSlots"/g, '"no_ads"');
    }

    function interceptGlobal(name, includePlayerAds) {
        try {
            let current = hasOwn.call(window, name) ? pruneYouTubeAds(window[name], includePlayerAds) : undefined;
            const desc = Object.getOwnPropertyDescriptor(window, name);
            if (desc && desc.configurable === false) return;
            Object.defineProperty(window, name, {
                configurable: true,
                enumerable: true,
                get: function() {
                    return current;
                },
                set: function(val) {
                    current = pruneYouTubeAds(val, includePlayerAds);
                }
            });
        } catch (_) {}
    }

    interceptGlobal('ytInitialPlayerResponse', true);
    interceptGlobal('playerResponse', false);

    function isPlayerOrWatchUrl(u) {
        return typeof u === 'string' && /(?:\/youtubei\/v1\/(?:player|get_watch)(?:\?|$)|\/(?:watch|playlist)\?)/i.test(u);
    }

    function isResolveUrl(u) {
        return typeof u === 'string' && /\/youtubei\/v1\/navigation\/resolve_url(?:\?|$)/i.test(u);
    }

    function isReelSeqUrl(u) {
        return typeof u === 'string' && /\/youtubei\/v1\/reel\/reel_watch_sequence(?:\?|$)/i.test(u);
    }

    const origReqUrlGet = (typeof Request === 'function' && Request.prototype)
        ? (Object.getOwnPropertyDescriptor(Request.prototype, 'url') || {}).get
        : null;
    function getRealRequestUrl(input) {
        try {
            if (typeof input === 'string') return input;
            if (input && typeof input === 'object') {
                if (typeof origReqUrlGet === 'function') {
                    try {
                        const realUrl = origReqUrlGet.call(input);
                        if (typeof realUrl === 'string') return realUrl;
                    } catch (_) {}
                }
                if (typeof input.url === 'string') return input.url;
            }
            return String(input || '');
        } catch (_) {
            return '';
        }
    }

    let hookedFetch = null;
    try {
        if (typeof window.fetch === 'function' && origThen) {
            hookedFetch = new Proxy(window.fetch, {
                apply: function(target, thisArg, argArray) {
                    let reqUrl = '';
                    try {
                        const input = argArray && argArray[0];
                        reqUrl = getRealRequestUrl(input);
                    } catch (_) {}
                    const isHttpOrRel = /^(?:https?:\/\/|\/)/i.test(reqUrl);
                    const isPlayer = isHttpOrRel && isPlayerOrWatchUrl(reqUrl);
                    const isResolve = isHttpOrRel && !isPlayer && isResolveUrl(reqUrl);
                    const isReel = isHttpOrRel && !isPlayer && !isResolve && isReelSeqUrl(reqUrl);
                    const promise = Reflect.apply(target, thisArg, argArray);
                    if ((!isPlayer && !isResolve && !isReel) || !promise || typeof promise !== 'object') {
                        return promise;
                    }
                    return origThen.call(promise, function(resp) {
                        try {
                            if (!resp || !resp.ok || typeof resp.clone !== 'function') return resp;
                            const respUrl = typeof resp.url === 'string' ? resp.url : '';
                            if (!respUrl || !/^https?:\/\//i.test(respUrl)) return resp;
                            const ct = (resp.headers && typeof resp.headers.get === 'function')
                                ? (resp.headers.get('content-type') || '')
                                : '';
                            if (/(?:octet-stream|protobuf|video\/|audio\/|image\/)/i.test(ct)) return resp;
                            const cloned = resp.clone();
                            if (!cloned || typeof cloned.text !== 'function') return resp;
                            return origThen.call(cloned.text(), function(text) {
                                try {
                                    if (typeof text !== 'string' || !text) return resp;
                                    let modified = text;
                                    if (isPlayer) {
                                        modified = replaceAdKeysInText(text);
                                    } else if (isResolve) {
                                        if (text.includes('adPlacements') || text.includes('playerAds') || text.includes('adSlots')) {
                                            const parsed = origJsonParse(text);
                                            modified = origJsonStringify(pruneYouTubeAds(parsed, true));
                                        }
                                    } else if (isReel) {
                                        if (text.includes('adClientParams')) {
                                            const parsed = origJsonParse(text);
                                            modified = origJsonStringify(pruneYouTubeAds(parsed, false));
                                        }
                                    }
                                    if (modified === text) return resp;
                                    const hdrs = new Headers(resp.headers);
                                    hdrs.delete('content-length');
                                    hdrs.delete('content-encoding');
                                    const out = new Response(modified, {
                                        status: resp.status,
                                        statusText: resp.statusText,
                                        headers: hdrs
                                    });
                                    try {
                                        if (resp.url) Object.defineProperty(out, 'url', { value: resp.url });
                                        if (resp.type) Object.defineProperty(out, 'type', { value: resp.type });
                                        if (typeof resp.redirected === 'boolean') Object.defineProperty(out, 'redirected', { value: resp.redirected });
                                    } catch (_) {}
                                    return out;
                                } catch (_) {
                                    return resp;
                                }
                            }, function() {
                                return resp;
                            });
                        } catch (_) {
                            return resp;
                        }
                    });
                }
            });
            window.fetch = hookedFetch;
        }
    } catch (_) {}

    try {
        if (typeof XMLHttpRequest === 'function' && XMLHttpRequest.prototype) {
            if (typeof XMLHttpRequest.prototype.open === 'function') {
                XMLHttpRequest.prototype.open = new Proxy(XMLHttpRequest.prototype.open, {
                    apply: function(target, thisArg, argArray) {
                        try {
                            if (thisArg && argArray && argArray.length >= 2) {
                                thisArg.__tptUrl = String(argArray[1] || '');
                            }
                        } catch (_) {}
                        return Reflect.apply(target, thisArg, argArray);
                    }
                });
            }
            const rtDesc = Object.getOwnPropertyDescriptor(XMLHttpRequest.prototype, 'responseText');
            if (rtDesc && typeof rtDesc.get === 'function' && rtDesc.configurable) {
                Object.defineProperty(XMLHttpRequest.prototype, 'responseText', {
                    configurable: true,
                    enumerable: rtDesc.enumerable,
                    get: new Proxy(rtDesc.get, {
                        apply: function(target, thisArg, argArray) {
                            const val = Reflect.apply(target, thisArg, argArray);
                            try {
                                const openUrl = (thisArg && thisArg.__tptUrl) || '';
                                const respUrl = (thisArg && typeof thisArg.responseURL === 'string') ? thisArg.responseURL : '';
                                if (thisArg && !/^(?:data|blob):/i.test(openUrl) && !/^(?:data|blob):/i.test(respUrl) && isPlayerOrWatchUrl(openUrl) && typeof val === 'string') {
                                    return replaceAdKeysInText(val);
                                }
                            } catch (_) {}
                            return val;
                        }
                    })
                });
            }
            const rDesc = Object.getOwnPropertyDescriptor(XMLHttpRequest.prototype, 'response');
            if (rDesc && typeof rDesc.get === 'function' && rDesc.configurable) {
                Object.defineProperty(XMLHttpRequest.prototype, 'response', {
                    configurable: true,
                    enumerable: rDesc.enumerable,
                    get: new Proxy(rDesc.get, {
                        apply: function(target, thisArg, argArray) {
                            const val = Reflect.apply(target, thisArg, argArray);
                            try {
                                const openUrl = (thisArg && thisArg.__tptUrl) || '';
                                const respUrl = (thisArg && typeof thisArg.responseURL === 'string') ? thisArg.responseURL : '';
                                if (thisArg && !/^(?:data|blob):/i.test(openUrl) && !/^(?:data|blob):/i.test(respUrl) && isPlayerOrWatchUrl(openUrl)) {
                                    if (typeof val === 'string') {
                                        return replaceAdKeysInText(val);
                                    }
                                    if (val && typeof val === 'object') {
                                        return pruneYouTubeAds(val, false);
                                    }
                                }
                            } catch (_) {}
                            return val;
                        }
                    })
                });
            }
        }
    } catch (_) {}

    try {
        if (typeof Node === 'function' && Node.prototype && typeof Node.prototype.appendChild === 'function') {
            Node.prototype.appendChild = new Proxy(Node.prototype.appendChild, {
                apply: function(target, thisArg, argArray) {
                    const ret = Reflect.apply(target, thisArg, argArray);
                    try {
                        const child = argArray && argArray[0];
                        const childSrc = child && child.tagName === 'IFRAME' ? String(child.src || '') : '';
                        if (hookedFetch && child && child.tagName === 'IFRAME' && child.contentWindow && (!childSrc || childSrc === 'about:blank')) {
                            child.contentWindow.fetch = hookedFetch;
                            if (typeof window.Request === 'function') {
                                child.contentWindow.Request = window.Request;
                            }
                        }
                    } catch (_) {}
                    return ret;
                }
            });
        }
    } catch (_) {}

    try {
        if (typeof window.setTimeout === 'function') {
            window.setTimeout = new Proxy(window.setTimeout, {
                apply: function(target, thisArg, argArray) {
                    try {
                        if (argArray && argArray.length >= 2 && Number(argArray[1]) === 17000 && typeof argArray[0] === 'function' && fnToString.call(argArray[0]).includes('[native code]')) {
                            argArray[1] = 1;
                        }
                    } catch (_) {}
                    return Reflect.apply(target, thisArg, argArray);
                }
            });
        }
    } catch (_) {}

    try {
        if (origThen) {
            const safeThenFns = typeof WeakSet === 'function' ? new WeakSet() : null;
            const isAbnormalityFn = (fn) => {
                if (typeof fn !== 'function') return false;
                if (safeThenFns && safeThenFns.has(fn)) return false;
                const bad = fnToString.call(fn).includes('onAbnormalityDetected');
                if (!bad && safeThenFns) safeThenFns.add(fn);
                return bad;
            };
            Promise.prototype.then = new Proxy(origThen, {
                apply: function(target, thisArg, argArray) {
                    try {
                        if (argArray) {
                            if (isAbnormalityFn(argArray[0])) {
                                argArray[0] = noop;
                            }
                            if (isAbnormalityFn(argArray[1])) {
                                argArray[1] = noop;
                            }
                        }
                    } catch (_) {}
                    return Reflect.apply(target, thisArg, argArray);
                }
            });
        }
    } catch (_) {}

    function isPremiumOrTv() {
        try {
            const topbar = window.ytInitialData && window.ytInitialData.topbar && window.ytInitialData.topbar.desktopTopbarRenderer;
            const iconType = topbar && topbar.logo && topbar.logo.topbarLogoRenderer && topbar.logo.topbarLogoRenderer.iconImage && topbar.logo.topbarLogoRenderer.iconImage.iconType;
            if (iconType === 'YOUTUBE_PREMIUM_LOGO') return true;
            const masthead = document.getElementById('masthead');
            const logoType = masthead && masthead.getAttribute && masthead.getAttribute('logo-type');
            if (logoType === 'YOUTUBE_PREMIUM_LOGO') return true;
            if (window.location && window.location.href && window.location.href.startsWith('https://www.youtube.com/tv#/')) return true;
        } catch (_) {}
        return false;
    }

    const tagRe = /(?:adunit|channel|oaeb|eafg|yaf4)/;
    const stripTagRe = /; (?:adunit|channel|oaeb|eafg|yaf4)\b/g;
    let cachedBaseUa = null;

    function getBaseUa() {
        try {
            const ua = window.ytcfg && window.ytcfg.data_ && window.ytcfg.data_.INNERTUBE_CONTEXT
                && window.ytcfg.data_.INNERTUBE_CONTEXT.client
                && window.ytcfg.data_.INNERTUBE_CONTEXT.client.userAgent;
            if (typeof ua === 'string' && ua) {
                const clean = ua.replace(stripTagRe, '');
                cachedBaseUa = clean;
                return clean;
            }
        } catch (_) {}
        return cachedBaseUa;
    }

    function applyUaTag(tag) {
        try {
            const client = window.ytcfg && window.ytcfg.data_ && window.ytcfg.data_.INNERTUBE_CONTEXT
                && window.ytcfg.data_.INNERTUBE_CONTEXT.client;
            const base = getBaseUa();
            if (!client || typeof base !== 'string') return;
            if (tag) {
                const m = base.match(/Mozilla\/5\.0 \([^)]+/);
                client.userAgent = m ? base.replace(m[0], m[0] + '; ' + tag) : base;
            } else {
                client.userAgent = base;
            }
        } catch (_) {}
    }

    try {
        if (typeof JSON !== 'undefined' && typeof origJsonStringify === 'function') {
            JSON.stringify = new Proxy(origJsonStringify, {
                apply: function(target, thisArg, argArray) {
                    try {
                        const obj = argArray && argArray[0];
                        if (obj && typeof obj === 'object' && !isPremiumOrTv()) {
                            const ctx = obj.context;
                            const client = ctx && ctx.client;
                            const ua = client && typeof client.userAgent === 'string' ? client.userAgent : '';
                            if (obj.attestationRequest && ua) {
                                if (ua.includes('channel') && client.clientName === 'WEB') {
                                    client.clientScreen = 'CHANNEL';
                                }
                                if (ua.includes('oaeb')) {
                                    obj.params = 'oAEBogYBLg';
                                }
                                if (ua.includes('eafg')) {
                                    obj.params = 'eAFgAQ';
                                }
                                const cpc = obj.playbackContext && obj.playbackContext.contentPlaybackContext;
                                if (tagRe.test(ua) && cpc && typeof cpc.referer === 'string') {
                                    cpc.referer = cpc.referer.replace(/(?:#reloadxhr)?$/, '#reloadxhr');
                                }
                            }
                            if (obj.createCommentParams && ua) {
                                client.userAgent = ua.replace(stripTagRe, '');
                            }
                            if (obj.serializedThirdPartyEmbedConfig && ua) {
                                if (ua.includes('channel') && client.clientName === 'WEB_EMBEDDED_PLAYER') {
                                    client.clientScreen = 'CHANNEL';
                                }
                                if (ua.includes('eafg')) {
                                    obj.params = 'eAFgAQ';
                                }
                            }
                            if (ctx && ctx.thirdParty && ctx.thirdParty.embeddedPlayerContext && /(?:channel|eafg|yaf4)/.test(ua)) {
                                const cpc = obj.playbackContext && obj.playbackContext.contentPlaybackContext;
                                if (cpc && typeof cpc.referer === 'string') {
                                    cpc.referer = cpc.referer.replace(/(?:#reloadxhr)?$/, '#reloadxhr');
                                }
                            }
                        }
                    } catch (_) {}
                    return Reflect.apply(target, thisArg, argArray);
                }
            });
        }
    } catch (_) {}

    function defaultQueue() {
        const href = (window.location && window.location.href) || '';
        return href.startsWith('https://www.youtube.com/embed/')
            ? ['eafg', 'channel']
            : ['eafg', 'oaeb', 'channel'];
    }

    let queue = defaultQueue();
    let activeTag = '';
    let currentVideoId = '';
    let exhaustedVideoId = '';
    let cleanFallbackDoneFor = '';
    let reloadPending = false;
    let lastRecoveryAt = 0;
    let deferredEvalTimer = null;
    const handledResponses = typeof WeakSet === 'function' ? new WeakSet() : null;

    function resetRecoveryState() {
        queue = defaultQueue();
        activeTag = '';
        currentVideoId = '';
        exhaustedVideoId = '';
        cleanFallbackDoneFor = '';
        reloadPending = false;
        if (deferredEvalTimer) {
            clearTimeout(deferredEvalTimer);
            deferredEvalTimer = null;
        }
        applyUaTag('');
    }

    function advanceTag(videoId) {
        if (!activeTag) {
            activeTag = queue.shift() || '';
        } else {
            queue = queue.filter(function(item) { return item !== activeTag; });
            activeTag = queue.shift() || '';
        }
        applyUaTag(activeTag);
        if (!activeTag) {
            if (cleanFallbackDoneFor !== videoId) {
                cleanFallbackDoneFor = videoId;
                return true;
            }
            exhaustedVideoId = videoId;
            return false;
        }
        return true;
    }

    function getPlayerSnapshot() {
        const player = document.getElementById('movie_player');
        if (!player) return null;
        return {
            player: player,
            response: typeof player.getPlayerResponse === 'function' ? player.getPlayerResponse() : null,
            stats: typeof player.getStatsForNerds === 'function' ? player.getStatsForNerds() : null,
            progress: typeof player.getProgressState === 'function' ? player.getProgressState() : null,
            buffer: typeof player.getPlayerStateObject === 'function' && player.getPlayerStateObject()
                ? Boolean(player.getPlayerStateObject().isBuffering)
                : false
        };
    }

    function isStalled(buffering, stats, remaining) {
        return Boolean(
            buffering
            && stats
            && stats.buffer_health_seconds === '0.00 s'
            && stats.resolution === '0x0'
            && remaining.length > 0
        );
    }

    function markStallPending() {
        try {
            if (isPremiumOrTv() || reloadPending) return;
            const snap = getPlayerSnapshot();
            if (!snap) return;
            if (isStalled(snap.buffer, snap.stats, queue)) {
                const playbackUrl = snap.response
                    && snap.response.playbackTracking
                    && snap.response.playbackTracking.videostatsPlaybackUrl
                    && snap.response.playbackTracking.videostatsPlaybackUrl.baseUrl;
                if (typeof playbackUrl === 'string' && playbackUrl.includes('reloadxhr') && queue.length > 0 && activeTag) {
                    queue = queue.filter(function(item) { return item !== activeTag; });
                }
                reloadPending = true;
            }
        } catch (_) {}
    }

    try {
        if (typeof Map === 'function' && Map.prototype && typeof Map.prototype.has === 'function') {
            Map.prototype.has = new Proxy(Map.prototype.has, {
                apply: function(target, thisArg, argArray) {
                    if (argArray && argArray[0] === 'onSnackbarMessage' && !reloadPending) {
                        markStallPending();
                    }
                    return Reflect.apply(target, thisArg, argArray);
                }
            });
        }
    } catch (_) {}

    function hasErrorText(str) {
        return typeof str === 'string' && (
            str.includes('https://support.google.com/youtube/answer/3037019')
            || str.includes('Something went wrong')
            || str.includes("This content isn't available")
            || str.includes('282054944')
        );
    }

    function checkDomErrorScreen() {
        try {
            const nodes = document.querySelectorAll('#error-screen, .ytp-error-content-wrap, .ytp-error-content-wrap-reason, .ytp-error-content-wrap-subreason, yt-player-error-message-renderer');
            for (let i = 0; i < nodes.length; i++) {
                const el = nodes[i];
                if (el.hasAttribute && el.hasAttribute('hidden')) continue;
                const rect = el.getBoundingClientRect ? el.getBoundingClientRect() : null;
                if (!rect || rect.height <= 0 || rect.width <= 0) continue;
                const txt = el.innerText || el.textContent;
                if (hasErrorText(txt)) {
                    return true;
                }
            }
        } catch (_) {}
        return false;
    }

    function evaluatePlayer() {
        try {
            if (isPremiumOrTv()) return;
            const href = (window.location && window.location.href) || '';
            if (!href.includes('/watch?') && !href.includes('/embed/')) {
                if (currentVideoId || activeTag) {
                    resetRecoveryState();
                }
                return;
            }
            const snap = getPlayerSnapshot();
            if (!snap) return;
            const player = snap.player;
            const response = snap.response;
            const stats = snap.stats;
            const progress = snap.progress;
            const buffer = snap.buffer;

            const searchParams = new URLSearchParams(window.location.search || '');
            const urlVideoId = searchParams.get('v') || '';
            const respVideoId = (response && response.videoDetails && response.videoDetails.videoId) || '';
            if (urlVideoId && respVideoId && urlVideoId !== respVideoId) {
                return;
            }
            const videoId = respVideoId || urlVideoId;
            if (!videoId) return;

            if (currentVideoId && currentVideoId !== videoId) {
                resetRecoveryState();
            }
            currentVideoId = videoId;

            if (stats && typeof stats.debug_info === 'string' && stats.debug_info.startsWith('SSAP, AD')) {
                if (progress && progress.duration > 0 && typeof player.seekTo === 'function') {
                    player.seekTo(progress.duration);
                }
                return;
            }

            const startSeconds = (response && response.playerConfig && response.playerConfig.playbackStartConfig && response.playerConfig.playbackStartConfig.startSeconds)
                || parseInt(searchParams.get('t') || '', 10)
                || 0;

            const status = response && response.playabilityStatus && response.playabilityStatus.status;
            const errScreen = response && response.playabilityStatus && response.playabilityStatus.errorScreen;
            const hasCaptcha = Boolean(errScreen && errScreen.playerErrorMessageRenderer && errScreen.playerErrorMessageRenderer.playerCaptchaViewModel);
            let reasonStr = '';
            try {
                if (errScreen) reasonStr = origJsonStringify(errScreen) || '';
            } catch (_) {}

            const domErr = !hasCaptcha && checkDomErrorScreen();
            const isUnplayableErr = !hasCaptcha && (
                ((status === 'UNPLAYABLE' || status === 'ERROR') && hasErrorText(reasonStr))
                || domErr
            );

            const now = Date.now();
            if (isUnplayableErr) {
                if (exhaustedVideoId !== videoId && typeof player.loadVideoById === 'function') {
                    const elapsed = now - lastRecoveryAt;
                    if (elapsed < 1500) {
                        if (!deferredEvalTimer) {
                            deferredEvalTimer = setTimeout(function() {
                                deferredEvalTimer = null;
                                evaluatePlayer();
                            }, 1550 - elapsed);
                        }
                        return;
                    }
                    if (domErr || !(response && handledResponses && handledResponses.has(response))) {
                        if (response && handledResponses) handledResponses.add(response);
                        lastRecoveryAt = now;
                        reloadPending = false;
                        if (advanceTag(videoId)) {
                            player.loadVideoById(videoId, startSeconds);
                        }
                    }
                }
                return;
            }

            const isActivePlayback = Boolean(
                (progress && progress.duration > 0 && (progress.loaded < progress.duration || progress.duration - progress.current > 1))
                || (response && response.videoDetails && response.videoDetails.isLive)
            );
            if (!isActivePlayback) return;

            if (queue.length === 0 && !activeTag) {
                reloadPending = false;
                applyUaTag('');
                return;
            }

            if (isStalled(buffer, stats, queue) && reloadPending) {
                if (
                    exhaustedVideoId !== videoId
                    && now - lastRecoveryAt >= 1500
                    && typeof player.loadVideoById === 'function'
                ) {
                    lastRecoveryAt = now;
                    reloadPending = false;
                    if (advanceTag(videoId)) {
                        player.loadVideoById(videoId, startSeconds);
                    }
                }
                return;
            }

            if (
                !reloadPending
                && progress
                && progress.current - startSeconds > 0.1
                && progress.current - startSeconds < 5
                && href.includes('&list=')
                && typeof player.getPlaylistId === 'function'
                && player.getPlaylistId() === null
            ) {
                const mgr = document.querySelector('yt-playlist-manager');
                const plist = mgr && typeof mgr.getPlaylistData === 'function' ? mgr.getPlaylistData() : null;
                if (plist) {
                    if (typeof mgr.setPlaylistData === 'function') mgr.setPlaylistData(plist);
                    if (typeof mgr.setPlayerPlaybackControlData === 'function') {
                        mgr.setPlayerPlaybackControlData({ playlistPanelRenderer: plist });
                    }
                }
            }
        } catch (_) {}
    }

    function startObserver() {
        evaluatePlayer();
        try {
            if (typeof MutationObserver === 'function' && document) {
                let evalScheduled = false;
                new MutationObserver(function() {
                    if (evalScheduled) return;
                    evalScheduled = true;
                    setTimeout(function() {
                        evalScheduled = false;
                        evaluatePlayer();
                    }, 100);
                }).observe(document, { childList: true, subtree: true });
            }
        } catch (_) {}
    }

    try {
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', startObserver);
        } else {
            startObserver();
        }
    } catch (_) {}
})();"##
    }

    pub fn build_shield_script(&self, shield_enabled: bool) -> &'static str {
        if !shield_enabled {
            return "/* TPT Shield paused for this site */";
        }
        static CACHED_SHIELD_SCRIPT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        CACHED_SHIELD_SCRIPT.get_or_init(|| {

        const GENERIC_COSMETIC_CSS: &str = concat!(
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
            "iframe[src*=\"admicro.vn\"], ",
            "iframe[src*=\"eclick.vn\"], ",
            "iframe[src*=\"adtima.vn\"], ",
            "iframe[src*=\"adbro.me\"], ",
            "iframe[src*=\"mgid.com\"], ",
            "iframe[src*=\"exoclick.com\"], ",
            ".admzone, ",
            ".adm-banner, ",
            "[id^=\"admzone\"], ",
            "[id^=\"admicro\"], ",
            "[class*=\"admicro\"], ",
            ".eclick-banner, ",
            "[id^=\"eclick_\"], ",
            ".adtima-banner, ",
            "[id^=\"adtima\"], ",
            ".adbro-slot, ",
            ".ants-zone, ",
            "[id^=\"ants_\"], ",
            ".catfish-ads, ",
            ".ads-catfish, ",
            ".floating-ads, ",
            ".quangcao, ",
            ".quang-cao, ",
            ".ad-slot, ",
            ".ad-banner, ",
            ".ad-container, ",
            ".ad-wrapper, ",
            ".advertisement, ",
            "[aria-label=\"Advertisement\"], ",
            ".sponsored-content, ",
            ".taboola-widget, ",
            "[id^=\"taboola-\"], ",
            ".OUTBRAIN, ",
            "[id^=\"mgid\"], ",
            "[class*=\"mgid\"], ",
            ".revcontent, ",
            ".zergnet-widget, ",
            ".connatix, ",
            ".primis-ad, ",
            ".adthrive-ad, ",
            ".mediavine-ad, ",
            ".ezoic-ad, ",
            "[data-ad-slot], ",
            "[data-ad-client], ",
            "amp-ad, ",
            "amp-sticky-ad, ",
            "amp-auto-ads",
            " { display: none !important; visibility: hidden !important; height: 0 !important; min-height: 0 !important; pointer-events: none !important; }"
        );

        // Only hide YouTube-specific ad UI renderers/overlays. Generic bait selectors (.adsbygoogle,
        // .ad-banner, etc.) and #player-ads are intentionally excluded on YouTube to match
        // EasyList $generichide / uAssets #@##player-ads and avoid tripping DOM adblock detection.
        const YOUTUBE_COSMETIC_CSS: &str = concat!(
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
            "ytd-engagement-panel-section-list-renderer[target-id=\"engagement-panel-ads\"]",
            " { display: none !important; visibility: hidden !important; height: 0 !important; min-height: 0 !important; pointer-events: none !important; }"
        );

        // Network/request and popup blocking run natively via WebView2 WebResourceRequested and
        // navigation/new-window handlers. Avoid overriding any native JS browser APIs so page
        // prototypes remain 100% genuine and fingerprint-integrity checks pass.
        r#"(function() {
    let host = ((window.location && window.location.hostname) || '').toLowerCase();
    if (!host) {
        try {
            let win = window;
            for (let i = 0; i < 4 && !host && win && win.parent && win.parent !== win; i++) {
                win = win.parent;
                host = ((win.location && win.location.hostname) || '').toLowerCase();
            }
        } catch (_) {}
    }
    const isAuthHost = /^(accounts|myaccount|ogs|studio|drive|docs|mail|classroom|calendar|meet|sites|keep|contacts|photos|play|clients[1-6])\.(google|youtube)\.com$/i.test(host) || host.endsWith('.accounts.google.com') || /^(appleid|idmsa|gsa)\.apple\.com$/i.test(host) || /(^|\.)(googleusercontent\.com|usercontent\.google\.com|gstatic\.com|x\.com|twitter\.com|twimg\.com|arkoselabs\.com|funcaptcha\.com|challenges\.cloudflare\.com|hcaptcha\.com|recaptcha\.net|microsoft\.com|cloud\.microsoft|microsoft365\.com|live\.com|microsoftonline\.com|microsoftonline\.us|b2clogin\.com|ciamlogin\.com|office\.com|office365\.com|outlook\.com|sharepoint\.com|onenote\.com|msauth\.net|msftauth\.net|msidentity\.com|msftidentity\.com|sfx\.ms|windows\.net|azure\.com|xbox\.com|xboxlive\.com|bing\.com|msn\.com|okta\.com|oktacdn\.com|auth0\.com|duosecurity\.com|stripe\.com|paypal\.com)$/i.test(host);
    if (isAuthHost) return;

    const isYouTube = /(^|\.)(youtube\.com|youtube-nocookie\.com|youtubekids\.com)$/i.test(host);

    function injectCosmeticCss() {
        try {
            const root = document.head || document.documentElement;
            if (!root || document.getElementById('__velo_cosmetic_style')) return;
            const style = document.createElement('style');
            style.id = '__velo_cosmetic_style';
            style.textContent = isYouTube ? '__YOUTUBE_COSMETIC_CSS__' : '__GENERIC_COSMETIC_CSS__';
            root.appendChild(style);
        } catch (_) {}
    }

    function stripAnchorPings() {
        try {
            const pingLinks = document.querySelectorAll('a[ping]');
            for (let i = 0; i < pingLinks.length; i++) {
                pingLinks[i].removeAttribute('ping');
            }
        } catch (_) {}
    }

    function cleanupYouTubeBackdrops() {
        try {
            let removedEnforcement = false;
            const enforcements = document.getElementsByTagName('ytd-enforcement-message-view-model');
            for (let i = enforcements.length - 1; i >= 0; i--) {
                const node = enforcements[i];
                const dismissBtn = node.querySelector
                    ? node.querySelector('#dismiss-button button, #dismiss-button, button[aria-label="Close"], button[aria-label="Dismiss"]')
                    : null;
                if (dismissBtn && typeof dismissBtn.click === 'function') {
                    dismissBtn.click();
                }
                const dlg = node.closest ? node.closest('tp-yt-paper-dialog') : null;
                (dlg || node).remove();
                removedEnforcement = true;
            }

            const backdrops = document.getElementsByTagName('tp-yt-iron-overlay-backdrop');
            if (backdrops.length > 0) {
                let hasLegitOpenDialog = false;
                const dialogs = document.querySelectorAll('tp-yt-paper-dialog, tp-yt-app-drawer[opened], yt-dialog-view-model, [role="dialog"]');
                for (let i = 0; i < dialogs.length; i++) {
                    const dlg = dialogs[i];
                    if (dlg.getAttribute('aria-hidden') === 'true') continue;
                    const style = window.getComputedStyle ? window.getComputedStyle(dlg) : null;
                    if (style && (style.display === 'none' || style.visibility === 'hidden')) continue;
                    const rect = dlg.getBoundingClientRect ? dlg.getBoundingClientRect() : null;
                    if (rect && rect.width > 0 && rect.height > 0) {
                        hasLegitOpenDialog = true;
                        break;
                    }
                }
                if (removedEnforcement && !hasLegitOpenDialog) {
                    for (let i = backdrops.length - 1; i >= 0; i--) {
                        backdrops[i].remove();
                    }
                    if (document.body && document.body.style && document.body.style.overflow === 'hidden') {
                        document.body.style.overflow = '';
                    }
                    if (document.documentElement && document.documentElement.style && document.documentElement.style.overflow === 'hidden') {
                        document.documentElement.style.overflow = '';
                    }
                }
            }
        } catch (_) {}
    }

    let savedAdStateRef = { state: null };

    function restorePostAdVideoState() {
        try {
            if (!savedAdStateRef.state) return;
            const prev = savedAdStateRef.state;
            savedAdStateRef.state = null;
            const video = document.querySelector('.html5-video-player video');
            if (video) {
                video.muted = prev.muted;
            }
        } catch (_) {}
    }

    function getActiveYouTubePlayer() {
        try {
            return document.getElementById('movie_player');
        } catch (_) {
            return null;
        }
    }

    function isPlayerShowingAd(mp) {
        return Boolean(mp && mp.classList && (mp.classList.contains('ad-showing') || mp.classList.contains('ad-interrupting')));
    }

    function sweepAdNodes() {
        try {
            injectCosmeticCss();
            if (!isYouTube) return;
            cleanupYouTubeBackdrops();
            const mp = getActiveYouTubePlayer();
            if (!isPlayerShowingAd(mp)) {
                restorePostAdVideoState();
                return;
            }
            const skipBtn = mp.querySelector('.ytp-ad-skip-button, .ytp-ad-skip-button-modern, .ytp-skip-ad-button, .yt-spec-button-shape-next--ad-skip, .ytp-ad-overlay-close-button');
            if (skipBtn && skipBtn.offsetParent !== null && typeof skipBtn.click === 'function') {
                const rect = skipBtn.getBoundingClientRect ? skipBtn.getBoundingClientRect() : null;
                const style = window.getComputedStyle ? window.getComputedStyle(skipBtn) : null;
                if (rect && rect.width > 0 && rect.height > 0 && (!style || (style.opacity !== '0' && style.visibility !== 'hidden' && style.display !== 'none'))) {
                    skipBtn.click();
                    return;
                }
            }
            const adPlayer = mp.querySelector('video');
            if (adPlayer) {
                if (!savedAdStateRef.state) {
                    savedAdStateRef.state = {
                        muted: Boolean(adPlayer.muted)
                    };
                }
                adPlayer.muted = true;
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
        if (isYouTube) cleanupYouTubeBackdrops();
    }, { once: true });

    if (isYouTube) {
        let sweepScheduled = false;
        let backdropScheduled = false;
        let hadAd = false;
        let postAdTimer = null;
        const observer = new MutationObserver(() => {
            const hasAd = isPlayerShowingAd(getActiveYouTubePlayer());
            const adJustEnded = !hasAd && hadAd;
            if (hasAd) {
                hadAd = true;
                if (postAdTimer) {
                    clearTimeout(postAdTimer);
                    postAdTimer = null;
                }
            } else if (adJustEnded) {
                hadAd = false;
                restorePostAdVideoState();
                if (postAdTimer) clearTimeout(postAdTimer);
                postAdTimer = setTimeout(() => {
                    postAdTimer = null;
                    cleanupYouTubeBackdrops();
                }, 1200);
            }
            const hasBackdropOrEnforcement = document.getElementsByTagName('tp-yt-iron-overlay-backdrop').length > 0
                || document.getElementsByTagName('ytd-enforcement-message-view-model').length > 0;
            if (hasBackdropOrEnforcement && !backdropScheduled) {
                backdropScheduled = true;
                setTimeout(() => {
                    backdropScheduled = false;
                    cleanupYouTubeBackdrops();
                }, 50);
            }
            if (sweepScheduled || (!hasAd && !adJustEnded)) return;
            sweepScheduled = true;
            setTimeout(() => {
                sweepScheduled = false;
                sweepAdNodes();
            }, 350);
        });
        const startObserver = () => {
            if (document.documentElement) {
                injectCosmeticCss();
                observer.observe(document.documentElement, {
                    childList: true,
                    subtree: true,
                    attributes: true,
                    attributeFilter: ['opened']
                });
            } else {
                setTimeout(startObserver, 50);
            }
        };
        startObserver();
    }
})();"#
        .replacen("__YOUTUBE_COSMETIC_CSS__", YOUTUBE_COSMETIC_CSS, 1)
        .replacen("__GENERIC_COSMETIC_CSS__", GENERIC_COSMETIC_CSS, 1)
        })
    }

    /// Built-in YouTube NonStop extension script: keeps visibility active, heartbeats `_lact`,
    /// and auto-dismisses "Video paused. Continue watching?" dialogs.
    pub fn build_yt_nonstop_script(&self, enabled: bool) -> &'static str {
        if !enabled {
            return "/* TPT YouTube NonStop disabled */";
        }

        r#"(function() {
    let host = ((window.location && window.location.hostname) || '').toLowerCase();
    if (!host) {
        try {
            let win = window;
            for (let i = 0; i < 4 && !host && win && win.parent && win.parent !== win; i++) {
                win = win.parent;
                host = ((win.location && win.location.hostname) || '').toLowerCase();
            }
        } catch (_) {}
    }
    const isAuthHost = /^(accounts|myaccount|ogs|studio|drive|docs|mail|classroom|calendar|meet|sites|keep|contacts|photos|play|clients[1-6])\.(google|youtube)\.com$/i.test(host) || host.endsWith('.accounts.google.com') || /^(appleid|idmsa|gsa)\.apple\.com$/i.test(host) || /(^|\.)(googleusercontent\.com|usercontent\.google\.com|gstatic\.com|x\.com|twitter\.com|twimg\.com|arkoselabs\.com|funcaptcha\.com|challenges\.cloudflare\.com|hcaptcha\.com|recaptcha\.net|microsoft\.com|cloud\.microsoft|microsoft365\.com|live\.com|microsoftonline\.com|microsoftonline\.us|b2clogin\.com|ciamlogin\.com|office\.com|office365\.com|outlook\.com|sharepoint\.com|onenote\.com|msauth\.net|msftauth\.net|msidentity\.com|msftidentity\.com|sfx\.ms|windows\.net|azure\.com|xbox\.com|xboxlive\.com|bing\.com|msn\.com|okta\.com|oktacdn\.com|auth0\.com|duosecurity\.com|stripe\.com|paypal\.com)$/i.test(host);
    if (isAuthHost || !/(^|\.)(youtube\.com|youtu\.be)$/i.test(host)) return;

    const refreshLact = () => {
        try { window._lact = Date.now(); } catch (_) {}
    };
    refreshLact();
    setInterval(() => {
        refreshLact();
        if (document.getElementsByTagName('yt-confirm-dialog-renderer').length || document.getElementsByTagName('ytmusic-you-there-renderer').length) {
            dismissYouThere();
        }
    }, 30000);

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
                const tag = (dlg.tagName || '').toLowerCase();
                if (tag === 'yt-confirm-dialog-renderer') {
                    // Only auto-dismiss YouTube's single-button idle pause prompt (no visible cancel button, paused video).
                    const cancelBtn = dlg.querySelector('#cancel-button');
                    if (cancelBtn && !cancelBtn.hidden && cancelBtn.getClientRects().length > 0) continue;
                    const vid = document.querySelector('video');
                    if (!vid || !vid.paused) continue;
                }
                const btn = dlg.querySelector('#confirm-button button, yt-button-renderer#confirm-button, ytmusic-you-there-renderer button, button');
                if (btn && typeof btn.click === 'function') {
                    btn.click();
                    dismissed = true;
                }
            }
            if (dismissed) {
                refreshLact();
            }
            return dismissed;
        } catch (_) {
            return false;
        }
    }
})();"#
    }

    /// Lightweight YouTube Auto-HD range scriptlet: keeps YouTube in Auto mode while raising the
    /// adaptive quality floor (1080p when higher tiers exist, 720p for 1080p videos) so playback
    /// adapts smoothly without dropping to low quality. Respects manual quality menu picks.
    pub fn build_yt_hd_quality_script(&self) -> &'static str {
        r#"(function() {
    let host = ((window.location && window.location.hostname) || '').toLowerCase();
    if (!host) {
        try {
            let win = window;
            for (let i = 0; i < 4 && !host && win && win.parent && win.parent !== win; i++) {
                win = win.parent;
                host = ((win.location && win.location.hostname) || '').toLowerCase();
            }
        } catch (_) {}
    }
    const isAuthHost = /^(accounts|myaccount|ogs|studio|music|clients[1-6])\.(google|youtube)\.com$/i.test(host) || host.endsWith('.accounts.google.com');
    if (isAuthHost || !/(^|\.)(youtube\.com|youtube-nocookie\.com|youtu\.be)$/i.test(host)) return;

    let lastVideoId = '';
    let userOverrode = false;
    let attempts = 0;
    let doneForVideo = false;
    let timerId = null;
    const MAX_ATTEMPTS = 10;

    function stopTimer() {
        if (timerId !== null) {
            clearInterval(timerId);
            timerId = null;
        }
    }

    function startTimer() {
        if (timerId === null && !doneForVideo && !userOverrode && attempts < MAX_ATTEMPTS) {
            timerId = setInterval(applyBestQuality, 1000);
        }
    }

    function getActivePlayer() {
        const path = (window.location && window.location.pathname) || '';
        if (path.startsWith('/shorts/')) {
            return document.getElementById('shorts-player') || document.getElementById('movie_player');
        }
        return document.getElementById('movie_player') || document.getElementById('shorts-player');
    }

    function getVideoId(player) {
        try {
            const vd = player && typeof player.getVideoData === 'function' ? player.getVideoData() : null;
            if (vd && typeof vd.video_id === 'string' && vd.video_id) return vd.video_id;
        } catch (_) {}
        try {
            const v = new URLSearchParams(window.location.search || '').get('v');
            if (v) return v;
        } catch (_) {}
        return '';
    }

    function resetForVideo(vid) {
        lastVideoId = vid;
        userOverrode = false;
        attempts = 0;
        doneForVideo = false;
    }

    function pickHdRange(levels) {
        const ceiling = levels[0];
        if (levels.indexOf('hd1080') > 0) return ['hd1080', ceiling];
        if (levels.indexOf('hd720') > 0) return ['hd720', ceiling];
        return [ceiling, ceiling];
    }

    function applyBestQuality() {
        try {
            const player = getActivePlayer();
            if (!player || (player.classList && player.classList.contains('ad-showing'))) return;
            const vid = getVideoId(player);
            if (!vid) return;
            if (vid !== lastVideoId) resetForVideo(vid);
            if (userOverrode || doneForVideo || attempts >= MAX_ATTEMPTS) {
                stopTimer();
                return;
            }

            const rawLevels = typeof player.getAvailableQualityLevels === 'function'
                ? player.getAvailableQualityLevels()
                : null;
            if (!Array.isArray(rawLevels) || !rawLevels.length) return;
            const levels = rawLevels.filter((q) => typeof q === 'string' && q && q !== 'auto');
            if (!levels.length) return;

            const [floor, ceiling] = pickHdRange(levels);
            const floorIdx = levels.indexOf(floor);
            const current = typeof player.getPlaybackQuality === 'function'
                ? player.getPlaybackQuality()
                : '';
            const curIdx = levels.indexOf(current);
            if (curIdx >= 0 && curIdx <= floorIdx && attempts > 0) {
                doneForVideo = true;
                stopTimer();
                return;
            }

            attempts++;
            if (typeof player.setPlaybackQualityRange === 'function') {
                player.setPlaybackQualityRange(floor, ceiling);
            }
            const after = typeof player.getPlaybackQuality === 'function'
                ? player.getPlaybackQuality()
                : '';
            const afterIdx = levels.indexOf(after);
            if (afterIdx >= 0 && afterIdx <= floorIdx) {
                doneForVideo = true;
                stopTimer();
            } else if (attempts >= MAX_ATTEMPTS) {
                stopTimer();
            }
        } catch (_) {}
    }

    document.addEventListener('click', (e) => {
        try {
            const target = e && e.target;
            if (!target || typeof target.closest !== 'function') return;
            const inQualityMenu = Boolean(target.closest('.ytp-quality-menu'));
            if (!inQualityMenu) return;
            const item = target.closest('.ytp-quality-menu .ytp-menuitem');
            if (!item) return;
            userOverrode = true;
            stopTimer();
        } catch (_) {}
    }, true);

    window.addEventListener('yt-navigate-finish', () => { resetForVideo(''); startTimer(); setTimeout(applyBestQuality, 150); }, true);
    window.addEventListener('yt-page-data-updated', () => { startTimer(); setTimeout(applyBestQuality, 150); }, true);
    document.addEventListener('playing', (e) => {
        if (e && e.target && e.target.tagName === 'VIDEO') { startTimer(); applyBestQuality(); }
    }, true);
    document.addEventListener('loadedmetadata', (e) => {
        if (e && e.target && e.target.tagName === 'VIDEO') { startTimer(); applyBestQuality(); }
    }, true);

    setTimeout(() => {
        const path = (window.location && window.location.pathname) || '';
        if (path.startsWith('/watch') || path.startsWith('/shorts/') || getActivePlayer()) {
            startTimer();
            applyBestQuality();
        }
    }, 300);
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
            "https://sync.bluecava.com/js/bc.js",
        ] {
            assert!(
                engine.should_block_url(url, Some("example.com"), &disabled),
                "expected {url} to be blocked"
            );
        }
    }

    #[test]
    fn test_blocks_1ms_dog_connection_fingerprint_probes() {
        let engine = ShieldEngine::new();
        engine.set_netshield_mode(NetShieldMode::AdsTrackersMalware);
        let disabled = HashSet::new();

        for probe_url in [
            "https://probe.1ms.dog/fp",
            "https://probe.dog.1msapp.com:9443/fp",
        ] {
            assert_eq!(
                engine.evaluate_url_with_context(
                    probe_url,
                    Some("who.1ms.dog"),
                    &disabled,
                    "fetch",
                    "GET"
                ),
                (true, Some(NetShieldCategory::Tracker)),
                "expected {probe_url} to be blocked as tracker"
            );
        }

        assert!(
            !engine.should_block_url("https://who.1ms.dog/api/me", Some("who.1ms.dog"), &disabled),
            "main who.1ms.dog API must not be blocked"
        );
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
        assert!(script.contains("mp.classList.contains('ad-showing')"));
        assert!(script.contains("mp.classList.contains('ad-interrupting')"));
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
        for &(l, _) in BLOCKED_SUBDOMAIN_LABELS {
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
        assert!(!ShieldEngine::should_allow_native_popup(
            "https://myaccount.google.com/?utm_source=OGB",
            Some("gemini.google.com"),
            false
        ));
        assert!(!ShieldEngine::should_allow_native_popup(
            "https://myaccount.google.com/?utm_source=OGB",
            Some("gemini.google.com"),
            true
        ));
        assert!(!ShieldEngine::should_allow_native_popup(
            "https://www.facebook.com/somepage",
            Some("google.com"),
            false
        ));
        assert!(!ShieldEngine::should_allow_native_popup(
            "https://www.facebook.com/somepage",
            Some("google.com"),
            true
        ));
        assert!(!ShieldEngine::should_allow_native_popup(
            "https://accounts.google.com/SignOutOptions",
            Some("gemini.google.com"),
            false
        ));
        assert!(ShieldEngine::should_allow_native_popup(
            "https://github.com/login/oauth/authorize?client_id=1",
            Some("example.com"),
            true
        ));
    }

    #[test]
    fn test_cname_tracker_subdomains_blocked_while_legitimate_root_domains_allowed() {
        let engine = ShieldEngine::new();
        let disabled = HashSet::new();

        for url in [
            "https://ads.news.com/banner.js",
            "https://beacon.app.io/v1/report",
            "https://clicktrack.shop.co.uk/event.gif",
        ] {
            assert!(
                engine.should_block_url(url, Some("news.com"), &disabled),
                "expected first-party/CNAME tracker subdomain {url} to be blocked"
            );
        }

        // Enterprise AD FS & shipment tracking subdomains must NOT be blocked
        for url in [
            "https://ad.contoso.com/adfs/ls/app.js",
            "https://tracking.dhl.com/api/status",
        ] {
            assert!(
                !engine.should_block_url(url, Some("contoso.com"), &disabled),
                "expected legitimate subdomain {url} NOT to be blocked"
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
            "https://beacon.shop.ne.jp/event.gif",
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
            "https://collector.thirdparty.io/pixel?id=1",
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
        for &(label, _) in BLOCKED_SUBDOMAIN_LABELS {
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
        assert!(!enabled.contains("visibilityState"));
        assert!(!enabled.contains("visibilitychange"));
        assert!(!enabled.contains("document, 'hidden'"));
        assert!(enabled.contains("_lact"));
        assert!(enabled.contains("yt-confirm-dialog-renderer"));
        assert!(enabled.contains("ytmusic-you-there-renderer"));
        for forbidden in [".play()", ".pause()", "playVideo", "pauseVideo", "addEventListener('pause'"] {
            assert!(
                !enabled.contains(forbidden),
                "yt nonstop script must not auto-play/pause video ({forbidden})"
            );
        }

        let disabled = engine.build_yt_nonstop_script(false);
        assert!(disabled.contains("disabled"));
        assert!(!disabled.contains("_lact"));
    }

    #[test]
    fn test_yt_hd_quality_script_is_scoped_and_respects_manual_choice() {
        let engine = ShieldEngine::new();
        let js = engine.build_yt_hd_quality_script();
        assert!(js.contains(r"youtube\.com"));
        assert!(js.contains(r"youtube-nocookie\.com"));
        assert!(js.contains("youtu\\.be"));
        assert!(js.contains("isAuthHost"));
        assert!(js.contains("studio"));
        assert!(js.contains("setPlaybackQualityRange"));
        assert!(js.contains("hd1080"));
        assert!(js.contains("hd720"));
        assert!(!js.contains("setPlaybackQuality("));
        assert!(!js.contains("yt-player-quality"));
        assert!(js.contains("userOverrode"));
        assert!(js.contains(".ytp-quality-menu"));
        assert!(js.contains("yt-navigate-finish"));
        assert!(js.contains("ad-showing"));
        assert!(js.contains("stopTimer"));
        assert!(js.contains("startTimer"));
        assert!(js.contains("startsWith('/shorts/')"));
    }

    #[test]
    fn test_yt_hd_quality_script_executes_in_node() {
        let engine = ShieldEngine::new();
        let js = engine.build_yt_hd_quality_script();
        let harness = format!(
            r#"
const assert = require('assert');
function runScenario(opts) {{
  const listeners = {{ win: {{}}, doc: {{}} }};
  const timeouts = [];
  const intervals = new Map();
  let nextIv = 1;
  let clearedIvs = 0;
  const calls = [];
  let curQ = opts.initialQ || 'medium';
  const makePlayer = (id, vid, levels) => ({{
    id,
    classList: {{ contains: () => false }},
    getVideoData: () => ({{ video_id: vid }}),
    getAvailableQualityLevels: () => levels,
    getPlaybackQuality: () => curQ,
    setPlaybackQualityRange: (f, c) => {{ calls.push([id, f, c]); curQ = opts.afterQ || c; }},
  }});
  const players = opts.players.map((p) => makePlayer(p.id, p.vid, p.levels));
  const window = {{
    location: {{ hostname: 'www.youtube.com', pathname: opts.pathname, search: opts.search || '' }},
    addEventListener: (ev, fn) => {{ (listeners.win[ev] ||= []).push(fn); }},
  }};
  const document = {{
    getElementById: (id) => players.find((p) => p.id === id) || null,
    addEventListener: (ev, fn) => {{ (listeners.doc[ev] ||= []).push(fn); }},
  }};
  const setTimeout = (fn) => {{ timeouts.push(fn); return timeouts.length; }};
  const setInterval = (fn) => {{ const id = nextIv++; intervals.set(id, fn); return id; }};
  const clearInterval = (id) => {{ if (intervals.delete(id)) clearedIvs++; }};
  const fn = new Function('window', 'document', 'setTimeout', 'setInterval', 'clearInterval', 'URLSearchParams', {js_lit});
  fn(window, document, setTimeout, setInterval, clearInterval, URLSearchParams);
  while (timeouts.length) timeouts.shift()();
  return {{ calls, listeners, intervals, getCleared: () => clearedIvs, runPlaying: () => (listeners.doc.playing || []).forEach((f) => f({{ target: {{ tagName: 'VIDEO' }} }})) }};
}}

// 1) 4K levels select ['hd1080', 'hd2160'] and stop timer
const s1 = runScenario({{
  pathname: '/watch', search: '?v=abc',
  players: [{{ id: 'movie_player', vid: 'abc', levels: ['hd2160', 'hd1440', 'hd1080', 'hd720', 'medium'] }}],
}});
assert.deepStrictEqual(s1.calls, [['movie_player', 'hd1080', 'hd2160']]);
assert.strictEqual(s1.intervals.size, 0);

// 2) 1080p max selects ['hd720', 'hd1080']
const s2 = runScenario({{
  pathname: '/watch', search: '?v=def',
  players: [{{ id: 'movie_player', vid: 'def', levels: ['hd1080', 'hd720', 'large'] }}],
}});
assert.deepStrictEqual(s2.calls, [['movie_player', 'hd720', 'hd1080']]);

// 3) Clicking non-quality .ytp-menuitem does NOT override; clicking inside .ytp-quality-menu DOES override
const s3 = runScenario({{
  pathname: '/watch', search: '?v=ghi', afterQ: 'medium',
  players: [{{ id: 'movie_player', vid: 'ghi', levels: ['hd1080', 'hd720', 'medium'] }}],
}});
assert.strictEqual(s3.calls.length, 1);
const clickHandlers = s3.listeners.doc.click || [];
clickHandlers.forEach((f) => f({{ target: {{ closest: (sel) => sel === '.ytp-menuitem' ? {{ textContent: 'Quality Auto (480p)' }} : null }} }}));
s3.runPlaying();
assert.strictEqual(s3.calls.length, 2, 'opening gear menu must not trigger userOverrode');
clickHandlers.forEach((f) => f({{ target: {{ closest: (sel) => sel.includes('.ytp-quality-menu') ? {{ textContent: '480p' }} : null }} }}));
s3.runPlaying();
assert.strictEqual(s3.calls.length, 2, 'picking inside .ytp-quality-menu must stop further overrides');

// 4) /shorts/ prefers #shorts-player over hidden #movie_player
const s4 = runScenario({{
  pathname: '/shorts/xyz',
  players: [
    {{ id: 'movie_player', vid: 'old', levels: ['hd1080', 'hd720'] }},
    {{ id: 'shorts-player', vid: 'xyz', levels: ['hd1080', 'hd720'] }},
  ],
}});
assert.deepStrictEqual(s4.calls, [['shorts-player', 'hd720', 'hd1080']]);
"#,
            js_lit = serde_json::to_string(js).unwrap()
        );
        let status = match std::process::Command::new("node")
            .args(["-e", &harness])
            .status()
        {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if std::env::var_os("CI").is_some() {
                    panic!("node is required in CI to verify YouTube Auto-HD script");
                }
                return;
            }
            Err(e) => panic!("failed to run node: {e}"),
        };
        assert!(status.success(), "Auto-HD Node harness failed: {status}");
    }

    #[test]
    fn test_all_adblock_injected_scripts_pass_node_syntax_check() {
        let engine = ShieldEngine::new();
        let shield_js = engine.build_shield_script(true);
        let scripts = [
            ("youtube_adblock", engine.build_youtube_adblock_script(true)),
            ("shield", shield_js),
            ("yt_nonstop", engine.build_yt_nonstop_script(true)),
            ("yt_hd_quality", engine.build_yt_hd_quality_script()),
        ];
        let payload = serde_json::to_string(&scripts).unwrap();
        let checker = format!(
            "const vm=require('vm');for(const[n,s]of {payload}){{new vm.Script(s,{{filename:n+'.js'}});}}"
        );
        use std::io::Write;
        use std::process::{Command, Stdio};
        let mut child = match Command::new("node")
            .arg("-")
            .stdin(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if std::env::var_os("CI").is_some() {
                    panic!("node is required in CI to verify adblock JS syntax");
                }
                return;
            }
            Err(e) => panic!("failed to run node: {e}"),
        };
        child
            .stdin
            .as_mut()
            .expect("node stdin")
            .write_all(checker.as_bytes())
            .expect("write checker to node stdin");
        let status = child.wait().expect("wait for node");
        assert!(status.success(), "adblock JS syntax check failed: {status}");
    }

    #[test]
    fn test_youtube_playback_endpoints_not_blocked_while_ad_endpoints_are() {
        let engine = ShieldEngine::new();
        let disabled = HashSet::new();
        assert!(!engine.should_block_url(
            "https://www.youtube.com/api/stats/atr?ns=yt",
            Some("www.youtube.com"),
            &disabled
        ));
        assert!(!engine.should_block_url(
            "https://www.youtube.com/ptracking?pltype=content",
            Some("www.youtube.com"),
            &disabled
        ));
        assert!(!engine.should_block_url(
            "https://www.youtube.com/youtubei/v1/log_event?alt=json",
            Some("www.youtube.com"),
            &disabled
        ));
        // Even when EasyPrivacy-style engine rules explicitly block YouTube playback/attestation
        // endpoints, they must stay allowed so YouTube does not throw error 282054944.
        let ep_engine = adblock::Engine::new_with_list_text(
            "||youtube.com/api/stats/atr\n\
             ||youtube.com/ptracking\n\
             ||youtube.com/youtubei/v1/log_event\n\
             ||youtube.com/api/stats/playback\n\
             ||jnn-pa.googleapis.com^\n",
        );
        if let Ok(mut guard) = engine.engine.write() {
            *guard = Some(Arc::new(ep_engine));
        }
        assert!(!engine.should_block_url(
            "https://www.youtube.com/api/stats/atr?ns=yt&ver=2",
            Some("www.youtube.com"),
            &disabled
        ));
        assert!(!engine.should_block_url(
            "https://www.youtube.com/ptracking?pltype=content",
            Some("www.youtube.com"),
            &disabled
        ));
        assert!(!engine.should_block_url(
            "https://www.youtube.com/youtubei/v1/log_event?alt=json",
            Some("www.youtube.com"),
            &disabled
        ));
        assert!(!engine.should_block_url(
            "https://www.youtube.com/api/stats/playback?ns=yt",
            Some("www.youtube.com"),
            &disabled
        ));
        assert!(!engine.should_block_url(
            "https://www.youtube.com/api/stats/qoe?docid=abc",
            Some("www.youtube.com"),
            &disabled
        ));
        assert!(!engine.should_block_url(
            "https://jnn-pa.googleapis.com/$rpc/google.internal.waa.v1.Waa/Create",
            Some("www.youtube.com"),
            &disabled
        ));
        assert!(!engine.should_block_url(
            "https://www.youtube.com/api/jnn/v1/GenerateIT",
            Some("www.youtube.com"),
            &disabled
        ));
        assert!(!engine.should_block_url(
            "https://www.youtube.com/api/stats/delayplay?ns=yt",
            Some("www.youtube.com"),
            &disabled
        ));
        assert!(!engine.should_block_url(
            "https://www.youtube.com/ad_companion",
            Some("www.youtube.com"),
            &disabled
        ));
        assert!(!engine.should_block_url(
            "https://www.google.com/js/th/abc123.js",
            Some("www.youtube.com"),
            &disabled
        ));
        assert!(engine.should_block_url(
            "https://www.youtube.com/api/stats/qoe?adformat=1",
            Some("www.youtube.com"),
            &disabled
        ));
        assert!(engine.should_block_url(
            "https://www.youtube.com/api/stats/ads?adformat=1",
            Some("www.youtube.com"),
            &disabled
        ));
        assert!(engine.should_block_url(
            "https://www.youtube.com/youtubei/v1/player/ad_break",
            Some("www.youtube.com"),
            &disabled
        ));
        assert!(engine.should_block_url(
            "https://www.youtube.com/pagead/viewthroughconversion",
            Some("www.youtube.com"),
            &disabled
        ));
    }

    #[test]
    fn test_youtube_shield_script_removes_iron_overlay_backdrop_after_ads() {
        let engine = ShieldEngine::new();
        let enabled = engine.build_shield_script(true);
        assert!(enabled.contains("tp-yt-iron-overlay-backdrop"));
        assert!(enabled.contains("ytd-enforcement-message-view-model"));
        assert!(enabled.contains("cleanupYouTubeBackdrops"));
        assert!(enabled.contains("attributeFilter: ['opened']"));
        assert!(enabled.contains("#dismiss-button"));
        for forbidden in [".play()", ".pause()", "playVideo", "pauseVideo", "addEventListener('pause'"] {
            assert!(
                !enabled.contains(forbidden),
                "shield script must not auto-play/pause video ({forbidden})"
            );
        }

        let disabled = engine.build_shield_script(false);
        assert!(!disabled.contains("tp-yt-iron-overlay-backdrop"));
    }

    #[test]
    fn test_youtube_cosmetic_css_excludes_generic_bait_and_player_ads() {
        let engine = ShieldEngine::new();
        let script = engine.build_shield_script(true);

        // Locate the YouTube CSS string inside `isYouTube ? '...' : '...'`.
        let ternary = script
            .split("style.textContent = isYouTube ? '")
            .nth(1)
            .expect("missing isYouTube ternary in shield script");
        let yt_css = ternary
            .split("' : '")
            .next()
            .expect("missing generic branch separator in shield script");

        assert!(yt_css.contains("ytd-ad-slot-renderer"));
        assert!(yt_css.contains("ytd-enforcement-message-view-model"));
        for bait in [
            "#player-ads",
            "#masthead-ad",
            ".adsbygoogle",
            ".ad-banner",
            ".ad-slot",
            ".ad-container",
            ".advertisement",
        ] {
            assert!(
                !yt_css.contains(bait),
                "YouTube cosmetic CSS must not hide bait selector {bait}"
            );
        }
        for forbidden in [".play()", ".pause()", "playVideo", "pauseVideo", "addEventListener('pause'"] {
            assert!(
                !script.contains(forbidden),
                "shield script must not auto-play/pause video ({forbidden})"
            );
        }
    }

    #[test]
    fn test_youtube_ad_fallback_clicks_skip_and_mutes_without_speed_or_seek_hacks() {
        let engine = ShieldEngine::new();
        let script = engine.build_shield_script(true);

        assert!(script.contains("restorePostAdVideoState"));
        assert!(script.contains("skipBtn.offsetParent !== null"));
        assert!(script.contains("getActiveYouTubePlayer"));
        assert!(script.contains("mp.querySelector"));
        assert!(script.contains("rect.width > 0"));
        assert!(script.contains("style.opacity !== '0'"));
        assert!(!script.contains("playbackRate = 16"));
        assert!(!script.contains("adPlayer.currentTime ="));
        for forbidden in [".play()", ".pause()", "playVideo", "pauseVideo", "addEventListener('pause'"] {
            assert!(
                !script.contains(forbidden),
                "shield script must not auto-play/pause video ({forbidden})"
            );
        }
    }

    #[test]
    fn test_youtube_adblock_script_is_strictly_scoped_and_has_no_video_play_pause() {
        let engine = ShieldEngine::new();
        let enabled = engine.build_youtube_adblock_script(true);

        let gate_end = enabled
            .find("if (!isYouTube || isAuthHost) return;")
            .expect("missing YouTube-only early return gate");
        let gate_prefix = &enabled[..gate_end];
        assert!(gate_prefix.contains(r"youtube\.com"));
        assert!(gate_prefix.contains(r"youtube-nocookie\.com"));
        assert!(gate_prefix.contains("isAuthHost"));

        for hook in [
            "ytInitialPlayerResponse",
            "window.fetch",
            "XMLHttpRequest.prototype",
            "JSON.stringify",
            "Node.prototype.appendChild",
            "window.setTimeout",
            "Map.prototype.has",
            "Promise.prototype.then",
        ] {
            let hook_pos = enabled
                .find(hook)
                .unwrap_or_else(|| panic!("expected hook `{hook}` in YouTube adblock script"));
            assert!(
                hook_pos > gate_end,
                "hook `{hook}` must only install after YouTube host gate"
            );
        }

        assert!(!enabled.contains("Array.prototype.push"));
        for required in [
            "adPlacements",
            "playerAds",
            "adSlots",
            "no_ads",
            "adClientParams",
            "onAbnormalityDetected",
            "loadVideoById",
            "3037019",
            "Something went wrong",
            "This content isn't available",
            "282054944",
            "SSAP, AD",
            "onSnackbarMessage",
            "createCommentParams",
            "17000",
            "getRealRequestUrl",
            "origReqUrlGet",
            "respUrl",
            "['eafg', 'oaeb', 'channel']",
        ] {
            assert!(
                enabled.contains(required),
                "expected `{required}` handling in YouTube adblock script"
            );
        }

        for forbidden in [
            "adBreakHeartbeatParams",
            "enforcementMessageViewModel",
            "bkaEnforcementMessageViewModel",
            "Function.prototype.toString =",
            "Function.prototype.toString=",
            "JSON.parse =",
            "Response.prototype.json =",
            ".play()",
            ".pause()",
            "playVideo",
            "pauseVideo",
            "addEventListener('pause'",
        ] {
            assert!(
                !enabled.contains(forbidden),
                "YouTube adblock script must not contain `{forbidden}`"
            );
        }

        let paused = engine.build_youtube_adblock_script(false);
        assert!(paused.contains("paused"));
        for disabled_absent in [
            "window.fetch",
            "JSON.stringify",
            "Promise.prototype.then",
            "onAbnormalityDetected",
            "loadVideoById",
        ] {
            assert!(
                !paused.contains(disabled_absent),
                "disabled script must not contain `{disabled_absent}`"
            );
        }
    }

    #[test]
    fn test_allows_google_drive_docs_and_pdf_viewer_resources() {
        let engine = ShieldEngine::new();
        let disabled = HashSet::new();

        for allowed in [
            "https://drive.google.com/file/d/abc123/view",
            "https://docs.google.com/viewerng/meta?id=abc",
            "https://clients6.google.com/drive/v2internal/files",
            "https://www.gstatic.com/_/boq-drive/_/js/k=boq-drive/m=view,ad,pop/d=1",
            "https://lh3.googleusercontent.com/drive-viewer/AKGpiha123",
            "https://drive.usercontent.google.com/download?id=abc",
            "https://content.googleapis.com/drive/v3/files/abc",
            "https://play.google.com/log?format=json",
        ] {
            assert!(
                !engine.should_block_url(allowed, Some("drive.google.com"), &disabled),
                "expected {allowed} on drive.google.com NOT to be blocked"
            );
            assert!(
                !engine.should_block_url(allowed, Some("courses.example.edu"), &disabled),
                "expected embedded {allowed} NOT to be blocked"
            );
        }

        for blocked in [
            "https://imasdk.googleapis.com/js/sdkloader/ima3.js",
            "https://firebaselogging.googleapis.com/v0cc/log",
            "https://adservice.google.com/adsid/integrator.js",
            "https://analytics.google.com/g/collect?v=2",
        ] {
            assert!(
                engine.should_block_url(blocked, Some("news.com"), &disabled),
                "expected {blocked} on news.com to remain blocked"
            );
        }
    }

    #[test]
    fn test_adblock_rust_rules_cosmetic_css_and_cache_roundtrip() {
        let abpvn_sample = "\
||stream.example.test/ads/$script
||lh3.googleusercontent.com/*=s0$image,domain=stream.example.test|googleapiscdn.com
stream.example.test##.pc-catfixx
stream.example.test##.Ads
";
        let engine = ShieldEngine::new();
        assert!(!engine.status_flags().0);
        assert!(engine.load_from_filter_lists_text(&[abpvn_sample]));
        assert!(engine.status_flags().0);

        let disabled = HashSet::new();
        assert!(engine.should_block_url_with_context(
            "https://stream.example.test/ads/banner.js",
            Some("stream.example.test"),
            &disabled,
            "script",
            "get",
        ));
        assert!(engine.should_block_url_with_context(
            "https://lh3.googleusercontent.com/banner-ad-gif=s0",
            Some("stream.example.test"),
            &disabled,
            "image",
            "get",
        ));
        assert!(!engine.should_block_url_with_context(
            "https://lh3.googleusercontent.com/drive-viewer/img=s0",
            Some("drive.google.com"),
            &disabled,
            "image",
            "get",
        ));
        assert!(!engine.should_block_url_with_context(
            "https://lh3.googleusercontent.com/avatar=s0",
            Some("example.com"),
            &disabled,
            "image",
            "get",
        ));

        let css = engine
            .cosmetic_css_for_url("https://stream.example.test/", &disabled)
            .expect("expected cosmetic css");
        assert!(css.contains(".pc-catfixx"));
        assert!(css.contains(".Ads"));
        assert!(css.contains("display: none !important"));

        let mut paused = HashSet::new();
        paused.insert("stream.example.test".to_string());
        assert!(engine
            .cosmetic_css_for_url("https://stream.example.test/", &paused)
            .is_none());
        assert!(engine
            .cosmetic_css_for_url("https://www.youtube.com/watch?v=dQw4w9WgXcQ", &disabled)
            .is_none());

        // Verify serialized engine cache round-trip
        let tmp_dir = std::env::temp_dir().join(format!(
            "tpt_adblock_cache_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let bytes = engine
            .engine
            .read()
            .unwrap()
            .as_ref()
            .unwrap()
            .serialize();
        let sha_hex = crate::updater::sha256_hex(&bytes);
        std::fs::write(tmp_dir.join(FILTER_CACHE_FILENAME), &bytes).unwrap();
        // Missing SHA-256 sidecar must fail closed
        let tampered = ShieldEngine::new();
        assert!(!tampered.load_cached_engine(&tmp_dir));
        // Wrong SHA-256 sidecar must fail closed
        std::fs::write(tmp_dir.join(FILTER_CACHE_SHA256_FILENAME), "0".repeat(64)).unwrap();
        assert!(!tampered.load_cached_engine(&tmp_dir));
        // Matching SHA-256 sidecar loads cleanly
        std::fs::write(tmp_dir.join(FILTER_CACHE_SHA256_FILENAME), &sha_hex).unwrap();

        let reloaded = ShieldEngine::new();
        assert!(reloaded.load_cached_engine(&tmp_dir));
        assert!(reloaded.should_block_url_with_context(
            "https://lh3.googleusercontent.com/banner-ad-gif=s0",
            Some("stream.example.test"),
            &disabled,
            "image",
            "get",
        ));
        let reloaded_css = reloaded
            .cosmetic_css_for_url("https://stream.example.test/", &disabled)
            .unwrap();
        assert!(reloaded_css.contains(".pc-catfixx"));
        assert!(reloaded_css.contains(":is("));

        // Fragment stripping in extract_path_and_query & query/fragment stripping in is_oauth_or_login_path
        assert_eq!(extract_path_and_query("https://example.com#section/ads/"), "/");
        assert!(!ShieldEngine::should_allow_native_popup(
            "https://popunder.example/ad?ref=/login",
            Some("site.example"),
            true
        ));
        assert!(!ShieldEngine::should_allow_native_popup(
            "https://popunder.example/ad#/sso",
            Some("site.example"),
            true
        ));
        assert!(ShieldEngine::should_allow_native_popup(
            "https://auth.example/oauth/authorize?client_id=1",
            Some("site.example"),
            true
        ));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_netshield_mode_and_proxy_port_defaults_and_roundtrip() {
        let engine = ShieldEngine::new();
        assert_eq!(engine.netshield_mode(), NetShieldMode::Off);
        assert_eq!(engine.proxy_port(), None);
        assert_eq!(engine.netshield_counts(), (0, 0, 0));

        engine.set_netshield_mode(NetShieldMode::MalwareOnly);
        assert_eq!(engine.netshield_mode(), NetShieldMode::MalwareOnly);

        engine.set_netshield_mode(NetShieldMode::AdsTrackersMalware);
        assert_eq!(engine.netshield_mode(), NetShieldMode::AdsTrackersMalware);

        engine.set_netshield_mode(NetShieldMode::Off);
        assert_eq!(engine.netshield_mode(), NetShieldMode::Off);

        engine.set_proxy_port(Some(41234));
        assert_eq!(engine.proxy_port(), Some(41234));
        engine.set_proxy_port(Some(0));
        assert_eq!(engine.proxy_port(), None);
        engine.set_proxy_port(None);
        assert_eq!(engine.proxy_port(), None);
    }

    #[test]
    fn test_malware_and_tracker_constants_are_valid_and_disjoint() {
        assert!(!MALWARE_DOMAINS.is_empty());
        assert!(!TRACKER_DOMAINS.is_empty());

        let blocked_set: HashSet<&str> = BLOCKED_DOMAINS.iter().copied().collect();
        let mut malware_set = HashSet::with_capacity(MALWARE_DOMAINS.len());
        for &d in MALWARE_DOMAINS {
            assert!(!d.is_empty());
            assert!(!d.ends_with('.'), "malware domain has trailing dot: {d}");
            assert!(
                !d.bytes().any(|b| b.is_ascii_uppercase()),
                "malware domain must be lowercase: {d}"
            );
            assert!(malware_set.insert(d), "duplicate malware domain: {d}");
            assert!(
                !blocked_set.contains(d),
                "malware domain overlaps BLOCKED_DOMAINS: {d}"
            );
            assert!(
                !ShieldEngine::is_auth_exempt_host(Some(d)),
                "malware domain overlaps auth exempt list: {d}"
            );
        }
        for &d in MALWARE_DOMAINS {
            let mut rest = d;
            while let Some(dot) = rest.find('.') {
                let parent = &rest[dot + 1..];
                assert!(
                    !malware_set.contains(parent),
                    "redundant subdomain {d} in MALWARE_DOMAINS (parent {parent} already present)"
                );
                rest = parent;
            }
        }

        let mut tracker_set = HashSet::with_capacity(TRACKER_DOMAINS.len());
        for &d in TRACKER_DOMAINS {
            assert!(!d.is_empty());
            assert!(!d.ends_with('.'), "tracker domain has trailing dot: {d}");
            assert!(
                !d.bytes().any(|b| b.is_ascii_uppercase()),
                "tracker domain must be lowercase: {d}"
            );
            assert!(tracker_set.insert(d), "duplicate tracker domain: {d}");
            assert!(
                blocked_set.contains(d),
                "tracker domain must match BLOCKED_DOMAINS: {d}"
            );
            assert!(
                !ShieldEngine::is_auth_exempt_host(Some(d)),
                "tracker domain overlaps auth exempt list: {d}"
            );
        }
    }

    #[test]
    fn test_classify_netshield_host_modes_subdomains_loopback_and_auth_exempt() {
        let engine = ShieldEngine::new();
        assert!(engine.load_from_filter_lists_text(&["||custom-ad-cdn.example^"]));

        // Off mode classifies nothing.
        assert_eq!(
            engine.classify_netshield_host("coinhive.com", NetShieldMode::Off),
            None
        );
        assert_eq!(
            engine.classify_netshield_host("google-analytics.com", NetShieldMode::Off),
            None
        );
        assert_eq!(
            engine.classify_netshield_host("doubleclick.net", NetShieldMode::Off),
            None
        );

        // MalwareOnly classifies malware + subdomains only.
        assert_eq!(
            engine.classify_netshield_host("coinhive.com", NetShieldMode::MalwareOnly),
            Some(NetShieldCategory::Malware)
        );
        assert_eq!(
            engine.classify_netshield_host("  CDN.CoinHive.com. ", NetShieldMode::MalwareOnly),
            Some(NetShieldCategory::Malware)
        );
        assert_eq!(
            engine.classify_netshield_host("malware.wicar.org", NetShieldMode::MalwareOnly),
            Some(NetShieldCategory::Malware)
        );
        assert_eq!(
            engine.classify_netshield_host("dl.malware.wicar.org", NetShieldMode::MalwareOnly),
            Some(NetShieldCategory::Malware)
        );
        assert_eq!(
            engine.classify_netshield_host("google-analytics.com", NetShieldMode::MalwareOnly),
            None
        );
        assert_eq!(
            engine.classify_netshield_host("doubleclick.net", NetShieldMode::MalwareOnly),
            None
        );
        assert_eq!(
            engine.classify_netshield_host("pixel.shop.co.uk", NetShieldMode::MalwareOnly),
            None
        );

        // AdsTrackersMalware classifies all three categories and honors loopback + auth exemptions.
        assert_eq!(
            engine.classify_netshield_host("sub.authedmine.com", NetShieldMode::AdsTrackersMalware),
            Some(NetShieldCategory::Malware)
        );
        assert_eq!(
            engine.classify_netshield_host(
                "www.google-analytics.com",
                NetShieldMode::AdsTrackersMalware
            ),
            Some(NetShieldCategory::Tracker)
        );
        assert_eq!(
            engine.classify_netshield_host("beacon.shop.co.uk", NetShieldMode::AdsTrackersMalware),
            Some(NetShieldCategory::Tracker)
        );
        assert_eq!(
            engine.classify_netshield_host("doubleclick.net", NetShieldMode::AdsTrackersMalware),
            Some(NetShieldCategory::Ad)
        );
        assert_eq!(
            engine.classify_netshield_host("ads.news.com", NetShieldMode::AdsTrackersMalware),
            Some(NetShieldCategory::Ad)
        );
        assert_eq!(
            engine.classify_netshield_host(
                "custom-ad-cdn.example",
                NetShieldMode::AdsTrackersMalware
            ),
            Some(NetShieldCategory::Ad)
        );

        for allowed in [
            "",
            "localhost",
            "app.localhost",
            "127.0.0.1",
            "127.0.0.42",
            "::1",
            "[::1]",
            "accounts.google.com",
            "drive.google.com",
            "challenges.cloudflare.com",
            "login.microsoftonline.com",
            "github.com",
        ] {
            assert_eq!(
                engine.classify_netshield_host(allowed, NetShieldMode::AdsTrackersMalware),
                None,
                "expected {allowed} not to be classified by NetShield"
            );
        }
    }

    #[test]
    fn test_netshield_malware_only_and_full_modes_with_disabled_hosts() {
        let engine = ShieldEngine::new();
        let mut disabled = HashSet::new();
        disabled.insert("example.com".to_string());
        disabled.insert("coinhive.com".to_string());

        // Off mode respects disabled_hosts for everything.
        engine.set_netshield_mode(NetShieldMode::Off);
        assert_eq!(
            engine.evaluate_url_with_context(
                "https://coinhive.com/lib/coinhive.min.js",
                Some("example.com"),
                &disabled,
                "script",
                "get",
            ),
            (false, None)
        );

        // MalwareOnly blocks malware even when page_host or target_host is in disabled_hosts or auth-exempt.
        engine.set_netshield_mode(NetShieldMode::MalwareOnly);
        assert_eq!(
            engine.evaluate_url_with_context(
                "https://coinhive.com/lib/coinhive.min.js",
                Some("example.com"),
                &disabled,
                "script",
                "get",
            ),
            (true, Some(NetShieldCategory::Malware))
        );
        assert_eq!(
            engine.evaluate_url_with_context(
                "https://sub.dridex.net/payload.js",
                Some("accounts.google.com"),
                &disabled,
                "script",
                "get",
            ),
            (true, Some(NetShieldCategory::Malware))
        );
        assert!(engine.should_block_navigation(
            "https://coinhive.com/",
            Some("example.com"),
            &disabled,
        ));
        // Ads and trackers are NOT blocked on disabled_hosts in MalwareOnly mode.
        assert_eq!(
            engine.evaluate_url_with_context(
                "https://doubleclick.net/ads.js",
                Some("example.com"),
                &disabled,
                "script",
                "get",
            ),
            (false, None)
        );
        assert_eq!(
            engine.evaluate_url_with_context(
                "https://www.google-analytics.com/analytics.js",
                Some("example.com"),
                &disabled,
                "script",
                "get",
            ),
            (false, None)
        );
        // On non-disabled hosts, TPT Shield still blocks ads/trackers without NetShield category.
        assert_eq!(
            engine.evaluate_url_with_context(
                "https://doubleclick.net/ads.js",
                Some("other.com"),
                &disabled,
                "script",
                "get",
            ),
            (true, None)
        );

        // Per-site disabled_hosts disables ads/trackers even under AdsTrackersMalware (malware still blocked).
        engine.set_netshield_mode(NetShieldMode::AdsTrackersMalware);
        assert_eq!(
            engine.evaluate_url_with_context(
                "https://doubleclick.net/ads.js",
                Some("example.com"),
                &disabled,
                "script",
                "get",
            ),
            (false, None)
        );
        assert_eq!(
            engine.evaluate_url_with_context(
                "https://www.google-analytics.com/analytics.js",
                Some("example.com"),
                &disabled,
                "script",
                "get",
            ),
            (false, None)
        );
        assert_eq!(
            engine.evaluate_url_with_context(
                "https://doubleclick.net/ads.js",
                Some("other.com"),
                &disabled,
                "script",
                "get",
            ),
            (true, Some(NetShieldCategory::Ad))
        );
        assert!(engine.should_block_navigation(
            "https://doubleclick.net/",
            Some("example.com"),
            &disabled,
        ));
    }

    #[test]
    fn test_netshield_checker_and_category_counters() {
        let engine = Arc::new(ShieldEngine::new());
        let checker = engine.netshield_checker();

        assert_eq!(
            checker("coinhive.com", NetShieldMode::AdsTrackersMalware),
            Some(NetShieldCategory::Malware)
        );
        assert_eq!(
            checker("google-analytics.com", NetShieldMode::AdsTrackersMalware),
            Some(NetShieldCategory::Tracker)
        );
        assert_eq!(
            checker("doubleclick.net", NetShieldMode::AdsTrackersMalware),
            Some(NetShieldCategory::Ad)
        );
        assert_eq!(
            checker("doubleclick.net", NetShieldMode::MalwareOnly),
            None
        );
        assert_eq!(
            checker("github.com", NetShieldMode::AdsTrackersMalware),
            None
        );

        engine.record_netshield_block(NetShieldCategory::Ad);
        engine.record_netshield_block(NetShieldCategory::Ad);
        engine.record_netshield_block(NetShieldCategory::Tracker);
        engine.record_netshield_block(NetShieldCategory::Malware);
        engine.record_netshield_block(NetShieldCategory::Malware);
        engine.record_netshield_block(NetShieldCategory::Malware);
        assert_eq!(engine.netshield_counts(), (2, 1, 3));
    }

    #[test]
    fn test_build_curl_args_and_loopback_proxy_routing() {
        let url = "https://easylist.to/easylist/easylist.txt";
        let direct = ShieldEngine::build_curl_args(url, None, false);
        assert!(!direct.iter().any(|a| a == "--proxy"));
        assert_eq!(direct.last().map(String::as_str), Some(url));

        let zero_port = ShieldEngine::build_curl_args(url, Some(0), true);
        assert!(!zero_port.iter().any(|a| a == "--proxy" || a == "-K"));

        let proxied = ShieldEngine::build_curl_args(url, Some(41234), true);
        let proxy_idx = proxied
            .iter()
            .position(|a| a == "--proxy")
            .expect("missing --proxy flag");
        let k_idx = proxied
            .iter()
            .position(|a| a == "-K")
            .expect("missing -K flag");
        let dd_idx = proxied
            .iter()
            .position(|a| a == "--")
            .expect("missing -- separator");
        assert_eq!(proxied[proxy_idx + 1], "http://127.0.0.1:41234");
        assert_eq!(proxied[k_idx + 1], "-");
        assert!(k_idx + 1 < dd_idx, "-K - must appear before --: {proxied:?}");
        assert_eq!(proxied.len(), dd_idx + 2);
        assert_eq!(proxied[dd_idx + 1], url);

        // Verify curl.exe actually sends Proxy-Authorization through the local proxy listener.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut stream, _) = listener.accept().expect("accept curl");
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let _ = tx.send(req);
            let body = "||blocked.test^\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        });

        let fetched = ShieldEngine::fetch_url_via_system_curl(
            "http://netshield-proxy-test.invalid/list.txt",
            Some(port),
            Some("tpt:secret"),
        );
        handle.join().expect("proxy thread join");
        let raw_req = rx.recv().expect("received request");
        assert!(
            raw_req.starts_with("GET http://netshield-proxy-test.invalid/list.txt HTTP/1."),
            "unexpected proxy request: {raw_req}"
        );
        assert!(
            raw_req.to_ascii_lowercase().contains("proxy-authorization: basic "),
            "curl must send Proxy-Authorization via -K - before --: {raw_req}"
        );
        assert_eq!(fetched.as_deref(), Some("||blocked.test^\n"));
    }

    #[test]
    fn test_classify_netshield_host_port_normalization_and_ipv6() {
        let engine = ShieldEngine::new();
        assert!(engine.load_from_filter_lists_text(&[
            "||localhost^\n||127.0.0.1^\n||[::1]^\n||accounts.google.com^\n"
        ]));

        assert_eq!(
            engine.classify_netshield_host("coinhive.com:443", NetShieldMode::MalwareOnly),
            Some(NetShieldCategory::Malware)
        );
        assert_eq!(
            engine.classify_netshield_host("CoInHiVe.CoM.:443", NetShieldMode::AdsTrackersMalware),
            Some(NetShieldCategory::Malware)
        );
        assert_eq!(
            engine.classify_netshield_host("doubleclick.net:443", NetShieldMode::AdsTrackersMalware),
            Some(NetShieldCategory::Ad)
        );
        assert_eq!(
            engine.classify_netshield_host(
                "google-analytics.com:443",
                NetShieldMode::AdsTrackersMalware
            ),
            Some(NetShieldCategory::Tracker)
        );
        assert_eq!(
            engine.classify_netshield_host(
                "sub.google-analytics.com:8443",
                NetShieldMode::AdsTrackersMalware
            ),
            Some(NetShieldCategory::Tracker)
        );
        assert_eq!(
            engine.classify_netshield_host("ads.news.com:8080", NetShieldMode::AdsTrackersMalware),
            Some(NetShieldCategory::Ad)
        );

        for allowed in [
            "localhost:3000",
            "app.localhost:5173",
            "127.0.0.1:8080",
            "[::1]:8080",
            "::1",
            "::ffff:127.0.0.1",
            "accounts.google.com:443",
        ] {
            assert_eq!(
                engine.classify_netshield_host(allowed, NetShieldMode::AdsTrackersMalware),
                None,
                "expected {allowed} to return None after port/IPv6 normalization"
            );
        }
    }

    #[test]
    fn test_evaluate_url_exempts_loopback_even_with_ad_or_tracker_paths() {
        let engine = ShieldEngine::new();
        engine.set_netshield_mode(NetShieldMode::AdsTrackersMalware);
        let empty = HashSet::new();

        for url in [
            "http://127.0.0.1:8080/ads/banner.js",
            "http://localhost:3000/track.js",
            "http://[::1]:8080/ads/banner.js",
            "http://app.localhost:5173/pixel.gif",
        ] {
            assert_eq!(
                engine.evaluate_url_with_context(url, Some("localhost"), &empty, "script", "get"),
                (false, None),
                "expected loopback dev server URL {url} not to be blocked or counted"
            );
            assert!(
                !engine.should_block_navigation(url, Some("localhost"), &empty),
                "expected loopback navigation {url} not to be blocked"
            );
        }
    }

    #[test]
    fn test_curl_neutralizes_no_proxy_when_proxy_port_is_set() {
        let url = "http://netshield-noproxy-test.invalid/list.txt";
        let args = ShieldEngine::build_curl_args(url, Some(41234), false);
        let noproxy_idx = args
            .iter()
            .position(|a| a == "--noproxy")
            .expect("missing --noproxy flag");
        assert_eq!(args[noproxy_idx + 1], "");

        let cmd =
            ShieldEngine::build_curl_command(url, Some(41234), false).expect("System32 curl.exe");
        let envs: Vec<(String, Option<String>)> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|val| val.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert!(envs
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("no_proxy") && v.is_none()));

        // Verify curl.exe still routes through 127.0.0.1:<port> even when NO_PROXY=* is set in env.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut stream, _) = listener.accept().expect("accept curl");
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap_or(0);
            let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
            let body = "||noproxy-bypassed.test^\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        });

        let mut proxied_cmd =
            ShieldEngine::build_curl_command(url, Some(port), false).expect("System32 curl.exe");
        proxied_cmd.env("NO_PROXY", "*").env("no_proxy", "*");
        let out = proxied_cmd.output().expect("run curl.exe");
        handle.join().expect("proxy thread join");
        assert!(out.status.success(), "curl failed: {:?}", out.status);
        let raw_req = rx.recv().expect("received request");
        assert!(
            raw_req.starts_with("GET http://netshield-noproxy-test.invalid/list.txt HTTP/1."),
            "unexpected proxy request: {raw_req}"
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "||noproxy-bypassed.test^\n"
        );
    }

    #[test]
    fn test_hardening_popup_bypasses_loopback_ipv6_cache_bounds_and_curl_proto() {
        // Non-auth sites cannot bypass popup blocker via sized about:blank popunders
        assert!(!ShieldEngine::should_allow_native_popup(
            "about:blank",
            Some("popunder-site.example"),
            true
        ));
        assert!(!ShieldEngine::should_allow_native_popup(
            "",
            Some("popunder-site.example"),
            true
        ));
        // Dangerous non-HTTP schemes are never allowed even if opener is auth-exempt
        assert!(!ShieldEngine::should_allow_native_popup(
            "javascript:alert(1)",
            Some("x.com"),
            true
        ));
        assert!(!ShieldEngine::should_allow_native_popup(
            "file:///C:/Windows/System32/cmd.exe",
            Some("accounts.google.com"),
            true
        ));

        // Curl args lock HTTPS URLs to HTTPS-only (no downgrade) and separate options from URL with `--`
        let args =
            ShieldEngine::build_curl_args("https://easylist.to/easylist/easylist.txt", None, false);
        assert!(args.windows(2).any(|w| w == ["--proto", "=https"]));
        assert!(args.windows(2).any(|w| w == ["--proto-redir", "=https"]));
        assert_eq!(args.get(args.len() - 2).map(String::as_str), Some("--"));
        let http_args =
            ShieldEngine::build_curl_args("http://127.0.0.1:8080/list.txt", None, false);
        assert!(http_args.windows(2).any(|w| w == ["--proto", "=http,https"]));
        assert!(http_args.windows(2).any(|w| w == ["--proto-redir", "=http,https"]));
        assert!(ShieldEngine::fetch_url_via_system_curl("file:///C:/Windows/win.ini", None, None).is_none());
        assert!(ShieldEngine::fetch_url_via_system_curl("https://example.com/\nfoo", None, None).is_none());

        // IPv4-mapped IPv6 loopback is exempt in evaluate_url_with_context
        let engine = ShieldEngine::new();
        engine.set_netshield_mode(NetShieldMode::AdsTrackersMalware);
        let empty = HashSet::new();
        assert_eq!(
            engine.evaluate_url_with_context(
                "http://[::ffff:127.0.0.1]:8080/ads/banner.js",
                Some("localhost"),
                &empty,
                "script",
                "get",
            ),
            (false, None)
        );

        // Empty rule or host never matches
        assert!(!ShieldEngine::host_matches_rule("example.com", ""));
        assert!(!ShieldEngine::host_matches_rule("", "example.com"));
        assert!(!ShieldEngine::host_matches_rule("", ""));

        // IP addresses return themselves as registrable domain
        assert_eq!(ShieldEngine::registrable_domain("192.168.1.1"), "192.168.1.1");
        assert!(ShieldEngine::is_third_party("192.168.1.2", "192.168.1.1"));

        // Empty cache file is rejected before deserialization
        let tmp_dir = std::env::temp_dir().join(format!(
            "tpt_adblock_empty_cache_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        std::fs::write(tmp_dir.join(FILTER_CACHE_FILENAME), b"").unwrap();
        assert!(!engine.load_cached_engine(&tmp_dir));
        let _ = std::fs::remove_dir_all(&tmp_dir);

        // Concurrent cache refreshes get unique temp filenames
        let p1 = ShieldEngine::next_cache_tmp_path(Path::new("."));
        let p2 = ShieldEngine::next_cache_tmp_path(Path::new("."));
        assert_ne!(p1, p2);

        // Explicitly blocked YouTube ad hosts (e.g. ads.youtube.com) are not playback-exempt
        assert!(engine.should_block_url(
            "https://ads.youtube.com/ptracking?pltype=ad",
            Some("www.youtube.com"),
            &empty,
        ));
        assert!(engine.should_block_url(
            "https://ads.youtube.com/api/stats/playback?ns=yt",
            Some("www.youtube.com"),
            &empty,
        ));
    }

    #[test]
    fn test_partial_refresh_preserves_existing_engine_and_cleans_tmp() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "tpt_adblock_partial_refresh_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();

        let engine = ShieldEngine::new();
        let empty = HashSet::new();

        // When no engine is loaded yet, partial downloads load in memory but must NOT poison the 24h cache.
        assert!(engine.apply_downloaded_filter_lists(
            &tmp_dir,
            vec!["||existing-ad.example^\n".to_string()],
            FILTER_LIST_URLS.len(),
        ));
        assert!(engine.status_flags().0);
        assert!(engine.should_block_url(
            "https://existing-ad.example/script.js",
            Some("site.example"),
            &empty,
        ));
        let cache_path = tmp_dir.join(FILTER_CACHE_FILENAME);
        assert!(!cache_path.exists(), "partial cold-start must not persist 24h cache");

        // When a healthy engine is already loaded, a partial refresh (< quorum)
        // must NOT overwrite in-memory engine or cache.
        assert!(!engine.apply_downloaded_filter_lists(
            &tmp_dir,
            vec!["||new-partial-ad.example^\n".to_string()],
            FILTER_LIST_URLS.len(),
        ));
        assert!(engine.should_block_url(
            "https://existing-ad.example/script.js",
            Some("site.example"),
            &empty,
        ));
        assert!(!engine.should_block_url(
            "https://new-partial-ad.example/script.js",
            Some("site.example"),
            &empty,
        ));

        // When quorum is met, the engine and cache + SHA-256 sidecar ARE written.
        let full_lists = vec![
            "||existing-ad.example^\n".to_string(),
            "||new-full-ad.example^\n".to_string(),
        ];
        assert!(engine.apply_downloaded_filter_lists(&tmp_dir, full_lists.clone(), full_lists.len()));
        assert!(cache_path.is_file());
        assert!(tmp_dir.join(FILTER_CACHE_SHA256_FILENAME).is_file());
        assert!(engine.should_block_url(
            "https://new-full-ad.example/script.js",
            Some("site.example"),
            &empty,
        ));

        // CSS exfiltration bypasses (\75 rl, u/**/rl, image-set, non-allowlisted background-image) are dropped
        let css_eng = ShieldEngine::new();
        assert!(css_eng.load_from_filter_lists_text(&[
            "exfil.example##input:style(background-image: \\75 rl(https://evil.example/a))\n\
             exfil.example##input:style(background: image-set(\"https://evil.example/b\"))\n\
             exfil.example##.ad-box:style(display: none !important; opacity: 0 !important)\n"
        ]));
        let css = css_eng
            .cosmetic_css_for_url("https://exfil.example/", &empty)
            .expect("safe rule survives");
        assert!(css.contains(".ad-box"));
        assert!(!css.contains("evil.example"));

        // If renaming over target fails (e.g. target is a directory), no .tmp file is left behind.
        let bad_dir = tmp_dir.join("rename_fail");
        std::fs::create_dir_all(bad_dir.join(FILTER_CACHE_FILENAME)).unwrap();
        assert!(engine.apply_downloaded_filter_lists(&bad_dir, full_lists.clone(), full_lists.len()));
        let leftover_tmp = std::fs::read_dir(&bad_dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().ends_with(".tmp"));
        assert!(!leftover_tmp, ".tmp file must be cleaned up on write/rename error");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_document_navigation_subdomain_label_not_blocked_even_when_shield_disabled() {
        let engine = ShieldEngine::new();
        engine.set_netshield_mode(NetShieldMode::AdsTrackersMalware);
        let url = "https://analytics.mycompany.example/";
        let host = "analytics.mycompany.example";
        let empty = HashSet::new();
        assert!(!engine.should_block_navigation(url, Some(host), &empty));
        let disabled = HashSet::from([host.to_string()]);
        assert!(!engine.should_block_navigation(url, Some(host), &disabled));
    }

    #[test]
    fn test_vietnam_ad_domains_blocked_and_content_cdns_allowed() {
        let engine = ShieldEngine::new();
        let empty = HashSet::new();
        for url in [
            "https://media1.admicro.vn/core/adm_tracking.js",
            "https://s.eclick.vn/delivery/zone/123.js",
            "https://log.adtima.vn/sdk/track",
            "https://cdn.adbro.me/tags/adbro.js",
            "https://24h-ad.24hstatic.com/banner.js",
            "https://qc.coccoc.com/js/ads.js",
        ] {
            assert!(
                engine.should_block_url(url, Some("vnexpress.net"), &empty),
                "expected VN ad URL to be blocked: {url}"
            );
        }
        for url in [
            "https://kenh14cdn.com/203336854389633024/photo.jpg",
            "https://vnexpress.net/index.html",
            "https://dantri.com.vn/home.htm",
            "https://znews.vn/article.html",
            "https://tuoitre.vn/news.htm",
        ] {
            assert!(
                !engine.should_block_url(url, Some("vnexpress.net"), &empty),
                "expected legitimate VN content URL to be allowed: {url}"
            );
        }
    }
}
