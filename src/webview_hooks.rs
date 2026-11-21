use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use tao::event_loop::EventLoopProxy;
use tao::window::WindowId;
use wry::WebView;

use tpt_browser::adblock::ShieldEngine;
use tpt_browser::shortcuts::{claim_native_shortcut_dispatch, match_browser_shortcut};
use tpt_browser::storage::{
    normalize_permission_origin, BrowserState, DownloadEntry, DownloadState, PermissionDecision,
    SitePermissionKind, SitePermissionRule, TrackingPreventionLevel, VisualSearchProvider,
};
use tpt_browser::tab_manager::HistoryTraversalDirection;
use tpt_browser::ui::CookieEntry;
use tpt_browser::url_cleaner::{extract_host, is_http_or_https};
pub use tpt_browser::visual_search::encode_base64;
use tpt_browser::visual_search::{
    decode_base64, parse_image_data_url, VisualSearchRequest, MAX_VISUAL_SEARCH_IMAGE_BYTES,
};

use crate::{UserEvent, WindowEventKind};

pub const BROWSER_ARGS: &str = "--lang=en-US --disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection,WebRtcHideLocalIpsWithMdns,BackForwardCache,SpareRendererForSitePerProcess,Prerender2,OptimizationHints,Translate,AutofillServerCommunication,MediaRouter,DialMediaRouteProvider,InterestCohortFeature,PrivacySandboxSettings4,OptimizationTargetPrediction,SubresourceFilter,AttributionReportingCrossAppWeb,ConversionMeasurement,BrowsingTopics,BrowsingTopicsXHR,BrowsingTopicsDocumentAPI,InterestGroupStorage,AdInterestGroupAPI,Fledge,PrivateAggregationApi,SharedStorageAPI,PrivacySandboxAdsAPIsOverride,PrivacySandboxAdsAPIs,TrustTokens,FirstPartySets --disable-blink-features=AutomationControlled --force-webrtc-ip-handling-policy=disable_non_proxied_udp --webrtc-ip-handling-policy=disable_non_proxied_udp --enable-features=CalculateNativeWinOcclusion,IntensiveWakeUpThrottling,QuickIntensiveTimerThrottlingAfterLoading,UseEcoQoSForBackgroundProcess --renderer-process-limit=4 --disable-extensions --disable-default-apps --disable-background-networking --disable-component-update --disable-domain-reliability --disable-breakpad --disable-sync --disable-client-side-phishing-detection --no-pings --disk-cache-size=33554432 --media-cache-size=16777216 --enable-gpu-rasterization --enable-zero-copy";

#[derive(Debug, Default, Clone, Copy)]
pub struct NativeProfileOverrides<'a> {
    pub timezone_id: Option<&'a str>,
    pub geolocation: Option<(f64, f64)>,
}

#[allow(dead_code)]
pub fn build_browser_args(locale: Option<&str>, proxy_server: Option<&str>) -> String {
    let mut args = BROWSER_ARGS.to_string();
    if let Some(lang) = locale.map(str::trim).filter(|l| !l.is_empty() && !l.eq_ignore_ascii_case("en-US")) {
        args = args.replacen("--lang=en-US", &format!("--lang={lang}"), 1);
    }
    if let Some(proxy) = proxy_server.map(str::trim).filter(|p| !p.is_empty()) {
        args.push_str(&format!(" --proxy-server={proxy}"));
    }
    args
}

pub fn build_timezone_override_params(timezone_id: &str) -> String {
    serde_json::json!({ "timezoneId": timezone_id.trim() }).to_string()
}

pub fn build_geolocation_override_params(latitude: f64, longitude: f64) -> String {
    serde_json::json!({
        "latitude": latitude,
        "longitude": longitude,
        "accuracy": 100
    })
    .to_string()
}

static CACHED_CLIENT_HINTS: OnceLock<(String, String)> = OnceLock::new();
pub static NEXT_DOWNLOAD_ID: AtomicU64 = AtomicU64::new(1);

fn read_istream_bytes(
    stream: &windows::Win32::System::Com::IStream,
    max_bytes: usize,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let mut read = 0u32;
        let hr = unsafe { stream.Read(buf.as_mut_ptr().cast(), buf.len() as u32, Some(&mut read)) };
        if hr.is_err() || read == 0 {
            break;
        }
        if out.len().saturating_add(read as usize) > max_bytes {
            out.clear();
            break;
        }
        out.extend_from_slice(&buf[..read as usize]);
    }
    out
}

pub fn parse_chromium_version(browser_version_json: &str) -> (String, String) {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(browser_version_json) {
        if let Some(product) = val.get("product").and_then(|v| v.as_str()) {
            let ver_part = product.split('/').nth(1).unwrap_or(product).trim();
            let major = ver_part.split('.').next().unwrap_or("").trim();
            if !major.is_empty()
                && major.chars().all(|c| c.is_ascii_digit())
                && ver_part.contains('.')
                && ver_part.chars().all(|c| c.is_ascii_digit() || c == '.')
            {
                return (major.to_string(), ver_part.to_string());
            }
        }
    }
    ("134".to_string(), "134.0.6998.89".to_string())
}

fn build_client_hints(version_json: &str) -> (String, String) {
    let (major, full_ver) = parse_chromium_version(version_json);
    let ua = format!(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36"
    );
    let cdp_params = serde_json::json!({
        "userAgent": ua,
        "platform": "Win32",
        "userAgentMetadata": {
            "brands": [
                {"brand": "Chromium", "version": major},
                {"brand": "Not-A.Brand", "version": "99"},
                {"brand": "Google Chrome", "version": major}
            ],
            "fullVersionList": [
                {"brand": "Chromium", "version": full_ver},
                {"brand": "Not-A.Brand", "version": "99.0.0.0"},
                {"brand": "Google Chrome", "version": full_ver}
            ],
            "fullVersion": full_ver,
            "platform": "Windows",
            "platformVersion": "15.0.0",
            "architecture": "x86",
            "model": "",
            "mobile": false,
            "bitness": "64",
            "wow64": false
        }
    })
    .to_string();
    (ua, cdp_params)
}

pub fn cached_user_agent() -> Option<&'static str> {
    CACHED_CLIENT_HINTS.get().map(|(ua, _)| ua.as_str())
}

pub fn apply_core_security_settings(
    core: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2,
    zoom_enabled: bool,
    is_web_content: bool,
) -> Option<webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Settings> {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2Settings4, ICoreWebView2Settings5, ICoreWebView2Settings6,
        ICoreWebView2Settings8,
    };
    use windows_core::Interface;

    let settings = unsafe { core.Settings() }.ok()?;
    let _ = unsafe { settings.SetAreHostObjectsAllowed(false) };
    let _ = unsafe { settings.SetIsStatusBarEnabled(false) };
    let _ = unsafe { settings.SetIsZoomControlEnabled(zoom_enabled) };
    if let Ok(s8) = settings.cast::<ICoreWebView2Settings8>() {
        let _ = unsafe { s8.SetIsReputationCheckingRequired(false) };
    }
    if !is_web_content {
        let _ = unsafe { settings.SetIsBuiltInErrorPageEnabled(false) };
        if let Ok(s4) = settings.cast::<ICoreWebView2Settings4>() {
            let _ = unsafe { s4.SetIsPasswordAutosaveEnabled(false) };
            let _ = unsafe { s4.SetIsGeneralAutofillEnabled(false) };
        }
        if let Ok(s5) = settings.cast::<ICoreWebView2Settings5>() {
            let _ = unsafe { s5.SetIsPinchZoomEnabled(false) };
        }
        if let Ok(s6) = settings.cast::<ICoreWebView2Settings6>() {
            let _ = unsafe { s6.SetIsSwipeNavigationEnabled(false) };
        }
    }
    Some(settings)
}

pub fn harden_chrome_webview(wv: &WebView) {
    use webview2_com::CallDevToolsProtocolMethodCompletedHandler;
    use windows_core::HSTRING;
    use wry::WebViewExtWindows;

    if let Ok(core) = unsafe { wv.controller().CoreWebView2() } {
        if let Some(settings) = apply_core_security_settings(&core, false, false) {
            let _ = unsafe { settings.SetAreDefaultContextMenusEnabled(false) };
            let _ = unsafe { settings.SetAreDevToolsEnabled(false) };
        }
        if CACHED_CLIENT_HINTS.get().is_none() {
            let handler = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(|err, json| {
                if err.is_ok() && !json.is_empty() {
                    let _ = CACHED_CLIENT_HINTS.get_or_init(|| build_client_hints(&json));
                }
                Ok(())
            }));
            let _ = unsafe {
                core.CallDevToolsProtocolMethod(
                    &HSTRING::from("Browser.getVersion"),
                    &HSTRING::from("{}"),
                    &handler,
                )
            };
        }
    }
}

pub fn harden_internal_webview(wv: &WebView) {
    use wry::WebViewExtWindows;

    if let Ok(core) = unsafe { wv.controller().CoreWebView2() } {
        if let Some(settings) = apply_core_security_settings(&core, true, false) {
            let _ = unsafe { settings.SetAreDevToolsEnabled(false) };
        }
    }
}

pub fn is_webview_playing_audio(wv: &WebView) -> bool {
    use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2_8;
    use windows_core::Interface;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return false;
    };
    let Ok(core8) = core.cast::<ICoreWebView2_8>() else {
        return false;
    };
    let mut playing = windows_core::BOOL(0);
    unsafe { core8.IsDocumentPlayingAudio(&mut playing) }.is_ok() && playing.as_bool()
}

pub fn suspend_background_webview(wv: &WebView) {
    use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2_3;
    use webview2_com::TrySuspendCompletedHandler;
    use windows_core::Interface;
    use wry::WebViewExtWindows;

    if is_webview_playing_audio(wv) {
        return;
    }
    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let Ok(core3) = core.cast::<ICoreWebView2_3>() else {
        return;
    };
    let mut suspended = windows_core::BOOL(0);
    if unsafe { core3.IsSuspended(&mut suspended) }.is_ok() && suspended.as_bool() {
        return;
    }
    let handler = TrySuspendCompletedHandler::create(Box::new(|_, _| Ok(())));
    let _ = unsafe { core3.TrySuspend(&handler) };
}

pub fn clear_webview_browsing_data(wv: &WebView) {
    #[cfg(target_os = "windows")]
    {
        use webview2_com::Microsoft::Web::WebView2::Win32::{
            ICoreWebView2Profile2, ICoreWebView2_13,
        };
        use webview2_com::{
            CallDevToolsProtocolMethodCompletedHandler, ClearBrowsingDataCompletedHandler,
        };
        use windows_core::{Interface, HSTRING};
        use wry::WebViewExtWindows;

        let controller = wv.controller();
        if let Ok(core) = unsafe { controller.CoreWebView2() } {
            if let Ok(core13) = core.cast::<ICoreWebView2_13>() {
                if let Ok(profile) = unsafe { core13.Profile() } {
                    if let Ok(profile2) = profile.cast::<ICoreWebView2Profile2>() {
                        let handler = ClearBrowsingDataCompletedHandler::create(Box::new(|_| Ok(())));
                        let _ = unsafe { profile2.ClearBrowsingDataAll(&handler) };
                    }
                }
            }
            let empty_params = HSTRING::from("{}");
            for method in ["Network.clearBrowserCache", "Network.clearBrowserCookies"] {
                let method_h = HSTRING::from(method);
                let cdp_handler =
                    CallDevToolsProtocolMethodCompletedHandler::create(Box::new(|_, _| Ok(())));
                let _ = unsafe {
                    core.CallDevToolsProtocolMethod(&method_h, &empty_params, &cdp_handler)
                };
            }
        }
    }
}

fn permission_kind_to_w2(
    kind: SitePermissionKind,
) -> webview2_com::Microsoft::Web::WebView2::Win32::COREWEBVIEW2_PERMISSION_KIND {
    use webview2_com::Microsoft::Web::WebView2::Win32::*;
    match kind {
        SitePermissionKind::Camera => COREWEBVIEW2_PERMISSION_KIND_CAMERA,
        SitePermissionKind::Microphone => COREWEBVIEW2_PERMISSION_KIND_MICROPHONE,
        SitePermissionKind::Geolocation => COREWEBVIEW2_PERMISSION_KIND_GEOLOCATION,
        SitePermissionKind::Notifications => COREWEBVIEW2_PERMISSION_KIND_NOTIFICATIONS,
        SitePermissionKind::ClipboardRead => COREWEBVIEW2_PERMISSION_KIND_CLIPBOARD_READ,
        SitePermissionKind::Autoplay => COREWEBVIEW2_PERMISSION_KIND_AUTOPLAY,
        SitePermissionKind::MultipleAutomaticDownloads => {
            COREWEBVIEW2_PERMISSION_KIND_MULTIPLE_AUTOMATIC_DOWNLOADS
        }
        SitePermissionKind::LocalFonts => COREWEBVIEW2_PERMISSION_KIND_LOCAL_FONTS,
        SitePermissionKind::FileReadWrite => COREWEBVIEW2_PERMISSION_KIND_FILE_READ_WRITE,
        SitePermissionKind::Midi => COREWEBVIEW2_PERMISSION_KIND_MIDI_SYSTEM_EXCLUSIVE_MESSAGES,
        SitePermissionKind::WindowManagement => COREWEBVIEW2_PERMISSION_KIND_WINDOW_MANAGEMENT,
        SitePermissionKind::Sensors => COREWEBVIEW2_PERMISSION_KIND_OTHER_SENSORS,
    }
}

fn permission_kind_from_w2(
    raw: webview2_com::Microsoft::Web::WebView2::Win32::COREWEBVIEW2_PERMISSION_KIND,
) -> Option<SitePermissionKind> {
    use webview2_com::Microsoft::Web::WebView2::Win32::*;
    match raw {
        x if x == COREWEBVIEW2_PERMISSION_KIND_CAMERA => Some(SitePermissionKind::Camera),
        x if x == COREWEBVIEW2_PERMISSION_KIND_MICROPHONE => Some(SitePermissionKind::Microphone),
        x if x == COREWEBVIEW2_PERMISSION_KIND_GEOLOCATION => Some(SitePermissionKind::Geolocation),
        x if x == COREWEBVIEW2_PERMISSION_KIND_NOTIFICATIONS => {
            Some(SitePermissionKind::Notifications)
        }
        x if x == COREWEBVIEW2_PERMISSION_KIND_CLIPBOARD_READ => {
            Some(SitePermissionKind::ClipboardRead)
        }
        x if x == COREWEBVIEW2_PERMISSION_KIND_AUTOPLAY => Some(SitePermissionKind::Autoplay),
        x if x == COREWEBVIEW2_PERMISSION_KIND_MULTIPLE_AUTOMATIC_DOWNLOADS => {
            Some(SitePermissionKind::MultipleAutomaticDownloads)
        }
        x if x == COREWEBVIEW2_PERMISSION_KIND_LOCAL_FONTS => Some(SitePermissionKind::LocalFonts),
        x if x == COREWEBVIEW2_PERMISSION_KIND_FILE_READ_WRITE => {
            Some(SitePermissionKind::FileReadWrite)
        }
        x if x == COREWEBVIEW2_PERMISSION_KIND_MIDI_SYSTEM_EXCLUSIVE_MESSAGES => {
            Some(SitePermissionKind::Midi)
        }
        x if x == COREWEBVIEW2_PERMISSION_KIND_WINDOW_MANAGEMENT => {
            Some(SitePermissionKind::WindowManagement)
        }
        x if x == COREWEBVIEW2_PERMISSION_KIND_OTHER_SENSORS => Some(SitePermissionKind::Sensors),
        _ => None,
    }
}

fn permission_decision_to_w2(
    dec: PermissionDecision,
) -> webview2_com::Microsoft::Web::WebView2::Win32::COREWEBVIEW2_PERMISSION_STATE {
    use webview2_com::Microsoft::Web::WebView2::Win32::*;
    match dec {
        PermissionDecision::Ask => COREWEBVIEW2_PERMISSION_STATE_DEFAULT,
        PermissionDecision::Allow => COREWEBVIEW2_PERMISSION_STATE_ALLOW,
        PermissionDecision::Block => COREWEBVIEW2_PERMISSION_STATE_DENY,
    }
}

fn permission_decision_from_w2(
    state: webview2_com::Microsoft::Web::WebView2::Win32::COREWEBVIEW2_PERMISSION_STATE,
) -> PermissionDecision {
    use webview2_com::Microsoft::Web::WebView2::Win32::*;
    match state {
        x if x == COREWEBVIEW2_PERMISSION_STATE_ALLOW => PermissionDecision::Allow,
        x if x == COREWEBVIEW2_PERMISSION_STATE_DENY => PermissionDecision::Block,
        _ => PermissionDecision::Ask,
    }
}

fn tracking_level_to_w2(
    level: TrackingPreventionLevel,
) -> webview2_com::Microsoft::Web::WebView2::Win32::COREWEBVIEW2_TRACKING_PREVENTION_LEVEL {
    use webview2_com::Microsoft::Web::WebView2::Win32::*;
    match level {
        TrackingPreventionLevel::Off => COREWEBVIEW2_TRACKING_PREVENTION_LEVEL_NONE,
        TrackingPreventionLevel::Basic => COREWEBVIEW2_TRACKING_PREVENTION_LEVEL_BASIC,
        TrackingPreventionLevel::Balanced => COREWEBVIEW2_TRACKING_PREVENTION_LEVEL_BALANCED,
        TrackingPreventionLevel::Strict => COREWEBVIEW2_TRACKING_PREVENTION_LEVEL_STRICT,
    }
}

pub fn fetch_webview_cookies(wv: &WebView, window_id: WindowId, proxy: EventLoopProxy<UserEvent>) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2_2, COREWEBVIEW2_COOKIE_SAME_SITE_KIND,
        COREWEBVIEW2_COOKIE_SAME_SITE_KIND_LAX, COREWEBVIEW2_COOKIE_SAME_SITE_KIND_STRICT,
    };
    use webview2_com::{take_pwstr, GetCookiesCompletedHandler};
    use windows_core::{BOOL, Interface, HSTRING, PWSTR};
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let Ok(core2) = core.cast::<ICoreWebView2_2>() else {
        return;
    };
    let Ok(cm) = (unsafe { core2.CookieManager() }) else {
        return;
    };

    let handler = GetCookiesCompletedHandler::create(Box::new(move |err, list_opt| {
        if err.is_err() {
            return Ok(());
        }
        let mut cookies = Vec::new();
        if let Some(list) = list_opt {
            let mut count = 0u32;
            if unsafe { list.Count(&mut count) }.is_ok() {
                for i in 0..count {
                    let Ok(cookie) = (unsafe { list.GetValueAtIndex(i) }) else {
                        continue;
                    };
                    let mut name_raw = PWSTR::null();
                    let name = if unsafe { cookie.Name(&mut name_raw) }.is_ok() && !name_raw.is_null() {
                        take_pwstr(name_raw)
                    } else {
                        continue;
                    };
                    let mut dom_raw = PWSTR::null();
                    let domain = if unsafe { cookie.Domain(&mut dom_raw) }.is_ok() && !dom_raw.is_null() {
                        take_pwstr(dom_raw)
                    } else {
                        String::new()
                    };
                    let mut path_raw = PWSTR::null();
                    let path = if unsafe { cookie.Path(&mut path_raw) }.is_ok() && !path_raw.is_null() {
                        take_pwstr(path_raw)
                    } else {
                        "/".to_string()
                    };
                    let mut val_raw = PWSTR::null();
                    let value_raw = if unsafe { cookie.Value(&mut val_raw) }.is_ok() && !val_raw.is_null() {
                        take_pwstr(val_raw)
                    } else {
                        String::new()
                    };
                    let value_preview: String = if value_raw.chars().count() > 72 {
                        let truncated: String = value_raw.chars().take(72).collect();
                        format!("{truncated}...")
                    } else {
                        value_raw
                    };

                    let mut expires = -1.0f64;
                    let _ = unsafe { cookie.Expires(&mut expires) };
                    let mut is_session = BOOL(0);
                    let _ = unsafe { cookie.IsSession(&mut is_session) };
                    let mut is_http_only = BOOL(0);
                    let _ = unsafe { cookie.IsHttpOnly(&mut is_http_only) };
                    let mut is_secure = BOOL(0);
                    let _ = unsafe { cookie.IsSecure(&mut is_secure) };
                    let mut ss = COREWEBVIEW2_COOKIE_SAME_SITE_KIND::default();
                    let _ = unsafe { cookie.SameSite(&mut ss) };
                    let same_site = match ss {
                        x if x == COREWEBVIEW2_COOKIE_SAME_SITE_KIND_STRICT => "Strict",
                        x if x == COREWEBVIEW2_COOKIE_SAME_SITE_KIND_LAX => "Lax",
                        _ => "None",
                    }
                    .to_string();

                    cookies.push(CookieEntry {
                        name,
                        domain,
                        path,
                        value_preview,
                        expires_unix: (!is_session.as_bool() && expires > 0.0).then_some(expires),
                        is_session: is_session.as_bool(),
                        is_http_only: is_http_only.as_bool(),
                        is_secure: is_secure.as_bool(),
                        same_site,
                    });
                }
            }
        }
        let _ = proxy.send_event(UserEvent::Window {
            window_id,
            kind: WindowEventKind::CookiesLoaded { cookies },
        });
        Ok(())
    }));
    let _ = unsafe { cm.GetCookies(&HSTRING::new(), &handler) };
}

pub fn delete_webview_cookie(
    wv: &WebView,
    name: &str,
    domain: &str,
    path: &str,
    window_id: WindowId,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2_2;
    use windows_core::{Interface, HSTRING};
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let Ok(core2) = core.cast::<ICoreWebView2_2>() else {
        return;
    };
    if let Ok(cm) = unsafe { core2.CookieManager() } {
        let _ = unsafe {
            cm.DeleteCookiesWithDomainAndPath(
                &HSTRING::from(name),
                &HSTRING::from(domain),
                &HSTRING::from(path),
            )
        };
    }
    fetch_webview_cookies(wv, window_id, proxy);
}

pub fn delete_webview_cookies_for_domain(
    wv: &WebView,
    domain: &str,
    window_id: WindowId,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2_2;
    use webview2_com::{take_pwstr, GetCookiesCompletedHandler};
    use windows_core::{Interface, HSTRING, PWSTR};
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let Ok(core2) = core.cast::<ICoreWebView2_2>() else {
        return;
    };
    let Ok(cm) = (unsafe { core2.CookieManager() }) else {
        return;
    };

    let target = domain.trim().trim_start_matches('.').to_ascii_lowercase();
    let cm_del = cm.clone();
    let wv_ptr_safe_proxy = proxy.clone();
    let handler = GetCookiesCompletedHandler::create(Box::new(move |err, list_opt| {
        if err.is_ok() {
            if let Some(list) = list_opt {
                let mut count = 0u32;
                if unsafe { list.Count(&mut count) }.is_ok() {
                    for i in 0..count {
                        let Ok(cookie) = (unsafe { list.GetValueAtIndex(i) }) else {
                            continue;
                        };
                        let mut dom_raw = PWSTR::null();
                        let cd = if unsafe { cookie.Domain(&mut dom_raw) }.is_ok() && !dom_raw.is_null() {
                            take_pwstr(dom_raw).trim().trim_start_matches('.').to_ascii_lowercase()
                        } else {
                            String::new()
                        };
                        if !target.is_empty() && cd == target {
                            let _ = unsafe { cm_del.DeleteCookie(&cookie) };
                        }
                    }
                }
            }
        }
        let _ = wv_ptr_safe_proxy.send_event(UserEvent::Window {
            window_id,
            kind: WindowEventKind::RefreshCookiesRequested,
        });
        Ok(())
    }));
    let _ = unsafe { cm.GetCookies(&HSTRING::new(), &handler) };
}

pub fn delete_all_webview_cookies(wv: &WebView) {
    use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2_2;
    use windows_core::Interface;
    use wry::WebViewExtWindows;

    if let Ok(core) = unsafe { wv.controller().CoreWebView2() } {
        if let Ok(core2) = core.cast::<ICoreWebView2_2>() {
            if let Ok(cm) = unsafe { core2.CookieManager() } {
                let _ = unsafe { cm.DeleteAllCookies() };
            }
        }
    }
}

pub fn apply_profile_privacy_settings(
    wv: &WebView,
    level: TrackingPreventionLevel,
    rules: &[SitePermissionRule],
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2Profile3, ICoreWebView2Profile4, ICoreWebView2_13,
    };
    use webview2_com::SetPermissionStateCompletedHandler;
    use windows_core::{Interface, HSTRING};
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let Ok(core13) = core.cast::<ICoreWebView2_13>() else {
        return;
    };
    let Ok(profile) = (unsafe { core13.Profile() }) else {
        return;
    };
    if let Ok(profile3) = profile.cast::<ICoreWebView2Profile3>() {
        let _ = unsafe { profile3.SetPreferredTrackingPreventionLevel(tracking_level_to_w2(level)) };
    }
    if let Ok(profile4) = profile.cast::<ICoreWebView2Profile4>() {
        for rule in rules {
            let handler = SetPermissionStateCompletedHandler::create(Box::new(|_| Ok(())));
            let _ = unsafe {
                profile4.SetPermissionState(
                    permission_kind_to_w2(rule.kind),
                    &HSTRING::from(rule.origin.as_str()),
                    permission_decision_to_w2(rule.decision),
                    &handler,
                )
            };
        }
    }
}

pub fn set_webview_profile_permission(
    wv: &WebView,
    origin: &str,
    kind: SitePermissionKind,
    decision: PermissionDecision,
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{ICoreWebView2Profile4, ICoreWebView2_13};
    use webview2_com::SetPermissionStateCompletedHandler;
    use windows_core::{Interface, HSTRING};
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let Ok(core13) = core.cast::<ICoreWebView2_13>() else {
        return;
    };
    let Ok(profile) = (unsafe { core13.Profile() }) else {
        return;
    };
    if let Ok(profile4) = profile.cast::<ICoreWebView2Profile4>() {
        let handler = SetPermissionStateCompletedHandler::create(Box::new(|_| Ok(())));
        let _ = unsafe {
            profile4.SetPermissionState(
                permission_kind_to_w2(kind),
                &HSTRING::from(origin),
                permission_decision_to_w2(decision),
                &handler,
            )
        };
    }
}

pub fn fetch_webview_profile_permissions(
    wv: &WebView,
    window_id: WindowId,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2Profile4, ICoreWebView2_13, COREWEBVIEW2_PERMISSION_KIND,
        COREWEBVIEW2_PERMISSION_STATE,
    };
    use webview2_com::{take_pwstr, GetNonDefaultPermissionSettingsCompletedHandler};
    use windows_core::{Interface, PWSTR};
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let Ok(core13) = core.cast::<ICoreWebView2_13>() else {
        return;
    };
    let Ok(profile) = (unsafe { core13.Profile() }) else {
        return;
    };
    let Ok(profile4) = profile.cast::<ICoreWebView2Profile4>() else {
        return;
    };

    let handler = GetNonDefaultPermissionSettingsCompletedHandler::create(Box::new(
        move |err, view_opt| {
            if err.is_err() {
                return Ok(());
            }
            let mut rules = Vec::new();
            if let Some(view) = view_opt {
                let mut count = 0u32;
                if unsafe { view.Count(&mut count) }.is_ok() {
                    let now_unix = BrowserState::now_unix();
                    for i in 0..count {
                        let Ok(setting) = (unsafe { view.GetValueAtIndex(i) }) else {
                            continue;
                        };
                        let mut raw_kind = COREWEBVIEW2_PERMISSION_KIND::default();
                        if unsafe { setting.PermissionKind(&mut raw_kind) }.is_err() {
                            continue;
                        }
                        let Some(kind) = permission_kind_from_w2(raw_kind) else {
                            continue;
                        };
                        let mut raw_origin = PWSTR::null();
                        let origin_str = if unsafe { setting.PermissionOrigin(&mut raw_origin) }.is_ok()
                            && !raw_origin.is_null()
                        {
                            take_pwstr(raw_origin)
                        } else {
                            continue;
                        };
                        let Some(origin) = normalize_permission_origin(&origin_str) else {
                            continue;
                        };
                        let mut raw_state = COREWEBVIEW2_PERMISSION_STATE::default();
                        if unsafe { setting.PermissionState(&mut raw_state) }.is_err() {
                            continue;
                        }
                        let decision = permission_decision_from_w2(raw_state);
                        if decision != PermissionDecision::Ask {
                            rules.push(SitePermissionRule {
                                origin,
                                kind,
                                decision,
                                updated_at_unix: now_unix,
                            });
                        }
                    }
                }
            }
            let _ = proxy.send_event(UserEvent::Window {
                window_id,
                kind: WindowEventKind::ProfilePermissionsLoaded { rules },
            });
            Ok(())
        },
    ));
    let _ = unsafe { profile4.GetNonDefaultPermissionSettings(&handler) };
}

pub fn install_permission_listener(
    wv: &WebView,
    window_id: WindowId,
    state: Arc<RwLock<BrowserState>>,
    incognito_rules: Option<Arc<RwLock<Vec<SitePermissionRule>>>>,
    incognito_defaults: Option<Arc<RwLock<BTreeMap<SitePermissionKind, PermissionDecision>>>>,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::COREWEBVIEW2_PERMISSION_KIND;
    use webview2_com::{take_pwstr, PermissionRequestedEventHandler};
    use windows_core::PWSTR;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };

    let mut token = Default::default();
    let handler = PermissionRequestedEventHandler::create(Box::new(move |_, args| {
        let Some(args) = args else {
            return Ok(());
        };
        let mut raw_kind = COREWEBVIEW2_PERMISSION_KIND::default();
        if unsafe { args.PermissionKind(&mut raw_kind) }.is_err() {
            return Ok(());
        }
        let Some(kind) = permission_kind_from_w2(raw_kind) else {
            return Ok(());
        };
        let mut raw_uri = PWSTR::null();
        let uri = if unsafe { args.Uri(&mut raw_uri) }.is_ok() && !raw_uri.is_null() {
            take_pwstr(raw_uri)
        } else {
            String::new()
        };
        let Some(origin) = normalize_permission_origin(&uri) else {
            return Ok(());
        };

        let decision = if let (Some(rules_lock), Some(defs_lock)) =
            (&incognito_rules, &incognito_defaults)
        {
            let rules = rules_lock.read().ok();
            let defs = defs_lock.read().ok();
            match (rules, defs) {
                (Some(r), Some(d)) => BrowserState::effective_permission_in(&r, &d, &origin, kind),
                _ => PermissionDecision::Ask,
            }
        } else {
            state
                .read()
                .map(|s| s.effective_permission(&origin, kind))
                .unwrap_or(PermissionDecision::Ask)
        };

        if decision != PermissionDecision::Ask {
            let _ = unsafe { args.SetState(permission_decision_to_w2(decision)) };
        }
        let _ = proxy.send_event(UserEvent::Window {
            window_id,
            kind: WindowEventKind::PermissionObserved { origin, kind },
        });
        Ok(())
    }));
    let _ = unsafe { core.add_PermissionRequested(&handler, &mut token) };
}

pub fn set_webview_memory_level(wv: &WebView, low: bool) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2_19, ICoreWebView2_3, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW,
        COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL,
    };
    use windows_core::Interface;
    use wry::WebViewExtWindows;

    if let Ok(core) = unsafe { wv.controller().CoreWebView2() } {
        if !low {
            if let Ok(core3) = core.cast::<ICoreWebView2_3>() {
                let mut suspended = windows_core::BOOL(0);
                if unsafe { core3.IsSuspended(&mut suspended) }.is_ok() && suspended.as_bool() {
                    let _ = unsafe { core3.Resume() };
                }
            }
        }
        if let Ok(core19) = core.cast::<ICoreWebView2_19>() {
            let level = if low {
                COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW
            } else {
                COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL
            };
            let _ = unsafe { core19.SetMemoryUsageTargetLevel(level) };
        }
    }
}

#[derive(Clone)]
enum PendingCoreAction {
    NavigateUrl(String),
    VisualSearch(VisualSearchRequest),
}

fn dispatch_visual_search_request(
    core: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2,
    request: &VisualSearchRequest,
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2Environment2, ICoreWebView2_2,
    };
    use windows::Win32::UI::Shell::SHCreateMemStream;
    use windows_core::{Interface, HSTRING};

    let Some(body) = &request.body else {
        let _ = unsafe { core.Navigate(&HSTRING::from(request.url.as_str())) };
        return;
    };
    let Ok(core2) = core.cast::<ICoreWebView2_2>() else {
        return;
    };
    let Ok(env) = (unsafe { core2.Environment() }) else {
        return;
    };
    let Ok(env2) = env.cast::<ICoreWebView2Environment2>() else {
        return;
    };
    let Some(stream) = (unsafe { SHCreateMemStream(Some(body)) }) else {
        return;
    };
    let Ok(req) = (unsafe {
        env2.CreateWebResourceRequest(
            &HSTRING::from(request.url.as_str()),
            &HSTRING::from(request.method),
            &stream,
            &HSTRING::from(request.headers.as_str()),
        )
    }) else {
        return;
    };
    let _ = unsafe { core2.NavigateWithWebResourceRequest(&req) };
}

fn dispatch_pending_action(
    core: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2,
    action: &PendingCoreAction,
) {
    use windows_core::HSTRING;

    match action {
        PendingCoreAction::NavigateUrl(url) => {
            let _ = unsafe { core.Navigate(&HSTRING::from(url.as_str())) };
        }
        PendingCoreAction::VisualSearch(req) => {
            dispatch_visual_search_request(core, req);
        }
    }
}

fn schedule_cdp_overrides_and_then(
    core: webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2,
    ua: &str,
    cdp_params: &str,
    action: PendingCoreAction,
    alive: Arc<AtomicBool>,
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Settings2;
    use webview2_com::CallDevToolsProtocolMethodCompletedHandler;
    use windows_core::{Interface, HSTRING};

    if !alive.load(Ordering::Acquire) {
        return;
    }
    if let Some(settings) = apply_core_security_settings(&core, true, true) {
        if let Ok(settings2) = settings.cast::<ICoreWebView2Settings2>() {
            let _ = unsafe { settings2.SetUserAgent(&HSTRING::from(ua)) };
        }
    }

    let params_hs = HSTRING::from(cdp_params);
    let core_net = core.clone();
    let params_net = params_hs.clone();
    let alive_emul = Arc::clone(&alive);
    let action_emul = action.clone();
    let fallback_action = action;

    // Apply UA + Client Hints asynchronously (never blocking the Win32 message loop), then dispatch.
    let emul_handler = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(move |_, _| {
        if !alive_emul.load(Ordering::Acquire) {
            return Ok(());
        }
        let core_nav = core_net.clone();
        let action_nav = action_emul.clone();
        let action_err = action_emul.clone();
        let alive_nav = Arc::clone(&alive_emul);
        let net_handler = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(move |_, _| {
            if alive_nav.load(Ordering::Acquire) {
                dispatch_pending_action(&core_nav, &action_nav);
            }
            Ok(())
        }));
        if unsafe {
            core_net.CallDevToolsProtocolMethod(
                &HSTRING::from("Network.setUserAgentOverride"),
                &params_net,
                &net_handler,
            )
        }
        .is_err()
            && alive_emul.load(Ordering::Acquire)
        {
            dispatch_pending_action(&core_net, &action_err);
        }
        Ok(())
    }));

    if unsafe {
        core.CallDevToolsProtocolMethod(
            &HSTRING::from("Emulation.setUserAgentOverride"),
            &params_hs,
            &emul_handler,
        )
    }
    .is_err()
        && alive.load(Ordering::Acquire)
    {
        dispatch_pending_action(&core, &fallback_action);
    }
}

fn with_client_hints_and_dispatch(
    core: webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2,
    action: PendingCoreAction,
    alive: Arc<AtomicBool>,
) {
    use webview2_com::CallDevToolsProtocolMethodCompletedHandler;
    use windows_core::HSTRING;

    apply_native_profile_cdp_overrides(&core, &NativeProfileOverrides::default());

    if let Some((ua, cdp_params)) = CACHED_CLIENT_HINTS.get() {
        schedule_cdp_overrides_and_then(core, ua, cdp_params, action, alive);
        return;
    }

    let core_next = core.clone();
    let action_next = action.clone();
    let fallback_action = action;
    let alive_cb = Arc::clone(&alive);
    let handler = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(move |err, json| {
        if !alive_cb.load(Ordering::Acquire) {
            return Ok(());
        }
        let (ua, cdp_params) = CACHED_CLIENT_HINTS.get_or_init(|| {
            if err.is_ok() {
                build_client_hints(&json)
            } else {
                build_client_hints("{}")
            }
        });
        schedule_cdp_overrides_and_then(
            core_next.clone(),
            ua,
            cdp_params,
            action_next.clone(),
            Arc::clone(&alive_cb),
        );
        Ok(())
    }));
    if unsafe {
        core.CallDevToolsProtocolMethod(
            &HSTRING::from("Browser.getVersion"),
            &HSTRING::from("{}"),
            &handler,
        )
    }
    .is_err()
        && alive.load(Ordering::Acquire)
    {
        dispatch_pending_action(&core, &fallback_action);
    }
}

/// Applies optional native timezone and geolocation overrides via CDP (`Emulation.setTimezoneOverride`
/// and `Emulation.setGeolocationOverride`) without JS prototype hooking.
pub fn apply_native_profile_cdp_overrides(
    core: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2,
    overrides: &NativeProfileOverrides<'_>,
) {
    use webview2_com::CallDevToolsProtocolMethodCompletedHandler;
    use windows_core::HSTRING;

    if let Some(tz) = overrides.timezone_id.map(str::trim).filter(|t| !t.is_empty()) {
        let params = HSTRING::from(build_timezone_override_params(tz));
        let handler = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(|_, _| Ok(())));
        let _ = unsafe {
            core.CallDevToolsProtocolMethod(
                &HSTRING::from("Emulation.setTimezoneOverride"),
                &params,
                &handler,
            )
        };
    }
    if let Some((lat, lon)) = overrides.geolocation {
        let params = HSTRING::from(build_geolocation_override_params(lat, lon));
        let handler = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(|_, _| Ok(())));
        let _ = unsafe {
            core.CallDevToolsProtocolMethod(
                &HSTRING::from("Emulation.setGeolocationOverride"),
                &params,
                &handler,
            )
        };
    }
}

pub fn configure_webview_and_navigate(
    wv: &WebView,
    target_url: String,
    alive: Arc<AtomicBool>,
) {
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        let _ = wv.load_url(&target_url);
        return;
    };

    with_client_hints_and_dispatch(core, PendingCoreAction::NavigateUrl(target_url), alive);
}

pub fn navigate_webview_visual_search(
    wv: &WebView,
    request: VisualSearchRequest,
    alive: Arc<AtomicBool>,
    apply_cdp_first: bool,
) {
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    if apply_cdp_first {
        with_client_hints_and_dispatch(core, PendingCoreAction::VisualSearch(request), alive);
    } else {
        dispatch_visual_search_request(&core, &request);
    }
}

pub fn install_side_panel_history_listener(
    wv: &WebView,
    window_id: WindowId,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::HistoryChangedEventHandler;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let mut token = Default::default();
    let handler = HistoryChangedEventHandler::create(Box::new(move |sender, _| {
        let Some(core_wv) = sender else {
            return Ok(());
        };
        let (url, can_go_back, _) = read_webview_history_state(&core_wv);
        let _ = proxy.send_event(UserEvent::Window {
            window_id,
            kind: WindowEventKind::VisualSearchPanelHistoryChanged { url, can_go_back },
        });
        Ok(())
    }));
    let _ = unsafe { core.add_HistoryChanged(&handler, &mut token) };
}

pub fn try_webview_go_back(wv: &WebView) -> bool {
    use windows_core::BOOL;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return false;
    };
    let mut can = BOOL(0);
    if unsafe { core.CanGoBack(&mut can) }.is_ok() && can.as_bool() {
        return unsafe { core.GoBack() }.is_ok();
    }
    false
}

pub fn capture_webview_viewport_jpeg(
    wv: &WebView,
    window_id: WindowId,
    tab_id: u64,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::CapturePreviewCompletedHandler;
    use webview2_com::Microsoft::Web::WebView2::Win32::COREWEBVIEW2_CAPTURE_PREVIEW_IMAGE_FORMAT_JPEG;
    use windows::Win32::System::Com::STREAM_SEEK_SET;
    use windows::Win32::UI::Shell::SHCreateMemStream;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let Some(stream) = (unsafe { SHCreateMemStream(None) }) else {
        return;
    };
    let stream_read = stream.clone();
    let handler = CapturePreviewCompletedHandler::create(Box::new(move |err| {
        if err.is_err() {
            return Ok(());
        }
        if unsafe { stream_read.Seek(0, STREAM_SEEK_SET, None) }.is_err() {
            return Ok(());
        }
        let jpeg_bytes = read_istream_bytes(&stream_read, 8 * 1024 * 1024);
        if !jpeg_bytes.is_empty() {
            let _ = proxy.send_event(UserEvent::Window {
                window_id,
                kind: WindowEventKind::VisualSearchViewportCaptured { tab_id, jpeg_bytes },
            });
        }
        Ok(())
    }));
    let _ = unsafe {
        core.CapturePreview(
            COREWEBVIEW2_CAPTURE_PREVIEW_IMAGE_FORMAT_JPEG,
            &stream,
            &handler,
        )
    };
}

#[allow(clippy::too_many_arguments)]
pub fn capture_webview_clip_jpeg(
    wv: &WebView,
    window_id: WindowId,
    _tab_id: u64,
    page_x: f64,
    page_y: f64,
    width: f64,
    height: f64,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::CallDevToolsProtocolMethodCompletedHandler;
    use windows_core::HSTRING;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        let _ = proxy.send_event(UserEvent::Window {
            window_id,
            kind: WindowEventKind::StartVisualSearchCapture,
        });
        return;
    };
    let params = serde_json::json!({
        "format": "jpeg",
        "quality": 90,
        "captureBeyondViewport": true,
        "clip": {
            "x": page_x.max(0.0),
            "y": page_y.max(0.0),
            "width": width.clamp(1.0, 4096.0),
            "height": height.clamp(1.0, 4096.0),
            "scale": 1
        }
    })
    .to_string();
    let proxy_done = proxy.clone();
    let handler = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(move |err, json| {
        if err.is_ok() && !json.is_empty() {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&json) {
                if let Some(b64) = val.get("data").and_then(|v| v.as_str()) {
                    if let Some(bytes) = decode_base64(b64) {
                        if !bytes.is_empty() && bytes.len() <= MAX_VISUAL_SEARCH_IMAGE_BYTES {
                            let _ = proxy_done.send_event(UserEvent::Window {
                                window_id,
                                kind: WindowEventKind::VisualSearchImageBytes {
                                    bytes,
                                    mime: "image/jpeg".to_string(),
                                    filename: "capture.jpg".to_string(),
                                },
                            });
                            return Ok(());
                        }
                    }
                }
            }
        }
        let _ = proxy_done.send_event(UserEvent::Window {
            window_id,
            kind: WindowEventKind::StartVisualSearchCapture,
        });
        Ok(())
    }));
    if unsafe {
        core.CallDevToolsProtocolMethod(
            &HSTRING::from("Page.captureScreenshot"),
            &HSTRING::from(params.as_str()),
            &handler,
        )
    }
    .is_err()
    {
        let _ = proxy.send_event(UserEvent::Window {
            window_id,
            kind: WindowEventKind::StartVisualSearchCapture,
        });
    }
}

pub fn install_visual_search_context_menu(
    wv: &WebView,
    window_id: WindowId,
    state: Arc<RwLock<BrowserState>>,
    incognito_provider: Option<Arc<RwLock<VisualSearchProvider>>>,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2Environment9, ICoreWebView2_11, ICoreWebView2_2,
        COREWEBVIEW2_CONTEXT_MENU_ITEM_KIND_COMMAND, COREWEBVIEW2_CONTEXT_MENU_ITEM_KIND_SEPARATOR,
        COREWEBVIEW2_CONTEXT_MENU_TARGET_KIND_IMAGE,
    };
    use webview2_com::{
        take_pwstr, ContextMenuRequestedEventHandler, CustomItemSelectedEventHandler,
    };
    use windows::Win32::System::Com::IStream;
    use windows_core::{Interface, BOOL, HSTRING, PWSTR};
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let Ok(core11) = core.cast::<ICoreWebView2_11>() else {
        return;
    };

    let mut token = Default::default();
    let handler = ContextMenuRequestedEventHandler::create(Box::new(move |sender, args| {
        let Some(core_wv) = sender else {
            return Ok(());
        };
        let Some(args) = args else {
            return Ok(());
        };
        let Ok(target) = (unsafe { args.ContextMenuTarget() }) else {
            return Ok(());
        };
        let Ok(items) = (unsafe { args.MenuItems() }) else {
            return Ok(());
        };
        let Ok(core2) = core_wv.cast::<ICoreWebView2_2>() else {
            return Ok(());
        };
        let Ok(env) = (unsafe { core2.Environment() }) else {
            return Ok(());
        };
        let Ok(env9) = env.cast::<ICoreWebView2Environment9>() else {
            return Ok(());
        };

        let provider = if let Some(incog) = &incognito_provider {
            incog.read().map(|g| *g).unwrap_or_default()
        } else {
            state
                .read()
                .map(|s| s.visual_search_provider)
                .unwrap_or_default()
        };

        let mut target_kind = Default::default();
        if unsafe { target.Kind(&mut target_kind) }.is_err() {
            return Ok(());
        }
        let mut count = 0u32;
        if unsafe { items.Count(&mut count) }.is_err() {
            return Ok(());
        }

        if let Ok(sep) = unsafe {
            env9.CreateContextMenuItem(
                &HSTRING::new(),
                None::<&IStream>,
                COREWEBVIEW2_CONTEXT_MENU_ITEM_KIND_SEPARATOR,
            )
        } {
            if unsafe { items.InsertValueAtIndex(count, &sep) }.is_ok() {
                count += 1;
            }
        }

        if target_kind == COREWEBVIEW2_CONTEXT_MENU_TARGET_KIND_IMAGE {
            let mut has_src = BOOL(0);
            let mut source_uri = String::new();
            if unsafe { target.HasSourceUri(&mut has_src) }.is_ok() && has_src.as_bool() {
                let mut ptr = PWSTR::null();
                if unsafe { target.SourceUri(&mut ptr) }.is_ok() && !ptr.is_null() {
                    source_uri = take_pwstr(ptr);
                }
            }

            let label = format!("Search image with {}", provider.label());
            if let Ok(item) = unsafe {
                env9.CreateContextMenuItem(
                    &HSTRING::from(label.as_str()),
                    None::<&IStream>,
                    COREWEBVIEW2_CONTEXT_MENU_ITEM_KIND_COMMAND,
                )
            } {
                let proxy_img = proxy.clone();
                let uri_owned = source_uri;
                let mut sel_token = Default::default();
                let sel_handler = CustomItemSelectedEventHandler::create(Box::new(move |_, _| {
                    let kind = if is_http_or_https(&uri_owned) {
                        WindowEventKind::VisualSearchImageUrl {
                            url: uri_owned.clone(),
                        }
                    } else if let Some((bytes, mime, filename)) =
                        parse_image_data_url(&uri_owned, MAX_VISUAL_SEARCH_IMAGE_BYTES)
                    {
                        WindowEventKind::VisualSearchImageBytes {
                            bytes,
                            mime,
                            filename,
                        }
                    } else {
                        WindowEventKind::StartVisualSearchCapture
                    };
                    let _ = proxy_img.send_event(UserEvent::Window { window_id, kind });
                    Ok(())
                }));
                let _ = unsafe { item.add_CustomItemSelected(&sel_handler, &mut sel_token) };
                if unsafe { items.InsertValueAtIndex(count, &item) }.is_ok() {
                    count += 1;
                }
            }

            if let Ok(area_item) = unsafe {
                env9.CreateContextMenuItem(
                    &HSTRING::from("Visual search area on page"),
                    None::<&IStream>,
                    COREWEBVIEW2_CONTEXT_MENU_ITEM_KIND_COMMAND,
                )
            } {
                let proxy_area = proxy.clone();
                let mut sel_token = Default::default();
                let sel_handler = CustomItemSelectedEventHandler::create(Box::new(move |_, _| {
                    let _ = proxy_area.send_event(UserEvent::Window {
                        window_id,
                        kind: WindowEventKind::StartVisualSearchCapture,
                    });
                    Ok(())
                }));
                let _ = unsafe { area_item.add_CustomItemSelected(&sel_handler, &mut sel_token) };
                let _ = unsafe { items.InsertValueAtIndex(count, &area_item) };
            }
        } else if let Ok(page_item) = unsafe {
            env9.CreateContextMenuItem(
                &HSTRING::from("Visual search on this page"),
                None::<&IStream>,
                COREWEBVIEW2_CONTEXT_MENU_ITEM_KIND_COMMAND,
            )
        } {
            let proxy_page = proxy.clone();
            let mut sel_token = Default::default();
            let sel_handler = CustomItemSelectedEventHandler::create(Box::new(move |_, _| {
                let _ = proxy_page.send_event(UserEvent::Window {
                    window_id,
                    kind: WindowEventKind::StartVisualSearchCapture,
                });
                Ok(())
            }));
            let _ = unsafe { page_item.add_CustomItemSelected(&sel_handler, &mut sel_token) };
            let _ = unsafe { items.InsertValueAtIndex(count, &page_item) };
        }
        Ok(())
    }));
    let _ = unsafe { core11.add_ContextMenuRequested(&handler, &mut token) };
}

/// Read the active shield exception set from incognito overrides or persistent browser state.
pub fn with_disabled_shield_hosts<R>(
    state: &Arc<RwLock<BrowserState>>,
    incognito_disabled: Option<&Arc<RwLock<HashSet<String>>>>,
    f: impl FnOnce(&HashSet<String>) -> R,
) -> Option<R> {
    if let Some(disabled) = incognito_disabled {
        disabled.read().ok().map(|hosts| f(&hosts))
    } else {
        state.read().ok().map(|s| f(&s.disabled_shield_hosts))
    }
}

pub fn install_native_adblocker(
    wv: &WebView,
    window_id: WindowId,
    tab_id: u64,
    shield: Arc<ShieldEngine>,
    state: Arc<RwLock<BrowserState>>,
    incognito_disabled: Option<Arc<RwLock<HashSet<String>>>>,
    live_host: Arc<Mutex<Option<String>>>,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2_2, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
    };
    use webview2_com::{take_pwstr, WebResourceRequestedEventHandler};
    use windows_core::{Interface, HSTRING, PWSTR};
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let Ok(core2) = core.cast::<ICoreWebView2_2>() else {
        return;
    };
    let Ok(env) = (unsafe { core2.Environment() }) else {
        return;
    };

    if unsafe {
        core.AddWebResourceRequestedFilter(
            &HSTRING::from("*"),
            COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
        )
    }
    .is_err()
    {
        return;
    }

    let mut token = Default::default();
    let handler = WebResourceRequestedEventHandler::create(Box::new(move |sender, args| {
        let Some(args) = args else {
            return Ok(());
        };
        let Ok(req) = (unsafe { args.Request() }) else {
            return Ok(());
        };
        let mut uri_ptr = PWSTR::null();
        if unsafe { req.Uri(&mut uri_ptr) }.is_err() {
            return Ok(());
        }
        let uri = take_pwstr(uri_ptr);
        if !is_http_or_https(&uri) {
            return Ok(());
        }

        let tab_host = live_host
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .or_else(|| {
                sender.and_then(|wv_core| {
                    let mut src_ptr = PWSTR::null();
                    if unsafe { wv_core.Source(&mut src_ptr) }.is_ok() {
                        let src = take_pwstr(src_ptr);
                        extract_host(&src)
                    } else {
                        None
                    }
                })
            });

        let blocked = with_disabled_shield_hosts(&state, incognito_disabled.as_ref(), |disabled| {
            shield.should_block_url(&uri, tab_host.as_deref(), disabled)
        })
        .unwrap_or(false);

        if blocked {
            if let Ok(resp) = unsafe {
                env.CreateWebResourceResponse(
                    None,
                    204,
                    &HSTRING::from("Blocked"),
                    &HSTRING::from("Access-Control-Allow-Origin: *\r\n"),
                )
            } {
                let _ = unsafe { args.SetResponse(&resp) };
            }
            let _ = proxy.send_event(UserEvent::Window {
                window_id,
                kind: WindowEventKind::AdBlocked { tab_id },
            });
        }
        Ok(())
    }));
    let _ = unsafe { core.add_WebResourceRequested(&handler, &mut token) };
}

fn read_webview_history_state(
    core: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2,
) -> (Option<String>, bool, bool) {
    use webview2_com::take_pwstr;
    use windows_core::{BOOL, PWSTR};

    let mut src_ptr = PWSTR::null();
    let url = if unsafe { core.Source(&mut src_ptr) }.is_ok() && !src_ptr.is_null() {
        let s = take_pwstr(src_ptr);
        (!s.is_empty()).then_some(s)
    } else {
        None
    };
    let mut back = BOOL(0);
    let mut fwd = BOOL(0);
    let can_back = unsafe { core.CanGoBack(&mut back) }.is_ok() && back.as_bool();
    let can_fwd = unsafe { core.CanGoForward(&mut fwd) }.is_ok() && fwd.as_bool();
    (url, can_back, can_fwd)
}

pub fn install_history_listener(
    wv: &WebView,
    window_id: WindowId,
    tab_id: u64,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::HistoryChangedEventHandler;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let mut token = Default::default();
    let handler = HistoryChangedEventHandler::create(Box::new(move |sender, _| {
        let Some(core_wv) = sender else {
            return Ok(());
        };
        let (url, can_go_back, can_go_forward) = read_webview_history_state(&core_wv);
        let _ = proxy.send_event(UserEvent::Window {
            window_id,
            kind: WindowEventKind::HistoryChanged {
                tab_id,
                url,
                can_go_back,
                can_go_forward,
            },
        });
        Ok(())
    }));
    let _ = unsafe { core.add_HistoryChanged(&handler, &mut token) };
}

pub fn try_webview_history_step(wv: &WebView, dir: HistoryTraversalDirection) -> bool {
    use windows_core::BOOL;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return false;
    };
    match dir {
        HistoryTraversalDirection::Back => {
            let mut can = BOOL(0);
            if unsafe { core.CanGoBack(&mut can) }.is_ok() && can.as_bool() {
                return unsafe { core.GoBack() }.is_ok();
            }
        }
        HistoryTraversalDirection::Forward => {
            let mut can = BOOL(0);
            if unsafe { core.CanGoForward(&mut can) }.is_ok() && can.as_bool() {
                return unsafe { core.GoForward() }.is_ok();
            }
        }
    }
    false
}

pub fn install_favicon_listener(
    wv: &WebView,
    window_id: WindowId,
    tab_id: u64,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2_15, COREWEBVIEW2_FAVICON_IMAGE_FORMAT_PNG,
    };
    use webview2_com::{FaviconChangedEventHandler, GetFaviconCompletedHandler};
    use windows_core::Interface;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let Ok(core15) = core.cast::<ICoreWebView2_15>() else {
        return;
    };
    let mut token = Default::default();
    let handler = FaviconChangedEventHandler::create(Box::new(move |sender, _| {
        let Some(core_wv) = sender else {
            return Ok(());
        };
        let Ok(c15) = core_wv.cast::<ICoreWebView2_15>() else {
            return Ok(());
        };
        let proxy_done = proxy.clone();
        let completed = GetFaviconCompletedHandler::create(Box::new(move |err, stream| {
            if err.is_err() {
                return Ok(());
            }
            let Some(stream) = stream else {
                return Ok(());
            };
            let png = read_istream_bytes(&stream, 16_384);
            let data_url = (!png.is_empty())
                .then(|| format!("data:image/png;base64,{}", encode_base64(&png)));
            let _ = proxy_done.send_event(UserEvent::Window {
                window_id,
                kind: WindowEventKind::FaviconChanged { tab_id, data_url },
            });
            Ok(())
        }));
        let _ = unsafe { c15.GetFavicon(COREWEBVIEW2_FAVICON_IMAGE_FORMAT_PNG, &completed) };
        Ok(())
    }));
    let _ = unsafe { core15.add_FaviconChanged(&handler, &mut token) };
}

pub fn format_interrupt_reason_code(code: i32) -> &'static str {
    match code {
        2 => "File access denied",
        3 => "Disk full",
        4 => "Path too long",
        5 => "File too large",
        6 => "Blocked as malicious",
        8 => "Blocked by policy",
        12 => "Network failed",
        13 => "Network timed out",
        14 => "Network disconnected",
        15 => "Server unavailable",
        20 => "Unauthorized",
        21 => "Certificate error",
        22 => "Server forbidden",
        27 => "Interrupted by shutdown",
        _ => "Download interrupted",
    }
}

struct DownloadProgressTracker {
    id: u64,
    url: String,
    path: String,
    filename: String,
    started_at_unix: u64,
    last_emit_at: Instant,
    last_emit_pct: i64,
    speed_sample_at: Instant,
    speed_sample_bytes: u64,
    smoothed_speed: u64,
}

struct ActiveDownloadOp {
    window_id: WindowId,
    op: webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2DownloadOperation,
    path: PathBuf,
}

thread_local! {
    static DOWNLOAD_OPS: RefCell<HashMap<u64, ActiveDownloadOp>> = RefCell::new(HashMap::new());
}

fn snapshot_download_entry(
    op: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2DownloadOperation,
    tracker: &mut DownloadProgressTracker,
    force_emit: bool,
) -> Option<DownloadEntry> {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        COREWEBVIEW2_DOWNLOAD_INTERRUPT_REASON, COREWEBVIEW2_DOWNLOAD_INTERRUPT_REASON_USER_CANCELED,
        COREWEBVIEW2_DOWNLOAD_INTERRUPT_REASON_USER_PAUSED, COREWEBVIEW2_DOWNLOAD_STATE,
        COREWEBVIEW2_DOWNLOAD_STATE_COMPLETED, COREWEBVIEW2_DOWNLOAD_STATE_IN_PROGRESS,
        COREWEBVIEW2_DOWNLOAD_STATE_INTERRUPTED,
    };
    use windows_core::BOOL;

    let mut raw_bytes: i64 = 0;
    let mut raw_total: i64 = -1;
    let mut raw_state = COREWEBVIEW2_DOWNLOAD_STATE::default();
    let mut raw_reason = COREWEBVIEW2_DOWNLOAD_INTERRUPT_REASON::default();
    let mut raw_can_resume = BOOL::default();

    unsafe {
        let _ = op.BytesReceived(&mut raw_bytes);
        let _ = op.TotalBytesToReceive(&mut raw_total);
        let _ = op.State(&mut raw_state);
        let _ = op.InterruptReason(&mut raw_reason);
        let _ = op.CanResume(&mut raw_can_resume);
    }

    let bytes_received = raw_bytes.max(0) as u64;
    let (state, error) = match raw_state {
        s if s == COREWEBVIEW2_DOWNLOAD_STATE_IN_PROGRESS => (DownloadState::InProgress, None),
        s if s == COREWEBVIEW2_DOWNLOAD_STATE_COMPLETED => (DownloadState::Completed, None),
        s if s == COREWEBVIEW2_DOWNLOAD_STATE_INTERRUPTED => {
            if raw_reason == COREWEBVIEW2_DOWNLOAD_INTERRUPT_REASON_USER_PAUSED {
                (DownloadState::Paused, None)
            } else if raw_reason == COREWEBVIEW2_DOWNLOAD_INTERRUPT_REASON_USER_CANCELED {
                (DownloadState::Canceled, None)
            } else {
                (
                    DownloadState::Interrupted,
                    Some(format_interrupt_reason_code(raw_reason.0).to_string()),
                )
            }
        }
        _ => (DownloadState::Interrupted, Some("Download interrupted".to_string())),
    };

    let now = Instant::now();
    let pct = if raw_total > 0 {
        ((bytes_received as i128 * 100) / raw_total as i128).clamp(0, 100) as i64
    } else {
        -1
    };

    if !force_emit && state == DownloadState::InProgress {
        let elapsed = now.saturating_duration_since(tracker.last_emit_at);
        let pct_delta = if pct >= 0 && tracker.last_emit_pct >= 0 {
            pct - tracker.last_emit_pct
        } else {
            0
        };
        if elapsed < Duration::from_millis(150) && pct_delta < 2 {
            return None;
        }
    }

    let speed_bytes_per_sec = if state == DownloadState::InProgress {
        let elapsed_secs = now
            .saturating_duration_since(tracker.speed_sample_at)
            .as_secs_f64();
        let delta = bytes_received.saturating_sub(tracker.speed_sample_bytes);
        if elapsed_secs >= 0.25 {
            if delta > 0 {
                let inst = (delta as f64 / elapsed_secs) as u64;
                tracker.smoothed_speed = if tracker.smoothed_speed == 0 {
                    inst
                } else {
                    (tracker.smoothed_speed * 3 + inst) / 4
                };
            } else {
                tracker.smoothed_speed = 0;
            }
            tracker.speed_sample_at = now;
            tracker.speed_sample_bytes = bytes_received;
            tracker.smoothed_speed
        } else if tracker.smoothed_speed == 0 && elapsed_secs >= 0.05 && delta > 0 {
            let inst = (delta as f64 / elapsed_secs) as u64;
            tracker.smoothed_speed = inst;
            inst
        } else {
            tracker.smoothed_speed
        }
    } else {
        tracker.smoothed_speed = 0;
        0
    };

    tracker.last_emit_at = now;
    tracker.last_emit_pct = pct;

    Some(DownloadEntry {
        id: tracker.id,
        filename: tracker.filename.clone(),
        url: tracker.url.clone(),
        path: tracker.path.clone(),
        state,
        bytes_received,
        total_bytes: raw_total,
        speed_bytes_per_sec,
        can_resume: raw_can_resume.as_bool(),
        error,
        started_at_unix: tracker.started_at_unix,
    })
}

pub fn install_native_downloads(
    wv: &WebView,
    window_id: WindowId,
    state: Arc<RwLock<BrowserState>>,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2_4;
    use webview2_com::{
        take_pwstr, BytesReceivedChangedEventHandler, DownloadStartingEventHandler,
        StateChangedEventHandler,
    };
    use windows_core::{Interface, HSTRING, PWSTR};
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let Ok(core4) = core.cast::<ICoreWebView2_4>() else {
        return;
    };

    let mut token = Default::default();
    let handler = DownloadStartingEventHandler::create(Box::new(move |_sender, args| {
        let Some(args) = args else {
            return Ok(());
        };
        unsafe {
            let _ = args.SetHandled(true);
        }
        let Ok(op) = (unsafe { args.DownloadOperation() }) else {
            return Ok(());
        };

        let mut path_raw = PWSTR::null();
        let default_path_str = if unsafe { args.ResultFilePath(&mut path_raw) }.is_ok()
            && !path_raw.is_null()
        {
            take_pwstr(path_raw)
        } else {
            let mut op_path = PWSTR::null();
            if unsafe { op.ResultFilePath(&mut op_path) }.is_ok() && !op_path.is_null() {
                take_pwstr(op_path)
            } else {
                String::new()
            }
        };

        let mut filename = Path::new(&default_path_str)
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("download")
            .to_string();

        let custom_dir = state.read().ok().and_then(|s| s.download_dir.clone());
        let reserved_paths: HashSet<PathBuf> = DOWNLOAD_OPS.with(|ops| {
            ops.borrow().values().map(|entry| entry.path.clone()).collect()
        });
        let path_str = if let Some(dir) = custom_dir {
            let dir_path = Path::new(&dir);
            let _ = std::fs::create_dir_all(dir_path);
            let Some(target_path) =
                BrowserState::resolve_unique_download_path_excluding(dir_path, &filename, &reserved_paths)
            else {
                unsafe {
                    let _ = args.SetCancel(true);
                }
                return Ok(());
            };
            let Some(target_s) = target_path.to_str() else {
                unsafe {
                    let _ = args.SetCancel(true);
                }
                return Ok(());
            };
            let htarget = HSTRING::from(target_s);
            if unsafe { args.SetResultFilePath(&htarget) }.is_err() {
                unsafe {
                    let _ = args.SetCancel(true);
                }
                return Ok(());
            }
            if let Some(name) = target_path.file_name().and_then(|n| n.to_str()) {
                filename = name.to_string();
            }
            target_s.to_string()
        } else {
            default_path_str
        };

        let mut uri_raw = PWSTR::null();
        let raw_url = if unsafe { op.Uri(&mut uri_raw) }.is_ok() && !uri_raw.is_null() {
            take_pwstr(uri_raw)
        } else {
            String::new()
        };
        let clean_url = raw_url
            .chars()
            .filter(|c| !c.is_control())
            .take(2048)
            .collect::<String>();

        let now = Instant::now();
        let id = NEXT_DOWNLOAD_ID.fetch_add(1, Ordering::Relaxed);
        let tracker = Arc::new(Mutex::new(DownloadProgressTracker {
            id,
            url: clean_url,
            path: path_str.clone(),
            filename,
            started_at_unix: BrowserState::now_unix(),
            last_emit_at: now,
            last_emit_pct: -1,
            speed_sample_at: now,
            speed_sample_bytes: 0,
            smoothed_speed: 0,
        }));

        DOWNLOAD_OPS.with(|ops| {
            ops.borrow_mut().insert(
                id,
                ActiveDownloadOp {
                    window_id,
                    op: op.clone(),
                    path: PathBuf::from(&path_str),
                },
            );
        });

        let bytes_tracker = Arc::clone(&tracker);
        let bytes_proxy = proxy.clone();
        let mut bytes_token = Default::default();
        let bytes_handler = BytesReceivedChangedEventHandler::create(Box::new(move |sender, _| {
            let Some(op) = sender else {
                return Ok(());
            };
            if let Ok(mut tr) = bytes_tracker.lock() {
                if let Some(entry) = snapshot_download_entry(&op, &mut tr, false) {
                    let _ = bytes_proxy.send_event(UserEvent::Window {
                        window_id,
                        kind: WindowEventKind::DownloadUpdated { entry },
                    });
                }
            }
            Ok(())
        }));
        let _ = unsafe { op.add_BytesReceivedChanged(&bytes_handler, &mut bytes_token) };

        let state_tracker = Arc::clone(&tracker);
        let state_proxy = proxy.clone();
        let mut state_token = Default::default();
        let state_handler = StateChangedEventHandler::create(Box::new(move |sender, _| {
            let Some(op) = sender else {
                return Ok(());
            };
            if let Ok(mut tr) = state_tracker.lock() {
                if let Some(entry) = snapshot_download_entry(&op, &mut tr, true) {
                    let is_terminal = matches!(
                        entry.state,
                        DownloadState::Completed | DownloadState::Canceled
                    ) || (entry.state == DownloadState::Interrupted && !entry.can_resume);
                    if is_terminal {
                        DOWNLOAD_OPS.with(|ops| {
                            ops.borrow_mut().remove(&tr.id);
                        });
                    }
                    let _ = state_proxy.send_event(UserEvent::Window {
                        window_id,
                        kind: WindowEventKind::DownloadUpdated { entry },
                    });
                }
            }
            Ok(())
        }));
        let _ = unsafe { op.add_StateChanged(&state_handler, &mut state_token) };

        if let Ok(mut tr) = tracker.lock() {
            if let Some(entry) = snapshot_download_entry(&op, &mut tr, true) {
                let _ = proxy.send_event(UserEvent::Window {
                    window_id,
                    kind: WindowEventKind::DownloadUpdated { entry },
                });
            }
        }
        Ok(())
    }));
    let _ = unsafe { core4.add_DownloadStarting(&handler, &mut token) };
}

pub fn pause_download_op(id: u64) -> bool {
    DOWNLOAD_OPS.with(|ops| {
        ops.borrow()
            .get(&id)
            .is_some_and(|entry| unsafe { entry.op.Pause() }.is_ok())
    })
}

pub fn resume_download_op(id: u64) -> bool {
    DOWNLOAD_OPS.with(|ops| {
        ops.borrow()
            .get(&id)
            .is_some_and(|entry| unsafe { entry.op.Resume() }.is_ok())
    })
}

pub fn cancel_download_op(id: u64) -> bool {
    DOWNLOAD_OPS.with(|ops| {
        ops.borrow()
            .get(&id)
            .is_some_and(|entry| unsafe { entry.op.Cancel() }.is_ok())
    })
}

pub fn remove_download_op(id: u64) {
    DOWNLOAD_OPS.with(|ops| {
        ops.borrow_mut().remove(&id);
    });
}

pub fn cleanup_window_download_ops(window_id: WindowId) -> Vec<u64> {
    let mut canceled = Vec::new();
    DOWNLOAD_OPS.with(|ops| {
        let mut map = ops.borrow_mut();
        let ids: Vec<u64> = map
            .iter()
            .filter_map(|(&id, entry)| (entry.window_id == window_id).then_some(id))
            .collect();
        for id in ids {
            if let Some(entry) = map.remove(&id) {
                let _ = unsafe { entry.op.Cancel() };
                canceled.push(id);
            }
        }
    });
    canceled
}

pub fn install_focus_tracker(
    wv: &WebView,
    last_focus_was_chrome: Arc<AtomicBool>,
    is_chrome: bool,
) {
    use webview2_com::FocusChangedEventHandler;
    use wry::WebViewExtWindows;

    let mut token = Default::default();
    let handler = FocusChangedEventHandler::create(Box::new(move |_, _| {
        last_focus_was_chrome.store(is_chrome, Ordering::Relaxed);
        Ok(())
    }));
    let _ = unsafe { wv.controller().add_GotFocus(&handler, &mut token) };
}

pub fn install_native_shortcuts(
    wv: &WebView,
    window_id: WindowId,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::AcceleratorKeyPressedEventHandler;
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        COREWEBVIEW2_KEY_EVENT_KIND_KEY_DOWN, COREWEBVIEW2_KEY_EVENT_KIND_KEY_UP,
        COREWEBVIEW2_KEY_EVENT_KIND_SYSTEM_KEY_DOWN, COREWEBVIEW2_KEY_EVENT_KIND_SYSTEM_KEY_UP,
    };
    use wry::WebViewExtWindows;

    extern "system" {
        fn GetKeyState(n_virt_key: i32) -> i16;
    }
    const VK_SHIFT: i32 = 0x10;
    const VK_CONTROL: i32 = 0x11;
    const VK_MENU: i32 = 0x12;

    let mut token = Default::default();
    let handler = AcceleratorKeyPressedEventHandler::create(Box::new(move |_, args| {
        let Some(args) = args else {
            return Ok(());
        };
        let mut kind = Default::default();
        if unsafe { args.KeyEventKind(&mut kind) }.is_err() {
            return Ok(());
        }
        let is_key_down = kind == COREWEBVIEW2_KEY_EVENT_KIND_KEY_DOWN
            || kind == COREWEBVIEW2_KEY_EVENT_KIND_SYSTEM_KEY_DOWN;
        let is_key_up = kind == COREWEBVIEW2_KEY_EVENT_KIND_KEY_UP
            || kind == COREWEBVIEW2_KEY_EVENT_KIND_SYSTEM_KEY_UP;
        if !is_key_down && !is_key_up {
            return Ok(());
        }
        let mut vk = 0u32;
        if unsafe { args.VirtualKey(&mut vk) }.is_err() {
            return Ok(());
        }
        let (ctrl, alt, shift) = unsafe {
            (
                GetKeyState(VK_CONTROL) < 0,
                GetKeyState(VK_MENU) < 0,
                GetKeyState(VK_SHIFT) < 0,
            )
        };
        if let Some(action) = match_browser_shortcut(vk, ctrl, alt, shift) {
            let _ = unsafe { args.SetHandled(true) };
            if is_key_up {
                return Ok(());
            }

            let mut phys = Default::default();
            let is_repeat = unsafe { args.PhysicalKeyStatus(&mut phys) }.is_ok()
                && phys.WasKeyDown.as_bool();
            if !claim_native_shortcut_dispatch(action, is_repeat) {
                return Ok(());
            }

            let _ = proxy.send_event(UserEvent::Window {
                window_id,
                kind: WindowEventKind::Shortcut {
                    action: action.to_string(),
                    queued_at: Instant::now(),
                },
            });
        }
        Ok(())
    }));
    let _ = unsafe { wv.controller().add_AcceleratorKeyPressed(&handler, &mut token) };
}
