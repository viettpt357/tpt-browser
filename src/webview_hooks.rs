use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use tao::event_loop::EventLoopProxy;
use tao::window::WindowId;
use wry::WebView;

use tpt_browser::adblock::ShieldEngine;
use tpt_browser::ipc::normalize_find_counts;
use tpt_browser::shortcuts::{claim_native_shortcut_dispatch, match_browser_shortcut};
use tpt_browser::storage::{
    normalize_permission_origin, BrowserState, DownloadEntry, DownloadState, FingerprintProtection,
    PermissionDecision, SitePermissionKind, SitePermissionRule, TrackingPreventionLevel,
};
use tpt_browser::tab_manager::HistoryTraversalDirection;
use tpt_browser::ui::CookieEntry;
use tpt_browser::url_cleaner::{
    extract_host, is_http_or_https, should_block_local_network_request,
};
use tpt_browser::vpn::NetShieldCategory;

use crate::{UserEvent, WindowEventKind};

#[derive(Clone)]
pub struct TabEventRoute {
    inner: Arc<RwLock<TabEventRouteInner>>,
}

struct TabEventRouteInner {
    window_id: WindowId,
    tab_id: Option<u64>,
    last_focus_was_chrome: Arc<AtomicBool>,
}

impl TabEventRoute {
    pub fn new(
        window_id: WindowId,
        tab_id: Option<u64>,
        last_focus_was_chrome: Arc<AtomicBool>,
    ) -> Self {
        Self {
            inner: Arc::new(RwLock::new(TabEventRouteInner {
                window_id,
                tab_id,
                last_focus_was_chrome,
            })),
        }
    }

    pub fn window_id(&self) -> WindowId {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .window_id
    }

    pub fn tab_id_opt(&self) -> Option<u64> {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .tab_id
    }

    pub fn tab_id(&self) -> u64 {
        self.tab_id_opt().unwrap_or(0)
    }

    pub fn set_last_focus_was_chrome(&self, is_chrome: bool) {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .last_focus_was_chrome
            .store(is_chrome, Ordering::Relaxed);
    }

    pub fn rebind(
        &self,
        window_id: WindowId,
        tab_id: u64,
        last_focus_was_chrome: Arc<AtomicBool>,
    ) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.window_id = window_id;
        guard.tab_id = Some(tab_id);
        guard.last_focus_was_chrome = last_focus_was_chrome;
    }
}

pub fn reparent_webview(wv: &WebView, parent_hwnd: isize) -> bool {
    use wry::WebViewExtWindows;
    if wv.reparent(parent_hwnd).is_err() {
        return false;
    }
    let _ = unsafe { wv.controller().NotifyParentWindowPositionChanged() };
    true
}

pub fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn decode_base64(input: &str) -> Option<Vec<u8>> {
    fn decode_char(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }

    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if !clean.len().is_multiple_of(4) {
        return None;
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for (idx, chunk) in clean.as_chunks::<4>().0.iter().enumerate() {
        let is_last = (idx + 1) * 4 == clean.len();
        let a = decode_char(chunk[0])?;
        let b = decode_char(chunk[1])?;
        let pad_c = chunk[2] == b'=';
        let pad_d = chunk[3] == b'=';
        if (pad_c || pad_d) && !is_last {
            return None;
        }
        if pad_c && !pad_d {
            return None;
        }
        let c = if pad_c { 0 } else { decode_char(chunk[2])? };
        let d = if pad_d { 0 } else { decode_char(chunk[3])? };
        let triple = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (d as u32);
        out.push(((triple >> 16) & 0xFF) as u8);
        if !pad_c {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if !pad_d {
            out.push((triple & 0xFF) as u8);
        }
    }
    Some(out)
}

pub const BROWSER_ARGS: &str = "--lang=en-US --disable-features=msWebOOUI,msSmartScreenProtection,WebRtcHideLocalIpsWithMdns,BackForwardCache,SpareRendererForSitePerProcess,Prerender2,OptimizationHints,Translate,AutofillServerCommunication,MediaRouter,DialMediaRouteProvider,InterestCohortFeature,PrivacySandboxSettings4,OptimizationTargetPrediction,SubresourceFilter,AttributionReportingCrossAppWeb,ConversionMeasurement,BrowsingTopics,BrowsingTopicsXHR,BrowsingTopicsDocumentAPI,InterestGroupStorage,AdInterestGroupAPI,Fledge,PrivateAggregationApi,SharedStorageAPI,PrivacySandboxAdsAPIsOverride,PrivacySandboxAdsAPIs,TrustTokens,FirstPartySets,UiaProvider --disable-blink-features=AutomationControlled --disable-quic --force-webrtc-ip-handling-policy=disable_non_proxied_udp --webrtc-ip-handling-policy=disable_non_proxied_udp --enable-features=UseEcoQoSForBackgroundProcess,ThirdPartyStoragePartitioning,PartitionedCookies,SplitCacheByNetworkIsolationKey --renderer-process-limit=16 --disable-default-apps --disable-background-networking --disable-component-update --disable-domain-reliability --disable-breakpad --disable-sync --disable-client-side-phishing-detection --no-pings --disk-cache-size=134217728 --media-cache-size=67108864 --enable-gpu-rasterization --enable-zero-copy";

#[derive(Debug, Default, Clone, Copy)]
pub struct NativeProfileOverrides<'a> {
    pub timezone_id: Option<&'a str>,
    pub locale: Option<&'a str>,
    pub hardware_concurrency: Option<u32>,
    pub geolocation: Option<(f64, f64)>,
    pub uniform_media: bool,
    pub disable_cache: bool,
}

#[allow(dead_code)]
pub fn build_browser_args(locale: Option<&str>, proxy_server: Option<&str>) -> String {
    build_browser_args_full(locale, proxy_server, None, None)
}

fn sanitize_browser_arg_value(val: &str) -> Option<&str> {
    let trimmed = val.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '`'))
    {
        return None;
    }
    Some(trimmed)
}

pub fn build_browser_args_full(
    locale: Option<&str>,
    proxy_server: Option<&str>,
    proxy_bypass_list: Option<&str>,
    doh_template: Option<&str>,
) -> String {
    let mut args = BROWSER_ARGS.to_string();
    if let Some(lang) = locale
        .and_then(sanitize_browser_arg_value)
        .filter(|l| !l.eq_ignore_ascii_case("en-US"))
    {
        args = args.replacen("--lang=en-US", &format!("--lang={lang}"), 1);
    }
    if let Some(proxy) = proxy_server
        .and_then(sanitize_browser_arg_value)
        .filter(|p| !p.starts_with('-'))
    {
        args.push_str(&format!(" --proxy-server={proxy}"));
    }
    if let Some(bypass) = proxy_bypass_list.and_then(sanitize_browser_arg_value) {
        args.push_str(&format!(" --proxy-bypass-list={bypass}"));
    }
    if let Some(tpl) = doh_template
        .and_then(sanitize_browser_arg_value)
        .filter(|u| u.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("https://")))
    {
        args.push_str(&format!(
            " --dns-over-https-mode=secure --dns-over-https-templates={tpl}"
        ));
    }
    args
}

pub fn build_timezone_override_params(timezone_id: &str) -> String {
    serde_json::json!({ "timezoneId": timezone_id.trim() }).to_string()
}

pub fn build_locale_override_params(locale: &str) -> String {
    serde_json::json!({ "locale": locale.trim() }).to_string()
}

pub fn build_hardware_concurrency_override_params(cores: u32) -> String {
    serde_json::json!({ "hardwareConcurrency": cores.clamp(1, 32) }).to_string()
}

pub fn build_geolocation_override_params(latitude: f64, longitude: f64) -> String {
    serde_json::json!({
        "latitude": latitude,
        "longitude": longitude,
        "accuracy": 100
    })
    .to_string()
}

pub fn build_emulated_media_params() -> String {
    serde_json::json!({
        "features": [
            {"name": "prefers-color-scheme", "value": "light"},
            {"name": "prefers-reduced-motion", "value": "no-preference"},
            {"name": "color-gamut", "value": "srgb"}
        ]
    })
    .to_string()
}

pub fn build_clear_emulated_media_params() -> String {
    serde_json::json!({
        "media": "",
        "features": []
    })
    .to_string()
}

pub fn build_cache_disabled_params(disabled: bool) -> String {
    serde_json::json!({ "cacheDisabled": disabled }).to_string()
}

pub fn native_profile_overrides_for_mode(
    mode: FingerprintProtection,
    _session_seed: u64,
) -> NativeProfileOverrides<'static> {
    match mode {
        FingerprintProtection::Off => NativeProfileOverrides::default(),
        FingerprintProtection::Scramble => NativeProfileOverrides::default(),
        FingerprintProtection::Resist => NativeProfileOverrides {
            timezone_id: Some("UTC"),
            locale: Some("en-US"),
            // CDP hardwareConcurrency only affects the page target, so Workers would disagree; leave native.
            hardware_concurrency: None,
            geolocation: None,
            uniform_media: true,
            disable_cache: true,
        },
    }
}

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

#[cfg(test)]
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
    if let Ok(s5) = settings.cast::<ICoreWebView2Settings5>() {
        let _ = unsafe { s5.SetIsPinchZoomEnabled(is_web_content) };
    }
    if let Ok(s6) = settings.cast::<ICoreWebView2Settings6>() {
        let _ = unsafe { s6.SetIsSwipeNavigationEnabled(is_web_content) };
    }
    if let Ok(s8) = settings.cast::<ICoreWebView2Settings8>() {
        let _ = unsafe { s8.SetIsReputationCheckingRequired(false) };
    }
    if let Ok(s4) = settings.cast::<ICoreWebView2Settings4>() {
        let _ = unsafe { s4.SetIsPasswordAutosaveEnabled(false) };
        let _ = unsafe { s4.SetIsGeneralAutofillEnabled(false) };
    }
    if !is_web_content {
        let _ = unsafe { settings.SetIsBuiltInErrorPageEnabled(false) };
    }
    Some(settings)
}

pub fn harden_chrome_webview(wv: &WebView) {
    use wry::WebViewExtWindows;

    if let Ok(core) = unsafe { wv.controller().CoreWebView2() } {
        if let Some(settings) = apply_core_security_settings(&core, false, false) {
            let _ = unsafe { settings.SetAreDefaultContextMenusEnabled(false) };
            let _ = unsafe { settings.SetAreDevToolsEnabled(false) };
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

pub fn set_webview_muted(wv: &WebView, muted: bool) -> bool {
    use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2_8;
    use windows_core::Interface;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return false;
    };
    let Ok(core8) = core.cast::<ICoreWebView2_8>() else {
        return false;
    };
    unsafe { core8.SetIsMuted(muted) }.is_ok()
}

pub fn set_webview_volume(wv: &WebView, volume: u8) -> bool {
    let clamped = volume.min(200);
    let script = format!("window.postMessage({{ __tptTabVolume: {clamped} }}, '*');");
    wv.evaluate_script(&script).is_ok()
}

pub fn install_audio_listener(
    wv: &WebView,
    route: TabEventRoute,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{ICoreWebView2, ICoreWebView2_8};
    use webview2_com::{IsDocumentPlayingAudioChangedEventHandler, IsMutedChangedEventHandler};
    use windows_core::Interface;
    use wry::WebViewExtWindows;

    fn notify_audio_state(
        sender: Option<ICoreWebView2>,
        route: &TabEventRoute,
        proxy: &EventLoopProxy<UserEvent>,
    ) {
        let Some(core) = sender else {
            return;
        };
        let Ok(c8) = core.cast::<ICoreWebView2_8>() else {
            return;
        };
        let mut playing = windows_core::BOOL(0);
        let mut muted = windows_core::BOOL(0);
        let _ = unsafe { c8.IsDocumentPlayingAudio(&mut playing) };
        let _ = unsafe { c8.IsMuted(&mut muted) };
        let _ = proxy.send_event(UserEvent::Window {
            window_id: route.window_id(),
            kind: WindowEventKind::TabAudioChanged {
                tab_id: route.tab_id(),
                audible: playing.as_bool(),
                muted: muted.as_bool(),
            },
        });
    }

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let Ok(core8) = core.cast::<ICoreWebView2_8>() else {
        return;
    };

    let audio_proxy = proxy.clone();
    let audio_route = route.clone();
    let mut audio_token = Default::default();
    let audio_handler =
        IsDocumentPlayingAudioChangedEventHandler::create(Box::new(move |sender, _| {
            notify_audio_state(sender, &audio_route, &audio_proxy);
            Ok(())
        }));
    let _ = unsafe { core8.add_IsDocumentPlayingAudioChanged(&audio_handler, &mut audio_token) };

    let mute_proxy = proxy;
    let mute_route = route;
    let mut mute_token = Default::default();
    let mute_handler = IsMutedChangedEventHandler::create(Box::new(move |sender, _| {
        notify_audio_state(sender, &mute_route, &mute_proxy);
        Ok(())
    }));
    let _ = unsafe { core8.add_IsMutedChanged(&mute_handler, &mut mute_token) };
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
    let ctrl_clone = wv.controller().clone();
    let core3_clone = core3.clone();
    let handler = TrySuspendCompletedHandler::create(Box::new(move |hr, _| {
        // Guard against async race: if the WebView became visible while TrySuspend was in flight,
        // resume immediately so an active tab never gets stuck frozen/blank.
        if hr.is_ok() {
            let mut vis = windows_core::BOOL(0);
            if unsafe { ctrl_clone.IsVisible(&mut vis) }.is_ok() && vis.as_bool() {
                let _ = unsafe { core3_clone.Resume() };
            }
        }
        Ok(())
    }));
    let _ = unsafe { core3.TrySuspend(&handler) };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebViewProcessFailureKind {
    BrowserProcess,
    Renderer,
}

pub fn classify_process_failed_kind(raw_kind: i32) -> Option<WebViewProcessFailureKind> {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        COREWEBVIEW2_PROCESS_FAILED_KIND_BROWSER_PROCESS_EXITED,
        COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_EXITED,
    };

    if raw_kind == COREWEBVIEW2_PROCESS_FAILED_KIND_BROWSER_PROCESS_EXITED.0 {
        Some(WebViewProcessFailureKind::BrowserProcess)
    } else if raw_kind == COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_EXITED.0 {
        Some(WebViewProcessFailureKind::Renderer)
    } else {
        // Ignore transient unresponsive / subframe / GPU / utility restarts: Chromium handles them
        // internally without destroying or flashing the main WebView.
        None
    }
}

pub fn reload_webview_in_place(wv: &WebView) -> bool {
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return false;
    };
    unsafe { core.Reload() }.is_ok()
}

pub fn is_webview_alive(wv: &WebView) -> bool {
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return false;
    };
    let mut pid = 0u32;
    unsafe { core.BrowserProcessId(&mut pid) }.is_ok() && pid != 0
}

pub fn install_process_failed_listener(
    wv: &WebView,
    route: TabEventRoute,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::COREWEBVIEW2_PROCESS_FAILED_KIND;
    use webview2_com::ProcessFailedEventHandler;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let mut token = Default::default();
    let handler = ProcessFailedEventHandler::create(Box::new(move |_, args| {
        let mut kind = COREWEBVIEW2_PROCESS_FAILED_KIND(0);
        if let Some(args) = args {
            let _ = unsafe { args.ProcessFailedKind(&mut kind) };
        }
        if let Some(failure) = classify_process_failed_kind(kind.0) {
            let _ = proxy.send_event(UserEvent::Window {
                window_id: route.window_id(),
                kind: WindowEventKind::WebViewProcessFailed {
                    tab_id: route.tab_id_opt(),
                    failure,
                },
            });
        }
        Ok(())
    }));
    let _ = unsafe { core.add_ProcessFailed(&handler, &mut token) };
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
    route: TabEventRoute,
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
            let _ = proxy.send_event(UserEvent::Window {
                window_id: route.window_id(),
                kind: WindowEventKind::PermissionObserved { origin, kind },
            });
            return Ok(());
        }

        let tab_id = route.tab_id();
        if tab_id != 0 {
            if let Ok(deferral) = unsafe { args.GetDeferral() } {
                let request_id = NEXT_PERMISSION_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
                PENDING_PERMISSION_REQUESTS.with(|slot| {
                    slot.borrow_mut().insert(
                        request_id,
                        PendingPermissionRequest {
                            window_id: route.window_id(),
                            tab_id,
                            args,
                            deferral,
                        },
                    );
                });
                if proxy
                    .send_event(UserEvent::Window {
                        window_id: route.window_id(),
                        kind: WindowEventKind::PermissionRequested {
                            request_id,
                            tab_id,
                            origin,
                            kind,
                        },
                    })
                    .is_err()
                {
                    if let Some(pending) =
                        PENDING_PERMISSION_REQUESTS.with(|slot| slot.borrow_mut().remove(&request_id))
                    {
                        finish_pending_permission_request(pending, false, false);
                    }
                }
                return Ok(());
            }
        }

        let _ = proxy.send_event(UserEvent::Window {
            window_id: route.window_id(),
            kind: WindowEventKind::PermissionObserved { origin, kind },
        });
        Ok(())
    }));
    let _ = unsafe { core.add_PermissionRequested(&handler, &mut token) };
}

pub fn set_webview_force_dark(wv: &WebView, enabled: bool) {
    use webview2_com::CallDevToolsProtocolMethodCompletedHandler;
    use windows_core::HSTRING;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let params = if enabled {
        r#"{"enabled":true}"#
    } else {
        r#"{"enabled":false}"#
    };
    let handler = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(|_, _| Ok(())));
    let _ = unsafe {
        core.CallDevToolsProtocolMethod(
            &HSTRING::from("Emulation.setAutoDarkModeOverride"),
            &HSTRING::from(params),
            &handler,
        )
    };
}

pub fn timezone_for_vpn_country(country_code: &str) -> Option<&'static str> {
    match country_code.trim().to_ascii_uppercase().as_str() {
        "US" => Some("America/New_York"),
        "CA" => Some("America/Toronto"),
        "CL" => Some("America/Santiago"),
        "BR" => Some("America/Sao_Paulo"),
        "GB" | "UK" => Some("Europe/London"),
        "FR" => Some("Europe/Paris"),
        "DE" => Some("Europe/Berlin"),
        "NL" => Some("Europe/Amsterdam"),
        "CH" => Some("Europe/Zurich"),
        "UA" => Some("Europe/Kyiv"),
        "RU" => Some("Europe/Moscow"),
        "TR" => Some("Europe/Istanbul"),
        "JP" => Some("Asia/Tokyo"),
        "KR" => Some("Asia/Seoul"),
        "SG" => Some("Asia/Singapore"),
        "HK" => Some("Asia/Hong_Kong"),
        "TW" => Some("Asia/Taipei"),
        "IN" => Some("Asia/Kolkata"),
        "VN" => Some("Asia/Ho_Chi_Minh"),
        "AU" => Some("Australia/Sydney"),
        _ => None,
    }
}

pub fn set_webview_timezone_override(wv: &WebView, tz_id: Option<&str>) {
    use webview2_com::CallDevToolsProtocolMethodCompletedHandler;
    use windows_core::HSTRING;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let params = serde_json::json!({ "timezoneId": tz_id.unwrap_or("") }).to_string();
    let handler = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(|_, _| Ok(())));
    let _ = unsafe {
        core.CallDevToolsProtocolMethod(
            &HSTRING::from("Emulation.setTimezoneOverride"),
            &HSTRING::from(params.as_str()),
            &handler,
        )
    };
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

fn apply_content_settings_and_navigate(
    core: webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2,
    target_url: String,
    alive: Arc<AtomicBool>,
) {
    use windows_core::HSTRING;

    if !alive.load(Ordering::Acquire) {
        return;
    }
    // Keep WebView2's native engine User-Agent so pages and Workers read identical values.
    let _ = apply_core_security_settings(&core, true, true);
    let _ = unsafe { core.Navigate(&HSTRING::from(target_url.as_str())) };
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
    if let Some(loc) = overrides.locale.map(str::trim).filter(|l| !l.is_empty()) {
        let params = HSTRING::from(build_locale_override_params(loc));
        let handler = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(|_, _| Ok(())));
        let _ = unsafe {
            core.CallDevToolsProtocolMethod(
                &HSTRING::from("Emulation.setLocaleOverride"),
                &params,
                &handler,
            )
        };
    }
    if let Some(cores) = overrides.hardware_concurrency.filter(|&c| c > 0) {
        let params = HSTRING::from(build_hardware_concurrency_override_params(cores));
        let handler = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(|_, _| Ok(())));
        let _ = unsafe {
            core.CallDevToolsProtocolMethod(
                &HSTRING::from("Emulation.setHardwareConcurrencyOverride"),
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
    if overrides.uniform_media {
        let params = HSTRING::from(build_emulated_media_params());
        let handler = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(|_, _| Ok(())));
        let _ = unsafe {
            core.CallDevToolsProtocolMethod(
                &HSTRING::from("Emulation.setEmulatedMedia"),
                &params,
                &handler,
            )
        };
    }
    if overrides.disable_cache {
        let params = HSTRING::from(build_cache_disabled_params(true));
        let handler = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(|_, _| Ok(())));
        let _ = unsafe {
            core.CallDevToolsProtocolMethod(
                &HSTRING::from("Network.setCacheDisabled"),
                &params,
                &handler,
            )
        };
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CdpOverrideTransition {
    Unchanged,
    Apply,
    Clear,
}

pub fn classify_cdp_override_transition(old_url: &str, new_url: &str) -> CdpOverrideTransition {
    let old_exempt = ShieldEngine::is_auth_exempt_host(extract_host(old_url).as_deref());
    let new_exempt = ShieldEngine::is_auth_exempt_host(extract_host(new_url).as_deref());
    match (old_exempt, new_exempt) {
        (true, false) => CdpOverrideTransition::Apply,
        (false, true) => CdpOverrideTransition::Clear,
        _ => CdpOverrideTransition::Unchanged,
    }
}

pub fn clear_native_profile_cdp_overrides(
    core: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2,
) {
    use webview2_com::CallDevToolsProtocolMethodCompletedHandler;
    use windows_core::HSTRING;

    for (method, params) in [
        ("Emulation.setTimezoneOverride", build_timezone_override_params("")),
        ("Emulation.setLocaleOverride", build_locale_override_params("")),
        ("Emulation.setEmulatedMedia", build_clear_emulated_media_params()),
        ("Network.setCacheDisabled", build_cache_disabled_params(false)),
    ] {
        let handler = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(|_, _| Ok(())));
        let _ = unsafe {
            core.CallDevToolsProtocolMethod(
                &HSTRING::from(method),
                &HSTRING::from(params.as_str()),
                &handler,
            )
        };
    }
}

pub fn sync_webview_cdp_fingerprint_overrides_on_reuse(
    wv: &WebView,
    old_url: &str,
    new_url: &str,
    fp_mode: FingerprintProtection,
    session_seed: u64,
) {
    use wry::WebViewExtWindows;

    let transition = classify_cdp_override_transition(old_url, new_url);
    if transition == CdpOverrideTransition::Unchanged {
        return;
    }
    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    match transition {
        CdpOverrideTransition::Apply => {
            let overrides = native_profile_overrides_for_mode(fp_mode, session_seed);
            apply_native_profile_cdp_overrides(&core, &overrides);
        }
        CdpOverrideTransition::Clear => {
            clear_native_profile_cdp_overrides(&core);
        }
        CdpOverrideTransition::Unchanged => {}
    }
}

/// Applies native CDP profile overrides, then navigates using WebView2's native engine User-Agent.
pub fn configure_webview_and_navigate(
    wv: &WebView,
    target_url: String,
    alive: Arc<AtomicBool>,
    fp_mode: FingerprintProtection,
    session_seed: u64,
) {
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        let _ = wv.load_url(&target_url);
        return;
    };

    if !ShieldEngine::is_auth_exempt_host(extract_host(&target_url).as_deref()) {
        let overrides = native_profile_overrides_for_mode(fp_mode, session_seed);
        apply_native_profile_cdp_overrides(&core, &overrides);
    }

    apply_content_settings_and_navigate(core, target_url, alive);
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

/// Returns true for YouTube API endpoints that expect a valid JSON body instead of an empty 204.
pub fn is_youtube_json_endpoint(uri: &str) -> bool {
    let Some(host) = extract_host(uri) else {
        return false;
    };
    let is_yt = host == "youtube.com" || host == "youtu.be" || host.ends_with(".youtube.com");
    if !is_yt {
        return false;
    }
    const NEEDLES: &[&[u8]] = &[b"/youtubei/v1/", b"/get_midroll_info"];
    NEEDLES.iter().any(|needle| {
        uri.as_bytes()
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockedResponseSpec {
    pub status: i32,
    pub reason: &'static str,
    pub content_type: Option<&'static str>,
    pub body: Option<&'static [u8]>,
}

/// Normalizes an explicit `http://` or `https://` Origin/Referer header value, rejecting
/// opaque origins such as `"null"` or strings containing whitespace/CRLF.
pub fn sanitize_cors_origin(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let has_http_scheme = trimmed
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
        || trimmed
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("https://"));
    if !has_http_scheme {
        return None;
    }
    normalize_permission_origin(trimmed)
}

/// Validates and upper-cases an HTTP method token from `Access-Control-Request-Method`.
pub fn sanitize_cors_method(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 16
        || !trimmed.bytes().all(|b| b.is_ascii_alphabetic())
    {
        return None;
    }
    Some(trimmed.to_ascii_uppercase())
}

/// Filters comma-separated header names from `Access-Control-Request-Headers` to safe HTTP tokens.
pub fn sanitize_cors_header_list(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 || trimmed.chars().any(char::is_control) {
        return None;
    }
    let valid: Vec<&str> = trimmed
        .split(',')
        .map(str::trim)
        .filter(|item| {
            !item.is_empty()
                && item
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
        .collect();
    (!valid.is_empty()).then(|| valid.join(", "))
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BlockedCorsRequest {
    pub is_preflight: bool,
    pub origin: Option<String>,
    pub request_method: Option<String>,
    pub request_headers: Option<String>,
}

/// Builds CRLF-separated headers for synthetic blocked responses, reflecting a valid
/// request origin with credentials and CORS preflight allowances when present.
pub fn build_blocked_response_headers(
    content_type: Option<&str>,
    cors: &BlockedCorsRequest,
) -> String {
    let mut headers = String::new();
    if !cors.is_preflight {
        if let Some(ct) = content_type {
            headers.push_str("Content-Type: ");
            headers.push_str(ct);
            headers.push_str("\r\n");
        }
    }
    if let Some(origin) = cors.origin.as_deref().and_then(sanitize_cors_origin) {
        headers.push_str("Access-Control-Allow-Origin: ");
        headers.push_str(&origin);
        headers.push_str("\r\nAccess-Control-Allow-Credentials: true\r\n");
        if cors.is_preflight {
            headers.push_str(
                "Vary: Origin, Access-Control-Request-Method, Access-Control-Request-Headers\r\n",
            );
        } else {
            headers.push_str("Vary: Origin\r\n");
        }
    } else {
        headers.push_str("Access-Control-Allow-Origin: *\r\n");
    }
    if cors.is_preflight {
        const BASE_METHODS: &[&str] =
            &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
        headers.push_str(
            "Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS",
        );
        if let Some(method) = cors.request_method.as_deref().and_then(sanitize_cors_method) {
            if !BASE_METHODS.contains(&method.as_str()) {
                headers.push_str(", ");
                headers.push_str(&method);
            }
        }
        headers.push_str("\r\n");
        if let Some(hdrs) = cors
            .request_headers
            .as_deref()
            .and_then(sanitize_cors_header_list)
        {
            headers.push_str("Access-Control-Allow-Headers: ");
            headers.push_str(&hdrs);
            headers.push_str("\r\n");
        }
        headers.push_str("Access-Control-Max-Age: 600\r\n");
    }
    headers
}

/// Returns benign decoy payloads for known YouTube/Google adblock probe endpoints and `204 Blocked` elsewhere.
pub fn blocked_response_spec(uri: &str) -> BlockedResponseSpec {
    let host = extract_host(uri);
    let path = url::Url::parse(uri.trim())
        .ok()
        .map(|u| u.path().to_string())
        .unwrap_or_default();

    if let Some(ref h) = host {
        if ShieldEngine::host_matches_rule(h, "doubleclick.net")
            && path.eq_ignore_ascii_case("/instream/ad_status.js")
        {
            return BlockedResponseSpec {
                status: 200,
                reason: "OK",
                content_type: Some("text/javascript; charset=utf-8"),
                body: Some(b"window.google_ad_status = 1;\n"),
            };
        }
        if (ShieldEngine::host_matches_rule(h, "doubleclick.net")
            || ShieldEngine::host_matches_rule(h, "youtube.com"))
            && path.eq_ignore_ascii_case("/pagead/id")
        {
            return BlockedResponseSpec {
                status: 200,
                reason: "OK",
                content_type: Some("application/json; charset=UTF-8"),
                body: Some(b")]}'\n\n{\"id\":\"OPT_OUT\",\"type\":1}\n"),
            };
        }
        if (ShieldEngine::host_matches_rule(h, "googlesyndication.com")
            || ShieldEngine::host_matches_rule(h, "youtube.com"))
            && path.eq_ignore_ascii_case("/pagead/js/adsbygoogle.js")
        {
            return BlockedResponseSpec {
                status: 200,
                reason: "OK",
                content_type: Some("text/javascript; charset=utf-8"),
                body: Some(b"window.adsbygoogle = window.adsbygoogle || [];\n"),
            };
        }
    }

    if is_youtube_json_endpoint(uri) {
        return BlockedResponseSpec {
            status: 200,
            reason: "OK",
            content_type: Some("application/json"),
            body: Some(b"{}"),
        };
    }

    BlockedResponseSpec {
        status: 204,
        reason: "Blocked",
        content_type: None,
        body: None,
    }
}

fn read_header_value(
    headers: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2HttpRequestHeaders,
    name: &str,
) -> Option<String> {
    use webview2_com::take_pwstr;
    use windows_core::{HSTRING, PWSTR};

    let mut ptr = PWSTR::null();
    if unsafe { headers.GetHeader(&HSTRING::from(name), &mut ptr) }.is_ok() && !ptr.is_null() {
        let val = take_pwstr(ptr);
        if !val.trim().is_empty() {
            return Some(val);
        }
    }
    None
}

fn extract_blocked_cors_request(
    req: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2WebResourceRequest,
) -> BlockedCorsRequest {
    use webview2_com::take_pwstr;
    use windows_core::PWSTR;

    let mut method_ptr = PWSTR::null();
    let is_options = unsafe { req.Method(&mut method_ptr) }.is_ok()
        && !method_ptr.is_null()
        && take_pwstr(method_ptr).trim().eq_ignore_ascii_case("OPTIONS");

    let Ok(headers) = (unsafe { req.Headers() }) else {
        return BlockedCorsRequest {
            is_preflight: is_options,
            ..BlockedCorsRequest::default()
        };
    };

    let origin = if let Some(raw_origin) = read_header_value(&headers, "Origin") {
        sanitize_cors_origin(&raw_origin)
    } else {
        read_header_value(&headers, "Referer").and_then(|r| sanitize_cors_origin(&r))
    };
    let request_method = read_header_value(&headers, "Access-Control-Request-Method")
        .and_then(|m| sanitize_cors_method(&m));
    let request_headers = read_header_value(&headers, "Access-Control-Request-Headers")
        .and_then(|h| sanitize_cors_header_list(&h));

    let is_preflight = is_options || request_method.is_some() || request_headers.is_some();
    BlockedCorsRequest {
        is_preflight,
        origin,
        request_method,
        request_headers,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceBlockDecision {
    pub blocked: bool,
    pub netshield_category: Option<NetShieldCategory>,
}

pub fn evaluate_web_resource_request(
    shield: &ShieldEngine,
    uri: &str,
    tab_host: Option<&str>,
    disabled_hosts: &HashSet<String>,
    req_type: &str,
    method: &str,
) -> ResourceBlockDecision {
    let (blocked, netshield_category) =
        shield.evaluate_url_with_context(uri, tab_host, disabled_hosts, req_type, method);
    ResourceBlockDecision {
        blocked,
        netshield_category,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn trim_cross_site_referer(referer: &str, request_url: &str) -> Option<String> {
    let ref_url = url::Url::parse(referer.trim()).ok()?;
    let req_url = url::Url::parse(request_url.trim()).ok()?;
    let ref_host = ref_url.host_str()?;
    let req_host = req_url.host_str()?;
    if ref_host.eq_ignore_ascii_case(req_host) {
        return None;
    }
    if !matches!(ref_url.scheme(), "http" | "https") {
        return None;
    }
    let mut origin = format!("{}://{}", ref_url.scheme(), ref_host);
    if let Some(port) = ref_url.port() {
        origin.push(':');
        origin.push_str(&port.to_string());
    }
    origin.push('/');
    Some(origin)
}

pub fn is_cross_site_login_probe(request_url: &str, tab_host: Option<&str>, req_type: &str) -> bool {
    if !matches!(req_type, "image" | "script") {
        return false;
    }
    let Some(page_host) = tab_host.map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase()) else {
        return false;
    };
    if page_host.is_empty() {
        return false;
    }
    let Ok(parsed) = url::Url::parse(request_url.trim()) else {
        return false;
    };
    let Some(req_host) = parsed.host_str().map(|h| h.trim_end_matches('.').to_ascii_lowercase()) else {
        return false;
    };
    let registrable = |h: &str| -> String {
        let parts: Vec<&str> = h.split('.').filter(|p| !p.is_empty()).collect();
        if parts.len() >= 3 {
            let sld = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
            let is_two_part_tld = matches!(
                sld.as_str(),
                "co.uk"
                    | "org.uk"
                    | "ac.uk"
                    | "gov.uk"
                    | "com.vn"
                    | "net.vn"
                    | "org.vn"
                    | "edu.vn"
                    | "com.au"
                    | "net.au"
                    | "org.au"
                    | "co.jp"
                    | "ne.jp"
                    | "or.jp"
                    | "co.kr"
                    | "or.kr"
                    | "com.br"
                    | "com.cn"
                    | "com.tw"
                    | "com.hk"
                    | "com.sg"
                    | "co.in"
                    | "co.nz"
                    | "co.za"
                    | "com.mx"
                    | "com.tr"
                    | "com.ua"
                    | "com.ar"
            );
            if is_two_part_tld {
                return format!("{}.{}", parts[parts.len() - 3], sld);
            }
        }
        if parts.len() >= 2 {
            format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
        } else {
            h.to_string()
        }
    };
    if registrable(&req_host) == registrable(&page_host) {
        return false;
    }
    if matches!(
        req_host.as_str(),
        "mail.google.com"
            | "drive.google.com"
            | "docs.google.com"
            | "calendar.google.com"
            | "photos.google.com"
            | "myaccount.google.com"
            | "accounts.google.com"
            | "accounts.youtube.com"
    ) {
        return true;
    }
    let path_lower = parsed.path().to_ascii_lowercase();
    [
        "/servicelogin",
        "/checkcookie",
        "/login",
        "/signin",
        "/sign-in",
        "/ap/signin",
        "/accounts/login",
        "/uas/login",
        "/m/signin",
        "/go/signin",
        "/session/new",
        "/auth/login",
        "/oauth/authorize",
    ]
    .iter()
    .any(|p| path_lower.starts_with(p))
}

pub fn install_native_adblocker(
    wv: &WebView,
    route: TabEventRoute,
    shield: Arc<ShieldEngine>,
    state: Arc<RwLock<BrowserState>>,
    incognito_disabled: Option<Arc<RwLock<HashSet<String>>>>,
    live_host: Arc<Mutex<Option<String>>>,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2, ICoreWebView2ExecuteScriptCompletedHandler, ICoreWebView2_2,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_CSP_VIOLATION_REPORT,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_DOCUMENT, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FETCH,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FONT, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_IMAGE,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_MEDIA, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_PING,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SCRIPT, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_STYLESHEET,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_WEBSOCKET,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_XML_HTTP_REQUEST,
    };
    use webview2_com::{
        take_pwstr, DOMContentLoadedEventHandler, ExecuteScriptCompletedHandler,
        NavigationCompletedEventHandler, WebResourceRequestedEventHandler,
    };
    use windows_core::{Interface, HSTRING, PWSTR};
    use wry::WebViewExtWindows;

    fn map_resource_context(
        ctx: COREWEBVIEW2_WEB_RESOURCE_CONTEXT,
        uri: &str,
        tab_host: Option<&str>,
    ) -> &'static str {
        if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_DOCUMENT {
            let third_party = tab_host
                .zip(extract_host(uri).as_deref())
                .is_some_and(|(th, uh)| !ShieldEngine::host_matches_rule(uh, th));
            if third_party {
                "subdocument"
            } else {
                "document"
            }
        } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_STYLESHEET {
            "stylesheet"
        } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_IMAGE {
            "image"
        } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_MEDIA {
            "media"
        } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FONT {
            "font"
        } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SCRIPT {
            "script"
        } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_XML_HTTP_REQUEST {
            "xmlhttprequest"
        } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FETCH {
            "fetch"
        } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_WEBSOCKET {
            "websocket"
        } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_PING {
            "ping"
        } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_CSP_VIOLATION_REPORT {
            "csp_report"
        } else {
            "other"
        }
    }

    fn inject_cosmetic_for_core(
        core_wv: &ICoreWebView2,
        shield: &ShieldEngine,
        state: &Arc<RwLock<BrowserState>>,
        incognito_disabled: Option<&Arc<RwLock<HashSet<String>>>>,
    ) {
        let mut src_ptr = PWSTR::null();
        if unsafe { core_wv.Source(&mut src_ptr) }.is_err() || src_ptr.is_null() {
            return;
        }
        let src = take_pwstr(src_ptr);
        if !is_http_or_https(&src) {
            return;
        }
        let js = with_disabled_shield_hosts(state, incognito_disabled, |disabled| {
            shield.build_cosmetic_injection_script(&src, disabled)
        })
        .flatten();
        if let Some(js) = js {
            let _ = unsafe {
                core_wv.ExecuteScript(
                    &HSTRING::from(js),
                    None::<&ICoreWebView2ExecuteScriptCompletedHandler>,
                )
            };
        }
    }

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

    let req_shield = Arc::clone(&shield);
    let req_state = Arc::clone(&state);
    let req_incognito = incognito_disabled.clone();
    let nav_done_proxy = proxy.clone();
    let req_route = route.clone();
    let nav_done_route = route;
    let mut token = Default::default();
    let handler = WebResourceRequestedEventHandler::create(Box::new(move |sender, args| {
        let Some(args) = args else {
            return Ok(());
        };
        let Ok(req) = (unsafe { args.Request() }) else {
            return Ok(());
        };
        let mut uri_ptr = PWSTR::null();
        if unsafe { req.Uri(&mut uri_ptr) }.is_err() || uri_ptr.is_null() {
            return Ok(());
        }
        let uri = take_pwstr(uri_ptr);
        if !is_http_or_https(&uri) {
            return Ok(());
        }

        let mut ctx = Default::default();
        let _ = unsafe { args.ResourceContext(&mut ctx) };
        let mut method_ptr = PWSTR::null();
        let method = if unsafe { req.Method(&mut method_ptr) }.is_ok() && !method_ptr.is_null() {
            take_pwstr(method_ptr).to_ascii_lowercase()
        } else {
            "get".to_string()
        };

        let tab_host = live_host
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .or_else(|| {
                sender.and_then(|wv_core| {
                    let mut src_ptr = PWSTR::null();
                    if unsafe { wv_core.Source(&mut src_ptr) }.is_ok() && !src_ptr.is_null() {
                        let src = take_pwstr(src_ptr);
                        extract_host(&src)
                    } else {
                        None
                    }
                })
            });

        let req_type = map_resource_context(ctx, &uri, tab_host.as_deref());
        let block_local = req_state
            .read()
            .map(|s| s.block_local_network)
            .unwrap_or(true);
        if block_local
            && req_type != "document"
            && should_block_local_network_request(&uri, tab_host.as_deref())
        {
            if let Ok(resp) = unsafe {
                env.CreateWebResourceResponse(
                    None,
                    403,
                    &HSTRING::from("Forbidden"),
                    &HSTRING::from("Content-Type: text/plain"),
                )
            } {
                let _ = unsafe { args.SetResponse(&resp) };
            }
            return Ok(());
        }

        if is_cross_site_login_probe(&uri, tab_host.as_deref(), req_type) {
            if let Ok(resp) = unsafe {
                env.CreateWebResourceResponse(
                    None,
                    403,
                    &HSTRING::from("Forbidden"),
                    &HSTRING::from("Content-Type: text/plain"),
                )
            } {
                let _ = unsafe { args.SetResponse(&resp) };
            }
            return Ok(());
        }

        let decision = with_disabled_shield_hosts(&req_state, req_incognito.as_ref(), |disabled| {
            evaluate_web_resource_request(
                &req_shield,
                &uri,
                tab_host.as_deref(),
                disabled,
                req_type,
                &method,
            )
        })
        .unwrap_or(ResourceBlockDecision {
            blocked: false,
            netshield_category: None,
        });

        if decision.blocked {
            let cors = extract_blocked_cors_request(&req);
            let spec = if cors.is_preflight {
                BlockedResponseSpec {
                    status: 204,
                    reason: "No Content",
                    content_type: None,
                    body: None,
                }
            } else {
                blocked_response_spec(&uri)
            };
            let headers = build_blocked_response_headers(spec.content_type, &cors);
            // SAFETY: `bytes` is a static byte slice valid for the synchronous `SHCreateMemStream` copy.
            let stream = spec
                .body
                .and_then(|bytes| unsafe { windows::Win32::UI::Shell::SHCreateMemStream(Some(bytes)) });
            if let Ok(resp) = unsafe {
                env.CreateWebResourceResponse(
                    stream.as_ref(),
                    spec.status,
                    &HSTRING::from(spec.reason),
                    &HSTRING::from(headers.as_str()),
                )
            } {
                let _ = unsafe { args.SetResponse(&resp) };
            }
            if !cors.is_preflight {
                if let Some(cat) = decision.netshield_category {
                    req_shield.record_netshield_block(cat);
                }
                let _ = proxy.send_event(UserEvent::Window {
                    window_id: req_route.window_id(),
                    kind: WindowEventKind::AdBlocked {
                        tab_id: req_route.tab_id(),
                    },
                });
            }
            return Ok(());
        }

        if let Ok(headers) = unsafe { req.Headers() } {
            let _ = unsafe { headers.SetHeader(&HSTRING::from("Sec-GPC"), &HSTRING::from("1")) };
            if req_state.read().map(|s| s.send_dnt).unwrap_or(false) {
                let _ = unsafe { headers.SetHeader(&HSTRING::from("DNT"), &HSTRING::from("1")) };
            }
            let mut ref_ptr = PWSTR::null();
            if unsafe { headers.GetHeader(&HSTRING::from("Referer"), &mut ref_ptr) }.is_ok()
                && !ref_ptr.is_null()
            {
                let ref_val = take_pwstr(ref_ptr);
                if let Some(trimmed) = trim_cross_site_referer(&ref_val, &uri) {
                    let _ = unsafe {
                        headers.SetHeader(&HSTRING::from("Referer"), &HSTRING::from(trimmed))
                    };
                }
            }
        }
        Ok(())
    }));
    let _ = unsafe { core.add_WebResourceRequested(&handler, &mut token) };

    let dom_shield = Arc::clone(&shield);
    let dom_state = Arc::clone(&state);
    let dom_incognito = incognito_disabled.clone();
    let mut dom_token = Default::default();
    let dom_handler = DOMContentLoadedEventHandler::create(Box::new(move |sender, _| {
        if let Some(core_wv) = sender {
            inject_cosmetic_for_core(&core_wv, &dom_shield, &dom_state, dom_incognito.as_ref());
        }
        Ok(())
    }));
    let _ = unsafe { core2.add_DOMContentLoaded(&dom_handler, &mut dom_token) };

    fn probe_google_account_for_core(
        core_wv: &ICoreWebView2,
        route: &TabEventRoute,
        proxy: &EventLoopProxy<UserEvent>,
    ) {
        let mut src_ptr = PWSTR::null();
        if unsafe { core_wv.Source(&mut src_ptr) }.is_err() || src_ptr.is_null() {
            return;
        }
        let src = take_pwstr(src_ptr);
        let is_google = extract_host(&src).is_some_and(|h| {
            matches!(
                h.as_str(),
                "accounts.google.com" | "myaccount.google.com" | "www.google.com" | "mail.google.com"
            )
        });
        if !is_google {
            return;
        }
        const PROBE_JS: &str = r#"(function(){try{var email='',name='',avatar='';var btn=document.querySelector('a[aria-label*="Google Account:"]');if(btn){var lbl=btn.getAttribute('aria-label')||'';var m=lbl.match(/Google Account:\s*([^\n(]+?)\s*\(([^)@\s]+@[^)\s]+)\)/i);if(m){name=m[1].trim();email=m[2].trim();}else{var em=lbl.match(/([^\s:()]+@[^\s:()]+)/);if(em)email=em[1].trim();}}if(!email){var el=document.querySelector('[data-email],[data-identifier]');if(el){var v=(el.getAttribute('data-email')||el.getAttribute('data-identifier')||'').trim();if(v.indexOf('@')>0)email=v;}}if(!email)return '';var img=document.querySelector('a[aria-label*="Google Account:"] img[src*="googleusercontent.com"],img.gb_q[src*="googleusercontent.com"],img[src*="googleusercontent.com/a/"]');if(img&&img.src&&img.src.indexOf('https://')===0)avatar=img.src;return JSON.stringify({email:email,name:name||null,avatar_url:avatar||null});}catch(_){return '';}})()"#;
        let proxy_cb = proxy.clone();
        let route_cb = route.clone();
        let handler = ExecuteScriptCompletedHandler::create(Box::new(move |err, res_json| {
            if err.is_err() {
                return Ok(());
            }
            let Ok(inner) = serde_json::from_str::<String>(&res_json) else {
                return Ok(());
            };
            if inner.is_empty() {
                return Ok(());
            }
            #[derive(serde::Deserialize)]
            struct ProbeOut {
                email: String,
                name: Option<String>,
                avatar_url: Option<String>,
            }
            if let Ok(out) = serde_json::from_str::<ProbeOut>(&inner) {
                if out.email.contains('@') {
                    let _ = proxy_cb.send_event(UserEvent::Window {
                        window_id: route_cb.window_id(),
                        kind: WindowEventKind::GoogleAccountDetected {
                            email: out.email,
                            name: out.name,
                            avatar_url: out.avatar_url,
                        },
                    });
                }
            }
            Ok(())
        }));
        let _ = unsafe { core_wv.ExecuteScript(&HSTRING::from(PROBE_JS), &handler) };
    }

    let mut nav_done_token = Default::default();
    let nav_done_handler = NavigationCompletedEventHandler::create(Box::new(move |sender, _| {
        if let Some(core_wv) = sender {
            inject_cosmetic_for_core(&core_wv, &shield, &state, incognito_disabled.as_ref());
            if incognito_disabled.is_none() {
                probe_google_account_for_core(&core_wv, &nav_done_route, &nav_done_proxy);
            }
        }
        Ok(())
    }));
    let _ = unsafe { core.add_NavigationCompleted(&nav_done_handler, &mut nav_done_token) };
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
    route: TabEventRoute,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2NavigationStartingEventArgs3, COREWEBVIEW2_NAVIGATION_KIND_BACK_OR_FORWARD,
    };
    use webview2_com::{take_pwstr, HistoryChangedEventHandler, NavigationStartingEventHandler};
    use windows_core::{Interface, PWSTR};
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let history_proxy = proxy.clone();
    let history_route = route.clone();
    let mut token = Default::default();
    let handler = HistoryChangedEventHandler::create(Box::new(move |sender, _| {
        let Some(core_wv) = sender else {
            return Ok(());
        };
        let (url, can_go_back, can_go_forward) = read_webview_history_state(&core_wv);
        let _ = history_proxy.send_event(UserEvent::Window {
            window_id: history_route.window_id(),
            kind: WindowEventKind::HistoryChanged {
                tab_id: history_route.tab_id(),
                url,
                can_go_back,
                can_go_forward,
            },
        });
        Ok(())
    }));
    let _ = unsafe { core.add_HistoryChanged(&handler, &mut token) };

    let mut nav_token = Default::default();
    let nav_handler = NavigationStartingEventHandler::create(Box::new(move |_, args| {
        let Some(args) = args else {
            return Ok(());
        };
        if let Ok(args3) = args.cast::<ICoreWebView2NavigationStartingEventArgs3>() {
            let mut kind = Default::default();
            if unsafe { args3.NavigationKind(&mut kind) }.is_ok()
                && kind == COREWEBVIEW2_NAVIGATION_KIND_BACK_OR_FORWARD
            {
                let mut uri_ptr = PWSTR::null();
                if unsafe { args.Uri(&mut uri_ptr) }.is_ok() && !uri_ptr.is_null() {
                    let url = take_pwstr(uri_ptr);
                    let _ = proxy.send_event(UserEvent::Window {
                        window_id: route.window_id(),
                        kind: WindowEventKind::NativeBackForwardStarting {
                            tab_id: route.tab_id(),
                            url,
                        },
                    });
                }
            }
        }
        Ok(())
    }));
    let _ = unsafe { core.add_NavigationStarting(&nav_handler, &mut nav_token) };
}

pub fn install_zoom_listener(
    wv: &WebView,
    route: TabEventRoute,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::ZoomFactorChangedEventHandler;
    use wry::WebViewExtWindows;

    let mut token = Default::default();
    let handler = ZoomFactorChangedEventHandler::create(Box::new(move |sender, _| {
        let Some(controller) = sender else {
            return Ok(());
        };
        let mut zoom = 1.0f64;
        if unsafe { controller.ZoomFactor(&mut zoom) }.is_ok() && zoom.is_finite() {
            let _ = proxy.send_event(UserEvent::Window {
                window_id: route.window_id(),
                kind: WindowEventKind::ZoomChanged {
                    tab_id: route.tab_id(),
                    zoom_factor: zoom,
                },
            });
        }
        Ok(())
    }));
    let _ = unsafe { wv.controller().add_ZoomFactorChanged(&handler, &mut token) };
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
    route: TabEventRoute,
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
        let route_done = route.clone();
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
                window_id: route_done.window_id(),
                kind: WindowEventKind::FaviconChanged {
                    tab_id: route_done.tab_id(),
                    data_url,
                },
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
    route: TabEventRoute,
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
                    tracker.smoothed_speed.saturating_mul(3).saturating_add(inst) / 4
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
    route: TabEventRoute,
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

        let (custom_dir, ask_location) = state
            .read()
            .map(|s| (s.download_dir.clone(), s.ask_download_location))
            .unwrap_or((None, false));
        let reserved_paths: HashSet<PathBuf> = DOWNLOAD_OPS.with(|ops| {
            ops.borrow().values().map(|entry| entry.path.clone()).collect()
        });
        let path_str = if ask_location {
            let deferral = unsafe { args.GetDeferral() }.ok();
            let chosen = crate::win32::pick_save_file_dialog(&filename, "All files", "*.*");
            let Some(chosen_path) = chosen else {
                unsafe {
                    let _ = args.SetCancel(true);
                }
                if let Some(d) = deferral {
                    let _ = unsafe { d.Complete() };
                }
                return Ok(());
            };
            let htarget = HSTRING::from(chosen_path.as_str());
            if unsafe { args.SetResultFilePath(&htarget) }.is_err() {
                unsafe {
                    let _ = args.SetCancel(true);
                }
                if let Some(d) = deferral {
                    let _ = unsafe { d.Complete() };
                }
                return Ok(());
            }
            if let Some(d) = deferral {
                let _ = unsafe { d.Complete() };
            }
            if let Some(name) = Path::new(&chosen_path).file_name().and_then(|n| n.to_str()) {
                filename = name.to_string();
            }
            chosen_path
        } else if let Some(dir) = custom_dir.filter(|d| !d.trim().is_empty()) {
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
                    route: route.clone(),
                    op: op.clone(),
                    path: PathBuf::from(&path_str),
                },
            );
        });

        let bytes_tracker = Arc::clone(&tracker);
        let bytes_proxy = proxy.clone();
        let bytes_route = route.clone();
        let mut bytes_token = Default::default();
        let bytes_handler = BytesReceivedChangedEventHandler::create(Box::new(move |sender, _| {
            let Some(op) = sender else {
                return Ok(());
            };
            if let Ok(mut tr) = bytes_tracker.lock() {
                if let Some(entry) = snapshot_download_entry(&op, &mut tr, false) {
                    let _ = bytes_proxy.send_event(UserEvent::Window {
                        window_id: bytes_route.window_id(),
                        kind: WindowEventKind::DownloadUpdated { entry },
                    });
                }
            }
            Ok(())
        }));
        let _ = unsafe { op.add_BytesReceivedChanged(&bytes_handler, &mut bytes_token) };

        let state_tracker = Arc::clone(&tracker);
        let state_proxy = proxy.clone();
        let state_route = route.clone();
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
                        window_id: state_route.window_id(),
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
                    window_id: route.window_id(),
                    kind: WindowEventKind::DownloadUpdated { entry },
                });
            }
        }
        Ok(())
    }));
    let _ = unsafe { core4.add_DownloadStarting(&handler, &mut token) };
}

pub fn pause_download_op(id: u64) -> bool {
    let op = DOWNLOAD_OPS.with(|ops| ops.borrow().get(&id).map(|entry| entry.op.clone()));
    op.is_some_and(|op| unsafe { op.Pause() }.is_ok())
}

pub fn resume_download_op(id: u64) -> bool {
    let op = DOWNLOAD_OPS.with(|ops| ops.borrow().get(&id).map(|entry| entry.op.clone()));
    op.is_some_and(|op| unsafe { op.Resume() }.is_ok())
}

pub fn cancel_download_op(id: u64) -> bool {
    let op = DOWNLOAD_OPS.with(|ops| ops.borrow().get(&id).map(|entry| entry.op.clone()));
    op.is_some_and(|op| unsafe { op.Cancel() }.is_ok())
}

pub fn remove_download_op(id: u64) {
    DOWNLOAD_OPS.with(|ops| {
        ops.borrow_mut().remove(&id);
    });
}

pub fn cleanup_window_download_ops(window_id: WindowId) -> Vec<u64> {
    let drained: Vec<(u64, _)> = DOWNLOAD_OPS.with(|ops| {
        let mut map = ops.borrow_mut();
        let ids: Vec<u64> = map
            .iter()
            .filter_map(|(&id, entry)| (entry.route.window_id() == window_id).then_some(id))
            .collect();
        ids.into_iter()
            .filter_map(|id| map.remove(&id).map(|entry| (id, entry.op)))
            .collect()
    });
    let mut canceled = Vec::with_capacity(drained.len());
    for (id, op) in drained {
        let _ = unsafe { op.Cancel() };
        canceled.push(id);
    }
    canceled
}

pub fn install_focus_tracker(
    wv: &WebView,
    route: TabEventRoute,
    is_chrome: bool,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::FocusChangedEventHandler;
    use wry::WebViewExtWindows;

    let mut token = Default::default();
    let handler = FocusChangedEventHandler::create(Box::new(move |_, _| {
        route.set_last_focus_was_chrome(is_chrome);
        if !is_chrome {
            let _ = proxy.send_event(UserEvent::Window {
                window_id: route.window_id(),
                kind: WindowEventKind::TabFocused {
                    tab_id: route.tab_id(),
                },
            });
        }
        Ok(())
    }));
    let _ = unsafe { wv.controller().add_GotFocus(&handler, &mut token) };
}

/// Attaches a native WebView2 `WebMessageReceived` listener for external content tabs without
/// invoking `wry`'s `with_ipc_handler`, which injects a non-configurable, frozen `window.ipc`
/// global that breaks minified web apps declaring global `var ipc = ...` (such as Google Drive's
/// `apps-fileview` PDF viewer).
pub fn install_content_ipc_listener(
    wv: &WebView,
    route: TabEventRoute,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::{take_pwstr, WebMessageReceivedEventHandler};
    use windows_core::PWSTR;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let mut token = Default::default();
    let handler = WebMessageReceivedEventHandler::create(Box::new(move |_, args| {
        let Some(args) = args else {
            return Ok(());
        };
        let mut msg_ptr = PWSTR::null();
        if unsafe { args.TryGetWebMessageAsString(&mut msg_ptr) }.is_ok() && !msg_ptr.is_null() {
            let raw = take_pwstr(msg_ptr);
            let _ = proxy.send_event(UserEvent::Window {
                window_id: route.window_id(),
                kind: WindowEventKind::IpcMessage {
                    source_tab_id: Some(route.tab_id()),
                    raw,
                },
            });
        }
        Ok(())
    }));
    let _ = unsafe { core.add_WebMessageReceived(&handler, &mut token) };
}

pub fn install_native_shortcuts(
    wv: &WebView,
    route: TabEventRoute,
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
    const VK_ESCAPE: u32 = 0x1B;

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
                window_id: route.window_id(),
                kind: WindowEventKind::Shortcut {
                    action: action.to_string(),
                    queued_at: Instant::now(),
                },
            });
        } else if vk == VK_ESCAPE && !ctrl && !alt && !shift && is_key_down {
            let mut phys = Default::default();
            let is_repeat = unsafe { args.PhysicalKeyStatus(&mut phys) }.is_ok()
                && phys.WasKeyDown.as_bool();
            if !is_repeat && claim_native_shortcut_dispatch("exit_fullscreen", false) {
                let _ = proxy.send_event(UserEvent::Window {
                    window_id: route.window_id(),
                    kind: WindowEventKind::Shortcut {
                        action: "exit_fullscreen".to_string(),
                        queued_at: Instant::now(),
                    },
                });
            }
        }
        Ok(())
    }));
    let _ = unsafe { wv.controller().add_AcceleratorKeyPressed(&handler, &mut token) };
}

#[derive(serde::Deserialize)]
struct FindScriptResult {
    #[serde(default)]
    active: i32,
    #[serde(default)]
    total: i32,
}

fn parse_find_script_result(res_json: &str) -> (u32, u32) {
    let Ok(parsed) = serde_json::from_str::<FindScriptResult>(res_json) else {
        return (0, 0);
    };
    normalize_find_counts(parsed.active, parsed.total)
}

pub fn run_webview_find(
    wv: &WebView,
    query: &str,
    forward: bool,
    step: bool,
    seq: u64,
    route: TabEventRoute,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::ExecuteScriptCompletedHandler;
    use windows_core::HSTRING;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let Ok(q_json) = serde_json::to_string(query) else {
        return;
    };

    let js = format!(
        r#"(() => {{
  const query = {q_json};
  const forward = {forward};
  const step = {step};
  const MAX_MATCHES = 10000;
  const SKIP_TAGS = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'TITLE', 'TEXTAREA', 'SELECT', 'OPTION']);
  const root = document.body || document.documentElement;
  if (!root || !query) return {{ active: 0, total: 0 }};

  const FIND_CSS = '::highlight(tpt-find-all){{background-color:#fde047;color:#111111;}}::highlight(tpt-find-active){{background-color:#fb923c;color:#111111;}}';
  function getFindSheet() {{
    if (window.__tptFindSheet) return window.__tptFindSheet;
    if (typeof CSSStyleSheet !== 'undefined') {{
      try {{
        const sheet = new CSSStyleSheet();
        sheet.replaceSync(FIND_CSS);
        window.__tptFindSheet = sheet;
        return sheet;
      }} catch (_) {{}}
    }}
    return null;
  }}
  function ensureFindStyle(target) {{
    const sheet = getFindSheet();
    if (sheet && target && Array.isArray(target.adoptedStyleSheets)) {{
      try {{
        if (!target.adoptedStyleSheets.includes(sheet)) {{
          target.adoptedStyleSheets = [...target.adoptedStyleSheets, sheet];
        }}
        return;
      }} catch (_) {{}}
    }}
    if (target === document && !document.getElementById('__tpt_find_style')) {{
      const styleEl = document.createElement('style');
      styleEl.id = '__tpt_find_style';
      styleEl.textContent = FIND_CSS;
      (document.head || document.documentElement).appendChild(styleEl);
    }}
  }}
  ensureFindStyle(document);

  function isNodeVisible(el) {{
    while (el && el.nodeType === 1) {{
      if (SKIP_TAGS.has(el.tagName)) return false;
      const cs = getComputedStyle(el);
      if (cs.display === 'none' || cs.visibility === 'hidden') return false;
      el = el.parentElement;
    }}
    return true;
  }}

  function collectRanges(q) {{
    const needle = q.toLowerCase();
    const nLen = needle.length;
    const ranges = [];
    // shortcut: single-text-node matching; upgrade to block-concatenated matching if cross-tag find is needed
    function walk(container) {{
      if (ranges.length >= MAX_MATCHES || !container) return;
      const walker = document.createTreeWalker(container, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT);
      let node;
      while ((node = walker.nextNode())) {{
        if (ranges.length >= MAX_MATCHES) break;
        if (node.nodeType === 1) {{
          if (node.shadowRoot) {{
            ensureFindStyle(node.shadowRoot);
            walk(node.shadowRoot);
          }}
          continue;
        }}
        const parent = node.parentElement;
        if (!parent || !isNodeVisible(parent)) continue;
        const text = node.nodeValue;
        if (!text || text.length < nLen) continue;
        const lower = text.toLowerCase();
        let pos = 0;
        while (pos <= lower.length - nLen && ranges.length < MAX_MATCHES) {{
          const idx = lower.indexOf(needle, pos);
          if (idx === -1) break;
          const r = document.createRange();
          r.setStart(node, idx);
          r.setEnd(node, idx + nLen);
          if (r.getClientRects().length > 0) {{
            ranges.push(r);
          }}
          pos = idx + nLen;
        }}
      }}
    }}
    walk(root);
    return ranges;
  }}

  let state = window.__tptFindState;
  const canReuse = step
    && state
    && state.query === query
    && Array.isArray(state.ranges)
    && state.ranges.length > 0
    && state.ranges.every((r) => r.startContainer && r.startContainer.isConnected);

  let ranges;
  let index;
  if (canReuse) {{
    ranges = state.ranges;
    index = (state.index + (forward ? 1 : -1) + ranges.length) % ranges.length;
  }} else {{
    ranges = collectRanges(query);
    index = ranges.length ? (forward ? 0 : ranges.length - 1) : -1;
  }}
  window.__tptFindState = {{ query, ranges, index }};

  if (typeof CSS !== 'undefined' && CSS.highlights && typeof Highlight !== 'undefined') {{
    CSS.highlights.delete('tpt-find-all');
    CSS.highlights.delete('tpt-find-active');
    if (ranges.length > 0) {{
      const allHl = new Highlight(...ranges);
      allHl.priority = 1;
      CSS.highlights.set('tpt-find-all', allHl);
      if (index >= 0 && ranges[index]) {{
        const activeHl = new Highlight(ranges[index]);
        activeHl.priority = 2;
        CSS.highlights.set('tpt-find-active', activeHl);
      }}
    }}
  }}

  if (index >= 0 && ranges[index]) {{
    const activeRange = ranges[index];
    const rect = activeRange.getBoundingClientRect();
    const inView = rect.top >= 0 && rect.bottom <= window.innerHeight && rect.left >= 0 && rect.right <= window.innerWidth;
    if (!inView) {{
      const el = activeRange.startContainer.nodeType === 1
        ? activeRange.startContainer
        : activeRange.startContainer.parentElement;
      if (el && typeof el.scrollIntoView === 'function') {{
        el.scrollIntoView({{ behavior: 'auto', block: 'center', inline: 'nearest' }});
      }}
    }}
  }}

  return {{ active: index >= 0 ? index + 1 : 0, total: ranges.length }};
}})()"#
    );

    let handler = ExecuteScriptCompletedHandler::create(Box::new(move |hr, res_json| {
        if hr.is_ok() {
            let (active_match, match_count) = parse_find_script_result(&res_json);
            let _ = proxy.send_event(UserEvent::Window {
                window_id: route.window_id(),
                kind: WindowEventKind::FindResultChanged {
                    tab_id: route.tab_id(),
                    seq,
                    active_match,
                    match_count,
                },
            });
        }
        Ok(())
    }));
    let _ = unsafe { core.ExecuteScript(&HSTRING::from(js), &handler) };
}

pub fn stop_webview_find(wv: &WebView) {
    use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2ExecuteScriptCompletedHandler;
    use windows_core::HSTRING;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    const CLEAR_JS: &str = r#"(() => {
  if (typeof CSS !== 'undefined' && CSS.highlights) {
    CSS.highlights.delete('tpt-find-all');
    CSS.highlights.delete('tpt-find-active');
  }
  window.__tptFindState = null;
  if (window.getSelection) window.getSelection().removeAllRanges();
})()"#;
    let _ = unsafe {
        core.ExecuteScript(
            &HSTRING::from(CLEAR_JS),
            None::<&ICoreWebView2ExecuteScriptCompletedHandler>,
        )
    };
}

#[derive(Debug, Clone)]
pub struct PageContextMenuData {
    pub tab_id: u64,
    pub x_px: i32,
    pub y_px: i32,
    pub kind: String,
    pub is_editable: bool,
    pub page_uri: String,
    pub link_uri: Option<String>,
    pub source_uri: Option<String>,
    pub selection_text: Option<String>,
    pub native_commands: BTreeMap<String, (i32, bool)>,
}

struct PendingPageContextMenu {
    args: webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2ContextMenuRequestedEventArgs,
    deferral: webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Deferral,
}

thread_local! {
    static PENDING_PAGE_CONTEXT_MENU: RefCell<Option<PendingPageContextMenu>> =
        const { RefCell::new(None) };
}

pub fn complete_pending_page_context_menu(selected_command_id: Option<i32>) -> bool {
    let pending = PENDING_PAGE_CONTEXT_MENU.with(|slot| slot.borrow_mut().take());
    let Some(pending) = pending else {
        return false;
    };
    unsafe {
        if let Some(cmd_id) = selected_command_id {
            let _ = pending.args.SetSelectedCommandId(cmd_id);
        }
        let _ = pending.args.SetHandled(true);
        let _ = pending.deferral.Complete();
    }
    true
}

pub fn cancel_pending_page_context_menu() {
    let _ = complete_pending_page_context_menu(None);
}

struct PendingPermissionRequest {
    window_id: WindowId,
    tab_id: u64,
    args: webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2PermissionRequestedEventArgs,
    deferral: webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Deferral,
}

static NEXT_PERMISSION_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static PENDING_PERMISSION_REQUESTS: RefCell<HashMap<u64, PendingPermissionRequest>> =
        RefCell::new(HashMap::new());
}

fn finish_pending_permission_request(
    pending: PendingPermissionRequest,
    allow: bool,
    save_in_profile: bool,
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2PermissionRequestedEventArgs3, COREWEBVIEW2_PERMISSION_STATE_ALLOW,
        COREWEBVIEW2_PERMISSION_STATE_DENY,
    };
    use windows_core::Interface;

    unsafe {
        let state = if allow {
            COREWEBVIEW2_PERMISSION_STATE_ALLOW
        } else {
            COREWEBVIEW2_PERMISSION_STATE_DENY
        };
        let _ = pending.args.SetState(state);
        if let Ok(args3) = pending
            .args
            .cast::<ICoreWebView2PermissionRequestedEventArgs3>()
        {
            let _ = args3.SetSavesInProfile(save_in_profile);
        }
        let _ = pending.deferral.Complete();
    }
}

pub fn complete_pending_permission_request(
    request_id: u64,
    allow: bool,
    save_in_profile: bool,
) -> bool {
    let pending = PENDING_PERMISSION_REQUESTS.with(|slot| slot.borrow_mut().remove(&request_id));
    let Some(pending) = pending else {
        return false;
    };
    finish_pending_permission_request(pending, allow, save_in_profile);
    true
}

pub fn cancel_pending_permission_requests_for_tab(window_id: WindowId, tab_id: u64) {
    let drained: Vec<PendingPermissionRequest> = PENDING_PERMISSION_REQUESTS.with(|slot| {
        let mut map = slot.borrow_mut();
        let ids: Vec<u64> = map
            .iter()
            .filter_map(|(&id, req)| {
                (req.window_id == window_id && req.tab_id == tab_id).then_some(id)
            })
            .collect();
        ids.into_iter().filter_map(|id| map.remove(&id)).collect()
    });
    for pending in drained {
        finish_pending_permission_request(pending, false, false);
    }
}

pub fn cancel_pending_permission_requests_for_window(window_id: WindowId) {
    let drained: Vec<PendingPermissionRequest> = PENDING_PERMISSION_REQUESTS.with(|slot| {
        let mut map = slot.borrow_mut();
        let ids: Vec<u64> = map
            .iter()
            .filter_map(|(&id, req)| (req.window_id == window_id).then_some(id))
            .collect();
        ids.into_iter().filter_map(|id| map.remove(&id)).collect()
    });
    for pending in drained {
        finish_pending_permission_request(pending, false, false);
    }
}

fn copy_png_via_cdp_clip(
    core: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2,
    clip_val: &serde_json::Value,
    expected_clipboard_seq: Option<u32>,
) {
    use webview2_com::CallDevToolsProtocolMethodCompletedHandler;
    use windows_core::HSTRING;

    let (Some(x), Some(y), Some(w), Some(h)) = (
        clip_val.get("x").and_then(|v| v.as_f64()),
        clip_val.get("y").and_then(|v| v.as_f64()),
        clip_val.get("width").and_then(|v| v.as_f64()),
        clip_val.get("height").and_then(|v| v.as_f64()),
    ) else {
        return;
    };
    if !x.is_finite()
        || !y.is_finite()
        || !w.is_finite()
        || !h.is_finite()
        || w < 1.0
        || h < 1.0
        || w > 16_384.0
        || h > 16_384.0
    {
        return;
    }
    let params = serde_json::json!({
        "format": "png",
        "clip": {
            "x": x,
            "y": y,
            "width": w,
            "height": h,
            "scale": 1
        }
    })
    .to_string();
    let handler = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(move |err, json| {
        if err.is_err() {
            return Ok(());
        }
        if expected_clipboard_seq
            .is_some_and(|seq| crate::win32::get_clipboard_sequence_number() != seq)
        {
            return Ok(());
        }
        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&json) {
            if let Some(b64) = parsed
                .get("data")
                .and_then(|v| v.as_str())
                .filter(|s| s.len() <= 64 * 1024 * 1024)
            {
                if let Some(png) = decode_base64(b64) {
                    let _ = crate::win32::set_clipboard_png_bytes(&png);
                }
            }
        }
        Ok(())
    }));
    let _ = unsafe {
        core.CallDevToolsProtocolMethod(
            &HSTRING::from("Page.captureScreenshot"),
            &HSTRING::from(params.as_str()),
            &handler,
        )
    };
}

fn build_copy_image_script(x_px: i32, y_px: i32, source_uri: Option<&str>) -> String {
    let src_json = serde_json::to_string(source_uri.unwrap_or(""))
        .unwrap_or_else(|_| "\"\"".to_string());
    r#"(function(){try{const srcUri=__SRC_URI__;const dpr=window.devicePixelRatio||1;const cx=__X_PX__/dpr;const cy=__Y_PX__/dpr;let target=null;const stack=typeof document.elementsFromPoint==='function'?document.elementsFromPoint(cx,cy):[];for(let i=0;i<stack.length;i++){const el=stack[i];if(!el||!el.tagName)continue;const tag=el.tagName.toUpperCase();if(tag==='IMG'||tag==='CANVAS'||tag==='SVG'||tag==='VIDEO'){target=el;break;}}if(!target&&srcUri){const imgs=document.getElementsByTagName('img');for(let i=0;i<imgs.length;i++){if(imgs[i].currentSrc===srcUri||imgs[i].src===srcUri){target=imgs[i];break;}}}if(!target&&stack.length>0){let cur=stack[0];for(let d=0;d<4&&cur&&!target;d++){if(cur.querySelector){const inner=cur.querySelector('img, canvas, svg');if(inner){const r=inner.getBoundingClientRect();if(r.width>=8&&r.height>=8)target=inner;}}cur=cur.parentElement;}}if(target){const tag=target.tagName.toUpperCase();if(tag==='IMG'||tag==='CANVAS'){try{const w=tag==='IMG'?(target.naturalWidth||target.clientWidth||0):(target.width||target.clientWidth||0);const h=tag==='IMG'?(target.naturalHeight||target.clientHeight||0):(target.height||target.clientHeight||0);if(w>0&&h>0){const scale=Math.min(1,4096/Math.max(w,h));const cw=Math.max(1,Math.round(w*scale));const ch=Math.max(1,Math.round(h*scale));const c=document.createElement('canvas');c.width=cw;c.height=ch;const ctx=c.getContext('2d');if(ctx){ctx.drawImage(target,0,0,cw,ch);const dataUrl=c.toDataURL('image/png');if(dataUrl&&dataUrl.startsWith('data:image/png;base64,')){return JSON.stringify({kind:'data_url',data:dataUrl});}}}}catch(_){}}const r=target.getBoundingClientRect();const left=Math.max(0,r.left);const top=Math.max(0,r.top);const right=Math.min(window.innerWidth||r.right,r.right);const bottom=Math.min(window.innerHeight||r.bottom,r.bottom);if(right-left>=4&&bottom-top>=4){return JSON.stringify({kind:'clip',x:left,y:top,width:right-left,height:bottom-top});}}const vw=window.innerWidth||800;const vh=window.innerHeight||600;const half=240;const left=Math.max(0,Math.min(cx-half,vw-half*2));const top=Math.max(0,Math.min(cy-half,vh-half*2));const right=Math.min(vw,left+half*2);const bottom=Math.min(vh,top+half*2);return JSON.stringify({kind:'clip',x:left,y:top,width:Math.max(1,right-left),height:Math.max(1,bottom-top)});}catch(_){return '';}})()"#
        .replacen("__X_PX__", &x_px.to_string(), 1)
        .replacen("__Y_PX__", &y_px.to_string(), 1)
        .replacen("__SRC_URI__", &src_json, 1)
}

fn build_media_action_script(x_px: i32, y_px: i32, action: &str) -> String {
    let action_json = serde_json::to_string(action).unwrap_or_else(|_| "\"\"".to_string());
    r#"(function(){try{const act=__ACTION__;const dpr=window.devicePixelRatio||1;const cx=__X_PX__/dpr;const cy=__Y_PX__/dpr;let el=null;const stack=typeof document.elementsFromPoint==='function'?document.elementsFromPoint(cx,cy):[];for(let i=0;i<stack.length;i++){const cur=stack[i];if(!cur||!cur.tagName)continue;const tag=cur.tagName.toUpperCase();if(tag==='VIDEO'||tag==='AUDIO'){el=cur;break;}if(cur.querySelector){const inner=cur.querySelector('video, audio');if(inner){el=inner;break;}}}if(!el&&stack.length>0){let p=stack[0];for(let d=0;d<5&&p&&!el;d++){if(p.tagName&&(p.tagName.toUpperCase()==='VIDEO'||p.tagName.toUpperCase()==='AUDIO')){el=p;break;}p=p.parentElement;}}if(!el){el=document.querySelector('video, audio');}if(!el)return;if(act==='media_toggle_play'){if(el.paused){const pr=el.play&&el.play();if(pr&&pr.catch)pr.catch(()=>{});}else{el.pause&&el.pause();}}else if(act==='media_toggle_mute'){el.muted=!el.muted;}else if(act==='media_toggle_loop'){el.loop=!el.loop;}else if(act==='media_toggle_controls'){el.controls=!el.controls;}else if(act==='media_pip'){if(document.pictureInPictureElement===el){document.exitPictureInPicture&&document.exitPictureInPicture().catch(()=>{});}else if(el.requestPictureInPicture){el.requestPictureInPicture().catch(()=>{});}}else if(act.startsWith('media_speed:')){const r=Number(act.slice(12));if(Number.isFinite(r)&&r>=0.25&&r<=4.0){el.playbackRate=r;}}else if(act==='media_download'){const u=el.currentSrc||el.src||'';if(/^https?:\/\//i.test(u)){const a=document.createElement('a');a.href=u;a.download='';a.rel='noopener';document.body.appendChild(a);a.click();a.remove();}}}catch(_){}})();"#
        .replacen("__X_PX__", &x_px.to_string(), 1)
        .replacen("__Y_PX__", &y_px.to_string(), 1)
        .replacen("__ACTION__", &action_json, 1)
}

pub fn copy_webview_image_at_point(
    wv: &WebView,
    x_px: i32,
    y_px: i32,
    source_uri: Option<String>,
    expected_clipboard_seq: Option<u32>,
) {
    use webview2_com::CallDevToolsProtocolMethodCompletedHandler;
    use windows_core::HSTRING;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let expr = build_copy_image_script(x_px, y_px, source_uri.as_deref());

    let eval_params = serde_json::json!({
        "expression": expr,
        "returnByValue": true
    })
    .to_string();

    let core_cap = core.clone();
    let handler = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(move |err, json| {
        if err.is_err() {
            return Ok(());
        }
        if expected_clipboard_seq
            .is_some_and(|seq| crate::win32::get_clipboard_sequence_number() != seq)
        {
            return Ok(());
        }
        let Ok(outer) = serde_json::from_str::<serde_json::Value>(&json) else {
            return Ok(());
        };
        let Some(raw_val) = outer
            .get("result")
            .and_then(|r| r.get("value"))
            .and_then(|v| v.as_str())
        else {
            return Ok(());
        };
        let Ok(payload) = serde_json::from_str::<serde_json::Value>(raw_val) else {
            return Ok(());
        };
        match payload.get("kind").and_then(|v| v.as_str()) {
            Some("data_url") => {
                if let Some(b64) = payload
                    .get("data")
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.strip_prefix("data:image/png;base64,"))
                    .filter(|s| s.len() <= 64 * 1024 * 1024)
                {
                    if let Some(png) = decode_base64(b64) {
                        let _ = crate::win32::set_clipboard_png_bytes(&png);
                    }
                }
            }
            Some("clip") => {
                copy_png_via_cdp_clip(&core_cap, &payload, expected_clipboard_seq);
            }
            _ => {}
        }
        Ok(())
    }));

    let _ = unsafe {
        core.CallDevToolsProtocolMethod(
            &HSTRING::from("Runtime.evaluate"),
            &HSTRING::from(eval_params.as_str()),
            &handler,
        )
    };
}

pub fn run_webview_media_action_at_point(wv: &WebView, x_px: i32, y_px: i32, action: &str) {
    let script = build_media_action_script(x_px, y_px, action);
    let _ = wv.evaluate_script(&script);
}

fn collect_native_menu_commands(
    items: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2ContextMenuItemCollection,
    out: &mut BTreeMap<String, (i32, bool)>,
    depth: u8,
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        COREWEBVIEW2_CONTEXT_MENU_ITEM_KIND, COREWEBVIEW2_CONTEXT_MENU_ITEM_KIND_SUBMENU,
    };
    use webview2_com::take_pwstr;
    use windows_core::{BOOL, PWSTR};

    if depth > 3 {
        return;
    }
    let mut count = 0u32;
    if unsafe { items.Count(&mut count) }.is_err() {
        return;
    }
    for i in 0..count {
        let Ok(item) = (unsafe { items.GetValueAtIndex(i) }) else {
            continue;
        };
        let mut item_kind = COREWEBVIEW2_CONTEXT_MENU_ITEM_KIND::default();
        let _ = unsafe { item.Kind(&mut item_kind) };
        if item_kind == COREWEBVIEW2_CONTEXT_MENU_ITEM_KIND_SUBMENU {
            if let Ok(children) = unsafe { item.Children() } {
                collect_native_menu_commands(&children, out, depth + 1);
            }
            continue;
        }
        let mut cmd_id = 0i32;
        if unsafe { item.CommandId(&mut cmd_id) }.is_err() {
            continue;
        }
        let mut enabled = BOOL(0);
        let _ = unsafe { item.IsEnabled(&mut enabled) };
        let is_enabled = enabled.as_bool();

        let mut name_raw = PWSTR::null();
        if unsafe { item.Name(&mut name_raw) }.is_ok() && !name_raw.is_null() {
            let key = take_pwstr(name_raw).trim().to_ascii_lowercase();
            if !key.is_empty() {
                out.insert(key, (cmd_id, is_enabled));
            }
        }

        let mut label_raw = PWSTR::null();
        if unsafe { item.Label(&mut label_raw) }.is_ok() && !label_raw.is_null() {
            let norm_label: String = take_pwstr(label_raw)
                .chars()
                .filter(|c| !c.is_whitespace() && !matches!(c, '&' | '.' | '…'))
                .flat_map(|c| c.to_lowercase())
                .collect();
            if !norm_label.is_empty() {
                out.entry(norm_label).or_insert((cmd_id, is_enabled));
            }
        }
    }
}

pub fn install_page_context_menu(
    wv: &WebView,
    route: TabEventRoute,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2_11, COREWEBVIEW2_CONTEXT_MENU_TARGET_KIND,
        COREWEBVIEW2_CONTEXT_MENU_TARGET_KIND_AUDIO, COREWEBVIEW2_CONTEXT_MENU_TARGET_KIND_IMAGE,
        COREWEBVIEW2_CONTEXT_MENU_TARGET_KIND_SELECTED_TEXT,
        COREWEBVIEW2_CONTEXT_MENU_TARGET_KIND_VIDEO,
    };
    use webview2_com::{take_pwstr, ContextMenuRequestedEventHandler};
    use windows::Win32::Foundation::POINT;
    use windows_core::{Interface, BOOL, PWSTR};
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let Ok(core11) = core.cast::<ICoreWebView2_11>() else {
        return;
    };

    let mut token = Default::default();
    let handler = ContextMenuRequestedEventHandler::create(Box::new(move |_sender, args| {
        let Some(args) = args else {
            return Ok(());
        };
        let Ok(target) = (unsafe { args.ContextMenuTarget() }) else {
            return Ok(());
        };

        let mut target_kind = COREWEBVIEW2_CONTEXT_MENU_TARGET_KIND::default();
        let _ = unsafe { target.Kind(&mut target_kind) };
        let kind = match target_kind {
            k if k == COREWEBVIEW2_CONTEXT_MENU_TARGET_KIND_IMAGE => "image",
            k if k == COREWEBVIEW2_CONTEXT_MENU_TARGET_KIND_SELECTED_TEXT => "selected_text",
            k if k == COREWEBVIEW2_CONTEXT_MENU_TARGET_KIND_AUDIO => "audio",
            k if k == COREWEBVIEW2_CONTEXT_MENU_TARGET_KIND_VIDEO => "video",
            _ => "page",
        }
        .to_string();

        let mut is_editable_b = BOOL(0);
        let _ = unsafe { target.IsEditable(&mut is_editable_b) };

        let mut page_ptr = PWSTR::null();
        let page_uri = if unsafe { target.PageUri(&mut page_ptr) }.is_ok() && !page_ptr.is_null() {
            take_pwstr(page_ptr).chars().take(2048).collect()
        } else {
            String::new()
        };

        let mut has_link = BOOL(0);
        let link_uri = if unsafe { target.HasLinkUri(&mut has_link) }.is_ok() && has_link.as_bool() {
            let mut ptr = PWSTR::null();
            if unsafe { target.LinkUri(&mut ptr) }.is_ok() && !ptr.is_null() {
                let s: String = take_pwstr(ptr).chars().take(2048).collect();
                (!s.trim().is_empty()).then_some(s)
            } else {
                None
            }
        } else {
            None
        };

        let mut has_src = BOOL(0);
        let source_uri =
            if unsafe { target.HasSourceUri(&mut has_src) }.is_ok() && has_src.as_bool() {
                let mut ptr = PWSTR::null();
                if unsafe { target.SourceUri(&mut ptr) }.is_ok() && !ptr.is_null() {
                    let s: String = take_pwstr(ptr).chars().take(2048).collect();
                    (!s.trim().is_empty()).then_some(s)
                } else {
                    None
                }
            } else {
                None
            };

        let mut has_sel = BOOL(0);
        let selection_text =
            if unsafe { target.HasSelection(&mut has_sel) }.is_ok() && has_sel.as_bool() {
                let mut ptr = PWSTR::null();
                if unsafe { target.SelectionText(&mut ptr) }.is_ok() && !ptr.is_null() {
                    let s: String = take_pwstr(ptr).chars().take(500).collect();
                    (!s.trim().is_empty()).then_some(s)
                } else {
                    None
                }
            } else {
                None
            };

        let mut pt = POINT::default();
        let _ = unsafe { args.Location(&mut pt) };

        let mut native_commands = BTreeMap::new();
        if let Ok(items) = unsafe { args.MenuItems() } {
            collect_native_menu_commands(&items, &mut native_commands, 0);
        }

        let Ok(deferral) = (unsafe { args.GetDeferral() }) else {
            return Ok(());
        };
        cancel_pending_page_context_menu();
        let _ = unsafe { args.SetHandled(true) };
        PENDING_PAGE_CONTEXT_MENU.with(|slot| {
            *slot.borrow_mut() = Some(PendingPageContextMenu {
                args: args.clone(),
                deferral,
            });
        });

        let data = PageContextMenuData {
            tab_id: route.tab_id(),
            x_px: pt.x,
            y_px: pt.y,
            kind,
            is_editable: is_editable_b.as_bool(),
            page_uri,
            link_uri,
            source_uri,
            selection_text,
            native_commands,
        };
        if proxy
            .send_event(UserEvent::Window {
                window_id: route.window_id(),
                kind: WindowEventKind::PageContextMenuRequested { data },
            })
            .is_err()
        {
            cancel_pending_page_context_menu();
        }
        Ok(())
    }));
    let _ = unsafe { core11.add_ContextMenuRequested(&handler, &mut token) };
}

pub fn trigger_webview_print(wv: &WebView) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2_16, COREWEBVIEW2_PRINT_DIALOG_KIND_BROWSER,
    };
    use windows_core::Interface;
    use wry::WebViewExtWindows;

    if let Ok(core) = unsafe { wv.controller().CoreWebView2() } {
        if let Ok(core16) = core.cast::<ICoreWebView2_16>() {
            if unsafe { core16.ShowPrintUI(COREWEBVIEW2_PRINT_DIALOG_KIND_BROWSER) }.is_ok() {
                return;
            }
        }
    }
    let _ = wv.evaluate_script("window.print();");
}

pub fn trigger_webview_save_as(wv: &WebView) {
    use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2_25;
    use webview2_com::ShowSaveAsUICompletedHandler;
    use windows_core::Interface;
    use wry::WebViewExtWindows;

    if let Ok(core) = unsafe { wv.controller().CoreWebView2() } {
        if let Ok(core25) = core.cast::<ICoreWebView2_25>() {
            let handler = ShowSaveAsUICompletedHandler::create(Box::new(|_, _| Ok(())));
            if unsafe { core25.ShowSaveAsUI(&handler) }.is_ok() {
                return;
            }
        }
    }
    let _ = wv.evaluate_script(
        r#"(function(){try{const b=new Blob([document.documentElement.outerHTML],{type:'text/html'});const u=URL.createObjectURL(b);const a=document.createElement('a');a.href=u;a.download=((document.title||'page').replace(/[\\/:*?"<>|]/g,'_').slice(0,64)||'page')+'.html';document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),1000);}catch(_){}})()"#,
    );
}

pub fn capture_webview_screenshot(
    wv: &WebView,
    window_id: WindowId,
    page_url: String,
    custom_download_dir: Option<String>,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::CapturePreviewCompletedHandler;
    use webview2_com::Microsoft::Web::WebView2::Win32::COREWEBVIEW2_CAPTURE_PREVIEW_IMAGE_FORMAT_PNG;
    use windows::Win32::System::Com::STREAM_SEEK_SET;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let Some(stream) = (unsafe { windows::Win32::UI::Shell::SHCreateMemStream(None) }) else {
        return;
    };

    let stream_read = stream.clone();
    let handler = CapturePreviewCompletedHandler::create(Box::new(move |err| {
        if err.is_err() {
            return Ok(());
        }
        let _ = unsafe { stream_read.Seek(0, STREAM_SEEK_SET, None) };
        let bytes = read_istream_bytes(&stream_read, 32 * 1024 * 1024);
        if bytes.is_empty() {
            return Ok(());
        }
        let target_dir = custom_download_dir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(crate::win32::user_downloads_dir)
            .or_else(|| std::env::current_dir().ok());
        let Some(dir) = target_dir else {
            return Ok(());
        };
        let _ = std::fs::create_dir_all(&dir);
        let now_unix = BrowserState::now_unix();
        let reserved: HashSet<PathBuf> = DOWNLOAD_OPS.with(|ops| {
            ops.borrow().values().map(|e| e.path.clone()).collect()
        });
        let base_name = format!("tpt-screenshot-{now_unix}.png");
        let Some(target_path) =
            BrowserState::resolve_unique_download_path_excluding(&dir, &base_name, &reserved)
        else {
            return Ok(());
        };
        if std::fs::write(&target_path, &bytes).is_err() {
            return Ok(());
        }
        let filename = target_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&base_name)
            .to_string();
        let entry = DownloadEntry {
            id: NEXT_DOWNLOAD_ID.fetch_add(1, Ordering::Relaxed),
            filename,
            url: page_url,
            path: target_path.to_string_lossy().into_owned(),
            state: DownloadState::Completed,
            bytes_received: bytes.len() as u64,
            total_bytes: bytes.len() as i64,
            speed_bytes_per_sec: 0,
            can_resume: false,
            error: None,
            started_at_unix: now_unix,
        };
        let _ = proxy.send_event(UserEvent::Window {
            window_id,
            kind: WindowEventKind::DownloadUpdated { entry },
        });
        Ok(())
    }));
    let _ = unsafe {
        core.CapturePreview(
            COREWEBVIEW2_CAPTURE_PREVIEW_IMAGE_FORMAT_PNG,
            &stream,
            &handler,
        )
    };
}

pub fn capture_tab_preview_jpeg(
    wv: &WebView,
    window_id: WindowId,
    tab_id: u64,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::CapturePreviewCompletedHandler;
    use webview2_com::Microsoft::Web::WebView2::Win32::COREWEBVIEW2_CAPTURE_PREVIEW_IMAGE_FORMAT_JPEG;
    use windows::Win32::System::Com::STREAM_SEEK_SET;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let Some(stream) = (unsafe { windows::Win32::UI::Shell::SHCreateMemStream(None) }) else {
        return;
    };

    let stream_read = stream.clone();
    let handler = CapturePreviewCompletedHandler::create(Box::new(move |err| {
        if err.is_err() {
            return Ok(());
        }
        let _ = unsafe { stream_read.Seek(0, STREAM_SEEK_SET, None) };
        let bytes = read_istream_bytes(&stream_read, 1_048_576);
        if bytes.is_empty() {
            return Ok(());
        }
        let data_url = format!("data:image/jpeg;base64,{}", encode_base64(&bytes));
        let _ = proxy.send_event(UserEvent::Window {
            window_id,
            kind: WindowEventKind::TabPreviewCaptured { tab_id, data_url },
        });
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawBrowserExtension {
    pub id: String,
    pub name: String,
    pub enabled: bool,
}

fn profile7_from_webview(
    wv: &WebView,
) -> Option<webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Profile7> {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2Profile7, ICoreWebView2_13,
    };
    use windows_core::Interface;
    use wry::WebViewExtWindows;

    let core = unsafe { wv.controller().CoreWebView2() }.ok()?;
    let core13 = core.cast::<ICoreWebView2_13>().ok()?;
    let profile = unsafe { core13.Profile() }.ok()?;
    profile.cast::<ICoreWebView2Profile7>().ok()
}

pub fn fetch_webview_extensions(
    wv: &WebView,
    window_id: WindowId,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::{take_pwstr, ProfileGetBrowserExtensionsCompletedHandler};
    use windows_core::PWSTR;

    let Some(profile7) = profile7_from_webview(wv) else {
        return;
    };
    let handler = ProfileGetBrowserExtensionsCompletedHandler::create(Box::new(
        move |err, list_opt| {
            if err.is_err() {
                return Ok(());
            }
            let mut extensions = Vec::new();
            if let Some(list) = list_opt {
                let mut count = 0u32;
                if unsafe { list.Count(&mut count) }.is_ok() {
                    for i in 0..count {
                        let Ok(ext) = (unsafe { list.GetValueAtIndex(i) }) else {
                            continue;
                        };
                        let mut id_ptr = PWSTR::null();
                        let id = if unsafe { ext.Id(&mut id_ptr) }.is_ok() && !id_ptr.is_null() {
                            take_pwstr(id_ptr)
                        } else {
                            continue;
                        };
                        let mut name_ptr = PWSTR::null();
                        let name =
                            if unsafe { ext.Name(&mut name_ptr) }.is_ok() && !name_ptr.is_null() {
                                take_pwstr(name_ptr)
                            } else {
                                id.clone()
                            };
                        let mut enabled = windows_core::BOOL::default();
                        let is_enabled = if unsafe { ext.IsEnabled(&mut enabled) }.is_ok() {
                            enabled.as_bool()
                        } else {
                            true
                        };
                        extensions.push(RawBrowserExtension {
                            id,
                            name,
                            enabled: is_enabled,
                        });
                    }
                }
            }
            let _ = proxy.send_event(UserEvent::Window {
                window_id,
                kind: WindowEventKind::ExtensionsLoaded { extensions },
            });
            Ok(())
        },
    ));
    let _ = unsafe { profile7.GetBrowserExtensions(&handler) };
}

pub fn add_webview_extension(
    wv: &WebView,
    folder_path: String,
    managed: bool,
    window_id: WindowId,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::{take_pwstr, ProfileAddBrowserExtensionCompletedHandler};
    use windows_core::{HSTRING, PWSTR};

    let Some(profile7) = profile7_from_webview(wv) else {
        let _ = proxy.send_event(UserEvent::Window {
            window_id,
            kind: WindowEventKind::ExtensionAdded {
                result: Err("WebView2 extension API unavailable in this runtime".to_string()),
                path: folder_path,
                managed,
            },
        });
        return;
    };

    let hpath = HSTRING::from(folder_path.as_str());
    let path_for_cb = folder_path.clone();
    let proxy_cb = proxy.clone();
    let handler = ProfileAddBrowserExtensionCompletedHandler::create(Box::new(
        move |err, ext_opt| {
            let result = match (err, ext_opt) {
                (Ok(()), Some(ext)) => {
                    let mut id_ptr = PWSTR::null();
                    let id = if unsafe { ext.Id(&mut id_ptr) }.is_ok() && !id_ptr.is_null() {
                        take_pwstr(id_ptr)
                    } else {
                        String::new()
                    };
                    let mut name_ptr = PWSTR::null();
                    let name =
                        if unsafe { ext.Name(&mut name_ptr) }.is_ok() && !name_ptr.is_null() {
                            take_pwstr(name_ptr)
                        } else {
                            id.clone()
                        };
                    if id.is_empty() {
                        Err("WebView2 returned an extension without an ID".to_string())
                    } else {
                        Ok((id, name))
                    }
                }
                (Err(e), _) => Err(format!("Failed to add extension: {e}")),
                (Ok(()), None) => Err("Failed to add extension".to_string()),
            };
            let _ = proxy_cb.send_event(UserEvent::Window {
                window_id,
                kind: WindowEventKind::ExtensionAdded {
                    result,
                    path: path_for_cb.clone(),
                    managed,
                },
            });
            Ok(())
        },
    ));
    if let Err(e) = unsafe { profile7.AddBrowserExtension(&hpath, &handler) } {
        let _ = proxy.send_event(UserEvent::Window {
            window_id,
            kind: WindowEventKind::ExtensionAdded {
                result: Err(format!("Failed to start extension load: {e}")),
                path: folder_path,
                managed,
            },
        });
    }
}

pub fn set_webview_extension_enabled(
    wv: &WebView,
    extension_id: String,
    enabled: bool,
    window_id: WindowId,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::{
        take_pwstr, BrowserExtensionEnableCompletedHandler,
        ProfileGetBrowserExtensionsCompletedHandler,
    };
    use windows_core::PWSTR;

    let Some(profile7) = profile7_from_webview(wv) else {
        return;
    };
    let handler = ProfileGetBrowserExtensionsCompletedHandler::create(Box::new(
        move |err, list_opt| {
            if err.is_err() {
                return Ok(());
            }
            let Some(list) = list_opt else {
                return Ok(());
            };
            let mut count = 0u32;
            if unsafe { list.Count(&mut count) }.is_err() {
                return Ok(());
            }
            for i in 0..count {
                let Ok(ext) = (unsafe { list.GetValueAtIndex(i) }) else {
                    continue;
                };
                let mut id_ptr = PWSTR::null();
                if unsafe { ext.Id(&mut id_ptr) }.is_err() || id_ptr.is_null() {
                    continue;
                }
                if take_pwstr(id_ptr) != extension_id {
                    continue;
                }
                let proxy_cb = proxy.clone();
                let enable_cb = BrowserExtensionEnableCompletedHandler::create(Box::new(move |_| {
                    let _ = proxy_cb.send_event(UserEvent::Window {
                        window_id,
                        kind: WindowEventKind::RefreshExtensionsRequested,
                    });
                    Ok(())
                }));
                let _ = unsafe { ext.Enable(enabled, &enable_cb) };
                break;
            }
            Ok(())
        },
    ));
    let _ = unsafe { profile7.GetBrowserExtensions(&handler) };
}

pub fn remove_webview_extension(
    wv: &WebView,
    extension_id: String,
    window_id: WindowId,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::{
        take_pwstr, BrowserExtensionRemoveCompletedHandler,
        ProfileGetBrowserExtensionsCompletedHandler,
    };
    use windows_core::PWSTR;

    let Some(profile7) = profile7_from_webview(wv) else {
        return;
    };
    let handler = ProfileGetBrowserExtensionsCompletedHandler::create(Box::new(
        move |err, list_opt| {
            if err.is_err() {
                let _ = proxy.send_event(UserEvent::Window {
                    window_id,
                    kind: WindowEventKind::ExtensionRemoved {
                        id: extension_id.clone(),
                        ok: false,
                    },
                });
                return Ok(());
            }
            let Some(list) = list_opt else {
                return Ok(());
            };
            let mut count = 0u32;
            if unsafe { list.Count(&mut count) }.is_err() {
                return Ok(());
            }
            for i in 0..count {
                let Ok(ext) = (unsafe { list.GetValueAtIndex(i) }) else {
                    continue;
                };
                let mut id_ptr = PWSTR::null();
                if unsafe { ext.Id(&mut id_ptr) }.is_err() || id_ptr.is_null() {
                    continue;
                }
                if take_pwstr(id_ptr) != extension_id {
                    continue;
                }
                let id_cb = extension_id.clone();
                let proxy_cb = proxy.clone();
                let remove_cb =
                    BrowserExtensionRemoveCompletedHandler::create(Box::new(move |res| {
                        let _ = proxy_cb.send_event(UserEvent::Window {
                            window_id,
                            kind: WindowEventKind::ExtensionRemoved {
                                id: id_cb.clone(),
                                ok: res.is_ok(),
                            },
                        });
                        Ok(())
                    }));
                if unsafe { ext.Remove(&remove_cb) }.is_err() {
                    let _ = proxy.send_event(UserEvent::Window {
                        window_id,
                        kind: WindowEventKind::ExtensionRemoved {
                            id: extension_id.clone(),
                            ok: false,
                        },
                    });
                }
                break;
            }
            Ok(())
        },
    ));
    let _ = unsafe { profile7.GetBrowserExtensions(&handler) };
}

pub fn webview_main_frame_id(wv: &WebView) -> Option<u32> {
    use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2_20;
    use windows_core::Interface;
    use wry::WebViewExtWindows;

    let core = unsafe { wv.controller().CoreWebView2() }.ok()?;
    let core20 = core.cast::<ICoreWebView2_20>().ok()?;
    let mut id = 0u32;
    unsafe { core20.FrameId(&mut id) }.ok()?;
    Some(id)
}

pub fn attribute_process_memory_to_tabs(
    tab_to_pids: &HashMap<u64, HashSet<u32>>,
    pid_memory_bytes: &HashMap<u32, u64>,
) -> HashMap<u64, u64> {
    let mut pid_tab_count: HashMap<u32, u64> = HashMap::new();
    for pids in tab_to_pids.values() {
        for &pid in pids {
            *pid_tab_count.entry(pid).or_insert(0) += 1;
        }
    }
    let mut out = HashMap::new();
    for (&tab_id, pids) in tab_to_pids {
        let mut total = 0u64;
        for pid in pids {
            if let Some(&mem) = pid_memory_bytes.get(pid) {
                let share = pid_tab_count.get(pid).copied().unwrap_or(1).max(1);
                total = total.saturating_add(mem / share);
            }
        }
        if total > 0 {
            out.insert(tab_id, total);
        }
    }
    out
}

pub fn fetch_tab_memory_usage(
    wv: &WebView,
    frame_to_tab: HashMap<u32, u64>,
    window_id: WindowId,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::GetProcessExtendedInfosCompletedHandler;
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2Environment13, ICoreWebView2FrameInfo2, ICoreWebView2_2,
        COREWEBVIEW2_PROCESS_KIND_RENDERER,
    };
    use windows_core::Interface;
    use wry::WebViewExtWindows;

    if frame_to_tab.is_empty() {
        return;
    }
    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let Ok(core2) = core.cast::<ICoreWebView2_2>() else {
        return;
    };
    let Ok(env) = (unsafe { core2.Environment() }) else {
        return;
    };
    let Ok(env13) = env.cast::<ICoreWebView2Environment13>() else {
        return;
    };

    let handler = GetProcessExtendedInfosCompletedHandler::create(Box::new(
        move |err, collection_opt| {
            if err.is_err() {
                return Ok(());
            }
            let Some(collection) = collection_opt else {
                return Ok(());
            };
            let mut count = 0u32;
            if unsafe { collection.Count(&mut count) }.is_err() {
                return Ok(());
            }

            let mut tab_to_pids: HashMap<u64, HashSet<u32>> = HashMap::new();
            let mut unique_pids: HashSet<u32> = HashSet::new();

            for i in 0..count {
                let Ok(ext_info) = (unsafe { collection.GetValueAtIndex(i) }) else {
                    continue;
                };
                let Ok(proc_info) = (unsafe { ext_info.ProcessInfo() }) else {
                    continue;
                };
                let mut kind = Default::default();
                if unsafe { proc_info.Kind(&mut kind) }.is_err()
                    || kind != COREWEBVIEW2_PROCESS_KIND_RENDERER
                {
                    continue;
                }
                let mut raw_pid = 0i32;
                if unsafe { proc_info.ProcessId(&mut raw_pid) }.is_err() || raw_pid <= 0 {
                    continue;
                }
                let pid = raw_pid as u32;
                let Ok(frames) = (unsafe { ext_info.AssociatedFrameInfos() }) else {
                    continue;
                };
                let Ok(iter) = (unsafe { frames.GetIterator() }) else {
                    continue;
                };

                loop {
                    let mut has_current = windows_core::BOOL::default();
                    if unsafe { iter.HasCurrent(&mut has_current) }.is_err() || !has_current.as_bool()
                    {
                        break;
                    }
                    if let Ok(frame) = unsafe { iter.GetCurrent() } {
                        let mut cur = frame.cast::<ICoreWebView2FrameInfo2>().ok();
                        for _ in 0..16 {
                            let Some(info2) = cur.take() else {
                                break;
                            };
                            let mut fid = 0u32;
                            if unsafe { info2.FrameId(&mut fid) }.is_ok() {
                                if let Some(&tab_id) = frame_to_tab.get(&fid) {
                                    tab_to_pids.entry(tab_id).or_default().insert(pid);
                                    unique_pids.insert(pid);
                                    break;
                                }
                            }
                            cur = unsafe { info2.ParentFrameInfo() }
                                .ok()
                                .and_then(|parent| parent.cast::<ICoreWebView2FrameInfo2>().ok());
                        }
                    }
                    let mut moved = windows_core::BOOL::default();
                    if unsafe { iter.MoveNext(&mut moved) }.is_err() || !moved.as_bool() {
                        break;
                    }
                }
            }

            let mut pid_memory_bytes = HashMap::with_capacity(unique_pids.len());
            for pid in unique_pids {
                if let Some(bytes) = crate::win32::process_private_memory_bytes(pid) {
                    pid_memory_bytes.insert(pid, bytes);
                }
            }

            let memory_by_tab = attribute_process_memory_to_tabs(&tab_to_pids, &pid_memory_bytes);
            let _ = proxy.send_event(UserEvent::Window {
                window_id,
                kind: WindowEventKind::TabMemoryUsageLoaded { memory_by_tab },
            });
            Ok(())
        },
    ));
    let _ = unsafe { env13.GetProcessExtendedInfos(&handler) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use tpt_browser::vpn::NetShieldMode;

    #[test]
    fn test_browser_args_include_quic_and_webrtc_leak_guards() {
        assert!(BROWSER_ARGS.contains("--disable-quic"));
        assert!(BROWSER_ARGS.contains("--force-webrtc-ip-handling-policy=disable_non_proxied_udp"));
        assert!(BROWSER_ARGS.contains("--webrtc-ip-handling-policy=disable_non_proxied_udp"));
        assert!(BROWSER_ARGS.contains("WebRtcHideLocalIpsWithMdns"));
        assert!(BROWSER_ARGS.contains("UiaProvider"));

        let full = build_browser_args_full(
            None,
            Some("http://127.0.0.1:41234"),
            Some("localhost;127.0.0.1"),
            Some("https://cloudflare-dns.com/dns-query"),
        );
        assert!(full.contains("--disable-quic"));
        assert!(full.contains("--proxy-server=http://127.0.0.1:41234"));
        assert!(full.contains("--proxy-bypass-list=localhost;127.0.0.1"));
        assert!(full.contains("--dns-over-https-mode=secure"));
        assert!(full.contains("--dns-over-https-templates=https://cloudflare-dns.com/dns-query"));

        let injected = build_browser_args_full(
            Some("en-US --no-sandbox"),
            Some("http://127.0.0.1:41234 --remote-debugging-port=9222"),
            Some("localhost\" --no-sandbox"),
            Some("https://x/dns-query --no-sandbox"),
        );
        assert!(!injected.contains("--no-sandbox"));
        assert!(!injected.contains("--remote-debugging-port"));
        assert!(!injected.contains("--proxy-server="));
        assert!(!injected.contains("--dns-over-https-templates="));

        let bad_scheme_doh = build_browser_args_full(
            None,
            Some("--evil-flag"),
            None,
            Some("http://insecure.example/dns-query"),
        );
        assert!(!bad_scheme_doh.contains("--proxy-server="));
        assert!(!bad_scheme_doh.contains("--dns-over-https-templates="));
    }

    #[test]
    fn test_evaluate_web_resource_request_netshield_modes_and_disabled_hosts() {
        let shield = ShieldEngine::new();
        let mut disabled = HashSet::new();
        disabled.insert("example.com".to_string());
        let empty = HashSet::new();

        // Off mode: disabled site allows everything; enabled site blocks ads/trackers without NetShield category.
        shield.set_netshield_mode(NetShieldMode::Off);
        assert_eq!(
            evaluate_web_resource_request(
                &shield,
                "https://coinhive.com/coinhive.min.js",
                Some("example.com"),
                &disabled,
                "script",
                "get",
            ),
            ResourceBlockDecision {
                blocked: false,
                netshield_category: None,
            }
        );
        assert_eq!(
            evaluate_web_resource_request(
                &shield,
                "https://doubleclick.net/ads.js",
                Some("news.com"),
                &empty,
                "script",
                "get",
            ),
            ResourceBlockDecision {
                blocked: true,
                netshield_category: None,
            }
        );

        // MalwareOnly: disabled site blocks malware with category, allows ads/trackers; enabled site blocks ads via Shield.
        shield.set_netshield_mode(NetShieldMode::MalwareOnly);
        assert_eq!(
            evaluate_web_resource_request(
                &shield,
                "https://coinhive.com/coinhive.min.js",
                Some("example.com"),
                &disabled,
                "script",
                "get",
            ),
            ResourceBlockDecision {
                blocked: true,
                netshield_category: Some(NetShieldCategory::Malware),
            }
        );
        assert_eq!(
            evaluate_web_resource_request(
                &shield,
                "https://doubleclick.net/ads.js",
                Some("example.com"),
                &disabled,
                "script",
                "get",
            ),
            ResourceBlockDecision {
                blocked: false,
                netshield_category: None,
            }
        );
        assert_eq!(
            evaluate_web_resource_request(
                &shield,
                "https://www.google-analytics.com/analytics.js",
                Some("example.com"),
                &disabled,
                "script",
                "get",
            ),
            ResourceBlockDecision {
                blocked: false,
                netshield_category: None,
            }
        );
        assert_eq!(
            evaluate_web_resource_request(
                &shield,
                "https://doubleclick.net/ads.js",
                Some("news.com"),
                &empty,
                "script",
                "get",
            ),
            ResourceBlockDecision {
                blocked: true,
                netshield_category: None,
            }
        );

        // AdsTrackersMalware: classifies all three even on disabled hosts; never blocks loopback or auth-exempt.
        shield.set_netshield_mode(NetShieldMode::AdsTrackersMalware);
        assert_eq!(
            evaluate_web_resource_request(
                &shield,
                "https://doubleclick.net/ads.js",
                Some("example.com"),
                &disabled,
                "script",
                "get",
            ),
            ResourceBlockDecision {
                blocked: true,
                netshield_category: Some(NetShieldCategory::Ad),
            }
        );
        assert_eq!(
            evaluate_web_resource_request(
                &shield,
                "https://www.google-analytics.com/analytics.js",
                Some("example.com"),
                &disabled,
                "script",
                "get",
            ),
            ResourceBlockDecision {
                blocked: true,
                netshield_category: Some(NetShieldCategory::Tracker),
            }
        );
        assert_eq!(
            evaluate_web_resource_request(
                &shield,
                "http://127.0.0.1:8080/app.js",
                Some("example.com"),
                &empty,
                "script",
                "get",
            ),
            ResourceBlockDecision {
                blocked: false,
                netshield_category: None,
            }
        );
        assert_eq!(
            evaluate_web_resource_request(
                &shield,
                "http://localhost:3000/main.js",
                Some("localhost"),
                &empty,
                "script",
                "get",
            ),
            ResourceBlockDecision {
                blocked: false,
                netshield_category: None,
            }
        );
        assert_eq!(
            evaluate_web_resource_request(
                &shield,
                "https://accounts.google.com/ServiceLogin",
                Some("example.com"),
                &empty,
                "document",
                "get",
            ),
            ResourceBlockDecision {
                blocked: false,
                netshield_category: None,
            }
        );
    }

    #[test]
    fn test_netshield_decision_records_category_counts() {
        let shield = ShieldEngine::new();
        shield.set_netshield_mode(NetShieldMode::AdsTrackersMalware);
        let empty = HashSet::new();

        for uri in [
            "https://doubleclick.net/ads.js",
            "https://www.google-analytics.com/analytics.js",
            "https://coinhive.com/coinhive.min.js",
        ] {
            let decision = evaluate_web_resource_request(
                &shield,
                uri,
                Some("news.com"),
                &empty,
                "script",
                "get",
            );
            assert!(decision.blocked);
            if let Some(cat) = decision.netshield_category {
                shield.record_netshield_block(cat);
            }
        }
        assert_eq!(shield.netshield_counts(), (1, 1, 1));
    }

    #[test]
    fn test_evaluate_web_resource_request_honors_engine_exceptions_and_first_party_rules() {
        let shield = ShieldEngine::new();
        assert!(shield.load_from_filter_lists_text(&[
            "||custom-ad-cdn.example^\n@@||custom-ad-cdn.example/safe.js\n||doubleclick.net^\n@@||doubleclick.net^$domain=trusted.example\n||widget.example^$~third-party\n"
        ]));
        shield.set_netshield_mode(NetShieldMode::AdsTrackersMalware);
        let empty = HashSet::new();

        // Path-specific @@ exception must allow safe.js while blocking ad.js on non-disabled hosts.
        assert_eq!(
            evaluate_web_resource_request(
                &shield,
                "https://custom-ad-cdn.example/safe.js",
                Some("news.com"),
                &empty,
                "script",
                "get",
            ),
            ResourceBlockDecision {
                blocked: false,
                netshield_category: None,
            }
        );
        assert_eq!(
            evaluate_web_resource_request(
                &shield,
                "https://custom-ad-cdn.example/ad.js",
                Some("news.com"),
                &empty,
                "script",
                "get",
            ),
            ResourceBlockDecision {
                blocked: true,
                netshield_category: Some(NetShieldCategory::Ad),
            }
        );

        // $domain= exception must allow doubleclick.net on trusted.example while blocking on news.com.
        assert_eq!(
            evaluate_web_resource_request(
                &shield,
                "https://doubleclick.net/ads.js",
                Some("trusted.example"),
                &empty,
                "script",
                "get",
            ),
            ResourceBlockDecision {
                blocked: false,
                netshield_category: None,
            }
        );
        assert_eq!(
            evaluate_web_resource_request(
                &shield,
                "https://doubleclick.net/ads.js",
                Some("news.com"),
                &empty,
                "script",
                "get",
            ),
            ResourceBlockDecision {
                blocked: true,
                netshield_category: Some(NetShieldCategory::Ad),
            }
        );

        // ~third-party rule must NOT block third-party tab_host=news.com, and MUST block first-party tab_host=widget.example.
        assert_eq!(
            evaluate_web_resource_request(
                &shield,
                "https://widget.example/script.js",
                Some("news.com"),
                &empty,
                "script",
                "get",
            ),
            ResourceBlockDecision {
                blocked: false,
                netshield_category: None,
            }
        );
        assert_eq!(
            evaluate_web_resource_request(
                &shield,
                "https://widget.example/script.js",
                Some("widget.example"),
                &empty,
                "script",
                "get",
            ),
            ResourceBlockDecision {
                blocked: true,
                netshield_category: Some(NetShieldCategory::Ad),
            }
        );
    }

    #[test]
    fn test_native_fingerprint_overrides_keep_pages_and_workers_consistent() {
        for (mode, seed) in [
            (FingerprintProtection::Off, 7),
            (FingerprintProtection::Scramble, 7),
            (FingerprintProtection::Resist, 7),
        ] {
            let o = native_profile_overrides_for_mode(mode, seed);
            assert!(o.hardware_concurrency.is_none());
        }

        let off = native_profile_overrides_for_mode(FingerprintProtection::Off, 7);
        assert!(!off.uniform_media);
        assert!(!off.disable_cache);

        let scramble = native_profile_overrides_for_mode(FingerprintProtection::Scramble, 7);
        assert!(!scramble.uniform_media);
        assert!(!scramble.disable_cache);

        let resist = native_profile_overrides_for_mode(FingerprintProtection::Resist, 7);
        assert!(resist.uniform_media);
        assert!(resist.disable_cache);
        assert_eq!(resist.timezone_id, Some("UTC"));
        assert_eq!(resist.locale, Some("en-US"));

        let media: serde_json::Value = serde_json::from_str(&build_emulated_media_params()).unwrap();
        assert_eq!(media["features"].as_array().unwrap().len(), 3);
        let clear_media: serde_json::Value =
            serde_json::from_str(&build_clear_emulated_media_params()).unwrap();
        assert_eq!(clear_media["media"], "");
        assert_eq!(clear_media["features"].as_array().unwrap().len(), 0);
        assert_eq!(build_cache_disabled_params(true), r#"{"cacheDisabled":true}"#);
        assert_eq!(build_cache_disabled_params(false), r#"{"cacheDisabled":false}"#);
    }

    #[test]
    fn test_cdp_override_transition_on_webview_reuse() {
        assert_eq!(
            classify_cdp_override_transition("https://accounts.google.com/", "https://example.com/"),
            CdpOverrideTransition::Apply
        );
        assert_eq!(
            classify_cdp_override_transition("https://example.com/", "https://accounts.google.com/"),
            CdpOverrideTransition::Clear
        );
        assert_eq!(
            classify_cdp_override_transition("https://example.com/", "https://docs.rs/"),
            CdpOverrideTransition::Unchanged
        );
        assert_eq!(
            classify_cdp_override_transition("https://accounts.google.com/", "https://login.microsoftonline.com/"),
            CdpOverrideTransition::Unchanged
        );
    }

    #[test]
    fn test_classify_process_failed_kind() {
        use webview2_com::Microsoft::Web::WebView2::Win32::{
            COREWEBVIEW2_PROCESS_FAILED_KIND_BROWSER_PROCESS_EXITED,
            COREWEBVIEW2_PROCESS_FAILED_KIND_FRAME_RENDER_PROCESS_EXITED,
            COREWEBVIEW2_PROCESS_FAILED_KIND_GPU_PROCESS_EXITED,
            COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_EXITED,
            COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_UNRESPONSIVE,
            COREWEBVIEW2_PROCESS_FAILED_KIND_UTILITY_PROCESS_EXITED,
        };

        assert_eq!(
            classify_process_failed_kind(COREWEBVIEW2_PROCESS_FAILED_KIND_BROWSER_PROCESS_EXITED.0),
            Some(WebViewProcessFailureKind::BrowserProcess)
        );
        assert_eq!(
            classify_process_failed_kind(COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_EXITED.0),
            Some(WebViewProcessFailureKind::Renderer)
        );
        assert_eq!(
            classify_process_failed_kind(
                COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_UNRESPONSIVE.0
            ),
            None
        );
        assert_eq!(
            classify_process_failed_kind(
                COREWEBVIEW2_PROCESS_FAILED_KIND_FRAME_RENDER_PROCESS_EXITED.0
            ),
            None
        );
        assert_eq!(
            classify_process_failed_kind(COREWEBVIEW2_PROCESS_FAILED_KIND_GPU_PROCESS_EXITED.0),
            None
        );
        assert_eq!(
            classify_process_failed_kind(COREWEBVIEW2_PROCESS_FAILED_KIND_UTILITY_PROCESS_EXITED.0),
            None
        );
    }

    #[test]
    fn test_tab_event_route_rebind() {
        let w1 = unsafe { WindowId::dummy() };
        let w2 = unsafe { WindowId::dummy() };
        let f1 = Arc::new(AtomicBool::new(false));
        let f2 = Arc::new(AtomicBool::new(false));

        let route = TabEventRoute::new(w1, Some(3), Arc::clone(&f1));
        assert_eq!(route.window_id(), w1);
        assert_eq!(route.tab_id_opt(), Some(3));
        assert_eq!(route.tab_id(), 3);

        route.set_last_focus_was_chrome(true);
        assert!(f1.load(Ordering::Relaxed));
        assert!(!f2.load(Ordering::Relaxed));

        route.rebind(w2, 9, Arc::clone(&f2));
        assert_eq!(route.window_id(), w2);
        assert_eq!(route.tab_id_opt(), Some(9));
        assert_eq!(route.tab_id(), 9);

        route.set_last_focus_was_chrome(false);
        assert!(f1.load(Ordering::Relaxed));
        assert!(!f2.load(Ordering::Relaxed));
    }

    #[test]
    fn test_parse_find_script_result() {
        assert_eq!(parse_find_script_result(r#"{"active":2,"total":6}"#), (2, 6));
        assert_eq!(parse_find_script_result(r#"{"active":0,"total":0}"#), (0, 0));
        assert_eq!(parse_find_script_result("null"), (0, 0));
    }

    #[test]
    fn test_trim_cross_site_referer() {
        assert_eq!(
            trim_cross_site_referer(
                "https://news.example.com/article/secret-slug?token=123",
                "https://cdn.other.net/pixel.png"
            ),
            Some("https://news.example.com/".to_string())
        );
        assert_eq!(
            trim_cross_site_referer(
                "https://news.example.com/page1",
                "https://news.example.com/page2"
            ),
            None
        );
    }

    #[test]
    fn test_timezone_for_vpn_country() {
        assert_eq!(timezone_for_vpn_country("us"), Some("America/New_York"));
        assert_eq!(timezone_for_vpn_country("JP"), Some("Asia/Tokyo"));
        assert_eq!(timezone_for_vpn_country("NL"), Some("Europe/Amsterdam"));
        assert_eq!(timezone_for_vpn_country("DOH"), None);
        assert_eq!(timezone_for_vpn_country("TOR"), None);
    }

    #[test]
    fn test_cross_site_login_probe_blocking() {
        assert!(is_cross_site_login_probe(
            "https://accounts.google.com/ServiceLogin?passive=true&continue=https%3A%2F%2Fwww.youtube.com%2Ffavicon.ico",
            Some("privacy.net"),
            "image"
        ));
        assert!(is_cross_site_login_probe(
            "https://mail.google.com/mail/u/0/photos/test.png",
            Some("privacy.net"),
            "image"
        ));
        assert!(is_cross_site_login_probe(
            "https://www.facebook.com/login.php?next=https%3A%2F%2Fwww.facebook.com%2Ffavicon.ico",
            Some("privacy.net"),
            "image"
        ));
        // Two-part ccTLD isolation
        assert!(is_cross_site_login_probe(
            "https://amazon.co.uk/ap/signin",
            Some("evil.co.uk"),
            "image"
        ));
        assert!(!is_cross_site_login_probe(
            "https://amazon.co.uk/ap/signin",
            Some("www.amazon.co.uk"),
            "image"
        ));
        // Same-site allowed
        assert!(!is_cross_site_login_probe(
            "https://accounts.google.com/ServiceLogin",
            Some("mail.google.com"),
            "image"
        ));
        // Real CDN assets allowed
        assert!(!is_cross_site_login_probe(
            "https://i.ytimg.com/vi/abc/hqdefault.jpg",
            Some("privacy.net"),
            "image"
        ));
        assert!(!is_cross_site_login_probe(
            "https://avatars.githubusercontent.com/u/1?v=4",
            Some("privacy.net"),
            "image"
        ));
        // Top-level navigation allowed
        assert!(!is_cross_site_login_probe(
            "https://accounts.google.com/ServiceLogin",
            Some("privacy.net"),
            "document"
        ));
    }

    #[test]
    fn test_point_script_builders_do_not_collide_with_placeholders_in_strings() {
        let copy_js =
            build_copy_image_script(123, 456, Some("https://example.com/__X_PX__/__Y_PX__/a.png"));
        assert!(copy_js.contains("const srcUri=\"https://example.com/__X_PX__/__Y_PX__/a.png\""));
        assert!(copy_js.contains("const cx=123/dpr;const cy=456/dpr;"));

        let media_js = build_media_action_script(78, 90, "media_speed:__X_PX__");
        assert!(media_js.contains("const act=\"media_speed:__X_PX__\""));
        assert!(media_js.contains("const cx=78/dpr;const cy=90/dpr;"));
    }
}
