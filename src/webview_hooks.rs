use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use tao::event_loop::EventLoopProxy;
use tao::window::WindowId;
use wry::WebView;

use tpt_browser::adblock::ShieldEngine;
use tpt_browser::ipc::normalize_find_counts;
use tpt_browser::shortcuts::{claim_native_shortcut_dispatch, match_browser_shortcut};
use tpt_browser::storage::{
    download_crdownload_path, download_part_path, normalize_permission_origin, BrowserState,
    DownloadEntry, DownloadState, FingerprintProtection, PermissionDecision, SitePermissionKind,
    SitePermissionRule, TrackingPreventionLevel,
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
    use windows::Win32::Foundation::HWND;
    use wry::WebViewExtWindows;

    if parent_hwnd == 0 {
        return false;
    }
    let mut container_hwnd = HWND::default();
    if unsafe { wv.controller().ParentWindow(&mut container_hwnd) }.is_err()
        || container_hwnd.0.is_null()
    {
        return false;
    }
    if wv.reparent(parent_hwnd).is_err() {
        return false;
    }
    // Toggle ParentWindow so WebView2's controller re-hooks its top-level GA_ROOT ancestor to
    // `parent_hwnd` instead of retaining the soon-to-be-destroyed source window.
    let new_root = HWND(parent_hwnd as _);
    if unsafe { wv.controller().SetParentWindow(new_root) }.is_err()
        || unsafe { wv.controller().SetParentWindow(container_hwnd) }.is_err()
    {
        return false;
    }
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOACTIVATE: u32 = 0x0010;
    extern "system" {
        fn SetWindowPos(
            h_wnd: isize,
            h_wnd_insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            u_flags: u32,
        ) -> i32;
    }
    unsafe {
        let _ = SetWindowPos(
            container_hwnd.0 as isize,
            0,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        );
    }
    let _ = unsafe { wv.controller().NotifyParentWindowPositionChanged() };
    true
}

pub const BROWSER_ARGS: &str = "--lang=en-US --disable-features=msWebOOUI,SpareRendererForSitePerProcess,Prerender2,OptimizationHints,Translate,AutofillServerCommunication,MediaRouter,DialMediaRouteProvider,InterestCohortFeature,PrivacySandboxSettings4,OptimizationTargetPrediction,SubresourceFilter,AttributionReportingCrossAppWeb,ConversionMeasurement,BrowsingTopics,BrowsingTopicsXHR,BrowsingTopicsDocumentAPI,InterestGroupStorage,AdInterestGroupAPI,Fledge,PrivateAggregationApi,SharedStorageAPI,PrivacySandboxAdsAPIsOverride,PrivacySandboxAdsAPIs,UiaProvider --disable-blink-features=AutomationControlled --enable-features=ThirdPartyStoragePartitioning,PartitionedCookies,SplitCacheByNetworkIsolationKey,UseEcoQoSForBackgroundProcess --renderer-process-limit=8 --disable-default-apps --disable-domain-reliability --disable-breakpad --disable-sync --no-pings --disk-cache-size=134217728 --enable-gpu-rasterization --enable-zero-copy";

#[derive(Debug, Default, Clone, Copy)]
pub struct NativeProfileOverrides<'a> {
    pub timezone_id: Option<&'a str>,
    pub locale: Option<&'a str>,
    pub uniform_media: bool,
    pub disable_cache: bool,
    pub hardware_concurrency: Option<u32>,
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
    smartscreen_protection: bool,
) -> String {
    let mut args = BROWSER_ARGS.to_string();
    if !smartscreen_protection {
        args = args.replacen(
            "--disable-features=",
            "--disable-features=msSmartScreenProtection,",
            1,
        );
        args.push_str(" --disable-client-side-phishing-detection --disable-background-networking");
    }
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
        args.push_str(&format!(
            " --proxy-server={proxy} --disable-quic --force-webrtc-ip-handling-policy=disable_non_proxied_udp --webrtc-ip-handling-policy=disable_non_proxied_udp"
        ));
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

pub fn build_hardware_concurrency_override_params(concurrency: u32) -> String {
    serde_json::json!({ "hardwareConcurrency": concurrency }).to_string()
}

pub fn native_profile_overrides_for_mode(
    mode: FingerprintProtection,
    session_seed: u64,
) -> NativeProfileOverrides<'static> {
    match mode {
        FingerprintProtection::Off => NativeProfileOverrides::default(),
        FingerprintProtection::Scramble => NativeProfileOverrides {
            hardware_concurrency: Some(if session_seed.is_multiple_of(2) { 4 } else { 8 }),
            ..NativeProfileOverrides::default()
        },
        FingerprintProtection::Resist => NativeProfileOverrides {
            timezone_id: Some("UTC"),
            locale: Some("en-US"),
            uniform_media: true,
            disable_cache: true,
            hardware_concurrency: Some(4),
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

pub fn apply_core_security_settings(
    core: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2,
    zoom_enabled: bool,
    is_web_content: bool,
    reputation_checking: bool,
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
    // IsReputationCheckingRequired is shared across the entire User Data Folder in WebView2;
    // never flip it off from chrome/internal webviews or it disables SmartScreen for web tabs.
    if is_web_content {
        if let Ok(s8) = settings.cast::<ICoreWebView2Settings8>() {
            let _ = unsafe { s8.SetIsReputationCheckingRequired(reputation_checking) };
        }
    }
    if let Ok(s4) = settings.cast::<ICoreWebView2Settings4>() {
        let _ = unsafe { s4.SetIsPasswordAutosaveEnabled(false) };
        let _ = unsafe { s4.SetIsGeneralAutofillEnabled(is_web_content) };
    }
    if !is_web_content {
        let _ = unsafe { settings.SetIsBuiltInErrorPageEnabled(false) };
    }
    Some(settings)
}

fn is_local_proxy_auth_challenge(
    uri: &str,
    challenge: &str,
    proxy_port: u16,
    expected_realm: &str,
) -> bool {
    if proxy_port == 0 || expected_realm.is_empty() {
        return false;
    }
    let trimmed = uri.trim();
    let lower = trimmed.to_ascii_lowercase();
    // Check bare "<host>:<port>" BEFORE url::Url::parse (Url::parse treats "localhost:PORT" as scheme "localhost").
    let is_bare_loopback_port = lower == format!("127.0.0.1:{proxy_port}")
        || lower == format!("localhost:{proxy_port}")
        || lower == format!("[::1]:{proxy_port}");
    let is_loopback_port = is_bare_loopback_port
        || url::Url::parse(trimmed).is_ok_and(|parsed| {
            let is_loopback = matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
            is_loopback && parsed.port() == Some(proxy_port)
        });
    if !is_loopback_port {
        return false;
    }
    let ch = challenge.trim();
    if !ch
        .as_bytes()
        .get(..6)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"basic "))
    {
        return false;
    }
    let params = ch[6..].trim();
    let needle = format!("\"{expected_realm}\"");
    for part in params.split(',') {
        let p = part.trim();
        if let Some((k, v)) = p.split_once('=') {
            if k.trim().eq_ignore_ascii_case("realm") && v.trim() == needle {
                return true;
            }
        }
    }
    false
}

#[derive(Default)]
pub struct ExternalProtocolPromptGuard {
    in_flight: bool,
    cooldowns: HashMap<(String, String), Instant>,
}

impl ExternalProtocolPromptGuard {
    const ALLOWED_COOLDOWN: Duration = Duration::from_secs(5);
    const DENIED_COOLDOWN: Duration = Duration::from_secs(60);

    pub fn begin_prompt(&mut self, origin: &str, scheme: &str, now: Instant) -> bool {
        if self.in_flight {
            return false;
        }
        let key = (origin.to_ascii_lowercase(), scheme.to_ascii_lowercase());
        if self.cooldowns.get(&key).is_some_and(|until| now < *until) {
            return false;
        }
        self.in_flight = true;
        true
    }

    pub fn finish_prompt(&mut self, origin: &str, scheme: &str, allowed: bool, now: Instant) {
        self.in_flight = false;
        if self.cooldowns.len() >= 128 {
            self.cooldowns.retain(|_, until| now < *until);
        }
        let key = (origin.to_ascii_lowercase(), scheme.to_ascii_lowercase());
        let dur = if allowed {
            Self::ALLOWED_COOLDOWN
        } else {
            Self::DENIED_COOLDOWN
        };
        self.cooldowns.insert(key, now + dur);
    }
}

fn extract_webview_requesting_origin(
    sender: Option<webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2>,
    live_host: &Arc<Mutex<Option<String>>>,
) -> String {
    use webview2_com::take_pwstr;
    use windows_core::PWSTR;

    sender
        .and_then(|wv_core| {
            let mut src_ptr = PWSTR::null();
            if unsafe { wv_core.Source(&mut src_ptr) }.is_ok() && !src_ptr.is_null() {
                let src = take_pwstr(src_ptr);
                url::Url::parse(&src)
                    .ok()
                    .map(|u| u.origin().ascii_serialization())
                    .filter(|o| o != "null" && !o.is_empty())
                    .or_else(|| extract_host(&src))
            } else {
                None
            }
        })
        .or_else(|| live_host.lock().ok().and_then(|g| g.clone()))
        .unwrap_or_default()
}

pub fn install_external_protocol_listener(
    wv: &WebView,
    route: TabEventRoute,
    live_host: Arc<Mutex<Option<String>>>,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::{take_pwstr, NavigationStartingEventHandler};
    use windows_core::PWSTR;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let mut token = 0i64;
    let handler = NavigationStartingEventHandler::create(Box::new(move |sender, args| {
        let Some(args) = args else {
            return Ok(());
        };
        let mut uri_ptr = PWSTR::null();
        if unsafe { args.Uri(&mut uri_ptr) }.is_err() || uri_ptr.is_null() {
            return Ok(());
        }
        let uri = take_pwstr(uri_ptr);
        if !tpt_browser::url_cleaner::is_allowed_external_protocol_url(&uri) {
            return Ok(());
        }
        // Always cancel WebView2's own navigation so it never launches external handlers directly.
        let _ = unsafe { args.SetCancel(true) };

        // Require an explicit user gesture; silently ignore drive-by script redirects/timers.
        let mut is_user_initiated = windows::core::BOOL(0);
        if unsafe { args.IsUserInitiated(&mut is_user_initiated) }.is_err()
            || !is_user_initiated.as_bool()
        {
            return Ok(());
        }

        let origin = extract_webview_requesting_origin(sender, &live_host);
        // Dispatch off the COM callback so modal confirmation never re-enters WebView2.
        let _ = proxy.send_event(UserEvent::Window {
            window_id: route.window_id(),
            kind: WindowEventKind::ExternalProtocolRequested { origin, uri },
        });
        Ok(())
    }));
    let _ = unsafe { core.add_NavigationStarting(&handler, &mut token) };
}

pub fn install_proxy_basic_auth_listener(
    wv: &WebView,
    proxy_port: u16,
    expected_realm: String,
    username: String,
    password: String,
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2_10;
    use webview2_com::BasicAuthenticationRequestedEventHandler;
    use windows_core::{HSTRING, Interface, PWSTR};
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let Ok(core10) = core.cast::<ICoreWebView2_10>() else {
        return;
    };
    let mut token = 0i64;
    let handler = BasicAuthenticationRequestedEventHandler::create(Box::new(move |_, args| {
        let Some(args) = args else {
            return Ok(());
        };
        let mut uri_ptr = PWSTR::null();
        let uri = if unsafe { args.Uri(&mut uri_ptr) }.is_ok() && !uri_ptr.is_null() {
            webview2_com::take_pwstr(uri_ptr)
        } else {
            String::new()
        };
        let mut challenge_ptr = PWSTR::null();
        let challenge =
            if unsafe { args.Challenge(&mut challenge_ptr) }.is_ok() && !challenge_ptr.is_null() {
                webview2_com::take_pwstr(challenge_ptr)
            } else {
                String::new()
            };
        // Only answer challenges for our exact ephemeral localhost proxy port or per-session realm.
        if is_local_proxy_auth_challenge(&uri, &challenge, proxy_port, &expected_realm) {
            if let Ok(resp) = unsafe { args.Response() } {
                let _ = unsafe { resp.SetUserName(&HSTRING::from(username.as_str())) };
                let _ = unsafe { resp.SetPassword(&HSTRING::from(password.as_str())) };
            }
        }
        Ok(())
    }));
    let _ = unsafe { core10.add_BasicAuthenticationRequested(&handler, &mut token) };
}

pub fn apply_reputation_checking_to_webview(wv: &WebView, enabled: bool) {
    use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Settings8;
    use windows_core::Interface;
    use wry::WebViewExtWindows;

    if let Ok(core) = unsafe { wv.controller().CoreWebView2() } {
        if let Ok(settings) = unsafe { core.Settings() } {
            if let Ok(s8) = settings.cast::<ICoreWebView2Settings8>() {
                let _ = unsafe { s8.SetIsReputationCheckingRequired(enabled) };
            }
        }
    }
}

pub fn harden_chrome_webview(wv: &WebView) {
    use wry::WebViewExtWindows;

    if let Ok(core) = unsafe { wv.controller().CoreWebView2() } {
        if let Some(settings) = apply_core_security_settings(&core, false, false, false) {
            let _ = unsafe { settings.SetAreDefaultContextMenusEnabled(false) };
            let _ = unsafe { settings.SetAreDevToolsEnabled(false) };
        }
    }
}

pub fn harden_internal_webview(wv: &WebView) {
    use wry::WebViewExtWindows;

    if let Ok(core) = unsafe { wv.controller().CoreWebView2() } {
        if let Some(settings) = apply_core_security_settings(&core, true, false, false) {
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

fn post_host_control_json(wv: &WebView, json: &str) -> bool {
    use windows_core::HSTRING;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return false;
    };
    let hmsg = HSTRING::from(json);
    unsafe { core.PostWebMessageAsJson(&hmsg) }.is_ok()
}

pub fn set_webview_volume(wv: &WebView, volume: u8) -> bool {
    let clamped = volume.min(200);
    post_host_control_json(wv, &format!("{{\"__tptTabVolume\":{clamped}}}"))
}

pub fn set_webview_block_local_ws(wv: &WebView, block: bool) -> bool {
    post_host_control_json(wv, &format!("{{\"__tptBlockLocalWs\":{block}}}"))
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

pub fn stop_webview_loading(wv: &WebView) -> bool {
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return false;
    };
    unsafe { core.Stop() }.is_ok()
}

pub fn is_webview_alive(wv: &WebView) -> bool {
    webview_browser_process_id(wv).is_some()
}

pub fn webview_browser_process_id(wv: &WebView) -> Option<u32> {
    use wry::WebViewExtWindows;

    let core = unsafe { wv.controller().CoreWebView2() }.ok()?;
    let mut pid = 0u32;
    (unsafe { core.BrowserProcessId(&mut pid) }.is_ok() && pid != 0).then_some(pid)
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

static NEXT_NEW_WINDOW_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

struct PendingNewWindowRequest {
    source_window_id: WindowId,
    args: webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2NewWindowRequestedEventArgs,
    deferral: webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Deferral,
    environment: Option<webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Environment>,
}

thread_local! {
    static PENDING_NEW_WINDOW_REQUESTS: RefCell<HashMap<u64, PendingNewWindowRequest>> =
        RefCell::new(HashMap::new());
}

pub fn take_pending_new_window_environment(
    request_id: u64,
) -> Option<webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Environment> {
    PENDING_NEW_WINDOW_REQUESTS.with(|slot| {
        slot.borrow_mut()
            .get_mut(&request_id)
            .and_then(|req| req.environment.take())
    })
}

pub fn complete_pending_new_window_request(
    request_id: u64,
    new_webview: Option<webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2>,
) {
    let pending = PENDING_NEW_WINDOW_REQUESTS.with(|slot| slot.borrow_mut().remove(&request_id));
    let Some(req) = pending else {
        return;
    };
    unsafe {
        if let Some(wv) = new_webview {
            let _ = req.args.SetNewWindow(&wv);
            let _ = req.args.SetHandled(true);
        } else {
            let _ = req.args.SetHandled(false);
        }
        let _ = req.deferral.Complete();
    }
}

pub fn cancel_pending_new_window_requests_for_window(window_id: WindowId) {
    let pending: Vec<PendingNewWindowRequest> = PENDING_NEW_WINDOW_REQUESTS.with(|slot| {
        let mut map = slot.borrow_mut();
        let ids: Vec<u64> = map
            .iter()
            .filter(|(_, req)| req.source_window_id == window_id)
            .map(|(id, _)| *id)
            .collect();
        ids.into_iter().filter_map(|id| map.remove(&id)).collect()
    });
    for req in pending {
        unsafe {
            let _ = req.args.SetHandled(false);
            let _ = req.deferral.Complete();
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn install_new_window_listener(
    wv: &WebView,
    route: TabEventRoute,
    state: Arc<RwLock<BrowserState>>,
    shield: Arc<ShieldEngine>,
    incognito_disabled_shield: Option<Arc<RwLock<HashSet<String>>>>,
    incognito_allowed_popups: Option<Arc<RwLock<HashSet<String>>>>,
    live_host: Arc<Mutex<Option<String>>>,
    is_extension_tab: bool,
    is_file_tab: bool,
    proxy: EventLoopProxy<UserEvent>,
) {
    use tpt_browser::url_cleaner::{
        clean_tracking_url, is_allowed_external_protocol_url, is_extension_url, is_file_url,
        is_safe_navigation_url_for_tab, is_view_source_http_url,
    };
    use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2_2;
    use webview2_com::{take_pwstr, NewWindowRequestedEventHandler};
    use windows_core::{Interface, BOOL, PWSTR};
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };

    let mut token = Default::default();
    let handler = NewWindowRequestedEventHandler::create(Box::new(move |webview, args| {
        let Some(args) = args else {
            return Ok(());
        };
        let mut raw_uri = PWSTR::null();
        let popup_url = if unsafe { args.Uri(&mut raw_uri) }.is_ok() && !raw_uri.is_null() {
            take_pwstr(raw_uri)
        } else {
            String::new()
        };

        let mut has_explicit_size = false;
        let mut popup_size: Option<(f64, f64)> = None;
        if let Ok(f) = unsafe { args.WindowFeatures() } {
            let mut has_pos = BOOL::from(false);
            let _ = unsafe { f.HasPosition(&mut has_pos) };
            let mut has_sz = BOOL::from(false);
            let _ = unsafe { f.HasSize(&mut has_sz) };
            has_explicit_size = has_pos.as_bool() || has_sz.as_bool();
            if has_sz.as_bool() {
                let mut w: u32 = 0;
                let mut h: u32 = 0;
                if unsafe { f.Width(&mut w) }.is_ok()
                    && unsafe { f.Height(&mut h) }.is_ok()
                    && w > 0
                    && h > 0
                {
                    popup_size = Some((w as f64, h as f64));
                }
            }
        }

        let current_host = live_host.lock().ok().and_then(|g| g.clone());
        let is_blank = popup_url.trim().is_empty()
            || popup_url.trim().eq_ignore_ascii_case("about:blank");

        if is_allowed_external_protocol_url(&popup_url) {
            let _ = unsafe { args.SetHandled(true) };
            let mut is_user_initiated = BOOL::from(false);
            if unsafe { args.IsUserInitiated(&mut is_user_initiated) }.is_ok()
                && is_user_initiated.as_bool()
            {
                let origin = extract_webview_requesting_origin(webview, &live_host);
                let _ = proxy.send_event(UserEvent::Window {
                    window_id: route.window_id(),
                    kind: WindowEventKind::ExternalProtocolRequested {
                        origin,
                        uri: popup_url,
                    },
                });
            }
            return Ok(());
        }
        let is_blob = popup_url
            .trim()
            .get(..5)
            .is_some_and(|s| s.eq_ignore_ascii_case("blob:"));
        let allowed_blob = is_blob && is_safe_navigation_url_for_tab(&popup_url, is_file_tab);
        if !allowed_blob
            && !is_blank
            && !is_http_or_https(&popup_url)
            && !(is_extension_tab && is_extension_url(&popup_url))
            && !is_view_source_http_url(&popup_url)
            && !(is_file_tab && is_file_url(&popup_url))
        {
            let _ = unsafe { args.SetHandled(true) };
            return Ok(());
        }

        let blocked = if allowed_blob || is_blank || is_extension_url(&popup_url) {
            false
        } else if let Some(ref incog_lock) = incognito_disabled_shield {
            incog_lock
                .read()
                .map(|disabled| {
                    shield.should_block_navigation(&popup_url, current_host.as_deref(), &disabled)
                })
                .unwrap_or(false)
        } else {
            state
                .read()
                .map(|st| {
                    shield.should_block_navigation(
                        &popup_url,
                        current_host.as_deref(),
                        &st.disabled_shield_hosts,
                    )
                })
                .unwrap_or(false)
        };

        if blocked {
            let _ = proxy.send_event(UserEvent::Window {
                window_id: route.window_id(),
                kind: WindowEventKind::AdBlocked {
                    tab_id: route.tab_id(),
                },
            });
            let _ = unsafe { args.SetHandled(true) };
            return Ok(());
        }

        let open_as_managed_popup = if allowed_blob
            || ShieldEngine::should_allow_native_popup(
                &popup_url,
                current_host.as_deref(),
                has_explicit_size,
            )
            || (is_blank && has_explicit_size)
        {
            true
        } else if has_explicit_size {
            let is_same_site = current_host
                .as_deref()
                .zip(extract_host(&popup_url))
                .is_some_and(|(cur, pop)| {
                    ShieldEngine::registrable_domain(cur)
                        .eq_ignore_ascii_case(ShieldEngine::registrable_domain(&pop))
                });
            let should_block_popup = !is_same_site
                && if let Some(incog_lock) = &incognito_allowed_popups {
                    let global_block = state.read().map(|st| st.block_popups).unwrap_or(true);
                    global_block
                        && !current_host.as_deref().is_some_and(|h| {
                            incog_lock
                                .read()
                                .map(|s| s.contains(&h.to_ascii_lowercase()))
                                .unwrap_or(false)
                        })
                } else {
                    state
                        .read()
                        .map(|st| {
                            st.block_popups
                                && !current_host.as_deref().is_some_and(|h| {
                                    st.allowed_popup_hosts
                                        .contains(&h.to_ascii_lowercase())
                                })
                        })
                        .unwrap_or(true)
                };
            if should_block_popup {
                let _ = proxy.send_event(UserEvent::Window {
                    window_id: route.window_id(),
                    kind: WindowEventKind::AdBlocked {
                        tab_id: route.tab_id(),
                    },
                });
                let _ = unsafe { args.SetHandled(true) };
                return Ok(());
            }
            true
        } else {
            false
        };

        if open_as_managed_popup {
            let env = webview
                .as_ref()
                .and_then(|w| w.cast::<ICoreWebView2_2>().ok())
                .and_then(|c2| unsafe { c2.Environment().ok() });
            if let (Some(env), Ok(deferral)) = (env, unsafe { args.GetDeferral() }) {
                let request_id = NEXT_NEW_WINDOW_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
                PENDING_NEW_WINDOW_REQUESTS.with(|slot| {
                    slot.borrow_mut().insert(
                        request_id,
                        PendingNewWindowRequest {
                            source_window_id: route.window_id(),
                            args,
                            deferral,
                            environment: Some(env),
                        },
                    );
                });
                if proxy
                    .send_event(UserEvent::OpenManagedPopupWindow {
                        request_id,
                        source_window_id: route.window_id(),
                        url: popup_url,
                        width: popup_size.map(|s| s.0),
                        height: popup_size.map(|s| s.1),
                    })
                    .is_err()
                {
                    complete_pending_new_window_request(request_id, None);
                }
            } else {
                let _ = unsafe { args.SetHandled(false) };
            }
            return Ok(());
        }

        let strip_tracking = state
            .read()
            .map(|st| st.strip_tracking_params)
            .unwrap_or(true);
        let is_auth_popup = ShieldEngine::is_auth_exempt_host(current_host.as_deref())
            || ShieldEngine::is_auth_exempt_host(extract_host(&popup_url).as_deref());
        let target_url = if is_extension_url(&popup_url) || is_auth_popup || !strip_tracking {
            popup_url
        } else {
            clean_tracking_url(&popup_url)
        };
        if is_http_or_https(&target_url)
            || (is_extension_tab && is_extension_url(&target_url))
            || is_view_source_http_url(&target_url)
            || (is_file_tab && is_file_url(&target_url))
        {
            let _ = proxy.send_event(UserEvent::Window {
                window_id: route.window_id(),
                kind: WindowEventKind::OpenPopupInNewTab {
                    url: target_url,
                    after_tab_id: route.tab_id(),
                },
            });
        }
        let _ = unsafe { args.SetHandled(true) };
        Ok(())
    }));
    let _ = unsafe { core.add_NewWindowRequested(&handler, &mut token) };
}

pub fn install_window_close_listener(
    wv: &WebView,
    route: TabEventRoute,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::WindowCloseRequestedEventHandler;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let mut token = Default::default();
    let handler = WindowCloseRequestedEventHandler::create(Box::new(move |_, _| {
        let _ = proxy.send_event(UserEvent::Window {
            window_id: route.window_id(),
            kind: WindowEventKind::TabWindowCloseRequested {
                tab_id: route.tab_id(),
            },
        });
        Ok(())
    }));
    let _ = unsafe { core.add_WindowCloseRequested(&handler, &mut token) };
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
            use windows_core::Interface;
            if let Ok(args3) = args.cast::<webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2PermissionRequestedEventArgs3>() {
                let _ = unsafe { args3.SetSavesInProfile(false) };
            }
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

pub fn mount_newtab_bg_virtual_host(wv: &WebView, bg_dir: &std::path::Path) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2_3, COREWEBVIEW2_HOST_RESOURCE_ACCESS_KIND_ALLOW,
    };
    use windows_core::{w, Interface, HSTRING};
    use wry::WebViewExtWindows;

    let _ = std::fs::create_dir_all(bg_dir);
    if let Ok(core) = unsafe { wv.controller().CoreWebView2() } {
        if let Ok(core3) = core.cast::<ICoreWebView2_3>() {
            let folder = HSTRING::from(bg_dir.as_os_str());
            let _ = unsafe {
                core3.SetVirtualHostNameToFolderMapping(
                    w!("tpt-bg.local"),
                    &folder,
                    COREWEBVIEW2_HOST_RESOURCE_ACCESS_KIND_ALLOW,
                )
            };
        }
    }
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
    reputation_checking: bool,
) {
    use windows_core::HSTRING;

    if !alive.load(Ordering::Acquire) {
        return;
    }
    // Keep WebView2's native engine User-Agent so pages and Workers read identical values.
    let _ = apply_core_security_settings(&core, true, true, reputation_checking);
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
    if let Some(hc) = overrides.hardware_concurrency.filter(|&n| n > 0) {
        let params = HSTRING::from(build_hardware_concurrency_override_params(hc));
        let handler = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(|_, _| Ok(())));
        let _ = unsafe {
            core.CallDevToolsProtocolMethod(
                &HSTRING::from("Emulation.setHardwareConcurrencyOverride"),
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
        ("Emulation.setHardwareConcurrencyOverride", build_hardware_concurrency_override_params(0)),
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
    reputation_checking: bool,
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

    apply_content_settings_and_navigate(core, target_url, alive, reputation_checking);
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
    if ref_host.eq_ignore_ascii_case(req_host)
        || ShieldEngine::registrable_domain(ref_host)
            .eq_ignore_ascii_case(ShieldEngine::registrable_domain(req_host))
        || ShieldEngine::is_auth_exempt_host(Some(ref_host))
        || ShieldEngine::is_auth_exempt_host(Some(req_host))
    {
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
    // Only block cross-site <img> login-state probes; never block <script> SDKs (e.g. Google GSI / Microsoft SSO).
    if req_type != "image" {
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
    if ShieldEngine::registrable_domain(&req_host)
        .eq_ignore_ascii_case(ShieldEngine::registrable_domain(&page_host))
    {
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

pub fn is_local_network_blocked_for_host(
    block_local_network: bool,
    allowed_hosts: &HashSet<String>,
    tab_host: Option<&str>,
) -> bool {
    block_local_network
        && !tab_host
            .is_some_and(|h| allowed_hosts.contains(&h.to_ascii_lowercase()))
}

pub(crate) fn is_fast_path_media_chunk_url(uri: &str) -> bool {
    if !is_http_or_https(uri) {
        return false;
    }
    let after_scheme = uri.split_once("://").map(|(_, rest)| rest).unwrap_or("");
    let (authority, path_q) = match after_scheme.find('/') {
        Some(i) => (&after_scheme[..i], &after_scheme[i..]),
        None => (after_scheme, ""),
    };
    let host_only = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let host_no_port = if host_only.starts_with('[') {
        host_only
    } else {
        host_only.split_once(':').map(|(h, _)| h).unwrap_or(host_only)
    };
    let is_googlevideo = host_no_port.eq_ignore_ascii_case("googlevideo.com")
        || (host_no_port.len() > 16
            && host_no_port[host_no_port.len() - 16..].eq_ignore_ascii_case(".googlevideo.com"));
    let is_media_ext = if is_googlevideo {
        true
    } else {
        let path = path_q.split(['?', '#']).next().unwrap_or("");
        path.rsplit_once('.').is_some_and(|(_, ext)| {
            ext.eq_ignore_ascii_case("ts") || ext.eq_ignore_ascii_case("m4s")
        })
    };
    if !is_media_ext {
        return false;
    }
    !should_block_local_network_request(uri, Some("public.invalid"))
}

#[allow(clippy::too_many_arguments)]
pub fn install_native_adblocker(
    wv: &WebView,
    route: TabEventRoute,
    shield: Arc<ShieldEngine>,
    state: Arc<RwLock<BrowserState>>,
    incognito_disabled: Option<Arc<RwLock<HashSet<String>>>>,
    incognito_allowed_local_network: Option<Arc<RwLock<HashSet<String>>>>,
    live_host: Arc<Mutex<Option<String>>>,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2, ICoreWebView2ExecuteScriptCompletedHandler, ICoreWebView2_2,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_CSP_VIOLATION_REPORT,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_DOCUMENT, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_EVENT_SOURCE,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FETCH, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FONT,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_IMAGE, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_MANIFEST,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_OTHER,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_PING, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SCRIPT,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SIGNED_EXCHANGE,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_STYLESHEET, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_TEXT_TRACK,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_WEBSOCKET,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_XML_HTTP_REQUEST,
    };
    use webview2_com::{
        take_pwstr, DOMContentLoadedEventHandler, ExecuteScriptCompletedHandler,
        NavigationCompletedEventHandler, NavigationStartingEventHandler,
        WebResourceRequestedEventHandler,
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

    // Explicitly omit COREWEBVIEW2_WEB_RESOURCE_CONTEXT_MEDIA so WebView2's native C++ stack
    // fetches audio/video segments without marshaling every chunk to the Rust UI thread.
    let star = HSTRING::from("*");
    let mut filter_ok = false;
    for ctx in [
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_DOCUMENT,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_STYLESHEET,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_IMAGE,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FONT,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SCRIPT,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_XML_HTTP_REQUEST,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FETCH,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_TEXT_TRACK,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_EVENT_SOURCE,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_WEBSOCKET,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_MANIFEST,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SIGNED_EXCHANGE,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_PING,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_CSP_VIOLATION_REPORT,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_OTHER,
    ] {
        if unsafe { core.AddWebResourceRequestedFilter(&star, ctx) }.is_ok() {
            filter_ok = true;
        }
    }
    if !filter_ok {
        return;
    }

    let h_forbidden = HSTRING::from("Forbidden");
    let h_text_plain = HSTRING::from("Content-Type: text/plain");
    let h_sec_gpc = HSTRING::from("Sec-GPC");
    let h_one = HSTRING::from("1");
    let h_dnt = HSTRING::from("DNT");
    let h_accept_lang = HSTRING::from("Accept-Language");
    let h_referer = HSTRING::from("Referer");

    let req_shield = Arc::clone(&shield);
    let req_state = Arc::clone(&state);
    let req_incognito = incognito_disabled.clone();
    let req_incognito_local = incognito_allowed_local_network;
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
        let is_ws = uri
            .get(..5)
            .is_some_and(|s| s.eq_ignore_ascii_case("ws://"))
            || uri
                .get(..6)
                .is_some_and(|s| s.eq_ignore_ascii_case("wss://"));
        if !is_http_or_https(&uri) && !is_ws {
            return Ok(());
        }
        // Skip UI-thread locks and Shield checks on YouTube media chunks so ABR throughput is not stalled.
        if is_fast_path_media_chunk_url(&uri) {
            if let Some(host) = extract_host(&uri) {
                if host == "googlevideo.com"
                    || host.ends_with(".googlevideo.com")
                    || req_shield
                        .classify_netshield_host(
                            &host,
                            tpt_browser::vpn::NetShieldMode::AdsTrackersMalware,
                        )
                        .is_none()
                {
                    return Ok(());
                }
            }
        }

        let mut ctx = Default::default();
        let _ = unsafe { args.ResourceContext(&mut ctx) };
        let mut method_ptr = PWSTR::null();
        let method = if unsafe { req.Method(&mut method_ptr) }.is_ok() && !method_ptr.is_null() {
            let mut m = take_pwstr(method_ptr);
            m.make_ascii_lowercase();
            m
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
        // Snapshot all request-scoped settings under one read lock, then drop before adblock matching.
        let (global_block_local, normal_block_local, normal_shield_disabled, send_dnt, preferred_language) = req_state
            .read()
            .map(|s| {
                let normal_local = if req_incognito_local.is_none() {
                    is_local_network_blocked_for_host(
                        s.block_local_network,
                        &s.allowed_local_network_hosts,
                        tab_host.as_deref(),
                    )
                } else {
                    s.block_local_network
                };
                let normal_disabled = if req_incognito.is_none() {
                    ShieldEngine::is_host_disabled(tab_host.as_deref(), &s.disabled_shield_hosts)
                } else {
                    false
                };
                (
                    s.block_local_network,
                    normal_local,
                    normal_disabled,
                    s.send_dnt,
                    s.preferred_language.clone(),
                )
            })
            .unwrap_or((true, true, false, false, None));
        let block_local = if let Some(incog_lock) = &req_incognito_local {
            incog_lock
                .read()
                .map(|allowed| {
                    is_local_network_blocked_for_host(
                        global_block_local,
                        &allowed,
                        tab_host.as_deref(),
                    )
                })
                .unwrap_or(global_block_local)
        } else {
            normal_block_local
        };
        if block_local
            && req_type != "document"
            && should_block_local_network_request(&uri, tab_host.as_deref())
        {
            if let Ok(resp) = unsafe {
                env.CreateWebResourceResponse(None, 403, &h_forbidden, &h_text_plain)
            } {
                let _ = unsafe { args.SetResponse(&resp) };
            }
            return Ok(());
        }

        let shield_disabled_for_tab = if let Some(incog_lock) = &req_incognito {
            incog_lock
                .read()
                .map(|disabled| ShieldEngine::is_host_disabled(tab_host.as_deref(), &disabled))
                .unwrap_or(false)
        } else {
            normal_shield_disabled
        };
        let decision = if shield_disabled_for_tab {
            ResourceBlockDecision {
                blocked: false,
                netshield_category: None,
            }
        } else {
            static EMPTY_DISABLED: std::sync::OnceLock<HashSet<String>> = std::sync::OnceLock::new();
            let empty = EMPTY_DISABLED.get_or_init(HashSet::new);
            evaluate_web_resource_request(
                &req_shield,
                &uri,
                tab_host.as_deref(),
                empty,
                req_type,
                &method,
            )
        };

        if !shield_disabled_for_tab
            && !ShieldEngine::is_auth_exempt_host(tab_host.as_deref())
            && is_cross_site_login_probe(&uri, tab_host.as_deref(), req_type)
        {
            if let Ok(resp) = unsafe {
                env.CreateWebResourceResponse(None, 403, &h_forbidden, &h_text_plain)
            } {
                let _ = unsafe { args.SetResponse(&resp) };
            }
            return Ok(());
        }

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
            let _ = unsafe { headers.SetHeader(&h_sec_gpc, &h_one) };
            if send_dnt {
                let _ = unsafe { headers.SetHeader(&h_dnt, &h_one) };
            }
            if let Some(lang) = preferred_language.as_deref() {
                let accept_lang = if lang.eq_ignore_ascii_case("en-US") {
                    "en-US,en;q=0.9".to_string()
                } else {
                    let base = lang.split('-').next().unwrap_or(lang);
                    format!("{lang},{base};q=0.9,en;q=0.8")
                };
                let _ = unsafe { headers.SetHeader(&h_accept_lang, &HSTRING::from(accept_lang)) };
            }
            if !shield_disabled_for_tab {
                let mut ref_ptr = PWSTR::null();
                if unsafe { headers.GetHeader(&h_referer, &mut ref_ptr) }.is_ok()
                    && !ref_ptr.is_null()
                {
                    let ref_val = take_pwstr(ref_ptr);
                    if let Some(trimmed) = trim_cross_site_referer(&ref_val, &uri) {
                        let _ = unsafe { headers.SetHeader(&h_referer, &HSTRING::from(trimmed)) };
                    }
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
            h == "google.com"
                || h.ends_with(".google.com")
                || h == "youtube.com"
                || h.ends_with(".youtube.com")
        });
        if !is_google {
            return;
        }
        const PROBE_JS: &str = r#"(function(){try{var email='',name='',avatar='',isPro=false;var host=(location.hostname||'').toLowerCase();var btn=document.querySelector('a[href*="SignOutOptions"],a[aria-label*="@"],button[aria-label*="@"]');if(btn){var lbl=(btn.getAttribute('aria-label')||'').replace(/\r/g,'');var em=lbl.match(/([^\s:()<>"]+@[^\s:()<>"]+\.[^\s:()<>"]+)/);if(em)email=em[1].trim();var nm=lbl.match(/:\s*([^\n(]+?)\s*(?:\n|\()/);if(nm&&nm[1]&&nm[1].indexOf('@')===-1)name=nm[1].trim();var scope=btn.parentElement||btn;var svgs=scope.querySelectorAll('svg');for(var i=0;i<svgs.length;i++){var s=svgs[i];var h=(s.innerHTML||'').toLowerCase();var has4Colors=(h.indexOf('#4285f4')!==-1||h.indexOf('#1a73e8')!==-1)&&(h.indexOf('#ea4335')!==-1||h.indexOf('#d93025')!==-1)&&(h.indexOf('#fbbc05')!==-1||h.indexOf('#f9ab00')!==-1)&&(h.indexOf('#34a853')!==-1||h.indexOf('#188038')!==-1);if(has4Colors||s.querySelectorAll('path').length>=4&&btn.contains(s)){isPro=true;break;}}if(/google\s*(one|ai\s*pro)/i.test(lbl))isPro=true;}if(!email&&(host==='accounts.google.com'||host==='myaccount.google.com')){var el=document.querySelector('[data-email],[data-identifier]');if(el){var v=(el.getAttribute('data-email')||el.getAttribute('data-identifier')||'').trim();if(v.indexOf('@')>0)email=v;}}if(!email)return '';var img=(btn&&btn.querySelector('img[src*="googleusercontent.com"]'))||document.querySelector('a[href*="SignOutOptions"] img[src*="googleusercontent.com"],a[aria-label*="@"] img[src*="googleusercontent.com"],#avatar-btn img[src*="googleusercontent.com"],img[src*="googleusercontent.com/ogw/"],img[src*="googleusercontent.com/a/"]');if(img&&img.src&&img.src.indexOf('https://')===0)avatar=img.src;return JSON.stringify({email:email,name:name||null,avatar_url:avatar||null,is_pro:isPro});}catch(_){return '';}})()"#;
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
                #[serde(default)]
                is_pro: bool,
            }
            if let Ok(out) = serde_json::from_str::<ProbeOut>(&inner) {
                if out.email.contains('@') {
                    let _ = proxy_cb.send_event(UserEvent::Window {
                        window_id: route_cb.window_id(),
                        kind: WindowEventKind::GoogleAccountDetected {
                            email: out.email,
                            name: out.name,
                            avatar_url: out.avatar_url,
                            is_pro: out.is_pro,
                        },
                    });
                }
            }
            Ok(())
        }));
        let _ = unsafe { core_wv.ExecuteScript(&HSTRING::from(PROBE_JS), &handler) };
    }

    let latest_nav_id = Arc::new(AtomicU64::new(0));
    let latest_nav_id_start = Arc::clone(&latest_nav_id);
    let mut nav_start_token = Default::default();
    let nav_start_handler = NavigationStartingEventHandler::create(Box::new(move |_, args| {
        if let Some(args) = args {
            let mut nav_id = 0u64;
            if unsafe { args.NavigationId(&mut nav_id) }.is_ok() && nav_id != 0 {
                latest_nav_id_start.store(nav_id, Ordering::Release);
            }
        }
        Ok(())
    }));
    let _ = unsafe { core.add_NavigationStarting(&nav_start_handler, &mut nav_start_token) };

    let latest_nav_id_done = Arc::clone(&latest_nav_id);
    let mut nav_done_token = Default::default();
    let nav_done_handler = NavigationCompletedEventHandler::create(Box::new(move |sender, args| {
        let mut completed_nav_id = 0u64;
        if let Some(args) = args {
            let _ = unsafe { args.NavigationId(&mut completed_nav_id) };
            let mut ok = windows_core::BOOL(0);
            if unsafe { args.IsSuccess(&mut ok) }.is_ok() && ok.as_bool() {
                let _ = nav_done_proxy.send_event(UserEvent::Window {
                    window_id: nav_done_route.window_id(),
                    kind: WindowEventKind::TabContentLoaded {
                        tab_id: nav_done_route.tab_id(),
                    },
                });
            }
        }
        let current_nav_id = latest_nav_id_done.load(Ordering::Acquire);
        if current_nav_id == 0 || completed_nav_id == 0 || completed_nav_id == current_nav_id {
            let _ = nav_done_proxy.send_event(UserEvent::Window {
                window_id: nav_done_route.window_id(),
                kind: WindowEventKind::PageLoadChanged {
                    tab_id: nav_done_route.tab_id(),
                    loading: false,
                },
            });
        }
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
                .then(|| format!("data:image/png;base64,{}", tpt_browser::storage::b64_encode(&png)));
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
    use webview2_com::{take_pwstr, DownloadStartingEventHandler};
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
        if ask_location {
            let Ok(deferral) = (unsafe { args.GetDeferral() }) else {
                unsafe {
                    let _ = args.SetCancel(true);
                }
                return Ok(());
            };
            let prompt_id = NEXT_DOWNLOAD_PROMPT_ID.fetch_add(1, Ordering::Relaxed);
            let win_id = route.window_id();
            let thread_proxy = proxy.clone();
            let default_name = filename.clone();
            PENDING_DOWNLOAD_PROMPTS.with(|slot| {
                slot.borrow_mut().insert(
                    prompt_id,
                    PendingDownloadPrompt {
                        args,
                        op,
                        deferral,
                        route: route.clone(),
                        proxy: proxy.clone(),
                        default_filename: filename,
                    },
                );
            });
            let _ = thread_proxy.send_event(UserEvent::Window {
                window_id: win_id,
                kind: WindowEventKind::DownloadSaveDialogStarted,
            });
            let worker_proxy = thread_proxy.clone();
            if std::thread::Builder::new()
                .name("tpt-download-save-dialog".into())
                .spawn(move || {
                    let path = std::panic::catch_unwind(|| {
                        crate::win32::pick_save_file_dialog(
                            None,
                            &default_name,
                            "All files",
                            "*.*",
                        )
                    })
                    .unwrap_or(None);
                    let _ = worker_proxy.send_event(UserEvent::Window {
                        window_id: win_id,
                        kind: WindowEventKind::DownloadSaveDialogCompleted { prompt_id, path },
                    });
                })
                .is_err()
            {
                let _ = thread_proxy.send_event(UserEvent::Window {
                    window_id: win_id,
                    kind: WindowEventKind::DownloadSaveDialogCompleted {
                        prompt_id,
                        path: None,
                    },
                });
            }
            return Ok(());
        }
        let path_str = if let Some(dir) = custom_dir.filter(|d| !d.trim().is_empty()) {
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

        attach_download_listeners_and_emit(op, route.clone(), proxy.clone(), path_str, filename);
        Ok(())
    }));
    let _ = unsafe { core4.add_DownloadStarting(&handler, &mut token) };
}

struct PendingDownloadPrompt {
    args: webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2DownloadStartingEventArgs,
    op: webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2DownloadOperation,
    deferral: webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Deferral,
    route: TabEventRoute,
    proxy: EventLoopProxy<UserEvent>,
    default_filename: String,
}

static NEXT_DOWNLOAD_PROMPT_ID: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static PENDING_DOWNLOAD_PROMPTS: RefCell<HashMap<u64, PendingDownloadPrompt>> =
        RefCell::new(HashMap::new());
}

fn attach_download_listeners_and_emit(
    op: webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2DownloadOperation,
    route: TabEventRoute,
    proxy: EventLoopProxy<UserEvent>,
    path_str: String,
    filename: String,
) {
    use webview2_com::{take_pwstr, BytesReceivedChangedEventHandler, StateChangedEventHandler};
    use windows_core::PWSTR;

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
                    kind: WindowEventKind::DownloadUpdated {
                        entry,
                        source_tab_id: None,
                    },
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
                    kind: WindowEventKind::DownloadUpdated {
                        entry,
                        source_tab_id: None,
                    },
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
                kind: WindowEventKind::DownloadUpdated {
                    entry,
                    source_tab_id: Some(route.tab_id()),
                },
            });
        }
    };
}

pub fn complete_pending_download_prompt(prompt_id: u64, chosen: Option<String>) {
    use windows_core::HSTRING;

    let Some(pending) = PENDING_DOWNLOAD_PROMPTS.with(|slot| slot.borrow_mut().remove(&prompt_id))
    else {
        return;
    };
    let Some(chosen_path) = chosen.filter(|p| !p.is_empty()) else {
        unsafe {
            let _ = pending.args.SetCancel(true);
            let _ = pending.deferral.Complete();
        }
        return;
    };
    let htarget = HSTRING::from(chosen_path.as_str());
    if unsafe { pending.args.SetResultFilePath(&htarget) }.is_err() {
        unsafe {
            let _ = pending.args.SetCancel(true);
            let _ = pending.deferral.Complete();
        }
        return;
    }
    let filename = Path::new(&chosen_path)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or(pending.default_filename);
    attach_download_listeners_and_emit(
        pending.op,
        pending.route,
        pending.proxy,
        chosen_path,
        filename,
    );
    let _ = unsafe { pending.deferral.Complete() };
}

const DL_CTRL_RUNNING: u8 = 0;
const DL_CTRL_PAUSE: u8 = 1;
const DL_CTRL_CANCEL: u8 = 2;
const DL_CTRL_CLOSE_FOR_RESUME: u8 = 3;

struct CancelEvent(windows::Win32::Foundation::HANDLE);

// Safety: Win32 Event HANDLEs are kernel objects safe to signal/wait across threads.
unsafe impl Send for CancelEvent {}
unsafe impl Sync for CancelEvent {}

impl CancelEvent {
    fn new() -> Option<Self> {
        use windows::core::PCWSTR;
        use windows::Win32::System::Threading::CreateEventW;
        let h = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.ok()?;
        Some(Self(h))
    }

    fn signal(&self) {
        use windows::Win32::System::Threading::SetEvent;
        let _ = unsafe { SetEvent(self.0) };
    }
}

impl Drop for CancelEvent {
    fn drop(&mut self) {
        let _ = unsafe { windows::Win32::Foundation::CloseHandle(self.0) };
    }
}

struct AsyncWinHttpState {
    io_event: windows::Win32::Foundation::HANDLE,
    closing_event: windows::Win32::Foundation::HANDLE,
    status: std::sync::atomic::AtomicU32,
    bytes_read: std::sync::atomic::AtomicU32,
}

unsafe extern "system" fn winhttp_async_callback(
    _handle: *mut core::ffi::c_void,
    context: usize,
    status: u32,
    _info: *mut core::ffi::c_void,
    info_len: u32,
) {
    use windows::Win32::Networking::WinHttp::{
        WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING, WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE,
        WINHTTP_CALLBACK_STATUS_READ_COMPLETE, WINHTTP_CALLBACK_STATUS_REQUEST_ERROR,
        WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE,
    };
    use windows::Win32::System::Threading::SetEvent;

    if context == 0 {
        return;
    }
    let state = unsafe { &*(context as *const AsyncWinHttpState) };
    if status == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING {
        let _ = unsafe { SetEvent(state.closing_event) };
        return;
    }
    if matches!(
        status,
        WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE
            | WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE
            | WINHTTP_CALLBACK_STATUS_READ_COMPLETE
            | WINHTTP_CALLBACK_STATUS_REQUEST_ERROR
    ) {
        if status == WINHTTP_CALLBACK_STATUS_READ_COMPLETE {
            state.bytes_read.store(info_len, Ordering::Release);
        }
        state.status.store(status, Ordering::Release);
        let _ = unsafe { SetEvent(state.io_event) };
    }
}

struct AsyncWinHttpReq {
    raw: *mut core::ffi::c_void,
    state: *mut AsyncWinHttpState,
}

impl AsyncWinHttpReq {
    fn new(raw: *mut core::ffi::c_void) -> Option<Self> {
        use windows::core::PCWSTR;
        use windows::Win32::Networking::WinHttp::{
            WinHttpSetStatusCallback, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS,
        };
        use windows::Win32::System::Threading::CreateEventW;

        let io_event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.ok()?;
        let closing_event = match unsafe { CreateEventW(None, true, false, PCWSTR::null()) } {
            Ok(h) => h,
            Err(_) => {
                let _ = unsafe { windows::Win32::Foundation::CloseHandle(io_event) };
                return None;
            }
        };
        let state = Box::into_raw(Box::new(AsyncWinHttpState {
            io_event,
            closing_event,
            status: std::sync::atomic::AtomicU32::new(0),
            bytes_read: std::sync::atomic::AtomicU32::new(0),
        }));
        let prev = unsafe {
            WinHttpSetStatusCallback(
                raw,
                Some(winhttp_async_callback),
                WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS,
                0,
            )
        };
        if prev.is_some_and(|f| f as usize == usize::MAX) {
            let s = unsafe { Box::from_raw(state) };
            let _ = unsafe { windows::Win32::Foundation::CloseHandle(s.io_event) };
            let _ = unsafe { windows::Win32::Foundation::CloseHandle(s.closing_event) };
            return None;
        }
        Some(Self { raw, state })
    }

    fn reset_io(&self) {
        use windows::Win32::System::Threading::ResetEvent;
        let state = unsafe { &*self.state };
        state.status.store(0, Ordering::Release);
        state.bytes_read.store(0, Ordering::Release);
        let _ = unsafe { ResetEvent(state.io_event) };
    }

    fn wait_io(&self, cancel: &CancelEvent, timeout_ms: u32) -> Result<(u32, u32), bool> {
        use windows::Win32::Foundation::{WAIT_EVENT, WAIT_OBJECT_0};
        use windows::Win32::System::Threading::WaitForMultipleObjects;

        let state = unsafe { &*self.state };
        let handles = [state.io_event, cancel.0];
        let res = unsafe { WaitForMultipleObjects(&handles, false, timeout_ms) };
        if res == WAIT_OBJECT_0 {
            Ok((
                state.status.load(Ordering::Acquire),
                state.bytes_read.load(Ordering::Acquire),
            ))
        } else if res == WAIT_EVENT(WAIT_OBJECT_0.0 + 1) {
            Err(true) // canceled/paused
        } else {
            Err(false) // timed out / error
        }
    }
}

impl Drop for AsyncWinHttpReq {
    fn drop(&mut self) {
        use windows::Win32::Networking::WinHttp::WinHttpCloseHandle;
        use windows::Win32::System::Threading::WaitForSingleObject;

        let _ = unsafe { WinHttpCloseHandle(self.raw) };
        let state_ref = unsafe { &*self.state };
        // Wait for WinHTTP to emit HANDLE_CLOSING before freeing state memory.
        let _ = unsafe { WaitForSingleObject(state_ref.closing_event, 5_000) };
        let state = unsafe { Box::from_raw(self.state) };
        let _ = unsafe { windows::Win32::Foundation::CloseHandle(state.io_event) };
        let _ = unsafe { windows::Win32::Foundation::CloseHandle(state.closing_event) };
    }
}

struct NativeDownloadHandle {
    window_id: WindowId,
    control: Arc<AtomicU8>,
    cancel_event: Arc<CancelEvent>,
}

fn native_download_ops() -> &'static Mutex<HashMap<u64, NativeDownloadHandle>> {
    static MAP: OnceLock<Mutex<HashMap<u64, NativeDownloadHandle>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

struct NativeDownloadGuard(u64);

impl Drop for NativeDownloadGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = native_download_ops().lock() {
            map.remove(&self.0);
        }
    }
}

fn preserve_crdownload_to_part(target_path: &Path) {
    if target_path.as_os_str().is_empty() {
        return;
    }
    let cr = download_crdownload_path(target_path);
    if !cr.is_file() {
        return;
    }
    let part = download_part_path(target_path);
    let _ = std::fs::remove_file(&part);
    if std::fs::hard_link(&cr, &part).is_err() {
        let _ = std::fs::copy(&cr, &part);
    }
}

pub(crate) fn parse_content_range(header: &str) -> Option<(u64, Option<i64>)> {
    let trimmed = header.trim();
    let rest = trimmed
        .get(..6)
        .filter(|p| p.eq_ignore_ascii_case("bytes "))
        .map(|_| trimmed[6..].trim())?;
    let (range_part, total_str) = rest.split_once('/')?;
    let (start_str, end_str) = range_part.trim().split_once('-')?;
    let start = start_str.trim().parse::<u64>().ok()?;
    let end = end_str.trim().parse::<u64>().ok()?;
    if end < start {
        return None;
    }
    let total_str = total_str.trim();
    let total = if total_str == "*" {
        None
    } else {
        let t = total_str.parse::<i64>().ok().filter(|&n| n >= 0)?;
        if end >= t as u64 {
            return None;
        }
        Some(t)
    };
    Some((start, total))
}

#[cfg(test)]
pub(crate) fn parse_content_range_total(header: &str) -> Option<i64> {
    parse_content_range(header).and_then(|(_, total)| total)
}

use crate::win32::to_wide_nul as to_wide_null;

struct WinHttpHandle(*mut core::ffi::c_void);

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let _ = unsafe { windows::Win32::Networking::WinHttp::WinHttpCloseHandle(self.0) };
        }
    }
}

fn winhttp_query_header_string(
    req: *mut core::ffi::c_void,
    info_level: u32,
) -> Option<String> {
    use windows::core::PCWSTR;
    use windows::Win32::Networking::WinHttp::WinHttpQueryHeaders;
    let mut size: u32 = 0;
    let _ = unsafe {
        WinHttpQueryHeaders(
            req,
            info_level,
            PCWSTR::null(),
            None,
            &mut size,
            std::ptr::null_mut(),
        )
    };
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u16; (size as usize).div_ceil(2)];
    unsafe {
        WinHttpQueryHeaders(
            req,
            info_level,
            PCWSTR::null(),
            Some(buf.as_mut_ptr().cast()),
            &mut size,
            std::ptr::null_mut(),
        )
    }
    .ok()?;
    let len_u16 = (size as usize / 2).min(buf.len());
    let s = String::from_utf16_lossy(&buf[..len_u16]);
    Some(s.trim_matches('\0').trim().to_string())
}

fn finalize_part_to_target(part_path: &Path, target_path: &Path) -> std::io::Result<()> {
    if std::fs::rename(part_path, target_path).is_ok() {
        return Ok(());
    }
    let _ = std::fs::remove_file(target_path);
    std::fs::rename(part_path, target_path)
}

fn emit_download_update(
    proxy: &EventLoopProxy<UserEvent>,
    window_id: WindowId,
    entry: DownloadEntry,
) {
    let _ = proxy.send_event(UserEvent::Window {
        window_id,
        kind: WindowEventKind::DownloadUpdated {
            entry,
            source_tab_id: None,
        },
    });
}

fn validate_resumed_download_url(
    raw: &str,
    block_local_network: bool,
    require_https: bool,
) -> Result<url::Url, &'static str> {
    let parsed = url::Url::parse(raw).map_err(|_| "Invalid download URL")?;
    let scheme = parsed.scheme();
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err("Unsupported download URL scheme");
    }
    if require_https && !scheme.eq_ignore_ascii_case("https") {
        return Err("Refusing insecure HTTP redirect during download");
    }
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or("Invalid download host")?;
    if tpt_browser::vpn::is_link_local_metadata_host(host) {
        return Err("Refusing download from link-local metadata address");
    }
    if block_local_network && should_block_local_network_request(parsed.as_str(), None) {
        return Err("Refusing download from local network address");
    }
    Ok(parsed)
}

fn run_resumed_http_download(
    entry: DownloadEntry,
    window_id: WindowId,
    proxy: EventLoopProxy<UserEvent>,
    proxy_server: Option<String>,
    block_local_network: bool,
    control: Arc<AtomicU8>,
    cancel_event: Arc<CancelEvent>,
) {
    run_resumed_http_download_with_sink(
        entry,
        proxy_server,
        block_local_network,
        control,
        cancel_event,
        |e| {
            emit_download_update(&proxy, window_id, e);
        },
    );
}

fn run_resumed_http_download_with_sink<F: FnMut(DownloadEntry)>(
    mut entry: DownloadEntry,
    proxy_server: Option<String>,
    block_local_network: bool,
    control: Arc<AtomicU8>,
    cancel_event: Arc<CancelEvent>,
    mut on_update: F,
) {
    use std::io::Write;
    use windows::core::PCWSTR;
    use windows::Win32::Networking::WinHttp::{
        WinHttpAddRequestHeaders, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
        WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
        WinHttpSetOption, WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_ACCESS_TYPE_NAMED_PROXY, WINHTTP_ADDREQ_FLAG_ADD, WINHTTP_ADDREQ_FLAG_REPLACE,
        WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE, WINHTTP_CALLBACK_STATUS_READ_COMPLETE,
        WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE, WINHTTP_FLAG_ASYNC, WINHTTP_FLAG_SECURE,
        WINHTTP_OPEN_REQUEST_FLAGS, WINHTTP_OPTION_REDIRECT_POLICY,
        WINHTTP_OPTION_REDIRECT_POLICY_NEVER, WINHTTP_QUERY_CONTENT_LENGTH,
        WINHTTP_QUERY_CONTENT_RANGE, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_LOCATION,
        WINHTTP_QUERY_STATUS_CODE,
    };
    let emit = &mut on_update;

    let target_path = PathBuf::from(&entry.path);
    let part_path = download_part_path(&target_path);
    if let Some(parent) = target_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    let mut current_url = match validate_resumed_download_url(&entry.url, block_local_network, false) {
        Ok(u) => u,
        Err(msg) => {
            entry.state = DownloadState::Interrupted;
            entry.can_resume = false;
            entry.speed_bytes_per_sec = 0;
            entry.error = Some(msg.to_string());
            emit(entry);
            return;
        }
    };

    let ua_w = to_wide_null("TPTBrowser/1.0");
    let (proxy_host_port, proxy_creds) = match proxy_server.as_deref() {
        Some(raw) => {
            if let Ok(pu) = url::Url::parse(raw) {
                let hp = match (pu.host_str(), pu.port()) {
                    (Some(h), Some(p)) => Some(format!("{h}:{p}")),
                    (Some(h), None) => Some(h.to_string()),
                    _ => None,
                };
                let creds = if !pu.username().is_empty() || pu.password().is_some() {
                    Some((
                        pu.username().to_string(),
                        pu.password().unwrap_or("").to_string(),
                    ))
                } else {
                    None
                };
                (hp, creds)
            } else {
                let stripped = raw
                    .trim_start_matches("http://")
                    .trim_start_matches("https://")
                    .to_string();
                ((!stripped.is_empty()).then_some(stripped), None)
            }
        }
        None => (None, None),
    };
    let proxy_w = proxy_host_port.as_deref().map(to_wide_null);
    let proxy_user_w = proxy_creds.as_ref().map(|(u, _)| to_wide_null(u));
    let proxy_pass_w = proxy_creds.as_ref().map(|(_, p)| to_wide_null(p));
    let (access_type, proxy_ptr) = if let Some(ref pw) = proxy_w {
        (WINHTTP_ACCESS_TYPE_NAMED_PROXY, PCWSTR(pw.as_ptr()))
    } else {
        (WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, PCWSTR::null())
    };
    let session_raw = unsafe {
        WinHttpOpen(
            PCWSTR(ua_w.as_ptr()),
            access_type,
            proxy_ptr,
            PCWSTR::null(),
            WINHTTP_FLAG_ASYNC,
        )
    };
    if session_raw.is_null() {
        entry.state = DownloadState::Interrupted;
        entry.can_resume = true;
        entry.speed_bytes_per_sec = 0;
        entry.error = Some("Network init failed".to_string());
        emit(entry);
        return;
    }
    let session = WinHttpHandle(session_raw);
    let _ = unsafe { WinHttpSetTimeouts(session.0, 10_000, 10_000, 15_000, 30_000) };

    let verb_w = to_wide_null("GET");
    let mut cached_connect: Option<(String, u16, WinHttpHandle)> = None;
    let mut offset = std::fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);
    let mut retried_without_range = false;
    let mut redirects: u8 = 0;

    let (req, status_code, is_partial, content_len, verified_range_total) = loop {
        match control.load(Ordering::Acquire) {
            DL_CTRL_PAUSE => {
                entry.state = DownloadState::Paused;
                entry.speed_bytes_per_sec = 0;
                entry.can_resume = true;
                emit(entry);
                return;
            }
            DL_CTRL_CANCEL => {
                let _ = std::fs::remove_file(&part_path);
                entry.state = DownloadState::Canceled;
                entry.speed_bytes_per_sec = 0;
                entry.can_resume = false;
                emit(entry);
                return;
            }
            DL_CTRL_CLOSE_FOR_RESUME => return,
            _ => {}
        }
        let is_https = current_url.scheme().eq_ignore_ascii_case("https");
        let Some(host) = current_url.host_str().map(str::to_string) else {
            entry.state = DownloadState::Interrupted;
            entry.can_resume = false;
            entry.speed_bytes_per_sec = 0;
            entry.error = Some("Invalid download host".to_string());
            emit(entry);
            return;
        };
        let port = current_url
            .port_or_known_default()
            .unwrap_or(if is_https { 443 } else { 80 });
        let mut path_q = current_url.path().to_string();
        if let Some(q) = current_url.query() {
            path_q.push('?');
            path_q.push_str(q);
        }
        let need_reconnect = !matches!(
            cached_connect.as_ref(),
            Some((h, p, _)) if h.eq_ignore_ascii_case(&host) && *p == port
        );
        if need_reconnect {
            let host_w = to_wide_null(&host);
            let connect_raw = unsafe { WinHttpConnect(session.0, PCWSTR(host_w.as_ptr()), port, 0) };
            if connect_raw.is_null() {
                entry.state = DownloadState::Interrupted;
                entry.can_resume = true;
                entry.speed_bytes_per_sec = 0;
                entry.error = Some("Connection failed".to_string());
                emit(entry);
                return;
            }
            cached_connect = Some((host, port, WinHttpHandle(connect_raw)));
        }
        let connect_raw = cached_connect.as_ref().unwrap().2.0;
        let path_w = to_wide_null(&path_q);
        let flags = if is_https {
            WINHTTP_FLAG_SECURE
        } else {
            WINHTTP_OPEN_REQUEST_FLAGS(0)
        };
        let req_raw = unsafe {
            WinHttpOpenRequest(
                connect_raw,
                PCWSTR(verb_w.as_ptr()),
                PCWSTR(path_w.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                std::ptr::null(),
                flags,
            )
        };
        if req_raw.is_null() {
            entry.state = DownloadState::Interrupted;
            entry.can_resume = true;
            entry.speed_bytes_per_sec = 0;
            entry.error = Some("Request failed".to_string());
            emit(entry);
            return;
        }
        let Some(req) = AsyncWinHttpReq::new(req_raw) else {
            let _ = unsafe { windows::Win32::Networking::WinHttp::WinHttpCloseHandle(req_raw) };
            entry.state = DownloadState::Interrupted;
            entry.can_resume = true;
            entry.speed_bytes_per_sec = 0;
            entry.error = Some("Async request init failed".to_string());
            emit(entry);
            return;
        };
        let redirect_policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER.to_ne_bytes();
        let _ = unsafe {
            WinHttpSetOption(
                Some(req.raw),
                WINHTTP_OPTION_REDIRECT_POLICY,
                Some(&redirect_policy),
            )
        };
        if let (Some(ref pu), Some(ref pp)) = (&proxy_user_w, &proxy_pass_w) {
            use windows::Win32::Networking::WinHttp::{
                WinHttpSetCredentials, WINHTTP_AUTH_SCHEME_BASIC, WINHTTP_AUTH_TARGET_PROXY,
            };
            let _ = unsafe {
                WinHttpSetCredentials(
                    req.raw,
                    WINHTTP_AUTH_TARGET_PROXY,
                    WINHTTP_AUTH_SCHEME_BASIC.0,
                    PCWSTR(pu.as_ptr()),
                    PCWSTR(pp.as_ptr()),
                    std::ptr::null_mut(),
                )
            };
        }
        let ctrl_before_send = control.load(Ordering::Acquire);
        if ctrl_before_send != DL_CTRL_RUNNING {
            match ctrl_before_send {
                DL_CTRL_PAUSE => {
                    entry.state = DownloadState::Paused;
                    entry.speed_bytes_per_sec = 0;
                    entry.can_resume = true;
                    emit(entry);
                }
                DL_CTRL_CANCEL => {
                    let _ = std::fs::remove_file(&part_path);
                    entry.state = DownloadState::Canceled;
                    entry.speed_bytes_per_sec = 0;
                    entry.can_resume = false;
                    emit(entry);
                }
                DL_CTRL_CLOSE_FOR_RESUME => {}
                _ => {
                    entry.state = DownloadState::Interrupted;
                    entry.speed_bytes_per_sec = 0;
                    entry.can_resume = true;
                    emit(entry);
                }
            }
            return;
        }
        if offset > 0 {
            let range_hdr = to_wide_null(&format!("Range: bytes={offset}-\r\n"));
            let _ = unsafe {
                WinHttpAddRequestHeaders(
                    req.raw,
                    &range_hdr[..range_hdr.len() - 1],
                    WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
                )
            };
        }
        req.reset_io();
        let send_ok = unsafe {
            WinHttpSendRequest(req.raw, None, None, 0, 0, req.state as usize)
        }
        .is_ok()
            && matches!(
                req.wait_io(&cancel_event, 30_000),
                Ok((WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE, _))
            );
        let recv_ok = if send_ok {
            req.reset_io();
            unsafe { WinHttpReceiveResponse(req.raw, std::ptr::null_mut()) }.is_ok()
                && matches!(
                    req.wait_io(&cancel_event, 30_000),
                    Ok((WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE, _))
                )
        } else {
            false
        };
        if !recv_ok {
            match control.load(Ordering::Acquire) {
                DL_CTRL_PAUSE => {
                    entry.state = DownloadState::Paused;
                    entry.speed_bytes_per_sec = 0;
                    entry.can_resume = true;
                    emit(entry);
                    return;
                }
                DL_CTRL_CANCEL => {
                    let _ = std::fs::remove_file(&part_path);
                    entry.state = DownloadState::Canceled;
                    entry.speed_bytes_per_sec = 0;
                    entry.can_resume = false;
                    emit(entry);
                    return;
                }
                DL_CTRL_CLOSE_FOR_RESUME => return,
                _ => {
                    entry.state = DownloadState::Interrupted;
                    entry.can_resume = true;
                    entry.speed_bytes_per_sec = 0;
                    entry.error = Some("Download request failed — click Resume".to_string());
                    emit(entry);
                    return;
                }
            }
        }
        let mut status: u32 = 0;
        let mut status_size = std::mem::size_of::<u32>() as u32;
        let _ = unsafe {
            WinHttpQueryHeaders(
                req.raw,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                PCWSTR::null(),
                Some((&mut status as *mut u32).cast()),
                &mut status_size,
                std::ptr::null_mut(),
            )
        };
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if redirects >= 5 {
                entry.state = DownloadState::Interrupted;
                entry.can_resume = false;
                entry.speed_bytes_per_sec = 0;
                entry.error = Some("Too many redirects".to_string());
                emit(entry);
                return;
            }
            let Some(loc) = winhttp_query_header_string(req.raw, WINHTTP_QUERY_LOCATION) else {
                entry.state = DownloadState::Interrupted;
                entry.can_resume = false;
                entry.speed_bytes_per_sec = 0;
                entry.error = Some("Redirect missing Location header".to_string());
                emit(entry);
                return;
            };
            let next_url = match current_url.join(loc.trim()) {
                Ok(u) => u,
                Err(_) => {
                    entry.state = DownloadState::Interrupted;
                    entry.can_resume = false;
                    entry.speed_bytes_per_sec = 0;
                    entry.error = Some("Invalid redirect URL".to_string());
                    emit(entry);
                    return;
                }
            };
            match validate_resumed_download_url(
                next_url.as_str(),
                block_local_network,
                current_url.scheme().eq_ignore_ascii_case("https"),
            ) {
                Ok(validated) => {
                    current_url = validated;
                    redirects += 1;
                    continue;
                }
                Err(msg) => {
                    entry.state = DownloadState::Interrupted;
                    entry.can_resume = false;
                    entry.speed_bytes_per_sec = 0;
                    entry.error = Some(msg.to_string());
                    emit(entry);
                    return;
                }
            }
        }
        if status == 416 && !retried_without_range {
            if entry.total_bytes > 0
                && offset == entry.total_bytes as u64
                && finalize_part_to_target(&part_path, &target_path).is_ok()
            {
                apply_mark_of_the_web(&target_path, &entry.url);
                entry.state = DownloadState::Completed;
                entry.bytes_received = offset;
                entry.speed_bytes_per_sec = 0;
                entry.can_resume = false;
                entry.error = None;
                emit(entry);
                return;
            }
            offset = 0;
            retried_without_range = true;
            continue;
        }
        let content_len = winhttp_query_header_string(req.raw, WINHTTP_QUERY_CONTENT_LENGTH)
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|&n| n >= 0);
        if status == 206 && offset > 0 {
            let parsed_range = winhttp_query_header_string(req.raw, WINHTTP_QUERY_CONTENT_RANGE)
                .and_then(|s| parse_content_range(&s));
            match parsed_range {
                Some((start, total))
                    if start == offset && (entry.total_bytes <= 0 || total == Some(entry.total_bytes)) =>
                {
                    break (req, status, true, content_len, total);
                }
                _ if !retried_without_range => {
                    offset = 0;
                    retried_without_range = true;
                    continue;
                }
                _ => {
                    entry.state = DownloadState::Interrupted;
                    entry.can_resume = false;
                    entry.speed_bytes_per_sec = 0;
                    entry.error = Some("Server returned mismatched byte range".to_string());
                    emit(entry);
                    return;
                }
            }
        }
        break (req, status, false, content_len, None);
    };

    if status_code == 401 || status_code == 403 {
        entry.state = DownloadState::Interrupted;
        entry.can_resume = false;
        entry.speed_bytes_per_sec = 0;
        entry.error = Some("Sign-in required — click Retry".to_string());
        emit(entry);
        return;
    }
    if status_code != 200 && status_code != 206 {
        entry.state = DownloadState::Interrupted;
        entry.can_resume = true;
        entry.speed_bytes_per_sec = 0;
        entry.error = Some(format!("Server returned HTTP {status_code}"));
        emit(entry);
        return;
    }

    if is_partial {
        if let Some(total) =
            verified_range_total.or_else(|| content_len.map(|cl| cl.saturating_add(offset as i64)))
        {
            entry.total_bytes = total;
        }
    } else {
        offset = 0;
        entry.total_bytes = content_len.unwrap_or(-1);
    }

    match control.load(Ordering::Acquire) {
        DL_CTRL_PAUSE => {
            entry.state = DownloadState::Paused;
            entry.speed_bytes_per_sec = 0;
            entry.can_resume = true;
            emit(entry);
            return;
        }
        DL_CTRL_CANCEL => {
            let _ = std::fs::remove_file(&part_path);
            entry.state = DownloadState::Canceled;
            entry.speed_bytes_per_sec = 0;
            entry.can_resume = false;
            emit(entry);
            return;
        }
        DL_CTRL_CLOSE_FOR_RESUME => return,
        _ => {}
    }

    let file_res = if is_partial {
        std::fs::OpenOptions::new().create(true).append(true).open(&part_path)
    } else {
        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&part_path)
    };
    let Ok(mut file) = file_res else {
        entry.state = DownloadState::Interrupted;
        entry.can_resume = true;
        entry.speed_bytes_per_sec = 0;
        entry.error = Some("Cannot write download file".to_string());
        emit(entry);
        return;
    };

    entry.state = DownloadState::InProgress;
    entry.bytes_received = offset;
    entry.speed_bytes_per_sec = 0;
    entry.can_resume = true;
    entry.error = None;
    emit(entry.clone());

    let mut buf = vec![0u8; 64 * 1024];
    let mut last_emit = Instant::now();
    let mut sample_at = Instant::now();
    let mut sample_bytes = offset;
    let mut smoothed_speed: u64 = 0;

    loop {
        match control.load(Ordering::Acquire) {
            DL_CTRL_PAUSE => {
                let _ = file.flush();
                entry.state = DownloadState::Paused;
                entry.speed_bytes_per_sec = 0;
                entry.can_resume = true;
                emit(entry);
                return;
            }
            DL_CTRL_CANCEL => {
                drop(file);
                let _ = std::fs::remove_file(&part_path);
                entry.state = DownloadState::Canceled;
                entry.speed_bytes_per_sec = 0;
                entry.can_resume = false;
                emit(entry);
                return;
            }
            DL_CTRL_CLOSE_FOR_RESUME => {
                let _ = file.flush();
                return;
            }
            _ => {}
        }

        req.reset_io();
        let read_res = unsafe {
            WinHttpReadData(req.raw, buf.as_mut_ptr().cast(), buf.len() as u32, std::ptr::null_mut())
        };
        let wait_res = if read_res.is_ok() {
            req.wait_io(&cancel_event, 30_000)
        } else {
            Err(false)
        };
        let read = match wait_res {
            Ok((WINHTTP_CALLBACK_STATUS_READ_COMPLETE, n)) => n,
            _ => {
                match control.load(Ordering::Acquire) {
                    DL_CTRL_PAUSE => {
                        let _ = file.flush();
                        entry.state = DownloadState::Paused;
                        entry.speed_bytes_per_sec = 0;
                        entry.can_resume = true;
                        emit(entry);
                        return;
                    }
                    DL_CTRL_CANCEL => {
                        drop(file);
                        let _ = std::fs::remove_file(&part_path);
                        entry.state = DownloadState::Canceled;
                        entry.speed_bytes_per_sec = 0;
                        entry.can_resume = false;
                        emit(entry);
                        return;
                    }
                    DL_CTRL_CLOSE_FOR_RESUME => {
                        let _ = file.flush();
                        return;
                    }
                    _ => {
                        let _ = file.flush();
                        entry.state = DownloadState::Interrupted;
                        entry.speed_bytes_per_sec = 0;
                        entry.can_resume = true;
                        entry.error = Some("Connection lost — click Resume".to_string());
                        emit(entry);
                        return;
                    }
                }
            }
        };
        if read == 0 {
            break;
        }
        if file.write_all(&buf[..read as usize]).is_err() {
            entry.state = DownloadState::Interrupted;
            entry.speed_bytes_per_sec = 0;
            entry.can_resume = true;
            entry.error = Some("Disk write failed".to_string());
            emit(entry);
            return;
        }
        entry.bytes_received = entry.bytes_received.saturating_add(read as u64);

        let now = Instant::now();
        let sample_dt = now.duration_since(sample_at).as_secs_f64();
        if sample_dt >= 0.4 {
            let delta = entry.bytes_received.saturating_sub(sample_bytes);
            let instant = (delta as f64 / sample_dt).round().max(0.0) as u64;
            smoothed_speed = if smoothed_speed == 0 {
                instant
            } else {
                ((smoothed_speed as f64 * 0.65) + (instant as f64 * 0.35)).round() as u64
            };
            sample_at = now;
            sample_bytes = entry.bytes_received;
        }
        if now.duration_since(last_emit) >= Duration::from_millis(250) {
            entry.speed_bytes_per_sec = smoothed_speed;
            emit(entry.clone());
            last_emit = now;
        }
    }

    let _ = file.flush();
    drop(file);
    if entry.total_bytes > 0 && entry.bytes_received < entry.total_bytes as u64 {
        entry.state = DownloadState::Interrupted;
        entry.speed_bytes_per_sec = 0;
        entry.can_resume = true;
        entry.error = Some("Download ended early — click Resume".to_string());
        emit(entry);
        return;
    }

    if finalize_part_to_target(&part_path, &target_path).is_err() {
        entry.state = DownloadState::Interrupted;
        entry.speed_bytes_per_sec = 0;
        entry.can_resume = true;
        entry.error = Some("Cannot finalize download file".to_string());
        emit(entry);
        return;
    }
    apply_mark_of_the_web(&target_path, &entry.url);
    entry.state = DownloadState::Completed;
    entry.speed_bytes_per_sec = 0;
    entry.can_resume = false;
    entry.error = None;
    emit(entry);
}

fn build_zone_identifier_contents(source_url: &str) -> String {
    let mut out = String::from("[ZoneTransfer]\r\nZoneId=3\r\n");
    let clean: String = source_url
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(2048)
        .collect();
    if is_http_or_https(&clean) {
        out.push_str("HostUrl=");
        out.push_str(&clean);
        out.push_str("\r\n");
    }
    out
}

#[cfg(windows)]
fn apply_mark_of_the_web(path: &Path, source_url: &str) {
    let mut ads_os = path.as_os_str().to_os_string();
    ads_os.push(":Zone.Identifier");
    let content = build_zone_identifier_contents(source_url);
    // Best-effort: non-NTFS volumes (FAT32/exFAT) do not support ADS and return an error.
    let _ = std::fs::write(PathBuf::from(ads_os), content.as_bytes());
}

#[cfg(not(windows))]
fn apply_mark_of_the_web(_path: &Path, _source_url: &str) {}

pub fn start_resumed_http_download(
    entry: DownloadEntry,
    window_id: WindowId,
    proxy: EventLoopProxy<UserEvent>,
    proxy_server: Option<String>,
    block_local_network: bool,
) -> bool {
    if !is_http_or_https(&entry.url) || entry.path.is_empty() {
        return false;
    }
    if DOWNLOAD_OPS.with(|ops| ops.borrow().contains_key(&entry.id)) {
        return false;
    }
    let id = entry.id;
    let control = Arc::new(AtomicU8::new(DL_CTRL_RUNNING));
    let Some(cancel_event) = CancelEvent::new().map(Arc::new) else {
        return false;
    };
    {
        let Ok(mut map) = native_download_ops().lock() else {
            return false;
        };
        if map.contains_key(&id) {
            return false;
        }
        map.insert(
            id,
            NativeDownloadHandle {
                window_id,
                control: Arc::clone(&control),
                cancel_event: Arc::clone(&cancel_event),
            },
        );
    }
    let spawned = std::thread::Builder::new()
        .name("tpt-dl-resume".into())
        .spawn(move || {
            let _guard = NativeDownloadGuard(id);
            run_resumed_http_download(
                entry,
                window_id,
                proxy,
                proxy_server,
                block_local_network,
                control,
                cancel_event,
            );
        });
    if spawned.is_err() {
        if let Ok(mut map) = native_download_ops().lock() {
            map.remove(&id);
        }
        return false;
    }
    true
}

pub fn pause_download_op(id: u64) -> bool {
    let op = DOWNLOAD_OPS.with(|ops| ops.borrow().get(&id).map(|entry| entry.op.clone()));
    if let Some(op) = op {
        return unsafe { op.Pause() }.is_ok();
    }
    if let Ok(map) = native_download_ops().lock() {
        if let Some(handle) = map.get(&id) {
            handle.control.store(DL_CTRL_PAUSE, Ordering::Release);
            handle.cancel_event.signal();
            return true;
        }
    }
    false
}

pub fn resume_download_op(id: u64) -> bool {
    let op = DOWNLOAD_OPS.with(|ops| ops.borrow().get(&id).map(|entry| entry.op.clone()));
    op.is_some_and(|op| unsafe { op.Resume() }.is_ok())
}

pub fn cancel_download_op(id: u64) -> bool {
    let op = DOWNLOAD_OPS.with(|ops| ops.borrow().get(&id).map(|entry| entry.op.clone()));
    if let Some(op) = op {
        return unsafe { op.Cancel() }.is_ok();
    }
    if let Ok(map) = native_download_ops().lock() {
        if let Some(handle) = map.get(&id) {
            handle.control.store(DL_CTRL_CANCEL, Ordering::Release);
            handle.cancel_event.signal();
            return true;
        }
    }
    false
}

pub fn remove_download_op(id: u64) {
    DOWNLOAD_OPS.with(|ops| {
        ops.borrow_mut().remove(&id);
    });
    if let Ok(map) = native_download_ops().lock() {
        if let Some(handle) = map.get(&id) {
            handle.control.store(DL_CTRL_CANCEL, Ordering::Release);
            handle.cancel_event.signal();
        }
    }
}

pub fn cleanup_window_download_ops(window_id: WindowId, preserve_for_resume: bool) -> Vec<u64> {
    let drained_prompts: Vec<PendingDownloadPrompt> = PENDING_DOWNLOAD_PROMPTS.with(|slot| {
        let mut map = slot.borrow_mut();
        let ids: Vec<u64> = map
            .iter()
            .filter_map(|(&id, p)| (p.route.window_id() == window_id).then_some(id))
            .collect();
        ids.into_iter().filter_map(|id| map.remove(&id)).collect()
    });
    for p in drained_prompts {
        unsafe {
            let _ = p.args.SetCancel(true);
            let _ = p.deferral.Complete();
        }
    }
    let drained: Vec<(u64, _)> = DOWNLOAD_OPS.with(|ops| {
        let mut map = ops.borrow_mut();
        let ids: Vec<u64> = map
            .iter()
            .filter_map(|(&id, entry)| (entry.route.window_id() == window_id).then_some(id))
            .collect();
        ids.into_iter()
            .filter_map(|id| map.remove(&id).map(|entry| (id, entry)))
            .collect()
    });
    let mut interrupted = Vec::with_capacity(drained.len());
    for (id, entry) in drained {
        let _ = unsafe { entry.op.Pause() };
        if preserve_for_resume {
            preserve_crdownload_to_part(&entry.path);
        }
        let _ = unsafe { entry.op.Cancel() };
        if !preserve_for_resume && !entry.path.is_empty() {
            let _ = std::fs::remove_file(download_part_path(Path::new(&entry.path)));
        }
        interrupted.push(id);
    }
    if let Ok(map) = native_download_ops().lock() {
        let ctrl_val = if preserve_for_resume {
            DL_CTRL_CLOSE_FOR_RESUME
        } else {
            DL_CTRL_CANCEL
        };
        for (&id, h) in map.iter() {
            if h.window_id == window_id {
                h.control.store(ctrl_val, Ordering::Release);
                h.cancel_event.signal();
                interrupted.push(id);
            }
        }
    }
    interrupted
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
    webview_gen: u64,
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
        let mut src_ptr = PWSTR::null();
        let Ok(()) = (unsafe { args.Source(&mut src_ptr) }) else {
            return Ok(());
        };
        if src_ptr.is_null() {
            return Ok(());
        }
        let msg_source = take_pwstr(src_ptr);
        if msg_source.is_empty() || tpt_browser::url_cleaner::is_extension_url(&msg_source) {
            return Ok(());
        }
        let mut msg_ptr = PWSTR::null();
        if unsafe { args.TryGetWebMessageAsString(&mut msg_ptr) }.is_ok() && !msg_ptr.is_null() {
            let raw = take_pwstr(msg_ptr);
            let _ = proxy.send_event(UserEvent::Window {
                window_id: route.window_id(),
                kind: WindowEventKind::IpcMessage {
                    source_tab_id: Some(route.tab_id()),
                    from_internal_webview: false,
                    webview_gen,
                    raw,
                },
            });
        }
        Ok(())
    }));
    let _ = unsafe { core.add_WebMessageReceived(&handler, &mut token) };
}

type PendingOverridableShortcut = (WindowId, Option<u64>, &'static str, Instant);
static PENDING_OVERRIDABLE_SHORTCUT: OnceLock<Mutex<Option<PendingOverridableShortcut>>> =
    OnceLock::new();

pub fn consume_pending_overridable_shortcut(
    window_id: WindowId,
    tab_id: u64,
    action: &str,
) -> bool {
    let lock = PENDING_OVERRIDABLE_SHORTCUT.get_or_init(|| Mutex::new(None));
    let Ok(mut guard) = lock.lock() else {
        return false;
    };
    let matched = guard.is_some_and(|(wid, tid, act, at)| {
        wid == window_id
            && tid == Some(tab_id)
            && act == action
            && at.elapsed() <= Duration::from_millis(500)
    });
    if matched {
        *guard = None;
    }
    matched
}

pub fn install_native_shortcuts(
    wv: &WebView,
    route: TabEventRoute,
    is_chrome: bool,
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
            // Let web apps (VS Code Web, Google Docs, Notion, Figma) handle page-overridable
            // shortcuts first; BASE_INIT_SCRIPT forwards them on bubble-phase keydown if !defaultPrevented.
            if !is_chrome && tpt_browser::ipc::is_page_overridable_shortcut_action(action) {
                if is_key_down {
                    if let Ok(mut guard) = PENDING_OVERRIDABLE_SHORTCUT
                        .get_or_init(|| Mutex::new(None))
                        .lock()
                    {
                        *guard = Some((route.window_id(), route.tab_id_opt(), action, Instant::now()));
                    }
                }
                return Ok(());
            }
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
                if let Some(png) = tpt_browser::storage::b64_decode(b64) {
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
                    if let Some(png) = tpt_browser::storage::b64_decode(b64) {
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

fn build_open_image_script(x_px: i32, y_px: i32, source_uri: Option<&str>) -> String {
    let src_json = serde_json::to_string(source_uri.unwrap_or(""))
        .unwrap_or_else(|_| "\"\"".to_string());
    r#"(function(){try{const srcUri=__SRC_URI__;const dpr=window.devicePixelRatio||1;const cx=__X_PX__/dpr;const cy=__Y_PX__/dpr;const stack=typeof document.elementsFromPoint==='function'?document.elementsFromPoint(cx,cy):[];const toPng=(el)=>{try{const w=el.naturalWidth||el.width||el.clientWidth||0;const h=el.naturalHeight||el.height||el.clientHeight||0;if(w>0&&h>0){const s=Math.min(1,4096/Math.max(w,h));const c=document.createElement('canvas');c.width=Math.max(1,Math.round(w*s));c.height=Math.max(1,Math.round(h*s));const ctx=c.getContext('2d');if(ctx){ctx.drawImage(el,0,0,c.width,c.height);const d=c.toDataURL('image/png');if(d&&d.startsWith('data:image/png;base64,'))return d;}}}catch(_){}return '';};for(let i=0;i<stack.length;i++){const el=stack[i];if(!el||!el.tagName)continue;const tag=el.tagName.toUpperCase();if(tag==='IMG'){const u=el.currentSrc||el.src||'';if(u){if(u.toLowerCase().startsWith('blob:')){const d=toPng(el);if(d)return d;}else return u;}}if(tag==='CANVAS'){const d=toPng(el);if(d)return d;}}if(srcUri){if(/^data:image\/(png|jpe?g|webp|gif|bmp|avif);/i.test(srcUri)||/^https?:\/\//i.test(srcUri))return srcUri;}return '';}catch(_){return '';}})()"#
        .replace("__X_PX__", &x_px.to_string())
        .replace("__Y_PX__", &y_px.to_string())
        .replace("__SRC_URI__", &src_json)
}

fn is_allowed_open_image_url(url: &str) -> bool {
    let trimmed = url.trim();
    if is_http_or_https(trimmed) {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    trimmed.len() <= 2 * 1024 * 1024
        && [
            "data:image/png;",
            "data:image/jpeg;",
            "data:image/jpg;",
            "data:image/webp;",
            "data:image/gif;",
            "data:image/bmp;",
            "data:image/avif;",
        ]
        .iter()
        .any(|p| lower.starts_with(p))
}

pub fn open_webview_image_in_new_tab_at_point(
    wv: &WebView,
    x_px: i32,
    y_px: i32,
    source_uri: Option<String>,
    window_id: WindowId,
    after_tab_id: u64,
    proxy: EventLoopProxy<UserEvent>,
) {
    use webview2_com::CallDevToolsProtocolMethodCompletedHandler;
    use windows_core::HSTRING;
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };
    let expr = build_open_image_script(x_px, y_px, source_uri.as_deref());
    let eval_params = serde_json::json!({
        "expression": expr,
        "returnByValue": true,
    })
    .to_string();

    let handler = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(move |hr, raw| {
        if hr.is_err() {
            return Ok(());
        }
        #[derive(serde::Deserialize)]
        struct EvalResp {
            result: Option<EvalResult>,
        }
        #[derive(serde::Deserialize)]
        struct EvalResult {
            value: Option<String>,
        }
        if let Ok(parsed) = serde_json::from_str::<EvalResp>(&raw) {
            if let Some(url) = parsed.result.and_then(|r| r.value) {
                let trimmed = url.trim();
                if is_allowed_open_image_url(trimmed) {
                    let _ = proxy.send_event(UserEvent::Window {
                        window_id,
                        kind: WindowEventKind::OpenPopupInNewTab {
                            url: trimmed.to_string(),
                            after_tab_id,
                        },
                    });
                }
            }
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
                    let raw = take_pwstr(ptr);
                    if raw
                        .get(..11)
                        .is_some_and(|p| p.eq_ignore_ascii_case("data:image/"))
                    {
                        (raw.len() <= 512 * 1024).then_some(raw)
                    } else {
                        let s: String = raw.chars().take(2048).collect();
                        (!s.trim().is_empty()).then_some(s)
                    }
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
        let reserved: HashSet<PathBuf> = DOWNLOAD_OPS.with(|ops| {
            ops.borrow().values().map(|e| e.path.clone()).collect()
        });
        let page_url = page_url.clone();
        let proxy = proxy.clone();
        let _ = std::thread::Builder::new()
            .name("tpt-screenshot-save".into())
            .spawn(move || {
                let _ = std::fs::create_dir_all(&dir);
                let now_unix = BrowserState::now_unix();
                let base_name = format!("tpt-screenshot-{now_unix}.png");
                let Some(target_path) =
                    BrowserState::resolve_unique_download_path_excluding(&dir, &base_name, &reserved)
                else {
                    return;
                };
                if std::fs::write(&target_path, &bytes).is_err() {
                    return;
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
                    kind: WindowEventKind::DownloadUpdated {
                        entry,
                        source_tab_id: None,
                    },
                });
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
        assert!(!BROWSER_ARGS.contains("--disable-quic"));
        assert!(BROWSER_ARGS.contains("UseEcoQoSForBackgroundProcess"));
        assert!(!BROWSER_ARGS.contains("--process-per-site"));
        assert!(BROWSER_ARGS.contains("--renderer-process-limit=8"));
        assert!(!BROWSER_ARGS.contains("--media-cache-size="));
        assert!(!BROWSER_ARGS.contains("--ignore-gpu-blocklist"));
        assert!(!BROWSER_ARGS.contains("--disable-background-timer-throttling"));
        assert!(!BROWSER_ARGS.contains("--force-webrtc-ip-handling-policy=disable_non_proxied_udp"));
        assert!(!BROWSER_ARGS.contains("WebRtcHideLocalIpsWithMdns"));
        assert!(BROWSER_ARGS.contains("UiaProvider"));
        assert!(BROWSER_ARGS.contains("ThirdPartyStoragePartitioning"));
        assert!(BROWSER_ARGS.contains("PartitionedCookies"));
        assert!(BROWSER_ARGS.contains("--disable-blink-features=AutomationControlled"));
        assert!(!BROWSER_ARGS.contains("msSmartScreenProtection"));
        assert!(!BROWSER_ARGS.contains("--disable-client-side-phishing-detection"));
        assert!(!BROWSER_ARGS.contains("--disable-background-networking"));
        assert!(!BROWSER_ARGS.contains("LocalNetworkAccessChecks"));
        assert!(!BROWSER_ARGS.contains("PrivateNetworkAccessRespectPreflightResults"));
        assert!(!BROWSER_ARGS.contains("BlockInsecurePrivateNetworkRequests"));
        assert!(!BROWSER_ARGS.contains("--disable-component-update"));

        let direct = build_browser_args_full(None, None, None, None, true);
        assert!(!direct.contains("--disable-quic"));
        assert!(!direct.contains("--force-webrtc-ip-handling-policy=disable_non_proxied_udp"));
        assert!(!direct.contains("msSmartScreenProtection"));
        assert!(!direct.contains("--disable-client-side-phishing-detection"));
        assert!(!direct.contains("--disable-background-networking"));

        let opt_out = build_browser_args_full(None, None, None, None, false);
        assert!(opt_out.contains("msSmartScreenProtection"));
        assert!(opt_out.contains("--disable-client-side-phishing-detection"));
        assert!(opt_out.contains("--disable-background-networking"));

        assert!(is_local_proxy_auth_challenge(
            "http://127.0.0.1:55331/",
            "Basic realm=\"TPT-Local-Proxy-abc\"",
            55331,
            "TPT-Local-Proxy-abc"
        ));
        assert!(is_local_proxy_auth_challenge(
            "127.0.0.1:55331",
            "basic realm=\"TPT-Local-Proxy-abc\"",
            55331,
            "TPT-Local-Proxy-abc"
        ));
        assert!(is_local_proxy_auth_challenge(
            "localhost:55331",
            "Basic realm=\"TPT-Local-Proxy-abc\"",
            55331,
            "TPT-Local-Proxy-abc"
        ));
        assert!(!is_local_proxy_auth_challenge(
            "http://127.0.0.1:55331/",
            "éééé",
            55331,
            "TPT-Local-Proxy-abc"
        ));
        assert!(!is_local_proxy_auth_challenge(
            "https://example.com/",
            "Basic realm=\"TPT-Local-Proxy-abc\"",
            55331,
            "TPT-Local-Proxy-abc"
        ));
        assert!(!is_local_proxy_auth_challenge(
            "http://127.0.0.1:55331/",
            "Basic",
            55331,
            "TPT-Local-Proxy-abc"
        ));
        assert!(!is_local_proxy_auth_challenge(
            "127.0.0.1:55331",
            "",
            55331,
            "TPT-Local-Proxy-abc"
        ));
        assert!(!is_local_proxy_auth_challenge(
            "http://127.0.0.1:55331/",
            "Basic realm=\"TPT-Local-Proxy-abc\"",
            0,
            "TPT-Local-Proxy-abc"
        ));
        assert!(!is_local_proxy_auth_challenge(
            "https://evil.example/",
            "Basic realm=\"Spoof\"",
            55331,
            "TPT-Local-Proxy-abc"
        ));
        assert!(!is_local_proxy_auth_challenge(
            "http://127.0.0.1:9999/",
            "Basic realm=\"TPT-Local-Proxy-abc\"",
            55331,
            "TPT-Local-Proxy-abc"
        ));

        let full = build_browser_args_full(
            None,
            Some("http://127.0.0.1:41234"),
            Some("localhost;127.0.0.1"),
            Some("https://cloudflare-dns.com/dns-query"),
            true,
        );
        assert!(full.contains("--disable-quic"));
        assert!(full.contains("--force-webrtc-ip-handling-policy=disable_non_proxied_udp"));
        assert!(full.contains("--proxy-server=http://127.0.0.1:41234"));
        assert!(full.contains("--proxy-bypass-list=localhost;127.0.0.1"));
        assert!(full.contains("--dns-over-https-mode=secure"));
        assert!(full.contains("--dns-over-https-templates=https://cloudflare-dns.com/dns-query"));

        let injected = build_browser_args_full(
            Some("en-US --no-sandbox"),
            Some("http://127.0.0.1:41234 --remote-debugging-port=9222"),
            Some("localhost\" --no-sandbox"),
            Some("https://x/dns-query --no-sandbox"),
            true,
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
            true,
        );
        assert!(!bad_scheme_doh.contains("--proxy-server="));
        assert!(!bad_scheme_doh.contains("--dns-over-https-templates="));
    }

    #[test]
    fn test_is_fast_path_media_chunk_url() {
        assert!(is_fast_path_media_chunk_url(
            "https://rr1---sn-4g5ednss.googlevideo.com/videoplayback?expire=1&itag=248"
        ));
        assert!(is_fast_path_media_chunk_url(
            "https://rr1.googlevideo.com/initplayback"
        ));
        assert!(is_fast_path_media_chunk_url(
            "http://googlevideo.com/VIDEOPLAYBACK?foo=bar"
        ));
        assert!(is_fast_path_media_chunk_url("https://cdn.example/seg_01.m4s?tok=1"));
        assert!(is_fast_path_media_chunk_url("https://cdn.example/chunk.ts#frag"));
        // Full containers/manifests must go through full EasyList + header sanitization (not fast-path).
        assert!(!is_fast_path_media_chunk_url("https://cdn.example/movie.MP4"));
        assert!(!is_fast_path_media_chunk_url("https://cdn.example/clip.webm"));
        assert!(!is_fast_path_media_chunk_url("https://cdn.example/master.m3u8"));
        assert!(!is_fast_path_media_chunk_url("https://cdn.example/manifest.mpd"));
        assert!(!is_fast_path_media_chunk_url(
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ"
        ));
        // Local/private/obfuscated .ts and .m4s URLs must NEVER take the fast path.
        assert!(!is_fast_path_media_chunk_url("http://127.0.0.1:8080/seg.ts"));
        assert!(!is_fast_path_media_chunk_url("http://localhost:3000/seg.m4s"));
        assert!(!is_fast_path_media_chunk_url("http://192.168.1.1/seg.m4s"));
        assert!(!is_fast_path_media_chunk_url("http://127.1/seg.ts"));
        assert!(!is_fast_path_media_chunk_url("http://2130706433/seg.ts"));
        assert!(!is_fast_path_media_chunk_url("http://[::1]:8080/seg.m4s"));
        assert!(!is_fast_path_media_chunk_url("http://googlevideo.com@127.0.0.1/seg.ts"));
        assert!(!is_fast_path_media_chunk_url(
            "https://evilgooglevideo.com/videoplayback?itag=248"
        ));
        assert!(!is_fast_path_media_chunk_url("https://cdn.example/player.js"));
        assert!(!is_fast_path_media_chunk_url("https://cdn.example/index.html?v=x.mp4"));
        assert!(!is_fast_path_media_chunk_url(
            "wss://rr1.googlevideo.com/videoplayback"
        ));
        assert!(!is_fast_path_media_chunk_url("http://127.0.0.1:8080/video.mp4"));
        assert!(!is_fast_path_media_chunk_url("http://localhost:3000/stream.m3u8"));
        assert!(!is_fast_path_media_chunk_url("http://192.168.1.1/cam.ts"));
    }

    #[test]
    fn test_parse_content_range_and_preserve_crdownload() {
        assert_eq!(parse_content_range_total("bytes 100-199/500"), Some(500));
        assert_eq!(parse_content_range("Bytes 0-99/1000"), Some((0, Some(1000))));
        assert_eq!(parse_content_range_total("bytes 0-9/*"), None);
        assert_eq!(parse_content_range("bytes 100-50/1000"), None);
        assert_eq!(parse_content_range("bytes 0-1000/1000"), None);
        assert_eq!(parse_content_range("bytes 0-abc/1000"), None);
        assert_eq!(parse_content_range_total("invalid"), None);

        let dir = std::env::temp_dir().join(format!("tpt_dl_preserve_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("video.mp4");
        let cr = download_crdownload_path(&target);
        let part = download_part_path(&target);
        std::fs::write(&cr, b"partial-bytes").unwrap();
        preserve_crdownload_to_part(&target);
        assert!(part.is_file());
        // Removing .crdownload (simulating WebView2 Cancel()) must keep .tptpart intact.
        std::fs::remove_file(&cr).unwrap();
        assert_eq!(std::fs::read(&part).unwrap(), b"partial-bytes");
        let _ = std::fs::remove_dir_all(&dir);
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

        // AdsTrackersMalware: respects per-site disabled_hosts (malware still blocked); blocks on non-disabled hosts.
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
                netshield_category: Some(NetShieldCategory::Ad),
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
        let off = native_profile_overrides_for_mode(FingerprintProtection::Off, 7);
        assert!(!off.uniform_media);
        assert!(!off.disable_cache);
        assert_eq!(off.hardware_concurrency, None);

        let scramble_odd = native_profile_overrides_for_mode(FingerprintProtection::Scramble, 7);
        assert!(!scramble_odd.uniform_media);
        assert!(!scramble_odd.disable_cache);
        assert_eq!(scramble_odd.hardware_concurrency, Some(8));
        let scramble_even = native_profile_overrides_for_mode(FingerprintProtection::Scramble, 8);
        assert_eq!(scramble_even.hardware_concurrency, Some(4));

        let resist = native_profile_overrides_for_mode(FingerprintProtection::Resist, 7);
        assert!(resist.uniform_media);
        assert!(resist.disable_cache);
        assert_eq!(resist.timezone_id, Some("UTC"));
        assert_eq!(resist.locale, Some("en-US"));
        assert_eq!(resist.hardware_concurrency, Some(4));
        assert_eq!(
            build_hardware_concurrency_override_params(4),
            r#"{"hardwareConcurrency":4}"#
        );
        assert_eq!(
            build_hardware_concurrency_override_params(0),
            r#"{"hardwareConcurrency":0}"#
        );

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
        // Same-site subdomains preserve full Referer path
        assert_eq!(
            trim_cross_site_referer(
                "https://app.example.com/checkout/step2",
                "https://api.example.com/v1/pay"
            ),
            None
        );
        // Auth-exempt SSO flows preserve Referer
        assert_eq!(
            trim_cross_site_referer(
                "https://login.microsoftonline.com/common/oauth2/authorize",
                "https://aadcdn.msftauth.net/shared/1.0/content/js/app.js"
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
        // Top-level navigation & third-party SSO scripts (Google GSI / Microsoft) allowed
        assert!(!is_cross_site_login_probe(
            "https://accounts.google.com/ServiceLogin",
            Some("privacy.net"),
            "document"
        ));
        assert!(!is_cross_site_login_probe(
            "https://accounts.google.com/gsi/client",
            Some("notion.so"),
            "script"
        ));
        assert!(!is_cross_site_login_probe(
            "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            Some("office.com"),
            "script"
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

    #[test]
    fn test_local_network_host_allowlist() {
        let mut allowed = HashSet::new();
        allowed.insert("coding.uet.edu.vn".to_string());
        assert!(!is_local_network_blocked_for_host(
            true,
            &allowed,
            Some("CODING.UET.EDU.VN")
        ));
        assert!(is_local_network_blocked_for_host(
            true,
            &allowed,
            Some("evil.example")
        ));
        assert!(is_local_network_blocked_for_host(true, &allowed, None));
        assert!(!is_local_network_blocked_for_host(
            false,
            &HashSet::new(),
            Some("evil.example")
        ));
    }

    #[test]
    fn test_resumed_http_download_range_statuses_and_cancel() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        fn serve_once(response: Vec<u8>) -> (String, std::thread::JoinHandle<String>) {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let addr = listener.local_addr().unwrap();
            let handle = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]).to_string();
                let _ = stream.write_all(&response);
                let _ = stream.flush();
                req
            });
            (format!("http://127.0.0.1:{}/file.bin", addr.port()), handle)
        }

        let dir = std::env::temp_dir().join(format!("tpt_winhttp_dl_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let make_entry = |id: u64, url: String, target: &Path, total: i64| DownloadEntry {
            id,
            url,
            filename: target.file_name().unwrap().to_string_lossy().to_string(),
            path: target.to_string_lossy().to_string(),
            bytes_received: 0,
            total_bytes: total,
            speed_bytes_per_sec: 0,
            state: DownloadState::Interrupted,
            error: None,
            started_at_unix: 0,
            can_resume: true,
        };

        // 1) 206 Partial Content appends to .tptpart and finalizes
        let t1 = dir.join("partial.bin");
        std::fs::write(download_part_path(&t1), b"hello ").unwrap();
        let (u1, h1) = serve_once(
            b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 6-10/11\r\nContent-Length: 5\r\nConnection: close\r\n\r\nworld".to_vec(),
        );
        let mut updates1 = Vec::new();
        run_resumed_http_download_with_sink(
            make_entry(1, u1, &t1, 11),
            None,
            false,
            Arc::new(AtomicU8::new(DL_CTRL_RUNNING)),
            Arc::new(CancelEvent::new().unwrap()),
            |e| updates1.push(e),
        );
        let req1 = h1.join().unwrap();
        assert!(req1.contains("Range: bytes=6-"), "expected Range header: {req1}");
        assert_eq!(std::fs::read(&t1).unwrap(), b"hello world");
        assert_eq!(updates1.last().unwrap().state, DownloadState::Completed);

        // 2) 200 OK restarts from byte 0 (truncates stale .tptpart) and updates total_bytes
        let t2 = dir.join("restart.bin");
        std::fs::write(download_part_path(&t2), b"stale_bytes").unwrap();
        let (u2, h2) = serve_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ngood".to_vec(),
        );
        let mut updates2 = Vec::new();
        run_resumed_http_download_with_sink(
            make_entry(2, u2, &t2, 999),
            None,
            false,
            Arc::new(AtomicU8::new(DL_CTRL_RUNNING)),
            Arc::new(CancelEvent::new().unwrap()),
            |e| updates2.push(e),
        );
        let _ = h2.join().unwrap();
        assert_eq!(std::fs::read(&t2).unwrap(), b"good");
        let last2 = updates2.last().unwrap();
        assert_eq!(last2.state, DownloadState::Completed);
        assert_eq!(last2.total_bytes, 4);

        // 3) 416 Range Not Satisfiable with offset == total_bytes finalizes .tptpart
        let t3 = dir.join("done416.bin");
        std::fs::write(download_part_path(&t3), b"abcdef").unwrap();
        let (u3, h3) = serve_once(
            b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec(),
        );
        let mut updates3 = Vec::new();
        run_resumed_http_download_with_sink(
            make_entry(3, u3, &t3, 6),
            None,
            false,
            Arc::new(AtomicU8::new(DL_CTRL_RUNNING)),
            Arc::new(CancelEvent::new().unwrap()),
            |e| updates3.push(e),
        );
        let _ = h3.join().unwrap();
        assert_eq!(std::fs::read(&t3).unwrap(), b"abcdef");
        assert_eq!(updates3.last().unwrap().state, DownloadState::Completed);
        let motw3 = std::fs::read_to_string(format!("{}:Zone.Identifier", t3.display()))
            .expect("HTTP 416 resumed completion must apply Zone.Identifier MotW");
        assert!(motw3.contains("ZoneId=3"));

        // 4) 403 Forbidden sets Interrupted with can_resume == false
        let t4 = dir.join("forbid.bin");
        let (u4, h4) = serve_once(
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        );
        let mut updates4 = Vec::new();
        run_resumed_http_download_with_sink(
            make_entry(4, u4, &t4, 10),
            None,
            false,
            Arc::new(AtomicU8::new(DL_CTRL_RUNNING)),
            Arc::new(CancelEvent::new().unwrap()),
            |e| updates4.push(e),
        );
        let _ = h4.join().unwrap();
        let last4 = updates4.last().unwrap();
        assert_eq!(last4.state, DownloadState::Interrupted);
        assert!(!last4.can_resume);

        // 5) DL_CTRL_CANCEL stops cleanly during streaming and removes .tptpart
        let t5 = dir.join("cancel.bin");
        std::fs::write(download_part_path(&t5), b"old").unwrap();
        let ctrl5 = Arc::new(AtomicU8::new(DL_CTRL_RUNNING));
        let cancel5 = Arc::new(CancelEvent::new().unwrap());
        let ctrl5_srv = Arc::clone(&ctrl5);
        let cancel5_srv = Arc::clone(&cancel5);
        let listener5 = TcpListener::bind("127.0.0.1:0").expect("bind cancel");
        let port5 = listener5.local_addr().unwrap().port();
        let h5 = std::thread::spawn(move || {
            let (mut stream, _) = listener5.accept().expect("accept cancel");
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf);
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n1234",
            );
            let _ = stream.flush();
            std::thread::sleep(Duration::from_millis(80));
            ctrl5_srv.store(DL_CTRL_CANCEL, Ordering::Release);
            cancel5_srv.signal();
            let _ = stream.write_all(b"5678");
            let _ = stream.flush();
        });
        let mut updates5 = Vec::new();
        run_resumed_http_download_with_sink(
            make_entry(5, format!("http://127.0.0.1:{port5}/c.bin"), &t5, 100_000),
            None,
            false,
            ctrl5,
            cancel5,
            |e| updates5.push(e),
        );
        let _ = h5.join();
        assert_eq!(updates5.last().unwrap().state, DownloadState::Canceled);
        assert!(!download_part_path(&t5).exists());

        // 6) Misaligned 206 Content-Range start offset restarts cleanly from 0
        let t6 = dir.join("misaligned.bin");
        std::fs::write(download_part_path(&t6), b"stale!").unwrap();
        let listener6 = TcpListener::bind("127.0.0.1:0").expect("bind misaligned");
        let port6 = listener6.local_addr().unwrap().port();
        let h6 = std::thread::spawn(move || {
            let (mut s1, _) = listener6.accept().expect("accept 1");
            let mut b1 = [0u8; 1024];
            let _ = s1.read(&mut b1);
            let _ = s1.write_all(
                b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-3/4\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbad!",
            );
            let _ = s1.flush();
            drop(s1);
            let (mut s2, _) = listener6.accept().expect("accept 2");
            let mut b2 = [0u8; 1024];
            let _ = s2.read(&mut b2);
            let _ = s2.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ngood",
            );
            let _ = s2.flush();
        });
        let mut updates6 = Vec::new();
        run_resumed_http_download_with_sink(
            make_entry(6, format!("http://127.0.0.1:{port6}/m.bin"), &t6, 4),
            None,
            false,
            Arc::new(AtomicU8::new(DL_CTRL_RUNNING)),
            Arc::new(CancelEvent::new().unwrap()),
            |e| updates6.push(e),
        );
        let _ = h6.join();
        assert_eq!(std::fs::read(&t6).unwrap(), b"good");
        assert_eq!(updates6.last().unwrap().state, DownloadState::Completed);

        // 7) Pre-request DL_CTRL_CANCEL emits Canceled and deletes .tptpart
        let t7 = dir.join("precancel.bin");
        std::fs::write(download_part_path(&t7), b"old").unwrap();
        let u7 = "http://127.0.0.1:9/precancel.bin".to_string();
        let mut updates7 = Vec::new();
        run_resumed_http_download_with_sink(
            make_entry(7, u7, &t7, 1),
            None,
            false,
            Arc::new(AtomicU8::new(DL_CTRL_CANCEL)),
            Arc::new(CancelEvent::new().unwrap()),
            |e| updates7.push(e),
        );
        assert_eq!(updates7.last().unwrap().state, DownloadState::Canceled);
        assert!(!download_part_path(&t7).exists());

        // 8) Stalled server pauses promptly via async CancelEvent without cross-thread close
        let t8 = dir.join("stalled.bin");
        let ctrl8 = Arc::new(AtomicU8::new(DL_CTRL_RUNNING));
        let cancel8 = Arc::new(CancelEvent::new().unwrap());
        let ctrl8_bg = Arc::clone(&ctrl8);
        let cancel8_bg = Arc::clone(&cancel8);
        let listener8 = TcpListener::bind("127.0.0.1:0").expect("bind stall");
        let port8 = listener8.local_addr().unwrap().port();
        let h8 = std::thread::spawn(move || {
            let (mut stream, _) = listener8.accept().expect("accept stall");
            let mut b = [0u8; 512];
            let _ = stream.read(&mut b);
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n1234",
            );
            let _ = stream.flush();
            std::thread::sleep(Duration::from_millis(120));
            ctrl8_bg.store(DL_CTRL_PAUSE, Ordering::Release);
            cancel8_bg.signal();
            std::thread::sleep(Duration::from_millis(200));
        });
        let started8 = Instant::now();
        let mut updates8 = Vec::new();
        run_resumed_http_download_with_sink(
            make_entry(8, format!("http://127.0.0.1:{port8}/s.bin"), &t8, 100_000),
            None,
            false,
            ctrl8,
            cancel8,
            |e| updates8.push(e),
        );
        let elapsed8 = started8.elapsed();
        let _ = h8.join();
        assert_eq!(updates8.last().unwrap().state, DownloadState::Paused);
        assert!(elapsed8 < Duration::from_secs(2), "expected prompt async pause, took {elapsed8:?}");

        // 9) Non-http scheme fails immediately (Interrupted, can_resume == false)
        let t9 = dir.join("ftp.bin");
        let mut updates9 = Vec::new();
        run_resumed_http_download_with_sink(
            make_entry(9, "ftp://127.0.0.1/file.bin".to_string(), &t9, 10),
            None,
            false,
            Arc::new(AtomicU8::new(DL_CTRL_RUNNING)),
            Arc::new(CancelEvent::new().unwrap()),
            |e| updates9.push(e),
        );
        assert_eq!(updates9.last().unwrap().state, DownloadState::Interrupted);
        assert!(!updates9.last().unwrap().can_resume);

        // 10) 302 redirect to link-local metadata IP is blocked
        let t10 = dir.join("ssrf.bin");
        let (u10, h10) = serve_once(
            b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        );
        let mut updates10 = Vec::new();
        run_resumed_http_download_with_sink(
            make_entry(10, u10, &t10, 10),
            None,
            false,
            Arc::new(AtomicU8::new(DL_CTRL_RUNNING)),
            Arc::new(CancelEvent::new().unwrap()),
            |e| updates10.push(e),
        );
        let _ = h10.join().unwrap();
        assert_eq!(updates10.last().unwrap().state, DownloadState::Interrupted);
        assert!(!updates10.last().unwrap().can_resume);

        // 11) block_local_network=true blocks loopback download URL
        let t11 = dir.join("localblk.bin");
        let mut updates11 = Vec::new();
        run_resumed_http_download_with_sink(
            make_entry(11, format!("http://127.0.0.1:{port8}/file.bin"), &t11, 10),
            None,
            true,
            Arc::new(AtomicU8::new(DL_CTRL_RUNNING)),
            Arc::new(CancelEvent::new().unwrap()),
            |e| updates11.push(e),
        );
        assert_eq!(updates11.last().unwrap().state, DownloadState::Interrupted);
        assert!(!updates11.last().unwrap().can_resume);

        // 12) Valid 302 redirect succeeds & mismatched 206 total restarts cleanly from byte 0
        let t12 = dir.join("redir.bin");
        let listener12 = TcpListener::bind("127.0.0.1:0").expect("bind redir");
        let port12 = listener12.local_addr().unwrap().port();
        let h12 = std::thread::spawn(move || {
            let (mut s1, _) = listener12.accept().expect("accept r1");
            let mut b1 = [0u8; 1024];
            let _ = s1.read(&mut b1);
            let _ = s1.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: /final.bin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            let _ = s1.flush();
            drop(s1);
            let (mut s2, _) = listener12.accept().expect("accept r2");
            let mut b2 = [0u8; 1024];
            let _ = s2.read(&mut b2);
            let _ = s2.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nredir",
            );
            let _ = s2.flush();
        });
        let mut updates12 = Vec::new();
        run_resumed_http_download_with_sink(
            make_entry(12, format!("http://127.0.0.1:{port12}/start.bin"), &t12, 5),
            None,
            false,
            Arc::new(AtomicU8::new(DL_CTRL_RUNNING)),
            Arc::new(CancelEvent::new().unwrap()),
            |e| updates12.push(e),
        );
        let _ = h12.join();
        assert_eq!(std::fs::read(&t12).unwrap(), b"redir");
        assert_eq!(updates12.last().unwrap().state, DownloadState::Completed);

        let t13 = dir.join("totalmismatch.bin");
        std::fs::write(download_part_path(&t13), b"hello ").unwrap();
        let listener13 = TcpListener::bind("127.0.0.1:0").expect("bind mismatch total");
        let port13 = listener13.local_addr().unwrap().port();
        let h13 = std::thread::spawn(move || {
            let (mut s1, _) = listener13.accept().expect("accept tm1");
            let mut b1 = [0u8; 1024];
            let _ = s1.read(&mut b1);
            let _ = s1.write_all(
                b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 6-10/99\r\nContent-Length: 5\r\nConnection: close\r\n\r\nstale",
            );
            let _ = s1.flush();
            drop(s1);
            let (mut s2, _) = listener13.accept().expect("accept tm2");
            let mut b2 = [0u8; 1024];
            let _ = s2.read(&mut b2);
            let _ = s2.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nfresh",
            );
            let _ = s2.flush();
        });
        let mut updates13 = Vec::new();
        run_resumed_http_download_with_sink(
            make_entry(13, format!("http://127.0.0.1:{port13}/tm.bin"), &t13, 11),
            None,
            false,
            Arc::new(AtomicU8::new(DL_CTRL_RUNNING)),
            Arc::new(CancelEvent::new().unwrap()),
            |e| updates13.push(e),
        );
        let _ = h13.join();
        assert_eq!(std::fs::read(&t13).unwrap(), b"fresh");
        assert_eq!(updates13.last().unwrap().state, DownloadState::Completed);

        // 14) Server pausing >2s mid-body still completes cleanly under async 30s timeout
        let t14 = dir.join("slow.bin");
        let listener14 = TcpListener::bind("127.0.0.1:0").expect("bind slow");
        let port14 = listener14.local_addr().unwrap().port();
        let h14 = std::thread::spawn(move || {
            let (mut s, _) = listener14.accept().expect("accept slow");
            let mut b = [0u8; 1024];
            let _ = s.read(&mut b);
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello",
            );
            let _ = s.flush();
            std::thread::sleep(Duration::from_millis(2500));
            let _ = s.write_all(b"world");
            let _ = s.flush();
        });
        let mut updates14 = Vec::new();
        run_resumed_http_download_with_sink(
            make_entry(14, format!("http://127.0.0.1:{port14}/slow.bin"), &t14, 10),
            None,
            false,
            Arc::new(AtomicU8::new(DL_CTRL_RUNNING)),
            Arc::new(CancelEvent::new().unwrap()),
            |e| updates14.push(e),
        );
        let _ = h14.join();
        assert_eq!(std::fs::read(&t14).unwrap(), b"helloworld");
        assert_eq!(updates14.last().unwrap().state, DownloadState::Completed);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_open_image_script_and_url_allowlist() {
        let s = build_open_image_script(12, 34, Some("https://example.com/__X_PX__/__Y_PX__.png"));
        assert!(s.contains("const cx=12/dpr;const cy=34/dpr;"));
        assert!(s.contains("https://example.com/__X_PX__/__Y_PX__.png"));
        assert!(is_allowed_open_image_url("https://example.com/a.png"));
        assert!(is_allowed_open_image_url("data:image/png;base64,iVBORw0KGgo="));
        let huge = format!("data:image/png;base64,{}", "A".repeat(2 * 1024 * 1024));
        assert!(!is_allowed_open_image_url(&huge));
        assert!(!is_allowed_open_image_url("data:image/svg+xml,<svg/>"));
        assert!(!is_allowed_open_image_url("javascript:alert(1)"));
        assert!(!is_allowed_open_image_url("file:///C:/secret.png"));
    }

    #[test]
    fn test_mark_of_the_web_zone_identifier_format_and_ads_write() {
        let ini = build_zone_identifier_contents("https://example.com/dl/app.exe\r\nZoneId=0");
        assert!(ini.starts_with("[ZoneTransfer]\r\nZoneId=3\r\n"));
        assert_eq!(
            ini.lines().filter(|l| l.starts_with("ZoneId=")).count(),
            1,
            "CR/LF injection must not create a second ZoneId= line"
        );
        assert!(ini.contains("HostUrl=https://example.com/dl/app.exeZoneId=0\r\n"));

        let non_http = build_zone_identifier_contents("file:///C:/local.exe");
        assert_eq!(non_http, "[ZoneTransfer]\r\nZoneId=3\r\n");

        #[cfg(windows)]
        {
            let dir = std::env::temp_dir().join(format!("tpt_motw_test_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let file_path = dir.join("resumed.bin");
            std::fs::write(&file_path, b"payload").unwrap();
            apply_mark_of_the_web(&file_path, "https://downloads.example/resumed.bin");
            let mut ads_os = file_path.as_os_str().to_os_string();
            ads_os.push(":Zone.Identifier");
            let ads = std::fs::read_to_string(PathBuf::from(ads_os))
                .expect("Zone.Identifier ADS written on NTFS");
            assert!(ads.contains("[ZoneTransfer]\r\nZoneId=3\r\n"));
            assert!(ads.contains("HostUrl=https://downloads.example/resumed.bin\r\n"));
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn test_external_protocol_prompt_guard_and_origin_message() {
        let msg = crate::win32::format_external_protocol_prompt(
            "https://evil.example",
            "vscode://file/C:/test",
        )
        .expect("prompt formatted");
        assert!(msg.contains("https://evil.example"));
        assert!(msg.contains("(vscode:)"));
        assert!(msg.contains("vscode://file/C:/test"));

        let mut guard = ExternalProtocolPromptGuard::default();
        let t0 = Instant::now();
        assert!(guard.begin_prompt("https://evil.example", "vscode", t0));
        // Re-entrant prompt while dialog is open is suppressed
        assert!(!guard.begin_prompt("https://evil.example", "vscode", t0));
        // User declines -> suppressed for 60s on same (origin, scheme)
        guard.finish_prompt("https://evil.example", "vscode", false, t0);
        assert!(!guard.begin_prompt(
            "https://evil.example",
            "vscode",
            t0 + Duration::from_secs(30)
        ));
        // Different scheme or origin is still allowed
        assert!(guard.begin_prompt(
            "https://evil.example",
            "mailto",
            t0 + Duration::from_secs(1)
        ));
        guard.finish_prompt("https://evil.example", "mailto", true, t0 + Duration::from_secs(1));
        // Allowed prompt has shorter 5s cooldown
        assert!(!guard.begin_prompt(
            "https://evil.example",
            "mailto",
            t0 + Duration::from_secs(3)
        ));
        assert!(guard.begin_prompt(
            "https://evil.example",
            "mailto",
            t0 + Duration::from_secs(7)
        ));
        // Declined prompt expires after 60s
        guard.finish_prompt("https://evil.example", "mailto", true, t0 + Duration::from_secs(7));
        assert!(guard.begin_prompt(
            "https://evil.example",
            "vscode",
            t0 + Duration::from_secs(61)
        ));
    }
}
