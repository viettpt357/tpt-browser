#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use tao::dpi::{LogicalSize, PhysicalSize};
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy, EventLoopWindowTarget};
use tao::window::{Fullscreen, Window, WindowBuilder, WindowId};
use wry::dpi::{LogicalPosition, LogicalSize as WryLogicalSize, Position, Size};
use wry::{NewWindowResponse, PageLoadEvent, Rect, WebContext, WebView, WebViewBuilder};

use tpt_browser::adblock::ShieldEngine;
use tpt_browser::privacy::FingerprintGuard;
use tpt_browser::storage::{BrowserState, DownloadEntry, DownloadState, HistoryAutoDelete, SavedTab};
use tpt_browser::tab_manager::{
    ActivateOutcome, HistoryTraversalDirection, TabStateMachine, IDLE_HIBERNATE_DURATION,
    MAX_LIVE_BACKGROUND_TABS,
};
use tpt_browser::ui::{
    build_chrome_sync_payload, build_ui_sync_payload, CHROME_COMPACT_HEIGHT, CHROME_HEIGHT,
    CHROME_HTML, DOWNLOADS_HTML, HISTORY_HTML, NEWTAB_HTML,
};
use tpt_browser::url_cleaner::{
    clean_tracking_url, extract_host, is_http_or_https, is_internal_url,
    is_privileged_internal_url, is_safe_navigation_url, resolve_input, resolve_quick_find_url,
    DOWNLOADS_URL, HISTORY_URL, NEWTAB_URL,
};

use wry::WebViewBuilderExtWindows;

const DARK_BG: (u8, u8, u8, u8) = (24, 25, 28, 255);
const BROWSER_ARGS: &str = "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection,WebRtcHideLocalIpsWithMdns,BackForwardCache,SpareRendererForSitePerProcess,Prerender2,OptimizationHints,Translate,AutofillServerCommunication,MediaRouter,DialMediaRouteProvider,InterestCohortFeature,PrivacySandboxSettings4,OptimizationTargetPrediction,SubresourceFilter --disable-blink-features=AutomationControlled --force-webrtc-ip-handling-policy=disable_non_proxied_udp --webrtc-ip-handling-policy=disable_non_proxied_udp --enable-features=CalculateNativeWinOcclusion,IntensiveWakeUpThrottling,QuickIntensiveTimerThrottlingAfterLoading,UseEcoQoSForBackgroundProcess --renderer-process-limit=4 --disable-extensions --disable-default-apps --disable-background-networking --disable-component-update --disable-domain-reliability --disable-breakpad --disable-sync --no-pings --disk-cache-size=33554432 --media-cache-size=16777216 --enable-gpu-rasterization --enable-zero-copy";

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

fn apply_embedded_window_icon(window: &Window) {
    use tao::platform::windows::WindowExtWindows;
    const IMAGE_ICON: u32 = 1;
    const LR_SHARED: u32 = 0x0000_8000;
    const LR_DEFAULTSIZE: u32 = 0x0000_0040;
    const WM_SETICON: u32 = 0x0080;
    const ICON_SMALL: usize = 0;
    const ICON_BIG: usize = 1;
    extern "system" {
        fn GetModuleHandleW(module_name: *const u16) -> isize;
        fn LoadImageW(
            hinst: isize,
            name: *const u16,
            img_type: u32,
            cx: i32,
            cy: i32,
            fu_load: u32,
        ) -> isize;
        fn SendMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
    }
    let hwnd = window.hwnd();
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        if hinst == 0 {
            return;
        }
        // Resource ID 1 matches `1 ICON "icon.ico"` in src/ui/app.rc.
        let res_id = 1usize as *const u16;
        let big = LoadImageW(hinst, res_id, IMAGE_ICON, 32, 32, LR_SHARED);
        if big != 0 {
            SendMessageW(hwnd, WM_SETICON, ICON_BIG, big);
        }
        let small = LoadImageW(hinst, res_id, IMAGE_ICON, 16, 16, LR_DEFAULTSIZE | LR_SHARED);
        if small != 0 {
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL, small);
        }
    }
}

fn ensure_parent_clip_children(window: &Window) {
    use tao::platform::windows::WindowExtWindows;
    const GWL_STYLE: i32 = -16;
    const WS_CLIPCHILDREN: isize = 0x0200_0000;
    const WS_CLIPSIBLINGS: isize = 0x0400_0000;
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_BORDER_COLOR: u32 = 34;
    const DWMWA_COLOR_NONE: u32 = 0xFFFF_FFFE;
    extern "system" {
        fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
        fn SetWindowLongPtrW(hwnd: isize, index: i32, new_long: isize) -> isize;
    }
    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: isize,
            dw_attribute: u32,
            pv_attribute: *const std::ffi::c_void,
            cb_attribute: u32,
        ) -> i32;
    }
    let hwnd = window.hwnd();
    unsafe {
        let style = GetWindowLongPtrW(hwnd, GWL_STYLE);
        let target = style | WS_CLIPCHILDREN | WS_CLIPSIBLINGS;
        if style != target {
            SetWindowLongPtrW(hwnd, GWL_STYLE, target);
        }
        let dark_mode: i32 = 1;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&dark_mode as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        );
        let border_none: u32 = DWMWA_COLOR_NONE;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            (&border_none as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
    }
}

fn install_maximized_border_fix(window: &Window) {
    use tao::platform::windows::WindowExtWindows;

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct WinRect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }
    #[repr(C)]
    struct NccalcsizeParams {
        rgrc: [WinRect; 3],
        lppos: *mut std::ffi::c_void,
    }
    #[repr(C)]
    struct MonitorInfo {
        cb_size: u32,
        rc_monitor: WinRect,
        rc_work: WinRect,
        dw_flags: u32,
    }
    #[repr(C)]
    struct AppBarData {
        cb_size: u32,
        hwnd: isize,
        u_callback_message: u32,
        u_edge: u32,
        rc: WinRect,
        l_param: isize,
    }

    const WM_NCCALCSIZE: u32 = 0x0083;
    const MONITOR_DEFAULTTONEAREST: u32 = 2;
    const ABM_GETAUTOHIDEBAR: u32 = 0x0000_0007;
    const ABE_LEFT: u32 = 0;
    const ABE_TOP: u32 = 1;
    const ABE_RIGHT: u32 = 2;
    const ABE_BOTTOM: u32 = 3;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;

    extern "system" {
        fn IsZoomed(hwnd: isize) -> i32;
        fn MonitorFromRect(lprc: *const WinRect, dw_flags: u32) -> isize;
        fn GetMonitorInfoW(hmonitor: isize, lpmi: *mut MonitorInfo) -> i32;
        fn SetWindowPos(
            hwnd: isize,
            hwnd_insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> i32;
    }
    #[link(name = "shell32")]
    extern "system" {
        fn SHAppBarMessage(dw_message: u32, p_data: *mut AppBarData) -> usize;
    }
    #[link(name = "comctl32")]
    extern "system" {
        fn SetWindowSubclass(
            hwnd: isize,
            pfn_subclass: unsafe extern "system" fn(
                isize,
                u32,
                usize,
                isize,
                usize,
                usize,
            ) -> isize,
            uid_subclass: usize,
            dw_ref_data: usize,
        ) -> i32;
        fn DefSubclassProc(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
    }

    unsafe extern "system" fn subclass_proc(
        hwnd: isize,
        msg: u32,
        wparam: usize,
        lparam: isize,
        _uid_subclass: usize,
        _dw_ref_data: usize,
    ) -> isize {
        if msg == WM_NCCALCSIZE && wparam != 0 && IsZoomed(hwnd) != 0 {
            let params = &mut *(lparam as *mut NccalcsizeParams);
            let hmon = MonitorFromRect(&params.rgrc[0], MONITOR_DEFAULTTONEAREST);
            let mut mi = MonitorInfo {
                cb_size: std::mem::size_of::<MonitorInfo>() as u32,
                rc_monitor: WinRect::default(),
                rc_work: WinRect::default(),
                dw_flags: 0,
            };
            if GetMonitorInfoW(hmon, &mut mi) != 0 {
                let mut rect = mi.rc_work;
                let has_autohide = |edge: u32| -> bool {
                    let mut abd = AppBarData {
                        cb_size: std::mem::size_of::<AppBarData>() as u32,
                        hwnd: 0,
                        u_callback_message: 0,
                        u_edge: edge,
                        rc: WinRect::default(),
                        l_param: 0,
                    };
                    SHAppBarMessage(ABM_GETAUTOHIDEBAR, &mut abd) != 0
                };
                if has_autohide(ABE_BOTTOM) {
                    rect.bottom -= 1;
                }
                if has_autohide(ABE_LEFT) {
                    rect.left += 1;
                }
                if has_autohide(ABE_TOP) {
                    rect.top += 1;
                }
                if has_autohide(ABE_RIGHT) {
                    rect.right -= 1;
                }
                params.rgrc[0] = rect;
                return 0;
            }
        }
        DefSubclassProc(hwnd, msg, wparam, lparam)
    }

    let hwnd = window.hwnd();
    unsafe {
        SetWindowSubclass(hwnd, subclass_proc, 1, 0);
        SetWindowPos(
            hwnd,
            0,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
        );
    }
}

fn is_non_default_desktop() -> bool {
    const UOI_NAME: i32 = 2;
    extern "system" {
        fn GetCurrentThreadId() -> u32;
        fn GetThreadDesktop(thread_id: u32) -> isize;
        fn GetUserObjectInformationW(
            obj: isize,
            index: i32,
            info: *mut u16,
            len: u32,
            needed: *mut u32,
        ) -> i32;
    }
    unsafe {
        let desk = GetThreadDesktop(GetCurrentThreadId());
        if desk == 0 {
            return false;
        }
        let mut buf = [0u16; 128];
        let mut needed = 0u32;
        let ok = GetUserObjectInformationW(
            desk,
            UOI_NAME,
            buf.as_mut_ptr(),
            (buf.len() * 2) as u32,
            &mut needed,
        );
        if ok == 0 {
            return false;
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let name = String::from_utf16_lossy(&buf[..len]);
        !name.eq_ignore_ascii_case("Default")
    }
}



#[cfg(target_os = "windows")]
fn apply_core_security_settings(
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

#[cfg(target_os = "windows")]
fn harden_chrome_webview(wv: &WebView) {
    use wry::WebViewExtWindows;

    if let Ok(core) = unsafe { wv.controller().CoreWebView2() } {
        if let Some(settings) = apply_core_security_settings(&core, false, false) {
            let _ = unsafe { settings.SetAreDefaultContextMenusEnabled(false) };
            let _ = unsafe { settings.SetAreDevToolsEnabled(false) };
        }
        let _ = cached_client_hints(&core);
    }
}

fn harden_internal_webview(wv: &WebView) {
    use wry::WebViewExtWindows;

    if let Ok(core) = unsafe { wv.controller().CoreWebView2() } {
        if let Some(settings) = apply_core_security_settings(&core, true, false) {
            let _ = unsafe { settings.SetAreDevToolsEnabled(false) };
        }
    }
}

fn is_webview_playing_audio(wv: &WebView) -> bool {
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

fn suspend_background_webview(wv: &WebView) {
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

fn set_webview_memory_level(wv: &WebView, low: bool) {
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

fn trim_process_working_set() {
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn K32EmptyWorkingSet(process: isize) -> i32;
    }
    unsafe {
        let _ = K32EmptyWorkingSet(GetCurrentProcess());
    }
}

static CACHED_CLIENT_HINTS: OnceLock<(String, String)> = OnceLock::new();

fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((bytes.len() + 2) / 3 * 4);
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

#[cfg(target_os = "windows")]
fn cached_client_hints(
    core: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2,
) -> &'static (String, String) {
    use webview2_com::CallDevToolsProtocolMethodCompletedHandler;
    use windows_core::HSTRING;

    CACHED_CLIENT_HINTS.get_or_init(|| {
        let version_json = std::rc::Rc::new(std::cell::RefCell::new(String::new()));
        let version_json_out = std::rc::Rc::clone(&version_json);
        let core_ver = core.clone();
        let _ = CallDevToolsProtocolMethodCompletedHandler::wait_for_async_operation(
            Box::new(move |handler| unsafe {
                core_ver
                    .CallDevToolsProtocolMethod(
                        &HSTRING::from("Browser.getVersion"),
                        &HSTRING::from("{}"),
                        &handler,
                    )
                    .map_err(Into::into)
            }),
            Box::new(move |e, json| {
                *version_json_out.borrow_mut() = json;
                e
            }),
        );
        let (major, full_ver) = parse_chromium_version(&version_json.borrow());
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
    })
}

#[cfg(target_os = "windows")]
fn configure_webview_client_hints(wv: &WebView) {
    use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Settings2;
    use webview2_com::CallDevToolsProtocolMethodCompletedHandler;
    use windows_core::{Interface, HSTRING};
    use wry::WebViewExtWindows;

    let Ok(core) = (unsafe { wv.controller().CoreWebView2() }) else {
        return;
    };

    let (ua, cdp_params) = cached_client_hints(&core);

    if let Some(settings) = apply_core_security_settings(&core, true, true) {
        if let Ok(settings2) = settings.cast::<ICoreWebView2Settings2>() {
            let _ = unsafe { settings2.SetUserAgent(&HSTRING::from(ua.as_str())) };
        }
    }

    // Apply UA + Client Hints without enabling DevTools Network domain buffering (~100MB/tab overhead)
    for method in ["Emulation.setUserAgentOverride", "Network.setUserAgentOverride"] {
        let core_clone = core.clone();
        let method_hs = HSTRING::from(method);
        let params_hs = HSTRING::from(cdp_params.as_str());
        let _ = CallDevToolsProtocolMethodCompletedHandler::wait_for_async_operation(
            Box::new(move |handler| unsafe {
                core_clone
                    .CallDevToolsProtocolMethod(&method_hs, &params_hs, &handler)
                    .map_err(Into::into)
            }),
            Box::new(|e, _| e),
        );
    }
}

fn install_native_adblocker(
    wv: &WebView,
    window_id: WindowId,
    tab_id: u64,
    shield: Arc<ShieldEngine>,
    state: Arc<RwLock<BrowserState>>,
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

        if let Some(ref host) = tab_host {
            if matches!(
                host.as_str(),
                "accounts.google.com"
                    | "myaccount.google.com"
                    | "ogs.google.com"
                    | "accounts.youtube.com"
            ) {
                return Ok(());
            }
        }

        let blocked = state
            .read()
            .map(|s| shield.should_block_url(&uri, tab_host.as_deref(), &s.disabled_shield_hosts))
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

fn install_history_listener(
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

fn try_webview_history_step(wv: &WebView, dir: HistoryTraversalDirection) -> bool {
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

fn install_favicon_listener(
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
            let mut png = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let mut read = 0u32;
                let hr = unsafe { stream.Read(buf.as_mut_ptr().cast(), buf.len() as u32, Some(&mut read)) };
                if hr.is_err() || read == 0 {
                    break;
                }
                if png.len() + read as usize > 16_384 {
                    png.clear();
                    break;
                }
                png.extend_from_slice(&buf[..read as usize]);
            }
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

static NEXT_DOWNLOAD_ID: AtomicU64 = AtomicU64::new(1);

fn format_interrupt_reason_code(code: i32) -> &'static str {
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

#[cfg(target_os = "windows")]
thread_local! {
    static DOWNLOAD_OPS: RefCell<
        HashMap<u64, (WindowId, webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2DownloadOperation)>,
    > = RefCell::new(HashMap::new());
}

#[cfg(target_os = "windows")]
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
                let smoothed = if tracker.smoothed_speed == 0 {
                    inst
                } else {
                    (tracker.smoothed_speed * 3 + inst) / 4
                };
                tracker.smoothed_speed = smoothed;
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

#[cfg(target_os = "windows")]
fn install_native_downloads(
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
    use windows_core::{HSTRING, Interface, PWSTR};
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
        let path_str = if let Some(dir) = custom_dir {
            if let Some(target_path) =
                BrowserState::resolve_unique_download_path(Path::new(&dir), &filename)
            {
                if let Some(target_s) = target_path.to_str() {
                    let htarget = HSTRING::from(target_s);
                    if unsafe { args.SetResultFilePath(&htarget) }.is_ok() {
                        if let Some(name) = target_path.file_name().and_then(|n| n.to_str()) {
                            filename = name.to_string();
                        }
                        target_s.to_string()
                    } else {
                        default_path_str
                    }
                } else {
                    default_path_str
                }
            } else {
                default_path_str
            }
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
            path: path_str,
            filename,
            started_at_unix: BrowserState::now_unix(),
            last_emit_at: now,
            last_emit_pct: -1,
            speed_sample_at: now,
            speed_sample_bytes: 0,
            smoothed_speed: 0,
        }));

        DOWNLOAD_OPS.with(|ops| {
            ops.borrow_mut().insert(id, (window_id, op.clone()));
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

fn pause_download_op(id: u64) -> bool {
    DOWNLOAD_OPS.with(|ops| {
        ops.borrow()
            .get(&id)
            .is_some_and(|(_, op)| unsafe { op.Pause() }.is_ok())
    })
}

fn resume_download_op(id: u64) -> bool {
    DOWNLOAD_OPS.with(|ops| {
        ops.borrow()
            .get(&id)
            .is_some_and(|(_, op)| unsafe { op.Resume() }.is_ok())
    })
}

fn cancel_download_op(id: u64) -> bool {
    DOWNLOAD_OPS.with(|ops| {
        ops.borrow()
            .get(&id)
            .is_some_and(|(_, op)| unsafe { op.Cancel() }.is_ok())
    })
}

fn cleanup_window_download_ops(window_id: WindowId) {
    DOWNLOAD_OPS.with(|ops| {
        ops.borrow_mut().retain(|_, (wid, _)| *wid != window_id);
    });
}

fn shell_open_path(path: &Path) {
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows_core::{w, HSTRING};

    let Some(raw) = path.to_str() else {
        return;
    };
    if raw.is_empty() || raw.chars().any(|c| c.is_control()) {
        return;
    }
    let hpath = HSTRING::from(raw);
    unsafe {
        let _ = ShellExecuteW(None, w!("open"), &hpath, None, None, SW_SHOWNORMAL);
    }
}

fn reveal_file_in_explorer(path: &Path) {
    use std::os::windows::process::CommandExt;

    if !path.is_file() {
        return;
    }
    let Some(raw) = path.to_str() else {
        return;
    };
    if raw.contains('"') || raw.chars().any(|c| c.is_control()) {
        return;
    }
    let _ = std::process::Command::new("explorer.exe")
        .raw_arg(format!("/select,\"{raw}\""))
        .spawn();
}

fn user_downloads_dir() -> Option<PathBuf> {
    use windows::Win32::UI::Shell::{FOLDERID_Downloads, SHGetKnownFolderPath, KNOWN_FOLDER_FLAG};

    if let Ok(pwstr) = unsafe { SHGetKnownFolderPath(&FOLDERID_Downloads, KNOWN_FOLDER_FLAG(0), None) }
    {
        if !pwstr.is_null() {
            let p = PathBuf::from(webview2_com::take_pwstr(pwstr));
            if p.is_dir() {
                return Some(p);
            }
        }
    }
    std::env::var_os("USERPROFILE")
        .map(|home| PathBuf::from(home).join("Downloads"))
        .filter(|p| p.is_dir())
}

fn pick_folder_dialog() -> Option<String> {
    use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
    use windows::Win32::UI::Shell::{
        FileOpenDialog, IFileOpenDialog, FOS_FORCEFILESYSTEM, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS,
        SIGDN_FILESYSPATH,
    };

    unsafe {
        let dialog: IFileOpenDialog =
            CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).ok()?;
        let opts = dialog.GetOptions().ok()?;
        dialog
            .SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST)
            .ok()?;
        if dialog.Show(None).is_err() {
            return None;
        }
        let item = dialog.GetResult().ok()?;
        let pwstr = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
        if pwstr.is_null() {
            return None;
        }
        let chosen = webview2_com::take_pwstr(pwstr);
        (!chosen.is_empty() && Path::new(&chosen).is_dir()).then_some(chosen)
    }
}

fn match_browser_shortcut(vk: u32, ctrl: bool, alt: bool, shift: bool) -> Option<&'static str> {
    if ctrl && !alt {
        match vk {
            0x54 if shift => Some("reopen_closed_tab"), // Ctrl+Shift+T
            0x54 => Some("new_tab"),                    // Ctrl+T
            0x4E if shift => Some("new_incognito_window"), // Ctrl+Shift+N
            0x57 => Some("close_tab"),                  // Ctrl+W
            0x4C => Some("focus_address"),              // Ctrl+L
            0x46 => Some("find_in_page"),               // Ctrl+F
            0x52 => Some("reload"),                     // Ctrl+R
            0x44 => Some("toggle_bookmark"),            // Ctrl+D
            0x48 => Some("open_history"),               // Ctrl+H
            0x4A if !shift => Some("open_downloads"),   // Ctrl+J
            0x49 if shift => Some("toggle_devtools"),   // Ctrl+Shift+I
            0x30 | 0x60 => Some("zoom_reset"),          // Ctrl+0
            0xBB | 0x6B => Some("zoom_in"),             // Ctrl++
            0xBD | 0x6D => Some("zoom_out"),            // Ctrl+-
            0x09 => Some(if shift { "prev_tab" } else { "next_tab" }), // Tab
            0x31 | 0x61 if !shift => Some("tab_1"),
            0x32 | 0x62 if !shift => Some("tab_2"),
            0x33 | 0x63 if !shift => Some("tab_3"),
            0x34 | 0x64 if !shift => Some("tab_4"),
            0x35 | 0x65 if !shift => Some("tab_5"),
            0x36 | 0x66 if !shift => Some("tab_6"),
            0x37 | 0x67 if !shift => Some("tab_7"),
            0x38 | 0x68 if !shift => Some("tab_8"),
            0x39 | 0x69 if !shift => Some("tab_9"),
            _ => None,
        }
    } else if alt && !ctrl {
        match vk {
            0x53 => Some("sleep_background"), // S
            0x25 => Some("back"),             // Left
            0x27 => Some("forward"),          // Right
            _ => None,
        }
    } else {
        match vk {
            0x74 => Some("reload"),            // F5
            0x7A => Some("toggle_fullscreen"), // F11
            0x7B => Some("toggle_devtools"),   // F12
            _ => None,
        }
    }
}

fn install_native_shortcuts(wv: &WebView, window_id: WindowId, proxy: EventLoopProxy<UserEvent>) {
    use webview2_com::AcceleratorKeyPressedEventHandler;
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        COREWEBVIEW2_KEY_EVENT_KIND_KEY_DOWN, COREWEBVIEW2_KEY_EVENT_KIND_SYSTEM_KEY_DOWN,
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
        if kind != COREWEBVIEW2_KEY_EVENT_KIND_KEY_DOWN
            && kind != COREWEBVIEW2_KEY_EVENT_KIND_SYSTEM_KEY_DOWN
        {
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
            let _ = proxy.send_event(UserEvent::Window {
                window_id,
                kind: WindowEventKind::Shortcut {
                    action: action.to_string(),
                },
            });
        }
        Ok(())
    }));
    let _ = unsafe { wv.controller().add_AcceleratorKeyPressed(&handler, &mut token) };
}

#[derive(Debug, Clone)]
enum WindowEventKind {
    IpcMessage {
        source_tab_id: Option<u64>,
        raw: String,
    },
    TitleChanged {
        tab_id: u64,
        title: String,
    },
    TabUrlChanged {
        tab_id: u64,
        url: String,
    },
    NavigateCleaned {
        tab_id: u64,
        clean_url: String,
    },
    PageLoadChanged {
        tab_id: u64,
        loading: bool,
    },
    FaviconChanged {
        tab_id: u64,
        data_url: Option<String>,
    },
    DownloadUpdated {
        entry: DownloadEntry,
    },
    OpenPopupInNewTab {
        url: String,
    },
    AdBlocked {
        tab_id: u64,
    },
    Shortcut {
        action: String,
    },
    ForceNavigateTab {
        tab_id: u64,
        url: String,
    },
    HistoryChanged {
        tab_id: u64,
        url: Option<String>,
        can_go_back: bool,
        can_go_forward: bool,
    },
    CloseWindow,
}

#[derive(Debug, Clone)]
enum UserEvent {
    Window {
        window_id: WindowId,
        kind: WindowEventKind,
    },
    OpenIncognitoWindow,
    AutoHibernateTick,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IpcCommand {
    ChromeReady,
    NewtabReady,
    Navigate {
        input: String,
    },
    NewTab,
    QuickFindTab {
        input: String,
    },
    NewIncognitoWindow,
    ReopenClosedTab,
    SelectTab {
        id: u64,
    },
    CloseTab {
        id: u64,
    },
    SleepTab {
        id: u64,
    },
    SleepBackground,
    TogglePin {
        id: u64,
    },
    MoveTab {
        id: u64,
        to_index: usize,
    },
    ToggleShield,
    ToggleBookmark,
    OpenHistory,
    OpenDownloads,
    ClearHistory,
    DeleteHistoryItem {
        url: String,
    },
    SetHistoryAutoDelete {
        policy: HistoryAutoDelete,
    },
    PauseDownload {
        id: u64,
    },
    ResumeDownload {
        id: u64,
    },
    CancelDownload {
        id: u64,
    },
    OpenDownload {
        id: u64,
    },
    RevealDownload {
        id: u64,
    },
    OpenDownloadsFolder,
    PickDownloadsFolder,
    ResetDownloadsFolder,
    RemoveDownload {
        id: u64,
    },
    ClearDownloads,
    FindInPage {
        query: String,
        #[serde(default = "default_find_forward")]
        forward: bool,
    },
    ZoomReset,
    DismissDownload,
    Back,
    Forward,
    Reload,
    WindowMinimize,
    WindowMaximize,
    WindowClose,
    DragWindow,
    OpenBackgroundTab {
        url: String,
    },
    SetFullscreen {
        fullscreen: bool,
    },
    Shortcut {
        action: String,
    },
    PageMeta {
        #[serde(default)]
        title: String,
        #[serde(default)]
        url: String,
    },
}

fn default_find_forward() -> bool {
    true
}

pub fn parse_ipc_command(raw: &str) -> Option<IpcCommand> {
    if raw.len() > 16_384 {
        return None;
    }
    serde_json::from_str::<IpcCommand>(raw.trim()).ok()
}

pub fn is_ipc_command_allowed(
    cmd: &IpcCommand,
    source_tab_id: Option<u64>,
    is_source_internal_tab: bool,
) -> bool {
    match source_tab_id {
        // Trusted top chrome bar WebView can execute all UI commands
        None => true,
        // Internal velo://newtab, velo://history, and velo://downloads WebViews
        Some(_) if is_source_internal_tab => matches!(
            cmd,
            IpcCommand::NewtabReady
                | IpcCommand::Navigate { .. }
                | IpcCommand::SleepBackground
                | IpcCommand::ClearHistory
                | IpcCommand::DeleteHistoryItem { .. }
                | IpcCommand::SetHistoryAutoDelete { .. }
                | IpcCommand::PauseDownload { .. }
                | IpcCommand::ResumeDownload { .. }
                | IpcCommand::CancelDownload { .. }
                | IpcCommand::OpenDownload { .. }
                | IpcCommand::RevealDownload { .. }
                | IpcCommand::OpenDownloadsFolder
                | IpcCommand::PickDownloadsFolder
                | IpcCommand::ResetDownloadsFolder
                | IpcCommand::RemoveDownload { .. }
                | IpcCommand::ClearDownloads
                | IpcCommand::Shortcut { .. }
                | IpcCommand::PageMeta { .. }
        ),
        // External web content WebViews are strictly sandboxed to telemetry/meta/background-link/fullscreen
        Some(_) => matches!(
            cmd,
            IpcCommand::PageMeta { .. }
                | IpcCommand::OpenBackgroundTab { .. }
                | IpcCommand::SetFullscreen { .. }
        ),
    }
}

fn sanitize_tab_title(title: &str) -> String {
    title
        .chars()
        .filter(|c| !c.is_control())
        .take(160)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Validates and sanitizes `page_meta` IPC reports from content WebViews so an untrusted
/// site cannot spoof cross-origin URLs in the address bar or poison browsing history.
pub fn validate_page_meta_update(
    current_tab_url: &str,
    reported_url: &str,
    reported_title: &str,
) -> (Option<String>, Option<String>) {
    if is_internal_url(current_tab_url) {
        return (None, None);
    }
    let clean_title = sanitize_tab_title(reported_title);
    let title_opt = if clean_title.is_empty() {
        None
    } else {
        Some(clean_title)
    };
    let current_host = extract_host(current_tab_url);
    let url_opt = if is_http_or_https(reported_url) {
        let cleaned = clean_tracking_url(reported_url);
        if current_host.is_some() && extract_host(&cleaned) == current_host {
            Some(cleaned)
        } else {
            None
        }
    } else {
        None
    };
    (title_opt, url_opt)
}

pub fn generate_session_seed() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    let pid = std::process::id() as u64;
    nanos ^ (pid.rotate_left(17)) ^ 0xA5A5_5A5A_F0F0_0F0F
}

pub fn should_block_navigation(
    shield: &ShieldEngine,
    nav_url: &str,
    tab_host: Option<&str>,
    disabled_hosts: &std::collections::HashSet<String>,
) -> bool {
    let target_host = extract_host(nav_url);
    if ShieldEngine::is_host_disabled(tab_host, disabled_hosts)
        || ShieldEngine::is_host_disabled(target_host.as_deref(), disabled_hosts)
    {
        return false;
    }
    shield.should_block_url(nav_url, tab_host, disabled_hosts)
}

pub fn should_reuse_existing_webview(
    old_url: &str,
    new_url: &str,
    old_shield: bool,
    new_shield: bool,
    has_webview: bool,
) -> bool {
    has_webview
        && !is_internal_url(old_url)
        && !is_internal_url(new_url)
        && old_shield == new_shield
}

/// Real client-area size of the parent window in physical pixels.
/// `tao::Window::inner_size()` subtracts the 1px "undecorated shadow" inset, which left an
/// uncovered strip on the right/bottom edges; children must cover the full client rect.
fn client_size_px(window: &Window) -> (i32, i32) {
    use tao::platform::windows::WindowExtWindows;
    #[repr(C)]
    struct WinRect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }
    extern "system" {
        fn GetClientRect(hwnd: isize, rect: *mut WinRect) -> i32;
    }
    let mut rc = WinRect { left: 0, top: 0, right: 0, bottom: 0 };
    if unsafe { GetClientRect(window.hwnd() as isize, &mut rc) } != 0 {
        ((rc.right - rc.left).max(0), (rc.bottom - rc.top).max(0))
    } else {
        let s: PhysicalSize<u32> = window.inner_size();
        (s.width as i32, s.height as i32)
    }
}

fn chrome_height_px(window: &Window, show_bookmarks_bar: bool) -> i32 {
    let logical_h = if show_bookmarks_bar {
        CHROME_HEIGHT
    } else {
        CHROME_COMPACT_HEIGHT
    };
    (logical_h * window.scale_factor()).round() as i32
}

fn physical_rect(x: i32, y: i32, w: i32, h: i32) -> Rect {
    Rect {
        position: Position::Physical(wry::dpi::PhysicalPosition::new(x, y)),
        size: Size::Physical(wry::dpi::PhysicalSize::new(w.max(1) as u32, h.max(1) as u32)),
    }
}

fn compute_chrome_rect(window: &Window, show_bookmarks_bar: bool) -> Rect {
    let (w, _) = client_size_px(window);
    physical_rect(0, 0, w, chrome_height_px(window, show_bookmarks_bar))
}

fn compute_content_rect(window: &Window, is_fullscreen: bool, show_bookmarks_bar: bool) -> Rect {
    let (w, h) = client_size_px(window);
    let top = if is_fullscreen {
        0
    } else {
        chrome_height_px(window, show_bookmarks_bar)
    };
    physical_rect(0, top, w, h - top)
}

static NEXT_INCOGNITO_DIR_ID: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct BrowserController {
    window: Window,
    proxy: EventLoopProxy<UserEvent>,
    web_context: WebContext,
    chrome_webview: WebView,
    content_webviews: HashMap<u64, WebView>,
    tabs: TabStateMachine,
    state: Arc<RwLock<BrowserState>>,
    shield: Arc<ShieldEngine>,
    session_seed: u64,
    is_fullscreen: bool,
    is_incognito: bool,
    incognito_downloads: Vec<DownloadEntry>,
    dismissed_download_id: Option<u64>,
    session_download_ids: HashSet<u64>,
    last_adblock_sync: Instant,
    // Keep last so child WebViews and WebContext drop before deleting the temporary profile dir.
    _incognito_dir_guard: Option<TempDirGuard>,
}

impl BrowserController {
    fn new_webview_builder<'a>(
        web_context: &'a mut WebContext,
        is_incognito: bool,
    ) -> WebViewBuilder<'a> {
        let builder = WebViewBuilder::new_with_web_context(web_context);
        if is_incognito {
            builder.with_incognito(true)
        } else {
            builder
        }
    }

    fn new(
        window: Window,
        proxy: EventLoopProxy<UserEvent>,
        state: Arc<RwLock<BrowserState>>,
        shield: Arc<ShieldEngine>,
        is_incognito: bool,
        restored_tabs: &[SavedTab],
        initial_url: Option<&str>,
    ) -> Result<Self, wry::Error> {
        window.set_background_color(Some(DARK_BG));
        apply_embedded_window_icon(&window);
        ensure_parent_clip_children(&window);
        install_maximized_border_fix(&window);

        let window_id = window.id();
        let (mut web_context, _incognito_dir_guard) = if is_incognito {
            let id = NEXT_INCOGNITO_DIR_ID.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join("TptBrowser")
                .join(format!("incognito_{}_{}", std::process::id(), id));
            let _ = std::fs::create_dir_all(&dir);
            (WebContext::new(Some(dir.clone())), Some(TempDirGuard(dir)))
        } else {
            let profile_dir = if is_non_default_desktop() {
                BrowserState::app_data_dir().join("profile_sandbox")
            } else {
                BrowserState::profile_dir()
            };
            let _ = std::fs::create_dir_all(&profile_dir);
            (WebContext::new(Some(profile_dir)), None)
        };

        let chrome_rect = compute_chrome_rect(&window, true);
        let chrome_proxy = proxy.clone();
        let allow_chrome_html = Arc::new(AtomicBool::new(true));
        let chrome_webview = Self::new_webview_builder(&mut web_context, is_incognito)
            .with_bounds(chrome_rect)
            .with_background_color(DARK_BG)
            .with_additional_browser_args(BROWSER_ARGS)
            .with_devtools(false)
            .with_html(CHROME_HTML)
            .with_navigation_handler(move |url| {
                let u = url.trim();
                if u.eq_ignore_ascii_case("about:blank") {
                    return true;
                }
                u.starts_with("data:text/html")
                    && allow_chrome_html.swap(false, Ordering::SeqCst)
            })
            .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
            .with_ipc_handler(move |req| {
                let _ = chrome_proxy.send_event(UserEvent::Window {
                    window_id,
                    kind: WindowEventKind::IpcMessage {
                        source_tab_id: None,
                        raw: req.body().clone(),
                    },
                });
            })
            .build_as_child(&window)?;
        harden_chrome_webview(&chrome_webview);
        install_native_shortcuts(&chrome_webview, window_id, proxy.clone());

        let mut tabs = TabStateMachine::new();
        if !is_incognito && !restored_tabs.is_empty() {
            let first = &restored_tabs[0];
            let first_id = tabs.active_tab_id();
            tabs.update_tab_meta(
                first_id,
                (!first.title.trim().is_empty()).then(|| first.title.clone()),
                Some(first.url.clone()),
            );
            if first.pinned {
                tabs.toggle_pin(first_id);
            }
            for saved in &restored_tabs[1..] {
                tabs.new_restored_tab(&saved.url, &saved.title, saved.pinned, false);
            }
            if let Some(arg_url) = initial_url {
                let resolved = resolve_input(arg_url);
                tabs.new_tab(&resolved);
            }
        } else if let Some(arg_url) = initial_url {
            let initial_tab_id = tabs.active_tab_id();
            let resolved = resolve_input(arg_url);
            tabs.update_tab_meta(initial_tab_id, None, Some(resolved));
        }

        let mut controller = Self {
            window,
            proxy,
            web_context,
            chrome_webview,
            content_webviews: HashMap::new(),
            tabs,
            state,
            shield,
            session_seed: generate_session_seed(),
            is_fullscreen: false,
            is_incognito,
            incognito_downloads: Vec::new(),
            dismissed_download_id: None,
            session_download_ids: HashSet::new(),
            last_adblock_sync: Instant::now() - Duration::from_secs(1),
            _incognito_dir_guard,
        };

        let active_id = controller.tabs.active_tab_id();
        controller.spawn_or_rebuild_tab_webview(active_id);
        controller.sync_ui();
        controller.window.set_visible(true);
        controller.window.set_maximized(true);
        controller.update_visibility_and_bounds();
        ensure_parent_clip_children(&controller.window);
        controller.window.set_focus();

        Ok(controller)
    }

    fn spawn_or_rebuild_tab_webview(&mut self, tab_id: u64) {
        // Drop any previous WebView for this tab and evict excess background WebViews before creating a new one
        self.content_webviews.remove(&tab_id);
        self.tabs.reset_webview_history(tab_id);
        self.enforce_live_tab_cap();

        let Some(tab_info) = self.tabs.get_tab(tab_id).cloned() else {
            return;
        };

        let shield_enabled = self
            .state
            .read()
            .map(|s| s.is_shield_enabled_for_url(&tab_info.url))
            .unwrap_or(true);

        let init_script = format!(
            "{}\n{}",
            self.shield.build_shield_script(shield_enabled),
            FingerprintGuard::build_init_script(self.session_seed)
        );

        let window_id = self.window.id();
        let ipc_proxy = self.proxy.clone();
        let title_proxy = self.proxy.clone();
        let nav_proxy = self.proxy.clone();
        let popup_proxy = self.proxy.clone();
        let load_proxy = self.proxy.clone();

        let nav_shield = Arc::clone(&self.shield);
        let popup_shield = Arc::clone(&self.shield);
        let nav_state = Arc::clone(&self.state);
        let popup_state = Arc::clone(&self.state);

        let live_host = Arc::new(Mutex::new(extract_host(&tab_info.url)));
        let nav_live_host = Arc::clone(&live_host);
        let popup_live_host = Arc::clone(&live_host);

        let is_internal_tab = is_internal_url(&tab_info.url);
        let allow_initial_data = Arc::new(AtomicBool::new(is_internal_tab));

        let is_active = self.tabs.active_tab_id() == tab_id;
        let rect = compute_content_rect(&self.window, self.is_fullscreen, self.show_bookmarks_bar());
        self.tabs.set_loading(tab_id, !is_internal_tab);

        let mut builder = Self::new_webview_builder(&mut self.web_context, self.is_incognito)
            .with_bounds(rect)
            .with_background_color(DARK_BG)
            .with_additional_browser_args(BROWSER_ARGS)
            .with_devtools(!is_internal_tab)
            .with_visible(is_active)
            .with_ipc_handler(move |req| {
                let _ = ipc_proxy.send_event(UserEvent::Window {
                    window_id,
                    kind: WindowEventKind::IpcMessage {
                        source_tab_id: Some(tab_id),
                        raw: req.body().clone(),
                    },
                });
            })
            .with_document_title_changed_handler(move |title| {
                let _ = title_proxy.send_event(UserEvent::Window {
                    window_id,
                    kind: WindowEventKind::TitleChanged { tab_id, title },
                });
            })
            .with_on_page_load_handler(move |event, _url| {
                let loading = matches!(event, PageLoadEvent::Started);
                let _ = load_proxy.send_event(UserEvent::Window {
                    window_id,
                    kind: WindowEventKind::PageLoadChanged { tab_id, loading },
                });
            })
            .with_navigation_handler(move |nav_url| {
                let trimmed_nav = nav_url.trim();
                if trimmed_nav.len() >= 7 && trimmed_nav[..7].eq_ignore_ascii_case("velo://") {
                    return false;
                }
                if trimmed_nav.starts_with("blob:") || trimmed_nav.eq_ignore_ascii_case("about:blank")
                {
                    return true;
                }
                if trimmed_nav.starts_with("data:text/html")
                    && allow_initial_data.swap(false, Ordering::SeqCst)
                {
                    return true;
                }

                if !is_safe_navigation_url(&nav_url) {
                    return false;
                }

                if is_internal_tab {
                    let _ = nav_proxy.send_event(UserEvent::Window {
                        window_id,
                        kind: WindowEventKind::ForceNavigateTab {
                            tab_id,
                            url: nav_url,
                        },
                    });
                    return false;
                }

                let current_host = nav_live_host.lock().ok().and_then(|g| g.clone());
                let blocked = nav_state
                    .read()
                    .map(|s| {
                        should_block_navigation(
                            &nav_shield,
                            &nav_url,
                            current_host.as_deref(),
                            &s.disabled_shield_hosts,
                        )
                    })
                    .unwrap_or(false);

                if blocked {
                    let _ = nav_proxy.send_event(UserEvent::Window {
                        window_id,
                        kind: WindowEventKind::AdBlocked { tab_id },
                    });
                    return false;
                }

                let cleaned = clean_tracking_url(&nav_url);
                if cleaned != nav_url {
                    let _ = nav_proxy.send_event(UserEvent::Window {
                        window_id,
                        kind: WindowEventKind::NavigateCleaned {
                            tab_id,
                            clean_url: cleaned,
                        },
                    });
                    return false;
                }

                if let Ok(mut guard) = nav_live_host.lock() {
                    *guard = extract_host(&nav_url);
                }
                let _ = nav_proxy.send_event(UserEvent::Window {
                    window_id,
                    kind: WindowEventKind::TabUrlChanged {
                        tab_id,
                        url: nav_url,
                    },
                });
                true
            })
            .with_new_window_req_handler(move |popup_url, _features| {
                if !is_http_or_https(&popup_url) {
                    return NewWindowResponse::Deny;
                }

                let current_host = popup_live_host.lock().ok().and_then(|g| g.clone());
                let blocked = popup_state
                    .read()
                    .map(|s| {
                        popup_shield.should_block_url(
                            &popup_url,
                            current_host.as_deref(),
                            &s.disabled_shield_hosts,
                        )
                    })
                    .unwrap_or(false);

                if blocked {
                    let _ = popup_proxy.send_event(UserEvent::Window {
                        window_id,
                        kind: WindowEventKind::AdBlocked { tab_id },
                    });
                    return NewWindowResponse::Deny;
                }

                let cleaned = clean_tracking_url(&popup_url);
                if is_http_or_https(&cleaned) {
                    let _ = popup_proxy.send_event(UserEvent::Window {
                        window_id,
                        kind: WindowEventKind::OpenPopupInNewTab { url: cleaned },
                    });
                }
                NewWindowResponse::Deny
            });

        if tab_info.url.eq_ignore_ascii_case(HISTORY_URL) {
            builder = builder.with_html(HISTORY_HTML);
        } else if tab_info.url.eq_ignore_ascii_case(DOWNLOADS_URL) {
            builder = builder.with_html(DOWNLOADS_HTML);
        } else if is_internal_tab {
            builder = builder.with_html(NEWTAB_HTML);
        } else {
            if let Some((ua, _)) = CACHED_CLIENT_HINTS.get() {
                builder = builder.with_user_agent(ua);
            }
            builder = builder.with_initialization_script_for_main_only(&init_script, false);
        }

        if let Ok(wv) = builder.build_as_child(&self.window) {
            if is_internal_tab {
                harden_internal_webview(&wv);
            } else {
                configure_webview_client_hints(&wv);
                install_history_listener(&wv, window_id, tab_id, self.proxy.clone());
                install_favicon_listener(&wv, window_id, tab_id, self.proxy.clone());
                install_native_downloads(
                    &wv,
                    window_id,
                    Arc::clone(&self.state),
                    self.proxy.clone(),
                );
                install_native_adblocker(
                    &wv,
                    window_id,
                    tab_id,
                    Arc::clone(&self.shield),
                    Arc::clone(&self.state),
                    Arc::clone(&live_host),
                    self.proxy.clone(),
                );
            }
            install_native_shortcuts(&wv, window_id, self.proxy.clone());
            set_webview_memory_level(&wv, !is_active);
            if (tab_info.zoom_factor - 1.0).abs() > f64::EPSILON {
                let _ = wv.zoom(tab_info.zoom_factor);
            }
            if !is_internal_tab {
                // Trigger navigation only after CDP Client Hints, download, and adblock handlers are attached.
                let _ = wv.load_url(&tab_info.url);
            }
            self.content_webviews.insert(tab_id, wv);
        }
    }

    fn show_bookmarks_bar(&self) -> bool {
        self.tabs
            .active_tab()
            .map(|t| t.url.eq_ignore_ascii_case(NEWTAB_URL))
            .unwrap_or(false)
    }

    fn update_visibility_and_bounds(&self) {
        if self.window.is_minimized() {
            let _ = self.chrome_webview.set_visible(false);
            set_webview_memory_level(&self.chrome_webview, true);
            for (&tab_id, wv) in &self.content_webviews {
                let _ = wv.set_visible(false);
                set_webview_memory_level(wv, true);
                if self.tabs.get_tab(tab_id).is_some_and(|t| !t.loading) {
                    suspend_background_webview(wv);
                }
            }
            trim_process_working_set();
            return;
        }
        ensure_parent_clip_children(&self.window);
        let show_bookmarks = self.show_bookmarks_bar();
        let _ = self.chrome_webview.set_visible(!self.is_fullscreen);
        set_webview_memory_level(&self.chrome_webview, self.is_fullscreen);
        if self.is_fullscreen {
            // Move chrome off-screen when in fullscreen to ensure no mouse input blocking at top edge
            let off_screen_rect = Rect {
                position: Position::Logical(LogicalPosition::new(-1000.0, -1000.0)),
                size: Size::Logical(WryLogicalSize::new(1.0, 1.0)),
            };
            let _ = self.chrome_webview.set_bounds(off_screen_rect);
        } else {
            let _ = self
                .chrome_webview
                .set_bounds(compute_chrome_rect(&self.window, show_bookmarks));
        }
        let content_rect =
            compute_content_rect(&self.window, self.is_fullscreen, show_bookmarks);
        let active_id = self.tabs.active_tab_id();

        if let Some(active_wv) = self.content_webviews.get(&active_id) {
            let _ = active_wv.set_bounds(content_rect);
            set_webview_memory_level(active_wv, false);
            let _ = active_wv.set_visible(true);
            if self.is_fullscreen {
                let _ = active_wv.focus();
            }
        }
        for (&tab_id, wv) in &self.content_webviews {
            if tab_id != active_id {
                let _ = wv.set_visible(false);
                set_webview_memory_level(wv, true);
                if self.tabs.get_tab(tab_id).is_some_and(|t| !t.loading) {
                    suspend_background_webview(wv);
                }
            }
        }
    }

    fn set_fullscreen(&mut self, fullscreen: bool) {
        if self.is_fullscreen == fullscreen {
            return;
        }
        self.is_fullscreen = fullscreen;
        if fullscreen {
            self.window
                .set_fullscreen(Some(Fullscreen::Borderless(None)));
        } else {
            self.window.set_fullscreen(None);
        }
        self.update_visibility_and_bounds();
    }

    fn navigate_tab(&mut self, tab_id: u64, raw_input: &str) {
        let target_url = resolve_input(raw_input);
        let old_url = self
            .tabs
            .get_tab(tab_id)
            .map(|t| t.url.clone())
            .unwrap_or_else(|| NEWTAB_URL.to_string());

        let (old_shield, new_shield) = self
            .state
            .read()
            .map(|s| {
                (
                    s.is_shield_enabled_for_url(&old_url),
                    s.is_shield_enabled_for_url(&target_url),
                )
            })
            .unwrap_or((true, true));

        let has_wv = self.content_webviews.contains_key(&tab_id);
        self.tabs.clear_history_traversal(tab_id);
        self.tabs.navigate_to_url(tab_id, &target_url);
        self.tabs.set_loading(tab_id, !is_internal_url(&target_url));

        if should_reuse_existing_webview(&old_url, &target_url, old_shield, new_shield, has_wv) {
            if let Some(wv) = self.content_webviews.get(&tab_id) {
                let _ = wv.load_url(&target_url);
            }
        } else {
            self.spawn_or_rebuild_tab_webview(tab_id);
        }
        self.update_visibility_and_bounds();
        self.persist_session_tabs();
        self.sync_ui();
    }

    fn navigate_back_or_forward(&mut self, dir: HistoryTraversalDirection) {
        let tab_id = self.tabs.active_tab_id();
        let Some(tab) = self.tabs.get_tab(tab_id).cloned() else {
            return;
        };
        if !tab.hibernated && !is_internal_url(&tab.url) {
            if let Some(wv) = self.content_webviews.get(&tab_id) {
                self.tabs.begin_webview_traversal(tab_id, dir);
                if try_webview_history_step(wv, dir) {
                    let _ = wv.focus();
                    return;
                }
                self.tabs.clear_history_traversal(tab_id);
            }
        }

        let target_opt = match dir {
            HistoryTraversalDirection::Back => self.tabs.pop_back_fallback(tab_id),
            HistoryTraversalDirection::Forward => self.tabs.pop_forward_fallback(tab_id),
        };
        let Some(target_url) = target_opt else {
            return;
        };

        self.tabs
            .set_loading(tab_id, !is_internal_url(&target_url));
        // Rebuild in fallback mode so WebView2's internal stack does not invert the direction of travel.
        self.spawn_or_rebuild_tab_webview(tab_id);
        self.update_visibility_and_bounds();
        self.focus_active_content();
        self.persist_session_tabs();
        self.sync_ui();
    }

    fn focus_active_content(&self) {
        let active_id = self.tabs.active_tab_id();
        if let Some(wv) = self.content_webviews.get(&active_id) {
            let _ = wv.focus();
        }
    }

    fn finish_tab_activation(&mut self, outcome: ActivateOutcome) {
        if outcome.woke_from_hibernation || !self.content_webviews.contains_key(&outcome.tab_id) {
            self.spawn_or_rebuild_tab_webview(outcome.tab_id);
        }
        self.update_visibility_and_bounds();
        self.focus_active_content();
        self.sync_ui();
    }

    fn activate_tab(&mut self, tab_id: u64) {
        if let Some(outcome) = self.tabs.activate_tab(tab_id) {
            self.finish_tab_activation(outcome);
        }
    }

    fn close_tab(&mut self, tab_id: u64) {
        self.content_webviews.remove(&tab_id);
        let Some(outcome) = self.tabs.close_tab(tab_id) else {
            return;
        };
        if outcome.created_replacement_tab
            || outcome.woke_active_from_hibernation
            || !self.content_webviews.contains_key(&outcome.new_active_id)
        {
            self.spawn_or_rebuild_tab_webview(outcome.new_active_id);
        }
        self.update_visibility_and_bounds();
        self.focus_active_content();
        self.persist_session_tabs();
        self.sync_ui();
    }

    fn sleep_single_tab(&mut self, tab_id: u64) {
        if self.tabs.hibernate_tab(tab_id) {
            // Destroy the child WebView completely so its renderer RAM drops to 0 MB
            self.content_webviews.remove(&tab_id);
            trim_process_working_set();
            self.sync_ui();
        }
    }

    fn sleep_background_tabs(&mut self) {
        let slept_ids = self.tabs.hibernate_background_tabs();
        if !slept_ids.is_empty() {
            for id in slept_ids {
                self.content_webviews.remove(&id);
            }
            trim_process_working_set();
            self.sync_ui();
        }
    }

    fn busy_background_tab_ids(&self) -> HashSet<u64> {
        self.content_webviews
            .iter()
            .filter_map(|(&tab_id, wv)| {
                let loading = self.tabs.get_tab(tab_id).is_some_and(|t| t.loading);
                (loading || is_webview_playing_audio(wv)).then_some(tab_id)
            })
            .collect()
    }

    fn enforce_live_tab_cap(&mut self) {
        let busy_ids = self.busy_background_tab_ids();
        let evicted = self
            .tabs
            .enforce_live_tab_limit(MAX_LIVE_BACKGROUND_TABS, &busy_ids);
        if !evicted.is_empty() {
            for id in evicted {
                self.content_webviews.remove(&id);
            }
            trim_process_working_set();
        }
    }

    fn check_idle_hibernation(&mut self) {
        let mut changed = false;
        let busy_ids = self.busy_background_tab_ids();
        let idle_ids = self.tabs.collect_idle_tabs_for_hibernation_excluding(
            Instant::now(),
            IDLE_HIBERNATE_DURATION,
            &busy_ids,
        );
        if !idle_ids.is_empty() {
            for id in idle_ids {
                self.content_webviews.remove(&id);
            }
            trim_process_working_set();
            changed = true;
        }
        if !self.is_incognito {
            if let Ok(mut st) = self.state.write() {
                if st.prune_expired_history(BrowserState::now_unix()) {
                    let _ = st.save();
                    changed = true;
                }
            }
        }
        if changed {
            self.sync_ui();
        }
    }

    fn record_history_visit(&self, url: &str, title: &str) {
        if self.is_incognito || !is_http_or_https(url) {
            return;
        }
        if let Ok(mut st) = self.state.write() {
            if st.record_history(url, title, BrowserState::now_unix()) {
                let _ = st.save();
            }
        }
    }

    fn update_history_title_for_tab(&self, tab_id: u64, title: &str) {
        if self.is_incognito {
            return;
        }
        let Some(url) = self.tabs.get_tab(tab_id).map(|t| t.url.clone()) else {
            return;
        };
        if let Ok(mut st) = self.state.write() {
            if st.update_history_title(&url, title) {
                let _ = st.save();
            }
        }
    }

    fn open_internal_page(&mut self, internal_url: &str) {
        if let Some(existing_id) = self
            .tabs
            .tabs()
            .iter()
            .find(|t| t.url.eq_ignore_ascii_case(internal_url))
            .map(|t| t.id)
        {
            self.activate_tab(existing_id);
            return;
        }
        let active_id = self.tabs.active_tab_id();
        let on_newtab = self
            .tabs
            .active_tab()
            .map(|t| t.url.eq_ignore_ascii_case(NEWTAB_URL))
            .unwrap_or(false);
        if on_newtab {
            self.navigate_tab(active_id, internal_url);
        } else {
            let new_id = self.tabs.new_tab(internal_url);
            self.spawn_or_rebuild_tab_webview(new_id);
            self.update_visibility_and_bounds();
            self.focus_active_content();
            self.persist_session_tabs();
            self.sync_ui();
        }
    }

    fn open_history(&mut self) {
        self.open_internal_page(HISTORY_URL);
    }

    fn open_downloads(&mut self) {
        self.open_internal_page(DOWNLOADS_URL);
    }

    fn download_entry_by_id(&self, id: u64) -> Option<DownloadEntry> {
        if self.is_incognito {
            self.incognito_downloads.iter().find(|d| d.id == id).cloned()
        } else {
            self.state
                .read()
                .ok()
                .and_then(|st| st.downloads.iter().find(|d| d.id == id).cloned())
        }
    }

    fn upsert_download_entry(&mut self, entry: DownloadEntry, force_save: bool) {
        self.session_download_ids.insert(entry.id);
        let should_persist = force_save || !matches!(entry.state, DownloadState::InProgress);
        if self.is_incognito {
            let is_new = !self.incognito_downloads.iter().any(|d| d.id == entry.id);
            if is_new {
                self.dismissed_download_id = None;
            }
            BrowserState::upsert_download_in(&mut self.incognito_downloads, entry);
        } else if let Ok(mut st) = self.state.write() {
            let is_new = !st.downloads.iter().any(|d| d.id == entry.id);
            if is_new {
                self.dismissed_download_id = None;
            }
            st.upsert_download(entry);
            if should_persist || is_new {
                let _ = st.save();
            }
        }
    }

    fn open_download_by_id(&self, id: u64) {
        let Some(entry) = self.download_entry_by_id(id) else {
            return;
        };
        if entry.state != DownloadState::Completed || entry.path.is_empty() {
            return;
        }
        let path = Path::new(&entry.path);
        if path.is_file() {
            shell_open_path(path);
        }
    }

    fn reveal_download_by_id(&self, id: u64) {
        let Some(entry) = self.download_entry_by_id(id) else {
            return;
        };
        if entry.path.is_empty() {
            return;
        }
        let path = Path::new(&entry.path);
        if path.is_file() {
            reveal_file_in_explorer(path);
        } else if let Some(parent) = path.parent().filter(|p| p.is_dir()) {
            shell_open_path(parent);
        }
    }

    fn open_downloads_folder(&self) {
        let custom_dir = self
            .state
            .read()
            .ok()
            .and_then(|st| st.download_dir.as_deref().map(PathBuf::from))
            .filter(|p| p.is_dir());
        let dir_from_entry = if self.is_incognito {
            self.incognito_downloads
                .iter()
                .find_map(|d| Path::new(&d.path).parent().filter(|p| p.is_dir()).map(Path::to_path_buf))
        } else {
            self.state.read().ok().and_then(|st| {
                st.downloads
                    .iter()
                    .find_map(|d| Path::new(&d.path).parent().filter(|p| p.is_dir()).map(Path::to_path_buf))
            })
        };
        if let Some(dir) = custom_dir.or(dir_from_entry).or_else(user_downloads_dir) {
            shell_open_path(&dir);
        }
    }

    fn pick_downloads_folder(&mut self) {
        if self.is_incognito {
            return;
        }
        if let Some(dir) = pick_folder_dialog() {
            if let Ok(mut st) = self.state.write() {
                st.set_download_dir(Some(dir));
                let _ = st.save();
            }
            self.sync_ui();
        }
    }

    fn reset_downloads_folder(&mut self) {
        if self.is_incognito {
            return;
        }
        if let Ok(mut st) = self.state.write() {
            if st.download_dir.is_some() {
                st.set_download_dir(None);
                let _ = st.save();
            }
        }
        self.sync_ui();
    }

    fn remove_download_by_id(&mut self, id: u64) {
        if let Some(entry) = self.download_entry_by_id(id) {
            if matches!(entry.state, DownloadState::InProgress | DownloadState::Paused) {
                let _ = cancel_download_op(id);
            }
        } else {
            return;
        }
        if self.dismissed_download_id == Some(id) {
            self.dismissed_download_id = None;
        }
        if self.is_incognito {
            self.incognito_downloads.retain(|d| d.id != id);
        } else if let Ok(mut st) = self.state.write() {
            if st.remove_download(id) {
                let _ = st.save();
            }
        }
        self.sync_ui();
    }

    fn clear_finished_downloads(&mut self) {
        if self.is_incognito {
            self.incognito_downloads
                .retain(|d| matches!(d.state, DownloadState::InProgress | DownloadState::Paused));
            self.sync_ui();
        } else if let Ok(mut st) = self.state.write() {
            if st.clear_finished_downloads() {
                let _ = st.save();
            }
            drop(st);
            self.sync_ui();
        }
    }

    fn persist_session_tabs(&self) {
        if self.is_incognito {
            return;
        }
        let tabs: Vec<_> = self.tabs.tabs().to_vec();
        if let Ok(mut state) = self.state.write() {
            state.save_tabs(&tabs);
        }
    }

    fn prepare_exit(&self) {
        if self.is_incognito {
            return;
        }
        let tabs: Vec<_> = self.tabs.tabs().to_vec();
        if let Ok(mut state) = self.state.write() {
            state.save_tabs(&tabs);
            if state.apply_exit_auto_delete(BrowserState::now_unix()) {
                let _ = state.save();
            }
        }
    }

    fn toggle_shield_for_active_site(&mut self) {
        let active_id = self.tabs.active_tab_id();
        let Some(active_url) = self.tabs.active_tab().map(|t| t.url.clone()) else {
            return;
        };
        let Some(host) = extract_host(&active_url) else {
            return;
        };

        if let Ok(mut st) = self.state.write() {
            st.toggle_shield_for_host(&host);
            let _ = st.save();
        }

        self.spawn_or_rebuild_tab_webview(active_id);
        self.update_visibility_and_bounds();
        self.sync_ui();
    }

    fn toggle_bookmark_for_active_site(&mut self) {
        if self.is_incognito {
            return;
        }
        let Some(tab) = self.tabs.active_tab().cloned() else {
            return;
        };
        if is_internal_url(&tab.url) {
            return;
        }
        if let Ok(mut st) = self.state.write() {
            st.toggle_bookmark(&tab.title, &tab.url);
            let _ = st.save();
        }
        self.sync_ui();
    }

    fn eval_on_active(&self, js: &str) {
        let active_id = self.tabs.active_tab_id();
        if let Some(wv) = self.content_webviews.get(&active_id) {
            let _ = wv.evaluate_script(js);
        }
    }

    fn apply_zoom_action(&mut self, action: &str) {
        let active_id = self.tabs.active_tab_id();
        let new_zoom = if action == "zoom_reset" {
            self.tabs.reset_zoom(active_id)
        } else {
            self.tabs.adjust_zoom(
                active_id,
                if action == "zoom_in" { 0.1 } else { -0.1 },
            )
        };
        if let Some(zoom) = new_zoom {
            if let Some(wv) = self.content_webviews.get(&active_id) {
                let _ = wv.zoom(zoom);
            }
            self.sync_ui();
        }
    }

    fn handle_shortcut(&mut self, action: &str) {
        match action {
            "new_tab" => {
                let new_id = self.tabs.new_tab(NEWTAB_URL);
                self.spawn_or_rebuild_tab_webview(new_id);
                self.update_visibility_and_bounds();
                self.persist_session_tabs();
                self.sync_ui();
                let _ = self.chrome_webview.focus();
                let _ = self
                    .chrome_webview
                    .evaluate_script("window.__veloFocusAddress && window.__veloFocusAddress();");
            }
            "new_incognito_window" => {
                let _ = self.proxy.send_event(UserEvent::OpenIncognitoWindow);
            }
            "reopen_closed_tab" => {
                if let Some(url) = self.tabs.pop_recently_closed_tab() {
                    let new_id = self.tabs.new_tab(&url);
                    self.spawn_or_rebuild_tab_webview(new_id);
                    self.update_visibility_and_bounds();
                    self.focus_active_content();
                    self.persist_session_tabs();
                    self.sync_ui();
                }
            }
            "close_tab" => {
                let active_id = self.tabs.active_tab_id();
                self.close_tab(active_id);
            }
            "next_tab" => {
                if let Some(outcome) = self.tabs.cycle_tab(true) {
                    self.finish_tab_activation(outcome);
                }
            }
            "prev_tab" => {
                if let Some(outcome) = self.tabs.cycle_tab(false) {
                    self.finish_tab_activation(outcome);
                }
            }
            "focus_address" => {
                let _ = self.chrome_webview.focus();
                let _ = self
                    .chrome_webview
                    .evaluate_script("window.__veloFocusAddress && window.__veloFocusAddress();");
            }
            "find_in_page" => {
                let _ = self.chrome_webview.focus();
                let _ = self
                    .chrome_webview
                    .evaluate_script("window.__veloToggleFind && window.__veloToggleFind();");
            }
            "toggle_devtools" => {
                let active_id = self.tabs.active_tab_id();
                if let Some(wv) = self.content_webviews.get(&active_id) {
                    if wv.is_devtools_open() {
                        wv.close_devtools();
                    } else {
                        wv.open_devtools();
                    }
                }
            }
            "zoom_in" | "zoom_out" | "zoom_reset" => self.apply_zoom_action(action),
            "reload" => {
                let active_id = self.tabs.active_tab_id();
                if let Some(tab) = self.tabs.active_tab() {
                    if is_internal_url(&tab.url) {
                        self.sync_ui();
                    } else {
                        self.eval_on_active("window.location.reload();");
                    }
                } else {
                    self.spawn_or_rebuild_tab_webview(active_id);
                }
            }
            "toggle_bookmark" => self.toggle_bookmark_for_active_site(),
            "open_history" => self.open_history(),
            "open_downloads" => self.open_downloads(),
            "sleep_background" => self.sleep_background_tabs(),
            "toggle_fullscreen" => self.set_fullscreen(!self.is_fullscreen),
            "exit_fullscreen" => self.set_fullscreen(false),
            "back" => self.navigate_back_or_forward(HistoryTraversalDirection::Back),
            "forward" => self.navigate_back_or_forward(HistoryTraversalDirection::Forward),
            other => {
                if let Some(num_str) = other.strip_prefix("tab_") {
                    if let Ok(num) = num_str.parse::<usize>() {
                        if let Some(outcome) = self.tabs.activate_tab_by_number(num) {
                            self.finish_tab_activation(outcome);
                        }
                    }
                }
            }
        }
    }

    fn handle_ipc(&mut self, source_tab_id: Option<u64>, raw: &str) {
        let Some(cmd) = parse_ipc_command(raw) else {
            return;
        };

        let is_source_internal = source_tab_id
            .and_then(|id| self.tabs.get_tab(id))
            .map(|t| is_privileged_internal_url(&t.url))
            .unwrap_or(false);

        if !is_ipc_command_allowed(&cmd, source_tab_id, is_source_internal) {
            return;
        }

        match cmd {
            IpcCommand::ChromeReady | IpcCommand::NewtabReady => {
                self.sync_ui();
            }
            IpcCommand::Navigate { input } => {
                let target_tab = source_tab_id.unwrap_or_else(|| self.tabs.active_tab_id());
                self.navigate_tab(target_tab, &input);
            }
            IpcCommand::NewTab => self.handle_shortcut("new_tab"),
            IpcCommand::QuickFindTab { input } => {
                if let Some(target_url) = resolve_quick_find_url(&input) {
                    let new_id = self.tabs.new_tab(&target_url);
                    self.spawn_or_rebuild_tab_webview(new_id);
                    self.update_visibility_and_bounds();
                    self.focus_active_content();
                    self.persist_session_tabs();
                    self.sync_ui();
                }
            }
            IpcCommand::NewIncognitoWindow => self.handle_shortcut("new_incognito_window"),
            IpcCommand::ReopenClosedTab => self.handle_shortcut("reopen_closed_tab"),
            IpcCommand::SelectTab { id } => self.activate_tab(id),
            IpcCommand::CloseTab { id } => self.close_tab(id),
            IpcCommand::SleepTab { id } => self.sleep_single_tab(id),
            IpcCommand::SleepBackground => self.sleep_background_tabs(),
            IpcCommand::TogglePin { id } => {
                self.tabs.toggle_pin(id);
                self.persist_session_tabs();
                self.sync_ui();
            }
            IpcCommand::MoveTab { id, to_index } => {
                if self.tabs.move_tab(id, to_index) {
                    self.persist_session_tabs();
                    self.sync_ui();
                }
            }
            IpcCommand::ToggleShield => self.toggle_shield_for_active_site(),
            IpcCommand::ToggleBookmark => self.toggle_bookmark_for_active_site(),
            IpcCommand::OpenHistory => self.open_history(),
            IpcCommand::OpenDownloads => self.open_downloads(),
            IpcCommand::ClearHistory => {
                if !self.is_incognito {
                    if let Ok(mut st) = self.state.write() {
                        if st.clear_history() {
                            let _ = st.save();
                        }
                    }
                }
                self.sync_ui();
            }
            IpcCommand::DeleteHistoryItem { url } => {
                if !self.is_incognito {
                    if let Ok(mut st) = self.state.write() {
                        if st.delete_history_entry(&url) {
                            let _ = st.save();
                        }
                    }
                }
                self.sync_ui();
            }
            IpcCommand::SetHistoryAutoDelete { policy } => {
                if !self.is_incognito {
                    if let Ok(mut st) = self.state.write() {
                        st.set_history_auto_delete(policy, BrowserState::now_unix());
                        let _ = st.save();
                    }
                }
                self.sync_ui();
            }
            IpcCommand::PauseDownload { id } => {
                if self.download_entry_by_id(id).is_some() {
                    let _ = pause_download_op(id);
                }
            }
            IpcCommand::ResumeDownload { id } => {
                if self.download_entry_by_id(id).is_some() {
                    let _ = resume_download_op(id);
                }
            }
            IpcCommand::CancelDownload { id } => {
                if let Some(mut entry) = self.download_entry_by_id(id) {
                    if !cancel_download_op(id)
                        && matches!(entry.state, DownloadState::InProgress | DownloadState::Paused)
                    {
                        entry.state = DownloadState::Canceled;
                        entry.can_resume = false;
                        entry.speed_bytes_per_sec = 0;
                        self.upsert_download_entry(entry, true);
                        self.sync_ui();
                    }
                }
            }
            IpcCommand::OpenDownload { id } => self.open_download_by_id(id),
            IpcCommand::RevealDownload { id } => self.reveal_download_by_id(id),
            IpcCommand::OpenDownloadsFolder => self.open_downloads_folder(),
            IpcCommand::PickDownloadsFolder => self.pick_downloads_folder(),
            IpcCommand::ResetDownloadsFolder => self.reset_downloads_folder(),
            IpcCommand::RemoveDownload { id } => self.remove_download_by_id(id),
            IpcCommand::ClearDownloads => self.clear_finished_downloads(),
            IpcCommand::FindInPage { query, forward } => {
                if query.is_empty() {
                    self.eval_on_active(
                        "window.getSelection && window.getSelection().removeAllRanges();",
                    );
                } else if let Ok(q_json) = serde_json::to_string(&query) {
                    let backwards = if forward { "false" } else { "true" };
                    let js =
                        format!("window.find({q_json}, false, {backwards}, true, false, true, false);");
                    self.eval_on_active(&js);
                }
            }
            IpcCommand::ZoomReset => self.apply_zoom_action("zoom_reset"),
            IpcCommand::DismissDownload => {
                let active_id = if self.is_incognito {
                    tpt_browser::ui::select_active_download_badge(
                        &self.incognito_downloads,
                        None,
                        Some(&self.session_download_ids),
                    )
                    .0
                    .map(|b| b.id)
                } else if let Ok(st) = self.state.read() {
                    tpt_browser::ui::select_active_download_badge(
                        &st.downloads,
                        None,
                        Some(&self.session_download_ids),
                    )
                    .0
                    .map(|b| b.id)
                } else {
                    None
                };
                if active_id.is_some() {
                    self.dismissed_download_id = active_id;
                    self.sync_ui();
                }
            }
            IpcCommand::Back => self.handle_shortcut("back"),
            IpcCommand::Forward => self.handle_shortcut("forward"),
            IpcCommand::Reload => self.handle_shortcut("reload"),
            IpcCommand::WindowMinimize => {
                self.window.set_minimized(true);
            }
            IpcCommand::WindowMaximize => {
                self.window.set_maximized(!self.window.is_maximized());
            }
            IpcCommand::WindowClose => {
                let _ = self.proxy.send_event(UserEvent::Window {
                    window_id: self.window.id(),
                    kind: WindowEventKind::CloseWindow,
                });
            }
            IpcCommand::DragWindow => {
                let _ = self.window.drag_window();
            }
            IpcCommand::OpenBackgroundTab { url } => {
                if !is_http_or_https(&url) {
                    return;
                }
                let tab_host = source_tab_id
                    .and_then(|id| self.tabs.get_tab(id))
                    .and_then(|t| extract_host(&t.url));
                let blocked = self
                    .state
                    .read()
                    .map(|s| {
                        self.shield
                            .should_block_url(&url, tab_host.as_deref(), &s.disabled_shield_hosts)
                    })
                    .unwrap_or(false);
                if blocked {
                    let tid = source_tab_id.unwrap_or_else(|| self.tabs.active_tab_id());
                    self.tabs.record_blocked(tid, 1);
                    self.sync_ui();
                    return;
                }
                let cleaned = clean_tracking_url(&url);
                if is_http_or_https(&cleaned) {
                    let new_id = self.tabs.new_background_tab(&cleaned);
                    self.spawn_or_rebuild_tab_webview(new_id);
                    self.update_visibility_and_bounds();
                    self.persist_session_tabs();
                    self.sync_ui();
                }
            }
            IpcCommand::SetFullscreen { fullscreen } => {
                self.set_fullscreen(fullscreen);
            }
            IpcCommand::Shortcut { action } => self.handle_shortcut(&action),
            IpcCommand::PageMeta { title, url } => {
                if let Some(tab_id) = source_tab_id {
                    let Some(current_tab_url) = self.tabs.get_tab(tab_id).map(|t| t.url.clone())
                    else {
                        return;
                    };
                    let (title_opt, url_opt) =
                        validate_page_meta_update(&current_tab_url, &url, &title);
                    if title_opt.is_none() && url_opt.is_none() {
                        return;
                    }
                    let history_title = title_opt.clone().unwrap_or_default();
                    if let Some(clean_url) = url_opt {
                        self.tabs.navigate_to_url(tab_id, &clean_url);
                        self.tabs.update_tab_meta(tab_id, title_opt, None);
                        self.record_history_visit(&clean_url, &history_title);
                    } else {
                        self.tabs.update_tab_meta(tab_id, title_opt, None);
                    }
                    self.sync_ui();
                }
            }
        }
    }

    fn handle_window_event(&mut self, kind: WindowEventKind) {
        match kind {
            WindowEventKind::IpcMessage { source_tab_id, raw } => {
                self.handle_ipc(source_tab_id, &raw);
            }
            WindowEventKind::TitleChanged { tab_id, title } => {
                self.update_history_title_for_tab(tab_id, &title);
                self.tabs.update_tab_meta(tab_id, Some(title), None);
                self.sync_ui();
            }
            WindowEventKind::TabUrlChanged { tab_id, url } => {
                let (old_url, current_title) = self
                    .tabs
                    .get_tab(tab_id)
                    .map(|t| (t.url.clone(), t.title.clone()))
                    .unwrap_or_default();
                let (old_shield, new_shield) = self
                    .state
                    .read()
                    .map(|s| {
                        (
                            s.is_shield_enabled_for_url(&old_url),
                            s.is_shield_enabled_for_url(&url),
                        )
                    })
                    .unwrap_or((true, true));
                self.record_history_visit(&url, &current_title);
                self.tabs.navigate_to_url(tab_id, &url);
                if !is_internal_url(&old_url) && old_shield != new_shield {
                    self.spawn_or_rebuild_tab_webview(tab_id);
                }
                self.update_visibility_and_bounds();
                self.persist_session_tabs();
                self.sync_ui();
            }
            WindowEventKind::NavigateCleaned { tab_id, clean_url } => {
                self.tabs.clear_history_traversal(tab_id);
                self.tabs.navigate_to_url(tab_id, &clean_url);
                if let Some(wv) = self.content_webviews.get(&tab_id) {
                    let _ = wv.load_url(&clean_url);
                }
                self.update_visibility_and_bounds();
                self.persist_session_tabs();
                self.sync_ui();
            }
            WindowEventKind::PageLoadChanged { tab_id, loading } => {
                let state_changed = self.tabs.set_loading(tab_id, loading);
                if !loading && (tab_id != self.tabs.active_tab_id() || self.window.is_minimized()) {
                    if let Some(wv) = self.content_webviews.get(&tab_id) {
                        suspend_background_webview(wv);
                    }
                }
                if state_changed || (!loading && self.tabs.get_tab(tab_id).is_some_and(|t| t.blocked_count > 0)) {
                    self.sync_chrome_ui();
                }
            }
            WindowEventKind::FaviconChanged { tab_id, data_url } => {
                if self.tabs.set_favicon(tab_id, data_url) {
                    self.sync_chrome_ui();
                }
            }
            WindowEventKind::DownloadUpdated { entry } => {
                self.upsert_download_entry(entry, false);
                self.sync_ui();
            }
            WindowEventKind::OpenPopupInNewTab { url } => {
                let new_id = self.tabs.new_background_tab(&url);
                self.spawn_or_rebuild_tab_webview(new_id);
                self.update_visibility_and_bounds();
                self.persist_session_tabs();
                self.sync_ui();
            }
            WindowEventKind::AdBlocked { tab_id } => {
                self.tabs.record_blocked(tab_id, 1);
                if self.last_adblock_sync.elapsed() >= Duration::from_millis(150) {
                    self.last_adblock_sync = Instant::now();
                    self.sync_chrome_ui();
                }
            }
            WindowEventKind::Shortcut { action } => {
                self.handle_shortcut(&action);
            }
            WindowEventKind::ForceNavigateTab { tab_id, url } => {
                self.navigate_tab(tab_id, &url);
            }
            WindowEventKind::HistoryChanged {
                tab_id,
                url,
                can_go_back,
                can_go_forward,
            } => {
                let flags_changed =
                    self.tabs
                        .set_webview_history_state(tab_id, can_go_back, can_go_forward);
                let mut url_changed = false;
                if let Some(raw_url) = url {
                    if is_http_or_https(&raw_url) {
                        let cleaned = clean_tracking_url(&raw_url);
                        let current_title = self
                            .tabs
                            .get_tab(tab_id)
                            .map(|t| t.title.clone())
                            .unwrap_or_default();
                        if self.tabs.navigate_to_url(tab_id, &cleaned) {
                            url_changed = true;
                            self.record_history_visit(&cleaned, &current_title);
                            self.persist_session_tabs();
                        }
                    }
                }
                if url_changed {
                    self.sync_ui();
                } else if flags_changed {
                    self.sync_chrome_ui();
                }
            }
            WindowEventKind::CloseWindow => {}
        }
    }

    fn escape_script_json(raw_json: &str) -> String {
        raw_json
            .replace("</", "<\\/")
            .replace('\u{2028}', "\\u2028")
            .replace('\u{2029}', "\\u2029")
    }

    fn sync_chrome_ui(&self) {
        let Ok(state_guard) = self.state.read() else {
            return;
        };
        let downloads_slice: &[DownloadEntry] = if self.is_incognito {
            &self.incognito_downloads
        } else {
            &state_guard.downloads
        };
        let chrome_payload = build_chrome_sync_payload(
            &self.tabs,
            &state_guard,
            self.is_incognito,
            downloads_slice,
            self.dismissed_download_id,
            Some(&self.session_download_ids),
        );
        let Ok(raw_chrome_json) = serde_json::to_string(&chrome_payload) else {
            return;
        };
        let chrome_json = Self::escape_script_json(&raw_chrome_json);
        let chrome_script =
            format!("window.__veloUpdateChrome && window.__veloUpdateChrome({chrome_json});");
        let _ = self.chrome_webview.evaluate_script(&chrome_script);
    }

    fn sync_internal_ui(&self) {
        let active_id = self.tabs.active_tab_id();
        let Some(active_tab) = self.tabs.active_tab() else {
            return;
        };
        if !is_internal_url(&active_tab.url) {
            return;
        }
        let Some(wv) = self.content_webviews.get(&active_id) else {
            return;
        };
        let Ok(state_guard) = self.state.read() else {
            return;
        };
        let downloads_slice: &[DownloadEntry] = if self.is_incognito {
            &self.incognito_downloads
        } else {
            &state_guard.downloads
        };
        let internal_payload = build_ui_sync_payload(
            &self.tabs,
            &state_guard,
            self.is_incognito,
            downloads_slice,
            self.dismissed_download_id,
            Some(&self.session_download_ids),
        );
        if let Ok(raw_nt_json) = serde_json::to_string(&internal_payload) {
            let nt_json = Self::escape_script_json(&raw_nt_json);
            let nt_script =
                format!("window.__veloUpdateNewTab && window.__veloUpdateNewTab({nt_json});");
            let _ = wv.evaluate_script(&nt_script);
        }
    }

    fn sync_ui(&self) {
        self.sync_chrome_ui();
        self.sync_internal_ui();
    }
}

fn create_browser_controller(
    target: &EventLoopWindowTarget<UserEvent>,
    proxy: &EventLoopProxy<UserEvent>,
    state: &Arc<RwLock<BrowserState>>,
    shield: &Arc<ShieldEngine>,
    is_incognito: bool,
    restored_tabs: &[SavedTab],
    initial_url: Option<&str>,
) -> Result<(WindowId, BrowserController), String> {
    let title = if is_incognito {
        "TPT Browser (Incognito)"
    } else {
        "TPT Browser"
    };
    let window = WindowBuilder::new()
        .with_title(title)
        .with_decorations(false)
        .with_maximized(true)
        .with_visible(false)
        .with_inner_size(LogicalSize::new(1280.0, 820.0))
        .with_min_inner_size(LogicalSize::new(640.0, 420.0))
        .build(target)
        .map_err(|e| format!("Failed to create TPT Browser window: {e}"))?;
    let id = window.id();
    let controller = BrowserController::new(
        window,
        proxy.clone(),
        Arc::clone(state),
        Arc::clone(shield),
        is_incognito,
        restored_tabs,
        initial_url,
    )
    .map_err(|e| format!("Failed to initialize WebView2: {e}"))?;
    Ok((id, controller))
}

fn main() {
    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let start_incognito = args.iter().any(|a| a.eq_ignore_ascii_case("--incognito"));
    let initial_url = args
        .iter()
        .find(|a| !a.trim().is_empty() && !a.starts_with('-'))
        .cloned();

    let loaded_state = BrowserState::load();
    let max_dl_id = loaded_state.downloads.iter().map(|d| d.id).max().unwrap_or(0);
    NEXT_DOWNLOAD_ID.store(max_dl_id.saturating_add(1).max(1), Ordering::Relaxed);
    let restored_tabs = if start_incognito {
        Vec::new()
    } else {
        loaded_state.load_tabs()
    };
    let shared_state = Arc::new(RwLock::new(loaded_state));
    let shared_shield = Arc::new(ShieldEngine::new());

    let mut controllers: HashMap<WindowId, BrowserController> = HashMap::new();
    let (first_id, first_ctrl) = create_browser_controller(
        &event_loop,
        &proxy,
        &shared_state,
        &shared_shield,
        start_incognito,
        &restored_tabs,
        initial_url.as_deref(),
    )
    .expect("Failed to start TPT Browser window");
    controllers.insert(first_id, first_ctrl);

    // Spawn 15-second background timer for zero-RAM auto-hibernation of idle tabs
    let timer_proxy = proxy.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(15));
        if timer_proxy
            .send_event(UserEvent::AutoHibernateTick)
            .is_err()
        {
            break;
        }
    });

    event_loop.run(move |event, event_loop_target, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::WindowEvent {
                window_id,
                event: WindowEvent::CloseRequested,
                ..
            } => {
                cleanup_window_download_ops(window_id);
                if let Some(ctrl) = controllers.remove(&window_id) {
                    ctrl.prepare_exit();
                }
                if controllers.is_empty() {
                    *control_flow = ControlFlow::Exit;
                }
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. },
                ..
            } => {
                if let Some(ctrl) = controllers.get(&window_id) {
                    ctrl.update_visibility_and_bounds();
                }
            }
            Event::UserEvent(user_event) => match user_event {
                UserEvent::Window { window_id, kind } => {
                    if matches!(kind, WindowEventKind::CloseWindow) {
                        cleanup_window_download_ops(window_id);
                        if let Some(ctrl) = controllers.remove(&window_id) {
                            ctrl.prepare_exit();
                        }
                        if controllers.is_empty() {
                            *control_flow = ControlFlow::Exit;
                        }
                    } else if let Some(ctrl) = controllers.get_mut(&window_id) {
                        ctrl.handle_window_event(kind);
                    }
                }
                UserEvent::OpenIncognitoWindow => {
                    if let Ok((id, ctrl)) = create_browser_controller(
                        event_loop_target,
                        &proxy,
                        &shared_state,
                        &shared_shield,
                        true,
                        &[],
                        None,
                    ) {
                        controllers.insert(id, ctrl);
                    }
                }
                UserEvent::AutoHibernateTick => {
                    for ctrl in controllers.values_mut() {
                        ctrl.check_idle_hibernation();
                    }
                }
            },
            _ => {}
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ipc_commands_from_chrome_and_content_webviews() {
        assert_eq!(
            parse_ipc_command(r#"{"kind":"navigate","input":"github.com"}"#),
            Some(IpcCommand::Navigate {
                input: "github.com".to_string()
            })
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"sleep_tab","id":3}"#),
            Some(IpcCommand::SleepTab { id: 3 })
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"sleep_background"}"#),
            Some(IpcCommand::SleepBackground)
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"shortcut","action":"new_tab"}"#),
            Some(IpcCommand::Shortcut {
                action: "new_tab".to_string()
            })
        );
        assert!(parse_ipc_command(r#"{"kind":"ad_blocked","url":"https://doubleclick.net/ad.js"}"#).is_none());
        assert!(parse_ipc_command("invalid json").is_none());
    }

    #[test]
    fn test_generate_session_seed_is_non_zero() {
        assert_ne!(generate_session_seed(), 0);
    }

    #[test]
    fn test_navigation_blocking_respects_tab_host_shield_exemption() {
        let shield = ShieldEngine::new();
        let mut disabled = std::collections::HashSet::new();
        disabled.insert("example.com".to_string());

        // When user disables Shield on example.com, 3rd-party ad frame navigations inside example.com must not be blocked
        assert!(!should_block_navigation(
            &shield,
            "https://securepubads.g.doubleclick.net/tag/js/gpt.js",
            Some("example.com"),
            &disabled
        ));
    }

    #[test]
    fn test_reuse_existing_webview_for_web_to_web_navigation_with_same_shield_state() {
        assert!(should_reuse_existing_webview(
            "https://github.com/",
            "https://docs.rs/",
            true,
            true,
            true
        ));
        assert!(!should_reuse_existing_webview(
            "velo://newtab",
            "https://docs.rs/",
            true,
            true,
            true
        ));
        assert!(!should_reuse_existing_webview(
            "https://github.com/",
            "https://example.com/",
            true,
            false,
            true
        ));
    }

    #[test]
    fn test_parse_chromium_version_extracts_exact_engine_version() {
        let json = r#"{"protocolVersion":"1.3","product":"Edg/157.0.4341.42","userAgent":"..."}"#;
        assert_eq!(
            parse_chromium_version(json),
            ("157".to_string(), "157.0.4341.42".to_string())
        );
        assert_eq!(
            parse_chromium_version("{}"),
            ("134".to_string(), "134.0.6998.89".to_string())
        );
    }

    #[test]
    fn test_ipc_privilege_separation_blocks_untrusted_content_commands() {
        // Trusted Chrome UI WebView (source_tab_id = None) can run privileged commands
        assert!(is_ipc_command_allowed(
            &IpcCommand::WindowClose,
            None,
            false
        ));
        assert!(is_ipc_command_allowed(
            &IpcCommand::ToggleShield,
            None,
            false
        ));

        // Untrusted external content tab (source_tab_id = Some(1), internal = false) CANNOT run privileged commands
        assert!(!is_ipc_command_allowed(
            &IpcCommand::WindowClose,
            Some(1),
            false
        ));
        assert!(!is_ipc_command_allowed(
            &IpcCommand::ToggleShield,
            Some(1),
            false
        ));
        assert!(!is_ipc_command_allowed(
            &IpcCommand::CloseTab { id: 1 },
            Some(1),
            false
        ));
        assert!(!is_ipc_command_allowed(
            &IpcCommand::Navigate {
                input: "https://evil.com".to_string()
            },
            Some(1),
            false
        ));

        // Internal New Tab page CAN navigate and manage history
        assert!(is_ipc_command_allowed(
            &IpcCommand::Navigate {
                input: "rust".to_string()
            },
            Some(1),
            true
        ));
        assert!(is_ipc_command_allowed(&IpcCommand::ClearHistory, Some(1), true));
        assert!(!is_ipc_command_allowed(&IpcCommand::ClearHistory, Some(1), false));
        assert_eq!(
            parse_ipc_command(r#"{"kind":"set_history_auto_delete","policy":"after24_hours"}"#),
            Some(IpcCommand::SetHistoryAutoDelete {
                policy: HistoryAutoDelete::After24Hours
            })
        );
    }

    #[test]
    fn test_match_browser_shortcut_covers_ctrl_w_and_ctrl_numbers() {
        assert_eq!(match_browser_shortcut(0x57, true, false, false), Some("close_tab"));
        assert_eq!(match_browser_shortcut(0x54, true, false, false), Some("new_tab"));
        assert_eq!(match_browser_shortcut(0x48, true, false, false), Some("open_history"));
        assert_eq!(match_browser_shortcut(0x31, true, false, false), Some("tab_1"));
        assert_eq!(match_browser_shortcut(0x39, true, false, false), Some("tab_9"));
        assert_eq!(match_browser_shortcut(0x61, true, false, false), Some("tab_1"));
        assert_eq!(match_browser_shortcut(0x09, true, false, false), Some("next_tab"));
        assert_eq!(match_browser_shortcut(0x09, true, false, true), Some("prev_tab"));
        assert_eq!(match_browser_shortcut(0x7A, false, false, false), Some("toggle_fullscreen"));
        assert_eq!(match_browser_shortcut(0x54, true, false, true), Some("reopen_closed_tab"));
        assert_eq!(match_browser_shortcut(0x4E, true, false, true), Some("new_incognito_window"));
        assert_eq!(match_browser_shortcut(0x46, true, false, false), Some("find_in_page"));
        assert_eq!(match_browser_shortcut(0x30, true, false, false), Some("zoom_reset"));
        assert_eq!(match_browser_shortcut(0xBB, true, false, false), Some("zoom_in"));
        assert_eq!(match_browser_shortcut(0xBD, true, false, false), Some("zoom_out"));
        assert_eq!(match_browser_shortcut(0x7B, false, false, false), Some("toggle_devtools"));
        assert_eq!(match_browser_shortcut(0x49, true, false, true), Some("toggle_devtools"));
    }

    #[test]
    fn test_new_ipc_commands_and_base64_encoding() {
        assert_eq!(
            parse_ipc_command(r#"{"kind":"new_incognito_window"}"#),
            Some(IpcCommand::NewIncognitoWindow)
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"reopen_closed_tab"}"#),
            Some(IpcCommand::ReopenClosedTab)
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"find_in_page","query":"rust","forward":false}"#),
            Some(IpcCommand::FindInPage {
                query: "rust".to_string(),
                forward: false
            })
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"zoom_reset"}"#),
            Some(IpcCommand::ZoomReset)
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"dismiss_download"}"#),
            Some(IpcCommand::DismissDownload)
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"quick_find_tab","input":"rust async"}"#),
            Some(IpcCommand::QuickFindTab {
                input: "rust async".to_string()
            })
        );

        assert!(is_ipc_command_allowed(
            &IpcCommand::QuickFindTab {
                input: "rust".to_string()
            },
            None,
            false
        ));
        assert!(!is_ipc_command_allowed(
            &IpcCommand::QuickFindTab {
                input: "rust".to_string()
            },
            Some(1),
            false
        ));
        assert!(!is_ipc_command_allowed(&IpcCommand::NewIncognitoWindow, Some(1), false));
        assert!(!is_ipc_command_allowed(&IpcCommand::ReopenClosedTab, Some(1), false));
        assert!(!is_ipc_command_allowed(
            &IpcCommand::FindInPage {
                query: "x".to_string(),
                forward: true
            },
            Some(1),
            false
        ));

        assert_eq!(encode_base64(b"hi"), "aGk=");
        assert_eq!(encode_base64(b"velo"), "dmVsbw==");
    }

    #[test]
    fn test_browser_args_enable_graphics_acceleration() {
        assert!(BROWSER_ARGS.contains("--enable-gpu-rasterization"));
        assert!(BROWSER_ARGS.contains("--enable-zero-copy"));
        assert!(!BROWSER_ARGS.contains("--ignore-gpu-blocklist"));
        assert!(BROWSER_ARGS.contains("BackForwardCache"));
        assert!(BROWSER_ARGS.contains("SpareRendererForSitePerProcess"));
        assert!(BROWSER_ARGS.contains("UseEcoQoSForBackgroundProcess"));
        assert!(BROWSER_ARGS.contains("--renderer-process-limit=4"));
        assert!(!BROWSER_ARGS.contains("--optimize-for-size"));
        assert!(BROWSER_ARGS.contains("--disable-extensions"));
        assert!(BROWSER_ARGS.contains("--webrtc-ip-handling-policy=disable_non_proxied_udp"));
        assert!(BROWSER_ARGS.contains("--force-webrtc-ip-handling-policy=disable_non_proxied_udp"));
        assert!(BROWSER_ARGS.contains("WebRtcHideLocalIpsWithMdns"));
        assert!(!BROWSER_ARGS.contains("--disable-reading-from-canvas"));
        assert!(!BROWSER_ARGS.contains("--disable-gpu"));
    }

    #[test]
    fn test_untrusted_content_cannot_forge_shortcuts_or_spoof_cross_origin_page_meta() {
        assert!(!is_ipc_command_allowed(
            &IpcCommand::Shortcut {
                action: "toggle_bookmark".to_string()
            },
            Some(1),
            false
        ));
        assert!(is_ipc_command_allowed(
            &IpcCommand::Shortcut {
                action: "new_tab".to_string()
            },
            Some(1),
            true
        ));

        // Cross-origin URL spoofing from evil.com claiming bank.com is rejected
        assert_eq!(
            validate_page_meta_update(
                "https://evil.com/phish",
                "https://bank.com/login",
                "Fake Bank\r\n"
            ),
            (Some("Fake Bank".to_string()), None)
        );

        // Internal pages ignore PageMeta completely
        assert_eq!(
            validate_page_meta_update(
                "velo://newtab",
                "https://bank.com/login",
                "Spoof"
            ),
            (None, None)
        );

        // Same-origin SPA navigation updates clean URL and title
        assert_eq!(
            validate_page_meta_update(
                "https://github.com/rust-lang",
                "https://github.com/rust-lang/rust?utm_source=feed",
                "rust-lang/rust"
            ),
            (
                Some("rust-lang/rust".to_string()),
                Some("https://github.com/rust-lang/rust".to_string())
            )
        );
    }

    #[test]
    fn test_download_shortcuts_ipc_privileges_and_interrupt_labels() {
        assert_eq!(
            match_browser_shortcut(0x4A, true, false, false),
            Some("open_downloads")
        );
        assert_eq!(match_browser_shortcut(0x4A, true, false, true), None);

        assert_eq!(
            parse_ipc_command(r#"{"kind":"open_downloads"}"#),
            Some(IpcCommand::OpenDownloads)
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"pause_download","id":42}"#),
            Some(IpcCommand::PauseDownload { id: 42 })
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"resume_download","id":42}"#),
            Some(IpcCommand::ResumeDownload { id: 42 })
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"cancel_download","id":42}"#),
            Some(IpcCommand::CancelDownload { id: 42 })
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"open_download","id":42}"#),
            Some(IpcCommand::OpenDownload { id: 42 })
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"reveal_download","id":42}"#),
            Some(IpcCommand::RevealDownload { id: 42 })
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"open_downloads_folder"}"#),
            Some(IpcCommand::OpenDownloadsFolder)
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"pick_downloads_folder"}"#),
            Some(IpcCommand::PickDownloadsFolder)
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"reset_downloads_folder"}"#),
            Some(IpcCommand::ResetDownloadsFolder)
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"remove_download","id":42}"#),
            Some(IpcCommand::RemoveDownload { id: 42 })
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"clear_downloads"}"#),
            Some(IpcCommand::ClearDownloads)
        );

        // External web pages cannot invoke download control IPCs
        for cmd in [
            IpcCommand::PauseDownload { id: 1 },
            IpcCommand::ResumeDownload { id: 1 },
            IpcCommand::CancelDownload { id: 1 },
            IpcCommand::OpenDownload { id: 1 },
            IpcCommand::RevealDownload { id: 1 },
            IpcCommand::OpenDownloadsFolder,
            IpcCommand::PickDownloadsFolder,
            IpcCommand::ResetDownloadsFolder,
            IpcCommand::RemoveDownload { id: 1 },
            IpcCommand::ClearDownloads,
        ] {
            assert!(!is_ipc_command_allowed(&cmd, Some(1), false));
            assert!(is_ipc_command_allowed(&cmd, Some(1), true));
            assert!(is_ipc_command_allowed(&cmd, None, false));
        }

        assert_eq!(format_interrupt_reason_code(3), "Disk full");
        assert_eq!(format_interrupt_reason_code(14), "Network disconnected");
        assert_eq!(format_interrupt_reason_code(6), "Blocked as malicious");
        assert_eq!(format_interrupt_reason_code(9999), "Download interrupted");
    }
}
