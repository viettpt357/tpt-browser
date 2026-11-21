#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod webview_hooks;
mod win32;

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tao::dpi::{LogicalSize, PhysicalPosition};
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy, EventLoopWindowTarget};
use tao::platform::windows::{WindowBuilderExtWindows, WindowExtWindows};
use tao::window::{Fullscreen, Window, WindowBuilder, WindowId};
use wry::dpi::{Position, Size};
use wry::{
    NewWindowResponse, PageLoadEvent, Rect, WebContext, WebView, WebViewBuilder,
    WebViewBuilderExtWindows,
};

use tpt_browser::adblock::ShieldEngine;
use tpt_browser::ipc::{
    check_source_internal, is_app_menu_popup_ipc_command_allowed, is_ipc_command_allowed,
    is_popup_ipc_command_allowed, is_settings_popup_ipc_command_allowed,
    is_visual_search_panel_ipc_command_allowed, parse_ipc_command,
    parse_visual_search_overlay_ipc, validate_page_meta_update, IpcCommand,
    VisualSearchOverlayCommand,
};
use tpt_browser::privacy::FingerprintGuard;
use tpt_browser::shortcuts::{is_rapid_tab_churn, should_accept_shortcut_event, TAB_SETTLE_DELAY};
use tpt_browser::storage::{
    normalize_permission_origin, BookmarkBarVisibility, BookmarkNode, BrowserState,
    DownloadEntry, DownloadState, PermissionDecision, SavedTab, SitePermissionKind,
    SitePermissionRule, TrackingPreventionLevel, VisualSearchProvider,
};
use tpt_browser::tab_manager::{
    ActivateOutcome, HistoryTraversalDirection, TabStateMachine, IDLE_HIBERNATE_DURATION,
    MAX_LIVE_BACKGROUND_TABS,
};
use tpt_browser::ui::{
    build_chrome_sync_payload, build_ui_sync_payload_cached, CookieEntry, ObservedPermissionSite,
    APP_MENU_POPUP_HTML, BOOKMARK_POPUP_HTML, CHROME_COMPACT_HEIGHT, CHROME_HEIGHT, CHROME_HTML,
    DOWNLOADS_HTML, HISTORY_HTML, NEWTAB_HTML, SETTINGS_HTML, SETTINGS_POPUP_HTML,
    VISUAL_SEARCH_EMPTY_HTML, VISUAL_SEARCH_HEADER_HEIGHT, VISUAL_SEARCH_OVERLAY_HTML,
    VISUAL_SEARCH_PANEL_HTML,
};
use tpt_browser::url_cleaner::{
    clean_tracking_url, extract_host, is_file_url, is_http_or_https, is_internal_url,
    is_safe_navigation_url_for_tab, resolve_input, resolve_quick_find_url, DOWNLOADS_URL,
    HISTORY_URL, NEWTAB_URL, SETTINGS_URL,
};
use tpt_browser::visual_search::{
    build_hover_visual_search_script, build_visual_search_request, detect_image_mime_from_bytes,
    encode_base64, parse_image_data_url, VisualSearchQuery, MAX_VISUAL_SEARCH_IMAGE_BYTES,
};

use webview_hooks::{
    apply_profile_privacy_settings, cached_user_agent, cancel_download_op,
    capture_webview_clip_jpeg, capture_webview_viewport_jpeg, cleanup_window_download_ops,
    clear_webview_browsing_data, configure_webview_and_navigate, delete_all_webview_cookies,
    delete_webview_cookie, delete_webview_cookies_for_domain, fetch_webview_cookies,
    fetch_webview_profile_permissions, harden_chrome_webview, harden_internal_webview,
    install_favicon_listener, install_focus_tracker, install_history_listener,
    install_native_adblocker, install_native_downloads, install_native_shortcuts,
    install_permission_listener, install_side_panel_history_listener,
    install_visual_search_context_menu, is_webview_playing_audio, navigate_webview_visual_search,
    pause_download_op, remove_download_op, resume_download_op, set_webview_memory_level,
    set_webview_profile_permission, suspend_background_webview, try_webview_go_back,
    try_webview_history_step, with_disabled_shield_hosts, BROWSER_ARGS, NEXT_DOWNLOAD_ID,
};
use win32::{
    apply_embedded_window_icon, apply_popup_dark_rounded_dwm, clamp_popup_origin, client_size_px,
    ensure_parent_clip_children, install_event_loop_msg_hook, install_window_subclass,
    is_default_browser, is_hwnd_tree_focused, is_non_default_desktop,
    is_window_still_focused_or_active, mark_host_window, pick_folder_dialog,
    pick_image_file_dialog, prompt_set_default_browser, register_default_browser_capabilities,
    reveal_file_in_explorer, set_process_app_user_model_id, shell_open_path, user_downloads_dir,
    window_client_origin_px, SingleInstanceGuard,
};

const DARK_BG: (u8, u8, u8, u8) = (24, 25, 28, 255);
const POPUP_BG: (u8, u8, u8, u8) = (35, 36, 41, 255);
const VISUAL_SEARCH_PANEL_COMPACT_WIDTH: f64 = 420.0;
const VISUAL_SEARCH_PANEL_WIDE_WIDTH: f64 = 580.0;

#[derive(Debug, Clone)]
pub enum WindowEventKind {
    IpcMessage {
        source_tab_id: Option<u64>,
        raw: String,
    },
    PopupIpcMessage {
        raw: String,
    },
    SettingsPopupIpcMessage {
        raw: String,
    },
    AppMenuPopupIpcMessage {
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
        after_tab_id: u64,
    },
    AdBlocked {
        tab_id: u64,
    },
    Shortcut {
        action: String,
        queued_at: Instant,
    },
    SettleActiveTab {
        seq: u64,
    },
    RestoreWebviewFocus,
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
    CookiesLoaded {
        cookies: Vec<CookieEntry>,
    },
    RefreshCookiesRequested,
    ProfilePermissionsLoaded {
        rules: Vec<SitePermissionRule>,
    },
    PermissionObserved {
        origin: String,
        kind: SitePermissionKind,
    },
    VisualSearchPanelIpcMessage {
        raw: String,
    },
    VisualSearchOverlayIpcMessage {
        raw: String,
    },
    VisualSearchEmptyIpcMessage {
        raw: String,
    },
    StartVisualSearchCapture,
    VisualSearchImageUrl {
        url: String,
    },
    VisualSearchImageBytes {
        bytes: Vec<u8>,
        mime: String,
        filename: String,
    },
    VisualSearchViewportCaptured {
        tab_id: u64,
        jpeg_bytes: Vec<u8>,
    },
    VisualSearchPanelHistoryChanged {
        url: Option<String>,
        can_go_back: bool,
    },
    VisualSearchPanelLoadChanged {
        loading: bool,
    },
    OpenVisualSearchResultTab {
        url: String,
    },
    CloseWindow,
}

#[derive(Debug, Clone)]
pub enum UserEvent {
    Window {
        window_id: WindowId,
        kind: WindowEventKind,
    },
    OpenNewWindow(Option<String>),
    OpenIncognitoWindow(Option<String>),
    SyncBookmarkState,
    OpenExternalUrl(String),
    AutoHibernateTick,
}

struct TabWebView {
    webview: WebView,
    alive: Arc<AtomicBool>,
    visible: Cell<Option<bool>>,
    bounds_px: Cell<Option<(i32, i32, i32, i32)>>,
}

impl TabWebView {
    fn new(webview: WebView, alive: Arc<AtomicBool>) -> Self {
        Self {
            webview,
            alive,
            visible: Cell::new(None),
            bounds_px: Cell::new(None),
        }
    }
}

impl Drop for TabWebView {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
    }
}

pub fn generate_session_seed() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    let pid = std::process::id() as u64;
    nanos ^ (pid.rotate_left(17)) ^ 0xA5A5_5A5A_F0F0_0F0F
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
        && is_file_url(old_url) == is_file_url(new_url)
        && old_shield == new_shield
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

fn compute_chrome_rect_px(window: &Window, show_bookmarks_bar: bool) -> (i32, i32, i32, i32) {
    let (w, _) = client_size_px(window);
    (0, 0, w.max(1), chrome_height_px(window, show_bookmarks_bar).max(1))
}

fn compute_chrome_rect(window: &Window, show_bookmarks_bar: bool) -> Rect {
    let (x, y, w, h) = compute_chrome_rect_px(window, show_bookmarks_bar);
    physical_rect(x, y, w, h)
}

pub fn compute_visual_search_panel_width_px(win_w_px: i32, scale: f64, wide: bool) -> i32 {
    let safe_w = win_w_px.max(1);
    let safe_scale = if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    };
    let desired_log = if wide {
        VISUAL_SEARCH_PANEL_WIDE_WIDTH
    } else {
        VISUAL_SEARCH_PANEL_COMPACT_WIDTH
    };
    let desired_px = (desired_log * safe_scale).round() as i32;
    let min_content_px = ((340.0 * safe_scale).round() as i32).min((safe_w * 45) / 100);
    let max_panel_px = (safe_w - min_content_px - 1).max(1);
    let min_panel_px = ((320.0 * safe_scale).round() as i32)
        .min(safe_w / 2)
        .min(max_panel_px);
    desired_px.clamp(min_panel_px.max(1), max_panel_px)
}

type SplitPanelRects = ((i32, i32, i32, i32), (i32, i32, i32, i32));

pub fn compute_split_rects_px(
    win_w_px: i32,
    win_h_px: i32,
    top: i32,
    scale: f64,
    panel_open: bool,
    panel_wide: bool,
) -> ((i32, i32, i32, i32), Option<SplitPanelRects>) {
    let safe_w = win_w_px.max(1);
    let avail_h = (win_h_px - top).max(1);
    if !panel_open {
        return ((0, top, safe_w, avail_h), None);
    }
    let safe_scale = if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    };
    let panel_w = compute_visual_search_panel_width_px(safe_w, safe_scale, panel_wide);
    let content_w = (safe_w - panel_w - 1).max(1);
    let panel_x = content_w + 1;
    let header_h = ((VISUAL_SEARCH_HEADER_HEIGHT * safe_scale).round() as i32)
        .clamp(1, (avail_h - 1).max(1));
    let results_y = top + header_h;
    let results_h = (avail_h - header_h).max(1);
    (
        (0, top, content_w, avail_h),
        Some((
            (panel_x, top, panel_w, header_h),
            (panel_x, results_y, panel_w, results_h),
        )),
    )
}

fn compute_split_content_and_panel_rects_px(
    window: &Window,
    is_fullscreen: bool,
    show_bookmarks_bar: bool,
    panel_open: bool,
    panel_wide: bool,
) -> ((i32, i32, i32, i32), Option<SplitPanelRects>) {
    let (w, h) = client_size_px(window);
    let top = if is_fullscreen {
        0
    } else {
        chrome_height_px(window, show_bookmarks_bar)
    };
    compute_split_rects_px(
        w,
        h,
        top,
        window.scale_factor(),
        !is_fullscreen && panel_open,
        panel_wide,
    )
}

fn focus_webview_if_needed(wv: &WebView) {
    use wry::WebViewExtWindows;
    if !is_hwnd_tree_focused(wv.hwnd().0 as isize) {
        let _ = wv.focus();
    }
}

static NEXT_INCOGNITO_DIR_ID: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

struct TempDirGuard(std::path::PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn should_show_bookmarks_bar(vis: BookmarkBarVisibility, active_url: &str) -> bool {
    match vis {
        BookmarkBarVisibility::Always => true,
        BookmarkBarVisibility::OnlyOnNewTabs => active_url.eq_ignore_ascii_case(NEWTAB_URL),
        BookmarkBarVisibility::Never => false,
    }
}

pub fn should_hide_popup_on_blur(still_focused_inside_popup: bool) -> bool {
    !still_focused_inside_popup
}

pub fn should_restore_focus_on_activate(
    activate_kind: u16,
    is_minimized: bool,
    popup_open: bool,
    any_webview_focused: bool,
) -> bool {
    activate_kind == 1 && !is_minimized && !popup_open && !any_webview_focused
}

struct FloatingPopupHost {
    window: Window,
    webview: WebView,
    visible: bool,
    pending_show: bool,
    ready: bool,
    pending_script: Option<String>,
    desired_screen_xy: (i32, i32),
    last_size_px: (i32, i32),
    open_folder_id: Option<u64>,
    last_blur_hide: Option<(Option<u64>, Instant)>,
}

struct VisualSearchPanel {
    header_webview: WebView,
    results_webview: WebView,
    alive: Arc<AtomicBool>,
    header_ready: bool,
    wide: bool,
    loading: bool,
    can_go_back: bool,
    current_url: Option<String>,
    showing_empty_page: bool,
    cdp_configured: bool,
    last_query: Option<VisualSearchQuery>,
    header_visible: Cell<Option<bool>>,
    results_visible: Cell<Option<bool>>,
    header_bounds_px: Cell<Option<(i32, i32, i32, i32)>>,
    results_bounds_px: Cell<Option<(i32, i32, i32, i32)>>,
}

impl Drop for VisualSearchPanel {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
    }
}

struct VisualSearchOverlay {
    webview: WebView,
    ready: bool,
    pending_data_url: Option<String>,
    visible: Cell<Option<bool>>,
    bounds_px: Cell<Option<(i32, i32, i32, i32)>>,
}

struct BrowserController {
    window: Window,
    proxy: EventLoopProxy<UserEvent>,
    web_context: WebContext,
    chrome_webview: WebView,
    content_webviews: HashMap<u64, TabWebView>,
    bookmark_popup: Option<FloatingPopupHost>,
    settings_popup: Option<FloatingPopupHost>,
    app_menu_popup: Option<FloatingPopupHost>,
    visual_search_panel: Option<VisualSearchPanel>,
    visual_search_overlay: Option<VisualSearchOverlay>,
    tabs: TabStateMachine,
    state: Arc<RwLock<BrowserState>>,
    shield: Arc<ShieldEngine>,
    session_seed: u64,
    is_fullscreen: bool,
    is_incognito: bool,
    is_secondary_window: bool,
    incognito_downloads: Vec<DownloadEntry>,
    incognito_disabled_shield: Option<Arc<RwLock<HashSet<String>>>>,
    incognito_yt_nonstop: bool,
    incognito_permissions: Option<Arc<RwLock<Vec<SitePermissionRule>>>>,
    incognito_default_permissions: Option<Arc<RwLock<BTreeMap<SitePermissionKind, PermissionDecision>>>>,
    incognito_tracking_prevention: TrackingPreventionLevel,
    incognito_visual_search_provider: Option<Arc<RwLock<VisualSearchProvider>>>,
    incognito_visual_search_hover_enabled: bool,
    is_default_browser: bool,
    dismissed_download_id: Option<u64>,
    session_download_ids: HashSet<u64>,
    download_exists_cache: HashMap<u64, bool>,
    cached_cookies: Vec<CookieEntry>,
    observed_permissions: Vec<ObservedPermissionSite>,
    settings_filter_site: Option<String>,
    state_dirty: bool,
    last_adblock_sync: Instant,
    last_new_tab_at: Option<Instant>,
    last_cycle_tab_at: Option<Instant>,
    last_tab_churn_at: Option<Instant>,
    tab_settle_seq: u64,
    deferred_newtab_focus_address: bool,
    deferred_focus_content: bool,
    pending_tab_settle: Arc<Mutex<Option<(u64, Instant)>>>,
    tab_settle_thread_active: Arc<AtomicBool>,
    chrome_visible: Cell<Option<bool>>,
    chrome_bounds_px: Cell<Option<(i32, i32, i32, i32)>>,
    last_focus_was_chrome: Arc<AtomicBool>,
    // Keep last so child WebViews and WebContext drop before deleting the temporary profile dir.
    _incognito_dir_guard: Option<TempDirGuard>,
}

impl BrowserController {
    fn new_webview_builder<'a>(
        web_context: &'a mut WebContext,
        is_incognito: bool,
    ) -> WebViewBuilder<'a> {
        let builder = WebViewBuilder::new_with_web_context(web_context)
            .with_focused(false)
            .with_browser_accelerator_keys(false);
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
        is_secondary_window: bool,
        restored_tabs: &[SavedTab],
        initial_url: Option<&str>,
    ) -> Result<Self, wry::Error> {
        window.set_background_color(Some(DARK_BG));
        apply_embedded_window_icon(&window);
        ensure_parent_clip_children(&window);
        install_window_subclass(&window, proxy.clone());
        if !is_incognito {
            mark_host_window(&window);
        }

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
            (WebContext::new(Some(profile_dir)), None)
        };

        let initial_vis = state
            .read()
            .map(|s| s.bookmark_bar_visibility)
            .unwrap_or_default();
        let show_initial_bookmarks = initial_vis == BookmarkBarVisibility::Always
            || (initial_vis == BookmarkBarVisibility::OnlyOnNewTabs
                && initial_url.is_none()
                && restored_tabs.is_empty());
        let chrome_rect = compute_chrome_rect(&window, show_initial_bookmarks);
        let chrome_proxy = proxy.clone();
        let allow_chrome_html = Arc::new(AtomicBool::new(true));
        let chrome_webview = Self::new_webview_builder(&mut web_context, is_incognito)
            .with_bounds(chrome_rect)
            .with_background_color(DARK_BG)
            .with_additional_browser_args(BROWSER_ARGS)
            .with_html(CHROME_HTML)
            .with_devtools(false)
            .with_navigation_handler(move |url| {
                let u = url.trim();
                if u.eq_ignore_ascii_case("about:blank") {
                    return true;
                }
                u.starts_with("data:text/html") && allow_chrome_html.swap(false, Ordering::SeqCst)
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
        let last_focus_was_chrome = Arc::new(AtomicBool::new(false));
        harden_chrome_webview(&chrome_webview);
        install_native_shortcuts(&chrome_webview, window_id, proxy.clone());
        install_focus_tracker(&chrome_webview, Arc::clone(&last_focus_was_chrome), true);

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

        let (
            incognito_disabled_shield,
            incognito_yt_nonstop,
            incognito_permissions,
            incognito_default_permissions,
            initial_tracking_prevention,
            initial_permission_rules,
            incognito_visual_search_provider,
            incognito_visual_search_hover_enabled,
        ) = {
            let guard = state.read().ok();
            let yt_nonstop = guard.as_ref().map(|s| s.yt_nonstop_enabled).unwrap_or(true);
            let tracking = guard
                .as_ref()
                .map(|s| s.tracking_prevention)
                .unwrap_or_default();
            let rules = guard
                .as_ref()
                .map(|s| s.site_permissions.clone())
                .unwrap_or_default();
            let defaults = guard
                .as_ref()
                .map(|s| s.default_permissions.clone())
                .unwrap_or_default();
            let vs_provider = guard
                .as_ref()
                .map(|s| s.visual_search_provider)
                .unwrap_or_default();
            let vs_hover = guard
                .as_ref()
                .map(|s| s.visual_search_hover_enabled)
                .unwrap_or(true);
            let shield_hosts = if is_incognito {
                let hosts = guard
                    .as_ref()
                    .map(|s| s.disabled_shield_hosts.clone())
                    .unwrap_or_default();
                Some(Arc::new(RwLock::new(hosts)))
            } else {
                None
            };
            let incog_perms = is_incognito.then(|| Arc::new(RwLock::new(rules.clone())));
            let incog_defs = is_incognito.then(|| Arc::new(RwLock::new(defaults)));
            let incog_vs_prov = is_incognito.then(|| Arc::new(RwLock::new(vs_provider)));
            (
                shield_hosts,
                yt_nonstop,
                incog_perms,
                incog_defs,
                tracking,
                rules,
                incog_vs_prov,
                vs_hover,
            )
        };

        apply_profile_privacy_settings(
            &chrome_webview,
            initial_tracking_prevention,
            &initial_permission_rules,
        );

        let mut controller = Self {
            window,
            proxy,
            web_context,
            chrome_webview,
            content_webviews: HashMap::new(),
            bookmark_popup: None,
            settings_popup: None,
            app_menu_popup: None,
            visual_search_panel: None,
            visual_search_overlay: None,
            tabs,
            state,
            shield,
            session_seed: generate_session_seed(),
            is_fullscreen: false,
            is_incognito,
            is_secondary_window,
            incognito_downloads: Vec::new(),
            incognito_disabled_shield,
            incognito_yt_nonstop,
            incognito_permissions,
            incognito_default_permissions,
            incognito_tracking_prevention: initial_tracking_prevention,
            incognito_visual_search_provider,
            incognito_visual_search_hover_enabled,
            is_default_browser: is_default_browser(),
            dismissed_download_id: None,
            session_download_ids: HashSet::new(),
            download_exists_cache: HashMap::new(),
            cached_cookies: Vec::new(),
            observed_permissions: Vec::new(),
            settings_filter_site: None,
            state_dirty: false,
            last_adblock_sync: Instant::now() - Duration::from_secs(1),
            last_new_tab_at: None,
            last_cycle_tab_at: None,
            last_tab_churn_at: None,
            tab_settle_seq: 0,
            deferred_newtab_focus_address: false,
            deferred_focus_content: false,
            pending_tab_settle: Arc::new(Mutex::new(None)),
            tab_settle_thread_active: Arc::new(AtomicBool::new(false)),
            chrome_visible: Cell::new(None),
            chrome_bounds_px: Cell::new(None),
            last_focus_was_chrome,
            _incognito_dir_guard,
        };

        controller.refresh_download_exists_cache();
        let active_id = controller.tabs.active_tab_id();
        controller.spawn_or_rebuild_tab_webview(active_id);
        controller.sync_ui();
        controller.window.set_visible(true);
        controller.window.set_maximized(true);
        controller.update_visibility_and_bounds();
        ensure_parent_clip_children(&controller.window);
        controller.window.set_focus();
        if controller
            .tabs
            .active_tab()
            .is_some_and(|t| t.url.eq_ignore_ascii_case(NEWTAB_URL))
        {
            controller
                .last_focus_was_chrome
                .store(true, Ordering::Relaxed);
            focus_webview_if_needed(&controller.chrome_webview);
            let _ = controller
                .chrome_webview
                .evaluate_script("window.__veloFocusAddress && window.__veloFocusAddress();");
        } else {
            controller.focus_active_content();
        }

        Ok(controller)
    }

    fn is_shield_enabled_for_url(&self, url: &str) -> bool {
        if let Some(disabled) = &self.incognito_disabled_shield {
            let Some(host) = extract_host(url) else {
                return true;
            };
            return disabled
                .read()
                .map(|hosts| !ShieldEngine::is_host_disabled(Some(&host), &hosts))
                .unwrap_or(true);
        }
        self.state
            .read()
            .map(|s| s.is_shield_enabled_for_url(url))
            .unwrap_or(true)
    }

    fn is_yt_nonstop_enabled(&self) -> bool {
        if self.is_incognito {
            return self.incognito_yt_nonstop;
        }
        self.state
            .read()
            .map(|s| s.yt_nonstop_enabled)
            .unwrap_or(true)
    }

    fn active_visual_search_provider(&self) -> VisualSearchProvider {
        if let Some(incog) = &self.incognito_visual_search_provider {
            return incog.read().map(|g| *g).unwrap_or_default();
        }
        self.state
            .read()
            .map(|s| s.visual_search_provider)
            .unwrap_or_default()
    }

    fn is_visual_search_hover_enabled(&self) -> bool {
        if self.is_incognito {
            return self.incognito_visual_search_hover_enabled;
        }
        self.state
            .read()
            .map(|s| s.visual_search_hover_enabled)
            .unwrap_or(true)
    }

    fn is_youtube_url(url: &str) -> bool {
        extract_host(url).is_some_and(|host| {
            host == "youtube.com" || host.ends_with(".youtube.com") || host == "youtu.be"
        })
    }

    fn is_youtube_tab_keepalive(&self, tab_id: u64) -> bool {
        self.is_yt_nonstop_enabled()
            && self
                .tabs
                .get_tab(tab_id)
                .is_some_and(|t| Self::is_youtube_url(&t.url))
    }

    fn refresh_default_browser_status(&mut self) {
        let current = is_default_browser();
        if self.is_default_browser != current {
            self.is_default_browser = current;
            self.sync_ui();
        }
    }

    fn mutate_persistent_state(
        &mut self,
        immediate: bool,
        f: impl FnOnce(&mut BrowserState) -> bool,
    ) -> bool {
        if self.is_incognito {
            return false;
        }
        if let Ok(mut st) = self.state.write() {
            if f(&mut st) {
                if immediate {
                    let _ = st.save();
                    self.state_dirty = false;
                } else {
                    self.state_dirty = true;
                }
                return true;
            }
        }
        false
    }

    fn flush_dirty_state(&mut self) {
        if self.is_incognito || !self.state_dirty {
            return;
        }
        if let Ok(st) = self.state.read() {
            if st.save().is_ok() {
                self.state_dirty = false;
            }
        }
    }

    fn refresh_download_exists_cache(&mut self) {
        self.download_exists_cache.clear();
        if self.is_incognito {
            for d in &self.incognito_downloads {
                if d.state == DownloadState::Completed {
                    let exists = !d.path.is_empty() && Path::new(&d.path).is_file();
                    self.download_exists_cache.insert(d.id, exists);
                }
            }
        } else if let Ok(st) = self.state.read() {
            for d in &st.downloads {
                if d.state == DownloadState::Completed {
                    let exists = !d.path.is_empty() && Path::new(&d.path).is_file();
                    self.download_exists_cache.insert(d.id, exists);
                }
            }
        }
    }

    fn spawn_or_rebuild_tab_webview(&mut self, tab_id: u64) {
        self.content_webviews.remove(&tab_id);
        self.tabs.reset_webview_history(tab_id);
        self.enforce_live_tab_cap();

        let Some(tab_info) = self.tabs.get_tab(tab_id).cloned() else {
            return;
        };

        let shield_enabled = self.is_shield_enabled_for_url(&tab_info.url);
        let hover_script =
            build_hover_visual_search_script(self.is_visual_search_hover_enabled());
        // Hover script runs before FingerprintGuard so it captures rawPost before bridge globals are deleted.
        let init_script = format!(
            "{}\n{}\n{}\n{}",
            self.shield.build_shield_script(shield_enabled),
            self.shield
                .build_yt_nonstop_script(self.is_yt_nonstop_enabled()),
            hover_script,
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
        let adblock_state = Arc::clone(&self.state);
        let nav_incognito_shield = self.incognito_disabled_shield.clone();
        let popup_incognito_shield = self.incognito_disabled_shield.clone();

        let live_host = Arc::new(Mutex::new(extract_host(&tab_info.url)));
        let nav_live_host = Arc::clone(&live_host);
        let popup_live_host = Arc::clone(&live_host);

        let is_internal_tab = is_internal_url(&tab_info.url);
        let is_file_tab = is_file_url(&tab_info.url);
        let allow_initial_data = Arc::new(AtomicBool::new(is_internal_tab));

        let is_active = self.tabs.active_tab_id() == tab_id;
        let show_bookmarks = self.show_bookmarks_bar();
        let (content_px, _) = compute_split_content_and_panel_rects_px(
            &self.window,
            self.is_fullscreen,
            show_bookmarks,
            self.visual_search_panel.is_some(),
            self.visual_search_panel.as_ref().is_some_and(|p| p.wide),
        );
        let rect = physical_rect(content_px.0, content_px.1, content_px.2, content_px.3);
        let initially_visible =
            is_active && (self.visual_search_overlay.is_none() || self.is_fullscreen);
        self.tabs.set_loading(tab_id, !is_internal_tab);

        let mut builder = Self::new_webview_builder(&mut self.web_context, self.is_incognito)
            .with_bounds(rect)
            .with_background_color(DARK_BG)
            .with_additional_browser_args(BROWSER_ARGS)
            .with_devtools(!is_internal_tab)
            .with_visible(initially_visible)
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

                if !is_safe_navigation_url_for_tab(&nav_url, is_file_tab) {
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
                let blocked = with_disabled_shield_hosts(
                    &nav_state,
                    nav_incognito_shield.as_ref(),
                    |disabled| {
                        nav_shield.should_block_navigation(
                            &nav_url,
                            current_host.as_deref(),
                            disabled,
                        )
                    },
                )
                .unwrap_or(false);

                if blocked {
                    let _ = nav_proxy.send_event(UserEvent::Window {
                        window_id,
                        kind: WindowEventKind::AdBlocked { tab_id },
                    });
                    return false;
                }

                let is_auth_nav = ShieldEngine::is_auth_exempt_host(current_host.as_deref())
                    || ShieldEngine::is_auth_exempt_host(extract_host(&nav_url).as_deref());
                let cleaned = if is_auth_nav {
                    nav_url.clone()
                } else {
                    clean_tracking_url(&nav_url)
                };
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
            .with_new_window_req_handler(move |popup_url: String, features| {
                let current_host = popup_live_host.lock().ok().and_then(|g| g.clone());
                let has_explicit_size = features.size.is_some() || features.position.is_some();
                let is_blank = popup_url.trim().is_empty()
                    || popup_url.trim().eq_ignore_ascii_case("about:blank");

                if !is_blank && !is_http_or_https(&popup_url) && !(is_file_tab && is_file_url(&popup_url)) {
                    return NewWindowResponse::Deny;
                }

                let blocked = if is_blank {
                    false
                } else {
                    with_disabled_shield_hosts(
                        &popup_state,
                        popup_incognito_shield.as_ref(),
                        |disabled| {
                            popup_shield.should_block_navigation(
                                &popup_url,
                                current_host.as_deref(),
                                disabled,
                            )
                        },
                    )
                    .unwrap_or(false)
                };

                if blocked {
                    let _ = popup_proxy.send_event(UserEvent::Window {
                        window_id,
                        kind: WindowEventKind::AdBlocked { tab_id },
                    });
                    return NewWindowResponse::Deny;
                }

                if ShieldEngine::should_allow_native_popup(
                    &popup_url,
                    current_host.as_deref(),
                    has_explicit_size,
                ) {
                    return NewWindowResponse::Allow;
                }

                let cleaned = clean_tracking_url(&popup_url);
                if is_http_or_https(&cleaned) || (is_file_tab && is_file_url(&cleaned)) {
                    let _ = popup_proxy.send_event(UserEvent::Window {
                        window_id,
                        kind: WindowEventKind::OpenPopupInNewTab {
                            url: cleaned,
                            after_tab_id: tab_id,
                        },
                    });
                }
                NewWindowResponse::Deny
            });

        if tab_info.url.eq_ignore_ascii_case(HISTORY_URL) {
            builder = builder.with_html(HISTORY_HTML);
        } else if tab_info.url.eq_ignore_ascii_case(DOWNLOADS_URL) {
            builder = builder.with_html(DOWNLOADS_HTML);
        } else if tab_info.url.eq_ignore_ascii_case(SETTINGS_URL) {
            builder = builder.with_html(SETTINGS_HTML);
        } else if is_internal_tab {
            builder = builder.with_html(NEWTAB_HTML);
        } else {
            if let Some(ua) = cached_user_agent() {
                builder = builder.with_user_agent(ua);
            }
            builder = builder.with_initialization_script_for_main_only(&init_script, false);
        }

        if let Ok(wv) = builder.build_as_child(&self.window) {
            let alive = Arc::new(AtomicBool::new(true));
            if is_internal_tab {
                harden_internal_webview(&wv);
            } else {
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
                    adblock_state,
                    self.incognito_disabled_shield.clone(),
                    Arc::clone(&live_host),
                    self.proxy.clone(),
                );
                install_permission_listener(
                    &wv,
                    window_id,
                    Arc::clone(&self.state),
                    self.incognito_permissions.clone(),
                    self.incognito_default_permissions.clone(),
                    self.proxy.clone(),
                );
                install_visual_search_context_menu(
                    &wv,
                    window_id,
                    Arc::clone(&self.state),
                    self.incognito_visual_search_provider.clone(),
                    self.proxy.clone(),
                );
            }
            install_native_shortcuts(&wv, window_id, self.proxy.clone());
            install_focus_tracker(&wv, Arc::clone(&self.last_focus_was_chrome), false);
            set_webview_memory_level(&wv, !is_active);
            if (tab_info.zoom_factor - 1.0).abs() > f64::EPSILON {
                let _ = wv.zoom(tab_info.zoom_factor);
            }
            if !is_internal_tab {
                configure_webview_and_navigate(&wv, tab_info.url, Arc::clone(&alive));
            }
            self.content_webviews
                .insert(tab_id, TabWebView::new(wv, alive));
        }
    }

    fn show_bookmarks_bar(&self) -> bool {
        let vis = self
            .state
            .read()
            .map(|s| s.bookmark_bar_visibility)
            .unwrap_or_default();
        let active_url = self
            .tabs
            .active_tab()
            .map(|t| t.url.as_str())
            .unwrap_or(NEWTAB_URL);
        should_show_bookmarks_bar(vis, active_url)
    }

    fn popup_window_id(&self) -> Option<WindowId> {
        self.bookmark_popup.as_ref().map(|p| p.window.id())
    }

    fn settings_popup_window_id(&self) -> Option<WindowId> {
        self.settings_popup.as_ref().map(|p| p.window.id())
    }

    fn app_menu_popup_window_id(&self) -> Option<WindowId> {
        self.app_menu_popup.as_ref().map(|p| p.window.id())
    }

    fn mutate_bookmarks_state(&self, f: impl FnOnce(&mut BrowserState) -> bool) -> bool {
        let Ok(mut st) = self.state.write() else {
            return false;
        };
        if !f(&mut st) {
            return false;
        }
        let _ = st.save();
        true
    }

    fn notify_bookmarks_changed(&self) {
        self.update_visibility_and_bounds();
        self.sync_ui();
        let _ = self.proxy.send_event(UserEvent::SyncBookmarkState);
    }

    fn hide_owned_popup(slot: &mut Option<FloatingPopupHost>, from_blur: bool) {
        if let Some(popup) = slot {
            if from_blur {
                popup.last_blur_hide = Some((popup.open_folder_id, Instant::now()));
            } else {
                popup.last_blur_hide = None;
            }
            popup.visible = false;
            popup.pending_show = false;
            popup.open_folder_id = None;
            let _ = popup.window.set_visible(false);
        }
    }

    fn hide_bookmark_popup(&mut self, from_blur: bool) {
        Self::hide_owned_popup(&mut self.bookmark_popup, from_blur);
    }

    fn hide_settings_popup(&mut self, from_blur: bool) {
        Self::hide_owned_popup(&mut self.settings_popup, from_blur);
    }

    fn hide_app_menu_popup(&mut self, from_blur: bool) {
        Self::hide_owned_popup(&mut self.app_menu_popup, from_blur);
    }

    fn hide_all_popups(&mut self) {
        self.hide_bookmark_popup(false);
        self.hide_settings_popup(false);
        self.hide_app_menu_popup(false);
    }

    fn should_hide_popup_host_on_blur(popup: Option<&FloatingPopupHost>) -> bool {
        let Some(popup) = popup else {
            return false;
        };
        if !popup.visible || popup.pending_show {
            return false;
        }
        let still_inside = is_window_still_focused_or_active(popup.window.hwnd() as isize);
        should_hide_popup_on_blur(still_inside)
    }

    fn should_hide_popup_on_window_blur(&self) -> bool {
        Self::should_hide_popup_host_on_blur(self.bookmark_popup.as_ref())
    }

    fn should_hide_settings_popup_on_blur(&self) -> bool {
        Self::should_hide_popup_host_on_blur(self.settings_popup.as_ref())
    }

    fn should_hide_app_menu_popup_on_blur(&self) -> bool {
        Self::should_hide_popup_host_on_blur(self.app_menu_popup.as_ref())
    }

    fn build_app_menu_popup_payload(&self, collapse_submenus: bool) -> Option<String> {
        let state_guard = self.state.read().ok()?;
        let active_tab = self.tabs.active_tab();
        let active_url = active_tab
            .map(|t| t.url.clone())
            .unwrap_or_else(|| NEWTAB_URL.to_string());
        let active_is_http = is_http_or_https(&active_url);
        let active_is_internal = is_internal_url(&active_url);
        let active_bookmarked = state_guard.is_bookmarked(&active_url);
        let zoom_percent = active_tab
            .map(|t| (t.zoom_factor * 100.0).round() as u32)
            .unwrap_or(100);
        let downloads = if self.is_incognito {
            self.incognito_downloads.as_slice()
        } else {
            state_guard.downloads.as_slice()
        };
        let (_, active_downloads_count) = tpt_browser::ui::select_active_download_badge(
            downloads,
            None,
            Some(&self.session_download_ids),
        );
        let val = serde_json::json!({
            "is_incognito": self.is_incognito,
            "zoom_percent": zoom_percent,
            "is_fullscreen": self.is_fullscreen,
            "active_is_http": active_is_http,
            "active_is_internal": active_is_internal,
            "active_bookmarked": active_bookmarked,
            "bookmark_bar_visibility": state_guard.bookmark_bar_visibility,
            "active_downloads_count": active_downloads_count,
            "is_default_browser": self.is_default_browser,
            "collapse_submenus": collapse_submenus,
        });
        serde_json::to_string(&val).ok()
    }

    fn ensure_app_menu_popup(
        &mut self,
        target_loop: &EventLoopWindowTarget<UserEvent>,
    ) -> Option<&mut FloatingPopupHost> {
        if self.app_menu_popup.is_none() {
            self.app_menu_popup = Self::create_owned_popup(
                &self.window,
                target_loop,
                &mut self.web_context,
                self.is_incognito,
                APP_MENU_POPUP_HTML,
                284.0,
                520.0,
                self.proxy.clone(),
                |raw| WindowEventKind::AppMenuPopupIpcMessage { raw },
            );
        }
        self.app_menu_popup.as_mut()
    }

    fn show_app_menu_popup(
        &mut self,
        target_loop: &EventLoopWindowTarget<UserEvent>,
        x: f64,
        y: f64,
    ) {
        self.hide_bookmark_popup(false);
        self.hide_settings_popup(false);
        if let Some(popup) = self.app_menu_popup.as_mut() {
            if popup.visible || popup.pending_show {
                self.hide_app_menu_popup(false);
                return;
            }
            if let Some((_, at)) = popup.last_blur_hide.take() {
                if at.elapsed() < Duration::from_millis(300) {
                    return;
                }
            }
        }
        let scale = self.window.scale_factor();
        let (origin_x, origin_y) = window_client_origin_px(&self.window);
        let (cw, _) = client_size_px(&self.window);
        let pop_w_px = (284.0 * scale).round() as i32;
        let rel_x = ((x * scale).round() as i32 - pop_w_px)
            .min(cw - pop_w_px - 8)
            .max(8);
        let screen_x = origin_x + rel_x;
        let screen_y = origin_y + (y * scale).round() as i32;
        let Some(raw_json) = self.build_app_menu_popup_payload(true) else {
            return;
        };
        let js = format!("window.__veloSetAppMenuState && window.__veloSetAppMenuState({raw_json});");
        let Some(popup) = self.ensure_app_menu_popup(target_loop) else {
            return;
        };
        popup.desired_screen_xy = (screen_x, screen_y);
        popup.last_blur_hide = None;
        popup.pending_show = true;
        if popup.ready {
            popup.pending_script = None;
            let _ = popup.webview.evaluate_script(&js);
        } else {
            popup.pending_script = Some(js);
        }
    }

    fn resize_app_menu_popup(&mut self, width_log: f64, height_log: f64) {
        Self::resize_owned_popup(
            &self.window,
            &mut self.app_menu_popup,
            width_log,
            height_log,
            260.0,
            340.0,
            120.0,
            720.0,
        );
    }

    fn sync_app_menu_popup(&self, collapse_submenus: bool) {
        let Some(popup) = &self.app_menu_popup else {
            return;
        };
        if !popup.ready || (!popup.visible && !popup.pending_show) {
            return;
        }
        let Some(raw_json) = self.build_app_menu_popup_payload(collapse_submenus) else {
            return;
        };
        let js = format!("window.__veloSetAppMenuState && window.__veloSetAppMenuState({raw_json});");
        let _ = popup.webview.evaluate_script(&js);
    }

    fn print_active_page(&self) {
        if self
            .tabs
            .active_tab()
            .is_some_and(|t| !is_internal_url(&t.url))
        {
            self.eval_on_active("window.print();");
        }
    }

    fn translate_active_page(&mut self) {
        let Some(url) = self.tabs.active_tab().map(|t| t.url.clone()) else {
            return;
        };
        if !is_http_or_https(&url) {
            return;
        }
        let encoded: String = url::form_urlencoded::byte_serialize(url.as_bytes()).collect();
        let translate_url = format!("https://translate.google.com/translate?sl=auto&tl=en&u={encoded}");
        self.open_url_in_new_tab(&translate_url);
    }

    fn build_bookmark_popup_payload(
        &self,
        mode: &str,
        target_id: Option<u64>,
        parent_folder_id: Option<u64>,
    ) -> Option<String> {
        if mode == "tab_context" {
            let tab_id = target_id?;
            let tabs = self.tabs.tabs();
            let tab_index = tabs.iter().position(|t| t.id == tab_id)?;
            let t = &tabs[tab_index];
            let has_other_tabs = tabs.iter().any(|o| o.id != tab_id && !o.pinned);
            let has_tabs_right = tabs[tab_index + 1..].iter().any(|o| !o.pinned);
            let val = serde_json::json!({
                "mode": "tab_context",
                "tab": {
                    "id": t.id,
                    "title": t.title,
                    "url": t.url,
                    "active": t.id == self.tabs.active_tab_id(),
                    "pinned": t.pinned,
                    "hibernated": t.hibernated,
                },
                "tab_index": tab_index,
                "tabs_count": tabs.len(),
                "has_other_tabs": has_other_tabs,
                "has_tabs_right": has_tabs_right,
            });
            return serde_json::to_string(&val).ok();
        }

        let state_guard = self.state.read().ok()?;
        let active_url = self
            .tabs
            .active_tab()
            .map(|t| t.url.clone())
            .unwrap_or_else(|| NEWTAB_URL.to_string());
        let active_is_http = is_http_or_https(&active_url);
        let active_bookmarked = state_guard.is_bookmarked(&active_url);
        let target = target_id.and_then(|id| state_guard.find_bookmark_node(id)).cloned();
        let folder = if mode == "folder" {
            target_id.and_then(|id| state_guard.find_bookmark_node(id)).cloned()
        } else {
            None
        };
        let folders: Vec<serde_json::Value> = state_guard
            .bookmarks
            .iter()
            .filter_map(|n| match n {
                BookmarkNode::Folder { id, title, .. } => {
                    Some(serde_json::json!({ "id": id, "title": title }))
                }
                BookmarkNode::Link { .. } => None,
            })
            .collect();
        let val = serde_json::json!({
            "mode": mode,
            "target": target,
            "parent_folder_id": parent_folder_id,
            "folder": folder,
            "folders": folders,
            "active_is_http": active_is_http,
            "active_bookmarked": active_bookmarked,
            "bookmark_bar_visibility": state_guard.bookmark_bar_visibility,
        });
        serde_json::to_string(&val).ok()
    }

    fn build_settings_popup_payload(&self, force_default_tab: bool) -> Option<String> {
        let state_guard = self.state.read().ok()?;
        let active_url = self
            .tabs
            .active_tab()
            .map(|t| t.url.clone())
            .unwrap_or_else(|| NEWTAB_URL.to_string());
        let target_origin = self
            .settings_filter_site
            .as_deref()
            .and_then(normalize_permission_origin)
            .or_else(|| normalize_permission_origin(&active_url));
        let (tracking_prevention, site_permissions, default_permissions) = if self.is_incognito {
            let rules = self
                .incognito_permissions
                .as_ref()
                .and_then(|l| l.read().ok())
                .map(|g| g.clone())
                .unwrap_or_default();
            let defs = self
                .incognito_default_permissions
                .as_ref()
                .and_then(|l| l.read().ok())
                .map(|g| BrowserState::default_permission_entries(&g))
                .unwrap_or_else(|| BrowserState::default_permission_entries(&state_guard.default_permissions));
            (self.incognito_tracking_prevention, rules, defs)
        } else {
            (
                state_guard.tracking_prevention,
                state_guard.site_permissions.clone(),
                BrowserState::default_permission_entries(&state_guard.default_permissions),
            )
        };
        let val = serde_json::json!({
            "is_incognito": self.is_incognito,
            "active_url": active_url,
            "target_origin": target_origin,
            "settings_filter_site": self.settings_filter_site,
            "tracking_prevention": tracking_prevention,
            "clear_cookies_on_exit": state_guard.clear_cookies_on_exit,
            "site_permissions": site_permissions,
            "default_permissions": default_permissions,
            "observed_permissions": self.observed_permissions,
            "cookies": self.cached_cookies,
            "force_default_tab": force_default_tab,
        });
        serde_json::to_string(&val).ok()
    }

    fn create_owned_popup(
        owner: &Window,
        target_loop: &EventLoopWindowTarget<UserEvent>,
        web_context: &mut WebContext,
        is_incognito: bool,
        html: &'static str,
        init_w: f64,
        init_h: f64,
        proxy: EventLoopProxy<UserEvent>,
        wrap_ipc: impl Fn(String) -> WindowEventKind + 'static,
    ) -> Option<FloatingPopupHost> {
        let popup_window = WindowBuilder::new()
            .with_title("")
            .with_decorations(false)
            .with_resizable(false)
            .with_visible(false)
            .with_undecorated_shadow(false)
            .with_skip_taskbar(true)
            .with_owner_window(owner.hwnd())
            .with_inner_size(LogicalSize::new(init_w, init_h))
            .build(target_loop)
            .ok()?;
        popup_window.set_background_color(Some(POPUP_BG));
        apply_popup_dark_rounded_dwm(&popup_window);

        let main_window_id = owner.id();
        let allow_popup_html = Arc::new(AtomicBool::new(true));
        let scale = owner.scale_factor();
        let init_w_px = (init_w * scale).round().max(1.0) as i32;
        let init_h_px = (init_h * scale).round().max(1.0) as i32;
        let init_bounds = physical_rect(0, 0, init_w_px, init_h_px);
        let popup_webview = Self::new_webview_builder(web_context, is_incognito)
            .with_bounds(init_bounds)
            .with_transparent(false)
            .with_background_color(POPUP_BG)
            .with_additional_browser_args(BROWSER_ARGS)
            .with_html(html)
            .with_devtools(false)
            .with_navigation_handler(move |url| {
                let u = url.trim();
                if u.eq_ignore_ascii_case("about:blank") {
                    return true;
                }
                u.starts_with("data:text/html") && allow_popup_html.swap(false, Ordering::SeqCst)
            })
            .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
            .with_ipc_handler(move |req| {
                let _ = proxy.send_event(UserEvent::Window {
                    window_id: main_window_id,
                    kind: wrap_ipc(req.body().clone()),
                });
            })
            .build_as_child(&popup_window)
            .ok()?;
        harden_chrome_webview(&popup_webview);
        Some(FloatingPopupHost {
            window: popup_window,
            webview: popup_webview,
            visible: false,
            pending_show: false,
            ready: false,
            pending_script: None,
            desired_screen_xy: (0, 0),
            last_size_px: (init_w_px, init_h_px),
            open_folder_id: None,
            last_blur_hide: None,
        })
    }

    fn ensure_bookmark_popup(
        &mut self,
        target_loop: &EventLoopWindowTarget<UserEvent>,
    ) -> Option<&mut FloatingPopupHost> {
        if self.bookmark_popup.is_none() {
            self.bookmark_popup = Self::create_owned_popup(
                &self.window,
                target_loop,
                &mut self.web_context,
                self.is_incognito,
                BOOKMARK_POPUP_HTML,
                260.0,
                320.0,
                self.proxy.clone(),
                |raw| WindowEventKind::PopupIpcMessage { raw },
            );
        }
        self.bookmark_popup.as_mut()
    }

    fn ensure_settings_popup(
        &mut self,
        target_loop: &EventLoopWindowTarget<UserEvent>,
    ) -> Option<&mut FloatingPopupHost> {
        if self.settings_popup.is_none() {
            self.settings_popup = Self::create_owned_popup(
                &self.window,
                target_loop,
                &mut self.web_context,
                self.is_incognito,
                SETTINGS_POPUP_HTML,
                396.0,
                460.0,
                self.proxy.clone(),
                |raw| WindowEventKind::SettingsPopupIpcMessage { raw },
            );
        }
        self.settings_popup.as_mut()
    }

    fn show_bookmark_popup(
        &mut self,
        target_loop: &EventLoopWindowTarget<UserEvent>,
        mode: &str,
        target_id: Option<u64>,
        parent_folder_id: Option<u64>,
        x: f64,
        y: f64,
    ) {
        self.hide_settings_popup(false);
        self.hide_app_menu_popup(false);
        if mode == "folder" {
            if let Some(fid) = target_id {
                if let Some(popup) = &mut self.bookmark_popup {
                    if popup.visible && popup.open_folder_id == Some(fid) {
                        self.hide_bookmark_popup(false);
                        return;
                    }
                    if !popup.visible {
                        if let Some((Some(prev_fid), at)) = popup.last_blur_hide {
                            if prev_fid == fid && at.elapsed() < Duration::from_millis(300) {
                                popup.last_blur_hide = None;
                                return;
                            }
                        }
                    }
                }
            }
        }

        let Some(raw_json) = self.build_bookmark_popup_payload(mode, target_id, parent_folder_id) else {
            return;
        };
        let escaped_json = Self::escape_script_json(&raw_json);
        let js = format!("window.__veloSetPopupState && window.__veloSetPopupState({escaped_json});");

        let (origin_x, origin_y) = window_client_origin_px(&self.window);
        let scale = self.window.scale_factor();
        let desired_x = origin_x + (x * scale).round() as i32;
        let desired_y = origin_y + (y * scale).round() as i32;

        let (est_w_log, est_h_log) = match mode {
            "folder" => (264.0, 260.0),
            "edit" | "add_folder" => (300.0, 210.0),
            _ => (268.0, 340.0),
        };
        let est_w_px = (est_w_log * scale).round().max(1.0) as i32;
        let est_h_px = (est_h_log * scale).round().max(1.0) as i32;

        let open_folder = (mode == "folder").then_some(target_id).flatten();
        let Some(popup) = self.ensure_bookmark_popup(target_loop) else {
            return;
        };
        let was_visible = popup.visible;
        popup.desired_screen_xy = (desired_x, desired_y);
        popup.last_size_px = (est_w_px, est_h_px);
        popup.open_folder_id = open_folder;
        popup.last_blur_hide = None;
        popup.pending_show = !was_visible;

        if popup.ready {
            popup.pending_script = None;
            let _ = popup.webview.evaluate_script(&js);
        } else {
            popup.pending_script = Some(js);
        }
    }

    fn show_settings_popup(
        &mut self,
        target_loop: &EventLoopWindowTarget<UserEvent>,
        site: Option<String>,
        x: f64,
        y: f64,
    ) {
        self.hide_bookmark_popup(false);
        self.hide_app_menu_popup(false);
        self.settings_filter_site = site
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s.len() <= 255);
        self.refresh_settings_data();

        let (origin_x, origin_y) = window_client_origin_px(&self.window);
        let (cw, _) = client_size_px(&self.window);
        let scale = self.window.scale_factor();
        let pop_w_px = (396.0 * scale).round() as i32;

        let desired_x = if x <= 0.0 && y <= 0.0 {
            origin_x + (cw - pop_w_px - 14).max(8)
        } else if (x * scale) > (cw as f64 * 0.5) {
            // Right-aligned under toolbar tray button so it stays within window edge.
            origin_x + ((x * scale).round() as i32 - pop_w_px).max(8)
        } else {
            origin_x + (x * scale).round() as i32
        };
        let desired_y = if y <= 0.0 {
            origin_y + ((CHROME_COMPACT_HEIGHT - 2.0) * scale).round() as i32
        } else {
            origin_y + (y * scale).round() as i32
        };

        let Some(raw_json) = self.build_settings_popup_payload(true) else {
            return;
        };
        let escaped_json = Self::escape_script_json(&raw_json);
        let js = format!(
            "window.__veloSetSettingsPopupState && window.__veloSetSettingsPopupState({escaped_json});"
        );

        let est_w_px = pop_w_px.max(1);
        let est_h_px = (460.0 * scale).round().max(1.0) as i32;
        let Some(popup) = self.ensure_settings_popup(target_loop) else {
            return;
        };
        let was_visible = popup.visible;
        popup.desired_screen_xy = (desired_x, desired_y);
        popup.last_size_px = (est_w_px, est_h_px);
        popup.last_blur_hide = None;
        popup.pending_show = !was_visible;

        if popup.ready {
            popup.pending_script = None;
            let _ = popup.webview.evaluate_script(&js);
        } else {
            popup.pending_script = Some(js);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn resize_owned_popup(
        owner: &Window,
        popup_opt: &mut Option<FloatingPopupHost>,
        width_log: f64,
        height_log: f64,
        min_w: f64,
        max_w: f64,
        min_h: f64,
        max_h: f64,
    ) {
        let owner_hwnd = owner.hwnd();
        let scale = owner.scale_factor();
        let Some(popup) = popup_opt else {
            return;
        };
        let w_log = width_log.clamp(min_w, max_w);
        let h_log = height_log.clamp(min_h, max_h);
        let w_px = (w_log * scale).round().max(1.0) as i32;
        let h_px = (h_log * scale).round().max(1.0) as i32;
        popup.last_size_px = (w_px, h_px);
        let (clamped_x, clamped_y) = clamp_popup_origin(
            owner_hwnd,
            popup.desired_screen_xy.0,
            popup.desired_screen_xy.1,
            w_px,
            h_px,
        );
        popup.window.set_inner_size(LogicalSize::new(w_log, h_log));
        let (cw, ch) = client_size_px(&popup.window);
        let _ = popup
            .webview
            .set_bounds(physical_rect(0, 0, cw.max(w_px), ch.max(h_px)));
        popup
            .window
            .set_outer_position(PhysicalPosition::new(clamped_x, clamped_y));
        if popup.pending_show {
            popup.pending_show = false;
            popup.visible = true;
            popup.window.set_visible(true);
            popup.window.set_focus();
            let _ = popup.webview.focus();
        }
    }

    fn resize_bookmark_popup(&mut self, width_log: f64, height_log: f64) {
        Self::resize_owned_popup(
            &self.window,
            &mut self.bookmark_popup,
            width_log,
            height_log,
            140.0,
            620.0,
            48.0,
            560.0,
        );
    }

    fn resize_settings_popup(&mut self, width_log: f64, height_log: f64) {
        Self::resize_owned_popup(
            &self.window,
            &mut self.settings_popup,
            width_log,
            height_log,
            340.0,
            480.0,
            180.0,
            540.0,
        );
    }

    fn sync_settings_popup(&self, force_default_tab: bool) {
        let Some(popup) = &self.settings_popup else {
            return;
        };
        if !popup.visible && !popup.pending_show {
            return;
        }
        let Some(raw_json) = self.build_settings_popup_payload(force_default_tab) else {
            return;
        };
        let escaped_json = Self::escape_script_json(&raw_json);
        let js = format!(
            "window.__veloSetSettingsPopupState && window.__veloSetSettingsPopupState({escaped_json});"
        );
        let _ = popup.webview.evaluate_script(&js);
    }

    fn refresh_open_folder_popup(&self) {
        let Some(popup) = &self.bookmark_popup else {
            return;
        };
        if !popup.visible {
            return;
        }
        let Some(fid) = popup.open_folder_id else {
            return;
        };
        if let Some(raw_json) = self.build_bookmark_popup_payload("folder", Some(fid), None) {
            let escaped = Self::escape_script_json(&raw_json);
            let js = format!("window.__veloSetPopupState && window.__veloSetPopupState({escaped});");
            let _ = popup.webview.evaluate_script(&js);
        }
    }

    fn update_visibility_and_bounds(&self) {
        if self.window.is_minimized() {
            if self.chrome_visible.get() != Some(false) {
                self.chrome_visible.set(Some(false));
                let _ = self.chrome_webview.set_visible(false);
                set_webview_memory_level(&self.chrome_webview, true);
            }
            for (&tab_id, tw) in &self.content_webviews {
                if tw.visible.get() != Some(false) {
                    tw.visible.set(Some(false));
                    let _ = tw.webview.set_visible(false);
                    set_webview_memory_level(&tw.webview, true);
                    if !self.is_youtube_tab_keepalive(tab_id)
                        && self.tabs.get_tab(tab_id).is_some_and(|t| !t.loading)
                    {
                        suspend_background_webview(&tw.webview);
                    }
                }
            }
            if let Some(panel) = &self.visual_search_panel {
                if panel.header_visible.get() != Some(false) {
                    panel.header_visible.set(Some(false));
                    let _ = panel.header_webview.set_visible(false);
                    set_webview_memory_level(&panel.header_webview, true);
                }
                if panel.results_visible.get() != Some(false) {
                    panel.results_visible.set(Some(false));
                    let _ = panel.results_webview.set_visible(false);
                    set_webview_memory_level(&panel.results_webview, true);
                }
            }
            if let Some(overlay) = &self.visual_search_overlay {
                if overlay.visible.get() != Some(false) {
                    overlay.visible.set(Some(false));
                    let _ = overlay.webview.set_visible(false);
                }
            }
            return;
        }
        let show_bookmarks = self.show_bookmarks_bar();
        let want_chrome_visible = !self.is_fullscreen;
        if self.chrome_visible.get() != Some(want_chrome_visible) {
            self.chrome_visible.set(Some(want_chrome_visible));
            let _ = self.chrome_webview.set_visible(want_chrome_visible);
            set_webview_memory_level(&self.chrome_webview, self.is_fullscreen);
        }
        let chrome_px = if self.is_fullscreen {
            (-1000, -1000, 1, 1)
        } else {
            compute_chrome_rect_px(&self.window, show_bookmarks)
        };
        if self.chrome_bounds_px.get() != Some(chrome_px) {
            self.chrome_bounds_px.set(Some(chrome_px));
            let _ = self.chrome_webview.set_bounds(physical_rect(
                chrome_px.0,
                chrome_px.1,
                chrome_px.2,
                chrome_px.3,
            ));
        }

        let (content_px, panel_rects) = compute_split_content_and_panel_rects_px(
            &self.window,
            self.is_fullscreen,
            show_bookmarks,
            self.visual_search_panel.is_some(),
            self.visual_search_panel.as_ref().is_some_and(|p| p.wide),
        );
        let active_id = self.tabs.active_tab_id();
        let overlay_active =
            self.visual_search_overlay.as_ref().is_some_and(|o| o.ready) && !self.is_fullscreen;

        if let Some(overlay) = &self.visual_search_overlay {
            if overlay_active {
                if overlay.bounds_px.get() != Some(content_px) {
                    overlay.bounds_px.set(Some(content_px));
                    let _ = overlay.webview.set_bounds(physical_rect(
                        content_px.0,
                        content_px.1,
                        content_px.2,
                        content_px.3,
                    ));
                }
                if overlay.visible.get() != Some(true) {
                    overlay.visible.set(Some(true));
                    let _ = overlay.webview.set_visible(true);
                }
            } else if overlay.visible.get() != Some(false) {
                overlay.visible.set(Some(false));
                let _ = overlay.webview.set_visible(false);
            }
        }

        if let Some(panel) = &self.visual_search_panel {
            if let Some((header_px, results_px)) = panel_rects {
                if panel.header_bounds_px.get() != Some(header_px) {
                    panel.header_bounds_px.set(Some(header_px));
                    let _ = panel.header_webview.set_bounds(physical_rect(
                        header_px.0,
                        header_px.1,
                        header_px.2,
                        header_px.3,
                    ));
                }
                if panel.header_visible.get() != Some(true) {
                    panel.header_visible.set(Some(true));
                    set_webview_memory_level(&panel.header_webview, false);
                    let _ = panel.header_webview.set_visible(true);
                }
                if panel.results_bounds_px.get() != Some(results_px) {
                    panel.results_bounds_px.set(Some(results_px));
                    let _ = panel.results_webview.set_bounds(physical_rect(
                        results_px.0,
                        results_px.1,
                        results_px.2,
                        results_px.3,
                    ));
                }
                if panel.results_visible.get() != Some(true) {
                    panel.results_visible.set(Some(true));
                    set_webview_memory_level(&panel.results_webview, false);
                    let _ = panel.results_webview.set_visible(true);
                }
            } else {
                if panel.header_visible.get() != Some(false) {
                    panel.header_visible.set(Some(false));
                    let _ = panel.header_webview.set_visible(false);
                    set_webview_memory_level(&panel.header_webview, true);
                }
                if panel.results_visible.get() != Some(false) {
                    panel.results_visible.set(Some(false));
                    let _ = panel.results_webview.set_visible(false);
                    set_webview_memory_level(&panel.results_webview, true);
                }
            }
        }

        if let Some(active_tw) = self.content_webviews.get(&active_id) {
            if active_tw.bounds_px.get() != Some(content_px) {
                active_tw.bounds_px.set(Some(content_px));
                let _ = active_tw.webview.set_bounds(physical_rect(
                    content_px.0,
                    content_px.1,
                    content_px.2,
                    content_px.3,
                ));
            }
            let want_active_visible = !overlay_active;
            if active_tw.visible.get() != Some(want_active_visible) {
                active_tw.visible.set(Some(want_active_visible));
                set_webview_memory_level(&active_tw.webview, !want_active_visible);
                let _ = active_tw.webview.set_visible(want_active_visible);
            }
            if self.is_fullscreen {
                focus_webview_if_needed(&active_tw.webview);
            }
        }
        for (&tab_id, tw) in &self.content_webviews {
            if tab_id != active_id && tw.visible.get() != Some(false) {
                tw.visible.set(Some(false));
                let _ = tw.webview.set_visible(false);
                set_webview_memory_level(&tw.webview, true);
                if !self.is_youtube_tab_keepalive(tab_id)
                    && self.tabs.get_tab(tab_id).is_some_and(|t| !t.loading)
                {
                    suspend_background_webview(&tw.webview);
                }
            }
        }
    }

    fn set_fullscreen(&mut self, fullscreen: bool) {
        if self.is_fullscreen == fullscreen {
            return;
        }
        if fullscreen {
            self.visual_search_overlay = None;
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
        if tab_id == self.tabs.active_tab_id() {
            self.visual_search_overlay = None;
            self.cancel_pending_tab_settle();
        }
        let target_url = resolve_input(raw_input);
        let old_url = self
            .tabs
            .get_tab(tab_id)
            .map(|t| t.url.clone())
            .unwrap_or_else(|| NEWTAB_URL.to_string());

        let old_shield = self.is_shield_enabled_for_url(&old_url);
        let new_shield = self.is_shield_enabled_for_url(&target_url);

        let has_wv = self.content_webviews.contains_key(&tab_id);
        self.tabs.clear_history_traversal(tab_id);
        self.tabs.navigate_to_url(tab_id, &target_url);
        self.tabs.set_loading(tab_id, !is_internal_url(&target_url));

        if target_url.eq_ignore_ascii_case(DOWNLOADS_URL) {
            self.refresh_download_exists_cache();
        } else if target_url.eq_ignore_ascii_case(SETTINGS_URL) {
            self.refresh_settings_data();
        }

        if should_reuse_existing_webview(&old_url, &target_url, old_shield, new_shield, has_wv) {
            if let Some(tw) = self.content_webviews.get(&tab_id) {
                let _ = tw.webview.load_url(&target_url);
            }
        } else {
            self.spawn_or_rebuild_tab_webview(tab_id);
        }
        self.update_visibility_and_bounds();
        self.persist_session_tabs();
        self.sync_ui();
    }

    fn navigate_back_or_forward(&mut self, dir: HistoryTraversalDirection) {
        self.visual_search_overlay = None;
        let tab_id = self.tabs.active_tab_id();
        let Some(tab) = self.tabs.get_tab(tab_id).cloned() else {
            return;
        };
        if !tab.hibernated && !is_internal_url(&tab.url) {
            if let Some(tw) = self.content_webviews.get(&tab_id) {
                self.tabs.begin_webview_traversal(tab_id, dir);
                if try_webview_history_step(&tw.webview, dir) {
                    let _ = tw.webview.focus();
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
        if target_url.eq_ignore_ascii_case(DOWNLOADS_URL) {
            self.refresh_download_exists_cache();
        } else if target_url.eq_ignore_ascii_case(SETTINGS_URL) {
            self.refresh_settings_data();
        }
        self.spawn_or_rebuild_tab_webview(tab_id);
        self.update_visibility_and_bounds();
        self.focus_active_content();
        self.persist_session_tabs();
        self.sync_ui();
    }

    fn focus_active_content(&self) {
        let active_id = self.tabs.active_tab_id();
        if let Some(tw) = self.content_webviews.get(&active_id) {
            focus_webview_if_needed(&tw.webview);
        }
    }

    fn restore_webview_focus(&self) {
        use wry::WebViewExtWindows;

        let popup_open = self
            .bookmark_popup
            .as_ref()
            .is_some_and(|p| p.visible || p.pending_show)
            || self
                .settings_popup
                .as_ref()
                .is_some_and(|p| p.visible || p.pending_show)
            || self
                .app_menu_popup
                .as_ref()
                .is_some_and(|p| p.visible || p.pending_show);
        let active_id = self.tabs.active_tab_id();
        let any_webview_focused = is_hwnd_tree_focused(self.chrome_webview.hwnd().0 as isize)
            || self
                .visual_search_overlay
                .as_ref()
                .is_some_and(|o| is_hwnd_tree_focused(o.webview.hwnd().0 as isize))
            || self.visual_search_panel.as_ref().is_some_and(|p| {
                is_hwnd_tree_focused(p.header_webview.hwnd().0 as isize)
                    || is_hwnd_tree_focused(p.results_webview.hwnd().0 as isize)
            })
            || self
                .content_webviews
                .get(&active_id)
                .is_some_and(|tw| is_hwnd_tree_focused(tw.webview.hwnd().0 as isize));

        if !should_restore_focus_on_activate(
            1,
            self.window.is_minimized(),
            popup_open,
            any_webview_focused,
        ) {
            return;
        }
        if self.chrome_visible.get() == Some(false) {
            self.update_visibility_and_bounds();
        }
        if self.last_focus_was_chrome.load(Ordering::Relaxed)
            || !self.content_webviews.contains_key(&active_id)
        {
            focus_webview_if_needed(&self.chrome_webview);
        } else {
            self.focus_active_content();
        }
    }

    fn cancel_pending_tab_settle(&mut self) {
        self.tab_settle_seq = self.tab_settle_seq.wrapping_add(1);
        self.deferred_newtab_focus_address = false;
        self.deferred_focus_content = false;
        if let Ok(mut slot) = self.pending_tab_settle.lock() {
            *slot = None;
        }
    }

    fn schedule_tab_settle(&mut self) {
        self.tab_settle_seq = self.tab_settle_seq.wrapping_add(1);
        let seq = self.tab_settle_seq;
        let deadline = Instant::now() + TAB_SETTLE_DELAY;
        if let Ok(mut slot) = self.pending_tab_settle.lock() {
            *slot = Some((seq, deadline));
        }
        if self.tab_settle_thread_active.swap(true, Ordering::SeqCst) {
            return;
        }
        let pending = Arc::clone(&self.pending_tab_settle);
        let active_flag = Arc::clone(&self.tab_settle_thread_active);
        let proxy = self.proxy.clone();
        let window_id = self.window.id();
        std::thread::spawn(move || loop {
            let target = pending.lock().ok().and_then(|g| *g);
            let Some((next_seq, wake_at)) = target else {
                active_flag.store(false, Ordering::SeqCst);
                if pending.lock().ok().and_then(|g| *g).is_some()
                    && !active_flag.swap(true, Ordering::SeqCst)
                {
                    continue;
                }
                break;
            };
            let now = Instant::now();
            if now < wake_at {
                std::thread::sleep(wake_at - now);
                continue;
            }
            if let Ok(mut slot) = pending.lock() {
                if slot.is_some_and(|(s, _)| s == next_seq) {
                    *slot = None;
                } else {
                    continue;
                }
            }
            let _ = proxy.send_event(UserEvent::Window {
                window_id,
                kind: WindowEventKind::SettleActiveTab { seq: next_seq },
            });
            if pending.lock().ok().and_then(|g| *g).is_none() {
                active_flag.store(false, Ordering::SeqCst);
                if pending.lock().ok().and_then(|g| *g).is_some()
                    && !active_flag.swap(true, Ordering::SeqCst)
                {
                    continue;
                }
                break;
            }
        });
    }

    fn settle_active_tab(&mut self, seq: u64) {
        if seq != self.tab_settle_seq {
            return;
        }
        let active_id = self.tabs.active_tab_id();
        let hibernated_ids: Vec<u64> = self
            .content_webviews
            .keys()
            .copied()
            .filter(|id| *id != active_id && self.tabs.get_tab(*id).is_some_and(|t| t.hibernated))
            .collect();
        for id in hibernated_ids {
            self.content_webviews.remove(&id);
        }
        if let Some(tab) = self.tabs.get_tab_mut(active_id) {
            tab.hibernated = false;
        }
        if self
            .tabs
            .get_tab(active_id)
            .is_some_and(|t| t.url.eq_ignore_ascii_case(DOWNLOADS_URL))
        {
            self.refresh_download_exists_cache();
        } else if self
            .tabs
            .get_tab(active_id)
            .is_some_and(|t| t.url.eq_ignore_ascii_case(SETTINGS_URL))
        {
            self.refresh_settings_data();
        }
        if !self.content_webviews.contains_key(&active_id) {
            self.spawn_or_rebuild_tab_webview(active_id);
        }
        self.update_visibility_and_bounds();
        let focus_addr = self.deferred_newtab_focus_address;
        let focus_content = self.deferred_focus_content;
        self.deferred_newtab_focus_address = false;
        self.deferred_focus_content = false;
        if focus_addr {
            focus_webview_if_needed(&self.chrome_webview);
            let _ = self
                .chrome_webview
                .evaluate_script("window.__veloFocusAddress && window.__veloFocusAddress();");
        } else if focus_content {
            self.focus_active_content();
        }
        self.sync_ui();
    }

    fn finish_tab_activation(&mut self, outcome: ActivateOutcome) {
        self.finish_tab_activation_with_focus(outcome, true);
    }

    fn finish_tab_activation_with_focus(&mut self, outcome: ActivateOutcome, focus_content: bool) {
        self.visual_search_overlay = None;
        let rapid = focus_content && is_rapid_tab_churn(self.last_tab_churn_at.map(|t| t.elapsed()));
        self.last_tab_churn_at = Some(Instant::now());
        if rapid {
            // Defer WebView creation/eviction and SetFocus until rapid switching stops
            // so ctfmon.exe TSF input contexts do not thrash on every key repeat.
            self.deferred_newtab_focus_address = false;
            self.deferred_focus_content = focus_content;
            self.update_visibility_and_bounds();
            self.sync_ui();
            self.schedule_tab_settle();
            return;
        }
        self.cancel_pending_tab_settle();
        if self
            .tabs
            .get_tab(outcome.tab_id)
            .is_some_and(|t| t.url.eq_ignore_ascii_case(DOWNLOADS_URL))
        {
            self.refresh_download_exists_cache();
        } else if self
            .tabs
            .get_tab(outcome.tab_id)
            .is_some_and(|t| t.url.eq_ignore_ascii_case(SETTINGS_URL))
        {
            self.refresh_settings_data();
        }
        if outcome.woke_from_hibernation || !self.content_webviews.contains_key(&outcome.tab_id) {
            self.spawn_or_rebuild_tab_webview(outcome.tab_id);
        }
        self.update_visibility_and_bounds();
        if focus_content {
            self.focus_active_content();
        }
        self.sync_ui();
    }

    fn activate_tab_with_focus(&mut self, tab_id: u64, focus_content: bool) {
        if let Some(outcome) = self.tabs.activate_tab(tab_id) {
            self.finish_tab_activation_with_focus(outcome, focus_content);
        }
    }

    fn activate_tab(&mut self, tab_id: u64) {
        self.activate_tab_with_focus(tab_id, true);
    }

    fn close_tab(&mut self, tab_id: u64) {
        if tab_id == self.tabs.active_tab_id() {
            self.visual_search_overlay = None;
        }
        let rapid = is_rapid_tab_churn(self.last_tab_churn_at.map(|t| t.elapsed()));
        self.last_tab_churn_at = Some(Instant::now());
        self.content_webviews.remove(&tab_id);
        let Some(outcome) = self.tabs.close_tab(tab_id) else {
            return;
        };
        if outcome.closed_last_tab {
            self.cancel_pending_tab_settle();
            self.persist_session_tabs();
            let _ = self.proxy.send_event(UserEvent::Window {
                window_id: self.window.id(),
                kind: WindowEventKind::CloseWindow,
            });
            return;
        }
        if rapid {
            self.deferred_newtab_focus_address = false;
            self.deferred_focus_content = true;
            self.update_visibility_and_bounds();
            focus_webview_if_needed(&self.chrome_webview);
            self.persist_session_tabs();
            self.sync_ui();
            self.schedule_tab_settle();
            return;
        }
        self.cancel_pending_tab_settle();
        if outcome.woke_active_from_hibernation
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
            self.content_webviews.remove(&tab_id);
            self.sync_ui();
        }
    }

    fn sleep_background_tabs(&mut self) {
        let slept_ids = self.tabs.hibernate_background_tabs();
        if !slept_ids.is_empty() {
            for id in slept_ids {
                self.content_webviews.remove(&id);
            }
            self.sync_ui();
        }
    }

    fn busy_background_tab_ids(&self) -> HashSet<u64> {
        self.content_webviews
            .iter()
            .filter_map(|(&tab_id, tw)| {
                let loading = self.tabs.get_tab(tab_id).is_some_and(|t| t.loading);
                (loading
                    || is_webview_playing_audio(&tw.webview)
                    || self.is_youtube_tab_keepalive(tab_id))
                .then_some(tab_id)
            })
            .collect()
    }

    fn enforce_live_tab_cap(&mut self) {
        let busy_ids = self.busy_background_tab_ids();
        let evicted = self
            .tabs
            .enforce_live_tab_limit(MAX_LIVE_BACKGROUND_TABS, &busy_ids);
        for id in evicted {
            self.content_webviews.remove(&id);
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
            changed = true;
        }
        let now_unix = BrowserState::now_unix();
        self.mutate_persistent_state(false, |st| {
            let pruned = st.prune_expired_history(now_unix);
            if pruned {
                changed = true;
            }
            pruned
        });
        self.flush_dirty_state();
        if changed {
            self.sync_ui();
        }
    }

    fn record_history_visit(&mut self, url: &str, title: &str) {
        if !is_http_or_https(url) {
            return;
        }
        let now_unix = BrowserState::now_unix();
        self.mutate_persistent_state(false, |st| st.record_history(url, title, now_unix));
    }

    fn update_history_title_for_tab(&mut self, tab_id: u64, title: &str) {
        let Some(url) = self.tabs.get_tab(tab_id).map(|t| t.url.clone()) else {
            return;
        };
        self.mutate_persistent_state(false, |st| st.update_history_title(&url, title));
    }

    fn open_internal_page(&mut self, internal_url: &str) {
        self.visual_search_overlay = None;
        if internal_url.eq_ignore_ascii_case(DOWNLOADS_URL) {
            self.refresh_download_exists_cache();
        } else if internal_url.eq_ignore_ascii_case(SETTINGS_URL) {
            self.refresh_settings_data();
        }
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
        if entry.state == DownloadState::Completed {
            let exists = !entry.path.is_empty() && Path::new(&entry.path).is_file();
            self.download_exists_cache.insert(entry.id, exists);
        }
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
                self.state_dirty = false;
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
            .and_then(|st| st.download_dir.as_deref().map(std::path::PathBuf::from))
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
            self.mutate_persistent_state(true, |st| {
                st.set_download_dir(Some(dir));
                true
            });
            self.sync_ui();
        }
    }

    fn reset_downloads_folder(&mut self) {
        if self.is_incognito {
            return;
        }
        self.mutate_persistent_state(true, |st| {
            if st.download_dir.is_some() {
                st.set_download_dir(None);
                true
            } else {
                false
            }
        });
        self.sync_ui();
    }

    fn remove_download_by_id(&mut self, id: u64) {
        let Some(entry) = self.download_entry_by_id(id) else {
            return;
        };
        if matches!(entry.state, DownloadState::InProgress | DownloadState::Paused)
            || entry.can_resume
        {
            let _ = cancel_download_op(id);
        }
        remove_download_op(id);
        self.download_exists_cache.remove(&id);
        if self.dismissed_download_id == Some(id) {
            self.dismissed_download_id = None;
        }
        if self.is_incognito {
            self.incognito_downloads.retain(|d| d.id != id);
        } else {
            self.mutate_persistent_state(true, |st| st.remove_download(id));
        }
        self.sync_ui();
    }

    fn clear_finished_downloads(&mut self) {
        let mut removed = Vec::new();
        if self.is_incognito {
            for d in &self.incognito_downloads {
                if !matches!(d.state, DownloadState::InProgress | DownloadState::Paused) {
                    removed.push((d.id, d.can_resume));
                }
            }
            self.incognito_downloads
                .retain(|d| matches!(d.state, DownloadState::InProgress | DownloadState::Paused));
        } else {
            self.mutate_persistent_state(true, |st| {
                for d in &st.downloads {
                    if !matches!(d.state, DownloadState::InProgress | DownloadState::Paused) {
                        removed.push((d.id, d.can_resume));
                    }
                }
                st.clear_finished_downloads()
            });
        }
        for (id, can_resume) in removed {
            if can_resume {
                let _ = cancel_download_op(id);
            }
            remove_download_op(id);
            self.session_download_ids.remove(&id);
            if self.dismissed_download_id == Some(id) {
                self.dismissed_download_id = None;
            }
        }
        self.refresh_download_exists_cache();
        self.sync_ui();
    }

    fn persist_session_tabs(&mut self) {
        if self.is_incognito || self.is_secondary_window {
            return;
        }
        let tabs: Vec<_> = self.tabs.tabs().to_vec();
        self.mutate_persistent_state(false, |st| st.set_saved_tabs(&tabs));
    }

    fn prepare_exit(
        &mut self,
        canceled_download_ids: &[u64],
        save_session_tabs: bool,
        is_last_normal_window: bool,
    ) {
        if self.is_incognito {
            return;
        }
        if save_session_tabs {
            self.persist_session_tabs();
        }
        let now_unix = BrowserState::now_unix();
        let mut should_clear_cookies = false;
        self.mutate_persistent_state(true, |st| {
            let dl_changed = st.mark_downloads_canceled(canceled_download_ids);
            let hist_changed = st.apply_exit_auto_delete(now_unix);
            should_clear_cookies = is_last_normal_window && st.clear_cookies_on_exit;
            dl_changed || hist_changed
        });
        if should_clear_cookies {
            delete_all_webview_cookies(&self.chrome_webview);
        }
        self.flush_dirty_state();
    }

    fn toggle_shield_for_active_site(&mut self) {
        let active_id = self.tabs.active_tab_id();
        let Some(active_url) = self.tabs.active_tab().map(|t| t.url.clone()) else {
            return;
        };
        let Some(host) = extract_host(&active_url) else {
            return;
        };

        if let Some(disabled) = &self.incognito_disabled_shield {
            let norm = host.trim_end_matches('.').to_ascii_lowercase();
            if let Ok(mut guard) = disabled.write() {
                if !guard.remove(&norm) {
                    guard.insert(norm);
                }
            }
        } else {
            self.mutate_persistent_state(true, |st| {
                st.toggle_shield_for_host(&host);
                true
            });
        }

        self.spawn_or_rebuild_tab_webview(active_id);
        self.update_visibility_and_bounds();
        self.sync_ui();
    }

    fn toggle_yt_nonstop(&mut self) {
        if self.is_incognito {
            self.incognito_yt_nonstop = !self.incognito_yt_nonstop;
        } else {
            self.mutate_persistent_state(true, |st| {
                let _ = st.toggle_yt_nonstop();
                true
            });
        }

        let active_id = self.tabs.active_tab_id();
        if self
            .tabs
            .active_tab()
            .is_some_and(|t| Self::is_youtube_url(&t.url))
        {
            self.spawn_or_rebuild_tab_webview(active_id);
            self.update_visibility_and_bounds();
        }
        self.sync_ui();
    }

    fn toggle_bookmark_for_active_site(&mut self) {
        let Some(tab) = self.tabs.active_tab().cloned() else {
            return;
        };
        if !is_http_or_https(&tab.url) {
            return;
        }
        if self.mutate_bookmarks_state(|st| {
            st.toggle_bookmark_with_icon(&tab.title, &tab.url, tab.favicon_data_url.as_deref());
            true
        }) {
            self.notify_bookmarks_changed();
        }
    }

    fn sync_visual_search_header(&self) {
        let Some(panel) = &self.visual_search_panel else {
            return;
        };
        if !panel.header_ready {
            return;
        }
        let can_open_in_tab = panel
            .current_url
            .as_deref()
            .is_some_and(is_http_or_https);
        let payload = serde_json::json!({
            "is_incognito": self.is_incognito,
            "provider": self.active_visual_search_provider(),
            "can_go_back": panel.can_go_back,
            "can_open_in_tab": can_open_in_tab,
            "wide": panel.wide,
            "loading": panel.loading,
        });
        let Ok(raw_json) = serde_json::to_string(&payload) else {
            return;
        };
        let escaped = Self::escape_script_json(&raw_json);
        let js = format!(
            "window.__veloSetVisualSearchHeader && window.__veloSetVisualSearchHeader({escaped});"
        );
        let _ = panel.header_webview.evaluate_script(&js);
    }

    fn cancel_visual_search_overlay(&mut self) {
        if self.visual_search_overlay.take().is_some() {
            self.update_visibility_and_bounds();
            self.focus_active_content();
        }
    }

    fn start_visual_search_capture(&mut self) {
        self.hide_all_popups();
        if self.visual_search_overlay.is_some() {
            self.cancel_visual_search_overlay();
            return;
        }
        let active_id = self.tabs.active_tab_id();
        let is_internal = self
            .tabs
            .active_tab()
            .is_none_or(|t| is_internal_url(&t.url));
        if is_internal {
            self.ensure_visual_search_panel(true);
            return;
        }
        if let Some(tw) = self.content_webviews.get(&active_id) {
            capture_webview_viewport_jpeg(&tw.webview, self.window.id(), active_id, self.proxy.clone());
        } else {
            self.ensure_visual_search_panel(true);
        }
    }

    fn show_visual_search_overlay(&mut self, tab_id: u64, jpeg_bytes: Vec<u8>) {
        if tab_id != self.tabs.active_tab_id()
            || self.is_fullscreen
            || self.window.is_minimized()
            || jpeg_bytes.is_empty()
        {
            return;
        }
        let show_bookmarks = self.show_bookmarks_bar();
        let (content_px, _) = compute_split_content_and_panel_rects_px(
            &self.window,
            self.is_fullscreen,
            show_bookmarks,
            self.visual_search_panel.is_some(),
            self.visual_search_panel.as_ref().is_some_and(|p| p.wide),
        );
        let window_id = self.window.id();
        let overlay_proxy = self.proxy.clone();
        let allow_overlay_html = Arc::new(AtomicBool::new(true));
        let Ok(wv) = Self::new_webview_builder(&mut self.web_context, self.is_incognito)
            .with_bounds(physical_rect(
                content_px.0,
                content_px.1,
                content_px.2,
                content_px.3,
            ))
            .with_background_color(DARK_BG)
            .with_additional_browser_args(BROWSER_ARGS)
            .with_html(VISUAL_SEARCH_OVERLAY_HTML)
            .with_devtools(false)
            .with_visible(false)
            .with_navigation_handler(move |url| {
                let u = url.trim();
                if u.eq_ignore_ascii_case("about:blank") {
                    return true;
                }
                u.starts_with("data:text/html") && allow_overlay_html.swap(false, Ordering::SeqCst)
            })
            .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
            .with_ipc_handler(move |req| {
                let _ = overlay_proxy.send_event(UserEvent::Window {
                    window_id,
                    kind: WindowEventKind::VisualSearchOverlayIpcMessage {
                        raw: req.body().clone(),
                    },
                });
            })
            .build_as_child(&self.window)
        else {
            return;
        };

        harden_chrome_webview(&wv);
        install_native_shortcuts(&wv, window_id, self.proxy.clone());
        install_focus_tracker(&wv, Arc::clone(&self.last_focus_was_chrome), false);

        let data_url = format!("data:image/jpeg;base64,{}", encode_base64(&jpeg_bytes));
        self.visual_search_overlay = Some(VisualSearchOverlay {
            webview: wv,
            ready: false,
            pending_data_url: Some(data_url),
            visible: Cell::new(Some(false)),
            bounds_px: Cell::new(Some(content_px)),
        });
    }

    fn ensure_visual_search_panel(&mut self, load_empty_page: bool) {
        if self.visual_search_panel.is_some() {
            return;
        }
        let show_bookmarks = self.show_bookmarks_bar();
        let (_, Some((header_px, results_px))) = compute_split_content_and_panel_rects_px(
            &self.window,
            false,
            show_bookmarks,
            true,
            false,
        ) else {
            return;
        };

        let window_id = self.window.id();
        let header_proxy = self.proxy.clone();
        let allow_header_html = Arc::new(AtomicBool::new(true));
        let initially_visible = !self.is_fullscreen && !self.window.is_minimized();
        let Ok(header_webview) = Self::new_webview_builder(&mut self.web_context, self.is_incognito)
            .with_bounds(physical_rect(
                header_px.0,
                header_px.1,
                header_px.2,
                header_px.3,
            ))
            .with_background_color(POPUP_BG)
            .with_additional_browser_args(BROWSER_ARGS)
            .with_html(VISUAL_SEARCH_PANEL_HTML)
            .with_devtools(false)
            .with_visible(initially_visible)
            .with_navigation_handler(move |url| {
                let u = url.trim();
                if u.eq_ignore_ascii_case("about:blank") {
                    return true;
                }
                u.starts_with("data:text/html") && allow_header_html.swap(false, Ordering::SeqCst)
            })
            .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
            .with_ipc_handler(move |req| {
                let _ = header_proxy.send_event(UserEvent::Window {
                    window_id,
                    kind: WindowEventKind::VisualSearchPanelIpcMessage {
                        raw: req.body().clone(),
                    },
                });
            })
            .build_as_child(&self.window)
        else {
            return;
        };
        harden_chrome_webview(&header_webview);
        install_native_shortcuts(&header_webview, window_id, self.proxy.clone());
        install_focus_tracker(&header_webview, Arc::clone(&self.last_focus_was_chrome), false);

        let results_proxy = self.proxy.clone();
        let load_proxy = self.proxy.clone();
        let nav_proxy = self.proxy.clone();
        let popup_proxy = self.proxy.clone();
        let nav_shield = Arc::clone(&self.shield);
        let popup_shield = Arc::clone(&self.shield);
        let nav_state = Arc::clone(&self.state);
        let popup_state = Arc::clone(&self.state);
        let nav_incognito_shield = self.incognito_disabled_shield.clone();
        let popup_incognito_shield = self.incognito_disabled_shield.clone();
        let live_panel_host: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let nav_live_host = Arc::clone(&live_panel_host);
        let popup_live_host = Arc::clone(&live_panel_host);
        let allow_empty_html = Arc::new(AtomicBool::new(load_empty_page));
        let init_script = FingerprintGuard::build_init_script(self.session_seed);

        let mut results_builder = Self::new_webview_builder(&mut self.web_context, self.is_incognito)
            .with_bounds(physical_rect(
                results_px.0,
                results_px.1,
                results_px.2,
                results_px.3,
            ))
            .with_background_color(DARK_BG)
            .with_additional_browser_args(BROWSER_ARGS)
            .with_devtools(true)
            .with_visible(initially_visible)
            .with_initialization_script_for_main_only(&init_script, false)
            .with_ipc_handler(move |req| {
                let _ = results_proxy.send_event(UserEvent::Window {
                    window_id,
                    kind: WindowEventKind::VisualSearchEmptyIpcMessage {
                        raw: req.body().clone(),
                    },
                });
            })
            .with_on_page_load_handler(move |event, _url| {
                let loading = matches!(event, PageLoadEvent::Started);
                let _ = load_proxy.send_event(UserEvent::Window {
                    window_id,
                    kind: WindowEventKind::VisualSearchPanelLoadChanged { loading },
                });
            })
            .with_navigation_handler(move |nav_url| {
                let trimmed = nav_url.trim();
                if trimmed.eq_ignore_ascii_case("about:blank") || trimmed.starts_with("blob:") {
                    return true;
                }
                if trimmed.starts_with("data:text/html")
                    && allow_empty_html.swap(false, Ordering::SeqCst)
                {
                    return true;
                }
                if !is_http_or_https(trimmed) {
                    return false;
                }
                let current_host = nav_live_host.lock().ok().and_then(|g| g.clone());
                let blocked = with_disabled_shield_hosts(
                    &nav_state,
                    nav_incognito_shield.as_ref(),
                    |disabled| {
                        nav_shield.should_block_navigation(
                            trimmed,
                            current_host.as_deref(),
                            disabled,
                        )
                    },
                )
                .unwrap_or(false);
                if blocked {
                    let _ = nav_proxy.send_event(UserEvent::Window {
                        window_id,
                        kind: WindowEventKind::AdBlocked { tab_id: 0 },
                    });
                    return false;
                }
                if let Ok(mut guard) = nav_live_host.lock() {
                    *guard = extract_host(trimmed);
                }
                true
            })
            .with_new_window_req_handler(move |popup_url: String, features| {
                let trimmed = popup_url.trim();
                if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("about:blank") {
                    return NewWindowResponse::Deny;
                }
                if !is_http_or_https(trimmed) {
                    return NewWindowResponse::Deny;
                }
                let current_host = popup_live_host.lock().ok().and_then(|g| g.clone());
                let blocked = with_disabled_shield_hosts(
                    &popup_state,
                    popup_incognito_shield.as_ref(),
                    |disabled| {
                        popup_shield.should_block_navigation(
                            trimmed,
                            current_host.as_deref(),
                            disabled,
                        )
                    },
                )
                .unwrap_or(false);
                if blocked {
                    let _ = popup_proxy.send_event(UserEvent::Window {
                        window_id,
                        kind: WindowEventKind::AdBlocked { tab_id: 0 },
                    });
                    return NewWindowResponse::Deny;
                }
                let has_explicit_size = features.size.is_some() || features.position.is_some();
                if ShieldEngine::should_allow_native_popup(
                    trimmed,
                    current_host.as_deref(),
                    has_explicit_size,
                ) {
                    return NewWindowResponse::Allow;
                }
                let is_auth = ShieldEngine::is_auth_exempt_host(current_host.as_deref())
                    || ShieldEngine::is_auth_exempt_host(extract_host(trimmed).as_deref());
                let target = if is_auth {
                    trimmed.to_string()
                } else {
                    clean_tracking_url(trimmed)
                };
                if is_http_or_https(&target) {
                    let _ = popup_proxy.send_event(UserEvent::Window {
                        window_id,
                        kind: WindowEventKind::OpenVisualSearchResultTab { url: target },
                    });
                }
                NewWindowResponse::Deny
            });

        if let Some(ua) = cached_user_agent() {
            results_builder = results_builder.with_user_agent(ua);
        }
        if load_empty_page {
            results_builder = results_builder.with_html(VISUAL_SEARCH_EMPTY_HTML);
        }

        let Ok(results_webview) = results_builder.build_as_child(&self.window) else {
            return;
        };

        install_side_panel_history_listener(&results_webview, window_id, self.proxy.clone());
        install_native_adblocker(
            &results_webview,
            window_id,
            0,
            Arc::clone(&self.shield),
            Arc::clone(&self.state),
            self.incognito_disabled_shield.clone(),
            Arc::clone(&live_panel_host),
            self.proxy.clone(),
        );
        install_native_shortcuts(&results_webview, window_id, self.proxy.clone());
        install_focus_tracker(&results_webview, Arc::clone(&self.last_focus_was_chrome), false);

        self.visual_search_panel = Some(VisualSearchPanel {
            header_webview,
            results_webview,
            alive: Arc::new(AtomicBool::new(true)),
            header_ready: false,
            wide: false,
            loading: false,
            can_go_back: false,
            current_url: None,
            showing_empty_page: load_empty_page,
            cdp_configured: false,
            last_query: None,
            header_visible: Cell::new(Some(initially_visible)),
            results_visible: Cell::new(Some(initially_visible)),
            header_bounds_px: Cell::new(Some(header_px)),
            results_bounds_px: Cell::new(Some(results_px)),
        });

        self.update_visibility_and_bounds();
        self.sync_visual_search_header();
        self.sync_chrome_ui();
    }

    fn run_visual_search_query(&mut self, query: VisualSearchQuery) {
        self.visual_search_overlay = None;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(1);
        let provider = self.active_visual_search_provider();
        let Some(request) = build_visual_search_request(provider, &query, now_ms) else {
            return;
        };

        self.ensure_visual_search_panel(false);
        if let Some(panel) = &mut self.visual_search_panel {
            panel.last_query = Some(query);
            panel.showing_empty_page = false;
            panel.loading = true;
            let apply_cdp = !panel.cdp_configured;
            panel.cdp_configured = true;
            navigate_webview_visual_search(
                &panel.results_webview,
                request,
                Arc::clone(&panel.alive),
                apply_cdp,
            );
        }
        self.update_visibility_and_bounds();
        self.sync_visual_search_header();
        self.sync_chrome_ui();
    }

    fn pick_visual_search_file(&mut self) {
        use std::io::Read;

        self.cancel_visual_search_overlay();
        let Some(path) = pick_image_file_dialog() else {
            return;
        };
        if let Ok(meta) = std::fs::metadata(&path) {
            if meta.len() == 0 || meta.len() > MAX_VISUAL_SEARCH_IMAGE_BYTES as u64 {
                return;
            }
        }
        let Ok(file) = std::fs::File::open(&path) else {
            return;
        };
        let mut bytes = Vec::new();
        if file
            .take(MAX_VISUAL_SEARCH_IMAGE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .is_err()
        {
            return;
        }
        if bytes.is_empty() || bytes.len() > MAX_VISUAL_SEARCH_IMAGE_BYTES {
            return;
        }
        let Some((mime, default_name)) = detect_image_mime_from_bytes(&bytes) else {
            return;
        };
        let filename = path
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(default_name)
            .to_string();
        self.run_visual_search_query(VisualSearchQuery::ImageBytes {
            bytes,
            mime: mime.to_string(),
            filename,
        });
    }

    fn close_visual_search_panel(&mut self) {
        if self.visual_search_panel.take().is_some() {
            self.update_visibility_and_bounds();
            self.sync_chrome_ui();
            self.focus_active_content();
        }
    }

    fn set_visual_search_provider(&mut self, provider: VisualSearchProvider) {
        let changed = if let Some(incog) = &self.incognito_visual_search_provider {
            incog
                .write()
                .map(|mut g| {
                    if *g == provider {
                        false
                    } else {
                        *g = provider;
                        true
                    }
                })
                .unwrap_or(false)
        } else {
            self.mutate_persistent_state(true, |st| st.set_visual_search_provider(provider))
        };
        if changed {
            self.sync_visual_search_header();
            self.sync_ui();
            if let Some(q) = self
                .visual_search_panel
                .as_ref()
                .and_then(|p| p.last_query.clone())
            {
                self.run_visual_search_query(q);
            }
        }
    }

    fn set_visual_search_hover_enabled(&mut self, enabled: bool) {
        let changed = if self.is_incognito {
            if self.incognito_visual_search_hover_enabled == enabled {
                false
            } else {
                self.incognito_visual_search_hover_enabled = enabled;
                true
            }
        } else {
            self.mutate_persistent_state(true, |st| st.set_visual_search_hover_enabled(enabled))
        };
        if changed {
            let active_id = self.tabs.active_tab_id();
            if self
                .tabs
                .active_tab()
                .is_some_and(|t| !is_internal_url(&t.url))
            {
                self.spawn_or_rebuild_tab_webview(active_id);
                self.update_visibility_and_bounds();
            }
            self.sync_ui();
        }
    }

    fn handle_visual_search_panel_ipc(
        &mut self,
        raw: &str,
        event_loop_target: &EventLoopWindowTarget<UserEvent>,
    ) {
        let Some(cmd) = parse_ipc_command(raw) else {
            return;
        };
        if !is_visual_search_panel_ipc_command_allowed(&cmd) {
            return;
        }
        self.dispatch_ipc_command(None, cmd, event_loop_target);
    }

    fn handle_visual_search_overlay_ipc(&mut self, raw: &str, from_empty_panel: bool) {
        if from_empty_panel
            && !self
                .visual_search_panel
                .as_ref()
                .is_some_and(|p| p.showing_empty_page)
        {
            return;
        }
        let Some(cmd) = parse_visual_search_overlay_ipc(raw) else {
            return;
        };
        match cmd {
            VisualSearchOverlayCommand::Ready => {
                if !from_empty_panel {
                    let js_opt = self.visual_search_overlay.as_mut().and_then(|overlay| {
                        overlay.ready = true;
                        let data_url = overlay.pending_data_url.take()?;
                        let json = serde_json::to_string(&data_url).ok()?;
                        let escaped = Self::escape_script_json(&json);
                        Some(format!(
                            "window.__veloSetCapture && window.__veloSetCapture({escaped});"
                        ))
                    });
                    if let (Some(js), Some(overlay)) = (js_opt, &self.visual_search_overlay) {
                        let _ = overlay.webview.evaluate_script(&js);
                    }
                    self.update_visibility_and_bounds();
                    if let Some(overlay) = &self.visual_search_overlay {
                        focus_webview_if_needed(&overlay.webview);
                    }
                }
            }
            VisualSearchOverlayCommand::Cancel => {
                if !from_empty_panel {
                    self.cancel_visual_search_overlay();
                }
            }
            VisualSearchOverlayCommand::PickFile => {
                self.pick_visual_search_file();
            }
            VisualSearchOverlayCommand::SubmitCrop { data_url } => {
                if let Some((bytes, mime, filename)) =
                    parse_image_data_url(&data_url, MAX_VISUAL_SEARCH_IMAGE_BYTES)
                {
                    self.run_visual_search_query(VisualSearchQuery::ImageBytes {
                        bytes,
                        mime,
                        filename,
                    });
                } else if !from_empty_panel {
                    self.cancel_visual_search_overlay();
                }
            }
            VisualSearchOverlayCommand::SubmitUrl { url } => {
                let trimmed = url.trim().to_string();
                if is_http_or_https(&trimmed) {
                    self.run_visual_search_query(VisualSearchQuery::ImageUrl(trimmed));
                }
            }
        }
    }

    fn eval_on_active(&self, js: &str) {
        let active_id = self.tabs.active_tab_id();
        if let Some(tw) = self.content_webviews.get(&active_id) {
            let _ = tw.webview.evaluate_script(js);
        }
    }

    fn clear_browsing_data(&mut self) {
        clear_webview_browsing_data(&self.chrome_webview);
        for tw in self.content_webviews.values() {
            clear_webview_browsing_data(&tw.webview);
        }
        self.cached_cookies.clear();
        if self
            .tabs
            .active_tab()
            .is_some_and(|tab| is_http_or_https(&tab.url))
        {
            self.eval_on_active("window.location.reload();");
        } else if self
            .tabs
            .active_tab()
            .is_some_and(|tab| tab.url.eq_ignore_ascii_case(SETTINGS_URL))
        {
            self.sync_internal_ui();
        }
        self.sync_settings_popup(false);
    }

    fn refresh_settings_data(&self) {
        fetch_webview_cookies(&self.chrome_webview, self.window.id(), self.proxy.clone());
        fetch_webview_profile_permissions(&self.chrome_webview, self.window.id(), self.proxy.clone());
    }

    fn set_site_permission(
        &mut self,
        raw_origin: &str,
        kind: SitePermissionKind,
        decision: PermissionDecision,
    ) {
        let Some(norm_origin) = normalize_permission_origin(raw_origin) else {
            return;
        };
        let now_unix = BrowserState::now_unix();
        let changed = if let Some(lock) = &self.incognito_permissions {
            lock.write()
                .map(|mut rules| {
                    BrowserState::set_site_permission_in(
                        &mut rules,
                        &norm_origin,
                        kind,
                        decision,
                        now_unix,
                    )
                })
                .unwrap_or(false)
        } else {
            let mut updated = false;
            self.mutate_persistent_state(true, |st| {
                updated = st.set_site_permission(&norm_origin, kind, decision, now_unix);
                updated
            });
            updated
        };
        set_webview_profile_permission(&self.chrome_webview, &norm_origin, kind, decision);
        if changed {
            self.sync_internal_ui();
            self.sync_settings_popup(false);
        }
    }

    fn clear_site_permissions(&mut self, raw_origin: Option<&str>) {
        let norm_filter = raw_origin.and_then(normalize_permission_origin);
        let to_reset: Vec<(String, SitePermissionKind)> = if let Some(lock) =
            &self.incognito_permissions
        {
            let mut list = Vec::new();
            if let Ok(mut rules) = lock.write() {
                for r in rules.iter() {
                    if norm_filter.as_deref().is_none_or(|o| o == r.origin) {
                        list.push((r.origin.clone(), r.kind));
                    }
                }
                BrowserState::clear_site_permissions_in(&mut rules, norm_filter.as_deref());
            }
            list
        } else {
            let mut list = Vec::new();
            if let Ok(st) = self.state.read() {
                for r in &st.site_permissions {
                    if norm_filter.as_deref().is_none_or(|o| o == r.origin) {
                        list.push((r.origin.clone(), r.kind));
                    }
                }
            }
            self.mutate_persistent_state(true, |st| {
                st.clear_site_permissions(norm_filter.as_deref())
            });
            list
        };

        for (origin, kind) in to_reset {
            set_webview_profile_permission(
                &self.chrome_webview,
                &origin,
                kind,
                PermissionDecision::Ask,
            );
        }
        if let Some(target_origin) = norm_filter {
            self.observed_permissions
                .retain(|obs| obs.origin != target_origin);
        } else {
            self.observed_permissions.clear();
        }
        self.sync_internal_ui();
        self.sync_settings_popup(false);
    }

    fn set_default_permission(&mut self, kind: SitePermissionKind, decision: PermissionDecision) {
        if let Some(lock) = &self.incognito_default_permissions {
            if let Ok(mut defs) = lock.write() {
                if decision == PermissionDecision::Ask {
                    defs.remove(&kind);
                } else {
                    defs.insert(kind, decision);
                }
            }
        } else {
            self.mutate_persistent_state(true, |st| st.set_default_permission(kind, decision));
        }
        self.sync_internal_ui();
        self.sync_settings_popup(false);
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
            if let Some(tw) = self.content_webviews.get(&active_id) {
                let _ = tw.webview.zoom(zoom);
            }
            self.sync_ui();
        }
    }

    fn open_fresh_new_tab(&mut self, after_tab_id: Option<u64>) {
        let now = Instant::now();
        let rapid = is_rapid_tab_churn(self.last_tab_churn_at.map(|t| t.elapsed()));
        self.last_new_tab_at = Some(now);
        self.last_tab_churn_at = Some(now);
        let was_on_newtab = self
            .tabs
            .active_tab()
            .is_some_and(|t| t.url.eq_ignore_ascii_case(NEWTAB_URL));
        // Hibernate any idle background velo://newtab WebViews so rapid tab opening
        // does not churn Windows TSF / ctfmon.exe input contexts.
        let bg_newtabs: Vec<u64> = self
            .tabs
            .tabs()
            .iter()
            .filter(|t| !t.pinned && !t.hibernated && t.url.eq_ignore_ascii_case(NEWTAB_URL))
            .map(|t| t.id)
            .collect();
        let new_id = match after_tab_id {
            Some(after_id) => self.tabs.new_tab_after(after_id, NEWTAB_URL),
            None => self.tabs.new_tab(NEWTAB_URL),
        };
        if rapid {
            for id in bg_newtabs {
                if id != new_id {
                    let _ = self.tabs.hibernate_tab(id);
                }
            }
            self.deferred_newtab_focus_address =
                self.deferred_newtab_focus_address || !was_on_newtab;
            self.deferred_focus_content = false;
            self.update_visibility_and_bounds();
            focus_webview_if_needed(&self.chrome_webview);
            self.persist_session_tabs();
            self.sync_ui();
            self.schedule_tab_settle();
            return;
        }
        self.cancel_pending_tab_settle();
        for id in bg_newtabs {
            if id != new_id && self.tabs.hibernate_tab(id) {
                self.content_webviews.remove(&id);
            }
        }
        self.spawn_or_rebuild_tab_webview(new_id);
        self.update_visibility_and_bounds();
        self.persist_session_tabs();
        self.sync_ui();
        focus_webview_if_needed(&self.chrome_webview);
        if !was_on_newtab {
            let _ = self
                .chrome_webview
                .evaluate_script("window.__veloFocusAddress && window.__veloFocusAddress();");
        }
    }

    fn handle_shortcut(&mut self, action: &str) {
        match action {
            "new_tab" => self.open_fresh_new_tab(None),
            "new_window" => {
                let _ = self.proxy.send_event(UserEvent::OpenNewWindow(None));
            }
            "new_incognito_window" => {
                let _ = self.proxy.send_event(UserEvent::OpenIncognitoWindow(None));
            }
            "reopen_closed_tab" => {
                if let Some(url) = self.tabs.pop_recently_closed_tab() {
                    let rapid = is_rapid_tab_churn(self.last_tab_churn_at.map(|t| t.elapsed()));
                    self.last_tab_churn_at = Some(Instant::now());
                    let new_id = self.tabs.new_tab(&url);
                    if rapid {
                        self.deferred_newtab_focus_address = false;
                        self.deferred_focus_content = true;
                        self.update_visibility_and_bounds();
                        self.persist_session_tabs();
                        self.sync_ui();
                        self.schedule_tab_settle();
                    } else {
                        self.cancel_pending_tab_settle();
                        self.spawn_or_rebuild_tab_webview(new_id);
                        self.update_visibility_and_bounds();
                        self.focus_active_content();
                        self.persist_session_tabs();
                        self.sync_ui();
                    }
                }
            }
            "close_tab" => {
                let active_id = self.tabs.active_tab_id();
                self.close_tab(active_id);
            }
            "next_tab" => {
                self.last_cycle_tab_at = Some(Instant::now());
                if let Some(outcome) = self.tabs.cycle_tab(true) {
                    self.finish_tab_activation(outcome);
                }
            }
            "prev_tab" => {
                self.last_cycle_tab_at = Some(Instant::now());
                if let Some(outcome) = self.tabs.cycle_tab(false) {
                    self.finish_tab_activation(outcome);
                }
            }
            "focus_address" => {
                focus_webview_if_needed(&self.chrome_webview);
                let _ = self
                    .chrome_webview
                    .evaluate_script("window.__veloFocusAddress && window.__veloFocusAddress();");
            }
            "find_in_page" => {
                focus_webview_if_needed(&self.chrome_webview);
                let _ = self
                    .chrome_webview
                    .evaluate_script("window.__veloToggleFind && window.__veloToggleFind();");
            }
            "toggle_devtools" => {
                let active_id = self.tabs.active_tab_id();
                if let Some(tw) = self.content_webviews.get(&active_id) {
                    if tw.webview.is_devtools_open() {
                        tw.webview.close_devtools();
                    } else {
                        tw.webview.open_devtools();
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
            "toggle_bookmarks_bar" => {
                if self.mutate_bookmarks_state(|st| {
                    let _ = st.toggle_bookmark_bar_visibility();
                    true
                }) {
                    self.notify_bookmarks_changed();
                }
            }
            "open_history" => self.open_internal_page(HISTORY_URL),
            "open_downloads" => self.open_internal_page(DOWNLOADS_URL),
            "print_page" => self.print_active_page(),
            "visual_search" => self.start_visual_search_capture(),
            "clear_browsing_data" => self.clear_browsing_data(),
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

    fn open_bookmark_new_tab(&mut self, raw_url: &str, activate: bool) {
        let cleaned = clean_tracking_url(raw_url);
        if !is_http_or_https(&cleaned) {
            return;
        }
        if activate {
            self.open_url_in_new_tab(&cleaned);
        } else {
            let new_id = self.tabs.new_background_tab(&cleaned);
            self.spawn_or_rebuild_tab_webview(new_id);
            self.update_visibility_and_bounds();
            self.persist_session_tabs();
            self.sync_ui();
        }
    }

    fn try_handle_bookmark_ipc(
        &mut self,
        cmd: IpcCommand,
        event_loop_target: &EventLoopWindowTarget<UserEvent>,
    ) -> Option<IpcCommand> {
        match cmd {
            IpcCommand::BookmarkPopupReady => {
                if let Some(popup) = &mut self.bookmark_popup {
                    popup.ready = true;
                    if let Some(js) = popup.pending_script.take() {
                        let _ = popup.webview.evaluate_script(&js);
                    }
                }
                None
            }
            IpcCommand::OpenBookmarkNewTab { url, activate } => {
                self.open_bookmark_new_tab(&url, activate);
                None
            }
            IpcCommand::OpenBookmarkNewWindow { url, incognito } => {
                let cleaned = clean_tracking_url(&url);
                if is_http_or_https(&cleaned) {
                    let ev = if incognito {
                        UserEvent::OpenIncognitoWindow(Some(cleaned))
                    } else {
                        UserEvent::OpenNewWindow(Some(cleaned))
                    };
                    let _ = self.proxy.send_event(ev);
                }
                None
            }
            IpcCommand::OpenAllFolderNewTabs { folder_id } => {
                let urls = self
                    .state
                    .read()
                    .map(|st| st.folder_urls(folder_id))
                    .unwrap_or_default();
                for u in urls {
                    self.open_bookmark_new_tab(&u, false);
                }
                None
            }
            IpcCommand::ShowBookmarkPopup {
                mode,
                target_id,
                parent_folder_id,
                x,
                y,
                anchor_height: _,
            } => {
                self.show_bookmark_popup(
                    event_loop_target,
                    &mode,
                    target_id,
                    parent_folder_id,
                    x,
                    y,
                );
                None
            }
            IpcCommand::CloseBookmarkPopup => {
                self.hide_bookmark_popup(false);
                None
            }
            IpcCommand::ResizeBookmarkPopup { width, height } => {
                self.resize_bookmark_popup(width, height);
                None
            }
            IpcCommand::AddBookmarkHere { folder_id } => {
                let Some(tab) = self.tabs.active_tab().cloned() else {
                    return None;
                };
                if !is_http_or_https(&tab.url) {
                    return None;
                }
                if self.mutate_bookmarks_state(|st| {
                    st.add_bookmark_in_folder(
                        &tab.title,
                        &tab.url,
                        tab.favicon_data_url.as_deref(),
                        folder_id,
                    )
                }) {
                    self.notify_bookmarks_changed();
                }
                None
            }
            IpcCommand::AddBookmarkFolder { title } => {
                if self.mutate_bookmarks_state(|st| {
                    let _ = st.add_folder(&title);
                    true
                }) {
                    self.notify_bookmarks_changed();
                }
                None
            }
            IpcCommand::EditBookmarkNode { id, title, url } => {
                if self.mutate_bookmarks_state(|st| {
                    st.edit_bookmark_node(id, &title, url.as_deref())
                }) {
                    self.notify_bookmarks_changed();
                }
                None
            }
            IpcCommand::DeleteBookmarkNode { id } => {
                if self.mutate_bookmarks_state(|st| st.delete_bookmark_node(id)) {
                    self.notify_bookmarks_changed();
                }
                None
            }
            IpcCommand::ToggleBookmarkIconOnly { id } => {
                if self.mutate_bookmarks_state(|st| st.toggle_bookmark_icon_only(id)) {
                    self.notify_bookmarks_changed();
                }
                None
            }
            IpcCommand::MoveBookmarkNode {
                id,
                target_folder_id,
                to_index,
            } => {
                if self.mutate_bookmarks_state(|st| {
                    st.move_bookmark_node(id, target_folder_id, to_index)
                }) {
                    self.notify_bookmarks_changed();
                    self.refresh_open_folder_popup();
                }
                None
            }
            IpcCommand::SortBookmarks { folder_id } => {
                if self.mutate_bookmarks_state(|st| st.sort_bookmarks(folder_id)) {
                    self.notify_bookmarks_changed();
                    self.refresh_open_folder_popup();
                }
                None
            }
            IpcCommand::SetBookmarkBarVisibility { visibility } => {
                if self.mutate_bookmarks_state(|st| st.set_bookmark_bar_visibility(visibility)) {
                    self.notify_bookmarks_changed();
                }
                None
            }
            other => Some(other),
        }
    }

    fn handle_popup_ipc(&mut self, raw: &str, event_loop_target: &EventLoopWindowTarget<UserEvent>) {
        let Some(cmd) = parse_ipc_command(raw) else {
            return;
        };
        if !is_popup_ipc_command_allowed(&cmd) {
            return;
        }
        if matches!(
            cmd,
            IpcCommand::Navigate { .. }
                | IpcCommand::NewTabRight { .. }
                | IpcCommand::DuplicateTab { .. }
        ) {
            self.hide_bookmark_popup(false);
        }
        self.dispatch_ipc_command(None, cmd, event_loop_target);
    }

    fn handle_settings_popup_ipc(
        &mut self,
        raw: &str,
        event_loop_target: &EventLoopWindowTarget<UserEvent>,
    ) {
        let Some(cmd) = parse_ipc_command(raw) else {
            return;
        };
        if !is_settings_popup_ipc_command_allowed(&cmd) {
            return;
        }
        self.dispatch_ipc_command(None, cmd, event_loop_target);
    }

    fn handle_app_menu_popup_ipc(
        &mut self,
        raw: &str,
        event_loop_target: &EventLoopWindowTarget<UserEvent>,
    ) {
        let Some(cmd) = parse_ipc_command(raw) else {
            return;
        };
        if !is_app_menu_popup_ipc_command_allowed(&cmd) {
            return;
        }
        let keep_open = matches!(
            cmd,
            IpcCommand::AppMenuPopupReady
                | IpcCommand::ResizeAppMenuPopup { .. }
                | IpcCommand::ZoomIn
                | IpcCommand::ZoomOut
                | IpcCommand::ZoomReset
                | IpcCommand::SetBookmarkBarVisibility { .. }
                | IpcCommand::CloseAppMenuPopup
        );
        if !keep_open {
            self.hide_app_menu_popup(false);
        }
        self.dispatch_ipc_command(None, cmd, event_loop_target);
    }

    fn handle_ipc(
        &mut self,
        source_tab_id: Option<u64>,
        raw: &str,
        event_loop_target: &EventLoopWindowTarget<UserEvent>,
    ) {
        let Some(cmd) = parse_ipc_command(raw) else {
            return;
        };

        let is_source_internal = check_source_internal(
            source_tab_id
                .and_then(|id| self.tabs.get_tab(id))
                .map(|t| t.url.as_str()),
        );
        if !is_ipc_command_allowed(&cmd, source_tab_id, is_source_internal) {
            return;
        }
        self.dispatch_ipc_command(source_tab_id, cmd, event_loop_target);
    }

    fn dispatch_ipc_command(
        &mut self,
        source_tab_id: Option<u64>,
        cmd: IpcCommand,
        event_loop_target: &EventLoopWindowTarget<UserEvent>,
    ) {
        let Some(cmd) = self.try_handle_bookmark_ipc(cmd, event_loop_target) else {
            return;
        };

        match cmd {
            IpcCommand::BookmarkPopupReady
            | IpcCommand::OpenBookmarkNewTab { .. }
            | IpcCommand::OpenBookmarkNewWindow { .. }
            | IpcCommand::OpenAllFolderNewTabs { .. }
            | IpcCommand::ShowBookmarkPopup { .. }
            | IpcCommand::CloseBookmarkPopup
            | IpcCommand::ResizeBookmarkPopup { .. }
            | IpcCommand::AddBookmarkHere { .. }
            | IpcCommand::AddBookmarkFolder { .. }
            | IpcCommand::EditBookmarkNode { .. }
            | IpcCommand::DeleteBookmarkNode { .. }
            | IpcCommand::ToggleBookmarkIconOnly { .. }
            | IpcCommand::MoveBookmarkNode { .. }
            | IpcCommand::SortBookmarks { .. }
            | IpcCommand::SetBookmarkBarVisibility { .. } => {}
            IpcCommand::SettingsPopupReady => {
                if let Some(popup) = &mut self.settings_popup {
                    popup.ready = true;
                    if let Some(js) = popup.pending_script.take() {
                        let _ = popup.webview.evaluate_script(&js);
                    }
                }
            }
            IpcCommand::ShowSettingsPopup {
                site,
                x,
                y,
                anchor_height: _,
            } => {
                self.show_settings_popup(event_loop_target, site, x, y);
            }
            IpcCommand::CloseSettingsPopup => {
                self.hide_settings_popup(false);
            }
            IpcCommand::ResizeSettingsPopup { width, height } => {
                self.resize_settings_popup(width, height);
            }
            IpcCommand::ChromeReady | IpcCommand::NewtabReady => {
                if matches!(cmd, IpcCommand::NewtabReady)
                    && self
                        .tabs
                        .active_tab()
                        .is_some_and(|t| t.url.eq_ignore_ascii_case(SETTINGS_URL))
                {
                    self.refresh_settings_data();
                }
                self.sync_ui();
            }
            IpcCommand::Navigate { input } => {
                let target_tab = source_tab_id.unwrap_or_else(|| self.tabs.active_tab_id());
                self.navigate_tab(target_tab, &input);
            }
            IpcCommand::NewTab => self.open_fresh_new_tab(None),
            IpcCommand::NewTabRight { after_id } => self.open_fresh_new_tab(Some(after_id)),
            IpcCommand::DuplicateTab { id } => {
                if let Some(new_id) = self.tabs.duplicate_tab(id) {
                    self.spawn_or_rebuild_tab_webview(new_id);
                    self.update_visibility_and_bounds();
                    self.focus_active_content();
                    self.persist_session_tabs();
                    self.sync_ui();
                }
            }
            IpcCommand::ReloadTab { id } => {
                if let Some(tab) = self.tabs.get_tab(id) {
                    if is_internal_url(&tab.url) {
                        self.sync_ui();
                    } else if let Some(tw) = self.content_webviews.get(&id) {
                        let _ = tw.webview.evaluate_script("window.location.reload();");
                    } else {
                        self.spawn_or_rebuild_tab_webview(id);
                    }
                }
            }
            IpcCommand::CloseOtherTabs { id } => {
                let closed = self.tabs.close_other_tabs(id);
                if !closed.is_empty() {
                    for cid in closed {
                        self.content_webviews.remove(&cid);
                    }
                    self.update_visibility_and_bounds();
                    self.focus_active_content();
                    self.persist_session_tabs();
                    self.sync_ui();
                }
            }
            IpcCommand::CloseTabsToRight { id } => {
                let closed = self.tabs.close_tabs_to_right(id);
                if !closed.is_empty() {
                    for cid in closed {
                        self.content_webviews.remove(&cid);
                    }
                    self.update_visibility_and_bounds();
                    self.focus_active_content();
                    self.persist_session_tabs();
                    self.sync_ui();
                }
            }
            IpcCommand::SortTabs => {
                if self.tabs.sort_tabs_by_title() {
                    self.persist_session_tabs();
                    self.sync_ui();
                }
            }
            IpcCommand::QuickFindTab { input } => {
                if let Some(target_url) = resolve_quick_find_url(&input) {
                    self.open_url_in_new_tab(&target_url);
                }
            }
            IpcCommand::NewIncognitoWindow => self.handle_shortcut("new_incognito_window"),
            IpcCommand::ReopenClosedTab => self.handle_shortcut("reopen_closed_tab"),
            IpcCommand::SelectTab { id, focus } => self.activate_tab_with_focus(id, focus),
            IpcCommand::FocusContent => self.focus_active_content(),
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
            IpcCommand::ToggleYtNonstop => self.toggle_yt_nonstop(),
            IpcCommand::ToggleBookmark => self.toggle_bookmark_for_active_site(),
            IpcCommand::SetDefaultBrowser => {
                let _ = prompt_set_default_browser();
                self.is_default_browser = is_default_browser();
                self.sync_ui();
            }
            IpcCommand::OpenHistory => self.open_internal_page(HISTORY_URL),
            IpcCommand::OpenDownloads => self.open_internal_page(DOWNLOADS_URL),
            IpcCommand::OpenSettings { site } => {
                self.settings_filter_site = site
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty() && s.len() <= 255);
                self.open_internal_page(SETTINGS_URL);
                self.refresh_settings_data();
                self.sync_internal_ui();
            }
            IpcCommand::RefreshCookies => {
                self.refresh_settings_data();
            }
            IpcCommand::DeleteCookie { name, domain, path } => {
                delete_webview_cookie(
                    &self.chrome_webview,
                    &name,
                    &domain,
                    &path,
                    self.window.id(),
                    self.proxy.clone(),
                );
            }
            IpcCommand::DeleteDomainCookies { domain } => {
                delete_webview_cookies_for_domain(
                    &self.chrome_webview,
                    &domain,
                    self.window.id(),
                    self.proxy.clone(),
                );
            }
            IpcCommand::DeleteAllCookies => {
                delete_all_webview_cookies(&self.chrome_webview);
                self.cached_cookies.clear();
                self.sync_internal_ui();
                self.sync_settings_popup(false);
            }
            IpcCommand::SetTrackingPrevention { level } => {
                if self.is_incognito {
                    self.incognito_tracking_prevention = level;
                } else {
                    self.mutate_persistent_state(true, |st| {
                        if st.tracking_prevention == level {
                            return false;
                        }
                        st.tracking_prevention = level;
                        true
                    });
                }
                apply_profile_privacy_settings(&self.chrome_webview, level, &[]);
                self.sync_internal_ui();
                self.sync_settings_popup(false);
            }
            IpcCommand::SetClearCookiesOnExit { enabled } => {
                if !self.is_incognito {
                    self.mutate_persistent_state(true, |st| {
                        if st.clear_cookies_on_exit == enabled {
                            return false;
                        }
                        st.clear_cookies_on_exit = enabled;
                        true
                    });
                }
                self.sync_internal_ui();
                self.sync_settings_popup(false);
            }
            IpcCommand::SetSitePermission {
                origin,
                permission_kind,
                decision,
            } => {
                self.set_site_permission(&origin, permission_kind, decision);
            }
            IpcCommand::ClearSitePermissions { origin } => {
                self.clear_site_permissions(origin.as_deref());
            }
            IpcCommand::SetDefaultPermission {
                permission_kind,
                decision,
            } => {
                self.set_default_permission(permission_kind, decision);
            }
            IpcCommand::ClearHistory => {
                self.mutate_persistent_state(true, |st| st.clear_history());
                self.sync_ui();
            }
            IpcCommand::ClearBrowsingData => {
                self.clear_browsing_data();
            }
            IpcCommand::DeleteHistoryItem { url } => {
                self.mutate_persistent_state(true, |st| st.delete_history_entry(&url));
                self.sync_ui();
            }
            IpcCommand::SetHistoryAutoDelete { policy } => {
                let now_unix = BrowserState::now_unix();
                self.mutate_persistent_state(true, |st| {
                    st.set_history_auto_delete(policy, now_unix);
                    true
                });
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
                        remove_download_op(id);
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
            IpcCommand::WindowMinimize => self.window.set_minimized(true),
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
                let source_is_file = source_tab_id
                    .and_then(|id| self.tabs.get_tab(id))
                    .is_some_and(|t| is_file_url(&t.url));
                if !is_http_or_https(&url) && !(source_is_file && is_file_url(&url)) {
                    return;
                }
                let tab_host = source_tab_id
                    .and_then(|id| self.tabs.get_tab(id))
                    .and_then(|t| extract_host(&t.url));
                let blocked = with_disabled_shield_hosts(
                    &self.state,
                    self.incognito_disabled_shield.as_ref(),
                    |disabled| {
                        self.shield
                            .should_block_navigation(&url, tab_host.as_deref(), disabled)
                    },
                )
                .unwrap_or(false);
                if blocked {
                    let tid = source_tab_id.unwrap_or_else(|| self.tabs.active_tab_id());
                    self.tabs.record_blocked(tid, 1);
                    self.sync_ui();
                    return;
                }
                let cleaned = clean_tracking_url(&url);
                if is_http_or_https(&cleaned) || (source_is_file && is_file_url(&cleaned)) {
                    let after_id = source_tab_id.unwrap_or_else(|| self.tabs.active_tab_id());
                    let new_id = self.tabs.new_background_tab_after(after_id, &cleaned);
                    self.spawn_or_rebuild_tab_webview(new_id);
                    self.update_visibility_and_bounds();
                    self.persist_session_tabs();
                    self.sync_ui();
                }
            }
            IpcCommand::SetFullscreen { fullscreen } => self.set_fullscreen(fullscreen),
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
            IpcCommand::StartVisualSearch => self.start_visual_search_capture(),
            IpcCommand::CloseVisualSearch => self.close_visual_search_panel(),
            IpcCommand::VisualSearchPanelReady => {
                if let Some(panel) = &mut self.visual_search_panel {
                    panel.header_ready = true;
                }
                self.sync_visual_search_header();
            }
            IpcCommand::VisualSearchPickFile => self.pick_visual_search_file(),
            IpcCommand::VisualSearchBack => {
                if let Some(panel) = &self.visual_search_panel {
                    let _ = try_webview_go_back(&panel.results_webview);
                }
            }
            IpcCommand::VisualSearchOpenInTab => {
                if let Some(url) = self
                    .visual_search_panel
                    .as_ref()
                    .and_then(|p| p.current_url.clone())
                    .filter(|u| is_http_or_https(u))
                {
                    self.open_url_in_new_tab(&url);
                }
            }
            IpcCommand::VisualSearchToggleWide => {
                if let Some(panel) = &mut self.visual_search_panel {
                    panel.wide = !panel.wide;
                }
                self.update_visibility_and_bounds();
                self.sync_visual_search_header();
            }
            IpcCommand::SetVisualSearchProvider { provider } => {
                self.set_visual_search_provider(provider);
            }
            IpcCommand::SetVisualSearchHover { enabled } => {
                self.set_visual_search_hover_enabled(enabled);
            }
            IpcCommand::VisualSearchImage {
                url,
                page_x,
                page_y,
                width,
                height,
            } => {
                let active_id = self.tabs.active_tab_id();
                if source_tab_id.is_some_and(|id| id != active_id) {
                    return;
                }
                let trimmed = url.trim();
                if is_http_or_https(trimmed) {
                    self.run_visual_search_query(VisualSearchQuery::ImageUrl(trimmed.to_string()));
                } else if let Some((bytes, mime, filename)) =
                    parse_image_data_url(trimmed, MAX_VISUAL_SEARCH_IMAGE_BYTES)
                {
                    self.run_visual_search_query(VisualSearchQuery::ImageBytes {
                        bytes,
                        mime,
                        filename,
                    });
                } else if width.is_finite()
                    && height.is_finite()
                    && page_x.is_finite()
                    && page_y.is_finite()
                    && (8.0..=4096.0).contains(&width)
                    && (8.0..=4096.0).contains(&height)
                {
                    if let Some(tw) = self.content_webviews.get(&active_id) {
                        capture_webview_clip_jpeg(
                            &tw.webview,
                            self.window.id(),
                            active_id,
                            page_x,
                            page_y,
                            width,
                            height,
                            self.proxy.clone(),
                        );
                    }
                } else {
                    self.start_visual_search_capture();
                }
            }
            IpcCommand::AppMenuPopupReady => {
                let mut eval_js = None;
                if let Some(popup) = &mut self.app_menu_popup {
                    popup.ready = true;
                    eval_js = popup.pending_script.take();
                }
                if let Some(js) = eval_js {
                    if let Some(popup) = &self.app_menu_popup {
                        let _ = popup.webview.evaluate_script(&js);
                    }
                } else {
                    self.sync_app_menu_popup(true);
                }
            }
            IpcCommand::ShowAppMenuPopup {
                x,
                y,
                anchor_height: _,
            } => {
                self.show_app_menu_popup(event_loop_target, x, y);
            }
            IpcCommand::CloseAppMenuPopup => {
                self.hide_app_menu_popup(false);
            }
            IpcCommand::ResizeAppMenuPopup { width, height } => {
                self.resize_app_menu_popup(width, height);
            }
            IpcCommand::NewWindow => self.handle_shortcut("new_window"),
            IpcCommand::ZoomIn => self.apply_zoom_action("zoom_in"),
            IpcCommand::ZoomOut => self.apply_zoom_action("zoom_out"),
            IpcCommand::ToggleFullscreen => self.handle_shortcut("toggle_fullscreen"),
            IpcCommand::PrintPage => self.handle_shortcut("print_page"),
            IpcCommand::TranslatePage => self.translate_active_page(),
            IpcCommand::ToggleDevtools => self.handle_shortcut("toggle_devtools"),
            IpcCommand::OpenFindBar => {
                self.handle_shortcut("find_in_page");
                focus_webview_if_needed(&self.chrome_webview);
            }
        }
    }

    fn open_url_in_new_tab(&mut self, target_url: &str) {
        let new_id = self.tabs.new_tab(target_url);
        self.spawn_or_rebuild_tab_webview(new_id);
        self.update_visibility_and_bounds();
        self.focus_active_content();
        self.persist_session_tabs();
        self.sync_ui();
    }

    fn handle_window_event(
        &mut self,
        kind: WindowEventKind,
        event_loop_target: &EventLoopWindowTarget<UserEvent>,
    ) {
        match kind {
            WindowEventKind::IpcMessage { source_tab_id, raw } => {
                self.handle_ipc(source_tab_id, &raw, event_loop_target);
            }
            WindowEventKind::PopupIpcMessage { raw } => {
                self.handle_popup_ipc(&raw, event_loop_target);
            }
            WindowEventKind::SettingsPopupIpcMessage { raw } => {
                self.handle_settings_popup_ipc(&raw, event_loop_target);
            }
            WindowEventKind::AppMenuPopupIpcMessage { raw } => {
                self.handle_app_menu_popup_ipc(&raw, event_loop_target);
            }
            WindowEventKind::TitleChanged { tab_id, title } => {
                self.update_history_title_for_tab(tab_id, &title);
                self.tabs.update_tab_meta(tab_id, Some(title), None);
                self.sync_ui();
            }
            WindowEventKind::TabUrlChanged { tab_id, url } => {
                let old_url = self
                    .tabs
                    .get_tab(tab_id)
                    .map(|t| t.url.clone())
                    .unwrap_or_default();
                let old_shield = self.is_shield_enabled_for_url(&old_url);
                let new_shield = self.is_shield_enabled_for_url(&url);
                self.tabs.navigate_to_url(tab_id, &url);
                let new_title = self
                    .tabs
                    .get_tab(tab_id)
                    .map(|t| t.title.clone())
                    .unwrap_or_default();
                self.record_history_visit(&url, &new_title);
                if !is_internal_url(&old_url) && old_shield != new_shield {
                    self.spawn_or_rebuild_tab_webview(tab_id);
                }
                self.update_visibility_and_bounds();
                self.persist_session_tabs();
                self.sync_ui();
            }
            WindowEventKind::NavigateCleaned { tab_id, clean_url } => {
                // Keep any active Back/Forward traversal so stack accounting remains accurate.
                self.tabs.navigate_to_url(tab_id, &clean_url);
                if let Some(tw) = self.content_webviews.get(&tab_id) {
                    let _ = tw.webview.load_url(&clean_url);
                }
                self.update_visibility_and_bounds();
                self.persist_session_tabs();
                self.sync_ui();
            }
            WindowEventKind::PageLoadChanged { tab_id, loading } => {
                let state_changed = self.tabs.set_loading(tab_id, loading);
                if !loading {
                    self.flush_dirty_state();
                    if tab_id != self.tabs.active_tab_id() || self.window.is_minimized() {
                        if let Some(tw) = self.content_webviews.get(&tab_id) {
                            suspend_background_webview(&tw.webview);
                        }
                    }
                }
                if state_changed
                    || (!loading
                        && self
                            .tabs
                            .get_tab(tab_id)
                            .is_some_and(|t| t.blocked_count > 0))
                {
                    self.sync_chrome_ui();
                }
            }
            WindowEventKind::FaviconChanged { tab_id, data_url } => {
                if !self.is_incognito {
                    if let (Some(tab_url), Some(icon)) = (
                        self.tabs.get_tab(tab_id).map(|t| t.url.clone()),
                        data_url.as_deref(),
                    ) {
                        if self.mutate_persistent_state(false, |st| {
                            st.update_bookmark_favicon(&tab_url, icon)
                        }) {
                            self.notify_bookmarks_changed();
                        }
                    }
                }
                if self.tabs.set_favicon(tab_id, data_url) {
                    self.sync_chrome_ui();
                }
            }
            WindowEventKind::DownloadUpdated { entry } => {
                self.upsert_download_entry(entry, false);
                self.sync_ui();
            }
            WindowEventKind::OpenPopupInNewTab { url, after_tab_id } => {
                let new_id = self.tabs.new_background_tab_after(after_tab_id, &url);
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
            WindowEventKind::Shortcut { action, queued_at } => {
                if !should_accept_shortcut_event(
                    &action,
                    queued_at.elapsed(),
                    self.last_new_tab_at.map(|t| t.elapsed()),
                    self.last_cycle_tab_at.map(|t| t.elapsed()),
                ) {
                    return;
                }
                self.handle_shortcut(&action);
            }
            WindowEventKind::SettleActiveTab { seq } => {
                self.settle_active_tab(seq);
            }
            WindowEventKind::RestoreWebviewFocus => {
                self.restore_webview_focus();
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
                        if self.tabs.navigate_to_url(tab_id, &cleaned) {
                            url_changed = true;
                            let title = self
                                .tabs
                                .get_tab(tab_id)
                                .map(|t| t.title.clone())
                                .unwrap_or_default();
                            self.record_history_visit(&cleaned, &title);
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
            WindowEventKind::CookiesLoaded { cookies } => {
                self.cached_cookies = cookies;
                self.sync_internal_ui();
                self.sync_settings_popup(false);
            }
            WindowEventKind::RefreshCookiesRequested => {
                fetch_webview_cookies(&self.chrome_webview, self.window.id(), self.proxy.clone());
            }
            WindowEventKind::ProfilePermissionsLoaded { rules } => {
                let mut changed = false;
                if let Some(lock) = &self.incognito_permissions {
                    if let Ok(mut existing) = lock.write() {
                        for r in rules {
                            if !existing
                                .iter()
                                .any(|cur| cur.origin == r.origin && cur.kind == r.kind)
                                && BrowserState::set_site_permission_in(
                                    &mut existing,
                                    &r.origin,
                                    r.kind,
                                    r.decision,
                                    r.updated_at_unix,
                                )
                            {
                                changed = true;
                            }
                        }
                    }
                } else {
                    self.mutate_persistent_state(true, |st| {
                        let mut any = false;
                        for r in &rules {
                            if !st
                                .site_permissions
                                .iter()
                                .any(|cur| cur.origin == r.origin && cur.kind == r.kind)
                                && st.set_site_permission(
                                    &r.origin,
                                    r.kind,
                                    r.decision,
                                    r.updated_at_unix,
                                )
                            {
                                any = true;
                            }
                        }
                        changed = any;
                        any
                    });
                }
                if changed {
                    self.sync_internal_ui();
                    self.sync_settings_popup(false);
                }
            }
            WindowEventKind::PermissionObserved { origin, kind } => {
                let now_unix = BrowserState::now_unix();
                if let Some(existing) = self
                    .observed_permissions
                    .iter_mut()
                    .find(|obs| obs.origin == origin && obs.kind == kind)
                {
                    existing.last_seen_unix = now_unix;
                } else {
                    self.observed_permissions.insert(
                        0,
                        ObservedPermissionSite {
                            origin,
                            kind,
                            last_seen_unix: now_unix,
                        },
                    );
                    self.observed_permissions.truncate(64);
                }
                fetch_webview_profile_permissions(
                    &self.chrome_webview,
                    self.window.id(),
                    self.proxy.clone(),
                );
                self.sync_internal_ui();
                self.sync_settings_popup(false);
            }
            WindowEventKind::VisualSearchPanelIpcMessage { raw } => {
                self.handle_visual_search_panel_ipc(&raw, event_loop_target);
            }
            WindowEventKind::VisualSearchOverlayIpcMessage { raw } => {
                self.handle_visual_search_overlay_ipc(&raw, false);
            }
            WindowEventKind::VisualSearchEmptyIpcMessage { raw } => {
                self.handle_visual_search_overlay_ipc(&raw, true);
            }
            WindowEventKind::StartVisualSearchCapture => {
                self.start_visual_search_capture();
            }
            WindowEventKind::VisualSearchImageUrl { url } => {
                self.run_visual_search_query(VisualSearchQuery::ImageUrl(url));
            }
            WindowEventKind::VisualSearchImageBytes {
                bytes,
                mime,
                filename,
            } => {
                self.run_visual_search_query(VisualSearchQuery::ImageBytes {
                    bytes,
                    mime,
                    filename,
                });
            }
            WindowEventKind::VisualSearchViewportCaptured { tab_id, jpeg_bytes } => {
                self.show_visual_search_overlay(tab_id, jpeg_bytes);
            }
            WindowEventKind::VisualSearchPanelHistoryChanged { url, can_go_back } => {
                if let Some(panel) = &mut self.visual_search_panel {
                    if let Some(valid_url) = url.filter(|u| is_http_or_https(u)) {
                        panel.current_url = Some(valid_url);
                        panel.showing_empty_page = false;
                    } else {
                        panel.current_url = None;
                    }
                    panel.can_go_back = can_go_back;
                }
                self.sync_visual_search_header();
            }
            WindowEventKind::VisualSearchPanelLoadChanged { loading } => {
                if let Some(panel) = &mut self.visual_search_panel {
                    panel.loading = loading;
                }
                self.sync_visual_search_header();
            }
            WindowEventKind::OpenVisualSearchResultTab { url } => {
                if is_http_or_https(&url) {
                    self.open_url_in_new_tab(&url);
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
        let mut chrome_payload = build_chrome_sync_payload(
            &self.tabs,
            &state_guard,
            self.is_incognito,
            downloads_slice,
            self.dismissed_download_id,
            Some(&self.session_download_ids),
        );
        if self.is_incognito {
            chrome_payload.shield_enabled_for_active =
                self.is_shield_enabled_for_url(&chrome_payload.active_url);
            chrome_payload.yt_nonstop_enabled = self.incognito_yt_nonstop;
        }
        chrome_payload.is_default_browser = self.is_default_browser;
        chrome_payload.visual_search_open = self.visual_search_panel.is_some();
        chrome_payload.visual_search_provider = self.active_visual_search_provider();
        chrome_payload.visual_search_hover_enabled = self.is_visual_search_hover_enabled();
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
        let Some(tw) = self.content_webviews.get(&active_id) else {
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
        let mut internal_payload = build_ui_sync_payload_cached(
            &self.tabs,
            &state_guard,
            self.is_incognito,
            downloads_slice,
            self.dismissed_download_id,
            Some(&self.session_download_ids),
            Some(&self.download_exists_cache),
        );
        if self.is_incognito {
            internal_payload.shield_enabled_for_active =
                self.is_shield_enabled_for_url(&internal_payload.active_url);
            internal_payload.yt_nonstop_enabled = self.incognito_yt_nonstop;
            internal_payload.tracking_prevention = self.incognito_tracking_prevention;
            if active_tab.url.eq_ignore_ascii_case(SETTINGS_URL) {
                if let Some(rules) = self
                    .incognito_permissions
                    .as_ref()
                    .and_then(|l| l.read().ok())
                {
                    internal_payload.site_permissions = rules.clone();
                }
                if let Some(defs) = self
                    .incognito_default_permissions
                    .as_ref()
                    .and_then(|l| l.read().ok())
                {
                    internal_payload.default_permissions =
                        BrowserState::default_permission_entries(&defs);
                }
            }
        }
        if active_tab.url.eq_ignore_ascii_case(SETTINGS_URL) {
            internal_payload.cookies = self.cached_cookies.clone();
            internal_payload.observed_permissions = self.observed_permissions.clone();
            internal_payload.settings_filter_site = self.settings_filter_site.clone();
        }
        internal_payload.is_default_browser = self.is_default_browser;
        internal_payload.visual_search_open = self.visual_search_panel.is_some();
        internal_payload.visual_search_provider = self.active_visual_search_provider();
        internal_payload.visual_search_hover_enabled = self.is_visual_search_hover_enabled();
        if let Ok(raw_nt_json) = serde_json::to_string(&internal_payload) {
            let nt_json = Self::escape_script_json(&raw_nt_json);
            let nt_script =
                format!("window.__veloUpdateNewTab && window.__veloUpdateNewTab({nt_json});");
            let _ = tw.webview.evaluate_script(&nt_script);
        }
    }

    fn sync_ui(&self) {
        self.sync_chrome_ui();
        self.sync_internal_ui();
        self.sync_settings_popup(false);
        self.sync_app_menu_popup(false);
        self.sync_visual_search_header();
    }
}

fn create_browser_controller(
    target: &EventLoopWindowTarget<UserEvent>,
    proxy: &EventLoopProxy<UserEvent>,
    state: &Arc<RwLock<BrowserState>>,
    shield: &Arc<ShieldEngine>,
    is_incognito: bool,
    is_secondary_window: bool,
    restored_tabs: &[SavedTab],
    initial_url: Option<&str>,
) -> Result<(WindowId, BrowserController), String> {
    let title = if is_incognito {
        "TPT (Incognito)"
    } else {
        "TPT"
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
        is_secondary_window,
        restored_tabs,
        initial_url,
    )
    .map_err(|e| format!("Failed to initialize WebView2: {e}"))?;
    Ok((id, controller))
}

fn main() {
    set_process_app_user_model_id();
    if !is_non_default_desktop() {
        let _ = register_default_browser_capabilities();
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    let start_incognito = args.iter().any(|a| a.eq_ignore_ascii_case("--incognito"));
    let initial_url = args
        .iter()
        .find(|a| !a.trim().is_empty() && !a.starts_with('-'))
        .cloned();

    let _instance_guard = if start_incognito {
        None
    } else {
        match SingleInstanceGuard::acquire_or_forward(initial_url.as_deref()) {
            Some(guard) => Some(guard),
            None => return,
        }
    };

    let mut event_loop_builder = EventLoopBuilder::<UserEvent>::with_user_event();
    install_event_loop_msg_hook(&mut event_loop_builder);
    let event_loop = event_loop_builder.build();
    let proxy = event_loop.create_proxy();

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
        false,
        &restored_tabs,
        initial_url.as_deref(),
    )
    .expect("Failed to start TPT Browser window");
    controllers.insert(first_id, first_ctrl);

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

    fn close_window(
        window_id: WindowId,
        controllers: &mut HashMap<WindowId, BrowserController>,
        control_flow: &mut ControlFlow,
    ) {
        let canceled_ids = cleanup_window_download_ops(window_id);
        if let Some(mut ctrl) = controllers.remove(&window_id) {
            let save_session_tabs = !ctrl.is_incognito && !ctrl.is_secondary_window;
            let is_last_normal = !ctrl.is_incognito
                && !controllers.values().any(|other| !other.is_incognito);
            ctrl.prepare_exit(&canceled_ids, save_session_tabs, is_last_normal);
        }
        if !canceled_ids.is_empty() {
            for other in controllers.values_mut() {
                if !other.is_incognito {
                    other.sync_ui();
                }
            }
        }
        if controllers.is_empty() {
            *control_flow = ControlFlow::Exit;
        }
    }

    event_loop.run(move |event, event_loop_target, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::WindowEvent {
                window_id,
                event: WindowEvent::CloseRequested,
                ..
            } => {
                if let Some(ctrl) = controllers
                    .values_mut()
                    .find(|c| c.popup_window_id() == Some(window_id))
                {
                    ctrl.hide_bookmark_popup(false);
                } else if let Some(ctrl) = controllers
                    .values_mut()
                    .find(|c| c.settings_popup_window_id() == Some(window_id))
                {
                    ctrl.hide_settings_popup(false);
                } else if let Some(ctrl) = controllers
                    .values_mut()
                    .find(|c| c.app_menu_popup_window_id() == Some(window_id))
                {
                    ctrl.hide_app_menu_popup(false);
                } else {
                    close_window(window_id, &mut controllers, control_flow);
                }
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::Focused(true),
                ..
            } => {
                if let Some(ctrl) = controllers.get_mut(&window_id) {
                    ctrl.refresh_default_browser_status();
                    if ctrl
                        .bookmark_popup
                        .as_ref()
                        .is_some_and(|p| p.visible && !p.pending_show)
                    {
                        ctrl.hide_bookmark_popup(true);
                    }
                    if ctrl
                        .settings_popup
                        .as_ref()
                        .is_some_and(|p| p.visible && !p.pending_show)
                    {
                        ctrl.hide_settings_popup(true);
                    }
                    if ctrl
                        .app_menu_popup
                        .as_ref()
                        .is_some_and(|p| p.visible && !p.pending_show)
                    {
                        ctrl.hide_app_menu_popup(true);
                    }
                }
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::Focused(false),
                ..
            } => {
                if let Some(ctrl) = controllers
                    .values_mut()
                    .find(|c| c.popup_window_id() == Some(window_id))
                {
                    if ctrl.should_hide_popup_on_window_blur() {
                        ctrl.hide_bookmark_popup(true);
                    }
                } else if let Some(ctrl) = controllers
                    .values_mut()
                    .find(|c| c.settings_popup_window_id() == Some(window_id))
                {
                    if ctrl.should_hide_settings_popup_on_blur() {
                        ctrl.hide_settings_popup(true);
                    }
                } else if let Some(ctrl) = controllers
                    .values_mut()
                    .find(|c| c.app_menu_popup_window_id() == Some(window_id))
                {
                    if ctrl.should_hide_app_menu_popup_on_blur() {
                        ctrl.hide_app_menu_popup(true);
                    }
                } else if let Some(ctrl) = controllers.get_mut(&window_id) {
                    ctrl.flush_dirty_state();
                }
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::Moved(_),
                ..
            } => {
                if let Some(ctrl) = controllers.get_mut(&window_id) {
                    ctrl.hide_all_popups();
                }
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. },
                ..
            } => {
                if let Some(ctrl) = controllers.get_mut(&window_id) {
                    ctrl.hide_all_popups();
                    ctrl.cancel_visual_search_overlay();
                    ctrl.update_visibility_and_bounds();
                }
            }
            Event::UserEvent(user_event) => match user_event {
                UserEvent::Window { window_id, kind } => {
                    if matches!(kind, WindowEventKind::CloseWindow) {
                        close_window(window_id, &mut controllers, control_flow);
                    } else if let Some(ctrl) = controllers.get_mut(&window_id) {
                        ctrl.handle_window_event(kind, event_loop_target);
                    }
                }
                UserEvent::OpenNewWindow(url_opt) => {
                    if let Ok((id, ctrl)) = create_browser_controller(
                        event_loop_target,
                        &proxy,
                        &shared_state,
                        &shared_shield,
                        false,
                        true,
                        &[],
                        url_opt.as_deref(),
                    ) {
                        controllers.insert(id, ctrl);
                    }
                }
                UserEvent::OpenIncognitoWindow(url_opt) => {
                    if let Ok((id, ctrl)) = create_browser_controller(
                        event_loop_target,
                        &proxy,
                        &shared_state,
                        &shared_shield,
                        true,
                        false,
                        &[],
                        url_opt.as_deref(),
                    ) {
                        controllers.insert(id, ctrl);
                    }
                }
                UserEvent::SyncBookmarkState => {
                    for ctrl in controllers.values() {
                        ctrl.update_visibility_and_bounds();
                        ctrl.sync_ui();
                        ctrl.refresh_open_folder_popup();
                    }
                }
                UserEvent::OpenExternalUrl(raw_url) => {
                    if let Some(ctrl) = controllers.values_mut().find(|c| !c.is_incognito) {
                        let resolved = resolve_input(&raw_url);
                        ctrl.open_url_in_new_tab(&resolved);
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
    use webview_hooks::{encode_base64, format_interrupt_reason_code, parse_chromium_version};

    #[test]
    fn test_generate_session_seed_is_non_zero() {
        assert_ne!(generate_session_seed(), 0);
    }

    #[test]
    fn test_navigation_blocking_respects_tab_host_shield_exemption() {
        let shield = ShieldEngine::new();
        let mut disabled = std::collections::HashSet::new();
        disabled.insert("example.com".to_string());

        assert!(!shield.should_block_navigation(
            "https://securepubads.g.doubleclick.net/tag/js/gpt.js",
            Some("example.com"),
            &disabled
        ));
    }

    #[test]
    fn test_back_traversal_preserved_across_tracking_param_cleaning() {
        let mut sm = TabStateMachine::new();
        let id = sm.active_tab_id();
        sm.navigate_to_url(id, "https://example.com/a");
        sm.navigate_to_url(id, "https://example.com/b");
        sm.set_webview_history_state(id, true, false);

        sm.begin_webview_traversal(id, HistoryTraversalDirection::Back);
        // Simulate NavigateCleaned firing before WebView finishes Back without clearing traversal:
        assert!(sm.navigate_to_url(id, "https://example.com/a"));
        assert_eq!(sm.active_tab().unwrap().url, "https://example.com/a");
        assert!(sm.active_tab().unwrap().can_go_forward());
    }

    #[test]
    fn test_reuse_existing_webview_and_helpers() {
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

        let json = r#"{"protocolVersion":"1.3","product":"Edg/157.0.4341.42","userAgent":"..."}"#;
        assert_eq!(
            parse_chromium_version(json),
            ("157".to_string(), "157.0.4341.42".to_string())
        );
        assert_eq!(
            parse_chromium_version("{}"),
            ("134".to_string(), "134.0.6998.89".to_string())
        );
        assert_eq!(encode_base64(b"hi"), "aGk=");
        assert_eq!(encode_base64(b"tpt"), "dHB0");
        assert_eq!(format_interrupt_reason_code(3), "Disk full");
        assert_eq!(format_interrupt_reason_code(14), "Network disconnected");
        assert_eq!(format_interrupt_reason_code(6), "Blocked as malicious");
        assert_eq!(format_interrupt_reason_code(9999), "Download interrupted");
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
        assert!(BROWSER_ARGS.contains("--lang=en-US"));
        assert!(!BROWSER_ARGS.contains("--disable-reading-from-canvas"));
        assert!(!BROWSER_ARGS.contains("--disable-gpu"));

        let custom_args = webview_hooks::build_browser_args(Some("vi-VN"), Some("http://127.0.0.1:8080"));
        assert!(custom_args.contains("--lang=vi-VN"));
        assert!(!custom_args.contains("--lang=en-US"));
        assert!(custom_args.contains("--proxy-server=http://127.0.0.1:8080"));

        assert_eq!(
            webview_hooks::build_timezone_override_params("Asia/Ho_Chi_Minh"),
            r#"{"timezoneId":"Asia/Ho_Chi_Minh"}"#
        );
        let geo: serde_json::Value = serde_json::from_str(
            &webview_hooks::build_geolocation_override_params(10.762622, 106.660172),
        )
        .unwrap();
        assert_eq!(geo["accuracy"], 100);
        assert_eq!(geo["latitude"], 10.762622);
        assert_eq!(geo["longitude"], 106.660172);
    }

    #[test]
    fn test_should_show_bookmarks_bar_respects_visibility_modes() {
        use tpt_browser::storage::BookmarkBarVisibility;
        assert!(should_show_bookmarks_bar(
            BookmarkBarVisibility::Always,
            "https://example.com/"
        ));
        assert!(should_show_bookmarks_bar(
            BookmarkBarVisibility::Always,
            "velo://newtab"
        ));
        assert!(!should_show_bookmarks_bar(
            BookmarkBarVisibility::OnlyOnNewTabs,
            "https://example.com/"
        ));
        assert!(should_show_bookmarks_bar(
            BookmarkBarVisibility::OnlyOnNewTabs,
            "velo://newtab"
        ));
        assert!(!should_show_bookmarks_bar(
            BookmarkBarVisibility::Never,
            "velo://newtab"
        ));
        assert!(!should_hide_popup_on_blur(true));
        assert!(should_hide_popup_on_blur(false));
        assert!(should_restore_focus_on_activate(1, false, false, false));
        assert!(!should_restore_focus_on_activate(2, false, false, false));
        assert!(!should_restore_focus_on_activate(0, false, false, false));
        assert!(!should_restore_focus_on_activate(1, true, false, false));
        assert!(!should_restore_focus_on_activate(1, false, true, false));
        assert!(!should_restore_focus_on_activate(1, false, false, true));
    }

    #[test]
    fn test_visual_search_split_layout_clamping_and_hidpi() {
        // Panel closed: content occupies full width
        assert_eq!(
            compute_split_rects_px(1280, 820, 106, 1.0, false, false),
            ((0, 106, 1280, 714), None)
        );

        // Compact 420px side panel at 1.0x scale
        assert_eq!(compute_visual_search_panel_width_px(1280, 1.0, false), 420);
        let (content, panel) = compute_split_rects_px(1280, 820, 106, 1.0, true, false);
        assert_eq!(content, (0, 106, 859, 714));
        assert_eq!(
            panel,
            Some(((860, 106, 420, 44), (860, 150, 420, 670)))
        );

        // Wide 580px side panel at 1.0x scale
        assert_eq!(compute_visual_search_panel_width_px(1280, 1.0, true), 580);
        let (content_w, panel_w) = compute_split_rects_px(1280, 820, 106, 1.0, true, true);
        assert_eq!(content_w, (0, 106, 699, 714));
        assert_eq!(
            panel_w,
            Some(((700, 106, 580, 44), (700, 150, 580, 670)))
        );

        // Narrow 640px window preserves content floor (~45% of width)
        let narrow_w = compute_visual_search_panel_width_px(640, 1.0, true);
        assert_eq!(narrow_w, 351);
        let (content_n, panel_n) = compute_split_rects_px(640, 420, 74, 1.0, true, true);
        assert_eq!(content_n, (0, 74, 288, 346));
        assert_eq!(
            panel_n,
            Some(((289, 74, 351, 44), (289, 118, 351, 302)))
        );

        // HiDPI 1.5x scaling
        assert_eq!(compute_visual_search_panel_width_px(1920, 1.5, false), 630);
        let (content_hi, panel_hi) = compute_split_rects_px(1920, 1080, 159, 1.5, true, false);
        assert_eq!(content_hi, (0, 159, 1289, 921));
        assert_eq!(
            panel_hi,
            Some(((1290, 159, 630, 66), (1290, 225, 630, 855)))
        );
    }
}
