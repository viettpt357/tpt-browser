#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod popup_controller;
mod split_view;
mod webview_hooks;

#[cfg(test)]
use split_view::reconcile_split_tabs;
mod win32;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tao::dpi::LogicalSize;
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
use tpt_browser::extensions::{
    build_extension_page_url, extract_extension_archive, find_profile_extension_manifest_meta,
    read_manifest_meta, remove_managed_extension_dir, resolve_unpacked_extension_dir,
};
use tpt_browser::ipc::{
    check_source_internal, is_bookmarks_tab_ipc_allowed, is_extension_popup_ipc_command_allowed,
    is_internal_tab_url_allowed_for_command, is_ipc_command_allowed,
    is_omnibox_popup_ipc_command_allowed, is_popup_ipc_command_allowed,
    is_settings_popup_ipc_command_allowed, is_tab_hover_popup_ipc_command_allowed,
    parse_ipc_command, parse_ipc_command_with_limit, validate_page_meta_update_with_options,
    IpcCommand, MAX_EXTERNAL_IPC_BYTES, MAX_TRUSTED_IPC_BYTES,
};
use tpt_browser::omnibox::{build_omnibox_suggestions, OmniboxContext};
use tpt_browser::privacy::FingerprintGuard;
use tpt_browser::shortcuts::{
    is_known_shortcut_action, is_rapid_tab_churn, normalize_shortcut_combo, set_shortcut_overrides,
    should_accept_shortcut_event, TAB_SETTLE_DELAY,
};
use tpt_browser::storage::{
    detect_installed_browsers, download_part_path, normalize_credential_origin,
    normalize_permission_origin, BookmarkBarVisibility, BookmarkNode, BrowserState,
    DetectedBrowserProfile, DownloadEntry, DownloadState, FingerprintProtection,
    IdleHibernateMode, PermissionDecision, ProfilesRegistry, SavedTab, SavedTabGroup, SearchEngine,
    SitePermissionKind, SitePermissionRule, StoredExtensionSource, TrackingPreventionLevel,
};
use tpt_browser::tab_manager::{
    ActivateOutcome, HistoryTraversalDirection, TabGroup, TabInfo, TabStateMachine,
};
use tpt_browser::ui::{
    build_chrome_sync_payload, build_ui_sync_payload_for_urls, generate_qr_svg_path,
    BrowserExtensionEntry, CookieEntry, ObservedPermissionSite, BOOKMARKS_HTML,
    BOOKMARK_POPUP_HTML, CHROME_COMPACT_HEIGHT, CHROME_HEIGHT, CHROME_HTML, DOWNLOADS_HTML,
    HISTORY_HTML, INTERNAL_TOUCHPAD_GESTURE_SCRIPT, NEWTAB_HTML, OMNIBOX_POPUP_HTML,
    SETTINGS_HTML, SETTINGS_POPUP_HTML, TAB_HOVER_POPUP_HTML, UI_I18N_JS, WELCOME_HTML,
};
use tpt_browser::updater::{
    check_and_stage_update, cleanup_old_exe, download_and_install_vpn_addon, has_staged_update,
    is_vpn_addon_installed, spawn_swap_on_exit, uninstall_vpn_addon, UpdateStatus,
    VpnAddonInstallStatus,
};
use tpt_browser::url_cleaner::{
    build_google_translate_text_url, build_google_translate_url, build_search_url_with_engine,
    clean_tracking_url, extract_host, is_extension_url, is_file_url, is_http_or_https,
    is_internal_url, is_safe_navigation_url_for_tab, is_view_source_http_url, resolve_input,
    resolve_input_with_options, resolve_quick_find_url, upgrade_http_to_https_if_eligible,
    BOOKMARKS_URL, DOWNLOADS_URL, HISTORY_URL, NEWTAB_URL, SETTINGS_URL, WELCOME_URL,
};
use tpt_browser::vpn::{
    parse_server_import, DohProvider, VpnConfig, VpnProtocol, VpnProxyServer, VpnServer,
    VpnServerMeta, VpnStatusSnapshot,
};

use webview_hooks::{
    add_webview_extension, apply_profile_privacy_settings, cancel_download_op,
    cancel_pending_page_context_menu, cancel_pending_permission_requests_for_tab,
    cancel_pending_new_window_requests_for_window,
    cancel_pending_permission_requests_for_window,
    capture_webview_screenshot, cleanup_window_download_ops, clear_webview_browsing_data,
    complete_pending_download_prompt, complete_pending_new_window_request,
    complete_pending_page_context_menu, complete_pending_permission_request,
    apply_reputation_checking_to_webview, configure_webview_and_navigate,
    consume_pending_overridable_shortcut, copy_webview_image_at_point, delete_all_webview_cookies,
    install_external_protocol_listener, install_proxy_basic_auth_listener,
    delete_webview_cookie, delete_webview_cookies_for_domain, fetch_tab_memory_usage,
    fetch_webview_cookies, fetch_webview_extensions, fetch_webview_profile_permissions,
    harden_chrome_webview, harden_internal_webview, install_audio_listener,
    install_content_ipc_listener, install_favicon_listener, install_focus_tracker,
    install_history_listener, install_native_adblocker, install_native_downloads,
    install_native_shortcuts, install_new_window_listener, install_page_context_menu,
    install_permission_listener, install_process_failed_listener, install_window_close_listener,
    install_zoom_listener, is_local_network_blocked_for_host,
    is_webview_alive, is_webview_playing_audio, mount_newtab_bg_virtual_host,
    open_webview_image_in_new_tab_at_point, pause_download_op,
    reload_webview_in_place, remove_download_op,
    remove_webview_extension, reparent_webview, resume_download_op, run_webview_find,
    run_webview_media_action_at_point, set_webview_block_local_ws, set_webview_extension_enabled,
    set_webview_force_dark,
    set_webview_memory_level, set_webview_muted,
    set_webview_profile_permission, set_webview_timezone_override, set_webview_volume,
    start_resumed_http_download, stop_webview_find, stop_webview_loading, suspend_background_webview, sync_webview_cdp_fingerprint_overrides_on_reuse,
    take_pending_new_window_environment, timezone_for_vpn_country, trigger_webview_print, trigger_webview_save_as,
    try_webview_history_step, webview_browser_process_id, webview_main_frame_id,
    with_disabled_shield_hosts,
    ExternalProtocolPromptGuard, PageContextMenuData, RawBrowserExtension, TabEventRoute,
    WebViewProcessFailureKind, NEXT_DOWNLOAD_ID,
};
use win32::{
    apply_embedded_window_icon, apply_popup_dark_rounded_dwm, apply_popup_noactivate_style,
    bring_window_to_front, cancel_window_move, clamp_popup_size_to_work_area,
    clamp_rect_to_work_area, client_size_px, close_hwnd, confirm_external_protocol_launch,
    cursor_screen_pos,
    ensure_parent_clip_children, find_devtools_hwnd,
    get_clipboard_sequence_number, harden_dll_search_path, hide_window_direct, install_event_loop_msg_hook,
    set_window_bounds_px, set_window_enabled,
    install_window_subclass, is_cursor_in_screen_rect, is_default_browser, is_escape_key_down,
    is_hwnd_tree_focused, is_left_mouse_button_down, is_non_default_desktop, is_process_alive,
    is_valid_visible_window, is_valid_window, is_window_occluded, is_window_still_focused_or_active,
    mark_host_window,
    monitor_work_area_for_owner, monitor_work_area_for_point, open_path_in_explorer,
    pick_extension_file_dialog, pick_folder_dialog, pick_open_file_dialog, pick_save_file_dialog,
    position_docked_devtools_hwnd,
    prompt_set_default_browser, query_system_memory_power_state, register_default_browser_capabilities,
    reveal_file_in_explorer, send_window_to_bottom, set_attached_tab_drag_timer, set_clipboard_text,
    set_current_process_efficiency_mode, set_hwnd_visible, set_process_app_user_model_id,
    set_session_end_callback, shell_open_path,
    show_window_no_activate, topmost_window_index, user_downloads_dir, window_client_origin_px,
    FullscreenExitOverlay, SingleInstanceGuard, SystemMemoryPowerState,
};

const DARK_BG: (u8, u8, u8, u8) = (15, 15, 15, 255);
const POPUP_BG: (u8, u8, u8, u8) = (35, 36, 41, 255);

fn fullscreen_exit_trigger_rect_px(
    origin_x: i32,
    origin_y: i32,
    win_w: i32,
    scale: f64,
    visible: bool,
) -> (i32, i32, i32, i32) {
    let strip_h = if visible { 96.0 } else { 8.0 };
    (
        origin_x,
        origin_y,
        origin_x.saturating_add(win_w.max(1)),
        origin_y.saturating_add((strip_h * scale).round().max(1.0) as i32),
    )
}

fn fullscreen_exit_popup_pos_px(
    origin_x: i32,
    origin_y: i32,
    win_w: i32,
    popup_w_px: i32,
    scale: f64,
) -> (i32, i32) {
    let x = origin_x + ((win_w - popup_w_px) / 2).max(0);
    let y = origin_y + (20.0 * scale).round() as i32;
    (x, y)
}

#[derive(Debug, Clone)]
pub enum WindowEventKind {
    IpcMessage {
        source_tab_id: Option<u64>,
        from_internal_webview: bool,
        webview_gen: u64,
        raw: String,
    },
    PopupIpcMessage {
        raw: String,
    },
    SettingsPopupIpcMessage {
        raw: String,
    },
    ExtensionPopupIpcMessage {
        raw: String,
    },
    TabHoverPopupIpcMessage {
        raw: String,
    },
    OmniboxPopupIpcMessage {
        raw: String,
    },
    CheckTabHoverCursor,
    CheckFullscreenExitCursor,
    FullscreenExitAnimStep {
        x: i32,
        y: i32,
        alpha: u8,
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
    TabContentLoaded {
        tab_id: u64,
    },
    SyncDockedDevTools,
    FaviconChanged {
        tab_id: u64,
        data_url: Option<String>,
    },
    DownloadUpdated {
        entry: DownloadEntry,
        source_tab_id: Option<u64>,
    },
    OpenPopupInNewTab {
        url: String,
        after_tab_id: u64,
    },
    TabWindowCloseRequested {
        tab_id: u64,
    },
    ExternalProtocolRequested {
        origin: String,
        uri: String,
    },
    ExternalProtocolPromptCompleted {
        origin: String,
        scheme: String,
        uri: String,
        allowed: bool,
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
    PermissionRequested {
        request_id: u64,
        tab_id: u64,
        origin: String,
        kind: SitePermissionKind,
    },
    PageContextMenuRequested {
        data: PageContextMenuData,
    },
    TabAudioChanged {
        tab_id: u64,
        audible: bool,
        muted: bool,
    },
    TabFocused {
        tab_id: u64,
    },
    ZoomChanged {
        tab_id: u64,
        zoom_factor: f64,
    },
    FindResultChanged {
        tab_id: u64,
        seq: u64,
        active_match: u32,
        match_count: u32,
    },
    NativeBackForwardStarting {
        tab_id: u64,
        url: String,
    },
    ExtensionsLoaded {
        extensions: Vec<RawBrowserExtension>,
    },
    ExtensionAdded {
        result: Result<(String, String), String>,
        path: String,
        managed: bool,
    },
    ExtensionRemoved {
        id: String,
        ok: bool,
    },
    RefreshExtensionsRequested,
    TabMemoryUsageLoaded {
        memory_by_tab: HashMap<u64, u64>,
    },
    GoogleAccountDetected {
        email: String,
        name: Option<String>,
        avatar_url: Option<String>,
        is_pro: bool,
    },
    WebViewProcessFailed {
        tab_id: Option<u64>,
        failure: WebViewProcessFailureKind,
    },
    FileDialogCompleted {
        action: FileDialogAction,
        outcome: FileDialogOutcome,
    },
    BrowserImportLoaded {
        source_label: String,
        bm_raw: Option<String>,
        prefs_raw: Option<String>,
        errors: Vec<String>,
    },
    DownloadSaveDialogStarted,
    DownloadSaveDialogCompleted {
        prompt_id: u64,
        path: Option<String>,
    },
    CloseWindow,
}

#[derive(Debug, Clone, Copy)]
pub enum FileDialogAction {
    PickDownloadsFolder,
    InstallUnpackedExtension,
    InstallPackedExtension,
    PickNewtabBackground,
    ImportBookmarks,
    ExportBookmarks,
    ImportPasswordsCsv,
    ExportPasswordsCsv,
}

#[derive(Debug, Clone)]
pub enum FileDialogOutcome {
    Canceled,
    Path(String),
    ExtractedExtension(Result<String, String>),
    InstalledNewtabBg(Result<String, String>),
}

#[derive(Debug, Clone)]
pub enum UserEvent {
    Window {
        window_id: WindowId,
        kind: WindowEventKind,
    },
    OpenNewWindow(Option<String>),
    OpenIncognitoWindow(Option<String>),
    OpenManagedPopupWindow {
        request_id: u64,
        source_window_id: WindowId,
        url: String,
        width: Option<f64>,
        height: Option<f64>,
    },
    SyncBookmarkState,
    OpenExternalUrl(String),
    AutoHibernateTick,
    FilterListsUpdated,
    UpdateStatusChanged(UpdateStatus),
    VpnAddonStatusChanged(VpnAddonInstallStatus),
    RestartToUpdate,
    RestartBrowser,
    SyncProfiles,
    VpnStateUpdated {
        scope_id: u64,
    },
    VpnConfigSynced {
        window_id: WindowId,
        scope_id: u64,
        op_epoch: u64,
        op_seq: u64,
    },
    OpenProfileWindow {
        profile_id: String,
        initial_url: Option<String>,
    },
    OpenDetachedTabWindow {
        source_window_id: WindowId,
        profile_id: String,
        is_incognito: bool,
        tab: Box<TabInfo>,
        transfer_token: Option<u64>,
        grab_offset_x: f64,
        cursor_pos: Option<(i32, i32)>,
    },
    StartFloatingTabDrag {
        window_id: WindowId,
        grab_offset_x: f64,
    },
    WindowMoving(WindowId),
    WindowMoveFinished(WindowId),
    AttachedTabDragTick(WindowId),
    OcclusionTick,
    CloseWindowDeferred(WindowId),
    SessionEnding,
}

struct TabWebView {
    webview: WebView,
    alive: Arc<AtomicBool>,
    route: TabEventRoute,
    vpn_scope_id: u64,
    webview_gen: u64,
    init_allowed_local_host: Option<String>,
    visible: Cell<Option<bool>>,
    bounds_px: Cell<Option<(i32, i32, i32, i32)>>,
    hidden_since: Cell<Option<Instant>>,
    // Keep last so WebView drops before any incognito temp profile dir it owns.
    _dir_guard: Option<Arc<TempDirGuard>>,
}

const IDLE_POPUP_RECLAIM_SECS: u64 = 45;

fn resolve_idle_hibernate_threshold(
    mode: IdleHibernateMode,
    minutes: u32,
    custom_seconds: u32,
    sys: Option<SystemMemoryPowerState>,
) -> Option<Duration> {
    match mode {
        IdleHibernateMode::Off => None,
        IdleHibernateMode::Moderate => Some(Duration::from_secs(30 * 60)),
        IdleHibernateMode::Balanced => {
            let Some(s) = sys else {
                return Some(Duration::from_secs(5 * 60));
            };
            if s.memory_load_pct >= 85 || s.avail_phys_mb < 1536 {
                Some(Duration::from_secs(30))
            } else if s.memory_load_pct >= 75 || s.avail_phys_mb < 3072 || s.os_throttling {
                Some(Duration::from_secs(2 * 60))
            } else if s.memory_load_pct >= 65 || s.avail_phys_mb < 4608 || s.on_battery {
                Some(Duration::from_secs(5 * 60))
            } else {
                Some(Duration::from_secs(15 * 60))
            }
        }
        IdleHibernateMode::Maximum => Some(Duration::from_secs(30)),
        IdleHibernateMode::Custom => {
            if custom_seconds > 0 {
                Some(Duration::from_secs(u64::from(custom_seconds.clamp(10, 86400))))
            } else {
                let clamped = minutes.min(1440);
                (clamped > 0).then(|| Duration::from_secs(u64::from(clamped) * 60))
            }
        }
    }
}

fn should_reclaim_idle_popup(hidden_since: Option<Instant>, now: Instant) -> bool {
    hidden_since.is_some_and(|t| now.saturating_duration_since(t) >= Duration::from_secs(IDLE_POPUP_RECLAIM_SECS))
}

impl TabWebView {
    fn new(
        webview: WebView,
        alive: Arc<AtomicBool>,
        route: TabEventRoute,
        vpn_scope_id: u64,
        webview_gen: u64,
        init_allowed_local_host: Option<String>,
        dir_guard: Option<Arc<TempDirGuard>>,
    ) -> Self {
        Self {
            webview,
            alive,
            route,
            vpn_scope_id,
            webview_gen,
            init_allowed_local_host,
            visible: Cell::new(None),
            bounds_px: Cell::new(None),
            hidden_since: Cell::new(None),
            _dir_guard: dir_guard,
        }
    }

    fn init_block_local_matches(&self, url: &str, want_block: bool) -> bool {
        if !is_http_or_https(url) {
            return true;
        }
        let host = extract_host(url).map(|h| h.to_ascii_lowercase());
        let init_blocks = self.init_allowed_local_host.as_deref() != Some("*")
            && !(self.init_allowed_local_host.is_some() && self.init_allowed_local_host == host);
        init_blocks == want_block
    }
}

static NEXT_TRANSFER_TOKEN: AtomicU64 = AtomicU64::new(1);
static NEXT_WEBVIEW_GEN: AtomicU64 = AtomicU64::new(1);

fn resolve_ipc_source_internal(
    source_tab_id: Option<u64>,
    source_tab_url: Option<&str>,
    from_internal_webview: bool,
    msg_webview_gen: u64,
    current_webview_gen: Option<u64>,
) -> Option<bool> {
    if source_tab_id.is_none() {
        return Some(false);
    }
    if current_webview_gen != Some(msg_webview_gen) {
        return None;
    }
    let url_is_internal = check_source_internal(source_tab_url);
    if !from_internal_webview && url_is_internal {
        return None;
    }
    Some(from_internal_webview && url_is_internal)
}
thread_local! {
    static PENDING_TRANSFERRED_WEBVIEWS: std::cell::RefCell<HashMap<u64, TabWebView>> =
        std::cell::RefCell::new(HashMap::new());
}

fn stash_transferred_webview(tw: TabWebView) -> u64 {
    let token = NEXT_TRANSFER_TOKEN.fetch_add(1, Ordering::Relaxed);
    PENDING_TRANSFERRED_WEBVIEWS.with(|slot| {
        slot.borrow_mut().insert(token, tw);
    });
    token
}

fn take_transferred_webview(token: u64) -> Option<TabWebView> {
    PENDING_TRANSFERRED_WEBVIEWS.with(|slot| slot.borrow_mut().remove(&token))
}

fn clear_pending_transferred_webviews() {
    PENDING_TRANSFERRED_WEBVIEWS.with(|slot| slot.borrow_mut().clear());
}

impl Drop for TabWebView {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
    }
}

pub fn generate_session_seed() -> u64 {
    static SEED_COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = SEED_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    let pid = std::process::id() as u64;
    let mut z = nanos
        ^ pid.rotate_left(17)
        ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ 0xA5A5_5A5A_F0F0_0F0F;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    let out = z ^ (z >> 31);
    if out == 0 { 1 } else { out }
}

pub fn is_history_or_settings_url(url: &str) -> bool {
    url.eq_ignore_ascii_case(HISTORY_URL) || url.eq_ignore_ascii_case(SETTINGS_URL)
}

/// Only internal `velo://` pages use `wry`'s `with_ipc_handler` (`window.ipc`).
/// External web tabs attach `add_WebMessageReceived` natively so `window.ipc` is never polluted.
pub fn should_use_wry_ipc_bridge(is_internal_tab: bool) -> bool {
    is_internal_tab
}

/// Enables native WebView2 pinch-zoom and two-finger swipe history gestures on web content tabs.
pub fn should_enable_touchpad_gestures(is_internal_tab: bool) -> bool {
    !is_internal_tab
}

fn should_reuse_existing_webview(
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
        && is_extension_url(old_url) == is_extension_url(new_url)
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

fn compute_chrome_rect_px(
    window: &Window,
    show_bookmarks_bar: bool,
    vertical_tabs: bool,
    split_active: bool,
) -> (i32, i32, i32, i32) {
    let (w, h) = client_size_px(window);
    if vertical_tabs || split_active {
        (0, 0, w.max(1), h.max(1))
    } else {
        (0, 0, w.max(1), chrome_height_px(window, show_bookmarks_bar).max(1))
    }
}

fn compute_chrome_rect(window: &Window, show_bookmarks_bar: bool) -> Rect {
    let (x, y, w, h) = compute_chrome_rect_px(window, show_bookmarks_bar, false, false);
    physical_rect(x, y, w, h)
}

fn vertical_sidebar_width_px(window: &Window, collapsed: bool) -> i32 {
    let logical = if collapsed { 52.0 } else { 220.0 };
    (logical * window.scale_factor()).round().max(1.0) as i32
}

fn vertical_top_bar_height_px(window: &Window, show_bookmarks_bar: bool) -> i32 {
    let logical = if show_bookmarks_bar { 78.0 } else { 44.0 };
    (logical * window.scale_factor()).round().max(1.0) as i32
}

fn compute_content_rect_px(
    window: &Window,
    is_fullscreen: bool,
    show_bookmarks_bar: bool,
    vertical_tabs: bool,
    vertical_tabs_collapsed: bool,
) -> (i32, i32, i32, i32) {
    let (w, h) = client_size_px(window);
    if is_fullscreen {
        return (0, 0, w.max(1), h.max(1));
    }
    if vertical_tabs {
        let left = vertical_sidebar_width_px(window, vertical_tabs_collapsed).min(w.saturating_sub(80).max(0));
        let top = vertical_top_bar_height_px(window, show_bookmarks_bar);
        return (left, top, (w - left).max(1), (h - top).max(1));
    }
    let top = chrome_height_px(window, show_bookmarks_bar);
    let avail_h = (h - top).max(1);
    (0, top, w.max(1), avail_h)
}

fn compute_content_rect(
    window: &Window,
    is_fullscreen: bool,
    show_bookmarks_bar: bool,
    vertical_tabs: bool,
    vertical_tabs_collapsed: bool,
) -> Rect {
    let (x, y, w, h) = compute_content_rect_px(
        window,
        is_fullscreen,
        show_bookmarks_bar,
        vertical_tabs,
        vertical_tabs_collapsed,
    );
    physical_rect(x, y, w, h)
}

fn focus_webview_if_needed(wv: &WebView) {
    use wry::WebViewExtWindows;
    if !is_hwnd_tree_focused(wv.hwnd().0 as isize) {
        let _ = wv.focus();
    }
}

const NORMAL_VPN_SCOPE_ID: u64 = 0;
static NEXT_VPN_SCOPE_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_CUSTOM_VPN_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_INCOGNITO_DIR_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
struct VpnSyncState {
    mutation_epoch: Arc<AtomicU64>,
    in_flight_bg_ops: Arc<AtomicUsize>,
    stale_proxy_unreconciled: Arc<AtomicBool>,
    bg_op_seq: Arc<AtomicU64>,
    bg_op_lock: Arc<Mutex<()>>,
    authoritative_mirror: Arc<Mutex<VpnConfig>>,
}

impl VpnSyncState {
    fn new(mut initial_cfg: VpnConfig) -> Self {
        initial_cfg.normalize();
        Self {
            mutation_epoch: Arc::new(AtomicU64::new(0)),
            in_flight_bg_ops: Arc::new(AtomicUsize::new(0)),
            stale_proxy_unreconciled: Arc::new(AtomicBool::new(false)),
            bg_op_seq: Arc::new(AtomicU64::new(0)),
            bg_op_lock: Arc::new(Mutex::new(())),
            authoritative_mirror: Arc::new(Mutex::new(initial_cfg)),
        }
    }
}

struct VpnSessionContext {
    scope_id: u64,
    vpn_proxy: Option<Arc<VpnProxyServer>>,
    vpn_bind_error: Option<String>,
    shield: Arc<ShieldEngine>,
    sync: VpnSyncState,
    browser_args: String,
}

struct TempDirGuard(std::path::PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if std::fs::remove_dir_all(&self.0).is_err() && self.0.exists() {
            let dir = self.0.clone();
            let _ = std::thread::Builder::new()
                .name("tpt-incognito-cleanup".into())
                .spawn(move || {
                    for _ in 0..12 {
                        std::thread::sleep(Duration::from_millis(250));
                        if std::fs::remove_dir_all(&dir).is_ok() || !dir.exists() {
                            break;
                        }
                    }
                });
        }
    }
}

struct SharedIncognitoSession {
    dir: Option<(std::path::PathBuf, Arc<TempDirGuard>)>,
    disabled_shield: Option<Arc<RwLock<HashSet<String>>>>,
    allowed_popup_hosts: Option<Arc<RwLock<HashSet<String>>>>,
    allowed_local_network_hosts: Option<Arc<RwLock<HashSet<String>>>>,
    permissions: Option<Arc<RwLock<Vec<SitePermissionRule>>>>,
    default_permissions: Option<Arc<RwLock<BTreeMap<SitePermissionKind, PermissionDecision>>>>,
    vpn: Option<Arc<RwLock<VpnConfig>>>,
    vpn_sync_timezone: Option<Arc<AtomicBool>>,
    tracking_prevention: Option<TrackingPreventionLevel>,
    fingerprint_protection: Option<FingerprintProtection>,
    force_dark_mode: Option<bool>,
    search_engine: Option<SearchEngine>,
}

fn cleanup_stale_incognito_dirs_in(base: &Path, my_pid: u32, pid_is_alive: impl Fn(u32) -> bool) {
    let Ok(entries) = std::fs::read_dir(base) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Some(rest) = name.strip_prefix("incognito_") else {
            continue;
        };
        let pid_str = rest.split('_').next().unwrap_or("");
        if let Ok(pid) = pid_str.parse::<u32>() {
            if pid != my_pid && !pid_is_alive(pid) {
                let _ = std::fs::remove_dir_all(&path);
            }
        }
    }
}

fn cleanup_stale_incognito_dirs() {
    let base = std::env::temp_dir().join("TptBrowser");
    cleanup_stale_incognito_dirs_in(&base, std::process::id(), is_process_alive);
}

pub fn should_show_bookmarks_bar(
    vis: BookmarkBarVisibility,
    active_url: &str,
    has_bookmarks: bool,
) -> bool {
    if !has_bookmarks {
        return false;
    }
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
    // Keep WebView before Window so child WebView2 COM objects drop before parent HWND.
    webview: WebView,
    window: Window,
    visible: bool,
    pending_show: bool,
    ready: bool,
    pending_script: Option<String>,
    desired_screen_xy: (i32, i32),
    last_size_px: (i32, i32),
    anchor_right: bool,
    open_mode: Option<String>,
    open_folder_id: Option<u64>,
    last_blur_hide: Option<(Option<String>, Option<u64>, Instant)>,
    hidden_since: Option<Instant>,
}

struct ActiveFindSession {
    tab_id: u64,
    query: String,
    seq: u64,
    active_match: u32,
    match_count: u32,
}

#[derive(Debug, Clone)]
struct PendingCredential {
    origin: String,
    host: String,
    username: String,
    password: String,
    is_update: bool,
}

#[derive(Debug, Clone)]
struct PendingPermissionPrompt {
    request_id: u64,
    tab_id: u64,
    origin: String,
    host: String,
    kind: SitePermissionKind,
}

type OpenControllersRegistry = Arc<Mutex<HashMap<WindowId, (String, Arc<RwLock<BrowserState>>, bool)>>>;

struct ManagedPopupInit {
    size: Option<(f64, f64)>,
    env: webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Environment,
}

struct BrowserController {
    // Keep all child WebViews and floating popups before web_context, window, and _incognito_dir_guard.
    chrome_webview: WebView,
    content_webviews: HashMap<u64, TabWebView>,
    // Keep closed transient download tab WebViews hidden and alive until all downloads from that tab finish.
    detached_download_webviews: HashMap<u64, (TabWebView, HashSet<u64>)>,
    bookmark_popup: Option<FloatingPopupHost>,
    settings_popup: Option<FloatingPopupHost>,
    extension_popup: Option<FloatingPopupHost>,
    extension_popup_shown_at: Option<Instant>,
    tab_hover_popup: Option<FloatingPopupHost>,
    omnibox_popup: Option<FloatingPopupHost>,
    fullscreen_exit_popup: Option<FullscreenExitOverlay>,
    web_context: WebContext,
    window: Window,
    proxy: EventLoopProxy<UserEvent>,
    web_context_dir: std::path::PathBuf,
    hovered_tab_id: Option<u64>,
    hovered_tab_width_log: f64,
    hovered_tab_rect_px: Option<(i32, i32, i32, i32)>,
    tab_hover_watch_active: Arc<AtomicBool>,
    tab_hover_watch_gen: Arc<AtomicU64>,
    fullscreen_watch_active: Arc<AtomicBool>,
    fullscreen_watch_gen: Arc<AtomicU64>,
    last_is_maximized: Cell<bool>,
    tab_memory_bytes: HashMap<u64, u64>,
    last_tab_memory_fetch: Option<Instant>,
    omnibox_width_log: f64,
    tabs: TabStateMachine,
    profile_id: String,
    profiles: Arc<RwLock<ProfilesRegistry>>,
    state: Arc<RwLock<BrowserState>>,
    open_controllers: OpenControllersRegistry,
    shield: Arc<ShieldEngine>,
    vpn_scope_id: u64,
    vpn_proxy: Option<Arc<VpnProxyServer>>,
    vpn_bind_error: Option<String>,
    vpn_sync: VpnSyncState,
    browser_args: String,
    is_fullscreen: bool,
    browser_fullscreen: bool,
    html_fullscreen: bool,
    is_incognito: bool,
    is_secondary_window: bool,
    incognito_downloads: Vec<DownloadEntry>,
    incognito_disabled_shield: Option<Arc<RwLock<HashSet<String>>>>,
    incognito_yt_nonstop: bool,
    incognito_search_engine: Option<SearchEngine>,
    incognito_permissions: Option<Arc<RwLock<Vec<SitePermissionRule>>>>,
    incognito_default_permissions: Option<Arc<RwLock<BTreeMap<SitePermissionKind, PermissionDecision>>>>,
    incognito_tracking_prevention: TrackingPreventionLevel,
    incognito_fingerprint_protection: FingerprintProtection,
    incognito_force_dark_mode: bool,
    incognito_force_dark_excluded: HashSet<String>,
    incognito_allowed_popup_hosts: Option<Arc<RwLock<HashSet<String>>>>,
    incognito_allowed_local_network_hosts: Option<Arc<RwLock<HashSet<String>>>>,
    last_applied_vpn_tz: Cell<Option<&'static str>>,
    docked_devtools_hwnd: Cell<Option<isize>>,
    docked_devtools_tab_id: Cell<Option<u64>>,
    devtools_hidden_by_host: Cell<bool>,
    devtools_watch_ticks: Cell<u32>,
    devtools_watcher_active: Arc<AtomicBool>,
    incognito_vpn: Option<Arc<RwLock<VpnConfig>>>,
    incognito_vpn_sync_timezone: Option<Arc<AtomicBool>>,
    is_default_browser: bool,
    dismissed_download_id: Option<u64>,
    last_chrome_bookmarks_hash: Cell<Option<u64>>,
    session_download_ids: HashSet<u64>,
    removed_download_ids: HashSet<u64>,
    download_exists_cache: HashMap<u64, bool>,
    cached_cookies: Vec<CookieEntry>,
    cached_extensions: Vec<BrowserExtensionEntry>,
    cached_newtab_bg_url: std::cell::RefCell<(Option<String>, Option<String>)>,
    extension_status: Option<String>,
    data_transfer_status: Option<String>,
    browser_import_in_flight: bool,
    detected_browsers: std::cell::OnceCell<Vec<DetectedBrowserProfile>>,
    observed_permissions: Vec<ObservedPermissionSite>,
    settings_filter_site: Option<String>,
    settings_section: Option<String>,
    settings_section_seq: u64,
    history_initial_tab: Option<String>,
    history_tab_seq: u64,
    last_page_context_menu: Option<PageContextMenuData>,
    state_dirty: bool,
    last_adblock_sync: Instant,
    last_new_tab_at: Option<Instant>,
    last_content_bg_tab_at: Option<Instant>,
    last_cycle_tab_at: Option<Instant>,
    last_tab_churn_at: Option<Instant>,
    tab_settle_seq: u64,
    deferred_newtab_focus_address: bool,
    deferred_focus_content: bool,
    find_bar_open: bool,
    find_query: String,
    find_seq: u64,
    find_session: Option<ActiveFindSession>,
    pending_tab_settle: Arc<Mutex<Option<(u64, Instant)>>>,
    tab_settle_thread_active: Arc<AtomicBool>,
    chrome_visible: Cell<Option<bool>>,
    chrome_low_mem: Cell<bool>,
    window_occluded: Cell<bool>,
    chrome_bounds_px: Cell<Option<(i32, i32, i32, i32)>>,
    last_focus_was_chrome: Arc<AtomicBool>,
    last_webview_recovery: Option<Instant>,
    consecutive_recovery_count: u8,
    split_tabs: Cell<Option<(u64, u64)>>,
    split_active_pane_is_right: Cell<bool>,
    split_ratio: f64,
    pending_credential: Option<PendingCredential>,
    active_permission_prompt: Option<PendingPermissionPrompt>,
    pending_permission_prompts: VecDeque<PendingPermissionPrompt>,
    file_dialog_open: bool,
    modal_dialog_count: usize,
    external_protocol_guard: ExternalProtocolPromptGuard,
    pending_popup_env: Option<webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Environment>,
    // Keep last so child WebViews and WebContext drop before deleting the temporary profile dir.
    _incognito_dir_guard: Option<Arc<TempDirGuard>>,
}

fn should_allow_webview_recovery(
    last_recovery: Option<Instant>,
    consecutive_count: u8,
    now: Instant,
    is_browser_exit: bool,
) -> (bool, u8) {
    if let Some(prev) = last_recovery {
        let elapsed = now.saturating_duration_since(prev);
        if is_browser_exit && elapsed < Duration::from_secs(2) {
            return (false, consecutive_count);
        }
        if elapsed >= Duration::from_secs(30) {
            return (true, 1);
        }
        if consecutive_count >= 5 {
            return (false, consecutive_count);
        }
        return (true, consecutive_count.saturating_add(1));
    }
    (true, 1)
}

impl BrowserController {
    fn new_webview_builder<'a>(
        web_context: &'a mut WebContext,
        is_incognito: bool,
    ) -> WebViewBuilder<'a> {
        let builder = WebViewBuilder::new_with_web_context(web_context)
            .with_focused(false)
            .with_browser_accelerator_keys(false)
            .with_browser_extensions_enabled(!is_incognito);
        if is_incognito {
            builder.with_incognito(true)
        } else {
            builder
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_chrome_webview(
        web_context: &mut WebContext,
        window: &Window,
        window_id: WindowId,
        proxy: &EventLoopProxy<UserEvent>,
        browser_args: &str,
        is_incognito: bool,
        show_bookmarks: bool,
        last_focus_was_chrome: &Arc<AtomicBool>,
    ) -> Result<WebView, wry::Error> {
        let chrome_rect = compute_chrome_rect(window, show_bookmarks);
        let chrome_proxy = proxy.clone();
        let allow_chrome_html = Arc::new(AtomicBool::new(true));
        let chrome_webview = Self::new_webview_builder(web_context, is_incognito)
            .with_bounds(chrome_rect)
            .with_background_color(DARK_BG)
            .with_additional_browser_args(browser_args)
            .with_initialization_script(UI_I18N_JS)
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
                        from_internal_webview: true,
                        webview_gen: 0,
                        raw: req.body().clone(),
                    },
                });
            })
            .build_as_child(window)?;
        harden_chrome_webview(&chrome_webview);
        let chrome_route = TabEventRoute::new(window_id, None, Arc::clone(last_focus_was_chrome));
        install_native_shortcuts(&chrome_webview, chrome_route.clone(), true, proxy.clone());
        install_focus_tracker(&chrome_webview, chrome_route.clone(), true, proxy.clone());
        install_process_failed_listener(&chrome_webview, chrome_route, proxy.clone());
        Ok(chrome_webview)
    }

    #[allow(clippy::too_many_arguments)]
    fn new(
        window: Window,
        proxy: EventLoopProxy<UserEvent>,
        profile_id: String,
        profiles: Arc<RwLock<ProfilesRegistry>>,
        state: Arc<RwLock<BrowserState>>,
        open_controllers: OpenControllersRegistry,
        vpn_ctx: &VpnSessionContext,
        is_incognito: bool,
        is_secondary_window: bool,
        restored_tabs: &[SavedTab],
        initial_url: Option<&str>,
        start_maximized: bool,
        detached_tab: Option<(TabInfo, Option<TabWebView>)>,
        shared_incognito: Option<SharedIncognitoSession>,
        managed_popup_env: Option<webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Environment>,
    ) -> Result<Self, wry::Error> {
        let shield = Arc::clone(&vpn_ctx.shield);
        let vpn_scope_id = vpn_ctx.scope_id;
        let vpn_proxy = vpn_ctx.vpn_proxy.clone();
        if let Some(ref vpn_srv) = vpn_proxy {
            let (block_local, allowed_hosts) = state
                .read()
                .map(|s| (s.block_local_network, s.allowed_local_network_hosts.clone()))
                .unwrap_or_else(|_| (true, HashSet::new()));
            vpn_srv.set_block_local_network(block_local);
            if !is_incognito {
                vpn_srv.set_allowed_local_network_hosts(allowed_hosts);
            }
        }
        let vpn_bind_error = vpn_ctx.vpn_bind_error.clone();
        let vpn_sync = vpn_ctx.sync.clone();
        let browser_args = vpn_ctx.browser_args.clone();
        window.set_background_color(Some(DARK_BG));
        apply_embedded_window_icon(&window);
        ensure_parent_clip_children(&window);
        install_window_subclass(&window, proxy.clone());
        if !is_incognito {
            mark_host_window(&window);
        }

        let window_id = window.id();
        let mut shared_incognito = shared_incognito;
        let shared_incognito_dir = shared_incognito.as_mut().and_then(|s| s.dir.take());
        let (web_context_dir, mut web_context, _incognito_dir_guard) = if is_incognito {
            if let Some((dir, guard)) = shared_incognito_dir {
                (dir.clone(), WebContext::new(Some(dir)), Some(guard))
            } else {
                let id = NEXT_INCOGNITO_DIR_ID.fetch_add(1, Ordering::Relaxed);
                let dir = std::env::temp_dir()
                    .join("TptBrowser")
                    .join(format!("incognito_{}_{}", std::process::id(), id));
                let _ = std::fs::create_dir_all(&dir);
                (
                    dir.clone(),
                    WebContext::new(Some(dir.clone())),
                    Some(Arc::new(TempDirGuard(dir))),
                )
            }
        } else {
            let profile_dir = if is_non_default_desktop() {
                BrowserState::app_data_dir().join("profile_sandbox")
            } else {
                BrowserState::profile_dir_for(&profile_id)
            };
            (
                profile_dir.clone(),
                WebContext::new(Some(profile_dir)),
                None,
            )
        };

        let (initial_vis, has_initial_bookmarks) = state
            .read()
            .map(|s| (s.bookmark_bar_visibility, !s.bookmarks.is_empty()))
            .unwrap_or((BookmarkBarVisibility::Always, false));
        let show_initial_bookmarks = has_initial_bookmarks
            && (initial_vis == BookmarkBarVisibility::Always
                || (initial_vis == BookmarkBarVisibility::OnlyOnNewTabs
                    && initial_url.is_none()
                    && restored_tabs.is_empty()));
        let last_focus_was_chrome = Arc::new(AtomicBool::new(false));
        let chrome_webview = Self::build_chrome_webview(
            &mut web_context,
            &window,
            window_id,
            &proxy,
            &browser_args,
            is_incognito,
            show_initial_bookmarks,
            &last_focus_was_chrome,
        )?;

        let mut transferred_initial_wv: Option<TabWebView> = None;
        let mut tabs = if let Some((det_tab, det_wv)) = detached_tab {
            transferred_initial_wv = det_wv;
            TabStateMachine::from_transferred_tab(det_tab)
        } else {
            TabStateMachine::new()
        };
        if transferred_initial_wv.is_none() && tabs.tabs().len() == 1 && !is_incognito && !restored_tabs.is_empty() && tabs.active_tab().is_some_and(|t| t.url == NEWTAB_URL) {
            let first = &restored_tabs[0];
            let first_id = tabs.active_tab_id();
            tabs.update_tab_meta(
                first_id,
                (!first.title.trim().is_empty()).then(|| first.title.clone()),
                Some(first.url.clone()),
            );
            tabs.mark_loaded_content(first_id);
            if first.pinned {
                tabs.toggle_pin(first_id);
            }
            tabs.set_volume(first_id, first.volume);
            if first.muted {
                tabs.set_audio_state(first_id, None, Some(true));
            }
            if let Some(icon) = first.favicon_data_url.clone() {
                tabs.set_favicon(first_id, Some(icon));
            }
            let saved_groups: Vec<TabGroup> = state
                .read()
                .map(|s| {
                    s.saved_tab_groups
                        .iter()
                        .map(|g| TabGroup {
                            id: g.id,
                            name: g.name.clone(),
                            color: g.color.clone(),
                            collapsed: g.collapsed,
                        })
                        .collect()
                })
                .unwrap_or_default();
            if !saved_groups.is_empty() {
                tabs.restore_groups(saved_groups.clone());
                if let Some(gid) = first.group_id {
                    let _ = tabs.assign_restored_tab_group(first_id, gid);
                }
            }
            let has_later_active = restored_tabs[1..].iter().any(|t| t.active);
            for saved in &restored_tabs[1..] {
                let new_tid = tabs.new_restored_tab(&saved.url, &saved.title, saved.pinned, saved.active);
                tabs.set_volume(new_tid, saved.volume);
                if saved.muted {
                    tabs.set_audio_state(new_tid, None, Some(true));
                }
                if let Some(icon) = saved.favicon_data_url.clone() {
                    tabs.set_favicon(new_tid, Some(icon));
                }
                if let Some(gid) = saved.group_id {
                    let _ = tabs.assign_restored_tab_group(new_tid, gid);
                }
            }
            if !saved_groups.is_empty() {
                tabs.prune_empty_groups();
            }
            if has_later_active && !first.pinned {
                tabs.hibernate_tab(first_id);
            }
            if let Some(arg_url) = initial_url {
                let resolved = resolve_input(arg_url);
                tabs.new_tab(&resolved);
            }
            if !is_incognito
                && transferred_initial_wv.is_none()
                && state
                    .read()
                    .ok()
                    .and_then(|s| s.preferred_language.clone())
                    .is_none()
            {
                let wid = tabs.new_tab(WELCOME_URL);
                tabs.update_tab_meta(wid, Some("Welcome".to_string()), Some(WELCOME_URL.to_string()));
            }
        } else if let Some(arg_url) = initial_url {
            let initial_tab_id = tabs.active_tab_id();
            let resolved = resolve_input(arg_url);
            tabs.update_tab_meta(initial_tab_id, None, Some(resolved));
        } else if !is_incognito && restored_tabs.is_empty() {
            let needs_lang = state
                .read()
                .ok()
                .and_then(|s| s.preferred_language.clone())
                .is_none();
            if needs_lang && transferred_initial_wv.is_none() {
                let initial_tab_id = tabs.active_tab_id();
                tabs.update_tab_meta(
                    initial_tab_id,
                    Some("Welcome".to_string()),
                    Some(WELCOME_URL.to_string()),
                );
            } else if let Some(home) = state.read().ok().and_then(|s| s.homepage_url.clone()) {
                let initial_tab_id = tabs.active_tab_id();
                tabs.update_tab_meta(initial_tab_id, None, Some(home));
            }
        }

        let initial_split_ratio = state
            .read()
            .map(|s| s.split_ratio.clamp(0.2, 0.8))
            .unwrap_or(0.5);
        let (
            incognito_disabled_shield,
            incognito_allowed_popup_hosts,
            incognito_allowed_local_network_hosts,
            incognito_yt_nonstop,
            incognito_permissions,
            incognito_default_permissions,
            initial_tracking_prevention,
            initial_fingerprint_protection,
            initial_permission_rules,
            incognito_vpn,
            shared_vpn_sync_timezone,
            shared_tracking_prevention,
            shared_fingerprint_protection,
            shared_force_dark_mode,
            shared_search_engine,
        ) = {
            let guard = state.read().ok();
            let yt_nonstop = guard.as_ref().map(|s| s.yt_nonstop_enabled).unwrap_or(true);
            let tracking = guard
                .as_ref()
                .map(|s| s.tracking_prevention)
                .unwrap_or_default();
            let fingerprint_protection = guard
                .as_ref()
                .map(|s| s.fingerprint_protection)
                .unwrap_or_default();
            let rules = guard
                .as_ref()
                .map(|s| s.site_permissions.clone())
                .unwrap_or_default();
            let defaults = guard
                .as_ref()
                .map(|s| s.default_permissions.clone())
                .unwrap_or_default();
            let shield_hosts = if is_incognito {
                shared_incognito
                    .as_mut()
                    .and_then(|s| s.disabled_shield.take())
                    .or_else(|| {
                        let hosts = guard
                            .as_ref()
                            .map(|s| s.disabled_shield_hosts.clone())
                            .unwrap_or_default();
                        Some(Arc::new(RwLock::new(hosts)))
                    })
            } else {
                None
            };
            let incog_popups = if is_incognito {
                shared_incognito
                    .as_mut()
                    .and_then(|s| s.allowed_popup_hosts.take())
                    .or_else(|| {
                        let hosts = guard
                            .as_ref()
                            .map(|s| s.allowed_popup_hosts.clone())
                            .unwrap_or_default();
                        Some(Arc::new(RwLock::new(hosts)))
                    })
            } else {
                None
            };
            let incog_local_net = if is_incognito {
                shared_incognito
                    .as_mut()
                    .and_then(|s| s.allowed_local_network_hosts.take())
                    .or_else(|| {
                        let hosts = guard
                            .as_ref()
                            .map(|s| s.allowed_local_network_hosts.clone())
                            .unwrap_or_default();
                        Some(Arc::new(RwLock::new(hosts)))
                    })
            } else {
                None
            };
            let incog_perms = if is_incognito {
                shared_incognito
                    .as_mut()
                    .and_then(|s| s.permissions.take())
                    .or_else(|| Some(Arc::new(RwLock::new(rules.clone()))))
            } else {
                None
            };
            let incog_defs = if is_incognito {
                shared_incognito
                    .as_mut()
                    .and_then(|s| s.default_permissions.take())
                    .or_else(|| Some(Arc::new(RwLock::new(defaults))))
            } else {
                None
            };
            let incog_vpn = if is_incognito {
                shared_incognito
                    .as_mut()
                    .and_then(|s| s.vpn.take())
                    .or_else(|| {
                        let mut cfg = guard.as_ref().map(|s| s.vpn.clone()).unwrap_or_default();
                        cfg.normalize();
                        Some(Arc::new(RwLock::new(cfg)))
                    })
            } else {
                None
            };
            let shared_tz = if is_incognito {
                shared_incognito
                    .as_mut()
                    .and_then(|s| s.vpn_sync_timezone.take())
            } else {
                None
            };
            let shared_tp = if is_incognito {
                shared_incognito
                    .as_mut()
                    .and_then(|s| s.tracking_prevention.take())
            } else {
                None
            };
            let shared_fp = if is_incognito {
                shared_incognito
                    .as_mut()
                    .and_then(|s| s.fingerprint_protection.take())
            } else {
                None
            };
            let shared_dark = if is_incognito {
                shared_incognito
                    .as_mut()
                    .and_then(|s| s.force_dark_mode.take())
            } else {
                None
            };
            let shared_se = if is_incognito {
                shared_incognito
                    .as_mut()
                    .and_then(|s| s.search_engine.take())
            } else {
                None
            };
            (
                shield_hosts,
                incog_popups,
                incog_local_net,
                yt_nonstop,
                incog_perms,
                incog_defs,
                shared_tp.unwrap_or(tracking),
                shared_fp.unwrap_or(fingerprint_protection),
                rules,
                incog_vpn,
                shared_tz,
                shared_tp,
                shared_fp,
                shared_dark,
                shared_se,
            )
        };

        apply_profile_privacy_settings(
            &chrome_webview,
            initial_tracking_prevention,
            &initial_permission_rules,
        );
        if !is_incognito {
            fetch_webview_extensions(&chrome_webview, window_id, proxy.clone());
        }

        let initial_is_maximized = window.is_maximized();
        let incognito_vpn_sync_timezone = if is_incognito {
            shared_vpn_sync_timezone.or_else(|| {
                let init_tz = state
                    .read()
                    .map(|s| s.vpn_sync_timezone)
                    .unwrap_or(true);
                Some(Arc::new(AtomicBool::new(init_tz)))
            })
        } else {
            None
        };
        let mut controller = Self {
            window,
            proxy,
            web_context_dir,
            web_context,
            chrome_webview,
            content_webviews: HashMap::new(),
            detached_download_webviews: HashMap::new(),
            bookmark_popup: None,
            settings_popup: None,
            extension_popup: None,
            extension_popup_shown_at: None,
            tab_hover_popup: None,
            omnibox_popup: None,
            hovered_tab_id: None,
            hovered_tab_width_log: 236.0,
            hovered_tab_rect_px: None,
            tab_hover_watch_active: Arc::new(AtomicBool::new(false)),
            tab_hover_watch_gen: Arc::new(AtomicU64::new(0)),
            fullscreen_exit_popup: None,
            fullscreen_watch_active: Arc::new(AtomicBool::new(false)),
            fullscreen_watch_gen: Arc::new(AtomicU64::new(0)),
            last_is_maximized: Cell::new(initial_is_maximized),
            tab_memory_bytes: HashMap::new(),
            last_tab_memory_fetch: None,
            omnibox_width_log: 520.0,
            tabs,
            profile_id,
            profiles,
            state,
            open_controllers,
            shield,
            vpn_scope_id,
            vpn_proxy,
            vpn_bind_error,
            vpn_sync,
            browser_args,
            is_fullscreen: false,
            browser_fullscreen: false,
            html_fullscreen: false,
            is_incognito,
            is_secondary_window,
            incognito_downloads: Vec::new(),
            incognito_disabled_shield,
            incognito_yt_nonstop,
            incognito_search_engine: shared_search_engine,
            incognito_permissions,
            incognito_default_permissions,
            incognito_tracking_prevention: shared_tracking_prevention.unwrap_or(initial_tracking_prevention),
            incognito_fingerprint_protection: shared_fingerprint_protection.unwrap_or(initial_fingerprint_protection),
            incognito_force_dark_mode: shared_force_dark_mode.unwrap_or(false),
            incognito_force_dark_excluded: HashSet::new(),
            incognito_allowed_popup_hosts,
            incognito_allowed_local_network_hosts,
            last_applied_vpn_tz: Cell::new(None),
            docked_devtools_hwnd: Cell::new(None),
            docked_devtools_tab_id: Cell::new(None),
            devtools_hidden_by_host: Cell::new(false),
            devtools_watch_ticks: Cell::new(0),
            devtools_watcher_active: Arc::new(AtomicBool::new(false)),
            incognito_vpn,
            incognito_vpn_sync_timezone,
            is_default_browser: is_default_browser(),
            dismissed_download_id: None,
            last_chrome_bookmarks_hash: Cell::new(None),
            session_download_ids: HashSet::new(),
            removed_download_ids: HashSet::new(),
            download_exists_cache: HashMap::new(),
            cached_cookies: Vec::new(),
            cached_extensions: Vec::new(),
            cached_newtab_bg_url: std::cell::RefCell::new((None, None)),
            extension_status: None,
            data_transfer_status: None,
            browser_import_in_flight: false,
            detected_browsers: std::cell::OnceCell::new(),
            observed_permissions: Vec::new(),
            settings_filter_site: None,
            settings_section: None,
            settings_section_seq: 0,
            history_initial_tab: None,
            history_tab_seq: 0,
            last_page_context_menu: None,
            state_dirty: false,
            last_adblock_sync: Instant::now() - Duration::from_secs(1),
            last_new_tab_at: None,
            last_content_bg_tab_at: None,
            last_cycle_tab_at: None,
            last_tab_churn_at: None,
            tab_settle_seq: 0,
            deferred_newtab_focus_address: false,
            deferred_focus_content: false,
            find_bar_open: false,
            find_query: String::new(),
            find_seq: 0,
            find_session: None,
            pending_tab_settle: Arc::new(Mutex::new(None)),
            tab_settle_thread_active: Arc::new(AtomicBool::new(false)),
            chrome_visible: Cell::new(None),
            chrome_low_mem: Cell::new(false),
            window_occluded: Cell::new(false),
            chrome_bounds_px: Cell::new(None),
            last_focus_was_chrome,
            last_webview_recovery: None,
            consecutive_recovery_count: 0,
            split_tabs: Cell::new(None),
            split_active_pane_is_right: Cell::new(false),
            split_ratio: initial_split_ratio,
            pending_credential: None,
            active_permission_prompt: None,
            pending_permission_prompts: VecDeque::new(),
            file_dialog_open: false,
            modal_dialog_count: 0,
            external_protocol_guard: ExternalProtocolPromptGuard::default(),
            pending_popup_env: managed_popup_env,
            _incognito_dir_guard,
        };

        controller.refresh_download_exists_cache();
        let active_id = controller.tabs.active_tab_id();
        controller.attach_or_spawn_tab_webview(active_id, transferred_initial_wv);
        controller.sync_ui();
        controller.window.set_visible(true);
        if start_maximized {
            controller.window.set_maximized(true);
        }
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

    fn vpn_status_snapshot(&self) -> VpnStatusSnapshot {
        let mut snap = if let Some(proxy) = &self.vpn_proxy {
            proxy.snapshot()
        } else {
            let cfg = if self.is_incognito {
                self.incognito_vpn
                    .as_ref()
                    .and_then(|lock| lock.read().ok().map(|v| v.clone()))
                    .unwrap_or_default()
            } else {
                self.state.read().map(|s| s.vpn.clone()).unwrap_or_default()
            };
            let mut snap = tpt_browser::ui::vpn_snapshot_from_config(&cfg, self.vpn_bind_error.clone());
            if cfg.enabled && !cfg.kill_switch {
                snap.fallback_active = true;
            }
            snap
        };
        add_shield_counts_to_snapshot(&mut snap, self.shield.netshield_counts());
        snap
    }

    fn vpn_chrome_summary(&self) -> VpnStatusSnapshot {
        let mut snap = if let Some(proxy) = &self.vpn_proxy {
            proxy.chrome_summary()
        } else {
            let mut full = self.vpn_status_snapshot();
            full.servers.clear();
            full.server_metrics.clear();
            full.bypass_domains.clear();
            full
        };
        add_shield_counts_to_snapshot(&mut snap, self.shield.netshield_counts());
        snap
    }

    fn apply_vpn_mutation(&mut self, mutate: impl FnOnce(&mut VpnConfig) -> bool) -> bool {
        let proxy_snap = read_reconcile_vpn_snapshot(
            self.vpn_proxy.as_deref(),
            &self.vpn_sync,
        );
        let updated = if self.is_incognito {
            if let Some(lock) = &self.incognito_vpn {
                if let Ok(mut vpn) = lock.write() {
                    if !reconcile_and_mutate_vpn_config(&mut vpn, proxy_snap.as_ref(), mutate) {
                        None
                    } else {
                        Some(vpn.clone())
                    }
                } else {
                    None
                }
            } else {
                None
            }
        } else if let Ok(mut st) = self.state.write() {
            if !reconcile_and_mutate_vpn_config(&mut st.vpn, proxy_snap.as_ref(), mutate) {
                None
            } else {
                let _ = st.save_async_for(&self.profile_id);
                Some(st.vpn.clone())
            }
        } else {
            None
        };
        if let Some(cfg) = updated {
            {
                let mut mirror = self
                    .vpn_sync
                    .authoritative_mirror
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                *mirror = cfg.clone();
                record_vpn_user_mutation(&self.vpn_sync);
                self.shield.set_netshield_mode(cfg.netshield);
                if let Some(proxy) = &self.vpn_proxy {
                    proxy.update_config(cfg);
                }
            }
            let _ = self.proxy.send_event(UserEvent::VpnStateUpdated {
                scope_id: self.vpn_scope_id,
            });
            true
        } else {
            false
        }
    }

    fn push_authoritative_vpn_to_proxy(&self) {
        let cfg_opt = if self.is_incognito {
            self.incognito_vpn
                .as_ref()
                .and_then(|lock| lock.read().ok().map(|v| v.clone()))
        } else {
            self.state.read().ok().map(|s| s.vpn.clone())
        };
        if let Some(mut cfg) = cfg_opt {
            cfg.normalize();
            {
                let mut mirror = self
                    .vpn_sync
                    .authoritative_mirror
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                *mirror = cfg.clone();
                self.shield.set_netshield_mode(cfg.netshield);
                if let Some(proxy) = &self.vpn_proxy {
                    proxy.update_config(cfg);
                }
            }
            let _ = self.proxy.send_event(UserEvent::VpnStateUpdated {
                scope_id: self.vpn_scope_id,
            });
        }
    }

    fn sync_vpn_snapshot_from_proxy(&mut self, op_epoch: u64, op_seq: u64) {
        let Some(proxy) = &self.vpn_proxy else {
            decrement_in_flight_bg_ops(&self.vpn_sync);
            return;
        };
        if self.is_incognito {
            if let Some(lock) = &self.incognito_vpn {
                if let Ok(mut vpn) = lock.write() {
                    apply_epoch_guarded_vpn_sync(
                        op_epoch,
                        op_seq,
                        &self.vpn_sync,
                        proxy,
                        &self.shield,
                        &mut vpn,
                    );
                } else {
                    decrement_in_flight_bg_ops(&self.vpn_sync);
                }
            } else {
                decrement_in_flight_bg_ops(&self.vpn_sync);
            }
        } else if let Ok(mut st) = self.state.write() {
            if apply_epoch_guarded_vpn_sync(
                op_epoch,
                op_seq,
                &self.vpn_sync,
                proxy,
                &self.shield,
                &mut st.vpn,
            ) {
                let _ = st.save_async_for(&self.profile_id);
            }
        } else {
            decrement_in_flight_bg_ops(&self.vpn_sync);
        }
        self.sync_ui();
        self.refresh_open_vpn_menu();
    }

    fn refresh_open_bookmark_popup_mode(&mut self, mode: &str) {
        let Some(visible) = self.bookmark_popup.as_ref().and_then(|popup| {
            ((popup.visible || popup.pending_show) && popup.open_mode.as_deref() == Some(mode))
                .then_some(popup.visible)
        }) else {
            return;
        };
        let Some(raw_json) = self.build_bookmark_popup_payload(mode, None, None) else {
            return;
        };
        let escaped = Self::escape_script_json(&raw_json);
        let fresh_open = if visible { "false" } else { "true" };
        let js = format!(
            "window.__veloSetPopupState && window.__veloSetPopupState(Object.assign({escaped}, {{ fresh_open: {fresh_open} }}));"
        );
        if let Some(popup) = &mut self.bookmark_popup {
            if popup.ready {
                let _ = popup.webview.evaluate_script(&js);
            } else {
                popup.pending_script = Some(js);
            }
        }
    }

    fn refresh_open_vpn_menu(&mut self) {
        self.refresh_open_bookmark_popup_mode("vpn_menu");
    }

    fn refresh_open_volume_menu(&mut self) {
        self.refresh_open_bookmark_popup_mode("volume_menu");
    }

    fn search_engine(&self) -> SearchEngine {
        if self.is_incognito {
            if let Some(eng) = self.incognito_search_engine {
                return eng;
            }
        }
        self.state
            .read()
            .map(|s| s.search_engine)
            .unwrap_or_default()
    }

    fn strip_tracking_params(&self) -> bool {
        self.state
            .read()
            .map(|s| s.strip_tracking_params)
            .unwrap_or(true)
    }

    fn https_only_mode(&self) -> bool {
        self.state
            .read()
            .map(|s| s.https_only_mode)
            .unwrap_or(false)
    }

    fn tab_hover_preview_enabled(&self) -> bool {
        self.state
            .read()
            .map(|s| s.tab_hover_preview_enabled)
            .unwrap_or(true)
    }

    fn default_zoom_factor(&self) -> f64 {
        let pct = self
            .state
            .read()
            .map(|s| s.default_zoom_percent)
            .unwrap_or(100)
            .clamp(50, 200);
        f64::from(pct) / 100.0
    }

    fn zoom_factor_for_url(&self, url: &str) -> f64 {
        if !self.is_incognito && is_http_or_https(url) {
            if let Some(host) = extract_host(url) {
                let key = host.to_ascii_lowercase();
                if let Ok(st) = self.state.read() {
                    if let Some(&pct) = st.per_site_zoom.get(&key) {
                        return f64::from(pct.clamp(50, 300)) / 100.0;
                    }
                }
            }
        }
        self.default_zoom_factor()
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

    fn fingerprint_protection(&self) -> FingerprintProtection {
        if self.is_incognito {
            return self.incognito_fingerprint_protection;
        }
        self.state
            .read()
            .map(|s| s.fingerprint_protection)
            .unwrap_or_default()
    }

    fn is_youtube_url(url: &str) -> bool {
        extract_host(url).is_some_and(|host| {
            host == "youtube.com" || host.ends_with(".youtube.com") || host == "youtu.be"
        })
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
                    match st.save_async_for(&self.profile_id) {
                        Ok(()) => self.state_dirty = false,
                        Err(err) => {
                            eprintln!("tpt-browser: failed to save state: {err}");
                            self.state_dirty = true;
                        }
                    }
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
            match st.save_async_for(&self.profile_id) {
                Ok(()) => self.state_dirty = false,
                Err(err) => eprintln!("tpt-browser: failed to flush dirty state: {err}"),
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

    fn active_tab_core_webview2(
        &self,
    ) -> Option<webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2> {
        use wry::WebViewExtWindows;
        let tw = self.content_webviews.get(&self.tabs.active_tab_id())?;
        unsafe { tw.webview.controller().CoreWebView2().ok() }
    }

    fn spawn_or_rebuild_tab_webview(&mut self, tab_id: u64) {
        self.clear_permission_prompts_for_tab(tab_id);
        self.content_webviews.remove(&tab_id);
        self.tabs.reset_webview_history(tab_id);

        let Some(tab_info) = self.tabs.get_tab(tab_id).cloned() else {
            return;
        };

        let shield_enabled = self.is_shield_enabled_for_url(&tab_info.url);
        let fp_mode = if shield_enabled {
            self.fingerprint_protection()
        } else {
            FingerprintProtection::Off
        };
        let tab_seed = generate_session_seed();
        let init_allowed_local_host: Option<String> = {
            let global_block = self
                .state
                .read()
                .map(|s| s.block_local_network)
                .unwrap_or(true);
            if !global_block {
                Some("*".to_string())
            } else if !self.should_block_local_network_for_url(&tab_info.url) {
                extract_host(&tab_info.url).map(|h| h.to_ascii_lowercase())
            } else {
                None
            }
        };
        let init_script = format!(
            "{}\n{}\n{}\n{}",
            self.shield.build_youtube_adblock_script(shield_enabled),
            self.shield.build_shield_script(shield_enabled),
            self.shield
                .build_yt_nonstop_script(self.is_yt_nonstop_enabled()),
            FingerprintGuard::build_init_script_with_options(
                tab_seed,
                fp_mode,
                init_allowed_local_host.as_deref(),
                tab_info.volume,
            )
        );

        let window_id = self.window.id();
        let route = TabEventRoute::new(
            window_id,
            Some(tab_id),
            Arc::clone(&self.last_focus_was_chrome),
        );
        let ipc_route = route.clone();
        let title_route = route.clone();
        let nav_route = route.clone();
        let popup_route = route.clone();
        let load_route = route.clone();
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
        let popup_incognito_allowed_popups = self.incognito_allowed_popup_hosts.clone();

        let live_host = Arc::new(Mutex::new(extract_host(&tab_info.url)));
        let nav_live_host = Arc::clone(&live_host);
        let popup_live_host = Arc::clone(&live_host);

        let popup_env = self.pending_popup_env.take();
        let is_managed_popup_tab = popup_env.is_some();
        let is_internal_tab = !is_managed_popup_tab && is_internal_url(&tab_info.url);
        let is_file_tab = is_file_url(&tab_info.url);
        let is_extension_tab = is_extension_url(&tab_info.url);
        let allow_initial_data = Arc::new(AtomicBool::new(
            is_internal_tab || is_safe_raster_data_image_url(&tab_info.url),
        ));

        let is_active = self.tabs.active_tab_id() == tab_id;
        let show_bookmarks = self.show_bookmarks_bar();
        let (vert_tabs, vert_collapsed) = self
            .state
            .read()
            .map(|s| (s.vertical_tabs, s.vertical_tabs_collapsed))
            .unwrap_or((false, false));
        let rect = compute_content_rect(
            &self.window,
            self.is_fullscreen,
            show_bookmarks,
            vert_tabs,
            vert_collapsed,
        );
        self.tabs.set_audio_state(tab_id, Some(false), None);

        let mut builder = Self::new_webview_builder(&mut self.web_context, self.is_incognito)
            .with_bounds(rect)
            .with_background_color(DARK_BG)
            .with_additional_browser_args(&self.browser_args)
            .with_devtools(!is_internal_tab)
            .with_hotkeys_zoom(should_enable_touchpad_gestures(is_internal_tab))
            .with_back_forward_navigation_gestures(should_enable_touchpad_gestures(
                is_internal_tab,
            ))
            .with_visible(is_active)
            .with_document_title_changed_handler(move |title| {
                let _ = title_proxy.send_event(UserEvent::Window {
                    window_id: title_route.window_id(),
                    kind: WindowEventKind::TitleChanged {
                        tab_id: title_route.tab_id(),
                        title,
                    },
                });
            })
            .with_on_page_load_handler(move |event, _url| {
                let loading = matches!(event, PageLoadEvent::Started);
                let _ = load_proxy.send_event(UserEvent::Window {
                    window_id: load_route.window_id(),
                    kind: WindowEventKind::PageLoadChanged {
                        tab_id: load_route.tab_id(),
                        loading,
                    },
                });
            })
            .with_navigation_handler(move |nav_url| {
                if tpt_browser::url_cleaner::is_allowed_external_protocol_url(&nav_url) {
                    // Handled by `install_external_protocol_listener` which verifies user gesture,
                    // shows requesting origin, and enforces prompt cooldowns.
                    return false;
                }
                match evaluate_navigation_precheck(&nav_url, is_file_tab, is_internal_tab, || {
                    allow_initial_data.swap(false, Ordering::SeqCst)
                }) {
                    NavigationPrecheck::AllowImmediate => return true,
                    NavigationPrecheck::Block => return false,
                    NavigationPrecheck::RedirectFromInternal => {
                        let _ = nav_proxy.send_event(UserEvent::Window {
                            window_id: nav_route.window_id(),
                            kind: WindowEventKind::ForceNavigateTab {
                                tab_id: nav_route.tab_id(),
                                url: nav_url,
                            },
                        });
                        return false;
                    }
                    NavigationPrecheck::CheckShield => {}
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
                        window_id: nav_route.window_id(),
                        kind: WindowEventKind::AdBlocked {
                            tab_id: nav_route.tab_id(),
                        },
                    });
                    return false;
                }

                let (strip_tracking, https_only) = nav_state
                    .read()
                    .map(|st| (st.strip_tracking_params, st.https_only_mode))
                    .unwrap_or((true, false));
                let is_auth_nav = is_view_source_http_url(&nav_url)
                    || ShieldEngine::is_auth_exempt_host(current_host.as_deref())
                    || ShieldEngine::is_auth_exempt_host(extract_host(&nav_url).as_deref());
                let mut cleaned = if is_auth_nav || !strip_tracking {
                    nav_url.clone()
                } else {
                    clean_tracking_url(&nav_url)
                };
                if https_only {
                    if let Some(upgraded) = upgrade_http_to_https_if_eligible(&cleaned) {
                        cleaned = upgraded;
                    }
                }
                if cleaned != nav_url {
                    let _ = nav_proxy.send_event(UserEvent::Window {
                        window_id: nav_route.window_id(),
                        kind: WindowEventKind::NavigateCleaned {
                            tab_id: nav_route.tab_id(),
                            clean_url: cleaned,
                        },
                    });
                    return false;
                }

                if let Ok(mut guard) = nav_live_host.lock() {
                    *guard = extract_host(&nav_url);
                }
                let _ = nav_proxy.send_event(UserEvent::Window {
                    window_id: nav_route.window_id(),
                    kind: WindowEventKind::TabUrlChanged {
                        tab_id: nav_route.tab_id(),
                        url: nav_url,
                    },
                });
                true
            });
        if is_internal_tab {
            builder = builder.with_new_window_req_handler(|_, _| NewWindowResponse::Deny);
        }
        if let Some(env) = popup_env {
            use wry::WebViewBuilderExtWindows;
            builder = builder.with_environment(env);
        }

        let webview_gen = NEXT_WEBVIEW_GEN.fetch_add(1, Ordering::Relaxed);
        if should_use_wry_ipc_bridge(is_internal_tab) {
            builder = builder.with_ipc_handler(move |req| {
                let _ = ipc_proxy.send_event(UserEvent::Window {
                    window_id: ipc_route.window_id(),
                    kind: WindowEventKind::IpcMessage {
                        source_tab_id: Some(ipc_route.tab_id()),
                        from_internal_webview: true,
                        webview_gen,
                        raw: req.body().clone(),
                    },
                });
            });
        }

        if !is_managed_popup_tab && tab_info.url.eq_ignore_ascii_case(HISTORY_URL) {
            builder = builder.with_html(HISTORY_HTML);
        } else if !is_managed_popup_tab && tab_info.url.eq_ignore_ascii_case(DOWNLOADS_URL) {
            builder = builder.with_html(DOWNLOADS_HTML);
        } else if !is_managed_popup_tab && tab_info.url.eq_ignore_ascii_case(SETTINGS_URL) {
            builder = builder.with_html(SETTINGS_HTML);
        } else if !is_managed_popup_tab && tab_info.url.eq_ignore_ascii_case(BOOKMARKS_URL) {
            builder = builder.with_html(BOOKMARKS_HTML);
        } else if !is_managed_popup_tab && tab_info.url.eq_ignore_ascii_case(WELCOME_URL) {
            builder = builder.with_html(WELCOME_HTML);
        } else if !is_managed_popup_tab && tab_info.url.eq_ignore_ascii_case("about:blank") {
            builder = builder.with_html("<!DOCTYPE html><html><head><meta charset=\"UTF-8\"><title>about:blank</title></head><body></body></html>");
        } else if is_internal_tab {
            builder = builder.with_html(NEWTAB_HTML);
        } else if !is_extension_tab {
            builder = builder.with_initialization_script_for_main_only(&init_script, false);
        }
        if is_internal_tab {
            builder = builder.with_initialization_script(INTERNAL_TOUCHPAD_GESTURE_SCRIPT);
            if !tab_info.url.eq_ignore_ascii_case(WELCOME_URL) {
                builder = builder.with_initialization_script(UI_I18N_JS);
            }
        }

        if let Ok(wv) = builder.build_as_child(&self.window) {
            let alive = Arc::new(AtomicBool::new(true));
            if is_internal_tab {
                harden_internal_webview(&wv);
                if tab_info.url.eq_ignore_ascii_case(NEWTAB_URL) && !self.is_incognito {
                    let bg_dir = BrowserState::newtab_bg_dir(&BrowserState::profile_dir_for(
                        &self.profile_id,
                    ));
                    mount_newtab_bg_virtual_host(&wv, &bg_dir);
                }
            } else {
                if !is_extension_tab {
                    install_content_ipc_listener(
                        &wv,
                        route.clone(),
                        webview_gen,
                        self.proxy.clone(),
                    );
                }
                install_external_protocol_listener(
                    &wv,
                    route.clone(),
                    Arc::clone(&live_host),
                    self.proxy.clone(),
                );
                install_history_listener(&wv, route.clone(), self.proxy.clone());
                install_favicon_listener(&wv, route.clone(), self.proxy.clone());
                install_native_downloads(
                    &wv,
                    route.clone(),
                    Arc::clone(&self.state),
                    self.proxy.clone(),
                );
                if !is_extension_tab {
                    install_native_adblocker(
                        &wv,
                        route.clone(),
                        Arc::clone(&self.shield),
                        adblock_state,
                        self.incognito_disabled_shield.clone(),
                        self.incognito_allowed_local_network_hosts.clone(),
                        Arc::clone(&live_host),
                        self.proxy.clone(),
                    );
                }
                install_permission_listener(
                    &wv,
                    route.clone(),
                    Arc::clone(&self.state),
                    self.incognito_permissions.clone(),
                    self.incognito_default_permissions.clone(),
                    self.proxy.clone(),
                );
                install_new_window_listener(
                    &wv,
                    popup_route,
                    popup_state,
                    popup_shield,
                    popup_incognito_shield,
                    popup_incognito_allowed_popups,
                    popup_live_host,
                    is_extension_tab,
                    is_file_tab,
                    popup_proxy,
                );
                install_window_close_listener(&wv, route.clone(), self.proxy.clone());
                install_page_context_menu(&wv, route.clone(), self.proxy.clone());
                install_audio_listener(&wv, route.clone(), self.proxy.clone());
                if tab_info.muted {
                    let _ = set_webview_muted(&wv, true);
                }
                if tab_info.volume != 100 {
                    let _ = set_webview_volume(&wv, tab_info.volume);
                }
            }
            install_native_shortcuts(&wv, route.clone(), false, self.proxy.clone());
            install_zoom_listener(&wv, route.clone(), self.proxy.clone());
            install_focus_tracker(&wv, route.clone(), false, self.proxy.clone());
            install_process_failed_listener(&wv, route.clone(), self.proxy.clone());
            if let Some(ref vpn_srv) = self.vpn_proxy {
                let (user, pass) = vpn_srv.proxy_auth_credentials();
                install_proxy_basic_auth_listener(
                    &wv,
                    vpn_srv.port(),
                    vpn_srv.proxy_auth_realm().to_string(),
                    user.to_string(),
                    pass.to_string(),
                );
            }
            let initial_low_mem = !is_active
                && !extract_host(&tab_info.url)
                    .is_some_and(|h| self.visible_tab_hosts().contains(&h.to_ascii_lowercase()));
            set_webview_memory_level(&wv, initial_low_mem);
            let default_zoom = if is_internal_tab {
                1.0
            } else {
                self.zoom_factor_for_url(&tab_info.url)
            };
            let effective_zoom = if (tab_info.zoom_factor - 1.0).abs() > f64::EPSILON {
                tab_info.zoom_factor
            } else {
                default_zoom
            };
            if (effective_zoom - 1.0).abs() > f64::EPSILON {
                let _ = wv.zoom(effective_zoom);
            }
            if !is_internal_tab {
                let target_url_for_dark = tab_info.url.clone();
                if !is_managed_popup_tab {
                    let reputation_checking = self
                        .state
                        .read()
                        .map(|s| s.smartscreen_protection)
                        .unwrap_or(true);
                    configure_webview_and_navigate(
                        &wv,
                        tab_info.url,
                        Arc::clone(&alive),
                        fp_mode,
                        tab_seed,
                        reputation_checking,
                    );
                }
                if self.is_force_dark_enabled_for_url(&target_url_for_dark) {
                    set_webview_force_dark(&wv, true);
                }
                if let Some(tz) = self.active_vpn_timezone_override() {
                    set_webview_timezone_override(&wv, Some(tz));
                }
            }
            let tw = TabWebView::new(
                wv,
                alive,
                route,
                self.vpn_scope_id,
                webview_gen,
                init_allowed_local_host,
                self._incognito_dir_guard.clone(),
            );
            if !is_active {
                tw.hidden_since.set(Some(Instant::now()));
            }
            self.content_webviews.insert(tab_id, tw);
            self.tabs.set_loading(tab_id, !is_internal_tab);
        } else {
            self.tabs.set_loading(tab_id, false);
        }
    }

    fn attach_or_spawn_tab_webview(&mut self, tab_id: u64, transferred: Option<TabWebView>) {
        if let Some(tw) = transferred {
            if tw.vpn_scope_id == self.vpn_scope_id
                && tw.alive.load(Ordering::Acquire)
                && is_webview_alive(&tw.webview)
                && reparent_webview(&tw.webview, self.window.hwnd())
            {
                tw.route
                    .rebind(self.window.id(), tab_id, Arc::clone(&self.last_focus_was_chrome));
                tw.visible.set(None);
                tw.bounds_px.set(None);
                tw.hidden_since.set(None);
                set_webview_memory_level(&tw.webview, false);
                if let Some(tab) = self.tabs.get_tab(tab_id).filter(|t| is_http_or_https(&t.url)) {
                    set_webview_force_dark(&tw.webview, self.is_force_dark_enabled_for_url(&tab.url));
                    let tz = self.effective_timezone_override_for_url(
                        self.active_vpn_timezone_override(),
                        &tab.url,
                    );
                    set_webview_timezone_override(&tw.webview, tz);
                }
                self.content_webviews.insert(tab_id, tw);
                self.tabs.set_loading(tab_id, false);
                return;
            }
        }
        self.spawn_or_rebuild_tab_webview(tab_id);
    }

    fn show_bookmarks_bar(&self) -> bool {
        let (vis, has_bookmarks) = self
            .state
            .read()
            .map(|s| (s.bookmark_bar_visibility, !s.bookmarks.is_empty()))
            .unwrap_or((BookmarkBarVisibility::Always, false));
        let active_url = self
            .tabs
            .active_tab()
            .map(|t| t.url.as_str())
            .unwrap_or(NEWTAB_URL);
        should_show_bookmarks_bar(vis, active_url, has_bookmarks)
    }

    fn popup_window_id(&self) -> Option<WindowId> {
        self.bookmark_popup.as_ref().map(|p| p.window.id())
    }

    fn settings_popup_window_id(&self) -> Option<WindowId> {
        self.settings_popup.as_ref().map(|p| p.window.id())
    }

    fn extension_popup_window_id(&self) -> Option<WindowId> {
        self.extension_popup.as_ref().map(|p| p.window.id())
    }

    fn tab_hover_popup_window_id(&self) -> Option<WindowId> {
        self.tab_hover_popup.as_ref().map(|p| p.window.id())
    }

    fn omnibox_popup_window_id(&self) -> Option<WindowId> {
        self.omnibox_popup.as_ref().map(|p| p.window.id())
    }

    fn mutate_bookmarks_state(&self, f: impl FnOnce(&mut BrowserState) -> bool) -> bool {
        if self.is_incognito {
            return false;
        }
        let Ok(mut st) = self.state.write() else {
            return false;
        };
        if !f(&mut st) {
            return false;
        }
        if let Err(err) = st.save_async_for(&self.profile_id) {
            eprintln!("tpt-browser: failed to save bookmarks state: {err}");
        }
        true
    }

    fn notify_bookmarks_changed(&self) {
        self.update_visibility_and_bounds();
        self.sync_ui();
        self.refresh_open_app_menu();
        let _ = self.proxy.send_event(UserEvent::SyncBookmarkState);
    }

    fn hide_owned_popup(slot: &mut Option<FloatingPopupHost>, from_blur: bool) {
        if let Some(popup) = slot {
            if from_blur {
                popup.last_blur_hide = Some((
                    popup.open_mode.clone(),
                    popup.open_folder_id,
                    Instant::now(),
                ));
            } else {
                popup.last_blur_hide = None;
            }
            popup.visible = false;
            popup.pending_show = false;
            popup.anchor_right = false;
            popup.open_mode = None;
            popup.open_folder_id = None;
            popup.pending_script = None;
            popup.window.set_visible(false);
            hide_window_direct(&popup.window);
            let _ = popup.webview.set_visible(false);
            set_webview_memory_level(&popup.webview, true);
            if popup.ready {
                suspend_background_webview(&popup.webview);
            }
            popup.hidden_since = Some(Instant::now());
        }
    }

    fn wake_owned_popup(popup: &mut FloatingPopupHost) {
        popup.hidden_since = None;
        set_webview_memory_level(&popup.webview, false);
        // Keep the child WebView marked visible before JS injection so any in-flight TrySuspend callback resumes it.
        let _ = popup.webview.set_visible(true);
    }

    fn is_tab_playing_audio(&self, tab_id: u64, tw: &TabWebView) -> bool {
        self.tabs.get_tab(tab_id).is_some_and(|t| t.audible)
            || is_webview_playing_audio(&tw.webview)
    }

    fn visible_tab_hosts(&self) -> HashSet<String> {
        let mut hosts = HashSet::new();
        for (&tab_id, tw) in &self.content_webviews {
            if self.is_tab_playing_audio(tab_id, tw) {
                if let Some(h) = self.tabs.get_tab(tab_id).and_then(|t| extract_host(&t.url)) {
                    hosts.insert(h.to_ascii_lowercase());
                }
            }
        }
        if self.window.is_minimized() || self.window_occluded.get() {
            return hosts;
        }
        let active_id = self.tabs.active_tab_id();
        if let Some(h) = self
            .tabs
            .get_tab(active_id)
            .and_then(|t| extract_host(&t.url))
        {
            hosts.insert(h.to_ascii_lowercase());
        }
        if let Some((l, r)) = self.split_tabs.get() {
            for id in [l, r] {
                if let Some(h) = self.tabs.get_tab(id).and_then(|t| extract_host(&t.url)) {
                    hosts.insert(h.to_ascii_lowercase());
                }
            }
        }
        hosts
    }

    fn hide_and_demote_tab(
        &self,
        tab_id: u64,
        tw: &TabWebView,
        vis_hosts: &mut Option<HashSet<String>>,
    ) {
        if tw.visible.get() == Some(false) {
            return;
        }
        tw.visible.set(Some(false));
        tw.hidden_since.set(Some(Instant::now()));
        let _ = tw.webview.set_visible(false);
        if !self.is_tab_playing_audio(tab_id, tw) {
            let hosts = vis_hosts.get_or_insert_with(|| self.visible_tab_hosts());
            let shares_protected_host = self
                .tabs
                .get_tab(tab_id)
                .and_then(|t| extract_host(&t.url))
                .is_some_and(|h| hosts.contains(&h.to_ascii_lowercase()));
            if !shares_protected_host {
                set_webview_memory_level(&tw.webview, true);
            }
        }
    }

    fn update_visibility_and_bounds(&self) {
        let is_min = self.window.is_minimized();
        let is_occ = !is_min && self.window_occluded.get();
        if is_min || is_occ {
            if is_min {
                if let Some(dt_hwnd) = self.docked_devtools_hwnd.get() {
                    if !self.devtools_hidden_by_host.get() {
                        set_hwnd_visible(dt_hwnd, false);
                        self.devtools_hidden_by_host.set(true);
                    }
                }
                if self.chrome_visible.get() != Some(false) {
                    self.chrome_visible.set(Some(false));
                    let _ = self.chrome_webview.set_visible(false);
                }
            }
            if !self.chrome_low_mem.replace(true) {
                set_webview_memory_level(&self.chrome_webview, true);
            }
            let mut vis_hosts: Option<HashSet<String>> = None;
            for (&tab_id, tw) in &self.content_webviews {
                self.hide_and_demote_tab(tab_id, tw, &mut vis_hosts);
            }
            return;
        }
        let show_bookmarks = self.show_bookmarks_bar();
        let want_chrome_visible = !self.is_fullscreen;
        if self.chrome_visible.get() != Some(want_chrome_visible) {
            self.chrome_visible.set(Some(want_chrome_visible));
            if want_chrome_visible && self.chrome_low_mem.replace(false) {
                set_webview_memory_level(&self.chrome_webview, false);
            }
            let _ = self.chrome_webview.set_visible(want_chrome_visible);
            if !want_chrome_visible && !self.chrome_low_mem.replace(true) {
                set_webview_memory_level(&self.chrome_webview, true);
            }
        } else if want_chrome_visible && self.chrome_low_mem.replace(false) {
            set_webview_memory_level(&self.chrome_webview, false);
        }
        let (vert_tabs, vert_collapsed) = self
            .state
            .read()
            .map(|s| (s.vertical_tabs, s.vertical_tabs_collapsed))
            .unwrap_or((false, false));
        self.reconcile_split_tabs_to_active();
        let split_tabs_exist_and_awake = self.split_tabs.get().filter(|&(l, r)| {
            l != r
                && self.tabs.get_tab(l).is_some_and(|t| !t.hibernated)
                && self.tabs.get_tab(r).is_some_and(|t| !t.hibernated)
        });
        let valid_split = split_tabs_exist_and_awake.filter(|&(l, r)| {
            self.content_webviews.contains_key(&l) && self.content_webviews.contains_key(&r)
        });
        if should_clear_invalid_split_tabs(
            self.split_tabs.get(),
            split_tabs_exist_and_awake.is_some(),
            valid_split.is_some(),
            self.has_pending_tab_settle(),
        ) {
            self.split_tabs.set(None);
            self.split_active_pane_is_right.set(false);
        }
        let split_active = valid_split.is_some() && !self.is_fullscreen;
        let full_chrome = !self.is_fullscreen && (vert_tabs || split_active);
        let chrome_px = if self.is_fullscreen {
            (-1000, -1000, 1, 1)
        } else {
            compute_chrome_rect_px(&self.window, show_bookmarks, vert_tabs, split_active)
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
        if full_chrome {
            use wry::WebViewExtWindows;
            send_window_to_bottom(self.chrome_webview.hwnd().0 as isize);
        }

        let mut content_px = compute_content_rect_px(
            &self.window,
            self.is_fullscreen,
            show_bookmarks,
            vert_tabs,
            vert_collapsed,
        );
        if self.is_fullscreen {
            if let Some(dt_hwnd) = self.docked_devtools_hwnd.get() {
                if !self.devtools_hidden_by_host.get() {
                    set_hwnd_visible(dt_hwnd, false);
                    self.devtools_hidden_by_host.set(true);
                }
            }
        } else if let Some(dt_hwnd) = self.docked_devtools_hwnd.get() {
            if self.devtools_hidden_by_host.get() {
                if is_valid_window(dt_hwnd) {
                    set_hwnd_visible(dt_hwnd, true);
                    self.devtools_hidden_by_host.set(false);
                } else {
                    release_claimed_devtools_hwnd(dt_hwnd);
                    self.docked_devtools_hwnd.set(None);
                    self.docked_devtools_tab_id.set(None);
                    self.devtools_hidden_by_host.set(false);
                    self.devtools_watcher_active.store(false, Ordering::Release);
                }
            }
            if let Some(dt_hwnd) = self.docked_devtools_hwnd.get() {
                if is_valid_visible_window(dt_hwnd) {
                    let scale = self.window.scale_factor().max(0.5);
                    let dt_w = compute_devtools_dock_width_px(content_px.2, scale);
                    content_px.2 = (content_px.2 - dt_w).max(1);
                    let (ox, oy) = window_client_origin_px(&self.window);
                    position_docked_devtools_hwnd(
                        dt_hwnd,
                        ox + content_px.0 + content_px.2,
                        oy + content_px.1,
                        dt_w,
                        content_px.3,
                        self.window.is_focused(),
                    );
                } else if !is_valid_window(dt_hwnd) {
                    release_claimed_devtools_hwnd(dt_hwnd);
                    self.docked_devtools_hwnd.set(None);
                    self.docked_devtools_tab_id.set(None);
                    self.devtools_hidden_by_host.set(false);
                    self.devtools_watcher_active.store(false, Ordering::Release);
                }
            }
        }
        let active_id = self.tabs.active_tab_id();

        if let Some((left_id, right_id)) = valid_split.filter(|_| !self.is_fullscreen) {
            let scale = self.window.scale_factor().max(0.5);
            let divider_w = (6.0 * scale).round().max(4.0) as i32;
            let indicator_h = (2.0 * scale).round().max(2.0) as i32;
            let avail_w = (content_px.2 - divider_w).max(2);
            let left_w = ((avail_w as f64) * self.split_ratio.clamp(0.2, 0.8))
                .round()
                .clamp(1.0, (avail_w - 1) as f64) as i32;
            let right_w = (avail_w - left_w).max(1);
            let pane_h = (content_px.3 - indicator_h).max(1);
            let left_rect = (content_px.0, content_px.1 + indicator_h, left_w, pane_h);
            let right_rect = (
                content_px.0 + left_w + divider_w,
                content_px.1 + indicator_h,
                right_w,
                pane_h,
            );
            for (pane_id, rect) in [(left_id, left_rect), (right_id, right_rect)] {
                if let Some(tw) = self.content_webviews.get(&pane_id) {
                    if tw.bounds_px.get() != Some(rect) {
                        tw.bounds_px.set(Some(rect));
                        let _ = tw.webview.set_bounds(physical_rect(rect.0, rect.1, rect.2, rect.3));
                    }
                    if tw.visible.get() != Some(true) {
                        tw.visible.set(Some(true));
                        tw.hidden_since.set(None);
                        set_webview_memory_level(&tw.webview, false);
                        let _ = tw.webview.set_visible(true);
                    }
                }
            }
            let mut vis_hosts: Option<HashSet<String>> = None;
            for (&tab_id, tw) in &self.content_webviews {
                if tab_id != left_id && tab_id != right_id {
                    self.hide_and_demote_tab(tab_id, tw, &mut vis_hosts);
                }
            }
            return;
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
            if active_tw.visible.get() != Some(true) {
                active_tw.visible.set(Some(true));
                active_tw.hidden_since.set(None);
                set_webview_memory_level(&active_tw.webview, false);
                let _ = active_tw.webview.set_visible(true);
            }
            if self.is_fullscreen {
                focus_webview_if_needed(&active_tw.webview);
            }
        }
        let mut vis_hosts: Option<HashSet<String>> = None;
        for (&tab_id, tw) in &self.content_webviews {
            if tab_id != active_id {
                self.hide_and_demote_tab(tab_id, tw, &mut vis_hosts);
            }
        }
    }

    fn recover_from_process_failure(
        &mut self,
        tab_id: Option<u64>,
        failure: WebViewProcessFailureKind,
    ) {
        let now = Instant::now();
        let is_browser_exit = failure == WebViewProcessFailureKind::BrowserProcess;
        let (allow, next_count) = should_allow_webview_recovery(
            self.last_webview_recovery,
            self.consecutive_recovery_count,
            now,
            is_browser_exit,
        );
        if !allow {
            return;
        }
        self.last_webview_recovery = Some(now);
        self.consecutive_recovery_count = next_count;

        match failure {
            WebViewProcessFailureKind::BrowserProcess => {
                self.content_webviews.clear();
                self.detached_download_webviews.clear();
                self.tab_memory_bytes.clear();
                self.bookmark_popup = None;
                self.settings_popup = None;
                self.extension_popup = None;
                self.extension_popup_shown_at = None;
                self.tab_hover_popup = None;
                self.omnibox_popup = None;
                self.fullscreen_exit_popup = None;

                let mut new_ctx = WebContext::new(Some(self.web_context_dir.clone()));
                if let Ok(new_chrome) = Self::build_chrome_webview(
                    &mut new_ctx,
                    &self.window,
                    self.window.id(),
                    &self.proxy,
                    &self.browser_args,
                    self.is_incognito,
                    self.show_bookmarks_bar(),
                    &self.last_focus_was_chrome,
                ) {
                    let (tracking, rules) = if self.is_incognito {
                        let rules = self
                            .incognito_permissions
                            .as_ref()
                            .and_then(|p| p.read().ok().map(|r| r.clone()))
                            .unwrap_or_default();
                        (self.incognito_tracking_prevention, rules)
                    } else {
                        self.state
                            .read()
                            .map(|s| (s.tracking_prevention, s.site_permissions.clone()))
                            .unwrap_or_default()
                    };
                    apply_profile_privacy_settings(&new_chrome, tracking, &rules);
                    self.chrome_webview = new_chrome;
                    self.web_context = new_ctx;
                    self.chrome_visible.set(None);
                    self.chrome_bounds_px.set(None);
                    self.last_chrome_bookmarks_hash.set(None);
                    let active_id = self.tabs.active_tab_id();
                    self.spawn_or_rebuild_tab_webview(active_id);
                    if let Some((left_id, right_id)) = self.split_tabs.get() {
                        let peer_id = if left_id == active_id { right_id } else { left_id };
                        if peer_id != active_id {
                            self.spawn_or_rebuild_tab_webview(peer_id);
                        }
                    }
                    self.update_visibility_and_bounds();
                    self.sync_ui();
                }
            }
            WebViewProcessFailureKind::Renderer => {
                if let Some(id) = tab_id {
                    let is_visible_tab = id == self.tabs.active_tab_id()
                        || self
                            .split_tabs
                            .get()
                            .is_some_and(|(l, r)| id == l || id == r);
                    if is_visible_tab {
                        if self
                            .content_webviews
                            .get(&id)
                            .is_some_and(|tw| reload_webview_in_place(&tw.webview))
                        {
                            return;
                        }
                        self.content_webviews.remove(&id);
                        self.tab_memory_bytes.remove(&id);
                        self.spawn_or_rebuild_tab_webview(id);
                        self.update_visibility_and_bounds();
                        self.sync_ui();
                    } else {
                        self.content_webviews.remove(&id);
                        self.tab_memory_bytes.remove(&id);
                    }
                } else {
                    let show_bookmarks = self.show_bookmarks_bar();
                    if let Ok(new_chrome) = Self::build_chrome_webview(
                        &mut self.web_context,
                        &self.window,
                        self.window.id(),
                        &self.proxy,
                        &self.browser_args,
                        self.is_incognito,
                        show_bookmarks,
                        &self.last_focus_was_chrome,
                    ) {
                        self.chrome_webview = new_chrome;
                        self.chrome_visible.set(None);
                        self.chrome_bounds_px.set(None);
                        self.last_chrome_bookmarks_hash.set(None);
                        self.update_visibility_and_bounds();
                        self.sync_ui();
                    }
                }
            }
        }
    }

    fn ensure_webview_health(&mut self) {
        if !is_webview_alive(&self.chrome_webview) {
            self.recover_from_process_failure(None, WebViewProcessFailureKind::BrowserProcess);
            return;
        }
        let active_id = self.tabs.active_tab_id();
        if let Some(active_tw) = self.content_webviews.get(&active_id) {
            if !is_webview_alive(&active_tw.webview) {
                self.recover_from_process_failure(
                    Some(active_id),
                    WebViewProcessFailureKind::Renderer,
                );
            }
        }
        if let Some((left_id, right_id)) = self.split_tabs.get() {
            let peer_id = if left_id == active_id {
                right_id
            } else {
                left_id
            };
            if peer_id != active_id {
                if let Some(peer_tw) = self.content_webviews.get(&peer_id) {
                    if !is_webview_alive(&peer_tw.webview) {
                        self.recover_from_process_failure(
                            Some(peer_id),
                            WebViewProcessFailureKind::Renderer,
                        );
                    }
                }
            }
        }
    }

    fn apply_fullscreen_state(&mut self) {
        let want = self.browser_fullscreen || self.html_fullscreen;
        if self.is_fullscreen == want {
            return;
        }
        self.is_fullscreen = want;
        if want {
            self.hide_all_popups();
            self.window
                .set_fullscreen(Some(Fullscreen::Borderless(None)));
            self.start_fullscreen_exit_cursor_watch();
        } else {
            self.fullscreen_watch_active.store(false, Ordering::Release);
            self.hide_fullscreen_exit_popup();
            self.window.set_fullscreen(None);
            let active_id = self.tabs.active_tab_id();
            if let Some(tw) = self.content_webviews.get(&active_id) {
                let _ = tw.webview.evaluate_script(
                    "if (document.fullscreenElement) { document.exitFullscreen().catch(() => {}); }",
                );
            }
        }
        self.update_visibility_and_bounds();
    }

    fn set_fullscreen(&mut self, fullscreen: bool) {
        self.browser_fullscreen = fullscreen;
        if !fullscreen {
            self.html_fullscreen = false;
        }
        self.apply_fullscreen_state();
    }

    fn set_html_fullscreen(&mut self, fullscreen: bool) {
        self.html_fullscreen = fullscreen;
        self.apply_fullscreen_state();
    }

    fn navigate_tab(&mut self, tab_id: u64, raw_input: &str) {
        if tab_id == self.tabs.active_tab_id() {
            self.cancel_pending_tab_settle();
        }
        let target_url =
            resolve_input_with_options(raw_input, self.search_engine(), self.strip_tracking_params());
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
        } else if is_history_or_settings_url(&target_url) {
            self.refresh_settings_data();
        }

        let want_block_local = self.should_block_local_network_for_url(&target_url);
        let init_local_ok = self
            .content_webviews
            .get(&tab_id)
            .is_some_and(|tw| tw.init_block_local_matches(&target_url, want_block_local));
        if init_local_ok
            && should_reuse_existing_webview(&old_url, &target_url, old_shield, new_shield, has_wv)
        {
            let fp_mode = if new_shield {
                self.fingerprint_protection()
            } else {
                FingerprintProtection::Off
            };
            let vpn_tz = self.active_vpn_timezone_override();
            if let Some(tw) = self.content_webviews.get(&tab_id) {
                sync_webview_cdp_fingerprint_overrides_on_reuse(
                    &tw.webview,
                    &old_url,
                    &target_url,
                    fp_mode,
                    generate_session_seed(),
                );
                if vpn_tz.is_some() && is_http_or_https(&target_url) {
                    set_webview_timezone_override(&tw.webview, vpn_tz);
                }
                if is_http_or_https(&target_url) {
                    set_webview_block_local_ws(&tw.webview, want_block_local);
                }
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
        } else if is_history_or_settings_url(&target_url) {
            self.refresh_settings_data();
        }
        self.spawn_or_rebuild_tab_webview(tab_id);
        self.update_visibility_and_bounds();
        self.focus_active_content();
        self.persist_session_tabs();
        self.sync_ui();
    }

    fn jump_tab_history(&mut self, dir: HistoryTraversalDirection, steps: usize) {
        if steps == 0 {
            return;
        }
        if steps == 1 {
            self.navigate_back_or_forward(dir);
            return;
        }
        let tab_id = self.tabs.active_tab_id();
        let Some(target_url) = self.tabs.jump_history(tab_id, dir, steps) else {
            return;
        };
        self.tabs
            .set_loading(tab_id, !is_internal_url(&target_url));
        if target_url.eq_ignore_ascii_case(DOWNLOADS_URL) {
            self.refresh_download_exists_cache();
        } else if is_history_or_settings_url(&target_url) {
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
                .extension_popup
                .as_ref()
                .is_some_and(|p| p.visible || p.pending_show);
        let active_id = self.tabs.active_tab_id();
        let any_webview_focused = is_hwnd_tree_focused(self.chrome_webview.hwnd().0 as isize)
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

    fn has_pending_tab_settle(&self) -> bool {
        self.pending_tab_settle
            .lock()
            .ok()
            .is_some_and(|slot| slot.is_some())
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
            .is_some_and(|t| is_history_or_settings_url(&t.url))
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
        if self.find_bar_open {
            self.close_find_bar(false);
        }
        let rapid = focus_content && is_rapid_tab_churn(self.last_tab_churn_at.map(|t| t.elapsed()));
        self.last_tab_churn_at = Some(Instant::now());
        if rapid {
            // Defer WebView creation/eviction and SetFocus until rapid switching stops
            // so ctfmon.exe TSF input contexts do not thrash on every key repeat.
            self.deferred_newtab_focus_address = false;
            self.deferred_focus_content = focus_content;
            self.schedule_tab_settle();
            self.update_visibility_and_bounds();
            self.sync_ui();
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
            .is_some_and(|t| is_history_or_settings_url(&t.url))
        {
            self.refresh_settings_data();
        }
        if self.find_bar_open
            || self
                .find_session
                .as_ref()
                .is_some_and(|s| s.tab_id != outcome.tab_id)
        {
            self.close_find_bar(false);
        }
        if outcome.woke_from_hibernation || !self.content_webviews.contains_key(&outcome.tab_id) {
            self.spawn_or_rebuild_tab_webview(outcome.tab_id);
        }
        self.update_visibility_and_bounds();
        if focus_content {
            self.focus_active_content();
        }
        self.persist_session_tabs();
        self.sync_ui();
    }

    fn detach_tab_to_new_window(&mut self, tab_id: u64, grab_offset_x: Option<f64>) {
        let Some((tab, outcome)) = self.tabs.detach_tab(tab_id) else {
            return;
        };
        self.clear_split_if_missing_tab();
        if self.hovered_tab_id == Some(tab_id) {
            self.hide_tab_hover_popup();
        }
        self.tab_memory_bytes.remove(&tab_id);
        if self
            .last_page_context_menu
            .as_ref()
            .is_some_and(|m| m.tab_id == tab_id)
        {
            self.hide_bookmark_popup(false);
        } else if tab_id == self.tabs.active_tab_id() {
            cancel_pending_page_context_menu();
        }
        self.clear_permission_prompts_for_tab(tab_id);
        let transfer_token = self.content_webviews.remove(&tab_id).map(|tw| {
            let _ = tw.webview.set_visible(false);
            stash_transferred_webview(tw)
        });
        if outcome.woke_active_from_hibernation
            || !self.content_webviews.contains_key(&outcome.new_active_id)
        {
            self.spawn_or_rebuild_tab_webview(outcome.new_active_id);
        }
        self.update_visibility_and_bounds();
        self.persist_session_tabs();
        self.sync_ui();
        if self
            .proxy
            .send_event(UserEvent::OpenDetachedTabWindow {
                source_window_id: self.window.id(),
                profile_id: self.profile_id.clone(),
                is_incognito: self.is_incognito,
                tab: Box::new(tab),
                transfer_token,
                grab_offset_x: grab_offset_x
                    .filter(|v| v.is_finite())
                    .unwrap_or(90.0)
                    .clamp(24.0, 220.0),
                cursor_pos: cursor_screen_pos(),
            })
            .is_err()
        {
            if let Some(tok) = transfer_token {
                drop(take_transferred_webview(tok));
            }
        }
    }

    fn insert_merged_tab(
        &mut self,
        tab: TabInfo,
        drop_x_px: Option<i32>,
        transferred: Option<TabWebView>,
        focus_content: bool,
    ) -> u64 {
        let was_pinned = tab.pinned;
        let existing_count = self.tabs.tabs().len();
        let pinned_count = self.tabs.tabs().iter().filter(|t| t.pinned).count();
        let new_id = self.tabs.insert_transferred_tab(tab);
        if !was_pinned {
            if let Some(cx) = drop_x_px {
                let (ox, _) = window_client_origin_px(&self.window);
                let (w, _) = client_size_px(&self.window);
                let target_idx = compute_merge_tab_index(
                    cx,
                    ox,
                    w,
                    existing_count,
                    pinned_count,
                    self.window.scale_factor(),
                );
                self.tabs.move_tab(new_id, target_idx);
            }
        }
        self.window_occluded.set(false);
        self.attach_or_spawn_tab_webview(new_id, transferred);
        self.update_visibility_and_bounds();
        self.persist_session_tabs();
        self.sync_ui();
        self.window.set_focus();
        if focus_content {
            self.focus_active_content();
        }
        new_id
    }

    fn start_external_tab_drag(&self, tab_id: u64, client_x: f64, grab_offset_x: f64) {
        if !client_x.is_finite() || !grab_offset_x.is_finite() {
            return;
        }
        let script = format!(
            "window.__veloExternalTabDragStart && window.__veloExternalTabDragStart({tab_id}, {client_x:.2}, {grab_offset_x:.2});"
        );
        let _ = self.chrome_webview.evaluate_script(&script);
    }

    fn move_external_tab_drag(&self, client_x: f64) {
        if !client_x.is_finite() {
            return;
        }
        let script = format!(
            "window.__veloExternalTabDragMove && window.__veloExternalTabDragMove({client_x:.2});"
        );
        let _ = self.chrome_webview.evaluate_script(&script);
    }

    fn end_external_tab_drag(&self, cancel_only: bool) {
        let arg = if cancel_only { "true" } else { "false" };
        let script = format!(
            "window.__veloExternalTabDragEnd && window.__veloExternalTabDragEnd({arg});"
        );
        let _ = self.chrome_webview.evaluate_script(&script);
        if !cancel_only {
            self.focus_active_content();
        }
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
        self.close_tab_internal(tab_id, true);
    }

    fn close_tab_internal(&mut self, tab_id: u64, record_history: bool) {
        if self.hovered_tab_id == Some(tab_id) {
            self.hide_tab_hover_popup();
        }
        self.tab_memory_bytes.remove(&tab_id);
        if self
            .last_page_context_menu
            .as_ref()
            .is_some_and(|m| m.tab_id == tab_id)
        {
            self.hide_bookmark_popup(false);
        } else if tab_id == self.tabs.active_tab_id() {
            cancel_pending_page_context_menu();
        }
        self.clear_permission_prompts_for_tab(tab_id);
        let rapid = is_rapid_tab_churn(self.last_tab_churn_at.map(|t| t.elapsed()));
        self.last_tab_churn_at = Some(Instant::now());
        self.content_webviews.remove(&tab_id);
        let Some(outcome) = (if record_history {
            self.tabs.close_tab(tab_id)
        } else {
            self.tabs.close_transient_tab(tab_id)
        }) else {
            return;
        };
        self.clear_split_if_missing_tab();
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
            self.schedule_tab_settle();
            self.update_visibility_and_bounds();
            focus_webview_if_needed(&self.chrome_webview);
            self.persist_session_tabs();
            self.sync_ui();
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
            self.clear_permission_prompts_for_tab(tab_id);
            self.content_webviews.remove(&tab_id);
            self.tab_memory_bytes.remove(&tab_id);
            self.clear_split_if_missing_tab();
            self.update_visibility_and_bounds();
            self.sync_ui();
        }
    }

    fn sleep_background_tabs(&mut self) {
        let busy_ids = self.busy_background_tab_ids();
        let slept_ids = self.tabs.hibernate_background_tabs(&busy_ids);
        if !slept_ids.is_empty() {
            for id in slept_ids {
                self.clear_permission_prompts_for_tab(id);
                self.content_webviews.remove(&id);
                self.tab_memory_bytes.remove(&id);
            }
            self.clear_split_if_missing_tab();
            self.update_visibility_and_bounds();
            self.sync_ui();
        }
    }

    fn busy_background_tab_ids(&self) -> HashSet<u64> {
        let split_pair = self.split_tabs.get();
        self.content_webviews
            .iter()
            .filter_map(|(&tab_id, tw)| {
                let busy_meta = self.tabs.get_tab(tab_id).is_some_and(|t| t.loading || t.audible);
                let in_split = split_pair.is_some_and(|(l, r)| l == tab_id || r == tab_id);
                (busy_meta || in_split || is_webview_playing_audio(&tw.webview)).then_some(tab_id)
            })
            .collect()
    }

    fn check_idle_hibernation(&mut self) {
        let mut changed = false;
        let now = Instant::now();
        // Reclaim hidden popup WebView2 processes after idle timeout to free their renderer RAM.
        for slot in [
            &mut self.bookmark_popup,
            &mut self.settings_popup,
            &mut self.extension_popup,
            &mut self.tab_hover_popup,
            &mut self.omnibox_popup,
        ] {
            if slot.as_ref().is_some_and(|p| {
                !p.visible && !p.pending_show && should_reclaim_idle_popup(p.hidden_since, now)
            }) {
                *slot = None;
            }
        }
        let (idle_mode, idle_mins, idle_custom_secs) = self
            .state
            .read()
            .map(|st| {
                (
                    st.idle_hibernate_mode,
                    st.idle_hibernate_minutes.min(1440),
                    st.idle_hibernate_custom_seconds.clamp(10, 86400),
                )
            })
            .unwrap_or((IdleHibernateMode::Balanced, 15, 300));
        let sys_state = (idle_mode == IdleHibernateMode::Balanced)
            .then(query_system_memory_power_state)
            .flatten();
        if let Some(threshold) =
            resolve_idle_hibernate_threshold(idle_mode, idle_mins, idle_custom_secs, sys_state)
        {
            let split_pair = self.split_tabs.get();
            let mut audible_ids: Vec<u64> = Vec::new();
            let mut busy_ids: HashSet<u64> = HashSet::new();
            for (&tab_id, tw) in &self.content_webviews {
                let (loading, meta_audible) = self
                    .tabs
                    .get_tab(tab_id)
                    .map(|t| (t.loading, t.audible))
                    .unwrap_or((false, false));
                let live_audible = meta_audible || is_webview_playing_audio(&tw.webview);
                if live_audible {
                    audible_ids.push(tab_id);
                }
                let in_split = split_pair.is_some_and(|(l, r)| l == tab_id || r == tab_id);
                if loading || in_split || live_audible {
                    busy_ids.insert(tab_id);
                }
            }
            for id in audible_ids {
                self.tabs.touch_last_active(id, now);
            }
            let idle_ids = self.tabs.collect_idle_tabs_for_hibernation_excluding(
                now,
                threshold,
                &busy_ids,
            );
            if !idle_ids.is_empty() {
                for id in idle_ids {
                    self.clear_permission_prompts_for_tab(id);
                    self.content_webviews.remove(&id);
                    self.tab_memory_bytes.remove(&id);
                }
                self.clear_split_if_missing_tab();
                changed = true;
            }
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
        if internal_url.eq_ignore_ascii_case(DOWNLOADS_URL) {
            self.refresh_download_exists_cache();
        } else if is_history_or_settings_url(internal_url) {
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
                match st.save_async_for(&self.profile_id) {
                    Ok(()) => self.state_dirty = false,
                    Err(err) => {
                        eprintln!("tpt-browser: failed to save download state: {err}");
                        self.state_dirty = true;
                    }
                }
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
            if is_dangerous_executable_path(path) {
                reveal_file_in_explorer(path);
            } else {
                shell_open_path(path);
            }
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

    fn begin_modal_dialog(&mut self) {
        if self.modal_dialog_count == 0 {
            self.hide_all_popups();
            set_window_enabled(self.window.hwnd(), false);
        }
        self.modal_dialog_count = self.modal_dialog_count.saturating_add(1);
    }

    fn end_modal_dialog(&mut self) {
        if self.modal_dialog_count == 0 {
            return;
        }
        self.modal_dialog_count -= 1;
        if self.modal_dialog_count == 0 {
            set_window_enabled(self.window.hwnd(), true);
        }
    }

    fn spawn_file_dialog_outcome<F>(&mut self, action: FileDialogAction, worker: F)
    where
        F: FnOnce() -> FileDialogOutcome + Send + 'static,
    {
        if self.file_dialog_open {
            return;
        }
        self.file_dialog_open = true;
        self.begin_modal_dialog();
        let window_id = self.window.id();
        let proxy = self.proxy.clone();
        if std::thread::Builder::new()
            .name("tpt-file-dialog".into())
            .spawn(move || {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(worker))
                    .unwrap_or(FileDialogOutcome::Canceled);
                let _ = proxy.send_event(UserEvent::Window {
                    window_id,
                    kind: WindowEventKind::FileDialogCompleted { action, outcome },
                });
            })
            .is_err()
        {
            self.file_dialog_open = false;
            self.end_modal_dialog();
        }
    }

    fn spawn_file_dialog<F>(&mut self, action: FileDialogAction, picker: F)
    where
        F: FnOnce(Option<isize>) -> Option<String> + Send + 'static,
    {
        // Pass None as modal owner from a worker thread to avoid cross-thread AttachThreadInput deadlocks.
        self.spawn_file_dialog_outcome(action, move || match picker(None) {
            Some(path) => FileDialogOutcome::Path(path),
            None => FileDialogOutcome::Canceled,
        });
    }

    fn handle_file_dialog_completed(&mut self, action: FileDialogAction, outcome: FileDialogOutcome) {
        self.file_dialog_open = false;
        self.end_modal_dialog();
        match (action, outcome) {
            (_, FileDialogOutcome::Canceled) => {}
            (FileDialogAction::PickDownloadsFolder, FileDialogOutcome::Path(path)) => {
                if self.is_incognito {
                    return;
                }
                self.mutate_persistent_state(true, |st| {
                    st.set_download_dir(Some(path));
                    true
                });
                self.sync_ui();
            }
            (FileDialogAction::InstallUnpackedExtension, FileDialogOutcome::Path(path)) => {
                if self.is_incognito {
                    return;
                }
                match resolve_unpacked_extension_dir(Path::new(&path)) {
                    Ok(resolved) => {
                        add_webview_extension(
                            &self.chrome_webview,
                            resolved.to_string_lossy().into_owned(),
                            false,
                            self.window.id(),
                            self.proxy.clone(),
                        );
                    }
                    Err(msg) => {
                        self.extension_status = Some(msg);
                        self.sync_internal_ui();
                    }
                }
            }
            (
                FileDialogAction::InstallPackedExtension,
                FileDialogOutcome::ExtractedExtension(res),
            ) => {
                if self.is_incognito {
                    return;
                }
                match res {
                    Ok(resolved_path) => {
                        add_webview_extension(
                            &self.chrome_webview,
                            resolved_path,
                            true,
                            self.window.id(),
                            self.proxy.clone(),
                        );
                    }
                    Err(msg) => {
                        self.extension_status = Some(msg);
                        self.sync_internal_ui();
                    }
                }
            }
            (
                FileDialogAction::PickNewtabBackground,
                FileDialogOutcome::InstalledNewtabBg(res),
            ) => {
                if self.is_incognito {
                    return;
                }
                match res {
                    Ok(filename) => {
                        let pdir = BrowserState::profile_dir_for(&self.profile_id);
                        let mut evicted: Vec<String> = Vec::new();
                        self.mutate_persistent_state(true, |st| {
                            st.newtab.bg_gallery.retain(|f| f != &filename);
                            st.newtab.bg_gallery.insert(0, filename.clone());
                            while st.newtab.bg_gallery.len()
                                > tpt_browser::storage::MAX_NEWTAB_BG_GALLERY
                            {
                                if let Some(old) = st.newtab.bg_gallery.pop() {
                                    evicted.push(old);
                                }
                            }
                            st.newtab.bg_image_file = Some(filename.clone());
                            st.newtab.bg_preset = "custom".to_string();
                            st.newtab.bg_pos_x = 50;
                            st.newtab.bg_pos_y = 50;
                            st.newtab.bg_zoom = 100;
                            true
                        });
                        for old in evicted {
                            BrowserState::remove_newtab_background_file(&pdir, Some(&old));
                        }
                        self.sync_ui();
                    }
                    Err(err) => {
                        self.data_transfer_status = Some(format!("Background import failed: {err}"));
                        self.sync_internal_ui();
                    }
                }
            }
            (FileDialogAction::ImportBookmarks, FileDialogOutcome::Path(path)) => {
                if self.is_incognito {
                    return;
                }
                match read_bounded_import_file(&path, MAX_IMPORT_FILE_BYTES) {
                    Ok(raw) => {
                        let mut added = 0usize;
                        self.mutate_persistent_state(true, |st| {
                            added = st.import_bookmarks_from_str(&raw);
                            added > 0
                        });
                        self.data_transfer_status = Some(if added > 0 {
                            format!("Imported {added} bookmark(s).")
                        } else {
                            "No new bookmarks found (duplicates skipped).".to_string()
                        });
                        self.sync_ui();
                    }
                    Err(e) => {
                        self.data_transfer_status = Some(format!("Import failed: {e}"));
                        self.sync_internal_ui();
                    }
                }
            }
            (FileDialogAction::ExportBookmarks, FileDialogOutcome::Path(path)) => {
                let html = self
                    .state
                    .read()
                    .map(|st| st.export_bookmarks_html())
                    .unwrap_or_default();
                match std::fs::write(&path, html) {
                    Ok(()) => {
                        self.data_transfer_status = Some("Bookmarks exported.".to_string());
                    }
                    Err(e) => {
                        self.data_transfer_status = Some(format!("Export failed: {e}"));
                    }
                }
                self.sync_internal_ui();
            }
            (FileDialogAction::ImportPasswordsCsv, FileDialogOutcome::Path(path)) => {
                if self.is_incognito {
                    return;
                }
                match read_bounded_import_file(&path, MAX_IMPORT_FILE_BYTES) {
                    Ok(raw) => {
                        let now_unix = BrowserState::now_unix();
                        let mut imported = 0usize;
                        let mut failed = 0usize;
                        self.mutate_persistent_state(true, |st| {
                            let (ok, err) = st.import_credentials_csv(&raw, now_unix);
                            imported = ok;
                            failed = err;
                            imported > 0
                        });
                        self.data_transfer_status = Some(if imported > 0 && failed > 0 {
                            format!("Imported {imported} password(s) ({failed} row(s) skipped/failed).")
                        } else if imported > 0 {
                            format!("Imported {imported} password(s).")
                        } else if failed > 0 {
                            format!("CSV import failed: {failed} row(s) could not be imported.")
                        } else {
                            "No valid passwords found in CSV.".to_string()
                        });
                        self.sync_ui();
                    }
                    Err(e) => {
                        let msg = if e.starts_with("file too large") {
                            format!("Import failed: {e}")
                        } else {
                            format!("CSV import failed: {e}")
                        };
                        self.data_transfer_status = Some(msg);
                        self.sync_internal_ui();
                    }
                }
            }
            (FileDialogAction::ExportPasswordsCsv, FileDialogOutcome::Path(path)) => {
                if self.is_incognito {
                    return;
                }
                let (csv, skipped) = self
                    .state
                    .read()
                    .map(|st| st.export_credentials_csv())
                    .unwrap_or_default();
                match std::fs::write(&path, csv) {
                    Ok(()) => {
                        self.data_transfer_status = Some(if skipped > 0 {
                            format!(
                                "Passwords CSV exported ({skipped} entry/entries could not be decrypted and were skipped)."
                            )
                        } else {
                            "Passwords CSV exported.".to_string()
                        });
                    }
                    Err(e) => {
                        self.data_transfer_status = Some(format!("CSV export failed: {e}"));
                    }
                }
                self.sync_internal_ui();
            }
            _ => {}
        }
    }

    fn pick_downloads_folder(&mut self) {
        if self.is_incognito {
            return;
        }
        self.spawn_file_dialog(FileDialogAction::PickDownloadsFolder, pick_folder_dialog);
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

    fn release_detached_download_webview(&mut self, download_id: u64) {
        self.detached_download_webviews.retain(|_, (_, ids)| {
            ids.remove(&download_id);
            !ids.is_empty()
        });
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
        self.release_detached_download_webview(id);
        if self.removed_download_ids.len() >= 2048 {
            self.removed_download_ids.clear();
        }
        self.removed_download_ids.insert(id);
        self.download_exists_cache.remove(&id);
        if entry.state != DownloadState::Completed && !entry.path.is_empty() {
            let _ = std::fs::remove_file(download_part_path(Path::new(&entry.path)));
        }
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
                    removed.push((d.id, d.can_resume, d.path.clone(), d.state));
                }
            }
            self.incognito_downloads
                .retain(|d| matches!(d.state, DownloadState::InProgress | DownloadState::Paused));
        } else {
            self.mutate_persistent_state(true, |st| {
                for d in &st.downloads {
                    if !matches!(d.state, DownloadState::InProgress | DownloadState::Paused) {
                        removed.push((d.id, d.can_resume, d.path.clone(), d.state));
                    }
                }
                st.clear_finished_downloads()
            });
        }
        for (id, can_resume, path, state) in removed {
            if can_resume {
                let _ = cancel_download_op(id);
            }
            remove_download_op(id);
            self.release_detached_download_webview(id);
            if self.removed_download_ids.len() >= 2048 {
                self.removed_download_ids.clear();
            }
            self.removed_download_ids.insert(id);
            if state != DownloadState::Completed && !path.is_empty() {
                let _ = std::fs::remove_file(download_part_path(Path::new(&path)));
            }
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
        let active_id = self.tabs.active_tab_id();
        let groups: Vec<SavedTabGroup> = self
            .tabs
            .groups()
            .iter()
            .map(|g| SavedTabGroup {
                id: g.id,
                name: g.name.clone(),
                color: g.color.clone(),
                collapsed: g.collapsed,
            })
            .collect();
        self.mutate_persistent_state(false, |st| {
            let tabs_changed = st.set_saved_tabs(&tabs, active_id);
            let groups_changed = st.saved_tab_groups != groups;
            if groups_changed {
                st.saved_tab_groups = groups;
            }
            tabs_changed || groups_changed
        });
    }

    fn prepare_exit(
        &mut self,
        canceled_download_ids: &[u64],
        save_session_tabs: bool,
        is_last_profile_window: bool,
        is_last_normal_window: bool,
    ) {
        self.fullscreen_watch_active.store(false, Ordering::Release);
        self.tab_hover_watch_active.store(false, Ordering::Release);
        self.devtools_watcher_active.store(false, Ordering::Release);
        if let Some(dt_hwnd) = self.docked_devtools_hwnd.take() {
            release_claimed_devtools_hwnd(dt_hwnd);
            self.docked_devtools_tab_id.set(None);
            self.devtools_hidden_by_host.set(false);
            close_hwnd(dt_hwnd);
        }
        self.cancel_pending_tab_settle();
        self.fullscreen_exit_popup = None;
        self.hide_tab_hover_popup();
        cancel_pending_page_context_menu();
        self.last_page_context_menu = None;
        if self.is_incognito {
            if let Err(err) = BrowserState::flush_async_saves() {
                eprintln!("tpt-browser: failed to flush state on exit: {err}");
            }
            return;
        }
        if save_session_tabs {
            self.persist_session_tabs();
        }
        let now_unix = BrowserState::now_unix();
        let mut should_clear_cookies = false;
        self.mutate_persistent_state(true, |st| {
            let dl_changed = st.mark_downloads_interrupted_on_close(canceled_download_ids);
            let hist_changed = st.apply_exit_auto_delete(now_unix);
            should_clear_cookies = is_last_profile_window && st.clear_cookies_on_exit;
            dl_changed || hist_changed
        });
        if should_clear_cookies {
            delete_all_webview_cookies(&self.chrome_webview);
        }
        let auto_update_on_exit = self
            .state
            .read()
            .map(|st| st.auto_update_on_exit)
            .unwrap_or(true);
        if is_last_normal_window
            && auto_update_on_exit
            && matches!(current_update_status(), UpdateStatus::Ready { .. })
            && has_staged_update()
        {
            AUTO_UPDATE_ON_EXIT_ARMED.store(true, Ordering::Release);
        }
        self.flush_dirty_state();
        if let Err(err) = BrowserState::flush_async_saves() {
            eprintln!("tpt-browser: failed to flush state on exit: {err}");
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
        self.refresh_open_app_menu();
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
        self.refresh_open_app_menu();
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

    fn eval_on_active(&self, js: &str) {
        let active_id = self.tabs.active_tab_id();
        if let Some(tw) = self.content_webviews.get(&active_id) {
            let _ = tw.webview.evaluate_script(js);
        }
    }

    fn push_find_result_to_chrome(&self, active_match: u32, match_count: u32, has_query: bool) {
        let js = format!(
            "window.__veloUpdateFindResult && window.__veloUpdateFindResult({active_match}, {match_count}, {has_query});"
        );
        let _ = self.chrome_webview.evaluate_script(&js);
    }

    fn stop_find_session(&mut self, also_stop_active_tab: bool) {
        let prev_tab_id = self.find_session.take().map(|s| s.tab_id);
        let mut cleared_active = false;
        if let Some(tid) = prev_tab_id {
            if let Some(tw) = self.content_webviews.get(&tid) {
                stop_webview_find(&tw.webview);
            }
            cleared_active = tid == self.tabs.active_tab_id();
        }
        if also_stop_active_tab && !cleared_active {
            let active_id = self.tabs.active_tab_id();
            if let Some(tw) = self.content_webviews.get(&active_id) {
                stop_webview_find(&tw.webview);
            }
        }
    }

    fn close_find_bar(&mut self, focus_content: bool) {
        if !self.find_bar_open && self.find_session.is_none() {
            return;
        }
        self.find_bar_open = false;
        self.stop_find_session(true);
        let _ = self
            .chrome_webview
            .evaluate_script("window.__veloCloseFind && window.__veloCloseFind();");
        if focus_content {
            self.focus_active_content();
        }
    }

    fn handle_find_in_page(&mut self, query: String, forward: bool, step: bool, close: bool) {
        if close {
            self.find_bar_open = false;
            self.stop_find_session(true);
            self.push_find_result_to_chrome(0, 0, false);
            self.focus_active_content();
            return;
        }

        self.find_bar_open = true;
        self.find_query = query.clone();
        if query.is_empty() {
            self.stop_find_session(true);
            self.push_find_result_to_chrome(0, 0, false);
            return;
        }

        let active_id = self.tabs.active_tab_id();
        if self
            .find_session
            .as_ref()
            .is_some_and(|s| s.tab_id != active_id)
        {
            self.stop_find_session(false);
        }

        let same_session = self
            .find_session
            .as_ref()
            .is_some_and(|s| s.tab_id == active_id && s.query == query);
        let Some(tw) = self.content_webviews.get(&active_id) else {
            self.push_find_result_to_chrome(0, 0, true);
            return;
        };

        self.find_seq = self.find_seq.wrapping_add(1);
        let seq = self.find_seq;
        if same_session {
            if let Some(session) = self.find_session.as_mut() {
                session.seq = seq;
            }
        } else {
            self.find_session = Some(ActiveFindSession {
                tab_id: active_id,
                query: query.clone(),
                seq,
                active_match: 0,
                match_count: 0,
            });
        }
        let step_existing = step && same_session;
        run_webview_find(
            &tw.webview,
            &query,
            forward,
            step_existing,
            seq,
            tw.route.clone(),
            self.proxy.clone(),
        );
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
            .is_some_and(|tab| is_history_or_settings_url(&tab.url))
        {
            self.sync_internal_ui();
        }
        self.sync_settings_popup(false);
    }

    fn refresh_settings_data(&self) {
        fetch_webview_cookies(&self.chrome_webview, self.window.id(), self.proxy.clone());
        fetch_webview_profile_permissions(&self.chrome_webview, self.window.id(), self.proxy.clone());
        if !self.is_incognito {
            fetch_webview_extensions(&self.chrome_webview, self.window.id(), self.proxy.clone());
        }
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

    fn effective_permission_for(&self, origin: &str, kind: SitePermissionKind) -> PermissionDecision {
        if let (Some(rules_lock), Some(defs_lock)) = (
            &self.incognito_permissions,
            &self.incognito_default_permissions,
        ) {
            let rules = rules_lock.read().ok();
            let defs = defs_lock.read().ok();
            match (rules, defs) {
                (Some(r), Some(d)) => BrowserState::effective_permission_in(&r, &d, origin, kind),
                _ => PermissionDecision::Ask,
            }
        } else {
            self.state
                .read()
                .map(|s| s.effective_permission(origin, kind))
                .unwrap_or(PermissionDecision::Ask)
        }
    }

    fn record_observed_permission(&mut self, origin: String, kind: SitePermissionKind) {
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

    fn show_next_permission_prompt(&mut self, target_loop: &EventLoopWindowTarget<UserEvent>) {
        if self.active_permission_prompt.is_some() {
            return;
        }
        while let Some(next) = self.pending_permission_prompts.pop_front() {
            if self.tabs.get_tab(next.tab_id).is_none() {
                complete_pending_permission_request(next.request_id, false, false);
                continue;
            }
            let effective = self.effective_permission_for(&next.origin, next.kind);
            if effective != PermissionDecision::Ask {
                complete_pending_permission_request(
                    next.request_id,
                    effective == PermissionDecision::Allow,
                    false,
                );
                continue;
            }
            let show_bookmarks = self.show_bookmarks_bar();
            let (vert_tabs, vert_collapsed) = self
                .state
                .read()
                .map(|s| (s.vertical_tabs, s.vertical_tabs_collapsed))
                .unwrap_or((false, false));
            let content_px = compute_content_rect_px(
                &self.window,
                self.is_fullscreen,
                show_bookmarks,
                vert_tabs,
                vert_collapsed,
            );
            let scale = self.window.scale_factor().max(0.5);
            let anchor_x = (content_px.0 as f64) / scale + 14.0;
            let anchor_y = (content_px.1 as f64) / scale + 6.0;
            self.active_permission_prompt = Some(next);
            self.show_bookmark_popup(
                target_loop,
                "permission_prompt",
                None,
                None,
                anchor_x,
                anchor_y,
            );
            break;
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
            if let Some(host) = norm_filter.as_deref().and_then(extract_host) {
                let h = host.to_ascii_lowercase();
                if let Some(lock) = &self.incognito_allowed_popup_hosts {
                    if let Ok(mut set) = lock.write() {
                        set.remove(&h);
                    }
                }
                if let Some(lock) = &self.incognito_allowed_local_network_hosts {
                    if let Ok(mut set) = lock.write() {
                        set.remove(&h);
                    }
                }
            } else if norm_filter.is_none() {
                if let Some(lock) = &self.incognito_allowed_popup_hosts {
                    if let Ok(mut set) = lock.write() {
                        set.clear();
                    }
                }
                if let Some(lock) = &self.incognito_allowed_local_network_hosts {
                    if let Ok(mut set) = lock.write() {
                        set.clear();
                    }
                }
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
                let mut changed = st.clear_site_permissions(norm_filter.as_deref());
                if let Some(host) = norm_filter.as_deref().and_then(extract_host) {
                    let h = host.to_ascii_lowercase();
                    changed |= st.allowed_popup_hosts.remove(&h);
                    changed |= st.allowed_local_network_hosts.remove(&h);
                } else if norm_filter.is_none() {
                    if !st.allowed_popup_hosts.is_empty() {
                        st.allowed_popup_hosts.clear();
                        changed = true;
                    }
                    if !st.allowed_local_network_hosts.is_empty() {
                        st.allowed_local_network_hosts.clear();
                        changed = true;
                    }
                }
                changed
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
        self.sync_all_webviews_local_network();
        self.sync_internal_ui();
        self.sync_settings_popup(false);
    }

    fn should_block_local_network_for_url(&self, url: &str) -> bool {
        let tab_host = extract_host(url);
        let global_block = self
            .state
            .read()
            .map(|st| st.block_local_network)
            .unwrap_or(true);
        if let Some(incog_lock) = &self.incognito_allowed_local_network_hosts {
            incog_lock
                .read()
                .map(|allowed| {
                    is_local_network_blocked_for_host(global_block, &allowed, tab_host.as_deref())
                })
                .unwrap_or(global_block)
        } else {
            self.state
                .read()
                .map(|st| {
                    is_local_network_blocked_for_host(
                        st.block_local_network,
                        &st.allowed_local_network_hosts,
                        tab_host.as_deref(),
                    )
                })
                .unwrap_or(true)
        }
    }

    fn sync_all_webviews_local_network(&self) {
        if let Some(ref vpn_srv) = self.vpn_proxy {
            let (block_local, normal_allowed) = self
                .state
                .read()
                .map(|s| (s.block_local_network, s.allowed_local_network_hosts.clone()))
                .unwrap_or_else(|_| (true, HashSet::new()));
            vpn_srv.set_block_local_network(block_local);
            if let Some(ref incog_lock) = self.incognito_allowed_local_network_hosts {
                if let Ok(allowed) = incog_lock.read() {
                    vpn_srv.set_allowed_local_network_hosts(allowed.clone());
                }
            } else {
                vpn_srv.set_allowed_local_network_hosts(normal_allowed);
            }
        }
        for (&tab_id, tw) in &self.content_webviews {
            if let Some(tab) = self.tabs.get_tab(tab_id).filter(|t| is_http_or_https(&t.url)) {
                set_webview_block_local_ws(
                    &tw.webview,
                    self.should_block_local_network_for_url(&tab.url),
                );
            }
        }
    }

    fn set_default_permission(&mut self, kind: SitePermissionKind, decision: PermissionDecision) {
        if let Some(lock) = &self.incognito_default_permissions {
            if let Ok(mut defs) = lock.write() {
                if decision == BrowserState::default_decision_for_kind(kind) {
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
            if !self.is_incognito {
                if let Some(host) = self
                    .tabs
                    .get_tab(active_id)
                    .filter(|t| is_http_or_https(&t.url))
                    .and_then(|t| extract_host(&t.url))
                {
                    let key = host.to_ascii_lowercase();
                    let pct = (zoom * 100.0).round() as u16;
                    self.mutate_persistent_state(true, |st| {
                        if action == "zoom_reset" || pct == st.default_zoom_percent {
                            st.per_site_zoom.remove(&key).is_some()
                        } else {
                            if st.per_site_zoom.len() >= 500 && !st.per_site_zoom.contains_key(&key) {
                                if let Some(first_key) = st.per_site_zoom.keys().next().cloned() {
                                    st.per_site_zoom.remove(&first_key);
                                }
                            }
                            st.per_site_zoom.insert(key.clone(), pct) != Some(pct)
                        }
                    });
                }
            }
            self.sync_ui();
            self.refresh_open_app_menu();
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
        let new_tab_url = self.default_new_tab_url();
        let new_id = match after_tab_id {
            Some(after_id) => self.tabs.new_tab_after(after_id, &new_tab_url),
            None => self.tabs.new_tab(&new_tab_url),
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
            self.schedule_tab_settle();
            self.update_visibility_and_bounds();
            focus_webview_if_needed(&self.chrome_webview);
            self.persist_session_tabs();
            self.sync_ui();
            return;
        }
        self.cancel_pending_tab_settle();
        for id in bg_newtabs {
            if id != new_id && self.tabs.hibernate_tab(id) {
                self.content_webviews.remove(&id);
            }
        }
        self.sync_ui();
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
                        self.tabs.set_loading(new_id, false);
                        self.deferred_newtab_focus_address = false;
                        self.deferred_focus_content = true;
                        self.schedule_tab_settle();
                        self.update_visibility_and_bounds();
                        self.persist_session_tabs();
                        self.sync_ui();
                    } else {
                        self.cancel_pending_tab_settle();
                        self.sync_ui();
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
                self.find_bar_open = true;
                focus_webview_if_needed(&self.chrome_webview);
                let _ = self
                    .chrome_webview
                    .evaluate_script("window.__veloOpenFind && window.__veloOpenFind();");
            }
            "find_next" | "find_prev" => {
                let forward = action == "find_next";
                if self.find_bar_open && !self.find_query.is_empty() {
                    self.handle_find_in_page(self.find_query.clone(), forward, true, false);
                } else {
                    self.find_bar_open = true;
                    focus_webview_if_needed(&self.chrome_webview);
                    let js =
                        format!("window.__veloFindStep && window.__veloFindStep({forward});");
                    let _ = self.chrome_webview.evaluate_script(&js);
                }
            }
            "toggle_devtools" => {
                let active_id = self.tabs.active_tab_id();
                if let Some(dt_hwnd) = self.docked_devtools_hwnd.get() {
                    let same_tab = self.docked_devtools_tab_id.get() == Some(active_id);
                    release_claimed_devtools_hwnd(dt_hwnd);
                    self.docked_devtools_hwnd.set(None);
                    self.docked_devtools_tab_id.set(None);
                    self.devtools_hidden_by_host.set(false);
                    self.devtools_watcher_active.store(false, Ordering::Release);
                    if is_valid_window(dt_hwnd) {
                        close_hwnd(dt_hwnd);
                        self.update_visibility_and_bounds();
                        if same_tab {
                            return;
                        }
                    }
                }
                if self
                    .tabs
                    .get_tab(active_id)
                    .is_some_and(|t| is_internal_url(&t.url))
                {
                    return;
                }
                if let Some(tw) = self.content_webviews.get(&active_id) {
                    self.docked_devtools_tab_id.set(Some(active_id));
                    tw.webview.open_devtools();
                    self.start_devtools_dock_watcher();
                }
            }
            "zoom_in" | "zoom_out" | "zoom_reset" => self.apply_zoom_action(action),
            "reload" | "hard_reload" => {
                let active_id = self.tabs.active_tab_id();
                if let Some(tab) = self.tabs.active_tab().cloned() {
                    if is_internal_url(&tab.url) {
                        self.sync_ui();
                    } else if self.content_webviews.get(&active_id).is_none_or(|tw| {
                        !tw.init_block_local_matches(
                            &tab.url,
                            self.should_block_local_network_for_url(&tab.url),
                        )
                    }) {
                        self.spawn_or_rebuild_tab_webview(active_id);
                        self.update_visibility_and_bounds();
                    } else if action == "hard_reload" {
                        self.eval_on_active(
                            "fetch(window.location.href, { cache: 'reload', credentials: 'include' }).catch(() => {}).finally(() => window.location.reload());",
                        );
                    } else {
                        self.eval_on_active("window.location.reload();");
                    }
                } else {
                    self.spawn_or_rebuild_tab_webview(active_id);
                    self.update_visibility_and_bounds();
                }
            }
            "go_home" => {
                let active_id = self.tabs.active_tab_id();
                let home = self
                    .state
                    .read()
                    .ok()
                    .and_then(|st| st.homepage_url.clone())
                    .unwrap_or_else(|| NEWTAB_URL.to_string());
                self.navigate_tab(active_id, &home);
            }
            "toggle_bookmark" => self.toggle_bookmark_for_active_site(),
            "bookmark_all_tabs" => {
                let pages: Vec<(String, String, Option<String>)> = self
                    .tabs
                    .tabs()
                    .iter()
                    .map(|t| (t.title.clone(), t.url.clone(), t.favicon_data_url.clone()))
                    .collect();
                if self.mutate_bookmarks_state(|st| st.add_open_pages_folder("Saved tabs", &pages))
                {
                    self.notify_bookmarks_changed();
                }
            }
            "toggle_bookmarks_bar" => {
                if self.mutate_bookmarks_state(|st| {
                    let _ = st.toggle_bookmark_bar_visibility();
                    true
                }) {
                    self.notify_bookmarks_changed();
                }
            }
            "print_page" => {
                self.hide_all_popups();
                let active_id = self.tabs.active_tab_id();
                if let Some(tw) = self.content_webviews.get(&active_id) {
                    trigger_webview_print(&tw.webview);
                }
            }
            "save_page_as" => {
                self.hide_all_popups();
                let active_id = self.tabs.active_tab_id();
                let is_internal = self
                    .tabs
                    .active_tab()
                    .is_some_and(|t| is_internal_url(&t.url));
                if !is_internal {
                    if let Some(tw) = self.content_webviews.get(&active_id) {
                        trigger_webview_save_as(&tw.webview);
                    }
                }
            }
            "take_screenshot" => {
                self.hide_all_popups();
                let active_id = self.tabs.active_tab_id();
                let page_url = self
                    .tabs
                    .active_tab()
                    .map(|t| t.url.clone())
                    .unwrap_or_else(|| NEWTAB_URL.to_string());
                let custom_dir = self
                    .state
                    .read()
                    .ok()
                    .and_then(|st| st.download_dir.clone());
                if let Some(tw) = self.content_webviews.get(&active_id) {
                    capture_webview_screenshot(
                        &tw.webview,
                        self.window.id(),
                        page_url,
                        custom_dir,
                        self.proxy.clone(),
                    );
                }
            }
            "view_source" => {
                if let Some(url) = self.tabs.active_tab().map(|t| t.url.clone()) {
                    if is_http_or_https(&url) {
                        let vs_url = format!("view-source:{url}");
                        self.open_url_in_new_tab(&vs_url);
                    }
                }
            }
            "open_history" => {
                self.history_initial_tab = Some("history".to_string());
                self.history_tab_seq = self.history_tab_seq.wrapping_add(1);
                self.settings_filter_site = None;
                self.open_internal_page(HISTORY_URL);
                self.sync_internal_ui();
            }
            "open_downloads" => self.open_internal_page(DOWNLOADS_URL),
            "open_bookmarks" => self.open_internal_page(BOOKMARKS_URL),
            "clear_browsing_data" => {
                self.history_initial_tab = Some("cookies".to_string());
                self.history_tab_seq = self.history_tab_seq.wrapping_add(1);
                self.settings_filter_site = None;
                self.open_internal_page(HISTORY_URL);
                self.sync_internal_ui();
            }
            "sleep_background" => self.sleep_background_tabs(),
            "toggle_reader_mode" => self.toggle_reader_mode(),
            "toggle_fullscreen" => self.set_fullscreen(!self.is_fullscreen),
            "exit_fullscreen" => {
                if self.html_fullscreen {
                    let active_id = self.tabs.active_tab_id();
                    if let Some(tw) = self.content_webviews.get(&active_id) {
                        let _ = tw.webview.evaluate_script(
                            "if (document.fullscreenElement) { document.exitFullscreen().catch(() => {}); }",
                        );
                    }
                    self.set_html_fullscreen(false);
                } else if self.find_bar_open {
                    self.close_find_bar(true);
                }
            }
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
        let trimmed = raw_url.trim();
        let is_data_image = is_safe_raster_data_image_url(trimmed);
        let mut cleaned = if is_data_image || !self.strip_tracking_params() {
            trimmed.to_string()
        } else {
            clean_tracking_url(trimmed)
        };
        if !is_data_image && self.https_only_mode() {
            if let Some(upgraded) = upgrade_http_to_https_if_eligible(&cleaned) {
                cleaned = upgraded;
            }
        }
        if !is_http_or_https(&cleaned) && !is_data_image {
            return;
        }
        if activate {
            self.open_url_in_new_tab(&cleaned);
        } else {
            let after_id = self.tabs.active_tab_id();
            let new_id = self.tabs.new_background_tab_after(after_id, &cleaned);
            self.sync_ui();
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
                let show_size_log = if let Some(popup) = &mut self.bookmark_popup {
                    popup.ready = true;
                    if let Some(js) = popup.pending_script.take() {
                        let _ = popup.webview.evaluate_script(&js);
                    }
                    if popup.pending_show {
                        let scale = self.window.scale_factor().max(1.0);
                        Some((
                            popup.last_size_px.0 as f64 / scale,
                            popup.last_size_px.1 as f64 / scale,
                        ))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((w_log, h_log)) = show_size_log {
                    self.resize_bookmark_popup(w_log, h_log);
                }
                None
            }
            IpcCommand::OpenBookmarkNewTab { url, activate } => {
                self.open_bookmark_new_tab(&url, activate);
                None
            }
            IpcCommand::OpenBookmarkNewWindow { url, incognito } => {
                let target = if self.strip_tracking_params() {
                    clean_tracking_url(&url)
                } else {
                    url.trim().to_string()
                };
                if is_http_or_https(&target) {
                    let ev = if incognito {
                        UserEvent::OpenIncognitoWindow(Some(target))
                    } else {
                        UserEvent::OpenNewWindow(Some(target))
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
                let tab = self.tabs.active_tab().cloned()?;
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
        let Some(cmd) = parse_ipc_command_with_limit(raw, MAX_TRUSTED_IPC_BYTES) else {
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
        let Some(cmd) = parse_ipc_command_with_limit(raw, MAX_TRUSTED_IPC_BYTES) else {
            return;
        };
        if !is_settings_popup_ipc_command_allowed(&cmd) {
            return;
        }
        self.dispatch_ipc_command(None, cmd, event_loop_target);
    }

    fn handle_ipc(
        &mut self,
        source_tab_id: Option<u64>,
        from_internal_webview: bool,
        webview_gen: u64,
        raw: &str,
        event_loop_target: &EventLoopWindowTarget<UserEvent>,
    ) {
        let source_tab_url = source_tab_id
            .and_then(|id| self.tabs.get_tab(id))
            .map(|t| t.url.as_str());
        let current_webview_gen = source_tab_id
            .and_then(|id| self.content_webviews.get(&id))
            .map(|tw| tw.webview_gen);
        let Some(is_source_internal) = resolve_ipc_source_internal(
            source_tab_id,
            source_tab_url,
            from_internal_webview,
            webview_gen,
            current_webview_gen,
        ) else {
            return;
        };
        let max_bytes = if source_tab_id.is_none() || is_source_internal {
            MAX_TRUSTED_IPC_BYTES
        } else {
            MAX_EXTERNAL_IPC_BYTES
        };
        let Some(cmd) = parse_ipc_command_with_limit(raw, max_bytes) else {
            return;
        };

        let is_source_bookmarks = is_source_internal
            && source_tab_url.is_some_and(|u| u.eq_ignore_ascii_case(BOOKMARKS_URL));
        if (!is_ipc_command_allowed(&cmd, source_tab_id, is_source_internal)
            && !(is_source_bookmarks && is_bookmarks_tab_ipc_allowed(&cmd)))
            || (is_source_internal
                && !source_tab_url
                    .is_some_and(|u| is_internal_tab_url_allowed_for_command(&cmd, u)))
        {
            return;
        }
        if let IpcCommand::Shortcut { ref action } = cmd {
            if let Some(tab_id) = source_tab_id {
                if !is_source_internal
                    && (tab_id != self.tabs.active_tab_id()
                        || !consume_pending_overridable_shortcut(self.window.id(), tab_id, action))
                {
                    return;
                }
            }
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
                let show_size_log = if let Some(popup) = &mut self.settings_popup {
                    popup.ready = true;
                    if let Some(js) = popup.pending_script.take() {
                        let _ = popup.webview.evaluate_script(&js);
                    }
                    if popup.pending_show {
                        let scale = self.window.scale_factor().max(1.0);
                        Some((
                            popup.last_size_px.0 as f64 / scale,
                            popup.last_size_px.1 as f64 / scale,
                        ))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((w_log, h_log)) = show_size_log {
                    self.resize_settings_popup(w_log, h_log);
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
                if matches!(cmd, IpcCommand::ChromeReady) {
                    self.last_chrome_bookmarks_hash.set(None);
                }
                if matches!(cmd, IpcCommand::NewtabReady)
                    && self
                        .tabs
                        .active_tab()
                        .is_some_and(|t| is_history_or_settings_url(&t.url))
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
            IpcCommand::NewWindow => self.handle_shortcut("new_window"),
            IpcCommand::NewTabRight { after_id } => self.open_fresh_new_tab(Some(after_id)),
            IpcCommand::DuplicateTab { id } => {
                if let Some(new_id) = self.tabs.duplicate_tab(id) {
                    self.sync_ui();
                    self.spawn_or_rebuild_tab_webview(new_id);
                    self.update_visibility_and_bounds();
                    self.focus_active_content();
                    self.persist_session_tabs();
                    self.sync_ui();
                }
            }
            IpcCommand::ReloadTab { id } => {
                if let Some(tab) = self.tabs.get_tab(id).cloned() {
                    if is_internal_url(&tab.url) {
                        self.sync_ui();
                    } else if let Some(tw) = self.content_webviews.get(&id).filter(|tw| {
                        tw.init_block_local_matches(
                            &tab.url,
                            self.should_block_local_network_for_url(&tab.url),
                        )
                    }) {
                        let _ = tw.webview.evaluate_script("window.location.reload();");
                    } else {
                        if let Some(t) = self.tabs.get_tab_mut(id) {
                            t.hibernated = false;
                        }
                        self.spawn_or_rebuild_tab_webview(id);
                        self.update_visibility_and_bounds();
                        self.sync_ui();
                    }
                }
            }
            IpcCommand::CloseOtherTabs { id } => {
                let closed = self.tabs.close_other_tabs(id);
                if !closed.is_empty() {
                    self.cleanup_closed_tab_batch(&closed, event_loop_target);
                    self.update_visibility_and_bounds();
                    self.focus_active_content();
                    self.persist_session_tabs();
                    self.sync_ui();
                }
            }
            IpcCommand::CloseTabsToRight { id } => {
                let closed = self.tabs.close_tabs_to_right(id);
                if !closed.is_empty() {
                    self.cleanup_closed_tab_batch(&closed, event_loop_target);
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
            IpcCommand::QuickFindTab {
                input,
                insert_index,
                target_tab_id,
            } => {
                let engine = self.search_engine();
                let strip_tracking = self.strip_tracking_params();
                if let Some(target_url) = resolve_quick_find_url(&input, engine, strip_tracking) {
                    if let Some(tab_id) = target_tab_id.filter(|id| self.tabs.get_tab(*id).is_some()) {
                        self.activate_tab_with_focus(tab_id, true);
                        self.navigate_tab(tab_id, &target_url);
                    } else {
                        let new_id = self.tabs.new_tab(&target_url);
                        if let Some(idx) = insert_index {
                            self.tabs.move_tab(new_id, idx);
                        }
                        self.spawn_or_rebuild_tab_webview(new_id);
                        self.update_visibility_and_bounds();
                        self.focus_active_content();
                        self.persist_session_tabs();
                        self.sync_ui();
                    }
                }
            }
            IpcCommand::NewIncognitoWindow => self.handle_shortcut("new_incognito_window"),
            IpcCommand::ReopenClosedTab => self.handle_shortcut("reopen_closed_tab"),
            IpcCommand::BookmarkAllTabs => self.handle_shortcut("bookmark_all_tabs"),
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
            IpcCommand::ToggleMuteTab { id } => self.toggle_mute_tab(id),
            IpcCommand::SetTabVolume { id, volume } => self.set_tab_volume(id, volume),
            IpcCommand::ResetAllTabVolumes => self.reset_all_tab_volumes(),
            IpcCommand::ToggleSplitView => self.toggle_split_view(),
            IpcCommand::SplitWithTab { id } => self.split_with_tab(id),
            IpcCommand::CloseSplitView => self.close_split_view(),
            IpcCommand::SetSplitRatio { ratio } => self.set_split_ratio(ratio),
            IpcCommand::CreateTabGroup {
                tab_id,
                name,
                color,
            } => {
                if self.tabs.create_group_for_tab(tab_id, name, color).is_some() {
                    self.persist_session_tabs();
                    self.sync_ui();
                }
            }
            IpcCommand::SetTabGroup { tab_id, group_id } => {
                if self.tabs.set_tab_group(tab_id, group_id) {
                    self.persist_session_tabs();
                    self.sync_ui();
                }
            }
            IpcCommand::ToggleTabGroupCollapsed { group_id } => {
                if self.tabs.toggle_group_collapsed(group_id).is_some() {
                    self.persist_session_tabs();
                    self.sync_ui();
                }
            }
            IpcCommand::UpdateTabGroup {
                group_id,
                name,
                color,
            } => {
                if self.tabs.update_group(group_id, name, color) {
                    self.persist_session_tabs();
                    self.sync_ui();
                }
            }
            IpcCommand::UngroupTabs { group_id } => {
                if self.tabs.ungroup(group_id) {
                    self.persist_session_tabs();
                    self.sync_ui();
                }
            }
            IpcCommand::ToggleVerticalTabs => {
                self.mutate_persistent_state(true, |st| {
                    st.vertical_tabs = !st.vertical_tabs;
                    true
                });
                self.update_visibility_and_bounds();
                self.sync_ui();
            }
            IpcCommand::ToggleVerticalTabsCollapsed => {
                self.mutate_persistent_state(true, |st| {
                    st.vertical_tabs_collapsed = !st.vertical_tabs_collapsed;
                    true
                });
                self.update_visibility_and_bounds();
                self.sync_ui();
            }
            IpcCommand::CredentialSubmitted {
                origin,
                username,
                password,
            } => {
                self.handle_credential_submitted(
                    source_tab_id,
                    origin,
                    username,
                    password,
                    event_loop_target,
                );
            }
            IpcCommand::SavePendingCredential { username } => {
                if !self.is_incognito {
                    if let Some(pending) = self.pending_credential.take() {
                        let now_unix = BrowserState::now_unix();
                        let save_user = if username.trim().is_empty() {
                            pending.username
                        } else {
                            username.trim().to_string()
                        };
                        self.mutate_persistent_state(true, |st| {
                            st.upsert_credential(
                                None,
                                &pending.origin,
                                &save_user,
                                &pending.password,
                                now_unix,
                            )
                            .is_ok()
                        });
                        self.hide_bookmark_popup(false);
                        self.sync_ui();
                    }
                }
            }
            IpcCommand::DismissPendingCredential => {
                self.pending_credential = None;
                self.hide_bookmark_popup(false);
                self.sync_chrome_ui();
            }
            IpcCommand::ResolvePermissionPrompt {
                request_id,
                allow,
                remember,
            } => {
                let prompt = if self
                    .active_permission_prompt
                    .as_ref()
                    .is_some_and(|p| p.request_id == request_id)
                {
                    self.active_permission_prompt.take()
                } else if let Some(idx) = self
                    .pending_permission_prompts
                    .iter()
                    .position(|p| p.request_id == request_id)
                {
                    self.pending_permission_prompts.remove(idx)
                } else {
                    None
                };
                complete_pending_permission_request(request_id, allow, remember);
                if let Some(p) = prompt {
                    if remember {
                        let decision = if allow {
                            PermissionDecision::Allow
                        } else {
                            PermissionDecision::Block
                        };
                        self.set_site_permission(&p.origin, p.kind, decision);
                    }
                }
                if self.active_permission_prompt.is_none() {
                    if !self.pending_permission_prompts.is_empty() {
                        self.show_next_permission_prompt(event_loop_target);
                    }
                    if self.active_permission_prompt.is_none() {
                        self.hide_bookmark_popup(false);
                    }
                }
            }
            IpcCommand::AutofillCredential { id } => {
                self.autofill_credential(id);
                self.hide_bookmark_popup(false);
            }
            IpcCommand::RevealCredential { id } => {
                self.reveal_credential(id);
            }
            IpcCommand::UpsertCredential {
                id,
                origin,
                username,
                password,
            } => {
                if !self.is_incognito {
                    let now_unix = BrowserState::now_unix();
                    self.mutate_persistent_state(true, |st| {
                        st.upsert_credential(id, &origin, &username, &password, now_unix)
                            .is_ok()
                    });
                    self.sync_ui();
                }
            }
            IpcCommand::DeleteCredential { id } => {
                self.mutate_persistent_state(true, |st| st.delete_credential(id));
                self.sync_ui();
            }
            IpcCommand::MoveTab { id, to_index } => {
                if self.tabs.move_tab(id, to_index) {
                    self.persist_session_tabs();
                    self.sync_ui();
                }
            }
            IpcCommand::DetachTab { id, grab_offset_x } => {
                self.detach_tab_to_new_window(id, grab_offset_x);
            }
            IpcCommand::ToggleShield => self.toggle_shield_for_active_site(),
            IpcCommand::ToggleYtNonstop => self.toggle_yt_nonstop(),
            IpcCommand::RefreshFilterLists => {
                let refresh_proxy = self.proxy.clone();
                self.shield.spawn_background_refresh(
                    BrowserState::filters_dir(),
                    true,
                    Some(Box::new(move || {
                        let _ = refresh_proxy.send_event(UserEvent::FilterListsUpdated);
                    })),
                );
                self.sync_ui();
            }
            IpcCommand::ToggleBookmark => self.toggle_bookmark_for_active_site(),
            IpcCommand::SetDefaultBrowser => {
                let _ = prompt_set_default_browser();
                self.is_default_browser = is_default_browser();
                self.sync_ui();
            }
            IpcCommand::RefreshExtensions => {
                self.extension_status = None;
                if !self.is_incognito {
                    fetch_webview_extensions(&self.chrome_webview, self.window.id(), self.proxy.clone());
                }
                self.sync_internal_ui();
            }
            IpcCommand::InstallUnpackedExtension => {
                if !self.is_incognito {
                    self.spawn_file_dialog(
                        FileDialogAction::InstallUnpackedExtension,
                        pick_folder_dialog,
                    );
                }
            }
            IpcCommand::InstallPackedExtension => {
                if !self.is_incognito {
                    self.spawn_file_dialog_outcome(
                        FileDialogAction::InstallPackedExtension,
                        move || match pick_extension_file_dialog(None) {
                            None => FileDialogOutcome::Canceled,
                            Some(file) => FileDialogOutcome::ExtractedExtension(
                                extract_extension_archive(
                                    Path::new(&file),
                                    &BrowserState::extensions_dir(),
                                )
                                .map(|resolved| resolved.to_string_lossy().into_owned()),
                            ),
                        },
                    );
                }
            }
            IpcCommand::SetExtensionEnabled { id, enabled } => {
                if !self.is_incognito {
                    set_webview_extension_enabled(
                        &self.chrome_webview,
                        id,
                        enabled,
                        self.window.id(),
                        self.proxy.clone(),
                    );
                }
            }
            IpcCommand::RemoveExtension { id } => {
                if !self.is_incognito {
                    remove_webview_extension(
                        &self.chrome_webview,
                        id,
                        self.window.id(),
                        self.proxy.clone(),
                    );
                }
            }
            IpcCommand::OpenExtensionPage { url } => {
                if !self.is_incognito && is_extension_url(&url) {
                    let ext_id = url
                        .split("://")
                        .nth(1)
                        .and_then(|rest| rest.split('/').next())
                        .unwrap_or("");
                    let is_disabled = self
                        .cached_extensions
                        .iter()
                        .any(|e| e.id.eq_ignore_ascii_case(ext_id) && !e.enabled);
                    if !is_disabled {
                        self.open_url_in_new_tab(&url);
                    }
                }
            }
            IpcCommand::OpenExtensionPopup { url } => {
                self.show_extension_popup(event_loop_target, &url);
            }
            IpcCommand::OpenHistory => self.handle_shortcut("open_history"),
            IpcCommand::OpenBookmarks => self.open_internal_page(BOOKMARKS_URL),
            IpcCommand::OpenTabSearch => self.open_floating_tool_popup(event_loop_target, "tab_search"),
            IpcCommand::OpenTaskManager => self.open_floating_tool_popup(event_loop_target, "task_manager"),
            IpcCommand::JumpTabHistory { direction, steps } => {
                let dir = if direction.eq_ignore_ascii_case("forward") {
                    HistoryTraversalDirection::Forward
                } else {
                    HistoryTraversalDirection::Back
                };
                self.jump_tab_history(dir, steps);
            }
            IpcCommand::OpenHistoryTab { tab, site } => {
                let norm_tab = match tab.trim().to_ascii_lowercase().as_str() {
                    "cookies" => "cookies",
                    "permissions" => "permissions",
                    _ => "history",
                };
                self.history_initial_tab = Some(norm_tab.to_string());
                self.history_tab_seq = self.history_tab_seq.wrapping_add(1);
                self.settings_filter_site = site
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty() && s.len() <= 255);
                self.hide_settings_popup(false);
                self.open_internal_page(HISTORY_URL);
                self.refresh_settings_data();
                self.sync_internal_ui();
            }
            IpcCommand::OpenDownloads => self.open_internal_page(DOWNLOADS_URL),
            IpcCommand::OpenSettings { site } => {
                let (section, filter_site) = resolve_settings_section_target(site.as_deref());
                if section.is_some() {
                    self.settings_section = section;
                    self.settings_section_seq = self.settings_section_seq.wrapping_add(1);
                    self.settings_filter_site = None;
                } else {
                    self.settings_section = None;
                    self.settings_filter_site = filter_site;
                }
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
            IpcCommand::SetFingerprintProtection { mode } => {
                if self.is_incognito {
                    self.incognito_fingerprint_protection = mode;
                } else {
                    self.mutate_persistent_state(true, |st| {
                        if st.fingerprint_protection == mode {
                            return false;
                        }
                        st.fingerprint_protection = mode;
                        true
                    });
                }
                self.sync_internal_ui();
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
            IpcCommand::SetAutoUpdateOnExit { enabled } => {
                if !self.is_incognito {
                    self.mutate_persistent_state(true, |st| {
                        if st.auto_update_on_exit == enabled {
                            return false;
                        }
                        st.auto_update_on_exit = enabled;
                        true
                    });
                }
                self.sync_internal_ui();
            }
            IpcCommand::CheckForUpdate => {
                spawn_update_check(self.proxy.clone());
            }
            IpcCommand::RestartToUpdate => {
                let _ = self.proxy.send_event(UserEvent::RestartToUpdate);
            }
            IpcCommand::RestartBrowser => {
                let _ = self.proxy.send_event(UserEvent::RestartBrowser);
            }
            IpcCommand::InstallVpnAddon => {
                if self.is_incognito {
                    return;
                }
                PENDING_VPN_ADDON_UNINSTALL.store(false, Ordering::Release);
                if is_vpn_addon_installed() {
                    self.mutate_persistent_state(true, |st| {
                        if st.vpn_addon_enabled {
                            return false;
                        }
                        st.vpn_addon_enabled = true;
                        true
                    });
                    let _ = self
                        .proxy
                        .send_event(UserEvent::VpnAddonStatusChanged(VpnAddonInstallStatus::Installed));
                    self.sync_ui();
                    return;
                }
                if VPN_ADDON_INSTALLING
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    return;
                }
                let proxy = self.proxy.clone();
                let st_arc = Arc::clone(&self.state);
                let pid = self.profile_id.clone();
                if std::thread::Builder::new()
                    .name("tpt-vpn-install".to_string())
                    .spawn(move || {
                        struct ClearGuard;
                        impl Drop for ClearGuard {
                            fn drop(&mut self) {
                                VPN_ADDON_INSTALLING.store(false, Ordering::Release);
                            }
                        }
                        let _guard = ClearGuard;
                        let cb_proxy = proxy.clone();
                        match download_and_install_vpn_addon(move |status| {
                            let _ = cb_proxy.send_event(UserEvent::VpnAddonStatusChanged(status));
                        }) {
                            Ok(_) => {
                                if let Ok(mut st) = st_arc.write() {
                                    st.vpn_addon_enabled = true;
                                    let _ = st.save_async_for(&pid);
                                }
                                let _ = proxy.send_event(UserEvent::VpnAddonStatusChanged(
                                    VpnAddonInstallStatus::Installed,
                                ));
                            }
                            Err(message) => {
                                let _ = proxy.send_event(UserEvent::VpnAddonStatusChanged(
                                    VpnAddonInstallStatus::Error { message },
                                ));
                            }
                        }
                    })
                    .is_err()
                {
                    VPN_ADDON_INSTALLING.store(false, Ordering::Release);
                }
            }
            IpcCommand::UninstallVpnAddon => {
                if self.is_incognito || VPN_ADDON_INSTALLING.load(Ordering::Acquire) {
                    return;
                }
                if self.vpn_proxy.is_some() || VpnProxyServer::active_sidecar_count() > 0 {
                    // Sidecar is active and WebView2's --proxy-server flag is bound to its port
                    // until restart: switch to passthrough and remove the binary on exit.
                    if let Some(ref proxy_srv) = self.vpn_proxy {
                        let mut cfg = self
                            .state
                            .read()
                            .map(|s| s.vpn.clone())
                            .unwrap_or_default();
                        cfg.enabled = false;
                        proxy_srv.update_config(cfg);
                    }
                    PENDING_VPN_ADDON_UNINSTALL.store(true, Ordering::Release);
                    self.mutate_persistent_state(true, |st| {
                        st.vpn_addon_enabled = false;
                        st.vpn.enabled = false;
                        true
                    });
                    let _ = self
                        .proxy
                        .send_event(UserEvent::VpnAddonStatusChanged(VpnAddonInstallStatus::Idle));
                    self.sync_ui();
                    return;
                }
                match uninstall_vpn_addon() {
                    Ok(()) => {
                        PENDING_VPN_ADDON_UNINSTALL.store(false, Ordering::Release);
                        self.mutate_persistent_state(true, |st| {
                            st.vpn_addon_enabled = false;
                            st.vpn.enabled = false;
                            true
                        });
                        let _ = self
                            .proxy
                            .send_event(UserEvent::VpnAddonStatusChanged(VpnAddonInstallStatus::Idle));
                    }
                    Err(message) => {
                        let _ = self.proxy.send_event(UserEvent::VpnAddonStatusChanged(
                            VpnAddonInstallStatus::Error { message },
                        ));
                    }
                }
                self.sync_ui();
            }
            IpcCommand::SetVpnAddonEnabled { enabled } => {
                if self.is_incognito {
                    return;
                }
                let next = enabled && is_vpn_addon_installed();
                if next {
                    PENDING_VPN_ADDON_UNINSTALL.store(false, Ordering::Release);
                }
                self.mutate_persistent_state(true, |st| {
                    let mut dirty = false;
                    if st.vpn_addon_enabled != next {
                        st.vpn_addon_enabled = next;
                        dirty = true;
                    }
                    if !next && st.vpn.enabled {
                        st.vpn.enabled = false;
                        dirty = true;
                    }
                    dirty
                });
                self.sync_ui();
            }
            IpcCommand::SetAccentColor { color } => {
                if !self.is_incognito {
                    self.mutate_persistent_state(true, |st| {
                        if st.accent_color == color && st.custom_accent_hex.is_none() {
                            return false;
                        }
                        st.accent_color = color;
                        st.custom_accent_hex = None;
                        true
                    });
                }
                self.sync_ui();
            }
            IpcCommand::SetCustomAccentColor { hex } => {
                if !self.is_incognito {
                    if let Some(clean) = tpt_browser::storage::sanitize_hex_color(&hex) {
                        self.mutate_persistent_state(true, |st| {
                            if st.custom_accent_hex.as_deref() == Some(clean.as_str()) {
                                return false;
                            }
                            st.custom_accent_hex = Some(clean);
                            true
                        });
                    }
                }
                self.sync_ui();
            }
            IpcCommand::SetTheme { theme } => {
                if !self.is_incognito {
                    self.mutate_persistent_state(true, |st| {
                        if st.theme == theme {
                            return false;
                        }
                        st.theme = theme;
                        true
                    });
                }
                self.sync_popup_window_themes();
                self.sync_ui();
            }
            IpcCommand::SetToolbarLayout { layout } => {
                if !self.is_incognito {
                    self.mutate_persistent_state(true, |st| {
                        if st.toolbar_layout == layout {
                            return false;
                        }
                        st.toolbar_layout = layout;
                        true
                    });
                }
                self.sync_ui();
            }
            IpcCommand::SetCompactTabs { enabled } => {
                if !self.is_incognito {
                    self.mutate_persistent_state(true, |st| {
                        if st.compact_tabs == enabled {
                            return false;
                        }
                        st.compact_tabs = enabled;
                        true
                    });
                }
                self.sync_ui();
            }
            IpcCommand::SetCollapseTabs { enabled } => {
                if !self.is_incognito {
                    self.mutate_persistent_state(true, |st| {
                        if st.collapse_tabs == enabled {
                            return false;
                        }
                        st.collapse_tabs = enabled;
                        true
                    });
                }
                self.sync_ui();
            }
            IpcCommand::SetMinimalUrl { enabled } => {
                if !self.is_incognito {
                    self.mutate_persistent_state(true, |st| {
                        if st.minimal_url == enabled {
                            return false;
                        }
                        st.minimal_url = enabled;
                        true
                    });
                }
                self.sync_ui();
            }
            IpcCommand::SetPreferredLanguage {
                language,
                complete_welcome,
            } => {
                if let Some(clean_lang) = BrowserState::sanitize_preferred_language(&language) {
                    if !self.is_incognito {
                        self.mutate_persistent_state(true, |st| {
                            if st.preferred_language.as_deref() == Some(clean_lang.as_str()) {
                                return false;
                            }
                            st.preferred_language = Some(clean_lang.clone());
                            true
                        });
                    }
                    if complete_welcome
                        && self
                            .tabs
                            .active_tab()
                            .is_some_and(|t| t.url.eq_ignore_ascii_case(WELCOME_URL))
                    {
                        let target = self.default_new_tab_url();
                        let active_id = self.tabs.active_tab_id();
                        self.tabs.update_tab_meta(active_id, None, Some(target));
                        self.spawn_or_rebuild_tab_webview(active_id);
                        self.update_visibility_and_bounds();
                        self.persist_session_tabs();
                    }
                }
                self.sync_ui();
            }
            IpcCommand::SetShortcutOverride { action, combo } => {
                if !self.is_incognito && is_known_shortcut_action(&action) {
                    self.mutate_persistent_state(true, |st| {
                        let changed = match combo {
                            Some(raw) => {
                                let Some(norm) = normalize_shortcut_combo(&raw) else {
                                    return false;
                                };
                                if st.shortcut_overrides.get(&action) == Some(&norm) {
                                    return false;
                                }
                                st.shortcut_overrides.insert(action.clone(), norm);
                                true
                            }
                            None => st.shortcut_overrides.remove(&action).is_some(),
                        };
                        if changed {
                            set_shortcut_overrides(&st.shortcut_overrides);
                        }
                        changed
                    });
                }
                self.sync_ui();
            }
            IpcCommand::ResetShortcuts => {
                if !self.is_incognito {
                    self.mutate_persistent_state(true, |st| {
                        if st.shortcut_overrides.is_empty() {
                            return false;
                        }
                        st.shortcut_overrides.clear();
                        set_shortcut_overrides(&st.shortcut_overrides);
                        true
                    });
                }
                self.sync_ui();
            }
            IpcCommand::SwitchProfile { id } => {
                let _ = self.proxy.send_event(UserEvent::OpenProfileWindow {
                    profile_id: id,
                    initial_url: None,
                });
            }
            IpcCommand::CreateProfile { name, color_hex } => {
                if !self.is_incognito {
                    if let Ok(mut reg) = self.profiles.write() {
                        let created = reg.create_profile(&name, color_hex.as_deref());
                        let _ = reg.save();
                        let _ = self.proxy.send_event(UserEvent::SyncProfiles);
                        let _ = self.proxy.send_event(UserEvent::OpenProfileWindow {
                            profile_id: created.id,
                            initial_url: None,
                        });
                    }
                }
            }
            IpcCommand::RenameProfile { id, name } => {
                if !self.is_incognito {
                    if let Ok(mut reg) = self.profiles.write() {
                        if reg.rename_profile(&id, &name) {
                            let _ = reg.save();
                            let _ = self.proxy.send_event(UserEvent::SyncProfiles);
                        }
                    }
                }
            }
            IpcCommand::DeleteProfile { id } => {
                if !self.is_incognito {
                    let is_open = self.is_profile_open_in_process(&id);
                    if let Err(msg) = check_delete_profile_allowed(
                        &id,
                        &self.profile_id,
                        is_open.then_some(id.as_str()),
                    ) {
                        self.extension_status = Some(msg.to_string());
                        self.sync_internal_ui();
                    } else if let Ok(mut reg) = self.profiles.write() {
                        if reg.delete_profile(&id) {
                            let _ = reg.save();
                            let _ = self.proxy.send_event(UserEvent::SyncProfiles);
                        }
                    }
                }
            }
            IpcCommand::SignInProfileGoogle { id } => {
                let url = "https://accounts.google.com/";
                if id == self.profile_id && !self.is_incognito {
                    self.open_url_in_new_tab(url);
                } else {
                    let _ = self.proxy.send_event(UserEvent::OpenProfileWindow {
                        profile_id: id,
                        initial_url: Some(url.to_string()),
                    });
                }
            }
            IpcCommand::UnlinkProfileGoogle { id } => {
                if !self.is_incognito {
                    if let Ok(mut reg) = self.profiles.write() {
                        if reg.clear_google_account(&id) {
                            let _ = reg.save();
                            let _ = self.proxy.send_event(UserEvent::SyncProfiles);
                        }
                    }
                }
            }
            IpcCommand::ToggleVpn { enabled } => {
                let target_enabled = resolve_toggle_vpn_target_enabled(
                    enabled,
                    self.vpn_proxy.as_deref(),
                    &self.vpn_sync,
                );
                if target_enabled == Some(false) {
                    let _sync_guard = self
                        .vpn_sync
                        .authoritative_mirror
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    record_vpn_user_mutation(&self.vpn_sync);
                }
                enum ConnectAction {
                    None,
                    QuickConnect,
                    SelectRegion(String),
                }
                let mut connect_action = ConnectAction::None;
                let live_metrics = self
                    .vpn_proxy
                    .as_ref()
                    .map(|p| p.snapshot().server_metrics)
                    .unwrap_or_default();
                let mutated = self.apply_vpn_mutation(|vpn| {
                    let next = target_enabled.unwrap_or(!vpn.enabled);
                    if vpn.enabled == next {
                        return false;
                    }
                    vpn.enabled = next;
                    if next {
                        if vpn.active_server_id == "direct-doh" {
                            connect_action = ConnectAction::QuickConnect;
                        } else if vpn.active_server_id.starts_with("pub-")
                            && !live_metrics
                                .get(&vpn.active_server_id)
                                .is_some_and(|m| m.reachable)
                        {
                            let region = vpn
                                .server_meta
                                .get(&vpn.active_server_id)
                                .map(|m| m.country_code.as_str())
                                .filter(|c| !c.is_empty())
                                .or_else(|| {
                                    vpn.active_server()
                                        .map(|s| s.country.as_str())
                                        .filter(|c| !c.is_empty())
                                })
                                .map(|c| c.trim().to_ascii_uppercase());
                            connect_action = match region {
                                Some(cc) if !cc.is_empty() => ConnectAction::SelectRegion(cc),
                                _ => ConnectAction::QuickConnect,
                            };
                        }
                    }
                    true
                });
                if mutated {
                    match connect_action {
                        ConnectAction::QuickConnect => {
                            if let Some(proxy) = &self.vpn_proxy {
                                spawn_vpn_bg_op(
                                    "tpt-vpn-quick-connect",
                                    proxy,
                                    &self.shield,
                                    &self.proxy,
                                    self.window.id(),
                                    self.vpn_scope_id,
                                    &self.vpn_sync,
                                    |p| p.quick_connect(),
                                );
                            }
                        }
                        ConnectAction::SelectRegion(cc) => {
                            if let Some(proxy) = &self.vpn_proxy {
                                spawn_vpn_bg_op(
                                    "tpt-vpn-connect-region",
                                    proxy,
                                    &self.shield,
                                    &self.proxy,
                                    self.window.id(),
                                    self.vpn_scope_id,
                                    &self.vpn_sync,
                                    move |p| {
                                        let _ = p.select_region(&cc);
                                    },
                                );
                            }
                        }
                        ConnectAction::None => {}
                    }
                }
                if !mutated
                    && self.vpn_sync.in_flight_bg_ops.load(Ordering::SeqCst) > 0
                    && (target_enabled == Some(false)
                        || (target_enabled.is_some()
                            && self
                                .vpn_sync
                                .stale_proxy_unreconciled
                                .load(Ordering::SeqCst)))
                {
                    self.push_authoritative_vpn_to_proxy();
                }
            }
            IpcCommand::SelectVpnServer { id } => {
                let target = id.trim().to_string();
                self.apply_vpn_mutation(|vpn| {
                    if !vpn.servers.iter().any(|s| s.id == target) {
                        return false;
                    }
                    if vpn.active_server_id != target {
                        vpn.port_override = None;
                        vpn.protocol_override = None;
                    }
                    vpn.active_server_id = target;
                    true
                });
            }
            IpcCommand::AddVpnServer {
                name,
                country,
                protocol,
                host,
                port,
                username,
                password,
            } => {
                let Some(clean_host) = sanitize_vpn_host(&host) else {
                    return;
                };
                if port == 0 {
                    return;
                }
                let clean_name: String = name
                    .chars()
                    .filter(|c| !c.is_control())
                    .collect::<String>()
                    .trim()
                    .chars()
                    .take(120)
                    .collect();
                let final_name = if clean_name.is_empty() {
                    format!("{clean_host}:{port}")
                } else {
                    clean_name
                };
                let clean_country = country
                    .chars()
                    .filter(|c| c.is_ascii_alphabetic())
                    .collect::<String>()
                    .to_ascii_uppercase();
                let proto = parse_vpn_server_protocol(&protocol);
                let clean_user = username
                    .map(|u| {
                        u.chars()
                            .filter(|c| !c.is_control())
                            .collect::<String>()
                            .trim()
                            .chars()
                            .take(256)
                            .collect::<String>()
                    })
                    .filter(|u| !u.is_empty());
                let clean_pass = password
                    .map(|p| p.chars().take(512).collect::<String>())
                    .filter(|p| !p.is_empty());
                self.apply_vpn_mutation(|vpn| {
                    let new_id = next_custom_vpn_server_id(&vpn.servers);
                    vpn.servers.push(VpnServer {
                        id: new_id.clone(),
                        name: final_name,
                        country: if clean_country.is_empty() {
                            "VPN".to_string()
                        } else {
                            clean_country.chars().take(6).collect()
                        },
                        protocol: proto,
                        host: clean_host,
                        port,
                        username: clean_user,
                        password: clean_pass,
                        builtin: false,
                    });
                    vpn.port_override = None;
                    vpn.protocol_override = None;
                    vpn.active_server_id = new_id;
                    true
                });
            }
            IpcCommand::RemoveVpnServer { id } => {
                self.apply_vpn_mutation(|vpn| remove_vpn_server_from_config(vpn, &id));
            }
            IpcCommand::SetVpnKillSwitch { enabled } => {
                self.apply_vpn_mutation(|vpn| {
                    if vpn.kill_switch == enabled {
                        return false;
                    }
                    vpn.kill_switch = enabled;
                    true
                });
            }
            IpcCommand::SetDohProvider {
                provider,
                custom_url,
            } => {
                let parsed = DohProvider::from_wire(&provider);
                let explicit_custom = if let Some(raw) = custom_url.as_deref() {
                    if parsed == DohProvider::Custom
                        && !raw.trim().is_empty()
                        && sanitize_doh_url(raw).is_none()
                    {
                        if let Some(proxy) = &self.vpn_proxy {
                            proxy.set_last_error(Some(
                                "Custom DoH URL must use https://".to_string(),
                            ));
                        }
                        self.sync_ui();
                        return;
                    }
                    Some(sanitize_doh_url(raw))
                } else {
                    sanitize_doh_url(&provider).map(Some)
                };
                self.apply_vpn_mutation(|vpn| {
                    let next_custom = explicit_custom
                        .clone()
                        .unwrap_or_else(|| vpn.doh_custom_url.clone());
                    if vpn.doh_provider == parsed && vpn.doh_custom_url == next_custom {
                        return false;
                    }
                    vpn.doh_provider = parsed;
                    vpn.doh_custom_url = next_custom;
                    true
                });
            }
            IpcCommand::SetVpnBypassDomains { domains } => {
                let clean_domains = sanitize_bypass_domains(domains);
                self.apply_vpn_mutation(|vpn| {
                    vpn.bypass_domains = clean_domains;
                    true
                });
            }
            IpcCommand::TestVpnConnection => {
                if let Some(proxy) = &self.vpn_proxy {
                    proxy.probe_active_server();
                } else {
                    self.sync_ui();
                    self.refresh_open_vpn_menu();
                }
            }
            IpcCommand::QuickConnectVpn => {
                if let Some(proxy) = &self.vpn_proxy {
                    spawn_vpn_bg_op(
                        "tpt-vpn-quick-connect",
                        proxy,
                        &self.shield,
                        &self.proxy,
                        self.window.id(),
                        self.vpn_scope_id,
                        &self.vpn_sync,
                        |p| p.quick_connect(),
                    );
                } else {
                    self.apply_vpn_mutation(|vpn| {
                        vpn.enabled = true;
                        if vpn.servers.iter().any(|s| s.id == "direct-doh") {
                            vpn.active_server_id = "direct-doh".to_string();
                        }
                        true
                    });
                }
            }
            IpcCommand::SetNetShieldMode { mode } => {
                self.apply_vpn_mutation(|vpn| {
                    if vpn.netshield == mode {
                        return false;
                    }
                    vpn.netshield = mode;
                    true
                });
            }
            IpcCommand::SetVpnMultihop {
                enabled,
                entry_server_id,
            } => {
                self.apply_vpn_mutation(|vpn| {
                    let next_entry = match entry_server_id.as_deref() {
                        Some(raw) => {
                            let clean = raw.trim();
                            (!clean.is_empty()).then(|| clean.to_string())
                        }
                        None => vpn.entry_server_id.clone(),
                    };
                    if vpn.multihop_enabled == enabled && vpn.entry_server_id == next_entry {
                        return false;
                    }
                    vpn.multihop_enabled = enabled;
                    vpn.entry_server_id = next_entry;
                    true
                });
            }
            IpcCommand::SetVpnProtocolPort { protocol, port } => {
                self.apply_vpn_mutation(|vpn| {
                    let next_proto = (protocol != VpnProtocol::Auto).then_some(protocol);
                    let next_port = port.filter(|&p| p > 0);
                    if vpn.protocol_override == next_proto && vpn.port_override == next_port {
                        return false;
                    }
                    vpn.protocol_override = next_proto;
                    vpn.port_override = next_port;
                    true
                });
            }
            IpcCommand::OptimizeVpnRoute { auto_optimize } => {
                if let Some(val) = auto_optimize {
                    self.apply_vpn_mutation(|vpn| {
                        if vpn.auto_optimize_route == val {
                            return false;
                        }
                        vpn.auto_optimize_route = val;
                        true
                    });
                }
                if auto_optimize != Some(false) {
                    if let Some(proxy) = &self.vpn_proxy {
                        spawn_vpn_bg_op(
                            "tpt-vpn-optimize",
                            proxy,
                            &self.shield,
                            &self.proxy,
                            self.window.id(),
                            self.vpn_scope_id,
                            &self.vpn_sync,
                            |p| p.optimize_route(),
                        );
                    }
                }
            }
            IpcCommand::DiscoverVpnServers => {
                if let Some(proxy) = &self.vpn_proxy {
                    spawn_vpn_bg_op(
                        "tpt-vpn-discover",
                        proxy,
                        &self.shield,
                        &self.proxy,
                        self.window.id(),
                        self.vpn_scope_id,
                        &self.vpn_sync,
                        |p| {
                            let _ = p.discover_local_servers();
                        },
                    );
                }
            }
            IpcCommand::SyncVpnRegions => {
                if let Some(proxy) = &self.vpn_proxy {
                    spawn_vpn_bg_op(
                        "tpt-vpn-sync-regions",
                        proxy,
                        &self.shield,
                        &self.proxy,
                        self.window.id(),
                        self.vpn_scope_id,
                        &self.vpn_sync,
                        |p| {
                            if let Err(err) = p.sync_public_region_servers() {
                                let msg = format!("Region sync failed: {err}");
                                eprintln!("tpt-browser: {msg}");
                                p.set_last_error(Some(msg));
                            }
                        },
                    );
                }
            }
            IpcCommand::SelectVpnRegion { country } => {
                let target = country.trim().to_ascii_uppercase();
                if !target.is_empty() {
                    if let Some(proxy) = &self.vpn_proxy {
                        spawn_vpn_bg_op(
                            "tpt-vpn-select-region",
                            proxy,
                            &self.shield,
                            &self.proxy,
                            self.window.id(),
                            self.vpn_scope_id,
                            &self.vpn_sync,
                            move |p| {
                                if let Err(err) = p.select_region(&target) {
                                    p.set_last_error(Some(err));
                                }
                            },
                        );
                    }
                }
            }
            IpcCommand::ImportVpnServers { raw } => {
                if let Ok(parsed) =
                    parse_and_report_vpn_server_import(&raw, self.vpn_proxy.as_deref())
                {
                    if let Some(proxy) = &self.vpn_proxy {
                        let is_incog = self.is_incognito;
                        let incog_vpn = self.incognito_vpn.clone();
                        let state = Arc::clone(&self.state);
                        let auth_mirror = Arc::clone(&self.vpn_sync.authoritative_mirror);
                        spawn_vpn_bg_op(
                            "tpt-vpn-import",
                            proxy,
                            &self.shield,
                            &self.proxy,
                            self.window.id(),
                            self.vpn_scope_id,
                            &self.vpn_sync,
                            move |p| match p.import_servers(&raw) {
                                Ok(_) => {
                                    if is_incog {
                                        if let Some(lock) = &incog_vpn {
                                            if let Ok(mut vpn) = lock.write() {
                                                merge_imported_vpn_passwords(&mut vpn, &parsed);
                                            }
                                        }
                                    } else if let Ok(mut st) = state.write() {
                                        merge_imported_vpn_passwords(&mut st.vpn, &parsed);
                                    }
                                    if let Ok(mut mirror) = auth_mirror.lock() {
                                        merge_imported_vpn_passwords(&mut mirror, &parsed);
                                    }
                                }
                                Err(err) => {
                                    let msg = format!("Server import failed: {err}");
                                    eprintln!("tpt-browser: {msg}");
                                    p.set_last_error(Some(msg));
                                }
                            },
                        );
                    }
                } else {
                    self.sync_ui();
                    self.refresh_open_vpn_menu();
                }
            }
            IpcCommand::SetSearchEngine { engine } => {
                if self.is_incognito {
                    self.incognito_search_engine = Some(engine);
                } else {
                    self.mutate_persistent_state(true, |st| {
                        if st.search_engine == engine {
                            return false;
                        }
                        st.search_engine = engine;
                        true
                    });
                }
                self.sync_ui();
            }
            IpcCommand::SetRestoreSessionOnStartup { enabled } => {
                self.mutate_persistent_state(true, |st| {
                    if st.restore_session_on_startup == enabled {
                        return false;
                    }
                    st.restore_session_on_startup = enabled;
                    true
                });
                self.sync_ui();
            }
            IpcCommand::SetTabHoverPreviewEnabled { enabled } => {
                self.mutate_persistent_state(true, |st| {
                    if st.tab_hover_preview_enabled == enabled {
                        return false;
                    }
                    st.tab_hover_preview_enabled = enabled;
                    true
                });
                if !enabled {
                    self.hide_tab_hover_popup();
                }
                self.sync_ui();
            }
            IpcCommand::SetDefaultZoomPercent { percent } => {
                let clamped = percent.clamp(50, 200);
                self.mutate_persistent_state(true, |st| {
                    if st.default_zoom_percent == clamped {
                        return false;
                    }
                    st.default_zoom_percent = clamped;
                    true
                });
                self.sync_ui();
            }
            IpcCommand::SetIdleHibernateMinutes {
                minutes,
                mode,
                custom_seconds,
            } => {
                let next_mode = mode.unwrap_or(if minutes == 0 {
                    IdleHibernateMode::Off
                } else {
                    IdleHibernateMode::Custom
                });
                let clamped_mins = minutes.min(1440);
                let next_custom_secs = custom_seconds
                    .map(|s| s.clamp(10, 86400))
                    .or_else(|| {
                        (next_mode == IdleHibernateMode::Custom && clamped_mins > 0)
                            .then(|| clamped_mins.saturating_mul(60).clamp(10, 86400))
                    });
                self.mutate_persistent_state(true, |st| {
                    let mut dirty = false;
                    if st.idle_hibernate_mode != next_mode {
                        st.idle_hibernate_mode = next_mode;
                        dirty = true;
                    }
                    if let Some(secs) = next_custom_secs {
                        if st.idle_hibernate_custom_seconds != secs {
                            st.idle_hibernate_custom_seconds = secs;
                            dirty = true;
                        }
                    }
                    if next_mode == IdleHibernateMode::Custom && clamped_mins > 0 && st.idle_hibernate_minutes != clamped_mins {
                        st.idle_hibernate_minutes = clamped_mins;
                        dirty = true;
                    }
                    dirty
                });
                self.sync_ui();
            }
            IpcCommand::SetStripTrackingParams { enabled } => {
                self.mutate_persistent_state(true, |st| {
                    if st.strip_tracking_params == enabled {
                        return false;
                    }
                    st.strip_tracking_params = enabled;
                    true
                });
                self.sync_ui();
            }
            IpcCommand::SetHttpsOnlyMode { enabled } => {
                self.mutate_persistent_state(true, |st| {
                    if st.https_only_mode == enabled {
                        return false;
                    }
                    st.https_only_mode = enabled;
                    true
                });
                self.sync_ui();
            }
            IpcCommand::SetBlockLocalNetwork { enabled } => {
                self.mutate_persistent_state(true, |st| {
                    if st.block_local_network == enabled {
                        return false;
                    }
                    st.block_local_network = enabled;
                    true
                });
                self.sync_all_webviews_local_network();
                self.sync_ui();
            }
            IpcCommand::SetSmartscreenProtection { enabled } => {
                if self.is_incognito {
                    self.sync_ui();
                    return;
                }
                self.mutate_persistent_state(true, |st| {
                    if st.smartscreen_protection == enabled {
                        return false;
                    }
                    st.smartscreen_protection = enabled;
                    true
                });
                for (tab_id, tab_wv) in &self.content_webviews {
                    let is_internal = self
                        .tabs
                        .tabs()
                        .iter()
                        .find(|t| t.id == *tab_id)
                        .is_some_and(|t| is_internal_url(&t.url));
                    if !is_internal {
                        apply_reputation_checking_to_webview(&tab_wv.webview, enabled);
                    }
                }
                self.sync_ui();
            }
            IpcCommand::SetVpnSyncTimezone { enabled } => {
                if let Some(ref flag) = self.incognito_vpn_sync_timezone {
                    flag.store(enabled, Ordering::Release);
                } else {
                    self.mutate_persistent_state(true, |st| {
                        if st.vpn_sync_timezone == enabled {
                            return false;
                        }
                        st.vpn_sync_timezone = enabled;
                        true
                    });
                }
                self.sync_all_webviews_timezone(true);
                self.sync_ui();
            }
            IpcCommand::SetHomepageUrl { url } => {
                let normalized = BrowserState::normalize_homepage_url(&url);
                self.mutate_persistent_state(true, |st| {
                    if st.homepage_url == normalized {
                        return false;
                    }
                    st.homepage_url = normalized.clone();
                    true
                });
                self.sync_ui();
            }
            IpcCommand::SetOfferSavePasswords { enabled } => {
                self.mutate_persistent_state(true, |st| {
                    if st.offer_save_passwords == enabled {
                        return false;
                    }
                    st.offer_save_passwords = enabled;
                    true
                });
                self.sync_ui();
            }
            IpcCommand::SetSendDnt { enabled } => {
                self.mutate_persistent_state(true, |st| {
                    if st.send_dnt == enabled {
                        return false;
                    }
                    st.send_dnt = enabled;
                    true
                });
                self.sync_ui();
            }
            IpcCommand::SetAskDownloadLocation { enabled } => {
                self.mutate_persistent_state(true, |st| {
                    if st.ask_download_location == enabled {
                        return false;
                    }
                    st.ask_download_location = enabled;
                    true
                });
                self.sync_ui();
            }
            IpcCommand::ResetSettingsToDefaults => {
                self.split_ratio = 0.5;
                self.mutate_persistent_state(true, |st| {
                    st.reset_preferences_to_defaults();
                    true
                });
                if let Ok(st) = self.state.read() {
                    set_shortcut_overrides(&st.shortcut_overrides);
                }
                let force_dark = self.is_force_dark_enabled();
                for (&tab_id, tw) in &self.content_webviews {
                    if let Some(tab) = self.tabs.get_tab(tab_id).filter(|t| is_http_or_https(&t.url)) {
                        set_webview_force_dark(&tw.webview, force_dark && self.is_force_dark_enabled_for_url(&tab.url));
                    }
                }
                self.sync_all_webviews_timezone(true);
                self.sync_all_webviews_local_network();
                self.update_visibility_and_bounds();
                self.sync_ui();
            }
            IpcCommand::ToggleForceDarkForSite { host } => {
                let norm = host.trim().to_ascii_lowercase();
                if !norm.is_empty() && !norm.chars().any(char::is_control) && norm.len() <= 255 {
                    if self.is_incognito {
                        if !self.incognito_force_dark_excluded.remove(&norm) {
                            self.incognito_force_dark_excluded.insert(norm.clone());
                        }
                    } else {
                        self.mutate_persistent_state(true, |st| {
                            if !st.force_dark_excluded_hosts.remove(&norm) {
                                st.force_dark_excluded_hosts.insert(norm.clone());
                            }
                            true
                        });
                    }
                    for (&tab_id, tw) in &self.content_webviews {
                        if let Some(tab) = self.tabs.get_tab(tab_id).filter(|t| is_http_or_https(&t.url)) {
                            set_webview_force_dark(&tw.webview, self.is_force_dark_enabled_for_url(&tab.url));
                        }
                    }
                    self.sync_ui();
                    self.refresh_open_app_menu();
                }
            }
            IpcCommand::SetBlockPopups { enabled } => {
                self.mutate_persistent_state(true, |st| {
                    if st.block_popups == enabled {
                        return false;
                    }
                    st.block_popups = enabled;
                    true
                });
                self.sync_ui();
            }
            IpcCommand::SetShowNewtabRecentTabs { enabled } => {
                self.mutate_persistent_state(true, |st| {
                    let mut changed = false;
                    if st.show_newtab_recent_tabs != enabled {
                        st.show_newtab_recent_tabs = enabled;
                        changed = true;
                    }
                    if st.newtab.set_block_visible("recent_tabs", enabled) {
                        changed = true;
                    }
                    changed
                });
                self.sync_ui();
            }
            IpcCommand::PickNewtabBackground => {
                if !self.is_incognito {
                    let pdir = BrowserState::profile_dir_for(&self.profile_id);
                    self.spawn_file_dialog_outcome(
                        FileDialogAction::PickNewtabBackground,
                        move || {
                            match pick_open_file_dialog(
                                None,
                                "Images, GIFs & Videos (*.png;*.jpg;*.jpeg;*.webp;*.gif;*.bmp;*.mp4;*.webm;*.mov)",
                                "*.png;*.jpg;*.jpeg;*.webp;*.gif;*.bmp;*.mp4;*.webm;*.mov",
                            ) {
                                None => FileDialogOutcome::Canceled,
                                Some(path) => FileDialogOutcome::InstalledNewtabBg(
                                    BrowserState::install_newtab_background(
                                        &pdir,
                                        Path::new(&path),
                                    ),
                                ),
                            }
                        },
                    );
                }
            }
            IpcCommand::SelectNewtabBackground { filename } => {
                if !self.is_incognito {
                    let pdir = BrowserState::profile_dir_for(&self.profile_id);
                    let trimmed = filename.trim().to_string();
                    if BrowserState::resolve_newtab_bg_url(&pdir, &trimmed).is_some() {
                        self.mutate_persistent_state(true, |st| {
                            if !st.newtab.bg_gallery.iter().any(|f| f == &trimmed) {
                                st.newtab.bg_gallery.insert(0, trimmed.clone());
                            }
                            st.newtab.bg_image_file = Some(trimmed.clone());
                            st.newtab.bg_preset = "custom".to_string();
                            st.newtab.bg_pos_x = 50;
                            st.newtab.bg_pos_y = 50;
                            st.newtab.bg_zoom = 100;
                            true
                        });
                        self.sync_ui();
                    }
                }
            }
            IpcCommand::DeleteNewtabBackground { filename } => {
                if !self.is_incognito {
                    let pdir = BrowserState::profile_dir_for(&self.profile_id);
                    let trimmed = filename.trim().to_string();
                    BrowserState::remove_newtab_background_file(&pdir, Some(&trimmed));
                    self.mutate_persistent_state(true, |st| {
                        let before = st.newtab.bg_gallery.len();
                        st.newtab.bg_gallery.retain(|f| f != &trimmed);
                        let was_active = st.newtab.bg_image_file.as_deref() == Some(&trimmed);
                        if was_active {
                            st.newtab.bg_image_file = st.newtab.bg_gallery.first().cloned();
                            if st.newtab.bg_image_file.is_none() && st.newtab.bg_preset == "custom"
                            {
                                st.newtab.bg_preset = "none".to_string();
                            }
                        }
                        was_active || st.newtab.bg_gallery.len() != before
                    });
                    self.sync_ui();
                }
            }
            IpcCommand::ClearNewtabBackground => {
                if !self.is_incognito {
                    self.mutate_persistent_state(true, |st| {
                        let was_custom = st.newtab.bg_preset == "custom";
                        st.newtab.bg_preset = "none".to_string();
                        was_custom
                    });
                    self.sync_ui();
                }
            }
            IpcCommand::UpdateNewtabConfig { config } => {
                if !self.is_incognito {
                    self.mutate_persistent_state(true, |st| {
                        let mut sanitized = config.sanitized(st.newtab.bg_image_file.clone());
                        // Preserve server-managed bg_gallery and dismissed_recent_urls.
                        sanitized.bg_gallery = st.newtab.bg_gallery.clone();
                        if sanitized.dismissed_recent_urls.is_empty()
                            && !st.newtab.dismissed_recent_urls.is_empty()
                        {
                            sanitized.dismissed_recent_urls =
                                st.newtab.dismissed_recent_urls.clone();
                        }
                        let recent_vis = sanitized.is_block_visible("recent_tabs");
                        let changed = st.newtab != sanitized
                            || st.show_newtab_recent_tabs != recent_vis;
                        st.newtab = sanitized;
                        st.show_newtab_recent_tabs = recent_vis;
                        changed
                    });
                    self.sync_ui();
                }
            }
            IpcCommand::RemoveRecentTab { url } => {
                let trimmed = url.trim().to_string();
                if !trimmed.is_empty() {
                    let removed_closed = self.tabs.remove_recently_closed_url(&trimmed);
                    let mut removed_persisted = false;
                    if !self.is_incognito && is_http_or_https(&trimmed) {
                        removed_persisted = self.mutate_persistent_state(true, |st| {
                            if st.newtab.dismissed_recent_urls.iter().any(|u| u == &trimmed) {
                                return false;
                            }
                            if st.newtab.dismissed_recent_urls.len() >= 100 {
                                st.newtab.dismissed_recent_urls.remove(0);
                            }
                            st.newtab.dismissed_recent_urls.push(trimmed.clone());
                            true
                        });
                    }
                    if removed_closed || removed_persisted {
                        self.sync_ui();
                    }
                }
            }
            IpcCommand::ToggleAllowPopupsForSite { host } => {
                let norm = host.trim().to_ascii_lowercase();
                if !norm.is_empty() && !norm.chars().any(char::is_control) && norm.len() <= 255 {
                    if let Some(incog_lock) = &self.incognito_allowed_popup_hosts {
                        if let Ok(mut set) = incog_lock.write() {
                            if !set.remove(&norm) {
                                set.insert(norm);
                            }
                        }
                    } else {
                        self.mutate_persistent_state(true, |st| {
                            if !st.allowed_popup_hosts.remove(&norm) {
                                st.allowed_popup_hosts.insert(norm.clone());
                            }
                            true
                        });
                    }
                    self.sync_ui();
                    self.sync_settings_popup(false);
                }
            }
            IpcCommand::ToggleAllowLocalNetworkForSite { host } => {
                let norm = host.trim().to_ascii_lowercase();
                if !norm.is_empty() && !norm.chars().any(char::is_control) && norm.len() <= 255 {
                    if let Some(incog_lock) = &self.incognito_allowed_local_network_hosts {
                        if let Ok(mut set) = incog_lock.write() {
                            if !set.remove(&norm) {
                                set.insert(norm);
                            }
                        }
                    } else {
                        self.mutate_persistent_state(true, |st| {
                            if !st.allowed_local_network_hosts.remove(&norm) {
                                st.allowed_local_network_hosts.insert(norm.clone());
                            }
                            true
                        });
                    }
                    self.sync_all_webviews_local_network();
                    self.sync_ui();
                    self.sync_settings_popup(false);
                }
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
                if self.is_incognito {
                    return;
                }
                self.mutate_persistent_state(true, |st| st.clear_history());
                self.sync_ui();
            }
            IpcCommand::ClearBrowsingData => {
                self.clear_browsing_data();
            }
            IpcCommand::DeleteHistoryItem { url } => {
                if self.is_incognito {
                    return;
                }
                self.mutate_persistent_state(true, |st| st.delete_history_entry(&url));
                self.sync_ui();
            }
            IpcCommand::SetHistoryAutoDelete { policy } => {
                if self.is_incognito {
                    return;
                }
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
                if resume_download_op(id) {
                    return;
                }
                if let Some(entry) = self.download_entry_by_id(id) {
                    if matches!(entry.state, DownloadState::Paused | DownloadState::Interrupted)
                        && entry.can_resume
                        && is_http_or_https(&entry.url)
                        && !entry.path.is_empty()
                    {
                        let proxy_url = self
                            .vpn_proxy
                            .as_ref()
                            .map(|p| p.proxy_url_with_auth());
                        let block_local_network = self
                            .state
                            .read()
                            .map(|s| s.block_local_network)
                            .unwrap_or(true);
                        let _ = start_resumed_http_download(
                            entry,
                            self.window.id(),
                            self.proxy.clone(),
                            proxy_url,
                            block_local_network,
                        );
                    }
                }
            }
            IpcCommand::CancelDownload { id } => {
                if let Some(mut entry) = self.download_entry_by_id(id) {
                    if !cancel_download_op(id)
                        && (matches!(entry.state, DownloadState::InProgress | DownloadState::Paused)
                            || (entry.state == DownloadState::Interrupted && entry.can_resume))
                    {
                        if !entry.path.is_empty() {
                            let _ = std::fs::remove_file(download_part_path(Path::new(&entry.path)));
                        }
                        entry.state = DownloadState::Canceled;
                        entry.can_resume = false;
                        entry.speed_bytes_per_sec = 0;
                        remove_download_op(id);
                        self.release_detached_download_webview(id);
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
            IpcCommand::FindInPage {
                query,
                forward,
                step,
                close,
            } => {
                self.handle_find_in_page(query, forward, step, close);
            }
            IpcCommand::ZoomIn => self.apply_zoom_action("zoom_in"),
            IpcCommand::ZoomOut => self.apply_zoom_action("zoom_out"),
            IpcCommand::ZoomReset => self.apply_zoom_action("zoom_reset"),
            IpcCommand::ToggleFullscreen => self.set_fullscreen(!self.is_fullscreen),
            IpcCommand::PrintPage => self.handle_shortcut("print_page"),
            IpcCommand::SavePageAs => self.handle_shortcut("save_page_as"),
            IpcCommand::TakeScreenshot => self.handle_shortcut("take_screenshot"),
            IpcCommand::ViewPageSource => self.handle_shortcut("view_source"),
            IpcCommand::ToggleDevtools => self.handle_shortcut("toggle_devtools"),
            IpcCommand::OpenFindBar => self.handle_shortcut("find_in_page"),
            IpcCommand::CopyText { text } => {
                if !text.is_empty() {
                    let _ = set_clipboard_text(&text);
                }
            }
            IpcCommand::TranslatePage { url } => {
                let target = url
                    .filter(|u| !u.trim().is_empty())
                    .or_else(|| self.tabs.active_tab().map(|t| t.url.clone()))
                    .unwrap_or_default();
                if let Some(t_url) = build_google_translate_url(&target) {
                    self.open_url_in_new_tab(&t_url);
                }
            }
            IpcCommand::TranslateTextNewTab { text } => {
                if let Some(t_url) = build_google_translate_text_url(&text) {
                    self.open_url_in_new_tab(&t_url);
                }
            }
            IpcCommand::SearchTextNewTab { query } => {
                if let Some(s_url) = build_search_url_with_engine(&query, self.search_engine()) {
                    self.open_url_in_new_tab(&s_url);
                }
            }
            IpcCommand::ShowQrCode { url } => {
                self.show_qr_code_popup(event_loop_target, &url);
            }
            IpcCommand::ExecPageContextCommand {
                command_id,
                fallback,
            } => {
                let last_ctx = self.last_page_context_menu.take();
                let seq_before = get_clipboard_sequence_number();
                let completed = if command_id >= 0 {
                    complete_pending_page_context_menu(Some(command_id))
                } else {
                    cancel_pending_page_context_menu();
                    false
                };
                self.hide_bookmark_popup_inner(false, false);
                self.focus_active_content();
                if fallback.as_deref() == Some("copy_image") {
                    if let Some(ctx) = last_ctx {
                        if let Some(tw) = self.content_webviews.get(&ctx.tab_id) {
                            copy_webview_image_at_point(
                                &tw.webview,
                                ctx.x_px,
                                ctx.y_px,
                                ctx.source_uri,
                                completed.then_some(seq_before),
                            );
                        }
                    }
                } else if fallback.as_deref() == Some("inspect") {
                    let active_id = self.tabs.active_tab_id();
                    if let Some(dt_hwnd) = self.docked_devtools_hwnd.get() {
                        if self.docked_devtools_tab_id.get() != Some(active_id) {
                            release_claimed_devtools_hwnd(dt_hwnd);
                            self.docked_devtools_hwnd.set(None);
                            self.docked_devtools_tab_id.set(None);
                            self.devtools_hidden_by_host.set(false);
                            self.devtools_watcher_active.store(false, Ordering::Release);
                            if is_valid_window(dt_hwnd) {
                                close_hwnd(dt_hwnd);
                            }
                        }
                    }
                    if !completed {
                        let already_open = self
                            .docked_devtools_hwnd
                            .get()
                            .is_some_and(is_valid_window);
                        if !already_open
                            && self
                                .tabs
                                .get_tab(active_id)
                                .is_some_and(|t| !is_internal_url(&t.url))
                        {
                            if let Some(tw) = self.content_webviews.get(&active_id) {
                                self.docked_devtools_tab_id.set(Some(active_id));
                                tw.webview.open_devtools();
                                self.start_devtools_dock_watcher();
                            }
                        }
                    } else {
                        self.docked_devtools_tab_id.set(Some(active_id));
                        self.start_devtools_dock_watcher();
                    }
                } else if !completed {
                    match fallback.as_deref() {
                        Some("save_as") => self.handle_shortcut("save_page_as"),
                        Some("print") => self.handle_shortcut("print_page"),
                        Some("open_image_new_tab") => {
                            if let Some(ctx) = last_ctx {
                                if let Some(tw) = self.content_webviews.get(&ctx.tab_id) {
                                    open_webview_image_in_new_tab_at_point(
                                        &tw.webview,
                                        ctx.x_px,
                                        ctx.y_px,
                                        ctx.source_uri,
                                        self.window.id(),
                                        ctx.tab_id,
                                        self.proxy.clone(),
                                    );
                                }
                            }
                        }
                        Some(act) if act.starts_with("media_") => {
                            if let Some(ctx) = last_ctx {
                                if let Some(tw) = self.content_webviews.get(&ctx.tab_id) {
                                    run_webview_media_action_at_point(
                                        &tw.webview,
                                        ctx.x_px,
                                        ctx.y_px,
                                        act,
                                    );
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            IpcCommand::ToggleReaderMode => self.toggle_reader_mode(),
            IpcCommand::ToggleForceDarkMode => self.toggle_force_dark_mode(),
            IpcCommand::ImportBookmarks => {
                if !self.is_incognito {
                    self.spawn_file_dialog(FileDialogAction::ImportBookmarks, |owner| {
                        pick_open_file_dialog(
                            owner,
                            "Bookmarks (*.html;*.htm;Bookmarks;*.json)",
                            "*.html;*.htm;*.json;Bookmarks",
                        )
                    });
                }
            }
            IpcCommand::ImportFromBrowser {
                source_id,
                import_bookmarks,
                import_settings,
            } => {
                if self.is_incognito || self.browser_import_in_flight {
                    return;
                }
                let browsers = self
                    .detected_browsers
                    .get_or_init(detect_installed_browsers);
                let Some(profile) = browsers.iter().find(|p| p.id == source_id).cloned() else {
                    self.data_transfer_status =
                        Some("Selected browser profile is no longer available.".to_string());
                    self.sync_internal_ui();
                    return;
                };
                if !import_bookmarks && !import_settings {
                    self.data_transfer_status =
                        Some("Select at least one item to import.".to_string());
                    self.sync_internal_ui();
                    return;
                }
                let source_label = format!("{} ({})", profile.browser, profile.profile_name);
                let proxy = self.proxy.clone();
                let window_id = self.window.id();
                self.browser_import_in_flight = true;
                self.data_transfer_status = Some(format!("Importing from {source_label}..."));
                self.sync_internal_ui();
                let spawned = std::thread::Builder::new()
                    .name("tpt-browser-import".to_string())
                    .spawn(move || {
                        let mut errors: Vec<String> = Vec::new();
                        let bm_raw = if import_bookmarks {
                            match profile.bookmarks_path.as_deref() {
                                Some(path) => match path
                                    .to_str()
                                    .ok_or_else(|| "invalid UTF-8 path".to_string())
                                    .and_then(|p| read_bounded_import_file(p, MAX_IMPORT_FILE_BYTES))
                                {
                                    Ok(raw) => Some(raw),
                                    Err(e) => {
                                        errors.push(format!("bookmarks: {e}"));
                                        None
                                    }
                                },
                                None => None,
                            }
                        } else {
                            None
                        };
                        let prefs_raw = if import_settings {
                            match profile.preferences_path.as_deref() {
                                Some(path) => match path
                                    .to_str()
                                    .ok_or_else(|| "invalid UTF-8 path".to_string())
                                    .and_then(|p| read_bounded_import_file(p, MAX_IMPORT_FILE_BYTES))
                                {
                                    Ok(raw) => Some(raw),
                                    Err(e) => {
                                        errors.push(format!("settings: {e}"));
                                        None
                                    }
                                },
                                None => None,
                            }
                        } else {
                            None
                        };
                        let _ = proxy.send_event(UserEvent::Window {
                            window_id,
                            kind: WindowEventKind::BrowserImportLoaded {
                                source_label,
                                bm_raw,
                                prefs_raw,
                                errors,
                            },
                        });
                    });
                if spawned.is_err() {
                    self.browser_import_in_flight = false;
                    self.data_transfer_status = Some("Import failed: could not start background reader.".to_string());
                    self.sync_internal_ui();
                }
            }
            IpcCommand::ExportBookmarks => {
                self.spawn_file_dialog(FileDialogAction::ExportBookmarks, |owner| {
                    pick_save_file_dialog(
                        owner,
                        "tpt-bookmarks.html",
                        "HTML Bookmarks (*.html)",
                        "*.html",
                    )
                });
            }
            IpcCommand::ImportPasswordsCsv => {
                if !self.is_incognito {
                    self.spawn_file_dialog(FileDialogAction::ImportPasswordsCsv, |owner| {
                        pick_open_file_dialog(owner, "Passwords CSV (*.csv)", "*.csv")
                    });
                }
            }
            IpcCommand::ExportPasswordsCsv => {
                if !self.is_incognito {
                    self.spawn_file_dialog(FileDialogAction::ExportPasswordsCsv, |owner| {
                        pick_save_file_dialog(
                            owner,
                            "tpt-passwords.csv",
                            "Passwords CSV (*.csv)",
                            "*.csv",
                        )
                    });
                }
            }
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
            IpcCommand::StopLoading => {
                let active_id = self.tabs.active_tab_id();
                if let Some(tw) = self.content_webviews.get(&active_id) {
                    let _ = stop_webview_loading(&tw.webview);
                }
                self.tabs.set_loading(active_id, false);
                self.sync_chrome_ui();
            }
            IpcCommand::WindowMinimize => self.window.set_minimized(true),
            IpcCommand::WindowMaximize => {
                self.window.set_maximized(!self.window.is_maximized());
            }
            IpcCommand::WindowRestore => {
                self.window.set_minimized(false);
                self.window.set_maximized(false);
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
            IpcCommand::DragTabWindow { grab_offset_x } => {
                let _ = self.proxy.send_event(UserEvent::StartFloatingTabDrag {
                    window_id: self.window.id(),
                    grab_offset_x: grab_offset_x
                        .filter(|v| v.is_finite())
                        .unwrap_or(90.0)
                        .clamp(24.0, 220.0),
                });
            }
            IpcCommand::OpenBackgroundTab { url, activate } => {
                if source_tab_id.is_some() {
                    if source_tab_id != Some(self.tabs.active_tab_id()) {
                        return;
                    }
                    if self
                        .last_content_bg_tab_at
                        .is_some_and(|t| t.elapsed() < Duration::from_millis(80))
                    {
                        return;
                    }
                    self.last_content_bg_tab_at = Some(Instant::now());
                }
                let source_tab_url = source_tab_id
                    .and_then(|id| self.tabs.get_tab(id))
                    .map(|t| t.url.as_str());
                let source_is_file = source_tab_url.is_some_and(is_file_url);
                let source_is_extension = source_tab_url.is_some_and(is_extension_url);
                if !is_http_or_https(&url)
                    && !(source_is_file && is_file_url(&url))
                    && !(source_is_extension && is_extension_url(&url))
                {
                    return;
                }
                let tab_host = source_tab_id
                    .and_then(|id| self.tabs.get_tab(id))
                    .and_then(|t| extract_host(&t.url));
                let blocked = if is_extension_url(&url) {
                    false
                } else {
                    with_disabled_shield_hosts(
                        &self.state,
                        self.incognito_disabled_shield.as_ref(),
                        |disabled| {
                            self.shield
                                .should_block_navigation(&url, tab_host.as_deref(), disabled)
                        },
                    )
                    .unwrap_or(false)
                };
                if blocked {
                    let tid = source_tab_id.unwrap_or_else(|| self.tabs.active_tab_id());
                    self.tabs.record_blocked(tid, 1);
                    self.sync_ui();
                    return;
                }
                let mut target_url = if is_extension_url(&url) || !self.strip_tracking_params() {
                    url
                } else {
                    clean_tracking_url(&url)
                };
                if self.https_only_mode() {
                    if let Some(upgraded) = upgrade_http_to_https_if_eligible(&target_url) {
                        target_url = upgraded;
                    }
                }
                if is_http_or_https(&target_url)
                    || (source_is_file && is_file_url(&target_url))
                    || (source_is_extension && is_extension_url(&target_url))
                {
                    let after_id = source_tab_id.unwrap_or_else(|| self.tabs.active_tab_id());
                    if activate {
                        let new_id = self.tabs.new_tab_after(after_id, &target_url);
                        self.sync_ui();
                        self.spawn_or_rebuild_tab_webview(new_id);
                        self.update_visibility_and_bounds();
                        self.focus_active_content();
                    } else {
                        let new_id = self.tabs.new_background_tab_after(after_id, &target_url);
                        self.sync_ui();
                        self.spawn_or_rebuild_tab_webview(new_id);
                        self.update_visibility_and_bounds();
                    }
                    self.persist_session_tabs();
                    self.sync_ui();
                }
            }
            IpcCommand::SetFullscreen { fullscreen } => {
                if source_tab_id.is_some() && source_tab_id != Some(self.tabs.active_tab_id()) {
                    return;
                }
                if source_tab_id.is_none() {
                    self.set_fullscreen(fullscreen);
                } else {
                    self.set_html_fullscreen(fullscreen);
                }
            }
            IpcCommand::Shortcut { action } => match action.as_str() {
                "tab_search" => self.open_floating_tool_popup(event_loop_target, "tab_search"),
                "task_manager" => self.open_floating_tool_popup(event_loop_target, "task_manager"),
                _ => self.handle_shortcut(&action),
            },
            IpcCommand::PageMeta { title, url } => {
                if let Some(tab_id) = source_tab_id {
                    let Some(current_tab_url) = self.tabs.get_tab(tab_id).map(|t| t.url.clone())
                    else {
                        return;
                    };
                    let (title_opt, url_opt) = validate_page_meta_update_with_options(
                        &current_tab_url,
                        &url,
                        &title,
                        self.strip_tracking_params(),
                    );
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
            IpcCommand::ShowTabHover { tab_id, x, y, width } => {
                self.show_tab_hover_popup(event_loop_target, tab_id, x, y, width);
            }
            IpcCommand::HideTabHover => self.hide_tab_hover_popup(),
            IpcCommand::OmniboxQuery {
                query,
                x,
                y,
                width,
            } => {
                self.show_omnibox_popup(event_loop_target, &query, x, y, width);
            }
            IpcCommand::CloseOmnibox => self.hide_omnibox_popup(),
            IpcCommand::OmniboxKey { key } => {
                if let Some(popup) = &self.omnibox_popup {
                    if popup.visible || popup.pending_show {
                        if let Ok(key_json) = serde_json::to_string(&key) {
                            let escaped = Self::escape_script_json(&key_json);
                            let js = format!(
                                "window.__veloOmniboxKey && window.__veloOmniboxKey({escaped});"
                            );
                            let _ = popup.webview.evaluate_script(&js);
                        }
                    }
                }
            }
            IpcCommand::TabHoverPopupReady
            | IpcCommand::ResizeTabHoverPopup { .. }
            | IpcCommand::OmniboxPopupReady
            | IpcCommand::ResizeOmniboxPopup { .. }
            | IpcCommand::OmniboxSelect { .. }
            | IpcCommand::OmniboxFill { .. }
            | IpcCommand::ResizeExtensionPopup { .. }
            | IpcCommand::CloseExtensionPopup => {}
        }
    }

    fn toggle_mute_tab(&mut self, tab_id: u64) {
        let Some(new_muted) = self.tabs.toggle_mute(tab_id) else {
            return;
        };
        if let Some(tw) = self.content_webviews.get(&tab_id) {
            let _ = set_webview_muted(&tw.webview, new_muted);
        }
        self.persist_session_tabs();
        self.sync_chrome_ui();
        self.refresh_open_volume_menu();
    }

    fn set_tab_volume(&mut self, tab_id: u64, volume: u8) {
        let Some(vol) = self.tabs.set_volume(tab_id, volume) else {
            return;
        };
        let was_muted = self.tabs.get_tab(tab_id).is_some_and(|t| t.muted);
        let want_muted = vol == 0;
        if was_muted != want_muted {
            self.tabs.set_audio_state(tab_id, None, Some(want_muted));
            if let Some(tw) = self.content_webviews.get(&tab_id) {
                let _ = set_webview_muted(&tw.webview, want_muted);
            }
        }
        if let Some(tw) = self.content_webviews.get(&tab_id) {
            let _ = set_webview_volume(&tw.webview, vol);
        }
        self.persist_session_tabs();
        self.sync_chrome_ui();
        self.refresh_open_volume_menu();
    }

    fn reset_all_tab_volumes(&mut self) {
        let ids: Vec<u64> = self.tabs.tabs().iter().map(|t| t.id).collect();
        for id in ids {
            self.tabs.set_volume(id, 100);
            self.tabs.set_audio_state(id, None, Some(false));
            if let Some(tw) = self.content_webviews.get(&id) {
                let _ = set_webview_muted(&tw.webview, false);
                let _ = set_webview_volume(&tw.webview, 100);
            }
        }
        self.persist_session_tabs();
        self.sync_chrome_ui();
        self.refresh_open_volume_menu();
    }

    fn is_force_dark_enabled(&self) -> bool {
        if self.is_incognito {
            self.incognito_force_dark_mode
        } else {
            self.state
                .read()
                .map(|s| s.force_dark_mode)
                .unwrap_or(false)
        }
    }

    fn is_force_dark_enabled_for_url(&self, url: &str) -> bool {
        if !self.is_force_dark_enabled() || !is_http_or_https(url) {
            return false;
        }
        let Some(host) = extract_host(url) else {
            return true;
        };
        let key = host.to_ascii_lowercase();
        if self.is_incognito {
            return !self.incognito_force_dark_excluded.contains(&key);
        }
        !self
            .state
            .read()
            .map(|s| s.force_dark_excluded_hosts.contains(&key))
            .unwrap_or(false)
    }

    fn open_floating_tool_popup(
        &mut self,
        target_loop: &EventLoopWindowTarget<UserEvent>,
        mode: &str,
    ) {
        let (cw_px, _) = client_size_px(&self.window);
        let scale = self.window.scale_factor();
        let x_log = ((cw_px as f64 / scale) - 12.0).max(12.0);
        let y_log = if self.is_fullscreen { 12.0 } else { 82.0 };
        self.show_bookmark_popup(target_loop, mode, None, None, x_log, y_log);
    }

    fn active_vpn_timezone_override(&self) -> Option<&'static str> {
        let sync_tz = if let Some(ref flag) = self.incognito_vpn_sync_timezone {
            flag.load(Ordering::Acquire)
        } else {
            self.state
                .read()
                .map(|s| s.vpn_sync_timezone)
                .unwrap_or(true)
        };
        if !sync_tz {
            return None;
        }
        let snap = self.vpn_status_snapshot();
        if !snap.enabled {
            return None;
        }
        let srv = snap
            .servers
            .iter()
            .find(|s| s.id == snap.active_server_id)?;
        timezone_for_vpn_country(&srv.country)
    }

    fn effective_timezone_override_for_url(
        &self,
        vpn_tz: Option<&'static str>,
        url: &str,
    ) -> Option<&'static str> {
        if vpn_tz.is_some() {
            return vpn_tz;
        }
        if self.fingerprint_protection() == FingerprintProtection::Resist
            && self.is_shield_enabled_for_url(url)
            && !ShieldEngine::is_auth_exempt_host(extract_host(url).as_deref())
        {
            return Some("UTC");
        }
        None
    }

    fn sync_all_webviews_timezone(&self, force: bool) {
        let tz = self.active_vpn_timezone_override();
        if !force && self.last_applied_vpn_tz.get() == tz {
            return;
        }
        self.last_applied_vpn_tz.set(tz);
        for (&tab_id, tw) in &self.content_webviews {
            if let Some(tab) = self
                .tabs
                .get_tab(tab_id)
                .filter(|t| is_http_or_https(&t.url))
            {
                let effective = self.effective_timezone_override_for_url(tz, &tab.url);
                set_webview_timezone_override(&tw.webview, effective);
            }
        }
    }

    fn toggle_force_dark_mode(&mut self) {
        let next = if self.is_incognito {
            self.incognito_force_dark_mode = !self.incognito_force_dark_mode;
            self.incognito_force_dark_mode
        } else {
            let mut val = false;
            self.mutate_persistent_state(true, |st| {
                st.force_dark_mode = !st.force_dark_mode;
                val = st.force_dark_mode;
                true
            });
            val
        };
        for (&tab_id, tw) in &self.content_webviews {
            if let Some(tab) = self.tabs.get_tab(tab_id).filter(|t| is_http_or_https(&t.url)) {
                set_webview_force_dark(&tw.webview, next && self.is_force_dark_enabled_for_url(&tab.url));
            }
        }
        self.sync_ui();
    }

    fn toggle_reader_mode(&self) {
        let Some(tab) = self.tabs.active_tab() else {
            return;
        };
        if !is_http_or_https(&tab.url) {
            return;
        }
        let script = r#"
(function() {
  const HOST_ID = '__tpt_reader_overlay';
  const existing = document.getElementById(HOST_ID);
  const closeReader = () => {
    const el = document.getElementById(HOST_ID);
    if (el) el.remove();
    if (document.documentElement.dataset.tptPrevOverflow !== undefined) {
      document.documentElement.style.overflow = document.documentElement.dataset.tptPrevOverflow;
      delete document.documentElement.dataset.tptPrevOverflow;
    }
  };
  if (existing) {
    closeReader();
    return;
  }
  const pickSource = () => {
    const direct = document.querySelector('article, main, [role="main"]');
    if (direct && (direct.innerText || '').trim().length >= 200) return direct;
    let best = document.body;
    let bestScore = 0;
    const candidates = document.querySelectorAll('article, main, section, div');
    for (let i = 0; i < candidates.length && i < 250; i++) {
      const c = candidates[i];
      if (!c || c.closest('nav, header, footer, aside')) continue;
      const pCount = c.querySelectorAll('p').length;
      const textLen = (c.innerText || '').trim().length;
      const score = textLen + pCount * 120;
      if (score > bestScore && textLen >= 200) {
        bestScore = score;
        best = c;
      }
    }
    return best || document.body;
  };
  const ALLOWED = new Set(['H1','H2','H3','H4','H5','H6','P','UL','OL','LI','BLOCKQUOTE','PRE','CODE','STRONG','B','EM','I','A','IMG','FIGURE','FIGCAPTION','HR','BR','TABLE','THEAD','TBODY','TR','TH','TD']);
  const SKIP = new Set(['SCRIPT','STYLE','NOSCRIPT','IFRAME','NAV','HEADER','FOOTER','ASIDE','BUTTON','FORM','INPUT','SELECT','TEXTAREA','SVG']);
  const sanitizeClone = (node, depth) => {
    if (!node || depth > 24) return null;
    if (node.nodeType === 3) {
      return document.createTextNode(node.nodeValue || '');
    }
    if (node.nodeType !== 1) return null;
    const tag = node.tagName.toUpperCase();
    if (SKIP.has(tag)) return null;
    const outTag = ALLOWED.has(tag) ? tag.toLowerCase() : 'div';
    const out = document.createElement(outTag);
    if (outTag === 'a') {
      const href = node.getAttribute('href') || '';
      if (/^https?:\/\//i.test(href)) {
        out.setAttribute('href', href);
        out.setAttribute('target', '_blank');
        out.setAttribute('rel', 'noopener noreferrer');
      }
    } else if (outTag === 'img') {
      const src = node.currentSrc || node.getAttribute('src') || '';
      if (/^(https?:\/\/|data:image\/)/i.test(src)) {
        out.setAttribute('src', src);
        out.setAttribute('alt', node.getAttribute('alt') || '');
      } else {
        return null;
      }
    }
    for (let c = node.firstChild; c; c = c.nextSibling) {
      const cleanChild = sanitizeClone(c, depth + 1);
      if (cleanChild) out.appendChild(cleanChild);
    }
    return out;
  };

  document.documentElement.dataset.tptPrevOverflow = document.documentElement.style.overflow || '';
  document.documentElement.style.overflow = 'hidden';

  const host = document.createElement('div');
  host.id = HOST_ID;
  host.style.cssText = 'position:fixed;inset:0;z-index:2147483647;';
  const shadow = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = `
    :host { all: initial; }
    .wrap { position:fixed; inset:0; overflow-y:auto; background:#141518; color:#e6e8ec; font-family:Georgia,"Segoe UI",serif; transition:background .15s,color .15s; }
    .wrap[data-theme="sepia"] { background:#f4ecd8; color:#3b2f1e; }
    .wrap[data-theme="light"] { background:#fafafa; color:#1f2328; }
    .bar { position:sticky; top:0; z-index:2; display:flex; align-items:center; justify-content:space-between; gap:8px; padding:10px 20px; background:rgba(20,21,24,.92); backdrop-filter:blur(8px); border-bottom:1px solid rgba(128,128,128,.22); font-family:"Segoe UI",system-ui,sans-serif; font-size:13px; }
    .wrap[data-theme="sepia"] .bar { background:rgba(244,236,216,.94); }
    .wrap[data-theme="light"] .bar { background:rgba(250,250,250,.94); }
    .grp { display:flex; align-items:center; gap:6px; }
    button { border:1px solid rgba(128,128,128,.35); background:transparent; color:inherit; border-radius:7px; padding:4px 10px; font-size:12px; cursor:pointer; }
    button:hover { background:rgba(128,128,128,.16); }
    button.active { border-color:#38bdf8; color:#38bdf8; }
    article.reader-body { max-width:720px; margin:28px auto 72px; padding:0 24px; line-height:1.72; font-size:18px; }
    article.reader-body h1 { font-size:1.85em; line-height:1.25; margin:0 0 12px; }
    article.reader-body h2, article.reader-body h3 { margin:1.3em 0 .5em; line-height:1.3; }
    article.reader-body p { margin:0 0 1em; }
    article.reader-body img { max-width:100%; height:auto; border-radius:8px; margin:12px 0; }
    article.reader-body a { color:#38bdf8; }
    article.reader-body pre { overflow-x:auto; padding:12px; border-radius:8px; background:rgba(128,128,128,.15); font-size:.86em; }
    article.reader-body blockquote { border-left:3px solid #38bdf8; margin:1em 0; padding:4px 14px; opacity:.9; }
    .meta { opacity:.65; font-size:13px; margin-bottom:22px; font-family:"Segoe UI",system-ui,sans-serif; }
  `;
  const wrap = document.createElement('div');
  wrap.className = 'wrap';
  wrap.dataset.theme = 'dark';

  const bar = document.createElement('div');
  bar.className = 'bar';
  const left = document.createElement('div');
  left.className = 'grp';
  left.textContent = 'Reader Mode';
  const right = document.createElement('div');
  right.className = 'grp';

  let fontSize = 18;
  const article = document.createElement('article');
  article.className = 'reader-body';

  const btnDec = document.createElement('button');
  btnDec.textContent = 'A-';
  btnDec.onclick = () => { fontSize = Math.max(13, fontSize - 2); article.style.fontSize = fontSize + 'px'; };
  const btnInc = document.createElement('button');
  btnInc.textContent = 'A+';
  btnInc.onclick = () => { fontSize = Math.min(28, fontSize + 2); article.style.fontSize = fontSize + 'px'; };

  const themeBtns = [];
  ['dark', 'sepia', 'light'].forEach((t) => {
    const b = document.createElement('button');
    b.textContent = t[0].toUpperCase() + t.slice(1);
    if (t === 'dark') b.classList.add('active');
    b.onclick = () => {
      wrap.dataset.theme = t;
      themeBtns.forEach((x) => x.classList.toggle('active', x === b));
    };
    themeBtns.push(b);
    right.appendChild(b);
  });

  const btnPrint = document.createElement('button');
  btnPrint.textContent = 'Print';
  btnPrint.onclick = () => window.print();
  const btnClose = document.createElement('button');
  btnClose.textContent = 'Close';
  btnClose.onclick = closeReader;

  right.prepend(btnInc);
  right.prepend(btnDec);
  right.appendChild(btnPrint);
  right.appendChild(btnClose);
  bar.appendChild(left);
  bar.appendChild(right);

  const h1 = document.createElement('h1');
  h1.textContent = document.title || location.hostname;
  const meta = document.createElement('div');
  meta.className = 'meta';
  meta.textContent = location.hostname;
  article.appendChild(h1);
  article.appendChild(meta);
  const cleaned = sanitizeClone(pickSource(), 0);
  if (cleaned) article.appendChild(cleaned);

  wrap.appendChild(bar);
  wrap.appendChild(article);
  shadow.appendChild(style);
  shadow.appendChild(wrap);
  document.documentElement.appendChild(host);

  const onKey = (e) => {
    if (e.key === 'Escape') {
      closeReader();
      window.removeEventListener('keydown', onKey, true);
    }
  };
  window.addEventListener('keydown', onKey, true);
})();
"#;
        self.eval_on_active(script);
    }

    fn set_split_ratio(&mut self, ratio: f64) {
        if !ratio.is_finite() {
            return;
        }
        let clamped = ratio.clamp(0.2, 0.8);
        self.split_ratio = clamped;
        self.mutate_persistent_state(false, |st| {
            if (st.split_ratio - clamped).abs() < 0.001 {
                return false;
            }
            st.split_ratio = clamped;
            true
        });
        self.update_visibility_and_bounds();
        self.sync_chrome_ui();
    }

    fn handle_credential_submitted(
        &mut self,
        source_tab_id: Option<u64>,
        raw_origin: String,
        username: String,
        password: String,
        event_loop_target: &EventLoopWindowTarget<UserEvent>,
    ) {
        if self.is_incognito || password.is_empty() {
            return;
        }
        if !self.state.read().map(|s| s.offer_save_passwords).unwrap_or(true) {
            return;
        }
        let Some(tab_id) = source_tab_id else {
            return;
        };
        if tab_id != self.tabs.active_tab_id() {
            return;
        }
        let Some(origin) = normalize_credential_origin(&raw_origin) else {
            return;
        };
        let tab_url = self
            .tabs
            .get_tab(tab_id)
            .map(|t| t.url.clone())
            .unwrap_or_default();
        if normalize_credential_origin(&tab_url).as_deref() != Some(origin.as_str()) {
            return;
        }
        let clean_user: String = username
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .trim()
            .chars()
            .take(512)
            .collect();
        let (already_exact, is_update) = self
            .state
            .read()
            .map(|st| {
                let matches = st.credentials_for_origin(&origin);
                let exact = matches.iter().any(|c| {
                    c.username == clean_user
                        && st
                            .decrypt_credential(c.id)
                            .is_ok_and(|pw| pw == password)
                });
                let upd = matches.iter().any(|c| c.username == clean_user);
                (exact, upd)
            })
            .unwrap_or((false, false));
        if already_exact {
            return;
        }
        let host = extract_host(&origin).unwrap_or_else(|| origin.clone());
        self.pending_credential = Some(PendingCredential {
            origin,
            host,
            username: clean_user,
            password,
            is_update,
        });
        self.sync_chrome_ui();
        let (w, _) = client_size_px(&self.window);
        let scale = self.window.scale_factor().max(0.5);
        let anchor_x = ((w as f64) / scale - 110.0).max(80.0);
        let anchor_y = 44.0;
        self.show_bookmark_popup(
            event_loop_target,
            "password_prompt",
            None,
            None,
            anchor_x,
            anchor_y,
        );
    }

    fn autofill_credential(&self, id: u64) {
        if self.is_incognito {
            return;
        }
        let active_id = self.tabs.active_tab_id();
        let Some(active_tab) = self.tabs.active_tab() else {
            return;
        };
        let Some(active_origin) = normalize_credential_origin(&active_tab.url) else {
            return;
        };
        let Ok(st) = self.state.read() else {
            return;
        };
        let Some(cred) = st.credentials.iter().find(|c| c.id == id) else {
            return;
        };
        if cred.origin != active_origin {
            return;
        }
        let Ok(password) = st.decrypt_credential(id) else {
            return;
        };
        let Some(tw) = self.content_webviews.get(&active_id) else {
            return;
        };
        let (Ok(origin_raw), Ok(user_raw), Ok(pass_raw)) = (
            serde_json::to_string(&cred.origin),
            serde_json::to_string(&cred.username),
            serde_json::to_string(&password),
        ) else {
            return;
        };
        let origin_js = Self::escape_script_json(&origin_raw);
        let user_js = Self::escape_script_json(&user_raw);
        let pass_js = Self::escape_script_json(&pass_raw);
        let script = format!(
            r#"(function(){{
                if (window.location.origin !== {origin_js}) return;
                const setVal = (el, val) => {{
                    if (!el) return;
                    const proto = Object.getPrototypeOf(el);
                    const desc = Object.getOwnPropertyDescriptor(proto, 'value');
                    if (desc && desc.set) desc.set.call(el, val); else el.value = val;
                    el.dispatchEvent(new Event('input', {{ bubbles: true }}));
                    el.dispatchEvent(new Event('change', {{ bubbles: true }}));
                }};
                const vis = (el) => {{
                    if (!el || el.disabled || el.type === 'hidden') return false;
                    const r = el.getBoundingClientRect();
                    return r.width > 0 && r.height > 0;
                }};
                const pws = Array.from(document.querySelectorAll('input[type="password"]')).filter(vis);
                const pw = pws[0] || null;
                const scope = (pw && pw.form) || document;
                const inputs = Array.from(scope.querySelectorAll('input'));
                const pwIdx = pw ? inputs.indexOf(pw) : inputs.length;
                let userEl = null;
                for (let i = (pwIdx >= 0 ? pwIdx - 1 : inputs.length - 1); i >= 0; i--) {{
                    const t = (inputs[i].type || 'text').toLowerCase();
                    if ((t === 'email' || t === 'text' || t === 'tel') && vis(inputs[i])) {{
                        userEl = inputs[i];
                        break;
                    }}
                }}
                if (userEl && {user_js}) setVal(userEl, {user_js});
                if (pw) setVal(pw, {pass_js});
            }})();"#
        );
        let _ = tw.webview.evaluate_script(&script);
    }

    fn reveal_credential(&self, id: u64) {
        if self.is_incognito {
            return;
        }
        let active_id = self.tabs.active_tab_id();
        let Some(active_tab) = self.tabs.active_tab() else {
            return;
        };
        if !active_tab.url.eq_ignore_ascii_case(SETTINGS_URL) {
            return;
        }
        let Ok(st) = self.state.read() else {
            return;
        };
        let Ok(pw) = st.decrypt_credential(id) else {
            return;
        };
        let Some(tw) = self.content_webviews.get(&active_id) else {
            return;
        };
        let Ok(pw_raw) = serde_json::to_string(&pw) else {
            return;
        };
        let pw_js = Self::escape_script_json(&pw_raw);
        let script =
            format!("window.__veloCredentialRevealed && window.__veloCredentialRevealed({id}, {pw_js});");
        let _ = tw.webview.evaluate_script(&script);
    }

    fn open_url_in_new_tab(&mut self, target_url: &str) {
        let new_id = self.tabs.new_tab(target_url);
        self.sync_ui();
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
            WindowEventKind::IpcMessage {
                source_tab_id,
                from_internal_webview,
                webview_gen,
                raw,
            } => {
                self.handle_ipc(
                    source_tab_id,
                    from_internal_webview,
                    webview_gen,
                    &raw,
                    event_loop_target,
                );
            }
            WindowEventKind::PopupIpcMessage { raw } => {
                self.handle_popup_ipc(&raw, event_loop_target);
            }
            WindowEventKind::SettingsPopupIpcMessage { raw } => {
                self.handle_settings_popup_ipc(&raw, event_loop_target);
            }
            WindowEventKind::ExtensionPopupIpcMessage { raw } => {
                self.handle_extension_popup_ipc(&raw);
            }
            WindowEventKind::TabHoverPopupIpcMessage { raw } => {
                self.handle_tab_hover_popup_ipc(&raw);
            }
            WindowEventKind::OmniboxPopupIpcMessage { raw } => {
                self.handle_omnibox_popup_ipc(&raw, event_loop_target);
            }
            WindowEventKind::CheckTabHoverCursor => {
                if self
                    .hovered_tab_rect_px
                    .is_none_or(|rect| !is_cursor_in_screen_rect(rect))
                {
                    self.hide_tab_hover_popup();
                }
            }
            WindowEventKind::CheckFullscreenExitCursor => {
                self.check_fullscreen_exit_cursor();
            }
            WindowEventKind::FullscreenExitAnimStep { x, y, alpha } => {
                if let Some(overlay) = &self.fullscreen_exit_popup {
                    overlay.set_pos_and_alpha(x, y, alpha);
                }
            }
            WindowEventKind::TitleChanged { tab_id, title } => {
                self.update_history_title_for_tab(tab_id, &title);
                self.tabs.update_tab_meta(tab_id, Some(title), None);
                self.sync_ui();
                if self.hovered_tab_id == Some(tab_id) {
                    self.refresh_open_tab_hover_popup();
                }
            }
            WindowEventKind::BrowserImportLoaded {
                source_label,
                bm_raw,
                prefs_raw,
                errors,
            } => {
                self.browser_import_in_flight = false;
                let mut added_bm = 0usize;
                let mut updated_settings: Vec<&'static str> = Vec::new();
                self.mutate_persistent_state(true, |st| {
                    if let Some(ref raw) = bm_raw {
                        added_bm = st.import_bookmarks_from_str(raw);
                    }
                    if let Some(ref raw) = prefs_raw {
                        updated_settings = st.import_chromium_preferences_str(raw);
                    }
                    added_bm > 0 || !updated_settings.is_empty()
                });
                let mut parts: Vec<String> = Vec::new();
                if added_bm > 0 {
                    parts.push(format!("{added_bm} bookmark(s)"));
                }
                if !updated_settings.is_empty() {
                    parts.push(format!("settings ({})", updated_settings.join(", ")));
                }
                let msg = if !parts.is_empty() {
                    if errors.is_empty() {
                        format!("Imported {} from {source_label}.", parts.join(" and "))
                    } else {
                        format!(
                            "Imported {} from {source_label} (errors: {}).",
                            parts.join(" and "),
                            errors.join("; ")
                        )
                    }
                } else if !errors.is_empty() {
                    format!("Import failed from {source_label}: {}", errors.join("; "))
                } else {
                    format!("No new bookmarks or settings found in {source_label}.")
                };
                self.data_transfer_status = Some(msg);
                self.sync_ui();
            }
            WindowEventKind::TabAudioChanged {
                tab_id,
                audible,
                muted,
            } => {
                let audio_changed = self.tabs.set_audio_state(tab_id, Some(audible), Some(muted));
                if audible {
                    if let Some(tw) = self.content_webviews.get(&tab_id) {
                        set_webview_memory_level(&tw.webview, false);
                    }
                } else {
                    let protected_hosts = self.visible_tab_hosts();
                    let tab_host = self
                        .tabs
                        .get_tab(tab_id)
                        .and_then(|t| extract_host(&t.url))
                        .map(|h| h.to_ascii_lowercase());
                    if let Some(ref host) = tab_host {
                        if !protected_hosts.contains(host) {
                            for (&other_id, other_tw) in &self.content_webviews {
                                if other_tw.visible.get() == Some(false)
                                    && (other_id == tab_id
                                        || self
                                            .tabs
                                            .get_tab(other_id)
                                            .and_then(|t| extract_host(&t.url))
                                            .is_some_and(|h| h.eq_ignore_ascii_case(host)))
                                {
                                    set_webview_memory_level(&other_tw.webview, true);
                                }
                            }
                        }
                    } else if let Some(tw) = self.content_webviews.get(&tab_id) {
                        if tw.visible.get() == Some(false) {
                            set_webview_memory_level(&tw.webview, true);
                        }
                    }
                }
                if audio_changed {
                    self.sync_chrome_ui();
                    self.refresh_open_volume_menu();
                    if self.hovered_tab_id == Some(tab_id) {
                        self.refresh_open_tab_hover_popup();
                    }
                }
            }
            WindowEventKind::TabFocused { tab_id } => {
                if let Some((l, r)) = self.split_tabs.get() {
                    if (l == tab_id || r == tab_id) && self.tabs.active_tab_id() != tab_id {
                        if let Some(outcome) = self.tabs.activate_tab(tab_id) {
                            let _ = outcome;
                            self.update_visibility_and_bounds();
                            self.sync_ui();
                        }
                    }
                }
            }
            WindowEventKind::TabUrlChanged { tab_id, url } => {
                let old_url = self
                    .tabs
                    .get_tab(tab_id)
                    .map(|t| t.url.clone())
                    .unwrap_or_default();
                self.tabs.navigate_to_url(tab_id, &url);
                if self
                    .find_session
                    .as_ref()
                    .is_some_and(|s| s.tab_id == tab_id)
                {
                    self.find_session = None;
                    if self.find_bar_open
                        && tab_id == self.tabs.active_tab_id()
                        && !self.find_query.is_empty()
                    {
                        self.push_find_result_to_chrome(0, 0, true);
                    }
                }
                let new_title = self
                    .tabs
                    .get_tab(tab_id)
                    .map(|t| t.title.clone())
                    .unwrap_or_default();
                self.record_history_visit(&url, &new_title);
                let _ = self.apply_cross_host_tab_transition(tab_id, &old_url, &url);
                self.update_visibility_and_bounds();
                self.persist_session_tabs();
                self.sync_ui();
                if self.hovered_tab_id == Some(tab_id) {
                    self.refresh_open_tab_hover_popup();
                }
            }
            WindowEventKind::NavigateCleaned { tab_id, clean_url } => {
                // Keep any active Back/Forward traversal so stack accounting remains accurate.
                let old_url = self
                    .tabs
                    .get_tab(tab_id)
                    .map(|t| t.url.clone())
                    .unwrap_or_default();
                self.tabs.navigate_to_url(tab_id, &clean_url);
                let rebuilt = self.apply_cross_host_tab_transition(tab_id, &old_url, &clean_url);
                if !rebuilt {
                    if let Some(tw) = self.content_webviews.get(&tab_id) {
                        let _ = tw.webview.load_url(&clean_url);
                    }
                }
                self.update_visibility_and_bounds();
                self.persist_session_tabs();
                self.sync_ui();
            }
            WindowEventKind::FileDialogCompleted { action, outcome } => {
                self.handle_file_dialog_completed(action, outcome);
            }
            WindowEventKind::DownloadSaveDialogStarted => {
                self.begin_modal_dialog();
            }
            WindowEventKind::ExternalProtocolRequested { origin, uri } => {
                let scheme = uri
                    .trim()
                    .split_once(':')
                    .map(|(s, _)| s.to_ascii_lowercase())
                    .unwrap_or_default();
                let now = Instant::now();
                if !self
                    .external_protocol_guard
                    .begin_prompt(&origin, &scheme, now)
                {
                    return;
                }
                self.begin_modal_dialog();
                let window_id = self.window.id();
                let proxy = self.proxy.clone();
                let origin_bg = origin.clone();
                let scheme_bg = scheme.clone();
                let uri_bg = uri.clone();
                if std::thread::Builder::new()
                    .name("tpt-ext-proto-prompt".to_string())
                    .spawn(move || {
                        let allowed = confirm_external_protocol_launch(&origin_bg, &uri_bg);
                        let _ = proxy.send_event(UserEvent::Window {
                            window_id,
                            kind: WindowEventKind::ExternalProtocolPromptCompleted {
                                origin: origin_bg,
                                scheme: scheme_bg,
                                uri: uri_bg,
                                allowed,
                            },
                        });
                    })
                    .is_err()
                {
                    self.end_modal_dialog();
                    self.external_protocol_guard
                        .finish_prompt(&origin, &scheme, false, Instant::now());
                }
            }
            WindowEventKind::ExternalProtocolPromptCompleted {
                origin,
                scheme,
                uri,
                allowed,
            } => {
                self.end_modal_dialog();
                self.external_protocol_guard
                    .finish_prompt(&origin, &scheme, allowed, Instant::now());
                if allowed && tpt_browser::url_cleaner::is_allowed_external_protocol_url(&uri) {
                    shell_open_path(Path::new(uri.trim()));
                }
            }
            WindowEventKind::TabContentLoaded { tab_id } => {
                self.tabs.mark_loaded_content(tab_id);
            }
            WindowEventKind::SyncDockedDevTools => {
                self.sync_docked_devtools(false);
            }
            WindowEventKind::PageLoadChanged { tab_id, loading } => {
                let state_changed = self.tabs.set_loading(tab_id, loading);
                if loading {
                    if self
                        .find_session
                        .as_ref()
                        .is_some_and(|s| s.tab_id == tab_id)
                    {
                        self.find_session = None;
                    }
                } else {
                    if let Some(tab) = self.tabs.get_tab(tab_id) {
                        if is_http_or_https(&tab.url) {
                            let block_ws = self.should_block_local_network_for_url(&tab.url);
                            if let Some(tw) = self.content_webviews.get(&tab_id) {
                                let _ = set_webview_volume(&tw.webview, tab.volume);
                                set_webview_block_local_ws(&tw.webview, block_ws);
                            }
                        }
                    }
                    self.flush_dirty_state();
                    if tab_id == self.tabs.active_tab_id()
                        && self.find_bar_open
                        && !self.find_query.is_empty()
                        && self.find_session.is_none()
                    {
                        self.handle_find_in_page(
                            self.find_query.clone(),
                            true,
                            false,
                            false,
                        );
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
                if self.hovered_tab_id == Some(tab_id) {
                    self.refresh_open_tab_hover_popup();
                }
            }
            WindowEventKind::FaviconChanged { tab_id, data_url } => {
                // Keep existing icon on empty/transient WebView2 favicon callbacks (e.g. sleep/teardown);
                // cross-host navigations already clear favicon_data_url in TabStateMachine::update_tab_meta.
                let Some(icon) = data_url else {
                    return;
                };
                if !self.is_incognito {
                    if let Some(tab_url) = self.tabs.get_tab(tab_id).map(|t| t.url.clone()) {
                        if self.mutate_persistent_state(false, |st| {
                            st.update_bookmark_favicon(&tab_url, &icon)
                        }) {
                            self.notify_bookmarks_changed();
                        }
                    }
                }
                if self.tabs.set_favicon(tab_id, Some(icon)) {
                    self.persist_session_tabs();
                    self.sync_chrome_ui();
                    if self.hovered_tab_id == Some(tab_id) {
                        self.refresh_open_tab_hover_popup();
                    }
                }
            }
            WindowEventKind::DownloadUpdated {
                entry,
                source_tab_id,
            } => {
                let download_id = entry.id;
                if self.removed_download_ids.contains(&download_id) {
                    self.release_detached_download_webview(download_id);
                    return;
                }
                let is_terminal = matches!(
                    entry.state,
                    DownloadState::Completed | DownloadState::Canceled
                ) || (entry.state == DownloadState::Interrupted && !entry.can_resume);
                self.upsert_download_entry(entry, false);
                if is_terminal {
                    self.release_detached_download_webview(download_id);
                }
                if let Some(tab_id) = source_tab_id {
                    if !is_terminal {
                        if let Some((_, ids)) = self.detached_download_webviews.get_mut(&tab_id) {
                            ids.insert(download_id);
                        }
                    }
                    if self.tabs.is_transient_download_tab(tab_id) {
                        if !is_terminal {
                            if let Some(tw) = self.content_webviews.remove(&tab_id) {
                                let _ = tw.webview.set_visible(false);
                                let _ = set_webview_muted(&tw.webview, true);
                                let mut ids = HashSet::new();
                                ids.insert(download_id);
                                self.detached_download_webviews.insert(tab_id, (tw, ids));
                            }
                        }
                        self.close_tab_internal(tab_id, false);
                        return;
                    }
                }
                self.sync_ui();
            }
            WindowEventKind::OpenPopupInNewTab { url, after_tab_id } => {
                let new_id = self.tabs.new_tab_after(after_tab_id, &url);
                self.sync_ui();
                self.spawn_or_rebuild_tab_webview(new_id);
                self.update_visibility_and_bounds();
                self.focus_active_content();
                self.persist_session_tabs();
                self.sync_ui();
            }
            WindowEventKind::TabWindowCloseRequested { tab_id } => {
                if self.tabs.tabs().len() <= 1 {
                    let _ = self.proxy.send_event(UserEvent::Window {
                        window_id: self.window.id(),
                        kind: WindowEventKind::CloseWindow,
                    });
                } else {
                    self.close_tab_internal(tab_id, true);
                }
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
                match action.as_str() {
                    "tab_search" => self.open_floating_tool_popup(event_loop_target, "tab_search"),
                    "task_manager" => self.open_floating_tool_popup(event_loop_target, "task_manager"),
                    _ => self.handle_shortcut(&action),
                }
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
                        let cleaned = if self.strip_tracking_params()
                            && !ShieldEngine::is_auth_exempt_host(extract_host(&raw_url).as_deref())
                        {
                            clean_tracking_url(&raw_url)
                        } else {
                            raw_url.trim().to_string()
                        };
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
            WindowEventKind::ExtensionsLoaded { extensions } => {
                let sources = self
                    .state
                    .read()
                    .ok()
                    .map(|st| st.extension_sources.clone())
                    .unwrap_or_default();
                let profile_dir = BrowserState::profile_dir_for(&self.profile_id);
                let mut entries: Vec<BrowserExtensionEntry> = extensions
                    .into_iter()
                    .map(|raw| {
                        let source_path = sources.get(&raw.id).map(|s| s.path.clone());
                        let meta = source_path
                            .as_deref()
                            .and_then(|p| read_manifest_meta(Path::new(p)))
                            .or_else(|| find_profile_extension_manifest_meta(&profile_dir, &raw.id));
                        let popup_url = meta
                            .as_ref()
                            .and_then(|m| m.default_popup.as_deref())
                            .and_then(|rel| build_extension_page_url(&raw.id, rel));
                        let options_url = meta
                            .as_ref()
                            .and_then(|m| m.options_page.as_deref())
                            .and_then(|rel| build_extension_page_url(&raw.id, rel));
                        BrowserExtensionEntry {
                            id: raw.id,
                            name: raw.name,
                            enabled: raw.enabled,
                            version: meta.as_ref().and_then(|m| m.version.clone()),
                            description: meta.as_ref().and_then(|m| m.description.clone()),
                            popup_url,
                            options_url,
                            source_path,
                        }
                    })
                    .collect();
                entries.sort_by(|a, b| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                        .then_with(|| a.id.cmp(&b.id))
                });
                self.cached_extensions = entries;
                self.sync_internal_ui();
                self.refresh_open_bookmark_popup_mode("extensions_menu");
            }
            WindowEventKind::ExtensionAdded {
                result,
                path,
                managed,
            } => {
                match result {
                    Ok((id, name)) => {
                        if !path.is_empty() {
                            self.mutate_persistent_state(true, |st| {
                                st.extension_sources.insert(
                                    id.clone(),
                                    StoredExtensionSource {
                                        path: path.clone(),
                                        managed,
                                    },
                                );
                                true
                            });
                        }
                        self.extension_status = Some(format!("Loaded extension \"{name}\""));
                        if !self.is_incognito {
                            fetch_webview_extensions(
                                &self.chrome_webview,
                                self.window.id(),
                                self.proxy.clone(),
                            );
                        }
                    }
                    Err(msg) => {
                        if managed {
                            remove_managed_extension_dir(
                                Path::new(&path),
                                &BrowserState::extensions_dir(),
                            );
                        }
                        self.extension_status = Some(msg);
                    }
                }
                self.sync_internal_ui();
            }
            WindowEventKind::ExtensionRemoved { id, ok } => {
                if ok {
                    let mut removed_source: Option<StoredExtensionSource> = None;
                    self.mutate_persistent_state(true, |st| {
                        removed_source = st.extension_sources.remove(&id);
                        removed_source.is_some()
                    });
                    if let Some(src) = removed_source {
                        if src.managed {
                            remove_managed_extension_dir(
                                Path::new(&src.path),
                                &BrowserState::extensions_dir(),
                            );
                        }
                    }
                    self.extension_status = Some("Extension removed".to_string());
                } else {
                    self.extension_status = Some("Failed to remove extension".to_string());
                }
                if !self.is_incognito {
                    fetch_webview_extensions(
                        &self.chrome_webview,
                        self.window.id(),
                        self.proxy.clone(),
                    );
                }
                self.sync_internal_ui();
            }
            WindowEventKind::RefreshExtensionsRequested => {
                if !self.is_incognito {
                    fetch_webview_extensions(
                        &self.chrome_webview,
                        self.window.id(),
                        self.proxy.clone(),
                    );
                }
            }
            WindowEventKind::TabMemoryUsageLoaded { mut memory_by_tab } => {
                memory_by_tab.retain(|tab_id, _| self.content_webviews.contains_key(tab_id));
                self.tab_memory_bytes = memory_by_tab;
                self.refresh_open_tab_hover_popup();
                self.refresh_open_bookmark_popup_mode("task_manager");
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
                self.record_observed_permission(origin, kind);
            }
            WindowEventKind::PermissionRequested {
                request_id,
                tab_id,
                origin,
                kind,
            } => {
                self.record_observed_permission(origin.clone(), kind);
                if self.pending_permission_prompts.len() >= 8 {
                    complete_pending_permission_request(request_id, false, false);
                    return;
                }
                let host = extract_host(&origin).unwrap_or_else(|| origin.clone());
                self.pending_permission_prompts.push_back(PendingPermissionPrompt {
                    request_id,
                    tab_id,
                    origin,
                    host,
                    kind,
                });
                self.show_next_permission_prompt(event_loop_target);
            }
            WindowEventKind::PageContextMenuRequested { data } => {
                self.show_page_context_menu(event_loop_target, data);
            }
            WindowEventKind::ZoomChanged {
                tab_id,
                zoom_factor,
            } => {
                if self.tabs.set_zoom(tab_id, zoom_factor).is_some()
                    && self.tabs.active_tab_id() == tab_id
                {
                    if !self.is_incognito {
                        if let Some(host) = self
                            .tabs
                            .get_tab(tab_id)
                            .filter(|t| is_http_or_https(&t.url))
                            .and_then(|t| extract_host(&t.url))
                        {
                            let key = host.to_ascii_lowercase();
                            let pct = (zoom_factor * 100.0).round() as u16;
                            self.mutate_persistent_state(true, |st| {
                                if pct == st.default_zoom_percent {
                                    st.per_site_zoom.remove(&key).is_some()
                                } else {
                                    if st.per_site_zoom.len() >= 500
                                        && !st.per_site_zoom.contains_key(&key)
                                    {
                                        if let Some(first_key) =
                                            st.per_site_zoom.keys().next().cloned()
                                        {
                                            st.per_site_zoom.remove(&first_key);
                                        }
                                    }
                                    st.per_site_zoom.insert(key.clone(), pct) != Some(pct)
                                }
                            });
                        }
                    }
                    self.sync_chrome_ui();
                    self.refresh_open_app_menu();
                }
            }
            WindowEventKind::FindResultChanged {
                tab_id,
                seq,
                active_match,
                match_count,
            } => {
                if self.find_bar_open
                    && tab_id == self.tabs.active_tab_id()
                    && !self.find_query.is_empty()
                {
                    if let Some(session) = self.find_session.as_mut() {
                        if session.tab_id == tab_id && session.seq == seq {
                            session.active_match = active_match;
                            session.match_count = match_count;
                            self.push_find_result_to_chrome(active_match, match_count, true);
                        }
                    }
                }
            }
            WindowEventKind::NativeBackForwardStarting { tab_id, url } => {
                let cleaned = if is_http_or_https(&url) && self.strip_tracking_params() {
                    Some(clean_tracking_url(&url))
                } else {
                    None
                };
                self.tabs
                    .reconcile_native_back_forward(tab_id, &url, cleaned.as_deref());
            }
            WindowEventKind::GoogleAccountDetected {
                email,
                name,
                avatar_url,
                is_pro,
            } => {
                let clean_email: String = email
                    .chars()
                    .filter(|c| !c.is_control())
                    .collect::<String>()
                    .trim()
                    .chars()
                    .take(254)
                    .collect();
                let clean_name = name
                    .map(|n| {
                        n.chars()
                            .filter(|c| !c.is_control())
                            .collect::<String>()
                            .trim()
                            .chars()
                            .take(128)
                            .collect::<String>()
                    })
                    .filter(|n| !n.is_empty());
                let clean_avatar = avatar_url
                    .map(|u| u.trim().to_string())
                    .filter(|u| {
                        u.len() <= 1024
                            && !u.chars().any(char::is_control)
                            && url::Url::parse(u)
                                .is_ok_and(|parsed| parsed.scheme() == "https")
                    });
                if !self.is_incognito && clean_email.contains('@') {
                    if let Ok(mut reg) = self.profiles.write() {
                        if reg.set_google_account(
                            &self.profile_id,
                            &clean_email,
                            clean_name.as_deref(),
                            clean_avatar.as_deref(),
                            is_pro,
                        ) {
                            let _ = reg.save();
                            let _ = self.proxy.send_event(UserEvent::SyncProfiles);
                        }
                    }
                }
            }
            WindowEventKind::WebViewProcessFailed { tab_id, failure } => {
                self.recover_from_process_failure(tab_id, failure);
            }
            WindowEventKind::CloseWindow | WindowEventKind::DownloadSaveDialogCompleted { .. } => {}
        }
    }

    fn escape_script_json(raw_json: &str) -> String {
        raw_json
            .replace("</", "<\\/")
            .replace('\u{2028}', "\\u2028")
            .replace('\u{2029}', "\\u2029")
    }

    fn hash_bookmarks_tree(nodes: &[BookmarkNode]) -> u64 {
        use std::hash::{Hash, Hasher};
        fn visit(nodes: &[BookmarkNode], h: &mut std::collections::hash_map::DefaultHasher) {
            nodes.len().hash(h);
            for n in nodes {
                match n {
                    BookmarkNode::Link {
                        id,
                        title,
                        url,
                        favicon_data_url,
                        icon_only,
                    } => {
                        0u8.hash(h);
                        id.hash(h);
                        title.hash(h);
                        url.hash(h);
                        favicon_data_url.hash(h);
                        icon_only.hash(h);
                    }
                    BookmarkNode::Folder {
                        id,
                        title,
                        children,
                    } => {
                        1u8.hash(h);
                        id.hash(h);
                        title.hash(h);
                        visit(children, h);
                    }
                }
            }
        }
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        visit(nodes, &mut hasher);
        hasher.finish()
    }

    fn sync_chrome_ui(&self) {
        let (mut chrome_payload, lang) = {
            let Ok(state_guard) = self.state.read() else {
                return;
            };
            let downloads_slice: &[DownloadEntry] = if self.is_incognito {
                &self.incognito_downloads
            } else {
                &state_guard.downloads
            };
            let bm_hash = Self::hash_bookmarks_tree(&state_guard.bookmarks);
            let bm_unchanged = self.last_chrome_bookmarks_hash.get() == Some(bm_hash);
            let payload = build_chrome_sync_payload(
                &self.tabs,
                &state_guard,
                self.is_incognito,
                downloads_slice,
                self.dismissed_download_id,
                Some(&self.session_download_ids),
                !bm_unchanged,
            );
            if !bm_unchanged {
                self.last_chrome_bookmarks_hash.set(Some(bm_hash));
            }
            let lang = state_guard
                .preferred_language
                .as_deref()
                .unwrap_or("en-US")
                .to_string();
            (payload, lang)
        };
        for tab in &mut chrome_payload.tabs {
            if !self.content_webviews.contains_key(&tab.id) {
                tab.loading = false;
            }
        }
        if !self
            .content_webviews
            .contains_key(&chrome_payload.active_tab_id)
        {
            chrome_payload.active_loading = false;
        }
        if self.is_incognito {
            chrome_payload.shield_enabled_for_active =
                self.is_shield_enabled_for_url(&chrome_payload.active_url);
            chrome_payload.yt_nonstop_enabled = self.incognito_yt_nonstop;
            let eng = self.search_engine();
            chrome_payload.search_engine = eng;
            chrome_payload.search_engine_label = eng.label().to_string();
        }
        chrome_payload.is_default_browser = self.is_default_browser;
        let is_max = self.window.is_maximized();
        self.last_is_maximized.set(is_max);
        chrome_payload.is_maximized = is_max;
        if !self.is_incognito {
            if let Ok(reg) = self.profiles.read() {
                chrome_payload.active_profile = reg
                    .get(&self.profile_id)
                    .cloned()
                    .unwrap_or_else(|| reg.active());
                chrome_payload.profiles = reg.profiles.clone();
            }
        }
        chrome_payload.vpn = self.vpn_chrome_summary();
        chrome_payload.vpn_addon_installed = is_vpn_addon_installed();
        chrome_payload.vpn_addon_active = self.vpn_proxy.is_some();
        chrome_payload.vpn_addon_restart_required = ((chrome_payload.vpn_addon_enabled
            && chrome_payload.vpn_addon_installed)
            != chrome_payload.vpn_addon_active)
            || PENDING_VPN_ADDON_UNINSTALL.load(Ordering::Acquire)
            || self.vpn_bind_error.is_some();
        self.sync_all_webviews_timezone(false);
        self.reconcile_split_tabs_to_active();
        if let Some((l, r)) = self.split_tabs.get() {
            chrome_payload.split_view = tpt_browser::ui::UiSplitViewState {
                active: true,
                left_tab_id: Some(l),
                right_tab_id: Some(r),
                ratio: self.split_ratio,
            };
        }
        let Ok(raw_chrome_json) = serde_json::to_string(&chrome_payload) else {
            return;
        };
        let chrome_json = Self::escape_script_json(&raw_chrome_json);
        let lang_raw = serde_json::to_string(&lang).unwrap_or_else(|_| "\"en-US\"".to_string());
        let lang_js = Self::escape_script_json(&lang_raw);
        let chrome_script = format!(
            "window.__veloUpdateChrome && window.__veloUpdateChrome({chrome_json});window.__veloApplyLang && window.__veloApplyLang({lang_js});"
        );
        let _ = self.chrome_webview.evaluate_script(&chrome_script);
    }

    fn sync_internal_ui(&self) {
        self.reconcile_split_tabs_to_active();
        let targets = collect_visible_internal_tabs(&self.tabs, self.split_tabs.get());
        if !targets
            .iter()
            .any(|(id, _)| self.content_webviews.contains_key(id))
        {
            return;
        }
        let mut base_payload = {
            let Ok(state_guard) = self.state.read() else {
                return;
            };
            let downloads_slice: &[DownloadEntry] = if self.is_incognito {
                &self.incognito_downloads
            } else {
                &state_guard.downloads
            };
            let visible_urls: Vec<&str> = targets.iter().map(|(_, u)| u.as_str()).collect();
            build_ui_sync_payload_for_urls(
                &self.tabs,
                &state_guard,
                self.is_incognito,
                downloads_slice,
                self.dismissed_download_id,
                Some(&self.session_download_ids),
                Some(&self.download_exists_cache),
                &visible_urls,
            )
        };
        if self.is_incognito {
            base_payload.shield_enabled_for_active =
                self.is_shield_enabled_for_url(&base_payload.active_url);
            base_payload.yt_nonstop_enabled = self.incognito_yt_nonstop;
            base_payload.tracking_prevention = self.incognito_tracking_prevention;
            base_payload.fingerprint_protection = self.incognito_fingerprint_protection;
            base_payload.force_dark_mode = self.incognito_force_dark_mode;
            let eng = self.search_engine();
            base_payload.search_engine = eng;
            base_payload.search_engine_label = eng.label().to_string();
        }
        base_payload.is_default_browser = self.is_default_browser;
        if !self.is_incognito {
            if let Ok(reg) = self.profiles.read() {
                base_payload.active_profile = reg
                    .get(&self.profile_id)
                    .cloned()
                    .unwrap_or_else(|| reg.active());
                base_payload.profiles = reg.profiles.clone();
            }
        }
        let (filter_lists_loaded, filter_lists_updating) = self.shield.status_flags();
        base_payload.filter_lists_loaded = filter_lists_loaded;
        base_payload.filter_lists_updating = filter_lists_updating;
        let has_settings_tab = targets
            .iter()
            .any(|(_, u)| u.eq_ignore_ascii_case(SETTINGS_URL));
        base_payload.update_status = current_update_status();
        base_payload.vpn_addon_installed = is_vpn_addon_installed();
        base_payload.vpn_addon_active = self.vpn_proxy.is_some();
        base_payload.vpn_addon_restart_required = ((base_payload.vpn_addon_enabled
            && base_payload.vpn_addon_installed)
            != base_payload.vpn_addon_active)
            || PENDING_VPN_ADDON_UNINSTALL.load(Ordering::Acquire)
            || self.vpn_bind_error.is_some();
        base_payload.vpn_addon_status = current_vpn_addon_status();
        if has_settings_tab {
            base_payload.vpn = self.vpn_status_snapshot();
        } else if targets.iter().any(|(_, u)| u.eq_ignore_ascii_case(NEWTAB_URL)) {
            base_payload.vpn = self.vpn_chrome_summary();
        }

        for (tab_id, tab_url) in targets {
            let Some(tw) = self.content_webviews.get(&tab_id) else {
                continue;
            };
            let mut internal_payload = base_payload.clone();
            if self.is_incognito && is_history_or_settings_url(&tab_url) {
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
            if is_history_or_settings_url(&tab_url) {
                if tab_url.eq_ignore_ascii_case(HISTORY_URL) {
                    internal_payload.cookies = self.cached_cookies.clone();
                }
                internal_payload.observed_permissions = self.observed_permissions.clone();
                internal_payload.settings_filter_site = self.settings_filter_site.clone();
            }
            if tab_url.eq_ignore_ascii_case(NEWTAB_URL) && !self.is_incognito {
                let wanted = base_payload.newtab.bg_image_file.as_deref();
                let mut cache = self.cached_newtab_bg_url.borrow_mut();
                if cache.0.as_deref() != wanted {
                    let pdir = BrowserState::profile_dir_for(&self.profile_id);
                    cache.0 = wanted.map(str::to_string);
                    cache.1 = wanted.and_then(|f| BrowserState::resolve_newtab_bg_url(&pdir, f));
                }
                internal_payload.newtab_bg_data_url = cache.1.clone();
            }
            if tab_url.eq_ignore_ascii_case(HISTORY_URL) {
                internal_payload.history_initial_tab = self.history_initial_tab.clone();
                internal_payload.history_tab_seq = self.history_tab_seq;
            }
            if tab_url.eq_ignore_ascii_case(WELCOME_URL) {
                internal_payload.data_transfer_status = self.data_transfer_status.clone();
                if !self.is_incognito {
                    internal_payload.detected_browsers = self
                        .detected_browsers
                        .get_or_init(detect_installed_browsers)
                        .clone();
                }
            }
            if tab_url.eq_ignore_ascii_case(SETTINGS_URL) {
                internal_payload.extensions = self.cached_extensions.clone();
                internal_payload.extension_status = self.extension_status.clone();
                internal_payload.data_transfer_status = self.data_transfer_status.clone();
                if !self.is_incognito {
                    internal_payload.detected_browsers = self
                        .detected_browsers
                        .get_or_init(detect_installed_browsers)
                        .clone();
                }
                internal_payload.settings_section = self.settings_section.clone();
                internal_payload.settings_section_seq = self.settings_section_seq;
            }
            if let Ok(raw_nt_json) = serde_json::to_string(&internal_payload) {
                let nt_json = Self::escape_script_json(&raw_nt_json);
                let lang_suffix = if tab_url.eq_ignore_ascii_case(WELCOME_URL) {
                    String::new()
                } else {
                    let lang = internal_payload
                        .preferred_language
                        .as_deref()
                        .unwrap_or("en-US");
                    let lang_raw =
                        serde_json::to_string(lang).unwrap_or_else(|_| "\"en-US\"".to_string());
                    let lang_js = Self::escape_script_json(&lang_raw);
                    format!("window.__veloApplyLang && window.__veloApplyLang({lang_js});")
                };
                let nt_script = format!(
                    "window.__veloUpdateNewTab && window.__veloUpdateNewTab({nt_json});{lang_suffix}"
                );
                let _ = tw.webview.evaluate_script(&nt_script);
            }
        }
    }

    fn sync_ui(&self) {
        self.sync_chrome_ui();
        self.sync_internal_ui();
        self.sync_settings_popup(false);
    }
}

impl Drop for BrowserController {
    fn drop(&mut self) {
        if let Ok(mut reg) = self.open_controllers.lock() {
            reg.remove(&self.window.id());
        }
        self.fullscreen_watch_active.store(false, Ordering::Release);
        self.tab_hover_watch_active.store(false, Ordering::Release);
        self.devtools_watcher_active.store(false, Ordering::Release);
        if let Some(dt_hwnd) = self.docked_devtools_hwnd.take() {
            release_claimed_devtools_hwnd(dt_hwnd);
            self.docked_devtools_tab_id.set(None);
            self.devtools_hidden_by_host.set(false);
            close_hwnd(dt_hwnd);
        }
        self.tab_settle_thread_active.store(false, Ordering::Release);
        if let Ok(mut slot) = self.pending_tab_settle.lock() {
            *slot = None;
        }
        self.fullscreen_exit_popup = None;
    }
}

fn sanitize_vpn_host(raw: &str) -> Option<String> {
    if raw.chars().any(char::is_control) {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '/' | '\\' | '?' | '#' | '@'))
        || tpt_browser::vpn::is_link_local_metadata_host(trimmed)
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn sanitize_doh_url(raw: &str) -> Option<String> {
    if raw.chars().any(char::is_control) {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.chars().any(char::is_whitespace)
        || !tpt_browser::vpn::is_valid_doh_url(trimmed)
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn sanitize_bypass_domains(domains: Vec<String>) -> Vec<String> {
    domains
        .into_iter()
        .filter_map(|d| {
            let trimmed = d.trim().to_ascii_lowercase();
            if trimmed.is_empty()
                || trimmed.len() > 255
                || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                None
            } else {
                Some(trimmed)
            }
        })
        .take(256)
        .collect()
}

fn is_safe_external_open_url(raw_url: &str, resolved_url: &str) -> bool {
    if raw_url.trim().is_empty() || raw_url.chars().any(char::is_control) {
        return false;
    }
    if is_http_or_https(resolved_url) {
        return true;
    }
    if is_file_url(resolved_url) {
        return url::Url::parse(resolved_url.trim())
            .ok()
            .is_some_and(|u| {
                u.host_str()
                    .is_none_or(|h| h.is_empty() || h.eq_ignore_ascii_case("localhost"))
            });
    }
    false
}

fn parse_vpn_server_protocol(raw: &str) -> VpnProtocol {
    match raw.trim().to_ascii_lowercase().as_str() {
        "http" => VpnProtocol::Http,
        "https" => VpnProtocol::Https,
        "auto" => VpnProtocol::Auto,
        "direct_doh" | "direct-doh" => VpnProtocol::DirectDoh,
        _ => VpnProtocol::Socks5,
    }
}


fn is_dangerous_executable_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let clean_name = name
        .split(':')
        .next()
        .unwrap_or(name)
        .trim_end_matches([' ', '.']);
    let Some(ext) = Path::new(clean_name).extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "exe"
            | "bat"
            | "cmd"
            | "com"
            | "msi"
            | "msp"
            | "ps1"
            | "ps2"
            | "psm1"
            | "psd1"
            | "vbs"
            | "vbe"
            | "js"
            | "jse"
            | "wsf"
            | "wsh"
            | "hta"
            | "lnk"
            | "scr"
            | "pif"
            | "reg"
            | "dll"
            | "url"
            | "scf"
            | "chm"
            | "msc"
            | "cpl"
            | "inf"
            | "jar"
            | "iso"
            | "img"
            | "vhd"
            | "vhdx"
            | "msix"
            | "appx"
            | "appinstaller"
            | "application"
            | "appref-ms"
            | "settingcontent-ms"
            | "library-ms"
            | "searchconnector-ms"
            | "diagcab"
            | "sct"
            | "wsc"
            | "py"
            | "pyw"
            | "rdp"
            | "jnlp"
            | "xbap"
            | "xll"
            | "appxbundle"
            | "msixbundle"
            | "msh"
            | "msh1"
            | "msh2"
            | "ps1xml"
            | "cdxml"
            | "vb"
            | "gadget"
            | "shb"
            | "shs"
            | "ade"
            | "adp"
            | "mdb"
            | "mde"
            | "ops"
            | "prf"
            | "prg"
            | "ws"
            | "xnk"
    )
}

impl BrowserController {
    /// Applies shield rebuild or cross-host runtime overrides (CDP fingerprint, VPN timezone,
    /// local-network WS guard, per-site zoom, force-dark). Returns `true` if the WebView was rebuilt.
    fn apply_cross_host_tab_transition(
        &mut self,
        tab_id: u64,
        old_url: &str,
        new_url: &str,
    ) -> bool {
        let old_shield = self.is_shield_enabled_for_url(old_url);
        let new_shield = self.is_shield_enabled_for_url(new_url);
        let block_ws = self.should_block_local_network_for_url(new_url);
        let init_local_mismatch = is_http_or_https(new_url)
            && self
                .content_webviews
                .get(&tab_id)
                .is_some_and(|tw| !tw.init_block_local_matches(new_url, block_ws));
        let is_auth_transition = ShieldEngine::is_auth_exempt_host(extract_host(old_url).as_deref())
            || ShieldEngine::is_auth_exempt_host(extract_host(new_url).as_deref());
        if is_extension_url(old_url) != is_extension_url(new_url)
            || (!is_auth_transition
                && ((!is_internal_url(old_url) && old_shield != new_shield) || init_local_mismatch))
        {
            self.spawn_or_rebuild_tab_webview(tab_id);
            return true;
        }
        if is_http_or_https(new_url) && extract_host(old_url) != extract_host(new_url) {
            let fp_mode = if new_shield {
                self.fingerprint_protection()
            } else {
                FingerprintProtection::Off
            };
            let vpn_tz = self.active_vpn_timezone_override();
            if let Some(tw) = self.content_webviews.get(&tab_id) {
                sync_webview_cdp_fingerprint_overrides_on_reuse(
                    &tw.webview,
                    old_url,
                    new_url,
                    fp_mode,
                    generate_session_seed(),
                );
                if vpn_tz.is_some() {
                    set_webview_timezone_override(&tw.webview, vpn_tz);
                }
                set_webview_block_local_ws(&tw.webview, block_ws);
            }
            let desired_zoom = self.zoom_factor_for_url(new_url);
            if self
                .tabs
                .get_tab(tab_id)
                .is_some_and(|t| (t.zoom_factor - desired_zoom).abs() > 0.005)
            {
                let _ = self.tabs.set_zoom(tab_id, desired_zoom);
                if let Some(tw) = self.content_webviews.get(&tab_id) {
                    let _ = tw.webview.zoom(desired_zoom);
                }
            }
            if self.is_force_dark_enabled() {
                if let Some(tw) = self.content_webviews.get(&tab_id) {
                    set_webview_force_dark(&tw.webview, self.is_force_dark_enabled_for_url(new_url));
                }
            }
        }
        false
    }

    fn is_profile_open_in_process(&self, target_id: &str) -> bool {
        self.open_controllers
            .lock()
            .ok()
            .is_some_and(|reg| reg.values().any(|(pid, _, _)| pid == target_id))
    }

    /// Clears active & queued permission prompts and pending COM deferrals for a single tab.
    /// Returns `true` if the active displayed permission prompt belonged to `tab_id`.
    fn clear_permission_prompts_for_tab(&mut self, tab_id: u64) -> bool {
        let mut active_cleared = false;
        if self
            .active_permission_prompt
            .as_ref()
            .is_some_and(|p| p.tab_id == tab_id)
        {
            if let Some(active) = self.active_permission_prompt.take() {
                complete_pending_permission_request(active.request_id, false, false);
            }
            if self
                .bookmark_popup
                .as_ref()
                .is_some_and(|p| p.open_mode.as_deref() == Some("permission_prompt"))
            {
                Self::hide_owned_popup(&mut self.bookmark_popup, false);
            }
            active_cleared = true;
        }
        self.pending_permission_prompts.retain(|p| p.tab_id != tab_id);
        cancel_pending_permission_requests_for_tab(self.window.id(), tab_id);
        active_cleared
    }

    fn cleanup_closed_tab_batch(
        &mut self,
        closed: &[u64],
        event_loop_target: &EventLoopWindowTarget<UserEvent>,
    ) {
        let mut active_prompt_cleared = false;
        for &cid in closed {
            if self.hovered_tab_id == Some(cid) {
                self.hide_tab_hover_popup();
            }
            self.content_webviews.remove(&cid);
            self.tab_memory_bytes.remove(&cid);
            if self.clear_permission_prompts_for_tab(cid) {
                active_prompt_cleared = true;
            }
            if self
                .last_page_context_menu
                .as_ref()
                .is_some_and(|m| m.tab_id == cid)
            {
                cancel_pending_page_context_menu();
                self.last_page_context_menu = None;
                if self
                    .bookmark_popup
                    .as_ref()
                    .is_some_and(|p| p.open_mode.as_deref() == Some("page_context"))
                {
                    Self::hide_owned_popup(&mut self.bookmark_popup, false);
                }
            }
        }
        if active_prompt_cleared && !self.pending_permission_prompts.is_empty() {
            self.show_next_permission_prompt(event_loop_target);
        }
        self.clear_split_if_missing_tab();
        let active_id = self.tabs.active_tab_id();
        if active_id != 0 && !self.content_webviews.contains_key(&active_id) {
            self.spawn_or_rebuild_tab_webview(active_id);
        }
    }
}

fn should_clear_invalid_split_tabs(
    split_tabs: Option<(u64, u64)>,
    tabs_valid_and_awake: bool,
    webviews_present: bool,
    pending_tab_settle: bool,
) -> bool {
    split_tabs.is_some() && (!tabs_valid_and_awake || (!webviews_present && !pending_tab_settle))
}

fn check_delete_profile_allowed<'a>(
    target_id: &str,
    current_profile_id: &str,
    open_profile_ids: impl IntoIterator<Item = &'a str>,
) -> Result<(), &'static str> {
    if target_id == current_profile_id
        || open_profile_ids.into_iter().any(|pid| pid == target_id)
    {
        return Err("Close all windows using this profile before deleting it.");
    }
    Ok(())
}

fn resolve_settings_section_target(site: Option<&str>) -> (Option<String>, Option<String>) {
    let clean_site = site
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.len() <= 255);
    if let Some(section) = clean_site.as_deref().filter(|s| {
        matches!(
            s.to_ascii_lowercase().as_str(),
            "profiles"
                | "appearance"
                | "shields"
                | "privacy"
                | "vpn"
                | "search"
                | "extensions"
                | "passwords"
                | "languages"
                | "downloads"
                | "performance"
                | "memory"
                | "tabs"
                | "shortcuts"
                | "system"
                | "reset"
                | "updates"
                | "about"
        )
    }) {
        (Some(section.to_ascii_lowercase()), None)
    } else {
        (None, clean_site)
    }
}

#[cfg(test)]
#[test]
fn test_settings_section_target_map_matches_settings_html() {
    let html = tpt_browser::ui::SETTINGS_HTML;
    let start = html.find("const targetMap = {").expect("targetMap start");
    let rest = &html[start..];
    let end = rest.find("};").expect("targetMap end");
    let block = &rest[..end];
    let mut count = 0usize;
    for line in block.lines() {
        let trimmed = line.trim();
        let Some((k, v)) = trimmed.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim().trim_end_matches(',').trim_matches('\'');
        if key.is_empty() || val.is_empty() || key.starts_with("const ") {
            continue;
        }
        let (resolved, filter_site) = resolve_settings_section_target(Some(key));
        assert_eq!(
            resolved.as_deref(),
            Some(key),
            "resolve_settings_section_target missing key {key}"
        );
        assert_eq!(filter_site, None, "section key {key} misrouted as filter_site");
        assert!(
            html.contains(&format!("id=\"{val}\"")),
            "targetMap id={val} missing from SETTINGS_HTML"
        );
        count += 1;
    }
    assert!(count >= 16, "expected >=16 targetMap entries, got {count}");
}

fn add_shield_counts_to_snapshot(snap: &mut VpnStatusSnapshot, counts: (u64, u64, u64)) {
    snap.netshield_ads_blocked = snap.netshield_ads_blocked.saturating_add(counts.0);
    snap.netshield_trackers_blocked = snap.netshield_trackers_blocked.saturating_add(counts.1);
    snap.netshield_malware_blocked = snap.netshield_malware_blocked.saturating_add(counts.2);
}

fn apply_snapshot_to_vpn_config(vpn: &mut VpnConfig, snap: &VpnStatusSnapshot) {
    let prev_servers = std::mem::take(&mut vpn.servers);
    vpn.enabled = snap.enabled;
    vpn.active_server_id = snap.active_server_id.clone();
    vpn.kill_switch = snap.kill_switch;
    vpn.doh_provider = snap.doh_provider;
    vpn.doh_custom_url = snap.doh_custom_url.clone();
    vpn.bypass_domains = snap.bypass_domains.clone();
    vpn.servers = snap
        .servers
        .iter()
        .cloned()
        .map(|mut srv| {
            if srv.password.is_none() {
                srv.password = prev_servers
                    .iter()
                    .find(|s| s.id == srv.id && s.password.is_some())
                    .or_else(|| {
                        prev_servers.iter().find(|s| {
                            s.host == srv.host
                                && s.port == srv.port
                                && s.protocol == srv.protocol
                                && s.password.is_some()
                        })
                    })
                    .and_then(|s| s.password.clone());
            }
            srv
        })
        .collect();
    vpn.netshield = snap.netshield;
    vpn.multihop_enabled = snap.multihop_enabled;
    vpn.entry_server_id = snap.entry_server_id.clone();
    vpn.port_override = snap.port_override;
    vpn.protocol_override = snap.protocol_override;
    vpn.auto_optimize_route = snap.auto_optimize_route;
    for (id, metrics) in &snap.server_metrics {
        vpn.server_meta.insert(
            id.clone(),
            VpnServerMeta {
                country_code: metrics.country_code.clone(),
                city: metrics.city.clone(),
                load_pct: metrics.load_pct,
                secure_core_entry: metrics.secure_core_entry,
                discovered: metrics.discovered,
                alt_ports: metrics.alt_ports.clone(),
            },
        );
    }
    vpn.normalize();
}

fn next_custom_vpn_server_id(existing: &[VpnServer]) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(1);
    let seq = NEXT_CUSTOM_VPN_ID.fetch_add(1, Ordering::Relaxed);
    let mut candidate = format!("custom-{ts}-{seq}");
    let mut suffix = 1u64;
    while existing.iter().any(|s| s.id == candidate) {
        candidate = format!("custom-{ts}-{seq}-{suffix}");
        suffix += 1;
    }
    candidate
}

fn reconcile_and_mutate_vpn_config(
    vpn: &mut VpnConfig,
    proxy_snap: Option<&VpnStatusSnapshot>,
    mutate: impl FnOnce(&mut VpnConfig) -> bool,
) -> bool {
    if let Some(snap) = proxy_snap {
        apply_snapshot_to_vpn_config(vpn, snap);
    }
    if !mutate(vpn) {
        return false;
    }
    vpn.normalize();
    true
}

fn read_reconcile_vpn_snapshot(
    proxy: Option<&VpnProxyServer>,
    sync: &VpnSyncState,
) -> Option<VpnStatusSnapshot> {
    if sync.stale_proxy_unreconciled.load(Ordering::SeqCst) {
        None
    } else {
        proxy.map(|p| p.snapshot())
    }
}

fn resolve_toggle_vpn_target_enabled(
    explicit_enabled: Option<bool>,
    proxy: Option<&VpnProxyServer>,
    sync: &VpnSyncState,
) -> Option<bool> {
    match explicit_enabled {
        Some(v) => Some(v),
        None if sync.stale_proxy_unreconciled.load(Ordering::SeqCst) => {
            proxy.map(|p| !p.snapshot().enabled)
        }
        None => None,
    }
}

fn record_vpn_user_mutation(sync: &VpnSyncState) {
    sync.mutation_epoch.fetch_add(1, Ordering::SeqCst);
    if sync.in_flight_bg_ops.load(Ordering::SeqCst) > 0 {
        sync.stale_proxy_unreconciled.store(true, Ordering::SeqCst);
    }
}

fn decrement_in_flight_bg_ops(sync: &VpnSyncState) {
    let mut cur = sync.in_flight_bg_ops.load(Ordering::SeqCst);
    loop {
        if cur == 0 {
            sync.stale_proxy_unreconciled.store(false, Ordering::SeqCst);
            return;
        }
        let next = cur - 1;
        match sync
            .in_flight_bg_ops
            .compare_exchange(cur, next, Ordering::SeqCst, Ordering::SeqCst)
        {
            Ok(_) => {
                if next == 0 {
                    sync.stale_proxy_unreconciled.store(false, Ordering::SeqCst);
                }
                return;
            }
            Err(actual) => cur = actual,
        }
    }
}

fn prepare_vpn_bg_op_run(
    op_epoch: u64,
    sync: &VpnSyncState,
    proxy: &VpnProxyServer,
    shield: &ShieldEngine,
) -> bool {
    let mirror = sync
        .authoritative_mirror
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if op_epoch != sync.mutation_epoch.load(Ordering::SeqCst) {
        return false;
    }
    if sync.stale_proxy_unreconciled.load(Ordering::SeqCst) {
        let mut restored = mirror.clone();
        restored.normalize();
        shield.set_netshield_mode(restored.netshield);
        proxy.update_config(restored);
        sync.stale_proxy_unreconciled.store(false, Ordering::SeqCst);
    }
    true
}

fn apply_epoch_guarded_vpn_sync(
    op_epoch: u64,
    op_seq: u64,
    sync: &VpnSyncState,
    proxy: &VpnProxyServer,
    shield: &ShieldEngine,
    authoritative_vpn: &mut VpnConfig,
) -> bool {
    let mut mirror = sync
        .authoritative_mirror
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let cur_epoch = sync.mutation_epoch.load(Ordering::SeqCst);
    let cur_latest_seq = sync.bg_op_seq.load(Ordering::SeqCst);
    let cur_in_flight = sync.in_flight_bg_ops.load(Ordering::SeqCst);
    let is_stale_proxy = sync.stale_proxy_unreconciled.load(Ordering::SeqCst);
    let accepted = if op_epoch == cur_epoch && !is_stale_proxy {
        let snap = proxy.snapshot();
        shield.set_netshield_mode(snap.netshield);
        apply_snapshot_to_vpn_config(authoritative_vpn, &snap);
        *mirror = authoritative_vpn.clone();
        true
    } else {
        if op_seq == cur_latest_seq || cur_in_flight <= 1 {
            let mut restored = authoritative_vpn.clone();
            restored.normalize();
            *mirror = restored.clone();
            shield.set_netshield_mode(restored.netshield);
            proxy.update_config(restored);
        }
        false
    };
    decrement_in_flight_bg_ops(sync);
    accepted
}

fn remove_vpn_server_from_config(vpn: &mut VpnConfig, id: &str) -> bool {
    let target = id.trim();
    let before = vpn.servers.len();
    vpn.servers.retain(|s| s.id != target || s.builtin);
    if vpn.servers.len() == before {
        return false;
    }
    if vpn.active_server_id == target {
        vpn.port_override = None;
        vpn.protocol_override = None;
    }
    if vpn.entry_server_id.as_deref() == Some(target) {
        vpn.entry_server_id = None;
    }
    true
}

fn merge_imported_vpn_passwords(vpn: &mut VpnConfig, imported: &[(VpnServer, VpnServerMeta)]) {
    for (srv, meta) in imported {
        if let Some(existing) = vpn
            .servers
            .iter_mut()
            .find(|s| s.host == srv.host && s.port == srv.port && s.protocol == srv.protocol)
        {
            existing.password = srv.password.clone();
        } else if srv.password.is_some() {
            let mut cloned = srv.clone();
            while vpn.servers.iter().any(|s| s.id == cloned.id) {
                cloned.id.push_str("-1");
            }
            vpn.server_meta.insert(cloned.id.clone(), meta.clone());
            vpn.servers.push(cloned);
        }
    }
}

fn parse_and_report_vpn_server_import(
    raw: &str,
    proxy: Option<&VpnProxyServer>,
) -> Result<Vec<(VpnServer, VpnServerMeta)>, String> {
    parse_server_import(raw).map_err(|err| {
        let msg = format!("Invalid server import payload: {err}");
        eprintln!("tpt-browser: {msg}");
        if let Some(p) = proxy {
            p.set_last_error(Some(msg.clone()));
        }
        msg
    })
}

#[allow(clippy::too_many_arguments)]
fn spawn_vpn_bg_op(
    thread_name: &str,
    proxy: &Arc<VpnProxyServer>,
    shield: &Arc<ShieldEngine>,
    ev_proxy: &EventLoopProxy<UserEvent>,
    window_id: WindowId,
    scope_id: u64,
    sync: &VpnSyncState,
    op: impl FnOnce(&VpnProxyServer) + Send + 'static,
) {
    let op_seq = sync.bg_op_seq.fetch_add(1, Ordering::SeqCst) + 1;
    sync.in_flight_bg_ops.fetch_add(1, Ordering::SeqCst);
    let op_epoch = sync.mutation_epoch.load(Ordering::SeqCst);
    let p = Arc::clone(proxy);
    let sh = Arc::clone(shield);
    let ev = ev_proxy.clone();
    let sync_in_thread = sync.clone();
    let sync_on_err = sync.clone();
    if std::thread::Builder::new()
        .name(thread_name.to_string())
        .spawn(move || {
            let _bg_guard = sync_in_thread
                .bg_op_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if prepare_vpn_bg_op_run(op_epoch, &sync_in_thread, &p, &sh) {
                op(&p);
            }
            if ev
                .send_event(UserEvent::VpnConfigSynced {
                    window_id,
                    scope_id,
                    op_epoch,
                    op_seq,
                })
                .is_err()
            {
                decrement_in_flight_bg_ops(&sync_in_thread);
            }
        })
        .is_err()
    {
        decrement_in_flight_bg_ops(&sync_on_err);
    }
}

fn resolve_vpn_sync_target_key<K: Copy + Eq>(
    originating: K,
    scope_id: u64,
    entries: impl IntoIterator<Item = (K, u64)>,
) -> Option<K> {
    let mut fallback = None;
    for (key, entry_scope_id) in entries {
        if key == originating {
            return Some(key);
        }
        if fallback.is_none() && entry_scope_id == scope_id {
            fallback = Some(key);
        }
    }
    fallback
}

#[allow(clippy::too_many_arguments)]
fn init_vpn_session_context(
    scope_id: u64,
    mut vpn_cfg: VpnConfig,
    vpn_addon_enabled: bool,
    proxy: &EventLoopProxy<UserEvent>,
    filters_dir: &Path,
    is_incognito: bool,
    preferred_language: Option<&str>,
    smartscreen_protection: bool,
) -> VpnSessionContext {
    vpn_cfg.normalize();
    let addon_installed = is_vpn_addon_installed();
    let should_start_vpn = (vpn_addon_enabled || vpn_cfg.enabled) && addon_installed;
    let missing_addon_while_enabled = vpn_cfg.enabled && !addon_installed;
    let (vpn_proxy, vpn_bind_error) = if should_start_vpn {
        match VpnProxyServer::start(vpn_cfg.clone()) {
            Ok(srv) => (Some(Arc::new(srv)), None),
            Err(err) => {
                let msg = format!("Failed to start built-in VPN proxy: {err}");
                eprintln!("tpt-browser: {msg}");
                (None, Some(msg))
            }
        }
    } else if missing_addon_while_enabled {
        (
            None,
            Some("Built-in VPN add-on (tpt-vpn.exe) is not installed.".to_string()),
        )
    } else {
        (None, None)
    };
    let proxy_arg = vpn_proxy
        .as_ref()
        .map(|p| format!("http://127.0.0.1:{}", p.port()))
        .or_else(|| {
            ((should_start_vpn || missing_addon_while_enabled)
                && vpn_cfg.enabled
                && vpn_cfg.kill_switch)
                .then(|| "http://127.0.0.1:1".to_string())
        });
    let browser_args = webview_hooks::build_browser_args_full(
        preferred_language,
        proxy_arg.as_deref(),
        proxy_arg.as_ref().map(|_| "<-loopback>"),
        if should_start_vpn {
            vpn_cfg
                .doh_provider
                .resolve_url(vpn_cfg.doh_custom_url.as_deref())
        } else {
            None
        },
        smartscreen_protection,
    );
    let shield = Arc::new(ShieldEngine::new());
    shield.set_netshield_mode(vpn_cfg.netshield);
    shield.set_proxy_port(vpn_proxy.as_ref().map(|p| p.port()));
    shield.set_proxy_auth(vpn_proxy.as_ref().map(|p| {
        let (u, pw) = p.proxy_auth_credentials();
        format!("{u}:{pw}")
    }));
    if let Some(ref proxy_srv) = vpn_proxy {
        let (malware, trackers, ads) = shield.netshield_domain_sets();
        proxy_srv.set_netshield_domains(malware, trackers, ads);
        let vpn_ev_proxy = proxy.clone();
        proxy_srv.set_on_state_change(Arc::new(move || {
            let _ = vpn_ev_proxy.send_event(UserEvent::VpnStateUpdated { scope_id });
        }));
    }
    shield.load_cached_engine(filters_dir);
    if !is_incognito {
        let refresh_proxy = proxy.clone();
        shield.spawn_background_refresh(
            filters_dir.to_path_buf(),
            false,
            Some(Box::new(move || {
                let _ = refresh_proxy.send_event(UserEvent::FilterListsUpdated);
            })),
        );
    }
    VpnSessionContext {
        scope_id,
        vpn_proxy,
        vpn_bind_error,
        shield,
        sync: VpnSyncState::new(vpn_cfg),
        browser_args,
    }
}

fn spawn_startup_vpn_optimize(
    ctx: &VpnSessionContext,
    vpn_cfg: &VpnConfig,
    proxy: &EventLoopProxy<UserEvent>,
    window_id: WindowId,
) {
    if vpn_cfg.enabled && vpn_cfg.auto_optimize_route {
        if let Some(ref proxy_srv) = ctx.vpn_proxy {
            spawn_vpn_bg_op(
                "tpt-vpn-startup-opt",
                proxy_srv,
                &ctx.shield,
                proxy,
                window_id,
                ctx.scope_id,
                &ctx.sync,
                |p| p.wait_for_startup_optimize(),
            );
        }
    }
}

fn ensure_normal_vpn_ctx<'a>(
    map: &'a mut HashMap<String, VpnSessionContext>,
    profile_id: &str,
    state: &Arc<RwLock<BrowserState>>,
    proxy: &EventLoopProxy<UserEvent>,
    filters_dir: &Path,
) -> (&'a VpnSessionContext, Option<VpnConfig>) {
    let mut newly_created_cfg = None;
    let next_scope = if map.is_empty() {
        NORMAL_VPN_SCOPE_ID
    } else {
        NEXT_VPN_SCOPE_ID.fetch_add(1, Ordering::Relaxed)
    };
    let ctx = map.entry(profile_id.to_string()).or_insert_with(|| {
        let (vpn_cfg, vpn_addon_enabled, pref_lang, smartscreen) = state
            .read()
            .map(|s| {
                (
                    s.vpn.clone(),
                    s.vpn_addon_enabled,
                    s.preferred_language.clone(),
                    s.smartscreen_protection,
                )
            })
            .unwrap_or_else(|_| (VpnConfig::default(), false, None, true));
        newly_created_cfg = Some(vpn_cfg.clone());
        init_vpn_session_context(
            next_scope,
            vpn_cfg,
            vpn_addon_enabled,
            proxy,
            filters_dir,
            false,
            pref_lang.as_deref(),
            smartscreen,
        )
    });
    (ctx, newly_created_cfg)
}

type FallbackSessionEndEntry = (String, Arc<RwLock<BrowserState>>, bool, Vec<u64>);

fn run_fallback_session_end_cleanup_with(
    entries: &[FallbackSessionEndEntry],
    now_unix: u64,
    mut persist: impl FnMut(&str, &BrowserState),
) {
    let mut by_profile: HashMap<&str, (&Arc<RwLock<BrowserState>>, Vec<u64>)> = HashMap::new();
    for (pid, st_lock, is_incognito, canceled_ids) in entries {
        if *is_incognito {
            continue;
        }
        let slot = by_profile
            .entry(pid.as_str())
            .or_insert_with(|| (st_lock, Vec::new()));
        slot.1.extend_from_slice(canceled_ids);
    }
    for (pid, (st_lock, canceled_ids)) in by_profile {
        if let Ok(mut st) = st_lock.try_write() {
            let dl_changed = st.mark_downloads_interrupted_on_close(&canceled_ids);
            let hist_changed = st.apply_exit_auto_delete(now_unix);
            if dl_changed || hist_changed {
                persist(pid, &st);
            }
        }
    }
}

fn run_fallback_session_end_cleanup(entries: &[FallbackSessionEndEntry], now_unix: u64) {
    run_fallback_session_end_cleanup_with(entries, now_unix, |pid, st| {
        let _ = st.save_async_for(pid);
    });
    let _ = BrowserState::flush_async_saves();
}

const MAX_IMPORT_FILE_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavigationPrecheck {
    AllowImmediate,
    CheckShield,
    RedirectFromInternal,
    Block,
}

fn is_safe_raster_data_image_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    [
        "data:image/png;",
        "data:image/jpeg;",
        "data:image/jpg;",
        "data:image/webp;",
        "data:image/gif;",
        "data:image/bmp;",
        "data:image/avif;",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix))
}

fn compute_devtools_dock_width_px(content_w: i32, scale: f64) -> i32 {
    let min_dt = (340.0 * scale).round() as i32;
    let max_dt = (640.0 * scale).round() as i32;
    let min_page = (320.0 * scale).round() as i32;
    let max_allowed = if content_w > min_page + min_dt {
        content_w - min_page
    } else {
        (content_w / 2).max(1)
    };
    let desired = ((content_w as f64) * 0.36).round() as i32;
    desired.clamp(min_dt.min(max_allowed), max_dt.min(max_allowed))
}

fn claimed_devtools_hwnds() -> &'static Mutex<HashSet<isize>> {
    static SET: std::sync::OnceLock<Mutex<HashSet<isize>>> = std::sync::OnceLock::new();
    SET.get_or_init(|| Mutex::new(HashSet::new()))
}

fn release_claimed_devtools_hwnd(hwnd: isize) {
    if let Ok(mut set) = claimed_devtools_hwnds().lock() {
        set.remove(&hwnd);
    }
}

impl BrowserController {
    fn start_devtools_dock_watcher(&self) {
        self.devtools_watch_ticks.set(0);
        if self.devtools_watcher_active.swap(true, Ordering::AcqRel) {
            return;
        }
        let active = Arc::clone(&self.devtools_watcher_active);
        let proxy = self.proxy.clone();
        let wid = self.window.id();
        std::thread::spawn(move || {
            while active.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(120));
                if proxy
                    .send_event(UserEvent::Window {
                        window_id: wid,
                        kind: WindowEventKind::SyncDockedDevTools,
                    })
                    .is_err()
                {
                    active.store(false, Ordering::Release);
                    break;
                }
            }
        });
    }

    fn sync_docked_devtools(&self, bring_to_top: bool) {
        if self.docked_devtools_hwnd.get().is_none() {
            let expected_pid = self
                .content_webviews
                .get(&self.tabs.active_tab_id())
                .and_then(|tw| webview_browser_process_id(&tw.webview))
                .or_else(|| webview_browser_process_id(&self.chrome_webview));
            let exclude: Vec<isize> = claimed_devtools_hwnds()
                .lock()
                .map(|s| s.iter().copied().collect())
                .unwrap_or_default();
            if let Some(hwnd) = find_devtools_hwnd(expected_pid, &exclude) {
                if let Ok(mut set) = claimed_devtools_hwnds().lock() {
                    set.insert(hwnd);
                }
                self.docked_devtools_hwnd.set(Some(hwnd));
                self.devtools_hidden_by_host.set(false);
                self.devtools_watch_ticks.set(0);
                self.update_visibility_and_bounds();
                return;
            }
            let ticks = self.devtools_watch_ticks.get().saturating_add(1);
            self.devtools_watch_ticks.set(ticks);
            if ticks >= 40 {
                self.devtools_watcher_active.store(false, Ordering::Release);
            }
            return;
        }
        let Some(dt_hwnd) = self.docked_devtools_hwnd.get() else {
            return;
        };
        let still_alive = if self.devtools_hidden_by_host.get() {
            is_valid_window(dt_hwnd)
        } else {
            is_valid_visible_window(dt_hwnd)
        };
        if !still_alive {
            release_claimed_devtools_hwnd(dt_hwnd);
            self.docked_devtools_hwnd.set(None);
            self.devtools_hidden_by_host.set(false);
            self.devtools_watcher_active.store(false, Ordering::Release);
            self.update_visibility_and_bounds();
            return;
        }
        if self.window.is_minimized() || self.is_fullscreen {
            if !self.devtools_hidden_by_host.get() {
                set_hwnd_visible(dt_hwnd, false);
                self.devtools_hidden_by_host.set(true);
            }
            return;
        }
        if self.devtools_hidden_by_host.get() {
            set_hwnd_visible(dt_hwnd, true);
            self.devtools_hidden_by_host.set(false);
        }
        let (vert_tabs, vert_collapsed) = self
            .state
            .read()
            .map(|s| (s.vertical_tabs, s.vertical_tabs_collapsed))
            .unwrap_or((false, false));
        let content_px = compute_content_rect_px(
            &self.window,
            self.is_fullscreen,
            self.show_bookmarks_bar(),
            vert_tabs,
            vert_collapsed,
        );
        let scale = self.window.scale_factor().max(0.5);
        let dt_w = compute_devtools_dock_width_px(content_px.2, scale);
        let left_w = (content_px.2 - dt_w).max(1);
        let (ox, oy) = window_client_origin_px(&self.window);
        position_docked_devtools_hwnd(
            dt_hwnd,
            ox + content_px.0 + left_w,
            oy + content_px.1,
            dt_w,
            content_px.3,
            bring_to_top,
        );
    }
}

fn evaluate_navigation_precheck(
    nav_url: &str,
    is_file_tab: bool,
    is_internal_tab: bool,
    consume_initial_data: impl FnOnce() -> bool,
) -> NavigationPrecheck {
    let trimmed_nav = nav_url.trim();
    if trimmed_nav
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("velo://"))
    {
        return NavigationPrecheck::Block;
    }
    if trimmed_nav.eq_ignore_ascii_case("about:blank") {
        return NavigationPrecheck::AllowImmediate;
    }
    if (trimmed_nav.starts_with("data:text/html") && consume_initial_data())
        || is_safe_raster_data_image_url(trimmed_nav)
        || trimmed_nav
            .get(..28)
            .is_some_and(|p| p.eq_ignore_ascii_case("data:application/pdf;base64,"))
    {
        return NavigationPrecheck::AllowImmediate;
    }
    if !is_safe_navigation_url_for_tab(nav_url, is_file_tab) {
        return NavigationPrecheck::Block;
    }
    if is_internal_tab {
        return NavigationPrecheck::RedirectFromInternal;
    }
    NavigationPrecheck::CheckShield
}

fn collect_visible_internal_tabs(
    tabs: &TabStateMachine,
    split_tabs: Option<(u64, u64)>,
) -> Vec<(u64, String)> {
    let mut ids = Vec::with_capacity(3);
    let active_id = tabs.active_tab_id();
    if active_id != 0 {
        ids.push(active_id);
    }
    if let Some((l, r)) = split_tabs {
        if !ids.contains(&l) {
            ids.push(l);
        }
        if !ids.contains(&r) {
            ids.push(r);
        }
    }
    ids.into_iter()
        .filter_map(|id| {
            tabs.tabs()
                .iter()
                .find(|t| t.id == id && !t.hibernated && is_internal_url(&t.url))
                .map(|t| (t.id, t.url.clone()))
        })
        .collect()
}

fn read_bounded_import_file(path: &str, max_bytes: u64) -> Result<String, String> {
    use std::io::Read;
    let meta = std::fs::metadata(path).map_err(|e| format!("{e}"))?;
    if meta.len() > max_bytes {
        return Err(format!(
            "file too large (max {} MiB).",
            max_bytes / (1024 * 1024)
        ));
    }
    let file = std::fs::File::open(path).map_err(|e| format!("{e}"))?;
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(max_bytes as usize));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{e}"))?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!(
            "file too large (max {} MiB).",
            max_bytes / (1024 * 1024)
        ));
    }
    String::from_utf8(bytes).map_err(|e| format!("{e}"))
}

#[allow(clippy::too_many_arguments)]
fn create_browser_controller(
    target: &EventLoopWindowTarget<UserEvent>,
    proxy: &EventLoopProxy<UserEvent>,
    profile_id: &str,
    profiles: &Arc<RwLock<ProfilesRegistry>>,
    state: &Arc<RwLock<BrowserState>>,
    open_controllers: &OpenControllersRegistry,
    vpn_ctx: &VpnSessionContext,
    is_incognito: bool,
    is_secondary_window: bool,
    restored_tabs: &[SavedTab],
    initial_url: Option<&str>,
    start_maximized: bool,
    detached_tab: Option<(TabInfo, Option<TabWebView>)>,
    initial_pos_px: Option<(i32, i32)>,
    shared_incognito: Option<SharedIncognitoSession>,
    managed_popup: Option<ManagedPopupInit>,
) -> Result<(WindowId, BrowserController), String> {
    let title = if is_incognito {
        "TPT (Incognito)".to_string()
    } else {
        let prof_name = profiles
            .read()
            .ok()
            .and_then(|r| r.get(profile_id).map(|p| p.name.clone()))
            .filter(|n| !n.is_empty() && n != "Personal");
        match prof_name {
            Some(name) => format!("TPT — {name}"),
            None => "TPT".to_string(),
        }
    };
    let is_managed_popup = managed_popup.is_some();
    let (init_w, init_h, min_w, min_h, eff_maximized, popup_env) = match managed_popup {
        Some(mp) => {
            let (w, h) = mp.size.unwrap_or((900.0, 680.0));
            (w.clamp(480.0, 1400.0), h.clamp(380.0, 1000.0), 420.0, 320.0, false, Some(mp.env))
        }
        None if start_maximized => (1280.0, 820.0, 640.0, 420.0, true, None),
        None => (1160.0, 760.0, 640.0, 420.0, false, None),
    };
    let mut builder = WindowBuilder::new()
        .with_title(&title)
        .with_decorations(false)
        .with_maximized(eff_maximized)
        .with_visible(false)
        .with_inner_size(LogicalSize::new(init_w, init_h))
        .with_min_inner_size(LogicalSize::new(min_w, min_h));
    if let Some((px, py)) = initial_pos_px {
        builder = builder.with_position(wry::dpi::PhysicalPosition::new(px, py));
    }
    let window = builder
        .build(target)
        .map_err(|e| format!("Failed to create TPT Browser window: {e}"))?;
    let id = window.id();
    let controller = BrowserController::new(
        window,
        proxy.clone(),
        profile_id.to_string(),
        Arc::clone(profiles),
        Arc::clone(state),
        Arc::clone(open_controllers),
        vpn_ctx,
        is_incognito,
        is_secondary_window || is_managed_popup,
        restored_tabs,
        initial_url,
        eff_maximized,
        detached_tab,
        shared_incognito,
        popup_env,
    )
    .map_err(|e| format!("Failed to initialize WebView2: {e}"))?;
    Ok((id, controller))
}

static UPDATE_CHECK_RUNNING: AtomicBool = AtomicBool::new(false);
static UPDATE_SWAP_SPAWNED: AtomicBool = AtomicBool::new(false);
static AUTO_UPDATE_ON_EXIT_ARMED: AtomicBool = AtomicBool::new(false);
static VPN_ADDON_INSTALLING: AtomicBool = AtomicBool::new(false);
static PENDING_VPN_ADDON_UNINSTALL: AtomicBool = AtomicBool::new(false);

fn shared_update_status() -> &'static RwLock<UpdateStatus> {
    static STATUS: std::sync::OnceLock<RwLock<UpdateStatus>> = std::sync::OnceLock::new();
    STATUS.get_or_init(|| RwLock::new(UpdateStatus::Idle))
}

fn shared_vpn_addon_status() -> &'static RwLock<VpnAddonInstallStatus> {
    static STATUS: std::sync::OnceLock<RwLock<VpnAddonInstallStatus>> = std::sync::OnceLock::new();
    STATUS.get_or_init(|| RwLock::new(VpnAddonInstallStatus::Idle))
}

fn current_vpn_addon_status() -> VpnAddonInstallStatus {
    shared_vpn_addon_status()
        .read()
        .map(|s| s.clone())
        .unwrap_or_default()
}

fn current_update_status() -> UpdateStatus {
    shared_update_status()
        .read()
        .map(|s| s.clone())
        .unwrap_or_default()
}

fn spawn_update_check(proxy: EventLoopProxy<UserEvent>) {
    if UPDATE_CHECK_RUNNING.swap(true, Ordering::AcqRel) {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("tpt-updater".to_string())
        .spawn(move || {
            let status_proxy = proxy.clone();
            let result = check_and_stage_update(|st| {
                let _ = status_proxy.send_event(UserEvent::UpdateStatusChanged(st));
            });
            let final_status = match result {
                Ok(st) => st,
                Err(message) => UpdateStatus::Error { message },
            };
            let _ = proxy.send_event(UserEvent::UpdateStatusChanged(final_status));
            UPDATE_CHECK_RUNNING.store(false, Ordering::Release);
        });
}

fn main() {
    let _ = harden_dll_search_path();
    set_process_app_user_model_id();
    if !is_non_default_desktop() {
        let _ = register_default_browser_capabilities();
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    let start_incognito = args.iter().any(|a| a.eq_ignore_ascii_case("--incognito"));
    let cli_profile = args
        .iter()
        .find_map(|a| a.strip_prefix("--profile="))
        .map(tpt_browser::storage::sanitize_profile_id);
    let initial_url = args
        .iter()
        .find(|a| !a.trim().is_empty() && !a.starts_with('-'))
        .filter(|u| is_safe_external_open_url(u, &resolve_input(u)))
        .cloned();

    let mut instance_guard = if start_incognito {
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

    let mut profiles_reg = ProfilesRegistry::load();
    let active_profile_id = cli_profile
        .filter(|id| profiles_reg.get(id).is_some())
        .unwrap_or_else(|| profiles_reg.active_profile_id.clone());
    if profiles_reg.active_profile_id != active_profile_id {
        profiles_reg.active_profile_id = active_profile_id.clone();
        if !start_incognito {
            let _ = profiles_reg.save();
        }
    }
    let shared_profiles = Arc::new(RwLock::new(profiles_reg));

    let mut loaded_state = BrowserState::load_for(&active_profile_id);
    if loaded_state.vpn.enabled && !loaded_state.vpn_addon_enabled && is_vpn_addon_installed() {
        loaded_state.vpn_addon_enabled = true;
    }
    set_shortcut_overrides(&loaded_state.shortcut_overrides);
    let max_dl_id = loaded_state.downloads.iter().map(|d| d.id).max().unwrap_or(0);
    NEXT_DOWNLOAD_ID.store(max_dl_id.saturating_add(1).max(1), Ordering::Relaxed);
    let restored_tabs = if start_incognito || !loaded_state.restore_session_on_startup {
        Vec::new()
    } else {
        loaded_state.load_tabs()
    };
    cleanup_old_exe();
    cleanup_stale_incognito_dirs();
    if !start_incognito {
        spawn_update_check(proxy.clone());
    }
    let startup_vpn_cfg = loaded_state.vpn.clone();
    let startup_vpn_addon_enabled = loaded_state.vpn_addon_enabled;
    let startup_pref_lang = loaded_state.preferred_language.clone();
    let startup_smartscreen = loaded_state.smartscreen_protection;
    let shared_state = Arc::new(RwLock::new(loaded_state));
    let profile_states: Rc<RefCell<HashMap<String, Arc<RwLock<BrowserState>>>>> =
        Rc::new(RefCell::new(HashMap::new()));
    profile_states
        .borrow_mut()
        .insert(active_profile_id.clone(), Arc::clone(&shared_state));

    let filters_dir = BrowserState::filters_dir();
    let mut normal_vpn_ctxs: HashMap<String, VpnSessionContext> = HashMap::new();
    if !start_incognito {
        normal_vpn_ctxs.insert(
            active_profile_id.clone(),
            init_vpn_session_context(
                NORMAL_VPN_SCOPE_ID,
                startup_vpn_cfg.clone(),
                startup_vpn_addon_enabled,
                &proxy,
                &filters_dir,
                false,
                startup_pref_lang.as_deref(),
                startup_smartscreen,
            ),
        );
    }

    let controllers: Rc<RefCell<HashMap<WindowId, BrowserController>>> =
        Rc::new(RefCell::new(HashMap::new()));
    let open_controllers: OpenControllersRegistry = Arc::new(Mutex::new(HashMap::new()));
    let first_ctx_owned;
    let first_ctx = if start_incognito {
        first_ctx_owned = init_vpn_session_context(
            NEXT_VPN_SCOPE_ID.fetch_add(1, Ordering::Relaxed),
            startup_vpn_cfg.clone(),
            startup_vpn_addon_enabled,
            &proxy,
            &filters_dir,
            true,
            startup_pref_lang.as_deref(),
            startup_smartscreen,
        );
        &first_ctx_owned
    } else {
        normal_vpn_ctxs
            .get(&active_profile_id)
            .expect("normal VPN session context initialized")
    };
    let (first_id, first_ctrl) = match create_browser_controller(
        &event_loop,
        &proxy,
        &active_profile_id,
        &shared_profiles,
        &shared_state,
        &open_controllers,
        first_ctx,
        start_incognito,
        false,
        &restored_tabs,
        initial_url.as_deref(),
        true,
        None,
        None,
        None,
        None,
    ) {
        Ok(res) => res,
        Err(err) => {
            #[cfg(target_os = "windows")]
            {
                use windows::core::PCWSTR;
                use windows::Win32::UI::WindowsAndMessaging::{
                    MessageBoxW, MB_ICONERROR, MB_OK,
                };
                let msg: Vec<u16> = format!(
                    "TPT Browser failed to start. Ensure Microsoft Edge WebView2 Runtime is installed.\n\nDetails: {err}\0"
                )
                .encode_utf16()
                .collect();
                let title: Vec<u16> = "TPT Browser\0".encode_utf16().collect();
                unsafe {
                    MessageBoxW(
                        None,
                        PCWSTR(msg.as_ptr()),
                        PCWSTR(title.as_ptr()),
                        MB_OK | MB_ICONERROR,
                    );
                }
            }
            eprintln!("Failed to start TPT Browser window: {err}");
            std::process::exit(1);
        }
    };
    fn register_controller(
        controllers: &mut HashMap<WindowId, BrowserController>,
        open_controllers: &OpenControllersRegistry,
        id: WindowId,
        ctrl: BrowserController,
    ) {
        if let Ok(mut reg) = open_controllers.lock() {
            reg.insert(
                id,
                (
                    ctrl.profile_id.clone(),
                    Arc::clone(&ctrl.state),
                    ctrl.is_incognito,
                ),
            );
        }
        controllers.insert(id, ctrl);
    }

    register_controller(
        &mut controllers.borrow_mut(),
        &open_controllers,
        first_id,
        first_ctrl,
    );
    spawn_startup_vpn_optimize(first_ctx, &startup_vpn_cfg, &proxy, first_id);

    {
        let end_controllers = Rc::clone(&controllers);
        let end_open_controllers = Arc::clone(&open_controllers);
        let end_proxy = proxy.clone();
        set_session_end_callback(move || {
            if let Ok(mut ctrls) = end_controllers.try_borrow_mut() {
                let ids: Vec<WindowId> = ctrls.keys().copied().collect();
                for wid in ids {
                    let preserve_for_resume = ctrls
                        .get(&wid)
                        .map(|c| !c.is_incognito)
                        .unwrap_or(true);
                    let canceled_ids = cleanup_window_download_ops(wid, preserve_for_resume);
                    cancel_pending_new_window_requests_for_window(wid);
                    cancel_pending_permission_requests_for_window(wid);
                    if let Ok(mut reg) = end_open_controllers.lock() {
                        reg.remove(&wid);
                    }
                    if let Some(mut ctrl) = ctrls.remove(&wid) {
                        let save_session_tabs = !ctrl.is_incognito && !ctrl.is_secondary_window;
                        let is_last_profile = !ctrl.is_incognito
                            && !ctrls
                                .values()
                                .any(|other| !other.is_incognito && other.profile_id == ctrl.profile_id);
                        let is_last_normal = !ctrl.is_incognito
                            && !ctrls.values().any(|other| !other.is_incognito);
                        ctrl.prepare_exit(
                            &canceled_ids,
                            save_session_tabs,
                            is_last_profile,
                            is_last_normal,
                        );
                    }
                }
                clear_pending_transferred_webviews();
            } else {
                let snapshot: Vec<(WindowId, String, Arc<RwLock<BrowserState>>, bool)> =
                    end_open_controllers
                        .lock()
                        .map(|reg| {
                            reg.iter()
                                .map(|(&wid, (pid, st, incog))| {
                                    (wid, pid.clone(), Arc::clone(st), *incog)
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                let entries: Vec<FallbackSessionEndEntry> = snapshot
                    .into_iter()
                    .map(|(wid, pid, st, incog)| {
                        let canceled_ids = cleanup_window_download_ops(wid, !incog);
                        cancel_pending_new_window_requests_for_window(wid);
                        cancel_pending_permission_requests_for_window(wid);
                        (pid, st, incog, canceled_ids)
                    })
                    .collect();
                run_fallback_session_end_cleanup(&entries, BrowserState::now_unix());
            }
            let _ = end_proxy.send_event(UserEvent::SessionEnding);
        });
    }

    let timer_proxy = proxy.clone();
    std::thread::spawn(move || {
        let mut tick: u64 = 0;
        loop {
            std::thread::sleep(Duration::from_secs(1));
            tick = tick.wrapping_add(1);
            if timer_proxy.send_event(UserEvent::OcclusionTick).is_err() {
                break;
            }
            if tick.is_multiple_of(5)
                && timer_proxy
                    .send_event(UserEvent::AutoHibernateTick)
                    .is_err()
            {
                break;
            }
        }
    });

    enum ActiveTabDrag {
        Floating {
            window_id: WindowId,
            grab_offset_x: f64,
            detached_from: Option<WindowId>,
            started_at: Instant,
        },
        Attached {
            window_id: WindowId,
            tab_id: u64,
            grab_offset_x: f64,
            last_client_x: i32,
        },
    }

    let mut active_tab_drag: Option<ActiveTabDrag> = None;

    fn begin_attached_tab_drag(
        controllers: &HashMap<WindowId, BrowserController>,
        active_tab_drag: &mut Option<ActiveTabDrag>,
        target_id: WindowId,
        tab_id: u64,
        cx: i32,
        grab_offset_x: f64,
    ) {
        if let Some(ActiveTabDrag::Attached { window_id, .. }) = active_tab_drag.take() {
            if let Some(prev) = controllers.get(&window_id) {
                set_attached_tab_drag_timer(&prev.window, false);
            }
        }
        if let Some(target_ctrl) = controllers.get(&target_id) {
            let (ox, _) = window_client_origin_px(&target_ctrl.window);
            let scale = target_ctrl.window.scale_factor().max(0.5);
            let client_x = (cx - ox) as f64 / scale;
            bring_window_to_front(&target_ctrl.window);
            target_ctrl.start_external_tab_drag(tab_id, client_x, grab_offset_x);
            set_attached_tab_drag_timer(&target_ctrl.window, true);
            *active_tab_drag = Some(ActiveTabDrag::Attached {
                window_id: target_id,
                tab_id,
                grab_offset_x,
                last_client_x: client_x.round() as i32,
            });
        }
    }

    fn close_window(
        window_id: WindowId,
        controllers: &mut HashMap<WindowId, BrowserController>,
        open_controllers: &OpenControllersRegistry,
        normal_vpn_ctxs: &mut HashMap<String, VpnSessionContext>,
        active_tab_drag: &mut Option<ActiveTabDrag>,
        control_flow: &mut ControlFlow,
    ) {
        if matches!(
            active_tab_drag,
            Some(ActiveTabDrag::Floating { window_id: wid, .. } | ActiveTabDrag::Attached { window_id: wid, .. })
            if *wid == window_id
        ) {
            if let Some(ActiveTabDrag::Attached { window_id: wid, .. }) = active_tab_drag.take() {
                if let Some(ctrl) = controllers.get(&wid) {
                    set_attached_tab_drag_timer(&ctrl.window, false);
                }
            }
        }
        let preserve_for_resume = controllers
            .get(&window_id)
            .map(|c| !c.is_incognito)
            .unwrap_or(true);
        let canceled_ids = cleanup_window_download_ops(window_id, preserve_for_resume);
        cancel_pending_new_window_requests_for_window(window_id);
        cancel_pending_permission_requests_for_window(window_id);
        if let Ok(mut reg) = open_controllers.lock() {
            reg.remove(&window_id);
        }
        if let Some(mut ctrl) = controllers.remove(&window_id) {
            let save_session_tabs = !ctrl.is_incognito && !ctrl.is_secondary_window;
            let is_last_profile = !ctrl.is_incognito
                && !controllers
                    .values()
                    .any(|other| !other.is_incognito && other.profile_id == ctrl.profile_id);
            let is_last_normal = !ctrl.is_incognito
                && !controllers.values().any(|other| !other.is_incognito);
            ctrl.prepare_exit(
                &canceled_ids,
                save_session_tabs,
                is_last_profile,
                is_last_normal,
            );
            // Promote a surviving normal window of the same profile so its tabs are persisted on exit.
            if save_session_tabs {
                if let Some(survivor) = controllers
                    .values_mut()
                    .find(|other| !other.is_incognito && other.profile_id == ctrl.profile_id)
                {
                    survivor.is_secondary_window = false;
                    survivor.persist_session_tabs();
                }
            }
            let scope_id = ctrl.vpn_scope_id;
            let still_has_scope = controllers.values().any(|other| other.vpn_scope_id == scope_id);
            if !still_has_scope {
                if !ctrl.is_incognito {
                    normal_vpn_ctxs.remove(&ctrl.profile_id);
                }
                if let Some(ref p) = ctrl.vpn_proxy {
                    p.shutdown();
                }
            }
        }
        if !canceled_ids.is_empty() {
            for other in controllers.values_mut() {
                if !other.is_incognito {
                    other.sync_ui();
                }
            }
        }
        if controllers.is_empty() {
            if PENDING_VPN_ADDON_UNINSTALL.swap(false, Ordering::AcqRel) {
                let _ = uninstall_vpn_addon();
            }
            if AUTO_UPDATE_ON_EXIT_ARMED.swap(false, Ordering::AcqRel)
                && has_staged_update()
                && !UPDATE_SWAP_SPAWNED.swap(true, Ordering::AcqRel)
            {
                if let Err(err) = spawn_swap_on_exit(false) {
                    UPDATE_SWAP_SPAWNED.store(false, Ordering::Release);
                    eprintln!("tpt-browser: failed to spawn exit updater: {err}");
                }
            }
            clear_pending_transferred_webviews();
            *control_flow = ControlFlow::Exit;
        }
    }

    event_loop.run(move |event, event_loop_target, control_flow| {
        *control_flow = ControlFlow::Wait;
        let Ok(mut controllers_guard) = controllers.try_borrow_mut() else {
            return;
        };
        let controllers = &mut *controllers_guard;
        let Ok(mut profile_states_guard) = profile_states.try_borrow_mut() else {
            return;
        };
        let profile_states = &mut *profile_states_guard;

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
                    .find(|c| c.extension_popup_window_id() == Some(window_id))
                {
                    ctrl.hide_extension_popup(false);
                } else if let Some(ctrl) = controllers
                    .values_mut()
                    .find(|c| c.tab_hover_popup_window_id() == Some(window_id))
                {
                    ctrl.hide_tab_hover_popup();
                } else if let Some(ctrl) = controllers
                    .values_mut()
                    .find(|c| c.omnibox_popup_window_id() == Some(window_id))
                {
                    ctrl.hide_omnibox_popup();
                } else {
                    if controllers
                        .get(&window_id)
                        .is_some_and(|c| c.modal_dialog_count > 0)
                    {
                        return;
                    }
                    close_window(window_id, controllers, &open_controllers, &mut normal_vpn_ctxs, &mut active_tab_drag, control_flow);
                }
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::Focused(true),
                ..
            } => {
                if let Some(ctrl) = controllers.get_mut(&window_id) {
                    ctrl.window_occluded.set(false);
                    set_current_process_efficiency_mode(false);
                    ctrl.ensure_webview_health();
                    if !ctrl.window.is_minimized() {
                        ctrl.update_visibility_and_bounds();
                    }
                    ctrl.refresh_default_browser_status();
                    ctrl.hide_tab_hover_popup();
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
                    if ctrl.should_hide_extension_popup_on_blur() {
                        ctrl.hide_extension_popup(true);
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
                    .find(|c| c.extension_popup_window_id() == Some(window_id))
                {
                    if ctrl.should_hide_extension_popup_on_blur() {
                        ctrl.hide_extension_popup(true);
                    }
                } else if controllers
                    .values()
                    .any(|c| {
                        c.tab_hover_popup_window_id() == Some(window_id)
                            || c.omnibox_popup_window_id() == Some(window_id)
                    })
                {
                    // Non-activating hover/omnibox popups manage dismissal via hover/blur hooks.
                } else if let Some(ctrl) = controllers.get_mut(&window_id) {
                    ctrl.hide_tab_hover_popup();
                    ctrl.hide_omnibox_popup();
                    ctrl.flush_dirty_state();
                    sync_windows_occlusion_and_power(controllers, active_tab_drag.is_some());
                }
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::Moved(_),
                ..
            } => {
                if let Some(ctrl) = controllers.get_mut(&window_id) {
                    ctrl.hide_all_popups();
                    ctrl.sync_docked_devtools(false);
                }
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::Resized(_),
                ..
            } => {
                if let Some(ctrl) = controllers.get_mut(&window_id) {
                    ctrl.hide_all_popups();
                    ctrl.update_visibility_and_bounds();
                    let now_max = ctrl.window.is_maximized();
                    if ctrl.last_is_maximized.replace(now_max) != now_max {
                        ctrl.sync_chrome_ui();
                    }
                }
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::ScaleFactorChanged { .. },
                ..
            } => {
                if let Some(ctrl) = controllers.get_mut(&window_id) {
                    ctrl.hide_all_popups();
                    ctrl.update_visibility_and_bounds();
                    ctrl.sync_chrome_ui();
                }
            }
            Event::UserEvent(user_event) => match user_event {
                UserEvent::Window { window_id, kind } => match kind {
                    WindowEventKind::CloseWindow => {
                        if controllers
                            .get(&window_id)
                            .is_some_and(|c| c.modal_dialog_count > 0)
                        {
                            return;
                        }
                        close_window(window_id, controllers, &open_controllers, &mut normal_vpn_ctxs, &mut active_tab_drag, control_flow);
                    }
                    WindowEventKind::DownloadSaveDialogCompleted { prompt_id, path } => {
                        if let Some(ctrl) = controllers.get_mut(&window_id) {
                            ctrl.end_modal_dialog();
                        }
                        complete_pending_download_prompt(prompt_id, path);
                    }
                    other => {
                        if let Some(ctrl) = controllers.get_mut(&window_id) {
                            ctrl.handle_window_event(other, event_loop_target);
                        }
                    }
                },
                UserEvent::OpenNewWindow(url_opt) => {
                    let pid = shared_profiles
                        .read()
                        .map(|r| r.active_profile_id.clone())
                        .unwrap_or_else(|_| "default".to_string());
                    let p_state = profile_states
                        .entry(pid.clone())
                        .or_insert_with(|| Arc::new(RwLock::new(BrowserState::load_for(&pid))))
                        .clone();
                    let (vpn_ctx, lazy_cfg) = ensure_normal_vpn_ctx(
                        &mut normal_vpn_ctxs,
                        &pid,
                        &p_state,
                        &proxy,
                        &filters_dir,
                    );
                    if let Ok((id, ctrl)) = create_browser_controller(
                        event_loop_target,
                        &proxy,
                        &pid,
                        &shared_profiles,
                        &p_state,
                        &open_controllers,
                        vpn_ctx,
                        false,
                        true,
                        &[],
                        url_opt.as_deref(),
                        true,
                        None,
                        None,
                        None,
                        None,
                    ) {
                        register_controller(controllers, &open_controllers, id, ctrl);
                        if let Some(ref vpn_cfg) = lazy_cfg {
                            spawn_startup_vpn_optimize(vpn_ctx, vpn_cfg, &proxy, id);
                        }
                    }
                }
                UserEvent::OpenManagedPopupWindow {
                    request_id,
                    source_window_id,
                    url,
                    width,
                    height,
                } => {
                    let Some(env) = take_pending_new_window_environment(request_id) else {
                        complete_pending_new_window_request(request_id, None);
                        return;
                    };
                    let src_info = controllers.get(&source_window_id).map(|src| {
                        let ctx = VpnSessionContext {
                            scope_id: src.vpn_scope_id,
                            vpn_proxy: src.vpn_proxy.clone(),
                            vpn_bind_error: src.vpn_bind_error.clone(),
                            shield: Arc::clone(&src.shield),
                            sync: src.vpn_sync.clone(),
                            browser_args: src.browser_args.clone(),
                        };
                        let shared_incog = if src.is_incognito {
                            Some(SharedIncognitoSession {
                                dir: src
                                    ._incognito_dir_guard
                                    .as_ref()
                                    .map(|g| (src.web_context_dir.clone(), Arc::clone(g))),
                                disabled_shield: src.incognito_disabled_shield.clone(),
                                allowed_popup_hosts: src.incognito_allowed_popup_hosts.clone(),
                                allowed_local_network_hosts: src
                                    .incognito_allowed_local_network_hosts
                                    .clone(),
                                permissions: src.incognito_permissions.clone(),
                                default_permissions: src.incognito_default_permissions.clone(),
                                vpn: src.incognito_vpn.clone(),
                                vpn_sync_timezone: src.incognito_vpn_sync_timezone.clone(),
                                tracking_prevention: Some(src.incognito_tracking_prevention),
                                fingerprint_protection: Some(src.incognito_fingerprint_protection),
                                force_dark_mode: Some(src.incognito_force_dark_mode),
                                search_engine: src.incognito_search_engine,
                            })
                        } else {
                            None
                        };
                        (
                            src.profile_id.clone(),
                            src.is_incognito,
                            Arc::clone(&src.state),
                            ctx,
                            shared_incog,
                        )
                    });
                    let Some((pid, is_incog, p_state, vpn_ctx, shared_incog)) = src_info else {
                        complete_pending_new_window_request(request_id, None);
                        return;
                    };
                    let initial_url = if is_http_or_https(&url) {
                        url.as_str()
                    } else {
                        "about:blank"
                    };
                    match create_browser_controller(
                        event_loop_target,
                        &proxy,
                        &pid,
                        &shared_profiles,
                        &p_state,
                        &open_controllers,
                        &vpn_ctx,
                        is_incog,
                        true,
                        &[],
                        Some(initial_url),
                        false,
                        None,
                        None,
                        shared_incog,
                        Some(ManagedPopupInit {
                            size: width.zip(height),
                            env,
                        }),
                    ) {
                        Ok((id, ctrl)) => {
                            let core_wv2 = ctrl.active_tab_core_webview2();
                            complete_pending_new_window_request(request_id, core_wv2);
                            register_controller(controllers, &open_controllers, id, ctrl);
                        }
                        Err(_) => {
                            complete_pending_new_window_request(request_id, None);
                        }
                    }
                }
                UserEvent::OpenIncognitoWindow(url_opt) => {
                    let pid = shared_profiles
                        .read()
                        .map(|r| r.active_profile_id.clone())
                        .unwrap_or_else(|_| "default".to_string());
                    let p_state = profile_states
                        .entry(pid.clone())
                        .or_insert_with(|| {
                            Arc::new(RwLock::new(BrowserState::load_for(&pid)))
                        })
                        .clone();
                    let (incog_vpn_cfg, incog_vpn_addon, incog_pref_lang, incog_smartscreen) = p_state
                        .read()
                        .map(|s| {
                            (
                                s.vpn.clone(),
                                s.vpn_addon_enabled,
                                s.preferred_language.clone(),
                                s.smartscreen_protection,
                            )
                        })
                        .unwrap_or_else(|_| (VpnConfig::default(), false, None, true));
                    let incog_ctx = init_vpn_session_context(
                        NEXT_VPN_SCOPE_ID.fetch_add(1, Ordering::Relaxed),
                        incog_vpn_cfg.clone(),
                        incog_vpn_addon,
                        &proxy,
                        &filters_dir,
                        true,
                        incog_pref_lang.as_deref(),
                        incog_smartscreen,
                    );
                    if let Ok((id, ctrl)) = create_browser_controller(
                        event_loop_target,
                        &proxy,
                        &pid,
                        &shared_profiles,
                        &p_state,
                        &open_controllers,
                        &incog_ctx,
                        true,
                        false,
                        &[],
                        url_opt.as_deref(),
                        true,
                        None,
                        None,
                        None,
                        None,
                    ) {
                        register_controller(controllers, &open_controllers, id, ctrl);
                        spawn_startup_vpn_optimize(&incog_ctx, &incog_vpn_cfg, &proxy, id);
                    }
                }
                UserEvent::OpenProfileWindow {
                    profile_id,
                    initial_url,
                } => {
                    if let Ok(mut reg) = shared_profiles.write() {
                        if reg.get(&profile_id).is_some() && reg.active_profile_id != profile_id {
                            reg.active_profile_id = profile_id.clone();
                            let _ = reg.save();
                        }
                    }
                    if let Some(existing) = controllers
                        .values_mut()
                        .find(|c| !c.is_incognito && c.profile_id == profile_id)
                    {
                        existing.window.set_focus();
                        if let Some(u) = initial_url {
                            existing.open_url_in_new_tab(&u);
                        }
                    } else {
                        let p_state = profile_states
                            .entry(profile_id.clone())
                            .or_insert_with(|| {
                                Arc::new(RwLock::new(BrowserState::load_for(&profile_id)))
                            })
                            .clone();
                        let tabs_to_restore = if initial_url.is_none() {
                            p_state
                                .read()
                                .ok()
                                .filter(|s| s.restore_session_on_startup)
                                .map(|s| s.load_tabs())
                                .unwrap_or_default()
                        } else {
                            Vec::new()
                        };
                        let (vpn_ctx, lazy_cfg) = ensure_normal_vpn_ctx(
                            &mut normal_vpn_ctxs,
                            &profile_id,
                            &p_state,
                            &proxy,
                            &filters_dir,
                        );
                        if let Ok((id, ctrl)) = create_browser_controller(
                            event_loop_target,
                            &proxy,
                            &profile_id,
                            &shared_profiles,
                            &p_state,
                            &open_controllers,
                            vpn_ctx,
                            false,
                            false,
                            &tabs_to_restore,
                            initial_url.as_deref(),
                            true,
                            None,
                            None,
                            None,
                            None,
                        ) {
                            register_controller(controllers, &open_controllers, id, ctrl);
                            if let Some(ref vpn_cfg) = lazy_cfg {
                                spawn_startup_vpn_optimize(vpn_ctx, vpn_cfg, &proxy, id);
                            }
                        }
                    }
                    for ctrl in controllers.values() {
                        ctrl.sync_ui();
                    }
                }
                UserEvent::OpenDetachedTabWindow {
                    source_window_id,
                    profile_id,
                    is_incognito,
                    tab,
                    transfer_token,
                    grab_offset_x,
                    cursor_pos,
                } => {
                    let transferred_wv = transfer_token.and_then(take_transferred_webview);
                    let was_pinned = tab.pinned;
                    if let Some((cx, cy)) = cursor_pos {
                        if let Some(target_id) = find_merge_target_window(
                            controllers,
                            source_window_id,
                            &profile_id,
                            is_incognito,
                            cx,
                            cy,
                        ) {
                            let will_attach = is_left_mouse_button_down() && !was_pinned;
                            let new_tab_id = controllers
                                .get_mut(&target_id)
                                .map(|t| {
                                    t.insert_merged_tab(
                                        *tab.clone(),
                                        Some(cx),
                                        transferred_wv,
                                        !will_attach,
                                    )
                                });
                            if let Some(tab_id) = new_tab_id {
                                if will_attach {
                                    begin_attached_tab_drag(
                                        controllers,
                                        &mut active_tab_drag,
                                        target_id,
                                        tab_id,
                                        cx,
                                        grab_offset_x,
                                    );
                                }
                            }
                            return;
                        }
                    }
                    let p_state = profile_states
                        .entry(profile_id.clone())
                        .or_insert_with(|| {
                            Arc::new(RwLock::new(BrowserState::load_for(&profile_id)))
                        })
                        .clone();
                    let scale = event_loop_target
                        .primary_monitor()
                        .map(|m| m.scale_factor())
                        .unwrap_or(1.0);
                    let win_w = (1160.0 * scale).round() as i32;
                    let win_h = (760.0 * scale).round() as i32;
                    let initial_pos_px = cursor_pos.map(|(cx, cy)| {
                        let work = monitor_work_area_for_point(cx, cy)
                            .unwrap_or((0, 0, win_w + 400, win_h + 200));
                        compute_detached_window_pos_px(
                            cx,
                            cy,
                            grab_offset_x,
                            win_w,
                            win_h,
                            work,
                            scale,
                        )
                    });
                    if is_incognito {
                        let shared_source = controllers
                            .get(&source_window_id)
                            .filter(|src| src.is_incognito)
                            .map(|src| {
                                let ctx = VpnSessionContext {
                                    scope_id: src.vpn_scope_id,
                                    vpn_proxy: src.vpn_proxy.clone(),
                                    vpn_bind_error: src.vpn_bind_error.clone(),
                                    shield: Arc::clone(&src.shield),
                                    sync: src.vpn_sync.clone(),
                                    browser_args: src.browser_args.clone(),
                                };
                                let session = SharedIncognitoSession {
                                    dir: src
                                        ._incognito_dir_guard
                                        .as_ref()
                                        .map(|g| (src.web_context_dir.clone(), Arc::clone(g))),
                                    disabled_shield: src.incognito_disabled_shield.clone(),
                                    allowed_popup_hosts: src.incognito_allowed_popup_hosts.clone(),
                                    allowed_local_network_hosts: src
                                        .incognito_allowed_local_network_hosts
                                        .clone(),
                                    permissions: src.incognito_permissions.clone(),
                                    default_permissions: src.incognito_default_permissions.clone(),
                                    vpn: src.incognito_vpn.clone(),
                                    vpn_sync_timezone: src.incognito_vpn_sync_timezone.clone(),
                                    tracking_prevention: Some(src.incognito_tracking_prevention),
                                    fingerprint_protection: Some(src.incognito_fingerprint_protection),
                                    force_dark_mode: Some(src.incognito_force_dark_mode),
                                    search_engine: src.incognito_search_engine,
                                };
                                (ctx, Some(session))
                            });
                        let (incog_ctx, shared_incog, fresh_vpn_cfg) = if let Some((ctx, session)) =
                            shared_source
                        {
                            (ctx, session, None)
                        } else {
                            let (cfg, vpn_addon_en, pref_lang, smartscreen) = p_state
                                .read()
                                .map(|s| {
                                    (
                                        s.vpn.clone(),
                                        s.vpn_addon_enabled,
                                        s.preferred_language.clone(),
                                        s.smartscreen_protection,
                                    )
                                })
                                .unwrap_or_else(|_| (VpnConfig::default(), false, None, true));
                            let ctx = init_vpn_session_context(
                                NEXT_VPN_SCOPE_ID.fetch_add(1, Ordering::Relaxed),
                                cfg.clone(),
                                vpn_addon_en,
                                &proxy,
                                &filters_dir,
                                true,
                                pref_lang.as_deref(),
                                smartscreen,
                            );
                            (ctx, None, Some(cfg))
                        };
                        if let Ok((id, ctrl)) = create_browser_controller(
                            event_loop_target,
                            &proxy,
                            &profile_id,
                            &shared_profiles,
                            &p_state,
                            &open_controllers,
                            &incog_ctx,
                            true,
                            true,
                            &[],
                            None,
                            false,
                            Some((*tab, transferred_wv)),
                            initial_pos_px,
                            shared_incog,
                            None,
                        ) {
                            register_controller(controllers, &open_controllers, id, ctrl);
                            if let Some(ref cfg) = fresh_vpn_cfg {
                                spawn_startup_vpn_optimize(&incog_ctx, cfg, &proxy, id);
                            }
                            if let Some(ctrl) = controllers.get(&id) {
                                ctrl.window.set_focus();
                                if is_left_mouse_button_down() {
                                    active_tab_drag = Some(ActiveTabDrag::Floating {
                                        window_id: id,
                                        grab_offset_x,
                                        detached_from: Some(source_window_id),
                                        started_at: Instant::now(),
                                    });
                                    let _ = ctrl.window.drag_window();
                                }
                            }
                        }
                    } else {
                        let (vpn_ctx, lazy_cfg) = ensure_normal_vpn_ctx(
                            &mut normal_vpn_ctxs,
                            &profile_id,
                            &p_state,
                            &proxy,
                            &filters_dir,
                        );
                        if let Ok((id, ctrl)) = create_browser_controller(
                            event_loop_target,
                            &proxy,
                            &profile_id,
                            &shared_profiles,
                            &p_state,
                            &open_controllers,
                            vpn_ctx,
                            false,
                            true,
                            &[],
                            None,
                            false,
                            Some((*tab, transferred_wv)),
                            initial_pos_px,
                            None,
                            None,
                        ) {
                            register_controller(controllers, &open_controllers, id, ctrl);
                            if let Some(ref vpn_cfg) = lazy_cfg {
                                spawn_startup_vpn_optimize(vpn_ctx, vpn_cfg, &proxy, id);
                            }
                            if let Some(ctrl) = controllers.get(&id) {
                                ctrl.window.set_focus();
                                if is_left_mouse_button_down() {
                                    active_tab_drag = Some(ActiveTabDrag::Floating {
                                        window_id: id,
                                        grab_offset_x,
                                        detached_from: Some(source_window_id),
                                        started_at: Instant::now(),
                                    });
                                    let _ = ctrl.window.drag_window();
                                }
                            }
                        }
                    }
                }
                UserEvent::StartFloatingTabDrag {
                    window_id,
                    grab_offset_x,
                } => {
                    if let Some(ActiveTabDrag::Attached { window_id: wid, .. }) =
                        active_tab_drag.take()
                    {
                        if let Some(prev) = controllers.get(&wid) {
                            set_attached_tab_drag_timer(&prev.window, false);
                        }
                    }
                    if let Some(ctrl) = controllers.get(&window_id) {
                        if ctrl.tabs.tabs().len() == 1
                            && !ctrl.is_fullscreen
                            && is_left_mouse_button_down()
                        {
                            active_tab_drag = Some(ActiveTabDrag::Floating {
                                window_id,
                                grab_offset_x,
                                detached_from: None,
                                started_at: Instant::now(),
                            });
                            let _ = ctrl.window.drag_window();
                        }
                    }
                }
                UserEvent::WindowMoving(src_id) => {
                    let Some(ActiveTabDrag::Floating {
                        window_id,
                        grab_offset_x,
                        detached_from,
                        started_at,
                    }) = active_tab_drag
                    else {
                        return;
                    };
                    if window_id != src_id {
                        return;
                    }
                    let merge_info = controllers.get(&src_id).and_then(|src| {
                        if src.is_fullscreen || src.tabs.tabs().len() != 1 {
                            return None;
                        }
                        let (cx, cy) = cursor_screen_pos()?;
                        let target_id = find_merge_target_window(
                            controllers,
                            src_id,
                            &src.profile_id,
                            src.is_incognito,
                            cx,
                            cy,
                        )?;
                        if detached_from == Some(target_id)
                            && started_at.elapsed() < Duration::from_millis(160)
                        {
                            return None;
                        }
                        let tab = src.tabs.tabs()[0].clone();
                        let was_primary = !src.is_incognito && !src.is_secondary_window;
                        Some((target_id, tab, cx, was_primary))
                    });
                    if let Some((target_id, tab, cx, was_primary)) = merge_info {
                        active_tab_drag = None;
                        let was_pinned = tab.pinned;
                        let will_attach = is_left_mouse_button_down() && !was_pinned;
                        let live_wv = controllers.get_mut(&src_id).and_then(|src_ctrl| {
                            src_ctrl.is_secondary_window = true;
                            src_ctrl.content_webviews.remove(&tab.id)
                        });
                        // Reparent into target_ctrl BEFORE hiding/canceling/closing src_ctrl so
                        // WebView2 transfers while the source HWND is still alive and valid.
                        let new_tab_id = controllers.get_mut(&target_id).map(|target_ctrl| {
                            if was_primary {
                                target_ctrl.is_secondary_window = false;
                            }
                            target_ctrl.insert_merged_tab(tab, Some(cx), live_wv, !will_attach)
                        });
                        if let Some(src_ctrl) = controllers.get(&src_id) {
                            hide_window_direct(&src_ctrl.window);
                            cancel_window_move(&src_ctrl.window);
                        }
                        let _ = proxy.send_event(UserEvent::CloseWindowDeferred(src_id));
                        if let Some(tab_id) = new_tab_id {
                            if will_attach {
                                begin_attached_tab_drag(
                                    controllers,
                                    &mut active_tab_drag,
                                    target_id,
                                    tab_id,
                                    cx,
                                    grab_offset_x,
                                );
                            }
                        }
                    }
                }
                UserEvent::AttachedTabDragTick(win_id) => {
                    let Some(ActiveTabDrag::Attached {
                        window_id,
                        tab_id,
                        grab_offset_x,
                        last_client_x,
                    }) = active_tab_drag
                    else {
                        return;
                    };
                    if window_id != win_id {
                        return;
                    }
                    let escaped = is_escape_key_down();
                    if !is_left_mouse_button_down() || escaped {
                        active_tab_drag = None;
                        if let Some(ctrl) = controllers.get(&win_id) {
                            set_attached_tab_drag_timer(&ctrl.window, false);
                            ctrl.end_external_tab_drag(escaped);
                        }
                        return;
                    }
                    let Some((cx, cy)) = cursor_screen_pos() else {
                        return;
                    };
                    enum TickAction {
                        None,
                        Detach,
                        Move(f64, i32),
                    }
                    let action = controllers
                        .get(&win_id)
                        .map(|ctrl| {
                            let (ox, oy) = window_client_origin_px(&ctrl.window);
                            let (w, _) = client_size_px(&ctrl.window);
                            let scale = ctrl.window.scale_factor().max(0.5);
                            if ctrl.tabs.tabs().len() > 1
                                && is_point_outside_attached_tab_strip(cx, cy, ox, oy, w, scale)
                            {
                                TickAction::Detach
                            } else {
                                let client_x = (cx - ox) as f64 / scale;
                                let rx = client_x.round() as i32;
                                if rx != last_client_x {
                                    TickAction::Move(client_x, rx)
                                } else {
                                    TickAction::None
                                }
                            }
                        })
                        .unwrap_or(TickAction::None);
                    match action {
                        TickAction::Detach => {
                            active_tab_drag = None;
                            if let Some(ctrl) = controllers.get_mut(&win_id) {
                                set_attached_tab_drag_timer(&ctrl.window, false);
                                ctrl.end_external_tab_drag(true);
                                ctrl.detach_tab_to_new_window(tab_id, Some(grab_offset_x));
                            }
                        }
                        TickAction::Move(client_x, rx) => {
                            if let Some(ActiveTabDrag::Attached {
                                last_client_x: ref mut prev,
                                ..
                            }) = active_tab_drag
                            {
                                *prev = rx;
                            }
                            if let Some(ctrl) = controllers.get(&win_id) {
                                ctrl.move_external_tab_drag(client_x);
                            }
                        }
                        TickAction::None => {}
                    }
                }
                UserEvent::WindowMoveFinished(src_id) => {
                    let is_active_float = matches!(
                        active_tab_drag,
                        Some(ActiveTabDrag::Floating { window_id, .. }) if window_id == src_id
                    );
                    if !is_active_float {
                        return;
                    }
                    active_tab_drag = None;
                    let merge_info = controllers.get(&src_id).and_then(|src| {
                        if src.is_fullscreen || src.tabs.tabs().len() != 1 {
                            return None;
                        }
                        let (cx, cy) = cursor_screen_pos()?;
                        let tab = src.tabs.tabs()[0].clone();
                        let target_id = find_merge_target_window(
                            controllers,
                            src_id,
                            &src.profile_id,
                            src.is_incognito,
                            cx,
                            cy,
                        )?;
                        let was_primary = !src.is_incognito && !src.is_secondary_window;
                        Some((target_id, tab, cx, was_primary))
                    });
                    if let Some((target_id, tab, cx, was_primary)) = merge_info {
                        let live_wv = controllers.get_mut(&src_id).and_then(|src_ctrl| {
                            // Prevent close_window from overwriting the promoted target's session tabs.
                            src_ctrl.is_secondary_window = true;
                            src_ctrl.content_webviews.remove(&tab.id)
                        });
                        if let Some(target_ctrl) = controllers.get_mut(&target_id) {
                            if was_primary {
                                target_ctrl.is_secondary_window = false;
                            }
                            target_ctrl.insert_merged_tab(tab, Some(cx), live_wv, true);
                        }
                        close_window(src_id, controllers, &open_controllers, &mut normal_vpn_ctxs, &mut active_tab_drag, control_flow);
                    }
                }
                UserEvent::CloseWindowDeferred(win_id) => {
                    close_window(win_id, controllers, &open_controllers, &mut normal_vpn_ctxs, &mut active_tab_drag, control_flow);
                }
                UserEvent::SyncProfiles => {
                    for ctrl in controllers.values() {
                        ctrl.sync_ui();
                    }
                }
                UserEvent::VpnStateUpdated { scope_id } => {
                    for ctrl in controllers.values_mut() {
                        if ctrl.vpn_scope_id == scope_id {
                            ctrl.sync_ui();
                            ctrl.refresh_open_vpn_menu();
                        }
                    }
                }
                UserEvent::VpnConfigSynced {
                    window_id,
                    scope_id,
                    op_epoch,
                    op_seq,
                } => {
                    if let Some(target_id) = resolve_vpn_sync_target_key(
                        window_id,
                        scope_id,
                        controllers.iter().map(|(id, c)| (*id, c.vpn_scope_id)),
                    ) {
                        if let Some(ctrl) = controllers.get_mut(&target_id) {
                            ctrl.sync_vpn_snapshot_from_proxy(op_epoch, op_seq);
                        }
                        for (id, ctrl) in controllers.iter_mut() {
                            if *id != target_id && ctrl.vpn_scope_id == scope_id {
                                ctrl.sync_ui();
                                ctrl.refresh_open_vpn_menu();
                            }
                        }
                    } else if let Some((owner_pid, ctx)) =
                        normal_vpn_ctxs.iter().find(|(_, c)| c.scope_id == scope_id)
                    {
                        if let Some(ref proxy_srv) = ctx.vpn_proxy {
                            let p_state =
                                profile_states.get(owner_pid).unwrap_or(&shared_state);
                            if let Ok(mut st) = p_state.write() {
                                if apply_epoch_guarded_vpn_sync(
                                    op_epoch,
                                    op_seq,
                                    &ctx.sync,
                                    proxy_srv,
                                    &ctx.shield,
                                    &mut st.vpn,
                                ) {
                                    let _ = st.save_async_for(owner_pid);
                                }
                            } else {
                                decrement_in_flight_bg_ops(&ctx.sync);
                            }
                        } else {
                            decrement_in_flight_bg_ops(&ctx.sync);
                        }
                    }
                }
                UserEvent::SyncBookmarkState => {
                    for ctrl in controllers.values() {
                        ctrl.update_visibility_and_bounds();
                        ctrl.sync_ui();
                        ctrl.refresh_open_folder_popup();
                        ctrl.refresh_open_app_menu();
                    }
                }
                UserEvent::OpenExternalUrl(raw_url) => {
                    if let Some(ctrl) = controllers.values_mut().find(|c| !c.is_incognito) {
                        let resolved = resolve_input(&raw_url);
                        if is_safe_external_open_url(&raw_url, &resolved) {
                            ctrl.open_url_in_new_tab(&resolved);
                        }
                    }
                }
                UserEvent::SessionEnding => {
                    let ids: Vec<WindowId> = controllers.keys().copied().collect();
                    for wid in ids {
                        close_window(wid, controllers, &open_controllers, &mut normal_vpn_ctxs, &mut active_tab_drag, control_flow);
                    }
                    clear_pending_transferred_webviews();
                    *control_flow = ControlFlow::Exit;
                }
                UserEvent::OcclusionTick => {
                    sync_windows_occlusion_and_power(controllers, active_tab_drag.is_some());
                }
                UserEvent::AutoHibernateTick => {
                    for ctrl in controllers.values_mut() {
                        ctrl.ensure_webview_health();
                        ctrl.check_idle_hibernation();
                    }
                }
                UserEvent::FilterListsUpdated => {
                    for ctrl in controllers.values() {
                        ctrl.sync_ui();
                    }
                }
                UserEvent::UpdateStatusChanged(status) => {
                    if let Ok(mut guard) = shared_update_status().write() {
                        *guard = status;
                    }
                    for ctrl in controllers.values() {
                        ctrl.sync_internal_ui();
                    }
                }
                UserEvent::VpnAddonStatusChanged(status) => {
                    if let Ok(mut guard) = shared_vpn_addon_status().write() {
                        *guard = status;
                    }
                    for ctrl in controllers.values() {
                        ctrl.sync_ui();
                    }
                }
                UserEvent::RestartBrowser => {
                    let webview_pids =
                        shutdown_windows_for_exit(controllers, &open_controllers, &mut normal_vpn_ctxs, true);
                    // Wait briefly for WebView2 browser processes to release the user data folder
                    // so the relaunched process with new --proxy-server flags doesn't hit
                    // ERROR_INVALID_STATE.
                    for _ in 0..50 {
                        if webview_pids.iter().all(|&pid| !is_process_alive(pid)) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    // Release SingleInstanceGuard AFTER flushing state so the relaunched process
                    // acquires the mutex cleanly instead of forwarding to this exiting instance.
                    let _ = instance_guard.take();
                    if let Ok(exe) = std::env::current_exe() {
                        let _ = std::process::Command::new(exe).spawn();
                    }
                    *control_flow = ControlFlow::Exit;
                }
                UserEvent::RestartToUpdate => {
                    if !has_staged_update() {
                        if let Ok(mut guard) = shared_update_status().write() {
                            *guard = UpdateStatus::Error {
                                message: "Staged update missing; please check for updates again."
                                    .to_string(),
                            };
                        }
                        for ctrl in controllers.values() {
                            ctrl.sync_internal_ui();
                        }
                        return;
                    }
                    if !UPDATE_SWAP_SPAWNED.swap(true, Ordering::AcqRel) {
                        if let Err(err) = spawn_swap_on_exit(true) {
                            UPDATE_SWAP_SPAWNED.store(false, Ordering::Release);
                            if let Ok(mut guard) = shared_update_status().write() {
                                *guard = UpdateStatus::Error { message: err };
                            }
                            for ctrl in controllers.values() {
                                ctrl.sync_internal_ui();
                            }
                            return;
                        }
                    }
                    let _ = shutdown_windows_for_exit(
                        controllers,
                        &open_controllers,
                        &mut normal_vpn_ctxs,
                        false,
                    );
                    *control_flow = ControlFlow::Exit;
                }
            },
            _ => {}
        }
    });
}

type OpenControllerRegistry =
    Arc<Mutex<HashMap<WindowId, (String, Arc<RwLock<BrowserState>>, bool)>>>;

fn shutdown_windows_for_exit(
    controllers: &mut HashMap<WindowId, BrowserController>,
    open_controllers: &OpenControllerRegistry,
    normal_vpn_ctxs: &mut HashMap<String, VpnSessionContext>,
    collect_pids: bool,
) -> Vec<u32> {
    let mut webview_pids: Vec<u32> = if collect_pids {
        controllers
            .values()
            .filter_map(|c| webview_browser_process_id(&c.chrome_webview))
            .collect()
    } else {
        Vec::new()
    };
    webview_pids.sort_unstable();
    webview_pids.dedup();
    let normal_count = controllers.values().filter(|c| !c.is_incognito).count();
    let mut remaining_normal = normal_count;
    let mut remaining_by_profile: HashMap<String, usize> = HashMap::new();
    for c in controllers.values().filter(|c| !c.is_incognito) {
        *remaining_by_profile.entry(c.profile_id.clone()).or_insert(0) += 1;
    }
    if let Ok(mut reg) = open_controllers.lock() {
        reg.clear();
    }
    normal_vpn_ctxs.clear();
    for (_wid, mut ctrl) in controllers.drain() {
        let (is_last_profile, is_last_normal) = if !ctrl.is_incognito {
            let prof_rem = remaining_by_profile
                .get_mut(&ctrl.profile_id)
                .map(|n| {
                    let last = *n == 1;
                    *n = n.saturating_sub(1);
                    last
                })
                .unwrap_or(true);
            let last = remaining_normal == 1;
            remaining_normal = remaining_normal.saturating_sub(1);
            (prof_rem, last)
        } else {
            (false, false)
        };
        cancel_pending_new_window_requests_for_window(ctrl.window.id());
        cancel_pending_permission_requests_for_window(ctrl.window.id());
        let canceled = cleanup_window_download_ops(ctrl.window.id(), !ctrl.is_incognito);
        let save_session_tabs = !ctrl.is_incognito && !ctrl.is_secondary_window;
        ctrl.prepare_exit(&canceled, save_session_tabs, is_last_profile, is_last_normal);
        if let Some(ref p) = ctrl.vpn_proxy {
            p.shutdown();
        }
    }
    if PENDING_VPN_ADDON_UNINSTALL.swap(false, Ordering::AcqRel) {
        let _ = uninstall_vpn_addon();
    }
    clear_pending_transferred_webviews();
    webview_pids
}

fn compute_detached_window_pos_px(
    cx: i32,
    cy: i32,
    grab_offset_x: f64,
    win_w: i32,
    win_h: i32,
    work: (i32, i32, i32, i32),
    scale: f64,
) -> (i32, i32) {
    let s = if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    };
    let grab = grab_offset_x.clamp(24.0, 220.0);
    let raw_x = cx - ((8.0 + grab) * s).round() as i32;
    let raw_y = cy - (18.0 * s).round() as i32;
    clamp_rect_to_work_area(raw_x, raw_y, win_w, win_h, work.0, work.1, work.2, work.3)
}

fn is_point_in_tab_bar_drop_zone(
    cx: i32,
    cy: i32,
    origin_x: i32,
    origin_y: i32,
    win_w: i32,
    scale: f64,
) -> bool {
    if win_w <= 0 {
        return false;
    }
    let s = if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    };
    let top = origin_y - (10.0 * s).round() as i32;
    let bottom = origin_y + (44.0 * s).round() as i32;
    cx >= origin_x && cx < origin_x + win_w && cy >= top && cy <= bottom
}

fn is_point_outside_attached_tab_strip(
    cx: i32,
    cy: i32,
    origin_x: i32,
    origin_y: i32,
    win_w: i32,
    scale: f64,
) -> bool {
    if win_w <= 0 {
        return true;
    }
    let s = if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    };
    cy > origin_y + (72.0 * s).round() as i32
        || cy < origin_y - (28.0 * s).round() as i32
        || cx < origin_x - (36.0 * s).round() as i32
        || cx > origin_x + win_w + (36.0 * s).round() as i32
}

fn compute_merge_tab_index(
    cursor_x: i32,
    win_left: i32,
    win_width: i32,
    existing_tab_count: usize,
    pinned_count: usize,
    scale: f64,
) -> usize {
    if existing_tab_count == 0 {
        return 0;
    }
    let s = if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    };
    let left_pad = (8.0 * s).round() as i32;
    let right_reserve = (164.0 * s).round() as i32;
    let strip_w = (win_width - left_pad - right_reserve).max(1);
    let min_tab_w = (36.0 * s).round() as i32;
    let max_tab_w = (240.0 * s).round() as i32;
    let approx_tab_w = (strip_w / existing_tab_count as i32).clamp(min_tab_w, max_tab_w);
    let rel_x = cursor_x - (win_left + left_pad);
    let raw_idx = if rel_x <= 0 {
        0
    } else {
        ((rel_x + approx_tab_w / 2) / approx_tab_w).max(0) as usize
    };
    let lower = pinned_count.min(existing_tab_count);
    raw_idx.clamp(lower, existing_tab_count)
}

fn sync_windows_occlusion_and_power(
    controllers: &HashMap<WindowId, BrowserController>,
    drag_active: bool,
) {
    if drag_active {
        set_current_process_efficiency_mode(false);
        return;
    }
    for ctrl in controllers.values() {
        let occ = if ctrl.window.is_minimized() {
            false
        } else {
            is_window_occluded(&ctrl.window)
        };
        if ctrl.window_occluded.replace(occ) != occ {
            ctrl.update_visibility_and_bounds();
        }
    }
    let all_bg = !controllers.is_empty()
        && controllers
            .values()
            .all(|c| c.window.is_minimized() || c.window_occluded.get());
    set_current_process_efficiency_mode(all_bg);
}

fn find_merge_target_window(
    controllers: &HashMap<WindowId, BrowserController>,
    exclude_id: WindowId,
    profile_id: &str,
    is_incognito: bool,
    cx: i32,
    cy: i32,
) -> Option<WindowId> {
    let mut candidates: Vec<(WindowId, &Window)> = Vec::new();
    for (&wid, ctrl) in controllers {
        if wid == exclude_id
            || !ctrl.window.is_visible()
            || ctrl.window.is_minimized()
            || ctrl.is_fullscreen
            || ctrl.is_incognito != is_incognito
            || ctrl.profile_id != profile_id
        {
            continue;
        }
        let (ox, oy) = window_client_origin_px(&ctrl.window);
        let (w, _) = client_size_px(&ctrl.window);
        if is_point_in_tab_bar_drop_zone(cx, cy, ox, oy, w, ctrl.window.scale_factor()) {
            candidates.push((wid, &ctrl.window));
        }
    }
    if candidates.is_empty() {
        return None;
    }
    let win_refs: Vec<&Window> = candidates.iter().map(|(_, w)| *w).collect();
    let idx = topmost_window_index(&win_refs).unwrap_or(0);
    Some(candidates[idx].0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use webview_hooks::format_interrupt_reason_code;

    #[test]
    fn test_generate_session_seed_is_non_zero() {
        let a = generate_session_seed();
        let b = generate_session_seed();
        assert_ne!(a, 0);
        assert_ne!(b, 0);
        assert_ne!(a, b);
    }

    #[test]
    fn test_webview_recovery_debounce_and_rate_limit() {
        let t0 = Instant::now();
        assert_eq!(should_allow_webview_recovery(None, 0, t0, true), (true, 1));
        // Duplicate browser-exit notifications within 2s are debounced.
        assert_eq!(
            should_allow_webview_recovery(Some(t0), 1, t0 + Duration::from_millis(500), true),
            (false, 1)
        );
        // After 2s cooldown, another recovery is allowed and increments count.
        assert_eq!(
            should_allow_webview_recovery(Some(t0), 1, t0 + Duration::from_secs(3), true),
            (true, 2)
        );
        // Rapid crash loop is capped at 5 within 30s.
        assert_eq!(
            should_allow_webview_recovery(Some(t0), 5, t0 + Duration::from_secs(5), false),
            (false, 5)
        );
        // After 30s quiet period, counter resets.
        assert_eq!(
            should_allow_webview_recovery(Some(t0), 5, t0 + Duration::from_secs(31), true),
            (true, 1)
        );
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
        assert!(!should_reuse_existing_webview(
            "https://github.com/",
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/options.html",
            true,
            true,
            true
        ));
        assert!(should_reuse_existing_webview(
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/options.html",
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html",
            true,
            true,
            true
        ));

        assert_eq!(tpt_browser::storage::b64_encode(b"hi"), "aGk=");
        assert_eq!(tpt_browser::storage::b64_encode(b"tpt"), "dHB0");
        assert_eq!(tpt_browser::storage::b64_decode("aGk="), Some(b"hi".to_vec()));
        assert_eq!(tpt_browser::storage::b64_decode("dHB0\n"), Some(b"tpt".to_vec()));
        assert_eq!(tpt_browser::storage::b64_decode("abc"), None);
        assert_eq!(tpt_browser::storage::b64_decode("==="), None);
        assert_eq!(format_interrupt_reason_code(3), "Disk full");
        assert_eq!(format_interrupt_reason_code(14), "Network disconnected");
        assert_eq!(format_interrupt_reason_code(6), "Blocked as malicious");
        assert_eq!(format_interrupt_reason_code(9999), "Download interrupted");
        assert!(webview_hooks::is_youtube_json_endpoint(
            "https://www.youtube.com/youtubei/v1/player/ad_break"
        ));
        assert!(webview_hooks::is_youtube_json_endpoint(
            "https://www.youtube.com/get_midroll_info?v=abc"
        ));
        assert!(!webview_hooks::is_youtube_json_endpoint(
            "https://www.youtube.com/watch?v=abc"
        ));
        assert!(!webview_hooks::is_youtube_json_endpoint(
            "https://example.com/youtubei/v1/ads"
        ));

        assert_eq!(
            webview_hooks::sanitize_cors_origin("https://www.youtube.com"),
            Some("https://www.youtube.com".to_string())
        );
        assert_eq!(
            webview_hooks::sanitize_cors_origin("https://www.youtube.com/watch?v=abc"),
            Some("https://www.youtube.com".to_string())
        );
        assert_eq!(webview_hooks::sanitize_cors_origin("null"), None);
        assert_eq!(
            webview_hooks::sanitize_cors_origin("https://evil.com\r\nX-Injected: 1"),
            None
        );
        assert_eq!(webview_hooks::sanitize_cors_method("get"), Some("GET".to_string()));
        assert_eq!(webview_hooks::sanitize_cors_method("GET\r\nX: 1"), None);
        assert_eq!(
            webview_hooks::sanitize_cors_header_list("x-youtube-datasync-id, X-Goog-AuthUser"),
            Some("x-youtube-datasync-id, X-Goog-AuthUser".to_string())
        );
        assert_eq!(
            webview_hooks::sanitize_cors_header_list("x-bad\r\nInjected: 1"),
            None
        );

        let cred_headers = webview_hooks::build_blocked_response_headers(
            Some("application/json; charset=UTF-8"),
            &webview_hooks::BlockedCorsRequest {
                is_preflight: false,
                origin: Some("https://www.youtube.com".to_string()),
                ..webview_hooks::BlockedCorsRequest::default()
            },
        );
        assert!(cred_headers.contains("Access-Control-Allow-Origin: https://www.youtube.com\r\n"));
        assert!(cred_headers.contains("Access-Control-Allow-Credentials: true\r\n"));
        assert!(cred_headers.contains("Vary: Origin\r\n"));
        assert!(!cred_headers.contains("Access-Control-Allow-Origin: *"));

        let anon_headers = webview_hooks::build_blocked_response_headers(
            None,
            &webview_hooks::BlockedCorsRequest::default(),
        );
        assert!(anon_headers.contains("Access-Control-Allow-Origin: *\r\n"));
        assert!(!anon_headers.contains("Access-Control-Allow-Credentials"));

        let preflight_headers = webview_hooks::build_blocked_response_headers(
            Some("application/json"),
            &webview_hooks::BlockedCorsRequest {
                is_preflight: true,
                origin: Some("https://www.youtube.com".to_string()),
                request_method: Some("GET".to_string()),
                request_headers: Some("x-youtube-datasync-id, content-type".to_string()),
            },
        );
        assert!(preflight_headers.contains("Access-Control-Allow-Origin: https://www.youtube.com\r\n"));
        assert!(preflight_headers.contains("Access-Control-Allow-Credentials: true\r\n"));
        assert!(preflight_headers
            .contains("Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS\r\n"));
        assert!(preflight_headers
            .contains("Access-Control-Allow-Headers: x-youtube-datasync-id, content-type\r\n"));
        assert!(preflight_headers.contains("Access-Control-Max-Age: 600\r\n"));
        assert!(preflight_headers.contains(
            "Vary: Origin, Access-Control-Request-Method, Access-Control-Request-Headers\r\n"
        ));
        assert!(!preflight_headers.contains("Content-Type:"));
        assert!(!preflight_headers.contains("Access-Control-Allow-Origin: *"));

        let pagead_id =
            webview_hooks::blocked_response_spec("https://googleads.g.doubleclick.net/pagead/id");
        assert_eq!(pagead_id.status, 200);
        let pagead_body = std::str::from_utf8(pagead_id.body.unwrap()).unwrap();
        assert!(pagead_body.starts_with(")]}'"));
        assert!(pagead_body.contains("OPT_OUT"));

        let ad_status =
            webview_hooks::blocked_response_spec("https://static.doubleclick.net/instream/ad_status.js");
        assert_eq!(ad_status.status, 200);
        assert!(std::str::from_utf8(ad_status.body.unwrap())
            .unwrap()
            .contains("window.google_ad_status = 1;"));

        let adsbygoogle = webview_hooks::blocked_response_spec(
            "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
        );
        assert_eq!(adsbygoogle.status, 200);
        assert!(std::str::from_utf8(adsbygoogle.body.unwrap())
            .unwrap()
            .contains("window.adsbygoogle"));

        let yt_json = webview_hooks::blocked_response_spec(
            "https://www.youtube.com/youtubei/v1/player/ad_break",
        );
        assert_eq!(yt_json.status, 200);
        assert_eq!(yt_json.body, Some(b"{}".as_slice()));

        let yt_midroll = webview_hooks::blocked_response_spec(
            "https://www.youtube.com/get_midroll_info?v=abc",
        );
        assert_eq!(yt_midroll.status, 200);
        assert_eq!(yt_midroll.body, Some(b"{}".as_slice()));

        let generic_block =
            webview_hooks::blocked_response_spec("https://doubleclick.net/ads/banner.png");
        assert_eq!(generic_block.status, 204);
        assert_eq!(generic_block.body, None);
    }

    #[test]
    fn test_browser_args_enable_graphics_acceleration() {
        use webview_hooks::BROWSER_ARGS;
        assert!(BROWSER_ARGS.contains("--enable-gpu-rasterization"));
        assert!(BROWSER_ARGS.contains("--enable-zero-copy"));
        assert!(!BROWSER_ARGS.contains("--ignore-gpu-blocklist"));
        assert!(!BROWSER_ARGS.contains("--disable-background-timer-throttling"));
        assert!(!BROWSER_ARGS.contains("BackForwardCache"));
        assert!(BROWSER_ARGS.contains("SpareRendererForSitePerProcess"));
        assert!(BROWSER_ARGS.contains("UseEcoQoSForBackgroundProcess"));
        assert!(!BROWSER_ARGS.contains("--process-per-site"));
        assert!(!BROWSER_ARGS.contains("--media-cache-size="));
        assert!(BROWSER_ARGS.contains("--renderer-process-limit=8"));

        let base = Instant::now();
        assert_eq!(
            resolve_idle_hibernate_threshold(IdleHibernateMode::Off, 15, 300, None),
            None
        );
        assert_eq!(
            resolve_idle_hibernate_threshold(IdleHibernateMode::Moderate, 15, 300, None),
            Some(Duration::from_secs(1800))
        );
        assert_eq!(
            resolve_idle_hibernate_threshold(IdleHibernateMode::Maximum, 0, 300, None),
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            resolve_idle_hibernate_threshold(IdleHibernateMode::Custom, 0, 90, None),
            Some(Duration::from_secs(90))
        );
        assert_eq!(
            resolve_idle_hibernate_threshold(IdleHibernateMode::Custom, 0, 1, None),
            Some(Duration::from_secs(10))
        );
        // Balanced (recommended) mode tiers: critical RAM (30s), high RAM / OS throttling (2m), moderate / battery (5m), plentiful AC (15m)
        assert_eq!(
            resolve_idle_hibernate_threshold(
                IdleHibernateMode::Balanced,
                0,
                300,
                Some(SystemMemoryPowerState {
                    memory_load_pct: 88,
                    avail_phys_mb: 2048,
                    total_phys_mb: 16384,
                    os_throttling: false,
                    on_battery: false,
                })
            ),
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            resolve_idle_hibernate_threshold(
                IdleHibernateMode::Balanced,
                0,
                300,
                Some(SystemMemoryPowerState {
                    memory_load_pct: 50,
                    avail_phys_mb: 8192,
                    total_phys_mb: 16384,
                    os_throttling: true,
                    on_battery: false,
                })
            ),
            Some(Duration::from_secs(120))
        );
        assert_eq!(
            resolve_idle_hibernate_threshold(
                IdleHibernateMode::Balanced,
                0,
                300,
                Some(SystemMemoryPowerState {
                    memory_load_pct: 50,
                    avail_phys_mb: 8192,
                    total_phys_mb: 16384,
                    os_throttling: false,
                    on_battery: true,
                })
            ),
            Some(Duration::from_secs(300))
        );
        assert_eq!(
            resolve_idle_hibernate_threshold(
                IdleHibernateMode::Balanced,
                0,
                300,
                Some(SystemMemoryPowerState {
                    memory_load_pct: 45,
                    avail_phys_mb: 8192,
                    total_phys_mb: 16384,
                    os_throttling: false,
                    on_battery: false,
                })
            ),
            Some(Duration::from_secs(900))
        );
        assert!(!should_reclaim_idle_popup(None, base));
        assert!(!should_reclaim_idle_popup(Some(base), base + Duration::from_secs(44)));
        assert!(should_reclaim_idle_popup(Some(base), base + Duration::from_secs(45)));
        assert!(!BROWSER_ARGS.contains("--optimize-for-size"));
        assert!(!BROWSER_ARGS.contains("--disable-extensions"));
        assert!(!BROWSER_ARGS.contains("msPdfOOUI"));
        assert!(!BROWSER_ARGS.contains("CalculateNativeWinOcclusion"));
        assert!(!BROWSER_ARGS.contains("--webrtc-ip-handling-policy=disable_non_proxied_udp"));
        assert!(!BROWSER_ARGS.contains("--force-webrtc-ip-handling-policy=disable_non_proxied_udp"));
        assert!(!BROWSER_ARGS.contains("WebRtcHideLocalIpsWithMdns"));
        assert!(BROWSER_ARGS.contains("--lang=en-US"));
        assert!(!BROWSER_ARGS.contains("--disable-reading-from-canvas"));
        assert!(!BROWSER_ARGS.contains("--disable-gpu"));

        let custom_args =
            webview_hooks::build_browser_args_full(Some("vi-VN"), Some("http://127.0.0.1:8080"), None, None, true);
        assert!(custom_args.contains("--lang=vi-VN"));
        assert!(!custom_args.contains("--lang=en-US"));
        assert!(custom_args.contains("--proxy-server=http://127.0.0.1:8080"));

        let full_args = webview_hooks::build_browser_args_full(
            None,
            Some("http://127.0.0.1:41234"),
            Some("localhost;127.0.0.1"),
            Some("https://cloudflare-dns.com/dns-query"),
            true,
        );
        assert!(full_args.contains("--proxy-server=http://127.0.0.1:41234"));
        assert!(full_args.contains("--proxy-bypass-list=localhost;127.0.0.1"));
        assert!(full_args.contains("--dns-over-https-mode=secure"));
        assert!(full_args.contains("--dns-over-https-templates=https://cloudflare-dns.com/dns-query"));

        assert_eq!(
            webview_hooks::build_timezone_override_params("Asia/Ho_Chi_Minh"),
            r#"{"timezoneId":"Asia/Ho_Chi_Minh"}"#
        );
    }

    #[test]
    fn test_should_show_bookmarks_bar_respects_visibility_modes() {
        use tpt_browser::storage::BookmarkBarVisibility;
        assert!(should_show_bookmarks_bar(
            BookmarkBarVisibility::Always,
            "https://example.com/",
            true
        ));
        assert!(should_show_bookmarks_bar(
            BookmarkBarVisibility::Always,
            "velo://newtab",
            true
        ));
        assert!(!should_show_bookmarks_bar(
            BookmarkBarVisibility::OnlyOnNewTabs,
            "https://example.com/",
            true
        ));
        assert!(should_show_bookmarks_bar(
            BookmarkBarVisibility::OnlyOnNewTabs,
            "velo://newtab",
            true
        ));
        assert!(!should_show_bookmarks_bar(
            BookmarkBarVisibility::Never,
            "velo://newtab",
            true
        ));
        assert!(!should_show_bookmarks_bar(
            BookmarkBarVisibility::Always,
            "https://example.com/",
            false
        ));
        assert!(!should_show_bookmarks_bar(
            BookmarkBarVisibility::OnlyOnNewTabs,
            "velo://newtab",
            false
        ));
        assert!(!should_show_bookmarks_bar(
            BookmarkBarVisibility::Never,
            "velo://newtab",
            false
        ));
        assert!(!should_hide_popup_on_blur(true));
        assert!(should_hide_popup_on_blur(false));
        assert!(should_restore_focus_on_activate(1, false, false, false));
        assert!(!should_restore_focus_on_activate(2, false, false, false));
        assert!(!should_restore_focus_on_activate(0, false, false, false));
        assert!(!should_restore_focus_on_activate(1, true, false, false));

        let hidden_rect = fullscreen_exit_trigger_rect_px(100, 50, 1920, 1.5, false);
        let visible_rect = fullscreen_exit_trigger_rect_px(100, 50, 1920, 1.5, true);
        assert_eq!(hidden_rect, (100, 50, 2020, 62));
        assert_eq!(visible_rect, (100, 50, 2020, 194));
        assert!(win32::point_in_rect(100, 50, hidden_rect));
        assert!(win32::point_in_rect(2020, 62, hidden_rect));
        assert!(!win32::point_in_rect(100, 63, hidden_rect));
        assert!(!win32::point_in_rect(99, 50, hidden_rect));
        let neg_rect = fullscreen_exit_trigger_rect_px(-1920, 100, 1920, 1.0, false);
        assert_eq!(neg_rect, (-1920, 100, 0, 108));
        assert!(win32::point_in_rect(-960, 104, neg_rect));
        assert!(!win32::point_in_rect(-960, 109, neg_rect));
        assert_eq!(fullscreen_exit_popup_pos_px(100, 50, 1920, 60, 1.5), (1030, 80));
        assert!(!should_restore_focus_on_activate(1, false, true, false));
        assert!(!should_restore_focus_on_activate(1, false, false, true));
        assert!(should_use_wry_ipc_bridge(true));
        assert!(!should_use_wry_ipc_bridge(false));
        assert!(!should_enable_touchpad_gestures(true));
        assert!(should_enable_touchpad_gestures(false));
    }

    #[test]
    fn test_attribute_process_memory_to_tabs_handles_single_shared_and_multi_pid() {
        let mut tab_to_pids: HashMap<u64, HashSet<u32>> = HashMap::new();
        tab_to_pids.insert(1, [100].into_iter().collect());
        tab_to_pids.insert(2, [200, 300].into_iter().collect());
        tab_to_pids.insert(3, [200].into_iter().collect());

        let mut pid_mem = HashMap::new();
        pid_mem.insert(100, 80_000_000);
        pid_mem.insert(200, 100_000_000);
        pid_mem.insert(300, 40_000_000);

        let attributed = webview_hooks::attribute_process_memory_to_tabs(&tab_to_pids, &pid_mem);
        assert_eq!(attributed.get(&1), Some(&80_000_000));
        // PID 200 shared between tabs 2 and 3 (50M each); tab 2 also owns PID 300 (40M) => 90M
        assert_eq!(attributed.get(&2), Some(&90_000_000));
        assert_eq!(attributed.get(&3), Some(&50_000_000));
    }

    #[test]
    fn test_is_dangerous_executable_path() {
        assert!(is_dangerous_executable_path(Path::new("C:\\Downloads\\setup.exe")));
        assert!(is_dangerous_executable_path(Path::new("script.PS1")));
        assert!(is_dangerous_executable_path(Path::new("payload.bat")));
        assert!(is_dangerous_executable_path(Path::new("shortcut.url")));
        assert!(is_dangerous_executable_path(Path::new("disk.iso")));
        assert!(is_dangerous_executable_path(Path::new("pkg.msix")));
        assert!(is_dangerous_executable_path(Path::new("trick.exe ")));
        assert!(is_dangerous_executable_path(Path::new("trick.bat.")));
        assert!(is_dangerous_executable_path(Path::new("ads.exe:stream")));
        assert!(!is_dangerous_executable_path(Path::new("report.pdf")));
        assert!(!is_dangerous_executable_path(Path::new("photo.png")));
    }

    #[test]
    fn test_reconcile_split_tabs_allows_tab_switching() {
        assert_eq!(reconcile_split_tabs(None, 1, false), (None, false));
        // Switching between left and right panes keeps pair and updates active side
        assert_eq!(
            reconcile_split_tabs(Some((1, 2)), 2, false),
            (Some((1, 2)), true)
        );
        assert_eq!(
            reconcile_split_tabs(Some((1, 2)), 1, true),
            (Some((1, 2)), false)
        );
        // Switching to a third tab replaces whichever pane was active
        assert_eq!(
            reconcile_split_tabs(Some((1, 2)), 3, false),
            (Some((3, 2)), false)
        );
        assert_eq!(
            reconcile_split_tabs(Some((1, 2)), 3, true),
            (Some((1, 3)), true)
        );
    }

    #[test]
    fn test_vpn_main_helpers_protocol_settings_section_counters_and_snapshot_sync() {
        assert_eq!(parse_vpn_server_protocol("http"), VpnProtocol::Http);
        assert_eq!(parse_vpn_server_protocol("HTTPS"), VpnProtocol::Https);
        assert_eq!(parse_vpn_server_protocol("auto"), VpnProtocol::Auto);
        assert_eq!(parse_vpn_server_protocol("direct_doh"), VpnProtocol::DirectDoh);
        assert_eq!(parse_vpn_server_protocol("direct-doh"), VpnProtocol::DirectDoh);
        assert_eq!(parse_vpn_server_protocol("socks5"), VpnProtocol::Socks5);
        assert_eq!(parse_vpn_server_protocol("unknown"), VpnProtocol::Socks5);

        assert_eq!(
            resolve_settings_section_target(Some(" VPN ")),
            (Some("vpn".to_string()), None)
        );
        assert_eq!(
            resolve_settings_section_target(Some("Extensions")),
            (Some("extensions".to_string()), None)
        );
        assert_eq!(
            resolve_settings_section_target(Some("example.com")),
            (None, Some("example.com".to_string()))
        );

        let mut snap = VpnStatusSnapshot {
            netshield_ads_blocked: 5,
            netshield_trackers_blocked: 7,
            netshield_malware_blocked: u64::MAX - 1,
            ..Default::default()
        };
        add_shield_counts_to_snapshot(&mut snap, (3, 2, 10));
        assert_eq!(snap.netshield_ads_blocked, 8);
        assert_eq!(snap.netshield_trackers_blocked, 9);
        assert_eq!(snap.netshield_malware_blocked, u64::MAX);

        let mut cfg = VpnConfig::default();
        let mut sync_snap = tpt_browser::ui::vpn_snapshot_from_config(&cfg, None);
        sync_snap.enabled = true;
        sync_snap.active_server_id = "proton-local".to_string();
        sync_snap.netshield = tpt_browser::vpn::NetShieldMode::MalwareOnly;
        sync_snap.multihop_enabled = true;
        sync_snap.entry_server_id = Some("tor-local".to_string());
        sync_snap.port_override = Some(8443);
        sync_snap.protocol_override = Some(VpnProtocol::Https);
        sync_snap.auto_optimize_route = false;
        apply_snapshot_to_vpn_config(&mut cfg, &sync_snap);

        assert!(cfg.enabled);
        assert_eq!(cfg.active_server_id, "proton-local");
        assert_eq!(cfg.netshield, tpt_browser::vpn::NetShieldMode::MalwareOnly);
        assert!(cfg.multihop_enabled);
        assert_eq!(cfg.entry_server_id.as_deref(), Some("tor-local"));
        assert_eq!(cfg.port_override, Some(8443));
        assert_eq!(cfg.protocol_override, Some(VpnProtocol::Https));
        assert!(!cfg.auto_optimize_route);
    }

    #[test]
    fn test_next_custom_vpn_server_id_is_unique() {
        let mut existing = Vec::new();
        let id1 = next_custom_vpn_server_id(&existing);
        existing.push(VpnServer {
            id: id1.clone(),
            name: "One".to_string(),
            country: "US".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: 1080,
            username: None,
            password: None,
            builtin: false,
        });
        let id2 = next_custom_vpn_server_id(&existing);
        assert_ne!(id1, id2);
        assert!(id1.starts_with("custom-"));
        assert!(id2.starts_with("custom-"));
    }

    #[test]
    fn test_reconcile_and_mutate_vpn_config_preserves_optimizer_route() {
        use std::net::{SocketAddr, TcpListener, TcpStream};
        use tpt_browser::vpn::NetShieldMode;

        let slow_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let slow_port = slow_listener.local_addr().unwrap().port();
        let fast_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let fast_port = fast_listener.local_addr().unwrap().port();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_slow = Arc::clone(&stop);
        let slow_handle = std::thread::spawn(move || {
            for stream in slow_listener.incoming().flatten() {
                drop(stream);
                if stop_slow.load(Ordering::Acquire) {
                    break;
                }
            }
        });
        let stop_fast = Arc::clone(&stop);
        let fast_handle = std::thread::spawn(move || {
            use std::io::{Read, Write};
            for mut stream in fast_listener.incoming().flatten() {
                if stop_fast.load(Ordering::Acquire) {
                    break;
                }
                let mut buf = [0u8; 512];
                if let Ok(n) = stream.read(&mut buf) {
                    if n > 0 {
                        let _ = stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                    }
                }
            }
        });

        let mut cfg = VpnConfig {
            enabled: true,
            active_server_id: "slow-node".to_string(),
            kill_switch: false,
            auto_optimize_route: true,
            servers: vec![
                VpnServer {
                    id: "slow-node".to_string(),
                    name: "Slow".to_string(),
                    country: "US".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: slow_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
                VpnServer {
                    id: "fast-node".to_string(),
                    name: "Fast".to_string(),
                    country: "US".to_string(),
                    protocol: VpnProtocol::Http,
                    host: "127.0.0.1".to_string(),
                    port: fast_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
            ],
            ..Default::default()
        };
        cfg.normalize();

        let proxy = VpnProxyServer::start_mock(cfg.clone());
        proxy.optimize_route();
        assert_eq!(proxy.snapshot().active_server_id, "fast-node");

        // Stale caller state still points at slow-node; reconciling before NetShield mutation must keep fast-node.
        assert_eq!(cfg.active_server_id, "slow-node");
        let snap = proxy.snapshot();
        let mutated = reconcile_and_mutate_vpn_config(&mut cfg, Some(&snap), |vpn| {
            vpn.netshield = NetShieldMode::AdsTrackersMalware;
            true
        });
        assert!(mutated);
        assert_eq!(cfg.active_server_id, "fast-node");
        proxy.update_config(cfg.clone());

        let after = proxy.snapshot();
        assert_eq!(after.active_server_id, "fast-node");
        assert_eq!(after.netshield, NetShieldMode::AdsTrackersMalware);

        drop(proxy);
        stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], slow_port)));
        let _ = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], fast_port)));
        let _ = slow_handle.join();
        let _ = fast_handle.join();
    }

    #[test]
    fn test_apply_epoch_guarded_vpn_sync_rejects_stale_probe_and_restores_user_intent() {
        use tpt_browser::vpn::NetShieldMode;

        let mut authoritative = VpnConfig {
            enabled: false,
            active_server_id: "direct-doh".to_string(),
            netshield: NetShieldMode::MalwareOnly,
            ..Default::default()
        };
        authoritative.normalize();

        let proxy = VpnProxyServer::start_mock(authoritative.clone());
        let shield = Arc::new(ShieldEngine::new());
        let sync = VpnSyncState::new(authoritative.clone());
        let stale_op_seq = sync.bg_op_seq.fetch_add(1, Ordering::SeqCst) + 1;
        sync.in_flight_bg_ops.store(1, Ordering::SeqCst);

        // Background probe captured op_epoch = 0 before user toggled/mutated config.
        let stale_op_epoch = sync.mutation_epoch.load(Ordering::SeqCst);
        record_vpn_user_mutation(&sync);
        assert!(sync.stale_proxy_unreconciled.load(Ordering::SeqCst));

        // Background quick_connect overwrote proxy config with enabled=true.
        let mut bg_cfg = authoritative.clone();
        bg_cfg.enabled = true;
        bg_cfg.netshield = NetShieldMode::Off;
        proxy.update_config(bg_cfg);

        // Stale sync must be rejected and authoritative user intent restored onto proxy + shield.
        let accepted = apply_epoch_guarded_vpn_sync(
            stale_op_epoch,
            stale_op_seq,
            &sync,
            &proxy,
            &shield,
            &mut authoritative,
        );
        assert!(!accepted);
        assert!(!authoritative.enabled);
        assert!(!proxy.snapshot().enabled);
        assert_eq!(proxy.snapshot().netshield, NetShieldMode::MalwareOnly);
        assert_eq!(shield.netshield_mode(), NetShieldMode::MalwareOnly);
        assert_eq!(sync.in_flight_bg_ops.load(Ordering::SeqCst), 0);
        assert!(!sync.stale_proxy_unreconciled.load(Ordering::SeqCst));

        // Matching-epoch sync must accept proxy snapshot into authoritative state + shield.
        let fresh_op_seq = sync.bg_op_seq.fetch_add(1, Ordering::SeqCst) + 1;
        sync.in_flight_bg_ops.fetch_add(1, Ordering::SeqCst);
        let fresh_op_epoch = sync.mutation_epoch.load(Ordering::SeqCst);
        let mut next_cfg = authoritative.clone();
        next_cfg.enabled = true;
        next_cfg.netshield = NetShieldMode::AdsTrackersMalware;
        proxy.update_config(next_cfg);

        let accepted_fresh = apply_epoch_guarded_vpn_sync(
            fresh_op_epoch,
            fresh_op_seq,
            &sync,
            &proxy,
            &shield,
            &mut authoritative,
        );
        assert!(accepted_fresh);
        assert!(authoritative.enabled);
        assert_eq!(authoritative.netshield, NetShieldMode::AdsTrackersMalware);
        assert_eq!(shield.netshield_mode(), NetShieldMode::AdsTrackersMalware);
        assert_eq!(sync.in_flight_bg_ops.load(Ordering::SeqCst), 0);
        assert!(!sync.stale_proxy_unreconciled.load(Ordering::SeqCst));
    }

    #[test]
    fn test_interleaved_orthogonal_vpn_mutation_preserves_toggle_off_and_server_selection() {
        use std::net::{SocketAddr, TcpListener, TcpStream};
        use tpt_browser::vpn::NetShieldMode;

        let slow_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let slow_port = slow_listener.local_addr().unwrap().port();
        let fast_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let fast_port = fast_listener.local_addr().unwrap().port();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_slow = Arc::clone(&stop);
        let slow_handle = std::thread::spawn(move || {
            for stream in slow_listener.incoming().flatten() {
                drop(stream);
                if stop_slow.load(Ordering::Acquire) {
                    break;
                }
            }
        });
        let stop_fast = Arc::clone(&stop);
        let fast_handle = std::thread::spawn(move || {
            use std::io::{Read, Write};
            for mut stream in fast_listener.incoming().flatten() {
                if stop_fast.load(Ordering::Acquire) {
                    break;
                }
                let mut buf = [0u8; 512];
                if let Ok(n) = stream.read(&mut buf) {
                    if n > 0 {
                        let _ = stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                    }
                }
            }
        });

        let mut authoritative = VpnConfig {
            enabled: false,
            active_server_id: "slow-node".to_string(),
            kill_switch: false,
            netshield: NetShieldMode::Off,
            auto_optimize_route: true,
            servers: vec![
                VpnServer {
                    id: "slow-node".to_string(),
                    name: "Slow".to_string(),
                    country: "US".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: slow_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
                VpnServer {
                    id: "fast-node".to_string(),
                    name: "Fast".to_string(),
                    country: "US".to_string(),
                    protocol: VpnProtocol::Http,
                    host: "127.0.0.1".to_string(),
                    port: fast_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
            ],
            ..Default::default()
        };
        authoritative.normalize();

        let proxy = VpnProxyServer::start_mock(authoritative.clone());
        let shield = Arc::new(ShieldEngine::new());
        let sync = VpnSyncState::new(authoritative.clone());

        // Probe 3b: QuickConnect starts, user explicitly sends ToggleVpn(Some(false)),
        // background quick_connect writes enabled=true, then user toggles KillSwitch
        // BEFORE VpnConfigSynced runs.
        let op_seq_3b = sync.bg_op_seq.fetch_add(1, Ordering::SeqCst) + 1;
        sync.in_flight_bg_ops.fetch_add(1, Ordering::SeqCst);
        let op_epoch_3b = sync.mutation_epoch.load(Ordering::SeqCst);

        // ToggleVpn(Some(false)) when authoritative.enabled is already false:
        record_vpn_user_mutation(&sync);
        assert!(sync.stale_proxy_unreconciled.load(Ordering::SeqCst));

        // Background quick_connect completes on worker thread and writes enabled=true onto proxy.
        let mut dirty_qc = authoritative.clone();
        dirty_qc.enabled = true;
        dirty_qc.active_server_id = "fast-node".to_string();
        proxy.update_config(dirty_qc);
        assert!(proxy.snapshot().enabled);

        // Interleaved SetVpnKillSwitch before VpnConfigSynced arrives:
        let snap_3b = read_reconcile_vpn_snapshot(Some(&proxy), &sync);
        assert!(snap_3b.is_none());
        assert!(reconcile_and_mutate_vpn_config(
            &mut authoritative,
            snap_3b.as_ref(),
            |vpn| {
                vpn.kill_switch = true;
                true
            }
        ));
        *sync.authoritative_mirror.lock().unwrap() = authoritative.clone();
        record_vpn_user_mutation(&sync);
        proxy.update_config(authoritative.clone());

        assert!(!authoritative.enabled);
        assert!(authoritative.kill_switch);
        assert!(!proxy.snapshot().enabled);
        assert!(proxy.snapshot().kill_switch);

        let accepted_3b = apply_epoch_guarded_vpn_sync(
            op_epoch_3b,
            op_seq_3b,
            &sync,
            &proxy,
            &shield,
            &mut authoritative,
        );
        assert!(!accepted_3b);
        assert!(!authoritative.enabled);
        assert!(authoritative.kill_switch);
        assert!(!proxy.snapshot().enabled);
        assert_eq!(sync.in_flight_bg_ops.load(Ordering::SeqCst), 0);
        assert!(!sync.stale_proxy_unreconciled.load(Ordering::SeqCst));

        // Probe 3c: OptimizeVpnRoute starts, user selects "slow-node", optimize_route writes
        // "fast-node" onto proxy, then user sets NetShield before VpnConfigSynced arrives.
        authoritative.enabled = true;
        *sync.authoritative_mirror.lock().unwrap() = authoritative.clone();
        proxy.update_config(authoritative.clone());
        let op_seq_3c = sync.bg_op_seq.fetch_add(1, Ordering::SeqCst) + 1;
        sync.in_flight_bg_ops.fetch_add(1, Ordering::SeqCst);
        let op_epoch_3c = sync.mutation_epoch.load(Ordering::SeqCst);

        let snap_sel = read_reconcile_vpn_snapshot(Some(&proxy), &sync);
        assert!(reconcile_and_mutate_vpn_config(
            &mut authoritative,
            snap_sel.as_ref(),
            |vpn| {
                vpn.active_server_id = "slow-node".to_string();
                true
            }
        ));
        *sync.authoritative_mirror.lock().unwrap() = authoritative.clone();
        record_vpn_user_mutation(&sync);
        proxy.update_config(authoritative.clone());
        assert!(sync.stale_proxy_unreconciled.load(Ordering::SeqCst));

        // Background optimize_route picks fast-node and writes it directly to proxy.
        proxy.optimize_route();
        assert_eq!(proxy.snapshot().active_server_id, "fast-node");

        // Interleaved SetNetShieldMode before VpnConfigSynced arrives:
        let snap_3c = read_reconcile_vpn_snapshot(Some(&proxy), &sync);
        assert!(snap_3c.is_none());
        assert!(reconcile_and_mutate_vpn_config(
            &mut authoritative,
            snap_3c.as_ref(),
            |vpn| {
                vpn.netshield = NetShieldMode::AdsTrackersMalware;
                true
            }
        ));
        *sync.authoritative_mirror.lock().unwrap() = authoritative.clone();
        record_vpn_user_mutation(&sync);
        shield.set_netshield_mode(authoritative.netshield);
        proxy.update_config(authoritative.clone());

        let accepted_3c = apply_epoch_guarded_vpn_sync(
            op_epoch_3c,
            op_seq_3c,
            &sync,
            &proxy,
            &shield,
            &mut authoritative,
        );
        assert!(!accepted_3c);
        assert_eq!(authoritative.active_server_id, "slow-node");
        assert_eq!(authoritative.netshield, NetShieldMode::AdsTrackersMalware);
        assert_eq!(proxy.snapshot().active_server_id, "slow-node");
        assert_eq!(
            proxy.snapshot().netshield,
            NetShieldMode::AdsTrackersMalware
        );
        assert_eq!(sync.in_flight_bg_ops.load(Ordering::SeqCst), 0);
        assert!(!sync.stale_proxy_unreconciled.load(Ordering::SeqCst));

        drop(proxy);
        stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], slow_port)));
        let _ = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], fast_port)));
        let _ = slow_handle.join();
        let _ = fast_handle.join();
    }

    #[test]
    fn test_resolve_vpn_sync_target_key_falls_back_to_sibling_when_originating_window_closes() {
        // Originating window still open -> selects originating window.
        let open_windows = vec![(10u64, NORMAL_VPN_SCOPE_ID), (20u64, NORMAL_VPN_SCOPE_ID), (30u64, 1u64)];
        assert_eq!(
            resolve_vpn_sync_target_key(10, NORMAL_VPN_SCOPE_ID, open_windows),
            Some(10)
        );

        // Originating window 10 closed -> falls back to sibling window 20 sharing NORMAL_VPN_SCOPE_ID.
        let after_win1_closed = vec![(30u64, 1u64), (20u64, NORMAL_VPN_SCOPE_ID)];
        assert_eq!(
            resolve_vpn_sync_target_key(10, NORMAL_VPN_SCOPE_ID, after_win1_closed),
            Some(20)
        );

        // All Normal windows closed (only Incognito window 30 open) -> None (never routes to Incognito).
        let only_incognito = vec![(30u64, 1u64)];
        assert_eq!(
            resolve_vpn_sync_target_key(10, NORMAL_VPN_SCOPE_ID, only_incognito),
            None
        );

        // Shared Normal context still reconciles via fallback sibling window when Window 1 closes.
        let mut shared_vpn = VpnConfig {
            enabled: false,
            ..Default::default()
        };
        shared_vpn.normalize();
        let shared_proxy = VpnProxyServer::start_mock(shared_vpn.clone());
        let shared_shield = Arc::new(ShieldEngine::new());
        let shared_sync = VpnSyncState::new(shared_vpn.clone());
        let op_seq = shared_sync.bg_op_seq.fetch_add(1, Ordering::SeqCst) + 1;
        shared_sync.in_flight_bg_ops.store(1, Ordering::SeqCst);

        let op_epoch = shared_sync.mutation_epoch.load(Ordering::SeqCst);
        // Window 2 toggles VPN off while Window 1's background quick_connect wrote enabled=true.
        record_vpn_user_mutation(&shared_sync);
        let mut dirty_bg = shared_vpn.clone();
        dirty_bg.enabled = true;
        shared_proxy.update_config(dirty_bg);

        // Window 1 closes; VpnConfigSynced routes to fallback Window 2 and restores enabled=false.
        let target = resolve_vpn_sync_target_key(
            10u64,
            NORMAL_VPN_SCOPE_ID,
            [(20u64, NORMAL_VPN_SCOPE_ID)],
        );
        assert_eq!(target, Some(20));
        let accepted = apply_epoch_guarded_vpn_sync(
            op_epoch,
            op_seq,
            &shared_sync,
            &shared_proxy,
            &shared_shield,
            &mut shared_vpn,
        );
        assert!(!accepted);
        assert!(!shared_vpn.enabled);
        assert!(!shared_proxy.snapshot().enabled);
        assert_eq!(shared_sync.in_flight_bg_ops.load(Ordering::SeqCst), 0);
        assert!(!shared_sync.stale_proxy_unreconciled.load(Ordering::SeqCst));
    }

    #[test]
    fn test_overlapping_bg_ops_preserve_imported_servers_and_quick_connect_after_mutation() {
        use std::net::{SocketAddr, TcpListener, TcpStream};

        let slow_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let slow_port = slow_listener.local_addr().unwrap().port();
        let fast_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let fast_port = fast_listener.local_addr().unwrap().port();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_slow = Arc::clone(&stop);
        let slow_handle = std::thread::spawn(move || {
            for stream in slow_listener.incoming().flatten() {
                drop(stream);
                if stop_slow.load(Ordering::Acquire) {
                    break;
                }
            }
        });
        let stop_fast = Arc::clone(&stop);
        let fast_handle = std::thread::spawn(move || {
            use std::io::{Read, Write};
            for mut stream in fast_listener.incoming().flatten() {
                if stop_fast.load(Ordering::Acquire) {
                    break;
                }
                let mut buf = [0u8; 512];
                if let Ok(n) = stream.read(&mut buf) {
                    if n > 0 {
                        let _ = stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                    }
                }
            }
        });

        let mut authoritative = VpnConfig {
            enabled: false,
            active_server_id: "slow-node".to_string(),
            kill_switch: false,
            auto_optimize_route: false,
            servers: vec![
                VpnServer {
                    id: "slow-node".to_string(),
                    name: "Slow".to_string(),
                    country: "US".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: slow_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
                VpnServer {
                    id: "fast-node".to_string(),
                    name: "Fast".to_string(),
                    country: "US".to_string(),
                    protocol: VpnProtocol::Http,
                    host: "127.0.0.1".to_string(),
                    port: fast_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
            ],
            ..Default::default()
        };
        authoritative.normalize();

        let proxy = VpnProxyServer::start_mock(authoritative.clone());
        let shield = Arc::new(ShieldEngine::new());
        let sync = VpnSyncState::new(authoritative.clone());

        // Probe 4: op1 (QuickConnect, epoch=0) -> KillSwitch(true) (epoch=1, stale=true)
        // -> op2 (ImportVpnServers, epoch=1) -> VpnConfigSynced(0) arrives BEFORE VpnConfigSynced(1).
        let op1_seq = sync.bg_op_seq.fetch_add(1, Ordering::SeqCst) + 1;
        sync.in_flight_bg_ops.fetch_add(1, Ordering::SeqCst);
        let op1_epoch = sync.mutation_epoch.load(Ordering::SeqCst);

        // User enables KillSwitch while op1 is in flight.
        assert!(reconcile_and_mutate_vpn_config(
            &mut authoritative,
            read_reconcile_vpn_snapshot(Some(&proxy), &sync).as_ref(),
            |vpn| {
                vpn.kill_switch = true;
                true
            }
        ));
        *sync.authoritative_mirror.lock().unwrap() = authoritative.clone();
        record_vpn_user_mutation(&sync);
        proxy.update_config(authoritative.clone());
        assert!(sync.stale_proxy_unreconciled.load(Ordering::SeqCst));

        // User triggers op2 (ImportVpnServers) at epoch=1; op2 prepares clean proxy and imports relay.
        let op2_seq = sync.bg_op_seq.fetch_add(1, Ordering::SeqCst) + 1;
        sync.in_flight_bg_ops.fetch_add(1, Ordering::SeqCst);
        let op2_epoch = sync.mutation_epoch.load(Ordering::SeqCst);
        assert!(prepare_vpn_bg_op_run(op2_epoch, &sync, &proxy, &shield));
        let imported_count = proxy
            .import_servers("socks5://127.0.0.1:10899#ImportedRelay")
            .unwrap();
        assert_eq!(imported_count, 1);

        // VpnConfigSynced(0) arrives first: must NOT wipe op2's ImportedRelay from proxy!
        let acc1 = apply_epoch_guarded_vpn_sync(
            op1_epoch,
            op1_seq,
            &sync,
            &proxy,
            &shield,
            &mut authoritative,
        );
        assert!(!acc1);
        assert!(proxy
            .snapshot()
            .servers
            .iter()
            .any(|s| s.name == "ImportedRelay"));

        // VpnConfigSynced(1) arrives second: accepted into authoritative + preserved in proxy.
        let acc2 = apply_epoch_guarded_vpn_sync(
            op2_epoch,
            op2_seq,
            &sync,
            &proxy,
            &shield,
            &mut authoritative,
        );
        assert!(acc2);
        assert!(authoritative
            .servers
            .iter()
            .any(|s| s.name == "ImportedRelay"));
        assert!(proxy
            .snapshot()
            .servers
            .iter()
            .any(|s| s.name == "ImportedRelay"));
        assert!(authoritative.kill_switch);
        assert!(!authoritative.enabled);
        assert_eq!(sync.in_flight_bg_ops.load(Ordering::SeqCst), 0);
        assert!(!sync.stale_proxy_unreconciled.load(Ordering::SeqCst));

        // Probe 4b: op3 (QuickConnect, epoch=1) -> ToggleVpn(Some(false)) (epoch=2, stale=true)
        // -> op4 (QuickConnect, epoch=2) -> VpnConfigSynced(1) arrives BEFORE VpnConfigSynced(2).
        let op3_seq = sync.bg_op_seq.fetch_add(1, Ordering::SeqCst) + 1;
        sync.in_flight_bg_ops.fetch_add(1, Ordering::SeqCst);
        let op3_epoch = sync.mutation_epoch.load(Ordering::SeqCst);

        // ToggleVpn(Some(false)) when authoritative.enabled is already false:
        record_vpn_user_mutation(&sync);
        assert!(sync.stale_proxy_unreconciled.load(Ordering::SeqCst));

        let op4_seq = sync.bg_op_seq.fetch_add(1, Ordering::SeqCst) + 1;
        sync.in_flight_bg_ops.fetch_add(1, Ordering::SeqCst);
        let op4_epoch = sync.mutation_epoch.load(Ordering::SeqCst);
        assert!(prepare_vpn_bg_op_run(op4_epoch, &sync, &proxy, &shield));
        proxy.quick_connect();
        assert!(proxy.snapshot().enabled);

        let acc3 = apply_epoch_guarded_vpn_sync(
            op3_epoch,
            op3_seq,
            &sync,
            &proxy,
            &shield,
            &mut authoritative,
        );
        assert!(!acc3);
        assert!(proxy.snapshot().enabled);

        let acc4 = apply_epoch_guarded_vpn_sync(
            op4_epoch,
            op4_seq,
            &sync,
            &proxy,
            &shield,
            &mut authoritative,
        );
        assert!(acc4);
        assert!(authoritative.enabled);
        assert!(proxy.snapshot().enabled);
        assert_ne!(authoritative.active_server_id, "direct-doh");
        assert_eq!(sync.in_flight_bg_ops.load(Ordering::SeqCst), 0);
        assert!(!sync.stale_proxy_unreconciled.load(Ordering::SeqCst));

        drop(proxy);
        stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], slow_port)));
        let _ = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], fast_port)));
        let _ = slow_handle.join();
        let _ = fast_handle.join();
    }

    #[test]
    fn test_case_z_stale_quick_connect_and_toggle_off_not_clobbered_by_subsequent_discover_or_optimize(
    ) {
        use std::net::{SocketAddr, TcpListener, TcpStream};
        use std::sync::mpsc;

        let slow_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let slow_port = slow_listener.local_addr().unwrap().port();
        let fast_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let fast_port = fast_listener.local_addr().unwrap().port();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_slow = Arc::clone(&stop);
        let slow_handle = std::thread::spawn(move || {
            for stream in slow_listener.incoming().flatten() {
                drop(stream);
                if stop_slow.load(Ordering::Acquire) {
                    break;
                }
            }
        });
        let stop_fast = Arc::clone(&stop);
        let fast_handle = std::thread::spawn(move || {
            use std::io::{Read, Write};
            for mut stream in fast_listener.incoming().flatten() {
                if stop_fast.load(Ordering::Acquire) {
                    break;
                }
                let mut buf = [0u8; 512];
                if let Ok(n) = stream.read(&mut buf) {
                    if n > 0 {
                        let _ = stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                    }
                }
            }
        });

        let mut authoritative = VpnConfig {
            enabled: false,
            active_server_id: "slow-node".to_string(),
            auto_optimize_route: false,
            servers: vec![
                VpnServer {
                    id: "slow-node".to_string(),
                    name: "Slow".to_string(),
                    country: "US".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: slow_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
                VpnServer {
                    id: "fast-node".to_string(),
                    name: "Fast".to_string(),
                    country: "US".to_string(),
                    protocol: VpnProtocol::Http,
                    host: "127.0.0.1".to_string(),
                    port: fast_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
            ],
            ..Default::default()
        };
        authoritative.normalize();

        let proxy = Arc::new(VpnProxyServer::start_mock(authoritative.clone()));
        let shield = Arc::new(ShieldEngine::new());
        let sync = VpnSyncState::new(authoritative.clone());

        // Part A: Multi-threaded bg_op_lock serialization + Case Z ordering:
        // op1 (QuickConnect, epoch=0) writes enabled=true on proxy while still holding bg_op_lock.
        // Main thread issues ToggleVpn(Some(false)) (epoch=1, stale=true, authoritative.enabled was false),
        // then spawns op2 (OptimizeVpnRoute, epoch=1).
        // op2 delivers VpnConfigSynced(1) FIRST, then op1 delivers VpnConfigSynced(0) SECOND.
        let op1_seq = sync.bg_op_seq.fetch_add(1, Ordering::SeqCst) + 1;
        sync.in_flight_bg_ops.fetch_add(1, Ordering::SeqCst);
        let op1_epoch = sync.mutation_epoch.load(Ordering::SeqCst);

        let (op1_entered_tx, op1_entered_rx) = mpsc::channel();
        let (op1_release_tx, op1_release_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();

        let sync1 = sync.clone();
        let p1 = Arc::clone(&proxy);
        let sh1 = Arc::clone(&shield);
        let done_tx1 = done_tx.clone();
        let t1 = std::thread::spawn(move || {
            let _g = sync1.bg_op_lock.lock().unwrap();
            assert!(prepare_vpn_bg_op_run(op1_epoch, &sync1, &p1, &sh1));
            p1.quick_connect();
            let _ = op1_entered_tx.send(());
            let _ = op1_release_rx.recv();
            let _ = done_tx1.send((op1_epoch, op1_seq));
        });

        op1_entered_rx.recv().unwrap();
        assert!(proxy.snapshot().enabled);

        // User clicks ToggleVpn(Some(false)) while op1 is still in flight (authoritative.enabled == false):
        {
            let _guard = sync.authoritative_mirror.lock().unwrap();
            record_vpn_user_mutation(&sync);
            proxy.update_config(authoritative.clone());
        }
        assert!(sync.stale_proxy_unreconciled.load(Ordering::SeqCst));

        // User triggers op2 (OptimizeVpnRoute) at epoch=1; op2 waits on bg_op_lock until op1 exits.
        let op2_seq = sync.bg_op_seq.fetch_add(1, Ordering::SeqCst) + 1;
        sync.in_flight_bg_ops.fetch_add(1, Ordering::SeqCst);
        let op2_epoch = sync.mutation_epoch.load(Ordering::SeqCst);
        let sync2 = sync.clone();
        let p2 = Arc::clone(&proxy);
        let sh2 = Arc::clone(&shield);
        let t2 = std::thread::spawn(move || {
            let _g = sync2.bg_op_lock.lock().unwrap();
            if prepare_vpn_bg_op_run(op2_epoch, &sync2, &p2, &sh2) {
                p2.optimize_route();
            }
            let _ = done_tx.send((op2_epoch, op2_seq));
        });

        // Release op1; op1 finishes, then op2 restores enabled=false before optimize_route runs.
        let _ = op1_release_tx.send(());
        let first = done_rx.recv().unwrap();
        let second = done_rx.recv().unwrap();
        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(first, (op1_epoch, op1_seq));
        assert_eq!(second, (op2_epoch, op2_seq));

        // Simulate Case Z out-of-order event delivery: VpnConfigSynced(1) processed BEFORE VpnConfigSynced(0)!
        let acc2 = apply_epoch_guarded_vpn_sync(
            op2_epoch,
            op2_seq,
            &sync,
            &proxy,
            &shield,
            &mut authoritative,
        );
        assert!(acc2);
        assert!(!authoritative.enabled);
        assert!(!proxy.snapshot().enabled);

        let acc1 = apply_epoch_guarded_vpn_sync(
            op1_epoch,
            op1_seq,
            &sync,
            &proxy,
            &shield,
            &mut authoritative,
        );
        assert!(!acc1);
        assert!(!authoritative.enabled);
        assert!(!proxy.snapshot().enabled);
        assert_eq!(sync.in_flight_bg_ops.load(Ordering::SeqCst), 0);
        assert!(!sync.stale_proxy_unreconciled.load(Ordering::SeqCst));

        // Part B: Direct defense-in-depth check on apply_epoch_guarded_vpn_sync when
        // stale_proxy_unreconciled is still true (op2 ran on dirty proxy without pre-op restore).
        let op3_seq = sync.bg_op_seq.fetch_add(1, Ordering::SeqCst) + 1;
        sync.in_flight_bg_ops.fetch_add(1, Ordering::SeqCst);
        let op3_epoch = sync.mutation_epoch.load(Ordering::SeqCst);
        record_vpn_user_mutation(&sync);
        assert!(sync.stale_proxy_unreconciled.load(Ordering::SeqCst));

        let mut dirty_proxy = authoritative.clone();
        dirty_proxy.enabled = true;
        proxy.update_config(dirty_proxy);

        let op4_seq = sync.bg_op_seq.fetch_add(1, Ordering::SeqCst) + 1;
        sync.in_flight_bg_ops.fetch_add(1, Ordering::SeqCst);
        let op4_epoch = sync.mutation_epoch.load(Ordering::SeqCst);

        // op4 arrives first while stale_proxy_unreconciled is still true -> MUST be rejected!
        let acc4 = apply_epoch_guarded_vpn_sync(
            op4_epoch,
            op4_seq,
            &sync,
            &proxy,
            &shield,
            &mut authoritative,
        );
        assert!(!acc4);
        assert!(!authoritative.enabled);
        assert!(!proxy.snapshot().enabled);

        let acc3 = apply_epoch_guarded_vpn_sync(
            op3_epoch,
            op3_seq,
            &sync,
            &proxy,
            &shield,
            &mut authoritative,
        );
        assert!(!acc3);
        assert!(!authoritative.enabled);
        assert!(!proxy.snapshot().enabled);
        assert_eq!(sync.in_flight_bg_ops.load(Ordering::SeqCst), 0);
        assert!(!sync.stale_proxy_unreconciled.load(Ordering::SeqCst));

        drop(proxy);
        stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], slow_port)));
        let _ = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], fast_port)));
        let _ = slow_handle.join();
        let _ = fast_handle.join();
    }

    #[test]
    fn test_toggle_vpn_none_uses_live_proxy_enabled_when_stale_unreconciled() {
        let mut authoritative = VpnConfig {
            enabled: false,
            kill_switch: false,
            active_server_id: "direct-doh".to_string(),
            ..Default::default()
        };
        authoritative.normalize();

        let proxy = VpnProxyServer::start_mock(authoritative.clone());
        let sync = VpnSyncState::new(authoritative.clone());

        // When not stale, ToggleVpn(None) defers to authoritative/reconciled state (returns None).
        assert_eq!(resolve_toggle_vpn_target_enabled(None, Some(&proxy), &sync), None);

        // Simulate op1 (QuickConnect) writing enabled=true to proxy while stale_proxy_unreconciled=true
        // (e.g. from an earlier SetVpnKillSwitch), leaving authoritative.enabled=false.
        sync.in_flight_bg_ops.store(1, Ordering::SeqCst);
        record_vpn_user_mutation(&sync);
        assert!(sync.stale_proxy_unreconciled.load(Ordering::SeqCst));

        let mut dirty_cfg = authoritative.clone();
        dirty_cfg.enabled = true;
        dirty_cfg.kill_switch = true;
        proxy.update_config(dirty_cfg);
        assert!(proxy.snapshot().enabled);

        // ToggleVpn(None) must read live proxy.snapshot().enabled (true) -> target Some(false),
        // WITHOUT pulling dirty proxy fields into authoritative.
        let target = resolve_toggle_vpn_target_enabled(None, Some(&proxy), &sync);
        assert_eq!(target, Some(false));
        let snap = read_reconcile_vpn_snapshot(Some(&proxy), &sync);
        assert!(snap.is_none());
        let mutated = reconcile_and_mutate_vpn_config(&mut authoritative, snap.as_ref(), |vpn| {
            let next = target.unwrap_or(!vpn.enabled);
            if vpn.enabled == next {
                return false;
            }
            vpn.enabled = next;
            true
        });
        assert!(!mutated);
        assert!(!authoritative.kill_switch);
        assert!(!authoritative.enabled);

        // When stale_proxy_unreconciled=true and live proxy is disabled, ToggleVpn(None) -> Some(true).
        proxy.update_config(authoritative.clone());
        assert!(!proxy.snapshot().enabled);
        assert_eq!(
            resolve_toggle_vpn_target_enabled(None, Some(&proxy), &sync),
            Some(true)
        );
    }

    #[test]
    fn test_isolated_vpn_contexts_do_not_leak_between_normal_and_incognito() {
        use tpt_browser::vpn::NetShieldMode;

        let mut normal_cfg = VpnConfig {
            enabled: false,
            netshield: NetShieldMode::Off,
            ..Default::default()
        };
        normal_cfg.normalize();
        let mut incog_cfg = normal_cfg.clone();

        let normal_proxy = VpnProxyServer::start_mock(normal_cfg.clone());
        let normal_shield = Arc::new(ShieldEngine::new());
        normal_shield.set_netshield_mode(normal_cfg.netshield);
        let normal_epoch = AtomicU64::new(0);

        let incog_proxy = VpnProxyServer::start_mock(incog_cfg.clone());
        let incog_shield = Arc::new(ShieldEngine::new());
        incog_shield.set_netshield_mode(incog_cfg.netshield);
        let incog_epoch = AtomicU64::new(0);

        assert_ne!(normal_proxy.port(), incog_proxy.port());

        // Mutate Incognito VPN & NetShield without touching Normal state/proxy/shield.
        let incog_snap = incog_proxy.snapshot();
        assert!(reconcile_and_mutate_vpn_config(
            &mut incog_cfg,
            Some(&incog_snap),
            |vpn| {
                vpn.enabled = true;
                vpn.netshield = NetShieldMode::AdsTrackersMalware;
                true
            }
        ));
        incog_epoch.fetch_add(1, Ordering::SeqCst);
        incog_shield.set_netshield_mode(incog_cfg.netshield);
        incog_proxy.update_config(incog_cfg.clone());

        assert!(!normal_cfg.enabled);
        assert!(!normal_proxy.snapshot().enabled);
        assert_eq!(normal_proxy.snapshot().netshield, NetShieldMode::Off);
        assert_eq!(normal_shield.netshield_mode(), NetShieldMode::Off);
        assert_eq!(normal_epoch.load(Ordering::SeqCst), 0);

        assert!(incog_proxy.snapshot().enabled);
        assert_eq!(
            incog_proxy.snapshot().netshield,
            NetShieldMode::AdsTrackersMalware
        );
        assert_eq!(
            incog_shield.netshield_mode(),
            NetShieldMode::AdsTrackersMalware
        );
        assert_eq!(incog_epoch.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_invalid_import_vpn_servers_preserves_prior_servers_and_surfaces_error() {
        use std::sync::atomic::AtomicUsize;

        let mut cfg = VpnConfig::default();
        cfg.servers.push(VpnServer {
            id: "existing-custom".to_string(),
            name: "Existing Custom".to_string(),
            country: "JP".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: 10801,
            username: None,
            password: None,
            builtin: false,
        });
        cfg.normalize();
        let expected_ids: Vec<String> = cfg.servers.iter().map(|s| s.id.clone()).collect();

        let proxy = VpnProxyServer::start_mock(cfg);
        let notifications = Arc::new(AtomicUsize::new(0));
        let notifications_c = Arc::clone(&notifications);
        proxy.set_on_state_change(Arc::new(move || {
            notifications_c.fetch_add(1, Ordering::Relaxed);
        }));

        let err = parse_and_report_vpn_server_import("not a valid server payload", Some(&proxy))
            .expect_err("invalid payload should return error");
        assert!(err.contains("Invalid server import payload"));

        let snap = proxy.snapshot();
        let actual_ids: Vec<String> = snap.servers.iter().map(|s| s.id.clone()).collect();
        assert_eq!(actual_ids, expected_ids);
        assert!(snap
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("Invalid server import payload")));
        assert!(notifications.load(Ordering::Relaxed) >= 1);
    }

    #[test]
    fn test_tab_bar_drop_zone_bounds() {
        assert!(is_point_in_tab_bar_drop_zone(500, 118, 100, 100, 1000, 1.0));
        assert!(is_point_in_tab_bar_drop_zone(100, 90, 100, 100, 1000, 1.0));
        assert!(is_point_in_tab_bar_drop_zone(1099, 144, 100, 100, 1000, 1.0));
        assert!(!is_point_in_tab_bar_drop_zone(99, 118, 100, 100, 1000, 1.0));
        assert!(!is_point_in_tab_bar_drop_zone(1100, 118, 100, 100, 1000, 1.0));
        assert!(!is_point_in_tab_bar_drop_zone(500, 89, 100, 100, 1000, 1.0));
        assert!(!is_point_in_tab_bar_drop_zone(500, 145, 100, 100, 1000, 1.0));
        assert!(!is_point_in_tab_bar_drop_zone(500, 118, 100, 100, 0, 1.0));
        // HiDPI 1.5x expands vertical band (-15..+66 from origin_y)
        assert!(is_point_in_tab_bar_drop_zone(500, 166, 100, 100, 1000, 1.5));
        assert!(!is_point_in_tab_bar_drop_zone(500, 167, 100, 100, 1000, 1.5));
    }

    #[test]
    fn test_attached_tab_strip_hysteresis_deadzone() {
        // Attach band is 90..=144; detach threshold is <72 or >172.
        // Deadzone (72..89 and 145..172) neither attaches nor detaches.
        assert!(!is_point_in_tab_bar_drop_zone(500, 155, 100, 100, 1000, 1.0));
        assert!(!is_point_outside_attached_tab_strip(500, 155, 100, 100, 1000, 1.0));
        assert!(is_point_outside_attached_tab_strip(500, 173, 100, 100, 1000, 1.0));
        assert!(is_point_outside_attached_tab_strip(500, 71, 100, 100, 1000, 1.0));
        assert!(is_point_outside_attached_tab_strip(63, 118, 100, 100, 1000, 1.0));
        assert!(is_point_outside_attached_tab_strip(1137, 118, 100, 100, 1000, 1.0));
    }

    #[test]
    fn test_compute_detached_window_pos_pins_tab_under_cursor() {
        let work = (0, 0, 1920, 1040);
        // Tab grabbed 80px from tab left -> window left = cx - (8 + 80) = cx - 88
        let (x, y) = compute_detached_window_pos_px(600, 200, 80.0, 1160, 760, work, 1.0);
        assert_eq!(x, 512);
        assert_eq!(y, 182);

        // Grab offset clamped to [24, 220] and window clamped to work area
        let (cx_left, _) = compute_detached_window_pos_px(10, 10, 5.0, 1160, 760, work, 1.0);
        assert_eq!(cx_left, 0);
        let (x_hi, _) = compute_detached_window_pos_px(500, 200, 500.0, 1160, 760, work, 1.0);
        assert_eq!(x_hi, 500 - 228);
        let (_, y_bottom) = compute_detached_window_pos_px(600, 300, 80.0, 1160, 760, work, 1.0);
        assert_eq!(y_bottom, 280);
    }

    #[test]
    fn test_compute_merge_tab_index() {
        assert_eq!(compute_merge_tab_index(300, 100, 1000, 0, 0, 1.0), 0);
        // 2 sparse tabs (each capped at 240px): left edge -> 0, middle -> 1, far right -> 2
        assert_eq!(compute_merge_tab_index(100, 100, 1200, 2, 0, 1.0), 0);
        assert_eq!(compute_merge_tab_index(350, 100, 1200, 2, 0, 1.0), 1);
        assert_eq!(compute_merge_tab_index(800, 100, 1200, 2, 0, 1.0), 2);
        // Never inserts unpinned tab before pinned tabs
        assert_eq!(compute_merge_tab_index(110, 100, 1200, 4, 2, 1.0), 2);
    }

    #[test]
    fn test_external_open_url_and_vpn_input_sanitization() {
        assert!(is_safe_external_open_url(
            "https://example.com/",
            "https://example.com/"
        ));
        assert!(is_safe_external_open_url(
            "C:\\docs\\page.html",
            "file:///C:/docs/page.html"
        ));
        assert!(!is_safe_external_open_url(
            "velo://settings",
            "velo://settings"
        ));
        assert!(!is_safe_external_open_url(
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html",
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html"
        ));
        assert!(!is_safe_external_open_url(
            "\\\\evil\\share\\doc.html",
            "file://evil/share/doc.html"
        ));
        assert!(!is_safe_external_open_url(
            "https://example.com/\0bad",
            "https://example.com/"
        ));

        assert_eq!(sanitize_vpn_host(" 127.0.0.1 "), Some("127.0.0.1".to_string()));
        assert_eq!(sanitize_vpn_host("evil.com/path"), None);
        assert_eq!(sanitize_vpn_host("user@host.com"), None);
        assert_eq!(sanitize_vpn_host("host\r\n"), None);
        assert_eq!(
            sanitize_doh_url(" https://dns.quad9.net/dns-query "),
            Some("https://dns.quad9.net/dns-query".to_string())
        );
        assert_eq!(sanitize_doh_url("ftp://bad.example/"), None);
        assert_eq!(sanitize_doh_url("https://bad.example/\r\n"), None);
        assert_eq!(
            sanitize_bypass_domains(vec![
                " Localhost ".to_string(),
                "bad domain".to_string(),
                "*.INTERNAL".to_string(),
                "".to_string(),
            ]),
            vec!["localhost".to_string(), "*.internal".to_string()]
        );
    }

    #[test]
    fn test_read_bounded_import_file_rejects_oversized_files() {
        let dir = std::env::temp_dir().join(format!(
            "tpt_import_bound_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let small = dir.join("small.csv");
        let large = dir.join("large.csv");
        std::fs::write(&small, "name,url,username,password\n").unwrap();
        std::fs::write(&large, vec![b'a'; 64]).unwrap();

        let ok = read_bounded_import_file(small.to_str().unwrap(), 64).unwrap();
        assert!(ok.starts_with("name,url"));

        let err = read_bounded_import_file(large.to_str().unwrap(), 32).unwrap_err();
        assert!(err.starts_with("file too large"), "unexpected err: {err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_navigation_precheck_and_visible_internal_split_targets() {
        assert_eq!(
            evaluate_navigation_precheck("blob:https://example.com/123", false, false, || false),
            NavigationPrecheck::CheckShield
        );
        assert_eq!(
            evaluate_navigation_precheck("blob:file:///C:/secret.txt", false, false, || false),
            NavigationPrecheck::Block
        );
        assert_eq!(
            evaluate_navigation_precheck("blob:file:///C:/secret.txt", true, false, || false),
            NavigationPrecheck::CheckShield
        );
        assert_eq!(
            evaluate_navigation_precheck("blob:javascript:alert(1)", false, false, || false),
            NavigationPrecheck::Block
        );
        assert_eq!(
            evaluate_navigation_precheck("blob:https://example.com/123", false, true, || false),
            NavigationPrecheck::RedirectFromInternal
        );
        assert_eq!(
            evaluate_navigation_precheck("velo://settings", false, true, || false),
            NavigationPrecheck::Block
        );
        assert_eq!(
            evaluate_navigation_precheck("data:text/html,hi", false, true, || true),
            NavigationPrecheck::AllowImmediate
        );
        assert_eq!(
            evaluate_navigation_precheck("data:text/html,hi", false, true, || false),
            NavigationPrecheck::Block
        );
        assert_eq!(
            evaluate_navigation_precheck("data:image/png;base64,iVBORw0KGgo=", false, false, || true),
            NavigationPrecheck::AllowImmediate
        );
        assert_eq!(
            evaluate_navigation_precheck("data:image/svg+xml,<svg/>", false, false, || true),
            NavigationPrecheck::Block
        );
        assert_eq!(compute_devtools_dock_width_px(1280, 1.0), 461);
        assert_eq!(compute_devtools_dock_width_px(500, 1.0), 250);
        assert_eq!(compute_devtools_dock_width_px(2400, 1.0), 640);
        assert_eq!(compute_devtools_dock_width_px(1920, 1.5), 691);
        assert_eq!(compute_devtools_dock_width_px(2560, 2.0), 922);
        assert_eq!(compute_devtools_dock_width_px(200, 1.0), 100);
        assert_eq!(compute_devtools_dock_width_px(0, 1.0), 1);

        let mut tabs = TabStateMachine::new();
        let active_id = tabs.active_tab_id();
        assert!(tabs.navigate_to_url(active_id, "https://example.com"));
        let split_internal_id = tabs.new_background_tab(SETTINGS_URL);
        let hidden_internal_id = tabs.new_background_tab(HISTORY_URL);
        assert_ne!(split_internal_id, hidden_internal_id);
        let visible = collect_visible_internal_tabs(&tabs, Some((active_id, split_internal_id)));
        assert_eq!(visible, vec![(split_internal_id, SETTINGS_URL.to_string())]);
    }

    #[test]
    fn test_apply_snapshot_to_vpn_config_and_import_preserve_server_passwords() {
        let mut cfg = VpnConfig::default();
        cfg.servers.push(VpnServer {
            id: "custom-auth".to_string(),
            name: "Custom Auth".to_string(),
            country: "US".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: 10888,
            username: Some("alice".to_string()),
            password: Some("s3cr3t!".to_string()),
            builtin: false,
        });
        cfg.active_server_id = "custom-auth".to_string();
        cfg.normalize();

        let proxy = VpnProxyServer::start_mock(cfg.clone());
        let shield = Arc::new(ShieldEngine::new());
        let sync = VpnSyncState::new(cfg.clone());

        // Proxy snapshot strips passwords for UI safety, but apply_snapshot_to_vpn_config must keep them.
        let snap = proxy.snapshot();
        let snap_srv = snap.servers.iter().find(|s| s.id == "custom-auth").unwrap();
        assert_eq!(snap_srv.password, None);

        apply_snapshot_to_vpn_config(&mut cfg, &snap);
        let preserved = cfg.servers.iter().find(|s| s.id == "custom-auth").unwrap();
        assert_eq!(preserved.password.as_deref(), Some("s3cr3t!"));

        // Merging an imported server with password keeps credentials across epoch-guarded VpnConfigSynced.
        let raw_import = "socks5://bob:hunter2@127.0.0.1:10899#US|ImportedAuth";
        let imported = parse_and_report_vpn_server_import(raw_import, Some(&proxy)).unwrap();
        merge_imported_vpn_passwords(&mut cfg, &imported);
        *sync.authoritative_mirror.lock().unwrap() = cfg.clone();

        let op_seq = sync.bg_op_seq.fetch_add(1, Ordering::SeqCst) + 1;
        sync.in_flight_bg_ops.fetch_add(1, Ordering::SeqCst);
        let op_epoch = sync.mutation_epoch.load(Ordering::SeqCst);
        assert_eq!(proxy.import_servers(raw_import).unwrap(), 1);
        assert!(apply_epoch_guarded_vpn_sync(
            op_epoch,
            op_seq,
            &sync,
            &proxy,
            &shield,
            &mut cfg,
        ));

        let synced_imported = cfg
            .servers
            .iter()
            .find(|s| s.host == "127.0.0.1" && s.port == 10899)
            .unwrap();
        assert_eq!(synced_imported.username.as_deref(), Some("bob"));
        assert_eq!(synced_imported.password.as_deref(), Some("hunter2"));
        assert_eq!(
            cfg.servers
                .iter()
                .find(|s| s.id == "custom-auth")
                .unwrap()
                .password
                .as_deref(),
            Some("s3cr3t!")
        );
    }

    #[test]
    fn test_remove_vpn_server_clears_stale_overrides_and_dangling_entry_server_id() {
        let mut cfg = VpnConfig::default();
        cfg.servers.push(VpnServer {
            id: "custom-exit".to_string(),
            name: "Custom Exit".to_string(),
            country: "CH".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: 10881,
            username: None,
            password: None,
            builtin: false,
        });
        cfg.servers.push(VpnServer {
            id: "custom-entry".to_string(),
            name: "Custom Entry".to_string(),
            country: "NL".to_string(),
            protocol: VpnProtocol::Http,
            host: "127.0.0.1".to_string(),
            port: 10882,
            username: None,
            password: None,
            builtin: false,
        });
        cfg.active_server_id = "custom-exit".to_string();
        cfg.entry_server_id = Some("custom-entry".to_string());
        cfg.port_override = Some(8443);
        cfg.protocol_override = Some(VpnProtocol::Https);
        cfg.normalize();

        // Removing a built-in server is a no-op and must not clear overrides.
        assert!(!remove_vpn_server_from_config(&mut cfg, "direct-doh"));
        assert_eq!(cfg.port_override, Some(8443));
        assert_eq!(cfg.protocol_override, Some(VpnProtocol::Https));

        // Removing the entry server clears dangling entry_server_id while keeping active overrides.
        assert!(remove_vpn_server_from_config(&mut cfg, "custom-entry"));
        assert_eq!(cfg.entry_server_id, None);
        assert_eq!(cfg.port_override, Some(8443));

        // Removing the active server clears port_override and protocol_override before normalize fallback.
        assert!(remove_vpn_server_from_config(&mut cfg, "custom-exit"));
        assert_eq!(cfg.port_override, None);
        assert_eq!(cfg.protocol_override, None);
        cfg.normalize();
        assert_ne!(cfg.active_server_id, "custom-exit");
    }

    #[test]
    fn test_fallback_session_end_cleanup_and_delete_profile_guard() {
        use tpt_browser::storage::HistoryAutoDelete;

        assert!(check_delete_profile_allowed("p2", "default", ["p1"].into_iter()).is_ok());
        assert!(check_delete_profile_allowed("default", "default", []).is_err());
        assert!(check_delete_profile_allowed("p2", "default", ["p1", "p2"].into_iter()).is_err());

        let mut normal_state = BrowserState {
            history_auto_delete: HistoryAutoDelete::OnExit,
            ..Default::default()
        };
        normal_state.record_history("https://example.com/", "Example", 1000);
        normal_state.upsert_download(DownloadEntry {
            id: 901,
            url: "https://example.com/file.bin".to_string(),
            filename: "file.bin".to_string(),
            path: String::new(),
            bytes_received: 10,
            total_bytes: 100,
            speed_bytes_per_sec: 5,
            state: DownloadState::InProgress,
            can_resume: false,
            error: None,
            started_at_unix: 1000,
        });

        let mut incog_state = BrowserState {
            history_auto_delete: HistoryAutoDelete::OnExit,
            ..Default::default()
        };
        incog_state.record_history("https://kept.example/", "Kept", 1000);

        let normal_lock = Arc::new(RwLock::new(normal_state));
        let incog_lock = Arc::new(RwLock::new(incog_state));
        let entries = vec![
            (
                "__fallback_test_normal".to_string(),
                Arc::clone(&normal_lock),
                false,
                vec![901],
            ),
            (
                "__fallback_test_incog".to_string(),
                Arc::clone(&incog_lock),
                true,
                Vec::new(),
            ),
        ];

        let tmp_dir = std::env::temp_dir().join(format!(
            "tpt_fallback_cleanup_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let mut saved_pids = Vec::new();
        run_fallback_session_end_cleanup_with(&entries, 2000, |pid, st| {
            saved_pids.push(pid.to_string());
            let _ = st.save_to(&tmp_dir.join(format!("{pid}.json")));
        });

        let n = normal_lock.read().unwrap();
        assert!(n.history.is_empty());
        assert_eq!(n.downloads[0].state, DownloadState::Interrupted);
        assert!(!n.downloads[0].can_resume);
        let inc = incog_lock.read().unwrap();
        assert_eq!(inc.history.len(), 1);
        assert_eq!(saved_pids, vec!["__fallback_test_normal".to_string()]);
        assert!(tmp_dir.join("__fallback_test_normal.json").is_file());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_cleanup_stale_incognito_dirs_skips_live_pids_and_removes_dead_pids() {
        let base = std::env::temp_dir().join(format!(
            "tpt_incog_sweep_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let own_dir = base.join("incognito_100_1");
        let live_other = base.join("incognito_200_1");
        let dead_other = base.join("incognito_300_2");
        let unrelated = base.join("profile_default");
        for d in [&own_dir, &live_other, &dead_other, &unrelated] {
            std::fs::create_dir_all(d).unwrap();
        }

        cleanup_stale_incognito_dirs_in(&base, 100, |pid| pid == 200);

        assert!(own_dir.is_dir(), "must keep own PID dir");
        assert!(live_other.is_dir(), "must keep live peer PID dir");
        assert!(!dead_other.exists(), "must remove dead PID dir");
        assert!(unrelated.is_dir(), "must keep unrelated dir");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_should_clear_invalid_split_tabs_preserves_during_rapid_churn() {
        assert!(!should_clear_invalid_split_tabs(None, false, false, false));
        assert!(!should_clear_invalid_split_tabs(Some((1, 2)), true, true, false));
        // Rapid churn with missing WebView while settling must preserve split_tabs.
        assert!(!should_clear_invalid_split_tabs(Some((1, 2)), true, false, true));
        // Missing/hibernated tab must always clear split_tabs even while settling.
        assert!(should_clear_invalid_split_tabs(Some((1, 2)), false, false, true));
        // Missing WebView outside rapid churn clears split_tabs.
        assert!(should_clear_invalid_split_tabs(Some((1, 2)), true, false, false));
    }

    #[test]
    fn test_resolve_ipc_source_internal_blocks_toctou_escalation() {
        // Chrome bar (source_tab_id = None) is trusted directly.
        assert_eq!(resolve_ipc_source_internal(None, None, true, 0, None), Some(false));
        // Matching generation on internal velo://settings WebView is allowed as internal.
        assert_eq!(
            resolve_ipc_source_internal(Some(1), Some(SETTINGS_URL), true, 10, Some(10)),
            Some(true)
        );
        // External WebView queued message after tab navigated to velo://settings (new gen) is dropped.
        assert_eq!(
            resolve_ipc_source_internal(Some(1), Some(SETTINGS_URL), false, 9, Some(10)),
            None
        );
        // External WebView flag can never claim internal privilege even if gen somehow matches.
        assert_eq!(
            resolve_ipc_source_internal(Some(1), Some(SETTINGS_URL), false, 10, Some(10)),
            None
        );
        // Stale message from an older internal WebView (e.g. newtab -> settings) is dropped.
        assert_eq!(
            resolve_ipc_source_internal(Some(1), Some(SETTINGS_URL), true, 9, Some(10)),
            None
        );
        // Matching external WebView on https://example.com resolves as non-internal.
        assert_eq!(
            resolve_ipc_source_internal(Some(1), Some("https://example.com/"), false, 10, Some(10)),
            Some(false)
        );
    }
}
