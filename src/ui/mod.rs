use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::storage::{
    BookmarkBarVisibility, BookmarkNode, BrowserState, DefaultPermissionEntry, DownloadEntry,
    DownloadState, HistoryAutoDelete, HistoryEntry, SitePermissionKind, SitePermissionRule,
    TrackingPreventionLevel, VisualSearchProvider,
};
use crate::tab_manager::TabStateMachine;
use crate::url_cleaner::{
    is_http_or_https, DOWNLOADS_URL, HISTORY_URL, NEWTAB_URL, SETTINGS_URL,
};

pub const CHROME_HEIGHT: f64 = 106.0;
pub const CHROME_COMPACT_HEIGHT: f64 = 74.0;
pub const VISUAL_SEARCH_HEADER_HEIGHT: f64 = 44.0;
pub const CHROME_HTML: &str = include_str!("chrome.html");
pub const NEWTAB_HTML: &str = include_str!("newtab.html");
pub const HISTORY_HTML: &str = include_str!("history.html");
pub const DOWNLOADS_HTML: &str = include_str!("downloads.html");
pub const SETTINGS_HTML: &str = include_str!("settings.html");
pub const SETTINGS_POPUP_HTML: &str = include_str!("settings_popup.html");
pub const BOOKMARK_POPUP_HTML: &str = include_str!("bookmark_popup.html");
pub const APP_MENU_POPUP_HTML: &str = include_str!("app_menu_popup.html");
pub const VISUAL_SEARCH_PANEL_HTML: &str = include_str!("visual_search_panel.html");
pub const VISUAL_SEARCH_EMPTY_HTML: &str = include_str!("visual_search_empty.html");
pub const VISUAL_SEARCH_OVERLAY_HTML: &str = include_str!("visual_search_overlay.html");

/// Conservative average memory footprint of an active Chromium/WebView2 tab renderer process.
const ESTIMATED_MB_PER_HIBERNATED_TAB: usize = 120;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiTabItem {
    pub id: u64,
    pub title: String,
    pub url: String,
    pub active: bool,
    pub hibernated: bool,
    pub pinned: bool,
    pub loading: bool,
    pub favicon_data_url: Option<String>,
    pub blocked_count: u64,
}

fn compute_download_percent(bytes_received: u64, total_bytes: i64) -> Option<u8> {
    if total_bytes > 0 {
        let p = ((bytes_received as u128 * 100) / (total_bytes as u128)).min(100);
        Some(p as u8)
    } else {
        None
    }
}

fn compute_eta_seconds(
    bytes_received: u64,
    total_bytes: i64,
    speed_bytes_per_sec: u64,
) -> Option<u64> {
    if speed_bytes_per_sec == 0 || total_bytes <= 0 {
        return None;
    }
    let total = total_bytes as u64;
    if bytes_received >= total {
        return None;
    }
    let remaining = total - bytes_received;
    Some((remaining / speed_bytes_per_sec).max(1))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiDownloadBadge {
    pub id: u64,
    pub filename: String,
    pub state: DownloadState,
    pub percent: Option<u8>,
    pub bytes_received: u64,
    pub total_bytes: i64,
    pub speed_bytes_per_sec: u64,
    pub eta_seconds: Option<u64>,
    pub can_resume: bool,
    pub error: Option<String>,
}

impl From<&DownloadEntry> for UiDownloadBadge {
    fn from(entry: &DownloadEntry) -> Self {
        let percent = compute_download_percent(entry.bytes_received, entry.total_bytes);
        let eta_seconds = if entry.state == DownloadState::InProgress {
            compute_eta_seconds(
                entry.bytes_received,
                entry.total_bytes,
                entry.speed_bytes_per_sec,
            )
        } else {
            None
        };
        Self {
            id: entry.id,
            filename: entry.filename.clone(),
            state: entry.state,
            percent,
            bytes_received: entry.bytes_received,
            total_bytes: entry.total_bytes,
            speed_bytes_per_sec: entry.speed_bytes_per_sec,
            eta_seconds,
            can_resume: entry.can_resume,
            error: entry.error.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiDownloadItem {
    #[serde(flatten)]
    pub entry: DownloadEntry,
    pub percent: Option<u8>,
    pub eta_seconds: Option<u64>,
    pub file_exists: bool,
}

impl UiDownloadItem {
    pub fn from_with_exists(entry: &DownloadEntry, file_exists: bool) -> Self {
        let percent = compute_download_percent(entry.bytes_received, entry.total_bytes);
        let eta_seconds = if entry.state == DownloadState::InProgress {
            compute_eta_seconds(
                entry.bytes_received,
                entry.total_bytes,
                entry.speed_bytes_per_sec,
            )
        } else {
            None
        };
        Self {
            entry: entry.clone(),
            percent,
            eta_seconds,
            file_exists,
        }
    }
}

impl From<&DownloadEntry> for UiDownloadItem {
    fn from(entry: &DownloadEntry) -> Self {
        let file_exists = entry.state != DownloadState::Completed
            || (!entry.path.is_empty() && Path::new(&entry.path).is_file());
        Self::from_with_exists(entry, file_exists)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CookieEntry {
    pub name: String,
    pub domain: String,
    pub path: String,
    pub value_preview: String,
    pub expires_unix: Option<f64>,
    pub is_session: bool,
    pub is_http_only: bool,
    pub is_secure: bool,
    pub same_site: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedPermissionSite {
    pub origin: String,
    pub kind: SitePermissionKind,
    pub last_seen_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiSyncPayload {
    pub is_incognito: bool,
    pub active_tab_id: u64,
    pub active_url: String,
    pub active_title: String,
    pub active_loading: bool,
    pub active_can_go_back: bool,
    pub active_can_go_forward: bool,
    pub active_zoom_percent: u32,
    pub active_tab_blocked: u64,
    pub total_session_blocked: u64,
    pub shield_enabled_for_active: bool,
    pub yt_nonstop_enabled: bool,
    pub is_default_browser: bool,
    pub active_bookmarked: bool,
    pub active_is_http: bool,
    pub bookmark_bar_visibility: BookmarkBarVisibility,
    pub active_download: Option<UiDownloadBadge>,
    pub active_downloads_count: usize,
    pub live_tabs_count: usize,
    pub hibernated_tabs_count: usize,
    pub estimated_ram_saved_mb: usize,
    pub tabs: Vec<UiTabItem>,
    pub bookmarks: Vec<BookmarkNode>,
    pub history: Vec<HistoryEntry>,
    pub history_auto_delete: HistoryAutoDelete,
    pub downloads: Vec<UiDownloadItem>,
    pub download_dir: Option<String>,
    pub tracking_prevention: TrackingPreventionLevel,
    pub clear_cookies_on_exit: bool,
    pub site_permissions: Vec<SitePermissionRule>,
    pub default_permissions: Vec<DefaultPermissionEntry>,
    pub observed_permissions: Vec<ObservedPermissionSite>,
    pub cookies: Vec<CookieEntry>,
    pub settings_filter_site: Option<String>,
    pub visual_search_open: bool,
    pub visual_search_provider: VisualSearchProvider,
    pub visual_search_hover_enabled: bool,
}

pub fn select_active_download_badge(
    downloads: &[DownloadEntry],
    dismissed_id: Option<u64>,
    session_download_ids: Option<&HashSet<u64>>,
) -> (Option<UiDownloadBadge>, usize) {
    let active_count = downloads
        .iter()
        .filter(|d| matches!(d.state, DownloadState::InProgress | DownloadState::Paused))
        .count();

    let badge = downloads
        .iter()
        .find(|d| d.state == DownloadState::InProgress)
        .or_else(|| downloads.iter().find(|d| d.state == DownloadState::Paused))
        .or_else(|| {
            downloads.first().filter(|d| {
                Some(d.id) != dismissed_id
                    && session_download_ids.is_none_or(|ids| ids.contains(&d.id))
            })
        })
        .map(UiDownloadBadge::from);

    (badge, active_count)
}

pub fn build_chrome_sync_payload(
    tabs: &TabStateMachine,
    state: &BrowserState,
    is_incognito: bool,
    downloads: &[DownloadEntry],
    dismissed_download_id: Option<u64>,
    session_download_ids: Option<&HashSet<u64>>,
) -> UiSyncPayload {
    build_sync_payload_inner(
        tabs,
        state,
        is_incognito,
        downloads,
        dismissed_download_id,
        session_download_ids,
        false,
        false,
        false,
        None,
    )
}

pub fn build_ui_sync_payload(
    tabs: &TabStateMachine,
    state: &BrowserState,
    is_incognito: bool,
    downloads: &[DownloadEntry],
    dismissed_download_id: Option<u64>,
    session_download_ids: Option<&HashSet<u64>>,
) -> UiSyncPayload {
    build_ui_sync_payload_cached(
        tabs,
        state,
        is_incognito,
        downloads,
        dismissed_download_id,
        session_download_ids,
        None,
    )
}

pub fn build_ui_sync_payload_cached(
    tabs: &TabStateMachine,
    state: &BrowserState,
    is_incognito: bool,
    downloads: &[DownloadEntry],
    dismissed_download_id: Option<u64>,
    session_download_ids: Option<&HashSet<u64>>,
    download_exists_cache: Option<&HashMap<u64, bool>>,
) -> UiSyncPayload {
    let active_url = tabs.active_tab().map(|t| t.url.as_str()).unwrap_or("");
    let is_history_active = !is_incognito && active_url.eq_ignore_ascii_case(HISTORY_URL);
    let is_downloads_active = active_url.eq_ignore_ascii_case(DOWNLOADS_URL);
    let is_settings_active = active_url.eq_ignore_ascii_case(SETTINGS_URL);
    build_sync_payload_inner(
        tabs,
        state,
        is_incognito,
        downloads,
        dismissed_download_id,
        session_download_ids,
        is_history_active,
        is_downloads_active,
        is_settings_active,
        download_exists_cache,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_sync_payload_inner(
    tabs: &TabStateMachine,
    state: &BrowserState,
    is_incognito: bool,
    downloads: &[DownloadEntry],
    dismissed_download_id: Option<u64>,
    session_download_ids: Option<&HashSet<u64>>,
    include_history: bool,
    include_downloads: bool,
    include_settings: bool,
    download_exists_cache: Option<&HashMap<u64, bool>>,
) -> UiSyncPayload {
    let active_id = tabs.active_tab_id();
    let active_tab = tabs.active_tab();

    let active_url = active_tab
        .map(|t| t.url.clone())
        .unwrap_or_else(|| NEWTAB_URL.to_string());
    let active_title = active_tab
        .map(|t| t.title.clone())
        .unwrap_or_else(|| "New Tab".to_string());
    let active_loading = active_tab.map(|t| t.loading).unwrap_or(false);
    let active_can_go_back = active_tab.is_some_and(|t| t.can_go_back());
    let active_can_go_forward = active_tab.is_some_and(|t| t.can_go_forward());
    let active_zoom_percent = active_tab
        .map(|t| (t.zoom_factor * 100.0).round() as u32)
        .unwrap_or(100);
    let active_tab_blocked = active_tab.map(|t| t.blocked_count).unwrap_or(0);

    let shield_enabled_for_active = state.is_shield_enabled_for_url(&active_url);
    let active_bookmarked = state.is_bookmarked(&active_url);
    let active_is_http = is_http_or_https(&active_url);

    let hibernated_tabs_count = tabs.tabs().iter().filter(|t| t.hibernated).count();
    let live_tabs_count = tabs.tabs().len().saturating_sub(hibernated_tabs_count);

    let (active_download, active_downloads_count) =
        select_active_download_badge(downloads, dismissed_download_id, session_download_ids);

    let tab_items = tabs
        .tabs()
        .iter()
        .map(|t| UiTabItem {
            id: t.id,
            title: t.title.clone(),
            url: t.url.clone(),
            active: t.id == active_id,
            hibernated: t.hibernated,
            pinned: t.pinned,
            loading: t.loading,
            favicon_data_url: t.favicon_data_url.clone(),
            blocked_count: t.blocked_count,
        })
        .collect();

    UiSyncPayload {
        is_incognito,
        active_tab_id: active_id,
        active_url,
        active_title,
        active_loading,
        active_can_go_back,
        active_can_go_forward,
        active_zoom_percent,
        active_tab_blocked,
        total_session_blocked: tabs.total_session_blocked(),
        shield_enabled_for_active,
        yt_nonstop_enabled: state.yt_nonstop_enabled,
        is_default_browser: false,
        active_bookmarked,
        active_is_http,
        bookmark_bar_visibility: state.bookmark_bar_visibility,
        active_download,
        active_downloads_count,
        live_tabs_count,
        hibernated_tabs_count,
        estimated_ram_saved_mb: hibernated_tabs_count * ESTIMATED_MB_PER_HIBERNATED_TAB,
        tabs: tab_items,
        bookmarks: state.bookmarks.clone(),
        history: if include_history {
            state.history.clone()
        } else {
            Vec::new()
        },
        history_auto_delete: state.history_auto_delete,
        downloads: if include_downloads {
            downloads
                .iter()
                .map(|d| match download_exists_cache {
                    Some(cache) if d.state == DownloadState::Completed => {
                        let exists = cache.get(&d.id).copied().unwrap_or_else(|| {
                            !d.path.is_empty() && Path::new(&d.path).is_file()
                        });
                        UiDownloadItem::from_with_exists(d, exists)
                    }
                    _ => UiDownloadItem::from(d),
                })
                .collect()
        } else {
            Vec::new()
        },
        download_dir: if include_downloads {
            state.download_dir.clone()
        } else {
            None
        },
        tracking_prevention: state.tracking_prevention,
        clear_cookies_on_exit: state.clear_cookies_on_exit,
        site_permissions: if include_settings {
            state.site_permissions.clone()
        } else {
            Vec::new()
        },
        default_permissions: if include_settings {
            BrowserState::default_permission_entries(&state.default_permissions)
        } else {
            Vec::new()
        },
        observed_permissions: Vec::new(),
        cookies: Vec::new(),
        settings_filter_site: None,
        visual_search_open: false,
        visual_search_provider: state.visual_search_provider,
        visual_search_hover_enabled: state.visual_search_hover_enabled,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ui_sync_payload_computes_live_and_hibernated_counts_and_shield_state() {
        let mut sm = TabStateMachine::new();
        let tab1 = sm.active_tab_id();
        let tab2 = sm.new_tab("https://github.com/");
        sm.record_blocked(tab2, 12);
        assert!(sm.hibernate_tab(tab1));

        let mut state = BrowserState::default();
        state.toggle_shield_for_host("github.com");

        let payload = build_ui_sync_payload(&sm, &state, false, &[], None, None);
        assert!(!payload.is_incognito);
        assert_eq!(payload.bookmark_bar_visibility, BookmarkBarVisibility::Always);
        assert!(payload.active_is_http);
        assert_eq!(payload.active_tab_id, tab2);
        assert_eq!(payload.active_url, "https://github.com/");
        assert_eq!(payload.active_tab_blocked, 12);
        assert_eq!(payload.total_session_blocked, 12);
        assert!(!payload.shield_enabled_for_active);
        assert!(payload.active_bookmarked);
        assert!(payload.active_loading);
        assert_eq!(payload.active_zoom_percent, 100);
        assert_eq!(payload.live_tabs_count, 1);
        assert_eq!(payload.hibernated_tabs_count, 1);
        assert!(payload.estimated_ram_saved_mb >= 100);
        assert_eq!(payload.tabs.len(), 2);
        // History and downloads are omitted unless their internal page is active
        state.record_history("https://github.com/", "GitHub", 1000);
        let dl = DownloadEntry {
            id: 7,
            filename: "file.zip".to_string(),
            url: "https://example.com/file.zip".to_string(),
            path: "C:\\Downloads\\file.zip".to_string(),
            state: DownloadState::InProgress,
            bytes_received: 50,
            total_bytes: 200,
            speed_bytes_per_sec: 100,
            can_resume: true,
            error: None,
            started_at_unix: 1000,
        };
        let empty_session = HashSet::new();
        let nt_payload = build_ui_sync_payload(&sm, &state, true, &[dl.clone()], None, Some(&empty_session));
        assert!(nt_payload.is_incognito);
        assert_eq!(nt_payload.active_downloads_count, 1);
        assert_eq!(
            nt_payload.active_download.as_ref().and_then(|d| d.percent),
            Some(25)
        );
        assert_eq!(
            nt_payload.active_download.as_ref().and_then(|d| d.eta_seconds),
            Some(1)
        );
        assert!(nt_payload.history.is_empty());
        assert!(nt_payload.downloads.is_empty());

        let incog_hist_id = sm.new_tab(HISTORY_URL);
        assert_eq!(sm.active_tab_id(), incog_hist_id);
        let incog_hist_payload =
            build_ui_sync_payload(&sm, &state, true, &[], None, Some(&empty_session));
        assert!(incog_hist_payload.history.is_empty());

        // Old completed downloads from previous sessions do NOT pop up in toolbar badge on startup
        let old_done = DownloadEntry {
            state: DownloadState::Completed,
            speed_bytes_per_sec: 0,
            ..dl
        };
        assert_eq!(
            select_active_download_badge(&[old_done.clone()], None, Some(&empty_session)).0,
            None
        );
        let mut current_session = HashSet::new();
        current_session.insert(old_done.id);
        assert!(select_active_download_badge(&[old_done], None, Some(&current_session)).0.is_some());

        let dl_tab = sm.new_tab(DOWNLOADS_URL);
        assert_eq!(sm.active_tab_id(), dl_tab);
        assert!(DOWNLOADS_HTML.contains("__veloUpdateNewTab"));
        assert!(!DOWNLOADS_HTML.contains("🕵️"));
    }

    #[test]
    fn test_chrome_and_newtab_html_templates_include_required_controls_and_hooks() {
        assert_eq!(CHROME_HEIGHT, 106.0);
        assert!(CHROME_HTML.contains("__veloUpdateChrome"));
        assert!(CHROME_HTML.contains("velo-tab-enter"));
        assert!(CHROME_HTML.contains("velo-tab-exit"));
        assert!(CHROME_HTML.contains("jumpToFirstTab"));
        assert!(CHROME_HTML.contains("sleep_background"));
        assert!(CHROME_HTML.contains("toggle_shield"));
        assert!(CHROME_HTML.contains("toggle_yt_nonstop"));
        assert!(CHROME_HTML.contains("btn-yt-nonstop"));
        assert!(CHROME_HTML.contains("set_default_browser"));
        assert!(!CHROME_HTML.contains("feature-tray"));
        assert!(!CHROME_HTML.contains("btn-tray-toggle"));
        assert!(CHROME_HTML.contains("btn-app-menu"));
        assert!(CHROME_HTML.contains("show_app_menu_popup"));
        assert!(!CHROME_HTML.contains("shield-count"));
        assert!(!CHROME_HTML.contains("yt-nonstop-label"));
        assert!(!CHROME_HTML.contains("sleep-count"));
        assert!(CHROME_HTML.contains("toggle_bookmark"));
        assert!(CHROME_HTML.contains("show_bookmark_popup"));
        assert!(CHROME_HTML.contains("open_bookmark_new_tab"));
        assert!(CHROME_HTML.contains("move_bookmark_node"));
        assert!(CHROME_HTML.contains("bm-favicon"));
        assert!(CHROME_HTML.contains("bm-folder"));
        assert!(CHROME_HTML.contains("quick_find_tab"));
        assert!(CHROME_HTML.contains("quickfind-drop-hint"));
        assert!(CHROME_HTML.contains("icon-sleep"));
        assert!(CHROME_HTML.contains("icon-shield"));
        assert!(CHROME_HTML.contains("<svg"));
        for emoji in ["🛡️", "💤", "🕒", "🕵️", "🌐", "📌", "🔍", "🔒"] {
            assert!(!CHROME_HTML.contains(emoji));
            assert!(!NEWTAB_HTML.contains(emoji));
            assert!(!HISTORY_HTML.contains(emoji));
            assert!(!BOOKMARK_POPUP_HTML.contains(emoji));
        }

        assert!(BOOKMARK_POPUP_HTML.contains("__veloSetPopupState"));
        assert!(BOOKMARK_POPUP_HTML.contains("Ctrl+D"));
        assert!(BOOKMARK_POPUP_HTML.contains("Ctrl+Shift+B"));
        assert!(BOOKMARK_POPUP_HTML.contains("open_bookmark_new_window"));
        assert!(BOOKMARK_POPUP_HTML.contains("add_bookmark_folder"));
        assert!(BOOKMARK_POPUP_HTML.contains("edit_bookmark_node"));
        assert!(BOOKMARK_POPUP_HTML.contains("delete_bookmark_node"));
        assert!(BOOKMARK_POPUP_HTML.contains("toggle_bookmark_icon_only"));
        assert!(BOOKMARK_POPUP_HTML.contains("set_bookmark_bar_visibility"));
        assert!(BOOKMARK_POPUP_HTML.contains("resize_bookmark_popup"));

        assert!(NEWTAB_HTML.contains("__veloUpdateNewTab"));
        assert!(NEWTAB_HTML.contains("set_default_browser"));
        assert!(NEWTAB_HTML.contains("brand-mark"));
        assert!(NEWTAB_HTML.contains("icon-search"));
        assert!(!NEWTAB_HTML.contains("quick-actions"));
        assert!(!NEWTAB_HTML.contains("bookmarks-grid"));
        assert!(!NEWTAB_HTML.contains("Alt+S"));
        assert!(!NEWTAB_HTML.contains("Ctrl+H"));
        assert!(!NEWTAB_HTML.contains("Ctrl+J"));
        assert!(!NEWTAB_HTML.contains("Ultra-Low RAM"));
        assert!(!NEWTAB_HTML.contains("Ads & Trackers Blocked"));
        assert!(HISTORY_HTML.contains("__veloUpdateNewTab"));
        assert!(HISTORY_HTML.contains("clear_browsing_data"));
        assert!(SETTINGS_HTML.contains("__veloUpdateNewTab"));
        assert!(SETTINGS_HTML.contains("delete_domain_cookies"));
        assert!(SETTINGS_HTML.contains("set_site_permission"));
        assert!(SETTINGS_HTML.contains("set_default_permission"));
        assert!(SETTINGS_HTML.contains("set_tracking_prevention"));
        assert!(CHROME_HTML.contains("show_settings_popup"));
        assert!(SETTINGS_POPUP_HTML.contains("__veloSetSettingsPopupState"));
        assert!(SETTINGS_POPUP_HTML.contains("resize_settings_popup"));
        assert!(SETTINGS_POPUP_HTML.contains("close_settings_popup"));
        assert!(BOOKMARK_POPUP_HTML.contains("sort_bookmarks"));
        assert!(BOOKMARK_POPUP_HTML.contains("sort_tabs"));
        assert!(BOOKMARK_POPUP_HTML.contains("duplicate_tab"));
        assert!(BOOKMARK_POPUP_HTML.contains("Move to folder"));
        assert!(!SETTINGS_HTML.contains("🕵️"));
        assert!(!SETTINGS_POPUP_HTML.contains("🕵️"));

        assert!(CHROME_HTML.contains("btn-visual-search"));
        assert!(CHROME_HTML.contains("start_visual_search"));
        assert!(SETTINGS_HTML.contains("visual-search-provider-select"));
        assert!(SETTINGS_HTML.contains("visual-search-hover-toggle"));
        assert!(VISUAL_SEARCH_PANEL_HTML.contains("__veloSetVisualSearchHeader"));
        assert!(VISUAL_SEARCH_PANEL_HTML.contains("visual_search_panel_ready"));
        assert!(VISUAL_SEARCH_PANEL_HTML.contains("set_visual_search_provider"));
        assert!(VISUAL_SEARCH_PANEL_HTML.contains("close_visual_search"));
        assert!(VISUAL_SEARCH_EMPTY_HTML.contains("submit_crop"));
        assert!(VISUAL_SEARCH_EMPTY_HTML.contains("submit_url"));
        assert!(VISUAL_SEARCH_EMPTY_HTML.contains("pick_file"));
        assert!(VISUAL_SEARCH_OVERLAY_HTML.contains("__veloSetCapture"));
        assert!(VISUAL_SEARCH_OVERLAY_HTML.contains("submit_crop"));
        for emoji in ["🛡️", "💤", "🕒", "🕵️", "🌐", "📌", "🔍", "🔒"] {
            assert!(!VISUAL_SEARCH_PANEL_HTML.contains(emoji));
            assert!(!VISUAL_SEARCH_EMPTY_HTML.contains(emoji));
            assert!(!VISUAL_SEARCH_OVERLAY_HTML.contains(emoji));
            assert!(!APP_MENU_POPUP_HTML.contains(emoji));
        }

        for hook in [
            "__veloSetAppMenuState",
            "resize_app_menu_popup",
            "close_app_menu_popup",
            "new_window",
            "new_incognito_window",
            "zoom_in",
            "zoom_out",
            "toggle_fullscreen",
            "print_page",
            "translate_page",
            "start_visual_search",
            "open_find_bar",
            "toggle_devtools",
            "open_settings",
            "window_close",
        ] {
            assert!(
                APP_MENU_POPUP_HTML.contains(hook),
                "APP_MENU_POPUP_HTML missing {hook}"
            );
        }
    }

    #[test]
    fn test_ui_sync_payload_exposes_back_and_forward_flags() {
        let mut sm = TabStateMachine::new();
        let tab_id = sm.active_tab_id();
        let state = BrowserState::default();

        let initial = build_chrome_sync_payload(&sm, &state, false, &[], None, None);
        assert!(!initial.active_can_go_back);
        assert!(!initial.active_can_go_forward);

        sm.navigate_to_url(tab_id, "https://example.com/");
        let after_nav = build_chrome_sync_payload(&sm, &state, false, &[], None, None);
        assert!(after_nav.active_can_go_back);
        assert!(!after_nav.active_can_go_forward);

        sm.pop_back_fallback(tab_id);
        let after_back = build_chrome_sync_payload(&sm, &state, false, &[], None, None);
        assert!(!after_back.active_can_go_back);
        assert!(after_back.active_can_go_forward);
    }
}
