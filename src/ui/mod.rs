use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::shortcuts::CUSTOMIZABLE_SHORTCUTS;
use crate::storage::{
    AccentColor, BookmarkBarVisibility, BookmarkNode, BrowserState, BrowserTheme,
    DefaultPermissionEntry, DetectedBrowserProfile, DownloadEntry, DownloadState,
    FingerprintProtection, HistoryAutoDelete, HistoryEntry, ProfileMeta, SearchEngine,
    SitePermissionKind, SitePermissionRule, ToolbarLayout, TrackingPreventionLevel,
};
use crate::tab_manager::TabStateMachine;
use crate::url_cleaner::{
    is_http_or_https, DOWNLOADS_URL, HISTORY_URL, NEWTAB_URL, SETTINGS_URL,
};

pub const CHROME_HEIGHT: f64 = 118.0;
pub const CHROME_COMPACT_HEIGHT: f64 = 84.0;
pub const CHROME_HTML: &str = include_str!("chrome.html");
pub const NEWTAB_HTML: &str = include_str!("newtab.html");
pub const HISTORY_HTML: &str = include_str!("history.html");
pub const DOWNLOADS_HTML: &str = include_str!("downloads.html");
pub const SETTINGS_HTML: &str = include_str!("settings.html");
pub const BOOKMARKS_HTML: &str = include_str!("bookmarks.html");
pub const WELCOME_HTML: &str = include_str!("welcome.html");
pub const UI_I18N_JS: &str = include_str!("i18n.js");
pub const SETTINGS_POPUP_HTML: &str = include_str!("settings_popup.html");
pub const BOOKMARK_POPUP_HTML: &str = include_str!("bookmark_popup.html");
pub const TAB_HOVER_POPUP_HTML: &str = include_str!("tab_hover_popup.html");
pub const OMNIBOX_POPUP_HTML: &str = include_str!("omnibox_popup.html");

/// Enables precision-touchpad two-finger horizontal swipe navigation on internal `velo://` pages.
pub const INTERNAL_TOUCHPAD_GESTURE_SCRIPT: &str = r#"(function() {
  if (window !== window.top) return;
  let accumX = 0;
  let resetTimer = null;
  let lastTriggeredAt = 0;

  function canScrollHorizontally(target, deltaX) {
    let el = target && target.nodeType === 1 ? target : (target && target.parentElement);
    const limit = document.scrollingElement || document.documentElement;
    while (el) {
      const style = window.getComputedStyle(el);
      const ov = style ? style.overflowX : '';
      const scrollable = el.scrollWidth > el.clientWidth + 1 &&
        (ov === 'auto' || ov === 'scroll' || ov === 'overlay' || el === limit);
      if (scrollable) {
        if (deltaX < 0 && el.scrollLeft > 0) return true;
        if (deltaX > 0 && el.scrollLeft + el.clientWidth < el.scrollWidth - 1) return true;
      }
      if (el === limit) break;
      el = el.parentElement;
    }
    return false;
  }

  window.addEventListener('wheel', (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey) {
      accumX = 0;
      return;
    }
    if (Math.abs(e.deltaX) <= Math.abs(e.deltaY) * 1.2) {
      if (Math.abs(e.deltaY) > 0) accumX = 0;
      return;
    }
    if (canScrollHorizontally(e.target, e.deltaX)) {
      accumX = 0;
      return;
    }
    const now = Date.now();
    if (now - lastTriggeredAt < 450) {
      accumX = 0;
      return;
    }
    accumX += e.deltaX;
    clearTimeout(resetTimer);
    resetTimer = setTimeout(() => { accumX = 0; }, 220);
    if (Math.abs(accumX) >= 90) {
      const action = accumX < 0 ? 'back' : 'forward';
      accumX = 0;
      lastTriggeredAt = now;
      if (window.ipc && typeof window.ipc.postMessage === 'function') {
        window.ipc.postMessage(JSON.stringify({ kind: 'shortcut', action }));
      }
    }
  }, { passive: true });
})();"#;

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
    #[serde(default)]
    pub audible: bool,
    #[serde(default)]
    pub muted: bool,
    #[serde(default = "default_tab_volume")]
    pub volume: u8,
    #[serde(default)]
    pub group_id: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiSplitViewState {
    pub active: bool,
    pub left_tab_id: Option<u64>,
    pub right_tab_id: Option<u64>,
    pub ratio: f64,
}

impl Default for UiSplitViewState {
    fn default() -> Self {
        Self {
            active: false,
            left_tab_id: None,
            right_tab_id: None,
            ratio: 0.5,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiCredentialItem {
    pub id: u64,
    pub origin: String,
    pub username: String,
    pub updated_at: u64,
}

fn default_tab_volume() -> u8 {
    100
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserExtensionEntry {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub popup_url: Option<String>,
    #[serde(default)]
    pub options_url: Option<String>,
    #[serde(default)]
    pub source_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiShortcutEntry {
    pub action: String,
    pub label: String,
    pub combo: String,
    pub default_combo: String,
    pub customized: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiRecentTab {
    pub title: String,
    pub url: String,
    pub host: String,
    #[serde(default)]
    pub favicon_data_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiSyncPayload {
    pub is_incognito: bool,
    pub active_tab_id: u64,
    pub active_url: String,
    pub active_loading: bool,
    pub active_can_go_back: bool,
    pub active_can_go_forward: bool,
    pub active_zoom_percent: u32,
    pub active_tab_blocked: u64,
    pub total_session_blocked: u64,
    pub shield_enabled_for_active: bool,
    pub yt_nonstop_enabled: bool,
    pub is_default_browser: bool,
    #[serde(default)]
    pub is_maximized: bool,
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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bookmarks_unchanged: bool,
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
    #[serde(default)]
    pub history_initial_tab: Option<String>,
    #[serde(default)]
    pub history_tab_seq: u64,
    #[serde(default)]
    pub extensions: Vec<BrowserExtensionEntry>,
    #[serde(default)]
    pub extension_status: Option<String>,
    #[serde(default)]
    pub data_transfer_status: Option<String>,
    #[serde(default)]
    pub detected_browsers: Vec<DetectedBrowserProfile>,
    #[serde(default)]
    pub settings_section: Option<String>,
    #[serde(default)]
    pub settings_section_seq: u64,
    #[serde(default)]
    pub accent_color: AccentColor,
    #[serde(default)]
    pub accent_hex: String,
    #[serde(default)]
    pub custom_accent_hex: Option<String>,
    #[serde(default)]
    pub accent_tint_hex: Option<String>,
    #[serde(default)]
    pub search_engine: SearchEngine,
    #[serde(default)]
    pub search_engine_label: String,
    #[serde(default = "default_true_bool")]
    pub restore_session_on_startup: bool,
    #[serde(default = "default_true_bool")]
    pub tab_hover_preview_enabled: bool,
    #[serde(default = "default_zoom_pct")]
    pub default_zoom_percent: u16,
    #[serde(default = "default_idle_mins")]
    pub idle_hibernate_minutes: u32,
    #[serde(default)]
    pub idle_hibernate_mode: crate::storage::IdleHibernateMode,
    #[serde(default = "default_idle_custom_secs")]
    pub idle_hibernate_custom_seconds: u32,
    #[serde(default = "default_true_bool")]
    pub strip_tracking_params: bool,
    #[serde(default)]
    pub filter_lists_loaded: bool,
    #[serde(default)]
    pub filter_lists_updating: bool,
    #[serde(default)]
    pub fingerprint_protection: FingerprintProtection,
    #[serde(default)]
    pub theme: BrowserTheme,
    #[serde(default)]
    pub toolbar_layout: ToolbarLayout,
    #[serde(default)]
    pub compact_tabs: bool,
    #[serde(default)]
    pub collapse_tabs: bool,
    #[serde(default)]
    pub minimal_url: bool,
    #[serde(default)]
    pub preferred_language: Option<String>,
    #[serde(default)]
    pub shortcuts: Vec<UiShortcutEntry>,
    #[serde(default)]
    pub active_profile: ProfileMeta,
    #[serde(default)]
    pub profiles: Vec<ProfileMeta>,
    #[serde(default)]
    pub vpn: crate::vpn::VpnStatusSnapshot,
    #[serde(default)]
    pub vpn_addon_installed: bool,
    #[serde(default)]
    pub vpn_addon_enabled: bool,
    #[serde(default)]
    pub vpn_addon_active: bool,
    #[serde(default)]
    pub vpn_addon_restart_required: bool,
    #[serde(default)]
    pub vpn_addon_status: crate::updater::VpnAddonInstallStatus,
    #[serde(default)]
    pub tab_groups: Vec<crate::tab_manager::TabGroup>,
    #[serde(default)]
    pub vertical_tabs: bool,
    #[serde(default)]
    pub vertical_tabs_collapsed: bool,
    #[serde(default)]
    pub force_dark_mode: bool,
    #[serde(default)]
    pub https_only_mode: bool,
    #[serde(default = "default_true_bool")]
    pub smartscreen_protection: bool,
    #[serde(default)]
    pub block_local_network: bool,
    #[serde(default)]
    pub vpn_sync_timezone: bool,
    #[serde(default)]
    pub homepage_url: Option<String>,
    #[serde(default = "default_true_bool")]
    pub offer_save_passwords: bool,
    #[serde(default)]
    pub send_dnt: bool,
    #[serde(default)]
    pub ask_download_location: bool,
    #[serde(default = "default_true_bool")]
    pub block_popups: bool,
    #[serde(default = "default_true_bool")]
    pub show_newtab_recent_tabs: bool,
    #[serde(default)]
    pub recent_tabs: Vec<UiRecentTab>,
    #[serde(default)]
    pub newtab: crate::storage::NewTabConfig,
    #[serde(default)]
    pub newtab_bg_data_url: Option<String>,
    #[serde(default)]
    pub force_dark_excluded_hosts: Vec<String>,
    #[serde(default)]
    pub split_view: UiSplitViewState,
    #[serde(default)]
    pub credentials: Vec<UiCredentialItem>,
    #[serde(default)]
    pub app_version: String,
    #[serde(default = "default_true_bool")]
    pub auto_update_on_exit: bool,
    #[serde(default)]
    pub update_status: crate::updater::UpdateStatus,
}

fn default_true_bool() -> bool {
    true
}

fn default_zoom_pct() -> u16 {
    100
}

fn default_idle_mins() -> u32 {
    15
}

fn default_idle_custom_secs() -> u32 {
    300
}

pub fn generate_qr_svg_path(text: &str) -> Option<(i32, String)> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return None;
    }
    let qr = qrcodegen::QrCode::encode_text(trimmed, qrcodegen::QrCodeEcc::Medium).ok()?;
    let size = qr.size();
    let mut path = String::with_capacity((size as usize) * (size as usize) * 8);
    for y in 0..size {
        for x in 0..size {
            if qr.get_module(x, y) {
                use std::fmt::Write;
                let _ = write!(path, "M{x} {y}h1v1h-1z");
            }
        }
    }
    Some((size, path))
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

pub fn vpn_snapshot_from_config(
    cfg: &crate::vpn::VpnConfig,
    last_error: Option<String>,
) -> crate::vpn::VpnStatusSnapshot {
    let (active_name, active_protocol, active_country) = cfg
        .active_server()
        .map(|s| {
            let cc = cfg
                .server_meta
                .get(&s.id)
                .map(|m| m.country_code.clone())
                .filter(|c| !c.is_empty())
                .unwrap_or_else(|| s.country.clone());
            (s.name.clone(), Some(s.protocol), cc)
        })
        .unwrap_or_else(|| ("None".to_string(), None, String::new()));
    let server_metrics = cfg
        .servers
        .iter()
        .map(|srv| {
            let meta = cfg.server_meta.get(&srv.id);
            (
                srv.id.clone(),
                crate::vpn::VpnServerMetrics {
                    country_code: meta
                        .map(|m| m.country_code.clone())
                        .filter(|c| !c.is_empty())
                        .unwrap_or_else(|| srv.country.clone()),
                    city: meta.map(|m| m.city.clone()).unwrap_or_default(),
                    load_pct: meta.map(|m| m.load_pct).unwrap_or(0),
                    secure_core_entry: meta.map(|m| m.secure_core_entry).unwrap_or(false),
                    discovered: meta.map(|m| m.discovered).unwrap_or(false),
                    alt_ports: meta
                        .map(|m| m.alt_ports.clone())
                        .filter(|p| !p.is_empty())
                        .unwrap_or_else(|| vec![srv.port]),
                    ..Default::default()
                },
            )
        })
        .collect();
    crate::vpn::VpnStatusSnapshot {
        enabled: cfg.enabled,
        active_server_id: cfg.active_server_id.clone(),
        active_server_name: active_name,
        active_server_protocol: active_protocol,
        active_server_country: active_country,
        kill_switch: cfg.kill_switch,
        doh_provider: cfg.doh_provider,
        doh_custom_url: cfg.doh_custom_url.clone(),
        bypass_domains: cfg.bypass_domains.clone(),
        servers: cfg
            .servers
            .iter()
            .cloned()
            .map(|mut s| {
                s.password = None;
                s
            })
            .collect(),
        last_error,
        netshield: cfg.netshield,
        multihop_enabled: cfg.multihop_enabled,
        entry_server_id: cfg.entry_server_id.clone(),
        port_override: cfg.port_override,
        protocol_override: cfg.protocol_override,
        auto_optimize_route: cfg.auto_optimize_route,
        server_metrics,
        ..Default::default()
    }
}

pub fn build_chrome_sync_payload(
    tabs: &TabStateMachine,
    state: &BrowserState,
    is_incognito: bool,
    downloads: &[DownloadEntry],
    dismissed_download_id: Option<u64>,
    session_download_ids: Option<&HashSet<u64>>,
    include_bookmarks: bool,
) -> UiSyncPayload {
    build_sync_payload_inner(
        tabs,
        state,
        is_incognito,
        downloads,
        dismissed_download_id,
        session_download_ids,
        include_bookmarks,
        false,
        false,
        false,
        false,
        false,
        None,
    )
}

#[cfg(test)]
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

pub fn collect_recent_tabs(
    tabs: &TabStateMachine,
    state: &BrowserState,
    is_incognito: bool,
    limit: usize,
) -> Vec<UiRecentTab> {
    let mut out = Vec::with_capacity(limit);
    let mut seen = HashSet::new();
    let dismissed: HashSet<&str> = if is_incognito {
        HashSet::new()
    } else {
        state
            .newtab
            .dismissed_recent_urls
            .iter()
            .map(String::as_str)
            .collect()
    };
    let mut push_entry = |raw_title: &str, raw_url: &str, saved_favicon: Option<&str>| -> bool {
        if out.len() >= limit {
            return true;
        }
        if !is_http_or_https(raw_url)
            || dismissed.contains(raw_url)
            || !seen.insert(raw_url.to_string())
        {
            return false;
        }
        let host = url::Url::parse(raw_url)
            .ok()
            .and_then(|u| {
                u.host_str()
                    .map(|h| h.trim_start_matches("www.").to_string())
            })
            .unwrap_or_default();
        let trimmed_title = raw_title.trim();
        let title = if !trimmed_title.is_empty() && trimmed_title != "New Tab" {
            trimmed_title.to_string()
        } else if !host.is_empty() {
            host.clone()
        } else {
            raw_url.to_string()
        };
        let favicon_data_url = saved_favicon
            .map(|s| s.to_string())
            .or_else(|| {
                tabs.tabs().iter().find_map(|t| {
                    if t.favicon_data_url.is_some()
                        && (t.url == raw_url
                            || (!host.is_empty()
                                && url::Url::parse(&t.url)
                                    .ok()
                                    .and_then(|u| {
                                        u.host_str().map(|h| {
                                            h.trim_start_matches("www.").eq_ignore_ascii_case(&host)
                                        })
                                    })
                                    .unwrap_or(false)))
                    {
                        t.favicon_data_url.clone()
                    } else {
                        None
                    }
                })
            });
        out.push(UiRecentTab {
            title,
            url: raw_url.to_string(),
            host,
            favicon_data_url,
        });
        out.len() >= limit
    };

    for closed in tabs.recently_closed_tabs().iter().rev() {
        if push_entry(&closed.title, &closed.url, closed.favicon_data_url.as_deref()) {
            return out;
        }
    }
    if !is_incognito {
        for entry in &state.history {
            if push_entry(&entry.title, &entry.url, None) {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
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
    let is_history_active = active_url.eq_ignore_ascii_case(HISTORY_URL);
    let is_downloads_active = active_url.eq_ignore_ascii_case(DOWNLOADS_URL);
    let is_settings_active = active_url.eq_ignore_ascii_case(SETTINGS_URL);
    let is_newtab_active = active_url.eq_ignore_ascii_case(NEWTAB_URL);
    build_sync_payload_inner(
        tabs,
        state,
        is_incognito,
        downloads,
        dismissed_download_id,
        session_download_ids,
        true,
        !is_incognito && is_history_active,
        is_downloads_active,
        is_history_active || is_settings_active,
        true,
        is_newtab_active,
        download_exists_cache,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_ui_sync_payload_for_urls(
    tabs: &TabStateMachine,
    state: &BrowserState,
    is_incognito: bool,
    downloads: &[DownloadEntry],
    dismissed_download_id: Option<u64>,
    session_download_ids: Option<&HashSet<u64>>,
    download_exists_cache: Option<&HashMap<u64, bool>>,
    visible_urls: &[&str],
) -> UiSyncPayload {
    let has_url = |target: &str| visible_urls.iter().any(|u| u.eq_ignore_ascii_case(target));
    let is_history_active = has_url(HISTORY_URL);
    let is_downloads_active = has_url(DOWNLOADS_URL);
    let is_settings_active = has_url(SETTINGS_URL);
    let is_newtab_active = has_url(NEWTAB_URL);
    build_sync_payload_inner(
        tabs,
        state,
        is_incognito,
        downloads,
        dismissed_download_id,
        session_download_ids,
        true,
        !is_incognito && is_history_active,
        is_downloads_active,
        is_history_active || is_settings_active,
        false,
        is_newtab_active,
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
    include_bookmarks: bool,
    include_history: bool,
    include_downloads: bool,
    include_settings: bool,
    include_vpn_snapshot: bool,
    include_newtab: bool,
    download_exists_cache: Option<&HashMap<u64, bool>>,
) -> UiSyncPayload {
    let active_id = tabs.active_tab_id();
    let active_tab = tabs.active_tab();

    let active_url = active_tab
        .map(|t| t.url.clone())
        .unwrap_or_else(|| NEWTAB_URL.to_string());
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
            audible: t.audible,
            muted: t.muted,
            volume: t.volume,
            group_id: t.group_id,
        })
        .collect();

    UiSyncPayload {
        is_incognito,
        active_tab_id: active_id,
        active_url,
        active_loading,
        active_can_go_back,
        active_can_go_forward,
        active_zoom_percent,
        active_tab_blocked,
        total_session_blocked: tabs.total_session_blocked(),
        shield_enabled_for_active,
        yt_nonstop_enabled: state.yt_nonstop_enabled,
        is_default_browser: false,
        is_maximized: false,
        active_bookmarked,
        active_is_http,
        bookmark_bar_visibility: state.bookmark_bar_visibility,
        active_download,
        active_downloads_count,
        live_tabs_count,
        hibernated_tabs_count,
        estimated_ram_saved_mb: hibernated_tabs_count * ESTIMATED_MB_PER_HIBERNATED_TAB,
        tabs: tab_items,
        bookmarks: if include_bookmarks {
            state.bookmarks.clone()
        } else {
            Vec::new()
        },
        bookmarks_unchanged: !include_bookmarks,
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
        download_dir: if include_downloads || include_settings {
            state.download_dir.clone()
        } else {
            None
        },
        tracking_prevention: state.tracking_prevention,
        clear_cookies_on_exit: state.clear_cookies_on_exit,
        app_version: crate::updater::current_version().to_string(),
        auto_update_on_exit: state.auto_update_on_exit,
        update_status: crate::updater::UpdateStatus::Idle,
        site_permissions: if !is_incognito && include_settings {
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
        history_initial_tab: None,
        history_tab_seq: 0,
        extensions: Vec::new(),
        extension_status: None,
        data_transfer_status: None,
        detected_browsers: Vec::new(),
        settings_section: None,
        settings_section_seq: 0,
        accent_color: state.accent_color,
        accent_hex: state.effective_accent_hex(),
        custom_accent_hex: state.custom_accent_hex.clone(),
        accent_tint_hex: state.accent_tint_hex(),
        search_engine: state.search_engine,
        search_engine_label: state.search_engine.label().to_string(),
        restore_session_on_startup: state.restore_session_on_startup,
        tab_hover_preview_enabled: state.tab_hover_preview_enabled,
        default_zoom_percent: state.default_zoom_percent.clamp(50, 200),
        idle_hibernate_minutes: state.idle_hibernate_minutes.min(1440),
        idle_hibernate_mode: state.idle_hibernate_mode,
        idle_hibernate_custom_seconds: state.idle_hibernate_custom_seconds.clamp(10, 86400),
        strip_tracking_params: state.strip_tracking_params,
        filter_lists_loaded: false,
        filter_lists_updating: false,
        fingerprint_protection: state.fingerprint_protection,
        theme: state.theme,
        toolbar_layout: state.toolbar_layout,
        compact_tabs: state.compact_tabs,
        collapse_tabs: state.collapse_tabs,
        minimal_url: state.minimal_url,
        preferred_language: state.preferred_language.clone(),
        shortcuts: if include_settings {
            CUSTOMIZABLE_SHORTCUTS
                .iter()
                .map(|&(action, label, default_combo)| {
                    let custom = state.shortcut_overrides.get(action).cloned();
                    let customized = custom.is_some();
                    let combo = custom.unwrap_or_else(|| default_combo.to_string());
                    UiShortcutEntry {
                        action: action.to_string(),
                        label: label.to_string(),
                        combo,
                        default_combo: default_combo.to_string(),
                        customized,
                    }
                })
                .collect()
        } else {
            Vec::new()
        },
        active_profile: ProfileMeta::default(),
        profiles: Vec::new(),
        vpn: if include_vpn_snapshot {
            vpn_snapshot_from_config(&state.vpn, None)
        } else {
            crate::vpn::VpnStatusSnapshot::default()
        },
        vpn_addon_installed: false,
        vpn_addon_enabled: state.vpn_addon_enabled,
        vpn_addon_active: false,
        vpn_addon_restart_required: false,
        vpn_addon_status: crate::updater::VpnAddonInstallStatus::Idle,
        tab_groups: tabs.groups().to_vec(),
        vertical_tabs: state.vertical_tabs,
        vertical_tabs_collapsed: state.vertical_tabs_collapsed,
        force_dark_mode: state.force_dark_mode,
        https_only_mode: state.https_only_mode,
        smartscreen_protection: state.smartscreen_protection,
        block_local_network: state.block_local_network,
        vpn_sync_timezone: state.vpn_sync_timezone,
        homepage_url: state.homepage_url.clone(),
        offer_save_passwords: state.offer_save_passwords,
        send_dnt: state.send_dnt,
        ask_download_location: state.ask_download_location,
        block_popups: state.block_popups,
        show_newtab_recent_tabs: state.show_newtab_recent_tabs,
        recent_tabs: if include_newtab
            && state.show_newtab_recent_tabs
            && state.newtab.is_block_visible("recent_tabs")
        {
            let limit = state.newtab.recent_tabs_count.clamp(1, 16) as usize;
            collect_recent_tabs(tabs, state, is_incognito, limit)
        } else {
            Vec::new()
        },
        newtab: if !is_incognito && include_newtab {
            state.newtab.sanitized(state.newtab.bg_image_file.clone())
        } else {
            crate::storage::NewTabConfig::default()
        },
        newtab_bg_data_url: None,
        force_dark_excluded_hosts: if !is_incognito && include_settings {
            let mut v: Vec<String> = state.force_dark_excluded_hosts.iter().cloned().collect();
            v.sort();
            v
        } else {
            Vec::new()
        },
        split_view: UiSplitViewState {
            ratio: state.split_ratio.clamp(0.2, 0.8),
            ..UiSplitViewState::default()
        },
        credentials: if !is_incognito && include_settings {
            state
                .credentials
                .iter()
                .map(|c| UiCredentialItem {
                    id: c.id,
                    origin: c.origin.clone(),
                    username: c.username.clone(),
                    updated_at: c.updated_at,
                })
                .collect()
        } else {
            Vec::new()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vpn_snapshot_from_config_populates_active_server_protocol_and_country() {
        let mut cfg = crate::vpn::VpnConfig::default();
        cfg.servers.push(crate::vpn::VpnServer {
            id: "s1".to_string(),
            name: "SG-1".to_string(),
            country: "SG".to_string(),
            protocol: crate::vpn::VpnProtocol::Socks5,
            host: "1.2.3.4".to_string(),
            port: 1080,
            username: None,
            password: None,
            builtin: false,
        });
        cfg.active_server_id = "s1".to_string();
        let snap = vpn_snapshot_from_config(&cfg, None);
        assert_eq!(snap.active_server_protocol, Some(crate::vpn::VpnProtocol::Socks5));
        assert_eq!(snap.active_server_country, "SG");
    }

    #[test]
    fn test_ui_sync_payload_computes_live_and_hibernated_counts_and_shield_state() {
        let mut sm = TabStateMachine::new();
        let tab1 = sm.active_tab_id();
        let tab2 = sm.new_tab("https://github.com/");
        sm.record_blocked(tab2, 12);
        assert!(sm.hibernate_tab(tab1));

        let mut state = BrowserState::default();
        state.toggle_bookmark("GitHub", "https://github.com/");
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
        let nt_payload = build_ui_sync_payload(&sm, &state, true, std::slice::from_ref(&dl), None, Some(&empty_session));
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
            select_active_download_badge(std::slice::from_ref(&old_done), None, Some(&empty_session)).0,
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
        assert_eq!(CHROME_HEIGHT, 118.0);
        assert_eq!(CHROME_COMPACT_HEIGHT, 84.0);
        assert!(CHROME_HTML.contains("__veloUpdateChrome"));
        assert!(CHROME_HTML.contains("velo-tab-enter"));
        assert!(CHROME_HTML.contains("velo-tab-exit"));
        assert!(CHROME_HTML.contains("jumpToFirstTab"));
        assert!(CHROME_HTML.contains("set_default_browser"));
        assert!(!CHROME_HTML.contains("id=\"feature-tray\""));
        assert!(!CHROME_HTML.contains("id=\"btn-tray-toggle\""));
        assert!(!CHROME_HTML.contains("id=\"btn-shield\""));
        assert!(!CHROME_HTML.contains("id=\"btn-yt-nonstop\""));
        assert!(!CHROME_HTML.contains("id=\"btn-sleep-all\""));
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
        assert!(CHROME_HTML.contains("tab-drop-arrow"));
        assert!(!CHROME_HTML.contains("QuickFind in new tab"));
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
        assert!(HISTORY_HTML.contains("delete_domain_cookies"));
        assert!(HISTORY_HTML.contains("set_site_permission"));
        assert!(HISTORY_HTML.contains("set_default_permission"));
        assert!(HISTORY_HTML.contains("set_tracking_prevention"));
        assert!(HISTORY_HTML.contains("tab-btn-cookies"));
        assert!(HISTORY_HTML.contains("tab-btn-permissions"));
        assert!(HISTORY_HTML.contains("history_initial_tab"));
        assert!(SETTINGS_HTML.contains("__veloUpdateNewTab"));
        assert!(SETTINGS_HTML.contains("open_history_tab"));
        assert!(SETTINGS_HTML.contains("set_default_browser"));
        assert!(SETTINGS_HTML.contains("pick_downloads_folder"));
        assert!(CHROME_HTML.contains("btn-app-menu"));
        assert!(CHROME_HTML.contains("app_menu"));
        assert!(CHROME_HTML.contains("titlebar_context"));
        assert!(CHROME_HTML.contains("show_settings_popup"));
        assert!(CHROME_HTML.contains("icon-volume"));
        assert!(CHROME_HTML.contains("icon-volume-off"));
        assert!(CHROME_HTML.contains("tab-audio-btn"));
        assert!(CHROME_HTML.contains("toggle_mute_tab"));
        assert!(!CHROME_HTML.contains("id=\"btn-downloads\""));
        assert!(!CHROME_HTML.contains("id=\"btn-history\""));
        assert!(!CHROME_HTML.contains("id=\"btn-incognito\""));
        let addr_pos = CHROME_HTML.find("id=\"address-input\"").unwrap();
        let bm_pos = CHROME_HTML.find("id=\"btn-bookmark\"").unwrap();
        assert!(addr_pos < bm_pos);
        assert!(SETTINGS_POPUP_HTML.contains("__veloSetSettingsPopupState"));
        assert!(SETTINGS_POPUP_HTML.contains("resize_settings_popup"));
        assert!(SETTINGS_POPUP_HTML.contains("close_settings_popup"));
        assert!(BOOKMARK_POPUP_HTML.contains("sort_bookmarks"));
        assert!(BOOKMARK_POPUP_HTML.contains("sort_tabs"));
        assert!(BOOKMARK_POPUP_HTML.contains("duplicate_tab"));
        assert!(BOOKMARK_POPUP_HTML.contains("Move to folder"));
        assert!(BOOKMARK_POPUP_HTML.contains("app_menu"));
        assert!(BOOKMARK_POPUP_HTML.contains("titlebar_context"));
        assert!(BOOKMARK_POPUP_HTML.contains("page_context"));
        assert!(BOOKMARK_POPUP_HTML.contains("qr_code"));
        assert!(BOOKMARK_POPUP_HTML.contains("exec_page_context_command"));
        assert!(BOOKMARK_POPUP_HTML.contains("take_screenshot"));
        assert!(BOOKMARK_POPUP_HTML.contains("print_page"));
        assert!(BOOKMARK_POPUP_HTML.contains("save_page_as"));
        assert!(BOOKMARK_POPUP_HTML.contains("view_page_source"));
        assert!(BOOKMARK_POPUP_HTML.contains("translate_page"));
        assert!(BOOKMARK_POPUP_HTML.contains("bookmark_all_tabs"));
        assert!(BOOKMARK_POPUP_HTML.contains("toggle_mute_tab"));
        assert!(!SETTINGS_HTML.contains("🕵️"));
        assert!(!SETTINGS_POPUP_HTML.contains("🕵️"));
    }

    #[test]
    fn test_chrome_sync_payload_includes_tab_audio_and_mute_state() {
        let mut sm = TabStateMachine::new();
        let tab_id = sm.active_tab_id();
        sm.set_audio_state(tab_id, Some(true), Some(true));
        let state = BrowserState::default();

        let payload = build_chrome_sync_payload(&sm, &state, false, &[], None, None, true);
        assert_eq!(payload.tabs.len(), 1);
        assert!(payload.tabs[0].audible);
        assert!(payload.tabs[0].muted);
    }

    #[test]
    fn test_chrome_sync_payload_restored_background_tabs_are_not_loading() {
        let mut sm = TabStateMachine::new();
        let pinned_id = sm.new_restored_tab("https://rust-lang.org/", "Rust", true, false);
        let unpinned_id = sm.new_restored_tab("https://docs.rs/", "Docs", false, false);
        let state = BrowserState::default();

        let payload = build_chrome_sync_payload(&sm, &state, false, &[], None, None, true);
        let pinned = payload.tabs.iter().find(|t| t.id == pinned_id).unwrap();
        let unpinned = payload.tabs.iter().find(|t| t.id == unpinned_id).unwrap();
        assert!(!pinned.hibernated);
        assert!(!pinned.loading);
        assert!(pinned.favicon_data_url.is_none());
        assert!(unpinned.hibernated);
        assert!(!unpinned.loading);
        assert!(unpinned.favicon_data_url.is_none());
    }

    #[test]
    fn test_generate_qr_svg_path_basic() {
        let (size, path) = generate_qr_svg_path("https://example.com/").expect("qr generated");
        assert!(size >= 21);
        assert!(!path.is_empty());
        assert!(generate_qr_svg_path("").is_none());
    }

    #[test]
    fn test_ui_sync_payload_exposes_back_and_forward_flags() {
        let mut sm = TabStateMachine::new();
        let tab_id = sm.active_tab_id();
        let state = BrowserState::default();

        let initial = build_chrome_sync_payload(&sm, &state, false, &[], None, None, true);
        assert!(!initial.active_can_go_back);
        assert!(!initial.active_can_go_forward);

        sm.navigate_to_url(tab_id, "https://example.com/");
        let after_nav = build_chrome_sync_payload(&sm, &state, false, &[], None, None, true);
        assert!(after_nav.active_can_go_back);
        assert!(!after_nav.active_can_go_forward);

        sm.pop_back_fallback(tab_id);
        let after_back = build_chrome_sync_payload(&sm, &state, false, &[], None, None, true);
        assert!(!after_back.active_can_go_back);
        assert!(after_back.active_can_go_forward);

        let mut bm_state = BrowserState::default();
        bm_state.add_bookmark_in_folder("Example", "https://example.com/", None, None);
        let unchanged = build_chrome_sync_payload(&sm, &bm_state, false, &[], None, None, false);
        assert!(unchanged.bookmarks.is_empty());
        assert!(unchanged.bookmarks_unchanged);
    }

    #[test]
    fn test_ui_sync_payload_history_includes_permissions_and_hides_incognito_history() {
        let mut sm = TabStateMachine::new();
        let tab_id = sm.active_tab_id();
        sm.navigate_to_url(tab_id, HISTORY_URL);

        let mut state = BrowserState::default();
        state.record_history("https://example.com/", "Example", 1000);

        let normal = build_ui_sync_payload(&sm, &state, false, &[], None, None);
        assert!(!normal.default_permissions.is_empty());
        assert_eq!(normal.history.len(), 1);

        let incog = build_ui_sync_payload(&sm, &state, true, &[], None, None);
        assert!(!incog.default_permissions.is_empty());
        assert!(incog.history.is_empty());
    }

    #[test]
    fn test_internal_touchpad_gesture_script_supports_swipe_navigation_safely() {
        assert!(INTERNAL_TOUCHPAD_GESTURE_SCRIPT.contains("{ passive: true }"));
        assert!(INTERNAL_TOUCHPAD_GESTURE_SCRIPT.contains("e.ctrlKey"));
        assert!(INTERNAL_TOUCHPAD_GESTURE_SCRIPT.contains("'back' : 'forward'"));
        assert!(INTERNAL_TOUCHPAD_GESTURE_SCRIPT.contains("kind: 'shortcut'"));
        assert!(TAB_HOVER_POPUP_HTML.contains("__veloSetTabHoverState"));
        assert!(TAB_HOVER_POPUP_HTML.contains("width: 256px;"));
        assert!(TAB_HOVER_POPUP_HTML.contains("velo-hover-enter"));
        assert!(!TAB_HOVER_POPUP_HTML.contains("tab-url"));
        assert!(TAB_HOVER_POPUP_HTML.contains("tab-domain"));
        assert!(!TAB_HOVER_POPUP_HTML.contains("badges"));
        assert!(!TAB_HOVER_POPUP_HTML.contains("blocked"));
        assert!(!TAB_HOVER_POPUP_HTML.contains("preview-box"));
        assert!(TAB_HOVER_POPUP_HTML.contains("memory-row"));
        assert!(TAB_HOVER_POPUP_HTML.contains("media-row"));
        assert!(TAB_HOVER_POPUP_HTML.contains("Playing audio"));
        assert!(TAB_HOVER_POPUP_HTML.contains("card.offsetHeight"));
        assert!(!CHROME_HTML.contains("text-box: trim-both cap alphabetic;\n    pointer-events: none;"));
        assert!(SETTINGS_HTML.contains("install_unpacked_extension"));
        assert!(SETTINGS_HTML.contains("install_packed_extension"));
        assert!(SETTINGS_HTML.contains("extensions-list"));
        assert!(SETTINGS_HTML.contains("set_accent_color"));
        assert!(SETTINGS_HTML.contains("set_search_engine"));
        assert!(SETTINGS_HTML.contains("set_idle_hibernate_minutes"));
        assert!(SETTINGS_HTML.contains("set_default_zoom_percent"));
        assert!(SETTINGS_HTML.contains("set_strip_tracking_params"));
        assert!(SETTINGS_HTML.contains("refresh_filter_lists"));
        assert!(SETTINGS_HTML.contains("set_fingerprint_protection"));
        assert!(SETTINGS_HTML.contains("set_theme"));
        assert!(SETTINGS_HTML.contains("set_toolbar_layout"));
        assert!(SETTINGS_HTML.contains("set_compact_tabs"));
        assert!(SETTINGS_HTML.contains("set_collapse_tabs"));
        assert!(SETTINGS_HTML.contains("set_preferred_language"));
        assert!(WELCOME_HTML.contains("set_preferred_language"));
        assert!(WELCOME_HTML.contains("import_from_browser"));
        assert!(WELCOME_HTML.contains("set_search_engine"));
        assert!(WELCOME_HTML.contains("set_theme"));
        assert!(WELCOME_HTML.contains("set_default_browser"));
        assert!(!WELCOME_HTML.contains("type=\"checkbox\""));
        assert!(!BOOKMARKS_HTML.contains("window.prompt("));
        assert!(!SETTINGS_HTML.contains("window.prompt("));
        let app_rc = include_str!("app.rc");
        let pkg_ver = env!("CARGO_PKG_VERSION");
        assert!(
            app_rc.contains(&format!("\"{pkg_ver}.0\\0\"")),
            "src/ui/app.rc version must match Cargo.toml ({pkg_ver})"
        );
        assert!(UI_I18N_JS.contains("__veloApplyLang"));
        assert!(UI_I18N_JS.contains("'vi-VN'"));
        assert!(UI_I18N_JS.contains("'ja-JP'"));
        assert!(UI_I18N_JS.contains("'ko-KR'"));
        assert!(UI_I18N_JS.contains("'zh-CN'"));
    }

    #[test]
    fn test_i18n_js_syntax_parity_and_roundtrip_in_node() {
        let payload = serde_json::json!({
            "i18n": UI_I18N_JS,
            "templates": [
                ["chrome.html", CHROME_HTML],
                ["newtab.html", NEWTAB_HTML],
                ["history.html", HISTORY_HTML],
                ["downloads.html", DOWNLOADS_HTML],
                ["settings.html", SETTINGS_HTML],
                ["bookmarks.html", BOOKMARKS_HTML],
                ["welcome.html", WELCOME_HTML],
                ["settings_popup.html", SETTINGS_POPUP_HTML],
                ["bookmark_popup.html", BOOKMARK_POPUP_HTML],
                ["tab_hover_popup.html", TAB_HOVER_POPUP_HTML],
                ["omnibox_popup.html", OMNIBOX_POPUP_HTML],
            ],
        });
        let script = format!(
            r#"
const assert = require('assert');
const vm = require('vm');
const {{ i18n, templates }} = {payload};

// 1) Syntax check UI_I18N_JS and all 11 embedded HTML templates' inline <script> blocks
new vm.Script(i18n, {{ filename: 'i18n.js' }});
for (const [name, html] of templates) {{
  const matches = Array.from(html.matchAll(/<script>([\s\S]*?)<\/script>/g));
  assert.ok(matches.length >= 1, `${{name}} inline script missing`);
  matches.forEach((m, idx) => {{
    new vm.Script(m[1], {{ filename: `${{name}}#${{idx}}` }});
  }});
}}

// 2) Locale key parity, no empty values, no duplicate keys in source
const match = i18n.match(/const DICTS = (\{{[\s\S]*?\n  \}});/);
assert.ok(match, 'DICTS object not found');
const dictSrc = match[1];
const langs = ['vi-VN', 'ja-JP', 'ko-KR', 'zh-CN'];
const DICTS = vm.runInNewContext('(' + dictSrc + ')');
assert.deepStrictEqual(Object.keys(DICTS), langs);
const baseKeys = Object.keys(DICTS['vi-VN']);
assert.ok(baseKeys.length >= 600, 'expected >=600 translation keys');
for (const lang of langs) {{
  const keys = Object.keys(DICTS[lang]);
  assert.strictEqual(keys.length, baseKeys.length, `${{lang}} key count mismatch`);
  for (const k of baseKeys) {{
    assert.ok(typeof DICTS[lang][k] === 'string' && DICTS[lang][k].trim().length > 0, `empty key ${{lang}}:${{k}}`);
  }}
  const secMatch = dictSrc.match(new RegExp("'" + lang + "': \\{{([\\s\\S]*?)\\n    \\}},"));
  assert.ok(secMatch, `section missing for ${{lang}}`);
  const seen = new Set();
  for (const m of secMatch[1].matchAll(/^\s*'((?:\\'|[^'])*)':/gm)) {{
    assert.ok(!seen.has(m[1]), `duplicate key in ${{lang}}: ${{m[1]}}`);
    seen.add(m[1]);
  }}
}}

// 3) Minimal DOM mock: en-US -> vi-VN -> en-US -> ja-JP roundtrip & observer lifecycle
const titleNode = {{ nodeType: 3, nodeValue: 'Appearance', parentElement: {{ tagName: 'SPAN' }} }};
const inputEl = {{
  nodeType: 1, tagName: 'INPUT',
  attrs: {{ placeholder: 'Search settings' }},
  hasAttribute(a) {{ return a in this.attrs; }},
  getAttribute(a) {{ return this.attrs[a]; }},
  setAttribute(a, v) {{ this.attrs[a] = v; }},
}};
const body = {{ nodeType: 1, tagName: 'BODY', hasAttribute: () => false }};
const nodes = [body, titleNode, inputEl];
let observerActive = 0;
let disconnectCalls = 0;
let takeRecordsCalls = 0;
const win = {{}};
const doc = {{
  title: 'Settings — TPT',
  documentElement: {{ lang: 'en-US' }},
  body,
  createTreeWalker() {{
    let i = 0;
    return {{ nextNode() {{ return ++i < nodes.length ? nodes[i] : null; }} }};
  }},
}};
class MockMO {{
  observe() {{ observerActive++; }}
  disconnect() {{ disconnectCalls++; }}
  takeRecords() {{ takeRecordsCalls++; return []; }}
}}
vm.runInNewContext(i18n, {{
  window: win, document: doc, MutationObserver: MockMO,
  NodeFilter: {{ SHOW_ELEMENT: 1, SHOW_TEXT: 4, FILTER_ACCEPT: 1, FILTER_REJECT: 2 }},
  setTimeout, clearTimeout,
}});
win.__veloApplyLang('en-US');
assert.strictEqual(titleNode.nodeValue, 'Appearance');
assert.strictEqual(observerActive, 0, 'observer must not attach in en-US');

win.__veloApplyLang('vi-VN');
assert.strictEqual(titleNode.nodeValue, DICTS['vi-VN']['Appearance']);
assert.strictEqual(inputEl.attrs.placeholder, DICTS['vi-VN']['Search settings']);
assert.strictEqual(doc.title, DICTS['vi-VN']['Settings — TPT']);
assert.strictEqual(observerActive, 1, 'observer must attach in vi-VN');

win.__veloApplyLang('vi-VN');
assert.strictEqual(takeRecordsCalls, 0, 'same-lang reapply with active observer must short-circuit');

win.__veloApplyLang('ja-JP');
assert.ok(takeRecordsCalls >= 1, 'language switch walk with active observer must call takeRecords');
assert.strictEqual(titleNode.nodeValue, DICTS['ja-JP']['Appearance']);
assert.strictEqual(inputEl.attrs.placeholder, DICTS['ja-JP']['Search settings']);
assert.strictEqual(doc.title, DICTS['ja-JP']['Settings — TPT']);

win.__veloApplyLang('en-US');
assert.strictEqual(titleNode.nodeValue, 'Appearance', 'must restore English text');
assert.strictEqual(inputEl.attrs.placeholder, 'Search settings', 'must restore English placeholder');
assert.strictEqual(doc.title, 'Settings — TPT', 'must restore English title');
assert.strictEqual(disconnectCalls, 1, 'observer must disconnect in en-US');

// Simulate dynamic JS updating nodeValue in ja-JP, then switching back to en-US
titleNode.nodeValue = 'Downloads';
win.__veloApplyLang('en-US');
assert.strictEqual(titleNode.nodeValue, 'Downloads');
win.__veloApplyLang('vi-VN');
assert.strictEqual(titleNode.nodeValue, DICTS['vi-VN']['Downloads']);
"#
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
                    panic!("node is required in CI to verify UI_I18N_JS");
                }
                return;
            }
            Err(e) => panic!("failed to run node: {e}"),
        };
        child
            .stdin
            .as_mut()
            .expect("node stdin")
            .write_all(script.as_bytes())
            .expect("write script to node stdin");
        let status = child.wait().expect("wait for node");
        assert!(status.success(), "i18n.js Node verification failed: {status}");
    }

    #[test]
    fn test_settings_chrome_misc_anchors() {
        assert!(CHROME_HTML.contains("collapse-tabs"));
        assert!(SETTINGS_HTML.contains("set_minimal_url"));
        assert!(SETTINGS_HTML.contains("set_shortcut_override"));
        assert!(SETTINGS_HTML.contains("create_profile"));
        assert!(SETTINGS_HTML.contains("sign_in_profile_google"));
        assert!(CHROME_HTML.contains("profile_menu"));
        assert!(CHROME_HTML.contains("search_engine_menu"));
        assert!(CHROME_HTML.contains("addr-engine-btn"));
        assert!(CHROME_HTML.contains("stop_loading"));
        assert!(CHROME_HTML.contains("tab-spinner-arc"));
        assert!(CHROME_HTML.contains("velo-throbber-dash"));
        assert!(CHROME_HTML.contains("velo-tab-exit-vert"));
        assert!(BOOKMARK_POPUP_HTML.contains("switch_profile"));
        assert!(BOOKMARK_POPUP_HTML.contains("search_engine_menu"));
        assert!(BOOKMARK_POPUP_HTML.contains("renderSearchEngineMenu"));
        assert!(BOOKMARK_POPUP_HTML.contains("search-engine-card"));
        assert!(BOOKMARK_POPUP_HTML.contains("menu-site-pill"));
        assert!(BOOKMARK_POPUP_HTML.contains("open_image_new_tab"));
        assert!(!BOOKMARK_POPUP_HTML.contains("Dark mode on "));
        assert!(SETTINGS_HTML.contains("role=\"switch\""));
        assert!(!SETTINGS_HTML.contains("checkbox-pill"));
        assert!(OMNIBOX_POPUP_HTML.contains("__veloSetOmniboxState"));
        assert!(OMNIBOX_POPUP_HTML.contains("velo-omnibox-enter"));
        assert!(OMNIBOX_POPUP_HTML.contains("__veloOmniboxKey"));
    }

    #[test]
    fn test_ui_sync_payload_is_maximized_and_template_invariants() {
        let sm = TabStateMachine::new();
        let state = BrowserState::default();
        let payload = build_chrome_sync_payload(&sm, &state, false, &[], None, None, true);
        assert!(!payload.is_maximized);
        assert!(payload.settings_section.is_none());
        assert_eq!(payload.settings_section_seq, 0);

        let mut json_val = serde_json::to_value(&payload).unwrap();
        json_val.as_object_mut().unwrap().remove("is_maximized");
        let deserialized: UiSyncPayload = serde_json::from_value(json_val).unwrap();
        assert!(!deserialized.is_maximized);

        assert!(!CHROME_HTML.contains("text-box: trim-both cap alphabetic"));
        assert!(CHROME_HTML.contains("#icon-restore"));
        assert!(CHROME_HTML.contains("icon-shield"));
        assert!(BOOKMARK_POPUP_HTML.contains("width: max-content;"));
        assert!(BOOKMARK_POPUP_HTML.contains("Browser tools"));
        assert!(BOOKMARK_POPUP_HTML.contains("Manage extensions"));
        assert!(SETTINGS_POPUP_HTML.contains(".btn:disabled"));
        assert!(OMNIBOX_POPUP_HTML.contains("list.offsetHeight"));
        assert!(!SETTINGS_HTML.contains("Default (Windows Downloads)"));
        assert!(!SETTINGS_HTML.contains("`Ctrl+Shift+S`"));

        for (name, html) in [
            ("chrome", CHROME_HTML),
            ("newtab", NEWTAB_HTML),
            ("history", HISTORY_HTML),
            ("downloads", DOWNLOADS_HTML),
            ("settings", SETTINGS_HTML),
            ("bookmark_popup", BOOKMARK_POPUP_HTML),
            ("settings_popup", SETTINGS_POPUP_HTML),
            ("omnibox_popup", OMNIBOX_POPUP_HTML),
            ("welcome", WELCOME_HTML),
        ] {
            assert!(
                html.contains(":focus-visible"),
                "{name} must define :focus-visible"
            );
        }
        for (name, html) in [
            ("newtab", NEWTAB_HTML),
            ("history", HISTORY_HTML),
            ("downloads", DOWNLOADS_HTML),
            ("settings", SETTINGS_HTML),
            ("welcome", WELCOME_HTML),
        ] {
            assert!(
                html.contains("name=\"viewport\""),
                "{name} must include viewport meta"
            );
        }
        for (name, html) in [
            ("chrome", CHROME_HTML),
            ("newtab", NEWTAB_HTML),
            ("history", HISTORY_HTML),
            ("downloads", DOWNLOADS_HTML),
            ("settings", SETTINGS_HTML),
            ("bookmarks", BOOKMARKS_HTML),
            ("bookmark_popup", BOOKMARK_POPUP_HTML),
            ("settings_popup", SETTINGS_POPUP_HTML),
            ("omnibox_popup", OMNIBOX_POPUP_HTML),
            ("tab_hover_popup", TAB_HOVER_POPUP_HTML),
            ("welcome", WELCOME_HTML),
        ] {
            assert!(
                html.contains("http-equiv=\"Content-Security-Policy\""),
                "{name} must include CSP meta"
            );
            assert!(
                html.contains("default-src 'none'"),
                "{name} CSP must enforce default-src 'none'"
            );
        }
    }

    #[test]
    fn test_vpn_snapshot_from_config_and_ui_sync_payload_vpn_serialization() {
        let mut state = BrowserState::default();
        state.vpn.enabled = true;
        state.vpn.active_server_id = "proton-local".to_string();
        state.vpn.kill_switch = false;
        state.vpn.doh_provider = crate::vpn::DohProvider::Custom;
        state.vpn.doh_custom_url = Some("https://dns.example/dns-query".to_string());
        state.vpn.netshield = crate::vpn::NetShieldMode::AdsTrackersMalware;
        state.vpn.multihop_enabled = true;
        state.vpn.entry_server_id = Some("tor-local".to_string());
        state.vpn.port_override = Some(8443);
        state.vpn.protocol_override = Some(crate::vpn::VpnProtocol::Https);
        state.vpn.auto_optimize_route = false;

        let snap = vpn_snapshot_from_config(&state.vpn, Some("bind failed".to_string()));
        assert!(snap.enabled);
        assert_eq!(snap.active_server_id, "proton-local");
        assert_eq!(snap.active_server_name, "ProtonVPN / WireGuard (Local)");
        assert!(!snap.kill_switch);
        assert_eq!(snap.doh_provider, crate::vpn::DohProvider::Custom);
        assert_eq!(
            snap.doh_custom_url.as_deref(),
            Some("https://dns.example/dns-query")
        );
        assert_eq!(snap.netshield, crate::vpn::NetShieldMode::AdsTrackersMalware);
        assert!(snap.multihop_enabled);
        assert_eq!(snap.entry_server_id.as_deref(), Some("tor-local"));
        assert_eq!(snap.port_override, Some(8443));
        assert_eq!(snap.protocol_override, Some(crate::vpn::VpnProtocol::Https));
        assert!(!snap.auto_optimize_route);
        assert_eq!(snap.last_error.as_deref(), Some("bind failed"));
        assert!(snap
            .server_metrics
            .get("proton-local")
            .is_some_and(|m| m.secure_core_entry && m.country_code == "CH"));

        let sm = TabStateMachine::new();
        let mut payload = build_ui_sync_payload(&sm, &state, false, &[], None, None);
        assert!(payload.vpn.enabled);
        assert_eq!(payload.vpn.netshield, crate::vpn::NetShieldMode::AdsTrackersMalware);
        assert_eq!(payload.vpn.port_override, Some(8443));

        payload.settings_section = Some("vpn".to_string());
        payload.settings_section_seq = 1;
        payload.vpn.netshield_ads_blocked = 3;
        payload.vpn.netshield_trackers_blocked = 2;
        payload.vpn.netshield_malware_blocked = 1;

        let json_val = serde_json::to_value(&payload).unwrap();
        assert_eq!(json_val["settings_section"], "vpn");
        assert_eq!(json_val["settings_section_seq"], 1);
        assert_eq!(json_val["vpn"]["netshield"], "ads_trackers_malware");
        assert_eq!(json_val["vpn"]["netshield_ads_blocked"], 3);
        assert_eq!(json_val["vpn"]["netshield_trackers_blocked"], 2);
        assert_eq!(json_val["vpn"]["netshield_malware_blocked"], 1);
        assert_eq!(json_val["vpn"]["multihop_enabled"], true);
        assert_eq!(json_val["vpn"]["entry_server_id"], "tor-local");
        assert_eq!(json_val["vpn"]["port_override"], 8443);
        assert_eq!(json_val["vpn"]["protocol_override"], "https");
        assert_eq!(json_val["vpn"]["auto_optimize_route"], false);

        let mut cfg_with_pw = crate::vpn::VpnConfig::default();
        cfg_with_pw.servers.push(crate::vpn::VpnServer {
            id: "pw-test".to_string(),
            name: "PW Test".to_string(),
            country: "US".to_string(),
            protocol: crate::vpn::VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: 1080,
            username: Some("user".to_string()),
            password: Some("supersecret".to_string()),
            builtin: false,
        });
        let redacted_snap = vpn_snapshot_from_config(&cfg_with_pw, None);
        assert!(redacted_snap
            .servers
            .iter()
            .all(|s| s.password.is_none()));
    }

    #[test]
    fn incognito_sync_payload_scrubs_credentials_and_origin_lists() {
        let mut sm = TabStateMachine::new();
        let tab_id = sm.active_tab_id();
        let _ = sm.navigate_to_url(tab_id, SETTINGS_URL);

        let mut state = BrowserState::default();
        state.credentials.push(crate::storage::SavedCredential {
            id: 1,
            origin: "https://bank.example".to_string(),
            username: "alice".to_string(),
            password_enc: "enc".to_string(),
            created_at: 100,
            updated_at: 100,
        });
        state.site_permissions.push(crate::storage::SitePermissionRule {
            origin: "https://bank.example".to_string(),
            kind: crate::storage::SitePermissionKind::Camera,
            decision: crate::storage::PermissionDecision::Allow,
            updated_at_unix: 100,
        });
        state
            .force_dark_excluded_hosts
            .insert("bank.example".to_string());

        let normal_payload = build_ui_sync_payload(&sm, &state, false, &[], None, None);
        assert_eq!(normal_payload.credentials.len(), 1);
        assert_eq!(normal_payload.site_permissions.len(), 1);
        assert_eq!(normal_payload.force_dark_excluded_hosts.len(), 1);

        let incog_payload = build_ui_sync_payload(&sm, &state, true, &[], None, None);
        assert!(incog_payload.credentials.is_empty());
        assert!(incog_payload.site_permissions.is_empty());
        assert!(incog_payload.force_dark_excluded_hosts.is_empty());
    }

    #[test]
    fn download_metrics_and_qr_bounds_edge_cases() {
        assert_eq!(compute_download_percent(0, -1), None);
        assert_eq!(compute_download_percent(100, 0), None);
        assert_eq!(compute_download_percent(500, 100), Some(100));
        assert_eq!(compute_eta_seconds(50, 100, 0), None);
        assert_eq!(compute_eta_seconds(100, 100, 50), None);
        assert_eq!(compute_eta_seconds(99, 100, 50), Some(1));
        assert!(generate_qr_svg_path("").is_none());
        assert!(generate_qr_svg_path("   \t\n").is_none());
        let huge = "a".repeat(2049);
        assert!(generate_qr_svg_path(&huge).is_none());
        let (size, d) = generate_qr_svg_path("https://example.com").expect("qr path");
        assert!(size > 0);
        assert!(!d.is_empty());
    }

    #[test]
    fn bookmarks_html_matches_rust_serde_and_ipc_contracts() {
        assert!(BOOKMARKS_HTML.contains("n.kind === 'folder'"));
        assert!(BOOKMARKS_HTML.contains("n.kind === 'link'"));
        assert!(!BOOKMARKS_HTML.contains("n.type === 'folder'"));
        assert!(!BOOKMARKS_HTML.contains("n.type === 'url'"));
        assert!(BOOKMARKS_HTML.contains("kind: 'navigate', input:"));
    }

    #[test]
    fn collect_recent_tabs_prioritizes_closed_dedupes_and_respects_incognito() {
        let mut sm = TabStateMachine::new();
        let t1 = sm.new_tab("https://www.rust-lang.org/");
        sm.update_tab_meta(t1, Some("Rust Programming Language".to_string()), None);
        let t2 = sm.new_tab("https://docs.rs/");
        sm.update_tab_meta(t2, Some("Docs.rs".to_string()), None);
        sm.close_tab(t1);
        sm.close_tab(t2);

        let mut state = BrowserState::default();
        assert!(state.show_newtab_recent_tabs);
        state.record_history("https://docs.rs/", "Docs.rs", 200);
        state.record_history("https://github.com/", "GitHub", 100);

        let normal = collect_recent_tabs(&sm, &state, false, 6);
        assert_eq!(normal.len(), 3);
        assert_eq!(normal[0].url, "https://docs.rs/");
        assert_eq!(normal[0].title, "Docs.rs");
        assert_eq!(normal[0].host, "docs.rs");
        assert_eq!(normal[1].url, "https://www.rust-lang.org/");
        assert_eq!(normal[1].host, "rust-lang.org");
        assert_eq!(normal[2].url, "https://github.com/");

        // Incognito only shows session-closed tabs and never leaks normal state.history
        let incog = collect_recent_tabs(&sm, &state, true, 6);
        assert_eq!(incog.len(), 2);
        assert!(incog.iter().all(|item| item.url != "https://github.com/"));

        // Turning off show_newtab_recent_tabs clears payload.recent_tabs and resets cleanly
        state.show_newtab_recent_tabs = false;
        let hidden_payload = build_ui_sync_payload(&sm, &state, false, &[], None, None);
        assert!(!hidden_payload.show_newtab_recent_tabs);
        assert!(hidden_payload.recent_tabs.is_empty());

        state.reset_preferences_to_defaults();
        assert!(state.show_newtab_recent_tabs);
    }

    #[test]
    fn incognito_newtab_payload_omits_normal_profile_newtab_config() {
        let sm = TabStateMachine::new();
        let mut state = BrowserState::default();
        state.newtab.greeting_name = "Alice".to_string();
        state.newtab.notes_text = "Private notes".to_string();

        let incog = build_ui_sync_payload_for_urls(
            &sm,
            &state,
            true,
            &[],
            None,
            None,
            None,
            &[crate::url_cleaner::NEWTAB_URL],
        );
        assert!(incog.newtab.greeting_name.is_empty());
        assert!(incog.newtab.notes_text.is_empty());
    }

    #[test]
    fn direct_doh_ui_explicitly_states_ip_not_hidden() {
        assert!(CHROME_HTML.contains("DNS-over-HTTPS Only (IP Not Hidden)"));
        assert!(BOOKMARK_POPUP_HTML.contains("Encrypted DNS Only (IP Not Hidden)"));
        assert!(!BOOKMARK_POPUP_HTML.contains("DNS Protected (Direct DoH)"));
        assert!(SETTINGS_HTML.contains("DNS Only (IP Not Hidden)"));
        assert!(SETTINGS_HTML.contains("your real IP is NOT hidden"));
        assert!(!SETTINGS_HTML.contains("DNS Protected (DoH)"));
    }

    #[test]
    fn vpn_fallback_warns_visibly_about_real_ip_exposure() {
        assert!(CHROME_HTML.contains("IP EXPOSED !"));
        assert!(CHROME_HTML.contains("using your REAL IP (Kill Switch is OFF)"));
        assert!(BOOKMARK_POPUP_HTML.contains("Fallback Active — Real IP Exposed"));
        assert!(BOOKMARK_POPUP_HTML.contains("Proxy failed with Kill Switch OFF"));
        assert!(SETTINGS_HTML.contains("Fallback — Real IP Exposed"));
        assert!(SETTINGS_HTML.contains("traffic fell back to your REAL IP"));
    }
}
