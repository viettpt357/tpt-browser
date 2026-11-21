use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::adblock::ShieldEngine;
use crate::url_cleaner::{extract_host, is_http_or_https};

const MAX_HISTORY_ENTRIES: usize = 500;
const MAX_DOWNLOAD_ENTRIES: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DownloadState {
    InProgress,
    Paused,
    Completed,
    Interrupted,
    Canceled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadEntry {
    pub id: u64,
    pub filename: String,
    pub url: String,
    pub path: String,
    pub state: DownloadState,
    pub bytes_received: u64,
    pub total_bytes: i64,
    #[serde(default)]
    pub speed_bytes_per_sec: u64,
    #[serde(default)]
    pub can_resume: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub started_at_unix: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BookmarkBarVisibility {
    #[default]
    Always,
    OnlyOnNewTabs,
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BookmarkNode {
    Link {
        #[serde(default)]
        id: u64,
        title: String,
        url: String,
        #[serde(default)]
        favicon_data_url: Option<String>,
        #[serde(default)]
        icon_only: bool,
    },
    Folder {
        #[serde(default)]
        id: u64,
        title: String,
        #[serde(default, deserialize_with = "deserialize_bookmarks")]
        children: Vec<BookmarkNode>,
    },
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StoredBookmark {
    Node(BookmarkNode),
    Legacy { title: String, url: String },
}

fn deserialize_bookmarks<'de, D>(deserializer: D) -> Result<Vec<BookmarkNode>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let items = Vec::<StoredBookmark>::deserialize(deserializer)?;
    Ok(items
        .into_iter()
        .map(|item| match item {
            StoredBookmark::Node(node) => node,
            StoredBookmark::Legacy { title, url } => BookmarkNode::Link {
                id: 0,
                title,
                url,
                favicon_data_url: None,
                icon_only: false,
            },
        })
        .collect())
}

pub fn sanitize_bookmark_favicon(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.starts_with("data:image/png;base64,")
        && trimmed.len() <= 24_576
        && !trimmed.chars().any(|c| c.is_control())
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn sanitize_bookmark_title(raw: &str, fallback: &str, max_chars: usize) -> String {
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>();
    let trimmed: String = clean.trim().chars().take(max_chars).collect();
    if trimmed.is_empty() {
        fallback.chars().take(max_chars).collect()
    } else {
        trimmed
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub url: String,
    pub title: String,
    pub visited_at_unix: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HistoryAutoDelete {
    #[default]
    Never,
    OnExit,
    After24Hours,
    After7Days,
    After30Days,
}

impl HistoryAutoDelete {
    pub fn retention_seconds(self) -> Option<u64> {
        match self {
            Self::After24Hours => Some(24 * 3600),
            Self::After7Days => Some(7 * 24 * 3600),
            Self::After30Days => Some(30 * 24 * 3600),
            Self::Never | Self::OnExit => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedTab {
    pub url: String,
    pub title: String,
    pub pinned: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SitePermissionKind {
    Camera,
    Microphone,
    Geolocation,
    Notifications,
    ClipboardRead,
    Autoplay,
    MultipleAutomaticDownloads,
    LocalFonts,
    FileReadWrite,
    Midi,
    WindowManagement,
    Sensors,
}

impl SitePermissionKind {
    pub const ALL: &'static [Self] = &[
        Self::Camera,
        Self::Microphone,
        Self::Geolocation,
        Self::Notifications,
        Self::ClipboardRead,
        Self::Autoplay,
        Self::MultipleAutomaticDownloads,
        Self::LocalFonts,
        Self::FileReadWrite,
        Self::Midi,
        Self::WindowManagement,
        Self::Sensors,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Camera => "Camera",
            Self::Microphone => "Microphone",
            Self::Geolocation => "Location",
            Self::Notifications => "Notifications",
            Self::ClipboardRead => "Clipboard Access",
            Self::Autoplay => "Autoplay Media",
            Self::MultipleAutomaticDownloads => "Automatic Downloads",
            Self::LocalFonts => "Local Fonts",
            Self::FileReadWrite => "File Editing",
            Self::Midi => "MIDI Devices",
            Self::WindowManagement => "Window Placement",
            Self::Sensors => "Motion Sensors",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PermissionDecision {
    #[default]
    Ask,
    Allow,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TrackingPreventionLevel {
    Off,
    Basic,
    #[default]
    Balanced,
    Strict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum VisualSearchProvider {
    #[default]
    GoogleLens,
    Bing,
    Yandex,
    TinEye,
}

impl VisualSearchProvider {
    pub const ALL: &'static [Self] = &[Self::GoogleLens, Self::Bing, Self::Yandex, Self::TinEye];

    pub fn label(self) -> &'static str {
        match self {
            Self::GoogleLens => "Google Lens",
            Self::Bing => "Bing",
            Self::Yandex => "Yandex",
            Self::TinEye => "TinEye",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SitePermissionRule {
    pub origin: String,
    pub kind: SitePermissionKind,
    pub decision: PermissionDecision,
    #[serde(default)]
    pub updated_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefaultPermissionEntry {
    pub kind: SitePermissionKind,
    pub label: String,
    pub decision: PermissionDecision,
}

pub fn normalize_permission_origin(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let parsed = url::Url::parse(&with_scheme).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let formatted_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host
    };
    match parsed.port() {
        Some(port) => Some(format!("{}://{formatted_host}:{port}", parsed.scheme())),
        None => Some(format!("{}://{formatted_host}", parsed.scheme())),
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserState {
    #[serde(default, deserialize_with = "deserialize_bookmarks")]
    pub bookmarks: Vec<BookmarkNode>,
    #[serde(default)]
    pub bookmark_bar_visibility: BookmarkBarVisibility,
    pub disabled_shield_hosts: HashSet<String>,
    pub saved_tabs: Vec<SavedTab>,
    #[serde(default)]
    pub history: Vec<HistoryEntry>,
    #[serde(default)]
    pub history_auto_delete: HistoryAutoDelete,
    #[serde(default)]
    pub downloads: Vec<DownloadEntry>,
    #[serde(default)]
    pub download_dir: Option<String>,
    #[serde(default = "default_true")]
    pub yt_nonstop_enabled: bool,
    #[serde(default)]
    pub site_permissions: Vec<SitePermissionRule>,
    #[serde(default)]
    pub default_permissions: BTreeMap<SitePermissionKind, PermissionDecision>,
    #[serde(default)]
    pub tracking_prevention: TrackingPreventionLevel,
    #[serde(default)]
    pub clear_cookies_on_exit: bool,
    #[serde(default)]
    pub visual_search_provider: VisualSearchProvider,
    #[serde(default = "default_true")]
    pub visual_search_hover_enabled: bool,
}

impl Default for BrowserState {
    fn default() -> Self {
        Self {
            bookmarks: vec![
                BookmarkNode::Link {
                    id: 1,
                    title: "Google".to_string(),
                    url: "https://www.google.com/".to_string(),
                    favicon_data_url: None,
                    icon_only: false,
                },
                BookmarkNode::Link {
                    id: 2,
                    title: "YouTube".to_string(),
                    url: "https://www.youtube.com/".to_string(),
                    favicon_data_url: None,
                    icon_only: false,
                },
                BookmarkNode::Link {
                    id: 3,
                    title: "GitHub".to_string(),
                    url: "https://github.com/".to_string(),
                    favicon_data_url: None,
                    icon_only: false,
                },
                BookmarkNode::Link {
                    id: 4,
                    title: "Gmail".to_string(),
                    url: "https://mail.google.com/".to_string(),
                    favicon_data_url: None,
                    icon_only: false,
                },
            ],
            bookmark_bar_visibility: BookmarkBarVisibility::Always,
            disabled_shield_hosts: HashSet::new(),
            saved_tabs: Vec::new(),
            history: Vec::new(),
            history_auto_delete: HistoryAutoDelete::Never,
            downloads: Vec::new(),
            download_dir: None,
            yt_nonstop_enabled: true,
            site_permissions: Vec::new(),
            default_permissions: BTreeMap::new(),
            tracking_prevention: TrackingPreventionLevel::Balanced,
            clear_cookies_on_exit: false,
            visual_search_provider: VisualSearchProvider::GoogleLens,
            visual_search_hover_enabled: true,
        }
    }
}

impl BrowserState {
    pub fn app_data_dir() -> PathBuf {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir());
        base.join("TptBrowser")
    }

    pub fn profile_dir() -> PathBuf {
        Self::app_data_dir().join("profile")
    }

    pub fn state_file_path() -> PathBuf {
        Self::app_data_dir().join("state.json")
    }

    pub fn load() -> Self {
        Self::load_from(&Self::state_file_path())
    }

    pub fn load_from(path: &Path) -> Self {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        let mut loaded: Self = match serde_json::from_str(&raw) {
            Ok(state) => state,
            Err(_) => {
                let corrupt_path = path.with_extension("json.corrupt");
                let _ = std::fs::copy(path, &corrupt_path);
                return Self::default();
            }
        };
        Self::normalize_bookmarks(&mut loaded.bookmarks);
        loaded.history.retain(|h| is_http_or_https(&h.url));
        loaded.prune_expired_history(Self::now_unix());
        for dl in &mut loaded.downloads {
            if matches!(dl.state, DownloadState::InProgress | DownloadState::Paused) {
                dl.state = DownloadState::Interrupted;
                dl.can_resume = false;
                dl.speed_bytes_per_sec = 0;
                if dl.error.is_none() {
                    dl.error = Some("Browser closed before download finished".to_string());
                }
            }
        }
        loaded.downloads.truncate(MAX_DOWNLOAD_ENTRIES);
        loaded
    }

    pub fn save(&self) -> std::io::Result<()> {
        self.save_to(&Self::state_file_path())
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        static SAVE_SEQ: AtomicU64 = AtomicU64::new(0);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string(self)?;
        let seq = SAVE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = path.with_extension(format!("json.{}.{seq}.tmp", std::process::id()));
        std::fs::write(&tmp_path, &json)?;
        let mut last_err = None;
        for attempt in 0..5 {
            match std::fs::rename(&tmp_path, path) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    last_err = Some(e);
                    if attempt < 4 {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                }
            }
        }
        let _ = std::fs::remove_file(&tmp_path);
        Err(last_err.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::Other, "atomic state rename failed")
        }))
    }

    fn sanitize_link_node(node: BookmarkNode) -> Option<BookmarkNode> {
        let BookmarkNode::Link {
            id,
            title,
            url,
            favicon_data_url,
            icon_only,
        } = node
        else {
            return None;
        };
        let clean_url = url.trim().to_string();
        if !is_http_or_https(&clean_url) {
            return None;
        }
        let fallback = extract_host(&clean_url).unwrap_or_else(|| clean_url.clone());
        let clean_title = sanitize_bookmark_title(&title, &fallback, 120);
        let clean_icon = sanitize_bookmark_favicon(favicon_data_url.as_deref());
        Some(BookmarkNode::Link {
            id,
            title: clean_title,
            url: clean_url,
            favicon_data_url: clean_icon,
            icon_only,
        })
    }

    fn max_bookmark_id_in(nodes: &[BookmarkNode]) -> u64 {
        let mut max_id = 0u64;
        for node in nodes {
            match node {
                BookmarkNode::Link { id, .. } => max_id = max_id.max(*id),
                BookmarkNode::Folder { id, children, .. } => {
                    max_id = max_id.max(*id).max(Self::max_bookmark_id_in(children));
                }
            }
        }
        max_id
    }

    fn assign_missing_ids(
        nodes: &mut [BookmarkNode],
        seen: &mut HashSet<u64>,
        next_id: &mut u64,
    ) {
        for node in nodes {
            match node {
                BookmarkNode::Link { id, .. } => {
                    if *id == 0 || !seen.insert(*id) {
                        while !seen.insert(*next_id) {
                            *next_id += 1;
                        }
                        *id = *next_id;
                        *next_id += 1;
                    }
                }
                BookmarkNode::Folder { id, children, .. } => {
                    if *id == 0 || !seen.insert(*id) {
                        while !seen.insert(*next_id) {
                            *next_id += 1;
                        }
                        *id = *next_id;
                        *next_id += 1;
                    }
                    Self::assign_missing_ids(children, seen, next_id);
                }
            }
        }
    }

    pub fn normalize_bookmarks(nodes: &mut Vec<BookmarkNode>) {
        let raw = std::mem::take(nodes);
        for node in raw {
            match node {
                BookmarkNode::Link { .. } => {
                    if let Some(clean) = Self::sanitize_link_node(node) {
                        nodes.push(clean);
                    }
                }
                BookmarkNode::Folder {
                    id,
                    title,
                    children,
                } => {
                    let clean_title = sanitize_bookmark_title(&title, "New folder", 80);
                    let clean_children = children
                        .into_iter()
                        .filter_map(Self::sanitize_link_node)
                        .collect();
                    nodes.push(BookmarkNode::Folder {
                        id,
                        title: clean_title,
                        children: clean_children,
                    });
                }
            }
        }
        let mut next_id = Self::max_bookmark_id_in(nodes).saturating_add(1).max(1);
        let mut seen = HashSet::new();
        Self::assign_missing_ids(nodes, &mut seen, &mut next_id);
    }

    fn next_bookmark_id(&self) -> u64 {
        Self::max_bookmark_id_in(&self.bookmarks)
            .saturating_add(1)
            .max(1)
    }

    fn url_exists_in(nodes: &[BookmarkNode], target_url: &str) -> bool {
        nodes.iter().any(|n| match n {
            BookmarkNode::Link { url, .. } => url == target_url,
            BookmarkNode::Folder { children, .. } => Self::url_exists_in(children, target_url),
        })
    }

    fn remove_url_in(nodes: &mut Vec<BookmarkNode>, target_url: &str) -> bool {
        let mut removed = false;
        nodes.retain_mut(|n| match n {
            BookmarkNode::Link { url, .. } if url == target_url => {
                removed = true;
                false
            }
            BookmarkNode::Folder { children, .. } => {
                if Self::remove_url_in(children, target_url) {
                    removed = true;
                }
                true
            }
            _ => true,
        });
        removed
    }

    pub fn is_bookmarked(&self, url: &str) -> bool {
        let trimmed = url.trim();
        !trimmed.is_empty() && Self::url_exists_in(&self.bookmarks, trimmed)
    }

    pub fn toggle_bookmark(&mut self, title: &str, url: &str) -> bool {
        self.toggle_bookmark_with_icon(title, url, None)
    }

    pub fn toggle_bookmark_with_icon(
        &mut self,
        title: &str,
        url: &str,
        favicon_data_url: Option<&str>,
    ) -> bool {
        let clean_url = url.trim();
        if !is_http_or_https(clean_url) {
            return false;
        }
        if Self::remove_url_in(&mut self.bookmarks, clean_url) {
            return false;
        }
        let fallback = extract_host(clean_url).unwrap_or_else(|| clean_url.to_string());
        let label = sanitize_bookmark_title(title, &fallback, 120);
        let id = self.next_bookmark_id();
        self.bookmarks.push(BookmarkNode::Link {
            id,
            title: label,
            url: clean_url.to_string(),
            favicon_data_url: sanitize_bookmark_favicon(favicon_data_url),
            icon_only: false,
        });
        true
    }

    pub fn add_bookmark_in_folder(
        &mut self,
        title: &str,
        url: &str,
        favicon_data_url: Option<&str>,
        folder_id: Option<u64>,
    ) -> bool {
        let clean_url = url.trim();
        if !is_http_or_https(clean_url) || self.is_bookmarked(clean_url) {
            return false;
        }
        let fallback = extract_host(clean_url).unwrap_or_else(|| clean_url.to_string());
        let label = sanitize_bookmark_title(title, &fallback, 120);
        let id = self.next_bookmark_id();
        let node = BookmarkNode::Link {
            id,
            title: label,
            url: clean_url.to_string(),
            favicon_data_url: sanitize_bookmark_favicon(favicon_data_url),
            icon_only: false,
        };
        if let Some(fid) = folder_id {
            if let Some(BookmarkNode::Folder { children, .. }) = self
                .bookmarks
                .iter_mut()
                .find(|n| matches!(n, BookmarkNode::Folder { id, .. } if *id == fid))
            {
                children.push(node);
                return true;
            }
            return false;
        }
        self.bookmarks.push(node);
        true
    }

    fn update_favicon_in(nodes: &mut [BookmarkNode], target_url: &str, clean_icon: &str) -> bool {
        let mut changed = false;
        for node in nodes {
            match node {
                BookmarkNode::Link {
                    url,
                    favicon_data_url,
                    ..
                } if url == target_url => {
                    if favicon_data_url.as_deref() != Some(clean_icon) {
                        *favicon_data_url = Some(clean_icon.to_string());
                        changed = true;
                    }
                }
                BookmarkNode::Folder { children, .. } => {
                    if Self::update_favicon_in(children, target_url, clean_icon) {
                        changed = true;
                    }
                }
                _ => {}
            }
        }
        changed
    }

    pub fn update_bookmark_favicon(&mut self, url: &str, favicon_data_url: &str) -> bool {
        let clean_url = url.trim();
        if clean_url.is_empty() {
            return false;
        }
        let Some(clean_icon) = sanitize_bookmark_favicon(Some(favicon_data_url)) else {
            return false;
        };
        Self::update_favicon_in(&mut self.bookmarks, clean_url, &clean_icon)
    }

    pub fn add_folder(&mut self, title: &str) -> u64 {
        let id = self.next_bookmark_id();
        let clean_title = sanitize_bookmark_title(title, "New folder", 80);
        self.bookmarks.push(BookmarkNode::Folder {
            id,
            title: clean_title,
            children: Vec::new(),
        });
        id
    }

    fn find_bookmark_in(nodes: &[BookmarkNode], target_id: u64) -> Option<&BookmarkNode> {
        for node in nodes {
            match node {
                BookmarkNode::Link { id, .. } if *id == target_id => return Some(node),
                BookmarkNode::Folder { id, children, .. } => {
                    if *id == target_id {
                        return Some(node);
                    }
                    if let Some(found) = Self::find_bookmark_in(children, target_id) {
                        return Some(found);
                    }
                }
                _ => {}
            }
        }
        None
    }

    pub fn find_bookmark_node(&self, id: u64) -> Option<&BookmarkNode> {
        Self::find_bookmark_in(&self.bookmarks, id)
    }

    fn edit_bookmark_in(
        nodes: &mut [BookmarkNode],
        target_id: u64,
        title: &str,
        url: Option<&str>,
    ) -> Option<bool> {
        for node in nodes {
            match node {
                BookmarkNode::Link {
                    id,
                    title: cur_title,
                    url: cur_url,
                    ..
                } if *id == target_id => {
                    if let Some(next_raw_url) = url {
                        let clean_url = next_raw_url.trim();
                        if !is_http_or_https(clean_url) {
                            return Some(false);
                        }
                        *cur_url = clean_url.to_string();
                    }
                    let fallback = extract_host(cur_url).unwrap_or_else(|| cur_url.clone());
                    *cur_title = sanitize_bookmark_title(title, &fallback, 120);
                    return Some(true);
                }
                BookmarkNode::Folder {
                    id,
                    title: cur_title,
                    children,
                } => {
                    if *id == target_id {
                        *cur_title = sanitize_bookmark_title(title, "New folder", 80);
                        return Some(true);
                    }
                    if let Some(res) = Self::edit_bookmark_in(children, target_id, title, url) {
                        return Some(res);
                    }
                }
                _ => {}
            }
        }
        None
    }

    pub fn edit_bookmark_node(&mut self, id: u64, title: &str, url: Option<&str>) -> bool {
        Self::edit_bookmark_in(&mut self.bookmarks, id, title, url).unwrap_or(false)
    }

    fn toggle_icon_only_in(nodes: &mut [BookmarkNode], target_id: u64) -> bool {
        for node in nodes {
            match node {
                BookmarkNode::Link { id, icon_only, .. } if *id == target_id => {
                    *icon_only = !*icon_only;
                    return true;
                }
                BookmarkNode::Folder { children, .. } => {
                    if Self::toggle_icon_only_in(children, target_id) {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }

    pub fn toggle_bookmark_icon_only(&mut self, id: u64) -> bool {
        Self::toggle_icon_only_in(&mut self.bookmarks, id)
    }

    fn delete_bookmark_in(nodes: &mut Vec<BookmarkNode>, target_id: u64) -> bool {
        if let Some(pos) = nodes.iter().position(|n| match n {
            BookmarkNode::Link { id, .. } | BookmarkNode::Folder { id, .. } => *id == target_id,
        }) {
            nodes.remove(pos);
            return true;
        }
        for node in nodes {
            if let BookmarkNode::Folder { children, .. } = node {
                if Self::delete_bookmark_in(children, target_id) {
                    return true;
                }
            }
        }
        false
    }

    pub fn delete_bookmark_node(&mut self, id: u64) -> bool {
        Self::delete_bookmark_in(&mut self.bookmarks, id)
    }

    fn take_bookmark_in(nodes: &mut Vec<BookmarkNode>, target_id: u64) -> Option<BookmarkNode> {
        if let Some(pos) = nodes.iter().position(|n| match n {
            BookmarkNode::Link { id, .. } | BookmarkNode::Folder { id, .. } => *id == target_id,
        }) {
            return Some(nodes.remove(pos));
        }
        for node in nodes {
            if let BookmarkNode::Folder { children, .. } = node {
                if let Some(taken) = Self::take_bookmark_in(children, target_id) {
                    return Some(taken);
                }
            }
        }
        None
    }

    pub fn move_bookmark_node(
        &mut self,
        id: u64,
        target_folder_id: Option<u64>,
        to_index: Option<usize>,
    ) -> bool {
        let Some(existing) = self.find_bookmark_node(id) else {
            return false;
        };
        let is_folder = matches!(existing, BookmarkNode::Folder { .. });
        if let Some(fid) = target_folder_id {
            if is_folder || id == fid {
                return false;
            }
            let has_target_folder = self
                .bookmarks
                .iter()
                .any(|n| matches!(n, BookmarkNode::Folder { id: cur, .. } if *cur == fid));
            if !has_target_folder {
                return false;
            }
        }

        let Some(node) = Self::take_bookmark_in(&mut self.bookmarks, id) else {
            return false;
        };
        if let Some(fid) = target_folder_id {
            if let Some(BookmarkNode::Folder { children, .. }) = self
                .bookmarks
                .iter_mut()
                .find(|n| matches!(n, BookmarkNode::Folder { id: cur, .. } if *cur == fid))
            {
                let idx = to_index.unwrap_or(children.len()).min(children.len());
                children.insert(idx, node);
                return true;
            }
            false
        } else {
            let idx = to_index
                .unwrap_or(self.bookmarks.len())
                .min(self.bookmarks.len());
            self.bookmarks.insert(idx, node);
            true
        }
    }

    pub fn folder_urls(&self, folder_id: u64) -> Vec<String> {
        let Some(BookmarkNode::Folder { children, .. }) = self
            .bookmarks
            .iter()
            .find(|n| matches!(n, BookmarkNode::Folder { id, .. } if *id == folder_id))
        else {
            return Vec::new();
        };
        children
            .iter()
            .filter_map(|c| match c {
                BookmarkNode::Link { url, .. } => Some(url.clone()),
                BookmarkNode::Folder { .. } => None,
            })
            .collect()
    }

    fn sort_bookmark_slice(nodes: &mut Vec<BookmarkNode>) -> bool {
        if nodes.len() <= 1 {
            return false;
        }
        let node_id = |n: &BookmarkNode| match n {
            BookmarkNode::Link { id, .. } | BookmarkNode::Folder { id, .. } => *id,
        };
        let node_rank_title = |n: &BookmarkNode| match n {
            BookmarkNode::Folder { title, .. } => (0u8, title.to_ascii_lowercase()),
            BookmarkNode::Link { title, .. } => (1u8, title.to_ascii_lowercase()),
        };
        let before: Vec<u64> = nodes.iter().map(node_id).collect();
        nodes.sort_by(|a, b| {
            node_rank_title(a)
                .cmp(&node_rank_title(b))
                .then_with(|| node_id(a).cmp(&node_id(b)))
        });
        let after: Vec<u64> = nodes.iter().map(node_id).collect();
        before != after
    }

    pub fn sort_bookmarks(&mut self, folder_id: Option<u64>) -> bool {
        if let Some(fid) = folder_id {
            if let Some(BookmarkNode::Folder { children, .. }) = self
                .bookmarks
                .iter_mut()
                .find(|n| matches!(n, BookmarkNode::Folder { id, .. } if *id == fid))
            {
                return Self::sort_bookmark_slice(children);
            }
            false
        } else {
            Self::sort_bookmark_slice(&mut self.bookmarks)
        }
    }

    pub fn set_bookmark_bar_visibility(&mut self, vis: BookmarkBarVisibility) -> bool {
        if self.bookmark_bar_visibility == vis {
            return false;
        }
        self.bookmark_bar_visibility = vis;
        true
    }

    pub fn toggle_bookmark_bar_visibility(&mut self) -> BookmarkBarVisibility {
        self.bookmark_bar_visibility = match self.bookmark_bar_visibility {
            BookmarkBarVisibility::Always => BookmarkBarVisibility::Never,
            BookmarkBarVisibility::Never | BookmarkBarVisibility::OnlyOnNewTabs => {
                BookmarkBarVisibility::Always
            }
        };
        self.bookmark_bar_visibility
    }

    pub fn is_shield_enabled_for_url(&self, url: &str) -> bool {
        let host = extract_host(url);
        !ShieldEngine::is_host_disabled(host.as_deref(), &self.disabled_shield_hosts)
    }

    /// Toggles Shield for the given host and returns `true` if Shield is now ENABLED for that host.
    pub fn toggle_shield_for_host(&mut self, host: &str) -> bool {
        let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty() {
            return true;
        }
        if self.disabled_shield_hosts.remove(&normalized) {
            true
        } else {
            self.disabled_shield_hosts.insert(normalized);
            false
        }
    }

    pub fn toggle_yt_nonstop(&mut self) -> bool {
        self.yt_nonstop_enabled = !self.yt_nonstop_enabled;
        self.yt_nonstop_enabled
    }

    pub fn set_visual_search_provider(&mut self, provider: VisualSearchProvider) -> bool {
        if self.visual_search_provider == provider {
            return false;
        }
        self.visual_search_provider = provider;
        true
    }

    pub fn set_visual_search_hover_enabled(&mut self, enabled: bool) -> bool {
        if self.visual_search_hover_enabled == enabled {
            return false;
        }
        self.visual_search_hover_enabled = enabled;
        true
    }

    pub fn set_saved_tabs(&mut self, tabs: &[crate::tab_manager::TabInfo]) -> bool {
        let next: Vec<SavedTab> = tabs
            .iter()
            .filter(|t| is_http_or_https(&t.url))
            .map(|t| SavedTab {
                url: t.url.clone(),
                title: t.title.clone(),
                pinned: t.pinned,
            })
            .collect();
        if self.saved_tabs == next {
            return false;
        }
        self.saved_tabs = next;
        true
    }

    pub fn load_tabs(&self) -> Vec<SavedTab> {
        self.saved_tabs
            .iter()
            .filter(|t| is_http_or_https(&t.url))
            .cloned()
            .collect()
    }

    pub fn now_unix() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn normalize_history_title(title: &str, clean_url: &str) -> String {
        let trimmed: String = title.trim().chars().take(160).collect();
        if trimmed.is_empty() || trimmed == "New Tab" {
            extract_host(clean_url).unwrap_or_else(|| clean_url.to_string())
        } else {
            trimmed
        }
    }

    /// Records a visited HTTP/HTTPS page at the top of history, deduplicating by URL.
    pub fn record_history(&mut self, url: &str, title: &str, now_unix: u64) -> bool {
        let clean_url = url.trim();
        if !is_http_or_https(clean_url) {
            return false;
        }
        let label = Self::normalize_history_title(title, clean_url);
        if let Some(first) = self.history.first_mut() {
            if first.url == clean_url {
                first.visited_at_unix = now_unix;
                if !title.trim().is_empty() && title.trim() != "New Tab" {
                    first.title = label;
                }
                self.prune_expired_history(now_unix);
                return true;
            }
        }
        self.history.retain(|h| h.url != clean_url);
        self.history.insert(
            0,
            HistoryEntry {
                url: clean_url.to_string(),
                title: label,
                visited_at_unix: now_unix,
            },
        );
        self.prune_expired_history(now_unix);
        self.history.truncate(MAX_HISTORY_ENTRIES);
        true
    }

    pub fn update_history_title(&mut self, url: &str, title: &str) -> bool {
        let clean_url = url.trim();
        let trimmed: String = title.trim().chars().take(160).collect();
        if !is_http_or_https(clean_url) || trimmed.is_empty() || trimmed == "New Tab" {
            return false;
        }
        if let Some(entry) = self.history.iter_mut().find(|h| h.url == clean_url) {
            if entry.title != trimmed {
                entry.title = trimmed;
                return true;
            }
        }
        false
    }

    pub fn delete_history_entry(&mut self, url: &str) -> bool {
        let before = self.history.len();
        self.history.retain(|h| h.url != url.trim());
        self.history.len() != before
    }

    pub fn clear_history(&mut self) -> bool {
        if self.history.is_empty() {
            return false;
        }
        self.history.clear();
        true
    }

    pub fn set_history_auto_delete(&mut self, policy: HistoryAutoDelete, now_unix: u64) {
        self.history_auto_delete = policy;
        self.prune_expired_history(now_unix);
    }

    pub fn prune_expired_history(&mut self, now_unix: u64) -> bool {
        let Some(max_age) = self.history_auto_delete.retention_seconds() else {
            return false;
        };
        let before = self.history.len();
        self.history
            .retain(|h| now_unix.saturating_sub(h.visited_at_unix) <= max_age);
        self.history.len() != before
    }

    pub fn apply_exit_auto_delete(&mut self, now_unix: u64) -> bool {
        let mut changed = self.prune_expired_history(now_unix);
        if self.history_auto_delete == HistoryAutoDelete::OnExit && !self.history.is_empty() {
            self.history.clear();
            changed = true;
        }
        changed
    }

    pub fn upsert_download_in(list: &mut Vec<DownloadEntry>, entry: DownloadEntry) {
        if let Some(existing) = list.iter_mut().find(|d| d.id == entry.id) {
            *existing = entry;
        } else {
            list.insert(0, entry);
            list.truncate(MAX_DOWNLOAD_ENTRIES);
        }
    }

    pub fn upsert_download(&mut self, entry: DownloadEntry) {
        Self::upsert_download_in(&mut self.downloads, entry);
    }

    pub fn remove_download(&mut self, id: u64) -> bool {
        let before = self.downloads.len();
        self.downloads.retain(|d| d.id != id);
        self.downloads.len() != before
    }

    pub fn clear_finished_downloads(&mut self) -> bool {
        let before = self.downloads.len();
        self.downloads
            .retain(|d| matches!(d.state, DownloadState::InProgress | DownloadState::Paused));
        self.downloads.len() != before
    }

    /// Mark active or resumable downloads canceled when their owning window closes.
    pub fn mark_downloads_canceled(&mut self, ids: &[u64]) -> bool {
        if ids.is_empty() {
            return false;
        }
        let mut changed = false;
        for d in &mut self.downloads {
            if !ids.contains(&d.id) {
                continue;
            }
            if matches!(d.state, DownloadState::InProgress | DownloadState::Paused) {
                d.state = DownloadState::Canceled;
                d.speed_bytes_per_sec = 0;
                d.can_resume = false;
                changed = true;
            } else if d.can_resume {
                d.can_resume = false;
                d.speed_bytes_per_sec = 0;
                changed = true;
            }
        }
        changed
    }

    pub fn set_download_dir(&mut self, dir: Option<String>) {
        self.download_dir = dir
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && Path::new(s).is_dir());
    }

    pub fn set_site_permission_in(
        rules: &mut Vec<SitePermissionRule>,
        raw_origin: &str,
        kind: SitePermissionKind,
        decision: PermissionDecision,
        now_unix: u64,
    ) -> bool {
        let Some(origin) = normalize_permission_origin(raw_origin) else {
            return false;
        };
        if decision == PermissionDecision::Ask {
            let before = rules.len();
            rules.retain(|r| !(r.origin == origin && r.kind == kind));
            return rules.len() != before;
        }
        if let Some(existing) = rules
            .iter_mut()
            .find(|r| r.origin == origin && r.kind == kind)
        {
            if existing.decision == decision {
                return false;
            }
            existing.decision = decision;
            existing.updated_at_unix = now_unix;
            return true;
        }
        rules.push(SitePermissionRule {
            origin,
            kind,
            decision,
            updated_at_unix: now_unix,
        });
        rules.sort_by(|a, b| a.origin.cmp(&b.origin).then_with(|| a.kind.cmp(&b.kind)));
        true
    }

    pub fn set_site_permission(
        &mut self,
        raw_origin: &str,
        kind: SitePermissionKind,
        decision: PermissionDecision,
        now_unix: u64,
    ) -> bool {
        Self::set_site_permission_in(&mut self.site_permissions, raw_origin, kind, decision, now_unix)
    }

    pub fn clear_site_permissions_in(
        rules: &mut Vec<SitePermissionRule>,
        raw_origin: Option<&str>,
    ) -> bool {
        let before = rules.len();
        if let Some(raw) = raw_origin {
            let Some(origin) = normalize_permission_origin(raw) else {
                return false;
            };
            rules.retain(|r| r.origin != origin);
        } else {
            rules.clear();
        }
        rules.len() != before
    }

    pub fn clear_site_permissions(&mut self, raw_origin: Option<&str>) -> bool {
        Self::clear_site_permissions_in(&mut self.site_permissions, raw_origin)
    }

    pub fn set_default_permission(
        &mut self,
        kind: SitePermissionKind,
        decision: PermissionDecision,
    ) -> bool {
        if decision == PermissionDecision::Ask {
            self.default_permissions.remove(&kind).is_some()
        } else if self.default_permissions.get(&kind).copied() == Some(decision) {
            false
        } else {
            self.default_permissions.insert(kind, decision);
            true
        }
    }

    pub fn effective_permission_in(
        rules: &[SitePermissionRule],
        defaults: &BTreeMap<SitePermissionKind, PermissionDecision>,
        raw_origin: &str,
        kind: SitePermissionKind,
    ) -> PermissionDecision {
        if let Some(origin) = normalize_permission_origin(raw_origin) {
            if let Some(rule) = rules.iter().find(|r| r.origin == origin && r.kind == kind) {
                return rule.decision;
            }
        }
        defaults.get(&kind).copied().unwrap_or(PermissionDecision::Ask)
    }

    pub fn effective_permission(
        &self,
        raw_origin: &str,
        kind: SitePermissionKind,
    ) -> PermissionDecision {
        Self::effective_permission_in(
            &self.site_permissions,
            &self.default_permissions,
            raw_origin,
            kind,
        )
    }

    pub fn default_permission_entries(
        defaults: &BTreeMap<SitePermissionKind, PermissionDecision>,
    ) -> Vec<DefaultPermissionEntry> {
        SitePermissionKind::ALL
            .iter()
            .map(|&kind| DefaultPermissionEntry {
                kind,
                label: kind.label().to_string(),
                decision: defaults.get(&kind).copied().unwrap_or(PermissionDecision::Ask),
            })
            .collect()
    }

    /// Build a collision-free save path inside `dir` while stripping path traversal and
    /// Windows-disallowed filename characters.
    pub fn resolve_unique_download_path(dir: &Path, filename: &str) -> Option<PathBuf> {
        let empty = HashSet::new();
        Self::resolve_unique_download_path_excluding(dir, filename, &empty)
    }

    pub fn resolve_unique_download_path_excluding(
        dir: &Path,
        filename: &str,
        reserved_paths: &HashSet<PathBuf>,
    ) -> Option<PathBuf> {
        if !dir.is_dir() {
            return None;
        }
        let base_name = Path::new(filename)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("download");
        let sanitized: String = base_name
            .chars()
            .map(|c| {
                if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
                {
                    '_'
                } else {
                    c
                }
            })
            .collect();
        let trimmed = sanitized.trim_matches(|c: char| c == ' ' || c == '.');
        let clean_name = if trimmed.is_empty() {
            "download".to_string()
        } else {
            trimmed.to_string()
        };

        let candidate = dir.join(&clean_name);
        if !candidate.exists() && !reserved_paths.contains(&candidate) {
            return Some(candidate);
        }

        let clean_path = Path::new(&clean_name);
        let stem = clean_path
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("download");
        let ext = clean_path.extension().and_then(|e| e.to_str());

        for idx in 1..=10_000u32 {
            let next_name = match ext {
                Some(e) if !e.is_empty() => format!("{stem} ({idx}).{e}"),
                _ => format!("{stem} ({idx})"),
            };
            let next_path = dir.join(next_name);
            if !next_path.exists() && !reserved_paths.contains(&next_path) {
                return Some(next_path);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_paths_under_localappdata_tptbrowser() {
        let profile = BrowserState::profile_dir();
        let state_file = BrowserState::state_file_path();
        assert!(profile.to_string_lossy().contains("TptBrowser"));
        assert!(profile.ends_with("profile"));
        assert!(state_file.ends_with("state.json"));
    }

    #[test]
    fn test_toggle_bookmark_adds_and_removes() {
        let mut state = BrowserState::default();
        assert!(!state.is_bookmarked("https://rust-lang.org/"));

        let added = state.toggle_bookmark("Rust", "https://rust-lang.org/");
        assert!(added);
        assert!(state.is_bookmarked("https://rust-lang.org/"));

        let added_again = state.toggle_bookmark("Rust", "https://rust-lang.org/");
        assert!(!added_again);
        assert!(!state.is_bookmarked("https://rust-lang.org/"));
    }

    #[test]
    fn test_toggle_shield_for_host_and_persistence_roundtrip() {
        let temp_path =
            std::env::temp_dir().join(format!("velo_state_test_{}.json", std::process::id()));
        let _ = std::fs::remove_file(&temp_path);

        let mut state = BrowserState::default();
        assert!(state.is_shield_enabled_for_url("https://Example.com/page"));

        let enabled_after_disable = state.toggle_shield_for_host("Example.com");
        assert!(!enabled_after_disable);
        assert!(!state.is_shield_enabled_for_url("https://sub.example.com/page"));

        state.toggle_bookmark("Example", "https://example.com/");
        state.save_to(&temp_path).expect("save state");

        let loaded = BrowserState::load_from(&temp_path);
        assert!(!loaded.is_shield_enabled_for_url("https://example.com/"));
        assert!(loaded.is_bookmarked("https://example.com/"));

        let _ = std::fs::remove_file(&temp_path);
    }

    #[test]
    fn test_history_recording_dedup_and_auto_delete_policies() {
        let mut state = BrowserState::default();
        assert!(!state.record_history("velo://newtab", "New Tab", 1_000_000));
        assert!(state.record_history("https://example.com/a", "Page A", 1_000_000));
        assert!(state.record_history("https://example.com/b", "Page B", 1_000_100));
        // Re-visiting Page A moves it to the top without duplicating
        assert!(state.record_history("https://example.com/a", "Page A Updated", 1_000_200));
        assert_eq!(state.history.len(), 2);
        assert_eq!(state.history[0].url, "https://example.com/a");
        assert_eq!(state.history[0].title, "Page A Updated");

        // 24h auto-delete prunes entries older than 86400s
        state.set_history_auto_delete(HistoryAutoDelete::After24Hours, 1_086_550);
        assert_eq!(state.history.len(), 1);
        assert_eq!(state.history[0].url, "https://example.com/a");

        // Delete single item & clear
        assert!(state.delete_history_entry("https://example.com/a"));
        assert!(state.history.is_empty());

        // OnExit auto-delete clears all entries
        state.record_history("https://rust-lang.org/", "Rust", 2_000_000);
        state.set_history_auto_delete(HistoryAutoDelete::OnExit, 2_000_000);
        assert!(state.apply_exit_auto_delete(2_000_010));
        assert!(state.history.is_empty());
    }

    #[test]
    fn test_download_upsert_clear_and_restart_normalization() {
        let temp_path =
            std::env::temp_dir().join(format!("velo_dl_test_{}.json", std::process::id()));
        let _ = std::fs::remove_file(&temp_path);

        let mut state = BrowserState::default();
        state.upsert_download(DownloadEntry {
            id: 10,
            filename: "installer.exe".to_string(),
            url: "https://example.com/installer.exe".to_string(),
            path: "C:\\Downloads\\installer.exe".to_string(),
            state: DownloadState::InProgress,
            bytes_received: 512,
            total_bytes: 1024,
            speed_bytes_per_sec: 256,
            can_resume: true,
            error: None,
            started_at_unix: 1000,
        });
        state.upsert_download(DownloadEntry {
            id: 11,
            filename: "readme.pdf".to_string(),
            url: "https://example.com/readme.pdf".to_string(),
            path: "C:\\Downloads\\readme.pdf".to_string(),
            state: DownloadState::Completed,
            bytes_received: 2048,
            total_bytes: 2048,
            speed_bytes_per_sec: 0,
            can_resume: false,
            error: None,
            started_at_unix: 1005,
        });
        state.save_to(&temp_path).expect("save downloads");

        let mut loaded = BrowserState::load_from(&temp_path);
        assert_eq!(loaded.downloads.len(), 2);
        // Stale active download from crashed/closed session must become Interrupted & non-resumable
        let stale = loaded.downloads.iter().find(|d| d.id == 10).unwrap();
        assert_eq!(stale.state, DownloadState::Interrupted);
        assert!(!stale.can_resume);
        assert!(loaded.clear_finished_downloads());
        assert!(loaded.downloads.is_empty());

        let dl_dir = std::env::temp_dir().join(format!("tpt_dl_dir_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dl_dir);
        std::fs::create_dir_all(&dl_dir).unwrap();
        state.set_download_dir(Some(dl_dir.to_string_lossy().to_string()));
        assert!(state.download_dir.is_some());

        let first = BrowserState::resolve_unique_download_path(&dl_dir, "../../evil:file?.zip").unwrap();
        assert_eq!(first.file_name().unwrap().to_string_lossy(), "evil_file_.zip");
        std::fs::write(&first, b"test").unwrap();
        let second = BrowserState::resolve_unique_download_path(&dl_dir, "../../evil:file?.zip").unwrap();
        assert_eq!(second.file_name().unwrap().to_string_lossy(), "evil_file_ (1).zip");

        state.set_download_dir(None);
        assert!(state.download_dir.is_none());
        let _ = std::fs::remove_dir_all(&dl_dir);
        let _ = std::fs::remove_file(&temp_path);
    }

    #[test]
    fn test_corrupt_state_backup_and_saved_tabs_preserve_pinned() {
        let dir = std::env::temp_dir().join(format!("tpt_corrupt_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("state.json");
        let corrupt_path = dir.join("state.json.corrupt");

        std::fs::write(&state_path, "{broken json").unwrap();
        let recovered = BrowserState::load_from(&state_path);
        assert_eq!(recovered.bookmarks, BrowserState::default().bookmarks);
        assert_eq!(std::fs::read_to_string(&corrupt_path).unwrap(), "{broken json");

        let mut st = BrowserState::default();
        st.saved_tabs = vec![
            SavedTab {
                url: "https://example.com/a".to_string(),
                title: "A".to_string(),
                pinned: true,
            },
            SavedTab {
                url: "velo://newtab".to_string(),
                title: "New Tab".to_string(),
                pinned: false,
            },
        ];
        st.save_to(&state_path).unwrap();
        let reloaded = BrowserState::load_from(&state_path);
        let tabs = reloaded.load_tabs();
        assert_eq!(tabs.len(), 1);
        assert_eq!(tabs[0].url, "https://example.com/a");
        assert_eq!(tabs[0].title, "A");
        assert!(tabs[0].pinned);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_resolve_unique_download_path_excluding_skips_reserved_and_set_saved_tabs_dedups() {
        let dl_dir = std::env::temp_dir().join(format!("tpt_reserved_dl_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dl_dir);
        std::fs::create_dir_all(&dl_dir).unwrap();

        let reserved = dl_dir.join("report.pdf");
        let reserved_set: HashSet<PathBuf> = [reserved].into_iter().collect();
        let next = BrowserState::resolve_unique_download_path_excluding(
            &dl_dir,
            "report.pdf",
            &reserved_set,
        )
        .unwrap();
        assert_eq!(next.file_name().unwrap().to_string_lossy(), "report (1).pdf");
        let _ = std::fs::remove_dir_all(&dl_dir);

        let mut tm = crate::tab_manager::TabStateMachine::new();
        let _ = tm.new_tab("https://example.com/two");
        let mut st = BrowserState::default();
        assert!(st.set_saved_tabs(tm.tabs()));
        assert!(!st.set_saved_tabs(tm.tabs()));
    }

    #[test]
    fn test_mark_downloads_canceled_updates_only_target_active_or_resumable_entries() {
        let mut st = BrowserState::default();
        st.downloads = vec![
            DownloadEntry {
                id: 1,
                filename: "a.zip".to_string(),
                url: "https://example.com/a.zip".to_string(),
                path: "a.zip".to_string(),
                state: DownloadState::InProgress,
                bytes_received: 50,
                total_bytes: 100,
                speed_bytes_per_sec: 10,
                can_resume: true,
                error: None,
                started_at_unix: 1,
            },
            DownloadEntry {
                id: 2,
                filename: "b.zip".to_string(),
                url: "https://example.com/b.zip".to_string(),
                path: "b.zip".to_string(),
                state: DownloadState::Completed,
                bytes_received: 100,
                total_bytes: 100,
                speed_bytes_per_sec: 0,
                can_resume: false,
                error: None,
                started_at_unix: 2,
            },
            DownloadEntry {
                id: 3,
                filename: "c.zip".to_string(),
                url: "https://example.com/c.zip".to_string(),
                path: "c.zip".to_string(),
                state: DownloadState::Interrupted,
                bytes_received: 20,
                total_bytes: 100,
                speed_bytes_per_sec: 0,
                can_resume: true,
                error: Some("Interrupted".to_string()),
                started_at_unix: 3,
            },
            DownloadEntry {
                id: 4,
                filename: "other_win.zip".to_string(),
                url: "https://example.com/other_win.zip".to_string(),
                path: "other_win.zip".to_string(),
                state: DownloadState::InProgress,
                bytes_received: 10,
                total_bytes: 100,
                speed_bytes_per_sec: 5,
                can_resume: false,
                error: None,
                started_at_unix: 4,
            },
        ];

        assert!(st.mark_downloads_canceled(&[1, 2, 3]));
        assert_eq!(st.downloads[0].state, DownloadState::Canceled);
        assert_eq!(st.downloads[0].speed_bytes_per_sec, 0);
        assert!(!st.downloads[0].can_resume);
        assert_eq!(st.downloads[1].state, DownloadState::Completed);
        assert_eq!(st.downloads[2].state, DownloadState::Interrupted);
        assert!(!st.downloads[2].can_resume);
        assert_eq!(st.downloads[3].state, DownloadState::InProgress);
        assert!(!st.mark_downloads_canceled(&[1, 2, 3]));
    }

    #[test]
    fn test_bookmark_legacy_migration_folders_move_and_visibility() {
        let dir = std::env::temp_dir().join(format!("tpt_bm_mig_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("state.json");

        std::fs::write(
            &state_path,
            r#"{
                "bookmarks": [
                    {"title": "Rust", "url": "https://rust-lang.org/"},
                    {"title": "Bad", "url": "javascript:alert(1)"}
                ],
                "disabled_shield_hosts": [],
                "saved_tabs": []
            }"#,
        )
        .unwrap();

        let mut st = BrowserState::load_from(&state_path);
        assert_eq!(st.bookmark_bar_visibility, BookmarkBarVisibility::Always);
        assert_eq!(st.bookmarks.len(), 1);
        assert!(st.is_bookmarked("https://rust-lang.org/"));
        let rust_id = match &st.bookmarks[0] {
            BookmarkNode::Link {
                id,
                title,
                url,
                favicon_data_url,
                icon_only,
            } => {
                assert_ne!(*id, 0);
                assert_eq!(title, "Rust");
                assert_eq!(url, "https://rust-lang.org/");
                assert!(favicon_data_url.is_none());
                assert!(!icon_only);
                *id
            }
            _ => panic!("expected migrated link node"),
        };

        assert!(!st.update_bookmark_favicon("https://rust-lang.org/", "data:image/svg+xml,<svg/>"));
        let valid_png = "data:image/png;base64,iVBORw0KGgo=";
        assert!(st.update_bookmark_favicon("https://rust-lang.org/", valid_png));
        assert!(!st.update_bookmark_favicon("https://rust-lang.org/", valid_png));

        let folder_id = st.add_folder("Dev Tools");
        let other_folder_id = st.add_folder("Reading");
        assert!(folder_id != 0 && other_folder_id != 0 && folder_id != other_folder_id);

        assert!(st.toggle_bookmark_icon_only(rust_id));
        assert!(st.edit_bookmark_node(
            rust_id,
            "Rust Lang",
            Some("https://www.rust-lang.org/learn")
        ));
        assert!(st.is_bookmarked("https://www.rust-lang.org/learn"));

        assert!(st.move_bookmark_node(rust_id, Some(folder_id), Some(99)));
        assert_eq!(
            st.folder_urls(folder_id),
            vec!["https://www.rust-lang.org/learn".to_string()]
        );

        // Folders cannot be nested inside another folder.
        assert!(!st.move_bookmark_node(other_folder_id, Some(folder_id), Some(0)));
        assert!(!st.move_bookmark_node(folder_id, Some(folder_id), Some(0)));

        // Reordering at root and adding inside a folder without duplicate URLs.
        assert!(st.add_bookmark_in_folder(
            "Docs.rs",
            "https://docs.rs/",
            Some(valid_png),
            Some(folder_id),
        ));
        assert!(!st.add_bookmark_in_folder("Docs Dup", "https://docs.rs/", None, None));
        assert_eq!(st.folder_urls(folder_id).len(), 2);

        // Move item out of folder to root index 0, then delete folder.
        assert!(st.move_bookmark_node(rust_id, None, Some(0)));
        assert_eq!(st.folder_urls(folder_id), vec!["https://docs.rs/".to_string()]);
        assert!(st.delete_bookmark_node(folder_id));
        assert!(!st.is_bookmarked("https://docs.rs/"));

        assert!(st.set_bookmark_bar_visibility(BookmarkBarVisibility::OnlyOnNewTabs));
        assert_eq!(st.toggle_bookmark_bar_visibility(), BookmarkBarVisibility::Always);
        assert_eq!(st.toggle_bookmark_bar_visibility(), BookmarkBarVisibility::Never);
        assert_eq!(st.toggle_bookmark_bar_visibility(), BookmarkBarVisibility::Always);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_site_permissions_defaults_and_origin_normalization() {
        assert_eq!(
            normalize_permission_origin("https://Meet.Google.COM/abc-def?authuser=0"),
            Some("https://meet.google.com".to_string())
        );
        assert_eq!(
            normalize_permission_origin("localhost:3000"),
            Some("https://localhost:3000".to_string())
        );
        assert_eq!(normalize_permission_origin("javascript:alert(1)"), None);

        let mut st = BrowserState::default();
        assert_eq!(
            st.effective_permission("https://meet.google.com/room", SitePermissionKind::Camera),
            PermissionDecision::Ask
        );
        assert!(st.set_default_permission(SitePermissionKind::Notifications, PermissionDecision::Block));
        assert_eq!(
            st.effective_permission("https://news.example.com/", SitePermissionKind::Notifications),
            PermissionDecision::Block
        );

        assert!(st.set_site_permission(
            "https://news.example.com/article",
            SitePermissionKind::Notifications,
            PermissionDecision::Allow,
            1000
        ));
        assert_eq!(
            st.effective_permission("https://news.example.com/other", SitePermissionKind::Notifications),
            PermissionDecision::Allow
        );

        // Setting back to Ask removes the per-site override and falls back to default.
        assert!(st.set_site_permission(
            "https://news.example.com/",
            SitePermissionKind::Notifications,
            PermissionDecision::Ask,
            1001
        ));
        assert_eq!(
            st.effective_permission("https://news.example.com/", SitePermissionKind::Notifications),
            PermissionDecision::Block
        );

        let json = serde_json::to_string(&st).unwrap();
        let restored: BrowserState = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.tracking_prevention, TrackingPreventionLevel::Balanced);
        assert!(!restored.clear_cookies_on_exit);
        assert_eq!(
            restored.effective_permission("https://news.example.com/", SitePermissionKind::Notifications),
            PermissionDecision::Block
        );
    }

    #[test]
    fn test_visual_search_settings_defaults_migration_and_roundtrip() {
        let mut st = BrowserState::default();
        assert_eq!(st.visual_search_provider, VisualSearchProvider::GoogleLens);
        assert!(st.visual_search_hover_enabled);

        assert!(!st.set_visual_search_provider(VisualSearchProvider::GoogleLens));
        assert!(st.set_visual_search_provider(VisualSearchProvider::Bing));
        assert_eq!(st.visual_search_provider, VisualSearchProvider::Bing);

        assert!(!st.set_visual_search_hover_enabled(true));
        assert!(st.set_visual_search_hover_enabled(false));
        assert!(!st.visual_search_hover_enabled);

        let json = serde_json::to_string(&st).unwrap();
        let restored: BrowserState = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.visual_search_provider, VisualSearchProvider::Bing);
        assert!(!restored.visual_search_hover_enabled);

        // Legacy state JSON without visual_search_* fields must default to GoogleLens + hover true.
        let legacy_json = r#"{
            "bookmarks": [],
            "disabled_shield_hosts": [],
            "saved_tabs": []
        }"#;
        let legacy: BrowserState = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy.visual_search_provider, VisualSearchProvider::GoogleLens);
        assert!(legacy.visual_search_hover_enabled);
    }
}
