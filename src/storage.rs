use std::collections::{BTreeMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::adblock::ShieldEngine;
use crate::url_cleaner::{extract_host, is_http_or_https};

const MAX_HISTORY_ENTRIES: usize = 500;
const MAX_DOWNLOAD_ENTRIES: usize = 200;
const MAX_CREDENTIAL_ENTRIES: usize = 2000;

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

fn default_saved_tab_volume() -> u8 {
    100
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedTab {
    pub url: String,
    pub title: String,
    pub pinned: bool,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub group_id: Option<u64>,
    #[serde(default = "default_saved_tab_volume")]
    pub volume: u8,
    #[serde(default)]
    pub muted: bool,
    #[serde(default)]
    pub favicon_data_url: Option<String>,
}

pub fn download_part_path(dest: &Path) -> PathBuf {
    let mut os = dest.as_os_str().to_os_string();
    os.push(".tptpart");
    PathBuf::from(os)
}

pub fn download_crdownload_path(dest: &Path) -> PathBuf {
    let mut os = dest.as_os_str().to_os_string();
    os.push(".crdownload");
    PathBuf::from(os)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedTabGroup {
    pub id: u64,
    pub name: String,
    pub color: String,
    #[serde(default)]
    pub collapsed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedCredential {
    pub id: u64,
    pub origin: String,
    pub username: String,
    pub password_enc: String,
    pub created_at: u64,
    pub updated_at: u64,
}

pub const MAX_NEWTAB_BG_BYTES: usize = 10 * 1024 * 1024;
const MAX_NEWTAB_GREETING_CHARS: usize = 48;
const MAX_NEWTAB_NOTES_CHARS: usize = 8_000;
const MAX_NEWTAB_TODOS: usize = 50;
const MAX_NEWTAB_TODO_CHARS: usize = 160;

pub const NEWTAB_BLOCK_DEFAULTS: &[(&str, bool)] = &[
    ("brand", true),
    ("clock", false),
    ("search", true),
    ("recent_tabs", true),
    ("bookmarks", false),
    ("stats", false),
    ("notes", false),
    ("todo", false),
];

const NEWTAB_BG_PRESETS: &[&str] = &[
    "none", "aurora", "sunset", "forest", "ocean", "midnight", "custom",
];

fn default_bg_preset() -> String {
    "none".to_string()
}

fn default_bg_dim() -> u8 {
    35
}

pub const MAX_NEWTAB_BG_GALLERY: usize = 12;

fn default_bg_pos() -> u8 {
    50
}

fn default_bg_zoom() -> u16 {
    100
}

fn default_bg_volume() -> u8 {
    50
}

fn default_recent_tabs_count() -> u8 {
    8
}

fn default_newtab_blocks() -> Vec<NewTabBlockConfig> {
    NEWTAB_BLOCK_DEFAULTS
        .iter()
        .map(|&(id, visible)| NewTabBlockConfig {
            id: id.to_string(),
            visible,
            x_pct: None,
            y_pct: None,
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewTabBlockConfig {
    pub id: String,
    pub visible: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x_pct: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y_pct: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewTabTodoItem {
    pub id: u64,
    pub text: String,
    #[serde(default)]
    pub done: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewTabConfig {
    #[serde(default = "default_bg_preset")]
    pub bg_preset: String,
    #[serde(default)]
    pub bg_image_file: Option<String>,
    #[serde(default)]
    pub bg_gallery: Vec<String>,
    #[serde(default = "default_bg_pos")]
    pub bg_pos_x: u8,
    #[serde(default = "default_bg_pos")]
    pub bg_pos_y: u8,
    #[serde(default = "default_bg_zoom")]
    pub bg_zoom: u16,
    #[serde(default = "default_bg_dim")]
    pub bg_dim: u8,
    #[serde(default)]
    pub bg_blur: u8,
    #[serde(default)]
    pub bg_sound: bool,
    #[serde(default = "default_bg_volume")]
    pub bg_volume: u8,
    #[serde(default)]
    pub clock_24h: bool,
    #[serde(default)]
    pub greeting_name: String,
    #[serde(default = "default_newtab_blocks")]
    pub blocks: Vec<NewTabBlockConfig>,
    #[serde(default)]
    pub notes_text: String,
    #[serde(default)]
    pub todos: Vec<NewTabTodoItem>,
    #[serde(default = "default_recent_tabs_count")]
    pub recent_tabs_count: u8,
    #[serde(default)]
    pub dismissed_recent_urls: Vec<String>,
}

impl Default for NewTabConfig {
    fn default() -> Self {
        Self {
            bg_preset: default_bg_preset(),
            bg_image_file: None,
            bg_gallery: Vec::new(),
            bg_pos_x: 50,
            bg_pos_y: 50,
            bg_zoom: 100,
            bg_dim: default_bg_dim(),
            bg_blur: 0,
            bg_sound: false,
            bg_volume: default_bg_volume(),
            clock_24h: false,
            greeting_name: String::new(),
            blocks: default_newtab_blocks(),
            notes_text: String::new(),
            todos: Vec::new(),
            recent_tabs_count: default_recent_tabs_count(),
            dismissed_recent_urls: Vec::new(),
        }
    }
}

impl NewTabConfig {
    pub fn sanitized(&self, preserve_bg_file: Option<String>) -> Self {
        let mut bg_preset = self.bg_preset.trim().to_ascii_lowercase();
        if !NEWTAB_BG_PRESETS.contains(&bg_preset.as_str()) {
            bg_preset = default_bg_preset();
        }
        let bg_image_file = preserve_bg_file.filter(|f| is_safe_single_segment_filename(f));
        if bg_preset == "custom" && bg_image_file.is_none() {
            bg_preset = default_bg_preset();
        }
        let greeting_name: String = self
            .greeting_name
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_NEWTAB_GREETING_CHARS)
            .collect();
        let notes_text: String = self.notes_text.chars().take(MAX_NEWTAB_NOTES_CHARS).collect();

        let mut seen = HashSet::new();
        let mut blocks = Vec::with_capacity(NEWTAB_BLOCK_DEFAULTS.len());
        for b in &self.blocks {
            let id = b.id.trim().to_ascii_lowercase();
            if NEWTAB_BLOCK_DEFAULTS.iter().any(|&(k, _)| k == id) && seen.insert(id.clone()) {
                let (x_pct, y_pct) = match (b.x_pct, b.y_pct) {
                    (Some(x), Some(y)) => (Some(x.min(1000)), Some(y.min(1000))),
                    _ => (None, None),
                };
                blocks.push(NewTabBlockConfig {
                    id,
                    visible: b.visible,
                    x_pct,
                    y_pct,
                });
            }
        }
        for &(id, visible) in NEWTAB_BLOCK_DEFAULTS {
            if seen.insert(id.to_string()) {
                blocks.push(NewTabBlockConfig {
                    id: id.to_string(),
                    visible,
                    x_pct: None,
                    y_pct: None,
                });
            }
        }

        let mut seen_todos = HashSet::new();
        let mut todos = Vec::with_capacity(self.todos.len().min(MAX_NEWTAB_TODOS));
        for item in &self.todos {
            if todos.len() >= MAX_NEWTAB_TODOS {
                break;
            }
            let text: String = item
                .text
                .chars()
                .filter(|c| !c.is_control())
                .take(MAX_NEWTAB_TODO_CHARS)
                .collect();
            let trimmed = text.trim();
            if trimmed.is_empty() || !seen_todos.insert(item.id) {
                continue;
            }
            todos.push(NewTabTodoItem {
                id: item.id,
                text: trimmed.to_string(),
                done: item.done,
            });
        }

        let mut seen_bg = HashSet::new();
        let bg_gallery: Vec<String> = self
            .bg_gallery
            .iter()
            .filter(|f| is_safe_single_segment_filename(f) && seen_bg.insert(f.as_str()))
            .take(MAX_NEWTAB_BG_GALLERY)
            .cloned()
            .collect();
        let mut seen_dismissed = HashSet::new();
        let dismissed_recent_urls: Vec<String> = self
            .dismissed_recent_urls
            .iter()
            .map(|u| u.trim().to_string())
            .filter(|u| is_http_or_https(u) && seen_dismissed.insert(u.clone()))
            .take(100)
            .collect();

        Self {
            bg_preset,
            bg_image_file,
            bg_gallery,
            bg_pos_x: self.bg_pos_x.min(100),
            bg_pos_y: self.bg_pos_y.min(100),
            bg_zoom: self.bg_zoom.clamp(100, 300),
            bg_dim: self.bg_dim.min(100),
            bg_blur: self.bg_blur.min(24),
            bg_sound: self.bg_sound,
            bg_volume: self.bg_volume.min(100),
            clock_24h: self.clock_24h,
            greeting_name: greeting_name.trim().to_string(),
            blocks,
            notes_text,
            todos,
            recent_tabs_count: self.recent_tabs_count.clamp(1, 16),
            dismissed_recent_urls,
        }
    }

    pub fn is_block_visible(&self, id: &str) -> bool {
        self.blocks
            .iter()
            .find(|b| b.id == id)
            .map(|b| b.visible)
            .unwrap_or_else(|| {
                NEWTAB_BLOCK_DEFAULTS
                    .iter()
                    .find(|&&(k, _)| k == id)
                    .is_some_and(|&(_, v)| v)
            })
    }

    pub fn set_block_visible(&mut self, id: &str, visible: bool) -> bool {
        if let Some(b) = self.blocks.iter_mut().find(|b| b.id == id) {
            if b.visible == visible {
                return false;
            }
            b.visible = visible;
            return true;
        }
        false
    }
}

fn is_safe_single_segment_filename(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.chars().any(|c| c.is_control())
}

fn detect_image_mime_and_ext(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(("image/png", "png"))
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(("image/jpeg", "jpg"))
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some(("image/webp", "webp"))
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some(("image/gif", "gif"))
    } else if bytes.len() >= 14
        && bytes.starts_with(b"BM")
        && bytes[6..10] == [0, 0, 0, 0]
        && u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) >= 14
    {
        Some(("image/bmp", "bmp"))
    } else if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        Some(("video/mp4", "mp4"))
    } else if bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        Some(("video/webm", "webm"))
    } else {
        None
    }
}

fn default_split_ratio() -> f64 {
    0.5
}

pub fn normalize_credential_origin(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = parsed.host_str()?.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let formatted_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host
    };
    match parsed.port() {
        Some(p) => Some(format!("{scheme}://{formatted_host}:{p}")),
        None => Some(format!("{scheme}://{formatted_host}")),
    }
}

pub fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(triple >> 18) & 0x3f] as char);
        out.push(TABLE[(triple >> 12) & 0x3f] as char);
        out.push(if chunk.len() > 1 { TABLE[(triple >> 6) & 0x3f] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[triple & 0x3f] as char } else { '=' });
    }
    out
}

pub fn b64_decode(input: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return None;
    }
    let val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for (idx, chunk) in clean.as_chunks::<4>().0.iter().enumerate() {
        let is_last = (idx + 1) * 4 == clean.len();
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let pad_c = chunk[2] == b'=';
        let pad_d = chunk[3] == b'=';
        if ((pad_c || pad_d) && !is_last) || (pad_c && !pad_d) {
            return None;
        }
        let c = if pad_c { 0 } else { val(chunk[2])? };
        let d = if pad_d { 0 } else { val(chunk[3])? };
        let triple = (a << 18) | (b << 12) | (c << 6) | d;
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

#[cfg(target_os = "windows")]
fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
}

#[cfg(target_os = "windows")]
struct DpapiLocalMem(*mut u8, usize);

#[cfg(target_os = "windows")]
impl Drop for DpapiLocalMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                zeroize_bytes(std::slice::from_raw_parts_mut(self.0, self.1));
                let _ = windows::Win32::Foundation::LocalFree(Some(
                    windows::Win32::Foundation::HLOCAL(self.0.cast()),
                ));
            }
        }
    }
}

#[cfg(target_os = "windows")]
pub fn dpapi_encrypt(plain: &[u8]) -> Result<String, String> {
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let cb_data = u32::try_from(plain.len())
        .map_err(|_| "DPAPI input exceeds maximum size".to_string())?;
    let mut input = plain.to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: cb_data,
        pbData: input.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB::default();
    let res = unsafe {
        CryptProtectData(
            &in_blob,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    zeroize_bytes(&mut input);
    res.map_err(|e| format!("DPAPI encrypt failed: {e}"))?;
    let _guard = DpapiLocalMem(out_blob.pbData, out_blob.cbData as usize);
    if out_blob.cbData == 0 {
        return Ok(String::new());
    }
    if out_blob.pbData.is_null() {
        return Err("DPAPI encrypt returned null buffer".to_string());
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    Ok(b64_encode(slice))
}

#[cfg(target_os = "windows")]
pub fn dpapi_decrypt(encoded: &str) -> Result<Vec<u8>, String> {
    use windows::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let mut cipher = b64_decode(encoded).ok_or_else(|| "Invalid encrypted blob".to_string())?;
    let cb_data = u32::try_from(cipher.len())
        .map_err(|_| "DPAPI ciphertext exceeds maximum size".to_string())?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: cb_data,
        pbData: if cipher.is_empty() {
            std::ptr::null_mut()
        } else {
            cipher.as_mut_ptr()
        },
    };
    let mut out_blob = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptUnprotectData(
            &in_blob,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    }
    .map_err(|e| format!("DPAPI decrypt failed: {e}"))?;
    let _guard = DpapiLocalMem(out_blob.pbData, out_blob.cbData as usize);
    if out_blob.cbData == 0 {
        return Ok(Vec::new());
    }
    if out_blob.pbData.is_null() {
        return Err("DPAPI decrypt returned null buffer".to_string());
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    Ok(slice.to_vec())
}

#[cfg(not(target_os = "windows"))]
pub fn dpapi_encrypt(_plain: &[u8]) -> Result<String, String> {
    Err("Credential encryption is unavailable on this platform".to_string())
}

#[cfg(not(target_os = "windows"))]
pub fn dpapi_decrypt(_encoded: &str) -> Result<Vec<u8>, String> {
    Err("Credential decryption is unavailable on this platform".to_string())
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
pub enum FingerprintProtection {
    Off,
    #[default]
    Scramble,
    Resist,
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
    if trimmed.contains("://") {
        normalize_credential_origin(trimmed)
    } else {
        normalize_credential_origin(&format!("https://{trimmed}"))
    }
}

fn default_true() -> bool {
    true
}

fn default_zoom_percent() -> u16 {
    100
}

fn default_idle_hibernate_minutes() -> u32 {
    15
}

fn migrate_and_clamp_idle_hibernate(state: &mut BrowserState) {
    state.idle_hibernate_minutes = state.idle_hibernate_minutes.min(1440);
    if state.idle_hibernate_custom_seconds == 0 {
        if state.idle_hibernate_minutes == 0 {
            state.idle_hibernate_mode = IdleHibernateMode::Off;
            state.idle_hibernate_custom_seconds = 300;
        } else if state.idle_hibernate_mode == IdleHibernateMode::Custom {
            state.idle_hibernate_custom_seconds = state
                .idle_hibernate_minutes
                .saturating_mul(60)
                .clamp(10, 86400);
        } else {
            state.idle_hibernate_custom_seconds = 300;
        }
    } else {
        state.idle_hibernate_custom_seconds = state.idle_hibernate_custom_seconds.clamp(10, 86400);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdleHibernateMode {
    Off,
    Moderate,
    #[default]
    #[serde(alias = "auto")]
    Balanced,
    #[serde(alias = "seconds30")]
    Maximum,
    #[serde(alias = "minutes")]
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AccentColor {
    #[default]
    Sky,
    Cobalt,
    Indigo,
    Violet,
    Teal,
    Emerald,
    Rose,
    Coral,
    Amber,
    Slate,
}

impl AccentColor {
    pub fn hex(self) -> &'static str {
        match self {
            Self::Sky => "#38bdf8",
            Self::Cobalt => "#60a5fa",
            Self::Indigo => "#818cf8",
            Self::Violet => "#a78bfa",
            Self::Teal => "#2dd4bf",
            Self::Emerald => "#34d399",
            Self::Rose => "#fb7185",
            Self::Coral => "#fb923c",
            Self::Amber => "#fbbf24",
            Self::Slate => "#e6e6e6",
        }
    }

    pub fn hex_for_theme(self, theme: BrowserTheme) -> &'static str {
        if theme == BrowserTheme::Light {
            match self {
                Self::Sky => "#0284c7",
                Self::Cobalt => "#2563eb",
                Self::Indigo => "#4f46e5",
                Self::Violet => "#7c3aed",
                Self::Teal => "#0d9488",
                Self::Emerald => "#059669",
                Self::Rose => "#e11d48",
                Self::Coral => "#ea580c",
                Self::Amber => "#d97706",
                Self::Slate => "#1f1f1f",
            }
        } else {
            self.hex()
        }
    }

    pub fn is_tinted(self) -> bool {
        self != Self::Slate
    }

    pub fn from_rgb(r: u8, g: u8, b: u8) -> Self {
        let max = r.max(g).max(b);
        let min = r.min(g).min(b);
        let delta = max - min;
        if delta < 28 {
            return Self::Slate;
        }
        let rf = r as f32;
        let gf = g as f32;
        let bf = b as f32;
        let df = delta as f32;
        let mut hue = if max == r {
            60.0 * (((gf - bf) / df) % 6.0)
        } else if max == g {
            60.0 * (((bf - rf) / df) + 2.0)
        } else {
            60.0 * (((rf - gf) / df) + 4.0)
        };
        if hue < 0.0 {
            hue += 360.0;
        }
        match hue as u16 {
            0..=14 | 315..=360 => Self::Rose,
            15..=34 => Self::Coral,
            35..=65 => Self::Amber,
            66..=164 => Self::Emerald,
            165..=186 => Self::Teal,
            187..=203 => Self::Sky,
            204..=226 => Self::Cobalt,
            227..=248 => Self::Indigo,
            _ => Self::Violet,
        }
    }
}

pub fn sanitize_hex_color(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() == 7
        && trimmed.starts_with('#')
        && trimmed[1..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

fn parse_rgb_hex(hex: &str) -> Option<(u8, u8, u8)> {
    let clean = hex.strip_prefix('#')?;
    if clean.len() != 6 {
        return None;
    }
    let r = u8::from_str_radix(&clean[0..2], 16).ok()?;
    let g = u8::from_str_radix(&clean[2..4], 16).ok()?;
    let b = u8::from_str_radix(&clean[4..6], 16).ok()?;
    Some((r, g, b))
}

fn mix_rgb(a: (u8, u8, u8), b: (u8, u8, u8), t: f32) -> (u8, u8, u8) {
    let mix = |x: u8, y: u8| -> u8 {
        ((x as f32) * (1.0 - t) + (y as f32) * t)
            .round()
            .clamp(0.0, 255.0) as u8
    };
    (mix(a.0, b.0), mix(a.1, b.1), mix(a.2, b.2))
}

fn relative_luminance(r: u8, g: u8, b: u8) -> f32 {
    let lin = |c: u8| -> f32 {
        let s = c as f32 / 255.0;
        if s <= 0.03928 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
}

#[cfg(windows)]
fn read_hkcu_dword(subkey: &str, value_name: &str) -> Option<u32> {
    use windows::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let value_w: Vec<u16> = value_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut data: u32 = 0;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            windows::core::PCWSTR(subkey_w.as_ptr()),
            windows::core::PCWSTR(value_w.as_ptr()),
            RRF_RT_REG_DWORD,
            None,
            Some(&mut data as *mut u32 as *mut std::ffi::c_void),
            Some(&mut size),
        )
    };
    if status.is_ok() {
        Some(data)
    } else {
        None
    }
}

pub fn detect_device_theme() -> BrowserTheme {
    #[cfg(windows)]
    {
        if read_hkcu_dword(
            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            "AppsUseLightTheme",
        ) == Some(1)
        {
            return BrowserTheme::Light;
        }
    }
    BrowserTheme::Default
}

pub fn detect_device_accent() -> AccentColor {
    #[cfg(windows)]
    {
        // DWM AccentColor is stored as 0xAABBGGRR (little-endian ABGR).
        if let Some(abgr) = read_hkcu_dword(r"Software\Microsoft\Windows\DWM", "AccentColor") {
            let r = (abgr & 0xFF) as u8;
            let g = ((abgr >> 8) & 0xFF) as u8;
            let b = ((abgr >> 16) & 0xFF) as u8;
            return AccentColor::from_rgb(r, g, b);
        }
        // Fallback: ColorizationColor is stored as 0xAARRGGBB.
        if let Some(argb) = read_hkcu_dword(r"Software\Microsoft\Windows\DWM", "ColorizationColor")
        {
            let r = ((argb >> 16) & 0xFF) as u8;
            let g = ((argb >> 8) & 0xFF) as u8;
            let b = (argb & 0xFF) as u8;
            return AccentColor::from_rgb(r, g, b);
        }
    }
    AccentColor::default()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BrowserTheme {
    #[default]
    Default,
    Midnight,
    Nord,
    Catppuccin,
    Light,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ToolbarLayout {
    #[default]
    Classic,
    Centered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SearchEngine {
    #[default]
    Google,
    DuckDuckGo,
    Brave,
    Startpage,
    Kagi,
    Bing,
}

impl SearchEngine {
    pub fn label(self) -> &'static str {
        match self {
            Self::Google => "Google",
            Self::DuckDuckGo => "DuckDuckGo",
            Self::Brave => "Brave Search",
            Self::Startpage => "Startpage",
            Self::Kagi => "Kagi",
            Self::Bing => "Bing",
        }
    }

    pub fn search_url_prefix(self) -> &'static str {
        match self {
            Self::Google => "https://www.google.com/search?q=",
            Self::DuckDuckGo => "https://duckduckgo.com/?q=",
            Self::Brave => "https://search.brave.com/search?q=",
            Self::Startpage => "https://www.startpage.com/sp/search?query=",
            Self::Kagi => "https://kagi.com/search?q=",
            Self::Bing => "https://www.bing.com/search?q=",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredExtensionSource {
    pub path: String,
    #[serde(default)]
    pub managed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserState {
    #[serde(default, deserialize_with = "deserialize_bookmarks")]
    pub bookmarks: Vec<BookmarkNode>,
    #[serde(default)]
    pub bookmark_bar_visibility: BookmarkBarVisibility,
    #[serde(default)]
    pub disabled_shield_hosts: HashSet<String>,
    #[serde(default)]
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
    pub extension_sources: BTreeMap<String, StoredExtensionSource>,
    #[serde(default)]
    pub accent_color: AccentColor,
    #[serde(default)]
    pub custom_accent_hex: Option<String>,
    #[serde(default)]
    pub search_engine: SearchEngine,
    #[serde(default = "default_true")]
    pub restore_session_on_startup: bool,
    #[serde(default = "default_true")]
    pub tab_hover_preview_enabled: bool,
    #[serde(default = "default_zoom_percent")]
    pub default_zoom_percent: u16,
    #[serde(default = "default_idle_hibernate_minutes")]
    pub idle_hibernate_minutes: u32,
    #[serde(default)]
    pub idle_hibernate_mode: IdleHibernateMode,
    #[serde(default)]
    pub idle_hibernate_custom_seconds: u32,
    #[serde(default = "default_true")]
    pub strip_tracking_params: bool,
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
    #[serde(default = "default_true")]
    pub auto_update_on_exit: bool,
    #[serde(default)]
    pub shortcut_overrides: BTreeMap<String, String>,
    #[serde(default)]
    pub vpn: crate::vpn::VpnConfig,
    #[serde(default)]
    pub vpn_addon_enabled: bool,
    #[serde(default = "default_split_ratio")]
    pub split_ratio: f64,
    #[serde(default)]
    pub vertical_tabs: bool,
    #[serde(default)]
    pub vertical_tabs_collapsed: bool,
    #[serde(default)]
    pub force_dark_mode: bool,
    #[serde(default)]
    pub https_only_mode: bool,
    #[serde(default = "default_true")]
    pub block_local_network: bool,
    #[serde(default = "default_true")]
    pub smartscreen_protection: bool,
    #[serde(default = "default_true")]
    pub vpn_sync_timezone: bool,
    #[serde(default)]
    pub homepage_url: Option<String>,
    #[serde(default = "default_true")]
    pub offer_save_passwords: bool,
    #[serde(default)]
    pub send_dnt: bool,
    #[serde(default)]
    pub ask_download_location: bool,
    #[serde(default)]
    pub per_site_zoom: BTreeMap<String, u16>,
    #[serde(default)]
    pub force_dark_excluded_hosts: HashSet<String>,
    #[serde(default = "default_true")]
    pub block_popups: bool,
    #[serde(default = "default_true")]
    pub show_newtab_recent_tabs: bool,
    #[serde(default)]
    pub newtab: NewTabConfig,
    #[serde(default)]
    pub allowed_popup_hosts: HashSet<String>,
    #[serde(default)]
    pub allowed_local_network_hosts: HashSet<String>,
    #[serde(default)]
    pub saved_tab_groups: Vec<SavedTabGroup>,
    #[serde(default)]
    pub credentials: Vec<SavedCredential>,
}

impl Default for BrowserState {
    fn default() -> Self {
        Self {
            bookmarks: Vec::new(),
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
            extension_sources: BTreeMap::new(),
            accent_color: AccentColor::Sky,
            custom_accent_hex: None,
            search_engine: SearchEngine::Google,
            restore_session_on_startup: true,
            tab_hover_preview_enabled: true,
            default_zoom_percent: 100,
            idle_hibernate_minutes: 15,
            idle_hibernate_mode: IdleHibernateMode::Balanced,
            idle_hibernate_custom_seconds: 300,
            strip_tracking_params: true,
            fingerprint_protection: FingerprintProtection::Scramble,
            theme: BrowserTheme::Default,
            toolbar_layout: ToolbarLayout::Classic,
            compact_tabs: false,
            collapse_tabs: false,
            minimal_url: false,
            preferred_language: None,
            auto_update_on_exit: true,
            shortcut_overrides: BTreeMap::new(),
            vpn: crate::vpn::VpnConfig::default(),
            vpn_addon_enabled: false,
            split_ratio: 0.5,
            vertical_tabs: false,
            vertical_tabs_collapsed: false,
            force_dark_mode: false,
            https_only_mode: false,
            block_local_network: true,
            smartscreen_protection: true,
            vpn_sync_timezone: true,
            homepage_url: None,
            offer_save_passwords: true,
            send_dnt: false,
            ask_download_location: false,
            per_site_zoom: BTreeMap::new(),
            force_dark_excluded_hosts: HashSet::new(),
            block_popups: true,
            show_newtab_recent_tabs: true,
            newtab: NewTabConfig::default(),
            allowed_popup_hosts: HashSet::new(),
            allowed_local_network_hosts: HashSet::new(),
            saved_tab_groups: Vec::new(),
            credentials: Vec::new(),
        }
    }
}

impl BrowserState {
    pub fn normalize_homepage_url(raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("velo://newtab") {
            return None;
        }
        if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return None;
        }
        let candidate = if trimmed.contains("://") {
            trimmed.to_string()
        } else if trimmed.contains('.') && !trimmed.contains(':') {
            format!("https://{trimmed}")
        } else {
            return None;
        };
        if candidate.len() > 2048 {
            return None;
        }
        let parsed = url::Url::parse(&candidate).ok()?;
        if matches!(parsed.scheme(), "http" | "https")
            && parsed
                .host_str()
                .is_some_and(|h| !h.trim_matches('.').is_empty() && !h.contains(".."))
        {
            Some(candidate)
        } else {
            None
        }
    }

    pub fn effective_accent_hex(&self) -> String {
        if let Some(ref custom) = self.custom_accent_hex {
            if let Some(clean) = sanitize_hex_color(custom) {
                if let Some((r, g, b)) = parse_rgb_hex(&clean) {
                    let lum = relative_luminance(r, g, b);
                    if self.theme == BrowserTheme::Light && lum > 0.55 {
                        let (nr, ng, nb) = mix_rgb((r, g, b), (15, 23, 42), 0.25);
                        return format!("#{nr:02x}{ng:02x}{nb:02x}");
                    } else if self.theme != BrowserTheme::Light && lum < 0.14 {
                        let (nr, ng, nb) = mix_rgb((r, g, b), (248, 250, 252), 0.35);
                        return format!("#{nr:02x}{ng:02x}{nb:02x}");
                    }
                }
                return clean;
            }
        }
        self.accent_color.hex_for_theme(self.theme).to_string()
    }

    pub fn accent_tint_hex(&self) -> Option<String> {
        if let Some(ref custom) = self.custom_accent_hex {
            if let Some(clean) = sanitize_hex_color(custom) {
                return Some(clean);
            }
        }
        self.accent_color
            .is_tinted()
            .then(|| self.accent_color.hex().to_string())
    }

    pub fn reset_preferences_to_defaults(&mut self) {
        let defaults = Self::default();
        self.theme = defaults.theme;
        self.accent_color = defaults.accent_color;
        self.custom_accent_hex = defaults.custom_accent_hex;
        self.force_dark_mode = defaults.force_dark_mode;
        self.toolbar_layout = defaults.toolbar_layout;
        self.compact_tabs = defaults.compact_tabs;
        self.collapse_tabs = defaults.collapse_tabs;
        self.preferred_language = defaults.preferred_language;
        self.auto_update_on_exit = defaults.auto_update_on_exit;
        self.minimal_url = defaults.minimal_url;
        self.bookmark_bar_visibility = defaults.bookmark_bar_visibility;
        self.tab_hover_preview_enabled = defaults.tab_hover_preview_enabled;
        self.search_engine = defaults.search_engine;
        self.restore_session_on_startup = defaults.restore_session_on_startup;
        self.homepage_url = defaults.homepage_url;
        self.default_zoom_percent = defaults.default_zoom_percent;
        self.idle_hibernate_minutes = defaults.idle_hibernate_minutes;
        self.idle_hibernate_mode = defaults.idle_hibernate_mode;
        self.idle_hibernate_custom_seconds = defaults.idle_hibernate_custom_seconds;
        self.vertical_tabs = defaults.vertical_tabs;
        self.vertical_tabs_collapsed = defaults.vertical_tabs_collapsed;
        self.split_ratio = defaults.split_ratio;
        self.offer_save_passwords = defaults.offer_save_passwords;
        self.tracking_prevention = defaults.tracking_prevention;
        self.fingerprint_protection = defaults.fingerprint_protection;
        self.strip_tracking_params = defaults.strip_tracking_params;
        self.https_only_mode = defaults.https_only_mode;
        self.block_local_network = defaults.block_local_network;
        self.smartscreen_protection = defaults.smartscreen_protection;
        self.vpn_sync_timezone = defaults.vpn_sync_timezone;
        self.vpn_addon_enabled = defaults.vpn_addon_enabled;
        self.vpn.enabled = false;
        self.send_dnt = defaults.send_dnt;
        self.yt_nonstop_enabled = defaults.yt_nonstop_enabled;
        self.clear_cookies_on_exit = defaults.clear_cookies_on_exit;
        self.history_auto_delete = defaults.history_auto_delete;
        self.ask_download_location = defaults.ask_download_location;
        self.per_site_zoom = defaults.per_site_zoom;
        self.force_dark_excluded_hosts = defaults.force_dark_excluded_hosts;
        self.block_popups = defaults.block_popups;
        self.show_newtab_recent_tabs = defaults.show_newtab_recent_tabs;
        self.newtab.bg_preset = defaults.newtab.bg_preset;
        self.newtab.bg_image_file = None;
        self.newtab.bg_pos_x = defaults.newtab.bg_pos_x;
        self.newtab.bg_pos_y = defaults.newtab.bg_pos_y;
        self.newtab.bg_zoom = defaults.newtab.bg_zoom;
        self.newtab.bg_dim = defaults.newtab.bg_dim;
        self.newtab.bg_blur = defaults.newtab.bg_blur;
        self.newtab.bg_sound = defaults.newtab.bg_sound;
        self.newtab.bg_volume = defaults.newtab.bg_volume;
        self.newtab.clock_24h = defaults.newtab.clock_24h;
        self.newtab.greeting_name = defaults.newtab.greeting_name;
        self.newtab.recent_tabs_count = defaults.newtab.recent_tabs_count;
        self.newtab.dismissed_recent_urls = defaults.newtab.dismissed_recent_urls;
        self.newtab.blocks = defaults.newtab.blocks;
        self.allowed_popup_hosts = defaults.allowed_popup_hosts;
        self.allowed_local_network_hosts = defaults.allowed_local_network_hosts;
        self.shortcut_overrides = defaults.shortcut_overrides;
    }
}

impl BrowserState {
    pub fn sanitize_preferred_language(raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 32 {
            return None;
        }
        if !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return None;
        }
        Some(trimmed.replace('_', "-"))
    }

    pub fn newtab_bg_dir(profile_dir: &Path) -> PathBuf {
        profile_dir.join("newtab_bg")
    }

    pub fn resolve_newtab_bg_url(profile_dir: &Path, filename: &str) -> Option<String> {
        if !is_safe_single_segment_filename(filename) {
            return None;
        }
        let bg_dir = Self::newtab_bg_dir(profile_dir);
        let target = bg_dir.join(filename);
        if target.is_file() {
            return Some(format!("https://tpt-bg.local/{filename}"));
        }
        let legacy = profile_dir.join(filename);
        if legacy.is_file() {
            let _ = std::fs::create_dir_all(&bg_dir);
            if std::fs::copy(&legacy, &target).is_ok() {
                let _ = std::fs::remove_file(&legacy);
                return Some(format!("https://tpt-bg.local/{filename}"));
            }
        }
        None
    }

    pub fn install_newtab_background(
        profile_dir: &Path,
        src_path: &Path,
    ) -> Result<String, String> {
        static BG_INSTALL_SEQ: AtomicU64 = AtomicU64::new(0);
        let meta = std::fs::metadata(src_path).map_err(|e| format!("Cannot read media: {e}"))?;
        if meta.len() as usize > MAX_NEWTAB_BG_BYTES {
            return Err("Background media must be 10 MB or smaller.".to_string());
        }
        let bytes = std::fs::read(src_path).map_err(|e| format!("Cannot read media: {e}"))?;
        if bytes.len() > MAX_NEWTAB_BG_BYTES {
            return Err("Background media must be 10 MB or smaller.".to_string());
        }
        let Some((_mime, ext)) = detect_image_mime_and_ext(&bytes) else {
            return Err(
                "Unsupported media format. Use PNG, JPEG, WebP, GIF, BMP, MP4, or WebM."
                    .to_string(),
            );
        };
        let _ = std::fs::create_dir_all(profile_dir);
        let bg_dir = Self::newtab_bg_dir(profile_dir);
        let _ = std::fs::create_dir_all(&bg_dir);
        let seq = BG_INSTALL_SEQ.fetch_add(1, Ordering::Relaxed);
        let filename = format!("newtab_bg_{}_{seq}.{ext}", Self::now_unix());
        let dest = bg_dir.join(&filename);
        let tmp = bg_dir.join(format!("{filename}.{}.tmp", std::process::id()));
        std::fs::write(&tmp, &bytes).map_err(|e| format!("Cannot save background: {e}"))?;
        if let Err(e) = std::fs::rename(&tmp, &dest) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("Cannot save background: {e}"));
        }
        Ok(filename)
    }

    pub fn remove_newtab_background_file(profile_dir: &Path, filename: Option<&str>) {
        if let Some(name) = filename {
            if is_safe_single_segment_filename(name) {
                let _ = std::fs::remove_file(Self::newtab_bg_dir(profile_dir).join(name));
                let _ = std::fs::remove_file(profile_dir.join(name));
            }
        }
    }

    pub fn credentials_for_origin(&self, origin: &str) -> Vec<&SavedCredential> {
        let Some(norm) = normalize_credential_origin(origin) else {
            return Vec::new();
        };
        self.credentials
            .iter()
            .filter(|c| c.origin == norm)
            .collect()
    }

    pub fn upsert_credential(
        &mut self,
        id: Option<u64>,
        origin: &str,
        username: &str,
        password: &str,
        now_unix: u64,
    ) -> Result<u64, String> {
        let norm_origin =
            normalize_credential_origin(origin).ok_or_else(|| "Invalid HTTP/HTTPS origin".to_string())?;
        let clean_user: String = username
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .trim()
            .chars()
            .take(512)
            .collect();
        if password.is_empty() {
            return Err("Password cannot be empty".to_string());
        }
        let enc = dpapi_encrypt(password.as_bytes())?;
        if let Some(target_id) = id {
            if let Some(existing) = self.credentials.iter_mut().find(|c| c.id == target_id) {
                existing.origin = norm_origin;
                existing.username = clean_user;
                existing.password_enc = enc;
                existing.updated_at = now_unix;
                return Ok(target_id);
            }
        }
        if let Some(existing) = self
            .credentials
            .iter_mut()
            .find(|c| c.origin == norm_origin && c.username == clean_user)
        {
            existing.password_enc = enc;
            existing.updated_at = now_unix;
            return Ok(existing.id);
        }
        if self.credentials.len() >= MAX_CREDENTIAL_ENTRIES {
            return Err("Credential storage limit reached".to_string());
        }
        let next_id = self
            .credentials
            .iter()
            .map(|c| c.id)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        self.credentials.push(SavedCredential {
            id: next_id,
            origin: norm_origin,
            username: clean_user,
            password_enc: enc,
            created_at: now_unix,
            updated_at: now_unix,
        });
        Ok(next_id)
    }

    pub fn delete_credential(&mut self, id: u64) -> bool {
        let before = self.credentials.len();
        self.credentials.retain(|c| c.id != id);
        self.credentials.len() != before
    }

    pub fn decrypt_credential(&self, id: u64) -> Result<String, String> {
        let cred = self
            .credentials
            .iter()
            .find(|c| c.id == id)
            .ok_or_else(|| "Credential not found".to_string())?;
        let bytes = dpapi_decrypt(&cred.password_enc)?;
        String::from_utf8(bytes).map_err(|_| "Corrupt credential encoding".to_string())
    }

    pub fn export_credentials_csv(&self) -> (String, usize) {
        let mut out = String::from("name,url,username,password\r\n");
        let mut skipped = 0usize;
        for cred in &self.credentials {
            let Ok(bytes) = dpapi_decrypt(&cred.password_enc) else {
                skipped += 1;
                continue;
            };
            let Ok(password) = String::from_utf8(bytes) else {
                skipped += 1;
                continue;
            };
            let host = extract_host(&cred.origin).unwrap_or_else(|| cred.origin.clone());
            out.push_str(&csv_escape_field(&host));
            out.push(',');
            out.push_str(&csv_escape_field(&cred.origin));
            out.push(',');
            out.push_str(&csv_escape_field(&cred.username));
            out.push(',');
            out.push_str(&csv_escape_field(&password));
            out.push_str("\r\n");
        }
        (out, skipped)
    }

    pub fn import_credentials_csv(&mut self, csv: &str, now_unix: u64) -> (usize, usize) {
        let csv = csv.trim_start_matches('\u{feff}');
        let rows = parse_rfc4180_csv(csv);
        let Some(header) = rows.first() else {
            return (0, 0);
        };
        let mut url_idx = None;
        let mut user_idx = None;
        let mut pass_idx = None;
        for (i, col) in header.iter().enumerate() {
            let key = col.trim_start_matches('\u{feff}').trim().to_ascii_lowercase();
            match key.as_str() {
                "url" | "origin" | "hostname" | "website" if url_idx.is_none() => url_idx = Some(i),
                "username" | "user" | "email" | "login" if user_idx.is_none() => user_idx = Some(i),
                "password" | "pass" if pass_idx.is_none() => pass_idx = Some(i),
                _ => {}
            }
        }
        let (Some(ui), Some(pi)) = (url_idx, pass_idx) else {
            return (0, 0);
        };
        let mut imported = 0usize;
        let mut failed = 0usize;
        for row in rows.iter().skip(1) {
            let url = row.get(ui).map(|s| s.as_str()).unwrap_or("");
            let user = user_idx.and_then(|i| row.get(i)).map(|s| s.as_str()).unwrap_or("");
            let pass = row.get(pi).map(|s| s.as_str()).unwrap_or("");
            if url.trim().is_empty() && pass.is_empty() {
                continue;
            }
            if !url.trim().is_empty()
                && !pass.is_empty()
                && self.upsert_credential(None, url, user, pass, now_unix).is_ok()
            {
                imported += 1;
            } else {
                failed += 1;
            }
        }
        (imported, failed)
    }
}

fn csv_escape_field(raw: &str) -> String {
    if raw.contains([',', '"', '\r', '\n']) {
        let mut s = String::with_capacity(raw.len() + 2);
        s.push('"');
        for ch in raw.chars() {
            if ch == '"' {
                s.push('"');
            }
            s.push(ch);
        }
        s.push('"');
        s
    } else {
        raw.to_string()
    }
}

fn parse_rfc4180_csv(input: &str) -> Vec<Vec<String>> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(ch);
            }
        } else {
            match ch {
                '"' if field.is_empty() => in_quotes = true,
                ',' => {
                    row.push(std::mem::take(&mut field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(std::mem::take(&mut field));
                    if row.iter().any(|c| !c.is_empty()) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    if row.iter().any(|c| !c.is_empty()) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                _ => field.push(ch),
            }
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        if row.iter().any(|c| !c.is_empty()) {
            rows.push(row);
        }
    }
    rows
}

fn escape_html_text(raw: &str) -> String {
    let mut s = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => s.push_str("&amp;"),
            '<' => s.push_str("&lt;"),
            '>' => s.push_str("&gt;"),
            _ => s.push(ch),
        }
    }
    s
}

fn escape_html_attr(raw: &str) -> String {
    escape_html_text(raw)
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn decode_html_entities(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx + 1..];
        let mut decoded = None;
        if let Some(semi_idx) = after_amp.find(';').filter(|&i| i > 0 && i <= 10) {
            let entity = &after_amp[..semi_idx];
            let ch = if let Some(num_str) = entity.strip_prefix('#') {
                let code = if let Some(hex) = num_str
                    .strip_prefix('x')
                    .or_else(|| num_str.strip_prefix('X'))
                {
                    u32::from_str_radix(hex, 16).ok()
                } else {
                    num_str.parse::<u32>().ok()
                };
                code.filter(|&c| c != 0).and_then(char::from_u32)
            } else if entity.eq_ignore_ascii_case("quot") {
                Some('"')
            } else if entity.eq_ignore_ascii_case("apos") {
                Some('\'')
            } else if entity.eq_ignore_ascii_case("lt") {
                Some('<')
            } else if entity.eq_ignore_ascii_case("gt") {
                Some('>')
            } else if entity.eq_ignore_ascii_case("amp") {
                Some('&')
            } else if entity.eq_ignore_ascii_case("nbsp") {
                Some(' ')
            } else {
                None
            };
            if let Some(c) = ch {
                decoded = Some((c, semi_idx + 1));
            }
        }
        if let Some((c, advance)) = decoded {
            out.push(c);
            rest = &after_amp[advance..];
        } else {
            out.push('&');
            rest = after_amp;
        }
    }
    out.push_str(rest);
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileMeta {
    pub id: String,
    pub name: String,
    pub color_hex: String,
    #[serde(default)]
    pub google_email: Option<String>,
    #[serde(default)]
    pub google_name: Option<String>,
    #[serde(default)]
    pub google_avatar_url: Option<String>,
    #[serde(default)]
    pub google_is_pro: bool,
}

impl Default for ProfileMeta {
    fn default() -> Self {
        Self {
            id: "default".to_string(),
            name: "Personal".to_string(),
            color_hex: "#38bdf8".to_string(),
            google_email: None,
            google_name: None,
            google_avatar_url: None,
            google_is_pro: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfilesRegistry {
    pub active_profile_id: String,
    pub profiles: Vec<ProfileMeta>,
}

impl Default for ProfilesRegistry {
    fn default() -> Self {
        Self {
            active_profile_id: "default".to_string(),
            profiles: vec![ProfileMeta::default()],
        }
    }
}

const PROFILE_PALETTE: &[&str] = &[
    "#38bdf8", "#818cf8", "#34d399", "#fb7185", "#fbbf24", "#a78bfa",
];

impl ProfilesRegistry {
    pub fn file_path() -> PathBuf {
        BrowserState::app_data_dir().join("profiles.json")
    }

    pub fn load() -> Self {
        Self::load_from(&Self::file_path())
    }

    pub fn load_from(path: &Path) -> Self {
        let mut reg = match std::fs::read_to_string(path) {
            Ok(raw) => match serde_json::from_str::<Self>(&raw) {
                Ok(parsed) => parsed,
                Err(_) => {
                    let _ = std::fs::copy(path, path.with_extension("json.corrupt"));
                    Self::default()
                }
            },
            Err(_) => {
                if path.exists() {
                    let _ = std::fs::copy(path, path.with_extension("json.corrupt"));
                }
                Self::default()
            }
        };
        if reg.profiles.is_empty() || !reg.profiles.iter().any(|p| p.id == "default") {
            reg.profiles.insert(0, ProfileMeta::default());
        }
        if !reg.profiles.iter().any(|p| p.id == reg.active_profile_id) {
            reg.active_profile_id = "default".to_string();
        }
        reg
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        let json = serde_json::to_string(self)?;
        save_json_to(path, &json)
    }

    pub fn save(&self) -> std::io::Result<()> {
        self.save_to(&Self::file_path())
    }

    pub fn get(&self, id: &str) -> Option<&ProfileMeta> {
        self.profiles.iter().find(|p| p.id == id)
    }

    pub fn active(&self) -> ProfileMeta {
        self.get(&self.active_profile_id)
            .cloned()
            .or_else(|| self.profiles.first().cloned())
            .unwrap_or_default()
    }

    pub fn create_profile(&mut self, name: &str, color_hex: Option<&str>) -> ProfileMeta {
        let mut n = self.profiles.len() + 1;
        let id = loop {
            let candidate = format!("profile_{n}");
            if !self.profiles.iter().any(|p| p.id == candidate) {
                break candidate;
            }
            n += 1;
        };
        let clean_name = {
            let t: String = name.chars().filter(|c| !c.is_control()).collect();
            let t = t.trim();
            if t.is_empty() {
                format!("Profile {n}")
            } else {
                t.chars().take(40).collect()
            }
        };
        let color = color_hex
            .map(str::trim)
            .filter(|c| c.starts_with('#') && c.len() == 7 && c[1..].bytes().all(|b| b.is_ascii_hexdigit()))
            .map(str::to_string)
            .unwrap_or_else(|| PROFILE_PALETTE[(self.profiles.len()) % PROFILE_PALETTE.len()].to_string());
        let meta = ProfileMeta {
            id,
            name: clean_name,
            color_hex: color,
            google_email: None,
            google_name: None,
            google_avatar_url: None,
            google_is_pro: false,
        };
        self.profiles.push(meta.clone());
        meta
    }

    pub fn rename_profile(&mut self, id: &str, name: &str) -> bool {
        let clean: String = name
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .trim()
            .chars()
            .take(40)
            .collect();
        if clean.is_empty() {
            return false;
        }
        let Some(p) = self.profiles.iter_mut().find(|p| p.id == id) else {
            return false;
        };
        if p.name == clean {
            return false;
        }
        p.name = clean;
        true
    }

    pub fn delete_profile(&mut self, id: &str) -> bool {
        if id == "default" || sanitize_profile_id(id) == "default" {
            return false;
        }
        let before = self.profiles.len();
        self.profiles.retain(|p| p.id != id);
        if self.profiles.len() == before {
            return false;
        }
        if self.active_profile_id == id {
            self.active_profile_id = "default".to_string();
        }
        let dir = BrowserState::profile_root_dir_for(id);
        let profiles_root = BrowserState::app_data_dir().join("profiles");
        if dir != BrowserState::app_data_dir() && dir.starts_with(&profiles_root) && dir.exists() {
            static NEXT_DEL_SEQ: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(1);
            let seq = NEXT_DEL_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let deleting =
                dir.with_file_name(format!(".deleting-{id}-{}-{seq}", std::process::id()));
            let target = if std::fs::rename(&dir, &deleting).is_ok() {
                deleting
            } else {
                dir
            };
            let _ = std::thread::Builder::new()
                .name("tpt-del-prof".into())
                .spawn(move || {
                    let _ = std::fs::remove_dir_all(target);
                });
        }
        true
    }

    pub fn set_google_account(
        &mut self,
        id: &str,
        email: &str,
        display_name: Option<&str>,
        avatar_url: Option<&str>,
        is_pro: bool,
    ) -> bool {
        let email: String = email
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .trim()
            .chars()
            .take(254)
            .collect();
        if email.is_empty() || !email.contains('@') || email.chars().any(char::is_whitespace) {
            return false;
        }
        let Some(p) = self.profiles.iter_mut().find(|p| p.id == id) else {
            return false;
        };
        let same_email = p.google_email.as_deref() == Some(email.as_str());
        let parsed_name = display_name
            .map(|s| s.chars().filter(|c| !c.is_control()).collect::<String>())
            .map(|s| s.trim().chars().take(50).collect::<String>())
            .filter(|s| !s.is_empty());
        let parsed_avatar = avatar_url
            .map(str::trim)
            .filter(|s| {
                s.starts_with("https://")
                    && s.len() <= 2048
                    && !s.chars().any(|c| c.is_control() || c.is_whitespace())
            })
            .map(str::to_string);
        let next_name = if same_email {
            parsed_name.or_else(|| p.google_name.clone())
        } else {
            parsed_name
        };
        let next_avatar = if same_email {
            parsed_avatar.or_else(|| p.google_avatar_url.clone())
        } else {
            parsed_avatar
        };
        let next_is_pro = if same_email {
            p.google_is_pro || is_pro
        } else {
            is_pro
        };
        let changed = !same_email
            || p.google_name != next_name
            || p.google_avatar_url != next_avatar
            || p.google_is_pro != next_is_pro;
        if !changed {
            return false;
        }
        if p.name == "Personal" || p.name.starts_with("Profile ") {
            if let Some(ref gn) = next_name {
                p.name = gn.clone();
            }
        }
        p.google_email = Some(email);
        p.google_name = next_name;
        p.google_avatar_url = next_avatar;
        p.google_is_pro = next_is_pro;
        true
    }

    pub fn clear_google_account(&mut self, id: &str) -> bool {
        let Some(p) = self.profiles.iter_mut().find(|p| p.id == id) else {
            return false;
        };
        if p.google_email.is_none()
            && p.google_name.is_none()
            && p.google_avatar_url.is_none()
            && !p.google_is_pro
        {
            return false;
        }
        p.google_email = None;
        p.google_name = None;
        p.google_avatar_url = None;
        p.google_is_pro = false;
        true
    }
}

pub fn is_windows_reserved_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim();
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

pub fn sanitize_profile_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("default") {
        return "default".to_string();
    }
    let clean: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(32)
        .collect();
    if clean.is_empty()
        || clean.eq_ignore_ascii_case("default")
        || is_windows_reserved_device_name(&clean)
    {
        "default".to_string()
    } else {
        clean
    }
}

impl BrowserState {
    pub fn app_data_dir() -> PathBuf {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        base.join("TptBrowser")
    }

    pub fn profile_root_dir_for(profile_id: &str) -> PathBuf {
        let id = sanitize_profile_id(profile_id);
        if id == "default" {
            Self::app_data_dir()
        } else {
            Self::app_data_dir().join("profiles").join(id)
        }
    }

    pub fn profile_dir_for(profile_id: &str) -> PathBuf {
        Self::profile_root_dir_for(profile_id).join("profile")
    }

    pub fn profile_dir() -> PathBuf {
        Self::profile_dir_for("default")
    }

    pub fn extensions_dir() -> PathBuf {
        Self::app_data_dir().join("extensions")
    }

    pub fn filters_dir() -> PathBuf {
        Self::app_data_dir().join("filters")
    }

    pub fn state_file_path_for(profile_id: &str) -> PathBuf {
        Self::profile_root_dir_for(profile_id).join("state.json")
    }

    pub fn state_file_path() -> PathBuf {
        Self::state_file_path_for("default")
    }

    pub fn load_for(profile_id: &str) -> Self {
        let path = Self::state_file_path_for(profile_id);
        let is_first_run = !path.exists();
        let mut state = Self::load_from(&path);
        if is_first_run {
            state.theme = detect_device_theme();
            state.accent_color = detect_device_accent();
        }
        state
    }

    pub fn load() -> Self {
        let path = Self::state_file_path();
        let is_first_run = !path.exists();
        let mut state = Self::load_from(&path);
        if is_first_run {
            state.theme = detect_device_theme();
            state.accent_color = detect_device_accent();
        }
        state
    }

    pub fn load_from(path: &Path) -> Self {
        let Ok(bytes) = std::fs::read(path) else {
            return Self::default();
        };
        let loaded = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|raw| serde_json::from_str::<Self>(raw).ok());
        let Some(mut loaded) = loaded else {
            let corrupt_path = path.with_extension("json.corrupt");
            let _ = std::fs::copy(path, &corrupt_path);
            return Self::default();
        };
        Self::normalize_bookmarks(&mut loaded.bookmarks);
        loaded.history.retain(|h| is_http_or_https(&h.url));
        loaded.prune_expired_history(Self::now_unix());
        loaded.history.truncate(MAX_HISTORY_ENTRIES);
        let migrate_crdownload = |path_str: &str| -> bool {
            if path_str.is_empty() {
                return false;
            }
            let target = Path::new(path_str);
            let part = download_part_path(target);
            if part.exists() {
                return true;
            }
            let cr = download_crdownload_path(target);
            if !cr.exists() {
                return false;
            }
            if std::fs::rename(&cr, &part).is_ok() {
                return true;
            }
            match std::fs::copy(&cr, &part) {
                Ok(_) => {
                    let _ = std::fs::remove_file(&cr);
                    true
                }
                Err(_) => {
                    let _ = std::fs::remove_file(&part);
                    false
                }
            }
        };
        for dl in &mut loaded.downloads {
            if matches!(dl.state, DownloadState::InProgress | DownloadState::Paused) {
                dl.state = DownloadState::Interrupted;
                dl.can_resume = migrate_crdownload(&dl.path);
                dl.speed_bytes_per_sec = 0;
                if dl.error.is_none() {
                    dl.error = Some("Browser closed before download finished".to_string());
                }
            } else if dl.state == DownloadState::Interrupted && dl.can_resume {
                dl.can_resume = migrate_crdownload(&dl.path);
            }
        }
        loaded.downloads.truncate(MAX_DOWNLOAD_ENTRIES);
        loaded.credentials.truncate(MAX_CREDENTIAL_ENTRIES);
        loaded.custom_accent_hex = loaded
            .custom_accent_hex
            .as_deref()
            .and_then(sanitize_hex_color);
        loaded.default_zoom_percent = loaded.default_zoom_percent.clamp(50, 200);
        migrate_and_clamp_idle_hibernate(&mut loaded);
        loaded.split_ratio = if loaded.split_ratio.is_finite() {
            loaded.split_ratio.clamp(0.2, 0.8)
        } else {
            0.5
        };
        loaded.homepage_url = loaded
            .homepage_url
            .as_deref()
            .and_then(Self::normalize_homepage_url);
        loaded.preferred_language = loaded
            .preferred_language
            .as_deref()
            .and_then(Self::sanitize_preferred_language);
        loaded.newtab = loaded
            .newtab
            .sanitized(loaded.newtab.bg_image_file.clone());
        for t in &mut loaded.saved_tabs {
            t.favicon_data_url = sanitize_bookmark_favicon(t.favicon_data_url.as_deref());
        }
        for zoom in loaded.per_site_zoom.values_mut() {
            *zoom = (*zoom).clamp(50, 200);
        }
        loaded.vpn.normalize();
        loaded
    }
}

enum StateWriteMsg {
    Write { path: PathBuf, state: Box<BrowserState> },
    Flush(mpsc::Sender<std::io::Result<()>>),
}

fn save_json_to(path: &Path, json: &str) -> std::io::Result<()> {
    static SAVE_SEQ: AtomicU64 = AtomicU64::new(0);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let seq = SAVE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = path.with_extension(format!("json.{}.{seq}.tmp", std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp_path)?;
        f.write_all(json.as_bytes())?;
        f.sync_all()
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    let mut last_err = None;
    let backoffs_ms = [10u64, 20, 40, 80];
    for attempt in 0..5 {
        match std::fs::rename(&tmp_path, path) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if let Some(&delay) = backoffs_ms.get(attempt) {
                    std::thread::sleep(std::time::Duration::from_millis(delay));
                }
            }
        }
    }
    let _ = std::fs::remove_file(&tmp_path);
    Err(last_err.unwrap_or_else(|| std::io::Error::other("atomic state rename failed")))
}

/// Serializes persistent state snapshots onto a dedicated background writer thread.
pub struct StateWriter {
    sender: Option<mpsc::Sender<StateWriteMsg>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl StateWriter {
    /// Spawns a single background writer thread that coalesces queued writes for the same path.
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel::<StateWriteMsg>();
        match std::thread::Builder::new()
            .name("tpt-state-writer".to_string())
            .spawn(move || Self::worker_loop(rx))
        {
            Ok(handle) => Self {
                sender: Some(tx),
                handle: Some(handle),
            },
            Err(err) => {
                eprintln!("tpt-browser: failed to spawn state writer thread: {err}");
                Self {
                    sender: None,
                    handle: None,
                }
            }
        }
    }

    fn worker_loop(rx: mpsc::Receiver<StateWriteMsg>) {
        let mut pending = VecDeque::new();
        let mut failed_paths: std::collections::HashMap<PathBuf, String> =
            std::collections::HashMap::new();

        while let Ok(first) = rx.recv() {
            pending.push_back(first);
            while let Some(msg) = pending.pop_front() {
                while let Ok(next) = rx.try_recv() {
                    pending.push_back(next);
                }
                match msg {
                    StateWriteMsg::Write { path, mut state } => {
                        while matches!(pending.front(), Some(StateWriteMsg::Write { path: p, .. }) if *p == path)
                        {
                            if let Some(StateWriteMsg::Write { state: newer, .. }) =
                                pending.pop_front()
                            {
                                state = newer;
                            }
                        }
                        match serde_json::to_string(state.as_ref())
                            .map_err(std::io::Error::other)
                            .and_then(|json| save_json_to(&path, &json))
                        {
                            Ok(()) => {
                                failed_paths.remove(&path);
                            }
                            Err(err) => {
                                eprintln!("tpt-browser: state save failed: {err}");
                                failed_paths.insert(path, err.to_string());
                            }
                        }
                    }
                    StateWriteMsg::Flush(ack) => {
                        let res = if failed_paths.is_empty() {
                            Ok(())
                        } else {
                            let summary = failed_paths
                                .drain()
                                .map(|(p, e)| format!("{}: {e}", p.display()))
                                .collect::<Vec<_>>()
                                .join("; ");
                            Err(std::io::Error::other(summary))
                        };
                        let _ = ack.send(res);
                    }
                }
            }
        }
    }

    /// Queues an atomic write to `path` (serializing on the background writer thread, with synchronous fallback).
    pub fn enqueue_state_to(&self, state: &BrowserState, path: PathBuf) -> std::io::Result<()> {
        if let Some(tx) = &self.sender {
            let boxed = Box::new(state.clone());
            match tx.send(StateWriteMsg::Write { path, state: boxed }) {
                Ok(()) => Ok(()),
                Err(mpsc::SendError(StateWriteMsg::Write { path, state })) => {
                    let json = serde_json::to_string(state.as_ref())?;
                    save_json_to(&path, &json)
                }
                Err(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "state writer channel closed",
                )),
            }
        } else {
            let json = serde_json::to_string(state)?;
            save_json_to(&path, &json)
        }
    }

    /// Queues an atomic write of `state` to the default profile `state.json` path.
    pub fn enqueue_state(&self, state: &BrowserState) -> std::io::Result<()> {
        self.enqueue_state_to(state, BrowserState::state_file_path())
    }

    /// Blocks until all previously enqueued writes have finished on the writer thread.
    pub fn flush(&self) -> std::io::Result<()> {
        let Some(tx) = &self.sender else {
            return Ok(());
        };
        let (ack_tx, ack_rx) = mpsc::channel();
        tx.send(StateWriteMsg::Flush(ack_tx)).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "state writer thread stopped",
            )
        })?;
        ack_rx.recv().map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "state writer thread aborted before flush ack",
            )
        })?
    }
}

impl Default for StateWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for StateWriter {
    fn drop(&mut self) {
        drop(self.sender.take());
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Returns the process-wide background state writer shared across browser windows.
pub fn global_state_writer() -> &'static StateWriter {
    static WRITER: OnceLock<StateWriter> = OnceLock::new();
    WRITER.get_or_init(StateWriter::new)
}

impl BrowserState {
    pub fn save(&self) -> std::io::Result<()> {
        self.save_to(&Self::state_file_path())
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        let json = serde_json::to_string(self)?;
        save_json_to(path, &json)
    }

    /// Queues an asynchronous atomic save via the process-wide background writer.
    pub fn save_async(&self) -> std::io::Result<()> {
        global_state_writer().enqueue_state(self)
    }

    /// Queues an asynchronous atomic save for a specific browser profile ID.
    pub fn save_async_for(&self, profile_id: &str) -> std::io::Result<()> {
        global_state_writer().enqueue_state_to(self, Self::state_file_path_for(profile_id))
    }

    /// Waits for all queued asynchronous saves to finish writing to disk.
    pub fn flush_async_saves() -> std::io::Result<()> {
        global_state_writer().flush()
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
        let advance_id = |cur: &mut u64| {
            *cur = if *cur == u64::MAX { 1 } else { *cur + 1 };
        };
        for node in nodes {
            match node {
                BookmarkNode::Link { id, .. } => {
                    if *id == 0 || !seen.insert(*id) {
                        while !seen.insert(*next_id) {
                            advance_id(next_id);
                        }
                        *id = *next_id;
                        advance_id(next_id);
                    }
                }
                BookmarkNode::Folder { id, children, .. } => {
                    if *id == 0 || !seen.insert(*id) {
                        while !seen.insert(*next_id) {
                            advance_id(next_id);
                        }
                        *id = *next_id;
                        advance_id(next_id);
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

    pub fn add_open_pages_folder(
        &mut self,
        folder_title: &str,
        pages: &[(String, String, Option<String>)],
    ) -> bool {
        let mut next_id = self.next_bookmark_id();
        let folder_id = next_id;
        next_id = next_id.saturating_add(1);

        let mut seen_urls = HashSet::new();
        let mut children = Vec::new();
        for (title, raw_url, favicon) in pages {
            let clean_url = raw_url.trim();
            if !is_http_or_https(clean_url) || !seen_urls.insert(clean_url.to_string()) {
                continue;
            }
            let fallback = extract_host(clean_url).unwrap_or_else(|| clean_url.to_string());
            let clean_title = sanitize_bookmark_title(title, &fallback, 120);
            let child_id = next_id;
            next_id = next_id.saturating_add(1);
            children.push(BookmarkNode::Link {
                id: child_id,
                title: clean_title,
                url: clean_url.to_string(),
                favicon_data_url: sanitize_bookmark_favicon(favicon.as_deref()),
                icon_only: false,
            });
        }
        if children.is_empty() {
            return false;
        }
        let clean_folder_title = sanitize_bookmark_title(folder_title, "Open tabs", 80);
        self.bookmarks.push(BookmarkNode::Folder {
            id: folder_id,
            title: clean_folder_title,
            children,
        });
        true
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

    fn sort_bookmark_slice(nodes: &mut [BookmarkNode]) -> bool {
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

    pub fn export_bookmarks_html(&self) -> String {
        fn write_nodes(out: &mut String, nodes: &[BookmarkNode], indent: &str) {
            for node in nodes {
                match node {
                    BookmarkNode::Link { title, url, .. } => {
                        if !is_http_or_https(url.trim()) {
                            continue;
                        }
                        out.push_str(indent);
                        out.push_str("<DT><A HREF=\"");
                        out.push_str(&escape_html_attr(url));
                        out.push_str("\">");
                        out.push_str(&escape_html_text(title));
                        out.push_str("</A>\n");
                    }
                    BookmarkNode::Folder {
                        title, children, ..
                    } => {
                        out.push_str(indent);
                        out.push_str("<DT><H3>");
                        out.push_str(&escape_html_text(title));
                        out.push_str("</H3>\n");
                        out.push_str(indent);
                        out.push_str("<DL><p>\n");
                        let next_indent = format!("{indent}    ");
                        write_nodes(out, children, &next_indent);
                        out.push_str(indent);
                        out.push_str("</DL><p>\n");
                    }
                }
            }
        }

        let mut out = String::from(
            "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n\
             <!-- This is an automatically generated file. -->\n\
             <META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n\
             <TITLE>Bookmarks</TITLE>\n\
             <H1>Bookmarks</H1>\n\
             <DL><p>\n",
        );
        write_nodes(&mut out, &self.bookmarks, "    ");
        out.push_str("</DL><p>\n");
        out
    }

    pub fn import_bookmarks_from_str(&mut self, content: &str) -> usize {
        let trimmed = content.trim_start_matches('\u{feff}').trim();
        if trimmed.starts_with('{') {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
                return self.import_chrome_bookmarks_json(&val);
            }
        }
        self.import_netscape_bookmarks_html(trimmed)
    }

    fn find_or_create_bookmark_folder(&mut self, title: &str, next_id: &mut u64) -> u64 {
        let clean = sanitize_bookmark_title(title, "Imported", 80);
        if let Some(BookmarkNode::Folder { id, .. }) = self.bookmarks.iter().find(|n| {
            matches!(n, BookmarkNode::Folder { title: t, .. } if t.eq_ignore_ascii_case(&clean))
        }) {
            return *id;
        }
        let id = *next_id;
        *next_id = next_id.saturating_add(1);
        self.bookmarks.push(BookmarkNode::Folder {
            id,
            title: clean,
            children: Vec::new(),
        });
        id
    }

    fn collect_bookmark_urls_and_max_id(nodes: &[BookmarkNode], urls: &mut HashSet<String>, max_id: &mut u64) {
        for n in nodes {
            match n {
                BookmarkNode::Link { id, url, .. } => {
                    *max_id = (*max_id).max(*id);
                    urls.insert(url.trim().to_string());
                }
                BookmarkNode::Folder { id, children, .. } => {
                    *max_id = (*max_id).max(*id);
                    Self::collect_bookmark_urls_and_max_id(children, urls, max_id);
                }
            }
        }
    }

    fn insert_imported_bookmark(
        &mut self,
        title: &str,
        url: &str,
        folder_id: Option<u64>,
        seen_urls: &mut HashSet<String>,
        next_id: &mut u64,
    ) -> bool {
        let clean_url = url.trim();
        if !is_http_or_https(clean_url) || !seen_urls.insert(clean_url.to_string()) {
            return false;
        }
        let fallback = extract_host(clean_url).unwrap_or_else(|| clean_url.to_string());
        let label = sanitize_bookmark_title(title, &fallback, 120);
        let id = *next_id;
        *next_id = next_id.saturating_add(1);
        let node = BookmarkNode::Link {
            id,
            title: label,
            url: clean_url.to_string(),
            favicon_data_url: None,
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

    fn import_chrome_bookmarks_json(&mut self, root: &serde_json::Value) -> usize {
        fn walk(
            st: &mut BrowserState,
            node: &serde_json::Value,
            folder_id: Option<u64>,
            skip_root_folder: bool,
            seen_urls: &mut HashSet<String>,
            next_id: &mut u64,
        ) -> usize {
            let mut count = 0usize;
            let node_type = node.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if node_type == "url" {
                if let Some(url) = node.get("url").and_then(|v| v.as_str()) {
                    let title = node.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    if st.insert_imported_bookmark(title, url, folder_id, seen_urls, next_id) {
                        count += 1;
                    }
                }
                return count;
            }
            let target_folder = if node_type == "folder" && !skip_root_folder {
                let name = node.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if name.is_empty() {
                    folder_id
                } else {
                    Some(st.find_or_create_bookmark_folder(name, next_id))
                }
            } else {
                folder_id
            };
            if let Some(children) = node.get("children").and_then(|v| v.as_array()) {
                for child in children {
                    count += walk(st, child, target_folder, false, seen_urls, next_id);
                }
            }
            count
        }

        let mut seen_urls = HashSet::new();
        let mut max_id = 0u64;
        Self::collect_bookmark_urls_and_max_id(&self.bookmarks, &mut seen_urls, &mut max_id);
        let mut next_id = max_id.saturating_add(1);
        let mut total = 0usize;
        if let Some(roots) = root.get("roots").and_then(|v| v.as_object()) {
            for (key, node) in roots {
                let skip_root = key == "bookmark_bar";
                total += walk(self, node, None, skip_root, &mut seen_urls, &mut next_id);
            }
        }
        total
    }

    fn import_netscape_bookmarks_html(&mut self, html: &str) -> usize {
        fn starts_with_tag(lower_slice: &str, tag: &str) -> bool {
            lower_slice.starts_with(tag)
                && lower_slice
                    .as_bytes()
                    .get(tag.len())
                    .is_none_or(|b| b.is_ascii_whitespace() || *b == b'>' || *b == b'/')
        }

        fn find_tag_close(s: &str) -> Option<usize> {
            let mut quote: Option<u8> = None;
            for (idx, b) in s.bytes().enumerate() {
                match quote {
                    Some(q) if b == q => quote = None,
                    Some(_) => {}
                    None if b == b'"' || b == b'\'' => quote = Some(b),
                    None if b == b'>' => return Some(idx),
                    None => {}
                }
            }
            None
        }

        fn find_href_attr(attrs_lower: &str) -> Option<(usize, char)> {
            let bytes = attrs_lower.as_bytes();
            let mut quote: Option<u8> = None;
            let mut i = 2usize; // after "<a"
            while i < bytes.len() {
                let b = bytes[i];
                match quote {
                    Some(q) if b == q => quote = None,
                    Some(_) => {}
                    None if b == b'"' || b == b'\'' => quote = Some(b),
                    None if b.is_ascii_whitespace() => {
                        let tail = &attrs_lower[i + 1..];
                        if tail.starts_with("href=\"") {
                            return Some((i + 7, '"'));
                        }
                        if tail.starts_with("href='") {
                            return Some((i + 7, '\''));
                        }
                    }
                    None => {}
                }
                i += 1;
            }
            None
        }

        let mut seen_urls = HashSet::new();
        let mut max_id = 0u64;
        Self::collect_bookmark_urls_and_max_id(&self.bookmarks, &mut seen_urls, &mut max_id);
        let mut next_id = max_id.saturating_add(1);
        let lower = html.to_ascii_lowercase();
        let mut count = 0usize;
        let mut folder_stack: Vec<Option<u64>> = Vec::new();
        let mut pending_folder: Option<String> = None;
        let mut pos = 0usize;

        while let Some(rel_lt) = lower[pos..].find('<') {
            let lt_pos = pos + rel_lt;
            let rest_lower = &lower[lt_pos..];
            let rest = &html[lt_pos..];

            if starts_with_tag(rest_lower, "</dl") {
                if !folder_stack.is_empty() {
                    folder_stack.pop();
                }
                pos = rest_lower
                    .find('>')
                    .map_or(lt_pos + 4, |gt| lt_pos + gt + 1);
            } else if starts_with_tag(rest_lower, "<h3") {
                if let Some(gt) = find_tag_close(rest_lower) {
                    let after_gt = &rest[gt + 1..];
                    let after_gt_lower = &rest_lower[gt + 1..];
                    if let Some(end_h3) = after_gt_lower.find("</h3>") {
                        let title = decode_html_entities(after_gt[..end_h3].trim());
                        if !title.is_empty() && !title.eq_ignore_ascii_case("bookmarks bar") {
                            pending_folder = Some(title);
                        } else {
                            pending_folder = Some(String::new());
                        }
                        pos = lt_pos + gt + 1 + end_h3 + 5;
                    } else {
                        pos = lt_pos + gt + 1;
                    }
                } else {
                    pos = lt_pos + 3;
                }
            } else if starts_with_tag(rest_lower, "<dl") {
                if let Some(fname) = pending_folder.take() {
                    if fname.is_empty() {
                        folder_stack.push(None);
                    } else {
                        folder_stack.push(Some(self.find_or_create_bookmark_folder(&fname, &mut next_id)));
                    }
                } else {
                    folder_stack.push(folder_stack.last().copied().flatten());
                }
                pos = rest_lower
                    .find('>')
                    .map_or(lt_pos + 3, |gt| lt_pos + gt + 1);
            } else if starts_with_tag(rest_lower, "<a") {
                if let Some(gt) = find_tag_close(rest_lower) {
                    let attrs_lower = &rest_lower[..gt];
                    let attrs = &rest[..gt];
                    let href_match = find_href_attr(attrs_lower);
                    let after_gt = &rest[gt + 1..];
                    let after_gt_lower = &rest_lower[gt + 1..];
                    let mut scan = 0usize;
                    let mut title_end = after_gt.len();
                    let mut next_pos = html.len();
                    while let Some(rel) = after_gt_lower[scan..].find('<') {
                        let idx = scan + rel;
                        let tag_slice = &after_gt_lower[idx..];
                        if starts_with_tag(tag_slice, "</a") {
                            title_end = idx;
                            next_pos = tag_slice
                                .find('>')
                                .map_or(lt_pos + gt + 1 + idx + 3, |g| lt_pos + gt + 1 + idx + g + 1);
                            break;
                        }
                        if starts_with_tag(tag_slice, "</dl")
                            || starts_with_tag(tag_slice, "<dt")
                            || starts_with_tag(tag_slice, "<a")
                            || starts_with_tag(tag_slice, "<dl")
                            || starts_with_tag(tag_slice, "<h3")
                        {
                            title_end = idx;
                            next_pos = lt_pos + gt + 1 + idx;
                            break;
                        }
                        scan = idx + 1;
                    }
                    if let Some((val_start, quote)) = href_match {
                        let after_href = &attrs[val_start..];
                        if let Some(end_q) = after_href.find(quote) {
                            let url = decode_html_entities(after_href[..end_q].trim());
                            let title = decode_html_entities(after_gt[..title_end].trim());
                            let cur_folder = folder_stack.last().copied().flatten();
                            if self.insert_imported_bookmark(&title, &url, cur_folder, &mut seen_urls, &mut next_id) {
                                count += 1;
                            }
                        }
                    }
                    pos = next_pos;
                } else {
                    pos = lt_pos + 2;
                }
            } else {
                pos = lt_pos + 1;
            }
        }
        count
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

    pub fn set_saved_tabs(&mut self, tabs: &[crate::tab_manager::TabInfo], active_tab_id: u64) -> bool {
        let next: Vec<SavedTab> = tabs
            .iter()
            .filter(|t| is_http_or_https(&t.url))
            .map(|t| SavedTab {
                url: t.url.clone(),
                title: t.title.clone(),
                pinned: t.pinned,
                active: t.id == active_tab_id,
                group_id: t.group_id,
                volume: t.volume,
                muted: t.muted,
                favicon_data_url: sanitize_bookmark_favicon(t.favicon_data_url.as_deref()),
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
        let clean: String = title.chars().filter(|c| !c.is_control()).collect();
        let trimmed: String = clean.trim().chars().take(160).collect();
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
                let clean_t: String = title.chars().filter(|c| !c.is_control()).collect();
                if !clean_t.trim().is_empty() && clean_t.trim() != "New Tab" {
                    first.title = label;
                }
                self.prune_expired_history(now_unix);
                self.history.truncate(MAX_HISTORY_ENTRIES);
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
        let clean: String = title.chars().filter(|c| !c.is_control()).collect();
        let trimmed: String = clean.trim().chars().take(160).collect();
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

    pub fn mark_downloads_interrupted_on_close(&mut self, ids: &[u64]) -> bool {
        if ids.is_empty() {
            return false;
        }
        let mut changed = false;
        for d in &mut self.downloads {
            if !ids.contains(&d.id) {
                continue;
            }
            if matches!(d.state, DownloadState::InProgress | DownloadState::Paused) {
                d.state = DownloadState::Interrupted;
                d.speed_bytes_per_sec = 0;
                d.can_resume = !d.path.is_empty() && download_part_path(Path::new(&d.path)).exists();
                if d.error.is_none() {
                    d.error = Some("Browser closed before download finished".to_string());
                }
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

    pub fn default_decision_for_kind(kind: SitePermissionKind) -> PermissionDecision {
        if kind == SitePermissionKind::Autoplay {
            PermissionDecision::Allow
        } else {
            PermissionDecision::Ask
        }
    }

    pub fn set_default_permission(
        &mut self,
        kind: SitePermissionKind,
        decision: PermissionDecision,
    ) -> bool {
        if decision == Self::default_decision_for_kind(kind) {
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
        defaults
            .get(&kind)
            .copied()
            .unwrap_or_else(|| Self::default_decision_for_kind(kind))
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
                decision: defaults
                    .get(&kind)
                    .copied()
                    .unwrap_or_else(|| Self::default_decision_for_kind(kind)),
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
        let mut clean_name = if trimmed.is_empty() {
            "download".to_string()
        } else {
            trimmed.to_string()
        };
        if is_windows_reserved_device_name(&clean_name) {
            clean_name = format!("_{clean_name}");
        }
        if clean_name.chars().count() > 200 {
            let p = Path::new(&clean_name);
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.chars().take(24).collect::<String>());
            let stem: String = p
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("download")
                .chars()
                .take(170)
                .collect();
            clean_name = match ext {
                Some(e) if !e.is_empty() => format!("{stem}.{e}"),
                _ => stem,
            };
        }

        let is_occupied = |p: &Path| {
            p.exists()
                || download_part_path(p).exists()
                || download_crdownload_path(p).exists()
                || reserved_paths.contains(p)
        };
        let candidate = dir.join(&clean_name);
        if !is_occupied(&candidate) {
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
            if !is_occupied(&next_path) {
                return Some(next_path);
            }
        }
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedBrowserProfile {
    pub id: String,
    pub browser: String,
    pub profile_name: String,
    pub has_bookmarks: bool,
    pub has_settings: bool,
    #[serde(skip)]
    pub bookmarks_path: Option<PathBuf>,
    #[serde(skip)]
    pub preferences_path: Option<PathBuf>,
}

fn read_chromium_profile_names(user_data_dir: &Path) -> BTreeMap<String, String> {
    let mut names = BTreeMap::new();
    let local_state = user_data_dir.join("Local State");
    let Ok(meta) = std::fs::metadata(&local_state) else {
        return names;
    };
    if meta.len() > 4 * 1024 * 1024 {
        return names;
    }
    let Ok(raw) = std::fs::read_to_string(&local_state) else {
        return names;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.trim_start_matches('\u{feff}'))
    else {
        return names;
    };
    if let Some(cache) = val
        .get("profile")
        .and_then(|p| p.get("info_cache"))
        .and_then(|c| c.as_object())
    {
        for (dir_name, info) in cache {
            if let Some(display) = info.get("name").and_then(|n| n.as_str()) {
                let clean = display.trim();
                if !clean.is_empty() {
                    names.insert(dir_name.clone(), clean.chars().take(64).collect());
                }
            }
        }
    }
    names
}

pub fn detect_installed_browsers() -> Vec<DetectedBrowserProfile> {
    let local_app_data = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let app_data = std::env::var_os("APPDATA").map(PathBuf::from);
    detect_installed_browsers_in(local_app_data.as_deref(), app_data.as_deref())
}

pub fn detect_installed_browsers_in(
    local_app_data: Option<&Path>,
    app_data: Option<&Path>,
) -> Vec<DetectedBrowserProfile> {
    let mut out = Vec::new();
    let multi_profile_roots = [
        ("chrome", "Google Chrome", r"Google\Chrome\User Data"),
        ("edge", "Microsoft Edge", r"Microsoft\Edge\User Data"),
        ("brave", "Brave", r"BraveSoftware\Brave-Browser\User Data"),
        ("coccoc", "Cốc Cốc", r"CocCoc\Browser\User Data"),
        ("vivaldi", "Vivaldi", r"Vivaldi\User Data"),
        ("chromium", "Chromium", r"Chromium\User Data"),
    ];
    let single_profile_roots = [
        ("opera", "Opera", r"Opera Software\Opera Stable"),
        ("opera_gx", "Opera GX", r"Opera Software\Opera GX Stable"),
    ];

    if let Some(local) = local_app_data {
        for (key, label, rel) in multi_profile_roots {
            let root = local.join(rel);
            if !root.is_dir() {
                continue;
            }
            let display_names = read_chromium_profile_names(&root);
            let mut candidates: Vec<String> = Vec::new();
            if root.join("Default").is_dir() {
                candidates.push("Default".to_string());
            }
            if let Ok(entries) = std::fs::read_dir(&root) {
                let mut numbered: Vec<String> = entries
                    .filter_map(|e| e.ok())
                    .filter(|e| e.path().is_dir())
                    .filter_map(|e| e.file_name().into_string().ok())
                    .filter(|name| name.starts_with("Profile "))
                    .collect();
                numbered.sort();
                candidates.extend(numbered);
            }
            for dir_name in candidates {
                let prof_dir = root.join(&dir_name);
                let bm = prof_dir.join("Bookmarks");
                let prefs = prof_dir.join("Preferences");
                let has_bookmarks = bm.is_file();
                let has_settings = prefs.is_file();
                if !has_bookmarks && !has_settings {
                    continue;
                }
                let profile_name = display_names
                    .get(&dir_name)
                    .cloned()
                    .unwrap_or_else(|| dir_name.clone());
                out.push(DetectedBrowserProfile {
                    id: format!("{key}:{dir_name}"),
                    browser: label.to_string(),
                    profile_name,
                    has_bookmarks,
                    has_settings,
                    bookmarks_path: has_bookmarks.then_some(bm),
                    preferences_path: has_settings.then_some(prefs),
                });
            }
        }
    }

    if let Some(roaming) = app_data {
        for (key, label, rel) in single_profile_roots {
            let prof_dir = roaming.join(rel);
            if !prof_dir.is_dir() {
                continue;
            }
            let bm = prof_dir.join("Bookmarks");
            let prefs = prof_dir.join("Preferences");
            let has_bookmarks = bm.is_file();
            let has_settings = prefs.is_file();
            if !has_bookmarks && !has_settings {
                continue;
            }
            out.push(DetectedBrowserProfile {
                id: format!("{key}:Default"),
                browser: label.to_string(),
                profile_name: "Default".to_string(),
                has_bookmarks,
                has_settings,
                bookmarks_path: has_bookmarks.then_some(bm),
                preferences_path: has_settings.then_some(prefs),
            });
        }
    }

    out
}

impl BrowserState {
    pub fn import_chromium_preferences_str(&mut self, content: &str) -> Vec<&'static str> {
        let mut updated = Vec::new();
        let Ok(val) =
            serde_json::from_str::<serde_json::Value>(content.trim_start_matches('\u{feff}'))
        else {
            return updated;
        };

        if let Some(turl) = val
            .get("default_search_provider_data")
            .and_then(|d| d.get("template_url_data"))
        {
            let short = turl
                .get("short_name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let tmpl = turl
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let mapped = if short.contains("duckduckgo") || tmpl.contains("duckduckgo.com") {
                Some(SearchEngine::DuckDuckGo)
            } else if short.contains("brave") || tmpl.contains("search.brave.com") {
                Some(SearchEngine::Brave)
            } else if short.contains("startpage") || tmpl.contains("startpage.com") {
                Some(SearchEngine::Startpage)
            } else if short.contains("kagi") || tmpl.contains("kagi.com") {
                Some(SearchEngine::Kagi)
            } else if short.contains("bing") || tmpl.contains("bing.com") {
                Some(SearchEngine::Bing)
            } else if short.contains("google") || tmpl.contains("google.") {
                Some(SearchEngine::Google)
            } else {
                None
            };
            if let Some(engine) = mapped {
                if self.search_engine != engine {
                    self.search_engine = engine;
                    updated.push("search engine");
                }
            }
        }

        if val.get("homepage_is_newtabpage").and_then(|v| v.as_bool()) == Some(false) {
            if let Some(raw_hp) = val.get("homepage").and_then(|v| v.as_str()) {
                let hp = raw_hp.trim();
                if !hp.is_empty() && hp.len() <= 2048 {
                    if let Ok(parsed) = url::Url::parse(hp) {
                        if matches!(parsed.scheme(), "http" | "https") {
                            let clean = parsed.to_string();
                            if self.homepage_url.as_deref() != Some(clean.as_str()) {
                                self.homepage_url = Some(clean);
                                updated.push("homepage");
                            }
                        }
                    }
                }
            }
        }

        if let Some(show_bar) = val
            .get("bookmark_bar")
            .and_then(|b| b.get("show_on_all_tabs"))
            .and_then(|v| v.as_bool())
        {
            let next_vis = if show_bar {
                BookmarkBarVisibility::Always
            } else {
                BookmarkBarVisibility::OnlyOnNewTabs
            };
            if self.bookmark_bar_visibility != next_vis {
                self.bookmark_bar_visibility = next_vis;
                updated.push("bookmarks bar");
            }
        }

        if let Some(restore) = val
            .get("session")
            .and_then(|s| s.get("restore_on_startup"))
            .and_then(|v| v.as_u64())
        {
            let next_restore = match restore {
                1 => Some(true),
                5 => Some(false),
                _ => None,
            };
            if let Some(flag) = next_restore {
                if self.restore_session_on_startup != flag {
                    self.restore_session_on_startup = flag;
                    updated.push("startup");
                }
            }
        }

        updated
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

        let st = BrowserState {
            saved_tabs: vec![
                SavedTab {
                    url: "https://example.com/a".to_string(),
                    title: "A".to_string(),
                    pinned: true,
                    active: true,
                    group_id: None,
                    volume: 100,
                    muted: false,
                    favicon_data_url: None,
                },
                SavedTab {
                    url: "velo://newtab".to_string(),
                    title: "New Tab".to_string(),
                    pinned: false,
                    active: false,
                    group_id: None,
                    volume: 100,
                    muted: false,
                    favicon_data_url: None,
                },
            ],
            ..Default::default()
        };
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
        let first_id = tm.active_tab_id();
        tm.update_tab_meta(first_id, None, Some("https://example.com/one".to_string()));
        let second_id = tm.new_tab("https://example.com/two");
        let mut st = BrowserState::default();
        assert!(st.set_saved_tabs(tm.tabs(), second_id));
        assert!(!st.set_saved_tabs(tm.tabs(), second_id));
        assert_eq!(st.load_tabs().iter().map(|t| t.active).collect::<Vec<_>>(), vec![false, true]);
        assert!(st.set_saved_tabs(tm.tabs(), first_id));
        assert_eq!(st.load_tabs().iter().map(|t| t.active).collect::<Vec<_>>(), vec![true, false]);
    }

    #[test]
    fn test_mark_downloads_interrupted_on_close_and_crash_recovery() {
        let dir = std::env::temp_dir().join(format!("tpt_dl_rec_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let a_path = dir.join("a.zip");
        let a_part = download_part_path(&a_path);
        std::fs::write(&a_part, b"partial").unwrap();
        let c_path = dir.join("c.zip"); // no .tptpart on disk

        let mut st = BrowserState {
            downloads: vec![
                DownloadEntry {
                    id: 1,
                    filename: "a.zip".to_string(),
                    url: "https://example.com/a.zip".to_string(),
                    path: a_path.to_string_lossy().to_string(),
                    state: DownloadState::InProgress,
                    bytes_received: 50,
                    total_bytes: 100,
                    speed_bytes_per_sec: 10,
                    can_resume: false,
                    error: None,
                    started_at_unix: 1,
                },
                DownloadEntry {
                    id: 2,
                    filename: "b.zip".to_string(),
                    url: "https://example.com/b.zip".to_string(),
                    path: dir.join("b.zip").to_string_lossy().to_string(),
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
                    path: c_path.to_string_lossy().to_string(),
                    state: DownloadState::Interrupted,
                    bytes_received: 20,
                    total_bytes: 100,
                    speed_bytes_per_sec: 0,
                    can_resume: true,
                    error: Some("Interrupted".to_string()),
                    started_at_unix: 3,
                },
            ],
            ..Default::default()
        };

        let state_path = dir.join("state.json");
        st.save_to(&state_path).unwrap();
        let loaded = BrowserState::load_from(&state_path);
        assert_eq!(loaded.downloads[0].state, DownloadState::Interrupted);
        assert!(loaded.downloads[0].can_resume, ".tptpart exists so crash recovery keeps resumable");
        assert_eq!(loaded.downloads[1].state, DownloadState::Completed);
        assert_eq!(loaded.downloads[2].state, DownloadState::Interrupted);
        assert!(!loaded.downloads[2].can_resume, "missing .tptpart clears stale can_resume");

        assert!(st.mark_downloads_interrupted_on_close(&[1, 2]));
        assert_eq!(st.downloads[0].state, DownloadState::Interrupted);
        assert!(st.downloads[0].can_resume);
        assert_eq!(st.downloads[1].state, DownloadState::Completed);
        assert!(!st.mark_downloads_interrupted_on_close(&[1, 2]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_recent_prefs_roundtrip_sanitization_and_reset() {
        let dir = std::env::temp_dir().join(format!("tpt_prefs_rt_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("state.json");

        let mut st = BrowserState {
            collapse_tabs: true,
            auto_update_on_exit: false,
            preferred_language: Some("bad;lang".to_string()),
            saved_tabs: vec![SavedTab {
                url: "https://example.com".to_string(),
                title: "Ex".to_string(),
                pinned: false,
                active: true,
                group_id: None,
                volume: 65,
                muted: true,
                favicon_data_url: Some("data:image/svg+xml,<svg/>".to_string()),
            }],
            ..Default::default()
        };
        st.allowed_local_network_hosts.insert("localhost".to_string());
        st.newtab.bg_pos_x = 150;
        st.newtab.bg_zoom = 999;
        st.newtab.bg_gallery = vec![
            "a.png".to_string(),
            "a.png".to_string(),
            "../evil.png".to_string(),
        ];
        st.newtab.dismissed_recent_urls = vec![
            "https://dup.example/".to_string(),
            "https://dup.example/".to_string(),
            "javascript:alert(1)".to_string(),
        ];
        st.save_to(&state_path).unwrap();

        let mut loaded = BrowserState::load_from(&state_path);
        assert!(loaded.collapse_tabs);
        assert!(!loaded.auto_update_on_exit);
        assert_eq!(loaded.preferred_language, None, "invalid lang sanitized on load");
        assert_eq!(loaded.saved_tabs[0].volume, 65);
        assert!(loaded.saved_tabs[0].muted);
        assert_eq!(loaded.saved_tabs[0].favicon_data_url, None, "SVG favicon stripped on load");
        assert_eq!(loaded.newtab.bg_pos_x, 100);
        assert_eq!(loaded.newtab.bg_zoom, 300);
        assert_eq!(loaded.newtab.bg_gallery, vec!["a.png".to_string()]);
        assert_eq!(
            loaded.newtab.dismissed_recent_urls,
            vec!["https://dup.example/".to_string()]
        );

        loaded.preferred_language = BrowserState::sanitize_preferred_language("vi_VN");
        assert_eq!(loaded.preferred_language.as_deref(), Some("vi-VN"));
        loaded.reset_preferences_to_defaults();
        assert!(!loaded.collapse_tabs);
        assert!(loaded.auto_update_on_exit);
        assert_eq!(loaded.preferred_language, None);
        assert!(loaded.allowed_local_network_hosts.is_empty());
        assert_eq!(loaded.newtab.bg_pos_x, 50);
        assert_eq!(loaded.newtab.bg_zoom, 100);
        assert!(loaded.newtab.dismissed_recent_urls.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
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
    fn test_state_writer_coalesces_writes_and_flushes_to_disk() {
        let dir = std::env::temp_dir().join(format!("tpt_state_writer_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state_path = dir.join("state.json");
        let writer = StateWriter::new();

        for idx in 1..=5u32 {
            let st = BrowserState {
                saved_tabs: vec![SavedTab {
                    url: format!("https://example.com/{idx}"),
                    title: format!("Page {idx}"),
                    pinned: idx == 5,
                    active: idx == 5,
                    group_id: None,
                    volume: 100,
                    muted: false,
                    favicon_data_url: None,
                }],
                ..Default::default()
            };
            writer.enqueue_state_to(&st, state_path.clone()).unwrap();
        }
        writer.flush().unwrap();

        let loaded = BrowserState::load_from(&state_path);
        assert_eq!(loaded.saved_tabs.len(), 1);
        assert_eq!(loaded.saved_tabs[0].url, "https://example.com/5");
        assert_eq!(loaded.saved_tabs[0].title, "Page 5");
        assert!(loaded.saved_tabs[0].pinned);

        drop(writer);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_add_open_pages_folder_dedups_and_skips_internal_urls() {
        let mut st = BrowserState::default();
        assert!(!st.add_open_pages_folder(
            "Open tabs",
            &[("New Tab".into(), "velo://newtab".into(), None)]
        ));

        let ok = st.add_open_pages_folder(
            "Open tabs",
            &[
                ("New Tab".into(), "velo://newtab".into(), None),
                ("Example".into(), "https://example.com/a".into(), None),
                ("Example Dup".into(), "https://example.com/a".into(), None),
                ("Rust".into(), "https://www.rust-lang.org/".into(), None),
            ],
        );
        assert!(ok);
        let Some(BookmarkNode::Folder { title, children, .. }) = st.bookmarks.last() else {
            panic!("expected folder node");
        };
        assert_eq!(title, "Open tabs");
        assert_eq!(children.len(), 2);
    }

    #[test]
    fn test_customization_settings_defaults_roundtrip_and_clamping() {
        let dir = std::env::temp_dir().join(format!("tpt_custom_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");

        std::fs::write(
            &path,
            r#"{"bookmarks":[],"disabled_shield_hosts":[],"saved_tabs":[],"default_zoom_percent":999,"idle_hibernate_minutes":5000}"#,
        )
        .unwrap();
        let clamped = BrowserState::load_from(&path);
        assert_eq!(clamped.accent_color, AccentColor::Sky);
        assert_eq!(clamped.search_engine, SearchEngine::Google);
        assert!(clamped.restore_session_on_startup);
        assert!(clamped.tab_hover_preview_enabled);
        assert!(clamped.strip_tracking_params);
        assert_eq!(clamped.fingerprint_protection, FingerprintProtection::Scramble);
        assert_eq!(clamped.default_zoom_percent, 200);
        assert_eq!(clamped.idle_hibernate_minutes, 1440);

        let st = BrowserState {
            accent_color: AccentColor::Emerald,
            search_engine: SearchEngine::DuckDuckGo,
            restore_session_on_startup: false,
            tab_hover_preview_enabled: false,
            default_zoom_percent: 125,
            idle_hibernate_minutes: 30,
            strip_tracking_params: false,
            fingerprint_protection: FingerprintProtection::Resist,
            ..Default::default()
        };
        std::fs::write(&path, serde_json::to_string(&st).unwrap()).unwrap();
        let loaded = BrowserState::load_from(&path);
        assert_eq!(loaded.accent_color, AccentColor::Emerald);
        assert_eq!(loaded.search_engine, SearchEngine::DuckDuckGo);
        assert!(!loaded.restore_session_on_startup);
        assert!(!loaded.tab_hover_preview_enabled);
        assert_eq!(loaded.default_zoom_percent, 125);
        assert_eq!(loaded.idle_hibernate_minutes, 30);
        assert!(!loaded.strip_tracking_params);
        assert_eq!(loaded.fingerprint_protection, FingerprintProtection::Resist);
        assert_eq!(clamped.theme, BrowserTheme::Default);
        assert_eq!(clamped.toolbar_layout, ToolbarLayout::Classic);
        assert!(!clamped.compact_tabs);
        assert!(!clamped.minimal_url);

        let mut vpn_state = BrowserState::default();
        vpn_state.vpn.enabled = true;
        vpn_state.vpn.doh_provider = crate::vpn::DohProvider::Mullvad;
        vpn_state.vpn.servers.push(crate::vpn::VpnServer {
            id: "custom-1".to_string(),
            name: "Custom SOCKS".to_string(),
            country: "US".to_string(),
            protocol: crate::vpn::VpnProtocol::Http,
            host: "10.0.0.2".to_string(),
            port: 8443,
            username: Some("alice".to_string()),
            password: Some("secret".to_string()),
            builtin: false,
        });
        std::fs::write(&path, serde_json::to_string(&vpn_state).unwrap()).unwrap();
        let loaded_vpn = BrowserState::load_from(&path);
        assert!(loaded_vpn.vpn.enabled);
        assert_eq!(loaded_vpn.vpn.doh_provider, crate::vpn::DohProvider::Mullvad);
        assert!(loaded_vpn.vpn.servers.iter().any(|s| s.id == "custom-1" && s.port == 8443));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_profiles_registry_create_rename_google_link_and_paths() {
        assert_eq!(sanitize_profile_id("default"), "default");
        assert_eq!(sanitize_profile_id("../bad!"), "bad");
        assert_eq!(
            BrowserState::state_file_path_for("default"),
            BrowserState::state_file_path()
        );
        assert!(BrowserState::profile_dir_for("work")
            .to_string_lossy()
            .contains("profiles"));

        let mut reg = ProfilesRegistry::default();
        assert_eq!(reg.active().id, "default");
        let work = reg.create_profile("Work", Some("#818cf8"));
        assert_eq!(work.id, "profile_2");
        assert!(reg.set_google_account(
            &work.id,
            "dev@gmail.com",
            Some("Dev User"),
            Some("https://lh3.googleusercontent.com/avatar.png"),
            true,
        ));
        // Partial re-probe on same email must preserve saved avatar/name/pro status.
        assert!(!reg.set_google_account(&work.id, "dev@gmail.com", None, None, false));
        let updated = reg.get(&work.id).unwrap();
        assert_eq!(updated.google_email.as_deref(), Some("dev@gmail.com"));
        assert_eq!(updated.google_name.as_deref(), Some("Dev User"));
        assert_eq!(
            updated.google_avatar_url.as_deref(),
            Some("https://lh3.googleusercontent.com/avatar.png")
        );
        assert!(updated.google_is_pro);
        assert!(reg.rename_profile(&work.id, "Work Google"));
        assert_eq!(reg.get(&work.id).unwrap().name, "Work Google");
        assert!(reg.clear_google_account(&work.id));
        assert!(reg.get(&work.id).unwrap().google_email.is_none());
        assert!(!reg.delete_profile("default"));
        assert!(reg.delete_profile(&work.id));
    }

    #[test]
    fn test_new_profile_starts_with_empty_bookmarks_and_saves_incremental_changes() {
        let dir = std::env::temp_dir().join(format!("tpt_profile_bm_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state_path = dir.join("state.json");

        let mut fresh = BrowserState::load_from(&state_path);
        assert!(fresh.bookmarks.is_empty());

        assert!(fresh.toggle_bookmark("Example", "https://example.com/"));
        fresh.save_to(&state_path).unwrap();

        let reloaded = BrowserState::load_from(&state_path);
        assert_eq!(reloaded.bookmarks.len(), 1);
        assert!(reloaded.is_bookmarked("https://example.com/"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_browser_state_first_run_and_legacy_vpn_load_normalizes_without_touching_disk() {
        let fresh = BrowserState::default();
        assert!(!fresh.vpn.enabled);
        assert_eq!(fresh.vpn.active_server_id, "direct-doh");
        assert_eq!(
            fresh.vpn.active_server().map(|s| s.protocol),
            Some(crate::vpn::VpnProtocol::DirectDoh)
        );
        assert!(fresh.vpn.auto_optimize_route);

        let dir = std::env::temp_dir().join(format!("tpt_vpn_legacy_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("state.json");

        // Legacy state.json omitting M1 VPN fields and containing empty servers list.
        let legacy_json = r#"{
            "bookmarks": [],
            "disabled_shield_hosts": [],
            "saved_tabs": [],
            "vpn": {
                "enabled": true,
                "active_server_id": "missing-node",
                "kill_switch": false,
                "doh_provider": "quad9",
                "bypass_domains": [" Example.COM ", "example.com", ""],
                "servers": []
            }
        }"#;
        std::fs::write(&state_path, legacy_json).unwrap();
        let before_bytes = std::fs::read(&state_path).unwrap();

        let loaded = BrowserState::load_from(&state_path);
        assert!(loaded.vpn.enabled);
        assert!(!loaded.vpn.kill_switch);
        assert_eq!(loaded.vpn.doh_provider, crate::vpn::DohProvider::Quad9);
        assert!(!loaded.vpn.servers.is_empty());
        assert_eq!(loaded.vpn.active_server_id, "direct-doh");
        assert_eq!(loaded.vpn.bypass_domains, vec!["example.com".to_string()]);
        assert_eq!(loaded.vpn.netshield, crate::vpn::NetShieldMode::Off);
        assert!(!loaded.vpn.multihop_enabled);
        assert!(loaded.vpn.auto_optimize_route);

        // BrowserState::load_from must never mutate state.json on disk.
        let after_bytes = std::fs::read(&state_path).unwrap();
        assert_eq!(before_bytes, after_bytes);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_non_utf8_corrupt_state_creates_corrupt_backup() {
        let dir = std::env::temp_dir().join(format!("tpt_corrupt_utf8_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("state.json");
        let corrupt_bytes = b"\x00\xff\xfe{bad";
        std::fs::write(&state_path, corrupt_bytes).unwrap();

        let loaded = BrowserState::load_from(&state_path);
        assert!(!loaded.vpn.enabled);

        let corrupt_path = state_path.with_extension("json.corrupt");
        assert!(corrupt_path.exists(), "expected state.json.corrupt backup to exist");
        assert_eq!(std::fs::read(&corrupt_path).unwrap(), corrupt_bytes);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_dpapi_credentials_encrypt_origin_isolation_and_crud() {
        let mut st = BrowserState::default();
        let id1 = st
            .upsert_credential(None, "HTTPS://Example.COM:443/login", "alice", "s3cr3t!", 100)
            .expect("upsert");
        assert_eq!(st.credentials[0].origin, "https://example.com");
        assert_ne!(st.credentials[0].password_enc, "s3cr3t!");
        assert_eq!(st.decrypt_credential(id1).unwrap(), "s3cr3t!");

        // Exact origin isolation (http vs https vs custom port)
        assert_eq!(st.credentials_for_origin("https://example.com/app").len(), 1);
        assert_eq!(st.credentials_for_origin("http://example.com/app").len(), 0);
        assert_eq!(st.credentials_for_origin("https://example.com:8443/app").len(), 0);

        // Same (origin, username) updates in place
        let id2 = st
            .upsert_credential(None, "https://example.com", "alice", "n3wpass!", 200)
            .expect("update");
        assert_eq!(id1, id2);
        assert_eq!(st.credentials.len(), 1);
        assert_eq!(st.decrypt_credential(id1).unwrap(), "n3wpass!");

        assert!(st.delete_credential(id1));
        assert!(st.credentials.is_empty());
        assert!(!st.delete_credential(id1));
    }

    #[test]
    fn test_bookmark_import_export_html_and_chrome_json() {
        let mut st = BrowserState::default();
        let chrome_json = r#"{
          "roots": {
            "bookmark_bar": {
              "type": "folder",
              "name": "Bookmarks bar",
              "children": [
                { "type": "url", "name": "Rust", "url": "https://www.rust-lang.org/" },
                {
                  "type": "folder",
                  "name": "Docs",
                  "children": [
                    { "type": "url", "name": "MDN", "url": "https://developer.mozilla.org/" }
                  ]
                }
              ]
            }
          }
        }"#;
        assert_eq!(st.import_bookmarks_from_str(chrome_json), 2);
        // Duplicate import is ignored
        assert_eq!(st.import_bookmarks_from_str(chrome_json), 0);
        {
            fn collect_ids(nodes: &[BookmarkNode], out: &mut Vec<u64>) {
                for n in nodes {
                    match n {
                        BookmarkNode::Link { id, .. } => out.push(*id),
                        BookmarkNode::Folder { id, children, .. } => {
                            out.push(*id);
                            collect_ids(children, out);
                        }
                    }
                }
            }
            let mut ids = Vec::new();
            collect_ids(&st.bookmarks, &mut ids);
            let uniq: HashSet<u64> = ids.iter().copied().collect();
            assert_eq!(ids.len(), uniq.len(), "bookmark IDs must be unique: {ids:?}");
        }

        let html = st.export_bookmarks_html();
        assert!(html.contains("NETSCAPE-Bookmark-file-1"));
        assert!(html.contains("https://www.rust-lang.org/"));
        assert!(html.contains("https://developer.mozilla.org/"));

        let mut st2 = BrowserState::default();
        assert_eq!(st2.import_bookmarks_from_str(&html), 2);
        assert!(st2.is_bookmarked("https://www.rust-lang.org/"));
        assert!(st2.is_bookmarked("https://developer.mozilla.org/"));
    }

    #[test]
    fn test_password_csv_import_export_roundtrip() {
        let mut st = BrowserState::default();
        st.upsert_credential(None, "https://example.com", "alice,1", "p@ss\"word", 100)
            .unwrap();
        let (csv, skipped) = st.export_credentials_csv();
        assert_eq!(skipped, 0);
        assert!(csv.starts_with("name,url,username,password"));

        let mut st2 = BrowserState::default();
        assert_eq!(st2.import_credentials_csv(&csv, 200), (1, 0));
        assert_eq!(st2.credentials.len(), 1);
        assert_eq!(st2.credentials[0].username, "alice,1");
        assert_eq!(st2.decrypt_credential(st2.credentials[0].id).unwrap(), "p@ss\"word");
    }

    #[test]
    fn test_normalize_homepage_url() {
        assert_eq!(BrowserState::normalize_homepage_url(""), None);
        assert_eq!(BrowserState::normalize_homepage_url("  velo://newtab  "), None);
        assert_eq!(
            BrowserState::normalize_homepage_url("example.com"),
            Some("https://example.com".to_string())
        );
        assert_eq!(
            BrowserState::normalize_homepage_url("http://localhost:8080/home"),
            Some("http://localhost:8080/home".to_string())
        );
        assert_eq!(BrowserState::normalize_homepage_url("javascript:alert(1)"), None);
        assert_eq!(BrowserState::normalize_homepage_url("file:///C:/test.html"), None);
        assert_eq!(BrowserState::normalize_homepage_url("https://bad url.com"), None);
    }

    #[test]
    fn test_reset_preferences_to_defaults_preserves_user_data() {
        let mut st = BrowserState {
            theme: BrowserTheme::Light,
            homepage_url: Some("https://duckduckgo.com".to_string()),
            offer_save_passwords: false,
            send_dnt: true,
            ask_download_location: true,
            https_only_mode: true,
            ..Default::default()
        };
        st.add_bookmark_in_folder("Rust", "https://www.rust-lang.org", None, None);
        st.record_history("https://www.rust-lang.org", "Rust", 100);
        st.vpn.kill_switch = true;

        st.reset_preferences_to_defaults();

        assert_eq!(st.theme, BrowserTheme::Default);
        assert_eq!(st.homepage_url, None);
        assert!(st.offer_save_passwords);
        assert!(!st.send_dnt);
        assert!(!st.ask_download_location);
        assert!(!st.https_only_mode);
        assert!(st.is_bookmarked("https://www.rust-lang.org"));
        assert_eq!(st.history.len(), 1);
        assert!(st.vpn.kill_switch);
    }

    #[test]
    fn test_per_site_zoom_force_dark_and_popup_blocker_defaults_and_reset() {
        let mut st = BrowserState::default();
        assert!(st.block_popups);
        assert!(st.per_site_zoom.is_empty());
        assert!(st.force_dark_excluded_hosts.is_empty());

        st.per_site_zoom.insert("example.com".to_string(), 125);
        st.force_dark_excluded_hosts.insert("docs.rs".to_string());
        st.block_popups = false;
        st.allowed_popup_hosts.insert("meet.google.com".to_string());

        st.reset_preferences_to_defaults();
        assert!(st.block_popups);
        assert!(st.per_site_zoom.is_empty());
        assert!(st.force_dark_excluded_hosts.is_empty());
        assert!(st.allowed_popup_hosts.is_empty());
    }

    #[test]
    fn test_storage_audit_dpapi_empty_csv_formula_html_and_profile_safety() {
        // Empty plaintext DPAPI roundtrip must not trigger slice UB
        let enc_empty = dpapi_encrypt(b"").unwrap();
        assert_eq!(dpapi_decrypt(&enc_empty).unwrap(), Vec::<u8>::new());

        // Credential CSV export/import must round-trip losslessly for values starting with = + - @ ' or whitespace
        let mut st = BrowserState::default();
        let cases = [
            ("https://eq.example", "=user", "=cmd|'/C calc'!A0"),
            ("https://plus.example", "+admin", "+1+1=2"),
            ("https://minus.example", "-dash", "-secret-pass"),
            ("https://at.example", "@handle", "@p@ss!"),
            ("https://quote.example", "'quoted", "'=literal"),
            ("https://space.example", "=SUM(A1)", " =SUM(A1)"),
            ("https://nl.example", "@user", "\n+1+1"),
        ];
        for (i, (url, user, pass)) in cases.iter().enumerate() {
            st.upsert_credential(None, url, user, pass, 100 + i as u64)
                .unwrap();
        }
        let (csv, skipped) = st.export_credentials_csv();
        assert_eq!(skipped, 0);
        let mut imported = BrowserState::default();
        assert_eq!(imported.import_credentials_csv(&csv, 200), (cases.len(), 0));
        for (url, user, pass) in cases {
            let cred = imported
                .credentials
                .iter()
                .find(|c| c.origin == url)
                .expect("credential round-tripped");
            assert_eq!(cred.username, user);
            assert_eq!(imported.decrypt_credential(cred.id).unwrap(), pass);
        }

        // HTML entity single-pass decoding prevents double-unescaping, and export drops unsafe URLs
        assert_eq!(decode_html_entities("&amp;lt;script&amp;gt;&#x27;"), "&lt;script&gt;'");
        let mut unsafe_st = BrowserState::default();
        unsafe_st.bookmarks.push(BookmarkNode::Link {
            id: 1,
            title: "Bad".to_string(),
            url: "javascript:alert(1)".to_string(),
            favicon_data_url: None,
            icon_only: false,
        });
        assert!(!unsafe_st.export_bookmarks_html().contains("javascript:"));

        // Sanitize profile IDs against case variations and Windows reserved device names
        assert_eq!(sanitize_profile_id("DEFAULT"), "default");
        assert_eq!(sanitize_profile_id("CON"), "default");
        assert_eq!(sanitize_profile_id("nul"), "default");

        // Download path guards against Windows reserved device names
        let dl_dir = std::env::temp_dir().join(format!("tpt_res_dev_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dl_dir);
        std::fs::create_dir_all(&dl_dir).unwrap();
        let p = BrowserState::resolve_unique_download_path(&dl_dir, "CON.txt").unwrap();
        assert_eq!(p.file_name().unwrap().to_string_lossy(), "_CON.txt");
        let _ = std::fs::remove_dir_all(&dl_dir);

        // Normalize homepage rejects empty host
        assert_eq!(BrowserState::normalize_homepage_url("https://"), None);
        assert_eq!(BrowserState::normalize_homepage_url(".."), None);

        // Bookmark normalization handles u64::MAX without overflow
        let mut nodes = vec![
            BookmarkNode::Link {
                id: u64::MAX,
                title: "Max".to_string(),
                url: "https://example.com/1".to_string(),
                favicon_data_url: None,
                icon_only: false,
            },
            BookmarkNode::Link {
                id: 0,
                title: "Zero".to_string(),
                url: "https://example.com/2".to_string(),
                favicon_data_url: None,
                icon_only: false,
            },
        ];
        BrowserState::normalize_bookmarks(&mut nodes);
        let ids: Vec<u64> = nodes
            .iter()
            .map(|n| match n {
                BookmarkNode::Link { id, .. } | BookmarkNode::Folder { id, .. } => *id,
            })
            .collect();
        assert_ne!(ids[0], ids[1]);
        assert_ne!(ids[1], 0);
    }

    #[test]
    fn test_bom_quoted_csv_header_and_inline_html_bookmarks() {
        // UTF-8 BOM before quoted CSV header must parse quotes cleanly
        let mut st = BrowserState::default();
        let bom_csv = "\u{feff}\"url\",\"username\",\"password\"\r\n\"https://example.com\",\"alice\",\"secret123\"\r\n";
        assert_eq!(st.import_credentials_csv(bom_csv, 100), (1, 0));
        assert_eq!(st.credentials.len(), 1);
        assert_eq!(st.credentials[0].origin, "https://example.com");
        assert_eq!(st.credentials[0].username, "alice");
        assert_eq!(st.decrypt_credential(st.credentials[0].id).unwrap(), "secret123");

        // Inline <DL><p></DL><p> empty folder must not corrupt outer folder stack,
        // and multiple <A> links on a single line must all be imported.
        let mut bm_st = BrowserState::default();
        let html = concat!(
            "<DL><p>",
            "<DT><H3>Outer</H3><DL><p>",
            "<DT><H3>Empty</H3><DL><p></DL><p>",
            "<DT><A HREF=\"https://one.example/\">One</A><DT><A HREF='https://two.example/'>Two</A>",
            "</DL><p>",
            "<DT><A HREF=\"https://root.example/\">Root</A>",
            "</DL><p>"
        );
        assert_eq!(bm_st.import_bookmarks_from_str(html), 3);
        {
            fn collect_ids(nodes: &[BookmarkNode], out: &mut Vec<u64>) {
                for n in nodes {
                    match n {
                        BookmarkNode::Link { id, .. } => out.push(*id),
                        BookmarkNode::Folder { id, children, .. } => {
                            out.push(*id);
                            collect_ids(children, out);
                        }
                    }
                }
            }
            let mut ids = Vec::new();
            collect_ids(&bm_st.bookmarks, &mut ids);
            let uniq: HashSet<u64> = ids.iter().copied().collect();
            assert_eq!(ids.len(), uniq.len(), "bookmark IDs must be unique: {ids:?}");
        }

        let outer_id = bm_st
            .bookmarks
            .iter()
            .find_map(|n| match n {
                BookmarkNode::Folder { id, title, .. } if title == "Outer" => Some(*id),
                _ => None,
            })
            .expect("Outer folder created");
        assert_eq!(
            bm_st.folder_urls(outer_id),
            vec![
                "https://one.example/".to_string(),
                "https://two.example/".to_string(),
            ]
        );
        let empty_id = bm_st
            .bookmarks
            .iter()
            .find_map(|n| match n {
                BookmarkNode::Folder { id, title, .. } if title == "Empty" => Some(*id),
                _ => None,
            })
            .expect("Empty folder created");
        assert!(bm_st.folder_urls(empty_id).is_empty());
        assert!(bm_st.bookmarks.iter().any(|n| matches!(
            n,
            BookmarkNode::Link { url, .. } if url == "https://root.example/"
        )));
    }

    #[test]
    fn test_netscape_bookmarks_data_href_and_unclosed_anchor() {
        let mut st = BrowserState::default();
        let html = concat!(
            "<DL><p>",
            "<DT><A DATA-HREF=\"https://evil.com/\" HREF=\"https://good.com/\">DataHrefTest</A>",
            "<DT><A TITLE='ref href=\"https://evil2.com/\"' HREF='https://good2.com/'>QuotedAttrTest</A>",
            "<DT><H3>Sub</H3><DL><p>",
            "<DT><A HREF=\"https://unclosed-in-sub.example/\">UnclosedInSub",
            "</DL><p>",
            "<DT><A HREF=\"https://unclosed-before-a.example/\">UnclosedBeforeA",
            "<DT><A HREF=\"https://after-unclosed.example/\">AfterUnclosed</A>",
            "</DL><p>"
        );
        assert_eq!(st.import_bookmarks_from_str(html), 5);
        assert!(st.is_bookmarked("https://good.com/"));
        assert!(!st.is_bookmarked("https://evil.com/"));
        assert!(st.is_bookmarked("https://good2.com/"));
        assert!(!st.is_bookmarked("https://evil2.com/"));
        assert!(st.is_bookmarked("https://unclosed-in-sub.example/"));
        assert!(st.is_bookmarked("https://unclosed-before-a.example/"));
        assert!(st.is_bookmarked("https://after-unclosed.example/"));

        let sub_id = st
            .bookmarks
            .iter()
            .find_map(|n| match n {
                BookmarkNode::Folder { id, title, .. } if title == "Sub" => Some(*id),
                _ => None,
            })
            .expect("Sub folder created");
        assert_eq!(
            st.folder_urls(sub_id),
            vec!["https://unclosed-in-sub.example/".to_string()]
        );

        let root_urls: Vec<&str> = st
            .bookmarks
            .iter()
            .filter_map(|n| match n {
                BookmarkNode::Link { url, .. } => Some(url.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            root_urls,
            vec![
                "https://good.com/",
                "https://good2.com/",
                "https://unclosed-before-a.example/",
                "https://after-unclosed.example/",
            ]
        );
    }

    #[test]
    fn test_newtab_config_sanitize_and_background_image_roundtrip() {
        let raw = NewTabConfig {
            bg_preset: "invalid".to_string(),
            bg_image_file: Some("../evil.png".to_string()),
            bg_dim: 250,
            bg_blur: 99,
            bg_sound: true,
            bg_volume: 180,
            clock_24h: true,
            greeting_name: "  Alex  ".to_string(),
            blocks: vec![
                NewTabBlockConfig {
                    id: "todo".to_string(),
                    visible: true,
                    x_pct: Some(1250),
                    y_pct: Some(420),
                },
                NewTabBlockConfig {
                    id: "todo".to_string(),
                    visible: false,
                    x_pct: None,
                    y_pct: None,
                },
                NewTabBlockConfig {
                    id: "unknown".to_string(),
                    visible: true,
                    x_pct: None,
                    y_pct: None,
                },
            ],
            notes_text: "hello".to_string(),
            todos: vec![
                NewTabTodoItem {
                    id: 1,
                    text: "  task  ".to_string(),
                    done: false,
                },
                NewTabTodoItem {
                    id: 1,
                    text: "dup".to_string(),
                    done: true,
                },
            ],
            ..NewTabConfig::default()
        };
        let s = raw.sanitized(Some("newtab_bg.png".to_string()));
        assert_eq!(s.bg_preset, "none");
        assert_eq!(s.bg_image_file.as_deref(), Some("newtab_bg.png"));
        assert_eq!(s.bg_dim, 100);
        assert_eq!(s.bg_blur, 24);
        assert!(s.bg_sound);
        assert_eq!(s.bg_volume, 100);
        assert_eq!(s.greeting_name, "Alex");
        assert_eq!(s.blocks.len(), NEWTAB_BLOCK_DEFAULTS.len());
        assert_eq!(s.blocks[0].id, "todo");
        assert!(s.blocks[0].visible);
        assert_eq!(s.blocks[0].x_pct, Some(1000));
        assert_eq!(s.blocks[0].y_pct, Some(420));
        assert_eq!(s.todos.len(), 1);
        assert_eq!(s.todos[0].text, "task");

        let dir = std::env::temp_dir().join(format!("tpt_nt_bg_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bad = dir.join("bad.txt");
        std::fs::write(&bad, b"not an image").unwrap();
        assert!(BrowserState::install_newtab_background(&dir, &bad).is_err());

        let png = dir.join("sample.png");
        let bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        std::fs::write(&png, bytes).unwrap();
        let filename1 = BrowserState::install_newtab_background(&dir, &png).expect("valid png 1");
        let filename2 = BrowserState::install_newtab_background(&dir, &png).expect("valid png 2");
        assert!(filename1.ends_with(".png"));
        assert!(filename2.ends_with(".png"));
        assert_ne!(filename1, filename2, "each upload gets a unique filename");
        assert_eq!(
            BrowserState::resolve_newtab_bg_url(&dir, &filename1).as_deref(),
            Some(format!("https://tpt-bg.local/{filename1}").as_str())
        );
        assert!(BrowserState::resolve_newtab_bg_url(&dir, "../newtab_bg.png").is_none());
        // Legacy root-level background migrates into newtab_bg/
        let legacy_name = "legacy_bg.png";
        std::fs::write(dir.join(legacy_name), bytes).unwrap();
        assert_eq!(
            BrowserState::resolve_newtab_bg_url(&dir, legacy_name).as_deref(),
            Some("https://tpt-bg.local/legacy_bg.png")
        );
        assert!(!dir.join(legacy_name).exists());
        assert!(BrowserState::newtab_bg_dir(&dir).join(legacy_name).is_file());
        BrowserState::remove_newtab_background_file(&dir, Some(&filename1));
        assert!(BrowserState::resolve_newtab_bg_url(&dir, &filename1).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_detect_installed_browsers_and_import_chromium_prefs() {
        let base = std::env::temp_dir().join(format!("tpt_browser_imp_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let local = base.join("Local");
        let roaming = base.join("Roaming");
        let chrome_root = local.join(r"Google\Chrome\User Data");
        let chrome_default = chrome_root.join("Default");
        let chrome_p1 = chrome_root.join("Profile 1");
        let opera_root = roaming.join(r"Opera Software\Opera Stable");
        std::fs::create_dir_all(&chrome_default).unwrap();
        std::fs::create_dir_all(&chrome_p1).unwrap();
        std::fs::create_dir_all(&opera_root).unwrap();

        std::fs::write(
            chrome_root.join("Local State"),
            r#"{"profile":{"info_cache":{"Default":{"name":"Personal"},"Profile 1":{"name":"Work"}}}}"#,
        )
        .unwrap();
        std::fs::write(chrome_default.join("Bookmarks"), r#"{"roots":{}}"#).unwrap();
        std::fs::write(chrome_p1.join("Preferences"), r#"{}"#).unwrap();
        std::fs::write(opera_root.join("Bookmarks"), r#"{"roots":{}}"#).unwrap();

        let detected = detect_installed_browsers_in(Some(&local), Some(&roaming));
        assert_eq!(detected.len(), 3);
        assert_eq!(detected[0].id, "chrome:Default");
        assert_eq!(detected[0].browser, "Google Chrome");
        assert_eq!(detected[0].profile_name, "Personal");
        assert!(detected[0].has_bookmarks);
        assert!(!detected[0].has_settings);
        assert_eq!(detected[1].id, "chrome:Profile 1");
        assert_eq!(detected[1].profile_name, "Work");
        assert!(!detected[1].has_bookmarks);
        assert!(detected[1].has_settings);
        assert_eq!(detected[2].id, "opera:Default");
        assert_eq!(detected[2].browser, "Opera");

        let mut st = BrowserState::default();
        let prefs = r#"{
            "default_search_provider_data": {
                "template_url_data": {
                    "short_name": "DuckDuckGo",
                    "url": "https://duckduckgo.com/?q={searchTerms}"
                }
            },
            "homepage_is_newtabpage": false,
            "homepage": "https://example.org/start",
            "bookmark_bar": { "show_on_all_tabs": false },
            "session": { "restore_on_startup": 5 }
        }"#;
        let updated = st.import_chromium_preferences_str(prefs);
        assert_eq!(
            updated,
            vec!["search engine", "homepage", "bookmarks bar", "startup"]
        );
        assert_eq!(st.search_engine, SearchEngine::DuckDuckGo);
        assert_eq!(st.homepage_url.as_deref(), Some("https://example.org/start"));
        assert_eq!(st.bookmark_bar_visibility, BookmarkBarVisibility::OnlyOnNewTabs);
        assert!(!st.restore_session_on_startup);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_edge_accent_palette_custom_hex_and_tint() {
        assert_eq!(AccentColor::Slate.hex_for_theme(BrowserTheme::Light), "#1f1f1f");
        assert_eq!(AccentColor::Slate.hex_for_theme(BrowserTheme::Default), "#e6e6e6");
        assert_eq!(AccentColor::Sky.hex_for_theme(BrowserTheme::Light), "#0284c7");
        assert_eq!(AccentColor::Sky.hex_for_theme(BrowserTheme::Default), "#38bdf8");
        assert_eq!(AccentColor::Cobalt.hex_for_theme(BrowserTheme::Light), "#2563eb");
        assert_eq!(AccentColor::Violet.hex_for_theme(BrowserTheme::Default), "#a78bfa");
        assert_eq!(AccentColor::Teal.hex_for_theme(BrowserTheme::Light), "#0d9488");
        assert_eq!(AccentColor::Coral.hex_for_theme(BrowserTheme::Light), "#ea580c");
        assert!(!AccentColor::Slate.is_tinted());
        assert!(AccentColor::Cobalt.is_tinted());

        assert_eq!(AccentColor::from_rgb(120, 122, 125), AccentColor::Slate);
        assert_eq!(AccentColor::from_rgb(0, 120, 215), AccentColor::Cobalt);
        assert_eq!(AccentColor::from_rgb(56, 189, 248), AccentColor::Sky);
        assert_eq!(AccentColor::from_rgb(16, 185, 129), AccentColor::Emerald);
        assert_eq!(AccentColor::from_rgb(45, 212, 191), AccentColor::Teal);
        assert_eq!(AccentColor::from_rgb(239, 68, 68), AccentColor::Rose);
        assert_eq!(AccentColor::from_rgb(249, 115, 22), AccentColor::Coral);
        assert_eq!(AccentColor::from_rgb(139, 92, 246), AccentColor::Violet);

        assert_eq!(sanitize_hex_color(" #FF55AA "), Some("#ff55aa".to_string()));
        assert_eq!(sanitize_hex_color("not-a-color"), None);
        assert_eq!(sanitize_hex_color("#fff"), None);

        let mut st = BrowserState {
            accent_color: AccentColor::Slate,
            theme: BrowserTheme::Default,
            ..Default::default()
        };
        assert_eq!(st.accent_tint_hex(), None);
        assert_eq!(st.effective_accent_hex(), "#e6e6e6");

        st.accent_color = AccentColor::Cobalt;
        assert_eq!(st.accent_tint_hex().as_deref(), Some("#60a5fa"));

        // Custom color overrides preset and clamps legibility for Light/Dark.
        st.custom_accent_hex = Some("#0a0a10".to_string());
        assert_eq!(st.accent_tint_hex().as_deref(), Some("#0a0a10"));
        assert_ne!(st.effective_accent_hex(), "#0a0a10");

        st.theme = BrowserTheme::Light;
        st.custom_accent_hex = Some("#fef08a".to_string());
        assert_ne!(st.effective_accent_hex(), "#fef08a");
        assert_eq!(st.accent_tint_hex().as_deref(), Some("#fef08a"));
    }

    #[test]
    fn test_migrate_and_clamp_legacy_idle_hibernate() {
        let mut off_state: BrowserState =
            serde_json::from_str(r#"{"idle_hibernate_mode":"minutes","idle_hibernate_minutes":0}"#)
                .expect("deserialize legacy off state");
        assert_eq!(off_state.idle_hibernate_custom_seconds, 0);
        migrate_and_clamp_idle_hibernate(&mut off_state);
        assert_eq!(off_state.idle_hibernate_mode, IdleHibernateMode::Off);
        assert_eq!(off_state.idle_hibernate_custom_seconds, 300);

        let mut off_state_no_mode: BrowserState =
            serde_json::from_str(r#"{"idle_hibernate_minutes":0}"#)
                .expect("deserialize legacy off state without mode");
        migrate_and_clamp_idle_hibernate(&mut off_state_no_mode);
        assert_eq!(off_state_no_mode.idle_hibernate_mode, IdleHibernateMode::Off);
        assert_eq!(off_state_no_mode.idle_hibernate_custom_seconds, 300);

        let mut min_state: BrowserState =
            serde_json::from_str(r#"{"idle_hibernate_mode":"minutes","idle_hibernate_minutes":30}"#)
                .expect("deserialize legacy minutes state");
        migrate_and_clamp_idle_hibernate(&mut min_state);
        assert_eq!(min_state.idle_hibernate_mode, IdleHibernateMode::Custom);
        assert_eq!(min_state.idle_hibernate_custom_seconds, 1800);

        let mut custom_state: BrowserState =
            serde_json::from_str(r#"{"idle_hibernate_mode":"custom","idle_hibernate_custom_seconds":45}"#)
                .expect("deserialize explicit custom state");
        migrate_and_clamp_idle_hibernate(&mut custom_state);
        assert_eq!(custom_state.idle_hibernate_mode, IdleHibernateMode::Custom);
        assert_eq!(custom_state.idle_hibernate_custom_seconds, 45);
    }

    #[test]
    fn test_autoplay_default_permission_and_crdownload_recovery_and_collision() {
        let mut st = BrowserState::default();
        assert_eq!(
            st.effective_permission("https://example.com", SitePermissionKind::Autoplay),
            PermissionDecision::Allow
        );
        let entries = BrowserState::default_permission_entries(&st.default_permissions);
        let ap = entries
            .iter()
            .find(|e| e.kind == SitePermissionKind::Autoplay)
            .unwrap();
        assert_eq!(ap.decision, PermissionDecision::Allow);

        assert!(st.set_default_permission(SitePermissionKind::Autoplay, PermissionDecision::Ask));
        assert_eq!(
            st.effective_permission("https://example.com", SitePermissionKind::Autoplay),
            PermissionDecision::Ask
        );
        assert!(st.set_default_permission(SitePermissionKind::Autoplay, PermissionDecision::Allow));
        assert!(!st.default_permissions.contains_key(&SitePermissionKind::Autoplay));

        let dir = std::env::temp_dir().join(format!("tpt_storage_audit_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let target = dir.join("video.bin");
        let cr = download_crdownload_path(&target);
        std::fs::write(&cr, b"partial-data").unwrap();
        let reserved = HashSet::new();
        let uniq =
            BrowserState::resolve_unique_download_path_excluding(&dir, "video.bin", &reserved)
                .unwrap();
        assert_eq!(uniq, dir.join("video (1).bin"));

        let mut crash_state = BrowserState::default();
        crash_state.downloads.push(DownloadEntry {
            id: 7,
            url: "https://example.com/video.bin".to_string(),
            filename: "video.bin".to_string(),
            path: target.to_string_lossy().into_owned(),
            bytes_received: 12,
            total_bytes: 100,
            speed_bytes_per_sec: 0,
            state: DownloadState::InProgress,
            can_resume: true,
            error: None,
            started_at_unix: 1,
        });
        let state_path = dir.join("state.json");
        std::fs::write(&state_path, serde_json::to_string(&crash_state).unwrap()).unwrap();
        let reloaded = BrowserState::load_from(&state_path);
        assert_eq!(reloaded.downloads[0].state, DownloadState::Interrupted);
        assert!(reloaded.downloads[0].can_resume);
        assert!(download_part_path(&target).exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_import_bookmarks_with_folders_assigns_unique_ids() {
        fn collect_ids(nodes: &[BookmarkNode], out: &mut Vec<u64>) {
            for n in nodes {
                match n {
                    BookmarkNode::Link { id, .. } => out.push(*id),
                    BookmarkNode::Folder { id, children, .. } => {
                        out.push(*id);
                        collect_ids(children, out);
                    }
                }
            }
        }

        let chrome_json = r#"{
            "roots": {
                "bookmark_bar": {
                    "type": "folder",
                    "name": "Bookmarks bar",
                    "children": [
                        {
                            "type": "folder",
                            "name": "Work",
                            "children": [
                                { "type": "url", "name": "Example", "url": "https://example.com/" },
                                { "type": "url", "name": "Rust", "url": "https://rust-lang.org/" }
                            ]
                        }
                    ]
                }
            }
        }"#;
        let mut st = BrowserState::default();
        assert_eq!(st.import_bookmarks_from_str(chrome_json), 2);
        let mut ids = Vec::new();
        collect_ids(&st.bookmarks, &mut ids);
        let uniq: HashSet<u64> = ids.iter().copied().collect();
        assert_eq!(ids.len(), 3);
        assert_eq!(uniq.len(), ids.len(), "duplicate bookmark IDs in JSON import: {ids:?}");

        let netscape_html = r#"<!DOCTYPE NETSCAPE-Bookmark-file-1>
        <DL><p>
            <DT><H3>Reading</H3>
            <DL><p>
                <DT><A HREF="https://docs.rs/">Docs</A>
                <DT><A HREF="https://crates.io/">Crates</A>
            </DL><p>
        </DL><p>"#;
        let mut st_html = BrowserState::default();
        assert_eq!(st_html.import_bookmarks_from_str(netscape_html), 2);
        let mut html_ids = Vec::new();
        collect_ids(&st_html.bookmarks, &mut html_ids);
        let html_uniq: HashSet<u64> = html_ids.iter().copied().collect();
        assert_eq!(html_ids.len(), 3);
        assert_eq!(
            html_uniq.len(),
            html_ids.len(),
            "duplicate bookmark IDs in HTML import: {html_ids:?}"
        );
    }
}
