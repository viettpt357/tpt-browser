use std::collections::HashSet;
use std::path::{Path, PathBuf};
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bookmark {
    pub title: String,
    pub url: String,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedTab {
    pub url: String,
    pub title: String,
    pub pinned: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserState {
    pub bookmarks: Vec<Bookmark>,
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
}

impl Default for BrowserState {
    fn default() -> Self {
        Self {
            bookmarks: vec![
                Bookmark {
                    title: "Google".to_string(),
                    url: "https://www.google.com/".to_string(),
                },
                Bookmark {
                    title: "YouTube".to_string(),
                    url: "https://www.youtube.com/".to_string(),
                },
                Bookmark {
                    title: "GitHub".to_string(),
                    url: "https://github.com/".to_string(),
                },
                Bookmark {
                    title: "Gmail".to_string(),
                    url: "https://mail.google.com/".to_string(),
                },
            ],
            disabled_shield_hosts: HashSet::new(),
            saved_tabs: Vec::new(),
            history: Vec::new(),
            history_auto_delete: HistoryAutoDelete::Never,
            downloads: Vec::new(),
            download_dir: None,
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
        loaded.bookmarks.retain(|b| is_http_or_https(&b.url));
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
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        let tmp_path = path.with_extension("json.tmp");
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

    pub fn is_bookmarked(&self, url: &str) -> bool {
        let trimmed = url.trim();
        self.bookmarks.iter().any(|b| b.url == trimmed)
    }

    pub fn toggle_bookmark(&mut self, title: &str, url: &str) -> bool {
        let clean_url = url.trim();
        if !is_http_or_https(clean_url) {
            return false;
        }
        if let Some(idx) = self.bookmarks.iter().position(|b| b.url == clean_url) {
            self.bookmarks.remove(idx);
            false
        } else {
            let trimmed_title: String = title.trim().chars().take(120).collect();
            let label = if trimmed_title.is_empty() {
                extract_host(clean_url).unwrap_or_else(|| clean_url.to_string())
            } else {
                trimmed_title
            };
            self.bookmarks.push(Bookmark {
                title: label,
                url: clean_url.to_string(),
            });
            true
        }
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

    pub fn save_tabs(&mut self, tabs: &[crate::tab_manager::TabInfo]) {
        self.saved_tabs = tabs
            .iter()
            .filter(|t| !t.url.starts_with("velo://"))  // Don't save new tab pages
            .map(|t| SavedTab {
                url: t.url.clone(),
                title: t.title.clone(),
                pinned: t.pinned,
            })
            .collect();
        let _ = self.save();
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

    pub fn set_download_dir(&mut self, dir: Option<String>) {
        self.download_dir = dir
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && Path::new(s).is_dir());
    }

    /// Build a collision-free save path inside `dir` while stripping path traversal and
    /// Windows-disallowed filename characters.
    pub fn resolve_unique_download_path(dir: &Path, filename: &str) -> Option<PathBuf> {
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
        if !candidate.exists() {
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
            if !next_path.exists() {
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
    fn test_paths_under_localappdata_velobrowser() {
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
}
