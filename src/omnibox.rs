use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::storage::{BookmarkNode, HistoryEntry, SearchEngine};
use crate::tab_manager::TabInfo;
use crate::url_cleaner::{
    build_search_url_with_engine, clean_tracking_url, extract_host, is_file_url, is_http_or_https,
    is_internal_url, is_view_source_http_url, local_path_from_input, resolve_input,
    resolve_input_with_options,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OmniboxItemKind {
    Url,
    Search,
    Path,
    Bookmark,
    History,
    Tab,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OmniboxSuggestion {
    pub kind: OmniboxItemKind,
    pub title: String,
    pub subtitle: String,
    pub target: String,
    pub fill_text: String,
    pub tab_id: Option<u64>,
    pub favicon_data_url: Option<String>,
    pub explorer_path: Option<String>,
    pub is_dir: bool,
}

pub struct OmniboxContext<'a> {
    pub tabs: &'a [TabInfo],
    pub active_tab_id: u64,
    pub bookmarks: &'a [BookmarkNode],
    pub history: &'a [HistoryEntry],
    pub is_incognito: bool,
    pub search_engine: SearchEngine,
    pub strip_tracking_params: bool,
}

struct FlatBookmark<'a> {
    title: &'a str,
    url: &'a str,
    favicon: Option<&'a str>,
}

fn collect_bookmarks<'a>(nodes: &'a [BookmarkNode], out: &mut Vec<FlatBookmark<'a>>) {
    for node in nodes {
        match node {
            BookmarkNode::Link {
                title,
                url,
                favicon_data_url,
                ..
            } => {
                out.push(FlatBookmark {
                    title,
                    url,
                    favicon: favicon_data_url.as_deref(),
                });
            }
            BookmarkNode::Folder { children, .. } => {
                collect_bookmarks(children, out);
            }
        }
    }
}

fn normalize_dedup_key(raw_url: &str) -> String {
    let cleaned = clean_tracking_url(raw_url);
    cleaned.trim().trim_end_matches('/').to_ascii_lowercase()
}

fn format_display_path(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn format_dir_fill_text(path: &Path) -> String {
    let mut s = format_display_path(path);
    if !s.ends_with('\\') && !s.ends_with('/') {
        s.push('\\');
    }
    s
}

fn is_unc_or_device_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        return true;
    }
    matches!(
        path.components().next(),
        Some(std::path::Component::Prefix(p))
            if matches!(
                p.kind(),
                std::path::Prefix::UNC(..)
                    | std::path::Prefix::VerbatimUNC(..)
                    | std::path::Prefix::DeviceNS(..)
            )
    )
}

fn list_path_completions(
    path: &Path,
    ends_with_sep: bool,
    max_entries: usize,
) -> Vec<OmniboxSuggestion> {
    if is_unc_or_device_path(path) {
        return Vec::new();
    }
    let (search_dir, prefix_lower, exact_dir_match) = if path.is_dir() {
        (path.to_path_buf(), String::new(), true)
    } else if ends_with_sep {
        return Vec::new();
    } else if let Some(parent) = path.parent() {
        let prefix = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        (parent.to_path_buf(), prefix, false)
    } else {
        return Vec::new();
    };

    let Ok(read_dir) = std::fs::read_dir(&search_dir) else {
        return Vec::new();
    };

    let mut entries: Vec<(bool, u8, String, PathBuf)> = Vec::new();
    for entry in read_dir.take(1000).flatten() {
        let entry_path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let lower_name = name.to_ascii_lowercase();
        let match_tier = if prefix_lower.is_empty() {
            if exact_dir_match { 0 } else { 1 }
        } else if lower_name.starts_with(&prefix_lower) {
            0
        } else if lower_name.contains(&prefix_lower) {
            1
        } else {
            continue;
        };
        let is_dir = entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false);
        entries.push((!is_dir, match_tier, lower_name, entry_path));
    }

    entries.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)).then(a.2.cmp(&b.2)));

    let mut out = Vec::new();
    for (not_dir, _, _, entry_path) in entries.into_iter().take(max_entries) {
        let is_dir = !not_dir;
        let display_path = format_display_path(&entry_path);
        let target = resolve_input(&display_path);
        let fill_text = if is_dir {
            format_dir_fill_text(&entry_path)
        } else {
            display_path.clone()
        };
        let name = entry_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&display_path)
            .to_string();
        out.push(OmniboxSuggestion {
            kind: OmniboxItemKind::Path,
            title: name,
            subtitle: if is_dir {
                format!("Folder · {display_path}")
            } else {
                format!("File · {display_path}")
            },
            target,
            fill_text,
            tab_id: None,
            favicon_data_url: None,
            explorer_path: Some(display_path),
            is_dir,
        });
    }
    out
}

fn score_match(tokens: &[String], title: &str, url: &str, base_bonus: i32) -> Option<i32> {
    let title_l = title.to_ascii_lowercase();
    let url_l = url.to_ascii_lowercase();
    let host_l = extract_host(url).unwrap_or_default();

    let mut score = base_bonus;
    for tok in tokens {
        let in_title = title_l.contains(tok);
        let in_url = url_l.contains(tok);
        if !in_title && !in_url {
            return None;
        }
        if host_l.starts_with(tok) || title_l.starts_with(tok) {
            score += 30;
        } else if title_l.split_whitespace().any(|w| w.starts_with(tok)) {
            score += 20;
        } else if in_title {
            score += 12;
        } else {
            score += 6;
        }
    }
    Some(score)
}

pub fn build_omnibox_suggestions(
    raw_query: &str,
    ctx: &OmniboxContext<'_>,
    max_items: usize,
) -> Vec<OmniboxSuggestion> {
    let limit = max_items.clamp(1, 12);
    let trimmed = raw_query.trim();

    let mut flat_bookmarks = Vec::new();
    collect_bookmarks(ctx.bookmarks, &mut flat_bookmarks);

    if trimmed.is_empty() {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for bm in flat_bookmarks {
            if out.len() >= limit {
                break;
            }
            let key = normalize_dedup_key(bm.url);
            if key.is_empty() || !seen.insert(key) {
                continue;
            }
            out.push(OmniboxSuggestion {
                kind: OmniboxItemKind::Bookmark,
                title: if bm.title.trim().is_empty() {
                    bm.url.to_string()
                } else {
                    bm.title.to_string()
                },
                subtitle: bm.url.to_string(),
                target: bm.url.to_string(),
                fill_text: bm.url.to_string(),
                tab_id: None,
                favicon_data_url: bm.favicon.map(str::to_string),
                explorer_path: None,
                is_dir: false,
            });
        }
        if !ctx.is_incognito {
            for h in ctx.history {
                if out.len() >= limit {
                    break;
                }
                if is_internal_url(&h.url) {
                    continue;
                }
                let key = normalize_dedup_key(&h.url);
                if key.is_empty() || !seen.insert(key) {
                    continue;
                }
                out.push(OmniboxSuggestion {
                    kind: OmniboxItemKind::History,
                    title: if h.title.trim().is_empty() {
                        h.url.clone()
                    } else {
                        h.title.clone()
                    },
                    subtitle: h.url.clone(),
                    target: h.url.clone(),
                    fill_text: h.url.clone(),
                    tab_id: None,
                    favicon_data_url: None,
                    explorer_path: None,
                    is_dir: false,
                });
            }
        }
        return out;
    }

    if let Some(path) = local_path_from_input(trimmed) {
        let is_unc = is_unc_or_device_path(&path);
        let display_path = format_display_path(&path);
        let resolved = if is_unc {
            url::Url::from_file_path(&path)
                .map(|u| u.to_string())
                .unwrap_or_else(|()| display_path.clone())
        } else {
            resolve_input(trimmed)
        };
        let is_dir = !is_unc && path.is_dir();
        let exact_fill = if is_dir {
            format_dir_fill_text(&path)
        } else {
            display_path.clone()
        };
        let mut out = Vec::with_capacity(limit);
        let mut seen_paths = HashSet::new();
        seen_paths.insert(display_path.to_ascii_lowercase());
        out.push(OmniboxSuggestion {
            kind: OmniboxItemKind::Path,
            title: display_path.clone(),
            subtitle: if is_unc {
                "Open network path".to_string()
            } else if is_dir {
                "Open local folder".to_string()
            } else if path.exists() {
                "Open local file".to_string()
            } else {
                format!("Open path · {resolved}")
            },
            target: resolved,
            fill_text: exact_fill,
            tab_id: None,
            favicon_data_url: None,
            explorer_path: (!is_unc).then_some(display_path),
            is_dir,
        });

        let ends_with_sep = trimmed.ends_with(['\\', '/']);
        let completions = if is_unc {
            Vec::new()
        } else {
            list_path_completions(&path, ends_with_sep, limit.saturating_sub(2).clamp(1, 6))
        };
        for item in completions {
            if out.len() + 1 >= limit {
                break;
            }
            if let Some(ep) = &item.explorer_path {
                if !seen_paths.insert(ep.to_ascii_lowercase()) {
                    continue;
                }
            }
            out.push(item);
        }

        if out.len() < limit {
            if let Some(search_url) = build_search_url_with_engine(trimmed, ctx.search_engine) {
                out.push(OmniboxSuggestion {
                    kind: OmniboxItemKind::Search,
                    title: trimmed.to_string(),
                    subtitle: format!("Search {}", ctx.search_engine.label()),
                    target: search_url,
                    fill_text: trimmed.to_string(),
                    tab_id: None,
                    favicon_data_url: None,
                    explorer_path: None,
                    is_dir: false,
                });
            }
        }
        out.truncate(limit);
        return out;
    }

    let resolved = resolve_input_with_options(trimmed, ctx.search_engine, ctx.strip_tracking_params);
    let is_direct_url = is_internal_url(&resolved)
        || is_file_url(&resolved)
        || is_view_source_http_url(&resolved)
        || (is_http_or_https(&resolved)
            && (is_http_or_https(trimmed)
                || !resolved.starts_with(ctx.search_engine.search_url_prefix())));

    let primary = if is_direct_url {
        OmniboxSuggestion {
            kind: OmniboxItemKind::Url,
            title: trimmed.to_string(),
            subtitle: resolved.clone(),
            target: resolved.clone(),
            fill_text: trimmed.to_string(),
            tab_id: None,
            favicon_data_url: None,
            explorer_path: None,
            is_dir: false,
        }
    } else {
        OmniboxSuggestion {
            kind: OmniboxItemKind::Search,
            title: trimmed.to_string(),
            subtitle: format!("Search {}", ctx.search_engine.label()),
            target: resolved.clone(),
            fill_text: trimmed.to_string(),
            tab_id: None,
            favicon_data_url: None,
            explorer_path: None,
            is_dir: false,
        }
    };

    let tokens: Vec<String> = trimmed
        .split_whitespace()
        .map(|s| s.to_ascii_lowercase())
        .collect();

    let mut ranked: Vec<(i32, usize, OmniboxSuggestion)> = Vec::new();
    let mut order_seq = 0usize;

    for tab in ctx.tabs {
        if tab.id == ctx.active_tab_id || is_internal_url(&tab.url) {
            continue;
        }
        if let Some(score) = score_match(&tokens, &tab.title, &tab.url, 40) {
            order_seq += 1;
            ranked.push((
                score,
                order_seq,
                OmniboxSuggestion {
                    kind: OmniboxItemKind::Tab,
                    title: if tab.title.trim().is_empty() {
                        tab.url.clone()
                    } else {
                        tab.title.clone()
                    },
                    subtitle: format!("Switch to tab · {}", tab.url),
                    target: tab.url.clone(),
                    fill_text: tab.url.clone(),
                    tab_id: Some(tab.id),
                    favicon_data_url: tab.favicon_data_url.clone(),
                    explorer_path: None,
                    is_dir: false,
                },
            ));
        }
    }

    for bm in flat_bookmarks {
        if let Some(score) = score_match(&tokens, bm.title, bm.url, 25) {
            order_seq += 1;
            ranked.push((
                score,
                order_seq,
                OmniboxSuggestion {
                    kind: OmniboxItemKind::Bookmark,
                    title: if bm.title.trim().is_empty() {
                        bm.url.to_string()
                    } else {
                        bm.title.to_string()
                    },
                    subtitle: bm.url.to_string(),
                    target: bm.url.to_string(),
                    fill_text: bm.url.to_string(),
                    tab_id: None,
                    favicon_data_url: bm.favicon.map(str::to_string),
                    explorer_path: None,
                    is_dir: false,
                },
            ));
        }
    }

    if !ctx.is_incognito {
        for h in ctx.history {
            if is_internal_url(&h.url) {
                continue;
            }
            if let Some(score) = score_match(&tokens, &h.title, &h.url, 10) {
                order_seq += 1;
                ranked.push((
                    score,
                    order_seq,
                    OmniboxSuggestion {
                        kind: OmniboxItemKind::History,
                        title: if h.title.trim().is_empty() {
                            h.url.clone()
                        } else {
                            h.title.clone()
                        },
                        subtitle: h.url.clone(),
                        target: h.url.clone(),
                        fill_text: h.url.clone(),
                        tab_id: None,
                        favicon_data_url: None,
                        explorer_path: None,
                        is_dir: false,
                    },
                ));
            }
        }
    }

    ranked.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));

    let mut seen = HashSet::new();
    seen.insert(normalize_dedup_key(&primary.target));

    let reserve_search_fallback =
        usize::from(is_direct_url && build_search_url_with_engine(trimmed, ctx.search_engine).is_some());
    let mut out = Vec::with_capacity(limit);
    out.push(primary);

    for (_, _, item) in ranked {
        if out.len() + reserve_search_fallback >= limit {
            break;
        }
        let key = normalize_dedup_key(&item.target);
        if key.is_empty() || (item.kind != OmniboxItemKind::Tab && !seen.insert(key)) {
            continue;
        }
        out.push(item);
    }

    if is_direct_url && out.len() < limit {
        if let Some(search_url) = build_search_url_with_engine(trimmed, ctx.search_engine) {
            out.push(OmniboxSuggestion {
                kind: OmniboxItemKind::Search,
                title: trimmed.to_string(),
                subtitle: format!("Search {}", ctx.search_engine.label()),
                target: search_url,
                fill_text: trimmed.to_string(),
                tab_id: None,
                favicon_data_url: None,
                explorer_path: None,
                is_dir: false,
            });
        }
    }

    out.truncate(limit);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tab_manager::TabStateMachine;

    #[test]
    fn test_omnibox_empty_query_returns_bookmarks_then_history_respecting_incognito() {
        let sm = TabStateMachine::new();
        let bookmarks = vec![BookmarkNode::Folder {
            id: 10,
            title: "Work".to_string(),
            children: vec![BookmarkNode::Link {
                id: 11,
                title: "GitHub".to_string(),
                url: "https://github.com/".to_string(),
                favicon_data_url: None,
                icon_only: false,
            }],
        }];
        let history = vec![
            HistoryEntry {
                url: "https://github.com/".to_string(),
                title: "GitHub".to_string(),
                visited_at_unix: 20,
            },
            HistoryEntry {
                url: "https://docs.rs/".to_string(),
                title: "Docs.rs".to_string(),
                visited_at_unix: 10,
            },
        ];

        let normal = build_omnibox_suggestions(
            "   ",
            &OmniboxContext {
                tabs: sm.tabs(),
                active_tab_id: sm.active_tab_id(),
                bookmarks: &bookmarks,
                history: &history,
                is_incognito: false,
                search_engine: SearchEngine::Google,
                strip_tracking_params: true,
            },
            8,
        );
        assert_eq!(normal.len(), 2);
        assert_eq!(normal[0].kind, OmniboxItemKind::Bookmark);
        assert_eq!(normal[1].kind, OmniboxItemKind::History);
        assert_eq!(normal[1].target, "https://docs.rs/");

        let incog = build_omnibox_suggestions(
            "",
            &OmniboxContext {
                tabs: sm.tabs(),
                active_tab_id: sm.active_tab_id(),
                bookmarks: &bookmarks,
                history: &history,
                is_incognito: true,
                search_engine: SearchEngine::Google,
                strip_tracking_params: true,
            },
            8,
        );
        assert_eq!(incog.len(), 1);
        assert_eq!(incog[0].kind, OmniboxItemKind::Bookmark);
    }

    #[test]
    fn test_omnibox_search_and_url_suggestions_include_tabs_bookmarks_and_history() {
        let mut sm = TabStateMachine::new();
        let t1 = sm.active_tab_id();
        sm.navigate_to_url(t1, "https://example.com/");
        let t2 = sm.new_background_tab("https://doc.rust-lang.org/book/");
        sm.update_tab_meta(t2, Some("The Rust Programming Language".to_string()), None);

        let bookmarks = vec![BookmarkNode::Link {
            id: 1,
            title: "Rust Async Book".to_string(),
            url: "https://rust-lang.github.io/async-book/".to_string(),
            favicon_data_url: None,
            icon_only: false,
        }];
        let history = vec![HistoryEntry {
            url: "https://crates.io/crates/serde".to_string(),
            title: "crates.io: serde".to_string(),
            visited_at_unix: 100,
        }];

        let search_res = build_omnibox_suggestions(
            "rust",
            &OmniboxContext {
                tabs: sm.tabs(),
                active_tab_id: t1,
                bookmarks: &bookmarks,
                history: &history,
                is_incognito: false,
                search_engine: SearchEngine::Google,
                strip_tracking_params: true,
            },
            8,
        );
        assert_eq!(search_res[0].kind, OmniboxItemKind::Search);
        assert_eq!(
            search_res[0].target,
            "https://www.google.com/search?q=rust"
        );
        assert!(search_res.iter().any(|s| s.kind == OmniboxItemKind::Tab && s.tab_id == Some(t2)));
        assert!(search_res
            .iter()
            .any(|s| s.kind == OmniboxItemKind::Bookmark && s.title == "Rust Async Book"));

        let ddg_res = build_omnibox_suggestions(
            "rust",
            &OmniboxContext {
                tabs: sm.tabs(),
                active_tab_id: t1,
                bookmarks: &bookmarks,
                history: &history,
                is_incognito: false,
                search_engine: SearchEngine::DuckDuckGo,
                strip_tracking_params: true,
            },
            8,
        );
        assert_eq!(ddg_res[0].target, "https://duckduckgo.com/?q=rust");
        assert_eq!(ddg_res[0].subtitle, "Search DuckDuckGo");

        let url_res = build_omnibox_suggestions(
            "crates.io",
            &OmniboxContext {
                tabs: sm.tabs(),
                active_tab_id: t1,
                bookmarks: &bookmarks,
                history: &history,
                is_incognito: false,
                search_engine: SearchEngine::Google,
                strip_tracking_params: true,
            },
            8,
        );
        assert_eq!(url_res[0].kind, OmniboxItemKind::Url);
        assert_eq!(url_res[0].target, "https://crates.io/");
        assert!(url_res.iter().any(|s| s.kind == OmniboxItemKind::History));
        assert_eq!(url_res.last().unwrap().kind, OmniboxItemKind::Search);
    }

    #[test]
    fn test_omnibox_local_path_autocomplete_orders_folders_first_and_filters_prefix() {
        let dir = std::env::temp_dir().join(format!("tpt_omnibox_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sub = dir.join("alpha_folder");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(dir.join("alpha_notes.txt"), b"hi").unwrap();
        std::fs::write(dir.join("beta_file.html"), b"<b>hi</b>").unwrap();

        let sm = TabStateMachine::new();
        let dir_str = format!("{}\\", dir.display());
        let all_items = build_omnibox_suggestions(
            &dir_str,
            &OmniboxContext {
                tabs: sm.tabs(),
                active_tab_id: sm.active_tab_id(),
                bookmarks: &[],
                history: &[],
                is_incognito: false,
                search_engine: SearchEngine::Google,
                strip_tracking_params: true,
            },
            8,
        );
        assert_eq!(all_items[0].kind, OmniboxItemKind::Path);
        assert!(all_items[0].explorer_path.is_some());
        let child_titles: Vec<&str> = all_items
            .iter()
            .filter(|s| s.kind == OmniboxItemKind::Path)
            .skip(1)
            .map(|s| s.title.as_str())
            .collect();
        assert_eq!(
            child_titles,
            vec!["alpha_folder", "alpha_notes.txt", "beta_file.html"]
        );
        assert!(all_items[1].fill_text.ends_with('\\'));

        let prefix_query = dir.join("al").to_string_lossy().into_owned();
        let filtered = build_omnibox_suggestions(
            &prefix_query,
            &OmniboxContext {
                tabs: sm.tabs(),
                active_tab_id: sm.active_tab_id(),
                bookmarks: &[],
                history: &[],
                is_incognito: false,
                search_engine: SearchEngine::Google,
                strip_tracking_params: true,
            },
            8,
        );
        assert!(filtered
            .iter()
            .filter(|s| s.kind == OmniboxItemKind::Path)
            .skip(1)
            .all(|s| s.title.starts_with("alpha")));
        assert!(!filtered.iter().any(|s| s.title == "beta_file.html"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_omnibox_explicit_search_engine_url_and_unc_path_nonblocking() {
        let sm = TabStateMachine::new();
        let explicit_google = build_omnibox_suggestions(
            "https://www.google.com/search?q=rust",
            &OmniboxContext {
                tabs: sm.tabs(),
                active_tab_id: sm.active_tab_id(),
                bookmarks: &[],
                history: &[],
                is_incognito: true,
                search_engine: SearchEngine::Google,
                strip_tracking_params: true,
            },
            8,
        );
        assert_eq!(explicit_google[0].kind, OmniboxItemKind::Url);
        assert_eq!(
            explicit_google[0].target,
            "https://www.google.com/search?q=rust"
        );

        let unc = build_omnibox_suggestions(
            r"\\192.0.2.1\share\secret",
            &OmniboxContext {
                tabs: sm.tabs(),
                active_tab_id: sm.active_tab_id(),
                bookmarks: &[],
                history: &[],
                is_incognito: false,
                search_engine: SearchEngine::Google,
                strip_tracking_params: true,
            },
            8,
        );
        assert_eq!(unc[0].kind, OmniboxItemKind::Path);
        assert_eq!(unc[0].subtitle, "Open network path");
        assert!(!unc[0].is_dir);
    }
}
