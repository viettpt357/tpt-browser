use std::collections::HashSet;
use std::time::{Duration, Instant};

use crate::url_cleaner::{
    extract_host, is_internal_url, BOOKMARKS_URL, DOWNLOADS_URL, HISTORY_URL, NEWTAB_URL,
    SETTINGS_URL, WELCOME_URL,
};

pub const MAX_TAB_HISTORY: usize = 64;
const HISTORY_TRAVERSAL_WINDOW: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryTraversalDirection {
    Back,
    Forward,
}

#[derive(Debug, Clone)]
struct LastAutoNav {
    from_url: String,
    to_url: String,
    prev_back_floor: usize,
    prev_forward_stack: Vec<String>,
    pushed: bool,
    evicted_front: Option<String>,
}

use serde::{Deserialize, Serialize};

pub const TAB_GROUP_COLORS: &[&str] = &[
    "blue", "green", "amber", "red", "purple", "pink", "teal", "gray",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabGroup {
    pub id: u64,
    pub name: String,
    pub color: String,
    #[serde(default)]
    pub collapsed: bool,
}

#[derive(Debug, Clone)]
pub struct TabInfo {
    pub id: u64,
    pub title: String,
    pub url: String,
    pub hibernated: bool,
    pub pinned: bool,
    pub loading: bool,
    pub zoom_factor: f64,
    pub favicon_data_url: Option<String>,
    pub blocked_count: u64,
    pub audible: bool,
    pub muted: bool,
    pub volume: u8,
    pub group_id: Option<u64>,
    pub last_active: Instant,
    pub back_stack: Vec<String>,
    pub forward_stack: Vec<String>,
    pub webview_can_go_back: bool,
    pub webview_can_go_forward: bool,
    pub webview_back_floor: usize,
    pub history_traversal: Option<(HistoryTraversalDirection, Instant)>,
    pub has_loaded_content: bool,
    last_auto_nav: Option<LastAutoNav>,
}

impl TabInfo {
    pub fn default_title_for_url(url: &str) -> String {
        if url.eq_ignore_ascii_case(HISTORY_URL) {
            "History".to_string()
        } else if url.eq_ignore_ascii_case(DOWNLOADS_URL) {
            "Downloads".to_string()
        } else if url.eq_ignore_ascii_case(SETTINGS_URL) {
            "Settings".to_string()
        } else if url.eq_ignore_ascii_case(BOOKMARKS_URL) {
            "Bookmarks".to_string()
        } else if url.eq_ignore_ascii_case(WELCOME_URL) {
            "Welcome".to_string()
        } else if is_internal_url(url) {
            "New Tab".to_string()
        } else {
            extract_host(url).unwrap_or_else(|| "Loading...".to_string())
        }
    }

    pub fn can_go_back(&self) -> bool {
        (!self.hibernated && !is_internal_url(&self.url) && self.webview_can_go_back)
            || !self.back_stack.is_empty()
    }

    pub fn can_go_forward(&self) -> bool {
        (!self.hibernated && !is_internal_url(&self.url) && self.webview_can_go_forward)
            || !self.forward_stack.is_empty()
    }
}

fn push_bounded_history_url(stack: &mut Vec<String>, url: String) -> usize {
    if url.is_empty() || stack.last().is_some_and(|last| last == &url) {
        return 0;
    }
    stack.push(url);
    if stack.len() > MAX_TAB_HISTORY {
        let excess = stack.len() - MAX_TAB_HISTORY;
        stack.drain(..excess);
        excess
    } else {
        0
    }
}

fn push_tab_back_entry(tab: &mut TabInfo, url: String) {
    let trimmed = push_bounded_history_url(&mut tab.back_stack, url);
    tab.webview_back_floor = tab.webview_back_floor.saturating_sub(trimmed);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActivateOutcome {
    pub tab_id: u64,
    pub woke_from_hibernation: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloseOutcome {
    pub closed_id: u64,
    pub new_active_id: u64,
    pub closed_last_tab: bool,
    pub woke_active_from_hibernation: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosedTab {
    pub title: String,
    pub url: String,
    #[serde(default)]
    pub favicon_data_url: Option<String>,
}

const MAX_CLOSED_TABS: usize = 25;

pub struct TabStateMachine {
    tabs: Vec<TabInfo>,
    groups: Vec<TabGroup>,
    closed_tabs: Vec<ClosedTab>,
    active_tab_id: u64,
    next_id: u64,
    next_group_id: u64,
    total_session_blocked: u64,
}

impl Default for TabStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl TabStateMachine {
    pub fn new() -> Self {
        let mut sm = Self {
            tabs: Vec::new(),
            groups: Vec::new(),
            closed_tabs: Vec::new(),
            active_tab_id: 0,
            next_id: 1,
            next_group_id: 1,
            total_session_blocked: 0,
        };
        sm.new_tab(NEWTAB_URL);
        sm
    }

    pub fn from_transferred_tab(mut tab: TabInfo) -> Self {
        tab.id = 1;
        tab.hibernated = false;
        tab.group_id = None;
        tab.last_active = Instant::now();
        Self {
            tabs: vec![tab],
            groups: Vec::new(),
            closed_tabs: Vec::new(),
            active_tab_id: 1,
            next_id: 2,
            next_group_id: 1,
            total_session_blocked: 0,
        }
    }

    pub fn insert_transferred_tab(&mut self, mut tab: TabInfo) -> u64 {
        let now = Instant::now();
        if let Some(prev) = self.get_tab_mut(self.active_tab_id) {
            prev.last_active = now;
        }
        let id = self.next_id;
        self.next_id += 1;
        tab.id = id;
        tab.hibernated = false;
        tab.group_id = None;
        tab.last_active = now;
        if tab.pinned {
            let pinned_end = self.pinned_count();
            self.tabs.insert(pinned_end, tab);
        } else {
            self.tabs.push(tab);
        }
        self.active_tab_id = id;
        id
    }

    pub fn pinned_count(&self) -> usize {
        self.tabs.iter().take_while(|t| t.pinned).count()
    }

    pub fn tabs(&self) -> &[TabInfo] {
        &self.tabs
    }

    pub fn active_tab_id(&self) -> u64 {
        self.active_tab_id
    }

    pub fn active_tab(&self) -> Option<&TabInfo> {
        self.get_tab(self.active_tab_id)
    }

    pub fn get_tab(&self, id: u64) -> Option<&TabInfo> {
        self.tabs.iter().find(|t| t.id == id)
    }

    pub fn get_tab_mut(&mut self, id: u64) -> Option<&mut TabInfo> {
        self.tabs.iter_mut().find(|t| t.id == id)
    }

    pub fn total_session_blocked(&self) -> u64 {
        self.total_session_blocked
    }

    fn push_tab(
        &mut self,
        url: &str,
        title: Option<&str>,
        make_active: bool,
        hibernated: bool,
        pinned: bool,
    ) -> u64 {
        let now = Instant::now();
        if make_active {
            if let Some(prev) = self.get_tab_mut(self.active_tab_id) {
                prev.last_active = now;
            }
        }

        let id = self.next_id;
        self.next_id += 1;

        let clean_url = if url.trim().is_empty() {
            NEWTAB_URL.to_string()
        } else {
            url.trim().to_string()
        };

        let resolved_title = title
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| TabInfo::default_title_for_url(&clean_url));

        let tab = TabInfo {
            id,
            title: resolved_title,
            url: clean_url.clone(),
            hibernated,
            pinned,
            loading: !hibernated && !is_internal_url(&clean_url),
            zoom_factor: 1.0,
            favicon_data_url: None,
            blocked_count: 0,
            audible: false,
            muted: false,
            volume: 100,
            group_id: None,
            last_active: now,
            back_stack: Vec::new(),
            forward_stack: Vec::new(),
            webview_can_go_back: false,
            webview_can_go_forward: false,
            webview_back_floor: 0,
            history_traversal: None,
            has_loaded_content: false,
            last_auto_nav: None,
        };
        if pinned {
            let pinned_end = self.pinned_count();
            self.tabs.insert(pinned_end, tab);
        } else {
            self.tabs.push(tab);
        }
        if make_active || self.active_tab_id == 0 {
            self.active_tab_id = id;
        }
        id
    }

    pub fn new_tab(&mut self, url: &str) -> u64 {
        self.push_tab(url, None, true, false, false)
    }

    pub fn new_background_tab(&mut self, url: &str) -> u64 {
        self.push_tab(url, None, false, false, false)
    }

    pub fn new_restored_tab(
        &mut self,
        url: &str,
        title: &str,
        pinned: bool,
        make_active: bool,
    ) -> u64 {
        let hibernated = !make_active && !pinned && !is_internal_url(url);
        let id = self.push_tab(url, Some(title), make_active, hibernated, pinned);
        if !is_internal_url(url) {
            if let Some(tab) = self.get_tab_mut(id) {
                tab.has_loaded_content = true;
            }
        }
        if !make_active {
            self.set_loading(id, false);
        }
        id
    }

    pub fn activate_tab(&mut self, id: u64) -> Option<ActivateOutcome> {
        if !self.tabs.iter().any(|t| t.id == id) {
            return None;
        }
        let now = Instant::now();
        if self.active_tab_id != id {
            if let Some(prev) = self.get_tab_mut(self.active_tab_id) {
                prev.last_active = now;
            }
        }

        let tab = self.get_tab_mut(id)?;
        let woke = tab.hibernated;
        tab.hibernated = false;
        tab.last_active = now;
        self.active_tab_id = id;

        Some(ActivateOutcome {
            tab_id: id,
            woke_from_hibernation: woke,
        })
    }

    pub fn cycle_tab(&mut self, forward: bool) -> Option<ActivateOutcome> {
        if self.tabs.is_empty() {
            return None;
        }
        let current_idx = self
            .tabs
            .iter()
            .position(|t| t.id == self.active_tab_id)
            .unwrap_or(0);
        let len = self.tabs.len();
        let next_idx = if forward {
            (current_idx + 1) % len
        } else {
            (current_idx + len - 1) % len
        };
        let target_id = self.tabs[next_idx].id;
        self.activate_tab(target_id)
    }

    /// Activates tab by 1-based shortcut number (`1..=8` selects tab index `0..=7`, `9` selects the last tab).
    pub fn activate_tab_by_number(&mut self, num: usize) -> Option<ActivateOutcome> {
        if self.tabs.is_empty() || !(1..=9).contains(&num) {
            return None;
        }
        let target_id = if num == 9 {
            self.tabs.last()?.id
        } else {
            self.tabs.get(num - 1)?.id
        };
        self.activate_tab(target_id)
    }

    pub fn toggle_pin(&mut self, id: u64) -> Option<bool> {
        let idx = self.tabs.iter().position(|t| t.id == id)?;
        let new_pinned = !self.tabs[idx].pinned;
        self.tabs[idx].pinned = new_pinned;
        if new_pinned {
            self.tabs[idx].hibernated = false;
        }
        // Keep pinned tabs grouped cleanly at the left edge of the tab strip.
        let pinned_boundary = self
            .tabs
            .iter()
            .enumerate()
            .filter(|(i, t)| *i != idx && t.pinned)
            .map(|(i, _)| i + if i < idx { 1 } else { 0 })
            .next_back()
            .unwrap_or(0);
        let tab = self.tabs.remove(idx);
        let insert_idx = if new_pinned {
            pinned_boundary.min(self.tabs.len())
        } else {
            self.tabs.iter().take_while(|t| t.pinned).count()
        };
        self.tabs.insert(insert_idx, tab);
        Some(new_pinned)
    }

    fn insert_tab_after(&mut self, after_id: u64, url: &str, make_active: bool) -> u64 {
        let new_id = if make_active {
            self.new_tab(url)
        } else {
            self.new_background_tab(url)
        };
        if let Some(pos) = self.tabs.iter().position(|t| t.id == after_id) {
            if let Some(cur) = self.tabs.iter().position(|t| t.id == new_id) {
                let target = if cur < pos { pos } else { pos + 1 };
                self.move_tab(new_id, target);
            }
        }
        new_id
    }

    pub fn new_tab_after(&mut self, after_id: u64, url: &str) -> u64 {
        self.insert_tab_after(after_id, url, true)
    }

    pub fn new_background_tab_after(&mut self, after_id: u64, url: &str) -> u64 {
        self.insert_tab_after(after_id, url, false)
    }

    pub fn duplicate_tab(&mut self, id: u64) -> Option<u64> {
        let url = self.get_tab(id)?.url.clone();
        Some(self.new_tab_after(id, &url))
    }

    pub fn close_other_tabs(&mut self, keep_id: u64) -> Vec<u64> {
        let Some(_) = self.get_tab(keep_id) else {
            return Vec::new();
        };
        let to_close: Vec<u64> = self
            .tabs
            .iter()
            .filter(|t| t.id != keep_id && !t.pinned)
            .map(|t| t.id)
            .collect();
        self.close_batch_tabs(&to_close, keep_id);
        to_close
    }

    pub fn close_tabs_to_right(&mut self, id: u64) -> Vec<u64> {
        let Some(pos) = self.tabs.iter().position(|t| t.id == id) else {
            return Vec::new();
        };
        let to_close: Vec<u64> = self.tabs[pos + 1..]
            .iter()
            .filter(|t| !t.pinned)
            .map(|t| t.id)
            .collect();
        self.close_batch_tabs(&to_close, id);
        to_close
    }

    fn close_batch_tabs(&mut self, ids: &[u64], fallback_active_id: u64) {
        if ids.is_empty() {
            return;
        }
        let close_set: HashSet<u64> = ids.iter().copied().collect();
        let mut active_closed = false;
        let mut retained = Vec::with_capacity(self.tabs.len());
        for tab in self.tabs.drain(..) {
            if close_set.contains(&tab.id) {
                if tab.id == self.active_tab_id {
                    active_closed = true;
                }
                if !is_internal_url(&tab.url) {
                    self.closed_tabs.push(ClosedTab {
                        title: tab.title,
                        url: tab.url,
                        favicon_data_url: tab.favicon_data_url,
                    });
                }
            } else {
                retained.push(tab);
            }
        }
        if self.closed_tabs.len() > MAX_CLOSED_TABS {
            let excess = self.closed_tabs.len() - MAX_CLOSED_TABS;
            self.closed_tabs.drain(..excess);
        }
        self.tabs = retained;
        self.prune_empty_groups();
        if self.tabs.is_empty() {
            self.active_tab_id = 0;
            return;
        }
        if active_closed || !self.tabs.iter().any(|t| t.id == self.active_tab_id) {
            if self.tabs.iter().any(|t| t.id == fallback_active_id) {
                self.activate_tab(fallback_active_id);
            } else if let Some(first_id) = self.tabs.first().map(|t| t.id) {
                self.activate_tab(first_id);
            }
        }
    }

    pub fn sort_tabs_by_title(&mut self) -> bool {
        if self.tabs.len() <= 1 {
            return false;
        }
        let before: Vec<u64> = self.tabs.iter().map(|t| t.id).collect();
        self.tabs.sort_by(|a, b| {
            b.pinned
                .cmp(&a.pinned)
                .then_with(|| a.title.to_ascii_lowercase().cmp(&b.title.to_ascii_lowercase()))
                .then_with(|| a.id.cmp(&b.id))
        });
        let after: Vec<u64> = self.tabs.iter().map(|t| t.id).collect();
        before != after
    }

    /// Reorders `tab_id` to `to_index` within its pinned/unpinned partition.
    pub fn move_tab(&mut self, tab_id: u64, to_index: usize) -> bool {
        let Some(from_index) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return false;
        };
        if self.tabs.len() <= 1 {
            return false;
        }
        let pinned_count = self.tabs.iter().filter(|t| t.pinned).count();
        let target = if self.tabs[from_index].pinned {
            to_index.min(pinned_count.saturating_sub(1))
        } else {
            to_index.clamp(pinned_count, self.tabs.len() - 1)
        };
        if from_index == target {
            return false;
        }
        let tab = self.tabs.remove(from_index);
        self.tabs.insert(target, tab);
        true
    }

    pub fn hibernate_tab(&mut self, id: u64) -> bool {
        if id == self.active_tab_id {
            return false;
        }
        let Some(tab) = self.get_tab_mut(id) else {
            return false;
        };
        if tab.pinned || tab.hibernated {
            return false;
        }
        tab.hibernated = true;
        tab.loading = false;
        tab.audible = false;
        true
    }

    pub fn hibernate_background_tabs(&mut self, busy_ids: &HashSet<u64>) -> Vec<u64> {
        let active_id = self.active_tab_id;
        let mut hibernated_ids = Vec::new();
        for tab in &mut self.tabs {
            if tab.id != active_id
                && !tab.pinned
                && !tab.hibernated
                && !tab.audible
                && !busy_ids.contains(&tab.id)
            {
                tab.hibernated = true;
                tab.loading = false;
                tab.audible = false;
                hibernated_ids.push(tab.id);
            }
        }
        hibernated_ids
    }

    #[cfg(test)]
    pub fn collect_idle_tabs_for_hibernation(
        &mut self,
        now: Instant,
        idle_threshold: Duration,
    ) -> Vec<u64> {
        let empty = HashSet::new();
        self.collect_idle_tabs_for_hibernation_excluding(now, idle_threshold, &empty)
    }

    pub fn collect_idle_tabs_for_hibernation_excluding(
        &mut self,
        now: Instant,
        idle_threshold: Duration,
        busy_ids: &HashSet<u64>,
    ) -> Vec<u64> {
        let active_id = self.active_tab_id;
        let mut hibernated_ids = Vec::new();
        for tab in &mut self.tabs {
            if tab.id != active_id
                && !tab.pinned
                && !tab.hibernated
                && !tab.audible
                && !busy_ids.contains(&tab.id)
                && now.saturating_duration_since(tab.last_active) >= idle_threshold
            {
                tab.hibernated = true;
                tab.loading = false;
                tab.audible = false;
                hibernated_ids.push(tab.id);
            }
        }
        hibernated_ids
    }

    pub fn touch_last_active(&mut self, id: u64, now: Instant) {
        if let Some(tab) = self.get_tab_mut(id) {
            tab.last_active = now;
        }
    }

    pub fn mark_loaded_content(&mut self, id: u64) {
        if let Some(tab) = self.get_tab_mut(id) {
            if !is_internal_url(&tab.url) && !tab.url.eq_ignore_ascii_case("about:blank") {
                tab.has_loaded_content = true;
            }
        }
    }

    pub fn is_transient_download_tab(&self, id: u64) -> bool {
        if self.tabs.len() <= 1 {
            return false;
        }
        let Some(tab) = self.get_tab(id) else {
            return false;
        };
        !tab.pinned
            && !tab.has_loaded_content
            && !is_internal_url(&tab.url)
            && !tab.webview_can_go_back
            && !tab
                .back_stack
                .iter()
                .any(|u| !is_internal_url(u) && !u.eq_ignore_ascii_case("about:blank"))
    }

    pub fn close_tab(&mut self, id: u64) -> Option<CloseOutcome> {
        self.close_tab_inner(id, true, false)
    }

    pub fn close_transient_tab(&mut self, id: u64) -> Option<CloseOutcome> {
        self.close_tab_inner(id, false, true)
    }

    fn close_tab_inner(
        &mut self,
        id: u64,
        record_history: bool,
        prefer_left_neighbor: bool,
    ) -> Option<CloseOutcome> {
        let idx = self.tabs.iter().position(|t| t.id == id)?;
        let removed = self.tabs.remove(idx);
        self.prune_empty_groups();
        if record_history && !is_internal_url(&removed.url) {
            self.closed_tabs.push(ClosedTab {
                title: removed.title,
                url: removed.url,
                favicon_data_url: removed.favicon_data_url,
            });
            if self.closed_tabs.len() > MAX_CLOSED_TABS {
                let excess = self.closed_tabs.len() - MAX_CLOSED_TABS;
                self.closed_tabs.drain(..excess);
            }
        }

        if self.tabs.is_empty() {
            self.active_tab_id = 0;
            self.prune_empty_groups();
            return Some(CloseOutcome {
                closed_id: id,
                new_active_id: 0,
                closed_last_tab: true,
                woke_active_from_hibernation: false,
            });
        }

        let mut woke = false;
        if self.active_tab_id == id {
            let fallback_idx = if prefer_left_neighbor {
                idx.saturating_sub(1)
            } else {
                idx.min(self.tabs.len() - 1)
            };
            let next_id = self.tabs[fallback_idx].id;
            if let Some(outcome) = self.activate_tab(next_id) {
                woke = outcome.woke_from_hibernation;
            }
        }

        Some(CloseOutcome {
            closed_id: id,
            new_active_id: self.active_tab_id,
            closed_last_tab: false,
            woke_active_from_hibernation: woke,
        })
    }

    /// Removes a tab to move it to a new window without recording it in `closed_tabs`.
    /// Returns `None` if it is the last remaining tab.
    pub fn detach_tab(&mut self, id: u64) -> Option<(TabInfo, CloseOutcome)> {
        if self.tabs.len() <= 1 {
            return None;
        }
        let idx = self.tabs.iter().position(|t| t.id == id)?;
        let removed = self.tabs.remove(idx);
        self.prune_empty_groups();

        let mut woke = false;
        if self.active_tab_id == id {
            let fallback_idx = idx.min(self.tabs.len() - 1);
            let next_id = self.tabs[fallback_idx].id;
            if let Some(outcome) = self.activate_tab(next_id) {
                woke = outcome.woke_from_hibernation;
            }
        }

        Some((
            removed,
            CloseOutcome {
                closed_id: id,
                new_active_id: self.active_tab_id,
                closed_last_tab: false,
                woke_active_from_hibernation: woke,
            },
        ))
    }

    pub fn pop_recently_closed_tab(&mut self) -> Option<String> {
        self.closed_tabs.pop().map(|c| c.url)
    }

    pub fn recently_closed_tabs(&self) -> &[ClosedTab] {
        &self.closed_tabs
    }

    pub fn remove_recently_closed_url(&mut self, url: &str) -> bool {
        let before = self.closed_tabs.len();
        self.closed_tabs.retain(|c| c.url != url);
        self.closed_tabs.len() != before
    }

    pub fn has_recently_closed_tabs(&self) -> bool {
        !self.closed_tabs.is_empty()
    }

    pub fn set_loading(&mut self, id: u64, loading: bool) -> bool {
        let Some(tab) = self.get_tab_mut(id) else {
            return false;
        };
        if tab.loading == loading {
            return false;
        }
        tab.loading = loading;
        true
    }

    pub fn set_favicon(&mut self, id: u64, favicon_data_url: Option<String>) -> bool {
        let Some(tab) = self.get_tab_mut(id) else {
            return false;
        };
        if tab.favicon_data_url == favicon_data_url {
            return false;
        }
        tab.favicon_data_url = favicon_data_url;
        true
    }

    const MIN_ZOOM: f64 = 0.25;
    const MAX_ZOOM: f64 = 5.0;

    pub fn adjust_zoom(&mut self, id: u64, delta: f64) -> Option<f64> {
        if !delta.is_finite() {
            return None;
        }
        let tab = self.get_tab_mut(id)?;
        let next = (tab.zoom_factor + delta).clamp(Self::MIN_ZOOM, Self::MAX_ZOOM);
        tab.zoom_factor = (next * 100.0).round() / 100.0;
        Some(tab.zoom_factor)
    }

    pub fn reset_zoom(&mut self, id: u64) -> Option<f64> {
        let tab = self.get_tab_mut(id)?;
        tab.zoom_factor = 1.0;
        Some(1.0)
    }

    pub fn set_zoom(&mut self, id: u64, factor: f64) -> Option<f64> {
        if !factor.is_finite() {
            return None;
        }
        let rounded = (factor.clamp(Self::MIN_ZOOM, Self::MAX_ZOOM) * 100.0).round() / 100.0;
        let tab = self.get_tab_mut(id)?;
        if (tab.zoom_factor - rounded).abs() <= 0.004 {
            return None;
        }
        tab.zoom_factor = rounded;
        Some(rounded)
    }

    pub fn set_audio_state(&mut self, id: u64, audible: Option<bool>, muted: Option<bool>) -> bool {
        let Some(tab) = self.get_tab_mut(id) else {
            return false;
        };
        let mut changed = false;
        if let Some(a) = audible {
            if a || tab.audible {
                // Keep idle clock fresh while audio plays and grant a full threshold after it stops.
                tab.last_active = Instant::now();
            }
            if tab.audible != a {
                tab.audible = a;
                changed = true;
            }
        }
        if let Some(m) = muted {
            if tab.muted != m {
                tab.muted = m;
                changed = true;
            }
        }
        changed
    }

    pub fn toggle_mute(&mut self, id: u64) -> Option<bool> {
        let tab = self.get_tab_mut(id)?;
        tab.muted = !tab.muted;
        Some(tab.muted)
    }

    pub fn set_volume(&mut self, id: u64, volume: u8) -> Option<u8> {
        let tab = self.get_tab_mut(id)?;
        let clamped = volume.min(200);
        tab.volume = clamped;
        Some(clamped)
    }

    pub fn groups(&self) -> &[TabGroup] {
        &self.groups
    }

    fn normalize_group_color(color: Option<&str>, fallback_idx: u64) -> String {
        if let Some(c) = color.map(str::trim).filter(|c| !c.is_empty()) {
            let lower = c.to_ascii_lowercase();
            if TAB_GROUP_COLORS.contains(&lower.as_str()) {
                return lower;
            }
        }
        TAB_GROUP_COLORS[(fallback_idx as usize) % TAB_GROUP_COLORS.len()].to_string()
    }

    pub fn create_group_for_tab(
        &mut self,
        tab_id: u64,
        name: Option<String>,
        color: Option<String>,
    ) -> Option<u64> {
        self.get_tab(tab_id)?;
        let gid = self.next_group_id;
        self.next_group_id += 1;
        let resolved_name = name
            .map(|s| {
                s.chars()
                    .filter(|c| !c.is_control())
                    .collect::<String>()
                    .trim()
                    .chars()
                    .take(32)
                    .collect::<String>()
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("Group {gid}"));
        let resolved_color = Self::normalize_group_color(color.as_deref(), gid - 1);
        self.groups.push(TabGroup {
            id: gid,
            name: resolved_name,
            color: resolved_color,
            collapsed: false,
        });
        if let Some(tab) = self.get_tab_mut(tab_id) {
            tab.group_id = Some(gid);
        }
        self.prune_empty_groups();
        Some(gid)
    }

    pub fn set_tab_group(&mut self, tab_id: u64, group_id: Option<u64>) -> bool {
        if let Some(gid) = group_id {
            if !self.groups.iter().any(|g| g.id == gid) {
                return false;
            }
        }
        let Some(tab) = self.get_tab_mut(tab_id) else {
            return false;
        };
        if tab.group_id == group_id {
            return false;
        }
        tab.group_id = group_id;
        self.prune_empty_groups();
        true
    }

    pub fn toggle_group_collapsed(&mut self, group_id: u64) -> Option<bool> {
        let grp = self.groups.iter_mut().find(|g| g.id == group_id)?;
        grp.collapsed = !grp.collapsed;
        Some(grp.collapsed)
    }

    pub fn update_group(&mut self, group_id: u64, name: String, color: String) -> bool {
        let Some(grp) = self.groups.iter_mut().find(|g| g.id == group_id) else {
            return false;
        };
        let clean_name: String = name
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .trim()
            .chars()
            .take(32)
            .collect();
        if !clean_name.is_empty() {
            grp.name = clean_name;
        }
        grp.color = Self::normalize_group_color(Some(&color), group_id);
        true
    }

    pub fn ungroup(&mut self, group_id: u64) -> bool {
        let before = self.groups.len();
        self.groups.retain(|g| g.id != group_id);
        if self.groups.len() == before {
            return false;
        }
        for tab in &mut self.tabs {
            if tab.group_id == Some(group_id) {
                tab.group_id = None;
            }
        }
        true
    }

    pub fn prune_empty_groups(&mut self) {
        let used: HashSet<u64> = self.tabs.iter().filter_map(|t| t.group_id).collect();
        self.groups.retain(|g| used.contains(&g.id));
    }

    pub fn restore_groups(&mut self, groups: Vec<TabGroup>) {
        self.groups = groups;
        let max_id = self.groups.iter().map(|g| g.id).max().unwrap_or(0);
        self.next_group_id = self.next_group_id.max(max_id.saturating_add(1));
    }

    /// Assigns a saved `group_id` during session restore without pruning other restored groups.
    pub fn assign_restored_tab_group(&mut self, tab_id: u64, group_id: u64) -> bool {
        if !self.groups.iter().any(|g| g.id == group_id) {
            return false;
        }
        let Some(tab) = self.get_tab_mut(tab_id) else {
            return false;
        };
        tab.group_id = Some(group_id);
        true
    }

    pub fn update_tab_meta(&mut self, id: u64, title: Option<String>, url: Option<String>) {
        let Some(tab) = self.get_tab_mut(id) else {
            return;
        };
        if let Some(u) = url {
            let trimmed: String = u.trim().chars().take(4096).collect();
            if !trimmed.is_empty() {
                if extract_host(&tab.url) != extract_host(&trimmed) {
                    tab.favicon_data_url = None;
                }
                tab.url = trimmed;
                if is_internal_url(&tab.url) {
                    tab.loading = false;
                    tab.audible = false;
                    tab.favicon_data_url = None;
                }
                if title.as_ref().map(|t| t.trim().is_empty()).unwrap_or(true) {
                    tab.title = TabInfo::default_title_for_url(&tab.url);
                }
            }
        }
        if let Some(t) = title {
            let trimmed: String = t.trim().chars().take(256).collect();
            if !trimmed.is_empty() {
                tab.title = trimmed;
            } else {
                tab.title = TabInfo::default_title_for_url(&tab.url);
            }
        }
    }

    pub fn begin_webview_traversal(&mut self, id: u64, dir: HistoryTraversalDirection) {
        if let Some(tab) = self.get_tab_mut(id) {
            tab.history_traversal = Some((dir, Instant::now() + HISTORY_TRAVERSAL_WINDOW));
        }
    }

    pub fn clear_history_traversal(&mut self, id: u64) {
        if let Some(tab) = self.get_tab_mut(id) {
            tab.history_traversal = None;
        }
    }

    pub fn reset_webview_history(&mut self, id: u64) {
        if let Some(tab) = self.get_tab_mut(id) {
            tab.webview_can_go_back = false;
            tab.webview_can_go_forward = false;
            tab.webview_back_floor = tab.back_stack.len();
            tab.last_auto_nav = None;
        }
    }

    pub fn reconcile_native_back_forward(
        &mut self,
        id: u64,
        raw_url: &str,
        cleaned_url: Option<&str>,
    ) {
        let Some(tab) = self.get_tab_mut(id) else {
            return;
        };
        if tab
            .history_traversal
            .is_some_and(|(_, deadline)| Instant::now() <= deadline)
        {
            return;
        }
        let raw_trimmed: String = raw_url.trim().chars().take(4096).collect();
        let clean_trimmed: Option<String> =
            cleaned_url.map(|u| u.trim().chars().take(4096).collect());
        let matches_target = |candidate: &str| {
            candidate == raw_trimmed
                || clean_trimmed.as_deref().is_some_and(|c| candidate == c)
        };

        let infer_dir = |tab: &TabInfo| {
            let top_is_back = tab.back_stack.last().is_some_and(|u| matches_target(u));
            let top_is_fwd = tab.forward_stack.last().is_some_and(|u| matches_target(u));
            if (top_is_fwd && !top_is_back)
                || (!top_is_back
                    && ((tab.forward_stack.iter().any(|u| matches_target(u))
                        && !tab.back_stack.iter().any(|u| matches_target(u)))
                        || (tab.webview_can_go_forward && !tab.webview_can_go_back)))
            {
                HistoryTraversalDirection::Forward
            } else {
                HistoryTraversalDirection::Back
            }
        };

        if let Some(last) = tab.last_auto_nav.as_ref().filter(|last| {
            matches_target(&last.to_url) && matches_target(&tab.url)
        }) {
            let last = last.clone();
            tab.last_auto_nav = None;
            if last.pushed && tab.back_stack.last().is_some_and(|u| u == &last.from_url) {
                tab.back_stack.pop();
                if let Some(evicted) = last.evicted_front {
                    tab.back_stack.insert(0, evicted);
                }
            }
            tab.webview_back_floor = last.prev_back_floor;
            tab.forward_stack = last.prev_forward_stack;

            let dir = infer_dir(tab);
            match dir {
                HistoryTraversalDirection::Back => {
                    push_bounded_history_url(&mut tab.forward_stack, last.from_url);
                    if tab.back_stack.last().is_some_and(|u| matches_target(u))
                        || tab.back_stack.len() > tab.webview_back_floor
                    {
                        tab.back_stack.pop();
                        if tab.webview_back_floor > tab.back_stack.len() {
                            tab.webview_back_floor = tab.back_stack.len();
                        }
                    }
                }
                HistoryTraversalDirection::Forward => {
                    push_tab_back_entry(tab, last.from_url);
                    if tab.forward_stack.last().is_some_and(|u| matches_target(u)) {
                        tab.forward_stack.pop();
                    }
                }
            }
            tab.history_traversal = Some((dir, Instant::now() + HISTORY_TRAVERSAL_WINDOW));
            return;
        }

        let dir = infer_dir(tab);
        tab.history_traversal = Some((dir, Instant::now() + HISTORY_TRAVERSAL_WINDOW));
    }

    pub fn set_webview_history_state(
        &mut self,
        id: u64,
        can_go_back: bool,
        can_go_forward: bool,
    ) -> bool {
        let Some(tab) = self.get_tab_mut(id) else {
            return false;
        };
        let prev = (tab.can_go_back(), tab.can_go_forward());
        tab.webview_can_go_back = can_go_back;
        tab.webview_can_go_forward = can_go_forward;
        if !can_go_back && tab.back_stack.len() > tab.webview_back_floor {
            // Index-0 redirects collapse inside WebView2 without creating a back entry.
            tab.back_stack.truncate(tab.webview_back_floor);
            tab.last_auto_nav = None;
        }
        (tab.can_go_back(), tab.can_go_forward()) != prev
    }

    /// Updates `tab.url` and keeps per-tab Back/Forward stacks synchronized across live
    /// WebView2 navigations and cross-WebView / post-hibernation rebuilds.
    pub fn navigate_to_url(&mut self, id: u64, url: &str) -> bool {
        let trimmed: String = url.trim().chars().take(4096).collect();
        let Some(tab) = self.get_tab_mut(id) else {
            return false;
        };
        if trimmed.is_empty() || trimmed == tab.url {
            return false;
        }

        let active_dir = tab
            .history_traversal
            .filter(|(_, deadline)| Instant::now() <= *deadline)
            .map(|(dir, _)| dir);
        let old_url = tab.url.clone();

        match active_dir {
            None => {
                let will_push = !old_url.is_empty()
                    && tab.back_stack.last().is_none_or(|last| last != &old_url);
                let evicted_front = if will_push && tab.back_stack.len() >= MAX_TAB_HISTORY {
                    tab.back_stack.first().cloned()
                } else {
                    None
                };
                tab.last_auto_nav = Some(LastAutoNav {
                    from_url: old_url.clone(),
                    to_url: trimmed.clone(),
                    prev_back_floor: tab.webview_back_floor,
                    prev_forward_stack: tab.forward_stack.clone(),
                    pushed: will_push,
                    evicted_front,
                });
                push_tab_back_entry(tab, old_url);
                tab.forward_stack.clear();
                tab.history_traversal = None;
            }
            Some(HistoryTraversalDirection::Back) => {
                tab.last_auto_nav = None;
                push_bounded_history_url(&mut tab.forward_stack, old_url);
                if tab.back_stack.last().is_some_and(|top| top == &trimmed)
                    || tab.back_stack.len() > tab.webview_back_floor
                {
                    tab.back_stack.pop();
                    if tab.webview_back_floor > tab.back_stack.len() {
                        tab.webview_back_floor = tab.back_stack.len();
                    }
                }
            }
            Some(HistoryTraversalDirection::Forward) => {
                tab.last_auto_nav = None;
                push_tab_back_entry(tab, old_url);
                if tab.forward_stack.last().is_some_and(|top| top == &trimmed) {
                    tab.forward_stack.pop();
                }
            }
        }

        self.update_tab_meta(id, None, Some(trimmed));
        true
    }

    pub fn pop_back_fallback(&mut self, id: u64) -> Option<String> {
        let tab = self.get_tab_mut(id)?;
        let target = tab.back_stack.pop()?;
        tab.last_auto_nav = None;
        let current = tab.url.clone();
        push_bounded_history_url(&mut tab.forward_stack, current);
        tab.history_traversal = Some((
            HistoryTraversalDirection::Back,
            Instant::now() + HISTORY_TRAVERSAL_WINDOW,
        ));
        if tab.webview_back_floor > tab.back_stack.len() {
            tab.webview_back_floor = tab.back_stack.len();
        }
        self.update_tab_meta(id, None, Some(target.clone()));
        Some(target)
    }

    pub fn pop_forward_fallback(&mut self, id: u64) -> Option<String> {
        let tab = self.get_tab_mut(id)?;
        let target = tab.forward_stack.pop()?;
        tab.last_auto_nav = None;
        let current = tab.url.clone();
        push_tab_back_entry(tab, current);
        tab.history_traversal = Some((
            HistoryTraversalDirection::Forward,
            Instant::now() + HISTORY_TRAVERSAL_WINDOW,
        ));
        self.update_tab_meta(id, None, Some(target.clone()));
        Some(target)
    }

    pub fn jump_history(
        &mut self,
        id: u64,
        dir: HistoryTraversalDirection,
        steps: usize,
    ) -> Option<String> {
        if steps == 0 {
            return None;
        }
        let tab = self.get_tab_mut(id)?;
        let target = match dir {
            HistoryTraversalDirection::Back => {
                if steps > tab.back_stack.len() {
                    return None;
                }
                let mut cur = tab.url.clone();
                let mut dest = None;
                for _ in 0..steps {
                    let prev = tab.back_stack.pop()?;
                    push_bounded_history_url(&mut tab.forward_stack, cur);
                    cur = prev.clone();
                    dest = Some(prev);
                }
                if tab.webview_back_floor > tab.back_stack.len() {
                    tab.webview_back_floor = tab.back_stack.len();
                }
                dest?
            }
            HistoryTraversalDirection::Forward => {
                if steps > tab.forward_stack.len() {
                    return None;
                }
                let mut cur = tab.url.clone();
                let mut dest = None;
                for _ in 0..steps {
                    let next = tab.forward_stack.pop()?;
                    push_tab_back_entry(tab, cur);
                    cur = next.clone();
                    dest = Some(next);
                }
                dest?
            }
        };
        tab.last_auto_nav = None;
        tab.history_traversal = Some((dir, Instant::now() + HISTORY_TRAVERSAL_WINDOW));
        self.update_tab_meta(id, None, Some(target.clone()));
        Some(target)
    }

    pub fn record_blocked(&mut self, id: u64, count: u64) {
        self.total_session_blocked = self.total_session_blocked.saturating_add(count);
        if let Some(tab) = self.get_tab_mut(id) {
            tab.blocked_count = tab.blocked_count.saturating_add(count);
        }
    }

    #[cfg(test)]
    pub fn set_last_active_for_test(&mut self, id: u64, instant: Instant) {
        if let Some(tab) = self.get_tab_mut(id) {
            tab.last_active = instant;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_initial_state_and_new_tab_activation() {
        let mut sm = TabStateMachine::new();
        assert_eq!(sm.tabs().len(), 1);
        let first_id = sm.active_tab_id();
        assert_eq!(sm.active_tab().unwrap().url, NEWTAB_URL);

        let second_id = sm.new_tab("https://github.com/");
        assert_eq!(sm.tabs().len(), 2);
        assert_eq!(sm.active_tab_id(), second_id);
        assert_ne!(first_id, second_id);
    }

    #[test]
    fn test_manual_and_idle_hibernation_skips_active_and_pinned_tabs() {
        let mut sm = TabStateMachine::new();
        let tab1 = sm.active_tab_id();
        let tab2 = sm.new_tab("https://news.ycombinator.com/");
        let tab3 = sm.new_tab("https://docs.rs/");

        // Pin tab1
        assert_eq!(sm.toggle_pin(tab1), Some(true));

        // Active tab is tab3; cannot hibernate active tab3 or pinned tab1
        assert!(!sm.hibernate_tab(tab3));
        assert!(!sm.hibernate_tab(tab1));

        let idle_threshold = Duration::from_secs(60);

        // Tab idle for 40s should remain awake (< 1 minute)
        let now = Instant::now();
        sm.set_last_active_for_test(tab2, now - Duration::from_secs(40));
        assert!(sm
            .collect_idle_tabs_for_hibernation(now, idle_threshold)
            .is_empty());

        // Backdate tab1 and tab2 beyond 1 minute
        let over_one_min_ago = now - Duration::from_secs(70);
        sm.set_last_active_for_test(tab1, over_one_min_ago);
        sm.set_last_active_for_test(tab2, over_one_min_ago);

        let idle_hibernated = sm.collect_idle_tabs_for_hibernation(now, idle_threshold);
        assert_eq!(idle_hibernated, vec![tab2]);
        assert!(sm.get_tab(tab2).unwrap().hibernated);
        assert!(!sm.get_tab(tab1).unwrap().hibernated);
        assert!(!sm.get_tab(tab3).unwrap().hibernated);

        // Activating hibernated tab2 wakes it up
        let outcome = sm.activate_tab(tab2).unwrap();
        assert_eq!(outcome.tab_id, tab2);
        assert!(outcome.woke_from_hibernation);
        assert!(!sm.get_tab(tab2).unwrap().hibernated);
    }

    #[test]
    fn test_hibernate_background_tabs_and_close_last_tab_recovery() {
        let mut sm = TabStateMachine::new();
        let tab1 = sm.active_tab_id();
        let tab2 = sm.new_tab("https://rust-lang.org/");
        let tab3 = sm.new_tab("https://crates.io/");

        // Active is tab3; hibernate_background_tabs should hibernate tab1 and tab2 (respecting busy_ids)
        let busy = HashSet::from([tab2]);
        assert_eq!(sm.hibernate_background_tabs(&busy), vec![tab1]);
        assert!(!sm.get_tab(tab2).unwrap().hibernated);
        let slept = sm.hibernate_background_tabs(&HashSet::new());
        assert_eq!(slept, vec![tab2]);

        // Close all tabs one by one; closing the last tab signals the browser window to close
        sm.close_tab(tab1).unwrap();
        sm.close_tab(tab2).unwrap();
        let last_close = sm.close_tab(tab3).unwrap();
        assert!(last_close.closed_last_tab);
        assert!(sm.tabs().is_empty());
    }

    #[test]
    fn test_new_background_tab_does_not_switch_active_tab() {
        let mut sm = TabStateMachine::new();
        let first_id = sm.active_tab_id();
        let bg_id = sm.new_background_tab("https://www.youtube.com/watch?v=123");
        assert_ne!(first_id, bg_id);
        assert_eq!(sm.active_tab_id(), first_id);
        assert_eq!(sm.tabs().len(), 2);
        assert_eq!(
            sm.get_tab(bg_id).unwrap().url,
            "https://www.youtube.com/watch?v=123"
        );

        let third_id = sm.new_tab("https://example.org/");
        sm.activate_tab(first_id).unwrap();
        let next_bg = sm.new_background_tab_after(first_id, "https://docs.rs/");
        assert_eq!(sm.active_tab_id(), first_id);
        let order: Vec<u64> = sm.tabs().iter().map(|t| t.id).collect();
        assert_eq!(order, vec![first_id, next_bg, bg_id, third_id]);
    }

    #[test]
    fn test_activate_tab_by_number_supports_1_to_8_and_9_for_last_tab() {
        let mut sm = TabStateMachine::new();
        let t1 = sm.active_tab_id();
        let t2 = sm.new_tab("https://github.com/");
        let t3 = sm.new_tab("https://youtube.com/");

        assert_eq!(sm.activate_tab_by_number(1).unwrap().tab_id, t1);
        assert_eq!(sm.activate_tab_by_number(2).unwrap().tab_id, t2);
        // 9 always jumps to the last tab (like Chrome/Brave)
        assert_eq!(sm.activate_tab_by_number(9).unwrap().tab_id, t3);
        // Out of range (e.g. tab 5 when only 3 tabs exist) returns None
        assert!(sm.activate_tab_by_number(5).is_none());
    }

    #[test]
    fn test_move_tab_reorders_and_clamps_bounds() {
        let mut sm = TabStateMachine::new();
        let t1 = sm.active_tab_id();
        let t2 = sm.new_tab("https://github.com/");
        let t3 = sm.new_tab("https://youtube.com/");

        assert!(sm.move_tab(t1, 2));
        let ids: Vec<u64> = sm.tabs().iter().map(|t| t.id).collect();
        assert_eq!(ids, vec![t2, t3, t1]);

        assert!(sm.move_tab(t3, 0));
        let ids: Vec<u64> = sm.tabs().iter().map(|t| t.id).collect();
        assert_eq!(ids, vec![t3, t2, t1]);

        // Clamping beyond len and moving to same index
        assert!(!sm.move_tab(t1, 99));
        assert!(!sm.move_tab(999, 0));
    }

    #[test]
    fn test_move_tab_clamps_to_pinned_partition_and_duplicate_pinned() {
        let mut sm = TabStateMachine::new();
        let p1 = sm.active_tab_id();
        assert_eq!(sm.toggle_pin(p1), Some(true));
        let u1 = sm.new_tab("https://one.example/");

        // Single pinned tab cannot move into unpinned partition.
        assert!(!sm.move_tab(p1, 1));
        assert_eq!(
            sm.tabs().iter().map(|t| t.id).collect::<Vec<_>>(),
            vec![p1, u1]
        );

        let p2 = sm.new_tab("https://two.example/");
        assert_eq!(sm.toggle_pin(p2), Some(true));
        let u2 = sm.new_tab("https://three.example/");
        assert_eq!(
            sm.tabs().iter().map(|t| t.id).collect::<Vec<_>>(),
            vec![p1, p2, u1, u2]
        );

        // Moving pinned tab beyond pinned range clamps to index 1.
        assert!(sm.move_tab(p1, 3));
        assert_eq!(
            sm.tabs().iter().map(|t| t.id).collect::<Vec<_>>(),
            vec![p2, p1, u1, u2]
        );

        // Moving unpinned tab to 0 clamps to pinned_count (2).
        assert!(sm.move_tab(u2, 0));
        assert_eq!(
            sm.tabs().iter().map(|t| t.id).collect::<Vec<_>>(),
            vec![p2, p1, u2, u1]
        );

        // Duplicating a pinned tab places the unpinned duplicate at pinned_count (2).
        let dup = sm.duplicate_tab(p2).unwrap();
        assert!(!sm.get_tab(dup).unwrap().pinned);
        assert_eq!(
            sm.tabs().iter().map(|t| t.id).collect::<Vec<_>>(),
            vec![p2, p1, dup, u2, u1]
        );
    }

    #[test]
    fn test_closed_tab_recovery_zoom_and_loading_state() {
        let mut sm = TabStateMachine::new();
        let t1 = sm.active_tab_id();
        let t2 = sm.new_tab("https://github.com/rust-lang");
        let t3 = sm.new_tab("https://docs.rs/");

        // Closing non-internal tabs pushes onto closed stack in LIFO order
        sm.close_tab(t2).unwrap();
        sm.close_tab(t3).unwrap();
        sm.close_tab(t1).unwrap(); // internal newtab should NOT be recorded

        assert_eq!(sm.pop_recently_closed_tab(), Some("https://docs.rs/".to_string()));
        assert_eq!(
            sm.pop_recently_closed_tab(),
            Some("https://github.com/rust-lang".to_string())
        );
        assert_eq!(sm.pop_recently_closed_tab(), None);

        let cur = sm.new_tab(NEWTAB_URL);
        assert!(!sm.set_loading(cur, false)); // already false for newtab
        assert!(sm.set_loading(cur, true));
        assert!(sm.get_tab(cur).unwrap().loading);

        assert_eq!(sm.adjust_zoom(cur, 0.15), Some(1.15));
        assert_eq!(sm.adjust_zoom(cur, 5.0), Some(5.0));
        assert_eq!(sm.reset_zoom(cur), Some(1.0));
    }

    #[test]
    fn test_downloads_title_hibernation_clears_loading_and_restored_tab() {
        assert_eq!(TabInfo::default_title_for_url(DOWNLOADS_URL), "Downloads");
        assert_eq!(TabInfo::default_title_for_url(HISTORY_URL), "History");

        let mut sm = TabStateMachine::new();
        let bg = sm.new_background_tab("https://example.com/");
        assert!(sm.get_tab(bg).unwrap().loading);
        assert!(sm.hibernate_tab(bg));
        assert!(!sm.get_tab(bg).unwrap().loading);

        let r = sm.new_restored_tab("https://rust-lang.org/", "Rust", true, false);
        let tab = sm.get_tab(r).unwrap();
        assert!(tab.pinned);
        assert_eq!(tab.title, "Rust");
        assert!(!tab.hibernated); // pinned tabs stay non-hibernated
        assert!(!tab.loading);

        let r2 = sm.new_restored_tab("https://docs.rs/", "", false, false);
        assert!(sm.get_tab(r2).unwrap().hibernated);
        assert!(!sm.get_tab(r2).unwrap().loading);
    }

    #[test]
    fn test_navigation_stacks_cross_webview_and_hibernation() {
        let mut sm = TabStateMachine::new();
        let tab_id = sm.active_tab_id();
        assert!(!sm.get_tab(tab_id).unwrap().can_go_back());
        assert!(!sm.get_tab(tab_id).unwrap().can_go_forward());

        // 1. Navigate from velo://newtab -> example.com -> subpage (cross-WebView + in-WebView).
        assert!(sm.navigate_to_url(tab_id, "https://example.com/"));
        sm.reset_webview_history(tab_id);
        assert!(sm.get_tab(tab_id).unwrap().can_go_back());
        assert!(!sm.get_tab(tab_id).unwrap().can_go_forward());

        assert!(sm.navigate_to_url(tab_id, "https://example.com/docs"));
        sm.set_webview_history_state(tab_id, true, false);
        assert!(sm.get_tab(tab_id).unwrap().can_go_back());

        // 2. Native WebView2 Back preserves forward stack and keeps newtab on floor.
        sm.begin_webview_traversal(tab_id, HistoryTraversalDirection::Back);
        assert!(sm.navigate_to_url(tab_id, "https://example.com/"));
        sm.set_webview_history_state(tab_id, false, true);
        assert!(sm.get_tab(tab_id).unwrap().can_go_back());
        assert!(sm.get_tab(tab_id).unwrap().can_go_forward());

        // 3. Fallback Back from initial external page returns to velo://newtab.
        assert_eq!(
            sm.pop_back_fallback(tab_id).as_deref(),
            Some("velo://newtab")
        );
        sm.reset_webview_history(tab_id);
        assert_eq!(sm.get_tab(tab_id).unwrap().url, "velo://newtab");
        assert!(!sm.get_tab(tab_id).unwrap().can_go_back());
        assert!(sm.get_tab(tab_id).unwrap().can_go_forward());

        // 4. Fallback Forward returns step-by-step through example.com -> docs even across hibernation.
        assert_eq!(
            sm.pop_forward_fallback(tab_id).as_deref(),
            Some("https://example.com/")
        );
        assert_eq!(
            sm.pop_forward_fallback(tab_id).as_deref(),
            Some("https://example.com/docs")
        );
        assert!(!sm.get_tab(tab_id).unwrap().can_go_forward());

        // 5. Explicit new navigation after clearing traversal clears forward stack.
        sm.clear_history_traversal(tab_id);
        sm.begin_webview_traversal(tab_id, HistoryTraversalDirection::Back);
        assert!(sm.navigate_to_url(tab_id, "https://example.com/"));
        assert!(sm.get_tab(tab_id).unwrap().can_go_forward());

        sm.clear_history_traversal(tab_id);
        assert!(sm.navigate_to_url(tab_id, "https://rust-lang.org/"));
        assert!(!sm.get_tab(tab_id).unwrap().can_go_forward());

        // 6. Multi-step jump_history moves directly across back and forward stacks.
        assert_eq!(
            sm.jump_history(tab_id, HistoryTraversalDirection::Back, 2),
            Some("velo://newtab".to_string())
        );
        assert_eq!(sm.get_tab(tab_id).unwrap().url, "velo://newtab");
        assert_eq!(
            sm.jump_history(tab_id, HistoryTraversalDirection::Forward, 2),
            Some("https://rust-lang.org/".to_string())
        );
        assert_eq!(sm.get_tab(tab_id).unwrap().url, "https://rust-lang.org/");
        assert_eq!(
            sm.jump_history(tab_id, HistoryTraversalDirection::Forward, 1),
            None
        );
    }

    #[test]
    fn test_restore_groups_preserves_multiple_saved_groups_until_prune() {
        let mut sm = TabStateMachine::new();
        let t1 = sm.active_tab_id();
        sm.restore_groups(vec![
            TabGroup {
                id: 1,
                name: "Work".to_string(),
                color: "#38bdf8".to_string(),
                collapsed: false,
            },
            TabGroup {
                id: 2,
                name: "Media".to_string(),
                color: "#a78bfa".to_string(),
                collapsed: true,
            },
            TabGroup {
                id: 3,
                name: "Empty".to_string(),
                color: "#f97316".to_string(),
                collapsed: false,
            },
        ]);
        assert!(sm.assign_restored_tab_group(t1, 1));
        let t2 = sm.new_restored_tab("https://example.com/2", "Two", false, false);
        assert!(sm.assign_restored_tab_group(t2, 2));
        sm.prune_empty_groups();

        assert_eq!(sm.groups().len(), 2);
        assert_eq!(sm.get_tab(t1).unwrap().group_id, Some(1));
        assert_eq!(sm.get_tab(t2).unwrap().group_id, Some(2));
    }

    #[test]
    fn test_redirect_at_index_zero_is_pruned_when_can_go_back_stays_false() {
        let mut sm = TabStateMachine::new();
        let tab_id = sm.active_tab_id();

        sm.navigate_to_url(tab_id, "http://short.example/");
        sm.reset_webview_history(tab_id);
        sm.navigate_to_url(tab_id, "https://final.example/");
        sm.set_webview_history_state(tab_id, false, false);

        assert_eq!(
            sm.pop_back_fallback(tab_id).as_deref(),
            Some("velo://newtab")
        );
    }

    #[test]
    fn test_tab_organization_duplicate_sort_and_batch_close() {
        let mut sm = TabStateMachine::new();
        let t1 = sm.active_tab_id();
        sm.update_tab_meta(t1, Some("Zeta".into()), Some("https://zeta.example/".into()));
        let t2 = sm.new_tab("https://alpha.example/");
        sm.update_tab_meta(t2, Some("Alpha".into()), None);
        let t3 = sm.new_tab("https://beta.example/");
        sm.update_tab_meta(t3, Some("Beta".into()), None);

        assert!(sm.sort_tabs_by_title());
        let ordered: Vec<u64> = sm.tabs().iter().map(|t| t.id).collect();
        assert_eq!(ordered, vec![t2, t3, t1]);

        let dup = sm.duplicate_tab(t2).expect("duplicate succeeds");
        assert_eq!(sm.tabs().iter().position(|t| t.id == dup), Some(1));

        let closed_right = sm.close_tabs_to_right(dup);
        assert_eq!(closed_right, vec![t3, t1]);
        assert_eq!(sm.tabs().len(), 2);

        let closed_other = sm.close_other_tabs(dup);
        assert_eq!(closed_other, vec![t2]);
        assert_eq!(sm.tabs().len(), 1);
    }

    #[test]
    fn test_tab_audio_and_mute_state_transitions() {
        let mut sm = TabStateMachine::new();
        let t1 = sm.active_tab_id();
        let t2 = sm.new_background_tab("https://music.example/");
        assert!(!sm.get_tab(t2).unwrap().audible);
        assert!(!sm.get_tab(t2).unwrap().muted);

        assert!(sm.set_audio_state(t2, Some(true), None));
        assert!(!sm.set_audio_state(t2, Some(true), None));
        assert!(sm.get_tab(t2).unwrap().audible);

        // Audible tabs must not be idle-hibernated even when last_active is stale and busy_ids is empty.
        let now = Instant::now();
        sm.set_last_active_for_test(t2, now - Duration::from_secs(3600));
        assert!(sm
            .collect_idle_tabs_for_hibernation(now, Duration::from_secs(30))
            .is_empty());
        assert!(!sm.get_tab(t2).unwrap().hibernated);

        // Stopping audio refreshes last_active so track gaps/brief pauses get a full grace period.
        assert!(sm.set_audio_state(t2, Some(false), None));
        assert!(!sm.get_tab(t2).unwrap().audible);
        assert!(sm
            .collect_idle_tabs_for_hibernation(Instant::now(), Duration::from_secs(30))
            .is_empty());
        assert!(sm.set_audio_state(t2, Some(true), None));
        assert!(sm.get_tab(t2).unwrap().audible);

        assert_eq!(sm.toggle_mute(t2), Some(true));
        assert!(sm.get_tab(t2).unwrap().muted);

        assert!(sm.hibernate_tab(t2));
        let hib_tab = sm.get_tab(t2).unwrap();
        assert!(!hib_tab.audible);
        assert!(hib_tab.muted);

        sm.update_tab_meta(t1, None, Some("https://video.example/".to_string()));
        assert!(sm.set_audio_state(t1, Some(true), Some(true)));
        sm.update_tab_meta(t1, None, Some(NEWTAB_URL.to_string()));
        let nav_tab = sm.get_tab(t1).unwrap();
        assert!(!nav_tab.audible);
        assert!(nav_tab.muted);
    }

    #[test]
    fn test_tab_volume_defaults_clamps_and_persists() {
        let mut sm = TabStateMachine::new();
        let t1 = sm.active_tab_id();
        let t2 = sm.new_background_tab("https://video.example/");
        assert_eq!(sm.get_tab(t1).unwrap().volume, 100);
        assert_eq!(sm.get_tab(t2).unwrap().volume, 100);

        assert_eq!(sm.set_volume(t2, 250), Some(200));
        assert_eq!(sm.set_volume(t2, 150), Some(150));
        assert_eq!(sm.get_tab(t2).unwrap().volume, 150);
        assert_eq!(sm.set_volume(t2, 42), Some(42));
        assert_eq!(sm.get_tab(t2).unwrap().volume, 42);
        assert_eq!(sm.set_volume(999_999, 50), None);

        sm.navigate_to_url(t2, "https://other.example/");
        assert_eq!(sm.get_tab(t2).unwrap().volume, 42);

        let (detached_tab, _) = sm.detach_tab(t2).expect("detach");
        assert_eq!(detached_tab.volume, 42);
    }

    #[test]
    fn test_tab_groups_crud_collapse_and_prune() {
        let mut sm = TabStateMachine::new();
        let t1 = sm.active_tab_id();
        let t2 = sm.new_tab("https://example.org/");
        let gid = sm
            .create_group_for_tab(t1, Some("Work".to_string()), Some("teal".to_string()))
            .expect("create group");
        assert_eq!(sm.groups().len(), 1);
        assert_eq!(sm.groups()[0].name, "Work");
        assert_eq!(sm.groups()[0].color, "teal");
        assert_eq!(sm.get_tab(t1).unwrap().group_id, Some(gid));

        assert!(sm.set_tab_group(t2, Some(gid)));
        assert_eq!(sm.get_tab(t2).unwrap().group_id, Some(gid));
        assert_eq!(sm.toggle_group_collapsed(gid), Some(true));
        assert!(sm.update_group(gid, "Docs".to_string(), "purple".to_string()));
        assert_eq!(sm.groups()[0].name, "Docs");
        assert_eq!(sm.groups()[0].color, "purple");

        assert!(sm.set_tab_group(t1, None));
        assert_eq!(sm.groups().len(), 1);
        assert!(sm.close_tab(t2).is_some());
        assert!(sm.groups().is_empty(), "empty group must be pruned");
    }

    #[test]
    fn test_set_zoom_clamps_rounds_and_dedups() {
        let mut sm = TabStateMachine::new();
        let tab_id = sm.active_tab_id();

        assert_eq!(sm.set_zoom(tab_id, f64::NAN), None);
        assert_eq!(sm.set_zoom(tab_id, f64::INFINITY), None);
        assert_eq!(sm.set_zoom(tab_id, 1.001), None);
        assert_eq!(sm.set_zoom(tab_id, 1.254), Some(1.25));
        assert_eq!(sm.set_zoom(tab_id, 1.252), None);
        assert_eq!(sm.set_zoom(tab_id, 0.1), Some(0.25));
        assert_eq!(sm.set_zoom(tab_id, 9.0), Some(5.0));
    }

    #[test]
    fn test_reconcile_native_back_forward_handles_before_and_after_navigate() {
        // Case A: wry's TabUrlChanged triggers navigate_to_url before NativeBackForwardStarting
        let mut sm = TabStateMachine::new();
        let tab_id = sm.active_tab_id();
        sm.navigate_to_url(tab_id, "https://one.example/");
        sm.navigate_to_url(tab_id, "https://two.example/");
        sm.set_webview_history_state(tab_id, true, false);

        sm.navigate_to_url(tab_id, "https://one.example/");
        sm.reconcile_native_back_forward(tab_id, "https://one.example/", None);
        let tab = sm.get_tab(tab_id).unwrap();
        assert_eq!(tab.url, "https://one.example/");
        assert_eq!(tab.forward_stack, vec!["https://two.example/"]);
        assert_eq!(tab.back_stack, vec!["velo://newtab"]);

        // Now swipe forward after navigate_to_url already fired
        sm.clear_history_traversal(tab_id);
        sm.set_webview_history_state(tab_id, true, true);
        sm.navigate_to_url(tab_id, "https://two.example/");
        sm.reconcile_native_back_forward(tab_id, "https://two.example/", None);
        let tab = sm.get_tab(tab_id).unwrap();
        assert_eq!(tab.url, "https://two.example/");
        assert!(tab.forward_stack.is_empty());
        assert_eq!(tab.back_stack, vec!["velo://newtab", "https://one.example/"]);

        // Case B: NativeBackForwardStarting arrives before TabUrlChanged
        let mut sm_b = TabStateMachine::new();
        let tab_b = sm_b.active_tab_id();
        sm_b.navigate_to_url(tab_b, "https://a.example/");
        sm_b.navigate_to_url(tab_b, "https://b.example/");
        sm_b.set_webview_history_state(tab_b, true, false);

        sm_b.reconcile_native_back_forward(
            tab_b,
            "https://a.example/?utm_source=test",
            Some("https://a.example/"),
        );
        sm_b.navigate_to_url(tab_b, "https://a.example/");
        let tab = sm_b.get_tab(tab_b).unwrap();
        assert_eq!(tab.forward_stack, vec!["https://b.example/"]);
        assert_eq!(tab.back_stack, vec!["velo://newtab"]);
    }

    #[test]
    fn test_detach_tab_removes_without_closed_history_and_guards_last_tab() {
        let mut sm = TabStateMachine::new();
        let t1 = sm.active_tab_id();
        let t2 = sm.new_tab("https://example.com/two");
        let (detached, outcome) = sm.detach_tab(t2).expect("detaching 2nd tab should succeed");
        assert_eq!(detached.url, "https://example.com/two");
        assert_eq!(outcome.new_active_id, t1);
        assert!(!outcome.closed_last_tab);
        assert!(sm.pop_recently_closed_tab().is_none());
        assert!(sm.detach_tab(t1).is_none());
    }

    #[test]
    fn test_transfer_tab_preserves_metadata_and_assigns_fresh_id() {
        let mut src = TabStateMachine::new();
        let t2 = src.new_tab("https://example.com/live");
        src.navigate_to_url(t2, "https://example.com/live/sub");
        src.update_tab_meta(t2, Some("Live Page".to_string()), None);
        src.set_favicon(t2, Some("data:image/png;base64,AAA".to_string()));
        src.set_audio_state(t2, Some(true), Some(true));
        src.set_zoom(t2, 1.25);
        src.record_blocked(t2, 7);

        let (detached, _) = src.detach_tab(t2).expect("detach should succeed");

        let detached_sm = TabStateMachine::from_transferred_tab(detached.clone());
        assert_eq!(detached_sm.tabs().len(), 1);
        let dtab = detached_sm.active_tab().unwrap();
        assert_eq!(dtab.id, 1);
        assert_eq!(dtab.title, "Live Page");
        assert_eq!(dtab.url, "https://example.com/live/sub");
        assert_eq!(
            dtab.favicon_data_url.as_deref(),
            Some("data:image/png;base64,AAA")
        );
        assert!(dtab.audible);
        assert!(dtab.muted);
        assert!((dtab.zoom_factor - 1.25).abs() < f64::EPSILON);
        assert_eq!(dtab.blocked_count, 7);
        assert_eq!(dtab.back_stack, vec!["https://example.com/live"]);

        let mut target = TabStateMachine::new();
        let p = target.new_tab("https://pinned.example/");
        target.toggle_pin(p);
        let merged_id = target.insert_transferred_tab(detached);
        assert_eq!(target.active_tab_id(), merged_id);
        let mtab = target.get_tab(merged_id).unwrap();
        assert_eq!(mtab.url, "https://example.com/live/sub");
        assert_eq!(mtab.blocked_count, 7);
    }

    #[test]
    fn test_close_batch_tabs_preserves_surviving_groups_and_prunes_empty_groups() {
        let mut sm = TabStateMachine::new();
        let t1 = sm.active_tab_id();
        let t2 = sm.new_tab("https://two.example/");
        let t3 = sm.new_tab("https://three.example/");

        let g_keep = sm
            .create_group_for_tab(t1, Some("Keep\r\n".to_string()), Some("blue".to_string()))
            .unwrap();
        let g_drop = sm
            .create_group_for_tab(t3, Some("Drop".to_string()), Some("red".to_string()))
            .unwrap();
        assert_eq!(sm.groups().len(), 2);
        assert_eq!(sm.groups()[0].name, "Keep");

        // Closing tabs to right of t2 removes t3 (and its now-empty group), while keeping g_keep on t1.
        let closed_right = sm.close_tabs_to_right(t2);
        assert_eq!(closed_right, vec![t3]);
        assert_eq!(sm.groups().len(), 1);
        assert_eq!(sm.groups()[0].id, g_keep);
        assert!(!sm.groups().iter().any(|g| g.id == g_drop));

        // Closing other tabs while keeping t1 must preserve g_keep.
        let closed_other = sm.close_other_tabs(t1);
        assert_eq!(closed_other, vec![t2]);
        assert_eq!(sm.groups().len(), 1);
        assert_eq!(sm.groups()[0].id, g_keep);
        assert_eq!(sm.get_tab(t1).unwrap().group_id, Some(g_keep));
    }

    #[test]
    fn test_push_tab_restored_pinned_maintains_pinned_left_partition() {
        let mut sm = TabStateMachine::new();
        let unpinned_first = sm.active_tab_id();
        let unpinned_second = sm.new_tab("https://unpinned.example/");
        let pinned_a = sm.new_restored_tab("https://pinned-a.example/", "Pinned A", true, false);
        let pinned_b = sm.new_restored_tab("https://pinned-b.example/", "Pinned B", true, true);

        let ordered: Vec<(u64, bool)> = sm.tabs().iter().map(|t| (t.id, t.pinned)).collect();
        assert_eq!(
            ordered,
            vec![
                (pinned_a, true),
                (pinned_b, true),
                (unpinned_first, false),
                (unpinned_second, false),
            ]
        );
        assert_eq!(sm.pinned_count(), 2);

        // Moving an unpinned tab to index 0 must clamp to pinned_count (2).
        assert!(sm.move_tab(unpinned_second, 0));
        let after_move: Vec<u64> = sm.tabs().iter().map(|t| t.id).collect();
        assert_eq!(
            after_move,
            vec![pinned_a, pinned_b, unpinned_second, unpinned_first]
        );
    }

    #[test]
    fn test_transient_download_tab_detection_and_close() {
        // Single-tab window must never auto-close.
        let mut single = TabStateMachine::new();
        let only = single.active_tab_id();
        single.navigate_to_url(only, "https://dl.example/file.zip");
        assert!(!single.is_transient_download_tab(only));

        // Multi-tab window: popup/new tab directly hitting download URL is transient.
        let mut sm = TabStateMachine::new();
        let opener = sm.active_tab_id();
        sm.navigate_to_url(opener, "https://origin.example/");
        sm.mark_loaded_content(opener);
        assert!(!sm.is_transient_download_tab(opener));

        let popup = sm.new_tab("https://dl.example/file.zip");
        assert!(sm.is_transient_download_tab(popup));

        // Tab starting from NEWTAB_URL and navigating to download URL is still transient.
        let from_newtab = sm.new_tab(NEWTAB_URL);
        assert!(!sm.is_transient_download_tab(from_newtab));
        sm.navigate_to_url(from_newtab, "https://dl.example/other.zip");
        assert!(sm.is_transient_download_tab(from_newtab));

        // about:blank must not count as loaded content.
        let blank_dl = sm.new_tab("about:blank");
        sm.mark_loaded_content(blank_dl);
        assert!(!sm.get_tab(blank_dl).unwrap().has_loaded_content);
        sm.navigate_to_url(blank_dl, "https://dl.example/blank.zip");
        assert!(sm.is_transient_download_tab(blank_dl));

        // Restored tabs are never transient.
        let restored = sm.new_restored_tab("https://dl.example/saved.zip", "Saved", false, false);
        assert!(!sm.is_transient_download_tab(restored));

        // Pinned tab is never transient.
        let pinned_dl = sm.new_tab("https://dl.example/pinned.zip");
        assert!(sm.is_transient_download_tab(pinned_dl));
        sm.toggle_pin(pinned_dl);
        assert!(!sm.is_transient_download_tab(pinned_dl));

        // Tab with non-internal back_stack or webview_can_go_back is not transient.
        let with_back = sm.new_tab("https://page.example/");
        sm.navigate_to_url(with_back, "https://dl.example/next.zip");
        assert!(!sm.is_transient_download_tab(with_back));

        let with_wv_back = sm.new_tab("https://dl.example/wv.zip");
        sm.get_tab_mut(with_wv_back).unwrap().webview_can_go_back = true;
        assert!(!sm.is_transient_download_tab(with_wv_back));

        // Closing transient tab does not record in closed_tabs and prefers left neighbor.
        let _right = sm.new_tab("https://right.example/");
        sm.activate_tab(popup);
        let outcome = sm.close_transient_tab(popup).unwrap();
        assert_eq!(outcome.new_active_id, opener);
        assert!(!outcome.closed_last_tab);
        assert!(!sm.has_recently_closed_tabs());
    }

    #[test]
    fn test_reconcile_back_stack_at_max_history_and_zoom_bounds() {
        let mut sm = TabStateMachine::new();
        let id = sm.active_tab_id();
        sm.navigate_to_url(id, "https://page0.example/");
        for i in 1..=MAX_TAB_HISTORY {
            sm.navigate_to_url(id, &format!("https://page{i}.example/"));
        }
        assert_eq!(sm.get_tab(id).unwrap().back_stack.len(), MAX_TAB_HISTORY);
        let front_before = sm.get_tab(id).unwrap().back_stack.first().cloned().unwrap();
        let cur_before = sm.get_tab(id).unwrap().url.clone();

        // Navigate one more time (evicting front_before), then reconcile back
        sm.navigate_to_url(id, "https://extra.example/");
        sm.reconcile_native_back_forward(id, "https://extra.example/", None);
        let tab = sm.get_tab(id).unwrap();
        assert_eq!(tab.back_stack.first().map(String::as_str), Some(front_before.as_str()));
        assert_eq!(tab.forward_stack.last().map(String::as_str), Some(cur_before.as_str()));

        // Zoom bounds match (0.25..=5.0) and reject NaN/inf
        assert_eq!(sm.set_zoom(id, 4.0), Some(4.0));
        assert_eq!(sm.adjust_zoom(id, 0.5), Some(4.5));
        assert_eq!(sm.adjust_zoom(id, 10.0), Some(5.0));
        assert_eq!(sm.adjust_zoom(id, f64::NAN), None);
        assert_eq!(sm.adjust_zoom(id, f64::INFINITY), None);
    }

    #[test]
    fn test_reconcile_does_not_pop_after_set_webview_history_state_truncates() {
        let mut sm = TabStateMachine::new();
        let id = sm.active_tab_id();
        sm.navigate_to_url(id, "https://a.example/");
        sm.navigate_to_url(id, "https://b.example/");
        let tab = sm.get_tab_mut(id).unwrap();
        tab.webview_back_floor = 1;
        tab.back_stack = vec!["https://a.example/".to_string()];
        tab.url = "https://b.example/".to_string();

        sm.navigate_to_url(id, "https://c.example/");
        sm.set_webview_history_state(id, false, false);
        sm.reconcile_native_back_forward(id, "https://c.example/", None);
        assert_eq!(
            sm.get_tab(id).unwrap().back_stack,
            vec!["https://a.example/".to_string()]
        );
    }
}
