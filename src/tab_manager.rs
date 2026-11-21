use std::collections::HashSet;
use std::time::{Duration, Instant};

use crate::url_cleaner::{extract_host, is_internal_url, DOWNLOADS_URL, HISTORY_URL, NEWTAB_URL};

pub const IDLE_HIBERNATE_DURATION: Duration = Duration::from_secs(60);
pub const MAX_LIVE_BACKGROUND_TABS: usize = 2;
pub const MAX_TAB_HISTORY: usize = 64;
const HISTORY_TRAVERSAL_WINDOW: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryTraversalDirection {
    Back,
    Forward,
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
    pub last_active: Instant,
    pub back_stack: Vec<String>,
    pub forward_stack: Vec<String>,
    pub webview_can_go_back: bool,
    pub webview_can_go_forward: bool,
    pub webview_back_floor: usize,
    pub history_traversal: Option<(HistoryTraversalDirection, Instant)>,
}

impl TabInfo {
    pub fn default_title_for_url(url: &str) -> String {
        if url.eq_ignore_ascii_case(HISTORY_URL) {
            "History".to_string()
        } else if url.eq_ignore_ascii_case(DOWNLOADS_URL) {
            "Downloads".to_string()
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

const MAX_CLOSED_TABS: usize = 25;

pub struct TabStateMachine {
    tabs: Vec<TabInfo>,
    closed_tabs: Vec<String>,
    active_tab_id: u64,
    next_id: u64,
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
            closed_tabs: Vec::new(),
            active_tab_id: 0,
            next_id: 1,
            total_session_blocked: 0,
        };
        sm.new_tab(NEWTAB_URL);
        sm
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

        self.tabs.push(TabInfo {
            id,
            title: resolved_title,
            url: clean_url.clone(),
            hibernated,
            pinned,
            loading: !hibernated && !is_internal_url(&clean_url),
            zoom_factor: 1.0,
            favicon_data_url: None,
            blocked_count: 0,
            last_active: now,
            back_stack: Vec::new(),
            forward_stack: Vec::new(),
            webview_can_go_back: false,
            webview_can_go_forward: false,
            webview_back_floor: 0,
            history_traversal: None,
        });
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
        self.push_tab(url, Some(title), make_active, hibernated, pinned)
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
            .last()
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
                    self.closed_tabs.push(tab.url);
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

    /// Reorders `tab_id` to `to_index` (clamped to `0..self.tabs.len()`).
    pub fn move_tab(&mut self, tab_id: u64, to_index: usize) -> bool {
        let Some(from_index) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return false;
        };
        if self.tabs.len() <= 1 {
            return false;
        }
        let target = to_index.min(self.tabs.len() - 1);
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
        true
    }

    pub fn hibernate_background_tabs(&mut self) -> Vec<u64> {
        let active_id = self.active_tab_id;
        let mut hibernated_ids = Vec::new();
        for tab in &mut self.tabs {
            if tab.id != active_id && !tab.pinned && !tab.hibernated {
                tab.hibernated = true;
                tab.loading = false;
                hibernated_ids.push(tab.id);
            }
        }
        hibernated_ids
    }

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
                && !busy_ids.contains(&tab.id)
                && now.saturating_duration_since(tab.last_active) >= idle_threshold
            {
                tab.hibernated = true;
                tab.loading = false;
                hibernated_ids.push(tab.id);
            }
        }
        hibernated_ids
    }

    pub fn enforce_live_tab_limit(
        &mut self,
        max_live_background: usize,
        busy_ids: &HashSet<u64>,
    ) -> Vec<u64> {
        let active_id = self.active_tab_id;
        let mut live_bg: Vec<(u64, Instant)> = self
            .tabs
            .iter()
            .filter(|t| {
                t.id != active_id && !t.pinned && !t.hibernated && !busy_ids.contains(&t.id)
            })
            .map(|t| (t.id, t.last_active))
            .collect();
        if live_bg.len() <= max_live_background {
            return Vec::new();
        }
        live_bg.sort_by_key(|(_, ts)| *ts);
        let excess = live_bg.len() - max_live_background;
        let to_hibernate: HashSet<u64> = live_bg.into_iter().take(excess).map(|(id, _)| id).collect();
        let mut hibernated = Vec::with_capacity(to_hibernate.len());
        for tab in &mut self.tabs {
            if to_hibernate.contains(&tab.id) {
                tab.hibernated = true;
                tab.loading = false;
                hibernated.push(tab.id);
            }
        }
        hibernated
    }

    pub fn close_tab(&mut self, id: u64) -> Option<CloseOutcome> {
        let idx = self.tabs.iter().position(|t| t.id == id)?;
        let removed = self.tabs.remove(idx);
        if !is_internal_url(&removed.url) {
            self.closed_tabs.push(removed.url);
            if self.closed_tabs.len() > MAX_CLOSED_TABS {
                let excess = self.closed_tabs.len() - MAX_CLOSED_TABS;
                self.closed_tabs.drain(..excess);
            }
        }

        if self.tabs.is_empty() {
            self.active_tab_id = 0;
            return Some(CloseOutcome {
                closed_id: id,
                new_active_id: 0,
                closed_last_tab: true,
                woke_active_from_hibernation: false,
            });
        }

        let mut woke = false;
        if self.active_tab_id == id {
            let fallback_idx = idx.min(self.tabs.len() - 1);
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

    pub fn pop_recently_closed_tab(&mut self) -> Option<String> {
        self.closed_tabs.pop()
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

    pub fn adjust_zoom(&mut self, id: u64, delta: f64) -> Option<f64> {
        let tab = self.get_tab_mut(id)?;
        let next = (tab.zoom_factor + delta).clamp(0.25, 3.0);
        tab.zoom_factor = (next * 100.0).round() / 100.0;
        Some(tab.zoom_factor)
    }

    pub fn reset_zoom(&mut self, id: u64) -> Option<f64> {
        let tab = self.get_tab_mut(id)?;
        tab.zoom_factor = 1.0;
        Some(1.0)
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
        }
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
                push_tab_back_entry(tab, old_url);
                tab.forward_stack.clear();
                tab.history_traversal = None;
            }
            Some(HistoryTraversalDirection::Back) => {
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
        let current = tab.url.clone();
        push_tab_back_entry(tab, current);
        tab.history_traversal = Some((
            HistoryTraversalDirection::Forward,
            Instant::now() + HISTORY_TRAVERSAL_WINDOW,
        ));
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

        assert_eq!(IDLE_HIBERNATE_DURATION, Duration::from_secs(60));

        // Tab idle for 40s should remain awake (< 1 minute)
        let now = Instant::now();
        sm.set_last_active_for_test(tab2, now - Duration::from_secs(40));
        assert!(sm
            .collect_idle_tabs_for_hibernation(now, IDLE_HIBERNATE_DURATION)
            .is_empty());

        // Backdate tab1 and tab2 beyond 1 minute
        let over_one_min_ago = now - Duration::from_secs(70);
        sm.set_last_active_for_test(tab1, over_one_min_ago);
        sm.set_last_active_for_test(tab2, over_one_min_ago);

        let idle_hibernated =
            sm.collect_idle_tabs_for_hibernation(now, IDLE_HIBERNATE_DURATION);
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

        // Active is tab3; hibernate_background_tabs should hibernate tab1 and tab2
        let slept = sm.hibernate_background_tabs();
        assert_eq!(slept, vec![tab1, tab2]);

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
        assert_eq!(sm.adjust_zoom(cur, 5.0), Some(3.0));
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

        let r2 = sm.new_restored_tab("https://docs.rs/", "", false, false);
        assert!(sm.get_tab(r2).unwrap().hibernated);
        assert!(!sm.get_tab(r2).unwrap().loading);
    }

    #[test]
    fn test_live_background_tab_cap_hibernates_oldest_and_skips_busy_or_pinned() {
        let mut sm = TabStateMachine::new();
        let pinned = sm.active_tab_id();
        assert_eq!(sm.toggle_pin(pinned), Some(true));

        let t1 = sm.new_tab("https://one.example/");
        let t2 = sm.new_tab("https://two.example/");
        let t3 = sm.new_tab("https://three.example/");
        let active = sm.new_tab("https://four.example/");

        let base = Instant::now();
        sm.set_last_active_for_test(pinned, base - Duration::from_secs(500));
        sm.set_last_active_for_test(t1, base - Duration::from_secs(300));
        sm.set_last_active_for_test(t2, base - Duration::from_secs(200));
        sm.set_last_active_for_test(t3, base - Duration::from_secs(100));

        // t1 is marked busy (e.g. playing audio), so oldest evictable excess over MAX_LIVE_BACKGROUND_TABS (2)
        // is skipped for t1 -> nothing evicted because only t2, t3 are evictable (<= 2).
        let mut busy = HashSet::new();
        busy.insert(t1);
        assert!(sm.enforce_live_tab_limit(MAX_LIVE_BACKGROUND_TABS, &busy).is_empty());

        // Without busy lock on t1, 3 unpinned background tabs exceed cap=2 -> t1 (oldest) is hibernated.
        busy.clear();
        let evicted = sm.enforce_live_tab_limit(MAX_LIVE_BACKGROUND_TABS, &busy);
        assert_eq!(evicted, vec![t1]);
        assert!(sm.get_tab(t1).unwrap().hibernated);
        assert!(!sm.get_tab(t2).unwrap().hibernated);
        assert!(!sm.get_tab(t3).unwrap().hibernated);
        assert!(!sm.get_tab(pinned).unwrap().hibernated);
        assert_eq!(sm.active_tab_id(), active);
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
}
