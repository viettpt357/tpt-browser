use std::time::{Duration, Instant};

use crate::url_cleaner::{extract_host, is_internal_url, HISTORY_URL, NEWTAB_URL};

pub const IDLE_HIBERNATE_DURATION: Duration = Duration::from_secs(120);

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
}

impl TabInfo {
    pub fn default_title_for_url(url: &str) -> String {
        if url.eq_ignore_ascii_case(HISTORY_URL) {
            "History".to_string()
        } else if is_internal_url(url) {
            "New Tab".to_string()
        } else {
            extract_host(url).unwrap_or_else(|| "Loading...".to_string())
        }
    }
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
    pub created_replacement_tab: bool,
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

    pub fn new_tab(&mut self, url: &str) -> u64 {
        let now = Instant::now();
        if let Some(prev) = self.get_tab_mut(self.active_tab_id) {
            prev.last_active = now;
        }

        let id = self.next_id;
        self.next_id += 1;

        let clean_url = if url.trim().is_empty() {
            NEWTAB_URL.to_string()
        } else {
            url.trim().to_string()
        };

        self.tabs.push(TabInfo {
            id,
            title: TabInfo::default_title_for_url(&clean_url),
            url: clean_url.clone(),
            hibernated: false,
            pinned: false,
            loading: !is_internal_url(&clean_url),
            zoom_factor: 1.0,
            favicon_data_url: None,
            blocked_count: 0,
            last_active: now,
        });
        self.active_tab_id = id;
        id
    }

    pub fn new_background_tab(&mut self, url: &str) -> u64 {
        let now = Instant::now();
        let id = self.next_id;
        self.next_id += 1;

        let clean_url = if url.trim().is_empty() {
            NEWTAB_URL.to_string()
        } else {
            url.trim().to_string()
        };

        self.tabs.push(TabInfo {
            id,
            title: TabInfo::default_title_for_url(&clean_url),
            url: clean_url.clone(),
            hibernated: false,
            pinned: false,
            loading: !is_internal_url(&clean_url),
            zoom_factor: 1.0,
            favicon_data_url: None,
            blocked_count: 0,
            last_active: now,
        });
        if self.active_tab_id == 0 {
            self.active_tab_id = id;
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
        let tab = self.get_tab_mut(id)?;
        tab.pinned = !tab.pinned;
        Some(tab.pinned)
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
        true
    }

    pub fn hibernate_background_tabs(&mut self) -> Vec<u64> {
        let active_id = self.active_tab_id;
        let mut hibernated_ids = Vec::new();
        for tab in &mut self.tabs {
            if tab.id != active_id && !tab.pinned && !tab.hibernated {
                tab.hibernated = true;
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
        let active_id = self.active_tab_id;
        let mut hibernated_ids = Vec::new();
        for tab in &mut self.tabs {
            if tab.id != active_id
                && !tab.pinned
                && !tab.hibernated
                && now.saturating_duration_since(tab.last_active) >= idle_threshold
            {
                tab.hibernated = true;
                hibernated_ids.push(tab.id);
            }
        }
        hibernated_ids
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
            let new_id = self.new_tab(NEWTAB_URL);
            return Some(CloseOutcome {
                closed_id: id,
                new_active_id: new_id,
                created_replacement_tab: true,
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
            created_replacement_tab: false,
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

        assert_eq!(IDLE_HIBERNATE_DURATION, Duration::from_secs(120));

        // Tab idle for 90s should remain awake (< 2 minutes)
        let now = Instant::now();
        sm.set_last_active_for_test(tab2, now - Duration::from_secs(90));
        assert!(sm
            .collect_idle_tabs_for_hibernation(now, IDLE_HIBERNATE_DURATION)
            .is_empty());

        // Backdate tab1 and tab2 beyond 2 minutes
        let over_two_mins_ago = now - Duration::from_secs(130);
        sm.set_last_active_for_test(tab1, over_two_mins_ago);
        sm.set_last_active_for_test(tab2, over_two_mins_ago);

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

        // Close all tabs one by one; closing the last tab creates a replacement newtab
        sm.close_tab(tab1).unwrap();
        sm.close_tab(tab2).unwrap();
        let last_close = sm.close_tab(tab3).unwrap();
        assert!(last_close.created_replacement_tab);
        assert_eq!(sm.tabs().len(), 1);
        assert_eq!(sm.active_tab().unwrap().url, NEWTAB_URL);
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

        let cur = sm.active_tab_id();
        assert!(!sm.set_loading(cur, false)); // already false for newtab
        assert!(sm.set_loading(cur, true));
        assert!(sm.get_tab(cur).unwrap().loading);

        assert_eq!(sm.adjust_zoom(cur, 0.15), Some(1.15));
        assert_eq!(sm.adjust_zoom(cur, 5.0), Some(3.0));
        assert_eq!(sm.reset_zoom(cur), Some(1.0));
    }
}
