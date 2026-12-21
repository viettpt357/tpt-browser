use super::*;

impl BrowserController {
    pub(super) fn reconcile_split_tabs_to_active(&self) {
        let (next, is_right) = reconcile_split_tabs(
            self.split_tabs.get(),
            self.tabs.active_tab_id(),
            self.split_active_pane_is_right.get(),
        );
        self.split_tabs.set(next);
        self.split_active_pane_is_right.set(is_right);
    }

    pub(super) fn clear_split_if_missing_tab(&mut self) {
        if let Some((l, r)) = self.split_tabs.get() {
            let ok = l != r
                && self.tabs.get_tab(l).is_some_and(|t| !t.hibernated)
                && self.tabs.get_tab(r).is_some_and(|t| !t.hibernated);
            if !ok {
                self.split_tabs.set(None);
                self.split_active_pane_is_right.set(false);
            }
        }
    }

    pub(super) fn toggle_split_view(&mut self) {
        if self.split_tabs.get().is_some() {
            self.close_split_view();
            return;
        }
        let active_id = self.tabs.active_tab_id();
        let partner_id = {
            let tabs = self.tabs.tabs();
            let pos = tabs.iter().position(|t| t.id == active_id);
            pos.and_then(|i| tabs.get(i + 1).or_else(|| i.checked_sub(1).and_then(|p| tabs.get(p))))
                .map(|t| t.id)
        }
        .unwrap_or_else(|| self.tabs.new_background_tab(NEWTAB_URL));
        if partner_id == active_id {
            return;
        }
        if self.tabs.get_tab(partner_id).is_some_and(|t| t.hibernated) {
            let _ = self.tabs.activate_tab(partner_id);
            let _ = self.tabs.activate_tab(active_id);
        }
        if !self.content_webviews.contains_key(&partner_id) {
            self.spawn_or_rebuild_tab_webview(partner_id);
        }
        self.split_tabs.set(Some((active_id, partner_id)));
        self.split_active_pane_is_right.set(false);
        self.update_visibility_and_bounds();
        self.sync_ui();
    }

    pub(super) fn split_with_tab(&mut self, other_id: u64) {
        let active_id = self.tabs.active_tab_id();
        if other_id == active_id || self.tabs.get_tab(other_id).is_none() {
            return;
        }
        if self.tabs.get_tab(other_id).is_some_and(|t| t.hibernated) {
            let _ = self.tabs.activate_tab(other_id);
            let _ = self.tabs.activate_tab(active_id);
        }
        if !self.content_webviews.contains_key(&other_id) {
            self.spawn_or_rebuild_tab_webview(other_id);
        }
        self.split_tabs.set(Some((active_id, other_id)));
        self.split_active_pane_is_right.set(false);
        self.update_visibility_and_bounds();
        self.sync_ui();
    }

    pub(super) fn close_split_view(&mut self) {
        if self.split_tabs.take().is_some() {
            self.split_active_pane_is_right.set(false);
            self.update_visibility_and_bounds();
            self.sync_ui();
        }
    }

}

pub(super) fn reconcile_split_tabs(
    split_tabs: Option<(u64, u64)>,
    active_id: u64,
    active_pane_is_right: bool,
) -> (Option<(u64, u64)>, bool) {
    let Some((l, r)) = split_tabs else {
        return (None, active_pane_is_right);
    };
    if active_id == 0 {
        return (Some((l, r)), active_pane_is_right);
    }
    if active_id == l {
        (Some((l, r)), false)
    } else if active_id == r {
        (Some((l, r)), true)
    } else if active_pane_is_right {
        (Some((l, active_id)), true)
    } else {
        (Some((active_id, r)), false)
    }
}
