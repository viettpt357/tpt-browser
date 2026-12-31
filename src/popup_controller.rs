use super::*;

const EXTENSION_POPUP_INIT_JS: &str = r#"(function(){
  if (window.__tptExtPopupInit) return;
  window.__tptExtPopupInit = true;
  function post(msg) {
    try {
      if (window.ipc && typeof window.ipc.postMessage === 'function') {
        window.ipc.postMessage(JSON.stringify(msg));
      }
    } catch (_) {}
  }
  const origClose = window.close;
  try {
    window.close = function() {
      post({ kind: 'close_extension_popup' });
      try { if (typeof origClose === 'function') origClose.call(window); } catch (_) {}
    };
  } catch (_) {}
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !e.defaultPrevented) {
      post({ kind: 'close_extension_popup' });
    }
  });
  let lastW = 0, lastH = 0, raf = 0;
  function measure() {
    const body = document.body;
    const de = document.documentElement;
    if (body) {
      const cs = getComputedStyle(body);
      const mx = (parseFloat(cs.marginLeft) || 0) + (parseFloat(cs.marginRight) || 0);
      const my = (parseFloat(cs.marginTop) || 0) + (parseFloat(cs.marginBottom) || 0);
      const rect = body.getBoundingClientRect();
      const w = Math.ceil(Math.max(rect.width, body.scrollWidth) + mx);
      const h = Math.ceil(Math.max(rect.height, body.scrollHeight) + my);
      if (w >= 60 && h >= 40) return [w, h];
    }
    const w = Math.ceil(de ? de.scrollWidth : 0);
    const h = Math.ceil(de ? de.scrollHeight : 0);
    return [w, h];
  }
  function reportSize() {
    raf = 0;
    const [w, h] = measure();
    if (w >= 60 && h >= 40 && (Math.abs(w - lastW) >= 2 || Math.abs(h - lastH) >= 2)) {
      lastW = w;
      lastH = h;
      post({ kind: 'resize_extension_popup', width: w, height: h });
    }
  }
  function schedule() {
    if (!raf) raf = requestAnimationFrame(reportSize);
  }
  function attachObservers() {
    schedule();
    try {
      const ro = new ResizeObserver(schedule);
      if (document.body) ro.observe(document.body);
      else if (document.documentElement) ro.observe(document.documentElement);
    } catch (_) {}
    try {
      if (document.body) {
        const mo = new MutationObserver(schedule);
        mo.observe(document.body, { childList: true, subtree: true, attributes: true });
      }
    } catch (_) {}
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', attachObservers, { once: true });
  } else {
    attachObservers();
  }
  window.addEventListener('load', schedule, { once: true });
})();"#;

impl BrowserController {
    pub(super) fn cancel_all_permission_prompts(&mut self) {
        if let Some(active) = self.active_permission_prompt.take() {
            complete_pending_permission_request(active.request_id, false, false);
        }
        for queued in self.pending_permission_prompts.drain(..) {
            complete_pending_permission_request(queued.request_id, false, false);
        }
    }

    pub(super) fn hide_bookmark_popup_inner(&mut self, from_blur: bool, cancel_page_menu: bool) {
        let was_perm_prompt = self
            .bookmark_popup
            .as_ref()
            .is_some_and(|p| p.open_mode.as_deref() == Some("permission_prompt"));
        Self::hide_owned_popup(&mut self.bookmark_popup, from_blur);
        if cancel_page_menu {
            cancel_pending_page_context_menu();
            self.last_page_context_menu = None;
        }
        if !from_blur || was_perm_prompt {
            self.cancel_all_permission_prompts();
        }
    }

    pub(super) fn sync_popup_window_themes(&self) {
        let is_light = !self.is_incognito
            && self
                .state
                .read()
                .ok()
                .is_some_and(|st| st.theme == tpt_browser::storage::BrowserTheme::Light);
        let bg = if is_light {
            (244, 246, 250, 255)
        } else {
            (13, 18, 30, 255)
        };
        for p in [
            &self.bookmark_popup,
            &self.settings_popup,
            &self.extension_popup,
            &self.tab_hover_popup,
            &self.omnibox_popup,
        ]
        .into_iter()
        .flatten()
        {
            p.window.set_background_color(Some(bg));
            apply_popup_dark_rounded_dwm(&p.window, !is_light);
        }
    }

    pub(super) fn hide_bookmark_popup(&mut self, from_blur: bool) {
        self.hide_bookmark_popup_inner(from_blur, true);
    }

    pub(super) fn hide_settings_popup(&mut self, from_blur: bool) {
        Self::hide_owned_popup(&mut self.settings_popup, from_blur);
    }

    pub(super) fn hide_extension_popup(&mut self, from_blur: bool) {
        self.extension_popup_shown_at = None;
        // Unload extension page before hiding/suspending so TrySuspend isn't immediately woken by load_url.
        if let Some(p) = &self.extension_popup {
            let _ = p.webview.load_url("about:blank");
        }
        Self::hide_owned_popup(&mut self.extension_popup, from_blur);
    }

    pub(super) fn hide_tab_hover_popup(&mut self) {
        let was_active = self.hovered_tab_id.is_some()
            || self
                .tab_hover_popup
                .as_ref()
                .is_some_and(|p| p.visible || p.pending_show);
        self.hovered_tab_id = None;
        self.hovered_tab_rect_px = None;
        self.tab_hover_watch_active.store(false, Ordering::Release);
        Self::hide_owned_popup(&mut self.tab_hover_popup, false);
        if was_active {
            let _ = self.chrome_webview.evaluate_script(
                "window.__veloTabHoverHidden && window.__veloTabHoverHidden();",
            );
        }
    }

    pub(super) fn start_tab_hover_cursor_watch(&self) {
        if self.tab_hover_watch_active.swap(true, Ordering::AcqRel) {
            return;
        }
        let gen = self.tab_hover_watch_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let active = Arc::clone(&self.tab_hover_watch_active);
        let gen_ref = Arc::clone(&self.tab_hover_watch_gen);
        let proxy = self.proxy.clone();
        let window_id = self.window.id();
        std::thread::spawn(move || {
            while active.load(Ordering::Acquire) && gen_ref.load(Ordering::Acquire) == gen {
                std::thread::sleep(Duration::from_millis(120));
                if !active.load(Ordering::Acquire) || gen_ref.load(Ordering::Acquire) != gen {
                    break;
                }
                if proxy
                    .send_event(UserEvent::Window {
                        window_id,
                        kind: WindowEventKind::CheckTabHoverCursor,
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
    }

    pub(super) fn hide_omnibox_popup(&mut self) {
        let was_open = self
            .omnibox_popup
            .as_ref()
            .is_some_and(|p| p.visible || p.pending_show);
        Self::hide_owned_popup(&mut self.omnibox_popup, false);
        if was_open {
            let _ = self
                .chrome_webview
                .evaluate_script("window.__veloOmniboxClosed && window.__veloOmniboxClosed();");
        }
    }

    pub(super) fn ensure_fullscreen_exit_popup(&mut self) -> Option<&mut FullscreenExitOverlay> {
        if self.fullscreen_exit_popup.is_none() {
            let proxy = self.proxy.clone();
            let window_id = self.window.id();
            self.fullscreen_exit_popup = FullscreenExitOverlay::new(self.window.hwnd(), move || {
                let _ = proxy.send_event(UserEvent::Window {
                    window_id,
                    kind: WindowEventKind::PopupIpcMessage {
                        raw: r#"{"kind":"set_fullscreen","fullscreen":false}"#.to_string(),
                    },
                });
            });
        }
        self.fullscreen_exit_popup.as_mut()
    }

    pub(super) fn hide_fullscreen_exit_popup(&mut self) {
        if let Some(overlay) = &mut self.fullscreen_exit_popup {
            overlay.hide();
        }
    }

    pub(super) fn start_fullscreen_exit_cursor_watch(&self) {
        if self.fullscreen_watch_active.swap(true, Ordering::AcqRel) {
            return;
        }
        let gen = self.fullscreen_watch_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let active = Arc::clone(&self.fullscreen_watch_active);
        let gen_ref = Arc::clone(&self.fullscreen_watch_gen);
        let proxy = self.proxy.clone();
        let window_id = self.window.id();
        std::thread::spawn(move || {
            while active.load(Ordering::Acquire) && gen_ref.load(Ordering::Acquire) == gen {
                std::thread::sleep(Duration::from_millis(100));
                if !active.load(Ordering::Acquire) || gen_ref.load(Ordering::Acquire) != gen {
                    break;
                }
                if proxy
                    .send_event(UserEvent::Window {
                        window_id,
                        kind: WindowEventKind::CheckFullscreenExitCursor,
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
    }

    pub(super) fn check_fullscreen_exit_cursor(&mut self) {
        if !self.is_fullscreen
            || self.window.is_minimized()
            || !is_hwnd_tree_focused(self.window.hwnd())
        {
            self.hide_fullscreen_exit_popup();
            return;
        }
        let (origin_x, origin_y) = window_client_origin_px(&self.window);
        let (cw, _) = client_size_px(&self.window);
        let scale = self.window.scale_factor();
        let currently_visible = self
            .fullscreen_exit_popup
            .as_ref()
            .is_some_and(FullscreenExitOverlay::is_visible);
        let trigger_rect =
            fullscreen_exit_trigger_rect_px(origin_x, origin_y, cw, scale, currently_visible);
        if !is_cursor_in_screen_rect(trigger_rect) {
            if currently_visible {
                self.hide_fullscreen_exit_popup();
            }
            return;
        }
        if currently_visible {
            return;
        }
        let Some(overlay) = self.ensure_fullscreen_exit_popup() else {
            return;
        };
        let size_px = (44.0 * scale).round().max(16.0) as i32;
        let (px, end_y) = fullscreen_exit_popup_pos_px(origin_x, origin_y, cw, size_px, scale);
        let start_y = origin_y - (size_px / 2);
        overlay.show_at(px, start_y, size_px, 0);

        let proxy = self.proxy.clone();
        let window_id = self.window.id();
        std::thread::spawn(move || {
            const STEPS: u32 = 12;
            for step in 1..=STEPS {
                let t = f64::from(step) / f64::from(STEPS);
                let ease = 1.0 - (1.0 - t).powi(3);
                let cur_y = start_y + ((f64::from(end_y - start_y)) * ease).round() as i32;
                let cur_alpha = (255.0 * ease).round().clamp(0.0, 255.0) as u8;
                if proxy
                    .send_event(UserEvent::Window {
                        window_id,
                        kind: WindowEventKind::FullscreenExitAnimStep {
                            x: px,
                            y: cur_y,
                            alpha: cur_alpha,
                        },
                    })
                    .is_err()
                {
                    break;
                }
                if step < STEPS {
                    std::thread::sleep(Duration::from_millis(14));
                }
            }
        });
    }

    pub(super) fn hide_all_popups(&mut self) {
        self.hide_bookmark_popup(false);
        self.hide_settings_popup(false);
        self.hide_extension_popup(false);
        self.hide_tab_hover_popup();
        self.hide_omnibox_popup();
        self.hide_fullscreen_exit_popup();
    }

    pub(super) fn should_hide_popup_host_on_blur(popup: Option<&FloatingPopupHost>) -> bool {
        let Some(popup) = popup else {
            return false;
        };
        if !popup.visible || popup.pending_show {
            return false;
        }
        let still_inside = is_window_still_focused_or_active(popup.window.hwnd());
        should_hide_popup_on_blur(still_inside)
    }

    pub(super) fn should_hide_popup_on_window_blur(&self) -> bool {
        Self::should_hide_popup_host_on_blur(self.bookmark_popup.as_ref())
    }

    pub(super) fn should_hide_settings_popup_on_blur(&self) -> bool {
        Self::should_hide_popup_host_on_blur(self.settings_popup.as_ref())
    }

    pub(super) fn should_hide_extension_popup_on_blur(&self) -> bool {
        if self
            .extension_popup_shown_at
            .is_some_and(|at| at.elapsed() < Duration::from_millis(350))
        {
            return false;
        }
        Self::should_hide_popup_host_on_blur(self.extension_popup.as_ref())
    }

    pub(super) fn default_new_tab_url(&self) -> String {
        self.state
            .read()
            .ok()
            .and_then(|s| s.homepage_url.clone())
            .unwrap_or_else(|| NEWTAB_URL.to_string())
    }

    pub(super) fn apply_popup_theme_fields(&self, val: &mut serde_json::Value) {
        if let (Ok(st), Some(obj)) = (self.state.read(), val.as_object_mut()) {
            obj.insert("theme".into(), serde_json::json!(st.theme));
            obj.insert(
                "accent_hex".into(),
                serde_json::json!(st.effective_accent_hex()),
            );
            obj.insert(
                "accent_tint_hex".into(),
                serde_json::json!(st.accent_tint_hex()),
            );
        }
    }

    pub(super) fn is_light_popup_theme(&self) -> bool {
        !self.is_incognito
            && self
                .state
                .read()
                .map(|s| s.theme == tpt_browser::storage::BrowserTheme::Light)
                .unwrap_or(false)
    }

    pub(super) fn build_app_menu_value(&self, fresh_open: bool) -> Option<serde_json::Value> {
        let state_guard = self.state.read().ok()?;
        let active_tab = self.tabs.active_tab();
        let active_url = active_tab
            .map(|t| t.url.clone())
            .unwrap_or_else(|| NEWTAB_URL.to_string());
        let active_zoom_percent = active_tab
            .map(|t| (t.zoom_factor * 100.0).round() as u32)
            .unwrap_or(100);
        let active_is_http = is_http_or_https(&active_url);
        let active_bookmarked = state_guard.is_bookmarked(&active_url);
        let active_is_internal = is_internal_url(&active_url);
        let has_http_tabs = self.tabs.tabs().iter().any(|t| is_http_or_https(&t.url));
        let shield_enabled_for_active = self.is_shield_enabled_for_url(&active_url);
        let yt_nonstop_enabled = if self.is_incognito {
            self.incognito_yt_nonstop
        } else {
            state_guard.yt_nonstop_enabled
        };
        let active_origin_creds: Vec<serde_json::Value> = if self.is_incognito {
            Vec::new()
        } else {
            state_guard
                .credentials_for_origin(&active_url)
                .into_iter()
                .map(|c| {
                    serde_json::json!({
                        "id": c.id,
                        "username": c.username,
                    })
                })
                .collect()
        };
        Some(serde_json::json!({
            "mode": "app_menu",
            "is_incognito": self.is_incognito,
            "fresh_open": fresh_open,
            "active_zoom_percent": active_zoom_percent,
            "active_is_http": active_is_http,
            "active_bookmarked": active_bookmarked,
            "active_is_internal": active_is_internal,
            "has_http_tabs": has_http_tabs,
            "bookmark_bar_visibility": state_guard.bookmark_bar_visibility,
            "shield_enabled_for_active": shield_enabled_for_active,
            "yt_nonstop_enabled": yt_nonstop_enabled,
            "vertical_tabs": state_guard.vertical_tabs,
            "force_dark_mode": self.is_force_dark_enabled(),
            "force_dark_for_active_site": self.is_force_dark_enabled_for_url(&active_url),
            "split_active": self.split_tabs.get().is_some(),
            "active_origin_creds": active_origin_creds,
            "active_url": active_url,
            "active_host": extract_host(&active_url),
            "theme": state_guard.theme,
            "accent_hex": state_guard.effective_accent_hex(),
            "accent_tint_hex": state_guard.accent_tint_hex(),
        }))
    }

    pub(super) fn build_app_menu_payload(&self, fresh_open: bool) -> Option<String> {
        let val = self.build_app_menu_value(fresh_open)?;
        serde_json::to_string(&val).ok()
    }

    pub(super) fn build_bookmark_popup_payload(
        &self,
        mode: &str,
        target_id: Option<u64>,
        parent_folder_id: Option<u64>,
    ) -> Option<String> {
        let mut val = self.build_bookmark_popup_value(mode, target_id, parent_folder_id)?;
        self.apply_popup_theme_fields(&mut val);
        serde_json::to_string(&val).ok()
    }

    pub(super) fn build_bookmark_popup_value(
        &self,
        mode: &str,
        target_id: Option<u64>,
        parent_folder_id: Option<u64>,
    ) -> Option<serde_json::Value> {
        if mode == "back_history" || mode == "forward_history" {
            let tab = self.tabs.active_tab()?;
            let is_back = mode == "back_history";
            let stack = if is_back {
                &tab.back_stack
            } else {
                &tab.forward_stack
            };
            if stack.is_empty() {
                return None;
            }
            let state_guard = (!self.is_incognito).then(|| self.state.read().ok()).flatten();
            let entries: Vec<serde_json::Value> = stack
                .iter()
                .rev()
                .take(15)
                .enumerate()
                .map(|(i, url)| {
                    let title = state_guard
                        .as_ref()
                        .and_then(|st| {
                            st.history
                                .iter()
                                .find(|h| h.url == *url && !h.title.trim().is_empty())
                                .map(|h| h.title.clone())
                        })
                        .unwrap_or_else(|| {
                            tpt_browser::tab_manager::TabInfo::default_title_for_url(url)
                        });
                    serde_json::json!({
                        "steps": i + 1,
                        "title": title,
                        "url": url,
                    })
                })
                .collect();
            return Some(serde_json::json!({
                "mode": mode,
                "is_incognito": self.is_incognito,
                "tab_history_dir": if is_back { "back" } else { "forward" },
                "tab_history": entries,
            }));
        }
        if mode == "tab_context" {
            let tab_id = target_id?;
            let tabs = self.tabs.tabs();
            let tab_index = tabs.iter().position(|t| t.id == tab_id)?;
            let t = &tabs[tab_index];
            let has_other_tabs = tabs.iter().any(|o| o.id != tab_id && !o.pinned);
            let has_tabs_right = tabs[tab_index + 1..].iter().any(|o| !o.pinned);
            let val = serde_json::json!({
                "mode": "tab_context",
                "is_incognito": self.is_incognito,
                "tab": {
                    "id": t.id,
                    "title": t.title,
                    "url": t.url,
                    "active": t.id == self.tabs.active_tab_id(),
                    "pinned": t.pinned,
                    "hibernated": t.hibernated,
                    "audible": t.audible,
                    "muted": t.muted,
                    "volume": t.volume,
                    "group_id": t.group_id,
                    "in_split": self.split_tabs.get().is_some_and(|(l, r)| l == t.id || r == t.id),
                },
                "groups": self.tabs.groups(),
                "tab_index": tab_index,
                "tabs_count": tabs.len(),
                "has_other_tabs": has_other_tabs,
                "has_tabs_right": has_tabs_right,
                "has_closed_tabs": self.tabs.has_recently_closed_tabs(),
            });
            return Some(val);
        }
        if mode == "tab_search" {
            let active_id = self.tabs.active_tab_id();
            let group_map: std::collections::HashMap<u64, (&str, &str)> = self
                .tabs
                .groups()
                .iter()
                .map(|g| (g.id, (g.name.as_str(), g.color.as_str())))
                .collect();
            let tabs: Vec<serde_json::Value> = self
                .tabs
                .tabs()
                .iter()
                .map(|t| {
                    let (g_name, g_color) = t
                        .group_id
                        .and_then(|gid| group_map.get(&gid).copied())
                        .unwrap_or(("", ""));
                    serde_json::json!({
                        "id": t.id,
                        "title": t.title,
                        "url": t.url,
                        "active": t.id == active_id,
                        "hibernated": t.hibernated,
                        "group_name": g_name,
                        "group_color": g_color,
                    })
                })
                .collect();
            let val = serde_json::json!({
                "mode": "tab_search",
                "is_incognito": self.is_incognito,
                "tabs": tabs,
                "has_closed_tabs": self.tabs.has_recently_closed_tabs(),
            });
            return Some(val);
        }
        if mode == "task_manager" {
            let active_id = self.tabs.active_tab_id();
            let mut total_memory_bytes: u64 = 0;
            let mut tabs: Vec<(u64, serde_json::Value)> = self
                .tabs
                .tabs()
                .iter()
                .map(|t| {
                    let mem = if t.hibernated {
                        0
                    } else {
                        self.tab_memory_bytes.get(&t.id).copied().unwrap_or(0)
                    };
                    total_memory_bytes = total_memory_bytes.saturating_add(mem);
                    (
                        mem,
                        serde_json::json!({
                            "id": t.id,
                            "title": t.title,
                            "url": t.url,
                            "active": t.id == active_id,
                            "audible": t.audible,
                            "hibernated": t.hibernated,
                            "memory_bytes": mem,
                        }),
                    )
                })
                .collect();
            tabs.sort_by_key(|a| std::cmp::Reverse(a.0));
            let val = serde_json::json!({
                "mode": "task_manager",
                "is_incognito": self.is_incognito,
                "total_memory_bytes": total_memory_bytes,
                "tabs": tabs.into_iter().map(|(_, v)| v).collect::<Vec<_>>(),
            });
            return Some(val);
        }
        if mode == "app_menu" {
            return self.build_app_menu_value(true);
        }
        if mode == "profile_menu" {
            let reg = self.profiles.read().ok()?;
            let active_profile = reg
                .get(&self.profile_id)
                .cloned()
                .unwrap_or_else(|| reg.active());
            let val = serde_json::json!({
                "mode": "profile_menu",
                "is_incognito": self.is_incognito,
                "active_profile": active_profile,
                "profiles": reg.profiles,
            });
            return Some(val);
        }
        if mode == "vpn_menu" {
            let val = serde_json::json!({
                "mode": "vpn_menu",
                "is_incognito": self.is_incognito,
                "vpn": self.vpn_status_snapshot(),
            });
            return Some(val);
        }
        if mode == "extensions_menu" {
            let val = serde_json::json!({
                "mode": "extensions_menu",
                "is_incognito": self.is_incognito,
                "extensions": self.cached_extensions,
                "status": self.extension_status,
            });
            return Some(val);
        }
        if mode == "search_engine_menu" {
            let val = serde_json::json!({
                "mode": "search_engine_menu",
                "is_incognito": self.is_incognito,
                "search_engine": self.search_engine(),
                "search_engine_label": self.search_engine().label(),
            });
            return Some(val);
        }
        if mode == "volume_menu" {
            let active_id = self.tabs.active_tab_id();
            let tabs: Vec<serde_json::Value> = self
                .tabs
                .tabs()
                .iter()
                .map(|t| {
                    serde_json::json!({
                        "id": t.id,
                        "title": t.title,
                        "url": t.url,
                        "active": t.id == active_id,
                        "audible": t.audible,
                        "muted": t.muted,
                        "volume": t.volume,
                        "hibernated": t.hibernated,
                    })
                })
                .collect();
            let val = serde_json::json!({
                "mode": "volume_menu",
                "is_incognito": self.is_incognito,
                "tabs": tabs,
            });
            return Some(val);
        }
        if mode == "group_context" {
            let gid = target_id?;
            let grp = self.tabs.groups().iter().find(|g| g.id == gid)?.clone();
            let val = serde_json::json!({
                "mode": "group_context",
                "is_incognito": self.is_incognito,
                "group": grp,
            });
            return Some(val);
        }
        if mode == "permission_prompt" {
            let prompt = self.active_permission_prompt.as_ref()?;
            let val = serde_json::json!({
                "mode": "permission_prompt",
                "is_incognito": self.is_incognito,
                "request_id": prompt.request_id,
                "origin": prompt.origin,
                "host": prompt.host,
                "kind": prompt.kind,
                "queued_count": self.pending_permission_prompts.len(),
            });
            return Some(val);
        }
        if mode == "password_prompt" {
            let pending = self.pending_credential.as_ref()?;
            let val = serde_json::json!({
                "mode": "password_prompt",
                "is_incognito": self.is_incognito,
                "origin": pending.origin,
                "host": pending.host,
                "username": pending.username,
                "is_update": pending.is_update,
            });
            return Some(val);
        }
        let state_guard = self.state.read().ok()?;
        if mode == "titlebar_context" {
            let has_http_tabs = self.tabs.tabs().iter().any(|t| is_http_or_https(&t.url));
            let val = serde_json::json!({
                "mode": "titlebar_context",
                "is_incognito": self.is_incognito,
                "is_maximized": self.window.is_maximized(),
                "has_closed_tabs": self.tabs.has_recently_closed_tabs(),
                "has_http_tabs": has_http_tabs,
                "tabs_count": self.tabs.tabs().len(),
                "bookmark_bar_visibility": state_guard.bookmark_bar_visibility,
            });
            return Some(val);
        }
        let active_url = self
            .tabs
            .active_tab()
            .map(|t| t.url.clone())
            .unwrap_or_else(|| NEWTAB_URL.to_string());
        let active_is_http = is_http_or_https(&active_url);
        let active_bookmarked = state_guard.is_bookmarked(&active_url);
        let target = target_id.and_then(|id| state_guard.find_bookmark_node(id)).cloned();
        let folder = if mode == "folder" {
            target_id.and_then(|id| state_guard.find_bookmark_node(id)).cloned()
        } else {
            None
        };
        let folders: Vec<serde_json::Value> = state_guard
            .bookmarks
            .iter()
            .filter_map(|n| match n {
                BookmarkNode::Folder { id, title, .. } => {
                    Some(serde_json::json!({ "id": id, "title": title }))
                }
                BookmarkNode::Link { .. } => None,
            })
            .collect();
        let val = serde_json::json!({
            "mode": mode,
            "is_incognito": self.is_incognito,
            "target": target,
            "parent_folder_id": parent_folder_id,
            "folder": folder,
            "folders": folders,
            "active_is_http": active_is_http,
            "active_bookmarked": active_bookmarked,
            "bookmark_bar_visibility": state_guard.bookmark_bar_visibility,
        });
        Some(val)
    }

    pub(super) fn build_settings_popup_payload(&self, force_default_tab: bool) -> Option<String> {
        let state_guard = self.state.read().ok()?;
        let active_url = self
            .tabs
            .active_tab()
            .map(|t| t.url.clone())
            .unwrap_or_else(|| NEWTAB_URL.to_string());
        let target_origin = self
            .settings_filter_site
            .as_deref()
            .and_then(normalize_permission_origin)
            .or_else(|| normalize_permission_origin(&active_url));
        let (tracking_prevention, site_permissions, default_permissions) = if self.is_incognito {
            let rules = self
                .incognito_permissions
                .as_ref()
                .and_then(|l| l.read().ok())
                .map(|g| g.clone())
                .unwrap_or_default();
            let defs = self
                .incognito_default_permissions
                .as_ref()
                .and_then(|l| l.read().ok())
                .map(|g| BrowserState::default_permission_entries(&g))
                .unwrap_or_else(|| BrowserState::default_permission_entries(&state_guard.default_permissions));
            (self.incognito_tracking_prevention, rules, defs)
        } else {
            (
                state_guard.tracking_prevention,
                state_guard.site_permissions.clone(),
                BrowserState::default_permission_entries(&state_guard.default_permissions),
            )
        };
        let (allowed_popup_hosts, allowed_local_network_hosts) = if self.is_incognito {
            let popups = self
                .incognito_allowed_popup_hosts
                .as_ref()
                .and_then(|l| l.read().ok())
                .map(|g| g.clone())
                .unwrap_or_default();
            let local_net = self
                .incognito_allowed_local_network_hosts
                .as_ref()
                .and_then(|l| l.read().ok())
                .map(|g| g.clone())
                .unwrap_or_default();
            (popups, local_net)
        } else {
            (
                state_guard.allowed_popup_hosts.clone(),
                state_guard.allowed_local_network_hosts.clone(),
            )
        };
        let val = serde_json::json!({
            "is_incognito": self.is_incognito,
            "active_url": active_url,
            "target_origin": target_origin,
            "settings_filter_site": self.settings_filter_site,
            "tracking_prevention": tracking_prevention,
            "clear_cookies_on_exit": state_guard.clear_cookies_on_exit,
            "site_permissions": site_permissions,
            "default_permissions": default_permissions,
            "observed_permissions": self.observed_permissions,
            "block_popups": state_guard.block_popups,
            "allowed_popup_hosts": allowed_popup_hosts,
            "block_local_network": state_guard.block_local_network,
            "allowed_local_network_hosts": allowed_local_network_hosts,
            "cookies": self.cached_cookies,
            "force_default_tab": force_default_tab,
            "theme": state_guard.theme,
            "accent_hex": state_guard.effective_accent_hex(),
            "accent_tint_hex": state_guard.accent_tint_hex(),
        });
        serde_json::to_string(&val).ok()
    }

    pub(super) fn popup_lang_script(&self) -> String {
        let lang = self
            .state
            .read()
            .ok()
            .and_then(|s| s.preferred_language.clone())
            .unwrap_or_else(|| "en-US".to_string());
        let lang_raw = serde_json::to_string(&lang).unwrap_or_else(|_| "\"en-US\"".to_string());
        let lang_js = Self::escape_script_json(&lang_raw);
        format!("window.__veloApplyLang && window.__veloApplyLang({lang_js});")
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn create_owned_popup(
        owner: &Window,
        target_loop: &EventLoopWindowTarget<UserEvent>,
        web_context: &mut WebContext,
        browser_args: &str,
        is_incognito: bool,
        html: &'static str,
        init_w: f64,
        init_h: f64,
        no_activate: bool,
        click_through: bool,
        transparent: bool,
        is_light: bool,
        proxy: EventLoopProxy<UserEvent>,
        wrap_ipc: impl Fn(String) -> WindowEventKind + 'static,
    ) -> Option<FloatingPopupHost> {
        let popup_bg = if is_light { (248, 250, 252, 255) } else { POPUP_BG };
        let popup_window = WindowBuilder::new()
            .with_title("")
            .with_decorations(false)
            .with_resizable(false)
            .with_visible(false)
            .with_transparent(transparent)
            .with_undecorated_shadow(false)
            .with_skip_taskbar(true)
            .with_owner_window(owner.hwnd())
            .with_inner_size(LogicalSize::new(init_w, init_h))
            .build(target_loop)
            .ok()?;
        if !transparent {
            popup_window.set_background_color(Some(popup_bg));
            apply_popup_dark_rounded_dwm(&popup_window, !is_light);
        }
        if no_activate {
            apply_popup_noactivate_style(&popup_window, click_through);
        }

        let main_window_id = owner.id();
        let allow_popup_html = Arc::new(AtomicBool::new(true));
        let scale = owner.scale_factor();
        let init_w_px = (init_w * scale).round().max(1.0) as i32;
        let init_h_px = (init_h * scale).round().max(1.0) as i32;
        let init_bounds = physical_rect(0, 0, init_w_px, init_h_px);
        let popup_webview = Self::new_webview_builder(web_context, is_incognito)
            .with_bounds(init_bounds)
            .with_transparent(transparent)
            .with_background_color(if transparent { (0, 0, 0, 0) } else { popup_bg })
            .with_additional_browser_args(browser_args)
            .with_initialization_script(UI_I18N_JS)
            .with_html(html)
            .with_devtools(false)
            .with_navigation_handler(move |url| {
                let u = url.trim();
                if u.eq_ignore_ascii_case("about:blank") {
                    return true;
                }
                u.starts_with("data:text/html") && allow_popup_html.swap(false, Ordering::SeqCst)
            })
            .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
            .with_ipc_handler(move |req| {
                let _ = proxy.send_event(UserEvent::Window {
                    window_id: main_window_id,
                    kind: wrap_ipc(req.body().clone()),
                });
            })
            .build_as_child(&popup_window)
            .ok()?;
        harden_chrome_webview(&popup_webview);
        Some(FloatingPopupHost {
            window: popup_window,
            webview: popup_webview,
            visible: false,
            pending_show: false,
            ready: false,
            pending_script: None,
            desired_screen_xy: (0, 0),
            last_size_px: (init_w_px, init_h_px),
            anchor_right: false,
            open_mode: None,
            open_folder_id: None,
            last_blur_hide: None,
            hidden_since: None,
        })
    }

    pub(super) fn ensure_extension_popup(
        &mut self,
        target_loop: &EventLoopWindowTarget<UserEvent>,
        initial_url: &str,
    ) -> Option<(&mut FloatingPopupHost, bool)> {
        let is_light = self.is_light_popup_theme();
        let mut newly_created = false;
        if self.extension_popup.is_none() {
            newly_created = true;
            let popup_bg = if is_light { (248, 250, 252, 255) } else { POPUP_BG };
            let init_w = 380.0;
            let init_h = 480.0;
            let popup_window = WindowBuilder::new()
                .with_title("")
                .with_decorations(false)
                .with_resizable(false)
                .with_visible(false)
                .with_transparent(false)
                .with_undecorated_shadow(false)
                .with_skip_taskbar(true)
                .with_owner_window(self.window.hwnd())
                .with_inner_size(LogicalSize::new(init_w, init_h))
                .build(target_loop)
                .ok()?;
            popup_window.set_background_color(Some(popup_bg));
            apply_popup_dark_rounded_dwm(&popup_window, !is_light);

            let main_window_id = self.window.id();
            let scale = self.window.scale_factor();
            let init_w_px = (init_w * scale).round().max(1.0) as i32;
            let init_h_px = (init_h * scale).round().max(1.0) as i32;
            let init_bounds = physical_rect(0, 0, init_w_px, init_h_px);
            let proxy_nav = self.proxy.clone();
            let proxy_ipc = self.proxy.clone();
            let active_tab_id = self.tabs.active_tab_id();
            let popup_webview = Self::new_webview_builder(&mut self.web_context, false)
                .with_bounds(init_bounds)
                .with_transparent(false)
                .with_background_color(popup_bg)
                .with_additional_browser_args(&self.browser_args)
                .with_initialization_script_for_main_only(EXTENSION_POPUP_INIT_JS, true)
                .with_url(initial_url)
                .with_devtools(false)
                .with_navigation_handler(|url| {
                    let u = url.trim();
                    u.eq_ignore_ascii_case("about:blank") || is_extension_url(u)
                })
                .with_new_window_req_handler(move |url, _| {
                    if is_http_or_https(&url) || is_extension_url(&url) {
                        let _ = proxy_nav.send_event(UserEvent::Window {
                            window_id: main_window_id,
                            kind: WindowEventKind::OpenPopupInNewTab {
                                url,
                                after_tab_id: active_tab_id,
                            },
                        });
                    }
                    NewWindowResponse::Deny
                })
                .with_ipc_handler(move |req| {
                    let _ = proxy_ipc.send_event(UserEvent::Window {
                        window_id: main_window_id,
                        kind: WindowEventKind::ExtensionPopupIpcMessage {
                            raw: req.body().clone(),
                        },
                    });
                })
                .build_as_child(&popup_window)
                .ok()?;
            harden_chrome_webview(&popup_webview);
            self.extension_popup = Some(FloatingPopupHost {
                window: popup_window,
                webview: popup_webview,
                visible: false,
                pending_show: false,
                ready: true,
                pending_script: None,
                desired_screen_xy: (0, 0),
                last_size_px: (init_w_px, init_h_px),
                anchor_right: true,
                open_mode: Some("extension_popup".to_string()),
                open_folder_id: None,
                last_blur_hide: None,
                hidden_since: None,
            });
        }
        self.extension_popup.as_mut().map(|p| {
            if !newly_created {
                Self::wake_owned_popup(p);
            }
            (p, newly_created)
        })
    }

    pub(super) fn show_extension_popup(
        &mut self,
        target_loop: &EventLoopWindowTarget<UserEvent>,
        url: &str,
    ) {
        if self.is_incognito || !is_extension_url(url) {
            return;
        }
        let ext_id = url
            .split("://")
            .nth(1)
            .and_then(|rest| rest.split('/').next())
            .unwrap_or("");
        let is_disabled = self
            .cached_extensions
            .iter()
            .any(|e| e.id.eq_ignore_ascii_case(ext_id) && !e.enabled);
        if is_disabled {
            return;
        }
        let anchor = self
            .bookmark_popup
            .as_ref()
            .map(|p| (p.desired_screen_xy, p.anchor_right))
            .unwrap_or_else(|| {
                let (origin_x, origin_y) = window_client_origin_px(&self.window);
                let (cw, _) = client_size_px(&self.window);
                let scale = self.window.scale_factor();
                let chrome_h = (CHROME_COMPACT_HEIGHT * scale).round() as i32;
                ((origin_x + (cw - 12).max(8), origin_y + chrome_h), true)
            });

        self.hide_settings_popup(false);
        self.hide_tab_hover_popup();
        self.hide_omnibox_popup();

        let Some((popup, newly_created)) = self.ensure_extension_popup(target_loop, url) else {
            return;
        };
        popup.desired_screen_xy = anchor.0;
        popup.anchor_right = anchor.1;
        popup.pending_show = true;
        popup.last_blur_hide = None;
        if !newly_created {
            let _ = popup.webview.load_url(url);
        }
        self.extension_popup_shown_at = Some(Instant::now());
        // Show and focus extension popup before hiding bookmark popup so focus transfers directly.
        self.resize_extension_popup(380.0, 480.0);
        self.hide_bookmark_popup(false);
    }

    pub(super) fn ensure_bookmark_popup(
        &mut self,
        target_loop: &EventLoopWindowTarget<UserEvent>,
    ) -> Option<&mut FloatingPopupHost> {
        let is_light = self.is_light_popup_theme();
        let mut newly_created = false;
        if self.bookmark_popup.is_none() {
            newly_created = true;
            self.bookmark_popup = Self::create_owned_popup(
                &self.window,
                target_loop,
                &mut self.web_context,
                &self.browser_args,
                self.is_incognito,
                BOOKMARK_POPUP_HTML,
                260.0,
                320.0,
                false,
                false,
                false,
                is_light,
                self.proxy.clone(),
                |raw| WindowEventKind::PopupIpcMessage { raw },
            );
        }
        if !newly_created {
            if let Some(p) = self.bookmark_popup.as_mut() {
                Self::wake_owned_popup(p);
            }
        }
        self.bookmark_popup.as_mut()
    }

    pub(super) fn ensure_settings_popup(
        &mut self,
        target_loop: &EventLoopWindowTarget<UserEvent>,
    ) -> Option<&mut FloatingPopupHost> {
        let is_light = self.is_light_popup_theme();
        let mut newly_created = false;
        if self.settings_popup.is_none() {
            newly_created = true;
            self.settings_popup = Self::create_owned_popup(
                &self.window,
                target_loop,
                &mut self.web_context,
                &self.browser_args,
                self.is_incognito,
                SETTINGS_POPUP_HTML,
                396.0,
                460.0,
                false,
                false,
                false,
                is_light,
                self.proxy.clone(),
                |raw| WindowEventKind::SettingsPopupIpcMessage { raw },
            );
        }
        if !newly_created {
            if let Some(p) = self.settings_popup.as_mut() {
                Self::wake_owned_popup(p);
            }
        }
        self.settings_popup.as_mut()
    }

    pub(super) fn ensure_tab_hover_popup(
        &mut self,
        target_loop: &EventLoopWindowTarget<UserEvent>,
    ) -> Option<&mut FloatingPopupHost> {
        let is_light = self.is_light_popup_theme();
        let mut newly_created = false;
        if self.tab_hover_popup.is_none() {
            newly_created = true;
            self.tab_hover_popup = Self::create_owned_popup(
                &self.window,
                target_loop,
                &mut self.web_context,
                &self.browser_args,
                self.is_incognito,
                TAB_HOVER_POPUP_HTML,
                236.0,
                56.0,
                true,
                true,
                false,
                is_light,
                self.proxy.clone(),
                |raw| WindowEventKind::TabHoverPopupIpcMessage { raw },
            );
        }
        if !newly_created {
            if let Some(p) = self.tab_hover_popup.as_mut() {
                Self::wake_owned_popup(p);
            }
        }
        self.tab_hover_popup.as_mut()
    }

    pub(super) fn ensure_omnibox_popup(
        &mut self,
        target_loop: &EventLoopWindowTarget<UserEvent>,
    ) -> Option<&mut FloatingPopupHost> {
        let is_light = self.is_light_popup_theme();
        let mut newly_created = false;
        if self.omnibox_popup.is_none() {
            newly_created = true;
            self.omnibox_popup = Self::create_owned_popup(
                &self.window,
                target_loop,
                &mut self.web_context,
                &self.browser_args,
                self.is_incognito,
                OMNIBOX_POPUP_HTML,
                self.omnibox_width_log.max(220.0),
                240.0,
                true,
                false,
                false,
                is_light,
                self.proxy.clone(),
                |raw| WindowEventKind::OmniboxPopupIpcMessage { raw },
            );
        }
        if !newly_created {
            if let Some(p) = self.omnibox_popup.as_mut() {
                Self::wake_owned_popup(p);
            }
        }
        self.omnibox_popup.as_mut()
    }

    pub(super) fn show_bookmark_popup(
        &mut self,
        target_loop: &EventLoopWindowTarget<UserEvent>,
        mode: &str,
        target_id: Option<u64>,
        parent_folder_id: Option<u64>,
        x: f64,
        y: f64,
    ) {
        if !x.is_finite() || !y.is_finite() {
            return;
        }
        self.hide_settings_popup(false);
        self.hide_extension_popup(false);
        self.hide_tab_hover_popup();
        self.hide_omnibox_popup();
        if mode != "permission_prompt" {
            self.cancel_all_permission_prompts();
        }
        if mode == "folder" {
            if let Some(fid) = target_id {
                if let Some(popup) = &mut self.bookmark_popup {
                    if popup.visible && popup.open_folder_id == Some(fid) {
                        self.hide_bookmark_popup(false);
                        return;
                    }
                    if !popup.visible {
                        if let Some((_, Some(prev_fid), at)) = &popup.last_blur_hide {
                            if *prev_fid == fid && at.elapsed() < Duration::from_millis(300) {
                                popup.last_blur_hide = None;
                                return;
                            }
                        }
                    }
                }
            }
        } else if matches!(
            mode,
            "app_menu"
                | "profile_menu"
                | "vpn_menu"
                | "volume_menu"
                | "search_engine_menu"
                | "extensions_menu"
                | "tab_search"
                | "task_manager"
        ) {
            if let Some(popup) = &mut self.bookmark_popup {
                if popup.visible && popup.open_mode.as_deref() == Some(mode) {
                    self.hide_bookmark_popup(false);
                    return;
                }
                if !popup.visible {
                    if let Some((Some(prev_mode), _, at)) = &popup.last_blur_hide {
                        if prev_mode == mode && at.elapsed() < Duration::from_millis(300) {
                            popup.last_blur_hide = None;
                            return;
                        }
                    }
                }
            }
        }

        cancel_pending_page_context_menu();
        self.last_page_context_menu = None;

        let was_visible = self.bookmark_popup.as_ref().is_some_and(|p| p.visible);
        let Some(raw_json) = self.build_bookmark_popup_payload(mode, target_id, parent_folder_id) else {
            return;
        };
        let escaped_json = Self::escape_script_json(&raw_json);
        let js = format!(
            "window.__veloSetPopupState && window.__veloSetPopupState(Object.assign({escaped_json}, {{ fresh_open: {} }}));",
            !was_visible
        );

        let (origin_x, origin_y) = window_client_origin_px(&self.window);
        let scale = self.window.scale_factor();
        let desired_x = origin_x + (x * scale).round() as i32;
        let desired_y = origin_y + (y * scale).round() as i32;

        let (est_w_log, est_h_log) = match mode {
            "folder" => (264.0, 260.0),
            "edit" | "add_folder" => (300.0, 210.0),
            "app_menu" => (312.0, 560.0),
            "profile_menu" => (312.0, 440.0),
            "vpn_menu" => (396.0, 660.0),
            "volume_menu" => (340.0, 420.0),
            "search_engine_menu" => (220.0, 268.0),
            "extensions_menu" => (336.0, 420.0),
            "group_context" => (272.0, 220.0),
            "password_prompt" => (310.0, 210.0),
            "permission_prompt" => (336.0, 176.0),
            "titlebar_context" => (280.0, 340.0),
            _ => (268.0, 340.0),
        };
        let est_w_px = (est_w_log * scale).round().max(1.0) as i32;
        let est_h_px = (est_h_log * scale).round().max(1.0) as i32;

        let open_folder = (mode == "folder").then_some(target_id).flatten();
        let lang_js = self.popup_lang_script();
        let Some(popup) = self.ensure_bookmark_popup(target_loop) else {
            return;
        };
        popup.desired_screen_xy = (desired_x, desired_y);
        popup.last_size_px = (est_w_px, est_h_px);
        popup.anchor_right = matches!(
            mode,
            "app_menu"
                | "profile_menu"
                | "vpn_menu"
                | "volume_menu"
                | "extensions_menu"
                | "password_prompt"
                | "tab_search"
                | "task_manager"
        );
        popup.open_mode = Some(mode.to_string());
        popup.open_folder_id = open_folder;
        popup.last_blur_hide = None;
        popup.pending_show = !was_visible;

        if popup.ready {
            popup.pending_script = None;
            set_webview_memory_level(&popup.webview, false);
            let _ = popup.webview.set_visible(true);
            let _ = popup.webview.evaluate_script(&format!("{js}{lang_js}"));
        } else {
            popup.pending_script = Some(format!("{js}{lang_js}"));
        }
        if mode == "extensions_menu" && !self.is_incognito {
            fetch_webview_extensions(&self.chrome_webview, self.window.id(), self.proxy.clone());
        } else if mode == "task_manager" {
            self.refresh_tab_memory_usage_if_needed(true);
        }
    }

    pub(super) fn show_page_context_menu(
        &mut self,
        target_loop: &EventLoopWindowTarget<UserEvent>,
        data: PageContextMenuData,
    ) {
        self.hide_extension_popup(false);
        let valid_split = self
            .split_tabs
            .get()
            .filter(|&(l, r)| self.tabs.get_tab(l).is_some() && self.tabs.get_tab(r).is_some());
        if data.tab_id != self.tabs.active_tab_id() {
            let is_split_peer = valid_split.is_some_and(|(l, r)| data.tab_id == l || data.tab_id == r);
            if is_split_peer {
                if let Some(outcome) = self.tabs.activate_tab(data.tab_id) {
                    self.finish_tab_activation_with_focus(outcome, false);
                }
            } else {
                cancel_pending_page_context_menu();
                return;
            }
        }
        self.hide_settings_popup(false);
        self.hide_tab_hover_popup();
        self.hide_omnibox_popup();
        self.cancel_all_permission_prompts();

        let active_tab = self.tabs.active_tab();
        let can_go_back = active_tab.is_some_and(|t| t.can_go_back());
        let can_go_forward = active_tab.is_some_and(|t| t.can_go_forward());
        let active_host = extract_host(&data.page_uri);
        let shield_enabled_for_active = self.is_shield_enabled_for_url(&data.page_uri);
        let search_engine_label = self.search_engine().label();

        let mut native_map = serde_json::Map::new();
        for (k, &(id, enabled)) in &data.native_commands {
            native_map.insert(
                k.clone(),
                serde_json::json!({ "id": id, "enabled": enabled }),
            );
        }

        let mut payload = serde_json::json!({
            "mode": "page_context",
            "is_incognito": self.is_incognito,
            "page_context": {
                "kind": data.kind,
                "is_editable": data.is_editable,
                "page_uri": data.page_uri,
                "link_uri": data.link_uri,
                "source_uri": data.source_uri,
                "selection_text": data.selection_text,
                "native_commands": serde_json::Value::Object(native_map),
                "can_go_back": can_go_back,
                "can_go_forward": can_go_forward,
                "active_host": active_host,
                "shield_enabled_for_active": shield_enabled_for_active,
                "search_engine_label": search_engine_label,
            },
        });
        self.apply_popup_theme_fields(&mut payload);
        let Ok(raw_json) = serde_json::to_string(&payload) else {
            cancel_pending_page_context_menu();
            return;
        };
        let was_visible = self.bookmark_popup.as_ref().is_some_and(|p| p.visible);
        let escaped_json = Self::escape_script_json(&raw_json);
        let js = format!(
            "window.__veloSetPopupState && window.__veloSetPopupState(Object.assign({escaped_json}, {{ fresh_open: {} }}));",
            !was_visible
        );

        let (origin_x, origin_y) = window_client_origin_px(&self.window);
        let (vert_tabs, vert_collapsed) = self
            .state
            .read()
            .map(|s| (s.vertical_tabs, s.vertical_tabs_collapsed))
            .unwrap_or((false, false));
        let (mut content_x, content_y, content_w, _) = compute_content_rect_px(
            &self.window,
            self.is_fullscreen,
            self.show_bookmarks_bar(),
            vert_tabs,
            vert_collapsed,
        );
        let scale = self.window.scale_factor().max(0.5);
        if let Some((_, right_id)) = valid_split.filter(|_| !self.is_fullscreen) {
            if data.tab_id == right_id {
                let divider_w = (6.0 * scale).round().max(4.0) as i32;
                let left_w = ((content_w - divider_w) as f64 * self.split_ratio.clamp(0.2, 0.8))
                    .round() as i32;
                content_x += left_w + divider_w;
            }
        }
        let desired_x = origin_x + content_x + data.x_px;
        let desired_y = origin_y + content_y + data.y_px;
        let est_w_px = (300.0 * scale).round().max(1.0) as i32;
        let est_h_px = (420.0 * scale).round().max(1.0) as i32;

        let lang_js = self.popup_lang_script();
        let Some(popup) = self.ensure_bookmark_popup(target_loop) else {
            cancel_pending_page_context_menu();
            return;
        };
        popup.desired_screen_xy = (desired_x, desired_y);
        popup.last_size_px = (est_w_px, est_h_px);
        popup.anchor_right = false;
        popup.open_folder_id = None;
        popup.open_mode = Some("page_context".to_string());
        popup.last_blur_hide = None;
        popup.pending_show = !was_visible;

        if popup.ready {
            popup.pending_script = None;
            set_webview_memory_level(&popup.webview, false);
            let _ = popup.webview.set_visible(true);
            let _ = popup.webview.evaluate_script(&format!("{js}{lang_js}"));
        } else {
            popup.pending_script = Some(format!("{js}{lang_js}"));
        }
        self.last_page_context_menu = Some(data);
    }

    pub(super) fn show_qr_code_popup(
        &mut self,
        target_loop: &EventLoopWindowTarget<UserEvent>,
        raw_url: &str,
    ) {
        cancel_pending_page_context_menu();
        self.last_page_context_menu = None;
        self.hide_settings_popup(false);
        self.hide_tab_hover_popup();
        self.hide_omnibox_popup();
        self.cancel_all_permission_prompts();

        let url = if raw_url.trim().is_empty() {
            self.tabs
                .active_tab()
                .map(|t| t.url.clone())
                .unwrap_or_default()
        } else {
            raw_url.trim().to_string()
        };
        if !is_http_or_https(&url) {
            self.hide_bookmark_popup(false);
            return;
        }
        let Some((qr_size, qr_path)) = generate_qr_svg_path(&url) else {
            self.hide_bookmark_popup(false);
            return;
        };
        let mut payload = serde_json::json!({
            "mode": "qr_code",
            "is_incognito": self.is_incognito,
            "url": url,
            "qr_size": qr_size,
            "qr_path": qr_path,
        });
        self.apply_popup_theme_fields(&mut payload);
        let Ok(raw_json) = serde_json::to_string(&payload) else {
            return;
        };
        let was_visible = self.bookmark_popup.as_ref().is_some_and(|p| p.visible);
        let escaped_json = Self::escape_script_json(&raw_json);
        let js = format!(
            "window.__veloSetPopupState && window.__veloSetPopupState(Object.assign({escaped_json}, {{ fresh_open: {} }}));",
            !was_visible
        );

        let (origin_x, origin_y) = window_client_origin_px(&self.window);
        let (cw, _) = client_size_px(&self.window);
        let scale = self.window.scale_factor();
        let chrome_h = if self.is_fullscreen {
            0
        } else {
            chrome_height_px(&self.window, self.show_bookmarks_bar())
        };
        let est_w_px = (292.0 * scale).round().max(1.0) as i32;
        let est_h_px = (320.0 * scale).round().max(1.0) as i32;

        let lang_js = self.popup_lang_script();
        let Some(popup) = self.ensure_bookmark_popup(target_loop) else {
            return;
        };
        popup.desired_screen_xy = (origin_x + cw - 14, origin_y + chrome_h);
        popup.anchor_right = true;
        popup.last_size_px = (est_w_px, est_h_px);
        popup.open_folder_id = None;
        popup.open_mode = Some("qr_code".to_string());
        popup.last_blur_hide = None;
        popup.pending_show = !was_visible;

        if popup.ready {
            popup.pending_script = None;
            set_webview_memory_level(&popup.webview, false);
            let _ = popup.webview.set_visible(true);
            let _ = popup.webview.evaluate_script(&format!("{js}{lang_js}"));
        } else {
            popup.pending_script = Some(format!("{js}{lang_js}"));
        }
    }

    pub(super) fn show_settings_popup(
        &mut self,
        target_loop: &EventLoopWindowTarget<UserEvent>,
        site: Option<String>,
        x: f64,
        y: f64,
    ) {
        if !x.is_finite() || !y.is_finite() {
            return;
        }
        self.hide_bookmark_popup(false);
        self.hide_extension_popup(false);
        self.hide_tab_hover_popup();
        self.hide_omnibox_popup();
        if let Some(popup) = &mut self.settings_popup {
            if popup.visible {
                self.hide_settings_popup(false);
                return;
            }
            if let Some((_, _, at)) = &popup.last_blur_hide {
                if at.elapsed() < Duration::from_millis(300) {
                    popup.last_blur_hide = None;
                    return;
                }
            }
        }
        self.settings_filter_site = site
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s.len() <= 255);
        self.refresh_settings_data();

        let (origin_x, origin_y) = window_client_origin_px(&self.window);
        let (cw, _) = client_size_px(&self.window);
        let scale = self.window.scale_factor();
        let pop_w_px = (396.0 * scale).round() as i32;

        let desired_x = if x <= 0.0 && y <= 0.0 {
            origin_x + (cw - pop_w_px - 14).max(8)
        } else if (x * scale) > (cw as f64 * 0.5) {
            // Right-aligned under toolbar tray button so it stays within window edge.
            origin_x + ((x * scale).round() as i32 - pop_w_px).max(8)
        } else {
            origin_x + (x * scale).round() as i32
        };
        let desired_y = if y <= 0.0 {
            origin_y + ((CHROME_COMPACT_HEIGHT - 2.0) * scale).round() as i32
        } else {
            origin_y + (y * scale).round() as i32
        };

        let was_visible = self.settings_popup.as_ref().is_some_and(|p| p.visible);
        let Some(raw_json) = self.build_settings_popup_payload(true) else {
            return;
        };
        let escaped_json = Self::escape_script_json(&raw_json);
        let js = format!(
            "window.__veloSetSettingsPopupState && window.__veloSetSettingsPopupState(Object.assign({escaped_json}, {{ fresh_open: {} }}));",
            !was_visible
        );

        let est_w_px = pop_w_px.max(1);
        let est_h_px = (460.0 * scale).round().max(1.0) as i32;
        let lang_js = self.popup_lang_script();
        let Some(popup) = self.ensure_settings_popup(target_loop) else {
            return;
        };
        popup.desired_screen_xy = (desired_x, desired_y);
        popup.last_size_px = (est_w_px, est_h_px);
        popup.last_blur_hide = None;
        popup.pending_show = !was_visible;

        if popup.ready {
            popup.pending_script = None;
            set_webview_memory_level(&popup.webview, false);
            let _ = popup.webview.set_visible(true);
            let _ = popup.webview.evaluate_script(&format!("{js}{lang_js}"));
        } else {
            popup.pending_script = Some(format!("{js}{lang_js}"));
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn resize_owned_popup(
        owner: &Window,
        popup_opt: &mut Option<FloatingPopupHost>,
        width_log: f64,
        height_log: f64,
        min_w: f64,
        max_w: f64,
        min_h: f64,
        max_h: f64,
        activate_on_show: bool,
    ) {
        let owner_hwnd = owner.hwnd();
        let scale = owner.scale_factor();
        let Some(popup) = popup_opt else {
            return;
        };
        if !width_log.is_finite() || !height_log.is_finite() {
            return;
        }
        let w_log = width_log.clamp(min_w, max_w);
        let h_log = height_log.clamp(min_h, max_h);
        let raw_w_px = (w_log * scale).round().max(1.0) as i32;
        let raw_h_px = (h_log * scale).round().max(1.0) as i32;
        let work_area = monitor_work_area_for_owner(owner_hwnd);
        let (w_px, h_px) = if let Some((wl, wt, wr, wb)) = work_area {
            clamp_popup_size_to_work_area(raw_w_px, raw_h_px, wl, wt, wr, wb)
        } else {
            (raw_w_px, raw_h_px)
        };
        popup.last_size_px = (w_px, h_px);
        let raw_x = if popup.anchor_right {
            popup.desired_screen_xy.0 - w_px
        } else {
            popup.desired_screen_xy.0
        };
        let (clamped_x, clamped_y) = if let Some((wl, wt, wr, wb)) = work_area {
            clamp_rect_to_work_area(raw_x, popup.desired_screen_xy.1, w_px, h_px, wl, wt, wr, wb)
        } else {
            (raw_x.max(0), popup.desired_screen_xy.1.max(0))
        };
        set_window_bounds_px(&popup.window, clamped_x, clamped_y, w_px, h_px);
        let _ = popup.webview.set_bounds(physical_rect(0, 0, w_px, h_px));
        if popup.pending_show {
            popup.pending_show = false;
            popup.visible = true;
            set_webview_memory_level(&popup.webview, false);
            let _ = popup.webview.set_visible(true);
            if activate_on_show {
                popup.window.set_visible(true);
                popup.window.set_focus();
                let _ = popup.webview.focus();
            } else {
                show_window_no_activate(&popup.window);
            }
        }
    }

    pub(super) fn resize_bookmark_popup(&mut self, width_log: f64, height_log: f64) {
        let activate_on_show = self
            .bookmark_popup
            .as_ref()
            .and_then(|p| p.open_mode.as_deref())
            != Some("password_prompt");
        Self::resize_owned_popup(
            &self.window,
            &mut self.bookmark_popup,
            width_log,
            height_log,
            140.0,
            620.0,
            48.0,
            680.0,
            activate_on_show,
        );
    }

    pub(super) fn resize_settings_popup(&mut self, width_log: f64, height_log: f64) {
        Self::resize_owned_popup(
            &self.window,
            &mut self.settings_popup,
            width_log,
            height_log,
            340.0,
            480.0,
            180.0,
            540.0,
            true,
        );
    }

    pub(super) fn resize_extension_popup(&mut self, width_log: f64, height_log: f64) {
        Self::resize_owned_popup(
            &self.window,
            &mut self.extension_popup,
            width_log,
            height_log,
            120.0,
            800.0,
            60.0,
            600.0,
            true,
        );
    }

    pub(super) fn resize_tab_hover_popup(&mut self, width_log: f64, height_log: f64) {
        Self::resize_owned_popup(
            &self.window,
            &mut self.tab_hover_popup,
            width_log,
            height_log,
            220.0,
            300.0,
            32.0,
            240.0,
            false,
        );
    }

    pub(super) fn resize_omnibox_popup(&mut self, _width_log: f64, height_log: f64) {
        let target_w = self.omnibox_width_log.clamp(220.0, 2400.0);
        Self::resize_owned_popup(
            &self.window,
            &mut self.omnibox_popup,
            target_w,
            height_log,
            220.0,
            2400.0,
            40.0,
            420.0,
            false,
        );
    }

    pub(super) fn refresh_tab_memory_usage_if_needed(&mut self, force: bool) {
        if !force
            && self
                .last_tab_memory_fetch
                .is_some_and(|at| at.elapsed() < Duration::from_secs(2))
        {
            return;
        }
        let mut frame_to_tab = HashMap::with_capacity(self.content_webviews.len());
        for (&tab_id, tw) in &self.content_webviews {
            if let Some(frame_id) = webview_main_frame_id(&tw.webview) {
                frame_to_tab.insert(frame_id, tab_id);
            }
        }
        self.last_tab_memory_fetch = Some(Instant::now());
        if !frame_to_tab.is_empty() {
            fetch_tab_memory_usage(
                &self.chrome_webview,
                frame_to_tab,
                self.window.id(),
                self.proxy.clone(),
            );
        }
    }

    pub(super) fn build_tab_hover_payload(&self, tab_id: u64, fresh_open: bool, slide_dir: i8) -> Option<String> {
        let tab = self.tabs.get_tab(tab_id)?;
        let domain = if is_internal_url(&tab.url) {
            "TPT Browser".to_string()
        } else if tab.url.eq_ignore_ascii_case("about:blank") {
            "about:blank".to_string()
        } else if is_file_url(&tab.url) {
            "Local file".to_string()
        } else if is_extension_url(&tab.url) {
            "Extension".to_string()
        } else {
            extract_host(&tab.url).unwrap_or_default()
        };
        let memory_bytes = if tab.hibernated {
            0u64
        } else {
            self.tab_memory_bytes.get(&tab.id).copied().unwrap_or(0)
        };
        let mut val = serde_json::json!({
            "id": tab.id,
            "is_incognito": self.is_incognito,
            "title": tab.title,
            "domain": domain,
            "favicon_data_url": tab.favicon_data_url,
            "audible": tab.audible,
            "muted": tab.muted,
            "hibernated": tab.hibernated,
            "memory_bytes": memory_bytes,
            "card_width": self.hovered_tab_width_log,
            "fresh_open": fresh_open,
            "slide_dir": slide_dir,
        });
        self.apply_popup_theme_fields(&mut val);
        serde_json::to_string(&val).ok()
    }

    pub(super) fn refresh_open_tab_hover_popup(&self) {
        let Some(tab_id) = self.hovered_tab_id else {
            return;
        };
        let Some(popup) = &self.tab_hover_popup else {
            return;
        };
        if !popup.visible && !popup.pending_show {
            return;
        }
        let Some(raw_json) = self.build_tab_hover_payload(tab_id, false, 0) else {
            return;
        };
        let escaped = Self::escape_script_json(&raw_json);
        let js = format!(
            "window.__veloSetTabHoverState && window.__veloSetTabHoverState({escaped});{}",
            self.popup_lang_script()
        );
        let _ = popup.webview.evaluate_script(&js);
    }

    pub(super) fn show_tab_hover_popup(
        &mut self,
        target_loop: &EventLoopWindowTarget<UserEvent>,
        tab_id: u64,
        x: f64,
        y: f64,
        width: f64,
    ) {
        if !x.is_finite() || !y.is_finite() || !width.is_finite() {
            return;
        }
        if !self.tab_hover_preview_enabled() {
            self.hide_tab_hover_popup();
            return;
        }
        let other_popup_open = self
            .bookmark_popup
            .as_ref()
            .is_some_and(|p| p.visible || p.pending_show)
            || self
                .settings_popup
                .as_ref()
                .is_some_and(|p| p.visible || p.pending_show)
            || self
                .extension_popup
                .as_ref()
                .is_some_and(|p| p.visible || p.pending_show)
            || self
                .omnibox_popup
                .as_ref()
                .is_some_and(|p| p.visible || p.pending_show);
        if other_popup_open {
            self.hide_tab_hover_popup();
            return;
        }
        self.hovered_tab_id = Some(tab_id);
        self.refresh_tab_memory_usage_if_needed(false);

        let (origin_x, origin_y) = window_client_origin_px(&self.window);
        let scale = self.window.scale_factor();
        let desired_x = origin_x + (x * scale).round() as i32;
        let desired_y = origin_y + (y * scale).round() as i32;
        let card_w_log = (if width > 0.0 { width } else { 256.0 })
            .clamp(228.0, 300.0)
            .round();
        self.hovered_tab_width_log = card_w_log;
        let tab_w_px = (card_w_log * scale).round() as i32;
        let (is_media, has_meta) = self
            .tabs
            .get_tab(tab_id)
            .map(|t| {
                let mem = !t.hibernated
                    && self.tab_memory_bytes.get(&t.id).copied().unwrap_or(0) > 0;
                (t.audible || t.muted, t.hibernated || mem)
            })
            .unwrap_or((false, false));
        let est_h_log = if is_media && has_meta {
            116.0
        } else if is_media || has_meta {
            92.0
        } else {
            64.0
        };
        let est_w_px = (card_w_log * scale).round().max(1.0) as i32;
        let est_h_px = (est_h_log * scale).round().max(1.0) as i32;
        self.hovered_tab_rect_px = Some((
            desired_x - 2,
            origin_y - 2,
            desired_x + tab_w_px.max(est_w_px) + 2,
            desired_y + 2,
        ));

        let (was_visible, prev_x) = self
            .tab_hover_popup
            .as_ref()
            .map(|p| (p.visible, p.desired_screen_xy.0))
            .unwrap_or((false, desired_x));
        let fresh_open = !was_visible;
        let slide_dir = if !was_visible {
            0
        } else if desired_x > prev_x {
            1
        } else if desired_x < prev_x {
            -1
        } else {
            0
        };

        let Some(raw_json) = self.build_tab_hover_payload(tab_id, fresh_open, slide_dir) else {
            self.hide_tab_hover_popup();
            return;
        };
        let escaped = Self::escape_script_json(&raw_json);
        let js = format!("window.__veloSetTabHoverState && window.__veloSetTabHoverState({escaped});");

        let lang_js = self.popup_lang_script();
        let Some(popup) = self.ensure_tab_hover_popup(target_loop) else {
            return;
        };
        popup.desired_screen_xy = (desired_x, desired_y);
        popup.last_size_px = (est_w_px, est_h_px);
        popup.anchor_right = false;
        popup.pending_show = !was_visible;

        if popup.ready {
            popup.pending_script = None;
            set_webview_memory_level(&popup.webview, false);
            let _ = popup.webview.set_visible(true);
            let _ = popup.webview.evaluate_script(&format!("{js}{lang_js}"));
        } else {
            popup.pending_script = Some(format!("{js}{lang_js}"));
        }
        self.start_tab_hover_cursor_watch();
    }

    pub(super) fn show_omnibox_popup(
        &mut self,
        target_loop: &EventLoopWindowTarget<UserEvent>,
        query: &str,
        x: f64,
        y: f64,
        width: f64,
    ) {
        if !x.is_finite() || !y.is_finite() || !width.is_finite() {
            return;
        }
        self.hide_bookmark_popup(false);
        self.hide_settings_popup(false);
        self.hide_extension_popup(false);
        self.hide_tab_hover_popup();

        let width_log = width.clamp(220.0, 2400.0);
        self.omnibox_width_log = width_log;

        let items = {
            let Ok(st) = self.state.read() else {
                return;
            };
            build_omnibox_suggestions(
                query,
                &OmniboxContext {
                    tabs: self.tabs.tabs(),
                    active_tab_id: self.tabs.active_tab_id(),
                    bookmarks: &st.bookmarks,
                    history: &st.history,
                    is_incognito: self.is_incognito,
                    search_engine: st.search_engine,
                    strip_tracking_params: st.strip_tracking_params,
                },
                8,
            )
        };
        if items.is_empty() {
            self.hide_omnibox_popup();
            return;
        }
        let was_visible = self.omnibox_popup.as_ref().is_some_and(|p| p.visible);
        let mut payload = serde_json::json!({
            "query": query,
            "is_incognito": self.is_incognito,
            "items": items,
            "fresh_open": !was_visible,
        });
        self.apply_popup_theme_fields(&mut payload);
        let Ok(raw_json) = serde_json::to_string(&payload) else {
            return;
        };
        let escaped = Self::escape_script_json(&raw_json);
        let js = format!("window.__veloSetOmniboxState && window.__veloSetOmniboxState({escaped});");

        let (origin_x, origin_y) = window_client_origin_px(&self.window);
        let scale = self.window.scale_factor();
        let desired_x = origin_x + (x * scale).round() as i32;
        let desired_y = origin_y + (y * scale).round() as i32;
        let est_w_px = (width_log * scale).round().max(1.0) as i32;
        let est_h_px = (220.0 * scale).round().max(1.0) as i32;

        let lang_js = self.popup_lang_script();
        let Some(popup) = self.ensure_omnibox_popup(target_loop) else {
            return;
        };
        popup.desired_screen_xy = (desired_x, desired_y);
        popup.last_size_px = (est_w_px, est_h_px);
        popup.anchor_right = false;
        popup.pending_show = !was_visible;

        if popup.ready {
            popup.pending_script = None;
            set_webview_memory_level(&popup.webview, false);
            let _ = popup.webview.set_visible(true);
            let _ = popup.webview.evaluate_script(&format!("{js}{lang_js}"));
        } else {
            popup.pending_script = Some(format!("{js}{lang_js}"));
        }
    }

    pub(super) fn handle_omnibox_select(
        &mut self,
        action: &str,
        target: &str,
        tab_id: Option<u64>,
        background: bool,
        explorer_path: Option<&str>,
    ) {
        self.hide_omnibox_popup();
        match action {
            "tab" => {
                if let Some(id) = tab_id {
                    self.activate_tab(id);
                }
            }
            "explorer" => {
                if let Some(raw_path) = explorer_path {
                    open_path_in_explorer(Path::new(raw_path));
                }
            }
            _ => {
                if background {
                    let resolved = resolve_input_with_options(
                        target,
                        self.search_engine(),
                        self.strip_tracking_params(),
                    );
                    if is_safe_navigation_url_for_tab(&resolved, is_file_url(&resolved))
                        || tpt_browser::url_cleaner::is_privileged_internal_url(&resolved)
                    {
                        let new_id = self.tabs.new_background_tab(&resolved);
                        self.spawn_or_rebuild_tab_webview(new_id);
                        self.update_visibility_and_bounds();
                        self.persist_session_tabs();
                        self.sync_ui();
                    }
                } else {
                    let active_id = self.tabs.active_tab_id();
                    self.navigate_tab(active_id, target);
                    self.focus_active_content();
                }
            }
        }
    }

    pub(super) fn handle_extension_popup_ipc(&mut self, raw: &str) {
        let Some(cmd) = parse_ipc_command(raw) else {
            return;
        };
        if !is_extension_popup_ipc_command_allowed(&cmd) {
            return;
        }
        match cmd {
            IpcCommand::ResizeExtensionPopup { width, height } => {
                self.resize_extension_popup(width, height);
            }
            IpcCommand::CloseExtensionPopup => {
                self.hide_extension_popup(false);
            }
            _ => {}
        }
    }

    pub(super) fn handle_tab_hover_popup_ipc(&mut self, raw: &str) {
        let Some(cmd) = parse_ipc_command(raw) else {
            return;
        };
        if !is_tab_hover_popup_ipc_command_allowed(&cmd) {
            return;
        }
        match cmd {
            IpcCommand::TabHoverPopupReady => {
                let show_size_log = if let Some(popup) = &mut self.tab_hover_popup {
                    popup.ready = true;
                    if let Some(js) = popup.pending_script.take() {
                        let _ = popup.webview.evaluate_script(&js);
                    }
                    if popup.pending_show {
                        let scale = self.window.scale_factor().max(1.0);
                        Some((
                            popup.last_size_px.0 as f64 / scale,
                            popup.last_size_px.1 as f64 / scale,
                        ))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((w_log, h_log)) = show_size_log {
                    self.resize_tab_hover_popup(w_log, h_log);
                }
            }
            IpcCommand::ResizeTabHoverPopup { width, height } => {
                self.resize_tab_hover_popup(width, height);
            }
            _ => {}
        }
    }

    pub(super) fn handle_omnibox_popup_ipc(
        &mut self,
        raw: &str,
        _event_loop_target: &EventLoopWindowTarget<UserEvent>,
    ) {
        let Some(cmd) = parse_ipc_command(raw) else {
            return;
        };
        if !is_omnibox_popup_ipc_command_allowed(&cmd) {
            return;
        }
        match cmd {
            IpcCommand::OmniboxPopupReady => {
                let show_size_log = if let Some(popup) = &mut self.omnibox_popup {
                    popup.ready = true;
                    if let Some(js) = popup.pending_script.take() {
                        let _ = popup.webview.evaluate_script(&js);
                    }
                    if popup.pending_show {
                        let scale = self.window.scale_factor().max(1.0);
                        Some((
                            popup.last_size_px.0 as f64 / scale,
                            popup.last_size_px.1 as f64 / scale,
                        ))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((w_log, h_log)) = show_size_log {
                    self.resize_omnibox_popup(w_log, h_log);
                }
            }
            IpcCommand::ResizeOmniboxPopup { width, height } => {
                self.resize_omnibox_popup(width, height);
            }
            IpcCommand::CloseOmnibox => self.hide_omnibox_popup(),
            IpcCommand::OmniboxFill {
                text,
                requery,
                from_selection,
            } => {
                if let Ok(text_json) = serde_json::to_string(&text) {
                    let escaped = Self::escape_script_json(&text_json);
                    let js = format!(
                        "window.__veloOmniboxFill && window.__veloOmniboxFill({escaped}, {requery}, {from_selection});"
                    );
                    let _ = self.chrome_webview.evaluate_script(&js);
                }
            }
            IpcCommand::OmniboxSelect {
                action,
                target,
                tab_id,
                background,
                explorer_path,
            } => {
                self.handle_omnibox_select(
                    &action,
                    &target,
                    tab_id,
                    background,
                    explorer_path.as_deref(),
                );
            }
            _ => {}
        }
    }

    pub(super) fn sync_settings_popup(&self, force_default_tab: bool) {
        let Some(popup) = &self.settings_popup else {
            return;
        };
        if !popup.visible && !popup.pending_show {
            return;
        }
        let Some(raw_json) = self.build_settings_popup_payload(force_default_tab) else {
            return;
        };
        let escaped_json = Self::escape_script_json(&raw_json);
        let js = format!(
            "window.__veloSetSettingsPopupState && window.__veloSetSettingsPopupState({escaped_json});{}",
            self.popup_lang_script()
        );
        let _ = popup.webview.evaluate_script(&js);
    }

    pub(super) fn refresh_open_folder_popup(&self) {
        let Some(popup) = &self.bookmark_popup else {
            return;
        };
        if !popup.visible {
            return;
        }
        let Some(fid) = popup.open_folder_id else {
            return;
        };
        if let Some(raw_json) = self.build_bookmark_popup_payload("folder", Some(fid), None) {
            let escaped = Self::escape_script_json(&raw_json);
            let js = format!(
                "window.__veloSetPopupState && window.__veloSetPopupState({escaped});{}",
                self.popup_lang_script()
            );
            let _ = popup.webview.evaluate_script(&js);
        }
    }

    pub(super) fn refresh_open_app_menu(&self) {
        let Some(popup) = &self.bookmark_popup else {
            return;
        };
        if !popup.visible || popup.open_mode.as_deref() != Some("app_menu") {
            return;
        }
        if let Some(raw_json) = self.build_app_menu_payload(false) {
            let escaped = Self::escape_script_json(&raw_json);
            let js = format!(
                "window.__veloSetPopupState && window.__veloSetPopupState({escaped});{}",
                self.popup_lang_script()
            );
            let _ = popup.webview.evaluate_script(&js);
        }
    }

}
