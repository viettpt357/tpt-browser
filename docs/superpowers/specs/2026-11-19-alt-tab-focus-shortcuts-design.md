# Alt+Tab Focus Restoration & Host-Window Shortcuts Design

**Date:** 2026-11-19  
**Size:** Small change

## Intent & Why
Browser shortcuts (`Ctrl+W`, `Ctrl+T`, `Ctrl+1..9`, `Ctrl+Tab`, `Ctrl+Shift+Tab`, `Ctrl+L`, `Ctrl+F`, etc.) and normal page keyboard interactions must work immediately after switching back to TPT Browser from another application (`Alt+Tab`, `Win+Tab`, taskbar) or right after launching, without requiring the user to click inside the window first.

## Root Cause
1. Every WebView (top chrome and each tab) is attached via `wry`'s `build_as_child`, so `wry` does not install its parent `WM_SETFOCUS` forwarder on the outer `tao` window.
2. When returning from another app via `Alt+Tab` or taskbar activation, Windows places keyboard focus on the empty outer `tao` frame instead of a child WebView; `WindowEvent::Focused(true)` only closes popups and never focuses a WebView.
3. All shortcuts currently listen only inside child WebView `AcceleratorKeyPressed` handlers, so keystrokes arriving while focus is on the outer host frame—or while a tab wakes—are dropped.

## Goals, Non-Goals & Anti-Goals
- **Goals:**
  - Respond immediately to all browser shortcuts right after `Alt+Tab` / taskbar activation / startup, even if focus sits on the outer host frame.
  - Restore keyboard focus to the WebView the user was previously in (`chrome` address/chrome bar or active page) on non-click activation (`WA_ACTIVE`).
- **Non-Goals:**
  - Changing shortcut bindings, adding global system-wide hotkeys outside TPT Browser, or altering popup focus behavior.
- **Anti-Goals:**
  - Never steal focus on `WA_CLICKACTIVE` (clicking straight into the address bar or a tab from another app).
  - Never trigger extra `MoveFocus` churn or `ctfmon.exe` / `TextInputHost.exe` spikes (continue using `focus_webview_if_needed` and `.with_focused(false)`).

## Constraints
- Preserve existing `WindowEvent` / `subclass_proc` behavior cleanly (`WM_COPYDATA`, `WM_NCCALCSIZE`, `WM_NCDESTROY`).
- Reuse `src/shortcuts.rs` shortcut matching and throttling across both child WebView and host-window paths so timing/repeat behavior is consistent.

## Approaches Considered
1. **Focus-restore only (`WM_ACTIVATE` -> `focus_webview_if_needed`)**: Simple, but keystrokes pressed during the brief focus handoff or when the active tab's WebView is hibernated/settling are still lost.
2. **Host-window shortcuts only**: Keeps shortcuts working on empty frame focus, but typing into forms or scrolling the page with Space/arrows after `Alt+Tab` still fails until clicked.
3. **Chosen — Combined host-window shortcut fallback + `WA_ACTIVE` focus restore + startup focus**: Eliminates both gaps cleanly by catching shortcuts directly in `subclass_proc` when focus is on the host HWND and restoring WebView focus on `WA_ACTIVE` and startup.

## Decisions
- **Focus destination on return (`WA_ACTIVE`):** Track synchronous WebView `GotFocus` events (`ICoreWebView2Controller::add_GotFocus`) in `last_focus_was_chrome: Arc<AtomicBool>` so returning restores whichever region the user was in before leaving (or chrome bar if no content WebView is active).
- **Activation guard (`WA_CLICKACTIVE`, popups, minimized, already focused):** Ignore `WA_CLICKACTIVE` (`2`) and skip restoration when minimized, a popup is open/pending, or either chrome/active content WebView already owns focus.
- **Startup focus:** Immediately after showing the initial window, focus the chrome address bar for a fresh `velo://newtab`, or the active content WebView when restoring URLs / launching with a CLI URL.
