use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const NEW_TAB_MIN_INTERVAL: Duration = Duration::from_millis(120);
const NEW_TAB_MAX_QUEUE_AGE: Duration = Duration::from_millis(180);
const CYCLE_TAB_MIN_INTERVAL: Duration = Duration::from_millis(90);
const CYCLE_TAB_MAX_QUEUE_AGE: Duration = Duration::from_millis(130);
const NATIVE_NEW_TAB_GAP_MS: u64 = 120;
const NATIVE_CYCLE_TAB_GAP_MS: u64 = 95;
pub const RAPID_TAB_CHURN_WINDOW: Duration = Duration::from_millis(550);
pub const TAB_SETTLE_DELAY: Duration = Duration::from_millis(420);

pub fn should_dispatch_native_shortcut(
    action: &str,
    is_repeat: bool,
    now_ms: u64,
    last_new_tab_ms: u64,
    last_cycle_ms: u64,
) -> bool {
    if is_repeat && !is_repeatable_shortcut(action) {
        return false;
    }
    match action {
        "new_tab" => {
            last_new_tab_ms == 0 || now_ms.saturating_sub(last_new_tab_ms) >= NATIVE_NEW_TAB_GAP_MS
        }
        "next_tab" | "prev_tab" => {
            last_cycle_ms == 0 || now_ms.saturating_sub(last_cycle_ms) >= NATIVE_CYCLE_TAB_GAP_MS
        }
        _ => true,
    }
}

/// Atomically gates native key events (from both WebView2 accelerators and the host HWND)
/// using a shared epoch and cooldown slots so held keys never double-fire or flood `UserEvent`.
pub fn claim_native_shortcut_dispatch(action: &str, is_repeat: bool) -> bool {
    static SHORTCUT_EPOCH: OnceLock<Instant> = OnceLock::new();
    static LAST_NEW_TAB_SENT_MS: AtomicU64 = AtomicU64::new(0);
    static LAST_CYCLE_TAB_SENT_MS: AtomicU64 = AtomicU64::new(0);

    let slot = match action {
        "new_tab" => Some(&LAST_NEW_TAB_SENT_MS),
        "next_tab" | "prev_tab" => Some(&LAST_CYCLE_TAB_SENT_MS),
        _ => None,
    };
    let Some(slot) = slot else {
        return !is_repeat || is_repeatable_shortcut(action);
    };

    // Keep elapsed >= 1 so 0 strictly means "never sent yet".
    let now_ms = SHORTCUT_EPOCH
        .get_or_init(Instant::now)
        .elapsed()
        .as_millis() as u64
        + 1;
    let prev = slot.load(Ordering::Relaxed);
    let (last_new, last_cycle) = if action == "new_tab" {
        (prev, 0)
    } else {
        (0, prev)
    };
    if !should_dispatch_native_shortcut(action, is_repeat, now_ms, last_new, last_cycle) {
        return false;
    }
    slot.store(now_ms, Ordering::Relaxed);
    true
}

pub fn is_rapid_tab_churn(since_last: Option<Duration>) -> bool {
    since_last.is_some_and(|d| d < RAPID_TAB_CHURN_WINDOW)
}

pub fn is_repeatable_shortcut(action: &str) -> bool {
    matches!(
        action,
        "zoom_in" | "zoom_out" | "next_tab" | "prev_tab" | "back" | "forward"
    )
}

pub fn should_accept_shortcut_event(
    action: &str,
    queued_elapsed: Duration,
    since_last_new_tab: Option<Duration>,
    since_last_cycle: Option<Duration>,
) -> bool {
    match action {
        "new_tab" => {
            queued_elapsed <= NEW_TAB_MAX_QUEUE_AGE
                && since_last_new_tab.is_none_or(|d| d >= NEW_TAB_MIN_INTERVAL)
        }
        "next_tab" | "prev_tab" => {
            queued_elapsed <= CYCLE_TAB_MAX_QUEUE_AGE
                && since_last_cycle.is_none_or(|d| d >= CYCLE_TAB_MIN_INTERVAL)
        }
        _ => true,
    }
}

pub fn match_browser_shortcut(vk: u32, ctrl: bool, alt: bool, shift: bool) -> Option<&'static str> {
    if ctrl && !alt {
        match vk {
            0x54 if shift => Some("reopen_closed_tab"), // Ctrl+Shift+T
            0x54 => Some("new_tab"),                    // Ctrl+T
            0x4E if shift => Some("new_incognito_window"), // Ctrl+Shift+N
            0x4E => Some("new_window"),                    // Ctrl+N
            0x50 if !shift => Some("print_page"),          // Ctrl+P
            0x57 => Some("close_tab"),                  // Ctrl+W
            0x4C => Some("focus_address"),              // Ctrl+L
            0x46 => Some("find_in_page"),               // Ctrl+F
            0x52 => Some("reload"),                     // Ctrl+R
            0x42 if shift => Some("toggle_bookmarks_bar"), // Ctrl+Shift+B
            0x44 => Some("toggle_bookmark"),            // Ctrl+D
            0x48 => Some("open_history"),               // Ctrl+H
            0x4A if !shift => Some("open_downloads"),   // Ctrl+J
            0x53 if shift => Some("visual_search"),     // Ctrl+Shift+S
            0x49 if shift => Some("toggle_devtools"),   // Ctrl+Shift+I
            0x2E if shift => Some("clear_browsing_data"), // Ctrl+Shift+Delete
            0x30 | 0x60 => Some("zoom_reset"),          // Ctrl+0
            0xBB | 0x6B => Some("zoom_in"),             // Ctrl++
            0xBD | 0x6D => Some("zoom_out"),            // Ctrl+-
            0x09 => Some(if shift { "prev_tab" } else { "next_tab" }), // Tab
            0x31 | 0x61 if !shift => Some("tab_1"),
            0x32 | 0x62 if !shift => Some("tab_2"),
            0x33 | 0x63 if !shift => Some("tab_3"),
            0x34 | 0x64 if !shift => Some("tab_4"),
            0x35 | 0x65 if !shift => Some("tab_5"),
            0x36 | 0x66 if !shift => Some("tab_6"),
            0x37 | 0x67 if !shift => Some("tab_7"),
            0x38 | 0x68 if !shift => Some("tab_8"),
            0x39 | 0x69 if !shift => Some("tab_9"),
            _ => None,
        }
    } else if alt && !ctrl {
        match vk {
            0x53 => Some("sleep_background"), // S
            0x25 => Some("back"),             // Left
            0x27 => Some("forward"),          // Right
            _ => None,
        }
    } else {
        match vk {
            0x74 => Some("reload"),            // F5
            0x7A => Some("toggle_fullscreen"), // F11
            0x7B => Some("toggle_devtools"),   // F12
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_match_browser_shortcut_covers_ctrl_w_and_ctrl_numbers() {
        assert_eq!(match_browser_shortcut(0x57, true, false, false), Some("close_tab"));
        assert_eq!(match_browser_shortcut(0x54, true, false, false), Some("new_tab"));
        assert_eq!(match_browser_shortcut(0x48, true, false, false), Some("open_history"));
        assert_eq!(match_browser_shortcut(0x4A, true, false, false), Some("open_downloads"));
        assert_eq!(match_browser_shortcut(0x4A, true, false, true), None);
        assert_eq!(match_browser_shortcut(0x31, true, false, false), Some("tab_1"));
        assert_eq!(match_browser_shortcut(0x39, true, false, false), Some("tab_9"));
        assert_eq!(match_browser_shortcut(0x61, true, false, false), Some("tab_1"));
        assert_eq!(match_browser_shortcut(0x09, true, false, false), Some("next_tab"));
        assert_eq!(match_browser_shortcut(0x09, true, false, true), Some("prev_tab"));
        assert_eq!(match_browser_shortcut(0x7A, false, false, false), Some("toggle_fullscreen"));
        assert_eq!(match_browser_shortcut(0x54, true, false, true), Some("reopen_closed_tab"));
        assert_eq!(match_browser_shortcut(0x4E, true, false, true), Some("new_incognito_window"));
        assert_eq!(match_browser_shortcut(0x4E, true, false, false), Some("new_window"));
        assert_eq!(match_browser_shortcut(0x50, true, false, false), Some("print_page"));
        assert_eq!(match_browser_shortcut(0x50, true, false, true), None);
        assert_eq!(match_browser_shortcut(0x46, true, false, false), Some("find_in_page"));
        assert_eq!(match_browser_shortcut(0x30, true, false, false), Some("zoom_reset"));
        assert_eq!(match_browser_shortcut(0xBB, true, false, false), Some("zoom_in"));
        assert_eq!(match_browser_shortcut(0xBD, true, false, false), Some("zoom_out"));
        assert_eq!(match_browser_shortcut(0x7B, false, false, false), Some("toggle_devtools"));
        assert_eq!(match_browser_shortcut(0x49, true, false, true), Some("toggle_devtools"));
        assert_eq!(match_browser_shortcut(0x42, true, false, true), Some("toggle_bookmarks_bar"));
        assert_eq!(match_browser_shortcut(0x53, true, false, true), Some("visual_search"));
        assert_eq!(match_browser_shortcut(0x53, true, false, false), None);
        assert_eq!(match_browser_shortcut(0x2E, true, false, true), Some("clear_browsing_data"));
        assert_eq!(match_browser_shortcut(0x2E, true, false, false), None);

        assert!(!is_repeatable_shortcut("new_tab"));
        assert!(!is_repeatable_shortcut("close_tab"));
        assert!(is_repeatable_shortcut("zoom_in"));
        assert!(is_repeatable_shortcut("next_tab"));

        assert!(should_accept_shortcut_event(
            "new_tab",
            Duration::from_millis(20),
            None,
            None,
        ));
        assert!(!should_accept_shortcut_event(
            "new_tab",
            Duration::from_millis(250),
            None,
            None,
        ));
        assert!(!should_accept_shortcut_event(
            "new_tab",
            Duration::from_millis(10),
            Some(Duration::from_millis(50)),
            None,
        ));
        assert!(should_accept_shortcut_event(
            "new_tab",
            Duration::from_millis(10),
            Some(Duration::from_millis(150)),
            None,
        ));
        assert!(should_accept_shortcut_event(
            "next_tab",
            Duration::from_millis(15),
            None,
            None,
        ));
        assert!(!should_accept_shortcut_event(
            "next_tab",
            Duration::from_millis(160),
            None,
            None,
        ));
        assert!(!should_accept_shortcut_event(
            "prev_tab",
            Duration::from_millis(10),
            None,
            Some(Duration::from_millis(40)),
        ));
        assert!(should_accept_shortcut_event(
            "prev_tab",
            Duration::from_millis(10),
            None,
            Some(Duration::from_millis(110)),
        ));
        assert!(!is_rapid_tab_churn(None));
        assert!(is_rapid_tab_churn(Some(Duration::from_millis(400))));
        assert!(!is_rapid_tab_churn(Some(Duration::from_millis(600))));

        assert!(!should_dispatch_native_shortcut("new_tab", true, 1000, 0, 0));
        assert!(!should_dispatch_native_shortcut("close_tab", true, 1000, 0, 0));
        assert!(!should_dispatch_native_shortcut("tab_1", true, 1000, 0, 0));
        assert!(should_dispatch_native_shortcut("close_tab", false, 1000, 0, 0));
        assert!(should_dispatch_native_shortcut("tab_1", false, 1000, 0, 0));
        assert!(should_dispatch_native_shortcut("focus_address", false, 1000, 0, 0));

        assert!(should_dispatch_native_shortcut("new_tab", false, 100, 0, 0));
        assert!(!should_dispatch_native_shortcut("new_tab", false, 180, 100, 0));
        assert!(should_dispatch_native_shortcut("new_tab", false, 220, 100, 0));

        assert!(should_dispatch_native_shortcut("next_tab", false, 100, 0, 0));
        assert!(should_dispatch_native_shortcut("next_tab", true, 200, 0, 100));
        assert!(!should_dispatch_native_shortcut("prev_tab", true, 150, 0, 100));
        assert!(should_dispatch_native_shortcut("prev_tab", true, 195, 0, 100));
    }
}
