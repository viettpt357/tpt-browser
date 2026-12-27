use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};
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

static LAST_NEW_TAB_SENT_MS: AtomicU64 = AtomicU64::new(0);

/// Atomically gates native key events (from both WebView2 accelerators and the host HWND)
/// using a shared epoch and cooldown slots so held keys never double-fire or flood `UserEvent`.
pub fn claim_native_shortcut_dispatch(action: &str, is_repeat: bool) -> bool {
    static SHORTCUT_EPOCH: OnceLock<Instant> = OnceLock::new();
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
    let mut prev = slot.load(Ordering::Acquire);
    loop {
        let (last_new, last_cycle) = if action == "new_tab" {
            (prev, 0)
        } else {
            (0, prev)
        };
        if !should_dispatch_native_shortcut(action, is_repeat, now_ms, last_new, last_cycle) {
            return false;
        }
        match slot.compare_exchange_weak(prev, now_ms, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(actual) => prev = actual,
        }
    }
}

pub fn is_rapid_tab_churn(since_last: Option<Duration>) -> bool {
    since_last.is_some_and(|d| d < RAPID_TAB_CHURN_WINDOW)
}

pub fn is_repeatable_shortcut(action: &str) -> bool {
    matches!(
        action,
        "zoom_in" | "zoom_out" | "next_tab" | "prev_tab" | "back" | "forward" | "find_next" | "find_prev"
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

pub const CUSTOMIZABLE_SHORTCUTS: &[(&str, &str, &str)] = &[
    ("new_tab", "New Tab", "Ctrl+T"),
    ("new_window", "New Window", "Ctrl+N"),
    ("new_incognito_window", "Incognito Window", "Ctrl+Shift+N"),
    ("close_tab", "Close Tab", "Ctrl+W"),
    ("reopen_closed_tab", "Reopen Closed Tab", "Ctrl+Shift+T"),
    ("focus_address", "Focus Address Bar", "Ctrl+L"),
    ("reload", "Reload Page", "Ctrl+R"),
    ("find_in_page", "Find on Page", "Ctrl+F"),
    ("open_history", "History & Site Data", "Ctrl+H"),
    ("open_downloads", "Downloads", "Ctrl+J"),
    ("toggle_bookmark", "Bookmark Page", "Ctrl+D"),
    ("bookmark_all_tabs", "Bookmark Open Tabs", "Ctrl+Shift+D"),
    ("open_bookmarks", "Bookmark Manager", "Ctrl+Shift+O"),
    ("toggle_bookmarks_bar", "Toggle Bookmarks Bar", "Ctrl+Shift+B"),
    ("tab_search", "Tab Search", "Ctrl+Shift+A"),
    ("task_manager", "Task Manager", "Shift+Esc"),
    ("clear_browsing_data", "Delete Browsing Data", "Ctrl+Shift+Del"),
    ("save_page_as", "Save Page As", "Ctrl+S"),
    ("take_screenshot", "Screenshot", "Ctrl+Shift+S"),
    ("view_source", "View Page Source", "Ctrl+U"),
    ("print_page", "Print", "Ctrl+P"),
    ("sleep_background", "Hibernate Background", "Alt+S"),
    ("toggle_reader_mode", "Toggle Reader Mode", "Alt+R"),
    ("toggle_fullscreen", "Full Screen", "F11"),
    ("toggle_devtools", "Developer Tools", "F12"),
];

#[derive(Default)]
struct ShortcutOverrideTable {
    by_key: HashMap<(u32, bool, bool, bool), &'static str>,
    overridden_actions: HashSet<&'static str>,
}

static SHORTCUT_OVERRIDES: OnceLock<RwLock<ShortcutOverrideTable>> = OnceLock::new();

pub fn parse_shortcut_combo(raw: &str) -> Option<(u32, bool, bool, bool)> {
    let mut ctrl = false;
    let mut alt = false;
    let mut shift = false;
    let mut key_tok: Option<&str> = None;

    let trimmed_raw = raw.trim();
    let (mod_and_key, trailing_plus) = if let Some(prefix) = trimmed_raw.strip_suffix("++") {
        (prefix, true)
    } else {
        (trimmed_raw, false)
    };

    for part in mod_and_key.split('+') {
        let p = part.trim();
        if p.is_empty() {
            return None;
        }
        if p.eq_ignore_ascii_case("ctrl") || p.eq_ignore_ascii_case("control") {
            ctrl = true;
        } else if p.eq_ignore_ascii_case("alt") {
            alt = true;
        } else if p.eq_ignore_ascii_case("shift") {
            shift = true;
        } else if key_tok.is_some() {
            return None;
        } else {
            key_tok = Some(p);
        }
    }
    if trailing_plus {
        if key_tok.is_some() {
            return None;
        }
        key_tok = Some("+");
    }

    let key = key_tok?;
    let vk: u32 = if key.len() == 1 {
        let ch = key.as_bytes()[0].to_ascii_uppercase();
        if ch.is_ascii_uppercase() || ch.is_ascii_digit() {
            u32::from(ch)
        } else if ch == b'=' || ch == b'+' {
            0xBB
        } else if ch == b'-' {
            0xBD
        } else {
            return None;
        }
    } else if key.eq_ignore_ascii_case("tab") {
        0x09
    } else if key.eq_ignore_ascii_case("esc") || key.eq_ignore_ascii_case("escape") {
        0x1B
    } else if key.eq_ignore_ascii_case("del") || key.eq_ignore_ascii_case("delete") {
        0x2E
    } else if key.eq_ignore_ascii_case("left") {
        0x25
    } else if key.eq_ignore_ascii_case("up") {
        0x26
    } else if key.eq_ignore_ascii_case("right") {
        0x27
    } else if key.eq_ignore_ascii_case("down") {
        0x28
    } else if key.eq_ignore_ascii_case("space") {
        0x20
    } else if key.eq_ignore_ascii_case("plus") {
        0xBB
    } else if key.eq_ignore_ascii_case("minus") {
        0xBD
    } else if key.as_bytes().first().is_some_and(|b| b.eq_ignore_ascii_case(&b'f')) {
        let n: u32 = key.get(1..)?.parse().ok()?;
        if (1..=12).contains(&n) {
            0x70 + (n - 1)
        } else {
            return None;
        }
    } else {
        return None;
    };

    let is_fn_key = (0x70..=0x7B).contains(&vk);
    if !ctrl && !alt && !is_fn_key && !(shift && vk == 0x1B) {
        return None;
    }
    Some((vk, ctrl, alt, shift))
}

pub fn normalize_shortcut_combo(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Some("None".to_string());
    }
    let (vk, ctrl, alt, shift) = parse_shortcut_combo(trimmed)?;
    let key_name = match vk {
        0x09 => "Tab".to_string(),
        0x1B => "Esc".to_string(),
        0x20 => "Space".to_string(),
        0x25 => "Left".to_string(),
        0x26 => "Up".to_string(),
        0x27 => "Right".to_string(),
        0x28 => "Down".to_string(),
        0x2E => "Del".to_string(),
        0xBB => "Plus".to_string(),
        0xBD => "Minus".to_string(),
        0x70..=0x7B => format!("F{}", vk - 0x70 + 1),
        0x30..=0x39 | 0x41..=0x5A => char::from(vk as u8).to_string(),
        _ => return None,
    };
    let mut parts = Vec::with_capacity(4);
    if ctrl {
        parts.push("Ctrl");
    }
    if alt {
        parts.push("Alt");
    }
    if shift {
        parts.push("Shift");
    }
    parts.push(&key_name);
    Some(parts.join("+"))
}

pub fn is_known_shortcut_action(action: &str) -> bool {
    CUSTOMIZABLE_SHORTCUTS.iter().any(|(a, _, _)| *a == action)
}

pub fn set_shortcut_overrides(overrides: &BTreeMap<String, String>) {
    let mut table = ShortcutOverrideTable::default();
    for &(action, _, _) in CUSTOMIZABLE_SHORTCUTS {
        if let Some(combo) = overrides.get(action) {
            let trimmed = combo.trim();
            if trimmed.eq_ignore_ascii_case("none") {
                table.overridden_actions.insert(action);
            } else if let Some(key) = parse_shortcut_combo(trimmed) {
                table.overridden_actions.insert(action);
                table.by_key.insert(key, action);
            }
        }
    }
    let lock = SHORTCUT_OVERRIDES.get_or_init(|| RwLock::new(ShortcutOverrideTable::default()));
    let mut guard = lock.write().unwrap_or_else(|e| e.into_inner());
    *guard = table;
}

pub fn match_browser_shortcut(vk: u32, ctrl: bool, alt: bool, shift: bool) -> Option<&'static str> {
    if let Some(lock) = SHORTCUT_OVERRIDES.get() {
        let guard = lock.read().unwrap_or_else(|e| e.into_inner());
        if let Some(&custom_action) = guard.by_key.get(&(vk, ctrl, alt, shift)) {
            return Some(custom_action);
        }
        let default_action = match_default_browser_shortcut(vk, ctrl, alt, shift)?;
        return if guard.overridden_actions.contains(default_action) {
            None
        } else {
            Some(default_action)
        };
    }
    match_default_browser_shortcut(vk, ctrl, alt, shift)
}

fn match_default_browser_shortcut(
    vk: u32,
    ctrl: bool,
    alt: bool,
    shift: bool,
) -> Option<&'static str> {
    if ctrl && !alt {
        match vk {
            0x54 if shift => Some("reopen_closed_tab"), // Ctrl+Shift+T
            0x54 => Some("new_tab"),                    // Ctrl+T
            0x4E if shift => Some("new_incognito_window"), // Ctrl+Shift+N
            0x4E => Some("new_window"),                 // Ctrl+N
            0x57 | 0x73 if !shift => Some("close_tab"), // Ctrl+W / Ctrl+F4
            0x4C if !shift => Some("focus_address"),    // Ctrl+L
            0x46 if !shift => Some("find_in_page"),     // Ctrl+F
            0x47 => Some(if shift { "find_prev" } else { "find_next" }), // Ctrl+G / Ctrl+Shift+G
            0x50 if !shift => Some("print_page"),       // Ctrl+P
            0x52 if shift => Some("hard_reload"),       // Ctrl+Shift+R
            0x52 => Some("reload"),                     // Ctrl+R
            0x74 => Some("hard_reload"),                // Ctrl+F5
            0x53 if shift => Some("take_screenshot"),   // Ctrl+Shift+S
            0x53 => Some("save_page_as"),               // Ctrl+S
            0x55 if !shift => Some("view_source"),      // Ctrl+U
            0x42 if shift => Some("toggle_bookmarks_bar"), // Ctrl+Shift+B
            0x41 if shift => Some("tab_search"),        // Ctrl+Shift+A
            0x44 if shift => Some("bookmark_all_tabs"), // Ctrl+Shift+D
            0x44 => Some("toggle_bookmark"),            // Ctrl+D
            0x4F if shift => Some("open_bookmarks"),    // Ctrl+Shift+O
            0x48 if !shift => Some("open_history"),     // Ctrl+H
            0x4A if shift => Some("toggle_devtools"),   // Ctrl+Shift+J
            0x4A => Some("open_downloads"),             // Ctrl+J
            0x49 if shift => Some("toggle_devtools"),   // Ctrl+Shift+I
            0x2E if shift => Some("clear_browsing_data"), // Ctrl+Shift+Delete
            0x30 | 0x60 => Some("zoom_reset"),          // Ctrl+0
            0xBB | 0x6B => Some("zoom_in"),             // Ctrl++
            0xBD | 0x6D => Some("zoom_out"),            // Ctrl+-
            0x09 => Some(if shift { "prev_tab" } else { "next_tab" }), // Tab
            0x21 => Some("prev_tab"),                   // Ctrl+PageUp
            0x22 => Some("next_tab"),                   // Ctrl+PageDown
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
            0x44 if !shift => Some("focus_address"),      // Alt+D
            0x24 if !shift => Some("go_home"),            // Alt+Home
            0x52 if !shift => Some("toggle_reader_mode"), // Alt+R
            0x53 if !shift => Some("sleep_background"), // Alt+S
            0x25 => Some("back"),             // Left
            0x27 => Some("forward"),          // Right
            _ => None,
        }
    } else if !ctrl && !alt {
        match vk {
            0x1B if shift => Some("task_manager"), // Shift+Esc
            0x72 => Some(if shift { "find_prev" } else { "find_next" }), // F3 / Shift+F3
            0x74 => Some("reload"),            // F5
            0x75 if !shift => Some("focus_address"), // F6
            0x7A => Some("toggle_fullscreen"), // F11
            0x7B => Some("toggle_devtools"),   // F12
            0xA6 => Some("back"),              // VK_BROWSER_BACK
            0xA7 => Some("forward"),           // VK_BROWSER_FORWARD
            0xA8 => Some("reload"),            // VK_BROWSER_REFRESH
            0xAA => Some("focus_address"),     // VK_BROWSER_SEARCH
            _ => None,
        }
    } else {
        None
    }
}

pub fn match_app_command(lparam: isize) -> Option<&'static str> {
    // GET_APPCOMMAND_LPARAM(lParam) == HIWORD(lParam) & ~FAPPCOMMAND_MASK (0xF000)
    let cmd = (((lparam as usize) >> 16) & 0x0FFF) as u16;
    match cmd {
        1 => Some("back"),          // APPCOMMAND_BROWSER_BACKWARD
        2 => Some("forward"),       // APPCOMMAND_BROWSER_FORWARD
        3 => Some("reload"),        // APPCOMMAND_BROWSER_REFRESH
        5 => Some("focus_address"), // APPCOMMAND_BROWSER_SEARCH
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static TEST_SHORTCUT_LOCK: Mutex<()> = Mutex::new(());

    #[allow(dead_code)]
    struct ShortcutTestGuard(std::sync::MutexGuard<'static, ()>);

    impl ShortcutTestGuard {
        fn acquire() -> Self {
            let g = TEST_SHORTCUT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            set_shortcut_overrides(&BTreeMap::new());
            LAST_NEW_TAB_SENT_MS.store(0, Ordering::Release);
            Self(g)
        }
    }

    impl Drop for ShortcutTestGuard {
        fn drop(&mut self) {
            set_shortcut_overrides(&BTreeMap::new());
            LAST_NEW_TAB_SENT_MS.store(0, Ordering::Release);
        }
    }

    #[test]
    fn test_match_browser_shortcut_covers_ctrl_w_and_ctrl_numbers() {
        let _guard = ShortcutTestGuard::acquire();
        assert_eq!(match_browser_shortcut(0x57, true, false, false), Some("close_tab"));
        assert_eq!(match_browser_shortcut(0x54, true, false, false), Some("new_tab"));
        assert_eq!(match_browser_shortcut(0x48, true, false, false), Some("open_history"));
        assert_eq!(match_browser_shortcut(0x4A, true, false, false), Some("open_downloads"));
        assert_eq!(match_browser_shortcut(0x4A, true, false, true), Some("toggle_devtools"));
        assert_eq!(match_browser_shortcut(0x52, false, true, false), Some("toggle_reader_mode"));
        assert_eq!(match_browser_shortcut(0x31, true, false, false), Some("tab_1"));
        assert_eq!(match_browser_shortcut(0x39, true, false, false), Some("tab_9"));
        assert_eq!(match_browser_shortcut(0x61, true, false, false), Some("tab_1"));
        assert_eq!(match_browser_shortcut(0x09, true, false, false), Some("next_tab"));
        assert_eq!(match_browser_shortcut(0x09, true, false, true), Some("prev_tab"));
        assert_eq!(match_browser_shortcut(0x7A, false, false, false), Some("toggle_fullscreen"));
        assert_eq!(match_browser_shortcut(0x54, true, false, true), Some("reopen_closed_tab"));
        assert_eq!(match_browser_shortcut(0x4E, true, false, true), Some("new_incognito_window"));
        assert_eq!(match_browser_shortcut(0x46, true, false, false), Some("find_in_page"));
        assert_eq!(match_browser_shortcut(0x30, true, false, false), Some("zoom_reset"));
        assert_eq!(match_browser_shortcut(0xBB, true, false, false), Some("zoom_in"));
        assert_eq!(match_browser_shortcut(0xBD, true, false, false), Some("zoom_out"));
        assert_eq!(match_browser_shortcut(0x7B, false, false, false), Some("toggle_devtools"));
        assert_eq!(match_browser_shortcut(0x49, true, false, true), Some("toggle_devtools"));
        assert_eq!(match_browser_shortcut(0x74, true, true, false), None);
        assert_eq!(match_browser_shortcut(0x7A, true, true, false), None);
        assert_eq!(match_browser_shortcut(0x1B, true, true, true), None);
        assert_eq!(match_browser_shortcut(0x42, true, false, true), Some("toggle_bookmarks_bar"));
        assert_eq!(match_browser_shortcut(0x44, true, false, false), Some("toggle_bookmark"));
        assert_eq!(match_browser_shortcut(0x44, true, false, true), Some("bookmark_all_tabs"));
        assert_eq!(match_browser_shortcut(0x4E, true, false, false), Some("new_window"));
        assert_eq!(match_browser_shortcut(0x50, true, false, false), Some("print_page"));
        assert_eq!(match_browser_shortcut(0x53, true, false, false), Some("save_page_as"));
        assert_eq!(match_browser_shortcut(0x53, true, false, true), Some("take_screenshot"));
        assert_eq!(match_browser_shortcut(0x55, true, false, false), Some("view_source"));
        assert_eq!(match_browser_shortcut(0x2E, true, false, true), Some("clear_browsing_data"));
        assert_eq!(match_browser_shortcut(0x2E, true, false, false), None);
        assert_eq!(match_browser_shortcut(0x73, true, false, false), Some("close_tab"));
        assert_eq!(match_browser_shortcut(0x21, true, false, false), Some("prev_tab"));
        assert_eq!(match_browser_shortcut(0x22, true, false, false), Some("next_tab"));
        assert_eq!(match_browser_shortcut(0x52, true, false, true), Some("hard_reload"));
        assert_eq!(match_browser_shortcut(0x74, true, false, false), Some("hard_reload"));
        assert_eq!(match_browser_shortcut(0x4A, true, false, true), Some("toggle_devtools"));
        assert_eq!(match_browser_shortcut(0x44, false, true, false), Some("focus_address"));
        assert_eq!(match_browser_shortcut(0x75, false, false, false), Some("focus_address"));
        assert_eq!(match_browser_shortcut(0x24, false, true, false), Some("go_home"));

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

        assert_eq!(match_browser_shortcut(0xA6, false, false, false), Some("back"));
        assert_eq!(match_browser_shortcut(0xA7, false, false, false), Some("forward"));
        assert_eq!(match_browser_shortcut(0xA8, false, false, false), Some("reload"));
        assert_eq!(match_browser_shortcut(0xAA, false, false, false), Some("focus_address"));
        assert_eq!(match_browser_shortcut(0xA6, true, false, false), None);
        assert_eq!(match_browser_shortcut(0xA7, false, true, false), None);

        assert_eq!(match_app_command(((0x8000usize | 1) << 16) as isize), Some("back"));
        assert_eq!(match_app_command(((0x1000usize | 2) << 16) as isize), Some("forward"));
        assert_eq!(match_app_command((3usize << 16) as isize), Some("reload"));
        assert_eq!(match_app_command((5usize << 16) as isize), Some("focus_address"));
        assert_eq!(match_app_command((99usize << 16) as isize), None);

        assert_eq!(normalize_shortcut_combo("ctrl+alt+t").as_deref(), Some("Ctrl+Alt+T"));
        assert_eq!(normalize_shortcut_combo("f9").as_deref(), Some("F9"));
        assert_eq!(normalize_shortcut_combo("none").as_deref(), Some("None"));
        assert!(normalize_shortcut_combo("A").is_none());
        assert!(normalize_shortcut_combo("Ctrl+é").is_none());
        assert!(normalize_shortcut_combo("Ctrl+漢").is_none());

        let mut map = BTreeMap::new();
        map.insert("new_tab".to_string(), "Ctrl+Alt+T".to_string());
        map.insert("close_tab".to_string(), "None".to_string());
        set_shortcut_overrides(&map);

        assert_eq!(match_browser_shortcut(0x54, true, false, false), None);
        assert_eq!(match_browser_shortcut(0x54, true, true, false), Some("new_tab"));
        assert_eq!(match_browser_shortcut(0x57, true, false, false), None);

        set_shortcut_overrides(&BTreeMap::new());
        assert_eq!(match_browser_shortcut(0x54, true, false, false), Some("new_tab"));
        assert_eq!(match_browser_shortcut(0x57, true, false, false), Some("close_tab"));
        assert_eq!(match_browser_shortcut(0x47, true, false, false), Some("find_next"));
        assert_eq!(match_browser_shortcut(0x47, true, false, true), Some("find_prev"));
        assert_eq!(match_browser_shortcut(0x72, false, false, false), Some("find_next"));
        assert_eq!(match_browser_shortcut(0x72, false, false, true), Some("find_prev"));
        assert!(is_repeatable_shortcut("find_next"));
        assert!(is_repeatable_shortcut("find_prev"));
        assert_eq!(match_browser_shortcut(0x41, true, false, true), Some("tab_search"));
        assert_eq!(match_browser_shortcut(0x4F, true, false, true), Some("open_bookmarks"));
        assert_eq!(match_browser_shortcut(0x1B, false, false, true), Some("task_manager"));
        assert_eq!(normalize_shortcut_combo("shift+esc").as_deref(), Some("Shift+Esc"));
    }

    #[test]
    fn test_shortcut_audit_edge_cases_and_atomic_claim() {
        let _guard = ShortcutTestGuard::acquire();
        // Sign-extended negative LPARAM from 32-bit WM_APPCOMMAND
        let sign_extended = (0x8001_0000u32 as i32) as isize;
        assert_eq!(match_app_command(sign_extended), Some("back"));
        let sign_extended_fwd = (0xF002_0000u32 as i32) as isize;
        assert_eq!(match_app_command(sign_extended_fwd), Some("forward"));

        // Ctrl++ parsing
        assert_eq!(normalize_shortcut_combo("ctrl++").as_deref(), Some("Ctrl+Plus"));
        assert_eq!(normalize_shortcut_combo("ctrl+shift++").as_deref(), Some("Ctrl+Shift+Plus"));
        assert!(parse_shortcut_combo("++").is_none());

        // Invalid override combo must not disable the default shortcut
        let mut map = BTreeMap::new();
        map.insert("new_tab".to_string(), "not-a-valid-key".to_string());
        map.insert("close_tab".to_string(), "  None  ".to_string());
        set_shortcut_overrides(&map);
        assert_eq!(match_browser_shortcut(0x54, true, false, false), Some("new_tab"));
        assert_eq!(match_browser_shortcut(0x57, true, false, false), None);
        set_shortcut_overrides(&BTreeMap::new());

        // Atomic CAS claim allows at most one concurrent winner for new_tab
        let wins = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    if claim_native_shortcut_dispatch("new_tab", false) {
                        wins.fetch_add(1, Ordering::Relaxed);
                    }
                });
            }
        });
        assert_eq!(wins.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn test_shifted_browser_shortcuts_do_not_hijack_web_apps() {
        let _guard = ShortcutTestGuard::acquire();
        // Ctrl+Shift+F/H/W/L and Alt+Shift+S must pass through to web apps.
        assert_eq!(match_default_browser_shortcut(0x46, true, false, true), None);
        assert_eq!(match_default_browser_shortcut(0x48, true, false, true), None);
        assert_eq!(match_default_browser_shortcut(0x57, true, false, true), None);
        assert_eq!(match_default_browser_shortcut(0x4C, true, false, true), None);
        assert_eq!(match_default_browser_shortcut(0x53, false, true, true), None);
        // Unshifted counterparts continue to match.
        assert_eq!(
            match_default_browser_shortcut(0x46, true, false, false),
            Some("find_in_page")
        );
        assert_eq!(
            match_default_browser_shortcut(0x48, true, false, false),
            Some("open_history")
        );
        assert_eq!(
            match_default_browser_shortcut(0x57, true, false, false),
            Some("close_tab")
        );
        assert_eq!(
            match_default_browser_shortcut(0x4C, true, false, false),
            Some("focus_address")
        );
        assert_eq!(
            match_default_browser_shortcut(0x53, false, true, false),
            Some("sleep_background")
        );
    }
}
