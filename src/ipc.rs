use serde::Deserialize;

use crate::storage::{
    BookmarkBarVisibility, HistoryAutoDelete, PermissionDecision, SitePermissionKind,
    TrackingPreventionLevel, VisualSearchProvider,
};
use crate::url_cleaner::{
    clean_tracking_url, extract_host, is_file_url, is_http_or_https, is_internal_url,
    is_privileged_internal_url,
};

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IpcCommand {
    ChromeReady,
    NewtabReady,
    BookmarkPopupReady,
    SettingsPopupReady,
    Navigate {
        input: String,
    },
    NewTab,
    NewTabRight {
        after_id: u64,
    },
    DuplicateTab {
        id: u64,
    },
    ReloadTab {
        id: u64,
    },
    CloseOtherTabs {
        id: u64,
    },
    CloseTabsToRight {
        id: u64,
    },
    SortTabs,
    QuickFindTab {
        input: String,
    },
    NewIncognitoWindow,
    ReopenClosedTab,
    SelectTab {
        id: u64,
        #[serde(default = "default_true")]
        focus: bool,
    },
    FocusContent,
    CloseTab {
        id: u64,
    },
    SleepTab {
        id: u64,
    },
    SleepBackground,
    TogglePin {
        id: u64,
    },
    MoveTab {
        id: u64,
        to_index: usize,
    },
    ToggleShield,
    ToggleYtNonstop,
    ToggleBookmark,
    OpenBookmarkNewTab {
        url: String,
        #[serde(default)]
        activate: bool,
    },
    OpenBookmarkNewWindow {
        url: String,
        #[serde(default)]
        incognito: bool,
    },
    OpenAllFolderNewTabs {
        folder_id: u64,
    },
    ShowBookmarkPopup {
        mode: String,
        #[serde(default)]
        target_id: Option<u64>,
        #[serde(default)]
        parent_folder_id: Option<u64>,
        x: f64,
        y: f64,
        #[serde(default)]
        anchor_height: f64,
    },
    CloseBookmarkPopup,
    ResizeBookmarkPopup {
        width: f64,
        height: f64,
    },
    AddBookmarkHere {
        #[serde(default)]
        folder_id: Option<u64>,
    },
    AddBookmarkFolder {
        title: String,
    },
    EditBookmarkNode {
        id: u64,
        title: String,
        #[serde(default)]
        url: Option<String>,
    },
    DeleteBookmarkNode {
        id: u64,
    },
    ToggleBookmarkIconOnly {
        id: u64,
    },
    MoveBookmarkNode {
        id: u64,
        #[serde(default)]
        target_folder_id: Option<u64>,
        #[serde(default)]
        to_index: Option<usize>,
    },
    SortBookmarks {
        #[serde(default)]
        folder_id: Option<u64>,
    },
    SetBookmarkBarVisibility {
        visibility: BookmarkBarVisibility,
    },
    ShowSettingsPopup {
        #[serde(default)]
        site: Option<String>,
        #[serde(default)]
        x: f64,
        #[serde(default)]
        y: f64,
        #[serde(default)]
        anchor_height: f64,
    },
    CloseSettingsPopup,
    ResizeSettingsPopup {
        width: f64,
        height: f64,
    },
    AppMenuPopupReady,
    ShowAppMenuPopup {
        #[serde(default)]
        x: f64,
        #[serde(default)]
        y: f64,
        #[serde(default)]
        anchor_height: f64,
    },
    CloseAppMenuPopup,
    ResizeAppMenuPopup {
        width: f64,
        height: f64,
    },
    NewWindow,
    ZoomIn,
    ZoomOut,
    ToggleFullscreen,
    PrintPage,
    TranslatePage,
    ToggleDevtools,
    OpenFindBar,
    SetDefaultBrowser,
    OpenHistory,
    OpenDownloads,
    OpenSettings {
        #[serde(default)]
        site: Option<String>,
    },
    RefreshCookies,
    DeleteCookie {
        name: String,
        domain: String,
        path: String,
    },
    DeleteDomainCookies {
        domain: String,
    },
    DeleteAllCookies,
    SetTrackingPrevention {
        level: TrackingPreventionLevel,
    },
    SetClearCookiesOnExit {
        enabled: bool,
    },
    SetSitePermission {
        origin: String,
        permission_kind: SitePermissionKind,
        decision: PermissionDecision,
    },
    ClearSitePermissions {
        #[serde(default)]
        origin: Option<String>,
    },
    SetDefaultPermission {
        permission_kind: SitePermissionKind,
        decision: PermissionDecision,
    },
    ClearHistory,
    ClearBrowsingData,
    DeleteHistoryItem {
        url: String,
    },
    SetHistoryAutoDelete {
        policy: HistoryAutoDelete,
    },
    PauseDownload {
        id: u64,
    },
    ResumeDownload {
        id: u64,
    },
    CancelDownload {
        id: u64,
    },
    OpenDownload {
        id: u64,
    },
    RevealDownload {
        id: u64,
    },
    OpenDownloadsFolder,
    PickDownloadsFolder,
    ResetDownloadsFolder,
    RemoveDownload {
        id: u64,
    },
    ClearDownloads,
    FindInPage {
        query: String,
        #[serde(default = "default_true")]
        forward: bool,
    },
    ZoomReset,
    DismissDownload,
    Back,
    Forward,
    Reload,
    WindowMinimize,
    WindowMaximize,
    WindowClose,
    DragWindow,
    OpenBackgroundTab {
        url: String,
    },
    SetFullscreen {
        fullscreen: bool,
    },
    Shortcut {
        action: String,
    },
    PageMeta {
        #[serde(default)]
        title: String,
        #[serde(default)]
        url: String,
    },
    StartVisualSearch,
    CloseVisualSearch,
    VisualSearchPanelReady,
    VisualSearchPickFile,
    VisualSearchBack,
    VisualSearchOpenInTab,
    VisualSearchToggleWide,
    SetVisualSearchProvider {
        provider: VisualSearchProvider,
    },
    SetVisualSearchHover {
        enabled: bool,
    },
    VisualSearchImage {
        url: String,
        #[serde(default)]
        page_x: f64,
        #[serde(default)]
        page_y: f64,
        #[serde(default)]
        width: f64,
        #[serde(default)]
        height: f64,
    },
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VisualSearchOverlayCommand {
    Ready,
    Cancel,
    PickFile,
    SubmitCrop { data_url: String },
    SubmitUrl { url: String },
}

pub fn parse_visual_search_overlay_ipc(raw: &str) -> Option<VisualSearchOverlayCommand> {
    if raw.len() > 6 * 1024 * 1024 {
        return None;
    }
    serde_json::from_str::<VisualSearchOverlayCommand>(raw.trim()).ok()
}

fn default_true() -> bool {
    true
}

pub fn parse_ipc_command(raw: &str) -> Option<IpcCommand> {
    if raw.len() > 16_384 {
        return None;
    }
    serde_json::from_str::<IpcCommand>(raw.trim()).ok()
}

pub fn is_ipc_command_allowed(
    cmd: &IpcCommand,
    source_tab_id: Option<u64>,
    is_source_internal_tab: bool,
) -> bool {
    match source_tab_id {
        // Trusted top chrome bar WebView can execute all UI commands
        None => true,
        // Internal velo://newtab, velo://history, and velo://downloads WebViews
        Some(_) if is_source_internal_tab => matches!(
            cmd,
            IpcCommand::NewtabReady
                | IpcCommand::Navigate { .. }
                | IpcCommand::SleepBackground
                | IpcCommand::ClearHistory
                | IpcCommand::ClearBrowsingData
                | IpcCommand::OpenSettings { .. }
                | IpcCommand::ShowSettingsPopup { .. }
                | IpcCommand::RefreshCookies
                | IpcCommand::DeleteCookie { .. }
                | IpcCommand::DeleteDomainCookies { .. }
                | IpcCommand::DeleteAllCookies
                | IpcCommand::SetTrackingPrevention { .. }
                | IpcCommand::SetClearCookiesOnExit { .. }
                | IpcCommand::SetSitePermission { .. }
                | IpcCommand::ClearSitePermissions { .. }
                | IpcCommand::SetDefaultPermission { .. }
                | IpcCommand::DeleteHistoryItem { .. }
                | IpcCommand::SetHistoryAutoDelete { .. }
                | IpcCommand::PauseDownload { .. }
                | IpcCommand::ResumeDownload { .. }
                | IpcCommand::CancelDownload { .. }
                | IpcCommand::OpenDownload { .. }
                | IpcCommand::RevealDownload { .. }
                | IpcCommand::OpenDownloadsFolder
                | IpcCommand::PickDownloadsFolder
                | IpcCommand::ResetDownloadsFolder
                | IpcCommand::RemoveDownload { .. }
                | IpcCommand::ClearDownloads
                | IpcCommand::SetDefaultBrowser
                | IpcCommand::Shortcut { .. }
                | IpcCommand::PageMeta { .. }
                | IpcCommand::StartVisualSearch
                | IpcCommand::SetVisualSearchProvider { .. }
                | IpcCommand::SetVisualSearchHover { .. }
        ),
        // External web content WebViews are strictly sandboxed to telemetry/meta/background-link/fullscreen/hover visual search
        Some(_) => matches!(
            cmd,
            IpcCommand::PageMeta { .. }
                | IpcCommand::OpenBackgroundTab { .. }
                | IpcCommand::SetFullscreen { .. }
                | IpcCommand::VisualSearchImage { .. }
        ),
    }
}

/// Strictly limits commands accepted from the Visual Search side panel header WebView.
pub fn is_visual_search_panel_ipc_command_allowed(cmd: &IpcCommand) -> bool {
    matches!(
        cmd,
        IpcCommand::VisualSearchPanelReady
            | IpcCommand::StartVisualSearch
            | IpcCommand::CloseVisualSearch
            | IpcCommand::VisualSearchPickFile
            | IpcCommand::VisualSearchBack
            | IpcCommand::VisualSearchOpenInTab
            | IpcCommand::VisualSearchToggleWide
            | IpcCommand::SetVisualSearchProvider { .. }
            | IpcCommand::SetVisualSearchHover { .. }
    )
}

/// Strictly limits commands accepted from the floating bookmark / tab context popup WebView.
pub fn is_popup_ipc_command_allowed(cmd: &IpcCommand) -> bool {
    matches!(
        cmd,
        IpcCommand::BookmarkPopupReady
            | IpcCommand::Navigate { .. }
            | IpcCommand::SelectTab { .. }
            | IpcCommand::CloseTab { .. }
            | IpcCommand::SleepTab { .. }
            | IpcCommand::TogglePin { .. }
            | IpcCommand::MoveTab { .. }
            | IpcCommand::NewTabRight { .. }
            | IpcCommand::DuplicateTab { .. }
            | IpcCommand::ReloadTab { .. }
            | IpcCommand::CloseOtherTabs { .. }
            | IpcCommand::CloseTabsToRight { .. }
            | IpcCommand::SortTabs
            | IpcCommand::ToggleBookmark
            | IpcCommand::OpenBookmarkNewTab { .. }
            | IpcCommand::OpenBookmarkNewWindow { .. }
            | IpcCommand::OpenAllFolderNewTabs { .. }
            | IpcCommand::ShowBookmarkPopup { .. }
            | IpcCommand::CloseBookmarkPopup
            | IpcCommand::ResizeBookmarkPopup { .. }
            | IpcCommand::AddBookmarkHere { .. }
            | IpcCommand::AddBookmarkFolder { .. }
            | IpcCommand::EditBookmarkNode { .. }
            | IpcCommand::DeleteBookmarkNode { .. }
            | IpcCommand::ToggleBookmarkIconOnly { .. }
            | IpcCommand::MoveBookmarkNode { .. }
            | IpcCommand::SortBookmarks { .. }
            | IpcCommand::SetBookmarkBarVisibility { .. }
    )
}

/// Strictly limits commands accepted from the floating Cookie & Site Permissions HTML popup.
pub fn is_settings_popup_ipc_command_allowed(cmd: &IpcCommand) -> bool {
    matches!(
        cmd,
        IpcCommand::SettingsPopupReady
            | IpcCommand::CloseSettingsPopup
            | IpcCommand::ResizeSettingsPopup { .. }
            | IpcCommand::OpenSettings { .. }
            | IpcCommand::RefreshCookies
            | IpcCommand::DeleteCookie { .. }
            | IpcCommand::DeleteDomainCookies { .. }
            | IpcCommand::DeleteAllCookies
            | IpcCommand::ClearBrowsingData
            | IpcCommand::SetTrackingPrevention { .. }
            | IpcCommand::SetClearCookiesOnExit { .. }
            | IpcCommand::SetSitePermission { .. }
            | IpcCommand::ClearSitePermissions { .. }
            | IpcCommand::SetDefaultPermission { .. }
    )
}

/// Strictly limits commands accepted from the floating Edge-style App Menu HTML popup.
pub fn is_app_menu_popup_ipc_command_allowed(cmd: &IpcCommand) -> bool {
    matches!(
        cmd,
        IpcCommand::AppMenuPopupReady
            | IpcCommand::CloseAppMenuPopup
            | IpcCommand::ResizeAppMenuPopup { .. }
            | IpcCommand::NewTab
            | IpcCommand::NewWindow
            | IpcCommand::NewIncognitoWindow
            | IpcCommand::ZoomIn
            | IpcCommand::ZoomOut
            | IpcCommand::ZoomReset
            | IpcCommand::ToggleFullscreen
            | IpcCommand::ToggleBookmark
            | IpcCommand::SetBookmarkBarVisibility { .. }
            | IpcCommand::OpenHistory
            | IpcCommand::OpenDownloads
            | IpcCommand::ClearBrowsingData
            | IpcCommand::PrintPage
            | IpcCommand::TranslatePage
            | IpcCommand::StartVisualSearch
            | IpcCommand::OpenFindBar
            | IpcCommand::ToggleDevtools
            | IpcCommand::SleepBackground
            | IpcCommand::SetDefaultBrowser
            | IpcCommand::OpenSettings { .. }
            | IpcCommand::WindowClose
    )
}

fn sanitize_tab_title(title: &str) -> String {
    title
        .chars()
        .filter(|c| !c.is_control())
        .take(160)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Validates and sanitizes `page_meta` IPC reports from content WebViews so an untrusted
/// site cannot spoof cross-origin URLs in the address bar or poison browsing history.
pub fn validate_page_meta_update(
    current_tab_url: &str,
    reported_url: &str,
    reported_title: &str,
) -> (Option<String>, Option<String>) {
    if is_internal_url(current_tab_url) {
        return (None, None);
    }
    let clean_title = sanitize_tab_title(reported_title);
    let title_opt = if clean_title.is_empty() {
        None
    } else {
        Some(clean_title)
    };
    let current_host = extract_host(current_tab_url);
    let url_opt = if is_http_or_https(reported_url) {
        let cleaned = clean_tracking_url(reported_url);
        if current_host.is_some() && extract_host(&cleaned) == current_host {
            Some(cleaned)
        } else {
            None
        }
    } else if is_file_url(current_tab_url) && is_file_url(reported_url) {
        Some(reported_url.trim().to_string())
    } else {
        None
    };
    (title_opt, url_opt)
}

pub fn check_source_internal(tab_url: Option<&str>) -> bool {
    tab_url.is_some_and(is_privileged_internal_url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ipc_commands_from_chrome_and_content_webviews() {
        assert_eq!(
            parse_ipc_command(r#"{"kind":"navigate","input":"github.com"}"#),
            Some(IpcCommand::Navigate {
                input: "github.com".to_string()
            })
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"sleep_tab","id":3}"#),
            Some(IpcCommand::SleepTab { id: 3 })
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"sleep_background"}"#),
            Some(IpcCommand::SleepBackground)
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"select_tab","id":7}"#),
            Some(IpcCommand::SelectTab { id: 7, focus: true })
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"select_tab","id":7,"focus":false}"#),
            Some(IpcCommand::SelectTab {
                id: 7,
                focus: false
            })
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"focus_content"}"#),
            Some(IpcCommand::FocusContent)
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"shortcut","action":"new_tab"}"#),
            Some(IpcCommand::Shortcut {
                action: "new_tab".to_string()
            })
        );
        assert!(
            parse_ipc_command(r#"{"kind":"ad_blocked","url":"https://doubleclick.net/ad.js"}"#)
                .is_none()
        );
        assert!(parse_ipc_command("invalid json").is_none());
    }

    #[test]
    fn test_ipc_privilege_separation_blocks_untrusted_content_commands() {
        assert!(is_ipc_command_allowed(&IpcCommand::WindowClose, None, false));
        assert!(is_ipc_command_allowed(&IpcCommand::ToggleShield, None, false));

        assert!(!is_ipc_command_allowed(
            &IpcCommand::WindowClose,
            Some(1),
            false
        ));
        assert!(!is_ipc_command_allowed(
            &IpcCommand::ToggleShield,
            Some(1),
            false
        ));
        assert!(!is_ipc_command_allowed(
            &IpcCommand::CloseTab { id: 1 },
            Some(1),
            false
        ));
        assert!(!is_ipc_command_allowed(
            &IpcCommand::Navigate {
                input: "https://evil.com".to_string()
            },
            Some(1),
            false
        ));

        assert!(is_ipc_command_allowed(
            &IpcCommand::Navigate {
                input: "rust".to_string()
            },
            Some(1),
            true
        ));
        assert!(is_ipc_command_allowed(
            &IpcCommand::ClearHistory,
            Some(1),
            true
        ));
        assert!(!is_ipc_command_allowed(
            &IpcCommand::ClearHistory,
            Some(1),
            false
        ));
        assert_eq!(
            parse_ipc_command(r#"{"kind":"set_history_auto_delete","policy":"after24_hours"}"#),
            Some(IpcCommand::SetHistoryAutoDelete {
                policy: HistoryAutoDelete::After24Hours
            })
        );
    }

    #[test]
    fn test_untrusted_content_cannot_forge_shortcuts_or_spoof_cross_origin_page_meta() {
        assert!(!is_ipc_command_allowed(
            &IpcCommand::Shortcut {
                action: "toggle_bookmark".to_string()
            },
            Some(1),
            false
        ));
        assert!(is_ipc_command_allowed(
            &IpcCommand::Shortcut {
                action: "new_tab".to_string()
            },
            Some(1),
            true
        ));

        assert_eq!(
            validate_page_meta_update(
                "https://evil.com/phish",
                "https://bank.com/login",
                "Fake Bank\r\n"
            ),
            (Some("Fake Bank".to_string()), None)
        );

        assert_eq!(
            validate_page_meta_update(
                "velo://newtab",
                "https://bank.com/login",
                "Spoof"
            ),
            (None, None)
        );

        assert_eq!(
            validate_page_meta_update(
                "https://github.com/rust-lang",
                "https://github.com/rust-lang/rust?utm_source=feed",
                "rust-lang/rust"
            ),
            (
                Some("rust-lang/rust".to_string()),
                Some("https://github.com/rust-lang/rust".to_string())
            )
        );
    }

    #[test]
    fn test_download_and_chrome_ipc_privileges() {
        for raw in [
            r#"{"kind":"new_incognito_window"}"#,
            r#"{"kind":"reopen_closed_tab"}"#,
            r#"{"kind":"zoom_reset"}"#,
            r#"{"kind":"dismiss_download"}"#,
            r#"{"kind":"open_downloads"}"#,
            r#"{"kind":"toggle_yt_nonstop"}"#,
            r#"{"kind":"set_default_browser"}"#,
        ] {
            assert!(parse_ipc_command(raw).is_some(), "expected {raw} to parse");
        }
        assert!(is_ipc_command_allowed(&IpcCommand::ToggleYtNonstop, None, false));
        assert!(!is_ipc_command_allowed(&IpcCommand::ToggleYtNonstop, Some(1), false));
        assert!(!is_ipc_command_allowed(&IpcCommand::ToggleYtNonstop, Some(1), true));
        assert!(is_ipc_command_allowed(&IpcCommand::SetDefaultBrowser, None, false));
        assert!(is_ipc_command_allowed(&IpcCommand::SetDefaultBrowser, Some(1), true));
        assert!(!is_ipc_command_allowed(&IpcCommand::SetDefaultBrowser, Some(1), false));
        assert_eq!(
            parse_ipc_command(r#"{"kind":"find_in_page","query":"rust","forward":false}"#),
            Some(IpcCommand::FindInPage {
                query: "rust".to_string(),
                forward: false
            })
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"quick_find_tab","input":"rust async"}"#),
            Some(IpcCommand::QuickFindTab {
                input: "rust async".to_string()
            })
        );

        for cmd in [
            IpcCommand::QuickFindTab {
                input: "rust".to_string(),
            },
            IpcCommand::NewIncognitoWindow,
            IpcCommand::ReopenClosedTab,
            IpcCommand::FindInPage {
                query: "x".to_string(),
                forward: true,
            },
        ] {
            assert!(is_ipc_command_allowed(&cmd, None, false));
            assert!(!is_ipc_command_allowed(&cmd, Some(1), false));
        }

        for cmd in [
            IpcCommand::PauseDownload { id: 1 },
            IpcCommand::ResumeDownload { id: 1 },
            IpcCommand::CancelDownload { id: 1 },
            IpcCommand::OpenDownload { id: 1 },
            IpcCommand::RevealDownload { id: 1 },
            IpcCommand::OpenDownloadsFolder,
            IpcCommand::PickDownloadsFolder,
            IpcCommand::ResetDownloadsFolder,
            IpcCommand::RemoveDownload { id: 1 },
            IpcCommand::ClearDownloads,
        ] {
            assert!(!is_ipc_command_allowed(&cmd, Some(1), false));
            assert!(is_ipc_command_allowed(&cmd, Some(1), true));
            assert!(is_ipc_command_allowed(&cmd, None, false));
        }

        for raw in [
            r#"{"kind":"open_bookmark_new_tab","url":"https://rust-lang.org/","activate":true}"#,
            r#"{"kind":"open_bookmark_new_window","url":"https://rust-lang.org/","incognito":false}"#,
            r#"{"kind":"open_all_folder_new_tabs","folder_id":7}"#,
            r#"{"kind":"show_bookmark_popup","mode":"context","target_id":2,"x":10.5,"y":96.0}"#,
            r#"{"kind":"close_bookmark_popup"}"#,
            r#"{"kind":"resize_bookmark_popup","width":240.0,"height":320.0}"#,
            r#"{"kind":"add_bookmark_here","folder_id":7}"#,
            r#"{"kind":"add_bookmark_folder","title":"Work"}"#,
            r#"{"kind":"edit_bookmark_node","id":2,"title":"Rust","url":"https://www.rust-lang.org/"}"#,
            r#"{"kind":"delete_bookmark_node","id":2}"#,
            r#"{"kind":"toggle_bookmark_icon_only","id":2}"#,
            r#"{"kind":"move_bookmark_node","id":2,"target_folder_id":7,"to_index":0}"#,
            r#"{"kind":"set_bookmark_bar_visibility","visibility":"always"}"#,
        ] {
            let cmd = parse_ipc_command(raw).unwrap_or_else(|| panic!("expected {raw} to parse"));
            assert!(is_ipc_command_allowed(&cmd, None, false));
            assert!(!is_ipc_command_allowed(&cmd, Some(1), false));
            assert!(!is_ipc_command_allowed(&cmd, Some(1), true));
            assert!(is_popup_ipc_command_allowed(&cmd));
        }
        assert!(!is_popup_ipc_command_allowed(&IpcCommand::WindowClose));
        assert!(!is_popup_ipc_command_allowed(&IpcCommand::ClearHistory));
        assert!(!is_popup_ipc_command_allowed(&IpcCommand::ClearBrowsingData));
        assert!(!is_popup_ipc_command_allowed(&IpcCommand::SetDefaultBrowser));

        assert_eq!(
            parse_ipc_command(r#"{"kind":"clear_browsing_data"}"#),
            Some(IpcCommand::ClearBrowsingData)
        );
        assert!(is_ipc_command_allowed(&IpcCommand::ClearBrowsingData, None, false));
        assert!(is_ipc_command_allowed(&IpcCommand::ClearBrowsingData, Some(1), true));
        assert!(!is_ipc_command_allowed(&IpcCommand::ClearBrowsingData, Some(1), false));

        for raw in [
            r#"{"kind":"open_settings","site":"github.com"}"#,
            r#"{"kind":"refresh_cookies"}"#,
            r#"{"kind":"delete_cookie","name":"sid","domain":".github.com","path":"/"}"#,
            r#"{"kind":"delete_domain_cookies","domain":"github.com"}"#,
            r#"{"kind":"delete_all_cookies"}"#,
            r#"{"kind":"set_tracking_prevention","level":"strict"}"#,
            r#"{"kind":"set_clear_cookies_on_exit","enabled":true}"#,
            r#"{"kind":"set_site_permission","origin":"https://meet.google.com","permission_kind":"camera","decision":"allow"}"#,
            r#"{"kind":"clear_site_permissions","origin":"https://meet.google.com"}"#,
            r#"{"kind":"set_default_permission","permission_kind":"notifications","decision":"block"}"#,
        ] {
            let cmd = parse_ipc_command(raw).unwrap_or_else(|| panic!("expected {raw} to parse"));
            assert!(is_ipc_command_allowed(&cmd, None, false));
            assert!(is_ipc_command_allowed(&cmd, Some(1), true));
            assert!(!is_ipc_command_allowed(&cmd, Some(1), false));
            assert!(!is_popup_ipc_command_allowed(&cmd));
        }

        for raw in [
            r#"{"kind":"sort_bookmarks","folder_id":null}"#,
            r#"{"kind":"duplicate_tab","id":1}"#,
            r#"{"kind":"new_tab_right","after_id":1}"#,
            r#"{"kind":"reload_tab","id":1}"#,
            r#"{"kind":"close_other_tabs","id":1}"#,
            r#"{"kind":"close_tabs_to_right","id":1}"#,
            r#"{"kind":"sort_tabs"}"#,
        ] {
            let cmd = parse_ipc_command(raw).unwrap_or_else(|| panic!("expected {raw} to parse"));
            assert!(is_ipc_command_allowed(&cmd, None, false));
            assert!(!is_ipc_command_allowed(&cmd, Some(1), false));
            assert!(is_popup_ipc_command_allowed(&cmd));
            assert!(!is_settings_popup_ipc_command_allowed(&cmd));
        }

        for raw in [
            r#"{"kind":"settings_popup_ready"}"#,
            r#"{"kind":"close_settings_popup"}"#,
            r#"{"kind":"resize_settings_popup","width":396.0,"height":440.0}"#,
        ] {
            let cmd = parse_ipc_command(raw).unwrap_or_else(|| panic!("expected {raw} to parse"));
            assert!(is_settings_popup_ipc_command_allowed(&cmd));
            assert!(!is_popup_ipc_command_allowed(&cmd));
        }

        for raw in [
            r#"{"kind":"visual_search_panel_ready"}"#,
            r#"{"kind":"start_visual_search"}"#,
            r#"{"kind":"close_visual_search"}"#,
            r#"{"kind":"visual_search_pick_file"}"#,
            r#"{"kind":"visual_search_back"}"#,
            r#"{"kind":"visual_search_open_in_tab"}"#,
            r#"{"kind":"visual_search_toggle_wide"}"#,
            r#"{"kind":"set_visual_search_provider","provider":"bing"}"#,
            r#"{"kind":"set_visual_search_hover","enabled":false}"#,
        ] {
            let cmd = parse_ipc_command(raw).unwrap_or_else(|| panic!("expected {raw} to parse"));
            assert!(is_ipc_command_allowed(&cmd, None, false));
            assert!(is_visual_search_panel_ipc_command_allowed(&cmd));
            assert!(!is_ipc_command_allowed(&cmd, Some(1), false));
        }

        let vs_img = parse_ipc_command(
            r#"{"kind":"visual_search_image","url":"https://example.com/a.jpg","page_x":10,"page_y":20,"width":200,"height":150}"#,
        )
        .unwrap();
        assert!(is_ipc_command_allowed(&vs_img, Some(1), false));
        assert!(!is_visual_search_panel_ipc_command_allowed(&vs_img));
        assert!(is_ipc_command_allowed(
            &IpcCommand::SetVisualSearchProvider {
                provider: VisualSearchProvider::Yandex
            },
            Some(1),
            true
        ));
        assert!(is_ipc_command_allowed(
            &IpcCommand::SetVisualSearchHover { enabled: true },
            Some(1),
            true
        ));

        assert_eq!(
            parse_visual_search_overlay_ipc(r#"{"kind":"ready"}"#),
            Some(VisualSearchOverlayCommand::Ready)
        );
        assert_eq!(
            parse_visual_search_overlay_ipc(r#"{"kind":"submit_crop","data_url":"data:image/jpeg;base64,AA=="}"#),
            Some(VisualSearchOverlayCommand::SubmitCrop {
                data_url: "data:image/jpeg;base64,AA==".to_string()
            })
        );
        assert_eq!(
            parse_visual_search_overlay_ipc(r#"{"kind":"submit_url","url":"https://example.com/a.png"}"#),
            Some(VisualSearchOverlayCommand::SubmitUrl {
                url: "https://example.com/a.png".to_string()
            })
        );
        let huge = format!(
            r#"{{"kind":"submit_crop","data_url":"{}"}}"#,
            "A".repeat(6 * 1024 * 1024 + 10)
        );
        assert!(parse_visual_search_overlay_ipc(&huge).is_none());

        for raw in [
            r#"{"kind":"app_menu_popup_ready"}"#,
            r#"{"kind":"close_app_menu_popup"}"#,
            r#"{"kind":"resize_app_menu_popup","width":284.0,"height":520.0}"#,
            r#"{"kind":"new_tab"}"#,
            r#"{"kind":"new_window"}"#,
            r#"{"kind":"new_incognito_window"}"#,
            r#"{"kind":"zoom_in"}"#,
            r#"{"kind":"zoom_out"}"#,
            r#"{"kind":"zoom_reset"}"#,
            r#"{"kind":"toggle_fullscreen"}"#,
            r#"{"kind":"toggle_bookmark"}"#,
            r#"{"kind":"set_bookmark_bar_visibility","visibility":"always"}"#,
            r#"{"kind":"open_history"}"#,
            r#"{"kind":"open_downloads"}"#,
            r#"{"kind":"clear_browsing_data"}"#,
            r#"{"kind":"print_page"}"#,
            r#"{"kind":"translate_page"}"#,
            r#"{"kind":"start_visual_search"}"#,
            r#"{"kind":"open_find_bar"}"#,
            r#"{"kind":"toggle_devtools"}"#,
            r#"{"kind":"sleep_background"}"#,
            r#"{"kind":"set_default_browser"}"#,
            r#"{"kind":"open_settings","site":null}"#,
            r#"{"kind":"window_close"}"#,
        ] {
            let cmd = parse_ipc_command(raw).unwrap_or_else(|| panic!("expected {raw} to parse"));
            assert!(is_ipc_command_allowed(&cmd, None, false));
            assert!(is_app_menu_popup_ipc_command_allowed(&cmd));
            assert!(!is_ipc_command_allowed(&cmd, Some(1), false));
        }

        let show_app_menu = parse_ipc_command(
            r#"{"kind":"show_app_menu_popup","x":1200.0,"y":72.0,"anchor_height":28.0}"#,
        )
        .unwrap();
        assert!(is_ipc_command_allowed(&show_app_menu, None, false));
        assert!(!is_ipc_command_allowed(&show_app_menu, Some(1), false));
        assert!(!is_app_menu_popup_ipc_command_allowed(&show_app_menu));

        for forbidden in [
            IpcCommand::DeleteAllCookies,
            IpcCommand::PickDownloadsFolder,
            IpcCommand::SetSitePermission {
                origin: "https://example.com".to_string(),
                permission_kind: SitePermissionKind::Camera,
                decision: PermissionDecision::Allow,
            },
        ] {
            assert!(!is_app_menu_popup_ipc_command_allowed(&forbidden));
        }
    }
}
