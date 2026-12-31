use serde::Deserialize;

use crate::storage::{
    AccentColor, BookmarkBarVisibility, BrowserTheme, FingerprintProtection, HistoryAutoDelete,
    PermissionDecision, SearchEngine, SitePermissionKind, ToolbarLayout, TrackingPreventionLevel,
};
use crate::url_cleaner::{
    clean_tracking_url, is_extension_url, is_file_url, is_http_or_https, is_internal_url,
    is_privileged_internal_url, BOOKMARKS_URL, DOWNLOADS_URL, HISTORY_URL, NEWTAB_URL,
    SETTINGS_URL, WELCOME_URL,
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
    NewWindow,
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
        #[serde(default)]
        insert_index: Option<usize>,
        #[serde(default)]
        target_tab_id: Option<u64>,
    },
    NewIncognitoWindow,
    ReopenClosedTab,
    BookmarkAllTabs,
    ZoomIn,
    ZoomOut,
    ToggleFullscreen,
    PrintPage,
    SavePageAs,
    TakeScreenshot,
    ViewPageSource,
    ToggleDevtools,
    OpenFindBar,
    WindowRestore,
    OpenHistoryTab {
        tab: String,
        #[serde(default)]
        site: Option<String>,
    },
    CopyText {
        text: String,
    },
    TranslatePage {
        #[serde(default)]
        url: Option<String>,
    },
    TranslateTextNewTab {
        text: String,
    },
    SearchTextNewTab {
        query: String,
    },
    ShowQrCode {
        url: String,
    },
    ExecPageContextCommand {
        command_id: i32,
        #[serde(default)]
        fallback: Option<String>,
    },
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
    ToggleMuteTab {
        id: u64,
    },
    SetTabVolume {
        id: u64,
        volume: u8,
    },
    ResetAllTabVolumes,
    ToggleSplitView,
    SplitWithTab {
        id: u64,
    },
    CloseSplitView,
    SetSplitRatio {
        ratio: f64,
    },
    CreateTabGroup {
        tab_id: u64,
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        color: Option<String>,
    },
    SetTabGroup {
        tab_id: u64,
        group_id: Option<u64>,
    },
    ToggleTabGroupCollapsed {
        group_id: u64,
    },
    UpdateTabGroup {
        group_id: u64,
        name: String,
        color: String,
    },
    UngroupTabs {
        group_id: u64,
    },
    ToggleVerticalTabs,
    ToggleVerticalTabsCollapsed,
    CredentialSubmitted {
        origin: String,
        username: String,
        password: String,
    },
    SavePendingCredential {
        username: String,
    },
    DismissPendingCredential,
    AutofillCredential {
        id: u64,
    },
    RevealCredential {
        id: u64,
    },
    UpsertCredential {
        #[serde(default)]
        id: Option<u64>,
        origin: String,
        username: String,
        password: String,
    },
    DeleteCredential {
        id: u64,
    },
    ResolvePermissionPrompt {
        request_id: u64,
        allow: bool,
        #[serde(default)]
        remember: bool,
    },
    ToggleReaderMode,
    ToggleForceDarkMode,
    ImportBookmarks,
    ExportBookmarks,
    ImportFromBrowser {
        source_id: String,
        #[serde(default)]
        import_bookmarks: bool,
        #[serde(default)]
        import_settings: bool,
    },
    ImportPasswordsCsv,
    ExportPasswordsCsv,
    MoveTab {
        id: u64,
        to_index: usize,
    },
    DetachTab {
        id: u64,
        #[serde(default)]
        grab_offset_x: Option<f64>,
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
        #[serde(default = "default_true")]
        step: bool,
        #[serde(default)]
        close: bool,
    },
    ZoomReset,
    DismissDownload,
    Back,
    Forward,
    Reload,
    StopLoading,
    WindowMinimize,
    WindowMaximize,
    WindowClose,
    DragWindow,
    DragTabWindow {
        #[serde(default)]
        grab_offset_x: Option<f64>,
    },
    OpenBackgroundTab {
        url: String,
        #[serde(default)]
        activate: bool,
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
    ShowTabHover {
        tab_id: u64,
        x: f64,
        y: f64,
        #[serde(default)]
        width: f64,
    },
    HideTabHover,
    TabHoverPopupReady,
    ResizeTabHoverPopup {
        width: f64,
        height: f64,
    },
    OmniboxPopupReady,
    OmniboxQuery {
        query: String,
        x: f64,
        y: f64,
        width: f64,
    },
    CloseOmnibox,
    ResizeOmniboxPopup {
        width: f64,
        height: f64,
    },
    OmniboxKey {
        key: String,
    },
    OmniboxSelect {
        action: String,
        target: String,
        #[serde(default)]
        tab_id: Option<u64>,
        #[serde(default)]
        background: bool,
        #[serde(default)]
        explorer_path: Option<String>,
    },
    OmniboxFill {
        text: String,
        #[serde(default)]
        requery: bool,
        #[serde(default)]
        from_selection: bool,
    },
    RefreshExtensions,
    InstallUnpackedExtension,
    InstallPackedExtension,
    SetExtensionEnabled {
        id: String,
        enabled: bool,
    },
    RemoveExtension {
        id: String,
    },
    OpenExtensionPage {
        url: String,
    },
    OpenExtensionPopup {
        url: String,
    },
    ResizeExtensionPopup {
        width: f64,
        height: f64,
    },
    CloseExtensionPopup,
    SetAccentColor {
        color: AccentColor,
    },
    SetCustomAccentColor {
        hex: String,
    },
    SetSearchEngine {
        engine: SearchEngine,
    },
    SetRestoreSessionOnStartup {
        enabled: bool,
    },
    SetTabHoverPreviewEnabled {
        enabled: bool,
    },
    SetDefaultZoomPercent {
        percent: u16,
    },
    SetIdleHibernateMinutes {
        minutes: u32,
        #[serde(default)]
        mode: Option<crate::storage::IdleHibernateMode>,
        #[serde(default)]
        custom_seconds: Option<u32>,
    },
    SetStripTrackingParams {
        enabled: bool,
    },
    SetHttpsOnlyMode {
        enabled: bool,
    },
    SetBlockLocalNetwork {
        enabled: bool,
    },
    SetSmartscreenProtection {
        enabled: bool,
    },
    SetVpnSyncTimezone {
        enabled: bool,
    },
    SetFingerprintProtection {
        mode: FingerprintProtection,
    },
    SetTheme {
        theme: BrowserTheme,
    },
    SetToolbarLayout {
        layout: ToolbarLayout,
    },
    SetCompactTabs {
        enabled: bool,
    },
    SetCollapseTabs {
        enabled: bool,
    },
    SetMinimalUrl {
        enabled: bool,
    },
    SetPreferredLanguage {
        language: String,
        #[serde(default)]
        complete_welcome: bool,
    },
    SetShortcutOverride {
        action: String,
        #[serde(default)]
        combo: Option<String>,
    },
    ResetShortcuts,
    SwitchProfile {
        id: String,
    },
    CreateProfile {
        name: String,
        #[serde(default)]
        color_hex: Option<String>,
    },
    RenameProfile {
        id: String,
        name: String,
    },
    DeleteProfile {
        id: String,
    },
    SignInProfileGoogle {
        id: String,
    },
    UnlinkProfileGoogle {
        id: String,
    },
    RefreshFilterLists,
    ToggleVpn {
        #[serde(default)]
        enabled: Option<bool>,
    },
    SelectVpnServer {
        id: String,
    },
    AddVpnServer {
        name: String,
        country: String,
        protocol: String,
        host: String,
        port: u16,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
    },
    RemoveVpnServer {
        id: String,
    },
    SetVpnKillSwitch {
        enabled: bool,
    },
    SetDohProvider {
        provider: String,
        #[serde(default)]
        custom_url: Option<String>,
    },
    SetVpnBypassDomains {
        domains: Vec<String>,
    },
    TestVpnConnection,
    QuickConnectVpn,
    SetNetShieldMode {
        mode: crate::vpn::NetShieldMode,
    },
    SetVpnMultihop {
        enabled: bool,
        #[serde(default)]
        entry_server_id: Option<String>,
    },
    SetVpnProtocolPort {
        protocol: crate::vpn::VpnProtocol,
        #[serde(default)]
        port: Option<u16>,
    },
    OptimizeVpnRoute {
        #[serde(default)]
        auto_optimize: Option<bool>,
    },
    DiscoverVpnServers,
    SyncVpnRegions,
    SelectVpnRegion {
        country: String,
    },
    ImportVpnServers {
        #[serde(alias = "spec")]
        raw: String,
    },
    InstallVpnAddon,
    UninstallVpnAddon,
    SetVpnAddonEnabled {
        enabled: bool,
    },
    RestartBrowser,
    SetHomepageUrl {
        url: String,
    },
    SetOfferSavePasswords {
        enabled: bool,
    },
    SetSendDnt {
        enabled: bool,
    },
    SetAskDownloadLocation {
        enabled: bool,
    },
    ResetSettingsToDefaults,
    ToggleForceDarkForSite {
        host: String,
    },
    SetBlockPopups {
        enabled: bool,
    },
    SetShowNewtabRecentTabs {
        enabled: bool,
    },
    PickNewtabBackground,
    ClearNewtabBackground,
    SelectNewtabBackground {
        filename: String,
    },
    DeleteNewtabBackground {
        filename: String,
    },
    UpdateNewtabConfig {
        config: crate::storage::NewTabConfig,
    },
    RemoveRecentTab {
        url: String,
    },
    ToggleAllowPopupsForSite {
        host: String,
    },
    ToggleAllowLocalNetworkForSite {
        host: String,
    },
    OpenBookmarks,
    OpenTabSearch,
    OpenTaskManager,
    JumpTabHistory {
        direction: String,
        steps: usize,
    },
    CheckForUpdate,
    RestartToUpdate,
    SetAutoUpdateOnExit {
        enabled: bool,
    },
}

fn default_true() -> bool {
    true
}

pub fn normalize_find_counts(active_raw: i32, count_raw: i32) -> (u32, u32) {
    if count_raw <= 0 {
        return (0, 0);
    }
    let total = count_raw as u32;
    let active = if active_raw <= 0 {
        0
    } else {
        (active_raw as u32).min(total)
    };
    (active, total)
}

pub const MAX_EXTERNAL_IPC_BYTES: usize = 16_384;
pub const MAX_TRUSTED_IPC_BYTES: usize = 131_072;

pub fn parse_ipc_command(raw: &str) -> Option<IpcCommand> {
    parse_ipc_command_with_limit(raw, MAX_EXTERNAL_IPC_BYTES)
}

pub fn parse_ipc_command_with_limit(raw: &str, max_bytes: usize) -> Option<IpcCommand> {
    if raw.len() > max_bytes {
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
                | IpcCommand::OpenBackgroundTab { .. }
                | IpcCommand::CopyText { .. }
                | IpcCommand::SleepBackground
                | IpcCommand::ClearHistory
                | IpcCommand::ClearBrowsingData
                | IpcCommand::OpenHistoryTab { .. }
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
                | IpcCommand::RefreshExtensions
                | IpcCommand::InstallUnpackedExtension
                | IpcCommand::InstallPackedExtension
                | IpcCommand::SetExtensionEnabled { .. }
                | IpcCommand::RemoveExtension { .. }
                | IpcCommand::OpenExtensionPage { .. }
                | IpcCommand::OpenExtensionPopup { .. }
                | IpcCommand::SetBookmarkBarVisibility { .. }
                | IpcCommand::ToggleYtNonstop
                | IpcCommand::SetAccentColor { .. }
                | IpcCommand::SetCustomAccentColor { .. }
                | IpcCommand::SetSearchEngine { .. }
                | IpcCommand::SetRestoreSessionOnStartup { .. }
                | IpcCommand::SetTabHoverPreviewEnabled { .. }
                | IpcCommand::SetDefaultZoomPercent { .. }
                | IpcCommand::SetIdleHibernateMinutes { .. }
                | IpcCommand::SetStripTrackingParams { .. }
                | IpcCommand::SetHttpsOnlyMode { .. }
                | IpcCommand::SetBlockLocalNetwork { .. }
                | IpcCommand::SetSmartscreenProtection { .. }
                | IpcCommand::SetVpnSyncTimezone { .. }
                | IpcCommand::SetFingerprintProtection { .. }
                | IpcCommand::SetTheme { .. }
                | IpcCommand::SetToolbarLayout { .. }
                | IpcCommand::SetCompactTabs { .. }
                | IpcCommand::SetCollapseTabs { .. }
                | IpcCommand::SetMinimalUrl { .. }
                | IpcCommand::SetPreferredLanguage { .. }
                | IpcCommand::ToggleVerticalTabs
                | IpcCommand::ToggleForceDarkMode
                | IpcCommand::RevealCredential { .. }
                | IpcCommand::UpsertCredential { .. }
                | IpcCommand::DeleteCredential { .. }
                | IpcCommand::ImportBookmarks
                | IpcCommand::ExportBookmarks
                | IpcCommand::ImportFromBrowser { .. }
                | IpcCommand::ImportPasswordsCsv
                | IpcCommand::ExportPasswordsCsv
                | IpcCommand::SetShortcutOverride { .. }
                | IpcCommand::ResetShortcuts
                | IpcCommand::SwitchProfile { .. }
                | IpcCommand::CreateProfile { .. }
                | IpcCommand::RenameProfile { .. }
                | IpcCommand::DeleteProfile { .. }
                | IpcCommand::SignInProfileGoogle { .. }
                | IpcCommand::UnlinkProfileGoogle { .. }
                | IpcCommand::RefreshFilterLists
                | IpcCommand::ToggleVpn { .. }
                | IpcCommand::SelectVpnServer { .. }
                | IpcCommand::AddVpnServer { .. }
                | IpcCommand::RemoveVpnServer { .. }
                | IpcCommand::SetVpnKillSwitch { .. }
                | IpcCommand::SetDohProvider { .. }
                | IpcCommand::SetVpnBypassDomains { .. }
                | IpcCommand::TestVpnConnection
                | IpcCommand::QuickConnectVpn
                | IpcCommand::SetNetShieldMode { .. }
                | IpcCommand::SetVpnMultihop { .. }
                | IpcCommand::SetVpnProtocolPort { .. }
                | IpcCommand::InstallVpnAddon
                | IpcCommand::UninstallVpnAddon
                | IpcCommand::SetVpnAddonEnabled { .. }
                | IpcCommand::RestartBrowser
                | IpcCommand::OptimizeVpnRoute { .. }
                | IpcCommand::DiscoverVpnServers
                | IpcCommand::SyncVpnRegions
                | IpcCommand::SelectVpnRegion { .. }
                | IpcCommand::ImportVpnServers { .. }
                | IpcCommand::Shortcut { .. }
                | IpcCommand::PageMeta { .. }
                | IpcCommand::SetHomepageUrl { .. }
                | IpcCommand::SetOfferSavePasswords { .. }
                | IpcCommand::SetSendDnt { .. }
                | IpcCommand::SetAskDownloadLocation { .. }
                | IpcCommand::ResetSettingsToDefaults
                | IpcCommand::ToggleForceDarkForSite { .. }
                | IpcCommand::SetBlockPopups { .. }
                | IpcCommand::SetShowNewtabRecentTabs { .. }
                | IpcCommand::PickNewtabBackground
                | IpcCommand::ClearNewtabBackground
                | IpcCommand::SelectNewtabBackground { .. }
                | IpcCommand::DeleteNewtabBackground { .. }
                | IpcCommand::UpdateNewtabConfig { .. }
                | IpcCommand::RemoveRecentTab { .. }
                | IpcCommand::ToggleAllowPopupsForSite { .. }
                | IpcCommand::ToggleAllowLocalNetworkForSite { .. }
                | IpcCommand::OpenBookmarks
                | IpcCommand::CheckForUpdate
                | IpcCommand::RestartToUpdate
                | IpcCommand::SetAutoUpdateOnExit { .. }
        ),
        // External web content WebViews are strictly sandboxed to telemetry/meta/background-link/fullscreen
        // plus bubble-phase fallback for the 11 page-overridable shortcuts (gated by OS keydown in main.rs).
        Some(_) => matches!(
            cmd,
            IpcCommand::PageMeta { .. }
                | IpcCommand::OpenBackgroundTab { .. }
                | IpcCommand::SetFullscreen { .. }
                | IpcCommand::CredentialSubmitted { .. }
        ) || matches!(
            cmd,
            IpcCommand::Shortcut { action } if is_page_overridable_shortcut_action(action)
        ),
    }
}

pub fn is_page_overridable_shortcut_action(action: &str) -> bool {
    matches!(
        action,
        "save_page_as"
            | "print_page"
            | "find_in_page"
            | "find_next"
            | "find_prev"
            | "view_source"
            | "toggle_bookmark"
            | "open_history"
            | "open_downloads"
            | "toggle_reader_mode"
            | "sleep_background"
    )
}

/// Limits bookmark-mutating IPC commands from internal tabs strictly to `velo://bookmarks`.
pub fn is_bookmarks_tab_ipc_allowed(cmd: &IpcCommand) -> bool {
    matches!(
        cmd,
        IpcCommand::AddBookmarkFolder { .. }
            | IpcCommand::EditBookmarkNode { .. }
            | IpcCommand::DeleteBookmarkNode { .. }
            | IpcCommand::MoveBookmarkNode { .. }
            | IpcCommand::SortBookmarks { .. }
            | IpcCommand::OpenBackgroundTab { .. }
    )
}

/// Scopes commands from internal `velo://*` tabs to the specific internal surface that owns them,
/// preventing e.g. `velo://newtab` or `velo://downloads` from calling credential/VPN/extension APIs.
pub fn is_internal_tab_url_allowed_for_command(cmd: &IpcCommand, tab_url: &str) -> bool {
    let trimmed = tab_url.trim();
    if trimmed.eq_ignore_ascii_case(SETTINGS_URL) {
        return is_ipc_command_allowed(cmd, Some(1), true);
    }
    if trimmed.eq_ignore_ascii_case(HISTORY_URL) {
        return matches!(
            cmd,
            IpcCommand::NewtabReady
                | IpcCommand::Navigate { .. }
                | IpcCommand::Shortcut { .. }
                | IpcCommand::PageMeta { .. }
                | IpcCommand::OpenSettings { .. }
                | IpcCommand::OpenHistoryTab { .. }
                | IpcCommand::ShowSettingsPopup { .. }
                | IpcCommand::ClearHistory
                | IpcCommand::ClearBrowsingData
                | IpcCommand::DeleteHistoryItem { .. }
                | IpcCommand::SetHistoryAutoDelete { .. }
                | IpcCommand::RefreshCookies
                | IpcCommand::DeleteCookie { .. }
                | IpcCommand::DeleteDomainCookies { .. }
                | IpcCommand::DeleteAllCookies
                | IpcCommand::SetTrackingPrevention { .. }
                | IpcCommand::SetClearCookiesOnExit { .. }
                | IpcCommand::SetSitePermission { .. }
                | IpcCommand::ClearSitePermissions { .. }
                | IpcCommand::SetDefaultPermission { .. }
                | IpcCommand::OpenBackgroundTab { .. }
        );
    }
    if trimmed.eq_ignore_ascii_case(DOWNLOADS_URL) {
        return matches!(
            cmd,
            IpcCommand::NewtabReady
                | IpcCommand::Navigate { .. }
                | IpcCommand::Shortcut { .. }
                | IpcCommand::PageMeta { .. }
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
                | IpcCommand::OpenBackgroundTab { .. }
                | IpcCommand::CopyText { .. }
        );
    }
    if trimmed.eq_ignore_ascii_case(BOOKMARKS_URL) {
        return is_bookmarks_tab_ipc_allowed(cmd)
            || matches!(
                cmd,
                IpcCommand::NewtabReady
                    | IpcCommand::Navigate { .. }
                    | IpcCommand::Shortcut { .. }
                    | IpcCommand::PageMeta { .. }
                    | IpcCommand::ImportBookmarks
                    | IpcCommand::ExportBookmarks
            );
    }
    if trimmed.eq_ignore_ascii_case(WELCOME_URL) {
        return matches!(
            cmd,
            IpcCommand::NewtabReady
                | IpcCommand::SetPreferredLanguage { .. }
                | IpcCommand::ImportFromBrowser { .. }
                | IpcCommand::SetSearchEngine { .. }
                | IpcCommand::SetTheme { .. }
                | IpcCommand::SetDefaultBrowser
                | IpcCommand::Shortcut { .. }
                | IpcCommand::PageMeta { .. }
        );
    }
    if trimmed.eq_ignore_ascii_case(NEWTAB_URL) {
        return matches!(
            cmd,
            IpcCommand::NewtabReady
                | IpcCommand::Navigate { .. }
                | IpcCommand::Shortcut { .. }
                | IpcCommand::PageMeta { .. }
                | IpcCommand::SetDefaultBrowser
                | IpcCommand::OpenHistoryTab { .. }
                | IpcCommand::OpenSettings { .. }
                | IpcCommand::OpenBookmarks
                | IpcCommand::OpenBackgroundTab { .. }
                | IpcCommand::SetShowNewtabRecentTabs { .. }
                | IpcCommand::PickNewtabBackground
                | IpcCommand::ClearNewtabBackground
                | IpcCommand::SelectNewtabBackground { .. }
                | IpcCommand::DeleteNewtabBackground { .. }
                | IpcCommand::UpdateNewtabConfig { .. }
                | IpcCommand::RemoveRecentTab { .. }
                | IpcCommand::SetSearchEngine { .. }
        );
    }
    false
}

/// Strictly limits commands accepted from the floating bookmark / tab / app / page context popup WebView.
pub fn is_popup_ipc_command_allowed(cmd: &IpcCommand) -> bool {
    matches!(
        cmd,
        IpcCommand::BookmarkPopupReady
            | IpcCommand::Navigate { .. }
            | IpcCommand::NewTab
            | IpcCommand::NewWindow
            | IpcCommand::NewIncognitoWindow
            | IpcCommand::ReopenClosedTab
            | IpcCommand::BookmarkAllTabs
            | IpcCommand::SelectTab { .. }
            | IpcCommand::CloseTab { .. }
            | IpcCommand::SleepTab { .. }
            | IpcCommand::SleepBackground
            | IpcCommand::TogglePin { .. }
            | IpcCommand::ToggleMuteTab { .. }
            | IpcCommand::SetTabVolume { .. }
            | IpcCommand::ResetAllTabVolumes
            | IpcCommand::ToggleSplitView
            | IpcCommand::SplitWithTab { .. }
            | IpcCommand::CloseSplitView
            | IpcCommand::SetSplitRatio { .. }
            | IpcCommand::CreateTabGroup { .. }
            | IpcCommand::SetTabGroup { .. }
            | IpcCommand::ToggleTabGroupCollapsed { .. }
            | IpcCommand::UpdateTabGroup { .. }
            | IpcCommand::UngroupTabs { .. }
            | IpcCommand::ToggleVerticalTabs
            | IpcCommand::ToggleVerticalTabsCollapsed
            | IpcCommand::SavePendingCredential { .. }
            | IpcCommand::DismissPendingCredential
            | IpcCommand::AutofillCredential { .. }
            | IpcCommand::ResolvePermissionPrompt { .. }
            | IpcCommand::ToggleReaderMode
            | IpcCommand::ToggleForceDarkMode
            | IpcCommand::ToggleForceDarkForSite { .. }
            | IpcCommand::OpenBookmarks
            | IpcCommand::OpenTabSearch
            | IpcCommand::OpenTaskManager
            | IpcCommand::MoveTab { .. }
            | IpcCommand::DetachTab { .. }
            | IpcCommand::DragTabWindow { .. }
            | IpcCommand::NewTabRight { .. }
            | IpcCommand::DuplicateTab { .. }
            | IpcCommand::ReloadTab { .. }
            | IpcCommand::CloseOtherTabs { .. }
            | IpcCommand::CloseTabsToRight { .. }
            | IpcCommand::SortTabs
            | IpcCommand::ToggleShield
            | IpcCommand::ToggleYtNonstop
            | IpcCommand::ToggleBookmark
            | IpcCommand::ZoomIn
            | IpcCommand::ZoomOut
            | IpcCommand::ZoomReset
            | IpcCommand::ToggleFullscreen
            | IpcCommand::SetFullscreen { .. }
            | IpcCommand::OpenHistory
            | IpcCommand::OpenHistoryTab { .. }
            | IpcCommand::OpenDownloads
            | IpcCommand::OpenSettings { .. }
            | IpcCommand::ShowSettingsPopup { .. }
            | IpcCommand::ClearBrowsingData
            | IpcCommand::PrintPage
            | IpcCommand::SavePageAs
            | IpcCommand::TakeScreenshot
            | IpcCommand::ViewPageSource
            | IpcCommand::ToggleDevtools
            | IpcCommand::OpenFindBar
            | IpcCommand::CopyText { .. }
            | IpcCommand::TranslatePage { .. }
            | IpcCommand::TranslateTextNewTab { .. }
            | IpcCommand::SearchTextNewTab { .. }
            | IpcCommand::ShowQrCode { .. }
            | IpcCommand::ExecPageContextCommand { .. }
            | IpcCommand::WindowMinimize
            | IpcCommand::WindowMaximize
            | IpcCommand::WindowRestore
            | IpcCommand::WindowClose
            | IpcCommand::Back
            | IpcCommand::Forward
            | IpcCommand::Reload
            | IpcCommand::StopLoading
            | IpcCommand::OpenBookmarkNewTab { .. }
            | IpcCommand::OpenBookmarkNewWindow { .. }
            | IpcCommand::OpenAllFolderNewTabs { .. }
            | IpcCommand::ShowBookmarkPopup { .. }
            | IpcCommand::CloseBookmarkPopup
            | IpcCommand::SwitchProfile { .. }
            | IpcCommand::CreateProfile { .. }
            | IpcCommand::SignInProfileGoogle { .. }
            | IpcCommand::UnlinkProfileGoogle { .. }
            | IpcCommand::ToggleVpn { .. }
            | IpcCommand::SelectVpnServer { .. }
            | IpcCommand::AddVpnServer { .. }
            | IpcCommand::RemoveVpnServer { .. }
            | IpcCommand::SetVpnKillSwitch { .. }
            | IpcCommand::SetDohProvider { .. }
            | IpcCommand::SetVpnBypassDomains { .. }
            | IpcCommand::TestVpnConnection
            | IpcCommand::QuickConnectVpn
            | IpcCommand::SetNetShieldMode { .. }
            | IpcCommand::SetVpnMultihop { .. }
            | IpcCommand::SetVpnProtocolPort { .. }
            | IpcCommand::OptimizeVpnRoute { .. }
            | IpcCommand::DiscoverVpnServers
            | IpcCommand::SyncVpnRegions
            | IpcCommand::SelectVpnRegion { .. }
            | IpcCommand::ImportVpnServers { .. }
            | IpcCommand::ResizeBookmarkPopup { .. }
            | IpcCommand::AddBookmarkHere { .. }
            | IpcCommand::AddBookmarkFolder { .. }
            | IpcCommand::EditBookmarkNode { .. }
            | IpcCommand::DeleteBookmarkNode { .. }
            | IpcCommand::ToggleBookmarkIconOnly { .. }
            | IpcCommand::MoveBookmarkNode { .. }
            | IpcCommand::SortBookmarks { .. }
            | IpcCommand::SetBookmarkBarVisibility { .. }
            | IpcCommand::SetSearchEngine { .. }
            | IpcCommand::JumpTabHistory { .. }
            | IpcCommand::RefreshExtensions
            | IpcCommand::InstallUnpackedExtension
            | IpcCommand::InstallPackedExtension
            | IpcCommand::SetExtensionEnabled { .. }
            | IpcCommand::RemoveExtension { .. }
            | IpcCommand::OpenExtensionPage { .. }
            | IpcCommand::OpenExtensionPopup { .. }
    )
}

/// Strictly limits commands accepted from a floating extension popup WebView.
pub fn is_extension_popup_ipc_command_allowed(cmd: &IpcCommand) -> bool {
    matches!(
        cmd,
        IpcCommand::ResizeExtensionPopup { .. } | IpcCommand::CloseExtensionPopup
    )
}

/// Strictly limits commands accepted from the floating Cookie & Site Permissions HTML popup.
pub fn is_settings_popup_ipc_command_allowed(cmd: &IpcCommand) -> bool {
    matches!(
        cmd,
        IpcCommand::SettingsPopupReady
            | IpcCommand::CloseSettingsPopup
            | IpcCommand::ResizeSettingsPopup { .. }
            | IpcCommand::OpenHistoryTab { .. }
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
            | IpcCommand::ToggleAllowPopupsForSite { .. }
            | IpcCommand::ToggleAllowLocalNetworkForSite { .. }
    )
}

pub fn is_tab_hover_popup_ipc_command_allowed(cmd: &IpcCommand) -> bool {
    matches!(
        cmd,
        IpcCommand::TabHoverPopupReady | IpcCommand::ResizeTabHoverPopup { .. }
    )
}

pub fn is_omnibox_popup_ipc_command_allowed(cmd: &IpcCommand) -> bool {
    matches!(
        cmd,
        IpcCommand::OmniboxPopupReady
            | IpcCommand::ResizeOmniboxPopup { .. }
            | IpcCommand::CloseOmnibox
            | IpcCommand::OmniboxSelect { .. }
            | IpcCommand::OmniboxFill { .. }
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
    validate_page_meta_update_with_options(current_tab_url, reported_url, reported_title, true)
}

pub fn validate_page_meta_update_with_options(
    current_tab_url: &str,
    reported_url: &str,
    reported_title: &str,
    strip_tracking: bool,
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
    let trimmed_reported = reported_url.trim();
    let safe_reported = trimmed_reported.len() <= 4096
        && !trimmed_reported.chars().any(char::is_control);
    let url_opt = if !safe_reported {
        None
    } else if is_http_or_https(trimmed_reported) {
        let cleaned = if strip_tracking {
            clean_tracking_url(trimmed_reported)
        } else {
            trimmed_reported.to_string()
        };
        match (
            url::Url::parse(current_tab_url.trim()),
            url::Url::parse(&cleaned),
        ) {
            (Ok(cur), Ok(rep))
                if cur.scheme() == rep.scheme()
                    && cur.host_str().map(str::to_ascii_lowercase)
                        == rep.host_str().map(str::to_ascii_lowercase)
                    && cur.port_or_known_default() == rep.port_or_known_default()
                    && rep.username().is_empty()
                    && rep.password().is_none() =>
            {
                Some(cleaned)
            }
            _ => None,
        }
    } else if is_file_url(current_tab_url) && is_file_url(trimmed_reported) {
        url::Url::parse(trimmed_reported)
            .ok()
            .filter(|u| {
                u.host_str()
                    .is_none_or(|h| h.is_empty() || h.eq_ignore_ascii_case("localhost"))
            })
            .map(|u| u.to_string())
    } else if is_extension_url(current_tab_url) && is_extension_url(trimmed_reported) {
        let cur_host = url::Url::parse(current_tab_url.trim())
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase));
        let rep_host = url::Url::parse(trimmed_reported)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase));
        if cur_host.is_some() && cur_host == rep_host {
            Some(trimmed_reported.to_string())
        } else {
            None
        }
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
        assert_eq!(
            parse_ipc_command(r#"{"kind":"detach_tab","id":7}"#),
            Some(IpcCommand::DetachTab {
                id: 7,
                grab_offset_x: None,
            })
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"detach_tab","id":7,"grab_offset_x":64.5}"#),
            Some(IpcCommand::DetachTab {
                id: 7,
                grab_offset_x: Some(64.5),
            })
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"drag_tab_window","grab_offset_x":88.0}"#),
            Some(IpcCommand::DragTabWindow {
                grab_offset_x: Some(88.0),
            })
        );
        assert!(is_ipc_command_allowed(
            &IpcCommand::DetachTab {
                id: 7,
                grab_offset_x: None,
            },
            None,
            false
        ));
        assert!(is_ipc_command_allowed(
            &IpcCommand::DragTabWindow {
                grab_offset_x: Some(88.0),
            },
            None,
            false
        ));
        assert!(!is_ipc_command_allowed(
            &IpcCommand::DetachTab {
                id: 7,
                grab_offset_x: None,
            },
            Some(1),
            false
        ));
        assert!(!is_ipc_command_allowed(
            &IpcCommand::DragTabWindow {
                grab_offset_x: None,
            },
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
                action: "new_tab".to_string()
            },
            Some(1),
            false
        ));
        assert!(!is_ipc_command_allowed(
            &IpcCommand::Shortcut {
                action: "open_settings".to_string()
            },
            Some(1),
            false
        ));
        assert!(is_ipc_command_allowed(
            &IpcCommand::Shortcut {
                action: "find_in_page".to_string()
            },
            Some(1),
            false
        ));
        assert!(is_ipc_command_allowed(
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
        assert!(is_ipc_command_allowed(&IpcCommand::ToggleYtNonstop, Some(1), true));
        assert!(is_ipc_command_allowed(&IpcCommand::SetDefaultBrowser, None, false));
        assert!(is_ipc_command_allowed(&IpcCommand::SetDefaultBrowser, Some(1), true));
        assert!(!is_ipc_command_allowed(&IpcCommand::SetDefaultBrowser, Some(1), false));
        assert_eq!(
            parse_ipc_command(r#"{"kind":"find_in_page","query":"rust","forward":false}"#),
            Some(IpcCommand::FindInPage {
                query: "rust".to_string(),
                forward: false,
                step: true,
                close: false,
            })
        );
        assert_eq!(
            parse_ipc_command(
                r#"{"kind":"find_in_page","query":"rust","forward":true,"step":false,"close":false}"#
            ),
            Some(IpcCommand::FindInPage {
                query: "rust".to_string(),
                forward: true,
                step: false,
                close: false,
            })
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"find_in_page","query":"","close":true}"#),
            Some(IpcCommand::FindInPage {
                query: String::new(),
                forward: true,
                step: true,
                close: true,
            })
        );
        assert_eq!(normalize_find_counts(-1, 0), (0, 0));
        assert_eq!(normalize_find_counts(-1, 5), (0, 5));
        assert_eq!(normalize_find_counts(1, 5), (1, 5));
        assert_eq!(normalize_find_counts(9, 5), (5, 5));
        assert_eq!(
            parse_ipc_command(r#"{"kind":"quick_find_tab","input":"rust async"}"#),
            Some(IpcCommand::QuickFindTab {
                input: "rust async".to_string(),
                insert_index: None,
                target_tab_id: None,
            })
        );
        assert_eq!(
            parse_ipc_command(
                r#"{"kind":"quick_find_tab","input":"https://example.com/","insert_index":1,"target_tab_id":7}"#
            ),
            Some(IpcCommand::QuickFindTab {
                input: "https://example.com/".to_string(),
                insert_index: Some(1),
                target_tab_id: Some(7),
            })
        );

        for cmd in [
            IpcCommand::QuickFindTab {
                input: "rust".to_string(),
                insert_index: Some(0),
                target_tab_id: None,
            },
            IpcCommand::NewIncognitoWindow,
            IpcCommand::ReopenClosedTab,
            IpcCommand::FindInPage {
                query: "x".to_string(),
                forward: true,
                step: true,
                close: false,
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
        ] {
            let cmd = parse_ipc_command(raw).unwrap_or_else(|| panic!("expected {raw} to parse"));
            assert!(is_ipc_command_allowed(&cmd, None, false));
            assert!(!is_ipc_command_allowed(&cmd, Some(1), false));
            assert!(!is_ipc_command_allowed(&cmd, Some(1), true));
            assert!(is_popup_ipc_command_allowed(&cmd));
        }
        let bm_vis = parse_ipc_command(r#"{"kind":"set_bookmark_bar_visibility","visibility":"always"}"#).unwrap();
        assert!(is_ipc_command_allowed(&bm_vis, None, false));
        assert!(is_ipc_command_allowed(&bm_vis, Some(1), true));
        assert!(!is_ipc_command_allowed(&bm_vis, Some(1), false));
        assert!(is_popup_ipc_command_allowed(&bm_vis));
        assert!(!is_popup_ipc_command_allowed(&IpcCommand::ClearHistory));
        assert!(!is_popup_ipc_command_allowed(&IpcCommand::SetDefaultBrowser));
        assert!(!is_popup_ipc_command_allowed(&IpcCommand::DeleteAllCookies));
        assert!(!is_popup_ipc_command_allowed(&IpcCommand::PickDownloadsFolder));

        assert_eq!(
            parse_ipc_command(r#"{"kind":"clear_browsing_data"}"#),
            Some(IpcCommand::ClearBrowsingData)
        );
        assert!(is_ipc_command_allowed(&IpcCommand::ClearBrowsingData, None, false));
        assert!(is_ipc_command_allowed(&IpcCommand::ClearBrowsingData, Some(1), true));
        assert!(!is_ipc_command_allowed(&IpcCommand::ClearBrowsingData, Some(1), false));

        for raw in [
            r#"{"kind":"open_settings","site":"github.com"}"#,
            r#"{"kind":"open_history_tab","tab":"cookies","site":"github.com"}"#,
            r#"{"kind":"new_window"}"#,
            r#"{"kind":"bookmark_all_tabs"}"#,
            r#"{"kind":"zoom_in"}"#,
            r#"{"kind":"zoom_out"}"#,
            r#"{"kind":"toggle_fullscreen"}"#,
            r#"{"kind":"print_page"}"#,
            r#"{"kind":"save_page_as"}"#,
            r#"{"kind":"take_screenshot"}"#,
            r#"{"kind":"view_page_source"}"#,
            r#"{"kind":"toggle_devtools"}"#,
            r#"{"kind":"open_find_bar"}"#,
            r#"{"kind":"window_restore"}"#,
            r#"{"kind":"copy_text","text":"https://example.com"}"#,
            r#"{"kind":"translate_page","url":"https://example.com"}"#,
            r#"{"kind":"translate_text_new_tab","text":"xin chao"}"#,
            r#"{"kind":"search_text_new_tab","query":"rust"}"#,
            r#"{"kind":"show_qr_code","url":"https://example.com"}"#,
            r#"{"kind":"exec_page_context_command","command_id":50,"fallback":"inspect"}"#,
        ] {
            let cmd = parse_ipc_command(raw).unwrap_or_else(|| panic!("expected {raw} to parse"));
            assert!(is_ipc_command_allowed(&cmd, None, false));
            assert!(!is_ipc_command_allowed(&cmd, Some(1), false));
            assert!(is_popup_ipc_command_allowed(&cmd));
        }

        for raw in [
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
            r#"{"kind":"toggle_mute_tab","id":4}"#,
            r#"{"kind":"set_tab_volume","id":4,"volume":65}"#,
            r#"{"kind":"reset_all_tab_volumes"}"#,
            r#"{"kind":"toggle_split_view"}"#,
            r#"{"kind":"split_with_tab","id":2}"#,
            r#"{"kind":"close_split_view"}"#,
            r#"{"kind":"set_split_ratio","ratio":0.45}"#,
            r#"{"kind":"create_tab_group","tab_id":1,"name":"Work","color":"blue"}"#,
            r#"{"kind":"set_tab_group","tab_id":2,"group_id":1}"#,
            r#"{"kind":"toggle_tab_group_collapsed","group_id":1}"#,
            r#"{"kind":"update_tab_group","group_id":1,"name":"Dev","color":"teal"}"#,
            r#"{"kind":"ungroup_tabs","group_id":1}"#,
            r#"{"kind":"toggle_vertical_tabs_collapsed"}"#,
            r#"{"kind":"save_pending_credential","username":"alice"}"#,
            r#"{"kind":"dismiss_pending_credential"}"#,
            r#"{"kind":"autofill_credential","id":1}"#,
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
        assert!(!is_ipc_command_allowed(
            &IpcCommand::ToggleMuteTab { id: 4 },
            Some(4),
            false
        ));
        assert!(!is_ipc_command_allowed(
            &IpcCommand::ToggleMuteTab { id: 4 },
            Some(4),
            true
        ));

        for raw in [
            r#"{"kind":"tab_hover_popup_ready"}"#,
            r#"{"kind":"resize_tab_hover_popup","width":264.0,"height":210.0}"#,
        ] {
            let cmd = parse_ipc_command(raw).unwrap_or_else(|| panic!("expected {raw} to parse"));
            assert!(is_tab_hover_popup_ipc_command_allowed(&cmd));
            assert!(!is_omnibox_popup_ipc_command_allowed(&cmd));
            assert!(!is_popup_ipc_command_allowed(&cmd));
            assert!(!is_ipc_command_allowed(&cmd, Some(1), false));
        }

        for raw in [
            r#"{"kind":"omnibox_popup_ready"}"#,
            r#"{"kind":"resize_omnibox_popup","width":520.0,"height":280.0}"#,
            r#"{"kind":"close_omnibox"}"#,
            r#"{"kind":"omnibox_fill","text":"C:\\Users\\","requery":true,"from_selection":false}"#,
            r#"{"kind":"omnibox_select","action":"path","target":"file:///C:/Users/","tab_id":null,"background":false,"explorer_path":"C:\\Users\\"}"#,
        ] {
            let cmd = parse_ipc_command(raw).unwrap_or_else(|| panic!("expected {raw} to parse"));
            assert!(is_omnibox_popup_ipc_command_allowed(&cmd));
            assert!(!is_tab_hover_popup_ipc_command_allowed(&cmd));
            assert!(!is_popup_ipc_command_allowed(&cmd));
            assert!(!is_ipc_command_allowed(&cmd, Some(1), false));
            assert!(!is_ipc_command_allowed(&cmd, Some(1), true));
        }

        for raw in [
            r#"{"kind":"show_tab_hover","tab_id":3,"x":120.0,"y":36.0}"#,
            r#"{"kind":"hide_tab_hover"}"#,
            r#"{"kind":"omnibox_query","query":"rust","x":140.0,"y":72.0,"width":500.0}"#,
            r#"{"kind":"omnibox_key","key":"ArrowDown"}"#,
        ] {
            let cmd = parse_ipc_command(raw).unwrap_or_else(|| panic!("expected {raw} to parse"));
            assert!(is_ipc_command_allowed(&cmd, None, false));
            assert!(!is_ipc_command_allowed(&cmd, Some(1), false));
            assert!(!is_ipc_command_allowed(&cmd, Some(1), true));
            assert!(!is_omnibox_popup_ipc_command_allowed(&cmd));
            assert!(!is_tab_hover_popup_ipc_command_allowed(&cmd));
        }

        for raw in [
            r#"{"kind":"refresh_extensions"}"#,
            r#"{"kind":"install_unpacked_extension"}"#,
            r#"{"kind":"install_packed_extension"}"#,
            r#"{"kind":"set_extension_enabled","id":"abcdefghijklmnopabcdefghijklmnop","enabled":false}"#,
            r#"{"kind":"remove_extension","id":"abcdefghijklmnopabcdefghijklmnop"}"#,
            r#"{"kind":"open_extension_page","url":"chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html"}"#,
            r#"{"kind":"set_accent_color","color":"emerald"}"#,
            r##"{"kind":"set_custom_accent_color","hex":"#ff55aa"}"##,
            r#"{"kind":"set_search_engine","engine":"duck_duck_go"}"#,
            r#"{"kind":"set_restore_session_on_startup","enabled":false}"#,
            r#"{"kind":"set_tab_hover_preview_enabled","enabled":false}"#,
            r#"{"kind":"set_default_zoom_percent","percent":125}"#,
            r#"{"kind":"set_idle_hibernate_minutes","minutes":30}"#,
            r#"{"kind":"set_strip_tracking_params","enabled":false}"#,
            r#"{"kind":"set_fingerprint_protection","mode":"resist"}"#,
            r#"{"kind":"set_theme","theme":"nord"}"#,
            r#"{"kind":"set_toolbar_layout","layout":"centered"}"#,
            r#"{"kind":"set_compact_tabs","enabled":true}"#,
            r#"{"kind":"set_collapse_tabs","enabled":false}"#,
            r#"{"kind":"set_minimal_url","enabled":true}"#,
            r#"{"kind":"set_preferred_language","language":"vi-VN","complete_welcome":true}"#,
            r#"{"kind":"set_shortcut_override","action":"new_tab","combo":"Ctrl+Alt+T"}"#,
            r#"{"kind":"reset_shortcuts"}"#,
            r#"{"kind":"switch_profile","id":"profile_2"}"#,
            r##"{"kind":"create_profile","name":"Work","color_hex":"#818cf8"}"##,
            r#"{"kind":"rename_profile","id":"profile_2","name":"Office"}"#,
            r#"{"kind":"delete_profile","id":"profile_2"}"#,
            r#"{"kind":"sign_in_profile_google","id":"default"}"#,
            r#"{"kind":"unlink_profile_google","id":"default"}"#,
            r#"{"kind":"refresh_filter_lists"}"#,
            r#"{"kind":"toggle_vpn","enabled":true}"#,
            r#"{"kind":"select_vpn_server","id":"warp-local"}"#,
            r#"{"kind":"add_vpn_server","name":"My VPN","country":"CH","protocol":"socks5","host":"127.0.0.1","port":1081,"username":null,"password":null}"#,
            r#"{"kind":"remove_vpn_server","id":"custom-1"}"#,
            r#"{"kind":"set_vpn_kill_switch","enabled":true}"#,
            r#"{"kind":"set_doh_provider","provider":"quad9"}"#,
            r#"{"kind":"set_vpn_bypass_domains","domains":["localhost","*.local"]}"#,
            r#"{"kind":"test_vpn_connection"}"#,
        ] {
            let cmd = parse_ipc_command(raw).unwrap_or_else(|| panic!("expected {raw} to parse"));
            assert!(is_ipc_command_allowed(&cmd, None, false));
            assert!(is_ipc_command_allowed(&cmd, Some(1), true));
            assert!(!is_ipc_command_allowed(&cmd, Some(1), false));
        }

        for raw in [
            r#"{"kind":"toggle_vpn"}"#,
            r#"{"kind":"toggle_vpn","enabled":null}"#,
            r#"{"kind":"select_vpn_server","id":"proton-local"}"#,
            r#"{"kind":"add_vpn_server","name":"My VPN","country":"CH","protocol":"socks5","host":"127.0.0.1","port":1081}"#,
            r#"{"kind":"remove_vpn_server","id":"custom-1"}"#,
            r#"{"kind":"set_vpn_kill_switch","enabled":false}"#,
            r#"{"kind":"set_doh_provider","provider":"quad9"}"#,
            r#"{"kind":"set_doh_provider","provider":"custom","custom_url":"https://dns.example/dns-query"}"#,
            r#"{"kind":"set_vpn_bypass_domains","domains":["localhost","*.local"]}"#,
            r#"{"kind":"test_vpn_connection"}"#,
            r#"{"kind":"quick_connect_vpn"}"#,
            r#"{"kind":"set_net_shield_mode","mode":"ads_trackers_malware"}"#,
            r#"{"kind":"set_vpn_multihop","enabled":true}"#,
            r#"{"kind":"set_vpn_multihop","enabled":true,"entry_server_id":"proton-local"}"#,
            r#"{"kind":"set_vpn_protocol_port","protocol":"auto"}"#,
            r#"{"kind":"set_vpn_protocol_port","protocol":"https","port":8443}"#,
            r#"{"kind":"optimize_vpn_route"}"#,
            r#"{"kind":"optimize_vpn_route","auto_optimize":false}"#,
            r#"{"kind":"discover_vpn_servers"}"#,
            r#"{"kind":"import_vpn_servers","raw":"socks5://127.0.0.1:1080"}"#,
            r#"{"kind":"import_vpn_servers","spec":"http://127.0.0.1:8080"}"#,
        ] {
            let cmd = parse_ipc_command(raw).unwrap_or_else(|| panic!("expected {raw} to parse"));
            assert!(is_ipc_command_allowed(&cmd, None, false));
            assert!(is_ipc_command_allowed(&cmd, Some(1), true));
            assert!(!is_ipc_command_allowed(&cmd, Some(1), false));
            assert!(is_popup_ipc_command_allowed(&cmd));
            assert!(!is_settings_popup_ipc_command_allowed(&cmd));
            assert!(!is_tab_hover_popup_ipc_command_allowed(&cmd));
            assert!(!is_omnibox_popup_ipc_command_allowed(&cmd));
        }

        assert_eq!(
            parse_ipc_command(
                r#"{"kind":"add_vpn_server","name":"S1","country":"US","protocol":"http","host":"1.2.3.4","port":8080}"#
            ),
            Some(IpcCommand::AddVpnServer {
                name: "S1".to_string(),
                country: "US".to_string(),
                protocol: "http".to_string(),
                host: "1.2.3.4".to_string(),
                port: 8080,
                username: None,
                password: None,
            })
        );
        assert_eq!(
            parse_ipc_command(
                r#"{"kind":"set_doh_provider","provider":"custom","custom_url":"https://dns.example/dns-query"}"#
            ),
            Some(IpcCommand::SetDohProvider {
                provider: "custom".to_string(),
                custom_url: Some("https://dns.example/dns-query".to_string()),
            })
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"import_vpn_servers","spec":"socks5://127.0.0.1:9050"}"#),
            Some(IpcCommand::ImportVpnServers {
                raw: "socks5://127.0.0.1:9050".to_string(),
            })
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"set_net_shield_mode","mode":"malware_only"}"#),
            Some(IpcCommand::SetNetShieldMode {
                mode: crate::vpn::NetShieldMode::MalwareOnly,
            })
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"toggle_vpn"}"#),
            Some(IpcCommand::ToggleVpn { enabled: None })
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"set_vpn_protocol_port","protocol":"direct_doh","port":null}"#),
            Some(IpcCommand::SetVpnProtocolPort {
                protocol: crate::vpn::VpnProtocol::DirectDoh,
                port: None,
            })
        );

        let same_ext = validate_page_meta_update(
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/options.html",
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html",
            "Extension Options",
        );
        assert_eq!(
            same_ext,
            (
                Some("Extension Options".to_string()),
                Some("chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html".to_string())
            )
        );
        let cross_ext = validate_page_meta_update(
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/options.html",
            "chrome-extension://zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz/popup.html",
            "Cross",
        );
        assert_eq!(cross_ext, (Some("Cross".to_string()), None));

        for raw in [
            r#"{"kind":"toggle_vertical_tabs"}"#,
            r#"{"kind":"reveal_credential","id":1}"#,
            r#"{"kind":"upsert_credential","id":null,"origin":"https://example.com","username":"a","password":"b"}"#,
            r#"{"kind":"delete_credential","id":1}"#,
        ] {
            let cmd = parse_ipc_command(raw).unwrap_or_else(|| panic!("expected {raw} to parse"));
            assert!(is_ipc_command_allowed(&cmd, None, false));
            assert!(is_ipc_command_allowed(&cmd, Some(1), true));
            assert!(!is_ipc_command_allowed(&cmd, Some(1), false));
        }

        let cred_sub = parse_ipc_command(
            r#"{"kind":"credential_submitted","origin":"https://example.com","username":"u","password":"p"}"#,
        )
        .unwrap();
        assert!(is_ipc_command_allowed(&cred_sub, Some(1), false));
        assert!(!is_popup_ipc_command_allowed(&cred_sub));

        let perm_cmd = parse_ipc_command(
            r#"{"kind":"resolve_permission_prompt","request_id":42,"allow":true,"remember":false}"#,
        )
        .unwrap();
        assert!(is_popup_ipc_command_allowed(&perm_cmd));
        assert!(!is_ipc_command_allowed(&perm_cmd, Some(1), false));
        assert!(!is_ipc_command_allowed(&perm_cmd, Some(1), true));

        let reader_cmd = parse_ipc_command(r#"{"kind":"toggle_reader_mode"}"#).unwrap();
        assert!(is_popup_ipc_command_allowed(&reader_cmd));
        assert!(is_ipc_command_allowed(&reader_cmd, None, false));
        assert!(!is_ipc_command_allowed(&reader_cmd, Some(1), false));

        let dark_cmd = parse_ipc_command(r#"{"kind":"toggle_force_dark_mode"}"#).unwrap();
        assert!(is_popup_ipc_command_allowed(&dark_cmd));
        assert!(is_ipc_command_allowed(&dark_cmd, None, false));
        assert!(is_ipc_command_allowed(&dark_cmd, Some(1), true));
        assert!(!is_ipc_command_allowed(&dark_cmd, Some(1), false));

        for raw in [
            r#"{"kind":"import_bookmarks"}"#,
            r#"{"kind":"export_bookmarks"}"#,
            r#"{"kind":"import_from_browser","source_id":"chrome:Default","import_bookmarks":true,"import_settings":true}"#,
            r#"{"kind":"import_passwords_csv"}"#,
            r#"{"kind":"export_passwords_csv"}"#,
            r#"{"kind":"set_https_only_mode","enabled":true}"#,
            r#"{"kind":"set_block_local_network","enabled":false}"#,
            r#"{"kind":"set_smartscreen_protection","enabled":false}"#,
            r#"{"kind":"set_vpn_sync_timezone","enabled":true}"#,
        ] {
            let cmd = parse_ipc_command(raw).unwrap();
            assert!(is_ipc_command_allowed(&cmd, Some(1), true));
            assert!(!is_ipc_command_allowed(&cmd, Some(1), false));
            assert!(!is_popup_ipc_command_allowed(&cmd));
        }
    }

    #[test]
    fn test_internal_tab_per_page_privilege_scoping_and_page_meta_origin_checks() {
        let reveal = IpcCommand::RevealCredential { id: 1 };
        let toggle_vpn = IpcCommand::ToggleVpn { enabled: Some(true) };
        let install_ext = IpcCommand::InstallPackedExtension;
        let del_cookies = IpcCommand::DeleteAllCookies;
        let clear_dl = IpcCommand::ClearDownloads;
        let nav = IpcCommand::Navigate {
            input: "https://example.com".to_string(),
        };

        assert!(is_internal_tab_url_allowed_for_command(&reveal, SETTINGS_URL));
        assert!(is_internal_tab_url_allowed_for_command(&toggle_vpn, SETTINGS_URL));
        assert!(is_internal_tab_url_allowed_for_command(&install_ext, SETTINGS_URL));
        let imp_browser = IpcCommand::ImportFromBrowser {
            source_id: "chrome:Default".to_string(),
            import_bookmarks: true,
            import_settings: false,
        };
        assert!(is_internal_tab_url_allowed_for_command(&imp_browser, SETTINGS_URL));
        assert!(is_internal_tab_url_allowed_for_command(&imp_browser, WELCOME_URL));
        assert!(!is_internal_tab_url_allowed_for_command(&imp_browser, HISTORY_URL));
        assert!(!is_internal_tab_url_allowed_for_command(&imp_browser, NEWTAB_URL));
        assert!(!is_popup_ipc_command_allowed(&imp_browser));
        assert!(is_internal_tab_url_allowed_for_command(
            &IpcCommand::SetSearchEngine {
                engine: SearchEngine::DuckDuckGo,
            },
            WELCOME_URL
        ));
        assert!(is_internal_tab_url_allowed_for_command(
            &IpcCommand::SetTheme {
                theme: BrowserTheme::Nord,
            },
            WELCOME_URL
        ));
        assert!(is_internal_tab_url_allowed_for_command(
            &IpcCommand::SetDefaultBrowser,
            WELCOME_URL
        ));
        assert!(!is_internal_tab_url_allowed_for_command(&del_cookies, WELCOME_URL));
        assert!(!is_internal_tab_url_allowed_for_command(&toggle_vpn, WELCOME_URL));
        assert!(!is_internal_tab_url_allowed_for_command(&reveal, NEWTAB_URL));
        assert!(!is_internal_tab_url_allowed_for_command(&toggle_vpn, NEWTAB_URL));
        assert!(!is_internal_tab_url_allowed_for_command(&install_ext, HISTORY_URL));
        assert!(!is_internal_tab_url_allowed_for_command(&del_cookies, DOWNLOADS_URL));
        assert!(is_internal_tab_url_allowed_for_command(&del_cookies, HISTORY_URL));
        assert!(is_internal_tab_url_allowed_for_command(&clear_dl, DOWNLOADS_URL));
        assert!(!is_internal_tab_url_allowed_for_command(&clear_dl, BOOKMARKS_URL));
        assert!(is_internal_tab_url_allowed_for_command(&nav, NEWTAB_URL));
        let set_lang = IpcCommand::SetPreferredLanguage {
            language: "vi-VN".to_string(),
            complete_welcome: true,
        };
        assert!(is_internal_tab_url_allowed_for_command(&set_lang, WELCOME_URL));
        assert!(is_internal_tab_url_allowed_for_command(&set_lang, SETTINGS_URL));
        assert!(!is_internal_tab_url_allowed_for_command(&set_lang, NEWTAB_URL));
        assert!(!is_internal_tab_url_allowed_for_command(&set_lang, "https://example.com"));
        assert!(is_internal_tab_url_allowed_for_command(
            &IpcCommand::OpenBackgroundTab {
                url: "https://example.com".to_string(),
                activate: false,
            },
            BOOKMARKS_URL
        ));
        assert!(is_internal_tab_url_allowed_for_command(
            &IpcCommand::OpenBackgroundTab {
                url: "https://example.com".to_string(),
                activate: false,
            },
            NEWTAB_URL
        ));
        assert!(is_internal_tab_url_allowed_for_command(
            &IpcCommand::OpenBackgroundTab {
                url: "https://example.com".to_string(),
                activate: false,
            },
            HISTORY_URL
        ));
        assert!(is_internal_tab_url_allowed_for_command(
            &IpcCommand::OpenBackgroundTab {
                url: "https://example.com".to_string(),
                activate: false,
            },
            DOWNLOADS_URL
        ));
        assert!(is_internal_tab_url_allowed_for_command(
            &IpcCommand::CopyText {
                text: "https://example.com".to_string()
            },
            DOWNLOADS_URL
        ));
        assert!(is_settings_popup_ipc_command_allowed(
            &IpcCommand::ToggleAllowPopupsForSite {
                host: "example.com".to_string()
            }
        ));
        let toggle_recent = IpcCommand::SetShowNewtabRecentTabs { enabled: false };
        assert!(is_internal_tab_url_allowed_for_command(&toggle_recent, NEWTAB_URL));
        assert!(is_internal_tab_url_allowed_for_command(&toggle_recent, SETTINGS_URL));
        assert!(!is_internal_tab_url_allowed_for_command(&toggle_recent, DOWNLOADS_URL));
        assert!(is_internal_tab_url_allowed_for_command(
            &IpcCommand::PickNewtabBackground,
            NEWTAB_URL
        ));
        assert!(is_internal_tab_url_allowed_for_command(
            &IpcCommand::ClearNewtabBackground,
            NEWTAB_URL
        ));
        assert!(is_internal_tab_url_allowed_for_command(
            &IpcCommand::UpdateNewtabConfig {
                config: crate::storage::NewTabConfig::default()
            },
            NEWTAB_URL
        ));
        assert!(is_internal_tab_url_allowed_for_command(
            &IpcCommand::RemoveRecentTab {
                url: "https://example.com/".to_string()
            },
            NEWTAB_URL
        ));
        assert!(!is_internal_tab_url_allowed_for_command(
            &IpcCommand::PickNewtabBackground,
            DOWNLOADS_URL
        ));
        assert!(!is_internal_tab_url_allowed_for_command(
            &IpcCommand::UpdateNewtabConfig {
                config: crate::storage::NewTabConfig::default()
            },
            HISTORY_URL
        ));

        // Reject scheme/port/userinfo spoofing and remote UNC file:// URLs in PageMeta
        assert_eq!(
            validate_page_meta_update("http://example.com/a", "https://example.com/b", "Title"),
            (Some("Title".to_string()), None)
        );
        assert_eq!(
            validate_page_meta_update(
                "https://example.com/a",
                "https://example.com:8443/b",
                "Title"
            ),
            (Some("Title".to_string()), None)
        );
        assert_eq!(
            validate_page_meta_update(
                "https://bank.com/login",
                "https://google.com@bank.com/login",
                "Title"
            ),
            (Some("Title".to_string()), None)
        );
        assert_eq!(
            validate_page_meta_update(
                "file:///C:/docs/index.html",
                "file://evil-server/share/payload.html",
                "Doc"
            ),
            (Some("Doc".to_string()), None)
        );
        assert_eq!(
            validate_page_meta_update(
                "file:///C:/docs/index.html",
                "file:///C:/docs/other.html",
                "Doc"
            ),
            (
                Some("Doc".to_string()),
                Some("file:///C:/docs/other.html".to_string())
            )
        );
        assert!(is_popup_ipc_command_allowed(&IpcCommand::RefreshExtensions));
        assert!(is_popup_ipc_command_allowed(
            &IpcCommand::SetExtensionEnabled {
                id: "ext-1".to_string(),
                enabled: true,
            }
        ));
        assert!(is_popup_ipc_command_allowed(
            &IpcCommand::OpenExtensionPage {
                url: "chrome-extension://ext-1/popup.html".to_string(),
            }
        ));
        let open_ext_popup = parse_ipc_command(
            r#"{"kind":"open_extension_popup","url":"chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html"}"#,
        )
        .expect("parse open_extension_popup");
        assert_eq!(
            open_ext_popup,
            IpcCommand::OpenExtensionPopup {
                url: "chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html".to_string(),
            }
        );
        assert!(is_popup_ipc_command_allowed(&open_ext_popup));
        assert!(!is_ipc_command_allowed(&open_ext_popup, Some(1), false));
        assert!(!is_extension_popup_ipc_command_allowed(&open_ext_popup));

        let resize_ext_popup =
            parse_ipc_command(r#"{"kind":"resize_extension_popup","width":380,"height":520}"#)
                .expect("parse resize_extension_popup");
        assert_eq!(
            resize_ext_popup,
            IpcCommand::ResizeExtensionPopup {
                width: 380.0,
                height: 520.0,
            }
        );
        assert!(is_extension_popup_ipc_command_allowed(&resize_ext_popup));

        let close_ext_popup = parse_ipc_command(r#"{"kind":"close_extension_popup"}"#)
            .expect("parse close_extension_popup");
        assert_eq!(close_ext_popup, IpcCommand::CloseExtensionPopup);
        assert!(is_extension_popup_ipc_command_allowed(&close_ext_popup));

        assert!(!is_extension_popup_ipc_command_allowed(
            &IpcCommand::OpenSettings { site: None }
        ));
        assert!(!is_extension_popup_ipc_command_allowed(
            &IpcCommand::Navigate {
                input: "https://example.com".to_string(),
            }
        ));
        assert!(is_settings_popup_ipc_command_allowed(
            &IpcCommand::ToggleAllowLocalNetworkForSite {
                host: "coding.uet.edu.vn".to_string(),
            }
        ));
        let select_region =
            parse_ipc_command(r#"{"kind":"select_vpn_region","country":"SG"}"#)
                .expect("parse select_vpn_region");
        assert_eq!(
            select_region,
            IpcCommand::SelectVpnRegion {
                country: "SG".to_string(),
            }
        );
        assert!(is_popup_ipc_command_allowed(&select_region));
        assert!(!is_ipc_command_allowed(&select_region, Some(1), false));
        assert!(is_ipc_command_allowed(&select_region, Some(1), true));
        assert!(is_internal_tab_url_allowed_for_command(&select_region, SETTINGS_URL));
        assert!(!is_internal_tab_url_allowed_for_command(&select_region, NEWTAB_URL));
        assert!(!is_extension_popup_ipc_command_allowed(&select_region));
        // Both internal-tab IPC gates must permit OpenBackgroundTab and CopyText on eligible pages
        let bg_cmd = IpcCommand::OpenBackgroundTab {
            url: "https://example.com/".to_string(),
            activate: false,
        };
        assert_eq!(
            parse_ipc_command(r#"{"kind":"open_background_tab","url":"https://example.com","activate":true}"#),
            Some(IpcCommand::OpenBackgroundTab {
                url: "https://example.com".to_string(),
                activate: true,
            })
        );
        assert_eq!(
            parse_ipc_command(r#"{"kind":"open_background_tab","url":"https://example.com"}"#),
            Some(IpcCommand::OpenBackgroundTab {
                url: "https://example.com".to_string(),
                activate: false,
            })
        );
        assert!(is_ipc_command_allowed(&bg_cmd, Some(1), true));
        assert!(is_internal_tab_url_allowed_for_command(&bg_cmd, NEWTAB_URL));
        assert!(is_internal_tab_url_allowed_for_command(&bg_cmd, HISTORY_URL));
        assert!(is_internal_tab_url_allowed_for_command(&bg_cmd, DOWNLOADS_URL));
        assert!(is_internal_tab_url_allowed_for_command(
            &IpcCommand::SetSearchEngine {
                engine: SearchEngine::Brave,
            },
            NEWTAB_URL
        ));
        let copy_cmd = IpcCommand::CopyText {
            text: "secret".to_string(),
        };
        assert!(is_ipc_command_allowed(&copy_cmd, Some(1), true));
        assert!(is_internal_tab_url_allowed_for_command(&copy_cmd, DOWNLOADS_URL));
        assert!(is_internal_tab_url_allowed_for_command(&copy_cmd, SETTINGS_URL));
        assert!(!is_internal_tab_url_allowed_for_command(&copy_cmd, NEWTAB_URL));
        // Trusted IPC limit permits >16 KB UpdateNewtabConfig payloads while default 16 KB rejects them
        let big_notes = "a".repeat(20_000);
        let big_json = format!(
            r#"{{"kind":"update_newtab_config","config":{{"notes_text":"{big_notes}"}}}}"#
        );
        assert!(parse_ipc_command(&big_json).is_none());
        assert!(parse_ipc_command_with_limit(&big_json, MAX_TRUSTED_IPC_BYTES).is_some());

        // New IPC commands parse cleanly and are strictly rejected from external web tabs
        for raw in [
            r#"{"kind":"check_for_update"}"#,
            r#"{"kind":"restart_to_update"}"#,
            r#"{"kind":"set_auto_update_on_exit","enabled":true}"#,
            r#"{"kind":"select_newtab_background","filename":"bg.png"}"#,
            r#"{"kind":"delete_newtab_background","filename":"bg.png"}"#,
            r#"{"kind":"jump_tab_history","direction":"back","steps":1}"#,
            r#"{"kind":"sync_vpn_regions"}"#,
            r#"{"kind":"toggle_allow_local_network_for_site","host":"coding.uet.edu.vn"}"#,
        ] {
            let cmd = parse_ipc_command(raw).unwrap_or_else(|| panic!("failed to parse {raw}"));
            assert!(
                !is_ipc_command_allowed(&cmd, Some(1), false),
                "external tab must not be allowed to invoke {raw}"
            );
        }

        let set_eng = IpcCommand::SetSearchEngine {
            engine: SearchEngine::DuckDuckGo,
        };
        assert!(is_popup_ipc_command_allowed(&set_eng));
        let show_menu_raw = r#"{"kind":"show_bookmark_popup","mode":"search_engine_menu","target_id":null,"parent_folder_id":null,"x":12,"y":34,"anchor_height":24}"#;
        let show_menu = parse_ipc_command(show_menu_raw).expect("parse search_engine_menu popup");
        assert!(matches!(
            show_menu,
            IpcCommand::ShowBookmarkPopup { ref mode, .. } if mode == "search_engine_menu"
        ));
        assert!(!is_ipc_command_allowed(&show_menu, Some(1), false));

        let stop_cmd = parse_ipc_command(r#"{"kind":"stop_loading"}"#).expect("parse stop_loading");
        assert!(matches!(stop_cmd, IpcCommand::StopLoading));
        assert!(is_popup_ipc_command_allowed(&stop_cmd));
        assert!(is_ipc_command_allowed(&stop_cmd, None, false));
        assert!(!is_ipc_command_allowed(&stop_cmd, Some(1), false));

        // Direct checks for check_source_internal, bookmarks gate, and strip_tracking=false opt-out
        assert!(check_source_internal(Some(SETTINGS_URL)));
        assert!(check_source_internal(Some(BOOKMARKS_URL)));
        assert!(!check_source_internal(Some("about:blank")));
        assert!(!check_source_internal(Some("https://example.com/")));
        assert!(!check_source_internal(None));

        let export_pw = parse_ipc_command(r#"{"kind":"export_passwords_csv"}"#).unwrap();
        let reveal_pw = parse_ipc_command(r#"{"kind":"reveal_credential","id":1}"#).unwrap();
        let del_cookies = parse_ipc_command(r#"{"kind":"delete_all_cookies"}"#).unwrap();
        for priv_cmd in [&export_pw, &reveal_pw, &del_cookies] {
            assert!(!is_ipc_command_allowed(priv_cmd, Some(1), false));
            assert!(!is_bookmarks_tab_ipc_allowed(priv_cmd));
            assert!(!is_internal_tab_url_allowed_for_command(priv_cmd, NEWTAB_URL));
        }
        assert_eq!(
            validate_page_meta_update_with_options(
                "https://shop.example/item",
                "https://shop.example/item?utm_source=partner",
                "Item",
                false
            )
            .1
            .as_deref(),
            Some("https://shop.example/item?utm_source=partner")
        );
    }
}
