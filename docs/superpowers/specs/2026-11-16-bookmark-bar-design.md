# Bookmark Bar & Context Menu Redesign

## 1. Intent & Why

Upgrade TPT Browser's minimal bookmark bar into a larger, visual, Edge-inspired bookmark bar where users can see website icons alongside bookmark names, organize links into directories (folders) with drag-and-drop, middle-click to open bookmarks in new tabs, and right-click for quick actions (opening in new tabs/windows/incognito, editing names/URLs, toggling icon-only chips, deleting, adding folders, and toggling bar visibility with visible keyboard shortcuts).

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- Increase bookmark bar height from `22px` to **`32px`** (`CHROME_HEIGHT` `96px` -> `106px`, `CHROME_COMPACT_HEIGHT` stays `74px`) with `24px`-tall pill chips, `14x14` site favicons, and `12px` labels.
- Support **bookmark directories (folders)** that hold multiple bookmarks and open in a dropdown list when clicked.
- Support **drag-and-drop organization**: reorder items along the bookmark bar, drop bar bookmarks onto a folder chip to move them inside, and reorder bookmarks inside an open folder dropdown (plus move bookmarks out to the bar via menu action).
- Capture and cache **PNG site favicons** (`data:image/png;base64,...`) when bookmarking or visiting bookmarked pages, falling back cleanly to a globe SVG icon until captured.
- Support **middle-click** on any bookmark chip (on the bar or inside a folder dropdown) to open it in a new background tab, and middle-click on a folder chip to open all of its bookmarks in background tabs.
- Render a dark rounded **right-click context menu** matching the Edge-style visual layout with crisp icons and right-aligned keyboard shortcuts (`Ctrl+D`, `Ctrl+Shift+B`), tailored to the clicked target (bookmark link, folder, or empty bar area), including:
  - `Open in new tab`
  - `Open in new window` (normal non-Incognito window)
  - `Open in Incognito window`
  - `Edit` (rename bookmark/folder and edit bookmark URL)
  - `Show icon only` (per-bookmark toggle)
  - `Delete`
  - `Add this page to bookmarks` (`Ctrl+D`)
  - `Add folder`
  - `Show bookmarks bar` (`Ctrl+Shift+B` submenu: `Always`, `Only on new tabs`, `Never`; defaulting to **`Always`**)

### Non-Goals
- Clipboard bookmark operations (`Cut`, `Copy`, `Paste`).
- `Show tab groups` and a dedicated `Manage favorites` full-page UI.
- Arbitrarily deep nested subfolders inside folders (folders hold bookmarks directly; folders live on the bar).

### Anti-Goals
- Do not allow HTML menus or folder dropdowns inside `chrome.html` to clip at the `CHROME_HEIGHT` boundary.
- Do not hide or blank the live webpage (`content_webview`) underneath while a menu or folder dropdown is open.
- Do not allow external web content tabs to invoke any bookmark mutation, new-window, or popup IPC command.
- Do not lose or corrupt existing users' flat `{ title, url }` bookmarks in `state.json` on upgrade.

## 3. Architecture & Constraints

TPT Browser splits each window into two sibling child WebViews inside the parent `tao::Window`: `chrome_webview` (`0..CHROME_HEIGHT`) and `content_webview` (`CHROME_HEIGHT..height`) with `WS_CLIPCHILDREN` enabled on the parent HWND (`src/win32.rs`).

### Selected Approach: Owned Floating HTML Popup Window
Each `BrowserController` owns one lightweight, borderless, transparent, skip-taskbar `tao::Window` + `WebView` (`with_owner_window(main_hwnd)`) sharing the controller's `WebContext`. It stays hidden until opened and closes automatically on blur (`Focused(false)`), `Escape`, action selection, or clicking a second time on the same folder chip.

Why this approach fits:
- **Zero clipping or blanking:** Because an owned top-level popup window sits above child WebViews in Win32 Z-order, the webpage beneath stays live and unclipped.
- **Screenshot fidelity & interaction:** `src/ui/bookmark_popup.html` renders the dark rounded card, SVG icons, right-aligned `Ctrl+D` / `Ctrl+Shift+B` shortcuts, hover submenu (`Always` / `Only on new tabs` / `Never`), folder item list with favicons, middle-click inside folders, right-click inside folders, and inline `Edit` / `Add folder` forms.
- **Strict IPC boundary:** Messages from the popup `WebView` arrive tagged with a dedicated trusted source (`ChromeOrBookmarkPopup`), separate from `Some(tab_id)`. External web pages remain sandboxed to `PageMeta`, `OpenBackgroundTab`, and `SetFullscreen`.

### Constraints
- All Rust/Win32 changes remain compatible with `Cargo.toml` dependencies (`tao 0.37`, `wry 0.57`, `webview2-com 0.39`, `serde`, `serde_json`, `url`, `windows 0.62`) without adding new crates.
- All icons remain inline SVGs (no Unicode emojis in Chrome/Popup HTML templates, enforced by template tests).
- Existing `Bookmark` public unit-test expectations in `src/storage.rs` stay satisfied or migrated cleanly with backwards-compatible serde tests.

## 4. Detailed Design

### 4.1 Persistent Data Model (`src/storage.rs`)
Replace flat `bookmarks: Vec<Bookmark>` storage semantics while keeping full JSON migration from existing `state.json` files:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BookmarkBarVisibility {
    #[default]
    Always,
    OnlyOnNewTabs,
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BookmarkNode {
    Link {
        #[serde(default)]
        id: u64,
        title: String,
        url: String,
        #[serde(default)]
        favicon_data_url: Option<String>,
        #[serde(default)]
        icon_only: bool,
    },
    Folder {
        #[serde(default)]
        id: u64,
        title: String,
        #[serde(default)]
        children: Vec<BookmarkNode>,
    },
}
```

- **Legacy deserialization:** A custom `deserialize_bookmarks` helper accepts either the new tagged `BookmarkNode` format (`"kind": "link"` / `"kind": "folder"`) or legacy untagged `{"title": "...", "url": "..."}` objects, converting legacy entries into `BookmarkNode::Link` (`favicon_data_url: None`, `icon_only: false`).
- **Validation & ID normalization (`normalize_bookmarks`):**
  - Runs on `BrowserState::load_from`: drops invalid URLs (`!is_http_or_https`), keeps only `Link` nodes inside `Folder::children` (flattening/ignoring invalid child folders), sanitizes `favicon_data_url` (must start with `"data:image/png;base64,"` and be `<= 24_576` bytes), and assigns unique monotonic non-zero `u64` IDs to every node whose `id == 0` or collides.
- **State operations on `BrowserState`:**
  - `is_bookmarked(&self, url: &str) -> bool`: recursively searches root links and folder children.
  - `toggle_bookmark(&mut self, title: &str, url: &str) -> bool` & `toggle_bookmark_with_icon(&mut self, title: &str, url: &str, favicon_data_url: Option<&str>) -> bool`: if `url` exists anywhere (root or inside a folder), removes the matching node(s) and returns `false`; otherwise appends a new `BookmarkNode::Link` with unique `id` to root and returns `true`.
  - `add_bookmark_in_folder(&mut self, title: &str, url: &str, favicon_data_url: Option<&str>, folder_id: Option<u64>) -> bool`: used by `AddBookmarkHere` when `!self.is_bookmarked(url)` — adds the link into `folder_id` (or root bar if `None`) and returns `true`; if `self.is_bookmarked(url)` is already true, returns `false` without creating duplicates (`*(Author call: when `active_bookmarked` is true, the context menu item reads `Remove bookmark (Ctrl+D)` and removes the active URL rather than creating duplicate entries across folders.)*`).
  - `update_bookmark_favicon(&mut self, url: &str, favicon_data_url: &str) -> bool`: updates matching bookmark nodes whose favicon differs (only validated PNG data URLs), returning `true` when changed.
  - `add_folder(&mut self, title: &str) -> u64`: creates a new `BookmarkNode::Folder` on the bar (fallback title `"New folder"`, trimmed max 80 chars).
  - `edit_bookmark_node(&mut self, id: u64, title: &str, url: Option<&str>) -> bool`: renames a link or folder; for links, validates and cleans/updates `url` if provided (`is_http_or_https`).
  - `toggle_bookmark_icon_only(&mut self, id: u64) -> bool`: flips `icon_only` on a link node anywhere in the tree.
  - `delete_bookmark_node(&mut self, id: u64) -> bool`: deletes a root link, folder (and its children), or child link inside a folder.
  - `move_bookmark_node(&mut self, id: u64, target_folder_id: Option<u64>, to_index: Option<usize>) -> bool`:
    - Moves/reorders `id` across root (`target_folder_id: None`) or into a folder (`target_folder_id: Some(fid)`), clamping `to_index` cleanly and refusing to move a folder inside another folder (`id == fid` or moving a `Folder` into `Some(_)` returns `false`).
  - `set_bookmark_bar_visibility(&mut self, vis: BookmarkBarVisibility) -> bool` and `toggle_bookmark_bar_visibility(&mut self) -> BookmarkBarVisibility` (`Always` <-> `Never` when currently `Always`/`Never`, or `OnlyOnNewTabs` -> `Always`).

### 4.2 Keyboard Shortcuts (`src/shortcuts.rs`)
- Add `0x42 if shift => Some("toggle_bookmarks_bar")` for **`Ctrl+Shift+B`** inside the `ctrl && !alt` branch.
- Existing `0x44 => Some("toggle_bookmark")` (`Ctrl+D`) remains unchanged.

### 4.3 IPC Contract (`src/ipc.rs`)
Add privileged commands (allowed ONLY from Chrome `None` and the trusted Popup source, never from regular content tabs, except `Navigate` already allowed in internal tabs):
- `OpenBookmarkNewTab { url: String, #[serde(default)] activate: bool }`
- `OpenBookmarkNewWindow { url: String, #[serde(default)] incognito: bool }`
- `OpenAllFolderNewTabs { folder_id: u64 }`
- `ShowBookmarkPopup { mode: String, #[serde(default)] target_id: Option<u64>, #[serde(default)] parent_folder_id: Option<u64>, x: f64, y: f64, #[serde(default)] anchor_height: f64 }` (where `mode` is `"context"` | `"folder"` | `"edit"` | `"add_folder"`)
- `CloseBookmarkPopup`
- `ResizeBookmarkPopup { width: f64, height: f64 }`
- `AddBookmarkHere { #[serde(default)] folder_id: Option<u64> }` (adds current active tab to root bar or specified folder)
- `AddBookmarkFolder { title: String }`
- `EditBookmarkNode { id: u64, title: String, #[serde(default)] url: Option<String> }`
- `DeleteBookmarkNode { id: u64 }`
- `ToggleBookmarkIconOnly { id: u64 }`
- `MoveBookmarkNode { id: u64, #[serde(default)] target_folder_id: Option<u64>, #[serde(default)] to_index: Option<usize> }`
- `SetBookmarkBarVisibility { visibility: BookmarkBarVisibility }`

### 4.4 UI Payload & Bar Rendering (`src/ui/mod.rs`, `src/ui/chrome.html`)
- Extend `UiSyncPayload`:
  - `pub bookmarks: Vec<BookmarkNode>`
  - `pub bookmark_bar_visibility: BookmarkBarVisibility`
  - `pub active_is_http: bool` (so "Add this page to bookmarks" can show enabled/disabled state when on `velo://newtab`, `velo://history`, etc.)
- Update `CHROME_HEIGHT = 106.0` (`36px` title-tab-bar + `38px` toolbar + `32px` bookmarks-bar), `CHROME_COMPACT_HEIGHT = 74.0`.
- Update `chrome.html` `.bookmarks-bar`:
  - `height: 32px`, `padding: 0 10px`, `gap: 6px`, horizontal scroll preserved.
  - Render each root `BookmarkNode`:
    - **Link**: `<button class="bm-item" data-bm-id="..." data-bm-kind="link">` containing `14x14` `<img class="bm-favicon">` (falling back to `#icon-globe` SVG on missing/error) + `<span class="bm-title">`, or `.icon-only` class hiding `.bm-title`.
    - **Folder**: `<button class="bm-item bm-folder" data-bm-id="..." data-bm-kind="folder">` containing `#icon-folder` SVG + `<span class="bm-title">`.
  - **Mouse interactions on `#bookmarks-bar`**:
    - Left-click link -> `navigate`.
    - Left-click folder -> `show_bookmark_popup` (`mode: "folder"`, anchored under folder button's `left` and `bottom` = `CHROME_HEIGHT`); clicking the same already-open folder toggles it closed.
    - Middle-click (`auxclick` button `1` / `pointerdown` button `1` preventing autoscroll): link -> `open_bookmark_new_tab { url, activate: false }`; folder -> `open_all_folder_new_tabs { folder_id }`.
    - Right-click (`contextmenu`): `e.preventDefault()`, identifies clicked item/folder (or bar background if `target_id: null`) and sends `show_bookmark_popup { mode: "context", target_id, x, y }`.
    - Pointer drag-and-drop (`> 5px` horizontal/vertical move from `pointerdown` on button `0`):
      - Renders vertical insertion marker between bar items when reordering; if dragging a `link` over the middle 60% of a `folder` chip, highlights `.bm-folder.drop-target` instead of insertion bar and sends `move_bookmark_node { id, target_folder_id: folderId, to_index: null }` on drop.
      - Suppresses click navigation when a drag completed.

### 4.5 Floating Popup Window (`src/ui/bookmark_popup.html`, `src/main.rs`)
- **Popup window lifecycle (`BookmarkPopupHost`)**:
  - Lazy-initialized (or created once per `BrowserController`) borderless transparent `tao::Window` with `with_owner_window(main_hwnd)`, `with_skip_taskbar(true)`, `with_decorations(false)`, `with_resizable(false)`, `with_visible(false)`, `with_transparent(true)` and child/hosted `WebView` with `with_transparent(true)` and `with_background_color((0, 0, 0, 0))` sharing `&mut web_context`.
  - Positioned in logical/physical coordinates relative to main `Window::inner_position()` / `chrome_webview` bounds, clamped within the active monitor's work area (`win32::clamp_popup_rect` or monitor work-area query) so menus never extend off-screen.
  - Auto-hidden when: popup receives `WindowEvent::Focused(false)`, popup receives `CloseRequested`, `Escape` is pressed, user clicks inside an empty transparent gutter, main window moves/resizes/minimizes/closes, or an action triggers closing.
  - Supports **Incognito windows**: bookmark bar reads/writes the shared persistent `state` (with write lock + `save()`), syncing all open `BrowserController` windows after every bookmark mutation.
- **Popup modes in `src/ui/bookmark_popup.html`**:
  - **`context` mode**: Dark rounded menu card (`border-radius: 10px`, `#232429`, `1px solid rgba(255,255,255,0.12)`, shadow) matching the screenshot:
    - SVG icon column (`16px`) + label + right-aligned shortcut hint (`Ctrl+D`, `Ctrl+Shift+B`) or `▶` submenu chevron.
    - For a **link**: `Open in new tab`, `Open in new window`, `Open in Incognito window` | `Edit`, `Show icon only`, `Move out to bar` (only when `parent_folder_id` is present), `Delete` | `Add this page to bookmarks` / `Remove bookmark` (`Ctrl+D`), `Add folder` | `Show bookmarks bar` (`Ctrl+Shift+B` ▶). *(Author call: `Open in new window` and `Open in Incognito window` are offered for individual links; folders offer `Open all in new tabs`.)*
    - For a **folder**: `Open all in new tabs` (disabled when empty) | `Edit` (rename), `Delete` | `Add this page to bookmarks` / `Remove bookmark` (`Ctrl+D`), `Add folder` | `Show bookmarks bar` (`Ctrl+Shift+B` ▶).
    - For **empty bar space**: `Add this page to bookmarks` / `Remove bookmark` (`Ctrl+D`), `Add folder` | `Show bookmarks bar` (`Ctrl+Shift+B` ▶).
    - `Add this page to bookmarks` is disabled (`aria-disabled="true"`) when `!active_is_http` (e.g. `velo://newtab`).
    - Hovering `Show bookmarks bar` expands/shows the inline-positioned submenu (`Always`, `Only on new tabs`, `Never` with checkmark on active mode) and notifies Rust (`resize_bookmark_popup`) so transparent window bounds expand cleanly without clipping.
    - Clicking `Edit` or `Add folder` transitions smoothly within the same popup to `edit` / `add_folder` mode (no separate OS modal!).
  - **`folder` mode**: Displays folder header + scrollable list of contained bookmarks (`14x14` favicon + title), empty state hint `"Folder is empty — drag bookmarks here"` when empty, left-click to navigate active tab + close, middle-click to open in new tab, right-click to switch popup into `context` mode for that child bookmark (including `"Move out to bar"` when `parent_folder_id` is present), and vertical pointer-drag reordering within the folder (`move_bookmark_node`).
  - **`edit` / `add_folder` mode**: Clean dark form with Title input (autofocused + selected), URL input (shown only when editing a link), and `Save` / `Cancel` buttons (`Enter` submits, `Escape` closes).

### 4.6 Multi-Window & Focus Refresh (`src/main.rs`)
- Add `UserEvent::OpenNewWindow(Option<String>)` and `UserEvent::OpenIncognitoWindowWithUrl(Option<String>)` (while preserving `UserEvent::OpenIncognitoWindow` or unifying to `Option<String>`).
- Clicking `Open in new window` / `Open in Incognito window` opens a new window initialized with that single bookmark URL (`restored_tabs = &[]`, `initial_url = Some(&url)`), preserving session state in normal windows until closed carefully (wait: in `prepare_exit`, only the **last** closing non-incognito window overwrites `saved_tabs`, or secondary windows update normally — let's check existing behavior cleanly!).
- On `FaviconChanged`, normal (non-Incognito) windows cache PNG data URLs back onto any bookmark matching that tab's URL (when different) so icons persist across sessions; **Incognito windows skip automatic `FaviconChanged` disk writes** (`self.is_incognito`) to avoid leaking Incognito browsing activity to `state.json`, only saving a tab's icon when the user explicitly adds a bookmark. *(Author call.)*
- Explicit user-triggered bookmark mutations (clicking bookmark star, `Ctrl+D`, context-menu add/edit/delete/move/icon-only, or bar visibility toggle) explicitly write to shared `state`, save `state.json`, and sync all open windows (`controllers`), even when triggered from an Incognito window.

## 5. What Is Left to the Builder / Verification Plan
- Exact pixel polish inside `CHROME_HEIGHT = 106.0` and `bookmark_popup.html` shadows/padding (within the `32px` bar and rounded dark card specs above).
- Multi-window close handling refinement so opening one bookmark in a new normal window doesn't clobber multi-tab saved session unexpectedly.
- Full Rust unit test coverage for `storage.rs` migration/folder/move/visibility CRUD, `shortcuts.rs` (`Ctrl+Shift+B`), `ipc.rs` privilege boundaries, `ui/mod.rs` template/payload assertions, `cargo test --release`, and `cargo build --release`.
