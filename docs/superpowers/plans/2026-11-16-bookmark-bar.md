# Bookmark Bar & Right-Click Context Menu Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Upgrade TPT Browser's bookmark bar to a larger `32px` favicon-and-folder bar with drag-and-drop organization, middle-click open-in-new-tab, multi-window opening, and a dark rounded floating context menu with right-aligned keyboard shortcuts (`Ctrl+D`, `Ctrl+Shift+B`).

**Architecture:** Hierarchical `BookmarkNode` storage (`Link` | `Folder`) and `BookmarkBarVisibility` (`Always` default, `OnlyOnNewTabs`, `Never`) live in `src/storage.rs` with backward-compatible deserialization from legacy `{ title, url }` bookmarks. `src/ui/chrome.html` renders the `32px` bar with pointer drag-and-drop and communicates over strict IPC (`src/ipc.rs`), while each window lazily creates one owned, borderless, transparent `tao::Window` + `WebView` hosting `src/ui/bookmark_popup.html` for context menus, submenus, folder dropdowns, and inline Edit/Add Folder forms without clipping or blanking page content.

**Tech Stack:** Rust 2021, `tao 0.37` (`WindowBuilderExtWindows`), `wry 0.57`, `webview2-com 0.39`, `windows 0.62`, `serde` / `serde_json`, Vanilla HTML/CSS/JS + inline SVG.

**Spec:** [2026-11-16-bookmark-bar-design.md](file:///c:/Users/viett/Downloads/brow/docs/superpowers/specs/2026-11-16-bookmark-bar-design.md)

## Global Constraints

- Do not add new Cargo dependencies (`Cargo.toml` stays unchanged).
- `CHROME_HEIGHT = 106.0` (`32px` bookmark bar), `CHROME_COMPACT_HEIGHT = 74.0`.
- Bookmark folders live on the root bar and hold only `Link` items (`move_bookmark_node` refuses moving a `Folder` inside another `Folder`).
- Only validated HTTP/HTTPS URLs (`is_http_or_https`) and sanitized PNG data URLs (`data:image/png;base64,`, `<= 24_576` bytes) are stored in bookmarks.
- Incognito passive `FaviconChanged` events never write to persistent `state.json`; explicit user bookmark actions from Incognito windows do persist to shared bookmarks and sync all windows.
- External content tabs remain strictly blocked from bookmark/popup/new-window IPC commands (`is_ipc_command_allowed` / `is_popup_ipc_command_allowed`).
- All HTML UI templates use inline SVGs only (no Unicode emojis in `chrome.html` or `bookmark_popup.html`).

## Review Focus

- Legacy `{ title, url }` bookmarks in an existing user `state.json` (plus non-HTTP URLs or oversized/non-PNG favicons) must deserialize cleanly, preserve order, and get unique non-zero IDs.
- Moving or deleting a bookmark inside a folder must never corrupt sibling order, lose items on clamped out-of-bounds indices, or allow dropping a folder inside a folder.
- Dragging a bookmark over a folder chip vs between bar chips must not accidentally trigger navigation (`click`) on mouse release.
- Popup coordinates opened near the right/bottom edge of a monitor or near DPI scaling boundaries must clamp inside the active monitor's work area (`rc_work`).
- Closing a newly spawned secondary normal window (`Open in new window`) must not overwrite the primary window's `saved_tabs` session.

---

### Task 1: Hierarchical Bookmark Storage, Legacy Migration, Favicons & Visibility

**Files:**
- Modify: `src/storage.rs:43-246`, `src/storage.rs:528-563`, `src/storage.rs:640-675`

**Interfaces:**
- Produces in `crate::storage`:
  - `pub enum BookmarkBarVisibility { Always, OnlyOnNewTabs, Never }`
  - `pub enum BookmarkNode { Link { id: u64, title: String, url: String, favicon_data_url: Option<String>, icon_only: bool }, Folder { id: u64, title: String, children: Vec<BookmarkNode> } }`
  - `BrowserState`: `bookmarks: Vec<BookmarkNode>`, `bookmark_bar_visibility: BookmarkBarVisibility`
  - Methods on `BrowserState`: `is_bookmarked`, `toggle_bookmark`, `toggle_bookmark_with_icon`, `add_bookmark_in_folder`, `update_bookmark_favicon`, `add_folder`, `edit_bookmark_node`, `toggle_bookmark_icon_only`, `delete_bookmark_node`, `move_bookmark_node`, `folder_urls`, `find_bookmark_node`, `set_bookmark_bar_visibility`, `toggle_bookmark_bar_visibility`.

- [ ] **Step 1: Write failing unit tests in `src/storage.rs`**

Add `test_bookmark_legacy_migration_folders_move_and_visibility` exercising:
  - Deserializing legacy `{"bookmarks":[{"title":"Rust","url":"https://rust-lang.org/"},{"title":"Bad","url":"javascript:alert(1)"}]}` into `BookmarkNode::Link` with unique non-zero IDs and default `BookmarkBarVisibility::Always`.
  - `add_folder`, `add_bookmark_in_folder`, `toggle_bookmark_with_icon`, `update_bookmark_favicon` (rejects invalid data URLs, accepts `data:image/png;base64,...`), `edit_bookmark_node` (title + URL), `toggle_bookmark_icon_only`, `move_bookmark_node` (reorder root, move into folder, reject folder-into-folder, move out of folder, clamped indices), `folder_urls`, `delete_bookmark_node`, and `set_bookmark_bar_visibility` / `toggle_bookmark_bar_visibility`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --lib storage::tests`
Expected: FAIL to compile because `BookmarkBarVisibility`, `BookmarkNode`, and the new methods do not exist yet.

- [ ] **Step 3: Implement `BookmarkBarVisibility`, `BookmarkNode`, custom migration deserializer, and CRUD/move methods in `src/storage.rs`**

Implement types, legacy `{ title, url }` fallback deserializer (`LegacyOrCurrentBookmark`), `sanitize_favicon_data_url`, `normalize_bookmarks` (ensures unique non-zero IDs, valid HTTP/HTTPS URLs, no nested folders inside `Folder::children`), `BrowserState::default()` with deterministic IDs `1..=4` and `BookmarkBarVisibility::Always`, and all CRUD/move/visibility methods.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test --lib storage::tests`
Expected: PASS (all storage tests green, zero warnings).

---

### Task 2: Shortcuts (`Ctrl+Shift+B`) and Trusted IPC Commands

**Files:**
- Modify: `src/shortcuts.rs:1-73`
- Modify: `src/ipc.rs:9-160`, `src/ipc.rs:336-401`

**Interfaces:**
- Consumes: `crate::storage::BookmarkBarVisibility`
- Produces:
  - `match_browser_shortcut(0x42, true, false, true)` -> `Some("toggle_bookmarks_bar")`
  - New `IpcCommand` variants: `OpenBookmarkNewTab { url, activate }`, `OpenBookmarkNewWindow { url, incognito }`, `OpenAllFolderNewTabs { folder_id }`, `ShowBookmarkPopup { mode, target_id, parent_folder_id, x, y, anchor_height }`, `CloseBookmarkPopup`, `ResizeBookmarkPopup { width, height }`, `AddBookmarkHere { folder_id }`, `AddBookmarkFolder { title }`, `EditBookmarkNode { id, title, url }`, `DeleteBookmarkNode { id }`, `ToggleBookmarkIconOnly { id }`, `MoveBookmarkNode { id, target_folder_id, to_index }`, `SetBookmarkBarVisibility { visibility }`
  - `pub fn is_popup_ipc_command_allowed(cmd: &IpcCommand) -> bool` (permits bookmark/popup commands + `Navigate` + `Shortcut` from the trusted popup WebView, rejects window-lifecycle or history/download commands).

- [ ] **Step 1: Write failing tests in `src/shortcuts.rs` and `src/ipc.rs`**

Add `Ctrl+Shift+B` (`0x42`, ctrl=true, alt=false, shift=true) -> `Some("toggle_bookmarks_bar")` assertion in `src/shortcuts.rs`, and parsing + privilege separation tests in `src/ipc.rs` (`None` allowed, `Some(1)` blocked, `is_popup_ipc_command_allowed` allows bookmark/popup actions and blocks `WindowClose`/`ClearHistory`/`SetDefaultBrowser`).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test --lib shortcuts::tests ipc::tests`
Expected: FAIL (`toggle_bookmarks_bar` and new `IpcCommand` variants missing).

- [ ] **Step 3: Implement shortcut mapping in `src/shortcuts.rs` and IPC variants + guards in `src/ipc.rs`**

Add `0x42 if shift => Some("toggle_bookmarks_bar")` in `src/shortcuts.rs` and the 13 `IpcCommand` variants + `is_popup_ipc_command_allowed` in `src/ipc.rs`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test --lib shortcuts::tests ipc::tests`
Expected: PASS.

---

### Task 3: UI Payload, Chrome Bar Upgrade (`32px`, Icons, Folders, DnD, Middle-Click) & Popup HTML

**Files:**
- Create: `src/ui/bookmark_popup.html`
- Modify: `src/ui/mod.rs:10-20`, `src/ui/mod.rs:137-165`, `src/ui/mod.rs:309-359`, `src/ui/mod.rs:446-501`
- Modify: `src/ui/chrome.html:30-46`, `src/ui/chrome.html:652-691`, `src/ui/chrome.html:1458-1502`

**Interfaces:**
- Consumes: `crate::storage::{BookmarkBarVisibility, BookmarkNode}`
- Produces:
  - `CHROME_HEIGHT = 106.0`, `CHROME_COMPACT_HEIGHT = 74.0`, `BOOKMARK_POPUP_HTML`
  - `UiSyncPayload`: `bookmarks: Vec<BookmarkNode>`, `bookmark_bar_visibility: BookmarkBarVisibility`, `active_is_http: bool`
  - `chrome.html` `#bookmarks-bar` supporting favicons, folders, left/middle/right click, visibility rules, and pointer drag-and-drop
  - `bookmark_popup.html` implementing `window.__veloSetPopupState(payload)` for `context`, `folder`, `edit`, and `add_folder` modes.

- [ ] **Step 1: Write failing tests in `src/ui/mod.rs`**

Update `test_chrome_and_newtab_html_templates_include_required_controls_and_hooks` (and visibility payload check in `test_ui_sync_payload_computes_live_and_hibernated_counts_and_shield_state`) to assert:
  - `CHROME_HEIGHT == 106.0`
  - `CHROME_HTML` contains `show_bookmark_popup`, `open_bookmark_new_tab`, `move_bookmark_node`, `bm-favicon`, `bm-folder`
  - `BOOKMARK_POPUP_HTML` contains `__veloSetPopupState`, `Ctrl+D`, `Ctrl+Shift+B`, `open_bookmark_new_window`, `add_bookmark_folder`, `edit_bookmark_node`, `delete_bookmark_node`, `toggle_bookmark_icon_only`, `set_bookmark_bar_visibility`, `resize_bookmark_popup`, and zero Unicode emojis.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --lib ui::tests`
Expected: FAIL (`BOOKMARK_POPUP_HTML`, `bookmark_bar_visibility`, `active_is_http`, and `CHROME_HEIGHT == 106.0` not implemented).

- [ ] **Step 3: Implement `src/ui/mod.rs`, `src/ui/bookmark_popup.html`, and update `src/ui/chrome.html`**

Create `src/ui/bookmark_popup.html` with dark rounded menu design (`#232429`, `10px` radius, crisp SVG icons, right-aligned `Ctrl+D` / `Ctrl+Shift+B` shortcuts, hover submenu for `Show bookmarks bar`, folder item dropdown with favicons + middle/right click + vertical drag reorder, and inline `Edit` / `Add folder` form). Update `src/ui/mod.rs` and `src/ui/chrome.html` (`32px` bar height, `24px` favicon chips, folder chips, pointer drag-and-drop reorder & folder drop target, middle-click open in new tab, right-click context menu).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test --lib ui::tests`
Expected: PASS.

---

### Task 4: Win32 Monitor Clamping, Floating Popup Host, Multi-Window & Event Wiring

**Files:**
- Modify: `src/win32.rs` (add `clamp_popup_origin`, `window_client_origin_px`)
- Modify: `src/main.rs` (add `BookmarkPopupHost`, `PopupOpenState`, `IpcOrigin` handling, `UserEvent::OpenNewWindow`, `UserEvent::OpenIncognitoWindow(Option<String>)`, multi-window session guard in `prepare_exit`, `show_bookmarks_bar` visibility logic, non-incognito `FaviconChanged` caching, `Ctrl+Shift+B` shortcut, all new IPC handlers, and popup blur/close/resize dismissal)

**Interfaces:**
- Consumes: Task 1–3 storage, shortcuts, IPC, `BOOKMARK_POPUP_HTML`, `CHROME_HEIGHT`, `is_popup_ipc_command_allowed`.
- Produces in `src/win32.rs`: `pub fn clamp_popup_origin(owner_hwnd: isize, desired_x: i32, desired_y: i32, width: i32, height: i32) -> (i32, i32)` and `pub fn window_client_origin_px(window: &Window) -> (i32, i32)`.

- [ ] **Step 1: Write failing unit tests in `src/main.rs` (helpers) and `src/win32.rs`**

Add unit test in `src/win32.rs` for pure work-area clamping helper (`clamp_rect_to_work_area`) verifying right/bottom overflow clamping and small-work-area floor, plus unit test in `src/main.rs` for `should_show_bookmarks_bar(vis, url)` across `Always`, `OnlyOnNewTabs`, and `Never` on both `velo://newtab` and `https://example.com/`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test`
Expected: FAIL (`clamp_rect_to_work_area`, `should_show_bookmarks_bar` not defined).

- [ ] **Step 3: Implement Win32 monitor helpers in `src/win32.rs` and popup/multi-window/bookmark integration in `src/main.rs`**

Implement `clamp_rect_to_work_area`, `clamp_popup_origin`, `window_client_origin_px` in `src/win32.rs`. Wire `BookmarkPopupHost` (lazy-created owned transparent `tao::Window` + `WebView` sharing `self.web_context`), popup window event routing (`popup_to_main` map in `main()`), multi-window `OpenNewWindow` / `OpenIncognitoWindow(Option<String>)`, multi-window safe `prepare_exit`, bookmark IPC handlers, non-incognito `FaviconChanged` bookmark icon caching, and `sync_ui` / `update_visibility_and_bounds` across open controllers when shared bookmarks change.

- [ ] **Step 4: Run full release test suite, build release binary, copy exe, and update Graphify**

Run: `cargo test --release; if ($LASTEXITCODE -eq 0) { cargo build --release }; if ($LASTEXITCODE -eq 0) { Copy-Item -Force target\release\tpt-browser.exe .\tpt-browser.exe }; python -m graphify update .`
Expected: All library & binary tests pass (`0` failed, `0` warnings), `target\release\tpt-browser.exe` compiles cleanly and updates `.\tpt-browser.exe`, and `graphify update .` succeeds.
