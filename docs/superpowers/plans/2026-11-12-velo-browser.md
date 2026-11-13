# Velo Browser Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build Velo Browser (`velo-browser`), a lightweight, low-RAM, privacy-focused desktop browser for Windows in Rust with multi-WebView zero-RAM tab hibernation, built-in ad/tracker blocking, and anti-fingerprinting protection, then publish it to GitHub.

**Architecture:** A single native `tao` window hosts a fixed-height top Chrome `wry::WebView` (`76px`) and one child `wry::WebView` per live tab sharing a persistent `%LOCALAPPDATA%\VeloBrowser\profile` `WebContext`. Non-active, non-pinned tabs idle for >= 5 minutes (or triggered manually) drop their `wry::WebView` instance completely to free 100% of their renderer RAM while preserving tab metadata in `TabStateMachine`. Every content WebView injects pre-document Shield (network + cosmetic ad/tracker blocker) and session-seeded `FingerprintGuard` scripts.

**Tech Stack:** Rust (`x86_64-pc-windows-gnu`), `tao` 0.30, `wry` 0.47 (`build_as_child` via `os-webview` / Edge WebView2), `serde`, `serde_json`, `url`, `urlencoding`.

**Spec:** `docs/superpowers/specs/2026-11-12-velo-browser-design.md`

## Global Constraints

- Target toolchain: `x86_64-pc-windows-gnu`
- Release binary size: `< 10 MB`
- Persistent WebView2 profile path: `%LOCALAPPDATA%\VeloBrowser\profile`
- Persistent browser state path: `%LOCALAPPDATA%\VeloBrowser\state.json`
- Top Chrome bar height: `76.0` logical pixels
- Idle auto-hibernation threshold: `300` seconds (5 minutes), checked every `15` seconds
- Default search engine: `https://www.google.com/search?q=<encoded_query>`

## Review Focus

- Bare `localhost:3000`, `127.0.0.1:8080`, and multi-label domains (`docs.rs/wry`) vs. natural-language queries containing dots (`e.g. rust borrow checker`) in `resolve_input`.
- Preserving non-tracking query parameters and URL `#fragment` hashes when stripping `utm_*` and click-ID tracking parameters in `clean_tracking_url`.
- Subdomain boundary matching in `ShieldEngine::should_block_url` so `mygoogle-analytics.com` is not falsely blocked while `sub.doubleclick.net` is blocked.
- Preventing active tabs, pinned tabs, or already-hibernated tabs from being hibernated, and ensuring closing the last tab opens a fresh `velo://newtab` tab.
- Ensuring per-site Shield toggle disables both Rust navigation blocking and injected JS/CSS blocking for that host while keeping FingerprintGuard active.

---

### Task 1: Project Scaffolding & Smart URL / Tracking Cleaner Module (`src/url_cleaner.rs`)

**Files:**
- Create: `Cargo.toml`
- Create: `.gitignore`
- Create: `src/lib.rs`
- Create: `src/url_cleaner.rs`

**Interfaces:**
- Consumes: none
- Produces:
  - `pub const NEWTAB_URL: &str = "velo://newtab"`
  - `pub fn resolve_input(input: &str) -> String`
  - `pub fn clean_tracking_url(raw_url: &str) -> String`
  - `pub fn extract_host(raw_url: &str) -> Option<String>`
  - `pub fn is_internal_url(raw_url: &str) -> bool`

- [ ] **Step 1: Create `Cargo.toml`, `.gitignore`, `src/lib.rs`, and failing tests in `src/url_cleaner.rs`**
- [ ] **Step 2: Run `cargo test --lib url_cleaner` and verify RED failure**
- [ ] **Step 3: Implement `resolve_input`, `clean_tracking_url`, `extract_host`, and `is_internal_url` in `src/url_cleaner.rs`**
- [ ] **Step 4: Run `cargo test --lib url_cleaner` and verify GREEN pass**

---

### Task 2: Built-in Ad & Tracker Blocker (`src/adblock.rs`) & Anti-Fingerprinting (`src/privacy.rs`)

**Files:**
- Create: `src/adblock.rs`
- Create: `src/privacy.rs`
- Modify: `src/lib.rs`

**Interfaces:**
- Consumes: `crate::url_cleaner::extract_host`
- Produces:
  - `pub struct ShieldEngine`
  - `ShieldEngine::new() -> Self`
  - `ShieldEngine::should_block_url(&self, raw_url: &str, page_host: Option<&str>, disabled_hosts: &HashSet<String>) -> bool`
  - `ShieldEngine::build_shield_script(&self, shield_enabled: bool) -> String`
  - `pub struct FingerprintGuard`
  - `FingerprintGuard::build_init_script(session_seed: u64) -> String`

- [ ] **Step 1: Write failing unit tests in `src/adblock.rs` and `src/privacy.rs`**
- [ ] **Step 2: Run `cargo test --lib` and verify RED failure**
- [ ] **Step 3: Implement `ShieldEngine` in `src/adblock.rs` and `FingerprintGuard` in `src/privacy.rs`**
- [ ] **Step 4: Run `cargo test --lib` and verify GREEN pass**

---

### Task 3: Persistent Browser State & Zero-RAM Tab Hibernation State Machine (`src/storage.rs`, `src/tab_manager.rs`)

**Files:**
- Create: `src/storage.rs`
- Create: `src/tab_manager.rs`
- Modify: `src/lib.rs`

**Interfaces:**
- Consumes: `crate::url_cleaner::{NEWTAB_URL, extract_host}`
- Produces:
  - `pub struct Bookmark { pub title: String, pub url: String }`
  - `pub struct BrowserState { pub bookmarks: Vec<Bookmark>, pub disabled_shield_hosts: HashSet<String> }`
  - `BrowserState::load_from(path: &Path) -> Self`, `BrowserState::save_to(&self, path: &Path) -> std::io::Result<()>`
  - `BrowserState::toggle_bookmark(&mut self, title: &str, url: &str) -> bool`
  - `BrowserState::toggle_shield_for_host(&mut self, host: &str) -> bool`
  - `pub struct TabInfo { pub id: u64, pub title: String, pub url: String, pub hibernated: bool, pub pinned: bool, pub blocked_count: u64, pub last_active: Instant }`
  - `pub struct TabStateMachine` with `new_tab`, `close_tab`, `activate_tab`, `toggle_pin`, `hibernate_tab`, `hibernate_background_tabs`, `collect_idle_tabs_for_hibernation`, `record_blocked`

- [ ] **Step 1: Write failing unit tests in `src/storage.rs` and `src/tab_manager.rs`**
- [ ] **Step 2: Run `cargo test --lib` and verify RED failure**
- [ ] **Step 3: Implement `src/storage.rs` and `src/tab_manager.rs`**
- [ ] **Step 4: Run `cargo test --lib` and verify GREEN pass**

---

### Task 4: Top Chrome Bar UI & Built-in New Tab Dashboard (`src/ui/mod.rs`, `src/ui/chrome.html`, `src/ui/newtab.html`)

**Files:**
- Create: `src/ui/mod.rs`
- Create: `src/ui/chrome.html`
- Create: `src/ui/newtab.html`
- Modify: `src/lib.rs`

**Interfaces:**
- Consumes: `crate::storage::{Bookmark, BrowserState}`, `crate::tab_manager::{TabInfo, TabStateMachine}`
- Produces:
  - `pub const CHROME_HEIGHT: f64 = 76.0`
  - `pub const CHROME_HTML: &str`
  - `pub const NEWTAB_HTML: &str`
  - `pub struct UiSyncPayload` and `build_ui_sync_payload(tabs: &TabStateMachine, state: &BrowserState) -> UiSyncPayload`

- [ ] **Step 1: Write failing unit tests in `src/ui/mod.rs` verifying UI sync payload generation and HTML asset integrity**
- [ ] **Step 2: Run `cargo test --lib ui` and verify RED failure**
- [ ] **Step 3: Implement `src/ui/chrome.html`, `src/ui/newtab.html`, and `src/ui/mod.rs`**
- [ ] **Step 4: Run `cargo test --lib` and verify GREEN pass**

---

### Task 5: Multi-WebView Desktop Browser Application & Release Build (`src/main.rs`)

**Files:**
- Create: `src/main.rs`

**Interfaces:**
- Consumes: `velo_browser::{adblock, privacy, storage, tab_manager, ui, url_cleaner}`
- Produces: `velo-browser.exe` release binary (`< 10 MB`)

- [ ] **Step 1: Implement `src/main.rs` with `tao` event loop, `wry` multi-WebView controller (`build_as_child`), shared persistent `WebContext`, IPC message dispatcher, navigation/popup blockers, and 15-second auto-hibernation timer**
- [ ] **Step 2: Run `cargo test` and `cargo build --release`, verifying 0 warnings/failures and binary size < 10 MB**

---

### Task 6: Documentation & Publishing to GitHub

**Files:**
- Create: `README.md`

- [ ] **Step 1: Create `README.md` documenting Velo Browser features, architecture, keyboard shortcuts, and build instructions**
- [ ] **Step 2: Create public GitHub repository `velo-browser` and push complete source tree, `README.md`, `.gitignore`, and design/plan docs**
