# TPT Browser

A lightweight, fast, low-RAM, and privacy-focused desktop web browser for Windows written in Rust.

Mainstream browsers bundle background telemetry, sync engines, heavy extension runtimes, and consume gigabytes of RAM by keeping dozens of ad-heavy renderer processes alive simultaneously. **TPT Browser** strips out the bloat while preserving full web compatibility (Google sign-in, YouTube, GitHub, webmail) and baking in core privacy and performance pillars natively:

1. **Ultra-Low RAM via Auto-Hibernating Multi-WebView Architecture (`0 MB` Hibernated Tabs)**
2. **Built-in Native & Cosmetic Ad/Tracker Blocker (`TPT Shield`)**
3. **Engine-Level Privacy Without JS API Tampering**
4. **InPrivate Incognito Windows (`Ctrl+Shift+N` / `--incognito`)**

---

## Key Features

### 1. Zero-RAM Auto-Hibernating Multi-WebView Architecture
- **Shared Persistent Profile:** Uses Windows' built-in Edge WebView2 runtime (`tao` + `wry` multi-WebView `build_as_child`) with a persistent profile at `%LOCALAPPDATA%\TptBrowser\profile` (falling back to `%LOCALAPPDATA%\VeloBrowser\profile` if migrating an existing profile) so logins, cookies, and `localStorage` persist across restarts.
- **Instant Tab Switching & Privacy-Safe Local Favicons:** Live tabs switch instantaneously by toggling child WebView bounds and visibility. Tab favicons are extracted locally from WebView2 (`ICoreWebView2_15` `FaviconChanged` + PNG stream) with zero external favicon API requests.
- **Crash-Safe Tab Session & Closed-Tab Recovery:** Session tabs save automatically on tab/navigation changes, and closed tabs can be reopened with `Ctrl+Shift+T`.
- **Zero-RAM Tab Hibernation:**
  - Automatically checks every **15 seconds** and hibernates any non-active, non-pinned tab idle for **>= 2 minutes**.
  - Click the sleep icon on any background tab or press `Alt+S` ("Sleep All Background Tabs") to free RAM immediately.
  - Hibernating a tab drops its `wry::WebView` instance (**0 MB RAM**) while keeping the tab in the tab strip.

### 2. Multi-Window Incognito Mode
- Press `Ctrl+Shift+N`, click the Incognito icon in the toolbar, or launch with `--incognito` to open an isolated **WebView2 InPrivate** window (`with_incognito(true)`).
- Stores zero cookies, cache, browsing history, or session tabs to disk after closing.

### 3. TPT Shield (Built-in Ad & Tracker Blocker)
- **Native WebView2 Resource Interception & Blocklist:** Blocks requests at the native `WebResourceRequested` layer and in navigation/popup handlers for ad networks, analytics/trackers, and fingerprinting scripts.
- **Cosmetic Filtering:** Injects CSS rules (`display: none !important`) and a lightweight `MutationObserver` to collapse ad containers cleanly.
- **Per-Site Shield Toggle:** Click the Shield toolbar button to pause or resume Shield for the current site.

### 4. Engine-Level Privacy (Genuine Unmodified Web APIs)
Instead of rewriting JavaScript browser prototypes (which anti-bot & browser-integrity detectors flag as "disguised"), privacy is enforced at the Chromium/WebView2 engine level:
- **Zero JS API Rewrites:** Leaves `Function.prototype.toString`, `Navigator.prototype`, Canvas, WebGL, AudioContext, `fetch`, `XMLHttpRequest`, `sendBeacon`, DOM prototypes, `window.open`, and `JSON.parse` 100% genuine and unmodified.
- **Native Engine Hardening:** Uses Chromium `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` to prevent local/LAN WebRTC IP leaks, `--disable-blink-features=AutomationControlled`, clean Chrome User-Agent & Client Hints via CDP, and strips WebView2 IPC host bridge markers (`window.chrome.webview`, `window.ipc`) on HTTP/HTTPS pages.

### 5. Navigation, History, Search, Zoom, Downloads & DevTools
- **Smart Address Bar & Security Badge:** Resolves domains, `localhost:<port>`, IPv4, or Google search queries, strips tracking parameters (`utm_*`, `fbclid`, `gclid`, etc.), and shows protocol status (HTTPS / HTTP / internal).
- **Local History (`Ctrl+H` / `velo://history`):** Searchable local history with configurable auto-delete policies (`Keep`, `On Exit`, `24 Hours`, `7 Days`).
- **Find-in-Page (`Ctrl+F`):** Inline find bar with Next/Previous match (`Enter` / `Shift+Enter`).
- **Per-Tab Zoom & Live Page Spinner:** `Ctrl+=` / `Ctrl+-` / `Ctrl+0` with toolbar zoom badge; active loading spinner on tabs.
- **Download Manager (`Ctrl+J` / `velo://downloads`):** Native WebView2 download pipeline (`ICoreWebView2_4`) with live percentage, speed, Pause/Resume/Cancel, Open/Show in Folder, toolbar progress pill, and ephemeral in-memory history in Incognito windows.
- **DevTools:** Built-in `F12` / `Ctrl+Shift+I` Developer Tools support.

---

## Keyboard Shortcuts

| Shortcut | Action |
|---|---|
| `Ctrl+T` | Open new tab |
| `Ctrl+Shift+T` | Reopen recently closed tab |
| `Ctrl+Shift+N` | Open new Incognito window |
| `Ctrl+W` | Close active tab |
| `Ctrl+Tab` / `Ctrl+Shift+Tab` | Cycle next / previous tab |
| `Ctrl+1` .. `Ctrl+9` | Switch to tab 1..9 (9 = last tab) |
| `Ctrl+L` | Focus address bar |
| `Ctrl+F` | Find in page |
| `Ctrl+H` | Open History (`velo://history`) |
| `Ctrl+J` | Open Downloads (`velo://downloads`) |
| `Ctrl+D` | Bookmark current site |
| `Ctrl+R` / `F5` | Reload active tab |
| `Ctrl+=` / `Ctrl+-` / `Ctrl+0` | Zoom In / Zoom Out / Reset Zoom |
| `Alt+S` | Hibernate all background tabs immediately |
| `Alt+Left` / `Alt+Right` | Navigate Back / Forward |
| `F11` / `F12` (`Ctrl+Shift+I`) | Fullscreen / Toggle DevTools |

---

## Project Architecture

```text
tpt-browser/
├── Cargo.toml
├── build.rs              # Windows icon & version resource embedding
├── README.md
└── src/
    ├── lib.rs            # Library root exporting core browser modules
    ├── main.rs           # tao + wry multi-window/multi-WebView app, WebView2 hooks & IPC loop
    ├── url_cleaner.rs    # Smart URL/search resolver & tracking query parameter stripper
    ├── adblock.rs        # TPT Shield domain/pattern blocker & CSS cosmetic injector
    ├── privacy.rs        # WebView2 bridge isolation, trusted shortcut/tab & metadata handlers
    ├── storage.rs        # Persistent bookmarks, history, session tabs & Shield settings
    ├── tab_manager.rs    # Tab lifecycle, closed-tab stack, zoom/loading state & hibernation
    └── ui/
        ├── mod.rs        # UI state synchronization payload builder
        ├── chrome.html   # Top chrome bar (tabs, nav, find bar, zoom, downloads, Incognito)
        ├── newtab.html   # Zero-network local New Tab dashboard with live privacy/RAM stats
        ├── history.html  # Local searchable History manager & auto-delete settings
        └── downloads.html # Searchable Download Manager with progress & Pause/Resume/Cancel controls
```

---

## Build & Run Instructions

### Prerequisites
- Windows 10 / 11 (includes Microsoft Edge WebView2 Runtime)
- Rust toolchain (`cargo` / `rustc`)

### Run Unit Tests
```bash
cargo test --release
```

### Build Optimized Release Binary
```bash
cargo build --release
```

The standalone executable will be generated at:
```text
target/release/tpt-browser.exe
```
