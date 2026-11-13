# TPT Browser

A lightweight, fast, low-RAM, and privacy-focused desktop web browser for Windows written in Rust.

Mainstream browsers bundle background telemetry, sync engines, heavy extension runtimes, and consume gigabytes of RAM by keeping dozens of ad-heavy renderer processes alive simultaneously. **TPT Browser** strips out the bloat while preserving full web compatibility (Google sign-in, YouTube, GitHub, webmail) and baking in three core pillars natively:

1. **Ultra-Low RAM via Auto-Hibernating Multi-WebView Architecture (`0 MB` Hibernated Tabs)**
2. **Built-in Network & Cosmetic Ad/Tracker Blocker (`TPT Shield`)**
3. **Built-in Anti-Fingerprinting Protection (`FingerprintGuard`)**

---

## Key Features

### 1. Zero-RAM Auto-Hibernating Multi-WebView Architecture
- **Shared Persistent Profile:** Uses Windows' built-in Edge WebView2 runtime (`tao` + `wry` multi-WebView `build_as_child`) with a single shared profile at `%LOCALAPPDATA%\VeloBrowser\profile` so logins, cookies, and `localStorage` stay signed in across browser restarts.
- **Instant Tab Switching:** Live tabs switch instantaneously by toggling child WebView bounds and visibility.
- **Zero-RAM Tab Hibernation:**
  - Automatically checks every **15 seconds** and hibernates any non-active, non-pinned tab idle for **>= 5 minutes**.
  - Click `💤` on any background tab or press `Alt+S` ("Sleep All Background Tabs") to free RAM immediately.
  - Hibernating a tab completely drops its `wry::WebView` instance and terminates its renderer process (**0 MB RAM**), while keeping the tab entry in the tab strip. Clicking a hibernated tab seamlessly restores it at its saved URL.

### 2. TPT Shield (Built-in Ad & Tracker Blocker)
- **Domain & Pattern Blocklist:** Blocks requests to major ad networks (DoubleClick, Google Syndication, AdSense, Taboola, Outbrain, Amazon Ads, Criteo, Adnxs, Rubicon, PubMatic, OpenX, etc.), analytics/trackers (Google Analytics, Tag Manager, Hotjar, Mixpanel, Segment, Clarity, FullStory, Amplitude, Facebook Pixel, TikTok Pixel, etc.), and fingerprinting scripts (FingerprintJS, ThreatMetrix, BlueCava).
- **Multi-Layer Interception:**
  - Blocks ad/tracker navigations and popup windows in Rust (`with_navigation_handler` and `with_new_window_req_handler`).
  - Intercepts subresource requests (`window.fetch`, `XMLHttpRequest`, `navigator.sendBeacon`, `<script src>`, `<img src>`, `<iframe src>`) via pre-document initialization hooks and reports blocked counts back to the live `🛡️` badge via IPC.
- **Cosmetic Filtering:** Injects CSS rules (`display: none !important`) and a lightweight `MutationObserver` to collapse ad slots (`.adsbygoogle`, `[id^="div-gpt-ad"]`, `.ad-slot`, `.sponsored`, video ad overlays) cleanly.
- **Per-Site Shield Toggle:** Click the `🛡️` toolbar button to pause or resume Shield for the current site (persisted in `%LOCALAPPDATA%\VeloBrowser\state.json`).

### 3. FingerprintGuard (Built-in Anti-Fingerprinting)
Injected via `with_initialization_script_for_main_only(..., false)` into every main frame and iframe before any website script executes, seeded with a per-session random 64-bit key (consistent within a session, rotated on every browser restart):
- **Canvas 2D Protection:** Perturbs `HTMLCanvasElement.prototype.toDataURL`, `toBlob`, and `CanvasRenderingContext2D.prototype.getImageData` with subtle session-seeded pixel noise.
- **WebGL Protection:** Normalizes `UNMASKED_VENDOR_WEBGL` and `UNMASKED_RENDERER_WEBGL` parameters across `WebGLRenderingContext` and `WebGL2RenderingContext` and adds subtle noise to `readPixels`.
- **AudioContext Protection:** Adds microscopic (`1e-7`) session-seeded noise to `AudioBuffer.prototype.getChannelData` and `AnalyserNode.prototype.getFloatFrequencyData`.
- **Navigator & Hardware Normalization:** Standardizes `navigator.hardwareConcurrency = 8`, `navigator.deviceMemory = 8`, `navigator.doNotTrack = "1"`, `navigator.globalPrivacyControl = true`, `navigator.webdriver = false`, and disables `navigator.getBattery`.
- **WebRTC Leak Mitigation:** Wraps `RTCPeerConnection` / `webkitRTCPeerConnection` to filter private LAN ICE candidates (`192.168.*`, `10.*`, `172.16-31.*`, `.local`).

### 4. Smart Navigation & Clean URLs
- **Default Search Engine:** Google (`https://www.google.com/search?q=<query>`).
- **Smart Address Bar:** Navigates directly when given a domain, `localhost:<port>`, IPv4 address, or URL; otherwise searches Google.
- **Tracking Parameter Stripper:** Automatically strips `utm_source`, `utm_medium`, `utm_campaign`, `utm_term`, `utm_content`, `fbclid`, `gclid`, `dclid`, `msclkid`, `mc_eid`, `_ga`, `_gl`, `twclid`, `yclid`, and `igshid` before navigating.

---

## Keyboard Shortcuts

| Shortcut | Action |
|---|---|
| `Ctrl+T` | Open new tab |
| `Ctrl+W` | Close active tab |
| `Ctrl+Tab` / `Ctrl+Shift+Tab` | Cycle next / previous tab |
| `Ctrl+L` | Focus address bar |
| `Ctrl+R` / `F5` | Reload active tab |
| `Ctrl+D` | Bookmark current site |
| `Alt+S` | Hibernate all background tabs immediately (instant RAM free) |
| `Alt+Left` / `Alt+Right` | Navigate Back / Forward |

---

## Project Architecture

```text
tpt-browser/
├── Cargo.toml
├── README.md
├── docs/superpowers/
│   ├── specs/2026-11-12-velo-browser-design.md
│   └── plans/2026-11-12-velo-browser.md
└── src/
    ├── lib.rs            # Library root exporting core browser modules
    ├── main.rs           # tao + wry multi-WebView desktop application & IPC event loop
    ├── url_cleaner.rs    # Smart URL/search resolver & tracking query parameter stripper
    ├── adblock.rs        # TPT Shield domain/pattern blocker & pre-document JS/CSS injector
    ├── privacy.rs        # Session-seeded FingerprintGuard & global shortcut forwarder
    ├── storage.rs        # Persistent bookmarks & per-site Shield settings (state.json)
    ├── tab_manager.rs    # Tab lifecycle & Zero-RAM auto/manual hibernation state machine
    └── ui/
        ├── mod.rs        # UI state synchronization payload builder
        ├── chrome.html   # 96px dark-mode top bar (tabs, nav, address, Shield, bookmarks)
        └── newtab.html   # Zero-network local New Tab dashboard with live privacy/RAM stats
```

---

## Build & Run Instructions

### Prerequisites
- Windows 10 / 11 (includes Microsoft Edge WebView2 Runtime)
- Rust toolchain (`cargo` / `rustc`, compatible with `x86_64-pc-windows-gnu` or `x86_64-pc-windows-msvc`)

### Run Unit Tests
```bash
cargo test
```

### Build Optimized Release Binary (`< 2 MB`)
```bash
cargo build --release
```

The standalone executable will be generated at:
```text
target/release/tpt-browser.exe
```
