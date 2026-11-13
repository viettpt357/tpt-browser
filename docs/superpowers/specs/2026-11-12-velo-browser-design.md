# Velo Browser — Design Specification

## 1. Overview & Goals
**Velo Browser (`velo-browser`)** is a lightweight, fast, low-RAM, and privacy-focused desktop web browser for Windows written in Rust.

Mainstream browsers bundle background telemetry, sync engines, heavy extension runtimes, and keep dozens of ad-heavy renderer processes alive in RAM simultaneously. Velo Browser eliminates that bloat while preserving full web compatibility (Google sign-in, YouTube, GitHub, webmail) and integrating three native pillars:
1. **Ultra-Low RAM via Auto-Hibernating Multi-WebView Architecture**
2. **Built-in Network & Cosmetic Ad/Tracker Blocker (Shield Engine)**
3. **Built-in Anti-Fingerprinting Protection (FingerprintGuard)**

## 2. Tech Stack & Constraints
- **Language & Toolchain:** Rust (`cargo` / `rustc`, compatible with `x86_64-pc-windows-gnu`).
- **Windowing & WebView Engine:** `tao` (native window management) + `wry` (`build_as_child` multi-WebView architecture backed by Windows' system Edge WebView2 runtime).
- **Release Binary Size Target:** `< 10 MB` (via LTO, strip, `opt-level = "s"`, `codegen-units = 1`, `panic = "abort"`).
- **Persistent Storage:**
  - Shared `wry::WebContext` profile directory at `%LOCALAPPDATA%\VeloBrowser\profile` across all tabs so cookies, `localStorage`, IndexedDB, and site logins persist across browser restarts.
  - Browser state (`bookmarks`, `disabled_shield_hosts`) persisted as JSON at `%LOCALAPPDATA%\VeloBrowser\state.json`.

## 3. Multi-WebView Architecture & Zero-RAM Hibernation
A single native `tao::window::Window` hosts:
1. **Top Chrome Bar WebView (`CHROME_HEIGHT = 76.0` logical pixels):**
   - Renders the dark-mode browser UI (`src/ui/chrome.html`):
     - **Tab Strip:** Open tabs with title, active indicator, `💤` badge when hibernated, manual "Sleep Tab (`💤`)" action, pin toggle (`📌`), close (`×`) button, and New Tab (`+`) button.
     - **Navigation & Privacy Toolbar:** `Back`, `Forward`, `Reload`, smart address/search bar, live Shield counter (`🛡️ <count>`), per-site Shield toggle, "Sleep All Background Tabs (`💤`)" button, and bookmark toggle (`★`/`☆`).
     - **Bookmarks Bar:** Compact one-click strip for saved bookmarks.
2. **Content WebViews (one child `wry::WebView` per live tab positioned below `CHROME_HEIGHT`):**
   - **Instant Tab Switching:** Live tabs toggle visibility (`set_visible`) and bounds (`set_bounds`) without reloading.
   - **Zero-RAM Auto-Hibernation:**
     - Every tab tracks `last_active: Instant`, `hibernated: bool`, and `pinned: bool`.
     - A background timer fires every 15 seconds and automatically hibernates any non-active, non-pinned tab idle for `>= 300` seconds (5 minutes).
     - Manual hibernation is available at any time per-tab (`💤` button) or globally (`Alt+S` / toolbar sleep button / New Tab dashboard button).
     - **Hibernation Mechanism:** Drops the tab's `wry::WebView` instance from memory (`HashMap<u64, WebView>::remove`), terminating its WebView2 renderer process and reducing the tab's RAM footprint to **0 MB**, while retaining `TabInfo` (`id`, `title`, `url`, `hibernated = true`, `pinned`, `blocked_count`) in the tab strip. Selecting a hibernated tab transparently reconstructs the child WebView at its saved URL.

## 4. Navigation, Search & Clean URLs
- **Default Search Engine:** Google (`https://www.google.com/search?q=<encoded_query>`).
- **Internal Pages:** `velo://newtab` renders the built-in zero-network New Tab dashboard.
- **Smart Input Resolution (`resolve_input`):**
  - Empty input or `velo://newtab` resolves to `velo://newtab`.
  - Inputs with explicit schemes (`http://`, `https://`, `file://`, `velo://`) are preserved and cleaned.
  - Bare domains, `localhost[:port]`, and IPv4 addresses (`github.com`, `localhost:3000`, `127.0.0.1:8080`, `docs.rs/wry`) without whitespace are prefixed with `https://` and cleaned.
  - All other inputs are URL-encoded and routed to Google Search.
- **Tracking Parameter Stripper (`clean_tracking_url`):**
  - Strips known tracking query parameters (`utm_source`, `utm_medium`, `utm_campaign`, `utm_term`, `utm_content`, any `utm_*`, `fbclid`, `gclid`, `dclid`, `msclkid`, `mc_eid`, `_ga`, `_gl`, `twclid`, `yclid`, `igshid`) while preserving legitimate query parameters and URL fragments.

## 5. Shield Engine (Ad & Tracker Blocker)
- **Domain & Pattern Matching (`ShieldEngine`):**
  - Blocks known ad networks (`doubleclick.net`, `googlesyndication.com`, `googleadservices.com`, `adservice.google.com`, `taboola.com`, `outbrain.com`, `amazon-adsystem.com`, `criteo.com`, `criteo.net`, `adnxs.com`, `rubiconproject.com`, `pubmatic.com`, `openx.net`, `popads.net`, `popcash.net`, `media.net`, `smartadserver.com`, `teads.tv`, `mgid.com`, `revcontent.com`, etc.), analytics/trackers (`google-analytics.com`, `googletagmanager.com`, `hotjar.com`, `mixpanel.com`, `segment.io`, `segment.com`, `clarity.ms`, `fullstory.com`, `amplitude.com`, `connect.facebook.net`, `analytics.tiktok.com`, `scorecardresearch.com`, `quantserve.com`, `mouseflow.com`, `luckyorange.com`, `crazyegg.com`, `heapanalytics.com`, `chartbeat.com`, etc.), and fingerprinting scripts (`fpjs.io`, `fingerprintjs.com`, `openfpcdn.io`, `online-metrix.net`, `threatmetrix.com`, `bluecava.com`), plus subdomain and path matching.
- **Multi-Layer Interception:**
  - **Rust Layer:** `with_navigation_handler` blocks navigations to blocked URLs and strips tracking parameters; `with_new_window_req_handler` blocks ad popups and routes legitimate target=`_blank` links into new browser tabs.
  - **Pre-Document JS Layer:** Intercepts `window.fetch`, `XMLHttpRequest.prototype.open`, `navigator.sendBeacon`, `Element.prototype.setAttribute`, and DOM node insertion (`appendChild`, `insertBefore`) for `<script>`, `<img>`, and `<iframe>` pointing to blocked domains, incrementing the tab's blocked counter via IPC.
- **Cosmetic Filtering:**
  - Injects CSS rules (`display: none !important`) and a lightweight `MutationObserver` to hide common ad slots (`.adsbygoogle`, `[id^="div-gpt-ad"]`, `.ad-slot`, `.ad-banner`, `.sponsored`, `.ytp-ad-overlay-container`, `.ytp-ad-module`, etc.) and auto-skip video ad overlays.
- **Per-Site Shield Toggle:**
  - Clicking `🛡️` toggles Shield protection for the active tab's host, persists `disabled_shield_hosts` in `state.json`, and reloads the tab.

## 6. Anti-Fingerprinting (`FingerprintGuard`)
Injected via `with_initialization_script` before any page script executes in all frames, parameterized by a random per-session 64-bit seed:
- **Canvas 2D Protection:** Wraps `HTMLCanvasElement.prototype.toDataURL`, `HTMLCanvasElement.prototype.toBlob`, and `CanvasRenderingContext2D.prototype.getImageData` to apply deterministic session-seeded least-significant-bit pixel perturbation.
- **WebGL Protection:** Wraps `WebGLRenderingContext.prototype.getParameter` and `WebGL2RenderingContext.prototype.getParameter` to return normalized GPU vendor (`"Google Inc. (Intel)"`) and renderer (`"ANGLE (Intel, Intel(R) UHD Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"`) for `UNMASKED_VENDOR_WEBGL` (`0x9245`) and `UNMASKED_RENDERER_WEBGL` (`0x9246`), and perturbs `readPixels`.
- **AudioContext Protection:** Wraps `AudioBuffer.prototype.getChannelData` and `AnalyserNode.prototype.getFloatFrequencyData` to inject microscopic (`1e-7`) session-seeded noise.
- **Navigator & Hardware Normalization:** Normalizes `navigator.hardwareConcurrency = 8`, `navigator.deviceMemory = 8`, `navigator.doNotTrack = "1"`, `navigator.globalPrivacyControl = true`, `navigator.webdriver = false`, and removes `navigator.getBattery`.
- **WebRTC Leak Mitigation:** Wraps `RTCPeerConnection` and `webkitRTCPeerConnection` to filter local private/LAN IP candidates (`192.168.*`, `10.*`, `172.16-31.*`, `.local`) and sanitize ICE configurations.

## 7. Keyboard Shortcuts & Built-in New Tab Dashboard
- **Global Keyboard Shortcuts** (bound in both Chrome and Content WebViews via IPC):
  - `Ctrl+T`: Open new tab
  - `Ctrl+W`: Close active tab
  - `Ctrl+Tab` / `Ctrl+Shift+Tab`: Cycle next / previous tab
  - `Ctrl+L`: Focus address bar
  - `Ctrl+R` / `F5`: Reload active tab
  - `Ctrl+D`: Bookmark current site
  - `Alt+S`: Hibernate all background tabs immediately
  - `Alt+Left` / `Alt+Right`: Navigate Back / Forward
- **Built-in New Tab Dashboard (`velo://newtab`):**
  - Zero-network local HTML page with Google search input, quick-access bookmarks grid, live session statistics (Total Ads & Trackers Blocked, Active vs. Hibernated Tabs, Estimated RAM Saved), and a one-click "Hibernate Background Tabs" action.
