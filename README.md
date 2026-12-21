# TPT Browser

A lightweight, fast, privacy-focused desktop web browser for Windows written in Rust (`tao` + `wry` + Microsoft Edge WebView2).

---

## Key Features

- **Zero-RAM Tab Hibernation & Tab Management:** Auto-hibernates idle background tabs, supports manual sleep (`Alt+S`), Tab Groups, Vertical Tabs, Split View (2 live panes side-by-side), Tab Search (`Ctrl+Shift+A`), and a live Task Manager (`Shift+Esc`).
- **TPT Shield & Privacy Hardening:** Built-in ad/tracker/malware blocker (`adblock-rust` + cosmetic filtering), URL tracking-parameter stripping, HTTPS-Only Mode, Cross-Site Referrer Trimming + `Sec-GPC: 1`, Local Network Port-Scan Blocking, Strict Pop-up Blocker, and deterministic Canvas/Audio/WebGL anti-fingerprinting.
- **Built-in Encrypted Proxy / VPN & DoH:** Local SOCKS5/HTTP/HTTPS tunnel with Kill Switch, NetShield filtering, Encrypted DNS (DoH), Split Tunneling, and VPN-synced timezone override.
- **Built-in Password Manager & Autofill:** Local credential vault encrypted with Windows DPAPI (`CryptProtectData`), plus CSV import/export.
- **Everyday Browser Tools:** Bookmark Manager (`Ctrl+Shift+O` / `velo://bookmarks`), History & Site Data (`Ctrl+H`), Download Manager (`Ctrl+J`), Per-Tab Volume Boost (`0%–200%`), Reader Mode (`Alt+R`), Per-Site Force Dark Mode, Per-Site Zoom Memory, and Chrome Extension support.
- **InPrivate Incognito Windows (`Ctrl+Shift+N` / `--incognito`):** Ephemeral WebView2 InPrivate profile with zero disk persistence.

---

## Proxy / VPN Notice

> **Important:** The built-in server discovery feature fetches **public, third-party community SOCKS5/HTTP proxies**. TPT Browser does not operate or audit those third-party nodes—their operators can observe destination domains (SNI) or plain HTTP traffic.
> - Use public nodes only for casual browsing or bypassing regional blocks.
> - For sensitive traffic or strong anonymity, **configure your own trusted SOCKS5/HTTPS proxy server** in **Settings → Built-in VPN** or use a dedicated OS-level VPN.

---

## Windows Installation & Verification

### Prerequisites
- **Windows 11:** Microsoft Edge WebView2 Runtime is pre-installed.
- **Windows 10:** Requires the [Microsoft Edge WebView2 Evergreen Runtime](https://developer.microsoft.com/en-us/microsoft-edge/webview2/) if not already present.

### Running & Windows SmartScreen
`tpt-browser.exe` is a standalone portable binary (`WebView2Loader.dll` is embedded—no extra DLLs required). Because release binaries are currently **unsigned**, Windows Defender SmartScreen may show *"Windows protected your PC"* on first launch (click **More info → Run anyway**).

You can verify the binary's integrity against the published `tpt-browser.exe.sha256` checksum in PowerShell:
```powershell
Get-FileHash .\tpt-browser.exe -Algorithm SHA256
```

---

## Keyboard Shortcuts

| Shortcut | Action |
|---|---|
| `Ctrl+T` / `Ctrl+Shift+T` | New tab / Reopen closed tab |
| `Ctrl+N` / `Ctrl+Shift+N` | New window / Incognito window |
| `Ctrl+W` | Close active tab |
| `Ctrl+Shift+A` | Tab Search (Quick Switcher) |
| `Ctrl+Shift+O` | Bookmark Manager (`velo://bookmarks`) |
| `Shift+Esc` | Task Manager |
| `Ctrl+L` / `Ctrl+F` | Focus address bar / Find in page |
| `Ctrl+H` / `Ctrl+J` | History (`velo://history`) / Downloads (`velo://downloads`) |
| `Ctrl+D` / `Ctrl+Shift+B` | Bookmark page / Toggle Bookmarks Bar |
| `Alt+R` / `Alt+S` | Reader Mode / Hibernate background tabs |
| `Ctrl+=` / `Ctrl+-` / `Ctrl+0` | Zoom In / Out / Reset (saved per site) |
| `F11` / `F12` | Fullscreen / Developer Tools |

All shortcuts can be customized in **Settings → Keyboard Shortcuts**.

---

## Build from Source

```powershell
cargo test --quiet
cargo build --release
```

The standalone executable is written to `target/release/tpt-browser.exe`.

---

## Third-Party Notices & License

- **Filter Lists:** TPT Shield uses community-maintained filter lists (EasyList, EasyPrivacy, Peter Lowe's List, uBlock filters).
- **Open-Source Crates:** `tao`, `wry`, `webview2-com`, `adblock` (`adblock-rust`), `windows`, `serde`, `url`, `qrcodegen`.
- **License:** MIT — see [LICENSE](LICENSE).
