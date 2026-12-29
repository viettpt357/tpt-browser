# TPT Browser

A lightweight, fast, privacy-focused desktop web browser for Windows written in Rust (`tao` + `wry` + Microsoft Edge WebView2).

---

## Key Features

- **Zero-RAM Tab Hibernation & Tab Management:** Auto-hibernates idle background tabs, supports manual sleep (`Alt+S`), Tab Groups, Vertical Tabs, Split View (2 live panes side-by-side), Tab Search (`Ctrl+Shift+A`), and a live Task Manager (`Shift+Esc`).
- **TPT Shield & Privacy Hardening:** Built-in ad/tracker/malware blocker (`adblock-rust` + cosmetic filtering), URL tracking-parameter stripping, HTTPS-Only Mode, Cross-Site Referrer Trimming + `Sec-GPC: 1`, Local Network Port-Scan Blocking, Strict Pop-up Blocker, and deterministic Canvas/Audio/WebGL anti-fingerprinting.
- **Optional Built-in Proxy / VPN & DoH Add-on (`tpt-vpn.exe`):** Local SOCKS5/HTTP/HTTPS proxy sidecar with Kill Switch, NetShield filtering, Encrypted DNS (DoH), Split Tunneling, and VPN-synced timezone override. When not installed/enabled, the browser connects directly with native HTTP/3 and WebRTC. (Only HTTPS proxies encrypt the hop to the proxy itself; SOCKS5 and HTTP proxy hops are unencrypted, though HTTPS websites remain end-to-end TLS-encrypted inside the tunnel.)
- **Built-in Password Manager & Autofill:** Local credential vault encrypted with Windows DPAPI (`CryptProtectData`), plus CSV import/export.
- **Everyday Browser Tools:** Bookmark Manager (`Ctrl+Shift+O` / `velo://bookmarks`), History & Site Data (`Ctrl+H`), Download Manager (`Ctrl+J`), Per-Tab Volume Boost (`0%–200%`), Reader Mode (`Alt+R`), Per-Site Force Dark Mode, Per-Site Zoom Memory, and Chrome Extension support.
- **InPrivate Incognito Windows (`Ctrl+Shift+N` / `--incognito`):** Ephemeral WebView2 InPrivate profile that does not write to your normal profile's history, bookmarks, or cookies. Temporary WebView2 profile files are still created under `%TEMP%` while the window is open and deleted when it closes (with stale directories cleaned up on next launch).

---

## Proxy / VPN Notice

> **Important:**
> - **SOCKS5 and HTTP proxies do not encrypt the connection between TPT Browser and the proxy server** (authentication headers and CONNECT hostnames are sent in plaintext to the proxy, though HTTPS websites remain end-to-end TLS-encrypted inside the tunnel). Use an **HTTPS proxy** if you need the proxy hop itself encrypted.
> - The default **Direct DoH** mode encrypts DNS queries only and **does not hide your IP address**.
> - The built-in server discovery feature fetches **public, third-party community SOCKS5/HTTP proxies**. TPT Browser does not operate or audit those third-party nodes—their operators can observe destination domains (SNI) or plain HTTP traffic.
> - For sensitive traffic or strong anonymity, **configure your own trusted HTTPS/SOCKS5 proxy server** in **Settings → Built-in VPN** or use a dedicated OS-level VPN.

---

## Windows Installation & Verification

### Prerequisites
- **Windows 11:** Microsoft Edge WebView2 Runtime is pre-installed.
- **Windows 10:** Requires the [Microsoft Edge WebView2 Evergreen Runtime](https://developer.microsoft.com/en-us/microsoft-edge/webview2/) if not already present.

### Running & Windows SmartScreen
`tpt-browser.exe` is a standalone portable binary (`WebView2Loader.dll` is embedded—no extra DLLs required). The optional VPN engine ships as a separate sidecar binary (`tpt-vpn.exe`) installed under `%LOCALAPPDATA%\TptBrowser\addons\` or placed beside `tpt-browser.exe`. Because release binaries are currently **unsigned**, Windows Defender SmartScreen may show *"Windows protected your PC"* on first launch (click **More info → Run anyway**).

You can verify both binaries' integrity against the published `tpt-browser.exe.sha256` and `tpt-vpn.exe.sha256` checksums in PowerShell:
```powershell
Get-FileHash .\tpt-browser.exe, .\tpt-vpn.exe -Algorithm SHA256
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

### Build Requirements (Windows GNU / MinGW-w64)
- Rust toolchain matching [rust-toolchain.toml](rust-toolchain.toml) (`x86_64-pc-windows-gnu` target).
- MinGW-w64 binutils and compiler tools in `PATH`: **`gcc`**, **`ar`**, and **`windres`** (used by [build.rs](build.rs) to compile the embedded `WebView2Loader` shim, PE `DependentLoadFlags` load-config hardening, and `src/ui/app.rc` icon resource). On Windows, these are bundled with MSYS2 (`mingw-w64-x86_64-gcc` / `mingw-w64-x86_64-binutils`) or GitHub Actions `windows-latest`.

```powershell
# Pin the Windows GNU target explicitly so rust-toolchain.toml does not select MSVC.
$env:RUSTUP_TOOLCHAIN = "1.100.0-x86_64-pc-windows-gnu"
cargo test --workspace --locked --quiet
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo build --workspace --locked --release
```

The standalone executables are written to `target/release/tpt-browser.exe` and `target/release/tpt-vpn.exe`.

---

## Third-Party Notices & License

- **Third-Party Licenses & Redistributables:** See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for full notices, including `adblock` (`MPL-2.0`), Microsoft Edge `WebView2Loader.dll`, Rust crates, and runtime filter lists.
- **License:** MIT — see [LICENSE](LICENSE).
