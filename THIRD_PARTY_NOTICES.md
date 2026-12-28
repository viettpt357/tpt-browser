# Third-Party Notices

TPT Browser incorporates or redistributes the following third-party components. Each component remains subject to its respective license terms.

---

## Microsoft Edge WebView2 SDK (`WebView2Loader.dll`)

- **Component:** `WebView2Loader.dll` (redistributed and embedded via `webview2-com-sys` / `build.rs` shim)
- **Copyright:** Copyright (c) Microsoft Corporation. All rights reserved.
- **License:** Microsoft Software License Terms — Microsoft Edge WebView2 SDK (`Microsoft.Web.WebView2`)
- **Notice:** `WebView2Loader.dll` is redistributed unmodified as permitted by the Microsoft WebView2 SDK license. See the official Microsoft WebView2 SDK license terms bundled with the NuGet package (`Microsoft.Web.WebView2`).

---

## `adblock` (`adblock-rust`) — MPL-2.0

- **Component:** `adblock` (Brave Software `adblock-rust`, `https://github.com/brave/adblock-rust`)
- **License:** Mozilla Public License, Version 2.0 (`MPL-2.0`)
- **Source Availability (MPL-2.0 §3.2):** The unmodified `adblock` crate source code is publicly available on crates.io (`https://crates.io/crates/adblock`) and GitHub (`https://github.com/brave/adblock-rust`) at the exact version pinned in `Cargo.lock`. Full MPL-2.0 text: `https://www.mozilla.org/en-US/MPL/2.0/`.

---

## Direct Rust Dependencies

| Crate | License | Upstream |
|---|---|---|
| `tao` | Apache-2.0 | `https://github.com/tauri-apps/tao` |
| `wry` | Apache-2.0 OR MIT | `https://github.com/tauri-apps/wry` |
| `webview2-com` / `webview2-com-sys` | MIT | `https://github.com/wravery/webview2-rs` |
| `windows` / `windows-core` | MIT OR Apache-2.0 | `https://github.com/microsoft/windows-rs` |
| `serde` / `serde_json` | MIT OR Apache-2.0 | `https://github.com/serde-rs/serde` |
| `url` | MIT OR Apache-2.0 | `https://github.com/servo/rust-url` |
| `qrcodegen` | MIT | `https://github.com/nayuki/QR-Code-generator` |
| `embed-resource` (MSVC build-dep) | MIT | `https://github.com/nabijaczleweli/rust-embed-resource` |

Transitive dependencies and their exact versions are recorded in [Cargo.lock](Cargo.lock).

---

## Community Filter Lists

TPT Shield downloads and caches community-maintained filter lists at runtime (not embedded in the repository source):

- **EasyList & EasyPrivacy** — Dual-licensed GPL-3.0 / CC BY-SA 3.0 (`https://easylist.to/`)
- **Peter Lowe's Ad and Tracking Server List** — Custom permissive (`https://pgl.yoyo.org/adservers/`)
- **uBlock Origin Filter Lists (`uAssets`)** — GPL-3.0 (`https://github.com/uBlockOrigin/uAssets`)
- **ABPVN List** — MIT / Community (`https://abpvn.com/`)
