use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::storage::BrowserState;

pub const GITHUB_RELEASES_LATEST_URL: &str =
    "https://api.github.com/repos/viettpt357/tpt-browser/releases/latest";
pub const EXE_ASSET_NAME: &str = "tpt-browser.exe";
pub const SHA256_ASSET_NAME: &str = "tpt-browser.exe.sha256";
pub const SIG_ASSET_NAME: &str = "tpt-browser.exe.sig";
pub const VPN_ADDON_EXE_NAME: &str = "tpt-vpn.exe";
pub const VPN_ADDON_SHA256_NAME: &str = "tpt-vpn.exe.sha256";
pub const VPN_ADDON_SIG_NAME: &str = "tpt-vpn.exe.sig";
/// Uncompressed ECDSA P-256 release signing public key as 130 hex chars (`04` || X || Y).
/// Leave empty until you generate your own offline signing keypair and embed its public key here.
/// Empty/invalid keys fail closed so auto-updates are never staged without a valid signature.
pub const RELEASE_SIGNING_PUBLIC_KEY_HEX: &str = "";
const MAX_UPDATE_BYTES: u64 = 100 * 1024 * 1024;
const MAX_SHA256_BYTES: usize = 4096;
const MAX_SIG_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum UpdateStatus {
    #[default]
    Idle,
    Checking,
    UpToDate {
        current_version: String,
    },
    Available {
        version: String,
        release_url: String,
    },
    Downloading {
        version: String,
    },
    Ready {
        version: String,
        release_url: String,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

pub fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    if stripped.is_empty() || stripped.contains('-') || stripped.contains('+') {
        return None;
    }
    let mut parts = stripped.split('.');
    let major: u64 = parts.next()?.parse().ok()?;
    let minor: u64 = parts.next()?.parse().ok()?;
    let patch: u64 = match parts.next() {
        Some(p) => p.parse().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

pub fn is_trusted_release_url(raw: &str) -> bool {
    let Ok(parsed) = url::Url::parse(raw.trim()) else {
        return false;
    };
    if parsed.scheme() != "https" {
        return false;
    }
    let Some(host) = parsed.host_str().map(|h| h.to_ascii_lowercase()) else {
        return false;
    };
    host == "github.com"
        || host == "api.github.com"
        || host.ends_with(".githubusercontent.com")
}

pub fn parse_sha256_file(text: &str) -> Option<String> {
    let token = text.split_whitespace().next()?;
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(token.to_ascii_lowercase())
}

fn sha256_compress(h: &mut [u32; 8], block: &[u8; 64]) {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut w = [0u32; 64];
    for (i, word) in w.iter_mut().take(16).enumerate() {
        let o = i * 4;
        *word = u32::from_be_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

pub fn sha256_reader(mut reader: impl std::io::Read) -> std::io::Result<String> {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut total_bytes: u64 = 0;
    let mut block = [0u8; 64];
    let mut block_len = 0usize;
    let mut buf = [0u8; 8192];

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.wrapping_add(n as u64);
        let mut slice = &buf[..n];
        if block_len > 0 {
            let take = (64 - block_len).min(slice.len());
            block[block_len..block_len + take].copy_from_slice(&slice[..take]);
            block_len += take;
            slice = &slice[take..];
            if block_len == 64 {
                sha256_compress(&mut h, &block);
                block_len = 0;
            }
        }
        while slice.len() >= 64 {
            let mut full = [0u8; 64];
            full.copy_from_slice(&slice[..64]);
            sha256_compress(&mut h, &full);
            slice = &slice[64..];
        }
        if !slice.is_empty() {
            block[..slice.len()].copy_from_slice(slice);
            block_len = slice.len();
        }
    }

    let bit_len = total_bytes.wrapping_mul(8);
    block[block_len] = 0x80;
    block_len += 1;
    if block_len > 56 {
        block[block_len..64].fill(0);
        sha256_compress(&mut h, &block);
        block.fill(0);
    } else {
        block[block_len..56].fill(0);
    }
    block[56..64].copy_from_slice(&bit_len.to_be_bytes());
    sha256_compress(&mut h, &block);

    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(out, "{word:08x}");
    }
    Ok(out)
}

pub fn sha256_hex(data: &[u8]) -> String {
    sha256_reader(data).unwrap_or_default()
}

fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() || !clean.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

pub fn parse_ecdsa_p256_pubkey_hex(hex: &str) -> Option<[u8; 65]> {
    let raw = decode_hex_bytes(hex)?;
    if raw.len() != 65 || raw[0] != 0x04 {
        return None;
    }
    if raw[1..33].iter().all(|&b| b == 0) || raw[33..65].iter().all(|&b| b == 0) {
        return None;
    }
    let mut key = [0u8; 65];
    key.copy_from_slice(&raw);
    Some(key)
}

/// Decodes either a raw 64-byte `(r || s)` ECDSA P-256 signature or an ASN.1 DER
/// `SEQUENCE { INTEGER r, INTEGER s }` signature (as produced by `openssl dgst -sha256 -sign`).
pub fn decode_ecdsa_p256_signature(sig: &[u8]) -> Option<[u8; 64]> {
    fn parse_der_sig(sig: &[u8]) -> Option<[u8; 64]> {
        // ASN.1 DER: 0x30 <seq_len> 0x02 <r_len> <r> 0x02 <s_len> <s>
        if sig.len() < 8 || sig[0] != 0x30 {
            return None;
        }
        let seq_len = sig[1] as usize;
        if seq_len >= 0x80 || sig.len() != 2 + seq_len {
            return None;
        }
        fn parse_der_int(slice: &[u8]) -> Option<([u8; 32], &[u8])> {
            if slice.len() < 3 || slice[0] != 0x02 {
                return None;
            }
            let len = slice[1] as usize;
            if len == 0 || len >= 0x80 || slice.len() < 2 + len {
                return None;
            }
            let val = &slice[2..2 + len];
            let trimmed = if val.len() == 33 && val[0] == 0x00 {
                &val[1..]
            } else if val.len() <= 32 {
                val
            } else {
                return None;
            };
            let mut coord = [0u8; 32];
            coord[32 - trimmed.len()..].copy_from_slice(trimmed);
            Some((coord, &slice[2 + len..]))
        }
        let (r, rest) = parse_der_int(&sig[2..])?;
        let (s, tail) = parse_der_int(rest)?;
        if !tail.is_empty() {
            return None;
        }
        let mut raw = [0u8; 64];
        raw[..32].copy_from_slice(&r);
        raw[32..].copy_from_slice(&s);
        Some(raw)
    }
    if let Some(raw) = parse_der_sig(sig) {
        return Some(raw);
    }
    if sig.len() == 64 {
        let mut raw = [0u8; 64];
        raw.copy_from_slice(sig);
        return Some(raw);
    }
    None
}

#[cfg(windows)]
pub fn verify_ecdsa_p256_sha256(
    pubkey: &[u8; 65],
    sha256_digest: &[u8; 32],
    signature: &[u8],
) -> Result<(), String> {
    use windows::Win32::Security::Cryptography::{
        BCryptCloseAlgorithmProvider, BCryptDestroyKey, BCryptImportKeyPair,
        BCryptOpenAlgorithmProvider, BCryptVerifySignature, BCRYPT_ALG_HANDLE,
        BCRYPT_ECDSA_P256_ALGORITHM, BCRYPT_ECDSA_PUBLIC_P256_MAGIC, BCRYPT_ECCPUBLIC_BLOB,
        BCRYPT_FLAGS, BCRYPT_KEY_HANDLE, BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS,
    };

    if pubkey[0] != 0x04 {
        return Err("Invalid ECDSA P-256 public key format".to_string());
    }
    let raw_sig = decode_ecdsa_p256_signature(signature)
        .ok_or_else(|| "Invalid ECDSA P-256 signature encoding".to_string())?;

    struct AlgGuard(BCRYPT_ALG_HANDLE);
    impl Drop for AlgGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = BCryptCloseAlgorithmProvider(self.0, 0);
            }
        }
    }
    struct KeyGuard(BCRYPT_KEY_HANDLE);
    impl Drop for KeyGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = BCryptDestroyKey(self.0);
            }
        }
    }

    let mut alg = BCRYPT_ALG_HANDLE::default();
    unsafe {
        BCryptOpenAlgorithmProvider(
            &mut alg,
            BCRYPT_ECDSA_P256_ALGORITHM,
            None,
            BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS(0),
        )
    }
    .ok()
    .map_err(|e| format!("Failed to open ECDSA P-256 provider: {e}"))?;
    let _alg_guard = AlgGuard(alg);

    // BCRYPT_ECCKEY_BLOB header (dwMagic: u32, cbKey: u32) + X(32) + Y(32)
    let mut blob = [0u8; 8 + 64];
    blob[0..4].copy_from_slice(&BCRYPT_ECDSA_PUBLIC_P256_MAGIC.to_le_bytes());
    blob[4..8].copy_from_slice(&32u32.to_le_bytes());
    blob[8..72].copy_from_slice(&pubkey[1..65]);

    let mut key = BCRYPT_KEY_HANDLE::default();
    unsafe {
        BCryptImportKeyPair(alg, None, BCRYPT_ECCPUBLIC_BLOB, &mut key, &blob, 0)
    }
    .ok()
    .map_err(|e| format!("Failed to import release public key: {e}"))?;
    let _key_guard = KeyGuard(key);

    unsafe { BCryptVerifySignature(key, None, sha256_digest, &raw_sig, BCRYPT_FLAGS(0)) }
        .ok()
        .map_err(|_| "Update cryptographic signature verification failed".to_string())
}

#[cfg(not(windows))]
pub fn verify_ecdsa_p256_sha256(
    _pubkey: &[u8; 65],
    _sha256_digest: &[u8; 32],
    _signature: &[u8],
) -> Result<(), String> {
    Err("ECDSA P-256 signature verification requires Windows CNG".to_string())
}

pub fn verify_update_signature_with_key(
    pubkey_hex: &str,
    sha256_hex_str: &str,
    signature: &[u8],
) -> Result<(), String> {
    let pubkey = parse_ecdsa_p256_pubkey_hex(pubkey_hex)
        .ok_or_else(|| "Release signing public key is not configured".to_string())?;
    let digest_vec = decode_hex_bytes(sha256_hex_str)
        .filter(|d| d.len() == 32)
        .ok_or_else(|| "Invalid SHA-256 digest".to_string())?;
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&digest_vec);
    verify_ecdsa_p256_sha256(&pubkey, &digest, signature)
}

pub fn updates_dir() -> PathBuf {
    BrowserState::app_data_dir().join("updates")
}

pub fn staged_exe_path() -> PathBuf {
    updates_dir().join("tpt-browser.exe.staged")
}

fn staged_sha256_path() -> PathBuf {
    updates_dir().join("tpt-browser.exe.staged.sha256")
}

fn staged_sig_path() -> PathBuf {
    updates_dir().join("tpt-browser.exe.staged.sig")
}

pub fn has_staged_update() -> bool {
    staged_exe_path().is_file() && staged_sha256_path().is_file() && staged_sig_path().is_file()
}

pub fn cleanup_old_exe() {
    if let Ok(exe) = std::env::current_exe() {
        let old = PathBuf::from(format!("{}.old", exe.display()));
        if old.is_file() {
            let _ = std::fs::remove_file(old);
        }
    }
}

fn is_dir_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".tpt_update_probe_{}", std::process::id()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(probe);
            true
        }
        Err(_) => false,
    }
}

fn system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

const MAX_RELEASE_JSON_BYTES: usize = 1024 * 1024;

fn system_curl_path() -> Result<PathBuf, String> {
    let curl_path = system_root().join("System32").join("curl.exe");
    if curl_path.is_file() {
        Ok(curl_path)
    } else {
        Err("System curl.exe not found in System32".to_string())
    }
}

fn build_curl_cmd(
    url: &str,
    fail_on_http_error: bool,
    github_api_accept: bool,
    extra_args: &[&str],
) -> Result<Command, String> {
    let curl_path = system_curl_path()?;
    let mut cmd = Command::new(curl_path);
    let flags = if fail_on_http_error { "-fsS" } else { "-sS" };
    cmd.args([
        flags,
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-redirs",
        "0",
        "--connect-timeout",
        "10",
        "--max-time",
        "120",
        "-A",
        &format!("tpt-browser/{}", current_version()),
    ]);
    if github_api_accept {
        cmd.args(["-H", "Accept: application/vnd.github+json"]);
    }
    cmd.args(extra_args);
    cmd.args(["--", url]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    Ok(cmd)
}

fn parse_http_headers_last_status_and_location(hdrs: &str) -> (u16, Option<String>) {
    let mut last_status = 0u16;
    let mut last_loc = None;
    let mut cur_status = 0u16;
    let mut cur_is_proxy_connect = false;
    let mut cur_loc = None;
    for raw_line in hdrs.lines().chain(std::iter::once("")) {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            if cur_status != 0 {
                // Skip proxy tunnel "200 Connection established" and 1xx interim responses.
                let is_interim = (100..200).contains(&cur_status);
                if !is_interim && !cur_is_proxy_connect {
                    last_status = cur_status;
                    last_loc = cur_loc.take();
                } else {
                    cur_loc = None;
                }
                cur_status = 0;
                cur_is_proxy_connect = false;
            }
            continue;
        }
        if line.starts_with("HTTP/") {
            let mut parts = line.split_ascii_whitespace();
            let _ver = parts.next();
            cur_status = parts
                .next()
                .and_then(|c| c.parse::<u16>().ok())
                .unwrap_or(0);
            let reason = parts.collect::<Vec<_>>().join(" ");
            cur_is_proxy_connect =
                cur_status == 200 && reason.eq_ignore_ascii_case("connection established");
            cur_loc = None;
        } else if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("location") {
                cur_loc = Some(v.trim().to_string());
            }
        }
    }
    (last_status, last_loc)
}

fn resolve_trusted_redirect_url(start_url: &str, github_api_accept: bool) -> Result<String, String> {
    let mut current = start_url.to_string();
    for _ in 0..5 {
        if !is_trusted_release_url(&current) {
            return Err("Untrusted update redirect URL".to_string());
        }
        let use_gh_accept = github_api_accept
            && url::Url::parse(&current)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.eq_ignore_ascii_case("api.github.com")))
                .unwrap_or(false);
        // Use a 1-byte GET range instead of HEAD so GET-only pre-signed CDN URLs do not 403.
        let mut cmd = build_curl_cmd(&current, false, use_gh_accept, &["-D", "-", "-o", "NUL", "-r", "0-0"])?;
        let out = cmd.output().map_err(|e| format!("curl failed: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "Update redirect check failed (exit {})",
                out.status.code().unwrap_or(-1)
            ));
        }
        let hdrs = String::from_utf8_lossy(&out.stdout);
        let (status, loc_opt) = parse_http_headers_last_status_and_location(&hdrs);
        if status == 0 || status >= 400 {
            return Err(format!("Update server returned HTTP {status}"));
        }
        if (300..400).contains(&status) {
            let loc = loc_opt.ok_or_else(|| "Redirect missing Location header".to_string())?;
            let resolved = url::Url::parse(&current)
                .ok()
                .and_then(|base| base.join(&loc).ok())
                .map(|u| u.to_string())
                .unwrap_or(loc);
            current = resolved;
            continue;
        }
        return Ok(current);
    }
    Err("Too many update redirects".to_string())
}

fn fetch_bounded_bytes(url: &str, max_bytes: usize, github_api_accept: bool) -> Result<Vec<u8>, String> {
    let final_url = resolve_trusted_redirect_url(url, github_api_accept)?;
    if !is_trusted_release_url(&final_url) {
        return Err("Untrusted update URL".to_string());
    }
    let use_gh_accept = github_api_accept
        && url::Url::parse(&final_url)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.eq_ignore_ascii_case("api.github.com")))
            .unwrap_or(false);
    let max_str = max_bytes.to_string();
    let mut cmd = build_curl_cmd(&final_url, true, use_gh_accept, &["--max-filesize", &max_str])?;
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let mut child = cmd.spawn().map_err(|e| format!("curl failed: {e}"))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Failed to capture curl stdout".to_string())?;
    let mut buf = Vec::new();
    let read_res = stdout
        .by_ref()
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf);
    drop(stdout);
    if read_res.is_err() || buf.len() > max_bytes {
        let _ = child.kill();
        let _ = child.wait();
        return Err("Update metadata exceeds size limit".to_string());
    }
    let status = child.wait().map_err(|e| format!("curl failed: {e}"))?;
    if !status.success() {
        return Err(format!(
            "Update request failed (exit {})",
            status.code().unwrap_or(-1)
        ));
    }
    Ok(buf)
}

fn fetch_url_to_file(url: &str, dest: &Path, max_bytes: u64) -> Result<(), String> {
    let final_url = resolve_trusted_redirect_url(url, false)?;
    if !is_trusted_release_url(&final_url) {
        return Err("Untrusted update URL".to_string());
    }
    let max_str = max_bytes.to_string();
    let mut cmd = build_curl_cmd(&final_url, true, false, &["--max-filesize", &max_str])?;
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let mut child = cmd.spawn().map_err(|e| format!("curl failed: {e}"))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Failed to capture curl stdout".to_string())?;
    let mut out_file = std::fs::File::create(dest).map_err(|e| {
        let _ = child.kill();
        let _ = child.wait();
        format!("Failed to create download file: {e}")
    })?;
    let mut written: u64 = 0;
    let mut chunk = [0u8; 32 * 1024];
    loop {
        let n = match stdout.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                drop(out_file);
                drop(stdout);
                let _ = child.kill();
                let _ = child.wait();
                let _ = std::fs::remove_file(dest);
                return Err(format!("Download read failed: {e}"));
            }
        };
        written = written.saturating_add(n as u64);
        if written > max_bytes {
            drop(out_file);
            drop(stdout);
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_file(dest);
            return Err("Download exceeded maximum allowed size".to_string());
        }
        if let Err(e) = std::io::Write::write_all(&mut out_file, &chunk[..n]) {
            drop(out_file);
            drop(stdout);
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_file(dest);
            return Err(format!("Failed writing update file: {e}"));
        }
    }
    drop(out_file);
    drop(stdout);
    let status = child.wait().map_err(|e| format!("curl failed: {e}"))?;
    if !status.success() {
        let _ = std::fs::remove_file(dest);
        return Err(format!(
            "Download failed (exit {})",
            status.code().unwrap_or(-1)
        ));
    }
    Ok(())
}

pub fn check_and_stage_update(
    on_status: impl Fn(UpdateStatus),
) -> Result<UpdateStatus, String> {
    static UPDATE_CHECK_IN_FLIGHT: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    static NEXT_DL_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    struct InFlightReset;
    impl Drop for InFlightReset {
        fn drop(&mut self) {
            UPDATE_CHECK_IN_FLIGHT.store(false, std::sync::atomic::Ordering::Release);
        }
    }
    if UPDATE_CHECK_IN_FLIGHT
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
        .is_err()
    {
        return Err("An update check is already in progress.".to_string());
    }
    let _in_flight_guard = InFlightReset;

    on_status(UpdateStatus::Checking);
    let release_bytes =
        fetch_bounded_bytes(GITHUB_RELEASES_LATEST_URL, MAX_RELEASE_JSON_BYTES, true)
            .map_err(|_| "Could not reach GitHub Releases".to_string())?;
    let release: GithubRelease =
        serde_json::from_slice(&release_bytes).map_err(|e| format!("Invalid release JSON: {e}"))?;
    let cur = current_version();
    if !is_newer_version(cur, &release.tag_name) {
        let _ = std::fs::remove_file(staged_exe_path());
        let _ = std::fs::remove_file(staged_sha256_path());
        let _ = std::fs::remove_file(staged_sig_path());
        return Ok(UpdateStatus::UpToDate {
            current_version: cur.to_string(),
        });
    }

    let version = release
        .tag_name
        .trim()
        .trim_start_matches(['v', 'V'])
        .to_string();
    let release_url = if is_trusted_release_url(&release.html_url) {
        release.html_url
    } else {
        "https://github.com/viettpt357/tpt-browser/releases/latest".to_string()
    };

    let exe_asset = release.assets.iter().find(|a| a.name == EXE_ASSET_NAME);
    let sha_asset = release.assets.iter().find(|a| a.name == SHA256_ASSET_NAME);
    let sig_asset = release.assets.iter().find(|a| a.name == SIG_ASSET_NAME);
    if parse_ecdsa_p256_pubkey_hex(RELEASE_SIGNING_PUBLIC_KEY_HEX).is_none() {
        return Ok(UpdateStatus::Available {
            version,
            release_url,
        });
    }
    let (Some(exe_asset), Some(sha_asset), Some(sig_asset)) = (exe_asset, sha_asset, sig_asset)
    else {
        return Ok(UpdateStatus::Available {
            version,
            release_url,
        });
    };
    if !is_trusted_release_url(&exe_asset.browser_download_url)
        || !is_trusted_release_url(&sha_asset.browser_download_url)
        || !is_trusted_release_url(&sig_asset.browser_download_url)
    {
        return Ok(UpdateStatus::Available {
            version,
            release_url,
        });
    }

    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    if !exe_dir.as_deref().is_some_and(is_dir_writable) {
        return Ok(UpdateStatus::Available {
            version,
            release_url,
        });
    }

    on_status(UpdateStatus::Downloading {
        version: version.clone(),
    });
    let dir = updates_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("Failed to create updates dir: {e}"))?;
    let seq = NEXT_DL_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dl_path = dir.join(format!("tpt-browser.exe.{}.{seq}.downloading", std::process::id()));
    let _ = std::fs::remove_file(&dl_path);

    let sha_bytes = fetch_bounded_bytes(&sha_asset.browser_download_url, MAX_SHA256_BYTES, false)?;
    let expected_hex = parse_sha256_file(&String::from_utf8_lossy(&sha_bytes))
        .ok_or_else(|| "Invalid SHA-256 checksum file".to_string())?;

    let sig_bytes = fetch_bounded_bytes(&sig_asset.browser_download_url, MAX_SIG_BYTES, false)?;
    if sig_bytes.is_empty() || sig_bytes.len() > MAX_SIG_BYTES {
        return Err("Update signature size out of bounds".to_string());
    }

    if let Err(e) = fetch_url_to_file(&exe_asset.browser_download_url, &dl_path, MAX_UPDATE_BYTES) {
        let _ = std::fs::remove_file(&dl_path);
        return Err(e);
    }
    let meta = std::fs::metadata(&dl_path).map_err(|e| format!("Failed to stat update: {e}"))?;
    if meta.len() == 0 || meta.len() > MAX_UPDATE_BYTES {
        let _ = std::fs::remove_file(&dl_path);
        return Err("Update binary size out of bounds".to_string());
    }
    let dl_file =
        std::fs::File::open(&dl_path).map_err(|e| format!("Failed to read update: {e}"))?;
    let actual_hex =
        sha256_reader(dl_file).map_err(|e| format!("Failed to hash update: {e}"))?;
    if actual_hex != expected_hex {
        let _ = std::fs::remove_file(&dl_path);
        return Err("Update SHA-256 verification failed".to_string());
    }
    if let Err(e) =
        verify_update_signature_with_key(RELEASE_SIGNING_PUBLIC_KEY_HEX, &actual_hex, &sig_bytes)
    {
        let _ = std::fs::remove_file(&dl_path);
        return Err(e);
    }

    let staged = staged_exe_path();
    let _ = std::fs::remove_file(&staged);
    std::fs::rename(&dl_path, &staged).map_err(|e| {
        let _ = std::fs::remove_file(&dl_path);
        format!("Failed to stage update: {e}")
    })?;
    std::fs::write(staged_sha256_path(), &actual_hex).map_err(|e| {
        let _ = std::fs::remove_file(&staged);
        format!("Failed to write staged checksum: {e}")
    })?;
    std::fs::write(staged_sig_path(), &sig_bytes).map_err(|e| {
        let _ = std::fs::remove_file(&staged);
        let _ = std::fs::remove_file(staged_sha256_path());
        format!("Failed to write staged signature: {e}")
    })?;

    Ok(UpdateStatus::Ready {
        version,
        release_url,
    })
}

fn build_swap_script(pid: u32, relaunch: bool) -> String {
    build_swap_script_with_delay(pid, relaunch, 300)
}

fn build_swap_script_with_delay(pid: u32, relaunch: bool, retry_ms: u32) -> String {
    let relaunch_block = if relaunch {
        "Start-Process -FilePath $target\n"
    } else {
        ""
    };

    // Read all paths from env vars (no string interpolation) and prepend UTF-8 BOM for PowerShell 5.1.
    format!(
        "\u{FEFF}$target = $env:TPT_UPDATE_TARGET\n\
         $staged = $env:TPT_UPDATE_STAGED\n\
         $backup = $env:TPT_UPDATE_BACKUP\n\
         $self = $env:TPT_UPDATE_SELF\n\
         $expectedHash = $env:TPT_UPDATE_EXPECTED_SHA256\n\
         try {{ Wait-Process -Id {pid} -Timeout 30 -ErrorAction SilentlyContinue }} catch {{}}\n\
         if (Get-Process -Id {pid} -ErrorAction SilentlyContinue) {{\n\
           Remove-Item -LiteralPath $self -Force -ErrorAction SilentlyContinue\n\
           exit 1\n\
         }}\n\
         if ([string]::IsNullOrWhiteSpace($expectedHash)) {{\n\
           Remove-Item -LiteralPath $self -Force -ErrorAction SilentlyContinue\n\
           exit 1\n\
         }}\n\
         $actualHash = (Get-FileHash -LiteralPath $staged -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash\n\
         if (-not $actualHash -or ($actualHash -ine $expectedHash.Trim())) {{\n\
           Remove-Item -LiteralPath $self -Force -ErrorAction SilentlyContinue\n\
           exit 1\n\
         }}\n\
         $swapped = $false\n\
         for ($i = 0; $i -lt 20; $i++) {{\n\
           try {{\n\
             if ((Test-Path -LiteralPath $target) -and (Test-Path -LiteralPath $backup)) {{ Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue }}\n\
             if (Test-Path -LiteralPath $target) {{ Move-Item -LiteralPath $target -Destination $backup -Force -ErrorAction Stop }}\n\
             try {{\n\
               Move-Item -LiteralPath $staged -Destination $target -Force -ErrorAction Stop\n\
               $swapped = $true\n\
               break\n\
             }} catch {{\n\
               if (Test-Path -LiteralPath $backup) {{ Move-Item -LiteralPath $backup -Destination $target -Force -ErrorAction SilentlyContinue }}\n\
               throw\n\
             }}\n\
           }} catch {{\n\
             Start-Sleep -Milliseconds {retry_ms}\n\
           }}\n\
         }}\n\
         Remove-Item -LiteralPath $self -Force -ErrorAction SilentlyContinue\n\
         if ($swapped) {{\n\
           Remove-Item -LiteralPath ($staged + '.sha256') -Force -ErrorAction SilentlyContinue\n\
           Remove-Item -LiteralPath ($staged + '.sig') -Force -ErrorAction SilentlyContinue\n\
         {relaunch_block}}}\n",
    )
}

fn verify_staged_update_with_key(
    staged: &Path,
    sha_path: &Path,
    sig_path: &Path,
    pubkey_hex: &str,
) -> Result<String, String> {
    let cleanup = || {
        let _ = std::fs::remove_file(staged);
        let _ = std::fs::remove_file(sha_path);
        let _ = std::fs::remove_file(sig_path);
    };
    let expected_hex = std::fs::read_to_string(sha_path)
        .ok()
        .and_then(|s| parse_sha256_file(&s))
        .ok_or_else(|| {
            cleanup();
            "Staged update integrity checksum missing".to_string()
        })?;
    let sig_bytes = std::fs::read(sig_path)
        .ok()
        .filter(|b| !b.is_empty() && b.len() <= MAX_SIG_BYTES)
        .ok_or_else(|| {
            cleanup();
            "Staged update cryptographic signature missing".to_string()
        })?;
    let staged_file =
        std::fs::File::open(staged).map_err(|e| format!("Failed to read staged update: {e}"))?;
    let actual_hex =
        sha256_reader(staged_file).map_err(|e| format!("Failed to hash staged update: {e}"))?;
    if actual_hex != expected_hex {
        cleanup();
        return Err("Staged update integrity check failed".to_string());
    }
    if let Err(e) = verify_update_signature_with_key(pubkey_hex, &actual_hex, &sig_bytes) {
        cleanup();
        return Err(e);
    }
    Ok(actual_hex)
}

pub fn spawn_swap_on_exit(relaunch: bool) -> Result<(), String> {
    let staged = staged_exe_path();
    if !staged.is_file() {
        return Err("No staged update found".to_string());
    }
    let expected_sha256 = verify_staged_update_with_key(
        &staged,
        &staged_sha256_path(),
        &staged_sig_path(),
        RELEASE_SIGNING_PUBLIC_KEY_HEX,
    )?;
    let target =
        std::env::current_exe().map_err(|e| format!("Failed to resolve current exe: {e}"))?;
    let backup = PathBuf::from(format!("{}.old", target.display()));
    let pid = std::process::id();
    let script_path = updates_dir().join("apply_update.ps1");

    let script = build_swap_script(pid, relaunch);

    std::fs::write(&script_path, script)
        .map_err(|e| format!("Failed to write update helper script: {e}"))?;

    let ps_path = system_root()
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    if !ps_path.is_file() {
        return Err("System powershell.exe not found in System32".to_string());
    }
    let mut cmd = Command::new(ps_path);
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
    ])
    .arg(&script_path)
    .env("TPT_UPDATE_TARGET", &target)
    .env("TPT_UPDATE_STAGED", &staged)
    .env("TPT_UPDATE_BACKUP", &backup)
    .env("TPT_UPDATE_SELF", &script_path)
    .env("TPT_UPDATE_EXPECTED_SHA256", &expected_sha256);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.spawn()
        .map_err(|e| format!("Failed to launch update helper: {e}"))?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum VpnAddonInstallStatus {
    #[default]
    Idle,
    Checking,
    Downloading,
    Installed,
    Error {
        message: String,
    },
}

pub fn vpn_addons_dir() -> PathBuf {
    BrowserState::app_data_dir().join("addons")
}

pub fn installed_vpn_addon_path() -> PathBuf {
    vpn_addons_dir().join(VPN_ADDON_EXE_NAME)
}

pub fn resolve_vpn_addon_exe_path() -> Option<PathBuf> {
    let installed = installed_vpn_addon_path();
    if installed.is_file() {
        return Some(installed);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(VPN_ADDON_EXE_NAME);
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    None
}

static VPN_ADDON_INSTALLED_CACHE: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(0);

pub fn invalidate_vpn_addon_installed_cache() {
    VPN_ADDON_INSTALLED_CACHE.store(0, std::sync::atomic::Ordering::Release);
}

pub fn is_vpn_addon_installed() -> bool {
    match VPN_ADDON_INSTALLED_CACHE.load(std::sync::atomic::Ordering::Acquire) {
        1 => false,
        2 => true,
        _ => {
            let installed = resolve_vpn_addon_exe_path().is_some();
            VPN_ADDON_INSTALLED_CACHE.store(
                if installed { 2 } else { 1 },
                std::sync::atomic::Ordering::Release,
            );
            installed
        }
    }
}

fn sidecar_path_with_suffix(base: &Path, suffix: &str) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn read_bounded_file(path: &Path, max_bytes: usize, label: &str) -> Result<Vec<u8>, String> {
    let f = std::fs::File::open(path).map_err(|_| format!("Missing {label}"))?;
    let mut buf = Vec::new();
    f.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read {label}: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!("{label} exceeds maximum allowed size"));
    }
    Ok(buf)
}

fn open_verified_exe_readonly(exe_path: &Path) -> Result<std::fs::File, String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        // Deny write/delete sharing while we hold this handle across hash + Command::spawn (prevents TOCTOU swap).
        opts.share_mode(FILE_SHARE_READ);
    }
    let file = opts
        .open(exe_path)
        .map_err(|e| format!("Failed to open VPN binary: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed to stat VPN binary: {e}"))?;
    if !meta.is_file() || meta.len() > MAX_UPDATE_BYTES {
        return Err("VPN binary has invalid type or exceeds maximum allowed size".to_string());
    }
    Ok(file)
}

/// Verifies `tpt-vpn.exe` integrity (and ECDSA P-256 signature when configured) and returns an
/// open `FILE_SHARE_READ`-locked `File` guard that callers must hold across `Command::spawn()`.
pub fn verify_vpn_addon_binary_with_key(
    exe_path: &Path,
    pubkey_hex: &str,
) -> Result<std::fs::File, String> {
    if !exe_path.is_file() {
        return Err(format!("VPN add-on binary not found: {}", exe_path.display()));
    }
    let mut file = open_verified_exe_readonly(exe_path)?;
    let sha_path = sidecar_path_with_suffix(exe_path, ".sha256");
    let sig_path = sidecar_path_with_suffix(exe_path, ".sig");
    if pubkey_hex.trim().is_empty() {
        // shortcut: unsigned local/CI builds leave RELEASE_SIGNING_PUBLIC_KEY_HEX empty;
        // once the release ECDSA P-256 public key is embedded, launch-time verification always fails closed.
        if sha_path.is_file() {
            let sha_bytes = read_bounded_file(&sha_path, MAX_SHA256_BYTES, "VPN checksum (.sha256)")?;
            let sha_text = std::str::from_utf8(&sha_bytes)
                .map_err(|_| "Invalid UTF-8 in VPN checksum (.sha256)".to_string())?;
            let expected_hex = parse_sha256_file(sha_text)
                .ok_or_else(|| "Invalid VPN SHA-256 sidecar file".to_string())?;
            let actual_hex =
                sha256_reader(&mut file).map_err(|e| format!("Failed to hash VPN binary: {e}"))?;
            if actual_hex != expected_hex {
                return Err("Installed VPN binary failed SHA-256 verification".to_string());
            }
        }
        return Ok(file);
    }
    let sha_bytes = read_bounded_file(
        &sha_path,
        MAX_SHA256_BYTES,
        "VPN add-on checksum (.sha256); refusing to launch",
    )?;
    let sha_text = std::str::from_utf8(&sha_bytes)
        .map_err(|_| "Invalid VPN add-on checksum (.sha256)".to_string())?;
    let expected_hex = parse_sha256_file(sha_text)
        .ok_or_else(|| "Invalid VPN add-on checksum (.sha256)".to_string())?;
    let sig_bytes = read_bounded_file(
        &sig_path,
        MAX_SIG_BYTES,
        "VPN add-on signature (.sig); refusing to launch",
    )?;
    let actual_hex =
        sha256_reader(&mut file).map_err(|e| format!("Failed to hash VPN binary: {e}"))?;
    if actual_hex != expected_hex {
        return Err("VPN add-on binary failed SHA-256 verification".to_string());
    }
    verify_update_signature_with_key(pubkey_hex, &actual_hex, &sig_bytes)?;
    Ok(file)
}

pub fn verify_vpn_addon_binary(exe_path: &Path) -> Result<std::fs::File, String> {
    verify_vpn_addon_binary_with_key(exe_path, RELEASE_SIGNING_PUBLIC_KEY_HEX)
}

pub fn uninstall_vpn_addon() -> Result<(), String> {
    let dir = vpn_addons_dir();
    let installed = installed_vpn_addon_path();
    let removed_installed = if installed.is_file() {
        std::fs::remove_file(&installed)
            .map_err(|e| format!("Failed to remove VPN add-on: {e}"))?;
        true
    } else {
        false
    };
    let _ = std::fs::remove_file(sidecar_path_with_suffix(&installed, ".sha256"));
    let _ = std::fs::remove_file(sidecar_path_with_suffix(&installed, ".sig"));
    if let Ok(entries) = std::fs::read_dir(&dir) {
        let prefix = format!("{VPN_ADDON_EXE_NAME}.");
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.starts_with(&prefix) && s.ends_with(".part") {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    invalidate_vpn_addon_installed_cache();
    if !removed_installed && resolve_vpn_addon_exe_path().is_some() {
        return Err(
            "VPN add-on (tpt-vpn.exe) is located beside tpt-browser.exe; delete it manually next to the browser binary to uninstall."
                .to_string(),
        );
    }
    Ok(())
}

pub fn download_and_install_vpn_addon(
    on_progress: impl Fn(VpnAddonInstallStatus),
) -> Result<PathBuf, String> {
    parse_ecdsa_p256_pubkey_hex(RELEASE_SIGNING_PUBLIC_KEY_HEX).ok_or_else(|| {
        "VPN add-on signing public key is not configured in this build; refusing unsigned download."
            .to_string()
    })?;
    on_progress(VpnAddonInstallStatus::Checking);
    let body = fetch_bounded_bytes(GITHUB_RELEASES_LATEST_URL, 2 * 1024 * 1024, true)?;
    let release: GithubRelease =
        serde_json::from_slice(&body).map_err(|e| format!("Invalid release JSON: {e}"))?;
    let exe_asset = release
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(VPN_ADDON_EXE_NAME))
        .ok_or_else(|| {
            format!("Release {} does not include {VPN_ADDON_EXE_NAME}", release.tag_name)
        })?;
    let sha_asset = release
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(VPN_ADDON_SHA256_NAME))
        .ok_or_else(|| {
            format!(
                "Release {} does not include {VPN_ADDON_SHA256_NAME}",
                release.tag_name
            )
        })?;
    let sig_asset = release
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(VPN_ADDON_SIG_NAME))
        .ok_or_else(|| {
            format!(
                "Release {} does not include {VPN_ADDON_SIG_NAME}",
                release.tag_name
            )
        })?;
    if !is_trusted_release_url(&exe_asset.browser_download_url)
        || !is_trusted_release_url(&sha_asset.browser_download_url)
        || !is_trusted_release_url(&sig_asset.browser_download_url)
    {
        return Err("Untrusted release download URL".to_string());
    }

    on_progress(VpnAddonInstallStatus::Downloading);
    let dir = vpn_addons_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("Failed to create addons dir: {e}"))?;
    static VPN_PART_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = VPN_PART_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let part_path = dir.join(format!(
        "{VPN_ADDON_EXE_NAME}.{}.{seq}.part",
        std::process::id()
    ));
    let dest_path = installed_vpn_addon_path();
    let dest_sha_path = sidecar_path_with_suffix(&dest_path, ".sha256");
    let dest_sig_path = sidecar_path_with_suffix(&dest_path, ".sig");

    struct PartCleanupGuard(PathBuf);
    impl Drop for PartCleanupGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _part_cleanup = PartCleanupGuard(part_path.clone());

    let sha_bytes = fetch_bounded_bytes(&sha_asset.browser_download_url, MAX_SHA256_BYTES, false)?;
    let sha_text = std::str::from_utf8(&sha_bytes)
        .map_err(|_| "Invalid UTF-8 in VPN checksum file".to_string())?;
    let expected_hex =
        parse_sha256_file(sha_text).ok_or_else(|| "Invalid VPN SHA-256 file".to_string())?;

    let sig_bytes = fetch_bounded_bytes(&sig_asset.browser_download_url, MAX_SIG_BYTES, false)?;

    fetch_url_to_file(&exe_asset.browser_download_url, &part_path, MAX_UPDATE_BYTES)?;
    let file = std::fs::File::open(&part_path)
        .map_err(|e| format!("Failed to open downloaded VPN binary: {e}"))?;
    let actual_hex = sha256_reader(file)
        .map_err(|e| format!("Failed to hash downloaded VPN binary: {e}"))?;
    if actual_hex != expected_hex {
        return Err("Downloaded VPN binary failed SHA-256 verification".to_string());
    }
    verify_update_signature_with_key(RELEASE_SIGNING_PUBLIC_KEY_HEX, &actual_hex, &sig_bytes)?;
    if dest_path.exists() {
        let _ = std::fs::remove_file(&dest_path);
    }
    std::fs::rename(&part_path, &dest_path)
        .map_err(|e| format!("Failed to install VPN binary: {e}"))?;
    if let Err(e) = std::fs::write(&dest_sha_path, format!("{actual_hex}  {VPN_ADDON_EXE_NAME}\n"))
        .and_then(|()| std::fs::write(&dest_sig_path, &sig_bytes))
    {
        let _ = std::fs::remove_file(&dest_path);
        let _ = std::fs::remove_file(&dest_sha_path);
        let _ = std::fs::remove_file(&dest_sig_path);
        return Err(format!("Failed to persist VPN signature metadata: {e}"));
    }
    invalidate_vpn_addon_installed_cache();
    on_progress(VpnAddonInstallStatus::Installed);
    Ok(dest_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_semver_and_compare() {
        assert_eq!(parse_semver("0.1.0"), Some((0, 1, 0)));
        assert_eq!(parse_semver("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_semver("V2.4"), Some((2, 4, 0)));
        assert_eq!(parse_semver("1.0.0-alpha"), None);
        assert_eq!(parse_semver("invalid"), None);
        assert!(is_newer_version("0.1.0", "v0.1.1"));
        assert!(is_newer_version("0.1.9", "0.2.0"));
        assert!(!is_newer_version("0.2.0", "v0.2.0"));
        assert!(!is_newer_version("0.2.0", "0.1.9"));
    }

    #[test]
    fn test_sha256_and_checksum_parser() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // NIST two-block vector (56 bytes — crosses the 56-byte padding boundary)
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // Multi-chunk vector spanning > 8192-byte read buffer
        assert_eq!(
            sha256_hex(&vec![b'a'; 1_000_000]),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
        assert_eq!(
            parse_sha256_file("BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD  tpt-browser.exe\n"),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".to_string())
        );
        assert_eq!(parse_sha256_file("not-a-hash"), None);
    }

    #[test]
    fn test_trusted_release_url() {
        assert!(is_trusted_release_url(
            "https://github.com/viettpt357/tpt-browser/releases/latest"
        ));
        assert!(is_trusted_release_url(
            "https://objects.githubusercontent.com/github-production-release-asset/123"
        ));
        assert!(!is_trusted_release_url("http://github.com/x"));
        assert!(!is_trusted_release_url("https://evil.example/tpt-browser.exe"));
    }

    #[test]
    fn test_swap_script_has_utf8_bom_and_uses_env_vars() {
        let script = build_swap_script(4242, true);
        assert!(script.starts_with('\u{FEFF}'));
        assert!(script.contains("$target = $env:TPT_UPDATE_TARGET"));
        assert!(script.contains("$staged = $env:TPT_UPDATE_STAGED"));
        assert!(script.contains("Get-Process -Id 4242"));
        assert!(script.contains("($staged + '.sha256')"));
        assert!(script.contains("($staged + '.sig')"));
        assert!(script.contains("Start-Process -FilePath $target"));
        let no_relaunch = build_swap_script(4242, false);
        assert!(!no_relaunch.contains("Start-Process"));
        assert!(no_relaunch.contains("Move-Item -LiteralPath $backup -Destination $target"));
    }

    #[test]
    fn test_sha256_file_matches_in_memory_hash() {
        let dir = std::env::temp_dir().join(format!("tpt_updater_sha_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("payload.bin");
        let payload = vec![0x5Au8; 20_000];
        std::fs::write(&path, &payload).unwrap();
        assert_eq!(
            sha256_reader(std::fs::File::open(&path).unwrap()).unwrap(),
            sha256_hex(&payload)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_swap_script_executes_swap_and_preserves_target_on_missing_staged() {
        let ps = system_root()
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        let dir = std::env::temp_dir().join(format!("tpt_updater_swap_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let run_script = |target: &Path, staged: &Path, backup: &Path, script_path: &Path, expected: &str| {
            let script = build_swap_script_with_delay(999_999_999, false, 10);
            std::fs::write(script_path, script).unwrap();
            Command::new(&ps)
                .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
                .arg(script_path)
                .env("TPT_UPDATE_TARGET", target)
                .env("TPT_UPDATE_STAGED", staged)
                .env("TPT_UPDATE_BACKUP", backup)
                .env("TPT_UPDATE_SELF", script_path)
                .env("TPT_UPDATE_EXPECTED_SHA256", expected)
                .status()
                .expect("run powershell swap script")
        };

        // 1) Successful swap replaces target, moves old binary to backup, deletes staged sidecars & self
        let target = dir.join("app.exe");
        let staged = dir.join("app.staged.exe");
        let staged_sha = dir.join("app.staged.exe.sha256");
        let staged_sig = dir.join("app.staged.exe.sig");
        let backup = dir.join("app.exe.old");
        let script_ok = dir.join("apply_ok.ps1");
        std::fs::write(&target, b"OLD_BIN").unwrap();
        std::fs::write(&staged, b"NEW_BIN").unwrap();
        std::fs::write(&staged_sha, b"deadbeef").unwrap();
        std::fs::write(&staged_sig, b"sig").unwrap();
        let ok_hash = sha256_hex(b"NEW_BIN");
        assert!(run_script(&target, &staged, &backup, &script_ok, &ok_hash).success());
        assert_eq!(std::fs::read(&target).unwrap(), b"NEW_BIN");
        assert_eq!(std::fs::read(&backup).unwrap(), b"OLD_BIN");
        assert!(!staged.exists());
        assert!(!staged_sha.exists());
        assert!(!staged_sig.exists());
        assert!(!script_ok.exists());

        // 2) Missing staged file fails closed so original target stays intact
        let target2 = dir.join("app2.exe");
        let staged2 = dir.join("missing.staged.exe");
        let backup2 = dir.join("app2.exe.old");
        let script_rb = dir.join("apply_rb.ps1");
        std::fs::write(&target2, b"KEEP_ME").unwrap();
        assert!(!run_script(&target2, &staged2, &backup2, &script_rb, &ok_hash).success());
        assert_eq!(std::fs::read(&target2).unwrap(), b"KEEP_ME");
        assert!(!script_rb.exists());

        // 3) Tampered staged file (SHA-256 mismatch) fails closed so original target stays intact
        let target3 = dir.join("app3.exe");
        let staged3 = dir.join("tampered.staged.exe");
        let backup3 = dir.join("app3.exe.old");
        let script_bad = dir.join("apply_bad.ps1");
        std::fs::write(&target3, b"KEEP_ME_TOO").unwrap();
        std::fs::write(&staged3, b"EVIL_BIN").unwrap();
        assert!(!run_script(&target3, &staged3, &backup3, &script_bad, &ok_hash).success());
        assert_eq!(std::fs::read(&target3).unwrap(), b"KEEP_ME_TOO");
        assert!(!script_bad.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_parse_http_headers_last_status_and_location() {
        let direct = "HTTP/2 302 \r\nLocation: https://objects.githubusercontent.com/a\r\n\r\n";
        assert_eq!(
            parse_http_headers_last_status_and_location(direct),
            (302, Some("https://objects.githubusercontent.com/a".to_string()))
        );
        let proxied = "HTTP/1.1 200 Connection established\r\n\r\nHTTP/2 302\r\nlocation: https://objects.githubusercontent.com/b\r\n\r\n";
        assert_eq!(
            parse_http_headers_last_status_and_location(proxied),
            (302, Some("https://objects.githubusercontent.com/b".to_string()))
        );
        assert_eq!(
            parse_http_headers_last_status_and_location("HTTP/1.1 404 Not Found\r\n\r\n"),
            (404, None)
        );
        assert_eq!(
            parse_http_headers_last_status_and_location("HTTP/1.1 200 Connection established\r\n\r\n"),
            (0, None)
        );
        assert_eq!(parse_http_headers_last_status_and_location(""), (0, None));
    }

    #[cfg(windows)]
    fn ephemeral_test_p256_sign(digest: &[u8; 32]) -> (String, Vec<u8>, [u8; 64]) {
        use windows::Win32::Security::Cryptography::{
            BCryptCloseAlgorithmProvider, BCryptDestroyKey, BCryptExportKey,
            BCryptFinalizeKeyPair, BCryptGenerateKeyPair, BCryptOpenAlgorithmProvider,
            BCryptSignHash, BCRYPT_ALG_HANDLE, BCRYPT_ECCPUBLIC_BLOB,
            BCRYPT_ECDSA_P256_ALGORITHM, BCRYPT_FLAGS, BCRYPT_KEY_HANDLE,
            BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS,
        };
        let mut alg = BCRYPT_ALG_HANDLE::default();
        unsafe {
            BCryptOpenAlgorithmProvider(
                &mut alg,
                BCRYPT_ECDSA_P256_ALGORITHM,
                None,
                BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS(0),
            )
            .unwrap();
        }
        let mut key = BCRYPT_KEY_HANDLE::default();
        unsafe {
            BCryptGenerateKeyPair(alg, &mut key, 256, 0).unwrap();
            BCryptFinalizeKeyPair(key, 0).unwrap();
        }
        let mut pub_blob = [0u8; 72];
        let mut pub_len = 0u32;
        unsafe {
            BCryptExportKey(key, None, BCRYPT_ECCPUBLIC_BLOB, Some(&mut pub_blob), &mut pub_len, 0)
                .unwrap();
        }
        let mut pub_hex = String::from("04");
        for b in &pub_blob[8..72] {
            use std::fmt::Write;
            let _ = write!(pub_hex, "{b:02x}");
        }
        let mut raw_sig = [0u8; 64];
        let mut sig_len = 0u32;
        unsafe {
            BCryptSignHash(key, None, digest, Some(&mut raw_sig), &mut sig_len, BCRYPT_FLAGS(0))
                .unwrap();
            let _ = BCryptDestroyKey(key);
            let _ = BCryptCloseAlgorithmProvider(alg, 0);
        }
        assert_eq!(sig_len, 64);

        let encode_der_int = |coord: &[u8]| -> Vec<u8> {
            let trimmed = match coord.iter().position(|&b| b != 0) {
                Some(i) => &coord[i..],
                None => &[0u8][..],
            };
            let mut out = vec![0x02];
            if trimmed[0] & 0x80 != 0 {
                out.push((trimmed.len() + 1) as u8);
                out.push(0x00);
            } else {
                out.push(trimmed.len() as u8);
            }
            out.extend_from_slice(trimmed);
            out
        };
        let mut body = encode_der_int(&raw_sig[..32]);
        body.extend_from_slice(&encode_der_int(&raw_sig[32..]));
        let mut der = vec![0x30, body.len() as u8];
        der.extend_from_slice(&body);
        (pub_hex, der, raw_sig)
    }

    #[cfg(windows)]
    #[test]
    fn test_ecdsa_p256_signature_verification_and_fail_closed() {
        let payload = b"tpt-browser-update-payload";
        let hex = sha256_hex(payload);
        let digest_bytes = decode_hex_bytes(&hex).unwrap();
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&digest_bytes);

        let (pub_hex, der_sig, raw_sig) = ephemeral_test_p256_sign(&digest);

        // Both OpenSSL DER and raw 64-byte signatures verify against matching key + digest
        assert!(verify_update_signature_with_key(&pub_hex, &hex, &der_sig).is_ok());
        assert!(verify_update_signature_with_key(&pub_hex, &hex, &raw_sig).is_ok());

        // Tampered digest must fail
        let bad_hex = sha256_hex(b"tampered-payload");
        assert!(verify_update_signature_with_key(&pub_hex, &bad_hex, &der_sig).is_err());

        // Wrong key must fail
        let (other_pub_hex, _, _) = ephemeral_test_p256_sign(&digest);
        assert!(verify_update_signature_with_key(&other_pub_hex, &hex, &der_sig).is_err());

        // Unconfigured embedded key fails closed
        assert!(verify_update_signature_with_key(RELEASE_SIGNING_PUBLIC_KEY_HEX, &hex, &der_sig).is_err());
        assert!(verify_update_signature_with_key(&"0".repeat(130), &hex, &der_sig).is_err());

        // Malformed / truncated DER fails cleanly
        assert!(decode_ecdsa_p256_signature(&[0x30, 0x02, 0x02, 0x00]).is_none());
        assert!(verify_update_signature_with_key(&pub_hex, &hex, b"not-a-sig").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn test_verify_staged_update() {
        let dir = std::env::temp_dir().join(format!("tpt_updater_verify_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let staged = dir.join("app.staged.exe");
        let sha_path = dir.join("app.staged.exe.sha256");
        let sig_path = dir.join("app.staged.exe.sig");

        let payload = b"payload";
        let hex = sha256_hex(payload);
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&decode_hex_bytes(&hex).unwrap());
        let (pub_hex, der_sig, _) = ephemeral_test_p256_sign(&digest);

        // Missing checksum removes staged file
        std::fs::write(&staged, payload).unwrap();
        assert!(verify_staged_update_with_key(&staged, &sha_path, &sig_path, &pub_hex).is_err());
        assert!(!staged.exists());

        // Mismatched checksum removes staged file and sidecars
        std::fs::write(&staged, payload).unwrap();
        std::fs::write(&sha_path, "0".repeat(64)).unwrap();
        std::fs::write(&sig_path, &der_sig).unwrap();
        assert!(verify_staged_update_with_key(&staged, &sha_path, &sig_path, &pub_hex).is_err());
        assert!(!staged.exists());
        assert!(!sha_path.exists());
        assert!(!sig_path.exists());

        // Missing signature removes staged file and checksum
        std::fs::write(&staged, payload).unwrap();
        std::fs::write(&sha_path, &hex).unwrap();
        assert!(verify_staged_update_with_key(&staged, &sha_path, &sig_path, &pub_hex).is_err());
        assert!(!staged.exists());
        assert!(!sha_path.exists());

        // Invalid signature removes all staged files
        std::fs::write(&staged, payload).unwrap();
        std::fs::write(&sha_path, &hex).unwrap();
        std::fs::write(&sig_path, vec![0xAA; 64]).unwrap();
        assert!(verify_staged_update_with_key(&staged, &sha_path, &sig_path, &pub_hex).is_err());
        assert!(!staged.exists());
        assert!(!sig_path.exists());

        // Matching checksum + valid signature succeeds and preserves staged file
        std::fs::write(&staged, payload).unwrap();
        std::fs::write(&sha_path, &hex).unwrap();
        std::fs::write(&sig_path, &der_sig).unwrap();
        assert!(verify_staged_update_with_key(&staged, &sha_path, &sig_path, &pub_hex).is_ok());
        assert!(staged.exists());

        // Untrusted URLs fail redirect resolution immediately before invoking curl
        assert!(resolve_trusted_redirect_url("https://evil.example/tpt-browser.exe", false).is_err());
        assert!(resolve_trusted_redirect_url("http://github.com/viettpt357/tpt-browser/releases/latest", true).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn test_build_curl_cmd_places_all_flags_before_double_dash() {
        let url = "https://api.github.com/repos/viettpt357/tpt-browser/releases/latest";
        let cmd = build_curl_cmd(url, false, true, &["-D", "-", "-o", "NUL", "-r", "0-0"]).unwrap();
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let dd_idx = args.iter().position(|a| a == "--").expect("missing --");
        assert_eq!(args.len(), dd_idx + 2, "url must be the sole arg after --: {args:?}");
        assert_eq!(args[dd_idx + 1], url);
        let before = &args[..dd_idx];
        assert!(before.iter().any(|a| a == "-D"));
        assert!(before.iter().any(|a| a == "0-0"));
        assert!(before.iter().any(|a| a == "Accept: application/vnd.github+json"));
    }

    #[cfg(windows)]
    #[test]
    fn test_vpn_addon_download_fails_closed_and_launch_verify_checks_sig() {
        if RELEASE_SIGNING_PUBLIC_KEY_HEX.trim().is_empty() {
            let err = download_and_install_vpn_addon(|_| {})
                .expect_err("download_and_install_vpn_addon must fail closed without a signing key");
            assert!(err.contains("signing public key"), "unexpected err: {err}");
        }

        let dir = std::env::temp_dir().join(format!("tpt_vpn_verify_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("tpt-vpn.exe");
        let sha_path = sidecar_path_with_suffix(&exe, ".sha256");
        let sig_path = sidecar_path_with_suffix(&exe, ".sig");

        let payload = b"vpn-sidecar-binary-bytes";
        let hex = sha256_hex(payload);
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&decode_hex_bytes(&hex).unwrap());
        let (pub_hex, der_sig, _) = ephemeral_test_p256_sign(&digest);

        std::fs::write(&exe, payload).unwrap();
        // Missing sidecars fail closed when a public key is configured
        assert!(verify_vpn_addon_binary_with_key(&exe, &pub_hex).is_err());

        std::fs::write(&sha_path, format!("{hex}  tpt-vpn.exe\n")).unwrap();
        assert!(verify_vpn_addon_binary_with_key(&exe, &pub_hex).is_err());

        std::fs::write(&sig_path, &der_sig).unwrap();
        assert!(verify_vpn_addon_binary_with_key(&exe, &pub_hex).is_ok());

        // Tampering with binary fails verification
        std::fs::write(&exe, b"tampered-vpn-sidecar").unwrap();
        assert!(verify_vpn_addon_binary_with_key(&exe, &pub_hex).is_err());

        // Wrong key fails verification
        std::fs::write(&exe, payload).unwrap();
        let (other_pub, _, _) = ephemeral_test_p256_sign(&digest);
        assert!(verify_vpn_addon_binary_with_key(&exe, &other_pub).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_decode_ecdsa_p256_signature_prefers_64_byte_der() {
        let mut der64 = Vec::with_capacity(64);
        der64.extend_from_slice(&[0x30, 0x3e, 0x02, 0x1d]);
        der64.extend(1u8..=29u8);
        der64.extend_from_slice(&[0x02, 0x1d]);
        der64.extend(31u8..=59u8);
        assert_eq!(der64.len(), 64);

        let decoded = decode_ecdsa_p256_signature(&der64).expect("64-byte DER must decode");
        assert_eq!(&decoded[..3], &[0, 0, 0]);
        assert_eq!(decoded[3], 1);
        assert_eq!(decoded[31], 29);
        assert_eq!(&decoded[32..35], &[0, 0, 0]);
        assert_eq!(decoded[35], 31);
        assert_eq!(decoded[63], 59);

        let mut raw64 = [0x11u8; 64];
        raw64[0] = 0xaa;
        assert_eq!(decode_ecdsa_p256_signature(&raw64), Some(raw64));
    }
}
