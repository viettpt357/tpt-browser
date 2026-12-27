use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
const MAX_EXTENSION_ARCHIVE_BYTES: u64 = 100 * 1024 * 1024;
const MAX_EXTENSION_UNCOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;
const MAX_EXTENSION_ENTRY_COUNT: usize = 10_000;
static EXTRACT_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtensionManifestMeta {
    pub name: Option<String>,
    pub version: Option<String>,
    pub description: Option<String>,
    pub default_popup: Option<String>,
    pub options_page: Option<String>,
}

fn clean_manifest_text(raw: &str, max_chars: usize) -> Option<String> {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let trimmed: String = cleaned.trim().chars().take(max_chars).collect();
    (!trimmed.is_empty()).then_some(trimmed)
}

fn sanitize_extension_rel_path(raw: &str) -> Option<String> {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let trimmed = cleaned.trim().replace('\\', "/");
    let stripped = trimmed.trim_start_matches('/');
    if stripped.is_empty()
        || stripped.len() > 512
        || stripped.contains("://")
        || stripped
            .get(..11)
            .is_some_and(|p| p.eq_ignore_ascii_case("javascript:"))
        || stripped
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("data:"))
    {
        return None;
    }
    let base_part = stripped.split(['?', '#']).next().unwrap_or(stripped);
    if base_part.contains(':') || base_part.split('/').any(|seg| seg == "..") {
        return None;
    }
    Some(stripped.to_string())
}

fn str_field(val: &serde_json::Value, key: &str, max_chars: usize) -> Option<String> {
    val.get(key)
        .and_then(|v| v.as_str())
        .and_then(|s| clean_manifest_text(s, max_chars))
}

pub fn parse_manifest_json(raw: &str) -> Result<ExtensionManifestMeta, String> {
    let json_text = raw.trim_start_matches('\u{feff}').trim();
    let val: serde_json::Value =
        serde_json::from_str(json_text).map_err(|e| format!("Invalid manifest.json: {e}"))?;
    if !val.is_object() {
        return Err("manifest.json must be a JSON object".to_string());
    }

    let popup_raw = val
        .get("action")
        .and_then(|v| v.get("default_popup"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            val.get("browser_action")
                .and_then(|v| v.get("default_popup"))
                .and_then(|v| v.as_str())
        })
        .or_else(|| {
            val.get("page_action")
                .and_then(|v| v.get("default_popup"))
                .and_then(|v| v.as_str())
        })
        .or_else(|| {
            val.get("side_panel")
                .and_then(|v| v.get("default_path"))
                .and_then(|v| v.as_str())
        });

    let options_raw = val
        .get("options_ui")
        .and_then(|v| v.get("page"))
        .and_then(|v| v.as_str())
        .or_else(|| val.get("options_page").and_then(|v| v.as_str()));

    Ok(ExtensionManifestMeta {
        name: str_field(&val, "name", 160),
        version: str_field(&val, "version", 64),
        description: str_field(&val, "description", 320),
        default_popup: popup_raw.and_then(sanitize_extension_rel_path),
        options_page: options_raw.and_then(sanitize_extension_rel_path),
    })
}

pub fn read_manifest_meta(extension_dir: &Path) -> Option<ExtensionManifestMeta> {
    let manifest_path = extension_dir.join("manifest.json");
    let meta = std::fs::metadata(&manifest_path).ok()?;
    if !meta.is_file() || meta.len() > MAX_MANIFEST_BYTES {
        return None;
    }
    let raw = std::fs::read_to_string(&manifest_path).ok()?;
    parse_manifest_json(&raw).ok()
}

pub fn find_profile_extension_manifest_meta(
    profile_dir: &Path,
    ext_id: &str,
) -> Option<ExtensionManifestMeta> {
    let id = ext_id.trim();
    if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let ext_dir = profile_dir
        .join("EBWebView")
        .join("Default")
        .join("Extensions")
        .join(id);
    if let Some(meta) = read_manifest_meta(&ext_dir) {
        return Some(meta);
    }
    if let Ok(entries) = std::fs::read_dir(&ext_dir) {
        let mut subdirs: Vec<(String, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if p.is_dir() {
                    Some((e.file_name().to_string_lossy().into_owned(), p))
                } else {
                    None
                }
            })
            .collect();
        subdirs.sort_by(|a, b| b.0.cmp(&a.0));
        for (_, sub) in subdirs {
            if let Some(meta) = read_manifest_meta(&sub) {
                return Some(meta);
            }
        }
    }
    read_manifest_meta(&profile_dir.join("extensions").join(id))
}

pub fn build_extension_page_url(ext_id: &str, rel_path: &str) -> Option<String> {
    let id = ext_id.trim();
    if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let rel = sanitize_extension_rel_path(rel_path)?;
    Some(format!("chrome-extension://{id}/{rel}"))
}

pub fn resolve_unpacked_extension_dir(dir: &Path) -> Result<PathBuf, String> {
    if !dir.is_dir() {
        return Err("Selected path is not a folder".to_string());
    }
    if dir.join("manifest.json").is_file() {
        return Ok(dir.to_path_buf());
    }
    let mut candidate_dirs = Vec::new();
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("Failed to read extension folder: {e}"))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == "__MACOSX" || name_str.starts_with('.') {
            continue;
        }
        if path.join("manifest.json").is_file() {
            candidate_dirs.push(path);
        }
    }
    if candidate_dirs.len() == 1 {
        Ok(candidate_dirs.remove(0))
    } else {
        Err("Selected folder does not contain manifest.json".to_string())
    }
}

pub fn strip_crx_header_to_zip(bytes: &[u8]) -> Result<&[u8], String> {
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        return Ok(bytes);
    }
    if bytes.starts_with(b"Cr24") && bytes.len() >= 12 {
        let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let offset = match version {
            2 => {
                if bytes.len() < 16 {
                    None
                } else {
                    let pub_key_len =
                        u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
                    let sig_len =
                        u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
                    16usize
                        .checked_add(pub_key_len)
                        .and_then(|v| v.checked_add(sig_len))
                }
            }
            3 => {
                let header_len =
                    u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
                12usize.checked_add(header_len)
            }
            _ => None,
        };
        if let Some(off) = offset {
            if off < bytes.len()
                && (bytes[off..].starts_with(b"PK\x03\x04") || bytes[off..].starts_with(b"PK\x05\x06"))
            {
                return Ok(&bytes[off..]);
            }
        }
    }
    Err("File is not a valid .crx or .zip Chrome extension archive".to_string())
}

fn system_tar_executable() -> PathBuf {
    if let Some(sys_root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR")) {
        let candidate = PathBuf::from(sys_root).join("System32").join("tar.exe");
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from("tar.exe")
}

pub fn extract_extension_archive(archive_path: &Path, dest_root: &Path) -> Result<PathBuf, String> {
    use std::io::Read;

    let mut file = std::fs::File::open(archive_path)
        .map_err(|e| format!("Failed to inspect extension archive: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed to inspect extension archive: {e}"))?;
    if !meta.is_file() {
        return Err("Selected extension archive is not a file".to_string());
    }
    if meta.len() > MAX_EXTENSION_ARCHIVE_BYTES {
        return Err("Extension archive exceeds 100 MB limit".to_string());
    }

    let mut bytes = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
    file.by_ref()
        .take(MAX_EXTENSION_ARCHIVE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Failed to read extension archive: {e}"))?;
    if bytes.len() as u64 > MAX_EXTENSION_ARCHIVE_BYTES {
        return Err("Extension archive exceeds 100 MB limit".to_string());
    }
    let zip_bytes = strip_crx_header_to_zip(&bytes)?;

    std::fs::create_dir_all(dest_root)
        .map_err(|e| format!("Failed to prepare extensions directory: {e}"))?;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let seq = EXTRACT_SEQ.fetch_add(1, Ordering::Relaxed);
    let dest_dir = dest_root.join(format!("ext_{now_ms}_{seq}"));
    std::fs::create_dir_all(&dest_dir)
        .map_err(|e| format!("Failed to create extension target folder: {e}"))?;

    let temp_zip_path = dest_root.join(format!("tmp_{now_ms}_{seq}.zip"));
    let write_res = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp_zip_path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, zip_bytes));
    drop(bytes);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&temp_zip_path);
        let _ = std::fs::remove_dir_all(&dest_dir);
        return Err(format!("Failed to stage extension archive payload: {e}"));
    }

    // Stream archive through Windows built-in bsdtar (`@archive.zip` -> PAX TAR on stdout) so Rust
    // enforces entry-type, path-safety, entry-count, and true decompressed byte caps before writing to disk.
    let extract_res = stream_extract_zip_via_tar(&temp_zip_path, &dest_dir);
    let _ = std::fs::remove_file(&temp_zip_path);
    if let Err(e) = extract_res {
        let _ = std::fs::remove_dir_all(&dest_dir);
        return Err(e);
    }

    match resolve_unpacked_extension_dir(&dest_dir) {
        Ok(resolved) => {
            let canon_dest = std::fs::canonicalize(&dest_dir);
            let canon_resolved = std::fs::canonicalize(&resolved);
            let mut extracted_bytes = 0u64;
            let mut extracted_entries = 0usize;
            match (canon_dest, canon_resolved) {
                (Ok(d), Ok(r))
                    if r.starts_with(&d)
                        && verify_extracted_tree_safe(
                            &d,
                            &d,
                            &mut extracted_bytes,
                            &mut extracted_entries,
                        )
                        .is_ok() =>
                {
                    Ok(resolved)
                }
                _ => {
                    let _ = std::fs::remove_dir_all(&dest_dir);
                    Err("Extracted extension path escaped destination folder".to_string())
                }
            }
        }
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dest_dir);
            Err(e)
        }
    }
}

fn parse_tar_cstr(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn parse_tar_size(field: &[u8]) -> Result<u64, String> {
    if field.first().is_some_and(|&b| (b & 0x80) != 0) {
        let mut val: u64 = u64::from(field[0] & 0x7f);
        for &b in &field[1..] {
            val = val
                .checked_mul(256)
                .ok_or_else(|| "TAR entry size overflow".to_string())?
                | u64::from(b);
        }
        return Ok(val);
    }
    let s = parse_tar_cstr(field);
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 8).map_err(|_| "Invalid TAR entry size".to_string())
}

fn parse_pax_records(data: &[u8]) -> (Option<String>, Option<u64>) {
    let mut path_override = None;
    let mut size_override = None;
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(sp_rel) = data[pos..].iter().position(|&b| b == b' ') else {
            break;
        };
        let Ok(rec_len) = std::str::from_utf8(&data[pos..pos + sp_rel])
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .ok_or(())
        else {
            break;
        };
        if rec_len <= sp_rel + 1 || pos.saturating_add(rec_len) > data.len() {
            break;
        }
        let body = &data[pos + sp_rel + 1..pos + rec_len];
        let body = body.strip_suffix(b"\n").unwrap_or(body);
        if let Some(eq) = body.iter().position(|&b| b == b'=') {
            let key = &body[..eq];
            let val = &body[eq + 1..];
            if key == b"path" {
                path_override = Some(String::from_utf8_lossy(val).into_owned());
            } else if key == b"size" {
                if let Ok(sz) = std::str::from_utf8(val).ok().and_then(|s| s.parse::<u64>().ok()).ok_or(()) {
                    size_override = Some(sz);
                }
            }
        }
        pos += rec_len;
    }
    (path_override, size_override)
}

fn read_exact_or_eof(r: &mut impl std::io::Read, buf: &mut [u8]) -> std::io::Result<bool> {
    let mut filled = 0;
    while filled < buf.len() {
        match r.read(&mut buf[filled..])? {
            0 if filled == 0 => return Ok(false),
            0 => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated TAR stream",
                ));
            }
            n => filled += n,
        }
    }
    Ok(true)
}

fn skip_exact(r: &mut impl std::io::Read, mut count: u64) -> std::io::Result<()> {
    let mut scratch = [0u8; 4096];
    while count > 0 {
        let want = (count as usize).min(scratch.len());
        let n = r.read(&mut scratch[..want])?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated TAR padding",
            ));
        }
        count -= n as u64;
    }
    Ok(())
}

fn stream_extract_zip_via_tar(temp_zip_path: &Path, dest_dir: &Path) -> Result<(), String> {
    use std::io::{Read, Write};

    let mut at_arg = std::ffi::OsString::from("@");
    at_arg.push(temp_zip_path.as_os_str());
    let mut cmd = Command::new(system_tar_executable());
    cmd.args(["--format=pax", "-cf", "-"])
        .arg(at_arg)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to launch tar.exe to extract archive: {e}"))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Failed to capture tar.exe stdout".to_string())?;

    let mut total_bytes: u64 = 0;
    let mut entry_count: usize = 0;
    let mut next_pax_path: Option<String> = None;
    let mut next_pax_size: Option<u64> = None;
    let mut hdr = [0u8; 512];
    let mut copy_buf = [0u8; 32 * 1024];
    let mut extract_err: Option<String> = None;

    loop {
        match read_exact_or_eof(&mut stdout, &mut hdr) {
            Ok(false) => break,
            Ok(true) => {}
            Err(e) => {
                extract_err = Some(format!("Archive stream error: {e}"));
                break;
            }
        }
        if hdr.iter().all(|&b| b == 0) {
            // Drain remaining EOF padding so tar.exe does not hit ERROR_BROKEN_PIPE.
            let _ = std::io::copy(&mut stdout, &mut std::io::sink());
            break;
        }
        let typeflag = hdr[156];
        let hdr_size = match parse_tar_size(&hdr[124..136]) {
            Ok(sz) => sz,
            Err(e) => {
                extract_err = Some(e);
                break;
            }
        };
        let pad = (512 - (hdr_size % 512)) % 512;

        if typeflag == b'x' || typeflag == b'g' {
            if hdr_size > 64 * 1024 {
                extract_err = Some("Archive metadata header too large".to_string());
                break;
            }
            let mut pax_buf = vec![0u8; hdr_size as usize];
            if stdout.read_exact(&mut pax_buf).is_err() || skip_exact(&mut stdout, pad).is_err() {
                extract_err = Some("Truncated PAX header in archive".to_string());
                break;
            }
            if typeflag == b'x' {
                let (p, s) = parse_pax_records(&pax_buf);
                if p.is_some() {
                    next_pax_path = p;
                }
                if s.is_some() {
                    next_pax_size = s;
                }
            }
            continue;
        }
        if typeflag == b'L' {
            if hdr_size > 4096 {
                extract_err = Some("Archive long filename header too large".to_string());
                break;
            }
            let mut name_buf = vec![0u8; hdr_size as usize];
            if stdout.read_exact(&mut name_buf).is_err() || skip_exact(&mut stdout, pad).is_err() {
                extract_err = Some("Truncated long filename in archive".to_string());
                break;
            }
            next_pax_path = Some(parse_tar_cstr(&name_buf));
            continue;
        }

        let entry_path = if let Some(p) = next_pax_path.take() {
            p
        } else {
            let name = parse_tar_cstr(&hdr[0..100]);
            let prefix = parse_tar_cstr(&hdr[345..500]);
            if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            }
        };
        let entry_size = next_pax_size.take().unwrap_or(hdr_size);
        let entry_pad = (512 - (entry_size % 512)) % 512;

        entry_count += 1;
        if entry_count > MAX_EXTENSION_ENTRY_COUNT {
            extract_err = Some("Archive exceeds entry count limit".to_string());
            break;
        }
        if !validate_archive_entry_path(&entry_path) {
            extract_err = Some("Archive contains unsafe path entry".to_string());
            break;
        }

        let mut target = dest_dir.to_path_buf();
        for seg in entry_path
            .trim()
            .split(['/', '\\'])
            .filter(|s| !s.is_empty() && *s != ".")
        {
            target.push(seg);
        }

        match typeflag {
            b'5' => {
                if entry_size != 0 {
                    extract_err = Some("Directory entry has non-zero payload".to_string());
                    break;
                }
                if let Err(e) = std::fs::create_dir_all(&target) {
                    extract_err = Some(format!("Failed creating extracted dir: {e}"));
                    break;
                }
            }
            b'0' | 0 => {
                if total_bytes.saturating_add(entry_size) > MAX_EXTENSION_UNCOMPRESSED_BYTES {
                    extract_err = Some("Archive exceeds uncompressed size limit".to_string());
                    break;
                }
                if let Some(parent) = target.parent() {
                    if let Err(e) = std::fs::create_dir_all(parent) {
                        extract_err = Some(format!("Failed creating extracted parent dir: {e}"));
                        break;
                    }
                }
                let mut out_file = match std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&target)
                {
                    Ok(f) => f,
                    Err(e) => {
                        extract_err = Some(format!("Failed creating extracted file: {e}"));
                        break;
                    }
                };
                let mut remaining = entry_size;
                while remaining > 0 {
                    let want = (remaining as usize).min(copy_buf.len());
                    let n = match stdout.read(&mut copy_buf[..want]) {
                        Ok(0) => {
                            extract_err = Some("Unexpected EOF in archive entry".to_string());
                            break;
                        }
                        Ok(n) => n,
                        Err(e) => {
                            extract_err = Some(format!("Archive read failed: {e}"));
                            break;
                        }
                    };
                    total_bytes = total_bytes.saturating_add(n as u64);
                    if total_bytes > MAX_EXTENSION_UNCOMPRESSED_BYTES {
                        extract_err = Some("Archive exceeds uncompressed size limit".to_string());
                        break;
                    }
                    if let Err(e) = out_file.write_all(&copy_buf[..n]) {
                        extract_err = Some(format!("Failed writing extracted file: {e}"));
                        break;
                    }
                    remaining -= n as u64;
                }
                if extract_err.is_some() {
                    break;
                }
                if skip_exact(&mut stdout, entry_pad).is_err() {
                    extract_err = Some("Truncated archive padding".to_string());
                    break;
                }
            }
            _ => {
                extract_err = Some("Archive contains symlink or unsupported entry type".to_string());
                break;
            }
        }
    }

    drop(stdout);
    if let Some(err) = extract_err {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("Failed waiting for tar.exe: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            format!(
                "Archive extraction failed (exit {})",
                output.status.code().unwrap_or(-1)
            )
        } else {
            format!("Archive extraction failed: {stderr}")
        });
    }
    if entry_count == 0 {
        return Err("Archive is empty or invalid".to_string());
    }
    Ok(())
}

pub fn validate_verbose_tar_listing(stdout: &str) -> bool {
    let mut total_bytes: u64 = 0;
    let mut count: usize = 0;
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        count += 1;
        if count > MAX_EXTENSION_ENTRY_COUNT {
            return false;
        }
        let mut parts = line.split_whitespace();
        let Some(mode) = parts.next() else {
            return false;
        };
        if !(mode.starts_with('-') || mode.starts_with('d')) || line.contains(" -> ") {
            return false;
        }
        let Some(size_str) = parts.nth(3) else {
            return false;
        };
        let Ok(sz) = size_str.parse::<u64>() else {
            return false;
        };
        total_bytes = total_bytes.saturating_add(sz);
        if total_bytes > MAX_EXTENSION_UNCOMPRESSED_BYTES {
            return false;
        }
    }
    true
}

fn verify_extracted_tree_safe(
    dir: &Path,
    canon_root: &Path,
    total_bytes: &mut u64,
    entry_count: &mut usize,
) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("Failed to scan extracted dir: {e}"))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("Failed to read extracted entry: {e}"))?;
        *entry_count += 1;
        if *entry_count > MAX_EXTENSION_ENTRY_COUNT {
            return Err("Extracted extension exceeds entry count limit".to_string());
        }
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("Failed to stat extracted entry: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err("Symlink found in extracted extension".to_string());
        }
        let canon = std::fs::canonicalize(&path)
            .map_err(|e| format!("Failed to canonicalize extracted entry: {e}"))?;
        if !canon.starts_with(canon_root) {
            return Err("Extracted entry escaped destination folder".to_string());
        }
        if meta.is_dir() {
            verify_extracted_tree_safe(&path, canon_root, total_bytes, entry_count)?;
        } else {
            *total_bytes = total_bytes.saturating_add(meta.len());
            if *total_bytes > MAX_EXTENSION_UNCOMPRESSED_BYTES {
                return Err("Extracted extension exceeds uncompressed size limit".to_string());
            }
        }
    }
    Ok(())
}

pub fn validate_archive_entry_path(entry: &str) -> bool {
    if entry.is_empty()
        || entry.starts_with('/')
        || entry.starts_with('\\')
        || entry.contains(':')
        || entry.chars().any(|c| {
            c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*')
        })
    {
        return false;
    }
    !entry.split(['/', '\\']).any(|seg| {
        if seg.is_empty() || seg == "." {
            return false;
        }
        seg == ".."
            || seg.ends_with([' ', '.'])
            || seg.trim_end_matches([' ', '.']) == ".."
            || crate::storage::is_windows_reserved_device_name(seg)
    })
}

pub fn is_managed_extension_dir(path: &Path, managed_root: &Path) -> bool {
    let Ok(canon_path) = std::fs::canonicalize(path) else {
        return false;
    };
    let Ok(canon_root) = std::fs::canonicalize(managed_root) else {
        return false;
    };
    canon_path.starts_with(&canon_root) && canon_path != canon_root
}

/// Resolves the top-level managed directory inside `managed_root` so removing an extension cleans up
/// its wrapper directory (`ext_<ts>_<seq>`) even when `manifest.json` lived in a single subfolder.
pub fn managed_extension_top_dir(path: &Path, managed_root: &Path) -> Option<PathBuf> {
    let canon_path = std::fs::canonicalize(path).ok()?;
    let canon_root = std::fs::canonicalize(managed_root).ok()?;
    if !canon_path.starts_with(&canon_root) || canon_path == canon_root {
        return None;
    }
    let rel = canon_path.strip_prefix(&canon_root).ok()?;
    let first = rel.components().next()?;
    let candidate = canon_root.join(first.as_os_str());
    (candidate != canon_root && candidate.is_dir()).then_some(candidate)
}

pub fn remove_managed_extension_dir(path: &Path, managed_root: &Path) {
    if path.as_os_str().is_empty() {
        return;
    }
    if let Some(top) = managed_extension_top_dir(path, managed_root) {
        if is_managed_extension_dir(&top, managed_root)
            && std::fs::symlink_metadata(&top)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
        {
            let _ = std::fs::remove_dir_all(top);
        }
    } else if is_managed_extension_dir(path, managed_root)
        && std::fs::symlink_metadata(path)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
    {
        let _ = std::fs::remove_dir_all(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let seq = EXTRACT_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "tpt_ext_test_{}_{}_{}",
            tag,
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_parse_manifest_json_mv3_mv2_bom_and_path_safety() {
        let mv3 = "\u{feff}{\"name\":\"  My Ext \",\"version\":\"1.2.3\",\"description\":\"Desc\\nline\",\"action\":{\"default_popup\":\"/popup/index.html\"},\"options_ui\":{\"page\":\"options.html\"}}";
        let meta3 = parse_manifest_json(mv3).unwrap();
        assert_eq!(meta3.name.as_deref(), Some("My Ext"));
        assert_eq!(meta3.version.as_deref(), Some("1.2.3"));
        assert_eq!(meta3.description.as_deref(), Some("Descline"));
        assert_eq!(meta3.default_popup.as_deref(), Some("popup/index.html"));
        assert_eq!(meta3.options_page.as_deref(), Some("options.html"));

        let mv2 = r#"{"name":"Legacy","browser_action":{"default_popup":"../evil.html"},"options_page":"javascript:alert(1)"}"#;
        let meta2 = parse_manifest_json(mv2).unwrap();
        assert_eq!(meta2.name.as_deref(), Some("Legacy"));
        assert_eq!(meta2.default_popup, None);
        assert_eq!(meta2.options_page, None);
    }

    #[test]
    fn test_build_extension_page_url() {
        assert_eq!(
            build_extension_page_url("abcdefghijklmnopabcdefghijklmnop", "/popup.html?tab=1"),
            Some("chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html?tab=1".to_string())
        );
        assert_eq!(build_extension_page_url("bad-id!", "popup.html"), None);
        assert_eq!(
            build_extension_page_url("abcdefghijklmnopabcdefghijklmnop", "../secret.html"),
            None
        );
    }

    #[test]
    fn test_strip_crx_header_to_zip() {
        let zip_payload = b"PK\x03\x04dummyzip";
        assert_eq!(strip_crx_header_to_zip(zip_payload).unwrap(), zip_payload);

        let mut crx2 = Vec::new();
        crx2.extend_from_slice(b"Cr24");
        crx2.extend_from_slice(&2u32.to_le_bytes());
        crx2.extend_from_slice(&3u32.to_le_bytes());
        crx2.extend_from_slice(&2u32.to_le_bytes());
        crx2.extend_from_slice(b"KEY");
        crx2.extend_from_slice(b"SG");
        crx2.extend_from_slice(zip_payload);
        assert_eq!(strip_crx_header_to_zip(&crx2).unwrap(), zip_payload);

        let mut crx3 = Vec::new();
        crx3.extend_from_slice(b"Cr24");
        crx3.extend_from_slice(&3u32.to_le_bytes());
        crx3.extend_from_slice(&4u32.to_le_bytes());
        crx3.extend_from_slice(b"HDR!");
        crx3.extend_from_slice(zip_payload);
        assert_eq!(strip_crx_header_to_zip(&crx3).unwrap(), zip_payload);

        assert!(strip_crx_header_to_zip(b"Cr24\x03\x00\x00\x00\xff\x00\x00\x00").is_err());
        assert!(strip_crx_header_to_zip(b"not-a-crx").is_err());
    }

    #[test]
    fn test_resolve_unpacked_and_managed_dir() {
        let root = temp_test_dir("resolve");
        assert!(resolve_unpacked_extension_dir(&root).is_err());

        let nested = root.join("my_ext");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::create_dir_all(root.join("__MACOSX")).unwrap();
        std::fs::write(nested.join("manifest.json"), r#"{"name":"Test"}"#).unwrap();

        assert_eq!(resolve_unpacked_extension_dir(&root).unwrap(), nested);
        assert_eq!(resolve_unpacked_extension_dir(&nested).unwrap(), nested);

        assert!(is_managed_extension_dir(&nested, &root));
        assert!(!is_managed_extension_dir(&root, &root));
        assert!(!is_managed_extension_dir(&std::env::temp_dir(), &root));
        assert_eq!(
            managed_extension_top_dir(&nested, &root).unwrap(),
            std::fs::canonicalize(&nested).unwrap()
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_validate_archive_entry_path_blocks_zip_slip() {
        assert!(validate_archive_entry_path("manifest.json"));
        assert!(validate_archive_entry_path("js/content.js"));
        assert!(!validate_archive_entry_path(""));
        assert!(!validate_archive_entry_path("../evil.dll"));
        assert!(!validate_archive_entry_path("a/../../b"));
        assert!(!validate_archive_entry_path("a\\..\\evil.exe"));
        assert!(!validate_archive_entry_path("/etc/passwd"));
        assert!(!validate_archive_entry_path("\\Windows\\System32\\x.dll"));
        assert!(!validate_archive_entry_path("C:\\Windows\\foo"));
        assert!(!validate_archive_entry_path("foo:bar"));
        assert!(validate_verbose_tar_listing(
            "-rw-rw-r--  0 0      0        1140 Dec 15 18:00 manifest.json\n"
        ));
        assert!(!validate_verbose_tar_listing(
            "lrwxrwxrwx  0 0      0           0 Dec 15 18:00 evil -> C:\\Windows\\win.ini\n"
        ));
        assert!(!validate_verbose_tar_listing(
            "hrwxr-xr-x  0 0      0           0 Dec 15 18:00 hard -> target\n"
        ));
        assert!(!validate_verbose_tar_listing(
            "crw-rw-rw-  0 0      0       1, 3 Dec 15 18:00 devnull\n"
        ));
        assert!(!validate_verbose_tar_listing(
            "-rw-rw-r--  0 0      0   not_a_num Dec 15 18:00 manifest.json\n"
        ));
        assert!(!validate_archive_entry_path("CON"));
        assert!(!validate_archive_entry_path("sub/nul.txt"));
        assert!(!validate_archive_entry_path("bad|name.js"));
        assert!(!validate_archive_entry_path(".. /evil.js"));
        assert!(!validate_archive_entry_path("sub/.. ."));
        assert!(!validate_archive_entry_path("trailing_dot."));
        assert!(!validate_archive_entry_path("trailing_space "));
        assert!(validate_archive_entry_path("./manifest.json"));
        assert_eq!(
            parse_manifest_json(r#"{"action":{"default_popup":"vbscript:msgbox(1)"}}"#)
                .unwrap()
                .default_popup,
            None
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_real_tar_extract_verify_and_remove_managed_extension_dir() {
        let base = std::env::temp_dir().join(format!("tpt_ext_tar_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let src_dir = base.join("src_ext");
        let managed_root = base.join("managed");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&managed_root).unwrap();
        std::fs::write(
            src_dir.join("manifest.json"),
            r#"{"manifest_version":3,"name":"Tar Test Ext","version":"1.0"}"#,
        )
        .unwrap();

        let zip_path = base.join("tar_test.zip");
        let status = std::process::Command::new(system_tar_executable())
            .args(["-a", "-cf"])
            .arg(&zip_path)
            .arg("-C")
            .arg(&src_dir)
            .arg("manifest.json")
            .status()
            .expect("invoke system tar.exe");
        assert!(status.success(), "tar.exe failed to create test zip");

        let extracted = extract_extension_archive(&zip_path, &managed_root)
            .expect("extract_extension_archive should succeed on clean zip");
        assert!(extracted.join("manifest.json").is_file());
        let canon = std::fs::canonicalize(&extracted).unwrap();
        let mut total_bytes = 0u64;
        let mut entry_count = 0usize;
        assert!(verify_extracted_tree_safe(&extracted, &canon, &mut total_bytes, &mut entry_count).is_ok());
        assert!(entry_count >= 1 && total_bytes > 0);

        remove_managed_extension_dir(&extracted, &managed_root);
        assert!(!extracted.exists(), "managed extension dir should be removed");

        // Spoofed uncompressed_size ZIP is rejected cleanly with no files left behind
        let raw_zip = std::fs::read(&zip_path).unwrap();
        let mut spoofed = raw_zip.clone();
        // Overwrite a stored/deflated size field in local header (bytes 22..26) with a bogus value
        if spoofed.len() > 26 {
            spoofed[22..26].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        }
        let bad_zip = base.join("spoofed.zip");
        std::fs::write(&bad_zip, &spoofed).unwrap();
        assert!(extract_extension_archive(&bad_zip, &managed_root).is_err());
        assert_eq!(
            std::fs::read_dir(&managed_root).unwrap().count(),
            0,
            "failed extraction must leave zero files in managed_root"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_parse_manifest_side_panel_fallback() {
        let raw = r#"{
            "manifest_version": 3,
            "name": "Side Panel Ext",
            "version": "1.2.3",
            "side_panel": { "default_path": "panel/index.html" }
        }"#;
        let meta = parse_manifest_json(raw).unwrap();
        assert_eq!(meta.default_popup.as_deref(), Some("panel/index.html"));
    }

    #[test]
    fn test_find_profile_extension_manifest_meta() {
        let base = std::env::temp_dir().join(format!("tpt_ext_meta_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let id = "abcdefghijklmnopabcdefghijklmnop";
        let v1 = base
            .join("EBWebView")
            .join("Default")
            .join("Extensions")
            .join(id)
            .join("1.0.0");
        let v2 = base
            .join("EBWebView")
            .join("Default")
            .join("Extensions")
            .join(id)
            .join("2.0.0");
        std::fs::create_dir_all(&v1).unwrap();
        std::fs::create_dir_all(&v2).unwrap();
        std::fs::write(
            v1.join("manifest.json"),
            r#"{"name":"Old","version":"1.0.0","action":{"default_popup":"old.html"}}"#,
        )
        .unwrap();
        std::fs::write(
            v2.join("manifest.json"),
            r#"{"name":"New","version":"2.0.0","action":{"default_popup":"new.html"}}"#,
        )
        .unwrap();

        let meta = find_profile_extension_manifest_meta(&base, id).unwrap();
        assert_eq!(meta.version.as_deref(), Some("2.0.0"));
        assert_eq!(meta.default_popup.as_deref(), Some("new.html"));
        assert!(find_profile_extension_manifest_meta(&base, "../bad").is_none());

        let _ = std::fs::remove_dir_all(&base);
    }
}
