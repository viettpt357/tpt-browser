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
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&temp_zip_path);
        let _ = std::fs::remove_dir_all(&dest_dir);
        return Err(format!("Failed to stage extension archive payload: {e}"));
    }

    // shortcut: uses Windows built-in bsdtar (tar.exe) for ZIP extraction, replace with zip crate if non-Windows or pre-Win10-1803 support is ever needed
    let mut list_cmd = Command::new(system_tar_executable());
    list_cmd.arg("-tf").arg(&temp_zip_path);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        list_cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let list_output = list_cmd.output();
    let list_valid = match list_output {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let mut count = 0usize;
            stdout
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .all(|l| {
                    count += 1;
                    count <= MAX_EXTENSION_ENTRY_COUNT && validate_archive_entry_path(l)
                })
        }
        _ => false,
    };
    if !list_valid {
        let _ = std::fs::remove_file(&temp_zip_path);
        let _ = std::fs::remove_dir_all(&dest_dir);
        return Err("Archive contains unsafe or excessive path entries".to_string());
    }

    let mut verbose_cmd = Command::new(system_tar_executable());
    verbose_cmd.arg("-tvf").arg(&temp_zip_path);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        verbose_cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let verbose_output = verbose_cmd.output();
    let verbose_valid = match verbose_output {
        Ok(out) if out.status.success() => {
            validate_verbose_tar_listing(&String::from_utf8_lossy(&out.stdout))
        }
        _ => false,
    };
    if !verbose_valid {
        let _ = std::fs::remove_file(&temp_zip_path);
        let _ = std::fs::remove_dir_all(&dest_dir);
        return Err("Archive contains symlink/link entry or exceeds size limit".to_string());
    }

    let mut cmd = Command::new(system_tar_executable());
    cmd.arg("-xf").arg(&temp_zip_path).arg("-C").arg(&dest_dir);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let output = cmd.output();
    let _ = std::fs::remove_file(&temp_zip_path);

    let output = match output {
        Ok(out) => out,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dest_dir);
            return Err(format!("Failed to launch tar.exe to extract archive: {e}"));
        }
    };
    if !output.status.success() {
        let _ = std::fs::remove_dir_all(&dest_dir);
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

fn is_windows_reserved_name(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or(segment).trim();
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

pub fn validate_archive_entry_path(entry: &str) -> bool {
    let trimmed = entry.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains(':')
        || trimmed.chars().any(|c| {
            c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*')
        })
    {
        return false;
    }
    !trimmed
        .split(['/', '\\'])
        .any(|seg| seg == ".." || (!seg.is_empty() && is_windows_reserved_name(seg)))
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
        assert_eq!(
            parse_manifest_json(r#"{"action":{"default_popup":"vbscript:msgbox(1)"}}"#)
                .unwrap()
                .default_popup,
            None
        );
    }
}
