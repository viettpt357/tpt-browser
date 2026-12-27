use url::Url;

use crate::storage::SearchEngine;

pub const NEWTAB_URL: &str = "velo://newtab";
pub const HISTORY_URL: &str = "velo://history";
pub const DOWNLOADS_URL: &str = "velo://downloads";
pub const SETTINGS_URL: &str = "velo://settings";
pub const BOOKMARKS_URL: &str = "velo://bookmarks";
pub const WELCOME_URL: &str = "velo://welcome";

const TRACKING_PARAMS: &[&str] = &[
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "fbclid",
    "gclid",
    "gclsrc",
    "dclid",
    "wbraid",
    "gbraid",
    "gad_source",
    "gad_campaignid",
    "srsltid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "_ga",
    "_gl",
    "_gac",
    "twclid",
    "ttclid",
    "yclid",
    "ymclid",
    "_openstat",
    "igshid",
    "igsh",
    "fb_action_ids",
    "fb_action_types",
    "fb_source",
    "fb_ref",
    "li_fat_id",
    "sccid",
    "epik",
    "rdt_cid",
    "_ke",
    "_kx",
    "mkt_tok",
    "hsctatracking",
    "s_kwcid",
    "ef_id",
    "rb_clickid",
    "wickedid",
    "nb_klid",
    "oft_id",
    "oft_k",
    "oft_lk",
    "oft_d",
    "oft_c",
    "oft_ck",
    "oft_ids",
    "oft_sk",
    "ss_source",
    "ss_campaign_id",
    "ss_email_id",
    "pk_campaign",
    "pk_source",
    "pk_medium",
    "pk_kwd",
    "pk_content",
    "pk_cid",
];

pub fn is_privileged_internal_url(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    trimmed.eq_ignore_ascii_case(NEWTAB_URL)
        || trimmed.eq_ignore_ascii_case(HISTORY_URL)
        || trimmed.eq_ignore_ascii_case(DOWNLOADS_URL)
        || trimmed.eq_ignore_ascii_case(SETTINGS_URL)
        || trimmed.eq_ignore_ascii_case(BOOKMARKS_URL)
        || trimmed.eq_ignore_ascii_case(WELCOME_URL)
}

pub fn is_internal_url(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    is_privileged_internal_url(trimmed) || trimmed.eq_ignore_ascii_case("about:blank")
}

pub fn is_http_or_https(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return false;
    };
    matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some()
}

fn is_safe_file_parsed_url(parsed: &Url) -> bool {
    if !parsed.scheme().eq_ignore_ascii_case("file") {
        return false;
    }
    if parsed.as_str().chars().any(char::is_control) {
        return false;
    }
    if let Some(host) = parsed.host_str() {
        if !host.is_empty() && !host.eq_ignore_ascii_case("localhost") {
            return false;
        }
    }
    let path = parsed.path();
    let path_lower = path.to_ascii_lowercase();
    if path.starts_with("/./")
        || path.starts_with("/?/")
        || path.starts_with("//./")
        || path.starts_with("//?/")
        || path_lower.contains("%5c%5c.%5c")
        || path_lower.contains("%5c%5c?%5c")
        || path_lower.starts_with("/%2e/")
        || path_lower.starts_with("/%3f/")
        || path_lower.starts_with("//%2e/")
        || path_lower.starts_with("//%3f/")
    {
        return false;
    }
    let Ok(fp) = parsed.to_file_path() else {
        return false;
    };
    if let Some(s) = fp.to_str() {
        if is_windows_device_namespace(s) {
            return false;
        }
    }
    true
}

fn has_file_device_namespace_raw(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    let Some(after_scheme) = trimmed
        .get(..5)
        .filter(|s| s.eq_ignore_ascii_case("file:"))
        .map(|_| &trimmed[5..])
    else {
        return false;
    };
    let rest = after_scheme.trim_start_matches(['/', '\\']);
    is_windows_device_namespace(rest)
        || rest.starts_with("./")
        || rest.starts_with(r".\")
        || rest.starts_with("?/")
        || rest.starts_with(r"?\")
        || rest == "."
        || rest == "?"
}

pub fn is_file_url(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    !has_file_device_namespace_raw(trimmed)
        && Url::parse(trimmed).is_ok_and(|parsed| is_safe_file_parsed_url(&parsed))
}

pub fn is_extension_url(raw_url: &str) -> bool {
    Url::parse(raw_url.trim()).is_ok_and(|parsed| {
        parsed.scheme().eq_ignore_ascii_case("chrome-extension")
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.port().is_none()
            && parsed
                .host_str()
                .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_alphanumeric()))
    })
}

pub fn is_view_source_http_url(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    trimmed
        .get(..12)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("view-source:"))
        && is_http_or_https(trimmed[12..].trim())
}

pub fn is_safe_navigation_url(raw_url: &str) -> bool {
    is_safe_navigation_url_for_tab(raw_url, false)
}

pub fn is_safe_diagnostic_edge_url(raw_url: &str) -> bool {
    let base = raw_url.trim().split('#').next().unwrap_or("");
    base.eq_ignore_ascii_case("edge://gpu")
        || base.eq_ignore_ascii_case("edge://gpu/")
        || base.eq_ignore_ascii_case("edge://media-internals")
        || base.eq_ignore_ascii_case("edge://media-internals/")
}

pub fn is_allowed_external_protocol_url(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.chars().any(char::is_control) {
        return false;
    }
    let Some((scheme, rest)) = trimmed.split_once(':') else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    matches!(
        scheme.to_ascii_lowercase().as_str(),
        "mailto"
            | "tel"
            | "zoommtg"
            | "msteams"
            | "discord"
            | "steam"
            | "vscode"
            | "vscode-insiders"
            | "magnet"
            | "slack"
            | "spotify"
            | "tg"
            | "whatsapp"
            | "figma"
            | "notion"
            | "obsidian"
    )
}

pub fn is_safe_navigation_url_for_tab(raw_url: &str, allow_file: bool) -> bool {
    let trimmed = raw_url.trim();
    if trimmed.eq_ignore_ascii_case("about:blank") {
        return true;
    }
    if trimmed.get(..5).is_some_and(|s| s.eq_ignore_ascii_case("blob:")) {
        let inner = &trimmed[5..];
        if inner.chars().any(char::is_control) {
            return false;
        }
        return is_http_or_https(inner)
            || is_extension_url(inner)
            || (allow_file && is_file_url(inner));
    }
    is_http_or_https(trimmed)
        || is_extension_url(trimmed)
        || is_view_source_http_url(trimmed)
        || is_safe_diagnostic_edge_url(trimmed)
        || (allow_file && is_file_url(trimmed))
}

pub fn extract_host(raw_url: &str) -> Option<String> {
    let parsed = Url::parse(raw_url.trim()).ok()?;
    match parsed.scheme() {
        "http" | "https" => parsed.host_str().map(|h| h.to_ascii_lowercase()),
        _ => None,
    }
}

fn is_tracking_param(key: &str, host: Option<&str>) -> bool {
    let lower = key.to_ascii_lowercase();
    if matches!(lower.as_str(), "trk" | "trkinfo") {
        return host.is_some_and(|h| {
            let hl = h.to_ascii_lowercase();
            hl == "linkedin.com" || hl.ends_with(".linkedin.com")
        });
    }
    lower.starts_with("utm_")
        || lower.starts_with("mtm_")
        || lower.starts_with("hsa_")
        || lower.starts_with("vero_")
        || lower.starts_with("oly_")
        || matches!(lower.as_str(), "_hsenc" | "_hsmi" | "_hstc" | "_hssc" | "_hsfp")
        || TRACKING_PARAMS.iter().any(|&p| p == lower)
}

fn is_auth_or_signed_param(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "code"
            | "state"
            | "nonce"
            | "id_token"
            | "access_token"
            | "client_id"
            | "redirect_uri"
            | "response_type"
            | "response_mode"
            | "samlrequest"
            | "samlresponse"
            | "relaystate"
            | "signature"
            | "sig"
            | "sigalg"
            | "wctx"
            | "wreply"
            | "wa"
            | "session_state"
            | "code_challenge"
            | "code_challenge_method"
            | "x-amz-signature"
            | "x-goog-signature"
            | "hmac"
    )
}

pub fn clean_tracking_url(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    if !trimmed.contains('?') {
        return trimmed.to_string();
    }
    let Ok(parsed) = Url::parse(trimmed) else {
        return trimmed.to_string();
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return trimmed.to_string();
    }
    let host = parsed.host_str();
    let Some(q_idx) = trimmed.find('?') else {
        return trimmed.to_string();
    };
    let (before_q, after_q) = trimmed.split_at(q_idx);
    let after_q = &after_q[1..];
    let (raw_query, fragment) = match after_q.find('#') {
        Some(f_idx) => (&after_q[..f_idx], &after_q[f_idx..]),
        None => (after_q, ""),
    };
    if raw_query.is_empty() {
        return trimmed.to_string();
    }

    let mut has_tracking = false;
    for seg in raw_query.split('&') {
        let key = seg.split('=').next().unwrap_or("");
        if is_auth_or_signed_param(key) {
            return trimmed.to_string();
        }
        if is_tracking_param(key, host) {
            has_tracking = true;
        }
    }
    if !has_tracking {
        return trimmed.to_string();
    }

    let kept: Vec<&str> = raw_query
        .split('&')
        .filter(|seg| {
            let key = seg.split('=').next().unwrap_or("");
            !is_tracking_param(key, host)
        })
        .collect();

    if kept.is_empty() {
        format!("{before_q}{fragment}")
    } else {
        format!("{before_q}?{}{fragment}", kept.join("&"))
    }
}

fn looks_like_host_or_domain(input: &str) -> bool {
    if input.chars().any(char::is_whitespace) {
        return false;
    }

    let authority_end = input.find(['/', '?', '#']).unwrap_or(input.len());
    let authority = &input[..authority_end];
    if authority.is_empty() {
        return false;
    }

    let (host, port_opt) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((ip_part, after_bracket)) = rest.split_once(']') else {
            return false;
        };
        if ip_part.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        return match after_bracket {
            "" => true,
            port_part => port_part
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.parse::<u16>().is_ok()),
        };
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };

    if let Some(port) = port_opt {
        if port.is_empty() || port.parse::<u16>().is_err() {
            return false;
        }
    }

    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }

    // Check IPv4
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() == 4
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.parse::<u8>().is_ok())
    {
        return true;
    }

    // Check domain name with at least one dot and valid labels
    if parts.len() >= 2 {
        let valid_labels = parts.iter().all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
        let tld = parts.last().copied().unwrap_or("");
        if valid_labels && tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()) {
            return true;
        }
    }

    false
}

fn percent_encode_query(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() * 3);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

fn strip_matching_quotes(s: &str) -> &str {
    let bytes = s.as_bytes();
    if bytes.len() >= 2
        && ((bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\''))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn is_windows_device_namespace(s: &str) -> bool {
    s.starts_with(r"\\.\")
        || s.starts_with(r"\\?\")
        || s.starts_with("//./")
        || s.starts_with("//?/")
}

fn looks_like_windows_path(s: &str) -> bool {
    if s.chars().any(char::is_control) || is_windows_device_namespace(s) {
        return false;
    }
    let b = s.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/') {
        return true;
    }
    if let Some(unc) = s.strip_prefix(r"\\") {
        let mut parts = unc.split(['\\', '/']);
        let server = parts.next().unwrap_or("");
        let share = parts.next().unwrap_or("");
        return !server.is_empty()
            && !matches!(server, "." | "?")
            && !share.is_empty();
    }
    false
}

/// Expands quotes, `~`, `%ENVVAR%`, and bare drive roots (`C:`) into a Windows filesystem path.
pub fn expand_windows_path(input: &str) -> Option<String> {
    let unquoted = strip_matching_quotes(input.trim()).trim();
    if unquoted.is_empty() {
        return None;
    }

    let expanded = if unquoted == "~"
        || unquoted.starts_with("~/")
        || unquoted.starts_with("~\\")
    {
        let home = std::env::var("USERPROFILE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| std::env::var("HOME").ok().filter(|s| !s.trim().is_empty()))?;
        let rest = unquoted[1..].trim_start_matches(['/', '\\']);
        if rest.is_empty() {
            home
        } else {
            std::path::Path::new(&home)
                .join(rest)
                .to_string_lossy()
                .into_owned()
        }
    } else if let Some(after_pct) = unquoted.strip_prefix('%') {
        if let Some(end_pct) = after_pct.find('%').filter(|&idx| idx > 0) {
            let var_name = &after_pct[..end_pct];
            if !var_name.contains(['/', '\\', ' ']) {
                let val = std::env::var(var_name)
                    .ok()
                    .filter(|s| !s.trim().is_empty())?;
                let rest = after_pct[end_pct + 1..].trim_start_matches(['/', '\\']);
                if rest.is_empty() {
                    val
                } else {
                    std::path::Path::new(&val)
                        .join(rest)
                        .to_string_lossy()
                        .into_owned()
                }
            } else {
                unquoted.to_string()
            }
        } else {
            unquoted.to_string()
        }
    } else if unquoted.len() == 2
        && unquoted.as_bytes()[0].is_ascii_alphabetic()
        && unquoted.as_bytes()[1] == b':'
    {
        format!("{unquoted}\\")
    } else {
        unquoted.to_string()
    };

    looks_like_windows_path(&expanded).then_some(expanded)
}

pub fn local_path_from_input(input: &str) -> Option<std::path::PathBuf> {
    let trimmed = strip_matching_quotes(input.trim()).trim();
    if trimmed.is_empty()
        || trimmed.chars().any(char::is_control)
        || is_windows_device_namespace(trimmed)
    {
        return None;
    }
    if trimmed
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("file://"))
    {
        if has_file_device_namespace_raw(trimmed) {
            return None;
        }
        if let Ok(parsed) = Url::parse(trimmed) {
            if parsed.scheme().eq_ignore_ascii_case("file") {
                if !is_safe_file_parsed_url(&parsed) {
                    return None;
                }
                return parsed.to_file_path().ok().filter(|p| {
                    p.to_str()
                        .is_none_or(|s| !is_windows_device_namespace(s))
                });
            }
        }
        return None;
    }
    expand_windows_path(trimmed).map(std::path::PathBuf::from)
}

fn path_to_file_url(path: &std::path::Path) -> Option<String> {
    let owned_unc;
    let normalized = if let Some(s) = path.to_str() {
        if let Some(unc_rest) = s
            .strip_prefix(r"\\?\UNC\")
            .or_else(|| s.strip_prefix(r"\\?\unc\"))
        {
            owned_unc = format!(r"\\{unc_rest}");
            std::path::Path::new(&owned_unc)
        } else if let Some(stripped) = s.strip_prefix(r"\\?\") {
            std::path::Path::new(stripped)
        } else {
            path
        }
    } else {
        path
    };
    let is_unc = normalized
        .to_str()
        .is_some_and(|s| s.starts_with(r"\\"));
    if !is_unc && normalized.is_dir() {
        Url::from_directory_path(normalized)
            .ok()
            .map(|u| u.to_string())
    } else {
        Url::from_file_path(normalized)
            .ok()
            .map(|u| u.to_string())
    }
}

fn resolve_local_path_to_file_url(trimmed: &str) -> Option<String> {
    let unquoted = strip_matching_quotes(trimmed).trim();
    if unquoted.is_empty() {
        return None;
    }

    if unquoted.chars().any(char::is_control) || is_windows_device_namespace(unquoted) {
        return None;
    }

    if unquoted
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("file://"))
    {
        if has_file_device_namespace_raw(unquoted) {
            return None;
        }
        if let Ok(parsed) = Url::parse(unquoted) {
            if parsed.scheme().eq_ignore_ascii_case("file") {
                return is_safe_file_parsed_url(&parsed).then(|| parsed.to_string());
            }
        }
        let rest = &unquoted[7..];
        let win_rest = rest.strip_prefix('/').unwrap_or(rest);
        if looks_like_windows_path(win_rest) {
            return path_to_file_url(std::path::Path::new(win_rest));
        }
        return None;
    }

    if let Some(expanded) = expand_windows_path(unquoted) {
        return path_to_file_url(std::path::Path::new(&expanded));
    }

    if !unquoted.contains("://")
        && (unquoted.starts_with("./")
            || unquoted.starts_with("../")
            || unquoted.starts_with(".\\")
            || unquoted.starts_with("..\\"))
    {
        let p = std::path::Path::new(unquoted);
        if p.exists() {
            if let Ok(abs) = std::fs::canonicalize(p) {
                return path_to_file_url(&abs);
            }
        }
    }

    None
}

pub fn resolve_input(input: &str) -> String {
    resolve_input_with_options(input, SearchEngine::Google, true)
}

pub fn resolve_input_with_options(input: &str, engine: SearchEngine, strip_tracking: bool) -> String {
    let maybe_clean = |u: &str| {
        if strip_tracking {
            clean_tracking_url(u)
        } else {
            u.to_string()
        }
    };
    let trimmed = input.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case(NEWTAB_URL)
        || trimmed.eq_ignore_ascii_case("tpt://newtab")
        || trimmed.eq_ignore_ascii_case("about:newtab")
    {
        return NEWTAB_URL.to_string();
    }

    if trimmed.eq_ignore_ascii_case(HISTORY_URL)
        || trimmed.eq_ignore_ascii_case("tpt://history")
        || trimmed.eq_ignore_ascii_case("about:history")
    {
        return HISTORY_URL.to_string();
    }

    if trimmed.eq_ignore_ascii_case(DOWNLOADS_URL)
        || trimmed.eq_ignore_ascii_case("tpt://downloads")
        || trimmed.eq_ignore_ascii_case("about:downloads")
    {
        return DOWNLOADS_URL.to_string();
    }

    if trimmed.eq_ignore_ascii_case(BOOKMARKS_URL)
        || trimmed.eq_ignore_ascii_case("tpt://bookmarks")
        || trimmed.eq_ignore_ascii_case("about:bookmarks")
    {
        return BOOKMARKS_URL.to_string();
    }

    if trimmed.eq_ignore_ascii_case(WELCOME_URL)
        || trimmed.eq_ignore_ascii_case("tpt://welcome")
        || trimmed.eq_ignore_ascii_case("about:welcome")
    {
        return WELCOME_URL.to_string();
    }

    if trimmed.eq_ignore_ascii_case(SETTINGS_URL)
        || trimmed.eq_ignore_ascii_case("tpt://settings")
        || trimmed.eq_ignore_ascii_case("about:settings")
        || trimmed.eq_ignore_ascii_case("velo://extensions")
        || trimmed.eq_ignore_ascii_case("tpt://extensions")
        || trimmed.eq_ignore_ascii_case("chrome://extensions")
        || trimmed.eq_ignore_ascii_case("edge://extensions")
        || trimmed.eq_ignore_ascii_case("about:extensions")
    {
        return SETTINGS_URL.to_string();
    }

    if is_safe_diagnostic_edge_url(trimmed) {
        return trimmed.to_ascii_lowercase();
    }

    if is_extension_url(trimmed) {
        if let Ok(parsed) = Url::parse(trimmed) {
            return parsed.to_string();
        }
    }

    if is_view_source_http_url(trimmed) {
        let inner = trimmed[12..].trim();
        if let Ok(parsed) = Url::parse(inner) {
            return format!("view-source:{}", maybe_clean(parsed.as_str()));
        }
    }

    if trimmed.get(..7).is_some_and(|s| s.eq_ignore_ascii_case("http://"))
        || trimmed.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        if let Ok(parsed) = Url::parse(trimmed) {
            return maybe_clean(parsed.as_str());
        }
    }

    if let Some(file_url) = resolve_local_path_to_file_url(trimmed) {
        return file_url;
    }

    if looks_like_host_or_domain(trimmed) {
        let candidate = format!("https://{trimmed}");
        if let Ok(mut parsed) = Url::parse(&candidate) {
            if parsed.host_str().is_some_and(is_local_or_private_host) {
                let _ = parsed.set_scheme("http");
            }
            return maybe_clean(parsed.as_str());
        }
    }

    format!(
        "{}{}",
        engine.search_url_prefix(),
        percent_encode_query(trimmed)
    )
}

fn normalize_clipped_text(raw: &str, max_chars: usize) -> Option<String> {
    let mut out = String::new();
    let mut in_space = true;
    let mut count = 0usize;
    for ch in raw.chars() {
        let c = if ch.is_control() || ch.is_whitespace() {
            ' '
        } else {
            ch
        };
        if c == ' ' {
            if !in_space && count < max_chars {
                out.push(' ');
                count += 1;
                in_space = true;
            }
        } else {
            if count >= max_chars {
                break;
            }
            out.push(c);
            count += 1;
            in_space = false;
        }
    }
    let trimmed = out.trim_end();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Resolves dragged words/URLs dropped on the tab bar into a safe HTTP/HTTPS search or target URL.
pub fn resolve_quick_find_url(
    raw_input: &str,
    engine: SearchEngine,
    strip_tracking: bool,
) -> Option<String> {
    let trimmed = normalize_clipped_text(raw_input, 2000)?;
    let resolved = resolve_input_with_options(&trimmed, engine, strip_tracking);
    if is_http_or_https(&resolved) {
        Some(resolved)
    } else {
        Some(format!(
            "{}{}",
            engine.search_url_prefix(),
            percent_encode_query(&trimmed)
        ))
    }
}

pub fn build_google_translate_url(raw_url: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    if !is_http_or_https(trimmed) {
        return None;
    }
    Some(format!(
        "https://translate.google.com/translate?sl=auto&tl=en&u={}",
        percent_encode_query(trimmed)
    ))
}

pub fn build_google_translate_text_url(text: &str) -> Option<String> {
    let trimmed = normalize_clipped_text(text, 2000)?;
    Some(format!(
        "https://translate.google.com/?sl=auto&tl=en&text={}&op=translate",
        percent_encode_query(&trimmed)
    ))
}

pub fn build_google_search_url(query: &str) -> Option<String> {
    build_search_url_with_engine(query, SearchEngine::Google)
}

pub fn build_search_url_with_engine(query: &str, engine: SearchEngine) -> Option<String> {
    let trimmed = normalize_clipped_text(query, 500)?;
    Some(format!(
        "{}{}",
        engine.search_url_prefix(),
        percent_encode_query(&trimmed)
    ))
}

fn is_non_public_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let octets = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || octets[0] == 0
        || (octets[0] == 100 && (octets[1] & 0xC0) == 64)
        || (octets[0] == 198 && (octets[1] & 0xFE) == 18)
        || octets[0] >= 240
}

fn ipv4_from_segments(hi: u16, lo: u16) -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
}

pub fn is_non_public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_non_public_ipv4(v4),
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_public_ipv4(v4);
            }
            let segs = v6.segments();
            // IPv4-compatible IPv6 (::/96)
            if segs[..6] == [0, 0, 0, 0, 0, 0] && !v6.is_unspecified() && !v6.is_loopback() {
                return is_non_public_ipv4(ipv4_from_segments(segs[6], segs[7]));
            }
            // IPv4-translated IPv6 (::ffff:0:0:0/96, SIIT)
            if segs[..6] == [0, 0, 0, 0, 0xffff, 0] {
                return is_non_public_ipv4(ipv4_from_segments(segs[6], segs[7]));
            }
            // Well-known NAT64 (64:ff9b::/96)
            if segs[..6] == [0x0064, 0xff9b, 0, 0, 0, 0]
                && is_non_public_ipv4(ipv4_from_segments(segs[6], segs[7]))
            {
                return true;
            }
            // Local-use NAT64 (64:ff9b:1::/48)
            if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
                if segs[4] == 0 && segs[5] == 0 {
                    if is_non_public_ipv4(ipv4_from_segments(segs[6], segs[7])) {
                        return true;
                    }
                } else if (segs[4] >> 8) == 0 && segs[6] == 0 && segs[7] == 0 {
                    let v4 = std::net::Ipv4Addr::new(
                        (segs[3] >> 8) as u8,
                        segs[3] as u8,
                        segs[4] as u8,
                        (segs[5] >> 8) as u8,
                    );
                    if is_non_public_ipv4(v4) {
                        return true;
                    }
                }
            }
            // 6to4 (2002::/16)
            if segs[0] == 0x2002 && is_non_public_ipv4(ipv4_from_segments(segs[1], segs[2])) {
                return true;
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xfe00) == 0xfc00
                || (segs[0] & 0xffc0) == 0xfe80
                || (segs[0] & 0xffc0) == 0xfec0
        }
    }
}

pub fn is_local_or_private_host(raw_host: &str) -> bool {
    let trimmed = raw_host.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.contains('@') {
        return false;
    }
    let without_port = if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((inner, after)) = rest.split_once(']') {
            if after.is_empty()
                || after
                    .strip_prefix(':')
                    .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            {
                inner
            } else {
                trimmed
            }
        } else {
            trimmed
        }
    } else if let Some((h, port)) = trimmed.split_once(':') {
        if !h.contains(':') && !port.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) {
            h
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    let host = without_port
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return true;
    }
    let ip_candidate = host.split('%').next().unwrap_or(&host);
    if let Ok(ip) = ip_candidate.parse::<std::net::IpAddr>() {
        return is_non_public_ip(ip);
    }
    false
}

pub fn upgrade_http_to_https_if_eligible(raw_url: &str) -> Option<String> {
    let parsed = Url::parse(raw_url.trim()).ok()?;
    if parsed.scheme() != "http" {
        return None;
    }
    let host = parsed.host_str()?;
    if is_local_or_private_host(host) {
        return None;
    }
    let mut upgraded = parsed;
    if upgraded.port() == Some(80) {
        let _ = upgraded.set_port(None);
    }
    upgraded.set_scheme("https").ok()?;
    Some(upgraded.to_string())
}

pub fn should_block_local_network_request(request_url: &str, tab_host: Option<&str>) -> bool {
    let req_host = Url::parse(request_url.trim())
        .ok()
        .filter(|u| matches!(u.scheme(), "http" | "https" | "ws" | "wss"))
        .and_then(|u| u.host_str().map(str::to_string));
    let Some(req_host) = req_host else {
        return false;
    };
    if !is_local_or_private_host(&req_host) {
        return false;
    }
    let Some(page_host) = tab_host else {
        return true;
    };
    !is_local_or_private_host(page_host)
}

pub fn should_block_local_network_request_with_resolver(
    request_url: &str,
    tab_host: Option<&str>,
    resolve_ips: impl FnOnce(&str) -> Vec<std::net::IpAddr>,
) -> bool {
    let req_host = Url::parse(request_url.trim())
        .ok()
        .filter(|u| matches!(u.scheme(), "http" | "https" | "ws" | "wss"))
        .and_then(|u| u.host_str().map(str::to_string));
    let Some(req_host) = req_host else {
        return false;
    };
    if tab_host.is_some_and(is_local_or_private_host) {
        return false;
    }
    if is_local_or_private_host(&req_host) {
        return true;
    }
    resolve_ips(&req_host).into_iter().any(is_non_public_ip)
}

fn host_resolves_to_local_ip_cached(host: &str) -> bool {
    use std::collections::HashMap;
    use std::net::ToSocketAddrs;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    const TTL: Duration = Duration::from_secs(15);
    const MAX_ENTRIES: usize = 512;

    static CACHE: OnceLock<Mutex<HashMap<String, (Instant, bool)>>> = OnceLock::new();
    let key = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if key.is_empty() {
        return false;
    }
    let now = Instant::now();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some((ts, is_local)) = guard.get(&key) {
            if now.duration_since(*ts) < TTL {
                return *is_local;
            }
        }
    }
    let is_local = (key.as_str(), 80u16)
        .to_socket_addrs()
        .map(|addrs| addrs.into_iter().any(|a| is_non_public_ip(a.ip())))
        .unwrap_or(false);
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= MAX_ENTRIES {
            guard.retain(|_, (ts, _)| now.duration_since(*ts) < TTL);
            if guard.len() >= MAX_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(key, (now, is_local));
    }
    is_local
}

pub fn should_block_local_network_request_resolved(
    request_url: &str,
    tab_host: Option<&str>,
) -> bool {
    let req_host = Url::parse(request_url.trim())
        .ok()
        .filter(|u| matches!(u.scheme(), "http" | "https" | "ws" | "wss"))
        .and_then(|u| u.host_str().map(str::to_string));
    let Some(req_host) = req_host else {
        return false;
    };
    if tab_host.is_some_and(is_local_or_private_host) {
        return false;
    }
    if is_local_or_private_host(&req_host) {
        return true;
    }
    host_resolves_to_local_ip_cached(&req_host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_empty_and_newtab_to_internal_newtab() {
        assert_eq!(resolve_input(""), NEWTAB_URL);
        assert_eq!(resolve_input("   "), NEWTAB_URL);
        assert_eq!(resolve_input("velo://newtab"), NEWTAB_URL);
        assert_eq!(resolve_input("tpt://downloads"), DOWNLOADS_URL);
        assert_eq!(resolve_input("velo://history"), HISTORY_URL);
        assert!(is_internal_url("velo://newtab"));
        assert!(is_privileged_internal_url(DOWNLOADS_URL));
        assert!(!is_internal_url("https://github.com"));
    }

    #[test]
    fn test_resolve_bare_domains_and_hosts_to_https() {
        assert_eq!(resolve_input("github.com"), "https://github.com/");
        assert_eq!(
            resolve_input("docs.rs/wry/latest"),
            "https://docs.rs/wry/latest"
        );
        assert_eq!(resolve_input("localhost:3000"), "http://localhost:3000/");
        assert_eq!(
            resolve_input("127.0.0.1:8080/health"),
            "http://127.0.0.1:8080/health"
        );
        assert_eq!(resolve_input("192.168.1.1"), "http://192.168.1.1/");
    }

    #[test]
    fn test_clean_tracking_url_preserves_oauth_and_signed_urls_and_raw_encoding() {
        // Mixed OAuth + tracking param must not strip or re-encode %20/+
        let oauth = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=abc&scope=openid%20profile&state=a+b&utm_source=mail";
        assert_eq!(clean_tracking_url(oauth), oauth);
        // Preserves raw encoding on non-auth URLs when stripping utm
        assert_eq!(
            clean_tracking_url("https://example.com/search?q=hello%20world&utm_source=x&flag"),
            "https://example.com/search?q=hello%20world&flag"
        );
        // trk stripped only on linkedin.com, kept on shipment trackers
        assert_eq!(
            clean_tracking_url("https://ship.example.com/track?trk=1Z999"),
            "https://ship.example.com/track?trk=1Z999"
        );
        assert_eq!(
            clean_tracking_url("https://www.linkedin.com/in/user?trk=public_profile"),
            "https://www.linkedin.com/in/user"
        );
        // External protocol allowlist
        assert!(is_allowed_external_protocol_url("mailto:a@b.com"));
        assert!(is_allowed_external_protocol_url("zoommtg://zoom.us/join?confno=1"));
        assert!(!is_allowed_external_protocol_url("javascript:alert(1)"));
        assert!(!is_allowed_external_protocol_url("ms-msdt:/id"));
    }

    #[test]
    fn test_resolve_explicit_schemes_preserved() {
        assert_eq!(
            resolve_input("http://localhost:5173/app"),
            "http://localhost:5173/app"
        );
        assert_eq!(
            resolve_input("https://news.ycombinator.com/"),
            "https://news.ycombinator.com/"
        );
        assert_eq!(
            resolve_input("HTTPS://github.com/"),
            "https://github.com/"
        );
        assert_eq!(
            resolve_input("Http://localhost:3000/test"),
            "http://localhost:3000/test"
        );
    }

    #[test]
    fn test_resolve_search_queries_to_google() {
        assert_eq!(
            resolve_input("rust borrow checker"),
            "https://www.google.com/search?q=rust%20borrow%20checker"
        );
        assert_eq!(
            resolve_input("what is wry.rs in rust?"),
            "https://www.google.com/search?q=what%20is%20wry.rs%20in%20rust%3F"
        );
        assert_eq!(
            resolve_input("singleword"),
            "https://www.google.com/search?q=singleword"
        );
    }

    #[test]
    fn test_clean_tracking_url_strips_utm_and_click_ids_preserving_valid_params_and_hash() {
        let dirty = "https://example.com/article?id=42&utm_source=newsletter&utm_medium=email&utm_campaign=spring&utm_term=rust&utm_content=cta&fbclid=IwAR123&gclid=Cj0KCQ&dclid=d123&msclkid=m456&mc_eid=e789&_ga=2.12345&page=2#section-3";
        assert_eq!(
            clean_tracking_url(dirty),
            "https://example.com/article?id=42&page=2#section-3"
        );

        let modern_dirty = "https://shop.example.com/item?sku=99&ttclid=t1&wbraid=w2&gbraid=g3&gad_source=1&srsltid=s4&mtm_campaign=spring&hsa_acc=h5&_hsenc=h6&mkt_tok=m7&epik=p8&rdt_cid=r9&sort=asc";
        assert_eq!(
            clean_tracking_url(modern_dirty),
            "https://shop.example.com/item?sku=99&sort=asc"
        );
    }

    #[test]
    fn test_clean_tracking_url_removes_query_mark_when_all_params_stripped() {
        let dirty = "https://github.com/rust-lang/rust?utm_source=twitter&fbclid=abc123";
        assert_eq!(clean_tracking_url(dirty), "https://github.com/rust-lang/rust");
    }

    #[test]
    fn test_resolve_input_also_cleans_tracking_params() {
        assert_eq!(
            resolve_input("example.com/post?utm_source=x&keep=1"),
            "https://example.com/post?keep=1"
        );
    }

    #[test]
    fn test_clean_tracking_url_preserves_oauth_urls_without_tracking_params_byte_for_byte() {
        let google_login = "https://accounts.google.com/ServiceLogin?hl=en&passive=true&continue=https://www.google.com/&ec=GAZAmgQ&dsh=S-123456:7890";
        assert_eq!(clean_tracking_url(google_login), google_login);
    }

    #[test]
    fn test_extract_host_normalizes_lowercase() {
        assert_eq!(
            extract_host("https://Sub.GitHub.com:443/path?a=1"),
            Some("sub.github.com".to_string())
        );
        assert_eq!(extract_host("velo://newtab"), None);
    }

    #[test]
    fn test_blocks_dangerous_navigation_schemes() {
        assert!(is_safe_navigation_url("https://www.youtube.com/watch?v=1"));
        assert!(is_safe_navigation_url("http://localhost:3000/"));
        assert!(is_safe_navigation_url("about:blank"));
        assert!(is_safe_navigation_url("blob:https://www.youtube.com/abc-123"));

        assert!(!is_safe_navigation_url("javascript:alert(1)"));
        assert!(!is_safe_navigation_url("file:///C:/Windows/System32/cmd.exe"));
        assert!(!is_safe_navigation_url("ms-msdt:/id PCWDiagnostic"));
        assert!(!is_safe_navigation_url("ms-settings:display"));
        assert!(!is_safe_navigation_url("data:text/html,<script>alert(1)</script>"));
        assert!(!is_safe_navigation_url("velo://history"));
        assert!(!is_safe_navigation_url("velo://newtab"));
        assert!(!is_safe_navigation_url("velo://evil"));
    }

    #[test]
    fn test_internal_and_privileged_url_checks_are_strict() {
        assert!(is_privileged_internal_url("velo://newtab"));
        assert!(is_privileged_internal_url("VELO://HISTORY"));
        assert!(is_privileged_internal_url("velo://settings"));
        assert!(!is_privileged_internal_url("about:blank"));
        assert!(!is_privileged_internal_url("velo://evil"));

        assert!(is_internal_url("velo://newtab"));
        assert!(is_internal_url("velo://history"));
        assert!(is_internal_url("velo://settings"));
        assert!(is_internal_url("about:blank"));
        assert!(!is_internal_url("velo://evil"));
        assert!(!resolve_input("velo://evil").starts_with("velo://"));
    }

    #[test]
    fn test_resolve_quick_find_url_searches_words_and_opens_urls_safely() {
        assert_eq!(resolve_quick_find_url("   \n\t  ", SearchEngine::Google, true), None);
        assert_eq!(
            resolve_quick_find_url("rust  async\nruntime", SearchEngine::Google, true),
            Some("https://www.google.com/search?q=rust%20async%20runtime".to_string())
        );
        assert_eq!(
            resolve_quick_find_url("rust async", SearchEngine::DuckDuckGo, true),
            Some("https://duckduckgo.com/?q=rust%20async".to_string())
        );
        assert_eq!(
            resolve_quick_find_url("github.com", SearchEngine::DuckDuckGo, true),
            Some("https://github.com/".to_string())
        );
        assert_eq!(
            resolve_quick_find_url("https://example.com/page?utm_source=x&id=2", SearchEngine::Google, true),
            Some("https://example.com/page?id=2".to_string())
        );
        assert_eq!(
            resolve_quick_find_url("velo://history", SearchEngine::Brave, true),
            Some("https://search.brave.com/search?q=velo%3A%2F%2Fhistory".to_string())
        );
    }

    #[test]
    fn test_resolve_ipv6_hosts_and_ports() {
        assert_eq!(resolve_input("[::1]"), "http://[::1]/");
        assert_eq!(resolve_input("[::1]:3000"), "http://[::1]:3000/");
        assert_eq!(
            resolve_input("[2001:db8::1]:8080/health"),
            "https://[2001:db8::1]:8080/health"
        );
        assert_eq!(
            resolve_input("[::zzz]"),
            "https://www.google.com/search?q=%5B%3A%3Azzz%5D"
        );
    }

    #[test]
    fn test_resolve_local_paths_and_file_urls() {
        assert_eq!(
            resolve_input(r"C:\Users\test\index.html"),
            "file:///C:/Users/test/index.html"
        );
        assert_eq!(
            resolve_input(r#""C:\My Docs\my page.html""#),
            "file:///C:/My%20Docs/my%20page.html"
        );
        assert_eq!(
            resolve_input("D:/docs/guide.htm"),
            "file:///D:/docs/guide.htm"
        );
        assert_eq!(
            resolve_input("file:///C:/Users/test/index.html#top"),
            "file:///C:/Users/test/index.html#top"
        );
        assert!(is_file_url("file:///C:/Users/test/index.html"));
        assert!(!is_file_url("https://example.com"));
        assert!(!is_safe_navigation_url_for_tab(
            "file:///C:/Users/test/index.html",
            false
        ));
        assert!(is_safe_navigation_url_for_tab(
            "file:///C:/Users/test/index.html",
            true
        ));
        assert_eq!(resolve_input("C:"), "file:///C:/");
        assert_eq!(resolve_input("d:"), "file:///D:/");
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let expected = Url::from_directory_path(&profile)
                .or_else(|_| Url::from_file_path(&profile))
                .unwrap()
                .to_string();
            assert_eq!(resolve_input("~"), expected);
            assert_eq!(resolve_input("%USERPROFILE%"), expected);
        }
        assert_eq!(
            local_path_from_input("file:///C:/Users/test/index.html"),
            Some(std::path::PathBuf::from(r"C:\Users\test\index.html"))
        );
        assert_eq!(
            local_path_from_input(r"D:\docs\guide.htm"),
            Some(std::path::PathBuf::from(r"D:\docs\guide.htm"))
        );
    }

    #[test]
    fn test_view_source_translate_and_search_helpers() {
        assert!(is_view_source_http_url("view-source:https://example.com/"));
        assert!(is_view_source_http_url("VIEW-SOURCE:http://localhost:3000/a"));
        assert!(!is_view_source_http_url("view-source:file:///C:/secret.txt"));
        assert!(!is_view_source_http_url("view-source:javascript:alert(1)"));
        assert!(is_safe_navigation_url("view-source:https://example.com/"));
        assert_eq!(
            resolve_input("view-source:https://example.com/?utm_source=x&a=1"),
            "view-source:https://example.com/?a=1"
        );
        assert_eq!(resolve_input("velo://settings"), SETTINGS_URL);

        assert_eq!(
            build_google_translate_url("https://example.com/hello world"),
            Some("https://translate.google.com/translate?sl=auto&tl=en&u=https%3A%2F%2Fexample.com%2Fhello%20world".to_string())
        );
        assert_eq!(build_google_translate_url("velo://history"), None);
        assert_eq!(
            build_google_translate_text_url("  xin   chao\n"),
            Some("https://translate.google.com/?sl=auto&tl=en&text=xin%20chao&op=translate".to_string())
        );
        assert_eq!(build_google_translate_text_url("   \t\n "), None);
        assert_eq!(
            build_google_search_url("  rust   ownership\n"),
            Some("https://www.google.com/search?q=rust%20ownership".to_string())
        );
        assert_eq!(build_google_search_url("   \t\n "), None);
    }

    #[test]
    fn test_chrome_extension_urls_and_settings_aliases() {
        assert!(is_extension_url(
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html"
        ));
        assert!(!is_extension_url("chrome-extension://bad-id!/popup.html"));
        assert!(!is_extension_url("https://example.com"));
        assert!(is_safe_navigation_url_for_tab(
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/options.html",
            false
        ));
        assert_eq!(resolve_input("chrome://extensions"), SETTINGS_URL);
        assert_eq!(resolve_input("edge://extensions"), SETTINGS_URL);
        assert_eq!(resolve_input("velo://extensions"), SETTINGS_URL);
        assert!(is_safe_navigation_url_for_tab("edge://gpu", false));
        assert!(is_safe_navigation_url_for_tab("edge://media-internals/", false));
        assert_eq!(resolve_input("EDGE://GPU"), "edge://gpu");
        assert_eq!(resolve_input("edge://media-internals"), "edge://media-internals");
        assert!(!is_safe_navigation_url_for_tab("edge://settings", false));
        assert!(!is_safe_navigation_url_for_tab("edge://flags", false));
        assert_eq!(
            resolve_input("chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html"),
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html"
        );
    }

    #[test]
    fn test_custom_search_engine_and_tracking_toggle() {
        assert_eq!(
            resolve_input_with_options("rust lang", SearchEngine::DuckDuckGo, true),
            "https://duckduckgo.com/?q=rust%20lang"
        );
        assert_eq!(
            build_search_url_with_engine("rust lang", SearchEngine::Brave),
            Some("https://search.brave.com/search?q=rust%20lang".to_string())
        );
        assert_eq!(
            build_search_url_with_engine("rust", SearchEngine::Startpage),
            Some("https://www.startpage.com/sp/search?query=rust".to_string())
        );
        assert_eq!(
            build_search_url_with_engine("rust", SearchEngine::Kagi),
            Some("https://kagi.com/search?q=rust".to_string())
        );
        assert_eq!(
            build_search_url_with_engine("rust", SearchEngine::Bing),
            Some("https://www.bing.com/search?q=rust".to_string())
        );
        assert_eq!(
            resolve_input_with_options(
                "https://example.com/a?utm_source=x&ok=1",
                SearchEngine::Google,
                false
            ),
            "https://example.com/a?utm_source=x&ok=1"
        );
    }

    #[test]
    fn test_https_only_and_local_network_helpers() {
        assert!(is_local_or_private_host("localhost"));
        assert!(is_local_or_private_host("dev.localhost"));
        assert!(is_local_or_private_host("printer.local"));
        assert!(is_local_or_private_host("127.0.0.1"));
        assert!(is_local_or_private_host("192.168.1.1"));
        assert!(is_local_or_private_host("10.0.0.5"));
        assert!(is_local_or_private_host("172.16.0.1"));
        assert!(is_local_or_private_host("169.254.169.254"));
        assert!(is_local_or_private_host("[::1]"));
        assert!(!is_local_or_private_host("example.com"));
        assert!(!is_local_or_private_host("8.8.8.8"));

        assert_eq!(
            upgrade_http_to_https_if_eligible("http://example.com/path?a=1"),
            Some("https://example.com/path?a=1".to_string())
        );
        assert_eq!(
            upgrade_http_to_https_if_eligible("http://127.0.0.1:8080/api"),
            None
        );
        assert_eq!(
            upgrade_http_to_https_if_eligible("http://localhost:3000/"),
            None
        );
        assert_eq!(
            upgrade_http_to_https_if_eligible("https://example.com/"),
            None
        );

        assert!(should_block_local_network_request(
            "http://127.0.0.1:8080/probe",
            Some("evil.example")
        ));
        assert!(should_block_local_network_request(
            "http://192.168.1.1/",
            Some("evil.example")
        ));
        assert!(!should_block_local_network_request(
            "http://127.0.0.1:8080/api",
            Some("localhost")
        ));
        assert!(!should_block_local_network_request(
            "http://192.168.1.2/",
            Some("192.168.1.1")
        ));
        assert!(should_block_local_network_request(
            "http://[::ffff:127.0.0.1]:8080/probe",
            Some("evil.example")
        ));
        assert!(should_block_local_network_request(
            "http://[::ffff:192.168.1.1]/",
            Some("evil.example")
        ));
        assert!(!is_safe_navigation_url_for_tab("ééééééé", false));
    }

    #[test]
    fn test_hardening_blob_extension_userinfo_ip_variants_and_windows_device_paths() {
        // Dangerous blob: payloads must be rejected
        assert!(!is_safe_navigation_url("blob:javascript:alert(1)"));
        assert!(!is_safe_navigation_url("blob:velo://settings"));
        assert!(!is_safe_navigation_url("blob:data:text/html,<script>1</script>"));
        assert!(!is_safe_navigation_url_for_tab("blob:file:///C:/secret.txt", false));
        assert!(is_safe_navigation_url_for_tab("blob:file:///C:/secret.txt", true));
        assert!(is_safe_navigation_url(
            "blob:chrome-extension://abcdefghijklmnopabcdefghijklmnop/page.html"
        ));

        // chrome-extension:// cannot smuggle userinfo or ports
        assert!(!is_extension_url(
            "chrome-extension://user@abcdefghijklmnopabcdefghijklmnop/popup.html"
        ));
        assert!(!is_extension_url(
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop:8080/popup.html"
        ));

        // clean_tracking_url leaves non-HTTP(S) schemes untouched
        let data_url = "data:text/plain,hello?utm_source=keepme";
        assert_eq!(clean_tracking_url(data_url), data_url);

        // Userinfo confusion & alternate IPv4/IPv6 local representations
        assert_eq!(
            extract_host("http://accounts.google.com@127.0.0.1:8080/"),
            Some("127.0.0.1".to_string())
        );
        assert!(!is_local_or_private_host("evil.com@localhost"));
        assert!(is_local_or_private_host("localhost:3000"));
        assert!(is_local_or_private_host("[::1]:8080"));
        assert!(is_local_or_private_host("0.1.2.3"));
        assert!(is_local_or_private_host("198.18.0.1"));
        assert!(is_local_or_private_host("224.0.0.1"));
        assert!(is_local_or_private_host("240.0.0.1"));
        assert!(is_local_or_private_host("[::127.0.0.1]"));
        assert!(is_local_or_private_host("[fe80::1%eth0]"));
        assert!(is_local_or_private_host("[ff02::1]"));
        assert!(should_block_local_network_request(
            "http://evil.com@0177.0.0.1:8080/admin",
            Some("evil.example")
        ));
        assert!(should_block_local_network_request(
            "http://[::127.0.0.1]/",
            Some("evil.example")
        ));
        assert!(!should_block_local_network_request(
            "http://127.0.0.1:8080/api",
            Some("localhost:3000")
        ));
        assert_eq!(
            upgrade_http_to_https_if_eligible("http://example.com:80/a"),
            Some("https://example.com/a".to_string())
        );

        // Windows device namespace and malformed UNC paths are rejected
        assert_eq!(expand_windows_path(r"\\.\PhysicalDrive0"), None);
        assert_eq!(expand_windows_path(r"\\.\pipe\my_pipe"), None);
        assert_eq!(expand_windows_path(r"\\?\C:\Windows"), None);
        assert_eq!(expand_windows_path(r"\\"), None);
        assert_eq!(expand_windows_path(r"\\serveronly"), None);
        assert_eq!(expand_windows_path("C:\\foo\0bar"), None);
        assert_eq!(
            expand_windows_path(r"\\fileserver\public\report.pdf"),
            Some(r"\\fileserver\public\report.pdf".to_string())
        );
        assert!(!resolve_input(r"\\.\PhysicalDrive0").starts_with("file://"));
        assert!(!resolve_input(r"\\.\pipe\foo").starts_with("file://"));

        // file:// Windows device-namespace bypasses must be rejected across all helpers
        for device_file_url in [
            r"file://\\.\PhysicalDrive0",
            "file://./pipe/foo",
            "file://?/C:/Windows",
            "file:////?/C:/Windows",
            "file:////./PhysicalDrive0",
            "file:///\\\\.\\PhysicalDrive0",
        ] {
            assert!(!is_file_url(device_file_url), "expected !is_file_url({device_file_url})");
            assert!(
                !is_safe_navigation_url_for_tab(device_file_url, true),
                "expected !is_safe_navigation_url_for_tab({device_file_url}, true)"
            );
            assert_eq!(
                local_path_from_input(device_file_url),
                None,
                "expected local_path_from_input({device_file_url}) == None"
            );
            assert!(
                !resolve_input(device_file_url).starts_with("file://"),
                "expected resolve_input({device_file_url}) not to produce file://"
            );
        }

        // IPv6 transition unwrapping (IPv4-translated, local-use NAT64, 6to4)
        assert!(is_local_or_private_host("[::ffff:0:127.0.0.1]"));
        assert!(is_local_or_private_host("[::ffff:0:192.168.1.10]"));
        assert!(!is_local_or_private_host("[::ffff:0:8.8.8.8]"));

        assert!(is_local_or_private_host("[64:ff9b:1::127.0.0.1]"));
        assert!(is_local_or_private_host("[64:ff9b:1::10.0.0.1]"));
        assert!(!is_local_or_private_host("[64:ff9b:1::8.8.8.8]"));

        assert!(is_local_or_private_host("[2002:7f00:0001::]"));
        assert!(is_local_or_private_host("[2002:c0a8:0101::1]"));
        assert!(!is_local_or_private_host("[2002:0808:0808::]"));

        assert!(should_block_local_network_request(
            "http://[64:ff9b:1::127.0.0.1]/admin",
            Some("evil.example")
        ));
        assert!(should_block_local_network_request(
            "http://[2002:c0a8:0101::1]/",
            Some("evil.example")
        ));
        assert!(should_block_local_network_request(
            "http://[::ffff:0:127.0.0.1]/",
            Some("evil.example")
        ));
        assert!(should_block_local_network_request(
            "ws://127.0.0.1:8001/socket",
            Some("evil.example")
        ));
        assert!(should_block_local_network_request(
            "wss://192.168.1.5:8443/ws",
            Some("evil.example")
        ));
        assert!(!should_block_local_network_request(
            "ws://127.0.0.1:8001/socket",
            Some("localhost")
        ));
        assert!(should_block_local_network_request(
            "http://127.0.0.1:8080/admin",
            None
        ));
        assert_eq!(
            resolve_input("https://example.com/src/main.rs"),
            "https://example.com/src/main.rs"
        );
        assert!(is_safe_diagnostic_edge_url("edge://gpu/#workarounds"));
        assert!(is_safe_diagnostic_edge_url("edge://media-internals/#players"));
        assert!(!is_safe_diagnostic_edge_url("edge://settings"));
    }

    #[test]
    fn test_local_network_dns_rebinding_and_websocket_blocking() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Public hostname resolving to loopback or RFC1918 is blocked for both HTTPS and WebSockets
        assert!(should_block_local_network_request_with_resolver(
            "https://rebind.nip.io/api",
            Some("evil.example"),
            |_| vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))],
        ));
        assert!(should_block_local_network_request_with_resolver(
            "wss://rebind.nip.io/socket",
            Some("evil.example"),
            |_| vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))],
        ));
        assert!(should_block_local_network_request_with_resolver(
            "ws://rebind6.example/ws",
            Some("evil.example"),
            |_| vec![IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0001))],
        ));

        // Public hostname resolving to public IP is allowed
        assert!(!should_block_local_network_request_with_resolver(
            "wss://chat.example.com/ws",
            Some("example.com"),
            |_| vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
        ));

        // Local tab is allowed without calling DNS resolver
        let calls = AtomicUsize::new(0);
        assert!(!should_block_local_network_request_with_resolver(
            "ws://dev.internal.example/ws",
            Some("localhost"),
            |_| {
                calls.fetch_add(1, Ordering::Relaxed);
                vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]
            },
        ));
        assert_eq!(calls.load(Ordering::Relaxed), 0);

        // Literal local WebSocket from public tab is blocked without calling DNS resolver
        assert!(should_block_local_network_request_with_resolver(
            "ws://127.0.0.1:9222/devtools/browser",
            Some("evil.example"),
            |_| {
                calls.fetch_add(1, Ordering::Relaxed);
                vec![]
            },
        ));
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }
}
