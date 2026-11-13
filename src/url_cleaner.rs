use url::Url;

pub const NEWTAB_URL: &str = "velo://newtab";
pub const HISTORY_URL: &str = "velo://history";
pub const DOWNLOADS_URL: &str = "velo://downloads";

const TRACKING_PARAMS: &[&str] = &[
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "fbclid",
    "gclid",
    "dclid",
    "msclkid",
    "mc_eid",
    "_ga",
    "_gl",
    "twclid",
    "yclid",
    "igshid",
];

pub fn is_privileged_internal_url(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    trimmed.eq_ignore_ascii_case(NEWTAB_URL)
        || trimmed.eq_ignore_ascii_case(HISTORY_URL)
        || trimmed.eq_ignore_ascii_case(DOWNLOADS_URL)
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

pub fn is_safe_navigation_url(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    if trimmed.eq_ignore_ascii_case("about:blank") {
        return true;
    }
    if trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case("blob:") {
        return true;
    }
    is_http_or_https(trimmed)
}

pub fn extract_host(raw_url: &str) -> Option<String> {
    let parsed = Url::parse(raw_url.trim()).ok()?;
    match parsed.scheme() {
        "http" | "https" => parsed.host_str().map(|h| h.to_ascii_lowercase()),
        _ => None,
    }
}

fn is_tracking_param(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.starts_with("utm_") || TRACKING_PARAMS.iter().any(|&p| p == lower)
}

pub fn clean_tracking_url(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    let Ok(mut parsed) = Url::parse(trimmed) else {
        return trimmed.to_string();
    };

    if parsed.query().is_none() {
        return trimmed.to_string();
    }

    let has_tracking = parsed.query_pairs().any(|(k, _)| is_tracking_param(&k));
    if !has_tracking {
        return trimmed.to_string();
    }

    let kept: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| !is_tracking_param(k))
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    if kept.is_empty() {
        parsed.set_query(None);
    } else {
        let mut pairs = parsed.query_pairs_mut();
        pairs.clear();
        for (k, v) in kept {
            pairs.append_pair(&k, &v);
        }
    }

    parsed.to_string()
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

    let (host, port_opt) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };

    if let Some(port) = port_opt {
        if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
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

pub fn resolve_input(input: &str) -> String {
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

    if trimmed.get(..7).is_some_and(|s| s.eq_ignore_ascii_case("http://"))
        || trimmed.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        if let Ok(parsed) = Url::parse(trimmed) {
            return clean_tracking_url(parsed.as_str());
        }
    }

    if looks_like_host_or_domain(trimmed) {
        let candidate = format!("https://{trimmed}");
        if let Ok(parsed) = Url::parse(&candidate) {
            return clean_tracking_url(parsed.as_str());
        }
    }

    format!(
        "https://www.google.com/search?q={}",
        urlencoding::encode(trimmed)
    )
}

/// Resolves dragged words/URLs dropped on the tab bar into a safe HTTP/HTTPS search or target URL.
pub fn resolve_quick_find_url(raw_input: &str) -> Option<String> {
    let normalized: String = raw_input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let clipped: String = normalized.chars().take(2000).collect();
    let trimmed = clipped.trim();
    if trimmed.is_empty() {
        return None;
    }

    let resolved = resolve_input(trimmed);
    if is_http_or_https(&resolved) {
        Some(resolved)
    } else {
        Some(format!(
            "https://www.google.com/search?q={}",
            urlencoding::encode(trimmed)
        ))
    }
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
        assert_eq!(resolve_input("localhost:3000"), "https://localhost:3000/");
        assert_eq!(
            resolve_input("127.0.0.1:8080/health"),
            "https://127.0.0.1:8080/health"
        );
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
        assert!(!is_privileged_internal_url("about:blank"));
        assert!(!is_privileged_internal_url("velo://evil"));

        assert!(is_internal_url("velo://newtab"));
        assert!(is_internal_url("velo://history"));
        assert!(is_internal_url("about:blank"));
        assert!(!is_internal_url("velo://evil"));
        assert!(!resolve_input("velo://evil").starts_with("velo://"));
    }

    #[test]
    fn test_resolve_quick_find_url_searches_words_and_opens_urls_safely() {
        assert_eq!(resolve_quick_find_url("   \n\t  "), None);
        assert_eq!(
            resolve_quick_find_url("rust  async\nruntime"),
            Some("https://www.google.com/search?q=rust%20async%20runtime".to_string())
        );
        assert_eq!(
            resolve_quick_find_url("github.com"),
            Some("https://github.com/".to_string())
        );
        assert_eq!(
            resolve_quick_find_url("https://example.com/page?utm_source=x&id=2"),
            Some("https://example.com/page?id=2".to_string())
        );
        assert_eq!(
            resolve_quick_find_url("velo://history"),
            Some("https://www.google.com/search?q=velo%3A%2F%2Fhistory".to_string())
        );
    }
}
