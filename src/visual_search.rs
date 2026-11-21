use url::form_urlencoded;

use crate::storage::VisualSearchProvider;
use crate::url_cleaner::is_http_or_https;

pub const MAX_VISUAL_SEARCH_IMAGE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VisualSearchQuery {
    ImageUrl(String),
    ImageBytes {
        bytes: Vec<u8>,
        mime: String,
        filename: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisualSearchRequest {
    pub url: String,
    pub method: &'static str,
    pub headers: String,
    pub body: Option<Vec<u8>>,
}

pub fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn decode_base64(input: &str) -> Option<Vec<u8>> {
    fn decode_char(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.len() % 4 != 0 {
        return None;
    }
    if clean.is_empty() {
        return Some(Vec::new());
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    let last_chunk_start = clean.len() - 4;
    for (idx, chunk) in clean.chunks_exact(4).enumerate() {
        let is_last = idx * 4 == last_chunk_start;
        let c0 = decode_char(chunk[0])?;
        let c1 = decode_char(chunk[1])?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return None;
            }
            let triple = ((c0 as u32) << 18) | ((c1 as u32) << 12);
            out.push(((triple >> 16) & 0xFF) as u8);
        } else {
            let c2 = decode_char(chunk[2])?;
            if chunk[3] == b'=' {
                if !is_last {
                    return None;
                }
                let triple = ((c0 as u32) << 18) | ((c1 as u32) << 12) | ((c2 as u32) << 6);
                out.push(((triple >> 16) & 0xFF) as u8);
                out.push(((triple >> 8) & 0xFF) as u8);
            } else {
                let c3 = decode_char(chunk[3])?;
                let triple =
                    ((c0 as u32) << 18) | ((c1 as u32) << 12) | ((c2 as u32) << 6) | (c3 as u32);
                out.push(((triple >> 16) & 0xFF) as u8);
                out.push(((triple >> 8) & 0xFF) as u8);
                out.push((triple & 0xFF) as u8);
            }
        }
    }
    Some(out)
}

pub fn detect_image_mime_from_bytes(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        Some(("image/jpeg", "capture.jpg"))
    } else if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some(("image/png", "capture.png"))
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some(("image/gif", "capture.gif"))
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some(("image/webp", "capture.webp"))
    } else if bytes.len() >= 2 && &bytes[0..2] == b"BM" {
        Some(("image/bmp", "capture.bmp"))
    } else {
        None
    }
}

pub fn parse_image_data_url(data_url: &str, max_bytes: usize) -> Option<(Vec<u8>, String, String)> {
    let trimmed = data_url.trim();
    let (header, payload) = trimmed.split_once(',')?;
    let header_lower = header.to_ascii_lowercase();
    let mut parts = header_lower.split(';');
    let media_type = parts.next()?.trim();
    let is_supported_mime = matches!(
        media_type,
        "data:image/png"
            | "data:image/jpeg"
            | "data:image/jpg"
            | "data:image/webp"
            | "data:image/gif"
            | "data:image/bmp"
    );
    if !is_supported_mime {
        return None;
    }
    if parts.next_back().map(str::trim) != Some("base64") {
        return None;
    }

    let max_b64_len = max_bytes.saturating_mul(2).saturating_add(64);
    if payload.len() > max_b64_len {
        return None;
    }
    let bytes = decode_base64(payload)?;
    if bytes.is_empty() || bytes.len() > max_bytes {
        return None;
    }
    let (mime, filename) = detect_image_mime_from_bytes(&bytes)?;
    Some((bytes, mime.to_string(), filename.to_string()))
}

pub fn build_url_search_endpoint(provider: VisualSearchProvider, image_url: &str) -> Option<String> {
    let trimmed = image_url.trim();
    if !is_http_or_https(trimmed) {
        return None;
    }
    let encoded: String = form_urlencoded::byte_serialize(trimmed.as_bytes()).collect();
    let endpoint = match provider {
        VisualSearchProvider::GoogleLens => {
            format!("https://lens.google.com/uploadbyurl?url={encoded}&hl=en&re=df")
        }
        VisualSearchProvider::Bing => {
            format!("https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:{encoded}")
        }
        VisualSearchProvider::Yandex => {
            format!("https://yandex.com/images/search?rpt=imageview&url={encoded}")
        }
        VisualSearchProvider::TinEye => {
            format!("https://tineye.com/search?url={encoded}")
        }
    };
    Some(endpoint)
}

fn sanitize_upload_filename(raw: &str, fallback: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .take(64)
        .collect::<String>();
    let trimmed = base.trim_start_matches('.');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

fn normalize_upload_mime<'a>(raw_mime: &str, bytes: &[u8]) -> &'a str {
    let lower = raw_mime.trim().to_ascii_lowercase();
    match lower.as_str() {
        "image/jpeg" | "image/jpg" => "image/jpeg",
        "image/png" => "image/png",
        "image/webp" => "image/webp",
        "image/gif" => "image/gif",
        "image/bmp" => "image/bmp",
        _ => detect_image_mime_from_bytes(bytes)
            .map(|(m, _)| m)
            .unwrap_or("image/jpeg"),
    }
}

fn build_multipart_image_body(
    boundary: &str,
    field_name: &str,
    filename: &str,
    mime: &str,
    bytes: &[u8],
) -> Vec<u8> {
    let prefix = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"{field_name}\"; filename=\"{filename}\"\r\nContent-Type: {mime}\r\n\r\n"
    );
    let suffix = format!("\r\n--{boundary}--\r\n");
    let mut body = Vec::with_capacity(prefix.len() + bytes.len() + suffix.len());
    body.extend_from_slice(prefix.as_bytes());
    body.extend_from_slice(bytes);
    body.extend_from_slice(suffix.as_bytes());
    body
}

pub fn build_visual_search_request(
    provider: VisualSearchProvider,
    query: &VisualSearchQuery,
    now_ms: u64,
) -> Option<VisualSearchRequest> {
    match query {
        VisualSearchQuery::ImageUrl(image_url) => {
            let url = build_url_search_endpoint(provider, image_url)?;
            Some(VisualSearchRequest {
                url,
                method: "GET",
                headers: String::new(),
                body: None,
            })
        }
        VisualSearchQuery::ImageBytes {
            bytes,
            mime,
            filename,
        } => {
            if bytes.is_empty() || bytes.len() > MAX_VISUAL_SEARCH_IMAGE_BYTES {
                return None;
            }
            let safe_mime = normalize_upload_mime(mime, bytes);
            let default_name = match safe_mime {
                "image/png" => "capture.png",
                "image/webp" => "capture.webp",
                "image/gif" => "capture.gif",
                "image/bmp" => "capture.bmp",
                _ => "capture.jpg",
            };
            let safe_filename = sanitize_upload_filename(filename, default_name);
            let boundary = format!("----TptVisualSearch{now_ms}");

            match provider {
                VisualSearchProvider::GoogleLens => Some(VisualSearchRequest {
                    url: format!("https://lens.google.com/v3/upload?hl=en&re=df&st={now_ms}"),
                    method: "POST",
                    headers: format!("Content-Type: multipart/form-data; boundary={boundary}\r\n"),
                    body: Some(build_multipart_image_body(
                        &boundary,
                        "encoded_image",
                        &safe_filename,
                        safe_mime,
                        bytes,
                    )),
                }),
                VisualSearchProvider::Bing => {
                    let b64 = encode_base64(bytes);
                    let encoded_body = form_urlencoded::Serializer::new(String::new())
                        .append_pair("imageBin", &b64)
                        .finish()
                        .into_bytes();
                    Some(VisualSearchRequest {
                        url: "https://www.bing.com/images/search?view=detailv2&iss=sbiupload&FORM=SBIHMP"
                            .to_string(),
                        method: "POST",
                        headers: "Content-Type: application/x-www-form-urlencoded\r\n".to_string(),
                        body: Some(encoded_body),
                    })
                }
                VisualSearchProvider::Yandex => Some(VisualSearchRequest {
                    url: "https://yandex.com/images/search?rpt=imageview".to_string(),
                    method: "POST",
                    headers: format!("Content-Type: multipart/form-data; boundary={boundary}\r\n"),
                    body: Some(build_multipart_image_body(
                        &boundary,
                        "upfile",
                        &safe_filename,
                        safe_mime,
                        bytes,
                    )),
                }),
                VisualSearchProvider::TinEye => Some(VisualSearchRequest {
                    url: "https://tineye.com/search".to_string(),
                    method: "POST",
                    headers: format!("Content-Type: multipart/form-data; boundary={boundary}\r\n"),
                    body: Some(build_multipart_image_body(
                        &boundary,
                        "image",
                        &safe_filename,
                        safe_mime,
                        bytes,
                    )),
                }),
            }
        }
    }
}

pub fn build_hover_visual_search_script(enabled: bool) -> String {
    if !enabled {
        return String::new();
    }
    r#"(function() {
    if (window !== window.top) return;
    const proto = (window.location && window.location.protocol) || '';
    if (proto !== 'http:' && proto !== 'https:') return;

    const host = ((window.location && window.location.hostname) || '').toLowerCase();
    const path = ((window.location && window.location.pathname) || '').toLowerCase();
    if (
        host === 'lens.google.com' ||
        host === 'tineye.com' ||
        host.endsWith('.tineye.com') ||
        ((host === 'www.bing.com' || host === 'bing.com') && path.startsWith('/images/search')) ||
        ((host === 'yandex.com' || host === 'yandex.ru') && path.startsWith('/images/search'))
    ) {
        return;
    }

    const rawPost = (window.chrome && window.chrome.webview && typeof window.chrome.webview.postMessage === 'function')
        ? window.chrome.webview.postMessage.bind(window.chrome.webview)
        : (window.ipc && typeof window.ipc.postMessage === 'function'
            ? window.ipc.postMessage.bind(window.ipc)
            : null);
    if (typeof rawPost !== 'function') return;

    let badgeHost = null;
    let badgeBtn = null;
    let activeImg = null;
    let hideTimer = null;
    let rafPending = false;
    let lastClientX = 0;
    let lastClientY = 0;

    function ensureBadge() {
        if (badgeBtn) return badgeBtn;
        const rootTarget = document.documentElement || document.body;
        if (!rootTarget) return null;

        badgeHost = document.createElement('div');
        badgeHost.style.cssText = 'all:initial;position:fixed;top:0;left:0;width:0;height:0;z-index:2147483647;pointer-events:none;';
        const shadow = badgeHost.attachShadow({ mode: 'closed' });

        const style = document.createElement('style');
        style.textContent = `
            .tpt-vs-btn {
                position: fixed;
                display: none;
                align-items: center;
                justify-content: center;
                width: 28px;
                height: 28px;
                padding: 0;
                margin: 0;
                border-radius: 7px;
                border: 1px solid rgba(255, 255, 255, 0.24);
                background: rgba(24, 25, 28, 0.84);
                backdrop-filter: blur(8px);
                -webkit-backdrop-filter: blur(8px);
                color: #f8fafc;
                cursor: pointer;
                pointer-events: auto;
                box-shadow: 0 3px 10px rgba(0, 0, 0, 0.36);
                transition: background 0.12s ease, border-color 0.12s ease, transform 0.12s ease;
            }
            .tpt-vs-btn:hover {
                background: rgba(34, 38, 46, 0.96);
                border-color: rgba(56, 189, 248, 0.8);
                color: #38bdf8;
                transform: scale(1.06);
            }
            .tpt-vs-btn svg {
                display: block;
                width: 15px;
                height: 15px;
                pointer-events: none;
            }
        `;

        badgeBtn = document.createElement('button');
        badgeBtn.type = 'button';
        badgeBtn.className = 'tpt-vs-btn';
        badgeBtn.title = 'Visual search';
        badgeBtn.setAttribute('aria-label', 'Visual search');
        badgeBtn.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 8V6a2 2 0 0 1 2-2h2"/><path d="M4 16v2a2 2 0 0 0 2 2h2"/><path d="M16 4h2a2 2 0 0 1 2 2v2"/><path d="M16 20h2a2 2 0 0 0 2-2v-2"/><circle cx="12" cy="12" r="3.2"/></svg>';

        badgeBtn.addEventListener('pointerenter', () => {
            if (hideTimer) {
                clearTimeout(hideTimer);
                hideTimer = null;
            }
        });
        badgeBtn.addEventListener('pointerleave', () => {
            scheduleHide();
        });
        badgeBtn.addEventListener('mousedown', (e) => {
            if (!e.isTrusted) return;
            e.preventDefault();
            e.stopPropagation();
        });
        badgeBtn.addEventListener('click', (e) => {
            if (!e.isTrusted) return;
            e.preventDefault();
            e.stopPropagation();
            if (!activeImg) return;
            const rect = activeImg.getBoundingClientRect();
            const src = (activeImg.currentSrc || activeImg.src || '').trim();
            try {
                rawPost(JSON.stringify({
                    kind: 'visual_search_image',
                    url: src,
                    page_x: rect.left + (window.scrollX || 0),
                    page_y: rect.top + (window.scrollY || 0),
                    width: rect.width,
                    height: rect.height
                }));
            } catch (_) {}
            hideBadgeNow();
        });

        shadow.appendChild(style);
        shadow.appendChild(badgeBtn);
        rootTarget.appendChild(badgeHost);
        return badgeBtn;
    }

    function hideBadgeNow() {
        if (hideTimer) {
            clearTimeout(hideTimer);
            hideTimer = null;
        }
        activeImg = null;
        if (badgeBtn) {
            badgeBtn.style.display = 'none';
        }
    }

    function scheduleHide() {
        if (hideTimer) clearTimeout(hideTimer);
        hideTimer = setTimeout(() => {
            hideBadgeNow();
        }, 160);
    }

    function isQualifyingImage(img) {
        if (!img || img.tagName !== 'IMG') return false;
        if (!img.complete || img.naturalWidth < 80 || img.naturalHeight < 80) return false;
        const rect = img.getBoundingClientRect();
        if (rect.width < 120 || rect.height < 120) return false;
        if (rect.bottom <= 48 || rect.right <= 48 || rect.top >= window.innerHeight - 16 || rect.left >= window.innerWidth - 16) {
            return false;
        }
        try {
            const st = window.getComputedStyle(img);
            if (st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
        } catch (_) {}
        return true;
    }

    function findHoveredImage(clientX, clientY, directTarget) {
        if (directTarget && directTarget.tagName === 'IMG' && isQualifyingImage(directTarget)) {
            return directTarget;
        }
        if (typeof document.elementsFromPoint !== 'function') return null;
        const stack = document.elementsFromPoint(clientX, clientY);
        const limit = Math.min(stack.length, 6);
        for (let i = 0; i < limit; i++) {
            const el = stack[i];
            if (el === badgeHost) return activeImg;
            if (el && el.tagName === 'IMG' && isQualifyingImage(el)) {
                return el;
            }
        }
        return null;
    }

    function positionBadgeForImage(img) {
        const btn = ensureBadge();
        if (!btn) return;
        const rect = img.getBoundingClientRect();
        const visTop = Math.max(rect.top, 0);
        const visRight = Math.min(rect.right, window.innerWidth);
        const visBottom = Math.min(rect.bottom, window.innerHeight);
        const visLeft = Math.max(rect.left, 0);
        if (visRight - visLeft < 48 || visBottom - visTop < 48) {
            hideBadgeNow();
            return;
        }
        const top = Math.round(Math.max(visTop + 8, Math.min(visBottom - 36, rect.top + 8)));
        const left = Math.round(Math.max(visLeft + 8, Math.min(visRight - 36, rect.right - 36)));
        btn.style.top = top + 'px';
        btn.style.left = left + 'px';
        btn.style.display = 'inline-flex';
    }

    window.addEventListener('pointermove', (e) => {
        if (!e.isTrusted) return;
        if (badgeHost && e.target === badgeHost) return;
        lastClientX = e.clientX;
        lastClientY = e.clientY;
        const directTarget = e.target;
        if (rafPending) return;
        rafPending = true;
        window.requestAnimationFrame(() => {
            rafPending = false;
            const img = findHoveredImage(lastClientX, lastClientY, directTarget);
            if (img) {
                if (hideTimer) {
                    clearTimeout(hideTimer);
                    hideTimer = null;
                }
                activeImg = img;
                positionBadgeForImage(img);
            } else if (activeImg) {
                scheduleHide();
            }
        });
    }, { passive: true, capture: true });

    window.addEventListener('scroll', hideBadgeNow, { passive: true, capture: true });
    window.addEventListener('resize', hideBadgeNow, { passive: true });
    window.addEventListener('blur', hideBadgeNow);
    window.addEventListener('mousedown', (e) => {
        if (badgeHost && e.target !== badgeHost) {
            hideBadgeNow();
        }
    }, true);
})();"#
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_base64_and_magic_detection() {
        assert_eq!(encode_base64(b"hello"), "aGVsbG8=");
        assert_eq!(decode_base64("aGVsbG8="), Some(b"hello".to_vec()));
        assert_eq!(decode_base64(" aGVs\nbG8= "), Some(b"hello".to_vec()));
        assert_eq!(decode_base64("abc"), None);
        assert_eq!(decode_base64("a==="), None);
        assert_eq!(decode_base64("ab==ab=="), None);

        let png = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3];
        assert_eq!(
            detect_image_mime_from_bytes(&png),
            Some(("image/png", "capture.png"))
        );
        let jpg = [0xFF, 0xD8, 0xFF, 0xE0, 0, 16];
        assert_eq!(
            detect_image_mime_from_bytes(&jpg),
            Some(("image/jpeg", "capture.jpg"))
        );
        let webp = b"RIFF1234WEBP";
        assert_eq!(
            detect_image_mime_from_bytes(webp),
            Some(("image/webp", "capture.webp"))
        );
        let gif = b"GIF89a...";
        assert_eq!(
            detect_image_mime_from_bytes(gif),
            Some(("image/gif", "capture.gif"))
        );
        let bmp = b"BM1234";
        assert_eq!(
            detect_image_mime_from_bytes(bmp),
            Some(("image/bmp", "capture.bmp"))
        );
        assert_eq!(detect_image_mime_from_bytes(b"<svg></svg>"), None);
    }

    #[test]
    fn test_parse_image_data_url_validates_mime_magic_and_size() {
        let jpg = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
        let b64 = encode_base64(&jpg);
        let data_url = format!("data:image/jpeg;base64,{b64}");
        let parsed = parse_image_data_url(&data_url, 1024).unwrap();
        assert_eq!(parsed.0, jpg);
        assert_eq!(parsed.1, "image/jpeg");
        assert_eq!(parsed.2, "capture.jpg");

        // Spoofed SVG/text masquerading as PNG fails magic check
        let fake_png = format!("data:image/png;base64,{}", encode_base64(b"<script>alert(1)</script>"));
        assert!(parse_image_data_url(&fake_png, 1024).is_none());

        // Unsupported SVG data URL rejected
        let svg_url = format!("data:image/svg+xml;base64,{}", encode_base64(b"<svg/>"));
        assert!(parse_image_data_url(&svg_url, 1024).is_none());

        // Oversized rejected
        assert!(parse_image_data_url(&data_url, 3).is_none());
    }

    #[test]
    fn test_build_url_search_endpoint_all_providers_and_safety() {
        let img = "https://example.com/a b.jpg?w=400&h=300";
        assert_eq!(
            build_url_search_endpoint(VisualSearchProvider::GoogleLens, img).as_deref(),
            Some("https://lens.google.com/uploadbyurl?url=https%3A%2F%2Fexample.com%2Fa+b.jpg%3Fw%3D400%26h%3D300&hl=en&re=df")
        );
        assert_eq!(
            build_url_search_endpoint(VisualSearchProvider::Bing, img).as_deref(),
            Some("https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:https%3A%2F%2Fexample.com%2Fa+b.jpg%3Fw%3D400%26h%3D300")
        );
        assert_eq!(
            build_url_search_endpoint(VisualSearchProvider::Yandex, img).as_deref(),
            Some("https://yandex.com/images/search?rpt=imageview&url=https%3A%2F%2Fexample.com%2Fa+b.jpg%3Fw%3D400%26h%3D300")
        );
        assert_eq!(
            build_url_search_endpoint(VisualSearchProvider::TinEye, img).as_deref(),
            Some("https://tineye.com/search?url=https%3A%2F%2Fexample.com%2Fa+b.jpg%3Fw%3D400%26h%3D300")
        );

        assert!(build_url_search_endpoint(VisualSearchProvider::GoogleLens, "javascript:alert(1)").is_none());
        assert!(build_url_search_endpoint(VisualSearchProvider::GoogleLens, "file:///C:/a.png").is_none());
        assert!(build_url_search_endpoint(VisualSearchProvider::GoogleLens, "data:image/png;base64,AAAA").is_none());
    }

    #[test]
    fn test_build_visual_search_request_post_payloads() {
        let jpg = vec![0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3];
        let query = VisualSearchQuery::ImageBytes {
            bytes: jpg.clone(),
            mime: "image/jpeg".to_string(),
            filename: "../bad\r\nname.jpg".to_string(),
        };

        let lens = build_visual_search_request(VisualSearchProvider::GoogleLens, &query, 12345).unwrap();
        assert_eq!(lens.method, "POST");
        assert_eq!(lens.url, "https://lens.google.com/v3/upload?hl=en&re=df&st=12345");
        assert_eq!(
            lens.headers,
            "Content-Type: multipart/form-data; boundary=----TptVisualSearch12345\r\n"
        );
        let lens_body = String::from_utf8_lossy(lens.body.as_ref().unwrap());
        assert!(lens_body.contains("name=\"encoded_image\"; filename=\"badname.jpg\""));
        assert!(lens_body.contains("Content-Type: image/jpeg"));
        assert!(!lens.headers.contains("Content-Length"));

        let bing = build_visual_search_request(VisualSearchProvider::Bing, &query, 12345).unwrap();
        assert_eq!(bing.method, "POST");
        assert!(bing.url.contains("iss=sbiupload"));
        assert_eq!(bing.headers, "Content-Type: application/x-www-form-urlencoded\r\n");
        let bing_body = String::from_utf8(bing.body.unwrap()).unwrap();
        assert!(bing_body.starts_with("imageBin="));

        let yandex = build_visual_search_request(VisualSearchProvider::Yandex, &query, 99).unwrap();
        assert!(String::from_utf8_lossy(yandex.body.as_ref().unwrap()).contains("name=\"upfile\""));

        let tineye = build_visual_search_request(VisualSearchProvider::TinEye, &query, 99).unwrap();
        assert!(String::from_utf8_lossy(tineye.body.as_ref().unwrap()).contains("name=\"image\""));

        let empty_query = VisualSearchQuery::ImageBytes {
            bytes: Vec::new(),
            mime: "image/jpeg".to_string(),
            filename: "a.jpg".to_string(),
        };
        assert!(build_visual_search_request(VisualSearchProvider::GoogleLens, &empty_query, 1).is_none());

        let too_big = VisualSearchQuery::ImageBytes {
            bytes: vec![0u8; MAX_VISUAL_SEARCH_IMAGE_BYTES + 1],
            mime: "image/jpeg".to_string(),
            filename: "big.jpg".to_string(),
        };
        assert!(build_visual_search_request(VisualSearchProvider::GoogleLens, &too_big, 1).is_none());
    }

    #[test]
    fn test_hover_visual_search_script_isolation() {
        assert!(build_hover_visual_search_script(false).is_empty());
        let script = build_hover_visual_search_script(true);
        assert!(script.contains("attachShadow({ mode: 'closed' })"));
        assert!(script.contains("e.isTrusted"));
        assert!(script.contains("visual_search_image"));
        assert!(!script.contains("window.__"));
    }
}
