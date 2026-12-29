use super::*;

pub(super) fn query_doh_record(endpoint_url: &str, host: &str, qtype: u16) -> Result<(Vec<IpAddr>, u32), String> {
    let query_wire = build_dns_query(0, host, qtype)?;
    let resp_wire = winhttp_post_dns(endpoint_url, &query_wire)?;
    parse_dns_response(&resp_wire, 0)
}

pub(super) fn build_dns_query(id: u16, host: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let clean = host.trim().trim_end_matches('.');
    if clean.is_empty() || clean.len() > 253 {
        return Err(format!("Invalid DNS hostname: {host}"));
    }
    let mut pkt = Vec::with_capacity(32 + clean.len());
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    for label in clean.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(format!("Invalid DNS label in {host}"));
        }
        pkt.push(bytes.len() as u8);
        pkt.extend_from_slice(bytes);
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    Ok(pkt)
}

pub(super) fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Result<usize, String> {
    let mut jumped = false;
    let mut end_pos = pos;
    let mut jumps = 0u8;
    let mut steps = 0usize;
    loop {
        let b = *pkt.get(pos).ok_or("Truncated DNS name")?;
        if (b & 0xC0) == 0xC0 {
            let b2 = *pkt.get(pos + 1).ok_or("Truncated DNS pointer")?;
            let ptr = (((b & 0x3F) as usize) << 8) | (b2 as usize);
            if ptr < 12 || ptr >= pkt.len() {
                return Err("Out-of-bounds DNS pointer".to_string());
            }
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            jumps += 1;
            if jumps > 16 {
                return Err("DNS compression pointer loop".to_string());
            }
            pos = ptr;
        } else if (b & 0xC0) != 0 {
            return Err("Invalid DNS label type".to_string());
        } else if b == 0 {
            steps = steps.saturating_add(1);
            if steps > 255 {
                return Err("DNS name exceeds 255 wire bytes".to_string());
            }
            if !jumped {
                end_pos = pos + 1;
            }
            return Ok(end_pos);
        } else {
            let label_len = b as usize;
            steps = steps.saturating_add(1 + label_len);
            if steps > 255 {
                return Err("DNS name exceeds 255 wire bytes".to_string());
            }
            let next = pos
                .checked_add(1 + label_len)
                .ok_or("DNS name offset overflow")?;
            if next > pkt.len() {
                return Err("Truncated DNS label".to_string());
            }
            pos = next;
        }
    }
}

pub(super) fn read_u16_be(pkt: &[u8], pos: usize) -> Result<u16, String> {
    let end = pos.checked_add(2).ok_or("DNS u16 offset overflow")?;
    let bytes = pkt.get(pos..end).ok_or("Truncated DNS u16")?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

pub(super) fn read_u32_be(pkt: &[u8], pos: usize) -> Result<u32, String> {
    let end = pos.checked_add(4).ok_or("DNS u32 offset overflow")?;
    let bytes = pkt.get(pos..end).ok_or("Truncated DNS u32")?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

pub(super) fn parse_dns_response(pkt: &[u8], expected_id: u16) -> Result<(Vec<IpAddr>, u32), String> {
    if pkt.len() < 12 {
        return Err("DNS response shorter than 12 bytes".to_string());
    }
    let id = read_u16_be(pkt, 0)?;
    if expected_id != 0 && id != expected_id {
        return Err("DNS response ID mismatch".to_string());
    }
    let flags = read_u16_be(pkt, 2)?;
    if (flags & 0x8000) == 0 {
        return Err("DNS packet is not a response".to_string());
    }
    if (flags & 0x0200) != 0 {
        return Err("DNS response truncated (TC=1)".to_string());
    }
    let rcode = flags & 0x000F;
    if rcode == 3 {
        return Err("NXDOMAIN".to_string());
    }
    if rcode != 0 {
        return Err(format!("DNS server returned RCODE {rcode}"));
    }
    let qdcount = read_u16_be(pkt, 4)? as usize;
    let ancount = read_u16_be(pkt, 6)? as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        let next = pos.checked_add(4).ok_or("Truncated DNS question")?;
        if next > pkt.len() {
            return Err("Truncated DNS question".to_string());
        }
        pos = next;
    }
    let mut ips = Vec::new();
    let mut min_ttl = u32::MAX;
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        let rtype = read_u16_be(pkt, pos)?;
        let rclass = read_u16_be(pkt, pos + 2)?;
        let ttl = read_u32_be(pkt, pos + 4)?;
        let rdlen = read_u16_be(pkt, pos + 8)? as usize;
        pos = pos.checked_add(10).ok_or("Truncated DNS rdata")?;
        let end = pos.checked_add(rdlen).ok_or("Truncated DNS rdata")?;
        let rdata = pkt.get(pos..end).ok_or("Truncated DNS rdata")?;
        pos = end;
        if rclass == 1 && rtype == 1 && rdlen == 4 {
            ips.push(IpAddr::V4(Ipv4Addr::new(
                rdata[0], rdata[1], rdata[2], rdata[3],
            )));
            min_ttl = min_ttl.min(ttl.clamp(30, 3600));
        } else if rclass == 1 && rtype == 28 && rdlen == 16 {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(rdata);
            ips.push(IpAddr::V6(Ipv6Addr::from(arr)));
            min_ttl = min_ttl.min(ttl.clamp(30, 3600));
        }
        if ips.len() >= 8 {
            break;
        }
    }
    Ok((ips, if min_ttl == u32::MAX { 60 } else { min_ttl }))
}

pub(super) struct WinHttpHandle(*mut core::ffi::c_void);

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Handle was returned by WinHttpOpen/Connect/OpenRequest and not yet closed.
            let _ = unsafe { WinHttpCloseHandle(self.0) };
        }
    }
}

pub fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

pub(super) fn doh_bootstrap_host(host: &str) -> &str {
    match host.to_ascii_lowercase().as_str() {
        "cloudflare-dns.com" => "1.1.1.1",
        "dns.quad9.net" => "9.9.9.9",
        "dns.google" => "8.8.8.8",
        "dns.mullvad.net" => "194.242.2.2",
        "dns.adguard-dns.com" => "94.140.14.14",
        _ => host,
    }
}

pub(super) fn shared_doh_winhttp_session() -> Result<*mut std::ffi::c_void, String> {
    pub(super) static SESSION: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    if let Some(&raw) = SESSION.get() {
        return Ok(raw as *mut std::ffi::c_void);
    }
    // SAFETY: Process-wide WinHTTP session handle is thread-safe for concurrent WinHttpConnect calls.
    let raw = unsafe {
        WinHttpOpen(
            w!("tpt-browser-doh/1.0"),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        )
    };
    if raw.is_null() {
        return Err(format!("WinHttpOpen failed: {}", Error::last_os_error()));
    }
    // SAFETY: Valid WinHTTP session handle.
    let _ = unsafe { WinHttpSetTimeouts(raw, 2500, 2500, 3500, 3500) };
    let addr = raw as usize;
    match SESSION.set(addr) {
        Ok(()) => Ok(raw),
        Err(_) => {
            let _ = WinHttpHandle(raw);
            let existing = SESSION
                .get()
                .copied()
                .ok_or_else(|| "DoH WinHTTP session unavailable".to_string())?;
            Ok(existing as *mut std::ffi::c_void)
        }
    }
}

fn validate_https_connect_host(connect_host: &str, port: u16, label: &str) -> Result<(), String> {
    let lookup_host = connect_host.trim_matches(['[', ']']);
    let resolved: Vec<std::net::SocketAddr> = if let Ok(ip) = lookup_host.parse::<std::net::IpAddr>() {
        vec![std::net::SocketAddr::new(ip, port)]
    } else {
        use std::net::ToSocketAddrs;
        (lookup_host, port)
            .to_socket_addrs()
            .map(|iter| iter.collect())
            .map_err(|e| format!("{label} DNS resolution failed for {connect_host}: {e}"))?
    };
    if resolved.is_empty()
        || resolved
            .iter()
            .any(|addr| crate::helpers::is_non_public_ip(addr.ip()))
    {
        return Err(format!(
            "{label} host '{connect_host}' resolves to a disallowed private/local IP"
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn winhttp_request(
    session_raw: *mut std::ffi::c_void,
    endpoint_url: &str,
    verb: PCWSTR,
    use_doh_bootstrap: bool,
    base_headers: &str,
    body: Option<&[u8]>,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    let parsed = url::Url::parse(endpoint_url).map_err(|e| format!("Invalid {label} URL: {e}"))?;
    let is_https = match parsed.scheme().to_ascii_lowercase().as_str() {
        "https" => true,
        "http" => false,
        other => return Err(format!("Unsupported {label} scheme: {other}")),
    };
    let raw_host = parsed
        .host_str()
        .filter(|h| !h.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0))
        .ok_or_else(|| format!("{label} URL missing or invalid host"))?;
    let connect_host = if use_doh_bootstrap {
        doh_bootstrap_host(raw_host)
    } else {
        raw_host
    };
    let port = parsed
        .port_or_known_default()
        .unwrap_or(if is_https { 443 } else { 80 });
    // Reject custom HTTPS DoH/fetch hostnames that resolve to private/loopback/metadata IPs (SSRF/rebinding).
    if is_https && connect_host.eq_ignore_ascii_case(raw_host) {
        validate_https_connect_host(connect_host, port, label)?;
    }
    let mut path_query = parsed.path().to_string();
    if path_query.is_empty() {
        path_query.push('/');
    }
    if let Some(q) = parsed.query() {
        path_query.push('?');
        path_query.push_str(q);
    }

    let host_w = to_wide_null(connect_host);
    // SAFETY: `host_w` is null-terminated UTF-16 and outlives the call; handle wrapped in RAII.
    let connect_raw = unsafe { WinHttpConnect(session_raw, PCWSTR(host_w.as_ptr()), port, 0) };
    if connect_raw.is_null() {
        return Err(format!("WinHttpConnect failed: {}", Error::last_os_error()));
    }
    let connect = WinHttpHandle(connect_raw);

    let path_w = to_wide_null(&path_query);
    let flags = if is_https {
        WINHTTP_FLAG_SECURE
    } else {
        WINHTTP_OPEN_REQUEST_FLAGS(0)
    };
    // SAFETY: Valid connect handle and null-terminated UTF-16 verb/path; handle wrapped in RAII.
    let req_raw = unsafe {
        WinHttpOpenRequest(
            connect.0,
            verb,
            PCWSTR(path_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            flags,
        )
    };
    if req_raw.is_null() {
        return Err(format!("WinHttpOpenRequest failed: {}", Error::last_os_error()));
    }
    let req = WinHttpHandle(req_raw);

    let redirect_policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER.to_ne_bytes();
    // SAFETY: Valid request handle and `u32` option buffer matching `WINHTTP_OPTION_REDIRECT_POLICY`.
    unsafe {
        WinHttpSetOption(
            Some(req.0),
            WINHTTP_OPTION_REDIRECT_POLICY,
            Some(&redirect_policy),
        )
    }
    .map_err(|e| format!("{label} WinHttpSetOption(REDIRECT_POLICY) failed: {e}"))?;

    let mut header_str = base_headers.to_string();
    if !raw_host.eq_ignore_ascii_case(connect_host) {
        header_str.push_str(&format!("Host: {raw_host}\r\n"));
    }
    let headers_w: Vec<u16> = header_str.encode_utf16().collect();
    let (body_ptr, body_len) = match body {
        Some(b) => (
            Some(b.as_ptr() as *const _),
            u32::try_from(b.len()).map_err(|_| format!("{label} request body too large"))?,
        ),
        None => (None, 0),
    };
    // SAFETY: `headers_w` and optional `body` remain valid for the duration of `WinHttpSendRequest`.
    unsafe {
        WinHttpSendRequest(
            req.0,
            Some(&headers_w),
            body_ptr,
            body_len,
            body_len,
            0,
        )
    }
    .map_err(|e| format!("{label} WinHttpSendRequest failed: {e}"))?;

    // SAFETY: Valid request handle after `WinHttpSendRequest`.
    unsafe { WinHttpReceiveResponse(req.0, std::ptr::null_mut()) }
        .map_err(|e| format!("{label} WinHttpReceiveResponse failed: {e}"))?;

    let mut status: u32 = 0;
    let mut status_len: u32 = std::mem::size_of::<u32>() as u32;
    let mut header_idx: u32 = 0;
    // SAFETY: `status` points to a writable `u32` of size `status_len`.
    unsafe {
        WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some((&mut status as *mut u32).cast()),
            &mut status_len,
            &mut header_idx,
        )
    }
    .map_err(|e| format!("{label} status query failed: {e}"))?;
    if !(200..300).contains(&status) {
        return Err(format!("{label} returned HTTP {status}"));
    }

    let mut out = Vec::with_capacity(max_bytes.min(8192));
    loop {
        let mut avail: u32 = 0;
        // SAFETY: Valid request handle and writable `avail`.
        unsafe { WinHttpQueryDataAvailable(req.0, &mut avail) }
            .map_err(|e| format!("{label} WinHttpQueryDataAvailable failed: {e}"))?;
        if avail == 0 {
            break;
        }
        let remaining = max_bytes.saturating_sub(out.len());
        if remaining == 0 {
            return Err(format!("{label} response exceeded size limit"));
        }
        let to_read = (avail as usize).min(remaining);
        let start = out.len();
        out.resize(start + to_read, 0);
        let mut read_bytes: u32 = 0;
        // SAFETY: `out[start..]` is writable for `to_read` bytes.
        unsafe {
            WinHttpReadData(
                req.0,
                out[start..].as_mut_ptr().cast(),
                to_read as u32,
                &mut read_bytes,
            )
        }
        .map_err(|e| format!("{label} WinHttpReadData failed: {e}"))?;
        out.truncate(start + read_bytes as usize);
        if read_bytes == 0 {
            break;
        }
    }
    Ok(out)
}

pub(super) fn winhttp_post_dns(endpoint_url: &str, body: &[u8]) -> Result<Vec<u8>, String> {
    if !super::is_valid_doh_url(endpoint_url) {
        return Err("Custom DoH URL must use HTTPS (or loopback HTTP for tests)".to_string());
    }
    let session_raw = shared_doh_winhttp_session()?;
    winhttp_request(
        session_raw,
        endpoint_url,
        w!("POST"),
        true,
        "Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n",
        Some(body),
        65_536,
        "DoH",
    )
}

pub(super) fn winhttp_get_text(endpoint_url: &str, max_bytes: usize) -> Result<String, String> {
    if !super::is_valid_doh_url(endpoint_url) {
        return Err("HTTP fetch URL must use HTTPS".to_string());
    }
    // SAFETY: WinHTTP session with static user-agent string and no proxy; wrapped in RAII handle.
    let session_raw = unsafe {
        WinHttpOpen(
            w!("tpt-browser-vpn/1.0"),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        )
    };
    if session_raw.is_null() {
        return Err(format!("WinHttpOpen failed: {}", Error::last_os_error()));
    }
    let session = WinHttpHandle(session_raw);
    // SAFETY: Valid WinHTTP session handle.
    let _ = unsafe { WinHttpSetTimeouts(session.0, 4000, 4000, 6000, 6000) };

    let out = winhttp_request(
        session.0,
        endpoint_url,
        w!("GET"),
        false,
        "Accept: application/json\r\n",
        None,
        max_bytes,
        "HTTP",
    )?;
    String::from_utf8(out).map_err(|e| format!("Invalid UTF-8 response: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn winhttp_get_text_loopback_handles_ok_status_error_and_size_cap() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            for _ in 0..3 {
                let Ok((mut s, _)) = listener.accept() else { break };
                let mut req = [0u8; 1024];
                let n = s.read(&mut req).unwrap_or(0);
                let head = String::from_utf8_lossy(&req[..n]);
                if head.starts_with("GET /ok ") {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
                } else if head.starts_with("GET /err ") {
                    let _ = s.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad");
                } else {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\n01234567890123456789");
                }
            }
        });

        assert_eq!(
            winhttp_get_text(&format!("http://127.0.0.1:{port}/ok"), 64).unwrap(),
            "hello"
        );
        assert!(winhttp_get_text(&format!("http://127.0.0.1:{port}/err"), 64).is_err());
        assert!(winhttp_get_text(&format!("http://127.0.0.1:{port}/big"), 8).is_err());
        assert!(winhttp_get_text("ftp://127.0.0.1/invalid", 64).is_err());
        let _ = server.join();
    }

    #[test]
    fn winhttp_post_dns_rejects_non_loopback_http_and_succeeds_on_loopback() {
        let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00";
        assert!(winhttp_post_dns("http://dns.example/dns-query", query).is_err());
        assert!(winhttp_post_dns("ftp://127.0.0.1/dns-query", query).is_err());

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let expected_resp = b"\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00".to_vec();
        let resp_body = expected_resp.clone();
        let server = thread::spawn(move || {
            let Ok((mut s, _)) = listener.accept() else { return };
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            let mut header_end = None;
            let mut content_len = 0usize;
            loop {
                let n = s.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
                if header_end.is_none() {
                    if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                        let end = pos + 4;
                        header_end = Some(end);
                        let head = String::from_utf8_lossy(&req[..pos]);
                        for line in head.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(end) = header_end {
                    if req.len() >= end + content_len {
                        break;
                    }
                }
            }
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            let _ = s.write_all(header.as_bytes());
            let _ = s.write_all(&resp_body);
            let _ = s.flush();
        });

        let got = winhttp_post_dns(&format!("http://127.0.0.1:{port}/dns-query"), query)
            .expect("loopback DoH POST should succeed");
        assert_eq!(got, expected_resp);
        let _ = server.join();
    }

    #[test]
    fn test_winhttp_post_dns_rejects_redirect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let Ok((mut s, _)) = listener.accept() else { return };
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let resp = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = s.write_all(resp.as_bytes());
            let _ = s.flush();
        });
        let res = winhttp_post_dns(&format!("http://127.0.0.1:{port}/dns-query"), &[0u8; 12]);
        assert!(res.is_err(), "DoH POST must not follow HTTP redirects");
        let _ = server.join();
    }

    #[test]
    fn test_parse_dns_response_rejects_tc_and_returns_nxdomain() {
        // Header with QR=1, TC=1, RCODE=0
        let tc_pkt = [0x00, 0x00, 0x82, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
        let err = parse_dns_response(&tc_pkt, 0).unwrap_err();
        assert!(err.contains("truncated"), "unexpected err: {err}");

        // Header with QR=1, RCODE=3 (NXDOMAIN)
        let nx_pkt = [0x00, 0x00, 0x81, 0x83, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(parse_dns_response(&nx_pkt, 0).unwrap_err(), "NXDOMAIN");
    }

    #[test]
    fn test_validate_https_connect_host_accepts_public_ipv6_literal_and_rejects_private() {
        assert!(validate_https_connect_host("[2606:4700:4700::1111]", 443, "DoH").is_ok());
        assert!(validate_https_connect_host("1.1.1.1", 443, "DoH").is_ok());
        assert!(validate_https_connect_host("[::1]", 443, "DoH").is_err());
        assert!(validate_https_connect_host("[fd00::1]", 443, "DoH").is_err());
        assert!(validate_https_connect_host("[fe80::1]", 443, "DoH").is_err());
        assert!(validate_https_connect_host("127.0.0.1", 443, "DoH").is_err());
    }
}

