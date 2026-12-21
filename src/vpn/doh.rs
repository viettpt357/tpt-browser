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
    let rcode = flags & 0x000F;
    if rcode != 0 && rcode != 3 {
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

pub(super) fn to_wide_null(s: &str) -> Vec<u16> {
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

pub(super) fn winhttp_post_dns(endpoint_url: &str, body: &[u8]) -> Result<Vec<u8>, String> {
    let parsed = url::Url::parse(endpoint_url).map_err(|e| format!("Invalid DoH URL: {e}"))?;
    let is_https = match parsed.scheme().to_ascii_lowercase().as_str() {
        "https" => true,
        "http" => false,
        other => return Err(format!("Unsupported DoH scheme: {other}")),
    };
    let raw_host = parsed
        .host_str()
        .filter(|h| !h.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0))
        .ok_or_else(|| "DoH URL missing or invalid host".to_string())?;
    let connect_host = doh_bootstrap_host(raw_host);
    let port = parsed.port_or_known_default().unwrap_or(if is_https { 443 } else { 80 });
    let mut path_query = parsed.path().to_string();
    if path_query.is_empty() {
        path_query.push('/');
    }
    if let Some(q) = parsed.query() {
        path_query.push('?');
        path_query.push_str(q);
    }

    let session_raw = shared_doh_winhttp_session()?;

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
            w!("POST"),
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

    let mut header_str = String::from(
        "Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n",
    );
    if !raw_host.eq_ignore_ascii_case(connect_host) {
        header_str.push_str(&format!("Host: {raw_host}\r\n"));
    }
    let headers_w: Vec<u16> = header_str.encode_utf16().collect();
    let body_len = u32::try_from(body.len()).map_err(|_| "DNS query too large".to_string())?;
    // SAFETY: `headers_w` and `body` remain valid for the duration of `WinHttpSendRequest`.
    unsafe {
        WinHttpSendRequest(
            req.0,
            Some(&headers_w),
            Some(body.as_ptr() as *const _),
            body_len,
            body_len,
            0,
        )
    }
    .map_err(|e| format!("DoH WinHttpSendRequest failed: {e}"))?;

    // SAFETY: Valid request handle after `WinHttpSendRequest`.
    unsafe { WinHttpReceiveResponse(req.0, std::ptr::null_mut()) }
        .map_err(|e| format!("DoH WinHttpReceiveResponse failed: {e}"))?;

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
    .map_err(|e| format!("DoH status query failed: {e}"))?;
    if !(200..300).contains(&status) {
        return Err(format!("DoH server returned HTTP {status}"));
    }

    let mut out = Vec::with_capacity(512);
    loop {
        let mut avail: u32 = 0;
        // SAFETY: Valid request handle and writable `avail`.
        unsafe { WinHttpQueryDataAvailable(req.0, &mut avail) }
            .map_err(|e| format!("DoH WinHttpQueryDataAvailable failed: {e}"))?;
        if avail == 0 {
            break;
        }
        let to_read = (avail as usize).min(65_536usize.saturating_sub(out.len()));
        if to_read == 0 {
            return Err("DoH response exceeded 64KB".to_string());
        }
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
        .map_err(|e| format!("DoH WinHttpReadData failed: {e}"))?;
        out.truncate(start + read_bytes as usize);
        if read_bytes == 0 {
            break;
        }
    }
    Ok(out)
}

pub(super) fn winhttp_get_text(endpoint_url: &str, max_bytes: usize) -> Result<String, String> {
    let parsed = url::Url::parse(endpoint_url).map_err(|e| format!("Invalid URL: {e}"))?;
    let is_https = match parsed.scheme().to_ascii_lowercase().as_str() {
        "https" => true,
        "http" => false,
        other => return Err(format!("Unsupported URL scheme: {other}")),
    };
    let raw_host = parsed
        .host_str()
        .ok_or_else(|| "URL missing host".to_string())?;
    let port = parsed
        .port_or_known_default()
        .unwrap_or(if is_https { 443 } else { 80 });
    let mut path_query = parsed.path().to_string();
    if path_query.is_empty() {
        path_query.push('/');
    }
    if let Some(q) = parsed.query() {
        path_query.push('?');
        path_query.push_str(q);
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

    let host_w = to_wide_null(raw_host);
    // SAFETY: `host_w` is null-terminated UTF-16 and outlives the call; handle wrapped in RAII.
    let connect_raw = unsafe { WinHttpConnect(session.0, PCWSTR(host_w.as_ptr()), port, 0) };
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
            w!("GET"),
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

    let headers_w: Vec<u16> = "Accept: application/json\r\n".encode_utf16().collect();
    // SAFETY: `headers_w` remains valid for the duration of `WinHttpSendRequest`.
    unsafe { WinHttpSendRequest(req.0, Some(&headers_w), None, 0, 0, 0) }
        .map_err(|e| format!("WinHttpSendRequest failed: {e}"))?;
    // SAFETY: Valid request handle after `WinHttpSendRequest`.
    unsafe { WinHttpReceiveResponse(req.0, std::ptr::null_mut()) }
        .map_err(|e| format!("WinHttpReceiveResponse failed: {e}"))?;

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
    .map_err(|e| format!("HTTP status query failed: {e}"))?;
    if !(200..300).contains(&status) {
        return Err(format!("Region directory returned HTTP {status}"));
    }

    let mut out = Vec::with_capacity(8192);
    loop {
        let mut avail: u32 = 0;
        // SAFETY: Valid request handle and writable `avail`.
        unsafe { WinHttpQueryDataAvailable(req.0, &mut avail) }
            .map_err(|e| format!("WinHttpQueryDataAvailable failed: {e}"))?;
        if avail == 0 {
            break;
        }
        let remaining = max_bytes.saturating_sub(out.len());
        if remaining == 0 {
            return Err("HTTP response exceeded size limit".to_string());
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
        .map_err(|e| format!("WinHttpReadData failed: {e}"))?;
        out.truncate(start + read_bytes as usize);
        if read_bytes == 0 {
            break;
        }
    }
    String::from_utf8(out).map_err(|e| format!("Invalid UTF-8 response: {e}"))
}

