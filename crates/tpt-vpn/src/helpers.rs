pub fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(triple >> 18) & 0x3f] as char);
        out.push(TABLE[(triple >> 12) & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(triple >> 6) & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[triple & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

pub fn b64_decode(input: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if !clean.len().is_multiple_of(4) {
        return None;
    }
    let val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.as_chunks::<4>().0 {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        if chunk[2] == b'=' {
            if chunk[3] != b'=' {
                return None;
            }
            out.push(((a << 2) | (b >> 4)) as u8);
        } else if chunk[3] == b'=' {
            let c = val(chunk[2])?;
            out.push(((a << 2) | (b >> 4)) as u8);
            out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
        } else {
            let c = val(chunk[2])?;
            let d = val(chunk[3])?;
            out.push(((a << 2) | (b >> 4)) as u8);
            out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
            out.push((((c & 0x03) << 6) | d) as u8);
        }
    }
    Some(out)
}

#[cfg(target_os = "windows")]
struct DpapiLocalMem(*mut u8, usize);

#[cfg(target_os = "windows")]
impl Drop for DpapiLocalMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                for i in 0..self.1 {
                    std::ptr::write_volatile(self.0.add(i), 0);
                }
                let _ = windows::Win32::Foundation::LocalFree(Some(
                    windows::Win32::Foundation::HLOCAL(self.0.cast()),
                ));
            }
        }
    }
}

#[cfg(target_os = "windows")]
pub fn dpapi_encrypt(plain: &[u8]) -> Result<String, String> {
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let cb_data = u32::try_from(plain.len())
        .map_err(|_| "DPAPI input exceeds maximum size".to_string())?;
    let mut input = plain.to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: cb_data,
        pbData: input.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB::default();
    let res = unsafe {
        CryptProtectData(
            &in_blob,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    input.fill(0);
    res.map_err(|e| format!("DPAPI encrypt failed: {e}"))?;
    let _guard = DpapiLocalMem(out_blob.pbData, out_blob.cbData as usize);
    if out_blob.cbData == 0 {
        return Ok(String::new());
    }
    if out_blob.pbData.is_null() {
        return Err("DPAPI encrypt returned null buffer".to_string());
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    Ok(b64_encode(slice))
}

#[cfg(target_os = "windows")]
pub fn dpapi_decrypt(encoded: &str) -> Result<Vec<u8>, String> {
    use windows::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let mut cipher = b64_decode(encoded).ok_or_else(|| "Invalid encrypted blob".to_string())?;
    let cb_data = u32::try_from(cipher.len())
        .map_err(|_| "DPAPI ciphertext exceeds maximum size".to_string())?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: cb_data,
        pbData: if cipher.is_empty() {
            std::ptr::null_mut()
        } else {
            cipher.as_mut_ptr()
        },
    };
    let mut out_blob = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptUnprotectData(
            &in_blob,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    }
    .map_err(|e| format!("DPAPI decrypt failed: {e}"))?;
    let _guard = DpapiLocalMem(out_blob.pbData, out_blob.cbData as usize);
    if out_blob.cbData == 0 {
        return Ok(Vec::new());
    }
    if out_blob.pbData.is_null() {
        return Err("DPAPI decrypt returned null buffer".to_string());
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    Ok(slice.to_vec())
}

#[cfg(not(target_os = "windows"))]
pub fn dpapi_encrypt(plain: &[u8]) -> Result<String, String> {
    Ok(b64_encode(plain))
}

#[cfg(not(target_os = "windows"))]
pub fn dpapi_decrypt(encoded: &str) -> Result<Vec<u8>, String> {
    b64_decode(encoded).ok_or_else(|| "Invalid encrypted blob".to_string())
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
            if segs[..6] == [0, 0, 0, 0, 0, 0] && !v6.is_unspecified() && !v6.is_loopback() {
                return is_non_public_ipv4(ipv4_from_segments(segs[6], segs[7]));
            }
            if segs[..6] == [0, 0, 0, 0, 0xffff, 0] {
                return is_non_public_ipv4(ipv4_from_segments(segs[6], segs[7]));
            }
            if segs[..6] == [0x0064, 0xff9b, 0, 0, 0, 0]
                && is_non_public_ipv4(ipv4_from_segments(segs[6], segs[7]))
            {
                return true;
            }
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
