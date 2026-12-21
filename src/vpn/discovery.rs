use super::*;

pub(super) fn country_display_name(cc: &str) -> &'static str {
    match cc {
        "US" => "United States",
        "GB" => "United Kingdom",
        "DE" => "Germany",
        "NL" => "Netherlands",
        "JP" => "Japan",
        "SG" => "Singapore",
        "CA" => "Canada",
        "FR" => "France",
        "CH" => "Switzerland",
        "SE" => "Sweden",
        "AU" => "Australia",
        "KR" => "South Korea",
        "HK" => "Hong Kong",
        "TW" => "Taiwan",
        "IN" => "India",
        "BR" => "Brazil",
        "PL" => "Poland",
        "IT" => "Italy",
        "ES" => "Spain",
        "FI" => "Finland",
        "NO" => "Norway",
        _ => "",
    }
}

pub(super) fn normalize_discovery_host(host: &str) -> String {
    host.trim()
        .trim_end_matches('.')
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_string()
}

pub(super) fn is_valid_public_proxy_host(host: &str) -> bool {
    let clean = normalize_discovery_host(host);
    if clean.is_empty() || clean.len() > 253 || is_loopback_host(&clean) {
        return false;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                !v4.is_loopback()
                    && !v4.is_unspecified()
                    && v4.octets()[0] != 0
                    && !v4.is_private()
                    && !v4.is_link_local()
                    && !v4.is_multicast()
                    && !v4.is_broadcast()
                    && !(v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return is_valid_public_proxy_host(&v4.to_string());
                }
                let segs = v6.segments();
                let octs = v6.octets();
                // IPv4-compatible (::/96)
                if segs[..6] == [0, 0, 0, 0, 0, 0] {
                    return false;
                }
                // IPv4-translated (::ffff:0:0/96)
                if segs[..6] == [0, 0, 0, 0, 0xffff, 0] {
                    return false;
                }
                // Well-known NAT64 (64:ff9b::/96)
                if segs[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
                    return false;
                }
                // Local-Use NAT64 (64:ff9b:1::/48)
                if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
                    return false;
                }
                // 6to4 (2002::/16): validate embedded IPv4 address
                if segs[0] == 0x2002 {
                    let embedded_v4 = Ipv4Addr::new(octs[2], octs[3], octs[4], octs[5]);
                    if !is_valid_public_proxy_host(&embedded_v4.to_string()) {
                        return false;
                    }
                }
                !v6.is_loopback()
                    && !v6.is_unspecified()
                    && !v6.is_multicast()
                    && !v6.is_unique_local()
                    && !v6.is_unicast_link_local()
            }
        };
    }
    !clean
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '?' | '#' | '@' | ':' | '[' | ']'))
}

pub fn parse_public_region_proxies(
    body: &str,
    max_per_country: usize,
    max_total: usize,
) -> Vec<DiscoveryCandidate> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let mut raw_entries: Vec<(String, String, VpnProtocol, String, u16)> = Vec::new();

    if let Some(arr) = val.get("proxies").and_then(|v| v.as_array()) {
        for item in arr {
            if item.get("alive").and_then(|v| v.as_bool()) == Some(false) {
                continue;
            }
            let proto = match item
                .get("protocol")
                .and_then(|v| v.as_str())
                .map(|s| s.to_ascii_lowercase())
                .as_deref()
            {
                Some("socks5") => VpnProtocol::Socks5,
                Some("http") => VpnProtocol::Http,
                _ => continue,
            };
            let Some(host) = item.get("ip").and_then(|v| v.as_str()).map(str::trim) else {
                continue;
            };
            let Some(port) = item
                .get("port")
                .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
            else {
                continue;
            };
            let cc = item
                .get("ip_data")
                .and_then(|d| d.get("countryCode"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_uppercase();
            if cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_uppercase()) {
                continue;
            }
            let city: String = item
                .get("ip_data")
                .and_then(|d| d.get("city"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .chars()
                .filter(|c| !c.is_control())
                .collect();
            let clean_host = normalize_discovery_host(host);
            raw_entries.push((cc, city, proto, clean_host, port));
        }
    } else if let Some(arr) = val.get("data").and_then(|v| v.as_array()) {
        for item in arr {
            let Some(protos) = item.get("protocols").and_then(|v| v.as_array()) else {
                continue;
            };
            let proto = if protos
                .iter()
                .any(|p| p.as_str().is_some_and(|s| s.eq_ignore_ascii_case("socks5")))
            {
                VpnProtocol::Socks5
            } else if protos
                .iter()
                .any(|p| p.as_str().is_some_and(|s| s.eq_ignore_ascii_case("http")))
            {
                VpnProtocol::Http
            } else {
                continue;
            };
            let Some(host) = item.get("ip").and_then(|v| v.as_str()).map(str::trim) else {
                continue;
            };
            let Some(port) = item
                .get("port")
                .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
            else {
                continue;
            };
            let cc = item
                .get("country")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_uppercase();
            if cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_uppercase()) {
                continue;
            }
            let city: String = item
                .get("city")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .chars()
                .filter(|c| !c.is_control())
                .collect();
            let clean_host = normalize_discovery_host(host);
            raw_entries.push((cc, city, proto, clean_host, port));
        }
    }

    pub(super) const PRIORITY_REGIONS: &[&str] = &[
        "US", "SG", "JP", "HK", "TW", "KR", "DE", "GB", "NL", "CA", "FR", "CH", "AU", "SE",
    ];
    raw_entries.sort_by_key(|(cc, _, proto, _, _)| {
        let prio = PRIORITY_REGIONS
            .iter()
            .position(|&p| p == cc.as_str())
            .unwrap_or(PRIORITY_REGIONS.len());
        let proto_rank = usize::from(*proto != VpnProtocol::Socks5);
        (prio, proto_rank)
    });

    let mut out = Vec::new();
    let mut seen_addr = HashSet::new();
    let mut per_country: HashMap<String, usize> = HashMap::new();
    for (cc, city, proto, host, port) in raw_entries {
        if out.len() >= max_total {
            break;
        }
        if !is_valid_public_proxy_host(&host) {
            continue;
        }
        if !seen_addr.insert((host.clone(), port)) {
            continue;
        }
        let count = per_country.entry(cc.clone()).or_insert(0);
        if *count >= max_per_country {
            continue;
        }
        *count += 1;

        let slug: String = host
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let id = format!("pub-{}-{}-{}", cc.to_ascii_lowercase(), slug, port);
        let region_lbl = country_display_name(&cc);
        let name = if !city.is_empty() {
            if region_lbl.is_empty() {
                format!("{cc} — {city}")
            } else {
                format!("{region_lbl} — {city}")
            }
        } else if !region_lbl.is_empty() {
            format!("{region_lbl} ({cc})")
        } else {
            format!("Region {cc}")
        };
        out.push(DiscoveryCandidate {
            id,
            name,
            country: cc.clone(),
            country_code: cc,
            city,
            protocol: proto,
            host,
            port,
            secure_core_entry: false,
        });
    }
    out
}

