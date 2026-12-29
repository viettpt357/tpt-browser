use serde::{Deserialize, Serialize, Serializer};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, BufWriter, Error, ErrorKind, Result as IoResult, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnProtocol {
    Auto,
    #[default]
    Socks5,
    Http,
    Https,
    DirectDoh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DohProvider {
    System,
    #[default]
    Cloudflare,
    Quad9,
    Google,
    Mullvad,
    #[serde(alias = "adguard")]
    AdGuard,
    Custom,
}

impl DohProvider {
    pub fn template_url(&self) -> Option<&'static str> {
        match self {
            Self::System | Self::Custom => None,
            Self::Cloudflare => Some("https://cloudflare-dns.com/dns-query"),
            Self::Quad9 => Some("https://dns.quad9.net/dns-query"),
            Self::Google => Some("https://dns.google/dns-query"),
            Self::Mullvad => Some("https://dns.mullvad.net/dns-query"),
            Self::AdGuard => Some("https://dns.adguard-dns.com/dns-query"),
        }
    }

    pub fn from_wire(s: &str) -> Self {
        let trimmed = s.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            return Self::Custom;
        }
        match lower.as_str() {
            "system" => Self::System,
            "quad9" => Self::Quad9,
            "google" => Self::Google,
            "mullvad" => Self::Mullvad,
            "adguard" | "ad_guard" => Self::AdGuard,
            "custom" => Self::Custom,
            _ => Self::Cloudflare,
        }
    }

    pub fn resolve_url<'a>(&self, custom_url: Option<&'a str>) -> Option<&'a str> {
        match self {
            Self::Custom => custom_url.map(str::trim).filter(|u| is_valid_doh_url(u)),
            _ => self.template_url(),
        }
    }
}

pub fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn is_loopback_host(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_end_matches('.')
        .trim_matches(['[', ']'])
        .trim_end_matches('.');
    if clean.eq_ignore_ascii_case("localhost") {
        return true;
    }
    clean.parse::<IpAddr>().is_ok_and(|ip| match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    })
}

fn is_private_or_local_ip(ip: IpAddr) -> bool {
    crate::url_cleaner::is_non_public_ip(ip)
}

pub fn is_valid_doh_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 || trimmed.chars().any(char::is_whitespace) {
        return false;
    }
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return false;
    };
    let Some(host) = parsed.host_str().filter(|h| !h.is_empty()) else {
        return false;
    };
    let clean = host
        .trim()
        .trim_end_matches('.')
        .trim_matches(['[', ']'])
        .trim_end_matches('.');
    match parsed.scheme() {
        "https" => {
            if is_loopback_host(clean) {
                return false;
            }
            if let Ok(ip) = clean.parse::<IpAddr>() {
                return !is_private_or_local_ip(ip);
            }
            true
        }
        #[cfg(any(test, feature = "e2e-loopback-doh"))]
        "http" if std::env::var_os("TPT_ALLOW_LOOPBACK_DOH").is_some() || cfg!(test) => {
            is_loopback_host(clean)
        }
        _ => false,
    }
}

fn is_link_local_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_link_local();
            }
            let segs = v6.segments();
            if segs[..6] == [0, 0, 0, 0, 0, 0] && !v6.is_unspecified() && !v6.is_loopback() {
                let v4 = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    segs[6] as u8,
                    (segs[7] >> 8) as u8,
                    segs[7] as u8,
                );
                return v4.is_link_local();
            }
            // IPv4-translated (::ffff:0:0:0/96), well-known NAT64 (64:ff9b::/96), local-use NAT64 (64:ff9b:1::/48)
            if segs[..6] == [0, 0, 0, 0, 0xffff, 0]
                || segs[..6] == [0x0064, 0xff9b, 0, 0, 0, 0]
                || segs[..3] == [0x0064, 0xff9b, 0x0001]
            {
                let v4 = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    segs[6] as u8,
                    (segs[7] >> 8) as u8,
                    segs[7] as u8,
                );
                return v4.is_link_local();
            }
            // IPv6 link-local (fe80::/10) or AWS IMDSv2 IPv6 (fd00:ec2::254)
            (segs[0] & 0xffc0) == 0xfe80
                || v6 == std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
        }
    }
}

pub fn is_link_local_metadata_host(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_end_matches('.')
        .trim_matches(['[', ']'])
        .trim_end_matches('.');
    let lower = clean.to_ascii_lowercase();
    if lower == "metadata.google.internal"
        || lower == "metadata"
        || lower == "instance-data"
        || lower.ends_with(".metadata.google.internal")
    {
        return true;
    }
    let ip_candidate = lower.split('%').next().unwrap_or(&lower);
    if let Ok(ip) = ip_candidate.parse::<IpAddr>() {
        return is_link_local_metadata_ip(ip);
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetShieldMode {
    #[default]
    Off,
    MalwareOnly,
    AdsTrackersMalware,
}

impl NetShieldMode {
    pub fn from_wire(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "malware" | "malware_only" => Self::MalwareOnly,
            "ads_trackers_malware" | "full" | "strict" | "on" => Self::AdsTrackersMalware,
            _ => Self::Off,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetShieldCategory {
    Ad,
    Tracker,
    Malware,
}

pub type NetShieldChecker =
    Arc<dyn Fn(&str, NetShieldMode) -> Option<NetShieldCategory> + Send + Sync>;

mod vpn_password_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    const DPAPI_PREFIX: &str = "dpapi:";

    pub fn serialize<S>(val: &Option<String>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match val {
            Some(s) if !s.is_empty() => {
                let enc = crate::storage::dpapi_encrypt(s.as_bytes())
                    .map_err(serde::ser::Error::custom)?;
                serializer.serialize_some(&format!("{DPAPI_PREFIX}{enc}"))
            }
            Some(_) => serializer.serialize_some(""),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw: Option<String> = Option::deserialize(deserializer)?;
        match raw {
            Some(s) if s.starts_with(DPAPI_PREFIX) => {
                let enc = &s[DPAPI_PREFIX.len()..];
                match crate::storage::dpapi_decrypt(enc) {
                    Ok(bytes) => Ok(String::from_utf8(bytes).ok()),
                    Err(_) => Ok(None),
                }
            }
            other => Ok(other),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnServer {
    pub id: String,
    pub name: String,
    pub country: String,
    #[serde(default)]
    pub protocol: VpnProtocol,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default, with = "vpn_password_serde")]
    pub password: Option<String>,
    #[serde(default)]
    pub builtin: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnServerMeta {
    #[serde(default)]
    pub country_code: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub load_pct: u8,
    #[serde(default)]
    pub secure_core_entry: bool,
    #[serde(default)]
    pub discovered: bool,
    #[serde(default)]
    pub alt_ports: Vec<u16>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnServerMetrics {
    #[serde(default)]
    pub country_code: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub load_pct: u8,
    #[serde(default)]
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub jitter_ms: Option<u64>,
    #[serde(default)]
    pub loss_pct: u8,
    #[serde(default)]
    pub route_score: Option<u64>,
    #[serde(default)]
    pub reachable: bool,
    #[serde(default)]
    pub secure_core_entry: bool,
    #[serde(default)]
    pub discovered: bool,
    #[serde(default)]
    pub alt_ports: Vec<u16>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteTelemetry {
    #[serde(default)]
    pub active_route_label: String,
    #[serde(default)]
    pub direct_latency_ms: Option<u64>,
    #[serde(default)]
    pub optimized_latency_ms: Option<u64>,
    #[serde(default)]
    pub jitter_ms: Option<u64>,
    #[serde(default)]
    pub saved_ms: Option<i64>,
    #[serde(default)]
    pub candidates_probed: usize,
    #[serde(default)]
    pub last_optimized_epoch_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VpnConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_active_server_id")]
    pub active_server_id: String,
    #[serde(default = "default_true")]
    pub kill_switch: bool,
    #[serde(default)]
    pub doh_provider: DohProvider,
    #[serde(default)]
    pub doh_custom_url: Option<String>,
    #[serde(default = "default_bypass_domains")]
    pub bypass_domains: Vec<String>,
    #[serde(default = "default_servers")]
    pub servers: Vec<VpnServer>,
    #[serde(default)]
    pub netshield: NetShieldMode,
    #[serde(default)]
    pub multihop_enabled: bool,
    #[serde(default)]
    pub entry_server_id: Option<String>,
    #[serde(default)]
    pub port_override: Option<u16>,
    #[serde(default)]
    pub protocol_override: Option<VpnProtocol>,
    #[serde(default = "default_true")]
    pub auto_optimize_route: bool,
    #[serde(default)]
    pub server_meta: BTreeMap<String, VpnServerMeta>,
}

#[derive(Deserialize)]
struct VpnServerDe {
    #[serde(flatten)]
    server: VpnServer,
    #[serde(default)]
    country_code: Option<String>,
    #[serde(default)]
    city: Option<String>,
    #[serde(default)]
    load_pct: Option<u8>,
    #[serde(default)]
    secure_core_entry: Option<bool>,
    #[serde(default)]
    discovered: Option<bool>,
    #[serde(default)]
    alt_ports: Option<Vec<u16>>,
}

fn default_servers_de() -> Vec<VpnServerDe> {
    default_servers()
        .into_iter()
        .map(|server| VpnServerDe {
            server,
            country_code: None,
            city: None,
            load_pct: None,
            secure_core_entry: None,
            discovered: None,
            alt_ports: None,
        })
        .collect()
}

impl<'de> Deserialize<'de> for VpnConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct VpnConfigDe {
            #[serde(default)]
            enabled: bool,
            #[serde(default = "default_active_server_id")]
            active_server_id: String,
            #[serde(default = "default_true")]
            kill_switch: bool,
            #[serde(default)]
            doh_provider: DohProvider,
            #[serde(default)]
            doh_custom_url: Option<String>,
            #[serde(default = "default_bypass_domains")]
            bypass_domains: Vec<String>,
            #[serde(default = "default_servers_de")]
            servers: Vec<VpnServerDe>,
            #[serde(default)]
            netshield: NetShieldMode,
            #[serde(default)]
            multihop_enabled: bool,
            #[serde(default)]
            entry_server_id: Option<String>,
            #[serde(default)]
            port_override: Option<u16>,
            #[serde(default)]
            protocol_override: Option<VpnProtocol>,
            #[serde(default = "default_true")]
            auto_optimize_route: bool,
            #[serde(default)]
            server_meta: BTreeMap<String, VpnServerMeta>,
        }

        let raw = VpnConfigDe::deserialize(deserializer)?;
        let mut server_meta = raw.server_meta;
        let builtin_meta = default_server_meta();
        let mut servers = Vec::with_capacity(raw.servers.len());
        for item in raw.servers {
            let has_inline_meta = item.country_code.is_some()
                || item.city.is_some()
                || item.load_pct.is_some()
                || item.secure_core_entry.is_some()
                || item.discovered.is_some()
                || item.alt_ports.is_some();
            if has_inline_meta {
                let existed = server_meta.contains_key(&item.server.id);
                let meta = server_meta
                    .entry(item.server.id.clone())
                    .or_insert_with(|| {
                        builtin_meta
                            .get(&item.server.id)
                            .cloned()
                            .unwrap_or_else(|| VpnServerMeta {
                                country_code: item.server.country.clone(),
                                alt_ports: vec![item.server.port],
                                ..Default::default()
                            })
                    });
                if let Some(cc) = item.country_code.filter(|s| !s.is_empty()) {
                    if !existed || meta.country_code.is_empty() {
                        meta.country_code = cc;
                    }
                }
                if let Some(city) = item.city.filter(|s| !s.is_empty()) {
                    if !existed || meta.city.is_empty() {
                        meta.city = city;
                    }
                }
                if let Some(load) = item.load_pct {
                    if !existed || meta.load_pct == 0 {
                        meta.load_pct = load;
                    }
                }
                if let Some(sc) = item.secure_core_entry {
                    if !existed || sc {
                        meta.secure_core_entry = sc;
                    }
                }
                if let Some(disc) = item.discovered {
                    if !existed || disc {
                        meta.discovered = disc;
                    }
                }
                if let Some(ports) = item.alt_ports.filter(|p| !p.is_empty()) {
                    if !existed || meta.alt_ports.is_empty() {
                        meta.alt_ports = ports;
                    }
                }
            }
            servers.push(item.server);
        }

        Ok(Self {
            enabled: raw.enabled,
            active_server_id: raw.active_server_id,
            kill_switch: raw.kill_switch,
            doh_provider: raw.doh_provider,
            doh_custom_url: raw.doh_custom_url,
            bypass_domains: raw.bypass_domains,
            servers,
            netshield: raw.netshield,
            multihop_enabled: raw.multihop_enabled,
            entry_server_id: raw.entry_server_id,
            port_override: raw.port_override,
            protocol_override: raw.protocol_override,
            auto_optimize_route: raw.auto_optimize_route,
            server_meta,
        })
    }
}

fn default_true() -> bool {
    true
}

fn default_active_server_id() -> String {
    "direct-doh".to_string()
}

fn default_bypass_domains() -> Vec<String> {
    vec![
        "localhost".to_string(),
        "*.localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
        "*.local".to_string(),
    ]
}

fn default_servers() -> Vec<VpnServer> {
    vec![
        VpnServer {
            id: "direct-doh".to_string(),
            name: "Encrypted DoH Privacy (Direct)".to_string(),
            country: "DOH".to_string(),
            protocol: VpnProtocol::DirectDoh,
            host: "doh-resolver".to_string(),
            port: 443,
            username: None,
            password: None,
            builtin: true,
        },
        VpnServer {
            id: "proton-local".to_string(),
            name: "ProtonVPN / WireGuard (Local)".to_string(),
            country: "CH".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: 1080,
            username: None,
            password: None,
            builtin: true,
        },
        VpnServer {
            id: "warp-local".to_string(),
            name: "Cloudflare WARP (Local)".to_string(),
            country: "CF".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: 40000,
            username: None,
            password: None,
            builtin: true,
        },
        VpnServer {
            id: "tor-local".to_string(),
            name: "Tor Network (Local)".to_string(),
            country: "TOR".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: 9050,
            username: None,
            password: None,
            builtin: true,
        },
    ]
}

fn default_server_meta() -> BTreeMap<String, VpnServerMeta> {
    let mut meta = BTreeMap::new();
    meta.insert(
        "direct-doh".to_string(),
        VpnServerMeta {
            country_code: "DOH".to_string(),
            city: "Encrypted DNS".to_string(),
            load_pct: 5,
            secure_core_entry: false,
            discovered: false,
            alt_ports: vec![443],
        },
    );
    meta.insert(
        "proton-local".to_string(),
        VpnServerMeta {
            country_code: "CH".to_string(),
            city: "Local Client".to_string(),
            load_pct: 0,
            secure_core_entry: true,
            discovered: false,
            alt_ports: vec![1080, 8080],
        },
    );
    meta.insert(
        "warp-local".to_string(),
        VpnServerMeta {
            country_code: "CF".to_string(),
            city: "Local Client".to_string(),
            load_pct: 0,
            secure_core_entry: false,
            discovered: false,
            alt_ports: vec![40000],
        },
    );
    meta.insert(
        "tor-local".to_string(),
        VpnServerMeta {
            country_code: "TOR".to_string(),
            city: "Onion Router".to_string(),
            load_pct: 0,
            secure_core_entry: true,
            discovered: false,
            alt_ports: vec![9050, 9150],
        },
    );
    meta
}

impl Default for VpnConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            active_server_id: default_active_server_id(),
            kill_switch: true,
            doh_provider: DohProvider::Cloudflare,
            doh_custom_url: None,
            bypass_domains: default_bypass_domains(),
            servers: default_servers(),
            netshield: NetShieldMode::Off,
            multihop_enabled: false,
            entry_server_id: None,
            port_override: None,
            protocol_override: None,
            auto_optimize_route: true,
            server_meta: default_server_meta(),
        }
    }
}

impl VpnConfig {
    pub fn active_server(&self) -> Option<&VpnServer> {
        self.servers
            .iter()
            .find(|s| s.id == self.active_server_id)
            .or_else(|| self.servers.first())
    }

    pub fn normalize(&mut self) {
        if self.servers.is_empty() {
            self.servers = default_servers();
        } else if !self.servers.iter().any(|s| s.id == "direct-doh")
            && self.servers.iter().any(|s| {
                s.builtin && matches!(s.id.as_str(), "proton-local" | "warp-local" | "tor-local")
            })
        {
            if let Some(doh) = default_servers().into_iter().find(|s| s.id == "direct-doh") {
                self.servers.insert(0, doh);
            }
        }
        if !self.servers.iter().any(|s| s.id == self.active_server_id) {
            if let Some(first) = self.servers.first() {
                self.active_server_id = first.id.clone();
            }
        }
        let mut seen = HashSet::new();
        let mut deduped = Vec::with_capacity(self.bypass_domains.len());
        for raw in &self.bypass_domains {
            let norm = raw.trim().to_ascii_lowercase();
            if !norm.is_empty() && seen.insert(norm.clone()) {
                deduped.push(norm);
            }
        }
        self.bypass_domains = deduped;

        self.doh_custom_url = self
            .doh_custom_url
            .as_deref()
            .map(str::trim)
            .filter(|u| is_valid_doh_url(u))
            .map(ToString::to_string);

        if self.port_override == Some(0) {
            self.port_override = None;
        }

        self.entry_server_id = self
            .entry_server_id
            .as_deref()
            .map(str::trim)
            .filter(|id| {
                !id.is_empty() && (self.servers.is_empty() || self.servers.iter().any(|s| s.id == *id))
            })
            .map(ToString::to_string);

        self.server_meta
            .retain(|id, _| self.servers.iter().any(|s| &s.id == id));
        let builtin_meta = default_server_meta();
        for srv in &self.servers {
            self.server_meta.entry(srv.id.clone()).or_insert_with(|| {
                builtin_meta
                    .get(&srv.id)
                    .cloned()
                    .unwrap_or_else(|| VpnServerMeta {
                        country_code: srv.country.clone(),
                        alt_ports: vec![srv.port],
                        ..Default::default()
                    })
            });
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct VpnStatusSnapshot {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub active_server_id: String,
    #[serde(default)]
    pub active_server_name: String,
    #[serde(default)]
    pub active_server_protocol: Option<VpnProtocol>,
    #[serde(default)]
    pub active_server_country: String,
    #[serde(default)]
    pub kill_switch: bool,
    #[serde(default)]
    pub doh_provider: DohProvider,
    #[serde(default)]
    pub doh_custom_url: Option<String>,
    #[serde(default)]
    pub bypass_domains: Vec<String>,
    #[serde(default)]
    pub servers: Vec<VpnServer>,
    #[serde(default)]
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub blocked_conns: u64,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub netshield: NetShieldMode,
    #[serde(default)]
    pub netshield_ads_blocked: u64,
    #[serde(default)]
    pub netshield_trackers_blocked: u64,
    #[serde(default)]
    pub netshield_malware_blocked: u64,
    #[serde(default)]
    pub multihop_enabled: bool,
    #[serde(default)]
    pub entry_server_id: Option<String>,
    #[serde(default)]
    pub port_override: Option<u16>,
    #[serde(default)]
    pub protocol_override: Option<VpnProtocol>,
    #[serde(default)]
    pub auto_optimize_route: bool,
    #[serde(default)]
    pub route_telemetry: RouteTelemetry,
    #[serde(default)]
    pub fallback_active: bool,
    #[serde(default)]
    pub server_metrics: BTreeMap<String, VpnServerMetrics>,
}

#[derive(Serialize)]
struct VpnServerSnapshotWire<'a> {
    #[serde(flatten)]
    server: &'a VpnServer,
    #[serde(flatten)]
    metrics: VpnServerMetrics,
}

#[derive(Serialize)]
struct VpnStatusSnapshotWire<'a> {
    enabled: bool,
    active_server_id: &'a str,
    active_server_name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    active_server_protocol: Option<VpnProtocol>,
    #[serde(skip_serializing_if = "str::is_empty")]
    active_server_country: &'a str,
    kill_switch: bool,
    doh_provider: DohProvider,
    doh_custom_url: &'a Option<String>,
    bypass_domains: &'a [String],
    servers: Vec<VpnServerSnapshotWire<'a>>,
    latency_ms: Option<u64>,
    tx_bytes: u64,
    rx_bytes: u64,
    blocked_conns: u64,
    last_error: &'a Option<String>,
    netshield: NetShieldMode,
    netshield_ads_blocked: u64,
    netshield_trackers_blocked: u64,
    netshield_malware_blocked: u64,
    multihop_enabled: bool,
    entry_server_id: &'a Option<String>,
    port_override: Option<u16>,
    protocol_override: Option<VpnProtocol>,
    auto_optimize_route: bool,
    route_telemetry: &'a RouteTelemetry,
    fallback_active: bool,
    server_metrics: &'a BTreeMap<String, VpnServerMetrics>,
}

impl Serialize for VpnStatusSnapshot {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let servers = self
            .servers
            .iter()
            .map(|srv| VpnServerSnapshotWire {
                server: srv,
                metrics: self
                    .server_metrics
                    .get(&srv.id)
                    .cloned()
                    .unwrap_or_else(|| VpnServerMetrics {
                        country_code: srv.country.clone(),
                        alt_ports: vec![srv.port],
                        ..Default::default()
                    }),
            })
            .collect();
        let wire = VpnStatusSnapshotWire {
            enabled: self.enabled,
            active_server_id: &self.active_server_id,
            active_server_name: &self.active_server_name,
            active_server_protocol: self.active_server_protocol,
            active_server_country: &self.active_server_country,
            kill_switch: self.kill_switch,
            doh_provider: self.doh_provider,
            doh_custom_url: &self.doh_custom_url,
            bypass_domains: &self.bypass_domains,
            servers,
            latency_ms: self.latency_ms,
            tx_bytes: self.tx_bytes,
            rx_bytes: self.rx_bytes,
            blocked_conns: self.blocked_conns,
            last_error: &self.last_error,
            netshield: self.netshield,
            netshield_ads_blocked: self.netshield_ads_blocked,
            netshield_trackers_blocked: self.netshield_trackers_blocked,
            netshield_malware_blocked: self.netshield_malware_blocked,
            multihop_enabled: self.multihop_enabled,
            entry_server_id: &self.entry_server_id,
            port_override: self.port_override,
            protocol_override: self.protocol_override,
            auto_optimize_route: self.auto_optimize_route,
            route_telemetry: &self.route_telemetry,
            fallback_active: self.fallback_active,
            server_metrics: &self.server_metrics,
        };
        wire.serialize(serializer)
    }
}

fn percent_decode_uri_component(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

pub fn parse_server_import(raw: &str) -> Result<Vec<(VpnServer, VpnServerMeta)>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Import payload is empty".to_string());
    }

    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        #[derive(Deserialize)]
        struct JsonServerInput {
            #[serde(default)]
            id: Option<String>,
            #[serde(default)]
            name: Option<String>,
            #[serde(default)]
            country: Option<String>,
            #[serde(default)]
            country_code: Option<String>,
            #[serde(default)]
            city: Option<String>,
            #[serde(default)]
            protocol: Option<VpnProtocol>,
            host: String,
            port: u16,
            #[serde(default)]
            username: Option<String>,
            #[serde(default)]
            password: Option<String>,
            #[serde(default)]
            load_pct: Option<u8>,
            #[serde(default)]
            secure_core_entry: Option<bool>,
            #[serde(default)]
            alt_ports: Option<Vec<u16>>,
        }

        let items: Vec<JsonServerInput> = if trimmed.starts_with('[') {
            serde_json::from_str(trimmed).map_err(|e| format!("Invalid JSON server array: {e}"))?
        } else {
            let val: serde_json::Value =
                serde_json::from_str(trimmed).map_err(|e| format!("Invalid JSON: {e}"))?;
            if let Some(arr) = val.get("servers") {
                serde_json::from_value(arr.clone())
                    .map_err(|e| format!("Invalid JSON servers list: {e}"))?
            } else {
                vec![serde_json::from_value(val)
                    .map_err(|e| format!("Invalid JSON server object: {e}"))?]
            }
        };

        if items.is_empty() {
            return Err("No servers found in JSON import".to_string());
        }
        let mut out = Vec::with_capacity(items.len());
        for (idx, item) in items.into_iter().enumerate() {
            let host = item.host.trim().to_string();
            if host.is_empty()
                || item.port == 0
                || host.chars().any(|c| {
                    c.is_whitespace()
                        || c.is_control()
                        || matches!(c, '/' | '\\' | '?' | '#' | '@')
                })
                || is_link_local_metadata_host(&host)
            {
                return Err(format!("Server entry #{} has invalid host or port", idx + 1));
            }
            if item
                .id
                .as_deref()
                .is_some_and(|s| s.chars().any(char::is_control))
                || item
                    .name
                    .as_deref()
                    .is_some_and(|s| s.chars().any(char::is_control))
            {
                return Err(format!(
                    "Server entry #{} contains control characters",
                    idx + 1
                ));
            }
            let country = item
                .country_code
                .clone()
                .or(item.country)
                .unwrap_or_else(|| "VPN".to_string())
                .trim()
                .to_ascii_uppercase();
            let id = item
                .id
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("imported-{}-{}", host.replace(':', "_"), item.port));
            let name = item
                .name
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("{host}:{}", item.port));
            let srv = VpnServer {
                id,
                name,
                country: country.clone(),
                protocol: item.protocol.unwrap_or(VpnProtocol::Socks5),
                host,
                port: item.port,
                username: item.username.filter(|u| !u.is_empty()),
                password: item.password.filter(|p| !p.is_empty()),
                builtin: false,
            };
            let meta = VpnServerMeta {
                country_code: country,
                city: item.city.unwrap_or_default(),
                load_pct: item.load_pct.unwrap_or(0),
                secure_core_entry: item.secure_core_entry.unwrap_or(false),
                discovered: false,
                alt_ports: item.alt_ports.unwrap_or_else(|| vec![srv.port]),
            };
            out.push((srv, meta));
        }
        return Ok(out);
    }

    let mut out = Vec::new();
    for line in trimmed.split(['\n', '\r', ',']) {
        let item = line.trim();
        if item.is_empty() {
            continue;
        }
        let parsed =
            url::Url::parse(item).map_err(|e| format!("Invalid proxy URI '{item}': {e}"))?;
        let protocol = match parsed.scheme().to_ascii_lowercase().as_str() {
            "socks5" | "socks5h" => VpnProtocol::Socks5,
            "http" => VpnProtocol::Http,
            "https" => VpnProtocol::Https,
            other => return Err(format!("Unsupported proxy URI scheme '{other}'")),
        };
        let host = parsed
            .host_str()
            .map(|h| h.trim_matches(['[', ']']).to_string())
            .filter(|h| !h.is_empty() && !is_link_local_metadata_host(h))
            .ok_or_else(|| format!("Proxy URI '{item}' missing or disallowed host"))?;
        let default_port = match protocol {
            VpnProtocol::Socks5 => 1080,
            VpnProtocol::Http => 8080,
            VpnProtocol::Https => 443,
            _ => 1080,
        };
        let port = parsed.port().unwrap_or(default_port);
        if port == 0 {
            return Err(format!("Proxy URI '{item}' has port 0"));
        }
        let username = (!parsed.username().is_empty())
            .then(|| percent_decode_uri_component(parsed.username()));
        let password = parsed.password().map(percent_decode_uri_component);
        let frag = parsed
            .fragment()
            .map(percent_decode_uri_component)
            .unwrap_or_default();
        let mut country = "VPN".to_string();
        let mut city = String::new();
        let name = if !frag.trim().is_empty() {
            let parts: Vec<&str> = frag.split('-').map(str::trim).collect();
            if parts.first().is_some_and(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_alphabetic())) {
                country = parts[0].to_ascii_uppercase();
                if let Some(c) = parts.get(1) {
                    city = (*c).to_string();
                }
            }
            frag.trim().to_string()
        } else {
            format!("{host}:{port}")
        };
        let id = format!("imported-{}-{port}", host.replace(':', "_"));
        let srv = VpnServer {
            id,
            name,
            country: country.clone(),
            protocol,
            host,
            port,
            username,
            password,
            builtin: false,
        };
        let meta = VpnServerMeta {
            country_code: country,
            city,
            load_pct: 0,
            secure_core_entry: false,
            discovered: false,
            alt_ports: vec![port],
        };
        out.push((srv, meta));
    }
    if out.is_empty() {
        return Err("No valid proxy servers found".to_string());
    }
    Ok(out)
}

type StateChangeCallback = Arc<dyn Fn() + Send + Sync>;

#[cfg(windows)]
struct KillOnCloseJob(isize);

#[cfg(windows)]
impl KillOnCloseJob {
    fn attach(child: &Child) -> Option<Self> {
        use std::os::windows::io::AsRawHandle;
        #[repr(C)]
        struct IoCounters {
            _data: [u64; 6],
        }
        #[repr(C)]
        struct BasicLimitInfo {
            per_process_user_time_limit: i64,
            per_job_user_time_limit: i64,
            limit_flags: u32,
            minimum_working_set_size: usize,
            maximum_working_set_size: usize,
            active_process_limit: u32,
            affinity: usize,
            priority_class: u32,
            scheduling_class: u32,
        }
        #[repr(C)]
        struct ExtendedLimitInfo {
            basic: BasicLimitInfo,
            io_info: IoCounters,
            process_memory_limit: usize,
            job_memory_limit: usize,
            peak_process_memory_used: usize,
            peak_job_memory_used: usize,
        }
        const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: u32 = 9;
        const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
        #[link(name = "kernel32")]
        extern "system" {
            fn CreateJobObjectW(attrs: *const std::ffi::c_void, name: *const u16) -> isize;
            fn SetInformationJobObject(
                job: isize,
                class: u32,
                info: *const std::ffi::c_void,
                len: u32,
            ) -> i32;
            fn AssignProcessToJobObject(job: isize, process: isize) -> i32;
            fn CloseHandle(handle: isize) -> i32;
        }
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job == 0 {
            return None;
        }
        let mut info: ExtendedLimitInfo = unsafe { std::mem::zeroed() };
        info.basic.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = unsafe {
            SetInformationJobObject(
                job,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                (&info as *const ExtendedLimitInfo).cast(),
                std::mem::size_of::<ExtendedLimitInfo>() as u32,
            ) != 0
                && AssignProcessToJobObject(job, child.as_raw_handle() as isize) != 0
        };
        if !ok {
            unsafe {
                let _ = CloseHandle(job);
            }
            return None;
        }
        Some(Self(job))
    }
}

#[cfg(windows)]
impl Drop for KillOnCloseJob {
    fn drop(&mut self) {
        #[link(name = "kernel32")]
        extern "system" {
            fn CloseHandle(handle: isize) -> i32;
        }
        if self.0 != 0 {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct PendingRpc {
    done: Mutex<Option<serde_json::Value>>,
    cvar: Condvar,
}

static ACTIVE_VPN_SIDECARS: AtomicUsize = AtomicUsize::new(0);

struct SidecarShared {
    snapshot: RwLock<VpnStatusSnapshot>,
    chrome_summary: RwLock<VpnStatusSnapshot>,
    on_state_change: RwLock<Option<StateChangeCallback>>,
    pending: Mutex<HashMap<u64, Arc<PendingRpc>>>,
    shutting_down: AtomicBool,
    disconnected: AtomicBool,
}

fn handle_sidecar_disconnect(shared: &SidecarShared) {
    if let Ok(mut map) = shared.pending.lock() {
        shared.disconnected.store(true, Ordering::Release);
        for (_, w) in map.drain() {
            if let Ok(mut slot) = w.done.lock() {
                *slot = Some(serde_json::json!({
                    "ok": false,
                    "error": "VPN sidecar disconnected"
                }));
                w.cvar.notify_all();
            }
        }
    } else {
        shared.disconnected.store(true, Ordering::Release);
    }
    if shared.shutting_down.load(Ordering::Acquire) {
        return;
    }
    let err = Some("VPN sidecar stopped unexpectedly — restart browser".to_string());
    if let Ok(mut s) = shared.snapshot.write() {
        s.last_error = err.clone();
        s.latency_ms = None;
    }
    if let Ok(mut cs) = shared.chrome_summary.write() {
        cs.last_error = err;
        cs.latency_ms = None;
    }
    if let Some(cb) = shared.on_state_change.read().ok().and_then(|g| g.clone()) {
        cb();
    }
}

enum ProxyBackend {
    Sidecar {
        stdin: Mutex<BufWriter<ChildStdin>>,
        child: Mutex<Child>,
        #[cfg(windows)]
        _job: Option<KillOnCloseJob>,
    },
    Mock {
        config: RwLock<VpnConfig>,
    },
}

/// Client handle to the standalone `tpt-vpn.exe` sidecar process.
pub struct VpnProxyServer {
    port: u16,
    username: String,
    password: String,
    realm: String,
    next_id: AtomicU64,
    shared: Arc<SidecarShared>,
    backend: ProxyBackend,
}

fn summary_from_snapshot(snap: &VpnStatusSnapshot) -> VpnStatusSnapshot {
    VpnStatusSnapshot {
        enabled: snap.enabled,
        active_server_id: snap.active_server_id.clone(),
        active_server_name: snap.active_server_name.clone(),
        active_server_protocol: snap.active_server_protocol,
        active_server_country: snap.active_server_country.clone(),
        kill_switch: snap.kill_switch,
        latency_ms: snap.latency_ms,
        blocked_conns: snap.blocked_conns,
        last_error: snap.last_error.clone(),
        multihop_enabled: snap.multihop_enabled,
        protocol_override: snap.protocol_override,
        fallback_active: snap.fallback_active,
        ..Default::default()
    }
}

impl VpnProxyServer {
    pub fn active_sidecar_count() -> usize {
        ACTIVE_VPN_SIDECARS.load(Ordering::Acquire)
    }

    pub fn start_mock(mut initial: VpnConfig) -> Self {
        static NEXT_MOCK_PORT: AtomicU16 = AtomicU16::new(41000);
        initial.normalize();
        let snap = crate::ui::vpn_snapshot_from_config(&initial, None);
        let shared = Arc::new(SidecarShared {
            chrome_summary: RwLock::new(summary_from_snapshot(&snap)),
            snapshot: RwLock::new(snap),
            on_state_change: RwLock::new(None),
            pending: Mutex::new(HashMap::new()),
            shutting_down: AtomicBool::new(false),
            disconnected: AtomicBool::new(false),
        });
        Self {
            port: NEXT_MOCK_PORT.fetch_add(1, Ordering::Relaxed),
            username: "tpt".to_string(),
            password: "test".to_string(),
            realm: "TPT-Local-Proxy-Test".to_string(),
            next_id: AtomicU64::new(1),
            shared,
            backend: ProxyBackend::Mock {
                config: RwLock::new(initial),
            },
        }
    }

    pub fn start(mut initial: VpnConfig) -> IoResult<Self> {
        initial.normalize();
        let exe = crate::updater::resolve_vpn_addon_exe_path().ok_or_else(|| {
            Error::new(
                ErrorKind::NotFound,
                "Built-in VPN add-on (tpt-vpn.exe) is not installed",
            )
        })?;
        // Hold the FILE_SHARE_READ handle open across spawn() to prevent verify-then-exec swap TOCTOU.
        let _verified_exe_lock = crate::updater::verify_vpn_addon_binary(&exe)
            .map_err(|e| Error::new(ErrorKind::PermissionDenied, e))?;
        let mut cmd = Command::new(&exe);
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            let mut child = cmd.spawn()?;
            #[cfg(windows)]
            let job = KillOnCloseJob::attach(&child);
            let child_stdin = child
                .stdin
                .take()
                .ok_or_else(|| Error::other("Failed to open tpt-vpn stdin"))?;
            let child_stdout = child
                .stdout
                .take()
                .ok_or_else(|| Error::other("Failed to open tpt-vpn stdout"))?;

            let mut writer = BufWriter::new(child_stdin);
            let init_line = serde_json::to_string(&serde_json::json!({ "config": initial }))
                .map_err(|e| Error::other(format!("Failed to serialize VPN config: {e}")))?;
            writeln!(writer, "{init_line}")?;
            writer.flush()?;

            let mut reader = BufReader::new(child_stdout);
            let (ready_tx, ready_rx) = std::sync::mpsc::channel();
            let _ = std::thread::Builder::new()
                .name("tpt-vpn-ready-wait".to_string())
                .spawn(move || {
                    let mut line = String::new();
                    let res = reader.read_line(&mut line).map(|n| (n, line, reader));
                    let _ = ready_tx.send(res);
                });
            let (n, ready_line, reader) = match ready_rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(tuple)) => tuple,
                Ok(Err(e)) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(e);
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(Error::new(
                        ErrorKind::TimedOut,
                        "tpt-vpn.exe timed out before sending ready handshake",
                    ));
                }
            };
            if n == 0 {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::new(
                    ErrorKind::UnexpectedEof,
                    "tpt-vpn.exe exited before sending ready handshake",
                ));
            }
            let ready: serde_json::Value = match serde_json::from_str(ready_line.trim()) {
                Ok(v) => v,
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(Error::other(format!("Invalid tpt-vpn ready payload: {e}")));
                }
            };
            if ready.get("event").and_then(|v| v.as_str()) != Some("ready") {
                let msg = ready
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("tpt-vpn.exe failed to initialize");
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::other(msg.to_string()));
            }
            let Some(port) = ready
                .get("port")
                .and_then(|v| v.as_u64())
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
            else {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::other("tpt-vpn.exe returned invalid port"));
            };
            let username = ready
                .get("username")
                .and_then(|v| v.as_str())
                .unwrap_or("tpt")
                .to_string();
            let password = ready
                .get("password")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let realm = ready
                .get("realm")
                .and_then(|v| v.as_str())
                .unwrap_or("TPT-Local-Proxy")
                .to_string();
            let snap: VpnStatusSnapshot = ready
                .get("snapshot")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();
            let summary: VpnStatusSnapshot = ready
                .get("chrome_summary")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_else(|| summary_from_snapshot(&snap));

            let shared = Arc::new(SidecarShared {
                snapshot: RwLock::new(snap),
                chrome_summary: RwLock::new(summary),
                on_state_change: RwLock::new(None),
                pending: Mutex::new(HashMap::new()),
                shutting_down: AtomicBool::new(false),
                disconnected: AtomicBool::new(false),
            });

            let reader_shared = Arc::clone(&shared);
            let _ = std::thread::Builder::new()
                .name("tpt-vpn-rpc-reader".to_string())
                .spawn(move || {
                    for line_res in reader.lines() {
                        let Ok(line) = line_res else { break };
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
                            continue;
                        };
                        if let Some(s) = val
                            .get("snapshot")
                            .and_then(|v| serde_json::from_value::<VpnStatusSnapshot>(v.clone()).ok())
                        {
                            if let Ok(mut g) = reader_shared.snapshot.write() {
                                *g = s;
                            }
                        }
                        if let Some(cs) = val
                            .get("chrome_summary")
                            .and_then(|v| serde_json::from_value::<VpnStatusSnapshot>(v.clone()).ok())
                        {
                            if let Ok(mut g) = reader_shared.chrome_summary.write() {
                                *g = cs;
                            }
                        }
                        if let Some(id) = val.get("id").and_then(|v| v.as_u64()) {
                            let waiter = reader_shared
                                .pending
                                .lock()
                                .ok()
                                .and_then(|mut map| map.remove(&id));
                            if let Some(w) = waiter {
                                if let Ok(mut slot) = w.done.lock() {
                                    *slot = Some(val);
                                    w.cvar.notify_all();
                                }
                            }
                        } else if val.get("event").and_then(|v| v.as_str()) == Some("state") {
                            let cb = reader_shared
                                .on_state_change
                                .read()
                                .ok()
                                .and_then(|g| g.clone());
                            if let Some(cb) = cb {
                                cb();
                            }
                        }
                    }
                    // Unblock any waiters and surface error state if sidecar exits unexpectedly.
                    handle_sidecar_disconnect(&reader_shared);
                });

            ACTIVE_VPN_SIDECARS.fetch_add(1, Ordering::AcqRel);
            Ok(Self {
                port,
                username,
                password,
                realm,
                next_id: AtomicU64::new(1),
                shared,
                backend: ProxyBackend::Sidecar {
                    stdin: Mutex::new(writer),
                    child: Mutex::new(child),
                    #[cfg(windows)]
                    _job: job,
                },
            })
    }

    fn call_rpc(&self, mut payload: serde_json::Value, timeout: Duration) -> Option<serde_json::Value> {
        let ProxyBackend::Sidecar { stdin, .. } = &self.backend else {
            return None;
        };
        if self.shared.disconnected.load(Ordering::Acquire) {
            return None;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("id".to_string(), serde_json::json!(id));
        }
        let waiter = Arc::new(PendingRpc {
            done: Mutex::new(None),
            cvar: Condvar::new(),
        });
        {
            let Ok(mut map) = self.shared.pending.lock() else {
                return None;
            };
            if self.shared.disconnected.load(Ordering::Acquire) {
                return None;
            }
            map.insert(id, Arc::clone(&waiter));
        }
        let write_ok = serde_json::to_string(&payload).ok().is_some_and(|line| {
            stdin
                .lock()
                .ok()
                .is_some_and(|mut w| writeln!(w, "{line}").is_ok() && w.flush().is_ok())
        });
        if !write_ok {
            if let Ok(mut map) = self.shared.pending.lock() {
                map.remove(&id);
            }
            return None;
        }
        let Ok(mut guard) = waiter.done.lock() else {
            return None;
        };
        let deadline = std::time::Instant::now() + timeout;
        while guard.is_none() {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let Ok((g, res)) = waiter.cvar.wait_timeout(guard, remaining) else {
                return None;
            };
            guard = g;
            if res.timed_out() {
                break;
            }
        }
        if guard.is_none() {
            if let Ok(mut map) = self.shared.pending.lock() {
                map.remove(&id);
            }
        }
        guard.take()
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn proxy_auth_credentials(&self) -> (&str, &str) {
        (&self.username, &self.password)
    }

    pub fn proxy_auth_realm(&self) -> &str {
        &self.realm
    }

    pub fn proxy_url_with_auth(&self) -> String {
        format!(
            "http://{}:{}@127.0.0.1:{}",
            self.username, self.password, self.port
        )
    }

    pub fn wait_for_startup_optimize(&self) {
        let _ = self.call_rpc(
            serde_json::json!({ "cmd": "wait_for_startup_optimize" }),
            Duration::from_secs(10),
        );
    }

    pub fn shutdown(&self) {
        let was_shutting_down = self.shared.shutting_down.swap(true, Ordering::AcqRel);
        if let ProxyBackend::Sidecar { stdin, child, .. } = &self.backend {
            if !was_shutting_down {
                ACTIVE_VPN_SIDECARS.fetch_sub(1, Ordering::AcqRel);
            }
            if let Ok(mut w) = stdin.lock() {
                let _ = writeln!(w, r#"{{"id":0,"cmd":"shutdown"}}"#);
                let _ = w.flush();
            }
            if let Ok(mut ch) = child.lock() {
                let _ = ch.kill();
                let _ = ch.wait();
            }
        }
    }

    pub fn set_netshield_domains(
        &self,
        malware: HashSet<String>,
        trackers: HashSet<String>,
        ads: HashSet<String>,
    ) {
        let _ = self.call_rpc(
            serde_json::json!({
                "cmd": "set_netshield_domains",
                "malware": malware,
                "trackers": trackers,
                "ads": ads,
            }),
            Duration::from_secs(3),
        );
    }

    pub fn set_block_local_network(&self, enabled: bool) {
        let _ = self.call_rpc(
            serde_json::json!({ "cmd": "set_block_local_network", "enabled": enabled }),
            Duration::from_secs(2),
        );
    }

    pub fn set_allowed_local_network_hosts(&self, hosts: HashSet<String>) {
        let _ = self.call_rpc(
            serde_json::json!({ "cmd": "set_allowed_local_network_hosts", "hosts": hosts }),
            Duration::from_secs(2),
        );
    }

    pub fn set_on_state_change(&self, cb: StateChangeCallback) {
        if let Ok(mut g) = self.shared.on_state_change.write() {
            *g = Some(cb);
        }
    }

    pub fn set_last_error(&self, err: Option<String>) {
        if let ProxyBackend::Mock { .. } = &self.backend {
            if let Ok(mut s) = self.shared.snapshot.write() {
                s.last_error = err.clone();
            }
            if let Ok(mut cs) = self.shared.chrome_summary.write() {
                cs.last_error = err;
            }
            if let Some(cb) = self.shared.on_state_change.read().ok().and_then(|g| g.clone()) {
                cb();
            }
            return;
        }
        let _ = self.call_rpc(
            serde_json::json!({ "cmd": "set_last_error", "error": err }),
            Duration::from_secs(2),
        );
    }

    pub fn update_config(&self, mut cfg: VpnConfig) {
        cfg.normalize();
        if let ProxyBackend::Mock { config } = &self.backend {
            let snap = crate::ui::vpn_snapshot_from_config(&cfg, None);
            if let Ok(mut g) = config.write() {
                *g = cfg;
            }
            if let Ok(mut s) = self.shared.snapshot.write() {
                *s = snap.clone();
            }
            if let Ok(mut cs) = self.shared.chrome_summary.write() {
                *cs = summary_from_snapshot(&snap);
            }
            return;
        }
        let _ = self.call_rpc(
            serde_json::json!({ "cmd": "update_config", "config": cfg }),
            Duration::from_secs(3),
        );
    }

    pub fn probe_active_server(&self) {
        let _ = self.call_rpc(
            serde_json::json!({ "cmd": "probe_active_server" }),
            Duration::from_secs(2),
        );
    }

    pub fn probe_all_servers(&self) {
        let _ = self.call_rpc(
            serde_json::json!({ "cmd": "probe_all_servers" }),
            Duration::from_secs(25),
        );
    }

    pub fn discover_local_servers(&self) -> usize {
        self.call_rpc(
            serde_json::json!({ "cmd": "discover_local_servers" }),
            Duration::from_secs(20),
        )
        .and_then(|v| v.get("count").and_then(|c| c.as_u64()))
        .unwrap_or(0) as usize
    }

    pub fn sync_public_region_servers(&self) -> Result<usize, String> {
        let resp = self
            .call_rpc(
                serde_json::json!({ "cmd": "sync_public_region_servers" }),
                Duration::from_secs(45),
            )
            .ok_or_else(|| "VPN sidecar timed out syncing public regions".to_string())?;
        if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) {
            Ok(resp.get("count").and_then(|c| c.as_u64()).unwrap_or(0) as usize)
        } else {
            Err(resp
                .get("error")
                .and_then(|e| e.as_str())
                .unwrap_or("Failed to sync public regions")
                .to_string())
        }
    }

    pub fn select_region(&self, country_code: &str) -> Result<String, String> {
        let resp = self
            .call_rpc(
                serde_json::json!({ "cmd": "connect_region", "country": country_code }),
                Duration::from_secs(35),
            )
            .ok_or_else(|| "VPN sidecar timed out selecting region".to_string())?;
        if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) {
            Ok(resp
                .get("server_id")
                .and_then(|s| s.as_str())
                .unwrap_or("")
                .to_string())
        } else {
            Err(resp
                .get("error")
                .and_then(|e| e.as_str())
                .unwrap_or("Failed to connect region")
                .to_string())
        }
    }

    pub fn import_servers(&self, raw: &str) -> Result<usize, String> {
        if let ProxyBackend::Mock { config } = &self.backend {
            let parsed = parse_server_import(raw)?;
            let count = parsed.len();
            if let Ok(mut cfg) = config.write() {
                for (srv, meta) in parsed {
                    cfg.server_meta.insert(srv.id.clone(), meta);
                    cfg.servers.push(srv);
                }
                cfg.normalize();
                let snap = crate::ui::vpn_snapshot_from_config(&cfg, None);
                if let Ok(mut s) = self.shared.snapshot.write() {
                    *s = snap.clone();
                }
                if let Ok(mut cs) = self.shared.chrome_summary.write() {
                    *cs = summary_from_snapshot(&snap);
                }
            }
            return Ok(count);
        }
        let resp = self
            .call_rpc(
                serde_json::json!({ "cmd": "import_servers", "raw": raw }),
                Duration::from_secs(20),
            )
            .ok_or_else(|| "VPN sidecar timed out importing servers".to_string())?;
        if resp.get("ok").and_then(|v| v.as_bool()) == Some(true) {
            Ok(resp.get("count").and_then(|c| c.as_u64()).unwrap_or(0) as usize)
        } else {
            Err(resp
                .get("error")
                .and_then(|e| e.as_str())
                .unwrap_or("Failed to import servers")
                .to_string())
        }
    }

    pub fn quick_connect(&self) {
        if let ProxyBackend::Mock { config } = &self.backend {
            if let Ok(mut cfg) = config.write() {
                cfg.enabled = true;
                cfg.normalize();
                let snap = crate::ui::vpn_snapshot_from_config(&cfg, None);
                if let Ok(mut s) = self.shared.snapshot.write() {
                    *s = snap.clone();
                }
                if let Ok(mut cs) = self.shared.chrome_summary.write() {
                    *cs = summary_from_snapshot(&snap);
                }
            }
            if let Some(cb) = self.shared.on_state_change.read().ok().and_then(|g| g.clone()) {
                cb();
            }
            return;
        }
        let _ = self.call_rpc(
            serde_json::json!({ "cmd": "quick_connect" }),
            Duration::from_secs(45),
        );
    }

    pub fn optimize_route(&self) {
        if let ProxyBackend::Mock { config } = &self.backend {
            if let Ok(mut cfg) = config.write() {
                if cfg.auto_optimize_route {
                    if let Some(best) = cfg
                        .servers
                        .iter()
                        .find(|s| s.id != cfg.active_server_id && s.id.contains("fast"))
                        .or_else(|| cfg.servers.iter().find(|s| s.id != cfg.active_server_id))
                        .map(|s| s.id.clone())
                    {
                        cfg.active_server_id = best;
                    }
                }
                let snap = crate::ui::vpn_snapshot_from_config(&cfg, None);
                if let Ok(mut s) = self.shared.snapshot.write() {
                    *s = snap.clone();
                }
                if let Ok(mut cs) = self.shared.chrome_summary.write() {
                    *cs = summary_from_snapshot(&snap);
                }
            }
            if let Some(cb) = self.shared.on_state_change.read().ok().and_then(|g| g.clone()) {
                cb();
            }
            return;
        }
        let _ = self.call_rpc(
            serde_json::json!({ "cmd": "optimize_route" }),
            Duration::from_secs(30),
        );
    }

    pub fn chrome_summary(&self) -> VpnStatusSnapshot {
        self.shared
            .chrome_summary
            .read()
            .map(|s| s.clone())
            .unwrap_or_default()
    }

    pub fn snapshot(&self) -> VpnStatusSnapshot {
        self.shared
            .snapshot
            .read()
            .map(|s| s.clone())
            .unwrap_or_default()
    }
}

impl Drop for VpnProxyServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_handle_sidecar_disconnect_unblocks_waiters_and_surfaces_error() {
        let srv = VpnProxyServer::start_mock(VpnConfig {
            enabled: true,
            ..VpnConfig::default()
        });
        let waiter = Arc::new(PendingRpc {
            done: Mutex::new(None),
            cvar: Condvar::new(),
        });
        srv.shared.pending.lock().unwrap().insert(99, Arc::clone(&waiter));
        let notified = Arc::new(AtomicBool::new(false));
        let notified_cb = Arc::clone(&notified);
        srv.set_on_state_change(Arc::new(move || {
            notified_cb.store(true, Ordering::Release);
        }));

        handle_sidecar_disconnect(&srv.shared);

        let reply = waiter.done.lock().unwrap().take().expect("waiter must be unblocked");
        assert_eq!(reply.get("ok").and_then(|v| v.as_bool()), Some(false));
        assert!(notified.load(Ordering::Acquire), "UI state callback must fire on crash");
        assert!(
            srv.snapshot()
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("stopped unexpectedly")),
            "snapshot must carry disconnect error"
        );
        assert!(
            srv.chrome_summary()
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("stopped unexpectedly")),
            "chrome summary must carry disconnect error"
        );
        assert!(
            srv.shared.disconnected.load(Ordering::Acquire),
            "disconnect flag must be set so late call_rpc returns immediately"
        );
    }
}
