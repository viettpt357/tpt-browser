mod helpers;
use serde::{Deserialize, Serialize, Serializer};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Error, ErrorKind, Read, Result as IoResult, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::windows::io::AsRawSocket;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows::core::{PCWSTR, w};
use windows::Win32::Foundation::{
    SEC_E_INCOMPLETE_MESSAGE, SEC_E_OK, SEC_I_CONTEXT_EXPIRED, SEC_I_CONTINUE_NEEDED,
    SEC_I_RENEGOTIATE,
};
use windows::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_OPEN_REQUEST_FLAGS,
    WINHTTP_OPTION_REDIRECT_POLICY, WINHTTP_OPTION_REDIRECT_POLICY_NEVER,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect,
    WinHttpOpen, WinHttpOpenRequest, WinHttpQueryDataAvailable, WinHttpQueryHeaders,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption,
    WinHttpSetTimeouts,
};
use windows::Win32::Networking::WinSock::{
    POLLERR, POLLHUP, POLLRDNORM, POLLWRNORM, SOCKET, WSAPOLLFD, WSAPoll,
};
use windows::Win32::Security::Authentication::Identity::{
    AcquireCredentialsHandleW, DeleteSecurityContext, DecryptMessage, EncryptMessage,
    FreeContextBuffer, FreeCredentialsHandle, InitializeSecurityContextW,
    QueryContextAttributesW, SCHANNEL_CRED, SCHANNEL_CRED_VERSION,
    SCH_CRED_AUTO_CRED_VALIDATION, SCH_CRED_NO_DEFAULT_CREDS,
    SCH_CRED_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT, SCH_USE_STRONG_CRYPTO,
    ISC_REQ_ALLOCATE_MEMORY, ISC_REQ_CONFIDENTIALITY, ISC_REQ_REPLAY_DETECT,
    ISC_REQ_SEQUENCE_DETECT, ISC_REQ_STREAM, SECBUFFER_DATA, SECBUFFER_EMPTY, SECBUFFER_EXTRA,
    SECBUFFER_STREAM_HEADER, SECBUFFER_STREAM_TRAILER, SECBUFFER_TOKEN, SECBUFFER_VERSION,
    SECPKG_ATTR_STREAM_SIZES, SECPKG_CRED_OUTBOUND, SECURITY_NATIVE_DREP, SecBuffer,
    SecBufferDesc, SecPkgContext_StreamSizes, UNISP_NAME_W,
};
use windows::Win32::Security::Credentials::SecHandle;
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD, REG_SZ, REG_VALUE_TYPE, RegCloseKey,
    RegOpenKeyExW, RegQueryValueExW,
};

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

fn is_private_or_local_ip(ip: IpAddr) -> bool {
    let norm = normalize_ip_addr(ip);
    is_link_local_metadata_ip(norm) || crate::helpers::is_non_public_ip(norm)
}

pub fn is_valid_doh_url(u: &str) -> bool {
    if u.is_empty() || u.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return false;
    }
    let Ok(parsed) = url::Url::parse(u) else {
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
            // IPv4-compatible (::/96)
            if segs[..6] == [0, 0, 0, 0, 0, 0] && !v6.is_unspecified() && !v6.is_loopback() {
                let v4 = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    segs[6] as u8,
                    (segs[7] >> 8) as u8,
                    segs[7] as u8,
                );
                return v4.is_link_local();
            }
            // IPv4-translated (::ffff:0:0:0/96) and well-known NAT64 (64:ff9b::/96) or local-use NAT64 (64:ff9b:1::/48)
            if segs[..6] == [0, 0, 0, 0, 0xffff, 0] || segs[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
                let v4 = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    segs[6] as u8,
                    (segs[7] >> 8) as u8,
                    segs[7] as u8,
                );
                return v4.is_link_local();
            }
            if segs[..3] == [0x0064, 0xff9b, 0x0001] {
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
                || v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
        }
    }
}

pub fn is_link_local_metadata_host(host: &str) -> bool {
    let trimmed = host
        .trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if trimmed.eq_ignore_ascii_case("metadata.google.internal")
        || trimmed.eq_ignore_ascii_case("metadata")
        || trimmed.eq_ignore_ascii_case("instance-data")
    {
        return true;
    }
    let without_zone = trimmed.split('%').next().unwrap_or(trimmed);
    without_zone
        .parse::<IpAddr>()
        .is_ok_and(is_link_local_metadata_ip)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetShieldMode {
    #[default]
    Off,
    MalwareOnly,
    AdsTrackersMalware,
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
                let enc = crate::helpers::dpapi_encrypt(s.as_bytes())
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
                match crate::helpers::dpapi_decrypt(enc) {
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
                    if !existed {
                        meta.secure_core_entry = sc;
                    } else if sc {
                        meta.secure_core_entry = true;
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
            // Migrate legacy configs that only carry the old localhost presets.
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
            .filter(|id| !id.is_empty() && (self.servers.is_empty() || self.servers.iter().any(|s| s.id == *id)))
            .map(ToString::to_string);

        self.server_meta
            .retain(|id, _| self.servers.iter().any(|s| &s.id == id));
        let builtin_meta = default_server_meta();
        for srv in &self.servers {
            self.server_meta.entry(srv.id.clone()).or_insert_with(|| {
                builtin_meta.get(&srv.id).cloned().unwrap_or_else(|| VpnServerMeta {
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryCandidate {
    pub id: String,
    pub name: String,
    pub country: String,
    pub country_code: String,
    pub city: String,
    pub protocol: VpnProtocol,
    pub host: String,
    pub port: u16,
    pub secure_core_entry: bool,
}

const NO_LATENCY: u64 = u64::MAX;
const PUB_UNREACHABLE_COOLDOWN: Duration = Duration::from_secs(20);
const IDLE_RELAY_TIMEOUT: Duration = Duration::from_secs(300);

struct CachedDnsEntry {
    addrs: Vec<IpAddr>,
    expires_at: Instant,
}

#[derive(Default)]
struct DohResolver {
    cache: Mutex<HashMap<(String, String), CachedDnsEntry>>,
}

impl DohResolver {
    fn resolve(
        &self,
        host: &str,
        provider: DohProvider,
        custom_url: Option<&str>,
    ) -> Result<Vec<IpAddr>, String> {
        let Some(url) = provider.resolve_url(custom_url) else {
            return Err("No valid DoH endpoint URL configured".to_string());
        };
        let key = (host.to_ascii_lowercase(), url.to_string());
        if let Ok(guard) = self.cache.lock() {
            if let Some(entry) = guard.get(&key) {
                if Instant::now() < entry.expires_at {
                    if entry.addrs.is_empty() {
                        return Err("DNS NXDOMAIN (cached)".to_string());
                    }
                    return Ok(entry.addrs.clone());
                }
            }
        }

        let mut addrs = Vec::new();
        let mut min_ttl = 3600u32;
        let mut last_err = None;

        // Query IPv4 (A) first; only query AAAA if no IPv4 records are returned.
        for qtype in [1u16, 28u16] {
            if qtype == 28 && !addrs.is_empty() {
                break;
            }
            let res = query_doh_record(url, host, qtype).or_else(|e| {
                if e != "NXDOMAIN"
                    && provider == DohProvider::Cloudflare
                    && url != "https://1.0.0.1/dns-query"
                {
                    query_doh_record("https://1.0.0.1/dns-query", host, qtype).or(Err(e))
                } else {
                    Err(e)
                }
            });
            match res {
                Ok((ips, ttl)) => {
                    let mut routable: Vec<IpAddr> =
                        ips.into_iter().filter(|ip| !ip.is_unspecified()).collect();
                    if !routable.is_empty() {
                        min_ttl = min_ttl.min(ttl);
                        addrs.append(&mut routable);
                    }
                }
                Err(e) => {
                    if e == "NXDOMAIN" {
                        self.insert_cached(
                            key.clone(),
                            Vec::new(),
                            Instant::now() + Duration::from_secs(30),
                        );
                        last_err = Some(e);
                        break;
                    }
                    last_err = Some(e);
                }
            }
        }

        if addrs.is_empty() {
            return Err(last_err.unwrap_or_else(|| format!("DoH returned no records for {host}")));
        }

        let ttl_secs = u64::from(min_ttl.clamp(30, 3600));
        self.insert_cached(
            key,
            addrs.clone(),
            Instant::now() + Duration::from_secs(ttl_secs),
        );
        Ok(addrs)
    }

    fn insert_cached(&self, key: (String, String), addrs: Vec<IpAddr>, expires_at: Instant) {
        if let Ok(mut guard) = self.cache.lock() {
            if guard.len() >= 1024 {
                let now = Instant::now();
                guard.retain(|_, v| v.expires_at > now);
                if guard.len() >= 1024 {
                    guard.clear();
                }
            }
            guard.insert(key, CachedDnsEntry { addrs, expires_at });
        }
    }
}

mod discovery;
mod doh;
use doh::*;
pub use discovery::parse_public_region_proxies;
pub use doh::to_wide_null;

trait TunnelStream: Read + Write + Send {
    fn raw_socket(&self) -> u64;
    fn set_nonblocking(&self, nb: bool) -> IoResult<()>;
    fn set_io_timeouts(&self, timeout: Option<Duration>) -> IoResult<()>;
    fn has_buffered_read(&self) -> bool;
    fn has_pending_write(&self) -> bool;
    fn shutdown_write(&mut self) -> IoResult<()>;
}

impl TunnelStream for TcpStream {
    fn raw_socket(&self) -> u64 {
        self.as_raw_socket()
    }
    fn set_nonblocking(&self, nb: bool) -> IoResult<()> {
        TcpStream::set_nonblocking(self, nb)
    }
    fn set_io_timeouts(&self, timeout: Option<Duration>) -> IoResult<()> {
        self.set_read_timeout(timeout)?;
        self.set_write_timeout(timeout)
    }
    fn has_buffered_read(&self) -> bool {
        false
    }
    fn has_pending_write(&self) -> bool {
        false
    }
    fn shutdown_write(&mut self) -> IoResult<()> {
        self.shutdown(Shutdown::Write)
    }
}

fn should_dpi_split_payload(buf: &[u8]) -> bool {
    if buf.len() < 6 {
        return false;
    }
    // TLS ClientHello: Handshake (0x16), LegacyVersion 0x03xx, HandshakeType=ClientHello (0x01)
    if buf[0] == 0x16 && buf[1] == 0x03 && buf[5] == 0x01 {
        return true;
    }
    // Plain HTTP/1.x request lines inspected by ISP DPI via the Host header
    matches!(
        &buf[..4],
        b"GET " | b"HEAD" | b"POST" | b"PUT " | b"DELE" | b"OPTI" | b"PATC"
    )
}

/// Splits the first TLS ClientHello / HTTP request into two TCP segments (2 bytes + rest)
/// with TCP_NODELAY so ISP SNI/Host DPI cannot match blocked hostnames in packet #1.
struct DpiSplitStream {
    inner: TcpStream,
    split_done: bool,
}

impl DpiSplitStream {
    fn new(inner: TcpStream) -> Self {
        let is_loopback = inner
            .peer_addr()
            .map(|a| a.ip().is_loopback())
            .unwrap_or(false);
        Self {
            inner,
            split_done: is_loopback,
        }
    }

    #[cfg(test)]
    fn new_force_split(inner: TcpStream) -> Self {
        Self {
            inner,
            split_done: false,
        }
    }
}

impl Read for DpiSplitStream {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        self.inner.read(buf)
    }
}

impl Write for DpiSplitStream {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        if !self.split_done {
            if should_dpi_split_payload(buf) {
                let _ = self.inner.set_nodelay(true);
                let n = self.inner.write(&buf[..2])?;
                if n > 0 {
                    self.split_done = true;
                    std::thread::yield_now();
                }
                return Ok(n);
            }
            self.split_done = true;
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> IoResult<()> {
        self.inner.flush()
    }
}

impl TunnelStream for DpiSplitStream {
    fn raw_socket(&self) -> u64 {
        self.inner.as_raw_socket()
    }
    fn set_nonblocking(&self, nb: bool) -> IoResult<()> {
        self.inner.set_nonblocking(nb)
    }
    fn set_io_timeouts(&self, timeout: Option<Duration>) -> IoResult<()> {
        self.inner.set_read_timeout(timeout)?;
        self.inner.set_write_timeout(timeout)
    }
    fn has_buffered_read(&self) -> bool {
        false
    }
    fn has_pending_write(&self) -> bool {
        false
    }
    fn shutdown_write(&mut self) -> IoResult<()> {
        self.inner.shutdown(Shutdown::Write)
    }
}

struct PrefixedStream<S> {
    inner: S,
    prefix: Vec<u8>,
    pos: usize,
}

impl<S> PrefixedStream<S> {
    fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            pos: 0,
        }
    }
}

impl<S: Read> Read for PrefixedStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.len());
            buf[..n].copy_from_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

impl<S: Write> Write for PrefixedStream<S> {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        self.inner.write(buf)
    }
    fn flush(&mut self) -> IoResult<()> {
        self.inner.flush()
    }
}

impl<S: TunnelStream> TunnelStream for PrefixedStream<S> {
    fn raw_socket(&self) -> u64 {
        self.inner.raw_socket()
    }
    fn set_nonblocking(&self, nb: bool) -> IoResult<()> {
        self.inner.set_nonblocking(nb)
    }
    fn set_io_timeouts(&self, timeout: Option<Duration>) -> IoResult<()> {
        self.inner.set_io_timeouts(timeout)
    }
    fn has_buffered_read(&self) -> bool {
        self.pos < self.prefix.len() || self.inner.has_buffered_read()
    }
    fn has_pending_write(&self) -> bool {
        self.inner.has_pending_write()
    }
    fn shutdown_write(&mut self) -> IoResult<()> {
        self.inner.shutdown_write()
    }
}

impl TunnelStream for Box<dyn TunnelStream> {
    fn raw_socket(&self) -> u64 {
        (**self).raw_socket()
    }
    fn set_nonblocking(&self, nb: bool) -> IoResult<()> {
        (**self).set_nonblocking(nb)
    }
    fn set_io_timeouts(&self, timeout: Option<Duration>) -> IoResult<()> {
        (**self).set_io_timeouts(timeout)
    }
    fn has_buffered_read(&self) -> bool {
        (**self).has_buffered_read()
    }
    fn has_pending_write(&self) -> bool {
        (**self).has_pending_write()
    }
    fn shutdown_write(&mut self) -> IoResult<()> {
        (**self).shutdown_write()
    }
}

struct SchannelStream<S: TunnelStream> {
    inner: S,
    cred: SecHandle,
    ctx: SecHandle,
    has_ctx: bool,
    sizes: SecPkgContext_StreamSizes,
    target_w: Vec<u16>,
    enc_in: Vec<u8>,
    dec_in: Vec<u8>,
    dec_pos: usize,
    enc_out: Vec<u8>,
    enc_out_pos: usize,
    eof: bool,
}

impl<S: TunnelStream> Drop for SchannelStream<S> {
    fn drop(&mut self) {
        if self.has_ctx {
            // SAFETY: `self.ctx` was initialized by `InitializeSecurityContextW`.
            let _ = unsafe { DeleteSecurityContext(&self.ctx) };
        }
        // SAFETY: `self.cred` was acquired by `AcquireCredentialsHandleW`.
        let _ = unsafe { FreeCredentialsHandle(&self.cred) };
    }
}

impl<S: TunnelStream> SchannelStream<S> {
    #[cfg(test)]
    fn connect(inner: S, host: &str) -> Result<Self, String> {
        Self::connect_with_timeout(inner, host, Duration::from_secs(6))
    }

    fn connect_with_timeout(inner: S, host: &str, timeout: Duration) -> Result<Self, String> {
        if host.chars().any(|c| c.is_control()) {
            return Err("SChannel target host is invalid".to_string());
        }
        let clean_host = host
            .trim()
            .trim_matches(['[', ']'])
            .trim_end_matches('.');
        if clean_host.is_empty() {
            return Err("SChannel target host cannot be empty".to_string());
        }
        const SP_PROT_TLS1_2_CLIENT: u32 = 0x0000_0800;
        const SP_PROT_TLS1_3_CLIENT: u32 = 0x0000_2000;
        let cred_data = SCHANNEL_CRED {
            dwVersion: SCHANNEL_CRED_VERSION,
            grbitEnabledProtocols: SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT,
            dwFlags: SCH_CRED_NO_DEFAULT_CREDS
                | SCH_CRED_AUTO_CRED_VALIDATION
                | SCH_CRED_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
                | SCH_USE_STRONG_CRYPTO,
            ..Default::default()
        };
        let mut cred = SecHandle::default();
        // SAFETY: `cred_data` and `cred` are valid stack structs for the call duration.
        unsafe {
            AcquireCredentialsHandleW(
                PCWSTR::null(),
                UNISP_NAME_W,
                SECPKG_CRED_OUTBOUND,
                None,
                Some((&cred_data as *const SCHANNEL_CRED).cast()),
                None,
                None,
                &mut cred,
                None,
            )
        }
        .map_err(|e| format!("SChannel AcquireCredentialsHandleW failed: {e}"))?;

        let mut stream = Self {
            inner,
            cred,
            ctx: SecHandle::default(),
            has_ctx: false,
            sizes: SecPkgContext_StreamSizes::default(),
            target_w: to_wide_null(clean_host),
            enc_in: Vec::with_capacity(16384),
            dec_in: Vec::with_capacity(16384),
            dec_pos: 0,
            enc_out: Vec::new(),
            enc_out_pos: 0,
            eof: false,
        };
        stream.run_handshake_with_timeout(true, timeout)?;
        // SAFETY: Handshake completed so `stream.ctx` is valid.
        unsafe {
            QueryContextAttributesW(
                &stream.ctx,
                SECPKG_ATTR_STREAM_SIZES,
                (&mut stream.sizes as *mut SecPkgContext_StreamSizes).cast(),
            )
        }
        .map_err(|e| format!("SChannel QueryContextAttributesW failed: {e}"))?;
        if !stream.enc_in.is_empty() {
            stream
                .decrypt_from_enc_in()
                .map_err(|e| format!("SChannel post-handshake decrypt failed: {e}"))?;
        }
        Ok(stream)
    }

    fn wait_socket_ready(&self, writable: bool, deadline: Instant) -> IoResult<()> {
        let now = Instant::now();
        if now >= deadline {
            return Err(Error::new(ErrorKind::TimedOut, "TLS renegotiate timed out"));
        }
        let rem_ms = deadline.duration_since(now).as_millis().clamp(1, 5000) as i32;
        let sock = SOCKET(self.inner.raw_socket() as usize);
        let events = if writable { POLLWRNORM } else { POLLRDNORM };
        let mut pfd = WSAPOLLFD {
            fd: sock,
            events,
            revents: windows::Win32::Networking::WinSock::WSAPOLL_EVENT_FLAGS(0),
        };
        // SAFETY: `pfd` is a valid stack `WSAPOLLFD` with an open socket handle.
        let res = unsafe { WSAPoll(&mut pfd, 1, rem_ms) };
        if res < 0 {
            return Err(Error::last_os_error());
        }
        if res == 0 {
            return Err(Error::new(ErrorKind::TimedOut, "TLS renegotiate timed out"));
        }
        Ok(())
    }

    fn flush_enc_out_for_handshake(
        &mut self,
        nonblocking_mode: bool,
        deadline: Instant,
    ) -> IoResult<()> {
        while self.enc_out_pos < self.enc_out.len() {
            match self.inner.write(&self.enc_out[self.enc_out_pos..]) {
                Ok(0) => return Err(Error::new(ErrorKind::WriteZero, "TLS handshake flush zero")),
                Ok(n) => self.enc_out_pos += n,
                Err(e) if nonblocking_mode && e.kind() == ErrorKind::WouldBlock => {
                    self.wait_socket_ready(true, deadline)?;
                }
                Err(e) => return Err(e),
            }
        }
        self.enc_out.clear();
        self.enc_out_pos = 0;
        loop {
            match self.inner.flush() {
                Ok(()) => return Ok(()),
                Err(e) if nonblocking_mode && e.kind() == ErrorKind::WouldBlock => {
                    self.wait_socket_ready(true, deadline)?;
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn write_all_for_handshake(
        &mut self,
        mut data: &[u8],
        nonblocking_mode: bool,
        deadline: Instant,
    ) -> IoResult<()> {
        while !data.is_empty() {
            match self.inner.write(data) {
                Ok(0) => return Err(Error::new(ErrorKind::WriteZero, "TLS handshake write zero")),
                Ok(n) => data = &data[n..],
                Err(e) if nonblocking_mode && e.kind() == ErrorKind::WouldBlock => {
                    self.wait_socket_ready(true, deadline)?;
                }
                Err(e) => return Err(e),
            }
        }
        loop {
            match self.inner.flush() {
                Ok(()) => return Ok(()),
                Err(e) if nonblocking_mode && e.kind() == ErrorKind::WouldBlock => {
                    self.wait_socket_ready(true, deadline)?;
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn read_for_handshake(
        &mut self,
        buf: &mut [u8],
        nonblocking_mode: bool,
        deadline: Instant,
    ) -> IoResult<usize> {
        loop {
            match self.inner.read(buf) {
                Ok(n) => return Ok(n),
                Err(e) if nonblocking_mode && e.kind() == ErrorKind::WouldBlock => {
                    self.wait_socket_ready(false, deadline)?;
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn run_handshake(&mut self, initial: bool) -> Result<(), String> {
        self.run_handshake_with_timeout(initial, Duration::from_secs(6))
    }

    fn run_handshake_with_timeout(&mut self, initial: bool, timeout: Duration) -> Result<(), String> {
        let req_flags = ISC_REQ_SEQUENCE_DETECT
            | ISC_REQ_REPLAY_DETECT
            | ISC_REQ_CONFIDENTIALITY
            | ISC_REQ_ALLOCATE_MEMORY
            | ISC_REQ_STREAM;
        let mut first = true;
        let nonblocking_mode = !initial;
        let deadline = Instant::now() + timeout.max(Duration::from_millis(50));
        if !initial {
            self.flush_enc_out_for_handshake(nonblocking_mode, deadline)
                .map_err(|e| format!("TLS renegotiate flush failed: {e}"))?;
        }
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err("TLS handshake timed out".to_string());
            }
            if !nonblocking_mode {
                let remaining = deadline.saturating_duration_since(now).max(Duration::from_millis(1));
                let _ = self.inner.set_io_timeouts(Some(remaining));
            }
            let enc_in_len = u32::try_from(self.enc_in.len())
                .map_err(|_| "TLS handshake buffer overflow".to_string())?;
            let mut in_bufs = [
                SecBuffer {
                    cbBuffer: enc_in_len,
                    BufferType: SECBUFFER_TOKEN,
                    pvBuffer: if self.enc_in.is_empty() {
                        std::ptr::null_mut()
                    } else {
                        self.enc_in.as_mut_ptr().cast()
                    },
                },
                SecBuffer {
                    cbBuffer: 0,
                    BufferType: SECBUFFER_EMPTY,
                    pvBuffer: std::ptr::null_mut(),
                },
            ];
            let in_desc = SecBufferDesc {
                ulVersion: SECBUFFER_VERSION,
                cBuffers: 2,
                pBuffers: in_bufs.as_mut_ptr(),
            };
            let mut out_bufs = [SecBuffer {
                cbBuffer: 0,
                BufferType: SECBUFFER_TOKEN,
                pvBuffer: std::ptr::null_mut(),
            }];
            let mut out_desc = SecBufferDesc {
                ulVersion: SECBUFFER_VERSION,
                cBuffers: 1,
                pBuffers: out_bufs.as_mut_ptr(),
            };
            let mut out_attr: u32 = 0;

            let input_opt = if first && self.enc_in.is_empty() {
                None
            } else {
                Some(&in_desc as *const SecBufferDesc)
            };
            let ctx_opt = if self.has_ctx {
                Some(&self.ctx as *const SecHandle)
            } else {
                None
            };
            let new_ctx_opt = if self.has_ctx {
                None
            } else {
                Some(&mut self.ctx as *mut SecHandle)
            };

            // SAFETY: Pointers refer to valid stack/Vec buffers for the duration of this call.
            let hr = unsafe {
                InitializeSecurityContextW(
                    Some(&self.cred),
                    ctx_opt,
                    Some(self.target_w.as_ptr()),
                    req_flags,
                    0,
                    SECURITY_NATIVE_DREP,
                    input_opt,
                    0,
                    new_ctx_opt,
                    Some(&mut out_desc),
                    &mut out_attr,
                    None,
                )
            };
            if !self.has_ctx && (hr == SEC_E_OK || hr == SEC_I_CONTINUE_NEEDED) {
                self.has_ctx = true;
            }
            first = false;

            let sent_token = out_bufs[0].cbBuffer > 0 && !out_bufs[0].pvBuffer.is_null();
            if sent_token {
                // SAFETY: SChannel allocated `out_bufs[0]` of size `cbBuffer`.
                let token = unsafe {
                    std::slice::from_raw_parts(
                        out_bufs[0].pvBuffer as *const u8,
                        out_bufs[0].cbBuffer as usize,
                    )
                };
                let write_res = self.write_all_for_handshake(token, nonblocking_mode, deadline);
                // SAFETY: Token buffer was allocated by SChannel via `ISC_REQ_ALLOCATE_MEMORY`.
                let _ = unsafe { FreeContextBuffer(out_bufs[0].pvBuffer) };
                write_res.map_err(|e| format!("TLS handshake write failed: {e}"))?;
            }

            if hr == SEC_E_OK {
                if in_bufs[1].BufferType == SECBUFFER_EXTRA && in_bufs[1].cbBuffer > 0 {
                    let extra = (in_bufs[1].cbBuffer as usize).min(self.enc_in.len());
                    let keep_from = self.enc_in.len().saturating_sub(extra);
                    self.enc_in.drain(..keep_from);
                } else {
                    self.enc_in.clear();
                }
                if initial {
                    let _ = self.inner.set_io_timeouts(Some(timeout));
                }
                return Ok(());
            } else if hr == SEC_I_CONTINUE_NEEDED {
                let prev_len = self.enc_in.len();
                if in_bufs[1].BufferType == SECBUFFER_EXTRA && in_bufs[1].cbBuffer > 0 {
                    let extra = (in_bufs[1].cbBuffer as usize).min(self.enc_in.len());
                    let keep_from = self.enc_in.len().saturating_sub(extra);
                    self.enc_in.drain(..keep_from);
                } else {
                    self.enc_in.clear();
                }
                let made_progress = sent_token || self.enc_in.len() < prev_len;
                if self.enc_in.is_empty() || !made_progress {
                    let mut tmp = [0u8; 8192];
                    let n = self
                        .read_for_handshake(&mut tmp, nonblocking_mode, deadline)
                        .map_err(|e| format!("TLS handshake read failed: {e}"))?;
                    if n == 0 {
                        return Err("TLS peer closed during handshake".to_string());
                    }
                    if self.enc_in.len().saturating_add(n) > 512 * 1024 {
                        return Err("TLS handshake buffer exceeded limit".to_string());
                    }
                    self.enc_in.extend_from_slice(&tmp[..n]);
                }
            } else if hr == SEC_E_INCOMPLETE_MESSAGE {
                let mut tmp = [0u8; 8192];
                let n = self
                    .read_for_handshake(&mut tmp, nonblocking_mode, deadline)
                    .map_err(|e| format!("TLS handshake read failed: {e}"))?;
                if n == 0 {
                    return Err("TLS peer closed with incomplete handshake".to_string());
                }
                if self.enc_in.len().saturating_add(n) > 512 * 1024 {
                    return Err("TLS handshake buffer exceeded limit".to_string());
                }
                self.enc_in.extend_from_slice(&tmp[..n]);
            } else {
                return Err(format!("SChannel TLS handshake failed (HRESULT 0x{:08X})", hr.0 as u32));
            }
        }
    }

    fn flush_encrypted_out(&mut self) -> IoResult<()> {
        while self.enc_out_pos < self.enc_out.len() {
            let n = self.inner.write(&self.enc_out[self.enc_out_pos..])?;
            if n == 0 {
                return Err(Error::new(ErrorKind::WriteZero, "TLS inner write zero"));
            }
            self.enc_out_pos += n;
        }
        self.enc_out.clear();
        self.enc_out_pos = 0;
        Ok(())
    }

    fn decrypt_from_enc_in(&mut self) -> IoResult<bool> {
        let mut any_produced = false;
        loop {
            if self.enc_in.is_empty() {
                return Ok(any_produced);
            }
            let enc_in_len = u32::try_from(self.enc_in.len())
                .map_err(|_| Error::new(ErrorKind::InvalidData, "TLS record buffer overflow"))?;
            let mut bufs = [
                SecBuffer {
                    cbBuffer: enc_in_len,
                    BufferType: SECBUFFER_DATA,
                    pvBuffer: self.enc_in.as_mut_ptr().cast(),
                },
                SecBuffer {
                    cbBuffer: 0,
                    BufferType: SECBUFFER_EMPTY,
                    pvBuffer: std::ptr::null_mut(),
                },
                SecBuffer {
                    cbBuffer: 0,
                    BufferType: SECBUFFER_EMPTY,
                    pvBuffer: std::ptr::null_mut(),
                },
                SecBuffer {
                    cbBuffer: 0,
                    BufferType: SECBUFFER_EMPTY,
                    pvBuffer: std::ptr::null_mut(),
                },
            ];
            let desc = SecBufferDesc {
                ulVersion: SECBUFFER_VERSION,
                cBuffers: 4,
                pBuffers: bufs.as_mut_ptr(),
            };
            let enc_start = self.enc_in.as_ptr() as usize;
            let enc_end = enc_start.saturating_add(self.enc_in.len());
            // SAFETY: `self.ctx` is valid and `bufs` points into `self.enc_in`.
            let hr = unsafe { DecryptMessage(&self.ctx, &desc, 0, None) };
            if hr == SEC_E_OK {
                let mut extra_len = 0usize;
                for b in &bufs {
                    if b.BufferType == SECBUFFER_DATA && b.cbBuffer > 0 && !b.pvBuffer.is_null() {
                        let ptr_addr = b.pvBuffer as usize;
                        let data_len = b.cbBuffer as usize;
                        if ptr_addr < enc_start || ptr_addr.saturating_add(data_len) > enc_end {
                            return Err(Error::new(
                                ErrorKind::InvalidData,
                                "SChannel returned out-of-bounds plaintext buffer",
                            ));
                        }
                        // SAFETY: Validated `pvBuffer..pvBuffer+cbBuffer` lies within `self.enc_in`.
                        let plain = unsafe {
                            std::slice::from_raw_parts(b.pvBuffer as *const u8, data_len)
                        };
                        if self.dec_pos == self.dec_in.len() {
                            self.dec_in.clear();
                            self.dec_pos = 0;
                        }
                        self.dec_in.extend_from_slice(plain);
                        any_produced = true;
                    } else if b.BufferType == SECBUFFER_EXTRA {
                        extra_len = b.cbBuffer as usize;
                    }
                }
                if extra_len > 0 && extra_len < self.enc_in.len() {
                    let keep_from = self.enc_in.len() - extra_len;
                    self.enc_in.drain(..keep_from);
                } else if extra_len == 0 {
                    self.enc_in.clear();
                } else {
                    return Ok(any_produced);
                }
            } else if hr == SEC_E_INCOMPLETE_MESSAGE {
                return Ok(any_produced);
            } else if hr == SEC_I_CONTEXT_EXPIRED {
                self.enc_in.clear();
                self.eof = true;
                return Ok(any_produced);
            } else if hr == SEC_I_RENEGOTIATE {
                let extra_len = bufs
                    .iter()
                    .find(|b| b.BufferType == SECBUFFER_EXTRA)
                    .map(|b| b.cbBuffer as usize)
                    .unwrap_or(0);
                if extra_len > 0 && extra_len <= self.enc_in.len() {
                    let keep_from = self.enc_in.len() - extra_len;
                    self.enc_in.drain(..keep_from);
                } else {
                    self.enc_in.clear();
                }
                self.run_handshake(false)
                    .map_err(|e| Error::other(format!("TLS renegotiate failed: {e}")))?;
                // SAFETY: Renegotiated `self.ctx` is valid; refresh stream sizes for new cipher.
                unsafe {
                    QueryContextAttributesW(
                        &self.ctx,
                        SECPKG_ATTR_STREAM_SIZES,
                        (&mut self.sizes as *mut SecPkgContext_StreamSizes).cast(),
                    )
                }
                .map_err(|e| Error::other(format!("SChannel QueryContextAttributesW failed: {e}")))?;
            } else {
                return Err(Error::other(format!(
                    "SChannel DecryptMessage failed (0x{:08X})",
                    hr.0 as u32
                )));
            }
        }
    }
}

impl<S: TunnelStream> Read for SchannelStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if self.dec_pos < self.dec_in.len() {
            let n = (self.dec_in.len() - self.dec_pos).min(buf.len());
            buf[..n].copy_from_slice(&self.dec_in[self.dec_pos..self.dec_pos + n]);
            self.dec_pos += n;
            return Ok(n);
        }
        if self.eof {
            return Ok(0);
        }
        if self.decrypt_from_enc_in()? {
            let n = (self.dec_in.len() - self.dec_pos).min(buf.len());
            buf[..n].copy_from_slice(&self.dec_in[self.dec_pos..self.dec_pos + n]);
            self.dec_pos += n;
            return Ok(n);
        }
        if self.eof {
            return Ok(0);
        }
        loop {
            let mut tmp = [0u8; 16384];
            let n = self.inner.read(&mut tmp)?;
            if n == 0 {
                self.eof = true;
                if !self.enc_in.is_empty() {
                    return Err(Error::new(
                        ErrorKind::UnexpectedEof,
                        "TLS peer closed with truncated record",
                    ));
                }
                return Ok(0);
            }
            if self.enc_in.len().saturating_add(n) > 512 * 1024 {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "TLS record buffer exceeded limit",
                ));
            }
            self.enc_in.extend_from_slice(&tmp[..n]);
            if self.decrypt_from_enc_in()? {
                let out_n = (self.dec_in.len() - self.dec_pos).min(buf.len());
                buf[..out_n].copy_from_slice(&self.dec_in[self.dec_pos..self.dec_pos + out_n]);
                self.dec_pos += out_n;
                return Ok(out_n);
            }
            if self.eof {
                return Ok(0);
            }
        }
    }
}

impl<S: TunnelStream> Write for SchannelStream<S> {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        self.flush_encrypted_out()?;
        if buf.is_empty() {
            return Ok(0);
        }
        let max_msg = (self.sizes.cbMaximumMessage as usize).clamp(1024, 16384);
        let plain_len = buf.len().min(max_msg);
        let hdr = self.sizes.cbHeader as usize;
        let trl = self.sizes.cbTrailer as usize;
        let alloc_len = hdr
            .checked_add(plain_len)
            .and_then(|v| v.checked_add(trl))
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "TLS record size overflow"))?;
        let hdr_u32 = u32::try_from(hdr)
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "TLS header size overflow"))?;
        let plain_u32 = u32::try_from(plain_len)
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "TLS payload size overflow"))?;
        let trl_u32 = u32::try_from(trl)
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "TLS trailer size overflow"))?;
        self.enc_out.resize(alloc_len, 0);
        self.enc_out[hdr..hdr + plain_len].copy_from_slice(&buf[..plain_len]);

        let mut bufs = [
            SecBuffer {
                cbBuffer: hdr_u32,
                BufferType: SECBUFFER_STREAM_HEADER,
                pvBuffer: self.enc_out.as_mut_ptr().cast(),
            },
            SecBuffer {
                cbBuffer: plain_u32,
                BufferType: SECBUFFER_DATA,
                pvBuffer: self.enc_out[hdr..].as_mut_ptr().cast(),
            },
            SecBuffer {
                cbBuffer: trl_u32,
                BufferType: SECBUFFER_STREAM_TRAILER,
                pvBuffer: self.enc_out[hdr + plain_len..].as_mut_ptr().cast(),
            },
        ];
        let desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 3,
            pBuffers: bufs.as_mut_ptr(),
        };
        // SAFETY: `self.ctx` is valid and `bufs` point into disjoint slices of `self.enc_out`.
        let hr = unsafe { EncryptMessage(&self.ctx, 0, &desc, 0) };
        if hr != SEC_E_OK {
            self.enc_out.clear();
            return Err(Error::other(format!(
                "SChannel EncryptMessage failed (0x{:08X})",
                hr.0 as u32
            )));
        }
        let total = (bufs[0].cbBuffer as usize)
            .saturating_add(bufs[1].cbBuffer as usize)
            .saturating_add(bufs[2].cbBuffer as usize);
        if total > self.enc_out.len() {
            self.enc_out.clear();
            return Err(Error::new(
                ErrorKind::InvalidData,
                "SChannel EncryptMessage exceeded output buffer",
            ));
        }
        self.enc_out.truncate(total);
        self.enc_out_pos = 0;
        match self.flush_encrypted_out() {
            Ok(()) => Ok(plain_len),
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(plain_len),
            Err(e) => Err(e),
        }
    }

    fn flush(&mut self) -> IoResult<()> {
        self.flush_encrypted_out()?;
        self.inner.flush()
    }
}

impl<S: TunnelStream> TunnelStream for SchannelStream<S> {
    fn raw_socket(&self) -> u64 {
        self.inner.raw_socket()
    }
    fn set_nonblocking(&self, nb: bool) -> IoResult<()> {
        self.inner.set_nonblocking(nb)
    }
    fn set_io_timeouts(&self, timeout: Option<Duration>) -> IoResult<()> {
        self.inner.set_io_timeouts(timeout)
    }
    fn has_buffered_read(&self) -> bool {
        self.eof || self.dec_pos < self.dec_in.len() || self.inner.has_buffered_read()
    }
    fn has_pending_write(&self) -> bool {
        self.enc_out_pos < self.enc_out.len() || self.inner.has_pending_write()
    }
    fn shutdown_write(&mut self) -> IoResult<()> {
        let _ = self.flush_enc_out_for_handshake(true, Instant::now() + Duration::from_millis(250));
        self.inner.shutdown_write()
    }
}

type StateChangeCallback = Arc<dyn Fn() + Send + Sync>;

struct VpnRuntime {
    config: RwLock<Arc<VpnConfig>>,
    doh: DohResolver,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    blocked_conns: AtomicU64,
    netshield_ads_blocked: AtomicU64,
    netshield_trackers_blocked: AtomicU64,
    netshield_malware_blocked: AtomicU64,
    last_latency_ms: AtomicU64,
    fallback_active: AtomicBool,
    shutdown: AtomicBool,
    consecutive_failures: AtomicU32,
    last_success_ms: AtomicU64,
    ever_connected: AtomicBool,
    local_port: AtomicU16,
    active_conns: std::sync::atomic::AtomicUsize,
    last_error: Mutex<Option<String>>,
    server_metrics: RwLock<BTreeMap<String, VpnServerMetrics>>,
    pub_unreachable_until: RwLock<HashMap<String, Instant>>,
    route_telemetry: RwLock<RouteTelemetry>,
    detected_protocols: RwLock<HashMap<(String, String, u16), VpnProtocol>>,
    netshield_checker: RwLock<Option<NetShieldChecker>>,
    on_state_change: RwLock<Option<StateChangeCallback>>,
    last_notify_ms: AtomicU64,
    startup_opt_gate: (Mutex<bool>, Condvar),
    config_epoch: AtomicU64,
    tunnel_epoch: AtomicU64,
    proxy_username: String,
    proxy_password: String,
    proxy_realm: String,
    expected_proxy_auth: String,
    require_local_auth: bool,
    block_local_network: AtomicBool,
    allowed_local_network_hosts: RwLock<std::collections::HashSet<String>>,
    #[cfg(not(test))]
    last_auto_region_sync: Mutex<Option<Instant>>,
}

fn generate_random_hex_token(num_bytes: usize) -> IoResult<String> {
    let mut buf = vec![0u8; num_bytes];
    #[cfg(windows)]
    {
        use windows::Win32::Security::Cryptography::{
            BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        };
        unsafe { BCryptGenRandom(None, &mut buf, BCRYPT_USE_SYSTEM_PREFERRED_RNG) }
            .ok()
            .map_err(|e| Error::other(format!("OS CSPRNG (BCryptGenRandom) failed: {e}")))?;
    }
    #[cfg(not(windows))]
    {
        use std::io::Read as _;
        let mut f = std::fs::File::open("/dev/urandom")
            .map_err(|e| Error::other(format!("OS CSPRNG (/dev/urandom) failed: {e}")))?;
        f.read_exact(&mut buf)
            .map_err(|e| Error::other(format!("OS CSPRNG read failed: {e}")))?;
    }
    let mut out = String::with_capacity(num_bytes * 2);
    for b in buf {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_proxy_authorization(head_str: &str) -> Option<&str> {
    for line in head_str.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("proxy-authorization") {
                return Some(val.trim());
            }
        }
    }
    None
}

impl VpnRuntime {
    fn try_new(mut initial: VpnConfig) -> IoResult<Self> {
        initial.normalize();
        let gate_ready = !(initial.enabled && initial.auto_optimize_route);
        let initial_metrics = build_initial_metrics(&initial);
        let proxy_username = "tpt".to_string();
        let proxy_password = generate_random_hex_token(24)?;
        let proxy_realm = format!("TPT-Local-Proxy-{}", generate_random_hex_token(8)?);
        let expected_proxy_auth = format!(
            "Basic {}",
            crate::helpers::b64_encode(format!("{proxy_username}:{proxy_password}").as_bytes())
        );
        Ok(Self {
            config: RwLock::new(Arc::new(initial)),
            doh: DohResolver::default(),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            blocked_conns: AtomicU64::new(0),
            netshield_ads_blocked: AtomicU64::new(0),
            netshield_trackers_blocked: AtomicU64::new(0),
            netshield_malware_blocked: AtomicU64::new(0),
            last_latency_ms: AtomicU64::new(NO_LATENCY),
            fallback_active: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
            consecutive_failures: AtomicU32::new(0),
            last_success_ms: AtomicU64::new(0),
            ever_connected: AtomicBool::new(false),
            local_port: AtomicU16::new(0),
            active_conns: std::sync::atomic::AtomicUsize::new(0),
            last_error: Mutex::new(None),
            server_metrics: RwLock::new(initial_metrics),
            pub_unreachable_until: RwLock::new(HashMap::new()),
            route_telemetry: RwLock::new(RouteTelemetry::default()),
            detected_protocols: RwLock::new(HashMap::new()),
            netshield_checker: RwLock::new(None),
            on_state_change: RwLock::new(None),
            last_notify_ms: AtomicU64::new(0),
            startup_opt_gate: (Mutex::new(gate_ready), Condvar::new()),
            config_epoch: AtomicU64::new(0),
            tunnel_epoch: AtomicU64::new(0),
            proxy_username,
            proxy_password,
            proxy_realm,
            expected_proxy_auth,
            require_local_auth: true,
            block_local_network: AtomicBool::new(true),
            allowed_local_network_hosts: RwLock::new(std::collections::HashSet::new()),
            #[cfg(not(test))]
            last_auto_region_sync: Mutex::new(None),
        })
    }

    fn mark_pub_unreachable(&self, server_id: &str) {
        if let Ok(mut mguard) = self.server_metrics.write() {
            if let Some(m) = mguard.get_mut(server_id) {
                m.reachable = false;
                m.loss_pct = 100;
            }
        }
        if let Ok(mut cd) = self.pub_unreachable_until.write() {
            cd.insert(server_id.to_string(), Instant::now() + PUB_UNREACHABLE_COOLDOWN);
        }
    }

    fn mark_pub_reachable(&self, server_id: &str) {
        if let Ok(mut mguard) = self.server_metrics.write() {
            if let Some(m) = mguard.get_mut(server_id) {
                m.reachable = true;
                m.loss_pct = 0;
            }
        }
        if let Ok(mut cd) = self.pub_unreachable_until.write() {
            cd.remove(server_id);
        }
    }

    fn sync_pub_cooldown_for_metric(&self, server_id: &str, metric: &VpnServerMetrics) {
        if !server_id.starts_with("pub-") {
            return;
        }
        if let Ok(mut cd) = self.pub_unreachable_until.write() {
            if !metric.reachable && metric.loss_pct >= 100 {
                cd.insert(server_id.to_string(), Instant::now() + PUB_UNREACHABLE_COOLDOWN);
            } else if metric.reachable {
                cd.remove(server_id);
            }
        }
    }

    fn sync_pub_cooldowns_from_map(
        &self,
        metrics: &BTreeMap<String, VpnServerMetrics>,
        prune_missing: bool,
    ) {
        let Ok(mut cd) = self.pub_unreachable_until.write() else {
            return;
        };
        let now = Instant::now();
        if prune_missing {
            cd.retain(|id, until| metrics.contains_key(id) && now < *until);
        }
        for (id, m) in metrics {
            if !id.starts_with("pub-") {
                continue;
            }
            if !m.reachable && m.loss_pct >= 100 {
                cd.entry(id.clone()).or_insert(now + PUB_UNREACHABLE_COOLDOWN);
            } else if m.reachable {
                cd.remove(id);
            }
        }
    }

    fn is_pub_unreachable_in_cooldown(
        &self,
        server_id: &str,
        metrics: &VpnServerMetrics,
        now: Instant,
    ) -> bool {
        if metrics.reachable || metrics.loss_pct < 100 {
            return false;
        }
        self.pub_unreachable_until
            .read()
            .ok()
            .and_then(|cd| cd.get(server_id).copied())
            .is_some_and(|until| now < until)
    }

    fn config_arc(&self) -> Arc<VpnConfig> {
        self.config
            .read()
            .map(|c| Arc::clone(&c))
            .unwrap_or_else(|_| Arc::new(VpnConfig::default()))
    }

    fn should_block_rebind_for_host(&self, host: &str, bypassed: bool) -> bool {
        if bypassed || !self.block_local_network.load(Ordering::Acquire) {
            return false;
        }
        let clean = host
            .trim()
            .trim_end_matches('.')
            .trim_matches(['[', ']'])
            .to_ascii_lowercase();
        if let Ok(allowed) = self.allowed_local_network_hosts.read() {
            if allowed.contains(&clean) {
                return false;
            }
        }
        true
    }

    #[cfg(test)]
    fn new(initial: VpnConfig) -> Self {
        Self::try_new(initial).expect("OS CSPRNG available for VpnRuntime")
    }

    fn detected_protocol_key(server: &VpnServer, port: u16) -> (String, String, u16) {
        (
            server.id.clone(),
            server.host.trim().to_ascii_lowercase(),
            port,
        )
    }

    fn get_detected_protocol(&self, server: &VpnServer, port: u16) -> Option<VpnProtocol> {
        self.detected_protocols
            .read()
            .ok()
            .and_then(|g| g.get(&Self::detected_protocol_key(server, port)).copied())
    }

    fn set_detected_protocol(&self, server: &VpnServer, port: u16, proto: VpnProtocol) {
        if let Ok(mut g) = self.detected_protocols.write() {
            if g.len() >= 1024 {
                g.clear();
            }
            g.insert(Self::detected_protocol_key(server, port), proto);
        }
    }

    fn evict_detected_protocol(&self, server: &VpnServer, port: u16) {
        if let Ok(mut g) = self.detected_protocols.write() {
            g.remove(&Self::detected_protocol_key(server, port));
        }
    }

    fn clear_detected_protocols(&self) {
        if let Ok(mut g) = self.detected_protocols.write() {
            g.clear();
        }
    }

    fn set_error(&self, err: Option<String>) {
        if let Ok(mut guard) = self.last_error.lock() {
            *guard = err;
        }
    }

    fn recently_healthy(&self) -> bool {
        let last_ok = self.last_success_ms.load(Ordering::Acquire);
        last_ok > 0 && epoch_ms().saturating_sub(last_ok) < 30_000
    }

    fn record_upstream_success(&self) {
        self.consecutive_failures.store(0, Ordering::Release);
        self.last_success_ms.store(epoch_ms(), Ordering::Release);
        self.ever_connected.store(true, Ordering::Release);
        self.fallback_active.store(false, Ordering::Relaxed);
        let had_err = self
            .last_error
            .lock()
            .map(|mut g| g.take().is_some())
            .unwrap_or(false);
        if had_err {
            self.notify_state_change(true);
        }
    }

    fn record_upstream_kill_switch_failure(&self, msg: String) -> bool {
        let fails = self.consecutive_failures.fetch_add(1, Ordering::AcqRel) + 1;
        if self.recently_healthy() && is_transient_proxy_error(&msg) && fails < 3 {
            return false;
        }
        self.fallback_active.store(false, Ordering::Relaxed);
        self.set_error(Some(msg));
        self.notify_state_change(true);
        true
    }

    fn notify_state_change(&self, immediate: bool) {
        let now = epoch_ms();
        if !immediate {
            let prev = self.last_notify_ms.load(Ordering::Relaxed);
            if now.saturating_sub(prev) < 150 {
                return;
            }
        }
        self.last_notify_ms.store(now, Ordering::Relaxed);
        let cb = self
            .on_state_change
            .read()
            .ok()
            .and_then(|guard| guard.clone());
        if let Some(cb) = cb {
            cb();
        }
    }
}

fn build_initial_metrics(cfg: &VpnConfig) -> BTreeMap<String, VpnServerMetrics> {
    let mut map = BTreeMap::new();
    for srv in &cfg.servers {
        let meta = cfg.server_meta.get(&srv.id);
        map.insert(
            srv.id.clone(),
            VpnServerMetrics {
                country_code: meta
                    .map(|m| m.country_code.clone())
                    .filter(|c| !c.is_empty())
                    .unwrap_or_else(|| srv.country.clone()),
                city: meta.map(|m| m.city.clone()).unwrap_or_default(),
                load_pct: meta.map(|m| m.load_pct).unwrap_or(0),
                latency_ms: None,
                jitter_ms: None,
                loss_pct: 0,
                route_score: None,
                reachable: matches!(
                    effective_protocol(cfg, srv),
                    VpnProtocol::DirectDoh
                ),
                secure_core_entry: meta.map(|m| m.secure_core_entry).unwrap_or(false),
                discovered: meta.map(|m| m.discovered).unwrap_or(false),
                alt_ports: meta
                    .map(|m| m.alt_ports.clone())
                    .filter(|p| !p.is_empty())
                    .unwrap_or_else(|| vec![srv.port]),
            },
        );
    }
    map
}

fn open_startup_opt_gate(runtime: &VpnRuntime) {
    let (lock, cvar) = &runtime.startup_opt_gate;
    if let Ok(mut done) = lock.lock() {
        *done = true;
        cvar.notify_all();
    }
}

struct StartupOptGateGuard(Arc<VpnRuntime>);

impl Drop for StartupOptGateGuard {
    fn drop(&mut self) {
        open_startup_opt_gate(&self.0);
    }
}

fn wait_for_startup_optimize(runtime: &Arc<VpnRuntime>) -> bool {
    let (lock, cvar) = &runtime.startup_opt_gate;
    let deadline = Instant::now() + Duration::from_secs(5);
    let Ok(mut done) = lock.lock() else {
        return false;
    };
    if *done || runtime.shutdown.load(Ordering::Acquire) {
        return false;
    }
    while !*done && !runtime.shutdown.load(Ordering::Acquire) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let Ok((guard, wait_res)) = cvar.wait_timeout(done, deadline.saturating_duration_since(now)) else {
            return true;
        };
        done = guard;
        if wait_res.timed_out() {
            break;
        }
    }
    true
}

fn server_country_code<'a>(cfg: &'a VpnConfig, server: &'a VpnServer) -> &'a str {
    cfg.server_meta
        .get(&server.id)
        .map(|m| m.country_code.as_str())
        .filter(|c| !c.is_empty())
        .unwrap_or(server.country.as_str())
}

fn sync_public_region_servers_internal(
    runtime: &Arc<VpnRuntime>,
    self_port: u16,
) -> Result<usize, String> {
    const PROXYSCRAPE_URL: &str = "https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&proxy_format=protocolipport&format=json&timeout=1200";
    const GEONODE_URL: &str = "https://proxylist.geonode.com/api/proxy-list?limit=100&page=1&sort_by=lastChecked&sort_type=desc&protocols=socks5%2Chttp";

    let mut candidates = winhttp_get_text(PROXYSCRAPE_URL, 1_500_000)
        .map(|body| parse_public_region_proxies(&body, 6, 80))
        .unwrap_or_default();
    let mut geonode_fetched = false;
    if candidates.len() < 40 {
        geonode_fetched = true;
        if let Ok(body) = winhttp_get_text(GEONODE_URL, 1_500_000) {
            let mut seen: HashSet<(String, u16)> = candidates
                .iter()
                .map(|c| (c.host.clone(), c.port))
                .collect();
            for c in parse_public_region_proxies(&body, 6, 80) {
                if seen.insert((c.host.clone(), c.port)) {
                    candidates.push(c);
                }
            }
        }
    }
    let attempted: HashSet<(String, u16)> = candidates
        .iter()
        .map(|c| (c.host.clone(), c.port))
        .collect();
    if candidates.is_empty() {
        return Err("No public multi-region proxy servers were returned".to_string());
    }

    let probe_batch = |batch: Vec<DiscoveryCandidate>| -> Vec<(DiscoveryCandidate, u64)> {
        let queue: Arc<Mutex<std::collections::VecDeque<DiscoveryCandidate>>> = Arc::new(
            Mutex::new(
                batch
                    .into_iter()
                    .filter(|c| !(is_loopback_host(&c.host) && c.port == self_port) && c.port > 0)
                    .collect(),
            ),
        );
        let results: Arc<Mutex<Vec<(DiscoveryCandidate, u64)>>> = Arc::new(Mutex::new(Vec::new()));
        let worker_count = queue.lock().map(|q| q.len()).unwrap_or(0).min(20);
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let q = Arc::clone(&queue);
            let res = Arc::clone(&results);
            let rt_flag = Arc::clone(runtime);
            if let Ok(h) = std::thread::Builder::new()
                .name("tpt-vpn-probe".to_string())
                .spawn(move || loop {
                    if rt_flag.shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let cand = q.lock().ok().and_then(|mut g| g.pop_front());
                    let Some(cand) = cand else { break };
                    if let Some(rtt) = probe_remote_tunnel_candidate(&cand) {
                        if let Ok(mut out) = res.lock() {
                            out.push((cand, rtt));
                        }
                    }
                })
            {
                handles.push(h);
            }
        }
        for h in handles {
            let _ = h.join();
        }
        Arc::try_unwrap(results)
            .ok()
            .and_then(|m| m.into_inner().ok())
            .unwrap_or_default()
    };

    if runtime.shutdown.load(Ordering::Acquire) {
        return Err("VPN server shutting down".to_string());
    }
    let mut probed = probe_batch(candidates);
    if !geonode_fetched && probed.len() < 12 && !runtime.shutdown.load(Ordering::Acquire) {
        if let Ok(body) = winhttp_get_text(GEONODE_URL, 1_500_000) {
            let mut seen = attempted;
            let extra: Vec<DiscoveryCandidate> = parse_public_region_proxies(&body, 6, 80)
                .into_iter()
                .filter(|c| seen.insert((c.host.clone(), c.port)))
                .collect();
            probed.extend(probe_batch(extra));
        }
    }
    probed.sort_by_key(|(cand, rtt)| {
        let http_penalty = if cand.protocol == VpnProtocol::Http { 150 } else { 0 };
        rtt.saturating_add(http_penalty)
    });

    let mut live: Vec<(DiscoveryCandidate, u64)> = Vec::new();
    let mut per_country: HashMap<String, usize> = HashMap::new();
    for (cand, rtt) in probed {
        let cnt = per_country.entry(cand.country_code.clone()).or_insert(0);
        if *cnt < 4 && live.len() < 32 {
            *cnt += 1;
            live.push((cand, rtt));
        }
    }
    if live.is_empty() {
        return Err("No public multi-region servers responded to proxy handshake".to_string());
    }

    let live_count = live.len();
    let live_ids: HashSet<String> = live.iter().map(|(c, _)| c.id.clone()).collect();
    let mut measured_rtts: HashMap<String, u64> = HashMap::with_capacity(live_count);
    let updated_cfg = if let Ok(mut cfg_arc) = runtime.config.write() {
        let cfg = Arc::make_mut(&mut cfg_arc);
        let active_id = cfg.active_server_id.clone();
        cfg.servers.retain(|s| {
            !s.id.starts_with("pub-") || s.id == active_id || live_ids.contains(&s.id)
        });
        cfg.server_meta.retain(|id, _| {
            !id.starts_with("pub-") || id == &active_id || live_ids.contains(id)
        });
        for (cand, rtt) in live {
            measured_rtts.insert(cand.id.clone(), rtt);
            if cfg
                .servers
                .iter()
                .any(|s| s.id == cand.id || (s.host == cand.host && s.port == cand.port))
            {
                continue;
            }
            cfg.servers.push(VpnServer {
                id: cand.id.clone(),
                name: cand.name,
                country: cand.country,
                protocol: cand.protocol,
                host: cand.host,
                port: cand.port,
                username: None,
                password: None,
                builtin: false,
            });
            cfg.server_meta.insert(
                cand.id,
                VpnServerMeta {
                    country_code: cand.country_code,
                    city: cand.city,
                    load_pct: 15,
                    secure_core_entry: false,
                    discovered: true,
                    alt_ports: vec![cand.port],
                },
            );
        }
        cfg.normalize();
        runtime.config_epoch.fetch_add(1, Ordering::Release);
        Some(cfg.clone())
    } else {
        None
    };
    if let Some(cfg) = updated_cfg {
        let mut merged = merge_metrics_with_config(runtime, &cfg);
        for (id, rtt) in measured_rtts {
            if let Some(m) = merged.get_mut(&id) {
                m.reachable = true;
                m.latency_ms = Some(rtt);
                m.route_score = Some(rtt);
            }
        }
        if let Ok(mut mguard) = runtime.server_metrics.write() {
            *mguard = merged;
        }
    }
    if let Ok(mut guard) = runtime.last_error.lock() {
        *guard = None;
    }
    runtime.notify_state_change(true);
    Ok(live_count)
}

#[cfg(not(test))]
fn maybe_replenish_public_regions(runtime: &Arc<VpnRuntime>, self_port: u16) {
    let should_check = {
        let metrics_snap = runtime
            .server_metrics
            .read()
            .map(|m| m.clone())
            .unwrap_or_default();
        runtime
            .config
            .read()
            .map(|cfg| {
                if !cfg.enabled || !cfg.auto_optimize_route || cfg.kill_switch {
                    return false;
                }
                let using_public_or_fallback = cfg.active_server_id.starts_with("pub-")
                    || cfg.active_server_id == "direct-doh";
                if !using_public_or_fallback {
                    return false;
                }
                let active_cc = cfg
                    .active_server()
                    .filter(|s| s.id.starts_with("pub-"))
                    .map(|s| server_country_code(&cfg, s).to_string());
                let healthy_in_scope = cfg
                    .servers
                    .iter()
                    .filter(|s| {
                        if !s.id.starts_with("pub-")
                            || !metrics_snap.get(&s.id).is_some_and(|m| m.reachable)
                        {
                            return false;
                        }
                        match active_cc.as_deref() {
                            Some(cc) if !cc.is_empty() => {
                                server_country_code(&cfg, s).eq_ignore_ascii_case(cc)
                            }
                            _ => !server_country_code(&cfg, s).eq_ignore_ascii_case("VN"),
                        }
                    })
                    .count();
                healthy_in_scope < 2
            })
            .unwrap_or(false)
    };
    if !should_check {
        return;
    }
    if let Ok(mut last) = runtime.last_auto_region_sync.lock() {
        if last.is_some_and(|t| t.elapsed() < Duration::from_secs(45)) {
            return;
        }
        *last = Some(Instant::now());
    }
    if sync_public_region_servers_internal(runtime, self_port).is_ok() {
        let epoch = runtime.config_epoch.load(Ordering::Acquire);
        optimize_route_internal_inner(runtime, false, Some(epoch), false);
    }
}

pub struct VpnProxyServer {
    port: u16,
    runtime: Arc<VpnRuntime>,
}

impl Drop for VpnProxyServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl VpnProxyServer {
    pub fn shutdown(&self) {
        if !self.runtime.shutdown.swap(true, Ordering::AcqRel) {
            open_startup_opt_gate(&self.runtime);
            let _ = TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], self.port)),
                Duration::from_millis(50),
            );
        }
    }
    pub fn start(initial: VpnConfig) -> IoResult<Self> {
        Self::start_inner(initial, true)
    }

    #[cfg(test)]
    fn start_unauth_for_test(initial: VpnConfig) -> IoResult<Self> {
        Self::start_inner(initial, false)
    }

    fn start_inner(initial: VpnConfig, require_local_auth: bool) -> IoResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let mut rt = VpnRuntime::try_new(initial)?;
        rt.require_local_auth = require_local_auth;
        let runtime = Arc::new(rt);
        runtime.local_port.store(port, Ordering::Relaxed);

        let accept_rt = Arc::clone(&runtime);
        std::thread::Builder::new()
            .name("tpt-vpn-proxy".to_string())
            .spawn(move || {
                for incoming in listener.incoming() {
                    if accept_rt.shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(stream) = incoming else {
                        continue;
                    };
                    if accept_rt.shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let prev_conns = accept_rt
                        .active_conns
                        .fetch_add(1, Ordering::AcqRel);
                    if prev_conns >= 512 {
                        accept_rt.active_conns.fetch_sub(1, Ordering::Release);
                        drop(stream);
                        continue;
                    }
                    let conn_rt = Arc::clone(&accept_rt);
                    if std::thread::Builder::new()
                        .name("tpt-vpn-conn".to_string())
                        .spawn(move || {
                            struct ConnGuard(Arc<VpnRuntime>);
                            impl Drop for ConnGuard {
                                fn drop(&mut self) {
                                    self.0.active_conns.fetch_sub(1, Ordering::Release);
                                }
                            }
                            let _guard = ConnGuard(Arc::clone(&conn_rt));
                            handle_client(stream, &conn_rt);
                        })
                        .is_err()
                    {
                        accept_rt.active_conns.fetch_sub(1, Ordering::Release);
                    }
                }
            })
            .map_err(Error::other)?;

        let opt_rt = Arc::clone(&runtime);
        let _ = std::thread::Builder::new()
            .name("tpt-vpn-optimizer".to_string())
            .spawn(move || {
                let mut elapsed = 0u32;
                while !opt_rt.shutdown.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(250));
                    if opt_rt.shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    elapsed += 250;
                    if elapsed >= 30_000 {
                        elapsed = 0;
                        let should_opt = opt_rt
                            .config
                            .read()
                            .map(|c| c.enabled && c.auto_optimize_route && !c.kill_switch)
                            .unwrap_or(false);
                        if should_opt {
                            let epoch = opt_rt.config_epoch.load(Ordering::Acquire);
                            optimize_route_internal_with_epoch(&opt_rt, epoch);
                            #[cfg(not(test))]
                            maybe_replenish_public_regions(&opt_rt, port);
                        }
                    }
                }
            });

        let server = Self { port, runtime };
        let (init_enabled, init_auto_opt) = server
            .runtime
            .config
            .read()
            .map(|c| (c.enabled, c.auto_optimize_route))
            .unwrap_or((false, false));
        if init_enabled && init_auto_opt {
            let init_rt = Arc::clone(&server.runtime);
            let epoch = init_rt.config_epoch.load(Ordering::Acquire);
            if std::thread::Builder::new()
                .name("tpt-vpn-init-opt".to_string())
                .spawn(move || {
                    let _gate_guard = StartupOptGateGuard(Arc::clone(&init_rt));
                    optimize_route_startup_with_epoch(&init_rt, epoch);
                })
                .is_err()
            {
                open_startup_opt_gate(&server.runtime);
            }
        } else if init_enabled {
            server.probe_active_server();
        }
        Ok(server)
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn proxy_auth_credentials(&self) -> (&str, &str) {
        (&self.runtime.proxy_username, &self.runtime.proxy_password)
    }

    pub fn proxy_auth_realm(&self) -> &str {
        &self.runtime.proxy_realm
    }

    pub fn proxy_auth_header(&self) -> &str {
        &self.runtime.expected_proxy_auth
    }

    pub fn proxy_url_with_auth(&self) -> String {
        format!(
            "http://{}:{}@127.0.0.1:{}",
            self.runtime.proxy_username, self.runtime.proxy_password, self.port
        )
    }

    pub fn wait_for_startup_optimize(&self) {
        wait_for_startup_optimize(&self.runtime);
    }

    pub fn set_netshield_checker(&self, checker: NetShieldChecker) {
        if let Ok(mut guard) = self.runtime.netshield_checker.write() {
            *guard = Some(checker);
        }
    }

    pub fn set_block_local_network(&self, enabled: bool) {
        self.runtime
            .block_local_network
            .store(enabled, Ordering::Release);
    }

    pub fn set_allowed_local_network_hosts(&self, hosts: std::collections::HashSet<String>) {
        if let Ok(mut guard) = self.runtime.allowed_local_network_hosts.write() {
            *guard = hosts
                .into_iter()
                .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|h| !h.is_empty())
                .collect();
        }
    }

    pub fn set_on_state_change(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        if let Ok(mut guard) = self.runtime.on_state_change.write() {
            *guard = Some(cb);
        }
    }

    pub fn set_last_error(&self, err: Option<String>) {
        self.runtime.set_error(err);
        self.runtime.notify_state_change(true);
    }

    pub fn update_config(&self, mut cfg: VpnConfig) {
        cfg.normalize();
        let enabled = cfg.enabled;
        let next_active_id = cfg.active_server_id.clone();
        let updated_metrics = merge_metrics_with_config(&self.runtime, &cfg);
        let (active_changed, route_changed, kill_switch_on) =
            if let Ok(mut guard_arc) = self.runtime.config.write() {
                let changed = guard_arc.active_server_id != next_active_id;
                let server_endpoint_changed = |id: &str| {
                    let old_s = guard_arc.servers.iter().find(|s| s.id == id);
                    let new_s = cfg.servers.iter().find(|s| s.id == id);
                    match (old_s, new_s) {
                        (Some(a), Some(b)) => {
                            a.host != b.host
                                || a.port != b.port
                                || a.protocol != b.protocol
                                || a.username != b.username
                                || a.password != b.password
                        }
                        (None, None) => false,
                        _ => true,
                    }
                };
                let active_endpoint_changed = !changed && server_endpoint_changed(&next_active_id);
                let entry_endpoint_changed = cfg.multihop_enabled
                    && guard_arc.entry_server_id == cfg.entry_server_id
                    && cfg
                        .entry_server_id
                        .as_deref()
                        .is_some_and(server_endpoint_changed);
                let route = guard_arc.enabled != cfg.enabled
                    || changed
                    || active_endpoint_changed
                    || entry_endpoint_changed
                    || guard_arc.multihop_enabled != cfg.multihop_enabled
                    || guard_arc.entry_server_id != cfg.entry_server_id
                    || guard_arc.protocol_override != cfg.protocol_override
                    || guard_arc.port_override != cfg.port_override
                    || guard_arc.bypass_domains != cfg.bypass_domains
                    || guard_arc.netshield != cfg.netshield
                    || (!guard_arc.kill_switch && cfg.kill_switch);
                let ks = cfg.kill_switch;
                *guard_arc = Arc::new(cfg);
                self.runtime.config_epoch.fetch_add(1, Ordering::Release);
                (changed, route, ks)
            } else {
                self.runtime.config_epoch.fetch_add(1, Ordering::Release);
                (true, true, false)
            };
        if route_changed {
            self.runtime.tunnel_epoch.fetch_add(1, Ordering::Release);
        }
        if !enabled || active_changed {
            self.runtime.consecutive_failures.store(0, Ordering::Release);
            self.runtime.last_success_ms.store(0, Ordering::Release);
        }
        if !enabled {
            self.runtime.ever_connected.store(false, Ordering::Release);
        }
        if kill_switch_on {
            self.runtime.fallback_active.store(false, Ordering::Relaxed);
        }
        self.runtime.clear_detected_protocols();
        self.runtime.sync_pub_cooldowns_from_map(&updated_metrics, true);
        if let Ok(mut m_guard) = self.runtime.server_metrics.write() {
            *m_guard = updated_metrics;
        }
        open_startup_opt_gate(&self.runtime);
        if !enabled {
            self.runtime.last_latency_ms.store(NO_LATENCY, Ordering::Relaxed);
            self.runtime.fallback_active.store(false, Ordering::Relaxed);
            self.runtime.set_error(None);
        } else {
            self.probe_active_server();
        }
    }

    pub fn probe_active_server(&self) {
        if self.runtime.shutdown.load(Ordering::Acquire) {
            return;
        }
        let rt = Arc::clone(&self.runtime);
        let spawn_epoch = rt.config_epoch.load(Ordering::Acquire);
        let _ = std::thread::Builder::new()
            .name("tpt-vpn-probe".to_string())
            .spawn(move || {
                if rt.shutdown.load(Ordering::Acquire) {
                    return;
                }
                let (cfg, probe_epoch) = match rt.config.read() {
                    Ok(c) => (Arc::clone(&c), rt.config_epoch.load(Ordering::Acquire)),
                    Err(_) => return,
                };
                if probe_epoch != spawn_epoch {
                    return;
                }
                let Some(server) = (if cfg.multihop_enabled {
                    // Never directly probe the exit hop from the user's real IP when multi-hop is enabled.
                    cfg.entry_server_id
                        .as_deref()
                        .and_then(|id| cfg.servers.iter().find(|s| s.id == id))
                        .cloned()
                } else {
                    cfg.active_server().cloned()
                }) else {
                    if rt.config_epoch.load(Ordering::Acquire) != probe_epoch {
                        return;
                    }
                    rt.last_latency_ms.store(NO_LATENCY, Ordering::Relaxed);
                    rt.set_error(Some("No VPN server selected".to_string()));
                    if rt.config_epoch.load(Ordering::Acquire) == probe_epoch {
                        rt.notify_state_change(true);
                    }
                    return;
                };
                let proto = effective_protocol(&cfg, &server);
                let _probe_sink = if !matches!(proto, VpnProtocol::DirectDoh | VpnProtocol::Socks5) {
                    ProbeSink::start().ok()
                } else {
                    None
                };
                let sink_port = _probe_sink.as_ref().map(|s| s.port).unwrap_or(0);
                let metric = probe_server_samples(&cfg, &server, &rt.doh, 3, sink_port, Some(&rt));
                if rt.shutdown.load(Ordering::Acquire)
                    || rt.config_epoch.load(Ordering::Acquire) != probe_epoch
                {
                    return;
                }
                if let Ok(mut guard) = rt.server_metrics.write() {
                    if rt.config_epoch.load(Ordering::Acquire) != probe_epoch {
                        return;
                    }
                    if let Some(lat) = metric.latency_ms {
                        rt.last_latency_ms.store(lat, Ordering::Relaxed);
                        rt.set_error(None);
                    } else {
                        rt.last_latency_ms.store(NO_LATENCY, Ordering::Relaxed);
                        let port = effective_port(&cfg, &server);
                        rt.set_error(Some(format!(
                            "Cannot reach {} ({}:{})",
                            server.name, server.host, port
                        )));
                    }
                    rt.sync_pub_cooldown_for_metric(&server.id, &metric);
                    guard.insert(server.id.clone(), metric);
                }
                if rt.config_epoch.load(Ordering::Acquire) != probe_epoch {
                    return;
                }
                rt.notify_state_change(true);
            });
    }

    pub fn probe_all_servers(&self) {
        let epoch_before = self.runtime.config_epoch.load(Ordering::Acquire);
        probe_all_servers_internal(&self.runtime);
        if self.runtime.config_epoch.load(Ordering::Acquire) == epoch_before {
            self.runtime.notify_state_change(true);
        }
    }

    pub fn discover_local_servers(&self) -> usize {
        self.discover_local_servers_inner(true)
    }

    fn discover_local_servers_inner(&self, probe_after: bool) -> usize {
        let mut candidates = default_discovery_candidates();
        for ie_cand in read_windows_ie_proxy_candidates(self.port) {
            if !candidates
                .iter()
                .any(|c| c.host == ie_cand.host && c.port == ie_cand.port)
            {
                candidates.push(ie_cand);
            }
        }
        self.discover_local_servers_with_candidates_inner(&candidates, probe_after)
    }

    pub fn discover_local_servers_with_candidates(&self, candidates: &[DiscoveryCandidate]) -> usize {
        self.discover_local_servers_with_candidates_inner(candidates, true)
    }

    fn discover_local_servers_with_candidates_inner(
        &self,
        candidates: &[DiscoveryCandidate],
        probe_after: bool,
    ) -> usize {
        let self_port = self.port;
        let handles: Vec<_> = candidates
            .iter()
            .filter(|c| {
                !(is_loopback_host(&c.host) && c.port == self_port) && c.port > 0
            })
            .cloned()
            .map(|cand| {
                std::thread::spawn(move || {
                    let ok = probe_discovery_candidate(&cand);
                    (cand, ok)
                })
            })
            .collect();

        let mut live = Vec::new();
        for h in handles {
            if let Ok((cand, true)) = h.join() {
                live.push(cand);
            }
        }
        if live.is_empty() {
            return 0;
        }

        let live_count = live.len();
        if let Ok(mut cfg_arc) = self.runtime.config.write() {
            let cfg = Arc::make_mut(&mut cfg_arc);
            for cand in live {
                if let Some((existing_id, existing_builtin)) = cfg
                    .servers
                    .iter()
                    .find(|s| s.host == cand.host && s.port == cand.port)
                    .map(|s| (s.id.clone(), s.builtin))
                {
                    let meta = cfg.server_meta.entry(existing_id).or_default();
                    if !existing_builtin {
                        meta.discovered = true;
                    }
                    if meta.country_code.is_empty() {
                        meta.country_code = cand.country_code;
                    }
                    if meta.city.is_empty() {
                        meta.city = cand.city;
                    }
                } else {
                    let id = if cfg.servers.iter().any(|s| s.id == cand.id) {
                        format!("{}-{}", cand.id, cand.port)
                    } else {
                        cand.id
                    };
                    cfg.servers.push(VpnServer {
                        id: id.clone(),
                        name: cand.name,
                        country: cand.country,
                        protocol: cand.protocol,
                        host: cand.host,
                        port: cand.port,
                        username: None,
                        password: None,
                        builtin: false,
                    });
                    cfg.server_meta.insert(
                        id,
                        VpnServerMeta {
                            country_code: cand.country_code,
                            city: cand.city,
                            load_pct: 10,
                            secure_core_entry: cand.secure_core_entry,
                            discovered: true,
                            alt_ports: vec![cand.port],
                        },
                    );
                }
            }
            cfg.normalize();
            self.runtime.config_epoch.fetch_add(1, Ordering::Release);
        }
        if probe_after {
            probe_all_servers_internal(&self.runtime);
            self.runtime.notify_state_change(true);
        }
        live_count
    }

    pub fn sync_public_region_servers(&self) -> Result<usize, String> {
        sync_public_region_servers_internal(&self.runtime, self.port)
    }

    pub fn select_region(&self, country_code: &str) -> Result<String, String> {
        let target = country_code.trim().to_ascii_uppercase();
        if target.is_empty() {
            return Err("Region code is empty".to_string());
        }
        let cfg_snap = self
            .runtime
            .config
            .read()
            .map_err(|_| "VPN config lock poisoned".to_string())?
            .clone();
        let region_servers: Vec<VpnServer> = cfg_snap
            .servers
            .iter()
            .filter(|s| {
                let meta_cc = cfg_snap
                    .server_meta
                    .get(&s.id)
                    .map(|m| m.country_code.as_str())
                    .filter(|c| !c.is_empty())
                    .unwrap_or(s.country.as_str());
                meta_cc.eq_ignore_ascii_case(&target)
            })
            .cloned()
            .collect();
        if region_servers.is_empty() {
            return Err(format!("No VPN servers available in region {target}"));
        }

        let mut metrics_snap = self
            .runtime
            .server_metrics
            .read()
            .map(|m| m.clone())
            .unwrap_or_default();
        let has_cached_reachable = region_servers
            .iter()
            .any(|s| metrics_snap.get(&s.id).is_some_and(|m| m.reachable));
        if !has_cached_reachable {
            let needs_sink = region_servers.iter().any(|s| {
                !matches!(
                    effective_protocol(&cfg_snap, s),
                    VpnProtocol::DirectDoh | VpnProtocol::Socks5
                )
            });
            let _probe_sink = if needs_sink {
                ProbeSink::start().ok()
            } else {
                None
            };
            let sink_port = _probe_sink.as_ref().map(|s| s.port).unwrap_or(0);
            let fresh = probe_servers_bounded(
                &self.runtime,
                &cfg_snap,
                &region_servers,
                1,
                sink_port,
                None,
            );
            for (id, m) in &fresh {
                metrics_snap.insert(id.clone(), m.clone());
            }
            if let Ok(mut guard) = self.runtime.server_metrics.write() {
                for (id, m) in fresh {
                    self.runtime.sync_pub_cooldown_for_metric(&id, &m);
                    guard.insert(id, m);
                }
            }
        }

        let chosen_id = {
            let mut cfg_arc = self
                .runtime
                .config
                .write()
                .map_err(|_| "VPN config lock poisoned".to_string())?;
            let cfg = Arc::make_mut(&mut cfg_arc);
            let mut matches: Vec<(String, bool, u64, u8)> = cfg
                .servers
                .iter()
                .filter(|s| {
                    let meta_cc = cfg
                        .server_meta
                        .get(&s.id)
                        .map(|m| m.country_code.as_str())
                        .filter(|c| !c.is_empty())
                        .unwrap_or(s.country.as_str());
                    meta_cc.eq_ignore_ascii_case(&target)
                })
                .map(|s| {
                    let m = metrics_snap.get(&s.id);
                    let reachable = m.is_some_and(|x| x.reachable);
                    let lat = m.and_then(|x| x.latency_ms).unwrap_or(u64::MAX);
                    let load = cfg
                        .server_meta
                        .get(&s.id)
                        .map(|x| x.load_pct)
                        .unwrap_or(50);
                    (s.id.clone(), reachable, lat, load)
                })
                .collect();
            if matches.is_empty() {
                return Err(format!("No VPN servers available in region {target}"));
            }
            matches.sort_by_key(|(_, reachable, lat, load)| (!*reachable, *lat, *load));
            let best_id = matches[0].0.clone();
            if cfg.active_server_id != best_id {
                cfg.port_override = None;
                cfg.protocol_override = None;
                self.runtime.consecutive_failures.store(0, Ordering::Release);
                self.runtime.last_success_ms.store(0, Ordering::Release);
                self.runtime.fallback_active.store(false, Ordering::Release);
            }
            cfg.active_server_id = best_id.clone();
            cfg.enabled = true;
            cfg.normalize();
            self.runtime.config_epoch.fetch_add(1, Ordering::Release);
            self.runtime.tunnel_epoch.fetch_add(1, Ordering::Release);
            best_id
        };

        if let Ok(mut guard) = self.runtime.last_error.lock() {
            *guard = None;
        }
        self.probe_active_server();
        self.runtime.notify_state_change(true);
        Ok(chosen_id)
    }

    pub fn import_servers(&self, raw: &str) -> Result<usize, String> {
        let parsed = parse_server_import(raw)?;
        let count = parsed.len();
        if let Ok(mut cfg_arc) = self.runtime.config.write() {
            let cfg = Arc::make_mut(&mut cfg_arc);
            for (mut srv, meta) in parsed {
                if let Some(existing) = cfg
                    .servers
                    .iter_mut()
                    .find(|s| s.host == srv.host && s.port == srv.port && s.protocol == srv.protocol)
                {
                    let existing_id = existing.id.clone();
                    existing.name = srv.name;
                    existing.country = srv.country;
                    existing.username = srv.username;
                    existing.password = srv.password;
                    cfg.server_meta.insert(existing_id, meta);
                } else {
                    while cfg.servers.iter().any(|s| s.id == srv.id) {
                        srv.id.push_str("-1");
                    }
                    cfg.server_meta.insert(srv.id.clone(), meta);
                    cfg.servers.push(srv);
                }
            }
            cfg.normalize();
            self.runtime.config_epoch.fetch_add(1, Ordering::Release);
        }
        self.runtime.clear_detected_protocols();
        probe_all_servers_internal(&self.runtime);
        self.runtime.notify_state_change(true);
        Ok(count)
    }

    pub fn quick_connect(&self) {
        #[cfg(not(test))]
        let _ = self.discover_local_servers_inner(false);
        probe_all_servers_internal(&self.runtime);

        #[cfg(not(test))]
        {
            let has_foreign_tunnel = {
                let metrics_snap = self
                    .runtime
                    .server_metrics
                    .read()
                    .map(|m| m.clone())
                    .unwrap_or_default();
                self.runtime
                    .config
                    .read()
                    .map(|cfg| {
                        cfg.servers.iter().any(|s| {
                            if effective_protocol(&cfg, s) == VpnProtocol::DirectDoh {
                                return false;
                            }
                            let is_vn = cfg
                                .server_meta
                                .get(&s.id)
                                .map(|m| m.country_code.as_str())
                                .filter(|c| !c.is_empty())
                                .unwrap_or(s.country.as_str())
                                .eq_ignore_ascii_case("VN");
                            !is_vn && metrics_snap.get(&s.id).is_some_and(|m| m.reachable)
                        })
                    })
                    .unwrap_or(false)
            };
            if !has_foreign_tunnel {
                let _ = self.sync_public_region_servers();
            }
        }

        let metrics = self
            .runtime
            .server_metrics
            .read()
            .map(|m| m.clone())
            .unwrap_or_default();

        let mut qc_epoch: Option<u64> = None;
        if let Ok(mut cfg_arc) = self.runtime.config.write() {
            let cfg = Arc::make_mut(&mut cfg_arc);
            let prev_active = cfg.active_server_id.clone();
            let mut reachable_tunnels: Vec<(String, u64, Option<u64>, bool, bool)> = cfg
                .servers
                .iter()
                .filter(|s| effective_protocol(cfg, s) != VpnProtocol::DirectDoh)
                .filter_map(|s| {
                    let m = metrics.get(&s.id)?;
                    if m.reachable {
                        let is_sc_entry = cfg
                            .server_meta
                            .get(&s.id)
                            .map(|meta| meta.secure_core_entry)
                            .unwrap_or(false);
                        let is_vn = cfg
                            .server_meta
                            .get(&s.id)
                            .map(|meta| meta.country_code.as_str())
                            .filter(|c| !c.is_empty())
                            .unwrap_or(s.country.as_str())
                            .eq_ignore_ascii_case("VN");
                        Some((
                            s.id.clone(),
                            m.route_score.unwrap_or(u64::MAX),
                            m.latency_ms,
                            is_sc_entry,
                            is_vn,
                        ))
                    } else {
                        None
                    }
                })
                .collect();
            // Always prefer foreign-IP tunnels over VN proxies.
            reachable_tunnels.sort_by_key(|(_, score, _, _, is_vn)| (*is_vn, *score));

            if cfg.multihop_enabled {
                let current_entry = cfg
                    .entry_server_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|id| !id.is_empty())
                    .filter(|id| reachable_tunnels.iter().any(|(sid, _, _, _, _)| sid == id))
                    .map(ToString::to_string);

                let selected_pair = if reachable_tunnels.len() >= 2 {
                    if let Some(entry_id) = current_entry {
                        reachable_tunnels
                            .iter()
                            .find(|(id, _, _, is_sc, _)| id != &entry_id && !*is_sc)
                            .or_else(|| reachable_tunnels.iter().find(|(id, _, _, _, _)| id != &entry_id))
                            .map(|(exit_id, _, exit_lat, _, _)| {
                                (entry_id, exit_id.clone(), *exit_lat)
                            })
                    } else {
                        let entry_id = reachable_tunnels
                            .iter()
                            .find(|(_, _, _, is_sc, _)| *is_sc)
                            .or_else(|| reachable_tunnels.get(1))
                            .map(|(id, _, _, _, _)| id.clone());
                        entry_id.and_then(|en| {
                            reachable_tunnels
                                .iter()
                                .find(|(id, _, _, is_sc, _)| id != &en && !*is_sc)
                                .or_else(|| reachable_tunnels.iter().find(|(id, _, _, _, _)| id != &en))
                                .map(|(exit_id, _, exit_lat, _, _)| (en, exit_id.clone(), *exit_lat))
                        })
                    }
                } else {
                    None
                };

                if let Some((entry_id, exit_id, exit_lat)) = selected_pair {
                    if exit_id != prev_active {
                        cfg.port_override = None;
                        cfg.protocol_override = None;
                        self.runtime.consecutive_failures.store(0, Ordering::Release);
                        self.runtime.last_success_ms.store(0, Ordering::Release);
                    }
                    cfg.entry_server_id = Some(entry_id);
                    cfg.active_server_id = exit_id;
                    cfg.enabled = true;
                    cfg.normalize();
                    if let Some(lat) = exit_lat {
                        self.runtime.last_latency_ms.store(lat, Ordering::Relaxed);
                    }
                    self.runtime.fallback_active.store(false, Ordering::Relaxed);
                    self.runtime.set_error(None);
                } else {
                    cfg.enabled = true;
                    cfg.normalize();
                    self.runtime.last_latency_ms.store(NO_LATENCY, Ordering::Relaxed);
                    self.runtime.set_error(Some(
                        "Multi-hop requires at least two reachable VPN servers".to_string(),
                    ));
                }
            } else if let Some((best_id, _, best_lat, _, _)) = reachable_tunnels.into_iter().next() {
                if best_id != prev_active {
                    cfg.port_override = None;
                    cfg.protocol_override = None;
                    self.runtime.consecutive_failures.store(0, Ordering::Release);
                    self.runtime.last_success_ms.store(0, Ordering::Release);
                }
                cfg.active_server_id = best_id;
                cfg.enabled = true;
                cfg.normalize();
                if let Some(lat) = best_lat {
                    self.runtime.last_latency_ms.store(lat, Ordering::Relaxed);
                }
                self.runtime.fallback_active.store(false, Ordering::Relaxed);
                self.runtime.set_error(None);
            } else if cfg.servers.iter().any(|s| s.id == "direct-doh") {
                if prev_active != "direct-doh" {
                    cfg.port_override = None;
                    cfg.protocol_override = None;
                }
                cfg.active_server_id = "direct-doh".to_string();
                cfg.enabled = true;
                cfg.normalize();
                if let Some(lat) = metrics.get("direct-doh").and_then(|m| m.latency_ms) {
                    self.runtime.last_latency_ms.store(lat, Ordering::Relaxed);
                }
                self.runtime.fallback_active.store(false, Ordering::Relaxed);
                self.runtime.set_error(None);
            } else {
                cfg.enabled = true;
                cfg.normalize();
                self.runtime.last_latency_ms.store(NO_LATENCY, Ordering::Relaxed);
                self.runtime
                    .set_error(Some("No reachable VPN server found".to_string()));
            }
            qc_epoch = Some(self.runtime.config_epoch.fetch_add(1, Ordering::Release) + 1);
            self.runtime.tunnel_epoch.fetch_add(1, Ordering::Release);
        }
        optimize_route_internal_inner(&self.runtime, false, qc_epoch, false);
    }

    pub fn optimize_route(&self) {
        optimize_route_internal(&self.runtime);
    }

    pub fn chrome_summary(&self) -> VpnStatusSnapshot {
        let cfg = self.runtime.config_arc();
        let (active_name, active_protocol, active_country) = cfg
            .active_server()
            .map(|s| {
                let cc = cfg
                    .server_meta
                    .get(&s.id)
                    .map(|m| m.country_code.clone())
                    .filter(|c| !c.is_empty())
                    .unwrap_or_else(|| s.country.clone());
                (s.name.clone(), Some(s.protocol), cc)
            })
            .unwrap_or_else(|| ("None".to_string(), None, String::new()));
        let raw_lat = self.runtime.last_latency_ms.load(Ordering::Relaxed);
        let latency_ms = (raw_lat != NO_LATENCY).then_some(raw_lat);
        let last_error = self.runtime.last_error.lock().ok().and_then(|g| g.clone());
        VpnStatusSnapshot {
            enabled: cfg.enabled,
            active_server_id: cfg.active_server_id.clone(),
            active_server_name: active_name,
            active_server_protocol: active_protocol,
            active_server_country: active_country,
            kill_switch: cfg.kill_switch,
            latency_ms,
            blocked_conns: self.runtime.blocked_conns.load(Ordering::Relaxed),
            last_error,
            multihop_enabled: cfg.multihop_enabled,
            protocol_override: cfg.protocol_override,
            fallback_active: self.runtime.fallback_active.load(Ordering::Relaxed),
            ..Default::default()
        }
    }

    pub fn snapshot(&self) -> VpnStatusSnapshot {
        let cfg = self.runtime.config_arc();
        let active_name_tuple = cfg
            .active_server()
            .map(|s| {
                let cc = cfg
                    .server_meta
                    .get(&s.id)
                    .map(|m| m.country_code.clone())
                    .filter(|c| !c.is_empty())
                    .unwrap_or_else(|| s.country.clone());
                (s.name.clone(), Some(s.protocol), cc)
            })
            .unwrap_or_else(|| ("None".to_string(), None, String::new()));
        let (active_name, active_protocol, active_country) = active_name_tuple;
        let raw_lat = self.runtime.last_latency_ms.load(Ordering::Relaxed);
        let latency_ms = (raw_lat != NO_LATENCY).then_some(raw_lat);
        let last_error = self.runtime.last_error.lock().ok().and_then(|g| g.clone());
        let server_metrics = self
            .runtime
            .server_metrics
            .read()
            .map(|m| m.clone())
            .unwrap_or_default();
        let route_telemetry = self
            .runtime
            .route_telemetry
            .read()
            .map(|t| t.clone())
            .unwrap_or_default();
        VpnStatusSnapshot {
            enabled: cfg.enabled,
            active_server_id: cfg.active_server_id.clone(),
            active_server_name: active_name,
            active_server_protocol: active_protocol,
            active_server_country: active_country,
            kill_switch: cfg.kill_switch,
            doh_provider: cfg.doh_provider,
            doh_custom_url: cfg.doh_custom_url.clone(),
            bypass_domains: cfg.bypass_domains.clone(),
            servers: cfg
                .servers
                .iter()
                .cloned()
                .map(|mut s| {
                    s.password = None;
                    s
                })
                .collect(),
            latency_ms,
            tx_bytes: self.runtime.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.runtime.rx_bytes.load(Ordering::Relaxed),
            blocked_conns: self.runtime.blocked_conns.load(Ordering::Relaxed),
            last_error,
            netshield: cfg.netshield,
            netshield_ads_blocked: self.runtime.netshield_ads_blocked.load(Ordering::Relaxed),
            netshield_trackers_blocked: self
                .runtime
                .netshield_trackers_blocked
                .load(Ordering::Relaxed),
            netshield_malware_blocked: self
                .runtime
                .netshield_malware_blocked
                .load(Ordering::Relaxed),
            multihop_enabled: cfg.multihop_enabled,
            entry_server_id: cfg.entry_server_id.clone(),
            port_override: cfg.port_override,
            protocol_override: cfg.protocol_override,
            auto_optimize_route: cfg.auto_optimize_route,
            route_telemetry,
            fallback_active: self.runtime.fallback_active.load(Ordering::Relaxed),
            server_metrics,
        }
    }
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn effective_protocol(cfg: &VpnConfig, server: &VpnServer) -> VpnProtocol {
    if server.protocol == VpnProtocol::DirectDoh {
        return VpnProtocol::DirectDoh;
    }
    if server.id == cfg.active_server_id {
        cfg.protocol_override.unwrap_or(server.protocol)
    } else {
        server.protocol
    }
}

fn effective_port(cfg: &VpnConfig, server: &VpnServer) -> u16 {
    if server.id == cfg.active_server_id {
        cfg.port_override.filter(|&p| p > 0).unwrap_or(server.port)
    } else {
        server.port
    }
}

fn merge_metrics_with_config(
    runtime: &VpnRuntime,
    cfg: &VpnConfig,
) -> BTreeMap<String, VpnServerMetrics> {
    let existing = runtime
        .server_metrics
        .read()
        .map(|m| m.clone())
        .unwrap_or_default();
    let mut out = BTreeMap::new();
    for srv in &cfg.servers {
        let meta = cfg.server_meta.get(&srv.id);
        let prev = existing.get(&srv.id);
        out.insert(
            srv.id.clone(),
            VpnServerMetrics {
                country_code: meta
                    .map(|m| m.country_code.clone())
                    .filter(|c| !c.is_empty())
                    .unwrap_or_else(|| srv.country.clone()),
                city: meta.map(|m| m.city.clone()).unwrap_or_default(),
                load_pct: meta.map(|m| m.load_pct).unwrap_or(0),
                latency_ms: prev.and_then(|p| p.latency_ms),
                jitter_ms: prev.and_then(|p| p.jitter_ms),
                loss_pct: prev.map(|p| p.loss_pct).unwrap_or(0),
                route_score: prev.and_then(|p| p.route_score),
                reachable: prev.map(|p| p.reachable).unwrap_or(
                    effective_protocol(cfg, srv) == VpnProtocol::DirectDoh,
                ),
                secure_core_entry: meta.map(|m| m.secure_core_entry).unwrap_or(false),
                discovered: meta.map(|m| m.discovered).unwrap_or(false),
                alt_ports: meta
                    .map(|m| m.alt_ports.clone())
                    .filter(|p| !p.is_empty())
                    .unwrap_or_else(|| vec![srv.port]),
            },
        );
    }
    out
}

fn default_discovery_candidates() -> Vec<DiscoveryCandidate> {
    vec![
        DiscoveryCandidate {
            id: "proton-local".to_string(),
            name: "ProtonVPN / WireGuard (Local)".to_string(),
            country: "CH".to_string(),
            country_code: "CH".to_string(),
            city: "Local Client".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: 1080,
            secure_core_entry: true,
        },
        DiscoveryCandidate {
            id: "discovered-http-8080".to_string(),
            name: "Local HTTP Proxy (8080)".to_string(),
            country: "LOC".to_string(),
            country_code: "LOC".to_string(),
            city: "Localhost".to_string(),
            protocol: VpnProtocol::Http,
            host: "127.0.0.1".to_string(),
            port: 8080,
            secure_core_entry: false,
        },
        DiscoveryCandidate {
            id: "warp-local".to_string(),
            name: "Cloudflare WARP (Local)".to_string(),
            country: "CF".to_string(),
            country_code: "CF".to_string(),
            city: "Local Client".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: 40000,
            secure_core_entry: false,
        },
        DiscoveryCandidate {
            id: "tor-local".to_string(),
            name: "Tor Network (Local)".to_string(),
            country: "TOR".to_string(),
            country_code: "TOR".to_string(),
            city: "Onion Router".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: 9050,
            secure_core_entry: true,
        },
        DiscoveryCandidate {
            id: "discovered-tor-9150".to_string(),
            name: "Tor Browser (Local 9150)".to_string(),
            country: "TOR".to_string(),
            country_code: "TOR".to_string(),
            city: "Onion Router".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: 9150,
            secure_core_entry: true,
        },
        DiscoveryCandidate {
            id: "discovered-clash-7890".to_string(),
            name: "Clash / Mihomo (Local 7890)".to_string(),
            country: "MIX".to_string(),
            country_code: "MIX".to_string(),
            city: "Local Client".to_string(),
            protocol: VpnProtocol::Auto,
            host: "127.0.0.1".to_string(),
            port: 7890,
            secure_core_entry: false,
        },
        DiscoveryCandidate {
            id: "discovered-clash-7891".to_string(),
            name: "Clash SOCKS5 (Local 7891)".to_string(),
            country: "MIX".to_string(),
            country_code: "MIX".to_string(),
            city: "Local Client".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: 7891,
            secure_core_entry: false,
        },
        DiscoveryCandidate {
            id: "discovered-v2ray-10808".to_string(),
            name: "V2Ray / Xray SOCKS5 (Local 10808)".to_string(),
            country: "V2R".to_string(),
            country_code: "V2R".to_string(),
            city: "Local Client".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: 10808,
            secure_core_entry: false,
        },
        DiscoveryCandidate {
            id: "discovered-v2ray-10809".to_string(),
            name: "V2Ray / Xray HTTP (Local 10809)".to_string(),
            country: "V2R".to_string(),
            country_code: "V2R".to_string(),
            city: "Local Client".to_string(),
            protocol: VpnProtocol::Http,
            host: "127.0.0.1".to_string(),
            port: 10809,
            secure_core_entry: false,
        },
        DiscoveryCandidate {
            id: "discovered-singbox-2080".to_string(),
            name: "Sing-box / Nekoray (Local 2080)".to_string(),
            country: "SBX".to_string(),
            country_code: "SBX".to_string(),
            city: "Local Client".to_string(),
            protocol: VpnProtocol::Auto,
            host: "127.0.0.1".to_string(),
            port: 2080,
            secure_core_entry: false,
        },
    ]
}

fn normalize_ip_addr(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let segs = v6.segments();
            if segs[..6] == [0, 0, 0, 0, 0, 0] && !v6.is_unspecified() && !v6.is_loopback() {
                let o = v6.octets();
                return IpAddr::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
            }
            IpAddr::V6(v6)
        }
        v4 => v4,
    }
}

fn is_loopback_host(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_end_matches('.')
        .trim_matches(['[', ']'])
        .trim_end_matches('.');
    clean.eq_ignore_ascii_case("localhost")
        || clean.to_ascii_lowercase().ends_with(".localhost")
        || clean
            .parse::<IpAddr>()
            .map(normalize_ip_addr)
            .map(|ip| match ip {
                IpAddr::V4(v4) => v4.is_loopback(),
                IpAddr::V6(v6) => v6.is_loopback(),
            })
            .unwrap_or(false)
}

fn parse_candidate_socket_addr(host: &str, port: u16) -> Option<SocketAddr> {
    let clean = host
        .trim()
        .trim_end_matches('.')
        .trim_matches(['[', ']'])
        .trim_end_matches('.');
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    format!("{host}:{port}").parse::<SocketAddr>().ok()
}

fn probe_socks5_addr(addr: SocketAddr) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(150)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(150)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(150)));
    if stream.write_all(&[0x05, 0x01, 0x00]).is_err() {
        return false;
    }
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).is_ok() && reply[0] == 0x05 && reply[1] != 0xFF
}

fn probe_http_connect_reply(stream: &mut dyn TunnelStream) -> bool {
    if stream
        .write_all(b"CONNECT invalid.invalid:443 HTTP/1.1\r\nHost: invalid.invalid:443\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut reply = [0u8; 24];
    let Ok(n) = stream.read(&mut reply) else {
        return false;
    };
    let head = std::str::from_utf8(&reply[..n]).unwrap_or("");
    head.starts_with("HTTP/1.") && (head.contains(" 200") || head.contains(" 407"))
}

fn probe_http_proxy_addr(addr: SocketAddr) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(150)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(150)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(150)));
    probe_http_connect_reply(&mut stream)
}

fn probe_https_proxy_addr(addr: SocketAddr, host: &str) -> bool {
    let Ok(stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(200)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(250)));
    let Ok(mut tls) = SchannelStream::connect_with_timeout(stream, host, Duration::from_millis(250))
    else {
        return false;
    };
    probe_http_connect_reply(&mut tls)
}

fn probe_discovery_candidate(cand: &DiscoveryCandidate) -> bool {
    let Some(addr) = parse_candidate_socket_addr(&cand.host, cand.port) else {
        return false;
    };
    match cand.protocol {
        VpnProtocol::Socks5 => probe_socks5_addr(addr),
        VpnProtocol::Http => probe_http_proxy_addr(addr),
        VpnProtocol::Https => probe_https_proxy_addr(addr, &cand.host),
        VpnProtocol::Auto => probe_socks5_addr(addr) || probe_http_proxy_addr(addr),
        VpnProtocol::DirectDoh => false,
    }
}

const TLS_VERIFY_PROBE_HOST: &str = "www.google.com";
const TLS_VERIFY_PROBE_PORT: u16 = 443;

/// Rejects TLS-intercepting (MITM) or broken-cert proxies by requiring a valid
/// Windows Root CA + hostname SChannel handshake and HTTP response through the tunnel.
fn verify_tunneled_tls_integrity(stream: Box<dyn TunnelStream>) -> bool {
    verify_tunneled_tls_integrity_with_timeout(stream, Duration::from_secs(2))
}

fn verify_tunneled_tls_integrity_with_timeout(
    stream: Box<dyn TunnelStream>,
    timeout: Duration,
) -> bool {
    let Ok(mut tls) = SchannelStream::connect_with_timeout(stream, TLS_VERIFY_PROBE_HOST, timeout)
    else {
        return false;
    };
    let req = format!(
        "HEAD /generate_204 HTTP/1.1\r\nHost: {TLS_VERIFY_PROBE_HOST}\r\nConnection: close\r\n\r\n"
    );
    if tls.write_all(req.as_bytes()).is_err() || tls.flush().is_err() {
        return false;
    }
    let mut resp = [0u8; 32];
    let Ok(n) = tls.read(&mut resp) else {
        return false;
    };
    let head = String::from_utf8_lossy(&resp[..n]);
    head.starts_with("HTTP/1.1 204")
        || head.starts_with("HTTP/1.1 200")
        || head.starts_with("HTTP/1.1 30")
        || head.starts_with("HTTP/1.0 20")
}

/// Verifies a remote public proxy can tunnel HTTPS (:443) traffic without MITM and returns RTT in ms.
fn probe_remote_tunnel_candidate(cand: &DiscoveryCandidate) -> Option<u64> {
    let addr = parse_candidate_socket_addr(&cand.host, cand.port)?;
    let started = Instant::now();
    let is_local = is_loopback_host(&cand.host);
    let timeout = if is_local {
        Duration::from_millis(1500)
    } else {
        Duration::from_millis(2000)
    };
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let ok = if is_local {
        match cand.protocol {
            VpnProtocol::Socks5 => {
                if stream.write_all(&[0x05, 0x01, 0x00]).is_err() {
                    return None;
                }
                let mut greeting = [0u8; 2];
                if stream.read_exact(&mut greeting).is_err() || greeting != [0x05, 0x00] {
                    return None;
                }
                let req = [0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xBB];
                if stream.write_all(&req).is_err() {
                    return None;
                }
                let mut reply = [0u8; 4];
                stream.read_exact(&mut reply).is_ok() && reply[0] == 0x05 && reply[1] == 0x00
            }
            VpnProtocol::Http => {
                let req = b"CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\n";
                if stream.write_all(req).is_err() {
                    return None;
                }
                let mut buf = [0u8; 32];
                let Ok(n) = stream.read(&mut buf) else {
                    return None;
                };
                let head = String::from_utf8_lossy(&buf[..n]);
                head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200")
            }
            _ => false,
        }
    } else {
        let srv = VpnServer {
            id: cand.id.clone(),
            name: cand.name.clone(),
            country: cand.country_code.clone(),
            protocol: cand.protocol,
            host: cand.host.clone(),
            port: cand.port,
            username: None,
            password: None,
            builtin: false,
        };
        let Ok(tunneled) = handshake_over_stream(
            Box::new(stream),
            &srv,
            cand.protocol,
            TLS_VERIFY_PROBE_HOST,
            TLS_VERIFY_PROBE_PORT,
        ) else {
            return None;
        };
        verify_tunneled_tls_integrity(tunneled)
    };
    if !ok {
        return None;
    }
    let rtt = started.elapsed().as_millis().max(1) as u64;
    if !is_local && rtt > 1800 {
        return None;
    }
    Some(rtt)
}

fn read_windows_ie_proxy_candidates(self_port: u16) -> Vec<DiscoveryCandidate> {
    let mut hkey = HKEY::default();
    // SAFETY: Reading HKCU Internet Settings proxy config with standard Win32 registry handle.
    let open_res = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            w!("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"),
            None,
            KEY_READ,
            &mut hkey,
        )
    };
    if open_res.0 != 0 {
        return Vec::new();
    }
    struct RegGuard(HKEY);
    impl Drop for RegGuard {
        fn drop(&mut self) {
            // SAFETY: Valid HKEY opened by RegOpenKeyExW.
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }
    let _guard = RegGuard(hkey);

    let mut enabled: u32 = 0;
    let mut enabled_len: u32 = std::mem::size_of::<u32>() as u32;
    let mut val_type = REG_VALUE_TYPE::default();
    // SAFETY: `enabled` is writable for `enabled_len` bytes.
    let en_res = unsafe {
        RegQueryValueExW(
            hkey,
            w!("ProxyEnable"),
            None,
            Some(&mut val_type),
            Some((&mut enabled as *mut u32).cast()),
            Some(&mut enabled_len),
        )
    };
    if en_res.0 != 0 || val_type != REG_DWORD || enabled == 0 {
        return Vec::new();
    }

    let mut byte_len: u32 = 0;
    // SAFETY: Querying required buffer length for `ProxyServer`.
    let len_res = unsafe {
        RegQueryValueExW(
            hkey,
            w!("ProxyServer"),
            None,
            Some(&mut val_type),
            None,
            Some(&mut byte_len),
        )
    };
    if len_res.0 != 0 || val_type != REG_SZ || byte_len == 0 || byte_len > 4096 {
        return Vec::new();
    }
    let mut buf = vec![0u8; byte_len as usize];
    // SAFETY: `buf` has `byte_len` writable bytes.
    let read_res = unsafe {
        RegQueryValueExW(
            hkey,
            w!("ProxyServer"),
            None,
            Some(&mut val_type),
            Some(buf.as_mut_ptr()),
            Some(&mut byte_len),
        )
    };
    if read_res.0 != 0 {
        return Vec::new();
    }
    let bytes_len = (byte_len as usize).min(buf.len());
    let u16s: Vec<u16> = buf[..bytes_len]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&w| w != 0)
        .collect();
    let raw = String::from_utf16_lossy(&u16s);
    let mut out = Vec::new();
    for entry in raw.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let (proto, auth) = if let Some((scheme, rest)) = entry.split_once('=') {
            let p = match scheme.trim().to_ascii_lowercase().as_str() {
                "socks" | "socks5" => VpnProtocol::Socks5,
                "https" => VpnProtocol::Https,
                "http" => VpnProtocol::Http,
                _ => continue,
            };
            (p, rest.trim())
        } else {
            (VpnProtocol::Auto, entry)
        };
        let Some((host, port)) = parse_authority(auth, 8080) else {
            continue;
        };
        if is_loopback_host(&host) && port == self_port {
            continue;
        }
        out.push(DiscoveryCandidate {
            id: format!("sys-proxy-{port}"),
            name: format!("Windows System Proxy ({host}:{port})"),
            country: "SYS".to_string(),
            country_code: "SYS".to_string(),
            city: "System Proxy".to_string(),
            protocol: proto,
            host,
            port,
            secure_core_entry: false,
        });
    }
    out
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
                return Err(format!("Server entry #{} contains control characters", idx + 1));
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
        let parsed = url::Url::parse(item).map_err(|e| format!("Invalid proxy URI '{item}': {e}"))?;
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

        let frag_decoded = parsed
            .fragment()
            .map(percent_decode_uri_component)
            .unwrap_or_default();
        let frag = frag_decoded.trim();
        let (country_code, city, name) = if !frag.is_empty() {
            let parts: Vec<&str> = frag.split('|').map(str::trim).collect();
            match parts.as_slice() {
                [cc, city, label, ..] => (
                    cc.to_ascii_uppercase(),
                    (*city).to_string(),
                    (*label).to_string(),
                ),
                [cc, label] => (cc.to_ascii_uppercase(), String::new(), (*label).to_string()),
                [label] => ("VPN".to_string(), String::new(), (*label).to_string()),
                _ => ("VPN".to_string(), String::new(), format!("{host}:{port}")),
            }
        } else {
            ("VPN".to_string(), String::new(), format!("{host}:{port}"))
        };

        let id = format!(
            "imported-{}-{}",
            host.replace([':', '.'], "-"),
            port
        );
        let srv = VpnServer {
            id,
            name,
            country: country_code.clone(),
            protocol,
            host,
            port,
            username,
            password,
            builtin: false,
        };
        let meta = VpnServerMeta {
            country_code,
            city,
            load_pct: 0,
            secure_core_entry: false,
            discovered: false,
            alt_ports: vec![port],
        };
        out.push((srv, meta));
    }

    if out.is_empty() {
        return Err("No valid proxy URIs found".to_string());
    }
    Ok(out)
}

struct ProbeSink {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl ProbeSink {
    fn start() -> IoResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let handle = std::thread::Builder::new()
            .name("tpt-vpn-probe-sink".to_string())
            .spawn(move || {
                for incoming in listener.incoming() {
                    if stop_c.load(Ordering::Acquire) {
                        break;
                    }
                    drop(incoming);
                }
            })
            .map_err(Error::other)?;
        Ok(Self {
            port,
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for ProbeSink {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], self.port)),
            Duration::from_millis(50),
        );
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProbeOutcome {
    Ok,
    ProtocolRejected,
    Failed,
}

fn probe_proxy_protocol_over(
    mut stream: Box<dyn TunnelStream>,
    server: &VpnServer,
    proto: VpnProtocol,
    sink_port: u16,
    allow_plaintext_auth: bool,
) -> ProbeOutcome {
    match proto {
        VpnProtocol::DirectDoh => ProbeOutcome::Ok,
        VpnProtocol::Socks5 | VpnProtocol::Auto => {
            if !is_loopback_host(&server.host) {
                return match connect_socks5_over(
                    stream,
                    server,
                    TLS_VERIFY_PROBE_HOST,
                    TLS_VERIFY_PROBE_PORT,
                ) {
                    Ok(tunneled) => {
                        if verify_tunneled_tls_integrity(tunneled) {
                            ProbeOutcome::Ok
                        } else {
                            ProbeOutcome::Failed
                        }
                    }
                    Err(e) if is_definitive_protocol_rejection(VpnProtocol::Socks5, &e) => {
                        ProbeOutcome::ProtocolRejected
                    }
                    Err(_) => ProbeOutcome::Failed,
                };
            }
            let has_auth = server
                .username
                .as_deref()
                .map(|u| !u.is_empty())
                .unwrap_or(false);
            let pkt: &[u8] = if has_auth {
                &[0x05, 0x02, 0x00, 0x02]
            } else {
                &[0x05, 0x01, 0x00]
            };
            let mut rep = [0u8; 2];
            if stream.write_all(pkt).is_err() || stream.read_exact(&mut rep).is_err() {
                return ProbeOutcome::Failed;
            }
            if rep[0] != 0x05 {
                return ProbeOutcome::Failed;
            }
            if rep[1] == 0xFF {
                return ProbeOutcome::ProtocolRejected;
            }
            ProbeOutcome::Ok
        }
        VpnProtocol::Http => probe_http_connect_over(stream, server, sink_port, allow_plaintext_auth),
        VpnProtocol::Https => {
            match SchannelStream::connect_with_timeout(stream, &server.host, Duration::from_millis(1800)) {
                Ok(tls) => probe_http_connect_over(Box::new(tls), server, sink_port, true),
                Err(e) if is_definitive_protocol_rejection(VpnProtocol::Https, &e) => {
                    ProbeOutcome::ProtocolRejected
                }
                Err(_) => ProbeOutcome::Failed,
            }
        }
    }
}

fn probe_http_connect_over(
    mut stream: Box<dyn TunnelStream>,
    server: &VpnServer,
    sink_port: u16,
    send_auth: bool,
) -> ProbeOutcome {
    let remote = !is_loopback_host(&server.host);
    let target = if remote {
        format!("{TLS_VERIFY_PROBE_HOST}:{TLS_VERIFY_PROBE_PORT}")
    } else {
        format!("127.0.0.1:{sink_port}")
    };
    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if send_auth {
        if let Some(auth) =
            basic_proxy_auth_header(server.username.as_deref(), server.password.as_deref())
        {
            req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
        }
    }
    req.push_str("Connection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() || stream.flush().is_err() {
        return ProbeOutcome::Failed;
    }
    let Some((head_bytes, leftover)) = read_http_head(&mut stream) else {
        return ProbeOutcome::Failed;
    };
    let head = String::from_utf8_lossy(&head_bytes);
    let Some(status_line) = head.lines().next() else {
        return ProbeOutcome::Failed;
    };
    if !status_line.starts_with("HTTP/1.") {
        return ProbeOutcome::Failed;
    }
    let code = status_line
        .split_ascii_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if code == 407 {
        ProbeOutcome::ProtocolRejected
    } else if remote {
        if (200..300).contains(&code) {
            let tunneled: Box<dyn TunnelStream> = if leftover.is_empty() {
                stream
            } else {
                Box::new(PrefixedStream::new(stream, leftover))
            };
            if verify_tunneled_tls_integrity(tunneled) {
                ProbeOutcome::Ok
            } else {
                ProbeOutcome::Failed
            }
        } else {
            ProbeOutcome::Failed
        }
    } else if (200..300).contains(&code) {
        ProbeOutcome::Ok
    } else {
        ProbeOutcome::Failed
    }
}

fn probe_server_samples(
    cfg: &VpnConfig,
    server: &VpnServer,
    doh: &DohResolver,
    samples: usize,
    sink_port: u16,
    runtime: Option<&VpnRuntime>,
) -> VpnServerMetrics {
    probe_server_samples_with_timeout(
        cfg,
        server,
        doh,
        samples,
        sink_port,
        runtime,
        Duration::from_millis(2500),
    )
}

fn probe_server_samples_with_timeout(
    cfg: &VpnConfig,
    server: &VpnServer,
    doh: &DohResolver,
    samples: usize,
    sink_port: u16,
    runtime: Option<&VpnRuntime>,
    remote_timeout: Duration,
) -> VpnServerMetrics {
    let meta = cfg.server_meta.get(&server.id);
    let load_pct = meta.map(|m| m.load_pct).unwrap_or(0);
    let country_code = meta
        .map(|m| m.country_code.clone())
        .filter(|c| !c.is_empty())
        .unwrap_or_else(|| server.country.clone());
    let city = meta.map(|m| m.city.clone()).unwrap_or_default();
    let secure_core_entry = meta.map(|m| m.secure_core_entry).unwrap_or(false);
    let discovered = meta.map(|m| m.discovered).unwrap_or(false);
    let alt_ports = meta
        .map(|m| m.alt_ports.clone())
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| vec![server.port]);

    let proto = effective_protocol(cfg, server);
    let port = effective_port(cfg, server);
    let (probe_host, probe_port) = if proto == VpnProtocol::DirectDoh {
        let doh_url = cfg
            .doh_provider
            .resolve_url(cfg.doh_custom_url.as_deref())
            .unwrap_or("https://cloudflare-dns.com/dns-query");
        if let Ok(parsed) = url::Url::parse(doh_url) {
            let h = parsed
                .host_str()
                .map(doh_bootstrap_host)
                .unwrap_or("1.1.1.1")
                .to_string();
            let p = parsed.port_or_known_default().unwrap_or(443);
            (h, p)
        } else {
            ("1.1.1.1".to_string(), 443)
        }
    } else {
        (server.host.clone(), port)
    };

    let timeout = if is_loopback_host(&probe_host) {
        Duration::from_millis(450)
    } else {
        remote_timeout
    };

    let mut detected_proto = if proto == VpnProtocol::Auto {
        runtime.and_then(|rt| rt.get_detected_protocol(server, port))
    } else {
        None
    };

    let server_doh_provider = effective_direct_doh_provider(cfg, false);
    let self_port = runtime
        .map(|rt| rt.local_port.load(Ordering::Relaxed))
        .unwrap_or(0);
    let mut rtts = Vec::with_capacity(samples);
    for _ in 0..samples {
        if runtime.is_some_and(|rt| rt.shutdown.load(Ordering::Acquire)) {
            break;
        }
        if proto == VpnProtocol::Auto {
            if let Some(dp) = detected_proto {
                let start = Instant::now();
                let outcome = match connect_host_port_with_doh_checked(
                    &probe_host,
                    probe_port,
                    timeout,
                    server_doh_provider,
                    cfg.doh_custom_url.as_deref(),
                    doh,
                    self_port,
                ) {
                    Ok(stream) => {
                        let _ = stream.set_read_timeout(Some(timeout));
                        let _ = stream.set_write_timeout(Some(timeout));
                        probe_proxy_protocol_over(Box::new(stream), server, dp, sink_port, true)
                    }
                    Err(_) => ProbeOutcome::Failed,
                };
                match outcome {
                    ProbeOutcome::Ok => {
                        rtts.push(start.elapsed().as_millis().max(1) as u64);
                        continue;
                    }
                    ProbeOutcome::ProtocolRejected => continue,
                    ProbeOutcome::Failed => {
                        detected_proto = None;
                        if let Some(rt) = runtime {
                            rt.evict_detected_protocol(server, port);
                        }
                    }
                }
            }

            let try_order = auto_try_order(probe_port);
            for cand_p in try_order {
                let start = Instant::now();
                let Ok(stream) = connect_host_port_with_doh_checked(
                    &probe_host,
                    probe_port,
                    timeout,
                    server_doh_provider,
                    cfg.doh_custom_url.as_deref(),
                    doh,
                    self_port,
                ) else {
                    break;
                };
                let _ = stream.set_read_timeout(Some(timeout));
                let _ = stream.set_write_timeout(Some(timeout));
                match probe_proxy_protocol_over(
                    Box::new(stream),
                    server,
                    cand_p,
                    sink_port,
                    cand_p != VpnProtocol::Http,
                ) {
                    ProbeOutcome::Ok => {
                        detected_proto = Some(cand_p);
                        rtts.push(start.elapsed().as_millis().max(1) as u64);
                        break;
                    }
                    ProbeOutcome::ProtocolRejected => {
                        if cand_p == VpnProtocol::Http
                            && server.username.as_deref().is_some_and(|u| !u.is_empty())
                        {
                            // Peer confirmed HTTP proxy via 407; retry once with credentials.
                            if let Ok(auth_stream) = connect_host_port_with_doh_checked(
                                &probe_host,
                                probe_port,
                                timeout,
                                server_doh_provider,
                                cfg.doh_custom_url.as_deref(),
                                doh,
                                self_port,
                            ) {
                                let _ = auth_stream.set_read_timeout(Some(timeout));
                                let _ = auth_stream.set_write_timeout(Some(timeout));
                                if probe_proxy_protocol_over(
                                    Box::new(auth_stream),
                                    server,
                                    VpnProtocol::Http,
                                    sink_port,
                                    true,
                                ) == ProbeOutcome::Ok
                                {
                                    detected_proto = Some(VpnProtocol::Http);
                                    rtts.push(start.elapsed().as_millis().max(1) as u64);
                                    break;
                                }
                            }
                        }
                        detected_proto = Some(cand_p);
                        break;
                    }
                    ProbeOutcome::Failed => {}
                }
            }
        } else {
            let start = Instant::now();
            let ok = match connect_host_port_with_doh_checked(
                &probe_host,
                probe_port,
                timeout,
                server_doh_provider,
                cfg.doh_custom_url.as_deref(),
                doh,
                self_port,
            ) {
                Ok(stream) => {
                    let _ = stream.set_read_timeout(Some(timeout));
                    let _ = stream.set_write_timeout(Some(timeout));
                    probe_proxy_protocol_over(Box::new(stream), server, proto, sink_port, true)
                        == ProbeOutcome::Ok
                }
                Err(_) => false,
            };
            if ok {
                rtts.push(start.elapsed().as_millis().max(1) as u64);
            }
        }
    }

    if proto == VpnProtocol::Auto {
        if let (Some(rt), Some(dp)) = (runtime, detected_proto) {
            rt.set_detected_protocol(server, port, dp);
        }
    }

    let ok_count = rtts.len();
    let loss_pct = ((samples.saturating_sub(ok_count) * 100)
        .checked_div(samples)
        .unwrap_or(100)) as u8;
    if ok_count == 0 {
        return VpnServerMetrics {
            country_code,
            city,
            load_pct,
            latency_ms: None,
            jitter_ms: None,
            loss_pct,
            route_score: None,
            reachable: false,
            secure_core_entry,
            discovered,
            alt_ports,
        };
    }

    rtts.sort_unstable();
    let median = rtts[ok_count / 2];
    let mut devs: Vec<u64> = rtts.iter().map(|&r| r.abs_diff(median)).collect();
    devs.sort_unstable();
    let jitter = devs[devs.len() / 2];
    let route_score = median + 2 * jitter + 25 * u64::from(loss_pct) + u64::from(load_pct) / 4;

    VpnServerMetrics {
        country_code,
        city,
        load_pct,
        latency_ms: Some(median),
        jitter_ms: Some(jitter),
        loss_pct,
        route_score: Some(route_score),
        reachable: true,
        secure_core_entry,
        discovered,
        alt_ports,
    }
}

fn probe_all_servers_internal(runtime: &Arc<VpnRuntime>) {
    probe_all_servers_internal_with_budget(runtime, 3, Duration::from_millis(2500));
}

fn probe_all_servers_internal_with_budget(
    runtime: &Arc<VpnRuntime>,
    samples: usize,
    remote_timeout: Duration,
) {
    if runtime.shutdown.load(Ordering::Acquire) {
        return;
    }
    let (cfg, probe_epoch) = match runtime.config.read() {
        Ok(c) => (Arc::clone(&c), runtime.config_epoch.load(Ordering::Acquire)),
        Err(_) => return,
    };
    let needs_sink = cfg.servers.iter().any(|s| {
        !matches!(
            effective_protocol(&cfg, s),
            VpnProtocol::DirectDoh | VpnProtocol::Socks5
        )
    });
    let _probe_sink = if needs_sink {
        ProbeSink::start().ok()
    } else {
        None
    };
    let sink_port = _probe_sink.as_ref().map(|s| s.port).unwrap_or(0);
    let servers_to_probe: Vec<VpnServer> = if cfg.multihop_enabled {
        // When multi-hop is active, only probe entry-hop candidates and direct-doh from the client IP;
        // never directly probe exit servers from the user's real IP.
        cfg.servers
            .iter()
            .filter(|s| {
                s.id == "direct-doh"
                    || cfg
                        .entry_server_id
                        .as_deref()
                        .is_some_and(|eid| eid == s.id)
                    || cfg
                        .server_meta
                        .get(&s.id)
                        .is_some_and(|m| m.secure_core_entry)
            })
            .cloned()
            .collect()
    } else {
        cfg.servers.clone()
    };
    let next_metrics: BTreeMap<String, VpnServerMetrics> = probe_servers_bounded(
        runtime,
        &cfg,
        &servers_to_probe,
        samples,
        sink_port,
        Some(remote_timeout),
    )
    .into_iter()
    .collect();
    if runtime.shutdown.load(Ordering::Acquire)
        || runtime.config_epoch.load(Ordering::Acquire) != probe_epoch
    {
        return;
    }
    if let Ok(mut guard) = runtime.server_metrics.write() {
        if runtime.config_epoch.load(Ordering::Acquire) != probe_epoch {
            return;
        }
        runtime.sync_pub_cooldowns_from_map(&next_metrics, true);
        *guard = next_metrics;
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

fn should_hard_block_kill_switch(cfg: &VpnConfig, _runtime: &VpnRuntime) -> bool {
    cfg.kill_switch
}

fn optimize_route_internal(runtime: &Arc<VpnRuntime>) {
    optimize_route_internal_inner(runtime, true, None, false);
}

fn optimize_route_startup_with_epoch(runtime: &Arc<VpnRuntime>, expected_epoch: u64) {
    optimize_route_internal_inner(runtime, true, Some(expected_epoch), true);
}

fn optimize_route_internal_with_epoch(runtime: &Arc<VpnRuntime>, expected_epoch: u64) {
    optimize_route_internal_inner(runtime, true, Some(expected_epoch), false);
}

fn optimize_route_internal_inner(
    runtime: &Arc<VpnRuntime>,
    reprobe: bool,
    expected_epoch: Option<u64>,
    startup_budget: bool,
) {
    if runtime.shutdown.load(Ordering::Acquire) {
        return;
    }
    if reprobe {
        if startup_budget {
            // Startup gate waits at most 5s, so keep initial probe within 1 sample / 1s connect-read timeout.
            probe_all_servers_internal_with_budget(runtime, 1, Duration::from_millis(1000));
        } else {
            probe_all_servers_internal(runtime);
        }
    }
    if runtime.shutdown.load(Ordering::Acquire) {
        return;
    }
    let metrics = runtime
        .server_metrics
        .read()
        .map(|m| m.clone())
        .unwrap_or_default();

    let mut telemetry = RouteTelemetry {
        candidates_probed: metrics.len(),
        direct_latency_ms: metrics.get("direct-doh").and_then(|m| m.latency_ms),
        last_optimized_epoch_ms: epoch_ms(),
        ..Default::default()
    };

    let cfg_snapshot = runtime.config_arc();
    let mut best_multihop: Option<(String, String, u64, u64)> = None;
    let mut current_multihop_score: Option<u64> = None;
    if cfg_snapshot.multihop_enabled {
        let is_sc_entry = |s: &VpnServer| -> bool {
            cfg_snapshot
                .server_meta
                .get(&s.id)
                .map(|m| m.secure_core_entry)
                .unwrap_or(false)
                || metrics
                    .get(&s.id)
                    .map(|m| m.secure_core_entry)
                    .unwrap_or(false)
        };
        let pairs: Vec<(VpnServer, VpnServer)> = if cfg_snapshot.auto_optimize_route {
            let entries: Vec<VpnServer> = cfg_snapshot
                .servers
                .iter()
                .filter(|s| {
                    effective_protocol(&cfg_snapshot, s) != VpnProtocol::DirectDoh
                        && metrics.get(&s.id).map(|m| m.reachable).unwrap_or(false)
                })
                .cloned()
                .collect();
            let preferred_entries: Vec<VpnServer> = {
                let sc: Vec<VpnServer> = entries
                    .iter()
                    .filter(|s| is_sc_entry(s))
                    .cloned()
                    .collect();
                if sc.is_empty() { entries.clone() } else { sc }
            };
            let mut preferred_entries = preferred_entries;
            preferred_entries.sort_by_key(|s| {
                metrics
                    .get(&s.id)
                    .and_then(|m| m.route_score)
                    .unwrap_or(u64::MAX)
            });
            preferred_entries.truncate(4);
            let mut preferred_exits: Vec<VpnServer> = {
                // Exits are never direct-probed from client IP in multi-hop mode;
                // select non-DirectDoh non-entry candidates and probe them exclusively through entry hops.
                let non_sc: Vec<VpnServer> = cfg_snapshot
                    .servers
                    .iter()
                    .filter(|s| {
                        effective_protocol(&cfg_snapshot, s) != VpnProtocol::DirectDoh
                            && !is_sc_entry(s)
                    })
                    .cloned()
                    .collect();
                if non_sc.is_empty() { entries.clone() } else { non_sc }
            };
            preferred_exits.sort_by_key(|s| {
                metrics
                    .get(&s.id)
                    .and_then(|m| m.route_score)
                    .unwrap_or(u64::MAX)
            });
            preferred_exits.truncate(4);
            let mut list = Vec::new();
            for entry in &preferred_entries {
                for exit in &preferred_exits {
                    if entry.id != exit.id {
                        list.push((entry.clone(), exit.clone()));
                    }
                }
            }
            list
        } else if let (Some(entry_id), Some(exit)) = (
            cfg_snapshot.entry_server_id.as_deref(),
            cfg_snapshot.active_server(),
        ) {
            if let Some(entry) = cfg_snapshot
                .servers
                .iter()
                .find(|s| s.id == entry_id && s.id != exit.id)
            {
                if effective_protocol(&cfg_snapshot, entry) != VpnProtocol::DirectDoh
                    && effective_protocol(&cfg_snapshot, exit) != VpnProtocol::DirectDoh
                    && metrics.get(&entry.id).map(|m| m.reachable).unwrap_or(false)
                {
                    vec![(entry.clone(), exit.clone())]
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        let _probe_sink = if !pairs.is_empty() {
            ProbeSink::start().ok()
        } else {
            None
        };
        let sink_port = _probe_sink.as_ref().map(|s| s.port).unwrap_or(0);

        let mhop_deadline = Instant::now()
            + if startup_budget {
                Duration::from_secs(4)
            } else {
                Duration::from_secs(12)
            };
        for (entry, exit) in &pairs {
            if Instant::now() >= mhop_deadline {
                break;
            }
            if runtime.shutdown.load(Ordering::Acquire)
                || expected_epoch
                    .is_some_and(|epoch| runtime.config_epoch.load(Ordering::Acquire) != epoch)
            {
                return;
            }
            let entry_proto = effective_protocol(&cfg_snapshot, entry);
            let entry_port = effective_port(&cfg_snapshot, entry);
            let exit_proto = effective_protocol(&cfg_snapshot, exit);
            let exit_port = effective_port(&cfg_snapshot, exit);

            let candidates: Vec<VpnProtocol> = if exit_proto == VpnProtocol::Auto {
                if let Some(cp) = runtime.get_detected_protocol(exit, exit_port) {
                    let mut list = vec![cp];
                    for cand in auto_try_order(exit_port) {
                        if cand != cp {
                            list.push(cand);
                        }
                    }
                    list
                } else {
                    auto_try_order(exit_port).to_vec()
                }
            } else {
                vec![exit_proto]
            };

            let mut matched_rtt: Option<u64> = None;
            let mhop_timeout = if startup_budget {
                Duration::from_millis(1000)
            } else {
                Duration::from_secs(3)
            };
            let mhop_io_timeout = if startup_budget {
                Duration::from_millis(1000)
            } else {
                Duration::from_secs(2)
            };
            for (idx, cand) in candidates.iter().copied().enumerate() {
                let start = Instant::now();
                let Ok(entry_stream) = connect_via_server_with_timeout_inner(
                    entry,
                    entry_proto,
                    entry_port,
                    &exit.host,
                    exit_port,
                    effective_direct_doh_provider(&cfg_snapshot, false),
                    cfg_snapshot.doh_custom_url.as_deref(),
                    &runtime.doh,
                    mhop_timeout,
                    Some(runtime.as_ref()),
                ) else {
                    break;
                };
                let _ = entry_stream.set_io_timeouts(Some(mhop_io_timeout));
                let allow_plaintext_auth = exit_proto != VpnProtocol::Auto || cand != VpnProtocol::Http;
                match probe_proxy_protocol_over(
                    entry_stream,
                    exit,
                    cand,
                    sink_port,
                    allow_plaintext_auth,
                ) {
                    ProbeOutcome::Ok => {
                        if exit_proto == VpnProtocol::Auto {
                            runtime.set_detected_protocol(exit, exit_port, cand);
                        }
                        matched_rtt = Some(start.elapsed().as_millis().max(1) as u64);
                        break;
                    }
                    ProbeOutcome::ProtocolRejected => {
                        if exit_proto == VpnProtocol::Auto && idx == 0 {
                            runtime.set_detected_protocol(exit, exit_port, cand);
                        }
                        break;
                    }
                    ProbeOutcome::Failed => {
                        if exit_proto == VpnProtocol::Auto && idx == 0 {
                            runtime.evict_detected_protocol(exit, exit_port);
                        }
                    }
                }
            }

            if let Some(rtt) = matched_rtt {
                let exit_score = metrics
                    .get(&exit.id)
                    .and_then(|m| m.route_score)
                    .unwrap_or(rtt);
                let score = rtt + exit_score / 2;
                if cfg_snapshot.entry_server_id.as_deref() == Some(entry.id.as_str())
                    && cfg_snapshot.active_server_id == exit.id
                {
                    current_multihop_score = Some(score);
                }
                if best_multihop
                    .as_ref()
                    .map(|(_, _, best_s, _)| score < *best_s)
                    .unwrap_or(true)
                {
                    best_multihop = Some((entry.id.clone(), exit.id.clone(), score, rtt));
                }
            }
        }
    }

    if runtime.shutdown.load(Ordering::Acquire)
        || expected_epoch.is_some_and(|epoch| runtime.config_epoch.load(Ordering::Acquire) != epoch)
    {
        return;
    }

    if let Ok(mut cfg_arc) = runtime.config.write() {
        if expected_epoch.is_some_and(|epoch| runtime.config_epoch.load(Ordering::Acquire) != epoch)
        {
            return;
        }
        let cfg = Arc::make_mut(&mut cfg_arc);
        let current_id = cfg.active_server_id.clone();
        let current_metric = metrics.get(&current_id).cloned();
        let current_is_tunnel = cfg
            .active_server()
            .map(|s| effective_protocol(cfg, s) != VpnProtocol::DirectDoh)
            .unwrap_or(false);

        if cfg.auto_optimize_route {
            let mut config_mutated = false;
            if cfg.multihop_enabled {
                if let Some((entry_id, exit_id, best_score, _)) =
                    best_multihop.as_ref().filter(|(en, ex, _, _)| {
                        en != ex
                            && cfg.servers.iter().any(|s| &s.id == en)
                            && cfg.servers.iter().any(|s| &s.id == ex)
                    })
                {
                    let should_switch = match current_multihop_score {
                        Some(cur_score) => *best_score + 10 < cur_score,
                        None => true,
                    };
                    if should_switch {
                        if cfg.active_server_id != *exit_id {
                            cfg.port_override = None;
                            cfg.protocol_override = None;
                        }
                        cfg.entry_server_id = Some(entry_id.clone());
                        cfg.active_server_id = exit_id.clone();
                        cfg.normalize();
                        config_mutated = true;
                    }
                }
            } else {
                let current_active = cfg.active_server();
                let locked_region: Option<String> = current_active
                    .filter(|s| {
                        s.id.starts_with("pub-")
                            && effective_protocol(cfg, s) != VpnProtocol::DirectDoh
                    })
                    .map(|s| server_country_code(cfg, s).to_string())
                    .filter(|cc| !cc.is_empty());

                let best_tunnel = cfg
                    .servers
                    .iter()
                    .filter(|s| effective_protocol(cfg, s) != VpnProtocol::DirectDoh)
                    .filter(|s| match locked_region.as_deref() {
                        Some(cc) => server_country_code(cfg, s).eq_ignore_ascii_case(cc),
                        None => true,
                    })
                    .filter_map(|s| {
                        let m = metrics.get(&s.id)?;
                        if !m.reachable {
                            return None;
                        }
                        let is_vn = server_country_code(cfg, s).eq_ignore_ascii_case("VN");
                        Some((s.id.clone(), m.route_score?, is_vn))
                    })
                    .min_by_key(|(_, score, is_vn)| (*is_vn, *score));

                if let Some((best_id, best_score, best_is_vn)) = best_tunnel {
                    let current_is_vn = cfg
                        .active_server()
                        .map(|s| server_country_code(cfg, s).eq_ignore_ascii_case("VN"))
                        .unwrap_or(false);
                    let hysteresis = if current_id.starts_with("pub-") {
                        120
                    } else {
                        10
                    };
                    let should_switch = match &current_metric {
                        None => true,
                        Some(cm) if !cm.reachable => true,
                        Some(cm) => {
                            let cur_score = cm.route_score.unwrap_or(u64::MAX);
                            !current_is_tunnel
                                || (current_is_vn && !best_is_vn)
                                || best_score + hysteresis < cur_score
                        }
                    };
                    if should_switch {
                        if cfg.active_server_id != best_id {
                            cfg.port_override = None;
                            cfg.protocol_override = None;
                        }
                        cfg.active_server_id = best_id;
                        cfg.normalize();
                        config_mutated = true;
                    }
                } else if locked_region.is_none()
                    && !cfg.kill_switch
                    && !current_metric.as_ref().map(|m| m.reachable).unwrap_or(false)
                    && cfg.servers.iter().any(|s| s.id == "direct-doh")
                {
                    // Fall back to DirectDoH only when no real region is selected (or only unconfigured localhost presets exist).
                    if cfg.active_server_id != "direct-doh" {
                        cfg.port_override = None;
                        cfg.protocol_override = None;
                    }
                    cfg.active_server_id = "direct-doh".to_string();
                    cfg.normalize();
                    config_mutated = true;
                }
            }
            if config_mutated {
                runtime.config_epoch.fetch_add(1, Ordering::Release);
                runtime.tunnel_epoch.fetch_add(1, Ordering::Release);
            }
        }

        let final_active = cfg.active_server().cloned();
        let final_metric = final_active
            .as_ref()
            .and_then(|s| metrics.get(&s.id))
            .cloned();

        let multihop_valid = cfg.multihop_enabled
            && cfg
                .entry_server_id
                .as_deref()
                .map(str::trim)
                .filter(|id| !id.is_empty())
                .and_then(|eid| cfg.servers.iter().find(|s| s.id == eid))
                .zip(final_active.as_ref())
                .map(|(en, ex)| {
                    en.id != ex.id
                        && effective_protocol(cfg, en) != VpnProtocol::DirectDoh
                        && effective_protocol(cfg, ex) != VpnProtocol::DirectDoh
                })
                .unwrap_or(false);

        telemetry.active_route_label = if cfg.multihop_enabled {
            if multihop_valid {
                let entry_name = cfg
                    .entry_server_id
                    .as_ref()
                    .and_then(|id| cfg.servers.iter().find(|s| &s.id == id))
                    .map(|s| s.name.as_str())
                    .unwrap_or("Entry");
                let exit_name = final_active
                    .as_ref()
                    .map(|s| s.name.as_str())
                    .unwrap_or("Exit");
                format!("{entry_name} -> {exit_name}")
            } else {
                "Multi-hop unavailable".to_string()
            }
        } else {
            final_active
                .as_ref()
                .map(|s| format!("{} ({})", s.name, s.country))
                .unwrap_or_else(|| "None".to_string())
        };

        let optimized_lat = if cfg.multihop_enabled {
            if multihop_valid {
                best_multihop.as_ref().map(|(_, _, _, rtt)| *rtt)
            } else {
                None
            }
        } else {
            best_multihop
                .as_ref()
                .map(|(_, _, _, rtt)| *rtt)
                .or_else(|| final_metric.as_ref().and_then(|m| m.latency_ms))
        };
        telemetry.optimized_latency_ms = optimized_lat;
        telemetry.jitter_ms = final_metric.as_ref().and_then(|m| m.jitter_ms);
        telemetry.saved_ms = match (telemetry.direct_latency_ms, optimized_lat) {
            (Some(d), Some(o)) => Some(d as i64 - o as i64),
            _ => None,
        };

        if let Some(lat) = optimized_lat {
            runtime.last_latency_ms.store(lat, Ordering::Relaxed);
            if cfg.enabled {
                runtime.set_error(None);
            }
        } else if cfg.enabled {
            runtime.last_latency_ms.store(NO_LATENCY, Ordering::Relaxed);
            if cfg.multihop_enabled {
                runtime.set_error(Some(
                    "Multi-hop requires at least two reachable VPN servers".to_string(),
                ));
            }
        }
    }

    if let Ok(mut guard) = runtime.route_telemetry.write() {
        *guard = telemetry;
    }
    runtime.notify_state_change(true);
}

pub fn is_host_bypassed(host: &str, patterns: &[String]) -> bool {
    let clean = host
        .trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty() {
        return false;
    }
    let host_ip = clean.parse::<IpAddr>().ok().map(normalize_ip_addr);
    for pat in patterns {
        let p = pat.trim().trim_end_matches('.').to_ascii_lowercase();
        if p.is_empty() {
            continue;
        }
        if let Some((net_str, prefix_str)) = p.split_once('/') {
            let net_clean = net_str
                .trim()
                .trim_end_matches('.')
                .trim_matches(['[', ']'])
                .trim_end_matches('.');
            if let (Some(h_ip), Ok(raw_net_ip), Ok(raw_prefix)) = (
                host_ip,
                net_clean.parse::<IpAddr>(),
                prefix_str.trim().parse::<u32>(),
            ) {
                let (net_ip, prefix_opt) = match raw_net_ip {
                    IpAddr::V6(v6) => {
                        if let IpAddr::V4(v4) = normalize_ip_addr(IpAddr::V6(v6)) {
                            if raw_prefix <= 128 {
                                (IpAddr::V4(v4), raw_prefix.checked_sub(96))
                            } else {
                                (IpAddr::V4(v4), None)
                            }
                        } else {
                            (IpAddr::V6(v6), (raw_prefix <= 128).then_some(raw_prefix))
                        }
                    }
                    IpAddr::V4(v4) => (IpAddr::V4(v4), (raw_prefix <= 32).then_some(raw_prefix)),
                };
                if let Some(prefix) = prefix_opt {
                    match (h_ip, net_ip) {
                        (IpAddr::V4(h4), IpAddr::V4(n4)) if prefix <= 32 => {
                            let mask = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
                            if (u32::from(h4) & mask) == (u32::from(n4) & mask) {
                                return true;
                            }
                        }
                        (IpAddr::V6(h6), IpAddr::V6(n6)) if prefix <= 128 => {
                            let mask = if prefix == 0 { 0 } else { !0u128 << (128 - prefix) };
                            if (u128::from(h6) & mask) == (u128::from(n6) & mask) {
                                return true;
                            }
                        }
                        _ => {}
                    }
                }
            }
            continue;
        }
        if let Some(suffix) = p.strip_prefix("*.") {
            if !suffix.is_empty() && (clean == suffix || clean.ends_with(&format!(".{suffix}"))) {
                return true;
            }
            continue;
        }
        if let Some(suffix) = p.strip_prefix('.') {
            if !suffix.is_empty() && (clean == suffix || clean.ends_with(&format!(".{suffix}"))) {
                return true;
            }
            continue;
        }
        let pat_clean = p.trim_matches(['[', ']']).trim_end_matches('.');
        if let (Some(h_ip), Ok(p_ip)) = (host_ip, pat_clean.parse::<IpAddr>().map(normalize_ip_addr)) {
            if h_ip == p_ip {
                return true;
            }
        }
        if clean == pat_clean {
            return true;
        }
    }
    false
}

pub fn parse_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| {
            c.is_whitespace()
                || c == '/'
                || c == '\\'
                || c == '?'
                || c == '#'
                || c == '@'
                || c.is_control()
        })
    {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        if host.is_empty() || host.contains('[') {
            return None;
        }
        let after = &rest[end + 1..];
        let after_dot = after.strip_prefix('.').unwrap_or(after);
        if let Some(port_str) = after_dot.strip_prefix(':') {
            let port = port_str.parse::<u16>().ok()?;
            return (port > 0).then(|| (host.to_string(), port));
        }
        return after_dot.is_empty().then(|| (host.to_string(), default_port));
    }
    if trimmed.contains(':') {
        if let Some((host, port_str)) = trimmed.rsplit_once(':') {
            if !host.is_empty() && !host.contains(':') {
                if let Ok(port) = port_str.parse::<u16>() {
                    return (port > 0).then(|| (host.to_string(), port));
                }
            }
        }
        return None;
    }
    Some((trimmed.to_string(), default_port))
}

fn check_netshield(runtime: &Arc<VpnRuntime>, cfg: &VpnConfig, host: &str) -> bool {
    if !cfg.enabled || cfg.netshield == NetShieldMode::Off || is_loopback_host(host) {
        return false;
    }
    let checker = runtime
        .netshield_checker
        .read()
        .ok()
        .and_then(|g| g.clone());
    let Some(checker) = checker else {
        return false;
    };
    let clean = host
        .trim()
        .trim_end_matches('.')
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let Some(cat) = checker(&clean, cfg.netshield) else {
        return false;
    };
    let blocked = match (cfg.netshield, cat) {
        (NetShieldMode::Off, _) => false,
        (NetShieldMode::MalwareOnly, NetShieldCategory::Malware) => true,
        (NetShieldMode::MalwareOnly, _) => false,
        (NetShieldMode::AdsTrackersMalware, _) => true,
    };
    if blocked {
        match cat {
            NetShieldCategory::Ad => {
                runtime.netshield_ads_blocked.fetch_add(1, Ordering::Relaxed);
            }
            NetShieldCategory::Tracker => {
                runtime
                    .netshield_trackers_blocked
                    .fetch_add(1, Ordering::Relaxed);
            }
            NetShieldCategory::Malware => {
                runtime
                    .netshield_malware_blocked
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        runtime.notify_state_change(false);
    }
    blocked
}

enum HttpBodyFraming {
    None,
    ContentLength(usize),
    Chunked,
}

enum RespBodyFraming {
    None,
    ContentLength(usize),
    Chunked,
    CloseDelimited,
}

enum HttpExchangeOutcome {
    KeepAlive {
        status_code: u16,
    },
    Close {
        got_resp_head: bool,
        client_or_req_err: bool,
        status_code: Option<u16>,
    },
}

fn probe_servers_bounded(
    runtime: &Arc<VpnRuntime>,
    cfg: &VpnConfig,
    servers: &[VpnServer],
    samples: usize,
    sink_port: u16,
    remote_timeout: Option<Duration>,
) -> Vec<(String, VpnServerMetrics)> {
    let queue: Arc<Mutex<std::collections::VecDeque<VpnServer>>> =
        Arc::new(Mutex::new(servers.iter().cloned().collect()));
    let results: Arc<Mutex<Vec<(String, VpnServerMetrics)>>> = Arc::new(Mutex::new(Vec::new()));
    let worker_count = servers.len().min(12);
    let mut handles = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let q = Arc::clone(&queue);
        let res = Arc::clone(&results);
        let cfg_c = cfg.clone();
        let rt_c = Arc::clone(runtime);
        if let Ok(h) = std::thread::Builder::new()
            .name("tpt-vpn-probe".to_string())
            .spawn(move || loop {
                let srv = q.lock().ok().and_then(|mut g| g.pop_front());
                let Some(srv) = srv else { break };
                let m = match remote_timeout {
                    Some(timeout) => probe_server_samples_with_timeout(
                        &cfg_c,
                        &srv,
                        &rt_c.doh,
                        samples,
                        sink_port,
                        Some(&rt_c),
                        timeout,
                    ),
                    None => probe_server_samples(&cfg_c, &srv, &rt_c.doh, samples, sink_port, Some(&rt_c)),
                };
                if let Ok(mut out) = res.lock() {
                    out.push((srv.id, m));
                }
            })
        {
            handles.push(h);
        }
    }
    for h in handles {
        let _ = h.join();
    }
    Arc::try_unwrap(results)
        .ok()
        .and_then(|m| m.into_inner().ok())
        .unwrap_or_default()
}

enum HttpForwardUpstream {
    HttpProxy {
        stream: Box<dyn TunnelStream>,
        server: VpnServer,
        port: u16,
        is_auto: bool,
    },
    Tunnel(Box<dyn TunnelStream>),
}

#[allow(clippy::too_many_arguments)]
fn connect_http_forwarding_with_failover(
    cfg: &VpnConfig,
    server: &VpnServer,
    srv_port: u16,
    proto: VpnProtocol,
    target_host: &str,
    target_port: u16,
    doh: &DohResolver,
    runtime: &VpnRuntime,
    start_tunnel_epoch: Option<&mut u64>,
) -> Result<HttpForwardUpstream, String> {
    let timeout = if server.id.starts_with("pub-") {
        Duration::from_secs(5)
    } else {
        Duration::from_secs(10)
    };
    let server_doh_provider = effective_direct_doh_provider(cfg, false);
    let self_port = runtime.local_port.load(Ordering::Relaxed);
    let mut first_err = match connect_host_port_with_doh_checked(
        &server.host,
        srv_port,
        timeout,
        server_doh_provider,
        cfg.doh_custom_url.as_deref(),
        doh,
        self_port,
    ) {
        Ok(s) => {
            return Ok(HttpForwardUpstream::HttpProxy {
                stream: Box::new(s),
                server: server.clone(),
                port: srv_port,
                is_auto: proto == VpnProtocol::Auto,
            });
        }
        Err(e) => e.to_string(),
    };

    if is_transient_proxy_error(&first_err) {
        std::thread::sleep(Duration::from_millis(150));
        match connect_host_port_with_doh_checked(
            &server.host,
            srv_port,
            Duration::from_secs(4),
            server_doh_provider,
            cfg.doh_custom_url.as_deref(),
            doh,
            self_port,
        ) {
            Ok(s) => {
                return Ok(HttpForwardUpstream::HttpProxy {
                    stream: Box::new(s),
                    server: server.clone(),
                    port: srv_port,
                    is_auto: proto == VpnProtocol::Auto,
                });
            }
            Err(e) => first_err = e.to_string(),
        }
    }

    if proto == VpnProtocol::Auto {
        runtime.evict_detected_protocol(server, srv_port);
    }

    if server.id.starts_with("pub-") {
        let exit_cc = server_country_code(cfg, server);
        let metrics_snap = runtime
            .server_metrics
            .read()
            .ok()
            .map(|g| g.clone())
            .unwrap_or_default();
        let now = Instant::now();
        let mut backups: Vec<(&VpnServer, bool, u64)> = cfg
            .servers
            .iter()
            .filter(|s| {
                if s.id == server.id
                    || !s.id.starts_with("pub-")
                    || !server_country_code(cfg, s).eq_ignore_ascii_case(exit_cc)
                {
                    return false;
                }
                !metrics_snap
                    .get(&s.id)
                    .is_some_and(|m| runtime.is_pub_unreachable_in_cooldown(&s.id, m, now))
            })
            .map(|s| {
                let m = metrics_snap.get(&s.id);
                let reachable = m.is_some_and(|x| x.reachable);
                let lat = m.and_then(|x| x.latency_ms).unwrap_or(u64::MAX);
                (s, reachable, lat)
            })
            .collect();
        backups.sort_by_key(|(_, reachable, lat)| (!*reachable, *lat));

        for (backup, _, _) in backups.into_iter().take(2) {
            let b_proto = effective_protocol(cfg, backup);
            let b_port = effective_port(cfg, backup);
            let b_cached = if b_proto == VpnProtocol::Auto {
                runtime.get_detected_protocol(backup, b_port)
            } else {
                None
            };
            let b_http_fwd = b_proto == VpnProtocol::Http || b_cached == Some(VpnProtocol::Http);
            let res: Result<HttpForwardUpstream, String> = if b_http_fwd {
                connect_host_port_with_doh_checked(
                    &backup.host,
                    b_port,
                    Duration::from_secs(4),
                    server_doh_provider,
                    cfg.doh_custom_url.as_deref(),
                    doh,
                    self_port,
                )
                .map(|s| HttpForwardUpstream::HttpProxy {
                    stream: Box::new(s),
                    server: backup.clone(),
                    port: b_port,
                    is_auto: b_proto == VpnProtocol::Auto,
                })
                .map_err(|e| e.to_string())
            } else {
                connect_via_server_with_timeout_inner(
                    backup,
                    b_proto,
                    b_port,
                    target_host,
                    target_port,
                    server_doh_provider,
                    cfg.doh_custom_url.as_deref(),
                    doh,
                    Duration::from_secs(4),
                    Some(runtime),
                )
                .map(HttpForwardUpstream::Tunnel)
            };
            if let Ok(ok_val) = res {
                runtime.mark_pub_unreachable(&server.id);
                runtime.mark_pub_reachable(&backup.id);
                if let Ok(mut wcfg_arc) = runtime.config.write() {
                    if wcfg_arc.active_server_id == server.id {
                        let wcfg = Arc::make_mut(&mut wcfg_arc);
                        wcfg.active_server_id = backup.id.clone();
                        wcfg.port_override = None;
                        wcfg.protocol_override = None;
                        wcfg.normalize();
                        runtime.config_epoch.fetch_add(1, Ordering::Release);
                        let prev = runtime.tunnel_epoch.fetch_add(1, Ordering::Release);
                        if let Some(ep) = start_tunnel_epoch {
                            if *ep == prev {
                                *ep = prev + 1;
                            }
                        }
                    }
                }
                runtime.notify_state_change(true);
                return Ok(ok_val);
            } else {
                runtime.mark_pub_unreachable(&backup.id);
            }
        }

        let should_demote = !runtime.recently_healthy()
            || !is_transient_proxy_error(&first_err)
            || runtime.consecutive_failures.load(Ordering::Acquire) >= 2;
        if should_demote {
            runtime.mark_pub_unreachable(&server.id);
        }
    }

    Err(format!(
        "Cannot reach {} ({}:{}): {first_err}",
        server.name, server.host, srv_port
    ))
}

fn handle_client(mut client: TcpStream, runtime: &Arc<VpnRuntime>) {
    let _ = client.set_nodelay(true);
    let mut client_buf = Vec::new();

    loop {
        let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
        let Some(head_bytes) = read_http_head_buffered(&mut client, &mut client_buf) else {
            return;
        };
        let _ = client.set_read_timeout(None);

        let head_str = String::from_utf8_lossy(&head_bytes).into_owned();
        if has_bare_cr_or_lf(&head_str) || has_invalid_http_header_names(&head_str) {
            let _ = client.write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        }
        let mut lines = head_str.split("\r\n");
        let Some(request_line) = lines.next() else {
            return;
        };
        let mut parts = request_line.split_ascii_whitespace();
        let Some(method) = parts.next() else {
            return;
        };
        let Some(target) = parts.next() else {
            return;
        };
        let Some(version) = parts.next() else {
            let _ = client.write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        };
        if parts.next().is_some()
            || method.is_empty()
            || !method.bytes().all(is_http_tchar)
            || target.bytes().any(|b| b <= 0x20 || b == 0x7f)
            || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
        {
            let _ = client.write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        }

        if runtime.require_local_auth {
            let auth_ok = extract_proxy_authorization(&head_str)
                .is_some_and(|hdr| ct_eq_bytes(hdr.as_bytes(), runtime.expected_proxy_auth.as_bytes()));
            if !auth_ok {
                let challenge = format!(
                    "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"{}\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    runtime.proxy_realm
                );
                let _ = client.write_all(challenge.as_bytes());
                return;
            }
        }

        let mut start_tunnel_epoch = runtime.tunnel_epoch.load(Ordering::Acquire);
        let cfg = runtime.config_arc();

        if method.eq_ignore_ascii_case("CONNECT") {
            let Some((host, port)) = parse_authority(target, 443) else {
                let _ = client.write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                return;
            };
            let self_port = runtime.local_port.load(Ordering::Relaxed);
            if (self_port != 0 && port == self_port && is_loopback_host(&host))
                || is_link_local_metadata_host(&host)
            {
                let _ = client.write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                return;
            }
            if check_netshield(runtime, &cfg, &host) {
                let _ = client.write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                return;
            }

            let mut cfg = cfg;
            let mut route_via_vpn = cfg.enabled && !is_host_bypassed(&host, &cfg.bypass_domains);
            if route_via_vpn && cfg.auto_optimize_route && wait_for_startup_optimize(runtime) {
                start_tunnel_epoch = runtime.tunnel_epoch.load(Ordering::Acquire);
                cfg = runtime.config_arc();
                route_via_vpn = cfg.enabled && !is_host_bypassed(&host, &cfg.bypass_domains);
            }
            let upstream = if route_via_vpn {
                match connect_via_vpn_with_epoch(
                    &cfg,
                    &host,
                    port,
                    &runtime.doh,
                    Some(runtime.as_ref()),
                    Some(&mut start_tunnel_epoch),
                ) {
                    Ok(s) => {
                        runtime.record_upstream_success();
                        s
                    }
                    Err(msg) if is_destination_connect_error(&msg) => {
                        let _ = client.write_all(
                            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        return;
                    }
                    Err(msg) if should_hard_block_kill_switch(&cfg, runtime) => {
                        runtime.blocked_conns.fetch_add(1, Ordering::Relaxed);
                        let _ = runtime.record_upstream_kill_switch_failure(msg);
                        let _ = client.write_all(
                            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        return;
                    }
                    Err(msg) => {
                        runtime.fallback_active.store(true, Ordering::Relaxed);
                        runtime.set_error(Some(format!(
                            "Upstream unreachable; using Direct + DoH fallback: {msg}"
                        )));
                        runtime.notify_state_change(true);
                        match connect_direct_with_doh_checked(
                            &cfg,
                            &host,
                            port,
                            &runtime.doh,
                            false,
                            self_port,
                            runtime.should_block_rebind_for_host(&host, false),
                        ) {
                            Ok(s) => Box::new(DpiSplitStream::new(s)),
                            Err(_) => {
                                let _ = client.write_all(
                                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                );
                                return;
                            }
                        }
                    }
                }
            } else {
                let bypassed = cfg.enabled && is_host_bypassed(&host, &cfg.bypass_domains);
                let block_rebind = runtime.should_block_rebind_for_host(&host, bypassed);
                match connect_direct_with_doh_checked(&cfg, &host, port, &runtime.doh, bypassed, self_port, block_rebind) {
                    Ok(s) => Box::new(s),
                    Err(_) => {
                        let _ = client.write_all(
                            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        return;
                    }
                }
            };

            if runtime.tunnel_epoch.load(Ordering::Acquire) != start_tunnel_epoch {
                return;
            }
            if client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .is_err()
            {
                return;
            }
            relay_bidirectional(client, upstream, &client_buf, runtime, start_tunnel_epoch);
            return;
        }

        let Some((host, port, origin_path)) = parse_http_target(target, &head_str) else {
            let _ = client.write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        };
        let self_port = runtime.local_port.load(Ordering::Relaxed);
        if (self_port != 0 && port == self_port && is_loopback_host(&host))
            || is_link_local_metadata_host(&host)
        {
            let _ = client.write_all(
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        }
        if check_netshield(runtime, &cfg, &host) {
            let _ = client.write_all(
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        }

        let is_upgrade = head_has_upgrade(&head_str);
        let Ok(req_framing) = parse_request_body_framing(&head_str) else {
            let _ = client.write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        };
        if is_upgrade && !matches!(req_framing, HttpBodyFraming::None) {
            let _ = client.write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        }
        let wants_close = client_wants_close(version, &head_str);

        let mut cfg = cfg;
        let mut route_via_vpn = cfg.enabled && !is_host_bypassed(&host, &cfg.bypass_domains);
        if route_via_vpn && cfg.auto_optimize_route && wait_for_startup_optimize(runtime) {
            start_tunnel_epoch = runtime.tunnel_epoch.load(Ordering::Acquire);
            cfg = runtime.config_arc();
            route_via_vpn = cfg.enabled && !is_host_bypassed(&host, &cfg.bypass_domains);
        }
        let mut stale_auto_http_target: Option<(VpnServer, u16)> = None;
        let mut http_fwd_target: Option<(VpnServer, u16)> = None;
        let (upstream, out_head): (Box<dyn TunnelStream>, String) = if route_via_vpn {
            if let Some(server) = cfg.active_server().cloned() {
                let proto = effective_protocol(&cfg, &server);
                let srv_port = effective_port(&cfg, &server);
                let cached_auto_proto = if proto == VpnProtocol::Auto {
                    runtime.get_detected_protocol(&server, srv_port)
                } else {
                    None
                };
                let use_http_forwarding = !cfg.multihop_enabled
                    && (proto == VpnProtocol::Http
                        || cached_auto_proto == Some(VpnProtocol::Http));

                if use_http_forwarding {
                    match connect_http_forwarding_with_failover(
                        &cfg,
                        &server,
                        srv_port,
                        proto,
                        &host,
                        port,
                        &runtime.doh,
                        runtime.as_ref(),
                        Some(&mut start_tunnel_epoch),
                    ) {
                        Ok(HttpForwardUpstream::HttpProxy {
                            stream: s,
                            server: used_srv,
                            port: used_port,
                            is_auto,
                        }) => {
                            if is_auto {
                                stale_auto_http_target = Some((used_srv.clone(), used_port));
                            }
                            http_fwd_target = Some((used_srv.clone(), used_port));
                            let fwd_target = if target == "*" {
                                "*".to_string()
                            } else if target
                                .get(..7)
                                .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
                            {
                                target.to_string()
                            } else {
                                let host_fmt = if host.contains(':') {
                                    format!("[{host}]")
                                } else {
                                    host.clone()
                                };
                                if port == 80 {
                                    format!("http://{host_fmt}{origin_path}")
                                } else {
                                    format!("http://{host_fmt}:{port}{origin_path}")
                                }
                            };
                            let out = build_forwarded_http_head(
                                method,
                                &fwd_target,
                                version,
                                &head_str,
                                used_srv.username.as_deref(),
                                used_srv.password.as_deref(),
                            );
                            (s, out)
                        }
                        Ok(HttpForwardUpstream::Tunnel(s)) => {
                            runtime.record_upstream_success();
                            (
                                s,
                                build_origin_http_head(method, &origin_path, version, &head_str),
                            )
                        }
                        Err(msg) if is_destination_connect_error(&msg) => {
                            let _ = client.write_all(
                                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                            return;
                        }
                        Err(msg) if should_hard_block_kill_switch(&cfg, runtime) => {
                            runtime.blocked_conns.fetch_add(1, Ordering::Relaxed);
                            let _ = runtime.record_upstream_kill_switch_failure(msg);
                            let _ = client.write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                            return;
                        }
                        Err(msg) => {
                            runtime.fallback_active.store(true, Ordering::Relaxed);
                            runtime.set_error(Some(format!(
                                "Upstream unreachable; using Direct + DoH fallback: {msg}"
                            )));
                            runtime.notify_state_change(true);
                            let Ok(s) = connect_direct_with_doh_checked(&cfg, &host, port, &runtime.doh, false, self_port, runtime.should_block_rebind_for_host(&host, false)) else {
                                let _ = client.write_all(
                                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                );
                                return;
                            };
                            (
                                Box::new(DpiSplitStream::new(s)),
                                build_origin_http_head(method, &origin_path, version, &head_str),
                            )
                        }
                    }
                } else {
                    match connect_via_vpn_with_epoch(
                        &cfg,
                        &host,
                        port,
                        &runtime.doh,
                        Some(runtime.as_ref()),
                        Some(&mut start_tunnel_epoch),
                    ) {
                        Ok(s) => {
                            runtime.record_upstream_success();
                            (
                                s,
                                build_origin_http_head(method, &origin_path, version, &head_str),
                            )
                        }
                        Err(msg) if is_destination_connect_error(&msg) => {
                            let _ = client.write_all(
                                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                            return;
                        }
                        Err(msg) if should_hard_block_kill_switch(&cfg, runtime) => {
                            runtime.blocked_conns.fetch_add(1, Ordering::Relaxed);
                            let _ = runtime.record_upstream_kill_switch_failure(msg);
                            let _ = client.write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                            return;
                        }
                        Err(msg) => {
                            runtime.fallback_active.store(true, Ordering::Relaxed);
                            runtime.set_error(Some(format!(
                                "Upstream unreachable; using Direct + DoH fallback: {msg}"
                            )));
                            runtime.notify_state_change(true);
                            let Ok(s) = connect_direct_with_doh_checked(&cfg, &host, port, &runtime.doh, false, self_port, runtime.should_block_rebind_for_host(&host, false)) else {
                                let _ = client.write_all(
                                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                );
                                return;
                            };
                            (
                                Box::new(DpiSplitStream::new(s)),
                                build_origin_http_head(method, &origin_path, version, &head_str),
                            )
                        }
                    }
                }
            } else {
                if cfg.kill_switch {
                    runtime.blocked_conns.fetch_add(1, Ordering::Relaxed);
                    runtime.set_error(Some("No VPN server configured".to_string()));
                    runtime.notify_state_change(true);
                    let _ = client.write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    return;
                }
                runtime.fallback_active.store(true, Ordering::Relaxed);
                runtime.set_error(Some(
                    "No VPN server configured; using Direct + DoH fallback".to_string(),
                ));
                runtime.notify_state_change(true);
                let Ok(s) = connect_direct_with_doh_checked(&cfg, &host, port, &runtime.doh, false, self_port, runtime.should_block_rebind_for_host(&host, false)) else {
                    let _ = client.write_all(
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    return;
                };
                (
                    Box::new(DpiSplitStream::new(s)),
                    build_origin_http_head(method, &origin_path, version, &head_str),
                )
            }
        } else {
            let bypassed = cfg.enabled && is_host_bypassed(&host, &cfg.bypass_domains);
            let block_rebind = runtime.should_block_rebind_for_host(&host, bypassed);
            let Ok(s) = connect_direct_with_doh_checked(&cfg, &host, port, &runtime.doh, bypassed, self_port, block_rebind) else {
                let _ = client.write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                return;
            };
            (
                Box::new(s),
                build_origin_http_head(method, &origin_path, version, &head_str),
            )
        };

        if is_upgrade {
            if runtime.tunnel_epoch.load(Ordering::Acquire) != start_tunnel_epoch {
                return;
            }
            let mut upstream = upstream;
            let _ = upstream.set_io_timeouts(Some(Duration::from_secs(30)));
            let write_ok = upstream.write_all(out_head.as_bytes()).is_ok()
                && (client_buf.is_empty() || upstream.write_all(&client_buf).is_ok())
                && upstream.flush().is_ok();
            let mut upstream_buf = Vec::new();
            let resp_head_bytes = if write_ok {
                runtime
                    .tx_bytes
                    .fetch_add((out_head.len() + client_buf.len()) as u64, Ordering::Relaxed);
                read_http_head_buffered(&mut upstream, &mut upstream_buf)
            } else {
                None
            };
            let Some(resp_head_bytes) = resp_head_bytes else {
                if let Some((srv, srv_port)) = stale_auto_http_target {
                    runtime.evict_detected_protocol(&srv, srv_port);
                }
                if let Some((srv, srv_port)) = http_fwd_target {
                    let msg = format!(
                        "HTTP proxy {} ({}:{}) closed during Upgrade",
                        srv.name, srv.host, srv_port
                    );
                    let _ = runtime.record_upstream_kill_switch_failure(msg);
                    if should_hard_block_kill_switch(&cfg, runtime) {
                        runtime.blocked_conns.fetch_add(1, Ordering::Relaxed);
                        let _ = client.write_all(
                            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    } else {
                        let _ = client.write_all(
                            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                }
                return;
            };
            let resp_head_str = String::from_utf8_lossy(&resp_head_bytes).into_owned();
            if has_bare_cr_or_lf(&resp_head_str) || has_invalid_http_header_names(&resp_head_str) {
                return;
            }
            let Some(status) = parse_http_status_code(&resp_head_str) else {
                return;
            };
            if http_fwd_target.is_some() && !matches!(status, 407 | 502 | 503) {
                runtime.record_upstream_success();
            }
            if status == 101 {
                if runtime.tunnel_epoch.load(Ordering::Acquire) != start_tunnel_epoch {
                    return;
                }
                if client.write_all(&resp_head_bytes).is_err()
                    || (!upstream_buf.is_empty() && client.write_all(&upstream_buf).is_err())
                    || client.flush().is_err()
                {
                    return;
                }
                runtime.rx_bytes.fetch_add(
                    (resp_head_bytes.len() + upstream_buf.len()) as u64,
                    Ordering::Relaxed,
                );
                let _ = upstream.set_io_timeouts(None);
                let _ = relay_bidirectional(client, upstream, &[], runtime, start_tunnel_epoch);
                return;
            }
            let Ok(resp_framing) = parse_response_body_framing(&resp_head_str, method, status) else {
                return;
            };
            let client_resp_head = build_client_http_response_head(&resp_head_str, false);
            if client.write_all(client_resp_head.as_bytes()).is_err() {
                return;
            }
            runtime
                .rx_bytes
                .fetch_add(client_resp_head.len() as u64, Ordering::Relaxed);
            let epoch_guard = Some((&runtime.tunnel_epoch, start_tunnel_epoch));
            let _ = match resp_framing {
                RespBodyFraming::None => Ok(()),
                RespBodyFraming::ContentLength(len) => relay_exact_bytes_inner(
                    &mut upstream,
                    &mut upstream_buf,
                    &mut client,
                    len,
                    &runtime.rx_bytes,
                    epoch_guard,
                ),
                RespBodyFraming::Chunked => relay_chunked_body_inner(
                    &mut upstream,
                    &mut upstream_buf,
                    &mut client,
                    &runtime.rx_bytes,
                    epoch_guard,
                ),
                RespBodyFraming::CloseDelimited => relay_until_eof_inner(
                    &mut upstream,
                    &mut upstream_buf,
                    &mut client,
                    &runtime.rx_bytes,
                    epoch_guard,
                ),
            };
            let _ = client.flush();
            return;
        }

        let outcome = forward_http_exchange(
            &mut client,
            &mut client_buf,
            upstream,
            &out_head,
            req_framing,
            method,
            wants_close,
            runtime,
            start_tunnel_epoch,
        );
        match outcome {
            HttpExchangeOutcome::KeepAlive { status_code } => {
                if http_fwd_target.is_some() && !matches!(status_code, 407 | 502 | 503) {
                    runtime.record_upstream_success();
                }
            }
            HttpExchangeOutcome::Close {
                got_resp_head,
                client_or_req_err,
                status_code,
            } => {
                if got_resp_head {
                    if http_fwd_target.is_some()
                        && !matches!(status_code, Some(407 | 502 | 503))
                    {
                        runtime.record_upstream_success();
                    }
                } else {
                    if let Some((srv, srv_port)) = stale_auto_http_target {
                        runtime.evict_detected_protocol(&srv, srv_port);
                    }
                    if !client_or_req_err {
                        if let Some((srv, srv_port)) = http_fwd_target {
                            let msg = format!(
                                "HTTP proxy {} ({}:{}) closed before response",
                                srv.name, srv.host, srv_port
                            );
                            let _ = runtime.record_upstream_kill_switch_failure(msg);
                            if should_hard_block_kill_switch(&cfg, runtime) {
                                runtime.blocked_conns.fetch_add(1, Ordering::Relaxed);
                                let _ = client.write_all(
                                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                );
                            } else {
                                let _ = client.write_all(
                                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                );
                            }
                        }
                    }
                }
                return;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn forward_http_exchange(
    client: &mut TcpStream,
    client_buf: &mut Vec<u8>,
    mut upstream: Box<dyn TunnelStream>,
    out_head: &str,
    req_framing: HttpBodyFraming,
    method: &str,
    wants_close: bool,
    runtime: &Arc<VpnRuntime>,
    start_tunnel_epoch: u64,
) -> HttpExchangeOutcome {
    if runtime.tunnel_epoch.load(Ordering::Acquire) != start_tunnel_epoch {
        return HttpExchangeOutcome::Close {
            got_resp_head: false,
            client_or_req_err: true,
            status_code: None,
        };
    }
    let epoch_guard = Some((&runtime.tunnel_epoch, start_tunnel_epoch));
    let _ = upstream.set_io_timeouts(Some(Duration::from_secs(30)));
    if upstream.write_all(out_head.as_bytes()).is_err() {
        return HttpExchangeOutcome::Close {
            got_resp_head: false,
            client_or_req_err: false,
            status_code: None,
        };
    }
    runtime
        .tx_bytes
        .fetch_add(out_head.len() as u64, Ordering::Relaxed);

    let mut upstream_buf = Vec::new();
    let expects_100 = !matches!(req_framing, HttpBodyFraming::None)
        && out_head.split("\r\n").skip(1).any(|line| {
            line.split_once(':')
                .is_some_and(|(k, v)| {
                    k.eq_ignore_ascii_case("expect") && v.trim().eq_ignore_ascii_case("100-continue")
                })
        });
    let mut skip_req_body = false;
    let mut early_resp: Option<(String, u16)> = None;
    if expects_100 {
        if upstream.flush().is_err() {
            return HttpExchangeOutcome::Close {
                got_resp_head: false,
                client_or_req_err: false,
                status_code: None,
            };
        }
        if let Some(resp_head_bytes) = read_http_head_buffered(&mut upstream, &mut upstream_buf) {
            let head_str = String::from_utf8_lossy(&resp_head_bytes).into_owned();
            if has_bare_cr_or_lf(&head_str) || has_invalid_http_header_names(&head_str) {
                return HttpExchangeOutcome::Close {
                    got_resp_head: true,
                    client_or_req_err: true,
                    status_code: None,
                };
            }
            if let Some(code) = parse_http_status_code(&head_str) {
                if code == 100 {
                    let _ = client.write_all(head_str.as_bytes());
                    let _ = client.flush();
                    runtime
                        .rx_bytes
                        .fetch_add(head_str.len() as u64, Ordering::Relaxed);
                } else if !(100..200).contains(&code) {
                    skip_req_body = true;
                    early_resp = Some((head_str, code));
                }
            }
        } else {
            return HttpExchangeOutcome::Close {
                got_resp_head: false,
                client_or_req_err: false,
                status_code: None,
            };
        }
    }

    let req_body_res = if skip_req_body {
        Ok(())
    } else {
        match req_framing {
            HttpBodyFraming::None => Ok(()),
            HttpBodyFraming::ContentLength(len) => {
                let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
                let res = relay_exact_bytes_inner(
                    client,
                    client_buf,
                    &mut upstream,
                    len,
                    &runtime.tx_bytes,
                    epoch_guard,
                );
                let _ = client.set_read_timeout(None);
                res
            }
            HttpBodyFraming::Chunked => {
                let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
                let res = relay_chunked_body_inner(
                    client,
                    client_buf,
                    &mut upstream,
                    &runtime.tx_bytes,
                    epoch_guard,
                );
                let _ = client.set_read_timeout(None);
                res
            }
        }
    };
    if req_body_res.is_err() {
        return HttpExchangeOutcome::Close {
            got_resp_head: false,
            client_or_req_err: true,
            status_code: None,
        };
    }
    if !skip_req_body && upstream.flush().is_err() {
        return HttpExchangeOutcome::Close {
            got_resp_head: false,
            client_or_req_err: false,
            status_code: None,
        };
    }

    let (resp_head_str, status) = if let Some(early) = early_resp {
        early
    } else {
        loop {
            let Some(resp_head_bytes) = read_http_head_buffered(&mut upstream, &mut upstream_buf)
            else {
                return HttpExchangeOutcome::Close {
                    got_resp_head: false,
                    client_or_req_err: false,
                    status_code: None,
                };
            };
            let head_str = String::from_utf8_lossy(&resp_head_bytes).into_owned();
            if has_bare_cr_or_lf(&head_str) || has_invalid_http_header_names(&head_str) {
                return HttpExchangeOutcome::Close {
                    got_resp_head: true,
                    client_or_req_err: true,
                    status_code: None,
                };
            }
            let Some(status) = parse_http_status_code(&head_str) else {
                return HttpExchangeOutcome::Close {
                    got_resp_head: true,
                    client_or_req_err: true,
                    status_code: None,
                };
            };
            if (100..200).contains(&status) && status != 101 {
                if client.write_all(head_str.as_bytes()).is_err() {
                    return HttpExchangeOutcome::Close {
                        got_resp_head: true,
                        client_or_req_err: true,
                        status_code: Some(status),
                    };
                }
                runtime
                    .rx_bytes
                    .fetch_add(head_str.len() as u64, Ordering::Relaxed);
                continue;
            }
            break (head_str, status);
        }
    };

    let Ok(resp_framing) = parse_response_body_framing(&resp_head_str, method, status) else {
        return HttpExchangeOutcome::Close {
            got_resp_head: true,
            client_or_req_err: true,
            status_code: Some(status),
        };
    };
    let keep_client_alive = !wants_close
        && !skip_req_body
        && status != 101
        && !matches!(resp_framing, RespBodyFraming::CloseDelimited);
    if runtime.tunnel_epoch.load(Ordering::Acquire) != start_tunnel_epoch {
        return HttpExchangeOutcome::Close {
            got_resp_head: true,
            client_or_req_err: true,
            status_code: Some(status),
        };
    }
    let client_resp_head = build_client_http_response_head(&resp_head_str, keep_client_alive);
    if client.write_all(client_resp_head.as_bytes()).is_err() {
        return HttpExchangeOutcome::Close {
            got_resp_head: true,
            client_or_req_err: true,
            status_code: Some(status),
        };
    }
    runtime
        .rx_bytes
        .fetch_add(client_resp_head.len() as u64, Ordering::Relaxed);

    let resp_body_res = match resp_framing {
        RespBodyFraming::None => Ok(()),
        RespBodyFraming::ContentLength(len) => relay_exact_bytes_inner(
            &mut upstream,
            &mut upstream_buf,
            client,
            len,
            &runtime.rx_bytes,
            epoch_guard,
        ),
        RespBodyFraming::Chunked => relay_chunked_body_inner(
            &mut upstream,
            &mut upstream_buf,
            client,
            &runtime.rx_bytes,
            epoch_guard,
        ),
        RespBodyFraming::CloseDelimited => relay_until_eof_inner(
            &mut upstream,
            &mut upstream_buf,
            client,
            &runtime.rx_bytes,
            epoch_guard,
        ),
    };
    let _ = client.flush();
    drop(upstream);
    if resp_body_res.is_ok() && keep_client_alive {
        HttpExchangeOutcome::KeepAlive {
            status_code: status,
        }
    } else {
        HttpExchangeOutcome::Close {
            got_resp_head: true,
            client_or_req_err: false,
            status_code: Some(status),
        }
    }
}

fn read_http_head_buffered<R: Read>(stream: &mut R, buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some(buf.drain(..pos + 4).collect());
    }
    let mut chunk = [0u8; 2048];
    loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return Some(buf.drain(..pos + 4).collect());
        }
        if buf.len() > 65_536 {
            return None;
        }
    }
}

fn parse_content_length(head: &str) -> Result<Option<usize>, ()> {
    let mut found: Option<usize> = None;
    for line in head.split("\r\n").skip(1) {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if k.eq_ignore_ascii_case("content-length") {
            let trimmed = v.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(());
            }
            let parsed = trimmed.parse::<usize>().map_err(|_| ())?;
            if let Some(prev) = found {
                if prev != parsed {
                    return Err(());
                }
            } else {
                found = Some(parsed);
            }
        }
    }
    Ok(found)
}

fn has_transfer_encoding_header(head: &str) -> bool {
    head.split("\r\n").skip(1).any(|line| {
        line.split_once(':')
            .map(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
            .unwrap_or(false)
    })
}

fn count_chunked_transfer_encoding(head: &str) -> (usize, Option<&str>) {
    let mut chunked_count = 0usize;
    let mut last_token: Option<&str> = None;
    for line in head.split("\r\n").skip(1) {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if k.eq_ignore_ascii_case("transfer-encoding") {
            for tok in v.split(',') {
                let t = tok.trim();
                if !t.is_empty() {
                    if t.eq_ignore_ascii_case("chunked") {
                        chunked_count += 1;
                    }
                    last_token = Some(t);
                }
            }
        }
    }
    (chunked_count, last_token)
}

fn has_chunked_transfer_encoding(head: &str) -> bool {
    let (chunked_count, last_token) = count_chunked_transfer_encoding(head);
    chunked_count == 1 && last_token.is_some_and(|t| t.eq_ignore_ascii_case("chunked"))
}

fn has_bare_cr_or_lf(head: &str) -> bool {
    head.split("\r\n")
        .any(|line| line.contains('\n') || line.contains('\r'))
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
                | b'`' | b'|' | b'~'
        )
}

fn is_invalid_http_header_line(line: &str) -> bool {
    let Some((name, _)) = line.split_once(':') else {
        return true;
    };
    name.is_empty() || !name.bytes().all(is_http_tchar)
}

fn has_invalid_http_header_names(head: &str) -> bool {
    head.split("\r\n")
        .skip(1)
        .filter(|line| !line.is_empty())
        .any(is_invalid_http_header_line)
}

fn parse_request_body_framing(head: &str) -> Result<HttpBodyFraming, ()> {
    if has_bare_cr_or_lf(head) || has_invalid_http_header_names(head) {
        return Err(());
    }
    let cl = parse_content_length(head)?;
    if has_chunked_transfer_encoding(head) {
        return Ok(HttpBodyFraming::Chunked);
    }
    if has_transfer_encoding_header(head) {
        return Err(());
    }
    Ok(match cl {
        Some(len) => HttpBodyFraming::ContentLength(len),
        None => HttpBodyFraming::None,
    })
}

fn parse_response_body_framing(
    head: &str,
    req_method: &str,
    status: u16,
) -> Result<RespBodyFraming, ()> {
    if has_bare_cr_or_lf(head) || has_invalid_http_header_names(head) {
        return Err(());
    }
    if req_method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304
    {
        return Ok(RespBodyFraming::None);
    }
    let cl = parse_content_length(head)?;
    let (chunked_count, _) = count_chunked_transfer_encoding(head);
    if chunked_count > 1 {
        return Err(());
    }
    if has_chunked_transfer_encoding(head) {
        return Ok(RespBodyFraming::Chunked);
    }
    if has_transfer_encoding_header(head) {
        return Ok(RespBodyFraming::CloseDelimited);
    }
    Ok(match cl {
        Some(len) => RespBodyFraming::ContentLength(len),
        None => RespBodyFraming::CloseDelimited,
    })
}

fn client_wants_close(version: &str, head: &str) -> bool {
    let mut has_close = false;
    let mut has_keep_alive = false;
    for line in head.split("\r\n").skip(1) {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if k.eq_ignore_ascii_case("connection") || k.eq_ignore_ascii_case("proxy-connection") {
            for tok in v.split(',') {
                let t = tok.trim();
                if t.eq_ignore_ascii_case("close") {
                    has_close = true;
                } else if t.eq_ignore_ascii_case("keep-alive") {
                    has_keep_alive = true;
                }
            }
        }
    }
    if has_close {
        true
    } else if version.eq_ignore_ascii_case("HTTP/1.0") {
        !has_keep_alive
    } else {
        false
    }
}

fn connection_hop_headers(raw_head: &str) -> HashSet<String> {
    let mut hop = HashSet::new();
    for line in raw_head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("connection") || k.eq_ignore_ascii_case("proxy-connection") {
                for tok in v.split(',') {
                    let t = tok.trim().to_ascii_lowercase();
                    if !t.is_empty() {
                        hop.insert(t);
                    }
                }
            }
        }
    }
    hop
}

fn build_client_http_response_head(raw_head: &str, keep_alive: bool) -> String {
    let has_te = has_transfer_encoding_header(raw_head);
    let hop = connection_hop_headers(raw_head);
    let mut out = String::with_capacity(raw_head.len() + 32);
    let mut lines = raw_head.split("\r\n");
    if let Some(status_line) = lines.next() {
        out.push_str(status_line);
        out.push_str("\r\n");
    }
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((key, _)) = line.split_once(':') {
            let key_low = key.trim().to_ascii_lowercase();
            if matches!(
                key_low.as_str(),
                "connection" | "proxy-connection" | "keep-alive" | "proxy-authenticate"
            ) || hop.contains(&key_low)
                || (has_te && key_low == "content-length")
            {
                continue;
            }
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    if keep_alive {
        out.push_str("Connection: keep-alive\r\n");
    } else {
        out.push_str("Connection: close\r\n");
    }
    out.push_str("\r\n");
    out
}

fn read_line_buffered<R: Read>(src: &mut R, buf: &mut Vec<u8>, max_len: usize) -> IoResult<Vec<u8>> {
    loop {
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            return Ok(buf.drain(..pos + 2).collect());
        }
        if buf.len() > max_len {
            return Err(Error::new(ErrorKind::InvalidData, "HTTP chunk line too long"));
        }
        let mut tmp = [0u8; 1024];
        let n = src.read(&mut tmp)?;
        if n == 0 {
            return Err(Error::new(
                ErrorKind::UnexpectedEof,
                "Unexpected EOF in chunked stream",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn check_tunnel_epoch_guard(epoch_guard: Option<(&AtomicU64, u64)>) -> IoResult<()> {
    if let Some((ep, expected)) = epoch_guard {
        if ep.load(Ordering::Acquire) != expected {
            return Err(Error::new(
                ErrorKind::Interrupted,
                "Aborted HTTP relay after VPN route change",
            ));
        }
    }
    Ok(())
}

fn relay_exact_bytes_inner<R: Read, W: Write>(
    src: &mut R,
    src_buf: &mut Vec<u8>,
    dst: &mut W,
    mut remaining: usize,
    counter: &AtomicU64,
    epoch_guard: Option<(&AtomicU64, u64)>,
) -> IoResult<()> {
    check_tunnel_epoch_guard(epoch_guard)?;
    if !src_buf.is_empty() && remaining > 0 {
        let take = remaining.min(src_buf.len());
        dst.write_all(&src_buf[..take])?;
        counter.fetch_add(take as u64, Ordering::Relaxed);
        src_buf.drain(..take);
        remaining -= take;
    }
    let mut tmp = [0u8; 16384];
    while remaining > 0 {
        check_tunnel_epoch_guard(epoch_guard)?;
        let to_read = remaining.min(tmp.len());
        let n = src.read(&mut tmp[..to_read])?;
        check_tunnel_epoch_guard(epoch_guard)?;
        if n == 0 {
            return Err(Error::new(
                ErrorKind::UnexpectedEof,
                "Unexpected EOF reading HTTP body",
            ));
        }
        dst.write_all(&tmp[..n])?;
        counter.fetch_add(n as u64, Ordering::Relaxed);
        remaining -= n;
    }
    Ok(())
}

#[cfg(test)]
fn relay_chunked_body<R: Read, W: Write>(
    src: &mut R,
    src_buf: &mut Vec<u8>,
    dst: &mut W,
    counter: &AtomicU64,
) -> IoResult<()> {
    relay_chunked_body_inner(src, src_buf, dst, counter, None)
}

fn relay_chunked_body_inner<R: Read, W: Write>(
    src: &mut R,
    src_buf: &mut Vec<u8>,
    dst: &mut W,
    counter: &AtomicU64,
    epoch_guard: Option<(&AtomicU64, u64)>,
) -> IoResult<()> {
    loop {
        check_tunnel_epoch_guard(epoch_guard)?;
        let line = read_line_buffered(src, src_buf, 8192)?;
        check_tunnel_epoch_guard(epoch_guard)?;
        let line_str = std::str::from_utf8(&line)
            .map_err(|_| Error::new(ErrorKind::InvalidData, "Invalid chunk header"))?;
        let chunk_line = line_str
            .strip_suffix("\r\n")
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "Invalid chunk header"))?;
        if chunk_line.contains('\r')
            || chunk_line.contains('\n')
            || chunk_line
                .bytes()
                .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "Invalid control byte in chunk header",
            ));
        }
        // RFC 9112 §7.1.1: BWS is permitted only before ';', not bare trailing whitespace before CRLF.
        let hex_part = match chunk_line.split_once(';') {
            Some((size, _)) => size.trim_end_matches([' ', '\t']),
            None => chunk_line,
        };
        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::new(ErrorKind::InvalidData, "Invalid chunk size"));
        }
        let chunk_size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| Error::new(ErrorKind::InvalidData, "Invalid chunk size"))?;
        dst.write_all(&line)?;
        counter.fetch_add(line.len() as u64, Ordering::Relaxed);
        if chunk_size == 0 {
            let mut trailer_bytes = 0usize;
            loop {
                check_tunnel_epoch_guard(epoch_guard)?;
                let trailer = read_line_buffered(src, src_buf, 8192)?;
                trailer_bytes = trailer_bytes.saturating_add(trailer.len());
                if trailer_bytes > 65_536 {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "HTTP chunk trailers exceeded 64KB",
                    ));
                }
                if trailer == b"\r\n" {
                    dst.write_all(&trailer)?;
                    counter.fetch_add(trailer.len() as u64, Ordering::Relaxed);
                    return Ok(());
                }
                let trailer_str = std::str::from_utf8(&trailer)
                    .map_err(|_| Error::new(ErrorKind::InvalidData, "Invalid chunk trailer"))?;
                let trailer_line = trailer_str
                    .strip_suffix("\r\n")
                    .ok_or_else(|| Error::new(ErrorKind::InvalidData, "Invalid chunk trailer"))?;
                if has_bare_cr_or_lf(trailer_str) || is_invalid_http_header_line(trailer_line) {
                    return Err(Error::new(ErrorKind::InvalidData, "Invalid chunk trailer"));
                }
                dst.write_all(&trailer)?;
                counter.fetch_add(trailer.len() as u64, Ordering::Relaxed);
            }
        }
        relay_exact_bytes_inner(src, src_buf, dst, chunk_size, counter, epoch_guard)?;
        while src_buf.len() < 2 {
            check_tunnel_epoch_guard(epoch_guard)?;
            let mut tmp = [0u8; 64];
            let n = src.read(&mut tmp)?;
            if n == 0 {
                return Err(Error::new(
                    ErrorKind::UnexpectedEof,
                    "Unexpected EOF after chunk",
                ));
            }
            src_buf.extend_from_slice(&tmp[..n]);
        }
        if &src_buf[..2] != b"\r\n" {
            return Err(Error::new(ErrorKind::InvalidData, "Missing CRLF after chunk"));
        }
        src_buf.drain(..2);
        dst.write_all(b"\r\n")?;
        counter.fetch_add(2, Ordering::Relaxed);
    }
}

fn relay_until_eof_inner<R: Read, W: Write>(
    src: &mut R,
    src_buf: &mut Vec<u8>,
    dst: &mut W,
    counter: &AtomicU64,
    epoch_guard: Option<(&AtomicU64, u64)>,
) -> IoResult<()> {
    check_tunnel_epoch_guard(epoch_guard)?;
    if !src_buf.is_empty() {
        dst.write_all(src_buf)?;
        counter.fetch_add(src_buf.len() as u64, Ordering::Relaxed);
        src_buf.clear();
    }
    let mut tmp = [0u8; 16384];
    loop {
        check_tunnel_epoch_guard(epoch_guard)?;
        let n = src.read(&mut tmp)?;
        check_tunnel_epoch_guard(epoch_guard)?;
        if n == 0 {
            return Ok(());
        }
        dst.write_all(&tmp[..n])?;
        counter.fetch_add(n as u64, Ordering::Relaxed);
    }
}

fn read_http_head<R: Read>(stream: &mut R) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head_end = pos + 4;
            let trailing = buf.split_off(head_end);
            return Some((buf, trailing));
        }
        if buf.len() > 65_536 {
            return None;
        }
    }
}

fn parse_http_status_code(head: &str) -> Option<u16> {
    let status_line = head.split("\r\n").next()?;
    let mut parts = status_line.split_ascii_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") {
        return None;
    }
    let code = parts.next()?.parse::<u16>().ok()?;
    (100..=599).contains(&code).then_some(code)
}

fn parse_http_target(target: &str, head: &str) -> Option<(String, u16, String)> {
    let mut host_header: Option<(String, u16)> = None;
    for line in head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                if host_header.is_some() {
                    return None;
                }
                host_header = Some(parse_authority(v.trim(), 80)?);
            }
        }
    }

    if target.get(..7).is_some_and(|s| s.eq_ignore_ascii_case("http://")) {
        let rest = &target[7..];
        let (auth, suffix) = match rest.find(['/', '?', '#']) {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let (host, port) = parse_authority(auth, 80)?;
        if let Some((hdr_host, hdr_port)) = &host_header {
            if !hdr_host
                .trim_end_matches('.')
                .eq_ignore_ascii_case(host.trim_end_matches('.'))
                || *hdr_port != port
            {
                return None;
            }
        }
        let without_frag = suffix.split('#').next().unwrap_or("");
        let origin_path = if without_frag.is_empty() {
            "/".to_string()
        } else if without_frag.starts_with('/') {
            without_frag.to_string()
        } else {
            format!("/{without_frag}")
        };
        return Some((host, port, origin_path));
    }

    if target.contains("://") {
        return None;
    }

    let (host, port) = host_header?;
    let clean_target = target.split('#').next().unwrap_or("/");
    if clean_target != "*" && !clean_target.starts_with('/') {
        return None;
    }
    Some((host, port, clean_target.to_string()))
}

fn head_has_upgrade(raw_head: &str) -> bool {
    let has_upgrade_hdr = raw_head.split("\r\n").skip(1).any(|line| {
        line.split_once(':')
            .map(|(k, _)| k.eq_ignore_ascii_case("upgrade"))
            .unwrap_or(false)
    });
    has_upgrade_hdr && connection_hop_headers(raw_head).contains("upgrade")
}

fn build_http_head(
    method: &str,
    target: &str,
    version: &str,
    raw_head: &str,
    proxy_auth: Option<String>,
) -> String {
    let upgrade = head_has_upgrade(raw_head);
    let chunked = has_chunked_transfer_encoding(raw_head);
    let hop = connection_hop_headers(raw_head);
    let mut out = format!("{method} {target} {version}\r\n");
    if let Some(auth) = proxy_auth {
        out.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    for line in raw_head.split("\r\n").skip(1) {
        if line.is_empty() {
            continue;
        }
        if let Some((key, val)) = line.split_once(':') {
            let key_low = key.trim().to_ascii_lowercase();
            let is_non_trailers_te =
                key_low == "te" && !val.trim().eq_ignore_ascii_case("trailers");
            if matches!(
                key_low.as_str(),
                "proxy-connection" | "proxy-authorization" | "keep-alive" | "proxy-authenticate"
            ) || is_non_trailers_te
                || (key_low != "upgrade" && hop.contains(&key_low))
                || (!upgrade && key_low == "connection")
                || (chunked && key_low == "content-length")
            {
                continue;
            }
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    if !upgrade {
        out.push_str("Connection: close\r\n");
    }
    out.push_str("\r\n");
    out
}

fn build_origin_http_head(method: &str, origin_path: &str, version: &str, raw_head: &str) -> String {
    build_http_head(method, origin_path, version, raw_head, None)
}

fn build_forwarded_http_head(
    method: &str,
    target: &str,
    version: &str,
    raw_head: &str,
    username: Option<&str>,
    password: Option<&str>,
) -> String {
    build_http_head(
        method,
        target,
        version,
        raw_head,
        basic_proxy_auth_header(username, password),
    )
}

fn effective_direct_doh_provider(cfg: &VpnConfig, bypassed: bool) -> DohProvider {
    if bypassed {
        if cfg.doh_provider == DohProvider::Custom {
            DohProvider::Custom
        } else {
            DohProvider::System
        }
    } else if cfg.enabled && cfg.doh_provider == DohProvider::System {
        DohProvider::Cloudflare
    } else {
        cfg.doh_provider
    }
}

fn should_use_system_dns_for_host(
    clean_host: &str,
    doh_provider: DohProvider,
    bypassed: bool,
) -> bool {
    doh_provider == DohProvider::System
        || (bypassed && clean_host.to_ascii_lowercase().ends_with(".local"))
}

fn connect_direct_with_doh_checked(
    cfg: &VpnConfig,
    host: &str,
    port: u16,
    doh: &DohResolver,
    bypassed: bool,
    self_port: u16,
    block_dns_rebinding: bool,
) -> IoResult<TcpStream> {
    let provider = effective_direct_doh_provider(cfg, bypassed);
    connect_host_port_with_doh_inner(
        host,
        port,
        Duration::from_secs(10),
        provider,
        cfg.doh_custom_url.as_deref(),
        doh,
        self_port,
        block_dns_rebinding,
        bypassed,
    )
}

fn auto_try_order(port: u16) -> [VpnProtocol; 3] {
    if port == 443 || port == 8443 {
        [VpnProtocol::Https, VpnProtocol::Socks5, VpnProtocol::Http]
    } else {
        [VpnProtocol::Socks5, VpnProtocol::Http, VpnProtocol::Https]
    }
}

fn auto_probe_timeout(host: &str, handshake_timeout: Duration) -> Duration {
    if is_loopback_host(host) {
        handshake_timeout.min(Duration::from_millis(450))
    } else {
        handshake_timeout.min(Duration::from_millis(800))
    }
}

fn is_transient_proxy_error(err: &str) -> bool {
    [
        "status 503",
        "status 502",
        "status 504",
        "status 429",
        "closed during CONNECT",
        "timed out",
        "ConnectionReset",
        "BrokenPipe",
        "unexpected end of file",
        "aborted",
    ]
    .iter()
    .any(|pat| err.contains(pat))
}

fn is_destination_connect_error(err: &str) -> bool {
    // RFC 1928 destination-side SOCKS5 errors (the proxy itself is alive; target host/family failed).
    [
        "SOCKS5 CONNECT rejected (code 3)",
        "SOCKS5 CONNECT rejected (code 4)",
        "SOCKS5 CONNECT rejected (code 5)",
        "SOCKS5 CONNECT rejected (code 6)",
        "SOCKS5 CONNECT rejected (code 8)",
    ]
    .iter()
    .any(|pat| err.contains(pat))
}

fn is_definitive_protocol_rejection(proto: VpnProtocol, err: &str) -> bool {
    match proto {
        VpnProtocol::Http => err.contains("HTTP proxy rejected CONNECT"),
        VpnProtocol::Https => {
            err.contains("HTTP proxy rejected CONNECT")
                || err.contains("0x80090325")
                || err.contains("0x80090322")
                || err.contains("0x80090328")
                || err.contains("0x800B0101")
                || err.contains("0x800B0109")
                || err.contains("0x800B010F")
        }
        VpnProtocol::Socks5 => {
            err.contains("SOCKS5 authentication rejected")
                || err.contains("SOCKS5 server rejected authentication methods")
                || err.contains("SOCKS5 CONNECT rejected")
        }
        _ => false,
    }
}

#[cfg(test)]
fn connect_via_vpn(
    cfg: &VpnConfig,
    target_host: &str,
    target_port: u16,
    doh: &DohResolver,
    runtime: Option<&VpnRuntime>,
) -> Result<Box<dyn TunnelStream>, String> {
    connect_via_vpn_with_epoch(cfg, target_host, target_port, doh, runtime, None)
}

fn connect_via_vpn_with_epoch(
    cfg: &VpnConfig,
    target_host: &str,
    target_port: u16,
    doh: &DohResolver,
    runtime: Option<&VpnRuntime>,
    start_tunnel_epoch: Option<&mut u64>,
) -> Result<Box<dyn TunnelStream>, String> {
    let exit = cfg
        .active_server()
        .ok_or_else(|| "No VPN server configured".to_string())?;
    let exit_proto = effective_protocol(cfg, exit);
    let exit_port = effective_port(cfg, exit);

    if cfg.multihop_enabled {
        if exit_proto == VpnProtocol::DirectDoh {
            return Err("Multi-hop exit server cannot use Direct DoH".to_string());
        }
        let entry_id = cfg
            .entry_server_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| "Multi-hop enabled without an entry server".to_string())?;
        if entry_id == exit.id {
            return Err("Multi-hop entry server cannot match exit server".to_string());
        }
        if is_link_local_metadata_host(&exit.host) {
            return Err("Multi-hop exit server cannot target a link-local metadata address".to_string());
        }
        let self_port = runtime
            .map(|rt| rt.local_port.load(Ordering::Relaxed))
            .unwrap_or(0);
        if self_port != 0 && exit_port == self_port && is_loopback_host(&exit.host) {
            return Err("Multi-hop exit server cannot loop back to local proxy".to_string());
        }
        let entry = cfg
            .servers
            .iter()
            .find(|s| s.id == entry_id)
            .ok_or_else(|| format!("Multi-hop entry server '{entry_id}' not found"))?;
        if entry.host.trim().eq_ignore_ascii_case(exit.host.trim())
            && effective_port(cfg, entry) == exit_port
        {
            return Err("Multi-hop entry and exit servers cannot share the same endpoint".to_string());
        }
        let entry_proto = effective_protocol(cfg, entry);
        if entry_proto == VpnProtocol::DirectDoh {
            return Err("Multi-hop entry server cannot use Direct DoH".to_string());
        }
        let entry_port = effective_port(cfg, entry);
        let server_doh_provider = effective_direct_doh_provider(cfg, false);
        if exit_proto == VpnProtocol::Auto {
            let cached = runtime.and_then(|rt| rt.get_detected_protocol(exit, exit_port));
            let mut last_err = String::new();
            if let Some(cp) = cached {
                let entry_stream = connect_via_server_with_timeout_inner(
                    entry,
                    entry_proto,
                    entry_port,
                    &exit.host,
                    exit_port,
                    server_doh_provider,
                    cfg.doh_custom_url.as_deref(),
                    doh,
                    Duration::from_secs(6),
                    runtime,
                )?;
                let _ = entry_stream.set_io_timeouts(Some(Duration::from_secs(6)));
                match handshake_over_stream(entry_stream, exit, cp, target_host, target_port) {
                    Ok(exit_stream) => {
                        let _ = exit_stream.set_io_timeouts(None);
                        return Ok(exit_stream);
                    }
                    Err(e) => {
                        if let Some(rt) = runtime {
                            rt.evict_detected_protocol(exit, exit_port);
                        }
                        if is_definitive_protocol_rejection(cp, &e) {
                            return Err(e);
                        }
                        last_err = e;
                    }
                }
            }
            let candidates: Vec<VpnProtocol> = auto_try_order(exit_port)
                .into_iter()
                .filter(|&p| Some(p) != cached)
                .collect();
            let probe_timeout = auto_probe_timeout(&exit.host, Duration::from_secs(6));
            for (idx, p) in candidates.iter().copied().enumerate() {
                let entry_stream = connect_via_server_with_timeout_inner(
                    entry,
                    entry_proto,
                    entry_port,
                    &exit.host,
                    exit_port,
                    server_doh_provider,
                    cfg.doh_custom_url.as_deref(),
                    doh,
                    Duration::from_secs(6),
                    runtime,
                )?;
                let cand_timeout = if idx + 1 < candidates.len() {
                    probe_timeout
                } else {
                    Duration::from_secs(6)
                };
                let _ = entry_stream.set_io_timeouts(Some(cand_timeout));
                let send_http_auth = p != VpnProtocol::Http;
                match handshake_over_stream_with_auth(
                    entry_stream,
                    exit,
                    p,
                    target_host,
                    target_port,
                    send_http_auth,
                ) {
                    Ok(exit_stream) => {
                        let _ = exit_stream.set_io_timeouts(None);
                        if let Some(rt) = runtime {
                            rt.set_detected_protocol(exit, exit_port, p);
                        }
                        return Ok(exit_stream);
                    }
                    Err(e) => {
                        if p == VpnProtocol::Http
                            && e.contains("status 407")
                            && exit.username.as_deref().is_some_and(|u| !u.is_empty())
                        {
                            if let Some(rt) = runtime {
                                rt.set_detected_protocol(exit, exit_port, VpnProtocol::Http);
                            }
                            let auth_entry = connect_via_server_with_timeout_inner(
                                entry,
                                entry_proto,
                                entry_port,
                                &exit.host,
                                exit_port,
                                server_doh_provider,
                                cfg.doh_custom_url.as_deref(),
                                doh,
                                Duration::from_secs(6),
                                runtime,
                            )?;
                            let _ = auth_entry.set_io_timeouts(Some(Duration::from_secs(6)));
                            let exit_stream = handshake_over_stream(
                                auth_entry,
                                exit,
                                VpnProtocol::Http,
                                target_host,
                                target_port,
                            )?;
                            let _ = exit_stream.set_io_timeouts(None);
                            return Ok(exit_stream);
                        }
                        if is_definitive_protocol_rejection(p, &e) {
                            if let Some(rt) = runtime {
                                rt.set_detected_protocol(exit, exit_port, p);
                            }
                            return Err(e);
                        }
                        last_err = e;
                    }
                }
            }
            return Err(last_err);
        }

        let entry_stream = connect_via_server_with_timeout_inner(
            entry,
            entry_proto,
            entry_port,
            &exit.host,
            exit_port,
            server_doh_provider,
            cfg.doh_custom_url.as_deref(),
            doh,
            Duration::from_secs(6),
            runtime,
        )?;
        let _ = entry_stream.set_io_timeouts(Some(Duration::from_secs(6)));
        let exit_stream = handshake_over_stream(
            entry_stream,
            exit,
            exit_proto,
            target_host,
            target_port,
        )?;
        let _ = exit_stream.set_io_timeouts(None);
        return Ok(exit_stream);
    }

    if exit_proto == VpnProtocol::DirectDoh {
        let self_port = runtime
            .map(|rt| rt.local_port.load(Ordering::Relaxed))
            .unwrap_or(0);
        let s = connect_direct_with_doh_checked(
            cfg,
            target_host,
            target_port,
            doh,
            false,
            self_port,
            runtime
                .map(|rt| rt.should_block_rebind_for_host(target_host, false))
                .unwrap_or(true),
        )
            .map_err(|e| format!("Direct DoH connect failed: {e}"))?;
        return Ok(Box::new(DpiSplitStream::new(s)));
    }

    let server_doh_provider = effective_direct_doh_provider(cfg, false);
    let is_pub_exit = exit.id.starts_with("pub-");
    let metrics_snap = if is_pub_exit {
        runtime
            .and_then(|rt| rt.server_metrics.read().ok().map(|g| g.clone()))
            .unwrap_or_default()
    } else {
        BTreeMap::new()
    };
    let now = Instant::now();
    let primary_already_unreachable = is_pub_exit
        && cfg.auto_optimize_route
        && metrics_snap.get(&exit.id).is_some_and(|m| {
            runtime.map_or(!m.reachable && m.loss_pct >= 100, |rt| {
                rt.is_pub_unreachable_in_cooldown(&exit.id, m, now)
            })
        });
    let primary_timeout = if is_pub_exit {
        Duration::from_secs(3)
    } else {
        Duration::from_secs(6)
    };
    let mut first_err = if primary_already_unreachable {
        "Active public VPN node marked unreachable".to_string()
    } else {
        let primary_res = connect_via_server_with_timeout_inner(
            exit,
            exit_proto,
            exit_port,
            target_host,
            target_port,
            server_doh_provider,
            cfg.doh_custom_url.as_deref(),
            doh,
            primary_timeout,
            runtime,
        );
        match primary_res {
            Ok(stream) => {
                if is_pub_exit {
                    if let Some(rt) = runtime {
                        rt.mark_pub_reachable(&exit.id);
                    }
                }
                return Ok(stream);
            }
            Err(e) if is_destination_connect_error(&e) => return Err(e),
            Err(e) => e,
        }
    };

    let allow_transient_retry = !is_pub_exit
        || (!primary_already_unreachable
            && runtime.is_none_or(|rt| rt.consecutive_failures.load(Ordering::Acquire) == 0));
    if allow_transient_retry && !primary_already_unreachable && is_transient_proxy_error(&first_err) {
        std::thread::sleep(Duration::from_millis(150));
        match connect_via_server_with_timeout_inner(
            exit,
            exit_proto,
            exit_port,
            target_host,
            target_port,
            server_doh_provider,
            cfg.doh_custom_url.as_deref(),
            doh,
            Duration::from_millis(2500),
            runtime,
        ) {
            Ok(stream) => {
                if is_pub_exit {
                    if let Some(rt) = runtime {
                        rt.mark_pub_reachable(&exit.id);
                    }
                }
                return Ok(stream);
            }
            Err(retry_err) => first_err = retry_err,
        }
    }

    // Automatic same-region failover when a public proxy node drops offline:
    // only try reachable backups strictly within the same selected region (max 2),
    // and mark failed backups unreachable with a bounded cooldown so recovery is possible under Kill Switch.
    if is_pub_exit {
        let exit_cc = server_country_code(cfg, exit);
        let mut backups: Vec<(&VpnServer, bool, u64)> = cfg
            .servers
            .iter()
            .filter(|s| {
                s.id != exit.id
                    && s.id.starts_with("pub-")
                    && server_country_code(cfg, s).eq_ignore_ascii_case(exit_cc)
                    && !metrics_snap.get(&s.id).is_some_and(|x| {
                        runtime.map_or(!x.reachable && x.loss_pct >= 100, |rt| {
                            rt.is_pub_unreachable_in_cooldown(&s.id, x, now)
                        })
                    })
            })
            .map(|s| {
                let m = metrics_snap.get(&s.id);
                let reachable = m.is_some_and(|x| x.reachable);
                let lat = m.and_then(|x| x.latency_ms).unwrap_or(u64::MAX);
                (s, reachable, lat)
            })
            .collect();
        backups.sort_by_key(|(_, reachable, lat)| (!*reachable, *lat));
        let backups: Vec<&VpnServer> = backups.into_iter().take(2).map(|(s, _, _)| s).collect();

        for backup in backups {
            let b_proto = effective_protocol(cfg, backup);
            let b_port = effective_port(cfg, backup);
            match connect_via_server_with_timeout_inner(
                backup,
                b_proto,
                b_port,
                target_host,
                target_port,
                server_doh_provider,
                cfg.doh_custom_url.as_deref(),
                doh,
                Duration::from_millis(2500),
                runtime,
            ) {
                Ok(stream) => {
                    if let Some(rt) = runtime {
                        rt.mark_pub_unreachable(&exit.id);
                        rt.mark_pub_reachable(&backup.id);
                        if let Ok(mut wcfg_arc) = rt.config.write() {
                            if wcfg_arc.active_server_id == exit.id {
                                let wcfg = Arc::make_mut(&mut wcfg_arc);
                                wcfg.active_server_id = backup.id.clone();
                                wcfg.port_override = None;
                                wcfg.protocol_override = None;
                                wcfg.normalize();
                                rt.config_epoch.fetch_add(1, Ordering::Release);
                                let prev = rt.tunnel_epoch.fetch_add(1, Ordering::Release);
                                if let Some(ep) = start_tunnel_epoch {
                                    if *ep == prev {
                                        *ep = prev + 1;
                                    }
                                }
                            }
                        }
                        rt.record_upstream_success();
                        rt.notify_state_change(true);
                    }
                    return Ok(stream);
                }
                Err(_) => {
                    if let Some(rt) = runtime {
                        rt.mark_pub_unreachable(&backup.id);
                    }
                }
            }
        }

        if let Some(rt) = runtime {
            let should_demote = !rt.recently_healthy()
                || !is_transient_proxy_error(&first_err)
                || rt.consecutive_failures.load(Ordering::Acquire) >= 2;
            if should_demote {
                rt.mark_pub_unreachable(&exit.id);
            }
        }
    }

    Err(first_err)
}

#[allow(clippy::too_many_arguments)]
fn connect_via_server_with_timeout_inner(
    server: &VpnServer,
    proto: VpnProtocol,
    port: u16,
    target_host: &str,
    target_port: u16,
    doh_provider: DohProvider,
    doh_custom_url: Option<&str>,
    doh: &DohResolver,
    handshake_timeout: Duration,
    runtime: Option<&VpnRuntime>,
) -> Result<Box<dyn TunnelStream>, String> {
    let self_port = runtime
        .map(|rt| rt.local_port.load(Ordering::Relaxed))
        .unwrap_or(0);
    let tcp_timeout = if is_loopback_host(&server.host) {
        handshake_timeout.min(Duration::from_millis(800))
    } else {
        handshake_timeout
    };
    if proto == VpnProtocol::Auto {
        let probe_timeout = auto_probe_timeout(&server.host, handshake_timeout);
        let cached = runtime.and_then(|rt| rt.get_detected_protocol(server, port));
        let mut last_err = String::new();

        if let Some(cached_p) = cached {
            let tcp = connect_host_port_with_doh_checked(
                &server.host,
                port,
                tcp_timeout,
                doh_provider,
                doh_custom_url,
                doh,
                self_port,
            )
            .map_err(|e| {
                format!("VPN {} unreachable ({}:{}): {e}", server.name, server.host, port)
            })?;
            let _ = tcp.set_read_timeout(Some(handshake_timeout));
            let _ = tcp.set_write_timeout(Some(handshake_timeout));
            match handshake_over_stream(Box::new(tcp), server, cached_p, target_host, target_port) {
                Ok(s) => {
                    let _ = s.set_io_timeouts(None);
                    return Ok(s);
                }
                Err(e) => {
                    if let Some(rt) = runtime {
                        rt.evict_detected_protocol(server, port);
                    }
                    if is_definitive_protocol_rejection(cached_p, &e) {
                        return Err(e);
                    }
                    last_err = e;
                }
            }
        }

        let candidates: Vec<VpnProtocol> = auto_try_order(port)
            .into_iter()
            .filter(|&p| Some(p) != cached)
            .collect();
        for (idx, p) in candidates.iter().copied().enumerate() {
            let tcp = match connect_host_port_with_doh_checked(
                &server.host,
                port,
                tcp_timeout,
                doh_provider,
                doh_custom_url,
                doh,
                self_port,
            ) {
                Ok(s) => s,
                Err(e) => {
                    return Err(format!(
                        "VPN {} unreachable ({}:{}): {e}",
                        server.name, server.host, port
                    ))
                }
            };
            let cand_timeout = if idx + 1 < candidates.len() {
                probe_timeout
            } else {
                handshake_timeout
            };
            let _ = tcp.set_read_timeout(Some(cand_timeout));
            let _ = tcp.set_write_timeout(Some(cand_timeout));
            let send_http_auth = p != VpnProtocol::Http;
            match handshake_over_stream_with_auth(
                Box::new(tcp),
                server,
                p,
                target_host,
                target_port,
                send_http_auth,
            ) {
                Ok(s) => {
                    let _ = s.set_io_timeouts(None);
                    if let Some(rt) = runtime {
                        rt.set_detected_protocol(server, port, p);
                    }
                    return Ok(s);
                }
                Err(e) => {
                    if p == VpnProtocol::Http
                        && e.contains("status 407")
                        && server.username.as_deref().is_some_and(|u| !u.is_empty())
                    {
                        if let Some(rt) = runtime {
                            rt.set_detected_protocol(server, port, VpnProtocol::Http);
                        }
                        let auth_tcp = connect_host_port_with_doh_checked(
                            &server.host,
                            port,
                            tcp_timeout,
                            doh_provider,
                            doh_custom_url,
                            doh,
                            self_port,
                        )
                        .map_err(|err| {
                            format!(
                                "VPN {} unreachable ({}:{}): {err}",
                                server.name, server.host, port
                            )
                        })?;
                        let _ = auth_tcp.set_read_timeout(Some(handshake_timeout));
                        let _ = auth_tcp.set_write_timeout(Some(handshake_timeout));
                        let s = handshake_over_stream(
                            Box::new(auth_tcp),
                            server,
                            VpnProtocol::Http,
                            target_host,
                            target_port,
                        )?;
                        let _ = s.set_io_timeouts(None);
                        return Ok(s);
                    }
                    if is_definitive_protocol_rejection(p, &e) {
                        if let Some(rt) = runtime {
                            rt.set_detected_protocol(server, port, p);
                        }
                        return Err(e);
                    }
                    last_err = e;
                }
            }
        }
        return Err(last_err);
    }

    let tcp = connect_host_port_with_doh_checked(
        &server.host,
        port,
        tcp_timeout,
        doh_provider,
        doh_custom_url,
        doh,
        self_port,
    )
    .map_err(|e| format!("VPN {} unreachable ({}:{}): {e}", server.name, server.host, port))?;
    let _ = tcp.set_read_timeout(Some(handshake_timeout));
    let _ = tcp.set_write_timeout(Some(handshake_timeout));
    let stream = handshake_over_stream(Box::new(tcp), server, proto, target_host, target_port)?;
    let _ = stream.set_io_timeouts(None);
    Ok(stream)
}

fn handshake_over_stream(
    stream: Box<dyn TunnelStream>,
    server: &VpnServer,
    proto: VpnProtocol,
    target_host: &str,
    target_port: u16,
) -> Result<Box<dyn TunnelStream>, String> {
    handshake_over_stream_with_auth(stream, server, proto, target_host, target_port, true)
}

fn handshake_over_stream_with_auth(
    stream: Box<dyn TunnelStream>,
    server: &VpnServer,
    proto: VpnProtocol,
    target_host: &str,
    target_port: u16,
    send_http_auth: bool,
) -> Result<Box<dyn TunnelStream>, String> {
    match proto {
        VpnProtocol::Socks5 => connect_socks5_over(stream, server, target_host, target_port),
        VpnProtocol::Http => {
            connect_http_connect_over_with_auth(stream, server, target_host, target_port, send_http_auth)
        }
        VpnProtocol::Https => {
            let tls = SchannelStream::connect_with_timeout(
                stream,
                &server.host,
                Duration::from_secs(4),
            )?;
            connect_http_connect_over_with_auth(Box::new(tls), server, target_host, target_port, true)
        }
        VpnProtocol::Auto => {
            connect_socks5_over(stream, server, target_host, target_port)
        }
        VpnProtocol::DirectDoh => Ok(stream),
    }
}

fn should_block_resolved_ip_for_host(
    host: &str,
    ip: IpAddr,
    block_dns_rebinding: bool,
) -> bool {
    block_dns_rebinding
        && !crate::helpers::is_local_or_private_host(host)
        && crate::helpers::is_non_public_ip(ip)
}

#[allow(clippy::too_many_arguments)]
fn connect_host_port_with_doh_checked(
    host: &str,
    port: u16,
    timeout: Duration,
    doh_provider: DohProvider,
    doh_custom_url: Option<&str>,
    doh: &DohResolver,
    self_port: u16,
) -> IoResult<TcpStream> {
    connect_host_port_with_doh_inner(
        host,
        port,
        timeout,
        doh_provider,
        doh_custom_url,
        doh,
        self_port,
        true,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn connect_host_port_with_doh_inner(
    host: &str,
    port: u16,
    timeout: Duration,
    doh_provider: DohProvider,
    doh_custom_url: Option<&str>,
    doh: &DohResolver,
    self_port: u16,
    block_dns_rebinding: bool,
    bypassed: bool,
) -> IoResult<TcpStream> {
    let clean = host
        .trim()
        .trim_end_matches('.')
        .trim_matches(['[', ']'])
        .trim_end_matches('.');
    let addrs: Vec<SocketAddr> = if let Ok(ip) = clean.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else if clean.eq_ignore_ascii_case("localhost")
        || clean.to_ascii_lowercase().ends_with(".localhost")
    {
        vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
        ]
    } else if should_use_system_dns_for_host(clean, doh_provider, bypassed) {
        (clean, port).to_socket_addrs()?.collect()
    } else {
        let ips = doh
            .resolve(clean, doh_provider, doh_custom_url)
            .map_err(Error::other)?;
        ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect()
    };

    let mut last_err = Error::new(
        ErrorKind::AddrNotAvailable,
        "DNS resolution returned no addresses",
    );
    for addr in addrs.into_iter().take(4) {
        if is_link_local_metadata_ip(addr.ip()) {
            last_err = Error::new(
                ErrorKind::PermissionDenied,
                "Refusing connection to link-local metadata address",
            );
            continue;
        }
        if self_port != 0
            && addr.port() == self_port
            && normalize_ip_addr(addr.ip()).is_loopback()
        {
            last_err = Error::new(
                ErrorKind::PermissionDenied,
                "Refusing self-proxy loopback connection",
            );
            continue;
        }
        if should_block_resolved_ip_for_host(clean, addr.ip(), block_dns_rebinding) {
            last_err = Error::new(
                ErrorKind::PermissionDenied,
                "Refusing DNS-rebound connection from public hostname to private/local IP",
            );
            continue;
        }
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn build_socks5_connect_request(target_host: &str, target_port: u16) -> Result<Vec<u8>, String> {
    let trimmed = target_host.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '?' | '#' | '@'))
    {
        return Err("Target hostname contains invalid characters".to_string());
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if unbracketed.trim().is_empty() {
        return Err("Target hostname cannot be empty".to_string());
    }
    let port_bytes = target_port.to_be_bytes();
    match unbracketed.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let mut req = Vec::with_capacity(10);
            req.extend_from_slice(&[0x05, 0x01, 0x00, 0x01]);
            req.extend_from_slice(&v4.octets());
            req.extend_from_slice(&port_bytes);
            Ok(req)
        }
        Ok(IpAddr::V6(v6)) => {
            let mut req = Vec::with_capacity(22);
            req.extend_from_slice(&[0x05, 0x01, 0x00, 0x04]);
            req.extend_from_slice(&v6.octets());
            req.extend_from_slice(&port_bytes);
            Ok(req)
        }
        Err(_) => {
            // Send ATYP=0x03 (domain name) so DNS resolves at the VPN exit node.
            let host_bytes = trimmed.as_bytes();
            if host_bytes.len() > 255 {
                return Err("Target hostname exceeds 255 bytes".to_string());
            }
            let mut req = Vec::with_capacity(7 + host_bytes.len());
            req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
            req.extend_from_slice(host_bytes);
            req.extend_from_slice(&port_bytes);
            Ok(req)
        }
    }
}

fn connect_socks5_over(
    mut stream: Box<dyn TunnelStream>,
    server: &VpnServer,
    target_host: &str,
    target_port: u16,
) -> Result<Box<dyn TunnelStream>, String> {
    let has_auth = server
        .username
        .as_deref()
        .map(|u| !u.is_empty())
        .unwrap_or(false);

    if has_auth {
        stream
            .write_all(&[0x05, 0x02, 0x00, 0x02])
            .map_err(|e| format!("SOCKS5 greeting failed: {e}"))?;
    } else {
        stream
            .write_all(&[0x05, 0x01, 0x00])
            .map_err(|e| format!("SOCKS5 greeting failed: {e}"))?;
    }

    let mut method_resp = [0u8; 2];
    stream
        .read_exact(&mut method_resp)
        .map_err(|e| format!("SOCKS5 method reply failed: {e}"))?;
    if method_resp[0] != 0x05 {
        return Err("Invalid SOCKS5 version from server".to_string());
    }
    match method_resp[1] {
        0x00 => {}
        0x02 if has_auth => {
            let user = server.username.as_deref().unwrap_or("");
            let pass = server.password.as_deref().unwrap_or("");
            let u_bytes = user.as_bytes();
            let p_bytes = pass.as_bytes();
            if u_bytes.len() > 255 || p_bytes.len() > 255 {
                return Err("SOCKS5 credentials exceed 255 bytes".to_string());
            }
            let mut auth_pkt = Vec::with_capacity(3 + u_bytes.len() + p_bytes.len());
            auth_pkt.push(0x01);
            auth_pkt.push(u_bytes.len() as u8);
            auth_pkt.extend_from_slice(u_bytes);
            auth_pkt.push(p_bytes.len() as u8);
            auth_pkt.extend_from_slice(p_bytes);
            stream
                .write_all(&auth_pkt)
                .map_err(|e| format!("SOCKS5 auth write failed: {e}"))?;
            let mut auth_resp = [0u8; 2];
            stream
                .read_exact(&mut auth_resp)
                .map_err(|e| format!("SOCKS5 auth read failed: {e}"))?;
            if auth_resp[0] != 0x01 || auth_resp[1] != 0x00 {
                return Err("SOCKS5 authentication rejected".to_string());
            }
        }
        0xFF => return Err("SOCKS5 server rejected authentication methods".to_string()),
        other => return Err(format!("Unsupported SOCKS5 auth method: {other}")),
    }

    let req = build_socks5_connect_request(target_host, target_port)?;
    stream
        .write_all(&req)
        .map_err(|e| format!("SOCKS5 CONNECT write failed: {e}"))?;

    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| format!("SOCKS5 CONNECT reply failed: {e}"))?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(format!("SOCKS5 CONNECT rejected (code {})", hdr[1]));
    }
    let skip_len = match hdr[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream
                .read_exact(&mut len_buf)
                .map_err(|e| format!("SOCKS5 bound domain len failed: {e}"))?;
            len_buf[0] as usize + 2
        }
        _ => return Err("Invalid SOCKS5 ATYP in reply".to_string()),
    };
    let mut discard = vec![0u8; skip_len];
    stream
        .read_exact(&mut discard)
        .map_err(|e| format!("SOCKS5 bound addr read failed: {e}"))?;
    Ok(stream)
}

fn connect_http_connect_over_with_auth(
    mut stream: Box<dyn TunnelStream>,
    server: &VpnServer,
    target_host: &str,
    target_port: u16,
    send_auth: bool,
) -> Result<Box<dyn TunnelStream>, String> {
    let clean_target = target_host.trim().trim_matches(['[', ']']);
    if clean_target.is_empty()
        || clean_target
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '?' | '#' | '@' | '[' | ']'))
    {
        return Err("Invalid HTTP CONNECT target host".to_string());
    }
    let authority = if clean_target.contains(':') {
        format!("[{clean_target}]:{target_port}")
    } else {
        format!("{clean_target}:{target_port}")
    };
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if send_auth {
        if let Some(auth) =
            basic_proxy_auth_header(server.username.as_deref(), server.password.as_deref())
        {
            req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
        }
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("HTTP proxy CONNECT write failed: {e}"))?;

    let Some((head_bytes, trailing)) = read_http_head(&mut stream) else {
        return Err("HTTP proxy closed during CONNECT".to_string());
    };
    let head = String::from_utf8_lossy(&head_bytes);
    if has_bare_cr_or_lf(&head) || has_invalid_http_header_names(&head) {
        return Err("HTTP proxy returned malformed headers".to_string());
    }
    let code = parse_http_status_code(&head).unwrap_or(0);
    if !(200..300).contains(&code) {
        return Err(format!("HTTP proxy rejected CONNECT (status {code})"));
    }
    if trailing.is_empty() {
        Ok(stream)
    } else {
        Ok(Box::new(PrefixedStream::new(stream, trailing)))
    }
}

fn basic_proxy_auth_header(username: Option<&str>, password: Option<&str>) -> Option<String> {
    let user = username.filter(|u| !u.is_empty())?;
    let creds = format!("{user}:{}", password.unwrap_or(""));
    Some(format!("Basic {}", crate::helpers::b64_encode(creds.as_bytes())))
}

struct RelayHalf {
    stream: Box<dyn TunnelStream>,
    pending_out: Vec<u8>,
    pending_pos: usize,
    read_eof: bool,
    write_shut: bool,
}

impl RelayHalf {
    fn new(stream: Box<dyn TunnelStream>) -> Self {
        Self {
            stream,
            pending_out: Vec::new(),
            pending_pos: 0,
            read_eof: false,
            write_shut: false,
        }
    }

    fn flush_pending(&mut self) -> IoResult<bool> {
        while self.pending_pos < self.pending_out.len() {
            match self.stream.write(&self.pending_out[self.pending_pos..]) {
                Ok(0) => return Err(Error::new(ErrorKind::WriteZero, "relay write zero")),
                Ok(n) => self.pending_pos += n,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                Err(e) => return Err(e),
            }
        }
        self.pending_out.clear();
        self.pending_pos = 0;
        if self.pending_out.capacity() > 65_536 {
            self.pending_out.shrink_to(65_536);
        }
        match self.stream.flush() {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn wants_write(&self) -> bool {
        self.pending_pos < self.pending_out.len() || self.stream.has_pending_write()
    }
}

#[cfg(test)]
thread_local! {
    static TEST_WSAPOLL_ITERS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn enable_tcp_nodelay_raw(sock: SOCKET) {
    use windows::Win32::Networking::WinSock::{setsockopt, IPPROTO_TCP, TCP_NODELAY};
    let one: i32 = 1;
    let bytes = one.to_ne_bytes();
    unsafe {
        let _ = setsockopt(sock, IPPROTO_TCP.0, TCP_NODELAY, Some(&bytes));
    }
}

fn relay_bidirectional(
    client: TcpStream,
    upstream: Box<dyn TunnelStream>,
    initial_upstream_bytes: &[u8],
    runtime: &Arc<VpnRuntime>,
    start_tunnel_epoch: u64,
) -> u64 {
    let mut rx_from_upstream = 0u64;
    let _ = client.set_nodelay(true);
    let mut c = RelayHalf::new(Box::new(client));
    let mut u = RelayHalf::new(upstream);

    if !initial_upstream_bytes.is_empty() {
        u.pending_out.extend_from_slice(initial_upstream_bytes);
        runtime
            .tx_bytes
            .fetch_add(initial_upstream_bytes.len() as u64, Ordering::Relaxed);
    }

    let _ = c.stream.set_io_timeouts(None);
    let _ = u.stream.set_io_timeouts(None);
    if c.stream.set_nonblocking(true).is_err() || u.stream.set_nonblocking(true).is_err() {
        return rx_from_upstream;
    }

    let c_sock = SOCKET(c.stream.raw_socket() as usize);
    let u_sock = SOCKET(u.stream.raw_socket() as usize);
    enable_tcp_nodelay_raw(u_sock);
    let mut last_activity = Instant::now();
    let mut buf = vec![0u8; 65_536];

    loop {
        if runtime.shutdown.load(Ordering::Acquire)
            || runtime.tunnel_epoch.load(Ordering::Acquire) != start_tunnel_epoch
            || last_activity.elapsed() > IDLE_RELAY_TIMEOUT
        {
            break;
        }

        if u.wants_write() {
            match u.flush_pending() {
                Ok(true) if c.read_eof && !u.write_shut => {
                    let _ = u.stream.shutdown_write();
                    u.write_shut = true;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        if c.wants_write() {
            match c.flush_pending() {
                Ok(true) if u.read_eof && !c.write_shut => {
                    let _ = c.stream.shutdown_write();
                    c.write_shut = true;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }

        if c.read_eof && u.read_eof && !c.wants_write() && !u.wants_write() {
            break;
        }

        if u.stream.has_buffered_read() && !u.read_eof && !c.wants_write() {
            match u.stream.read(&mut buf) {
                Ok(0) => {
                    u.read_eof = true;
                    if !c.wants_write() && !c.write_shut {
                        let _ = c.stream.shutdown_write();
                        c.write_shut = true;
                    }
                    continue;
                }
                Ok(n) => {
                    last_activity = Instant::now();
                    rx_from_upstream += n as u64;
                    runtime.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    c.pending_out.extend_from_slice(&buf[..n]);
                    continue;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }

        let mut c_events = windows::Win32::Networking::WinSock::WSAPOLL_EVENT_FLAGS(0);
        if !c.read_eof && !u.wants_write() {
            c_events = POLLRDNORM;
        }
        if c.wants_write() {
            c_events = windows::Win32::Networking::WinSock::WSAPOLL_EVENT_FLAGS(
                c_events.0 | POLLWRNORM.0,
            );
        }

        let mut u_events = windows::Win32::Networking::WinSock::WSAPOLL_EVENT_FLAGS(0);
        if !u.read_eof && !c.wants_write() {
            u_events = POLLRDNORM;
        }
        if u.wants_write() {
            u_events = windows::Win32::Networking::WinSock::WSAPOLL_EVENT_FLAGS(
                u_events.0 | POLLWRNORM.0,
            );
        }

        // Never pass a socket with events == 0 to WSAPoll: Windows returns POLLHUP immediately in 0ms.
        let mut fds = [WSAPOLLFD::default(), WSAPOLLFD::default()];
        let mut nfds = 0usize;
        let mut c_idx = None;
        let mut u_idx = None;
        if c_events.0 != 0 {
            c_idx = Some(nfds);
            fds[nfds] = WSAPOLLFD {
                fd: c_sock,
                events: c_events,
                revents: windows::Win32::Networking::WinSock::WSAPOLL_EVENT_FLAGS(0),
            };
            nfds += 1;
        }
        if u_events.0 != 0 {
            u_idx = Some(nfds);
            fds[nfds] = WSAPOLLFD {
                fd: u_sock,
                events: u_events,
                revents: windows::Win32::Networking::WinSock::WSAPOLL_EVENT_FLAGS(0),
            };
            nfds += 1;
        }
        if nfds == 0 {
            break;
        }

        #[cfg(test)]
        TEST_WSAPOLL_ITERS.with(|c| c.set(c.get() + 1));

        // SAFETY: `fds[..nfds]` contains valid `WSAPOLLFD` entries with open sockets and non-zero events.
        let polled = unsafe { WSAPoll(fds.as_mut_ptr(), nfds as u32, 250) };
        if polled < 0 {
            break;
        }
        if polled == 0 {
            continue;
        }

        let c_rev = c_idx
            .map(|i| fds[i].revents)
            .unwrap_or(windows::Win32::Networking::WinSock::WSAPOLL_EVENT_FLAGS(0));
        let u_rev = u_idx
            .map(|i| fds[i].revents)
            .unwrap_or(windows::Win32::Networking::WinSock::WSAPOLL_EVENT_FLAGS(0));

        if (c_rev.0 & POLLERR.0) != 0 && (c.read_eof || u.wants_write()) && !c.wants_write() {
            break;
        }
        if (u_rev.0 & POLLERR.0) != 0 && (u.read_eof || c.wants_write()) && !u.wants_write() {
            break;
        }

        let mut handled_event = (c_rev.0 & (POLLWRNORM.0 | POLLERR.0)) != 0
            || (u_rev.0 & (POLLWRNORM.0 | POLLERR.0)) != 0;

        if (c_rev.0 & (POLLRDNORM.0 | POLLHUP.0 | POLLERR.0)) != 0 && !c.read_eof && !u.wants_write()
        {
            match c.stream.read(&mut buf) {
                Ok(0) => {
                    handled_event = true;
                    c.read_eof = true;
                    if !u.wants_write() && !u.write_shut {
                        let _ = u.stream.shutdown_write();
                        u.write_shut = true;
                    }
                }
                Ok(n) => {
                    handled_event = true;
                    last_activity = Instant::now();
                    runtime.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    u.pending_out.extend_from_slice(&buf[..n]);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    if (c_rev.0 & (POLLHUP.0 | POLLERR.0)) == 0 {
                        handled_event = true;
                    }
                }
                Err(_) => break,
            }
        }

        if (u_rev.0 & (POLLRDNORM.0 | POLLHUP.0 | POLLERR.0)) != 0 && !u.read_eof && !c.wants_write()
        {
            match u.stream.read(&mut buf) {
                Ok(0) => {
                    handled_event = true;
                    u.read_eof = true;
                    if !c.wants_write() && !c.write_shut {
                        let _ = c.stream.shutdown_write();
                        c.write_shut = true;
                    }
                }
                Ok(n) => {
                    handled_event = true;
                    last_activity = Instant::now();
                    rx_from_upstream += n as u64;
                    runtime.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    c.pending_out.extend_from_slice(&buf[..n]);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    if (u_rev.0 & (POLLHUP.0 | POLLERR.0)) == 0 {
                        handled_event = true;
                    }
                }
                Err(_) => break,
            }
        }

        if !handled_event {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    rx_from_upstream
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn spawn_echo_server() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for incoming in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut s = incoming;
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        if s.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        port
    }

    fn spawn_http_origin(response_body: &'static [u8]) -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_c = Arc::clone(&seen);
        std::thread::spawn(move || {
            for incoming in listener.incoming().flatten() {
                let seen_i = Arc::clone(&seen_c);
                std::thread::spawn(move || {
                    let mut s = incoming;
                    if let Some((head, _)) = read_http_head(&mut s) {
                        let head_s = String::from_utf8_lossy(&head).to_string();
                        seen_i.lock().unwrap().push(head_s);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            response_body.len()
                        );
                        let _ = s.write_all(resp.as_bytes());
                        let _ = s.write_all(response_body);
                    }
                });
            }
        });
        (port, seen)
    }

    type SeenTargets = Arc<Mutex<Vec<(String, u16)>>>;

    fn spawn_mock_socks5(
        require_auth: Option<(&'static str, &'static str)>,
        delay_ms: u64,
    ) -> (u16, SeenTargets) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen_targets = Arc::new(Mutex::new(Vec::new()));
        let seen_c = Arc::clone(&seen_targets);
        std::thread::spawn(move || {
            for incoming in listener.incoming().flatten() {
                let seen_i = Arc::clone(&seen_c);
                std::thread::spawn(move || {
                    let mut client = incoming;
                    let mut hdr = [0u8; 2];
                    if client.read_exact(&mut hdr).is_err() || hdr[0] != 0x05 {
                        return;
                    }
                    let n_methods = hdr[1] as usize;
                    let mut methods = vec![0u8; n_methods];
                    if client.read_exact(&mut methods).is_err() {
                        return;
                    }
                    if delay_ms > 0 {
                        std::thread::sleep(Duration::from_millis(delay_ms));
                    }
                    if let Some((exp_u, exp_p)) = require_auth {
                        if !methods.contains(&0x02) {
                            let _ = client.write_all(&[0x05, 0xFF]);
                            return;
                        }
                        let _ = client.write_all(&[0x05, 0x02]);
                        let mut ver_ulen = [0u8; 2];
                        if client.read_exact(&mut ver_ulen).is_err() {
                            return;
                        }
                        let mut u = vec![0u8; ver_ulen[1] as usize];
                        if client.read_exact(&mut u).is_err() {
                            return;
                        }
                        let mut plen = [0u8; 1];
                        if client.read_exact(&mut plen).is_err() {
                            return;
                        }
                        let mut p = vec![0u8; plen[0] as usize];
                        if client.read_exact(&mut p).is_err() {
                            return;
                        }
                        if u != exp_u.as_bytes() || p != exp_p.as_bytes() {
                            let _ = client.write_all(&[0x01, 0x01]);
                            return;
                        }
                        let _ = client.write_all(&[0x01, 0x00]);
                    } else {
                        let _ = client.write_all(&[0x05, 0x00]);
                    }

                    // Might just be a probe that closes after greeting
                    let mut req_hdr = [0u8; 4];
                    if client.read_exact(&mut req_hdr).is_err() {
                        return;
                    }
                    let target_host = match req_hdr[3] {
                        0x01 => {
                            let mut ip = [0u8; 4];
                            if client.read_exact(&mut ip).is_err() {
                                return;
                            }
                            Ipv4Addr::from(ip).to_string()
                        }
                        0x03 => {
                            let mut dlen = [0u8; 1];
                            if client.read_exact(&mut dlen).is_err() {
                                return;
                            }
                            let mut dom = vec![0u8; dlen[0] as usize];
                            if client.read_exact(&mut dom).is_err() {
                                return;
                            }
                            String::from_utf8_lossy(&dom).to_string()
                        }
                        0x04 => {
                            let mut ip = [0u8; 16];
                            if client.read_exact(&mut ip).is_err() {
                                return;
                            }
                            Ipv6Addr::from(ip).to_string()
                        }
                        _ => {
                            let _ = client.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                            return;
                        }
                    };
                    let mut pbuf = [0u8; 2];
                    if client.read_exact(&mut pbuf).is_err() {
                        return;
                    }
                    let target_port = u16::from_be_bytes(pbuf);
                    seen_i.lock().unwrap().push((target_host.clone(), target_port));

                    if target_host == "1.1.1.1" && target_port == 443 {
                        let _ = client.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                        return;
                    }

                    let connect_host = if target_host.ends_with(".test") {
                        "127.0.0.1"
                    } else {
                        target_host.as_str()
                    };
                    let Ok(mut upstream) = TcpStream::connect((connect_host, target_port))
                    else {
                        let _ = client.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                        return;
                    };
                    let _ = client.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);
                    let mut u2 = upstream.try_clone().unwrap();
                    let mut c2 = client.try_clone().unwrap();
                    let t = std::thread::spawn(move || {
                        let _ = std::io::copy(&mut c2, &mut u2);
                        let _ = u2.shutdown(Shutdown::Write);
                    });
                    let _ = std::io::copy(&mut upstream, &mut client);
                    let _ = client.shutdown(Shutdown::Write);
                    let _ = t.join();
                });
            }
        });
        (port, seen_targets)
    }

    fn spawn_mock_http_proxy(trailing_bytes: &'static [u8]) -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_c = Arc::clone(&seen);
        std::thread::spawn(move || {
            for incoming in listener.incoming().flatten() {
                let seen_i = Arc::clone(&seen_c);
                std::thread::spawn(move || {
                    let mut client = incoming;
                    let Some((head, _)) = read_http_head(&mut client) else {
                        return;
                    };
                    let head_s = String::from_utf8_lossy(&head).to_string();
                    seen_i.lock().unwrap().push(head_s.clone());
                    let first = head_s.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let target = parts.next().unwrap_or("");
                    if method.eq_ignore_ascii_case("CONNECT") {
                        let Some((h, p)) = parse_authority(target, 443) else {
                            return;
                        };
                        let connect_host = if h.ends_with(".test") {
                            "127.0.0.1"
                        } else {
                            h.as_str()
                        };
                        let Ok(mut upstream) = TcpStream::connect((connect_host, p)) else {
                            return;
                        };
                        let mut reply = b"HTTP/1.1 200 Connection Established\r\n\r\n".to_vec();
                        reply.extend_from_slice(trailing_bytes);
                        let _ = client.write_all(&reply);
                        let mut u2 = upstream.try_clone().unwrap();
                        let mut c2 = client.try_clone().unwrap();
                        let t = std::thread::spawn(move || {
                            let _ = std::io::copy(&mut c2, &mut u2);
                            let _ = u2.shutdown(Shutdown::Write);
                        });
                        let _ = std::io::copy(&mut upstream, &mut client);
                        let _ = client.shutdown(Shutdown::Write);
                        let _ = t.join();
                    }
                });
            }
        });
        (port, seen)
    }

    fn spawn_mock_doh_server(
        resolve_ip: Ipv4Addr,
    ) -> (u16, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);
        std::thread::spawn(move || {
            for incoming in listener.incoming().flatten() {
                let hits_i = Arc::clone(&hits_c);
                std::thread::spawn(move || {
                    let mut s = incoming;
                    let Some((head, mut body)) = read_http_head(&mut s) else {
                        return;
                    };
                    let head_s = String::from_utf8_lossy(&head);
                    let content_len = head_s
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while body.len() < content_len {
                        let mut tmp = [0u8; 512];
                        let Ok(n) = s.read(&mut tmp) else { break };
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    hits_i.fetch_add(1, Ordering::Relaxed);
                    // Build DNS response with compression pointer 0xC00C
                    let qtype = if body.len() >= 4 {
                        u16::from_be_bytes([body[body.len() - 4], body[body.len() - 3]])
                    } else {
                        1
                    };
                    let mut resp = Vec::new();
                    resp.extend_from_slice(&body[..2]); // ID
                    resp.extend_from_slice(&0x8180u16.to_be_bytes()); // Response + RD + RA
                    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
                    let ancount: u16 = if qtype == 1 { 1 } else { 0 };
                    resp.extend_from_slice(&ancount.to_be_bytes());
                    resp.extend_from_slice(&0u16.to_be_bytes());
                    resp.extend_from_slice(&0u16.to_be_bytes());
                    resp.extend_from_slice(&body[12..]); // Echo question
                    if qtype == 1 {
                        resp.extend_from_slice(&0xC00Cu16.to_be_bytes()); // Ptr to QNAME
                        resp.extend_from_slice(&1u16.to_be_bytes()); // Type A
                        resp.extend_from_slice(&1u16.to_be_bytes()); // Class IN
                        resp.extend_from_slice(&120u32.to_be_bytes()); // TTL 120s
                        resp.extend_from_slice(&4u16.to_be_bytes()); // RDLEN 4
                        resp.extend_from_slice(&resolve_ip.octets());
                    }
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp.len()
                    );
                    let _ = s.write_all(http.as_bytes());
                    let _ = s.write_all(&resp);
                });
            }
        });
        (port, hits)
    }

    #[test]
    fn parses_authorities() {
        assert_eq!(
            parse_authority("example.com:8443", 443),
            Some(("example.com".to_string(), 8443))
        );
        assert_eq!(
            parse_authority("127.0.0.1", 80),
            Some(("127.0.0.1".to_string(), 80))
        );
        assert_eq!(
            parse_authority("[::1]:9000", 443),
            Some(("::1".to_string(), 9000))
        );
        assert_eq!(parse_authority("[::1]", 443), Some(("::1".to_string(), 443)));
        assert_eq!(parse_authority("", 443), None);
        assert_eq!(parse_authority("bad host:80", 80), None);
        assert_eq!(parse_authority("host?q=1", 80), None);
    }

    #[test]
    fn parses_http_targets_including_query_only_and_fragments() {
        assert_eq!(
            parse_http_target("http://example.com?a=1", "GET http://example.com?a=1 HTTP/1.1\r\n"),
            Some(("example.com".to_string(), 80, "/?a=1".to_string()))
        );
        assert_eq!(
            parse_http_target(
                "http://example.com?a=1/2#frag",
                "GET http://example.com?a=1/2#frag HTTP/1.1\r\n"
            ),
            Some(("example.com".to_string(), 80, "/?a=1/2".to_string()))
        );
        assert_eq!(
            parse_http_target("http://example.com#frag", "GET http://example.com#frag HTTP/1.1\r\n"),
            Some(("example.com".to_string(), 80, "/".to_string()))
        );
        assert_eq!(
            parse_http_target(
                "http://[::1]:8080/p?q=1#x",
                "GET http://[::1]:8080/p?q=1#x HTTP/1.1\r\n"
            ),
            Some(("::1".to_string(), 8080, "/p?q=1".to_string()))
        );
    }

    #[test]
    fn builds_http_heads_stripping_proxy_headers_and_forcing_close() {
        let raw = "GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\n\r\n";
        let fwd = build_forwarded_http_head("GET", "http://example.com/a", "HTTP/1.1", raw, Some("u"), Some("p"));
        assert!(!fwd.contains("Proxy-Connection"));
        assert!(!fwd.contains("Keep-Alive"));
        assert!(fwd.contains("Proxy-Authorization: Basic "));
        assert!(fwd.contains("Connection: close\r\n"));

        let orig = build_origin_http_head("GET", "/a", "HTTP/1.1", raw);
        assert!(!orig.contains("Proxy-Connection"));
        assert!(!orig.contains("Proxy-Authorization"));
        assert!(orig.contains("Connection: close\r\n"));

        let ws_raw = "GET /ws HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        let ws_orig = build_origin_http_head("GET", "/ws", "HTTP/1.1", ws_raw);
        assert!(ws_orig.contains("Connection: Upgrade\r\n"));
        assert!(ws_orig.contains("Upgrade: websocket\r\n"));
    }

    #[test]
    fn checks_bypass_domains() {
        let defaults = default_bypass_domains();
        assert!(is_host_bypassed("localhost", &defaults));
        assert!(is_host_bypassed("127.0.0.1", &defaults));
        assert!(!is_host_bypassed("127.0.0.2", &defaults));

        assert!(!is_host_bypassed("localhost", &[]));
        assert!(!is_host_bypassed("127.0.0.1", &[]));
        assert!(!is_host_bypassed("127.0.0.2", &[]));

        let patterns = vec![
            "localhost".to_string(),
            "127.0.0.0/8".to_string(),
            "::1".to_string(),
            "*.local".to_string(),
            ".corp.internal".to_string(),
            "intranet.corp".to_string(),
            "10.0.0.0/8".to_string(),
            "192.168.1.0/24".to_string(),
            "fc00::/7".to_string(),
        ];
        assert!(is_host_bypassed("localhost", &patterns));
        assert!(is_host_bypassed("127.0.0.1", &patterns));
        assert!(is_host_bypassed("127.0.0.42", &patterns));
        assert!(is_host_bypassed("[0:0:0:0:0:0:0:1]", &patterns));
        assert!(is_host_bypassed("printer.local", &patterns));
        assert!(is_host_bypassed("api.corp.internal", &patterns));
        assert!(is_host_bypassed("INTRANET.CORP.", &patterns));
        assert!(is_host_bypassed("10.20.30.40", &patterns));
        assert!(is_host_bypassed("192.168.1.99", &patterns));
        assert!(!is_host_bypassed("192.168.2.99", &patterns));
        assert!(is_host_bypassed("fd12::1", &patterns));
        assert!(!is_host_bypassed("who.1ms.dog", &patterns));
        assert!(!is_host_bypassed("evil-intranet.corp", &patterns));
    }

    #[test]
    fn maps_doh_templates() {
        assert_eq!(DohProvider::System.template_url(), None);
        assert_eq!(DohProvider::Custom.template_url(), None);
        assert_eq!(
            DohProvider::Cloudflare.template_url(),
            Some("https://cloudflare-dns.com/dns-query")
        );
        assert_eq!(
            DohProvider::Quad9.template_url(),
            Some("https://dns.quad9.net/dns-query")
        );
        assert_eq!(
            DohProvider::Google.template_url(),
            Some("https://dns.google/dns-query")
        );
        assert_eq!(
            DohProvider::Mullvad.template_url(),
            Some("https://dns.mullvad.net/dns-query")
        );
        assert_eq!(
            DohProvider::AdGuard.template_url(),
            Some("https://dns.adguard-dns.com/dns-query")
        );
        assert_eq!(DohProvider::from_wire("google"), DohProvider::Google);
        assert_eq!(
            DohProvider::from_wire("https://custom.doh/dns-query"),
            DohProvider::Custom
        );
    }

    #[test]
    fn deserializes_legacy_vpn_config_and_serializes_enriched_snapshot() {
        let legacy_json = r#"{
            "enabled": true,
            "active_server_id": "proton-local",
            "kill_switch": false,
            "doh_provider": "quad9",
            "bypass_domains": ["localhost", "LOCALHOST", "example.com"],
            "servers": [{
                "id": "proton-local",
                "name": "Proton Local",
                "country": "CH",
                "protocol": "socks5",
                "host": "127.0.0.1",
                "port": 1080
            }]
        }"#;
        let mut cfg: VpnConfig = serde_json::from_str(legacy_json).unwrap();
        cfg.normalize();
        assert!(!cfg.kill_switch);
        assert_eq!(cfg.bypass_domains, vec!["localhost", "example.com"]);
        assert_eq!(cfg.netshield, NetShieldMode::Off);
        assert!(cfg.auto_optimize_route);

        let proxy = VpnProxyServer::start_unauth_for_test(cfg).unwrap();
        let snap = proxy.snapshot();
        let json_val = serde_json::to_value(&snap).unwrap();
        assert!(json_val["servers"][0].get("country_code").is_some());
        assert!(json_val["servers"][0].get("city").is_some());
        assert!(json_val.get("route_telemetry").is_some());
        assert!(json_val.get("netshield_ads_blocked").is_some());
        let roundtrip: VpnStatusSnapshot = serde_json::from_value(json_val).unwrap();
        assert_eq!(roundtrip.active_server_id, "proton-local");
    }

    #[test]
    fn parses_server_import_uris_and_json() {
        let raw_uris = "socks5://alice:s3cr3t@10.0.0.5:1080#CH|Zurich|Zurich Relay\nhttps://proxy.example.com:8443#JP|Tokyo|Tokyo HTTPS";
        let parsed = parse_server_import(raw_uris).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0.protocol, VpnProtocol::Socks5);
        assert_eq!(parsed[0].0.username.as_deref(), Some("alice"));
        assert_eq!(parsed[0].1.city, "Zurich");
        assert_eq!(parsed[1].0.protocol, VpnProtocol::Https);
        assert_eq!(parsed[1].1.country_code, "JP");

        let json_import = r#"[{"host":"127.0.0.1","port":9055,"protocol":"http","country_code":"DE","city":"Frankfurt","load_pct":15}]"#;
        let parsed_json = parse_server_import(json_import).unwrap();
        assert_eq!(parsed_json.len(), 1);
        assert_eq!(parsed_json[0].1.load_pct, 15);
        assert!(parse_server_import("not a valid uri").is_err());
    }

    #[test]
    fn loopback_proxy_blocks_link_local_metadata_requests() {
        let proxy = VpnProxyServer::start_unauth_for_test(VpnConfig::default()).unwrap();
        let proxy_addr = format!("127.0.0.1:{}", proxy.port());
        for req in [
            "CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n",
            "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n",
        ] {
            let mut client = TcpStream::connect(&proxy_addr).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            client.write_all(req.as_bytes()).unwrap();
            let mut resp = [0u8; 256];
            let n = client.read(&mut resp).unwrap();
            let head = String::from_utf8_lossy(&resp[..n]);
            assert!(
                head.contains("403 Forbidden"),
                "expected 403 Forbidden for {req:?}, got {head:?}"
            );
        }
    }

    #[test]
    fn loopback_proxy_relays_direct_and_blocks_unreachable_vpn() {
        let echo_port = spawn_echo_server();
        let proxy = VpnProxyServer::start_unauth_for_test(VpnConfig::default()).unwrap();
        let proxy_addr = format!("127.0.0.1:{}", proxy.port());

        let mut client = TcpStream::connect(&proxy_addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let connect_req = format!(
            "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n"
        );
        client.write_all(connect_req.as_bytes()).unwrap();
        let mut resp = [0u8; 64];
        let n = client.read(&mut resp).unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).contains("200 Connection Established"));
        client.write_all(b"ping").unwrap();
        let n2 = client.read(&mut resp).unwrap();
        assert_eq!(&resp[..n2], b"ping");
        drop(client);
        let snap1 = proxy.snapshot();
        assert!(snap1.tx_bytes >= 4 && snap1.rx_bytes >= 4);

        let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            active_server_id: "dead".to_string(),
            servers: vec![VpnServer {
                id: "dead".to_string(),
                name: "Dead Server".to_string(),
                country: "XX".to_string(),
                protocol: VpnProtocol::Socks5,
                host: "127.0.0.1".to_string(),
                port: dead_port,
                username: None,
                password: None,
                builtin: false,
            }],
            ..Default::default()
        };
        proxy.update_config(cfg);

        let mut client2 = TcpStream::connect(&proxy_addr).unwrap();
        client2
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        client2
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .unwrap();
        let n3 = client2.read(&mut resp).unwrap();
        assert!(String::from_utf8_lossy(&resp[..n3]).contains("503 Service Unavailable"));
        assert!(proxy.snapshot().blocked_conns >= 1);
    }

    #[test]
    fn loopback_kill_switch_false_falls_back_direct_and_split_tunnel_bypasses_dead_vpn() {
        let echo_port = spawn_echo_server();
        let doh_port = spawn_mock_doh_server(Ipv4Addr::new(127, 0, 0, 1)).0;
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = closed.local_addr().unwrap().port();
        drop(closed);

        // 1) kill_switch: false -> falls back direct + DoH with fallback_active = true
        let cfg = VpnConfig {
            enabled: true,
            kill_switch: false,
            doh_provider: DohProvider::Custom,
            doh_custom_url: Some(format!("http://127.0.0.1:{doh_port}/dns-query")),
            active_server_id: "dead".to_string(),
            servers: vec![VpnServer {
                id: "dead".to_string(),
                name: "Dead".to_string(),
                country: "XX".to_string(),
                protocol: VpnProtocol::Socks5,
                host: "127.0.0.1".to_string(),
                port: dead_port,
                username: None,
                password: None,
                builtin: false,
            }],
            ..Default::default()
        };
        let proxy = VpnProxyServer::start_unauth_for_test(cfg).unwrap();
        proxy.set_block_local_network(false);
        let mut c1 = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c1.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "CONNECT fallback.test:{echo_port} HTTP/1.1\r\nHost: fallback.test:{echo_port}\r\n\r\n"
        );
        c1.write_all(req.as_bytes()).unwrap();
        let mut buf = [0u8; 64];
        let n = c1.read(&mut buf).unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains("200 Connection Established"));
        c1.write_all(b"hello").unwrap();
        let n2 = c1.read(&mut buf).unwrap();
        assert_eq!(&buf[..n2], b"hello");
        let snap = proxy.snapshot();
        assert!(snap.fallback_active);
        assert!(snap.last_error.is_some());

        // 2) kill_switch: true + bypassed domain -> succeeds directly!
        let cfg2 = VpnConfig {
            enabled: true,
            kill_switch: true,
            doh_provider: DohProvider::Custom,
            doh_custom_url: Some(format!("http://127.0.0.1:{doh_port}/dns-query")),
            bypass_domains: vec!["*.bypassed.test".to_string()],
            active_server_id: "dead".to_string(),
            servers: vec![VpnServer {
                id: "dead".to_string(),
                name: "Dead".to_string(),
                country: "XX".to_string(),
                protocol: VpnProtocol::Socks5,
                host: "127.0.0.1".to_string(),
                port: dead_port,
                username: None,
                password: None,
                builtin: false,
            }],
            ..Default::default()
        };
        proxy.update_config(cfg2);
        let mut c2 = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c2.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req2 = format!(
            "CONNECT app.bypassed.test:{echo_port} HTTP/1.1\r\nHost: app.bypassed.test:{echo_port}\r\n\r\n"
        );
        c2.write_all(req2.as_bytes()).unwrap();
        let n3 = c2.read(&mut buf).unwrap();
        assert!(String::from_utf8_lossy(&buf[..n3]).contains("200 Connection Established"));
        c2.write_all(b"split").unwrap();
        let n4 = c2.read(&mut buf).unwrap();
        assert_eq!(&buf[..n4], b"split");
    }

    #[test]
    fn loopback_socks5_auth_atyp_domain_and_http_trailing_bytes() {
        let echo_port = spawn_echo_server();
        let (socks_port, socks_seen) = spawn_mock_socks5(Some(("alice", "pw")), 0);
        let (http_port, _) = spawn_mock_http_proxy(b"EARLY");

        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            active_server_id: "s5".to_string(),
            servers: vec![
                VpnServer {
                    id: "s5".to_string(),
                    name: "S5".to_string(),
                    country: "CH".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: socks_port,
                    username: Some("alice".to_string()),
                    password: Some("pw".to_string()),
                    builtin: false,
                },
                VpnServer {
                    id: "hp".to_string(),
                    name: "HTTP Proxy".to_string(),
                    country: "DE".to_string(),
                    protocol: VpnProtocol::Http,
                    host: "127.0.0.1".to_string(),
                    port: http_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
            ],
            ..Default::default()
        };
        let proxy = VpnProxyServer::start_unauth_for_test(cfg.clone()).unwrap();

        // Test SOCKS5 ATYP=0x03 with remote hostname
        let mut c1 = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c1.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "CONNECT remote.test:{echo_port} HTTP/1.1\r\nHost: remote.test:{echo_port}\r\n\r\n"
        );
        c1.write_all(req.as_bytes()).unwrap();
        let mut buf = [0u8; 64];
        let n = c1.read(&mut buf).unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains("200 Connection Established"));
        c1.write_all(b"socks-ok").unwrap();
        let n2 = c1.read(&mut buf).unwrap();
        assert_eq!(&buf[..n2], b"socks-ok");
        assert!(socks_seen
            .lock()
            .unwrap()
            .iter()
            .any(|(h, p)| h == "remote.test" && *p == echo_port));

        // Test HTTP CONNECT trailing bytes preserved
        let mut cfg_hp = cfg;
        cfg_hp.active_server_id = "hp".to_string();
        proxy.update_config(cfg_hp);
        let mut c2 = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c2.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req2 = format!(
            "CONNECT remote.test:{echo_port} HTTP/1.1\r\nHost: remote.test:{echo_port}\r\n\r\n"
        );
        c2.write_all(req2.as_bytes()).unwrap();
        let mut total = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let mut chunk = [0u8; 64];
            if let Ok(k) = c2.read(&mut chunk) {
                if k == 0 {
                    break;
                }
                total.extend_from_slice(&chunk[..k]);
                if total.windows(5).any(|w| w == b"EARLY") {
                    break;
                }
            }
        }
        assert!(String::from_utf8_lossy(&total).contains("EARLY"));
    }

    #[test]
    fn socks5_connect_request_atyp_ipv4_ipv6_and_domain() {
        let req_v4 = build_socks5_connect_request("127.0.0.2", 8080).unwrap();
        assert_eq!(req_v4, vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 2, 0x1f, 0x90]);

        let req_v6_unbracketed = build_socks5_connect_request("::1", 443).unwrap();
        let req_v6_bracketed = build_socks5_connect_request("[::1]", 443).unwrap();
        let mut expected_v6 = vec![0x05, 0x01, 0x00, 0x04];
        expected_v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        expected_v6.extend_from_slice(&443u16.to_be_bytes());
        assert_eq!(req_v6_unbracketed, expected_v6);
        assert_eq!(req_v6_bracketed, expected_v6);

        let req_v6_full = build_socks5_connect_request(" [2001:db8::1] ", 8443).unwrap();
        assert_eq!(req_v6_full[3], 0x04);
        assert_eq!(req_v6_full.len(), 22);

        let req_dom = build_socks5_connect_request("remote.test", 443).unwrap();
        assert_eq!(&req_dom[..5], &[0x05, 0x01, 0x00, 0x03, 11]);
        assert_eq!(&req_dom[5..16], b"remote.test");
        assert_eq!(&req_dom[16..18], &443u16.to_be_bytes());

        // Wire-level loopback check via VpnProxyServer -> SOCKS5 server recording ATYP byte
        let echo_port = spawn_echo_server();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socks_port = listener.local_addr().unwrap().port();
        let seen_atyp = Arc::new(Mutex::new(Vec::<(u8, String, u16)>::new()));
        let seen_c = Arc::clone(&seen_atyp);
        std::thread::spawn(move || {
            for mut client in listener.incoming().flatten() {
                let seen_i = Arc::clone(&seen_c);
                std::thread::spawn(move || {
                    let mut hdr = [0u8; 2];
                    if client.read_exact(&mut hdr).is_err() {
                        return;
                    }
                    let mut methods = vec![0u8; hdr[1] as usize];
                    if client.read_exact(&mut methods).is_err() {
                        return;
                    }
                    let _ = client.write_all(&[0x05, 0x00]);
                    let mut req_hdr = [0u8; 4];
                    if client.read_exact(&mut req_hdr).is_err() {
                        return;
                    }
                    let host = match req_hdr[3] {
                        0x01 => {
                            let mut ip = [0u8; 4];
                            let _ = client.read_exact(&mut ip);
                            Ipv4Addr::from(ip).to_string()
                        }
                        0x03 => {
                            let mut len = [0u8; 1];
                            let _ = client.read_exact(&mut len);
                            let mut dom = vec![0u8; len[0] as usize];
                            let _ = client.read_exact(&mut dom);
                            String::from_utf8_lossy(&dom).to_string()
                        }
                        _ => return,
                    };
                    let mut pbuf = [0u8; 2];
                    let _ = client.read_exact(&mut pbuf);
                    let port = u16::from_be_bytes(pbuf);
                    seen_i.lock().unwrap().push((req_hdr[3], host.clone(), port));
                    let connect_host = if host == "127.0.0.2" {
                        "127.0.0.1"
                    } else {
                        host.as_str()
                    };
                    let Ok(mut upstream) = TcpStream::connect((connect_host, port)) else {
                        return;
                    };
                    let _ = client.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);
                    let mut u2 = upstream.try_clone().unwrap();
                    let mut c2 = client.try_clone().unwrap();
                    let t = std::thread::spawn(move || {
                        let _ = std::io::copy(&mut c2, &mut u2);
                        let _ = u2.shutdown(Shutdown::Write);
                    });
                    let _ = std::io::copy(&mut upstream, &mut client);
                    let _ = client.shutdown(Shutdown::Write);
                    let _ = t.join();
                });
            }
        });

        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            active_server_id: "s5".to_string(),
            servers: vec![VpnServer {
                id: "s5".to_string(),
                name: "S5".to_string(),
                country: "CH".to_string(),
                protocol: VpnProtocol::Socks5,
                host: "127.0.0.1".to_string(),
                port: socks_port,
                username: None,
                password: None,
                builtin: false,
            }],
            ..Default::default()
        };
        let proxy = VpnProxyServer::start_unauth_for_test(cfg).unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "CONNECT 127.0.0.2:{echo_port} HTTP/1.1\r\nHost: 127.0.0.2:{echo_port}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut buf = [0u8; 64];
        let n = c.read(&mut buf).unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains("200 Connection Established"));
        assert_eq!(
            *seen_atyp.lock().unwrap(),
            vec![(0x01, "127.0.0.2".to_string(), echo_port)]
        );
    }

    #[test]
    fn loopback_multihop_and_auto_protocol_and_port_override() {
        let echo_port = spawn_echo_server();
        let (entry_port, entry_seen) = spawn_mock_socks5(None, 0);
        let (exit_port, exit_seen) = spawn_mock_http_proxy(b"");

        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            multihop_enabled: true,
            entry_server_id: Some("entry".to_string()),
            active_server_id: "exit".to_string(),
            port_override: Some(exit_port),
            protocol_override: Some(VpnProtocol::Http),
            servers: vec![
                VpnServer {
                    id: "entry".to_string(),
                    name: "Entry".to_string(),
                    country: "CH".to_string(),
                    protocol: VpnProtocol::Auto,
                    host: "127.0.0.1".to_string(),
                    port: entry_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
                VpnServer {
                    id: "exit".to_string(),
                    name: "Exit".to_string(),
                    country: "SE".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: 1, // Overridden by port_override
                    username: None,
                    password: None,
                    builtin: false,
                },
            ],
            ..Default::default()
        };
        let proxy = VpnProxyServer::start_unauth_for_test(cfg).unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "CONNECT remote.test:{echo_port} HTTP/1.1\r\nHost: remote.test:{echo_port}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut buf = [0u8; 64];
        let n = c.read(&mut buf).unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains("200 Connection Established"));
        c.write_all(b"2hop").unwrap();
        let n2 = c.read(&mut buf).unwrap();
        assert_eq!(&buf[..n2], b"2hop");

        assert!(entry_seen.lock().unwrap().iter().any(|(_, p)| *p == exit_port));
        assert!(!exit_seen.lock().unwrap().is_empty());
    }

    #[test]
    fn normalize_migrates_legacy_builtin_presets_with_direct_doh() {
        let mut legacy = VpnConfig {
            servers: default_servers()
                .into_iter()
                .filter(|s| s.id != "direct-doh")
                .collect(),
            ..Default::default()
        };
        legacy.normalize();
        assert_eq!(legacy.servers[0].id, "direct-doh");
        assert_eq!(legacy.servers[0].protocol, VpnProtocol::DirectDoh);

        let mut custom = VpnConfig {
            active_server_id: "custom-1".to_string(),
            servers: vec![VpnServer {
                id: "custom-1".to_string(),
                name: "Custom".to_string(),
                country: "US".to_string(),
                protocol: VpnProtocol::Socks5,
                host: "127.0.0.1".to_string(),
                port: 1081,
                username: None,
                password: None,
                builtin: false,
            }],
            ..Default::default()
        };
        custom.normalize();
        assert!(!custom.servers.iter().any(|s| s.id == "direct-doh"));
    }

    #[test]
    fn doh_wire_codec_and_direct_doh_cache() {
        let q = build_dns_query(0, "vpn-test.invalid", 1).unwrap();
        assert_eq!(q[0..2], [0, 0]);

        let (origin_port, _) = spawn_http_origin(b"DOH_OK");
        let (doh_port, doh_hits) = spawn_mock_doh_server(Ipv4Addr::new(127, 0, 0, 1));
        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            doh_provider: DohProvider::Custom,
            doh_custom_url: Some(format!("http://127.0.0.1:{doh_port}/dns-query")),
            active_server_id: "direct-doh".to_string(),
            ..Default::default()
        };
        let proxy = VpnProxyServer::start_unauth_for_test(cfg).unwrap();
        proxy.set_block_local_network(false);

        for _ in 0..2 {
            let mut c = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let req = format!(
                "GET http://vpn-test.invalid:{origin_port}/hello HTTP/1.1\r\nHost: vpn-test.invalid:{origin_port}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).unwrap();
            let out = read_http_response_msg(&mut c);
            assert!(String::from_utf8_lossy(&out).contains("DOH_OK"));
        }
        // IPv4 A queried once on miss (AAAA skipped when A succeeds) = 1 HTTP hit, then second request hits TTL cache = still 1 hit!
        assert_eq!(doh_hits.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn loopback_netshield_modes_counters_and_callback() {
        let echo_port = spawn_echo_server();
        let cb_count = Arc::new(AtomicUsize::new(0));
        let cb_c = Arc::clone(&cb_count);

        let cfg = VpnConfig {
            enabled: true,
            netshield: NetShieldMode::MalwareOnly,
            active_server_id: "direct-doh".to_string(),
            ..Default::default()
        };
        let proxy = VpnProxyServer::start_unauth_for_test(cfg.clone()).unwrap();
        proxy.set_on_state_change(Arc::new(move || {
            cb_c.fetch_add(1, Ordering::Relaxed);
        }));
        proxy.set_netshield_checker(Arc::new(|host, mode| {
            if mode == NetShieldMode::Off {
                return None;
            }
            if host.contains("malware") {
                Some(NetShieldCategory::Malware)
            } else if mode == NetShieldMode::MalwareOnly {
                None
            } else if host.contains("ads") {
                Some(NetShieldCategory::Ad)
            } else if host.contains("track") {
                Some(NetShieldCategory::Tracker)
            } else {
                None
            }
        }));

        // MalwareOnly blocks malware, lets ads pass (fails connect/echo to 127.0.0.1? no, use 127.0.0.1 vs hostname)
        let mut c1 = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c1.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        c1.write_all(b"CONNECT evil.malware.test:443 HTTP/1.1\r\nHost: evil.malware.test:443\r\n\r\n")
            .unwrap();
        let mut buf = [0u8; 128];
        let n = c1.read(&mut buf).unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains("403 Forbidden"));

        let mut cfg_all = cfg;
        cfg_all.netshield = NetShieldMode::AdsTrackersMalware;
        proxy.update_config(cfg_all);
        for host in ["ads.test", "track.test"] {
            let mut c = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let req = format!("CONNECT {host}:{echo_port} HTTP/1.1\r\nHost: {host}:{echo_port}\r\n\r\n");
            c.write_all(req.as_bytes()).unwrap();
            let k = c.read(&mut buf).unwrap();
            assert!(String::from_utf8_lossy(&buf[..k]).contains("403 Forbidden"));
        }

        let snap = proxy.snapshot();
        assert_eq!(snap.netshield_malware_blocked, 1);
        assert_eq!(snap.netshield_ads_blocked, 1);
        assert_eq!(snap.netshield_trackers_blocked, 1);
        assert!(cb_count.load(Ordering::Relaxed) >= 1);
    }

    #[test]
    fn discovers_local_proxies_and_optimizes_route_respecting_kill_switch() {
        let (fast_port, _) = spawn_mock_socks5(None, 0);
        let (slow_port, _) = spawn_mock_socks5(None, 45);
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = closed.local_addr().unwrap().port();
        drop(closed);

        let proxy = VpnProxyServer::start_unauth_for_test(VpnConfig::default()).unwrap();
        let found = proxy.discover_local_servers_with_candidates(&[
            DiscoveryCandidate {
                id: "fast-s5".to_string(),
                name: "Fast SOCKS5".to_string(),
                country: "CH".to_string(),
                country_code: "CH".to_string(),
                city: "Zurich".to_string(),
                protocol: VpnProtocol::Socks5,
                host: "127.0.0.1".to_string(),
                port: fast_port,
                secure_core_entry: true,
            },
            DiscoveryCandidate {
                id: "dead-s5".to_string(),
                name: "Dead SOCKS5".to_string(),
                country: "XX".to_string(),
                country_code: "XX".to_string(),
                city: "Nowhere".to_string(),
                protocol: VpnProtocol::Socks5,
                host: "127.0.0.1".to_string(),
                port: dead_port,
                secure_core_entry: false,
            },
        ]);
        assert_eq!(found, 1);
        assert!(proxy.snapshot().servers.iter().any(|s| s.id == "fast-s5"));

        // Optimizer picks fast_port over slow_port
        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            auto_optimize_route: true,
            active_server_id: "slow".to_string(),
            servers: vec![
                VpnServer {
                    id: "slow".to_string(),
                    name: "Slow".to_string(),
                    country: "US".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: slow_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
                VpnServer {
                    id: "fast".to_string(),
                    name: "Fast".to_string(),
                    country: "US".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: fast_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
            ],
            ..Default::default()
        };
        proxy.update_config(cfg);
        proxy.optimize_route();
        let snap = proxy.snapshot();
        assert_eq!(snap.active_server_id, "fast");
        assert!(snap.route_telemetry.candidates_probed >= 2);
        assert!(snap.route_telemetry.optimized_latency_ms.is_some());

        // Kill switch ON + only dead tunnel + direct-doh available -> never auto-downgrade!
        let cfg_ks = VpnConfig {
            enabled: true,
            kill_switch: true,
            auto_optimize_route: true,
            active_server_id: "dead".to_string(),
            servers: vec![
                VpnServer {
                    id: "dead".to_string(),
                    name: "Dead".to_string(),
                    country: "US".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: dead_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
                VpnServer {
                    id: "direct-doh".to_string(),
                    name: "Direct DoH".to_string(),
                    country: "DOH".to_string(),
                    protocol: VpnProtocol::DirectDoh,
                    host: "doh-resolver".to_string(),
                    port: 443,
                    username: None,
                    password: None,
                    builtin: true,
                },
            ],
            ..Default::default()
        };
        proxy.update_config(cfg_ks);
        proxy.optimize_route();
        assert_eq!(proxy.snapshot().active_server_id, "dead");
    }

    #[test]
    fn quick_connect_avoids_dead_blackhole_and_plain_http_query_relays_via_socks5() {
        let (origin_port, origin_seen) = spawn_http_origin(b"QUERY_OK");
        let (socks_port, socks_seen) = spawn_mock_socks5(None, 0);

        let proxy = VpnProxyServer::start_unauth_for_test(VpnConfig::default()).unwrap();
        proxy.quick_connect();
        let qc_snap = proxy.snapshot();
        assert!(qc_snap.enabled);
        assert!(
            qc_snap.active_server_id == "direct-doh"
                || qc_snap
                    .server_metrics
                    .get(&qc_snap.active_server_id)
                    .map(|m| m.reachable)
                    .unwrap_or(false)
        );

        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            active_server_id: "s5".to_string(),
            servers: vec![VpnServer {
                id: "s5".to_string(),
                name: "S5".to_string(),
                country: "NL".to_string(),
                protocol: VpnProtocol::Socks5,
                host: "127.0.0.1".to_string(),
                port: socks_port,
                username: None,
                password: None,
                builtin: false,
            }],
            ..Default::default()
        };
        proxy.update_config(cfg);

        let mut c = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "GET http://remote.test:{origin_port}?q=1 HTTP/1.1\r\nHost: remote.test:{origin_port}\r\nProxy-Connection: keep-alive\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let resp = read_http_response_msg(&mut c);
        assert!(String::from_utf8_lossy(&resp).contains("QUERY_OK"));
        assert!(socks_seen
            .lock()
            .unwrap()
            .iter()
            .any(|(h, p)| h == "remote.test" && *p == origin_port));
        let orig_heads = origin_seen.lock().unwrap();
        assert!(orig_heads[0].starts_with("GET /?q=1 HTTP/1.1\r\n"));
        assert!(!orig_heads[0].contains("Proxy-Connection"));
        assert!(orig_heads[0].contains("Connection: close\r\n"));
    }

    fn read_http_response_msg(stream: &mut TcpStream) -> Vec<u8> {
        let mut buf = Vec::new();
        let head = read_http_head_buffered(stream, &mut buf).unwrap_or_default();
        let head_str = String::from_utf8_lossy(&head);
        let mut out = head.clone();
        if let Ok(Some(cl)) = parse_content_length(&head_str) {
            while buf.len() < cl {
                let mut tmp = [0u8; 4096];
                let Ok(n) = stream.read(&mut tmp) else { break };
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let take = cl.min(buf.len());
            out.extend_from_slice(&buf[..take]);
        } else if has_chunked_transfer_encoding(&head_str) {
            let mut body_out = Vec::new();
            let counter = AtomicU64::new(0);
            let _ = relay_chunked_body(stream, &mut buf, &mut body_out, &counter);
            out.extend_from_slice(&body_out);
        }
        out
    }

    #[test]
    fn half_closed_relay_does_not_spin_cpu_or_stall() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = listener.local_addr().unwrap().port();
        let up_thread = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = [0u8; 16];
            let n = s.read(&mut req).unwrap();
            assert_eq!(&req[..n], b"HELLO");
            // Wait for client EOF (half-close)
            let mut eof_buf = [0u8; 8];
            assert_eq!(s.read(&mut eof_buf).unwrap(), 0);
            std::thread::sleep(Duration::from_millis(250));
            s.write_all(b"DELAYED_OK").unwrap();
            let _ = s.shutdown(Shutdown::Both);
        });

        let c_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let c_port = c_listener.local_addr().unwrap().port();
        let client_conn = TcpStream::connect(("127.0.0.1", c_port)).unwrap();
        let (server_client_side, _) = c_listener.accept().unwrap();
        let upstream_side = TcpStream::connect(("127.0.0.1", up_port)).unwrap();

        let runtime = Arc::new(VpnRuntime::new(VpnConfig::default()));
        let rt_c = Arc::clone(&runtime);
        let relay_handle = std::thread::spawn(move || {
            TEST_WSAPOLL_ITERS.with(|c| c.set(0));
            let epoch = rt_c.tunnel_epoch.load(Ordering::Acquire);
            relay_bidirectional(server_client_side, Box::new(upstream_side), &[], &rt_c, epoch);
            TEST_WSAPOLL_ITERS.with(|c| c.get())
        });

        let mut client_conn = client_conn;
        client_conn
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        client_conn.write_all(b"HELLO").unwrap();
        client_conn.shutdown(Shutdown::Write).unwrap();

        let mut resp = Vec::new();
        client_conn.read_to_end(&mut resp).unwrap();
        assert_eq!(&resp, b"DELAYED_OK");

        let poll_iters = relay_handle.join().unwrap();
        up_thread.join().unwrap();
        // Without the WSAPoll events==0 fix, 250ms would spin tens of thousands of 0ms iterations.
        assert!(
            poll_iters <= 20,
            "expected <= 20 WSAPoll iterations during 250ms half-closed relay, got {poll_iters}"
        );

        // Also verify half-closed client (read_eof == true) under write backpressure (wants_write == true)
        let bp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let bp_port = bp_listener.local_addr().unwrap().port();
        let payload = vec![b'X'; 512 * 1024];
        let payload_c = payload.clone();
        let bp_up = std::thread::spawn(move || {
            let (mut s, _) = bp_listener.accept().unwrap();
            let mut eof_buf = [0u8; 8];
            assert_eq!(s.read(&mut eof_buf).unwrap(), 0);
            s.write_all(&payload_c).unwrap();
            let _ = s.shutdown(Shutdown::Both);
        });

        let c_listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let c_port2 = c_listener2.local_addr().unwrap().port();
        let client_conn2 = TcpStream::connect(("127.0.0.1", c_port2)).unwrap();
        let (server_client2, _) = c_listener2.accept().unwrap();
        let upstream_side2 = TcpStream::connect(("127.0.0.1", bp_port)).unwrap();

        let rt2 = Arc::clone(&runtime);
        let relay_handle2 = std::thread::spawn(move || {
            TEST_WSAPOLL_ITERS.with(|c| c.set(0));
            let epoch = rt2.tunnel_epoch.load(Ordering::Acquire);
            relay_bidirectional(server_client2, Box::new(upstream_side2), &[], &rt2, epoch);
            TEST_WSAPOLL_ITERS.with(|c| c.get())
        });

        client_conn2
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        client_conn2.shutdown(Shutdown::Write).unwrap();
        // Hold off reading briefly so write backpressure occurs while c.read_eof == true
        std::thread::sleep(Duration::from_millis(120));
        let mut resp2 = Vec::new();
        let mut client_conn2 = client_conn2;
        client_conn2.read_to_end(&mut resp2).unwrap();
        assert_eq!(resp2.len(), payload.len());
        let poll_iters2 = relay_handle2.join().unwrap();
        bp_up.join().unwrap();
        assert!(
            poll_iters2 <= 200,
            "expected bounded WSAPoll iterations under half-closed backpressure, got {poll_iters2}"
        );
    }

    #[test]
    fn relay_half_flush_pending_propagates_wouldblock_and_error_and_drains_buffered_records() {
        struct MockTunnel {
            read_chunks: std::collections::VecDeque<Vec<u8>>,
            written: Vec<u8>,
            flush_results: std::collections::VecDeque<IoResult<()>>,
            pending_encrypted: bool,
            shut_write: bool,
            dummy_sock: TcpStream,
        }

        impl Read for MockTunnel {
            fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
                if let Some(mut chunk) = self.read_chunks.pop_front() {
                    let n = chunk.len().min(buf.len());
                    buf[..n].copy_from_slice(&chunk[..n]);
                    if n < chunk.len() {
                        self.read_chunks.push_front(chunk.split_off(n));
                    }
                    Ok(n)
                } else {
                    Ok(0)
                }
            }
        }

        impl Write for MockTunnel {
            fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
                self.written.extend_from_slice(buf);
                self.pending_encrypted = true;
                Ok(buf.len())
            }
            fn flush(&mut self) -> IoResult<()> {
                match self.flush_results.pop_front() {
                    Some(Ok(())) => {
                        self.pending_encrypted = false;
                        Ok(())
                    }
                    Some(Err(e)) => Err(e),
                    None => {
                        self.pending_encrypted = false;
                        Ok(())
                    }
                }
            }
        }

        impl TunnelStream for MockTunnel {
            fn raw_socket(&self) -> u64 {
                self.dummy_sock.as_raw_socket()
            }
            fn set_nonblocking(&self, nb: bool) -> IoResult<()> {
                self.dummy_sock.set_nonblocking(nb)
            }
            fn set_io_timeouts(&self, timeout: Option<Duration>) -> IoResult<()> {
                self.dummy_sock.set_io_timeouts(timeout)
            }
            fn has_buffered_read(&self) -> bool {
                !self.read_chunks.is_empty()
            }
            fn has_pending_write(&self) -> bool {
                self.pending_encrypted
            }
            fn shutdown_write(&mut self) -> IoResult<()> {
                self.shut_write = true;
                Ok(())
            }
        }

        let dummy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dummy_addr = dummy_listener.local_addr().unwrap();
        let dummy_sock = TcpStream::connect(dummy_addr).unwrap();
        let _accepted = dummy_listener.accept().unwrap();

        let mock = MockTunnel {
            read_chunks: std::collections::VecDeque::new(),
            written: Vec::new(),
            flush_results: std::collections::VecDeque::from([
                Err(Error::new(ErrorKind::WouldBlock, "enc_out pending")),
                Ok(()),
                Err(Error::new(ErrorKind::BrokenPipe, "socket dead")),
            ]),
            pending_encrypted: false,
            shut_write: false,
            dummy_sock,
        };
        let mut half = RelayHalf::new(Box::new(mock));
        half.pending_out = b"TLS_PAYLOAD".to_vec();

        // 1) flush() -> WouldBlock must return Ok(false) and keep wants_write() == true
        assert!(!half.flush_pending().unwrap());
        assert!(half.wants_write());

        // 2) Next flush() -> Ok(()) returns Ok(true) and clears wants_write()
        assert!(half.flush_pending().unwrap());
        assert!(!half.wants_write());

        // 3) Fatal flush() error must propagate Err instead of Ok(true)
        let err = half.flush_pending().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BrokenPipe);

        // 4) Multi-record buffered stream drained cleanly in relay_bidirectional
        let c_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let c_port = c_listener.local_addr().unwrap().port();
        let mut client_peer = TcpStream::connect(("127.0.0.1", c_port)).unwrap();
        client_peer
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let (server_client_side, _) = c_listener.accept().unwrap();

        let u_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let u_addr = u_listener.local_addr().unwrap();
        let u_sock = TcpStream::connect(u_addr).unwrap();
        let (u_acc, _) = u_listener.accept().unwrap();

        let multi = MockTunnel {
            read_chunks: std::collections::VecDeque::from([
                b"REC1-".to_vec(),
                b"REC2-".to_vec(),
                b"REC3".to_vec(),
            ]),
            written: Vec::new(),
            flush_results: std::collections::VecDeque::new(),
            pending_encrypted: false,
            shut_write: false,
            dummy_sock: u_sock,
        };
        let runtime = Arc::new(VpnRuntime::new(VpnConfig::default()));
        let rt_c = Arc::clone(&runtime);
        let t = std::thread::spawn(move || {
            let epoch = rt_c.tunnel_epoch.load(Ordering::Acquire);
            relay_bidirectional(server_client_side, Box::new(multi), &[], &rt_c, epoch);
        });
        client_peer.shutdown(Shutdown::Write).unwrap();
        let _ = u_acc.shutdown(Shutdown::Both);
        let mut received = Vec::new();
        client_peer.read_to_end(&mut received).unwrap();
        t.join().unwrap();
        assert_eq!(&received, b"REC1-REC2-REC3");
    }

    #[test]
    fn optimize_route_does_not_hold_write_lock_across_probes_and_handshake_times_out() {
        // Stalling SOCKS5 listener: accepts TCP, sleeps 350ms, never replies
        let stall_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stall_port = stall_listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for incoming in stall_listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let _s = incoming;
                    std::thread::sleep(Duration::from_millis(500));
                });
            }
        });

        let stall_srv = VpnServer {
            id: "stall".to_string(),
            name: "Stall".to_string(),
            country: "XX".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: stall_port,
            username: None,
            password: None,
            builtin: false,
        };
        let start = Instant::now();
        let res = connect_via_server_with_timeout_inner(
            &stall_srv,
            VpnProtocol::Socks5,
            stall_port,
            "example.com",
            443,
            DohProvider::System,
            None,
            &DohResolver::default(),
            Duration::from_millis(120),
            None,
        );
        assert!(res.is_err());
        assert!(
            start.elapsed() < Duration::from_millis(450),
            "handshake timeout should abort well before 500ms server sleep"
        );

        // Concurrent snapshot() during slow multihop optimize_route() must not block on config.write()
        let (slow_port, _) = spawn_mock_socks5(None, 220);
        let (ok_port, _) = spawn_mock_socks5(None, 0);
        let cfg = VpnConfig {
            enabled: true,
            multihop_enabled: true,
            auto_optimize_route: true,
            entry_server_id: Some("slow".to_string()),
            active_server_id: "ok".to_string(),
            servers: vec![
                VpnServer {
                    id: "slow".to_string(),
                    name: "Slow Entry".to_string(),
                    country: "CH".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: slow_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
                VpnServer {
                    id: "ok".to_string(),
                    name: "OK Exit".to_string(),
                    country: "SE".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: ok_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
            ],
            ..Default::default()
        };
        let proxy = Arc::new(VpnProxyServer::start_unauth_for_test(cfg).unwrap());
        let p_opt = Arc::clone(&proxy);
        let opt_thread = std::thread::spawn(move || {
            p_opt.optimize_route();
        });
        std::thread::sleep(Duration::from_millis(40));
        let snap_start = Instant::now();
        let _ = proxy.snapshot();
        assert!(
            snap_start.elapsed() < Duration::from_millis(100),
            "snapshot() blocked on config write lock during optimize_route(): {:?}",
            snap_start.elapsed()
        );
        opt_thread.join().unwrap();
    }

    #[test]
    fn quick_connect_probes_candidates_once() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let conn_count = Arc::new(AtomicUsize::new(0));
        let cc = Arc::clone(&conn_count);
        std::thread::spawn(move || {
            for incoming in listener.incoming().flatten() {
                cc.fetch_add(1, Ordering::Relaxed);
                std::thread::spawn(move || {
                    let mut s = incoming;
                    let mut buf = [0u8; 4];
                    if s.read(&mut buf).is_ok() {
                        let _ = s.write_all(&[0x05, 0x00]);
                    }
                });
            }
        });

        let cfg = VpnConfig {
            enabled: false,
            auto_optimize_route: true,
            active_server_id: "only".to_string(),
            servers: vec![VpnServer {
                id: "only".to_string(),
                name: "Only".to_string(),
                country: "US".to_string(),
                protocol: VpnProtocol::Socks5,
                host: "127.0.0.1".to_string(),
                port,
                username: None,
                password: None,
                builtin: false,
            }],
            ..Default::default()
        };
        let proxy = VpnProxyServer::start_unauth_for_test(cfg).unwrap();
        proxy.quick_connect();
        let total = conn_count.load(Ordering::Relaxed);
        // 1 probe_all_servers_internal pass = 3 samples (not 9 from 3x probing)
        assert_eq!(total, 3, "expected exactly 3 sample probes, got {total}");
    }

    #[test]
    fn http_keepalive_origin_does_not_bypass_netshield_or_routing_on_second_request() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_port = listener.local_addr().unwrap().port();
        let origin_requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let reqs_c = Arc::clone(&origin_requests);
        std::thread::spawn(move || {
            for incoming in listener.incoming().flatten() {
                let reqs_i = Arc::clone(&reqs_c);
                std::thread::spawn(move || {
                    let mut s = incoming;
                    let mut buf = Vec::new();
                    while let Some(head) = read_http_head_buffered(&mut s, &mut buf) {
                        let head_str = String::from_utf8_lossy(&head).to_string();
                        let is_chunked = head_str.contains(" /chunked ");
                        reqs_i.lock().unwrap().push(head_str);
                        if is_chunked {
                            let _ = s.write_all(
                                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5\r\nCHUNK\r\n0\r\n\r\n",
                            );
                        } else {
                            let _ = s.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nOK",
                            );
                        }
                    }
                });
            }
        });

        let doh_port = spawn_mock_doh_server(Ipv4Addr::new(127, 0, 0, 1)).0;
        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            netshield: NetShieldMode::AdsTrackersMalware,
            doh_provider: DohProvider::Custom,
            doh_custom_url: Some(format!("http://127.0.0.1:{doh_port}/dns-query")),
            active_server_id: "direct-doh".to_string(),
            ..Default::default()
        };
        let proxy = VpnProxyServer::start(cfg).unwrap();
        proxy.set_block_local_network(false);
        let auth_hdr = proxy.proxy_auth_header().to_string();
        proxy.set_netshield_checker(Arc::new(|host, _| {
            if host == "ads.test" {
                Some(NetShieldCategory::Ad)
            } else {
                None
            }
        }));

        // 1) Request 1 to allowed 127.0.0.1, followed by Request 2 to NetShield-blocked ads.test on SAME socket
        let mut c = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req1 = format!(
            "GET http://127.0.0.1:{origin_port}/first HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nProxy-Authorization: {auth_hdr}\r\n\r\n"
        );
        c.write_all(req1.as_bytes()).unwrap();
        let resp1 = read_http_response_msg(&mut c);
        let resp1_s = String::from_utf8_lossy(&resp1);
        assert!(resp1_s.starts_with("HTTP/1.1 200 OK"), "resp1={resp1_s}");
        assert!(resp1_s.ends_with("OK"));

        let req2 = format!(
            "GET http://ads.test:{origin_port}/tracker HTTP/1.1\r\nHost: ads.test:{origin_port}\r\nProxy-Authorization: {auth_hdr}\r\nProxy-Connection: keep-alive\r\n\r\n"
        );
        c.write_all(req2.as_bytes()).unwrap();
        let mut resp2 = [0u8; 256];
        let n2 = c.read(&mut resp2).unwrap();
        let resp2_s = String::from_utf8_lossy(&resp2[..n2]);
        assert!(
            resp2_s.contains("403 Forbidden"),
            "second request on keep-alive socket bypassed NetShield: {resp2_s}"
        );
        assert_eq!(origin_requests.lock().unwrap().len(), 1);

        // 2) Two allowed requests on same socket: Request 2 passes through handle_client and strips Proxy-Connection
        let mut c2 = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c2.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        c2.write_all(req1.as_bytes()).unwrap();
        let r_a = read_http_response_msg(&mut c2);
        assert!(String::from_utf8_lossy(&r_a).starts_with("HTTP/1.1 200 OK"));

        let req2_ok = format!(
            "GET http://allowed.test:{origin_port}/second HTTP/1.1\r\nHost: allowed.test:{origin_port}\r\nProxy-Authorization: {auth_hdr}\r\nProxy-Connection: keep-alive\r\n\r\n"
        );
        c2.write_all(req2_ok.as_bytes()).unwrap();
        let r_b = read_http_response_msg(&mut c2);
        assert!(String::from_utf8_lossy(&r_b).starts_with("HTTP/1.1 200 OK"));
        let seen = origin_requests.lock().unwrap();
        assert_eq!(seen.len(), 3);
        assert!(seen[2].starts_with("GET /second HTTP/1.1\r\n"));
        assert!(!seen[2].to_ascii_lowercase().contains("proxy-authorization"));
        assert!(!seen[2].contains("Proxy-Connection"));
        assert!(seen[2].contains("Connection: close\r\n"));
        drop(seen);

        // 3) Chunked keep-alive response on Request 1 followed by Request 2 blocked by NetShield
        let mut c3 = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c3.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req_chunked = format!(
            "GET http://127.0.0.1:{origin_port}/chunked HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nProxy-Authorization: {auth_hdr}\r\n\r\n"
        );
        c3.write_all(req_chunked.as_bytes()).unwrap();
        let r_chunk = read_http_response_msg(&mut c3);
        let r_chunk_s = String::from_utf8_lossy(&r_chunk);
        assert!(r_chunk_s.starts_with("HTTP/1.1 200 OK") && r_chunk_s.contains("CHUNK"));
        c3.write_all(req2.as_bytes()).unwrap();
        let mut resp3 = [0u8; 256];
        let n3 = c3.read(&mut resp3).unwrap();
        assert!(String::from_utf8_lossy(&resp3[..n3]).contains("403 Forbidden"));
    }

    #[test]
    fn multihop_enabled_rejects_invalid_entry_without_silent_downgrade() {
        let echo_port = spawn_echo_server();
        let (exit_port, exit_seen) = spawn_mock_socks5(None, 0);

        for bad_entry in [
            Some("exit".to_string()),
            Some("direct-doh".to_string()),
            Some("nonexistent".to_string()),
            None,
        ] {
            let cfg = VpnConfig {
                enabled: true,
                kill_switch: true,
                multihop_enabled: true,
                entry_server_id: bad_entry.clone(),
                active_server_id: "exit".to_string(),
                servers: vec![
                    VpnServer {
                        id: "direct-doh".to_string(),
                        name: "Direct DoH".to_string(),
                        country: "DOH".to_string(),
                        protocol: VpnProtocol::DirectDoh,
                        host: "doh-resolver".to_string(),
                        port: 443,
                        username: None,
                        password: None,
                        builtin: true,
                    },
                    VpnServer {
                        id: "exit".to_string(),
                        name: "Exit".to_string(),
                        country: "SE".to_string(),
                        protocol: VpnProtocol::Socks5,
                        host: "127.0.0.1".to_string(),
                        port: exit_port,
                        username: None,
                        password: None,
                        builtin: false,
                    },
                ],
                ..Default::default()
            };
            let proxy = VpnProxyServer::start_unauth_for_test(cfg).unwrap();
            let mut c = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let req = format!(
                "CONNECT remote.test:{echo_port} HTTP/1.1\r\nHost: remote.test:{echo_port}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).unwrap();
            let mut buf = [0u8; 256];
            let n = c.read(&mut buf).unwrap();
            let resp = String::from_utf8_lossy(&buf[..n]);
            assert!(
                resp.contains("503 Service Unavailable"),
                "expected 503 for bad_entry={bad_entry:?}, got {resp}"
            );
            assert!(proxy.snapshot().blocked_conns >= 1);
        }
        assert!(
            exit_seen.lock().unwrap().is_empty(),
            "exit server must never be contacted directly when multihop_enabled=true"
        );
    }

    #[test]
    fn optimize_route_and_quick_connect_clear_stale_overrides_on_switch() {
        let echo_port = spawn_echo_server();
        let (s5_port, _) = spawn_mock_socks5(None, 0);
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = closed.local_addr().unwrap().port();
        drop(closed);

        let make_cfg = || VpnConfig {
            enabled: true,
            kill_switch: true,
            auto_optimize_route: true,
            active_server_id: "s5_a".to_string(),
            port_override: Some(dead_port),
            protocol_override: Some(VpnProtocol::Http),
            servers: vec![
                VpnServer {
                    id: "s5_a".to_string(),
                    name: "Dead A".to_string(),
                    country: "US".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: dead_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
                VpnServer {
                    id: "s5_b".to_string(),
                    name: "Alive B".to_string(),
                    country: "US".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: s5_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
            ],
            ..Default::default()
        };

        // 1) optimize_route clears stale overrides on switch
        let proxy1 = VpnProxyServer::start_unauth_for_test(make_cfg()).unwrap();
        proxy1.optimize_route();
        let snap1 = proxy1.snapshot();
        assert_eq!(snap1.active_server_id, "s5_b");
        assert_eq!(snap1.port_override, None);
        assert_eq!(snap1.protocol_override, None);

        let mut c1 = TcpStream::connect(("127.0.0.1", proxy1.port())).unwrap();
        c1.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "CONNECT remote.test:{echo_port} HTTP/1.1\r\nHost: remote.test:{echo_port}\r\n\r\n"
        );
        c1.write_all(req.as_bytes()).unwrap();
        let mut buf = [0u8; 128];
        let n = c1.read(&mut buf).unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains("200 Connection Established"));

        // 2) quick_connect clears stale overrides on switch
        let proxy2 = VpnProxyServer::start_unauth_for_test(make_cfg()).unwrap();
        proxy2.quick_connect();
        let snap2 = proxy2.snapshot();
        assert_eq!(snap2.active_server_id, "s5_b");
        assert_eq!(snap2.port_override, None);
        assert_eq!(snap2.protocol_override, None);
    }

    #[test]
    fn localhost_trailing_dot_does_not_leak_to_doh() {
        let (origin_port, _) = spawn_http_origin(b"LOCAL_OK");
        let doh_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let doh_port = doh_listener.local_addr().unwrap().port();
        let doh_hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&doh_hits);
        std::thread::spawn(move || {
            for incoming in doh_listener.incoming().flatten() {
                let hits_i = Arc::clone(&hits_c);
                std::thread::spawn(move || {
                    let mut s = incoming;
                    if read_http_head(&mut s).is_some() {
                        hits_i.fetch_add(1, Ordering::Relaxed);
                        let _ = s.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    }
                });
            }
        });

        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            doh_provider: DohProvider::Custom,
            doh_custom_url: Some(format!("http://127.0.0.1:{doh_port}/dns-query")),
            active_server_id: "direct-doh".to_string(),
            ..Default::default()
        };
        let proxy = VpnProxyServer::start_unauth_for_test(cfg).unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "GET http://LOCALHOST.:{origin_port}/hi HTTP/1.1\r\nHost: LOCALHOST.:{origin_port}\r\nConnection: close\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).unwrap();
        let resp_s = String::from_utf8_lossy(&resp);
        assert!(resp_s.contains("200 OK") && resp_s.contains("LOCAL_OK"), "resp={resp_s}");
        assert_eq!(doh_hits.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn quick_connect_multihop_avoids_self_match_and_keeps_two_hop_working() {
        let echo_port = spawn_echo_server();
        let (fast_port, fast_seen) = spawn_mock_socks5(None, 0);
        let (slow_port, slow_seen) = spawn_mock_socks5(None, 25);

        let mut server_meta = BTreeMap::new();
        server_meta.insert(
            "slow".to_string(),
            VpnServerMeta {
                load_pct: 90,
                ..Default::default()
            },
        );
        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            multihop_enabled: true,
            auto_optimize_route: false,
            entry_server_id: Some("fast".to_string()),
            active_server_id: "slow".to_string(),
            server_meta,
            servers: vec![
                VpnServer {
                    id: "fast".to_string(),
                    name: "Fast".to_string(),
                    country: "CH".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: fast_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
                VpnServer {
                    id: "slow".to_string(),
                    name: "Slow".to_string(),
                    country: "SE".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: slow_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
            ],
            ..Default::default()
        };
        let proxy = VpnProxyServer::start_unauth_for_test(cfg).unwrap();
        proxy.quick_connect();

        let snap = proxy.snapshot();
        assert_eq!(snap.entry_server_id.as_deref(), Some("fast"));
        assert_eq!(snap.active_server_id, "slow");
        assert_ne!(
            Some(snap.active_server_id.as_str()),
            snap.entry_server_id.as_deref()
        );
        assert_eq!(snap.route_telemetry.active_route_label, "Fast -> Slow");

        let mut c = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "CONNECT remote.test:{echo_port} HTTP/1.1\r\nHost: remote.test:{echo_port}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut buf = [0u8; 128];
        let n = c.read(&mut buf).unwrap();
        assert!(
            String::from_utf8_lossy(&buf[..n]).contains("200 Connection Established"),
            "resp={}",
            String::from_utf8_lossy(&buf[..n])
        );
        c.write_all(b"qc-2hop").unwrap();
        let n2 = c.read(&mut buf).unwrap();
        assert_eq!(&buf[..n2], b"qc-2hop");
        assert!(fast_seen.lock().unwrap().iter().any(|(_, p)| *p == slow_port));
        assert!(slow_seen.lock().unwrap().iter().any(|(h, p)| h == "remote.test" && *p == echo_port));
    }

    #[test]
    fn optimize_route_multihop_single_reachable_server_does_not_self_match_or_downgrade() {
        let (alive_port, _) = spawn_mock_socks5(None, 0);
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = closed.local_addr().unwrap().port();
        drop(closed);

        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            multihop_enabled: true,
            auto_optimize_route: true,
            entry_server_id: Some("alive".to_string()),
            active_server_id: "dead".to_string(),
            servers: vec![
                VpnServer {
                    id: "direct-doh".to_string(),
                    name: "Direct DoH".to_string(),
                    country: "DOH".to_string(),
                    protocol: VpnProtocol::DirectDoh,
                    host: "doh-resolver".to_string(),
                    port: 443,
                    username: None,
                    password: None,
                    builtin: true,
                },
                VpnServer {
                    id: "alive".to_string(),
                    name: "alive".to_string(),
                    country: "CH".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: alive_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
                VpnServer {
                    id: "dead".to_string(),
                    name: "dead".to_string(),
                    country: "SE".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: dead_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
            ],
            ..Default::default()
        };

        let proxy = VpnProxyServer::start_unauth_for_test(cfg.clone()).unwrap();
        proxy.optimize_route();
        let snap = proxy.snapshot();
        assert_eq!(snap.active_server_id, "dead");
        assert_eq!(snap.entry_server_id.as_deref(), Some("alive"));
        assert_ne!(snap.route_telemetry.active_route_label, "alive -> alive");
        assert_eq!(snap.route_telemetry.optimized_latency_ms, None);

        // quick_connect with <2 reachable tunnel servers must also preserve distinct config
        proxy.quick_connect();
        let snap_qc = proxy.snapshot();
        assert_eq!(snap_qc.active_server_id, "dead");
        assert_eq!(snap_qc.entry_server_id.as_deref(), Some("alive"));
        assert_ne!(snap_qc.route_telemetry.active_route_label, "alive -> alive");

        // Even if entry == active pre-existed, optimize_route must never report "alive -> alive"
        let mut self_cfg = cfg;
        self_cfg.active_server_id = "alive".to_string();
        let proxy_self = VpnProxyServer::start_unauth_for_test(self_cfg).unwrap();
        proxy_self.optimize_route();
        let snap_self = proxy_self.snapshot();
        assert_ne!(snap_self.route_telemetry.active_route_label, "alive -> alive");
        assert_eq!(snap_self.route_telemetry.active_route_label, "Multi-hop unavailable");
    }

    #[test]
    fn multihop_enabled_with_direct_doh_active_enforces_kill_switch_503() {
        let echo_port = spawn_echo_server();
        let (socks_port, socks_seen) = spawn_mock_socks5(None, 0);
        let (doh_port, doh_hits) = spawn_mock_doh_server(Ipv4Addr::new(127, 0, 0, 1));

        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            multihop_enabled: true,
            doh_provider: DohProvider::Custom,
            doh_custom_url: Some(format!("http://127.0.0.1:{doh_port}/dns-query")),
            entry_server_id: Some("s5".to_string()),
            active_server_id: "direct-doh".to_string(),
            servers: vec![
                VpnServer {
                    id: "direct-doh".to_string(),
                    name: "Direct DoH".to_string(),
                    country: "DOH".to_string(),
                    protocol: VpnProtocol::DirectDoh,
                    host: "doh-resolver".to_string(),
                    port: 443,
                    username: None,
                    password: None,
                    builtin: true,
                },
                VpnServer {
                    id: "s5".to_string(),
                    name: "S5".to_string(),
                    country: "CH".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: socks_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
            ],
            ..Default::default()
        };
        let proxy = VpnProxyServer::start_unauth_for_test(cfg).unwrap();

        let mut c1 = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c1.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req1 = format!(
            "CONNECT remote.test:{echo_port} HTTP/1.1\r\nHost: remote.test:{echo_port}\r\n\r\n"
        );
        c1.write_all(req1.as_bytes()).unwrap();
        let mut buf = [0u8; 256];
        let n1 = c1.read(&mut buf).unwrap();
        assert!(
            String::from_utf8_lossy(&buf[..n1]).contains("503 Service Unavailable"),
            "CONNECT bypassed multihop: {}",
            String::from_utf8_lossy(&buf[..n1])
        );

        let mut c2 = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c2.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req2 = format!(
            "GET http://remote.test:{echo_port}/test HTTP/1.1\r\nHost: remote.test:{echo_port}\r\n\r\n"
        );
        c2.write_all(req2.as_bytes()).unwrap();
        let n2 = c2.read(&mut buf).unwrap();
        assert!(
            String::from_utf8_lossy(&buf[..n2]).contains("503 Service Unavailable"),
            "GET bypassed multihop: {}",
            String::from_utf8_lossy(&buf[..n2])
        );

        assert_eq!(doh_hits.load(Ordering::Relaxed), 0);
        assert!(proxy.snapshot().blocked_conns >= 2);
        assert!(socks_seen.lock().unwrap().is_empty());
    }

    #[test]
    fn chunked_request_with_content_length_strips_content_length_before_origin_and_upstream() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_port = listener.local_addr().unwrap().port();
        let seen_heads = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_c = Arc::clone(&seen_heads);
        std::thread::spawn(move || {
            for incoming in listener.incoming().flatten() {
                let seen_i = Arc::clone(&seen_c);
                std::thread::spawn(move || {
                    let mut s = incoming;
                    let mut buf = Vec::new();
                    if let Some(head) = read_http_head_buffered(&mut s, &mut buf) {
                        seen_i
                            .lock()
                            .unwrap()
                            .push(String::from_utf8_lossy(&head).to_string());
                        let mut body_out = Vec::new();
                        let counter = AtomicU64::new(0);
                        let _ = relay_chunked_body(&mut s, &mut buf, &mut body_out, &counter);
                        let _ = s.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                        );
                    }
                });
            }
        });

        let proxy = VpnProxyServer::start_unauth_for_test(VpnConfig::default()).unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "POST http://127.0.0.1:{origin_port}/clte HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nContent-Length: 30\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let resp = read_http_response_msg(&mut c);
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"));

        let heads = seen_heads.lock().unwrap();
        assert_eq!(heads.len(), 1);
        let lower = heads[0].to_ascii_lowercase();
        assert!(lower.contains("transfer-encoding: chunked"));
        assert!(
            !lower.contains("content-length:"),
            "origin received both CL and TE: {}",
            heads[0]
        );

        let raw_fwd = "POST http://example.com/clte HTTP/1.1\r\nHost: example.com\r\nContent-Length: 30\r\nTransfer-Encoding: chunked\r\n\r\n";
        let fwd = build_forwarded_http_head(
            "POST",
            "http://example.com/clte",
            "HTTP/1.1",
            raw_fwd,
            None,
            None,
        );
        assert!(!fwd.to_ascii_lowercase().contains("content-length:"));
        assert!(fwd.to_ascii_lowercase().contains("transfer-encoding: chunked"));
    }

    #[test]
    fn builtin_localhost_fallback_preserves_custom_kill_switch_blocking() {
        let dead_port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let origin_listener = TcpListener::bind("127.0.0.2:0").unwrap();
        let origin_port = origin_listener.local_addr().unwrap().port();
        let origin_seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let origin_seen_c = Arc::clone(&origin_seen);
        std::thread::spawn(move || {
            for incoming in origin_listener.incoming().flatten() {
                let seen_i = Arc::clone(&origin_seen_c);
                std::thread::spawn(move || {
                    let mut s = incoming;
                    if let Some((head, _)) = read_http_head(&mut s) {
                        seen_i
                            .lock()
                            .unwrap()
                            .push(String::from_utf8_lossy(&head).to_string());
                        let _ = s.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nBUILTIN_OK",
                        );
                    }
                });
            }
        });

        // All-builtin localhost presets with kill_switch=true and empty bypass_domains must fall back, not 503.
        let builtin_cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            auto_optimize_route: false,
            bypass_domains: Vec::new(),
            active_server_id: "proton-local".to_string(),
            servers: vec![
                VpnServer {
                    id: "proton-local".to_string(),
                    name: "Proton Local".to_string(),
                    country: "CH".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: dead_port,
                    username: None,
                    password: None,
                    builtin: true,
                },
                VpnServer {
                    id: "warp-local".to_string(),
                    name: "WARP Local".to_string(),
                    country: "CF".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: dead_port,
                    username: None,
                    password: None,
                    builtin: true,
                },
            ],
            ..Default::default()
        };
        let builtin_proxy = VpnProxyServer::start_unauth_for_test(builtin_cfg).unwrap();
        let mut c1 = TcpStream::connect(("127.0.0.1", builtin_proxy.port())).unwrap();
        c1.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
        let req = format!(
            "GET http://127.0.0.2:{origin_port}/probe HTTP/1.1\r\nHost: 127.0.0.2:{origin_port}\r\n\r\n"
        );
        c1.write_all(req.as_bytes()).unwrap();
        let resp = read_http_response_msg(&mut c1);
        assert!(
            String::from_utf8_lossy(&resp).contains("503 Service Unavailable"),
            "expected kill_switch to block even dead builtin preset, got: {}",
            String::from_utf8_lossy(&resp)
        );
        assert_eq!(origin_seen.lock().unwrap().len(), 0);
        assert_eq!(builtin_proxy.snapshot().blocked_conns, 1);

        // Custom (builtin=false) dead server with kill_switch=true and empty bypass_domains must return 503 for 127.0.0.2.
        let custom_cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            auto_optimize_route: false,
            bypass_domains: Vec::new(),
            active_server_id: "dead-custom".to_string(),
            servers: vec![VpnServer {
                id: "dead-custom".to_string(),
                name: "Dead Custom".to_string(),
                country: "XX".to_string(),
                protocol: VpnProtocol::Socks5,
                host: "127.0.0.1".to_string(),
                port: dead_port,
                username: None,
                password: None,
                builtin: false,
            }],
            ..Default::default()
        };
        let custom_proxy = VpnProxyServer::start_unauth_for_test(custom_cfg).unwrap();
        let mut c2 = TcpStream::connect(("127.0.0.1", custom_proxy.port())).unwrap();
        c2.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
        c2.write_all(req.as_bytes()).unwrap();
        let mut buf = [0u8; 256];
        let n2 = c2.read(&mut buf).unwrap();
        assert!(
            String::from_utf8_lossy(&buf[..n2]).contains("503 Service Unavailable"),
            "expected 503 kill switch block for dead custom server, got: {}",
            String::from_utf8_lossy(&buf[..n2])
        );
        assert_eq!(origin_seen.lock().unwrap().len(), 0);
        assert_eq!(custom_proxy.snapshot().blocked_conns, 1);
    }

    #[test]
    fn startup_optimization_gate_switches_from_dead_to_fast_before_first_request() {
        let dead_port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let (origin_port, origin_seen) = spawn_http_origin(b"FAST_OK");
        let (fast_port, fast_seen) = spawn_mock_socks5(None, 0);

        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            auto_optimize_route: true,
            bypass_domains: Vec::new(),
            active_server_id: "dead".to_string(),
            servers: vec![
                VpnServer {
                    id: "dead".to_string(),
                    name: "Dead".to_string(),
                    country: "US".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: dead_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
                VpnServer {
                    id: "fast".to_string(),
                    name: "Fast".to_string(),
                    country: "US".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: fast_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
            ],
            ..Default::default()
        };

        let proxy = VpnProxyServer::start_unauth_for_test(cfg).unwrap();
        // Send request immediately without sleeping; handle_client must wait for startup_opt_gate.
        let mut c = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
        let req = format!(
            "GET http://exitlag.test:{origin_port}/probe HTTP/1.1\r\nHost: exitlag.test:{origin_port}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let resp = read_http_response_msg(&mut c);
        assert!(
            String::from_utf8_lossy(&resp).contains("FAST_OK"),
            "expected startup optimization gate to switch to fast server, got: {}",
            String::from_utf8_lossy(&resp)
        );
        assert_eq!(proxy.snapshot().active_server_id, "fast");
        assert!(!fast_seen.lock().unwrap().is_empty());
        assert_eq!(origin_seen.lock().unwrap().len(), 1);
    }

    fn spawn_delayed_http_proxy(delay_ms: u64) -> (u16, Arc<AtomicUsize>, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let raw_accepts = Arc::new(AtomicUsize::new(0));
        let seen_methods = Arc::new(Mutex::new(Vec::new()));
        let accepts_c = Arc::clone(&raw_accepts);
        let seen_c = Arc::clone(&seen_methods);
        std::thread::spawn(move || {
            for incoming in listener.incoming().flatten() {
                let accepts_i = Arc::clone(&accepts_c);
                let seen_i = Arc::clone(&seen_c);
                std::thread::spawn(move || {
                    accepts_i.fetch_add(1, Ordering::Relaxed);
                    let mut client = incoming;
                    let _ = client.set_read_timeout(Some(Duration::from_secs(6)));
                    if delay_ms > 0 {
                        std::thread::sleep(Duration::from_millis(delay_ms));
                    }
                    let Some((head, _)) = read_http_head(&mut client) else {
                        return;
                    };
                    let head_s = String::from_utf8_lossy(&head).to_string();
                    let first = head_s.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let target = parts.next().unwrap_or("");
                    seen_i.lock().unwrap().push(method.clone());
                    if method.eq_ignore_ascii_case("CONNECT") {
                        let Some((h, p)) = parse_authority(target, 443) else {
                            return;
                        };
                        let connect_host = if h.ends_with(".test") {
                            "127.0.0.1"
                        } else {
                            h.as_str()
                        };
                        let Ok(mut upstream) = TcpStream::connect((connect_host, p)) else {
                            return;
                        };
                        let _ = client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                        let mut u2 = upstream.try_clone().unwrap();
                        let mut c2 = client.try_clone().unwrap();
                        let t = std::thread::spawn(move || {
                            let _ = std::io::copy(&mut c2, &mut u2);
                            let _ = u2.shutdown(Shutdown::Write);
                        });
                        let _ = std::io::copy(&mut upstream, &mut client);
                        let _ = client.shutdown(Shutdown::Write);
                        let _ = t.join();
                    } else if let Some((h, p, path)) = parse_http_target(target, &head_s) {
                        let connect_host = if h.ends_with(".test") {
                            "127.0.0.1"
                        } else {
                            h.as_str()
                        };
                        let Ok(mut upstream) = TcpStream::connect((connect_host, p)) else {
                            return;
                        };
                        let rebuilt = build_origin_http_head(&method, &path, "HTTP/1.1", &head_s);
                        let _ = upstream.write_all(rebuilt.as_bytes());
                        let _ = std::io::copy(&mut upstream, &mut client);
                        let _ = client.shutdown(Shutdown::Write);
                    }
                });
            }
        });
        (port, raw_accepts, seen_methods)
    }

    #[test]
    fn auto_protocol_against_http_proxy_avoids_stall_caches_and_evicts_on_failure() {
        let (origin_port, origin_seen) = spawn_http_origin(b"AUTO_HTTP_OK");
        let (http_port, _accepts, http_methods) = spawn_delayed_http_proxy(0);
        let (socks_port, socks_seen) = spawn_mock_socks5(None, 0);

        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            auto_optimize_route: false,
            bypass_domains: Vec::new(),
            active_server_id: "auto-node".to_string(),
            servers: vec![VpnServer {
                id: "auto-node".to_string(),
                name: "Auto Node".to_string(),
                country: "NL".to_string(),
                protocol: VpnProtocol::Auto,
                host: "127.0.0.1".to_string(),
                port: http_port,
                username: None,
                password: None,
                builtin: false,
            }],
            ..Default::default()
        };
        let proxy = VpnProxyServer::start_unauth_for_test(cfg.clone()).unwrap();

        // Wait briefly for startup probe or race directly; either way single GET must finish well under 1.5s.
        let t0 = Instant::now();
        let mut c1 = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c1.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "GET http://auto-proxy.test:{origin_port}/probe HTTP/1.1\r\nHost: auto-proxy.test:{origin_port}\r\nConnection: close\r\n\r\n"
        );
        c1.write_all(req.as_bytes()).unwrap();
        let resp1 = read_http_response_msg(&mut c1);
        let elapsed1 = t0.elapsed();
        assert!(
            String::from_utf8_lossy(&resp1).contains("AUTO_HTTP_OK"),
            "Auto->HTTP GET failed: {}",
            String::from_utf8_lossy(&resp1)
        );
        assert!(
            elapsed1 < Duration::from_millis(1500),
            "Auto->HTTP GET stalled for {elapsed1:?}"
        );

        // Wait for any background startup probe_active_server samples to finish before clearing `http_methods`.
        let probe_wait = Instant::now();
        while proxy
            .snapshot()
            .server_metrics
            .get("auto-node")
            .and_then(|m| m.latency_ms)
            .is_none()
        {
            assert!(probe_wait.elapsed() < Duration::from_secs(3));
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            proxy
                .runtime
                .get_detected_protocol(&cfg.servers[0], http_port),
            Some(VpnProtocol::Http)
        );
        http_methods.lock().unwrap().clear();
        let t_burst = Instant::now();
        let mut handles = Vec::new();
        for _ in 0..12 {
            let p_port = proxy.port();
            let req_c = req.clone();
            handles.push(std::thread::spawn(move || {
                let mut c = TcpStream::connect(("127.0.0.1", p_port)).unwrap();
                c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                c.write_all(req_c.as_bytes()).unwrap();
                let resp = read_http_response_msg(&mut c);
                assert!(String::from_utf8_lossy(&resp).contains("AUTO_HTTP_OK"));
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert!(
            t_burst.elapsed() < Duration::from_secs(3),
            "Auto->HTTP cached burst took {:?}",
            t_burst.elapsed()
        );
        let methods = http_methods.lock().unwrap().clone();
        assert!(
            methods.iter().all(|m| m == "GET"),
            "expected cached Auto->HTTP to use HTTP forwarding (GET), saw {methods:?}"
        );
        assert_eq!(origin_seen.lock().unwrap().len(), 13);

        // Verify cache eviction on handshake failure + re-probe:
        // Bind a server that speaks HTTP on connection 1, then switches to SOCKS5 behavior on the same port.
        let sw_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let sw_port = sw_listener.local_addr().unwrap().port();
        let sw_mode = Arc::new(AtomicBool::new(false)); // false=HTTP, true=SOCKS5
        let sw_mode_c = Arc::clone(&sw_mode);
        std::thread::spawn(move || {
            for incoming in sw_listener.incoming().flatten() {
                let is_socks = sw_mode_c.load(Ordering::Acquire);
                std::thread::spawn(move || {
                    let mut s = incoming;
                    if !is_socks {
                        if let Some((head, _)) = read_http_head(&mut s) {
                            let first = String::from_utf8_lossy(&head);
                            if first.starts_with("CONNECT ") {
                                let _ = s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                            } else {
                                let _ = s.write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nHTTP",
                                );
                            }
                        }
                    } else {
                        let mut hdr = [0u8; 3];
                        if s.read_exact(&mut hdr).is_ok() && hdr[0] == 0x05 {
                            let _ = s.write_all(&[0x05, 0x00]);
                            let mut req = [0u8; 64];
                            if s.read(&mut req).is_ok() {
                                let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);
                                if read_http_head(&mut s).is_some() {
                                    let _ = s.write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nSOCKS5",
                                    );
                                }
                            }
                        }
                    }
                });
            }
        });

        let mut sw_cfg = cfg.clone();
        sw_cfg.servers[0].port = sw_port;
        proxy.update_config(sw_cfg.clone());
        // Wait for probe_active_server to cache Http on sw_port
        let wait_start = Instant::now();
        while proxy.runtime.get_detected_protocol(&sw_cfg.servers[0], sw_port)
            != Some(VpnProtocol::Http)
        {
            assert!(wait_start.elapsed() < Duration::from_secs(3));
            std::thread::sleep(Duration::from_millis(20));
        }

        // Flip listener to SOCKS5: stale Http forwarding closes -> evicts cache -> next request re-probes SOCKS5!
        sw_mode.store(true, Ordering::Release);
        let mut c_stale = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c_stale.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req_sw = format!(
            "GET http://switch.test:{origin_port}/p HTTP/1.1\r\nHost: switch.test:{origin_port}\r\nConnection: close\r\n\r\n"
        );
        let _ = c_stale.write_all(req_sw.as_bytes());
        let _ = read_http_response_msg(&mut c_stale);
        assert_eq!(
            proxy.runtime.get_detected_protocol(&sw_cfg.servers[0], sw_port),
            None,
            "stale Http cache entry must be evicted after EOF"
        );

        let mut c_reprobe = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c_reprobe.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        c_reprobe.write_all(req_sw.as_bytes()).unwrap();
        let resp_sw = read_http_response_msg(&mut c_reprobe);
        assert!(
            String::from_utf8_lossy(&resp_sw).contains("SOCKS5"),
            "expected re-probe to detect SOCKS5, got: {}",
            String::from_utf8_lossy(&resp_sw)
        );
        assert_eq!(
            proxy.runtime.get_detected_protocol(&sw_cfg.servers[0], sw_port),
            Some(VpnProtocol::Socks5)
        );

        // Also ensure update_config clears cache cleanly when switching to another SOCKS5 port
        let mut s5_cfg = cfg;
        s5_cfg.servers[0].port = socks_port;
        proxy.update_config(s5_cfg);
        let mut c_s5 = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c_s5.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        c_s5.write_all(req.as_bytes()).unwrap();
        let resp_s5 = read_http_response_msg(&mut c_s5);
        assert!(String::from_utf8_lossy(&resp_s5).contains("AUTO_HTTP_OK"));
        assert!(!socks_seen.lock().unwrap().is_empty());
    }

    #[test]
    fn exitlag_probes_http_proxy_latency_and_excludes_secure_core_entry_from_exit_pool() {
        let (http_slow_port, _, _) = spawn_delayed_http_proxy(260);
        let (http_fast_port, _, _) = spawn_delayed_http_proxy(0);
        let (socks_slow_port, _) = spawn_mock_socks5(None, 260);
        let (socks_fast_port, _) = spawn_mock_socks5(None, 0);

        // 1) Single-hop HTTP slow vs HTTP fast: ExitLag must measure 260ms on HTTP proxy and pick fast.
        let single_cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            auto_optimize_route: true,
            active_server_id: "http-slow".to_string(),
            servers: vec![
                VpnServer {
                    id: "http-slow".to_string(),
                    name: "HTTP Slow".to_string(),
                    country: "DE".to_string(),
                    protocol: VpnProtocol::Http,
                    host: "127.0.0.1".to_string(),
                    port: http_slow_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
                VpnServer {
                    id: "http-fast".to_string(),
                    name: "HTTP Fast".to_string(),
                    country: "DE".to_string(),
                    protocol: VpnProtocol::Http,
                    host: "127.0.0.1".to_string(),
                    port: http_fast_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
            ],
            ..Default::default()
        };
        let proxy1 = VpnProxyServer::start_unauth_for_test(single_cfg).unwrap();
        proxy1.wait_for_startup_optimize();
        let snap1 = proxy1.snapshot();
        assert_eq!(snap1.active_server_id, "http-fast");
        let slow_lat = snap1.server_metrics["http-slow"].latency_ms.unwrap_or(0);
        let fast_lat = snap1.server_metrics["http-fast"].latency_ms.unwrap_or(u64::MAX);
        assert!(
            slow_lat >= 200,
            "expected HTTP slow proxy latency >= 200ms, got {slow_lat}ms"
        );
        assert!(
            fast_lat < 100,
            "expected HTTP fast proxy latency < 100ms, got {fast_lat}ms"
        );

        // 2) Multi-hop with inline `secure_core_entry` deserialized from JSON `servers[]`:
        //    entry_slow (260ms HTTP, sc_entry=true), entry_fast (0ms HTTP, sc_entry=true),
        //    exit_slow (260ms SOCKS5, sc_entry=false), exit_fast (0ms SOCKS5, sc_entry=false).
        //    Must choose entry_fast -> exit_fast, never a secure_core_entry node as Exit!
        let mhop_json = serde_json::json!({
            "enabled": true,
            "kill_switch": true,
            "multihop_enabled": true,
            "auto_optimize_route": true,
            "active_server_id": "exit-slow",
            "entry_server_id": "entry-slow",
            "servers": [
                {
                    "id": "entry-slow",
                    "name": "Entry Slow",
                    "country": "CH",
                    "protocol": "http",
                    "host": "127.0.0.1",
                    "port": http_slow_port,
                    "secure_core_entry": true
                },
                {
                    "id": "entry-fast",
                    "name": "Entry Fast",
                    "country": "IS",
                    "protocol": "http",
                    "host": "127.0.0.1",
                    "port": http_fast_port,
                    "secure_core_entry": true
                },
                {
                    "id": "exit-slow",
                    "name": "Exit Slow",
                    "country": "DE",
                    "protocol": "socks5",
                    "host": "127.0.0.1",
                    "port": socks_slow_port,
                    "secure_core_entry": false
                },
                {
                    "id": "exit-fast",
                    "name": "Exit Fast",
                    "country": "SG",
                    "protocol": "socks5",
                    "host": "127.0.0.1",
                    "port": socks_fast_port,
                    "secure_core_entry": false
                }
            ]
        });
        let mhop_cfg: VpnConfig = serde_json::from_value(mhop_json).unwrap();
        assert!(mhop_cfg.server_meta["entry-slow"].secure_core_entry);
        assert!(mhop_cfg.server_meta["entry-fast"].secure_core_entry);
        assert!(!mhop_cfg.server_meta["exit-fast"].secure_core_entry);

        let proxy2 = VpnProxyServer::start_unauth_for_test(mhop_cfg).unwrap();
        proxy2.wait_for_startup_optimize();
        let snap2 = proxy2.snapshot();
        assert_eq!(snap2.entry_server_id.as_deref(), Some("entry-fast"));
        assert_eq!(snap2.active_server_id, "exit-fast");
        assert_eq!(
            snap2.route_telemetry.active_route_label,
            "Entry Fast -> Exit Fast"
        );
    }

    #[test]
    fn parses_authorities_rejects_empty_host_and_unbracketed_colons() {
        assert_eq!(parse_authority(":443", 443), None);
        assert_eq!(parse_authority("::1", 443), None);
        assert_eq!(parse_authority("host:", 443), None);
        assert_eq!(parse_authority("host:0", 443), None);
        assert_eq!(parse_authority("example.com:abc", 443), None);
        assert_eq!(parse_authority("[::1]:8443", 443), Some(("::1".to_string(), 8443)));

        let proxy = VpnProxyServer::start_unauth_for_test(VpnConfig::default()).unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        client
            .write_all(b"CONNECT :443 HTTP/1.1\r\nHost: :443\r\n\r\n")
            .unwrap();
        let resp = read_http_response_msg(&mut client);
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 Bad Request for CONNECT :443, got: {resp_str}"
        );
    }

    #[test]
    fn probe_all_servers_does_not_clobber_metrics_across_update_config() {
        let (slow_port, _) = spawn_mock_socks5(None, 280);
        let (fast_port, _) = spawn_mock_socks5(None, 0);

        let old_cfg = VpnConfig {
            enabled: false,
            auto_optimize_route: false,
            active_server_id: "old-slow".to_string(),
            servers: vec![VpnServer {
                id: "old-slow".to_string(),
                name: "Old Slow".to_string(),
                country: "DE".to_string(),
                protocol: VpnProtocol::Socks5,
                host: "127.0.0.1".to_string(),
                port: slow_port,
                username: None,
                password: None,
                builtin: false,
            }],
            ..Default::default()
        };
        let proxy = Arc::new(VpnProxyServer::start_unauth_for_test(old_cfg).unwrap());

        let proxy_bg = Arc::clone(&proxy);
        let probe_handle = std::thread::spawn(move || {
            proxy_bg.probe_all_servers();
        });
        std::thread::sleep(Duration::from_millis(60));

        let new_cfg = VpnConfig {
            enabled: false,
            auto_optimize_route: false,
            active_server_id: "new-live".to_string(),
            servers: vec![VpnServer {
                id: "new-live".to_string(),
                name: "New Live".to_string(),
                country: "NL".to_string(),
                protocol: VpnProtocol::Socks5,
                host: "127.0.0.1".to_string(),
                port: fast_port,
                username: None,
                password: None,
                builtin: false,
            }],
            ..Default::default()
        };
        proxy.update_config(new_cfg);
        probe_handle.join().unwrap();

        let snap = proxy.snapshot();
        assert!(
            snap.server_metrics.contains_key("new-live"),
            "expected new-live in server_metrics, got {:?}",
            snap.server_metrics.keys().collect::<Vec<_>>()
        );
        assert!(
            !snap.server_metrics.contains_key("old-slow"),
            "stale probe_all_servers clobbered metrics with old-slow: {:?}",
            snap.server_metrics.keys().collect::<Vec<_>>()
        );
    }

    #[test]
    fn probe_active_server_does_not_overwrite_last_error_after_disable() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let slow_dead_port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for incoming in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(120));
                    drop(incoming);
                });
            }
        });

        let base_cfg = VpnConfig {
            enabled: false,
            auto_optimize_route: false,
            active_server_id: "dead-slow".to_string(),
            servers: vec![VpnServer {
                id: "dead-slow".to_string(),
                name: "Dead Slow".to_string(),
                country: "US".to_string(),
                protocol: VpnProtocol::Socks5,
                host: "127.0.0.1".to_string(),
                port: slow_dead_port,
                username: None,
                password: None,
                builtin: false,
            }],
            ..Default::default()
        };
        let proxy = VpnProxyServer::start_unauth_for_test(base_cfg.clone()).unwrap();

        let mut enabled_cfg = base_cfg.clone();
        enabled_cfg.enabled = true;
        proxy.update_config(enabled_cfg);
        std::thread::sleep(Duration::from_millis(40));

        proxy.update_config(base_cfg);
        std::thread::sleep(Duration::from_millis(550));

        let snap = proxy.snapshot();
        assert!(!snap.enabled);
        assert_eq!(
            snap.last_error, None,
            "stale probe_active_server resurfaced error after disable"
        );
        assert_eq!(
            snap.server_metrics.get("dead-slow").and_then(|m| m.latency_ms),
            None
        );
    }

    #[test]
    fn https_protocol_and_probe_fail_closed_on_plain_http_and_closed_port() {
        let plain_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let plain_port = plain_listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut incoming in plain_listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut buf = [0u8; 512];
                    let _ = incoming.read(&mut buf);
                    let _ = incoming.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                    );
                });
            }
        });
        let closed_port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };

        let mut cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            auto_optimize_route: false,
            active_server_id: "https-plain".to_string(),
            servers: vec![
                VpnServer {
                    id: "https-plain".to_string(),
                    name: "HTTPS Plain".to_string(),
                    country: "US".to_string(),
                    protocol: VpnProtocol::Https,
                    host: "127.0.0.1".to_string(),
                    port: plain_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
                VpnServer {
                    id: "https-closed".to_string(),
                    name: "HTTPS Closed".to_string(),
                    country: "DE".to_string(),
                    protocol: VpnProtocol::Https,
                    host: "127.0.0.1".to_string(),
                    port: closed_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
            ],
            ..Default::default()
        };
        let proxy = VpnProxyServer::start_unauth_for_test(cfg.clone()).unwrap();
        proxy.probe_all_servers();
        let probed = proxy.snapshot();
        assert!(!probed.server_metrics["https-plain"].reachable);
        assert!(!probed.server_metrics["https-closed"].reachable);

        let mut c1 = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c1.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        c1.write_all(
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let resp1 = read_http_response_msg(&mut c1);
        assert!(
            String::from_utf8_lossy(&resp1).starts_with("HTTP/1.1 503 Service Unavailable"),
            "expected 503 for plain HTTP under Https protocol, got {}",
            String::from_utf8_lossy(&resp1)
        );
        let snap1 = proxy.snapshot();
        assert_eq!(snap1.blocked_conns, 1);
        assert!(
            snap1
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("SChannel") || e.contains("TLS")),
            "expected SChannel TLS error, got {:?}",
            snap1.last_error
        );

        cfg.active_server_id = "https-closed".to_string();
        proxy.update_config(cfg);
        let mut c2 = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c2.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        c2.write_all(
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let resp2 = read_http_response_msg(&mut c2);
        assert!(String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 503 Service Unavailable"));
        assert_eq!(proxy.snapshot().blocked_conns, 2);

        // Verify bracket stripping in SchannelStream::connect on IPv6 literal target.
        let ipv6_listener = TcpListener::bind("[::1]:0");
        if let Ok(l6) = ipv6_listener {
            let p6 = l6.local_addr().unwrap().port();
            std::thread::spawn(move || {
                if let Ok((mut s, _)) = l6.accept() {
                    let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
                }
            });
            let s6 = TcpStream::connect(("::1", p6)).unwrap();
            let res = SchannelStream::connect(s6, "[::1]");
            assert!(res.is_err());
        }
    }

    #[test]
    fn doh_wire_codec_rejects_malformed_and_looping_packets() {
        assert!(build_dns_query(1, "", 1).is_err());
        assert!(build_dns_query(1, &"a".repeat(254), 1).is_err());
        assert!(build_dns_query(1, &"a".repeat(64), 1).is_err());
        assert!(build_dns_query(1, "a..b", 1).is_err());
        assert!(build_dns_query(1, "example.com", 1).is_ok());

        // Truncated header (<12 bytes)
        assert!(parse_dns_response(&[0u8; 11], 0).is_err());

        // ID mismatch when expected_id != 0
        let mut pkt = vec![0u8; 12];
        pkt[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
        pkt[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        assert!(parse_dns_response(&pkt, 0x5678).unwrap_err().contains("ID mismatch"));

        // QR=0 (query packet, not a response)
        pkt[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
        assert!(parse_dns_response(&pkt, 0).unwrap_err().contains("not a response"));

        // RCODE=2 (SERVFAIL)
        pkt[2..4].copy_from_slice(&0x8182u16.to_be_bytes());
        assert!(parse_dns_response(&pkt, 0).unwrap_err().contains("RCODE 2"));

        // Compression pointer loop (0xC0 0x0C at offset 12)
        let mut loop_pkt = vec![0u8; 14];
        loop_pkt[0..2].copy_from_slice(&1u16.to_be_bytes());
        loop_pkt[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        loop_pkt[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        loop_pkt[12] = 0xC0;
        loop_pkt[13] = 0x0C;
        assert!(skip_dns_name(&loop_pkt, 12).unwrap_err().contains("loop"));
        assert!(parse_dns_response(&loop_pkt, 0).unwrap_err().contains("loop"));

        // Out-of-bounds compression pointer
        let mut oob_pkt = loop_pkt.clone();
        oob_pkt[13] = 0xFF;
        assert!(skip_dns_name(&oob_pkt, 12).unwrap_err().contains("Out-of-bounds"));

        // Invalid label type (0x40)
        let mut bad_lbl = loop_pkt.clone();
        bad_lbl[12] = 0x40;
        assert!(skip_dns_name(&bad_lbl, 12).unwrap_err().contains("Invalid DNS label type"));

        // Valid AAAA record with TTL clamping (<30 -> 30) and (>3600 -> 3600)
        let build_aaaa_resp = |ttl: u32, truncate_rdata: bool| -> Vec<u8> {
            let mut resp = build_dns_query(42, "v6.test", 28).unwrap();
            resp[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
            resp[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
            resp.extend_from_slice(&[0xC0, 0x0C]); // name ptr to question
            resp.extend_from_slice(&28u16.to_be_bytes()); // TYPE=AAAA
            resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS=IN
            resp.extend_from_slice(&ttl.to_be_bytes());
            resp.extend_from_slice(&16u16.to_be_bytes()); // RDLENGTH=16
            let v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
            let octets = v6.octets();
            if truncate_rdata {
                resp.extend_from_slice(&octets[..8]);
            } else {
                resp.extend_from_slice(&octets);
            }
            resp
        };

        assert!(parse_dns_response(&build_aaaa_resp(60, true), 42).is_err());

        let (ips_low, ttl_low) = parse_dns_response(&build_aaaa_resp(5, false), 42).unwrap();
        assert_eq!(ips_low, vec![IpAddr::V6("2001:db8::1".parse().unwrap())]);
        assert_eq!(ttl_low, 30);

        let (ips_high, ttl_high) = parse_dns_response(&build_aaaa_resp(7200, false), 42).unwrap();
        assert_eq!(ips_high, vec![IpAddr::V6("2001:db8::1".parse().unwrap())]);
        assert_eq!(ttl_high, 3600);
    }

    #[test]
    fn socks5_connect_request_rejects_empty_and_oversized_hosts() {
        assert!(build_socks5_connect_request("", 443).is_err());
        assert!(build_socks5_connect_request("   ", 443).is_err());
        assert!(build_socks5_connect_request("[]", 443).is_err());
        assert!(build_socks5_connect_request(&"a".repeat(256), 443).is_err());
        assert!(build_socks5_connect_request(&"a".repeat(255), 443).is_ok());
    }

    #[test]
    fn auto_protocol_upgrade_write_error_evicts_cached_http_protocol() {
        let sw_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let sw_port = sw_listener.local_addr().unwrap().port();
        let socks_mode = Arc::new(AtomicBool::new(false));
        let socks_mode_c = Arc::clone(&socks_mode);
        std::thread::spawn(move || {
            for incoming in sw_listener.incoming().flatten() {
                let is_socks = socks_mode_c.load(Ordering::Acquire);
                std::thread::spawn(move || {
                    let mut s = incoming;
                    if !is_socks {
                        if let Some((head, _)) = read_http_head(&mut s) {
                            let head_s = String::from_utf8_lossy(&head);
                            if head_s.starts_with("CONNECT ") {
                                let _ = s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                            } else {
                                let _ = s.write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nHTTP",
                                );
                            }
                        }
                    } else {
                        let mut hdr = [0u8; 3];
                        if s.read_exact(&mut hdr).is_ok() && hdr[0] == 0x05 {
                            let _ = s.write_all(&[0x05, 0x00]);
                            let mut req = [0u8; 64];
                            if s.read(&mut req).is_ok() {
                                let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);
                                if read_http_head(&mut s).is_some() {
                                    let _ = s.write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nSOCKS5",
                                    );
                                }
                            }
                        } else {
                            // Non-SOCKS5 HTTP Upgrade request hits SOCKS5 server -> drop immediately.
                            drop(s);
                        }
                    }
                });
            }
        });

        let srv = VpnServer {
            id: "auto-upg".to_string(),
            name: "Auto Upgrade".to_string(),
            country: "US".to_string(),
            protocol: VpnProtocol::Auto,
            host: "127.0.0.1".to_string(),
            port: sw_port,
            username: None,
            password: None,
            builtin: false,
        };
        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            auto_optimize_route: false,
            active_server_id: "auto-upg".to_string(),
            servers: vec![srv.clone()],
            ..Default::default()
        };
        let proxy = VpnProxyServer::start_unauth_for_test(cfg).unwrap();

        let wait_start = Instant::now();
        while proxy.runtime.get_detected_protocol(&srv, sw_port) != Some(VpnProtocol::Http) {
            assert!(wait_start.elapsed() < Duration::from_secs(3));
            std::thread::sleep(Duration::from_millis(20));
        }

        // Flip mock to SOCKS5-only; send Upgrade request over stale cached Http forwarding.
        socks_mode.store(true, Ordering::Release);
        let mut c_upg = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c_upg.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let _ = c_upg.write_all(
            b"GET http://upg.test/ws HTTP/1.1\r\nHost: upg.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        );
        let mut sink = Vec::new();
        let _ = c_upg.read_to_end(&mut sink);
        drop(c_upg);

        let evict_start = Instant::now();
        while proxy.runtime.get_detected_protocol(&srv, sw_port).is_some() {
            assert!(
                evict_start.elapsed() < Duration::from_secs(3),
                "failed/empty Upgrade must evict cached Http protocol"
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        let mut c_next = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c_next.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        c_next
            .write_all(b"GET http://upg.test/ok HTTP/1.1\r\nHost: upg.test\r\nConnection: close\r\n\r\n")
            .unwrap();
        let resp = read_http_response_msg(&mut c_next);
        assert!(
            String::from_utf8_lossy(&resp).contains("SOCKS5"),
            "expected fallback to SOCKS5 after Upgrade eviction, got: {}",
            String::from_utf8_lossy(&resp)
        );
        assert_eq!(
            proxy.runtime.get_detected_protocol(&srv, sw_port),
            Some(VpnProtocol::Socks5)
        );
    }

    #[test]
    fn optimize_route_multihop_uncached_auto_http_exit_succeeds() {
        let (entry_port, _) = spawn_mock_socks5(None, 0);
        let (exit_port, _, _) = spawn_delayed_http_proxy(0);

        let entry_srv = VpnServer {
            id: "entry".to_string(),
            name: "Entry".to_string(),
            country: "CH".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: entry_port,
            username: None,
            password: None,
            builtin: false,
        };
        let exit_srv = VpnServer {
            id: "exit".to_string(),
            name: "Exit".to_string(),
            country: "SG".to_string(),
            protocol: VpnProtocol::Auto,
            host: "127.0.0.1".to_string(),
            port: exit_port,
            username: None,
            password: None,
            builtin: false,
        };

        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            multihop_enabled: true,
            auto_optimize_route: false,
            entry_server_id: Some("entry".to_string()),
            active_server_id: "exit".to_string(),
            servers: vec![entry_srv, exit_srv.clone()],
            ..Default::default()
        };
        let proxy = VpnProxyServer::start_unauth_for_test(cfg).unwrap();
        proxy.probe_all_servers();
        proxy.runtime.clear_detected_protocols();
        assert_eq!(proxy.runtime.get_detected_protocol(&exit_srv, exit_port), None);

        optimize_route_internal_inner(&proxy.runtime, false, None, false);

        let snap = proxy.snapshot();
        assert!(snap.multihop_enabled);
        assert_eq!(snap.route_telemetry.active_route_label, "Entry -> Exit");
        assert!(snap.route_telemetry.optimized_latency_ms.is_some());
        assert_eq!(
            proxy.runtime.get_detected_protocol(&exit_srv, exit_port),
            Some(VpnProtocol::Http)
        );
    }

    #[test]
    fn http_body_framing_rejects_signed_content_length_and_non_final_chunked() {
        assert!(parse_content_length("POST / HTTP/1.1\r\nContent-Length: +5\r\n\r\n").is_err());
        assert!(
            parse_content_length("POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n")
                .is_err()
        );
        assert!(!has_chunked_transfer_encoding(
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked, gzip\r\n\r\n"
        ));
        assert!(has_chunked_transfer_encoding(
            "POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"
        ));
        assert!(parse_request_body_framing(
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked, gzip\r\n\r\n"
        )
        .is_err());
        assert!(parse_request_body_framing(
            "POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\nContent-Length: bad\r\n\r\n"
        )
        .is_err());
        assert!(matches!(
            parse_request_body_framing(
                "POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"
            ),
            Ok(HttpBodyFraming::Chunked)
        ));

        let proxy = VpnProxyServer::start_unauth_for_test(VpnConfig::default()).unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        client
            .write_all(
                b"POST http://127.0.0.1:80/test HTTP/1.1\r\nHost: 127.0.0.1:80\r\nContent-Length: +5\r\n\r\nhello",
            )
            .unwrap();
        let resp = read_http_response_msg(&mut client);
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 400 Bad Request"));
    }

    #[test]
    fn doh_cache_bounds_entries_and_prunes_expired() {
        let resolver = DohResolver::default();
        let expired = Instant::now() - Duration::from_secs(10);
        let live = Instant::now() + Duration::from_secs(120);
        let ip = vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))];

        for i in 0..1023 {
            resolver.insert_cached(
                (format!("expired-{i}.test"), "https://doh.test/dns-query".to_string()),
                ip.clone(),
                expired,
            );
        }
        resolver.insert_cached(
            ("live.test".to_string(), "https://doh.test/dns-query".to_string()),
            ip.clone(),
            live,
        );
        // 1024th+1 triggers expired pruning while retaining live.test
        resolver.insert_cached(
            ("fresh.test".to_string(), "https://doh.test/dns-query".to_string()),
            ip.clone(),
            live,
        );
        {
            let guard = resolver.cache.lock().unwrap();
            assert_eq!(guard.len(), 2);
            assert!(guard.contains_key(&("live.test".to_string(), "https://doh.test/dns-query".to_string())));
            assert!(guard.contains_key(&("fresh.test".to_string(), "https://doh.test/dns-query".to_string())));
        }

        // Fill with 1024 live entries, then insert 1 more -> must bound <= 1024.
        for i in 0..1022 {
            resolver.insert_cached(
                (format!("live-{i}.test"), "https://doh.test/dns-query".to_string()),
                ip.clone(),
                live,
            );
        }
        assert_eq!(resolver.cache.lock().unwrap().len(), 1024);
        resolver.insert_cached(
            ("overflow.test".to_string(), "https://doh.test/dns-query".to_string()),
            ip,
            live,
        );
        let guard = resolver.cache.lock().unwrap();
        assert!(guard.len() <= 1024);
        assert_eq!(guard.len(), 1);
    }

    #[test]
    fn quick_connect_bumps_config_epoch_preventing_stale_probe_active_clobber() {
        let (fast_port, _) = spawn_mock_socks5(None, 0);
        let dead_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = dead_listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_c = Arc::clone(&accepts);
        std::thread::spawn(move || {
            for incoming in dead_listener.incoming().flatten() {
                accepts_c.fetch_add(1, Ordering::Release);
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(250));
                    drop(incoming);
                });
            }
        });

        let dead_srv = VpnServer {
            id: "dead-slow".to_string(),
            name: "DeadSlow".to_string(),
            country: "US".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: dead_port,
            username: None,
            password: None,
            builtin: false,
        };
        let fast_srv = VpnServer {
            id: "fast-live".to_string(),
            name: "FastLive".to_string(),
            country: "SG".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: fast_port,
            username: None,
            password: None,
            builtin: false,
        };
        let cfg = VpnConfig {
            enabled: false,
            kill_switch: true,
            auto_optimize_route: false,
            active_server_id: "dead-slow".to_string(),
            servers: vec![dead_srv, fast_srv],
            ..Default::default()
        };
        let proxy = Arc::new(VpnProxyServer::start_unauth_for_test(cfg).unwrap());
        let epoch_before = proxy.runtime.config_epoch.load(Ordering::Acquire);

        let proxy_qc = Arc::clone(&proxy);
        let qc_handle = std::thread::spawn(move || {
            proxy_qc.quick_connect();
        });

        // Wait until quick_connect's probe_all_servers is mid-flight on dead-slow,
        // then trigger an overlapping probe_active_server that captures dead-slow + old epoch.
        let wait_start = Instant::now();
        while accepts.load(Ordering::Acquire) < 2 {
            assert!(
                wait_start.elapsed() < Duration::from_secs(3),
                "timed out waiting for dead-slow probe to start"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        proxy.probe_active_server();

        qc_handle.join().unwrap();
        let epoch_after = proxy.runtime.config_epoch.load(Ordering::Acquire);
        assert!(
            epoch_after > epoch_before,
            "quick_connect must increment config_epoch (before={epoch_before}, after={epoch_after})"
        );

        let snap_after_qc = proxy.snapshot();
        assert_eq!(snap_after_qc.active_server_id, "fast-live");
        assert!(snap_after_qc.enabled);
        assert_eq!(snap_after_qc.last_error, None);
        assert!(snap_after_qc.latency_ms.is_some());

        // Wait for the overlapping probe_active_server's 3 dead-slow samples to complete.
        let probe_wait = Instant::now();
        while accepts.load(Ordering::Acquire) < 6 {
            assert!(
                probe_wait.elapsed() < Duration::from_secs(4),
                "timed out waiting for overlapping probe_active_server samples (accepts={})",
                accepts.load(Ordering::Acquire)
            );
            std::thread::sleep(Duration::from_millis(15));
        }
        std::thread::sleep(Duration::from_millis(350));

        let snap_after_probe = proxy.snapshot();
        assert_eq!(snap_after_probe.active_server_id, "fast-live");
        assert_eq!(
            snap_after_probe.last_error, None,
            "stale probe_active_server clobbered quick_connect last_error"
        );
        assert!(
            snap_after_probe.latency_ms.is_some(),
            "stale probe_active_server clobbered quick_connect latency_ms"
        );
    }

    #[test]
    fn http_proxy_rejects_bare_lf_in_request_headers() {
        assert!(parse_request_body_framing(
            "POST /sm HTTP/1.1\r\nHost: example.com\r\nX-Pad: a\nTransfer-Encoding: chunked\r\n\r\n"
        )
        .is_err());
        assert!(parse_request_body_framing(
            "POST /sm HTTP/1.1\r\nHost: example.com\r\nX-Pad: a\rTransfer-Encoding: chunked\r\n\r\n"
        )
        .is_err());
        assert!(parse_response_body_framing(
            "HTTP/1.1 200 OK\r\nX-Pad: a\nContent-Length: 5\r\n\r\n",
            "GET",
            200,
        )
        .is_err());

        let (origin_port, origin_seen) = spawn_http_origin(b"OK");
        let proxy = VpnProxyServer::start_unauth_for_test(VpnConfig::default()).unwrap();

        let mut c_lf = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c_lf.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req_lf = format!(
            "POST http://127.0.0.1:{origin_port}/sm HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nContent-Length: 5\r\nX-Pad: a\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        );
        c_lf.write_all(req_lf.as_bytes()).unwrap();
        let resp_lf = read_http_response_msg(&mut c_lf);
        assert!(
            String::from_utf8_lossy(&resp_lf).starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 Bad Request for bare LF, got: {}",
            String::from_utf8_lossy(&resp_lf)
        );

        let mut c_cr = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c_cr.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req_cr = format!(
            "POST http://127.0.0.1:{origin_port}/sm HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nX-Pad: a\rTransfer-Encoding: chunked\r\n\r\n"
        );
        c_cr.write_all(req_cr.as_bytes()).unwrap();
        let resp_cr = read_http_response_msg(&mut c_cr);
        assert!(
            String::from_utf8_lossy(&resp_cr).starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 Bad Request for bare CR, got: {}",
            String::from_utf8_lossy(&resp_cr)
        );

        let mut c_conn = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c_conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req_conn = format!(
            "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nX-Pad: a\nFoo: bar\r\n\r\n"
        );
        c_conn.write_all(req_conn.as_bytes()).unwrap();
        let resp_conn = read_http_response_msg(&mut c_conn);
        assert!(
            String::from_utf8_lossy(&resp_conn).starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 Bad Request for bare LF in CONNECT, got: {}",
            String::from_utf8_lossy(&resp_conn)
        );

        assert!(
            origin_seen.lock().unwrap().is_empty(),
            "smuggled bare-CR/LF requests must never reach origin"
        );
    }

    #[test]
    fn response_framing_ignores_content_length_when_transfer_encoding_present() {
        assert!(matches!(
            parse_response_body_framing(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Length: 5\r\n\r\n",
                "GET",
                200,
            ),
            Ok(RespBodyFraming::CloseDelimited)
        ));
        assert!(matches!(
            parse_response_body_framing(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\nContent-Length: 5\r\n\r\n",
                "GET",
                200,
            ),
            Ok(RespBodyFraming::Chunked)
        ));
        assert!(parse_response_body_framing(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Length: bad\r\n\r\n",
            "GET",
            200,
        )
        .is_err());

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = read_http_head(&mut s);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Length: 5\r\n\r\nhelloEXTRA",
                );
            }
        });

        let proxy = VpnProxyServer::start_unauth_for_test(VpnConfig::default()).unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req = format!(
            "GET http://127.0.0.1:{origin_port}/te HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
        );
        client.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("Connection: close\r\n"), "got: {text}");
        assert!(!text.contains("Connection: keep-alive"), "got: {text}");
        assert!(!text.contains("Content-Length: 5"), "got: {text}");
        assert!(text.ends_with("\r\n\r\nhelloEXTRA"), "got: {text}");
    }

    #[test]
    fn http_proxy_rejects_malformed_chunk_lines_and_trailers() {
        use std::io::Cursor;

        // Direct unit checks on relay_chunked_body
        let malformed_inputs: &[&[u8]] = &[
            b"2a\n;xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\r\n\r\n0\r\n\r\n",
            b"5\n;x=y\r\nHELLO\r\n0\r\n\r\n",
            b"5\r;x=y\r\nHELLO\r\n0\r\n\r\n",
            b"+5\r\nHELLO\r\n0\r\n\r\n",
            b" 5\r\nHELLO\r\n0\r\n\r\n",
            b"5 \r\nHELLO\r\n0\r\n\r\n",
            b"\t5\r\nHELLO\r\n0\r\n\r\n",
            b"5;ext=a\n\r\nHELLO\r\n0\r\n\r\n",
            b"0\r\nX-Smug: a\nB: c\r\n\r\n",
            b"0\r\nBadTrailer\r\n\r\n",
            b"0\r\nX-Tr : 1\r\n\r\n",
            b"0\r\n X-Fold: 1\r\n\r\n",
        ];
        for raw in malformed_inputs {
            let mut src = Cursor::new(*raw);
            let mut src_buf = Vec::new();
            let mut dst = Vec::new();
            let counter = AtomicU64::new(0);
            let res = relay_chunked_body(&mut src, &mut src_buf, &mut dst, &counter);
            assert!(
                res.is_err(),
                "expected relay_chunked_body to reject {:?}",
                String::from_utf8_lossy(raw)
            );
            let dst_s = String::from_utf8_lossy(&dst);
            assert!(
                !dst_s.contains("2a\n")
                    && !dst_s.contains("+5\r\n")
                    && !dst_s.contains("X-Smug:")
                    && !dst_s.contains("BadTrailer")
                    && !dst_s.contains("X-Tr :")
                    && !dst_s.contains("X-Fold:"),
                "malformed chunk/trailer leaked into dst: {dst_s:?}"
            );
        }

        // Valid chunked body with extension and valid trailer must succeed
        {
            let valid = b"5;ext=1\r\nHELLO\r\n0\r\nX-Ok: yes\r\n\r\n";
            let mut src = Cursor::new(&valid[..]);
            let mut src_buf = Vec::new();
            let mut dst = Vec::new();
            let counter = AtomicU64::new(0);
            relay_chunked_body(&mut src, &mut src_buf, &mut dst, &counter).unwrap();
            assert_eq!(dst.as_slice(), valid);
        }

        // End-to-end Request path: 2a\n;..., +5\r\n, and bare-\n trailer must fail closed
        let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_port = origin_listener.local_addr().unwrap().port();
        let origin_payloads: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let origin_payloads_c = Arc::clone(&origin_payloads);
        std::thread::spawn(move || {
            for incoming in origin_listener.incoming().flatten() {
                let payloads = Arc::clone(&origin_payloads_c);
                std::thread::spawn(move || {
                    let mut s = incoming;
                    let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut raw = Vec::new();
                    let _ = s.read_to_end(&mut raw);
                    payloads.lock().unwrap().push(raw);
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
                });
            }
        });

        let proxy = VpnProxyServer::start_unauth_for_test(VpnConfig::default()).unwrap();
        let desync_gadget = format!(
            "POST http://127.0.0.1:{origin_port}/ch HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nTransfer-Encoding: chunked\r\n\r\n2a\n;{}\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: x\r\n\r\n\r\n0\r\n\r\n",
            "x".repeat(39)
        );
        let req_cases = [
            desync_gadget,
            format!(
                "POST http://127.0.0.1:{origin_port}/plus HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nHELLO\r\n0\r\n\r\n"
            ),
            format!(
                "POST http://127.0.0.1:{origin_port}/trl HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Tr: a\nB: c\r\n\r\n"
            ),
        ];
        for req in &req_cases {
            let mut client = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
            client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            client.write_all(req.as_bytes()).unwrap();
            let mut resp = Vec::new();
            let _ = client.read_to_end(&mut resp);
            assert!(
                resp.is_empty(),
                "expected proxy to close without 200 OK for malformed chunked request, got: {}",
                String::from_utf8_lossy(&resp)
            );
        }
        std::thread::sleep(Duration::from_millis(100));
        for seen in origin_payloads.lock().unwrap().iter() {
            let seen_s = String::from_utf8_lossy(seen);
            assert!(
                !seen_s.contains("2a\n")
                    && !seen_s.contains("+5\r\n")
                    && !seen_s.contains("X-Tr: a\n")
                    && !seen_s.contains("/smuggled"),
                "malformed chunk/trailer reached origin: {seen_s:?}"
            );
        }

        // End-to-end Response path: malformed chunk line or trailer from origin must not be forwarded
        let bad_resp_bodies: &[&[u8]] = &[
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2a\n;xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\r\n\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nHELLO\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nHELLO\r\n0\r\nX-Tr: a\nB: c\r\n\r\n",
        ];
        for body in bad_resp_bodies {
            let body_bytes = body.to_vec();
            let resp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let resp_port = resp_listener.local_addr().unwrap().port();
            std::thread::spawn(move || {
                if let Ok((mut s, _)) = resp_listener.accept() {
                    let _ = read_http_head(&mut s);
                    let _ = s.write_all(&body_bytes);
                }
            });

            let mut client = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
            client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let req = format!(
                "GET http://127.0.0.1:{resp_port}/resp HTTP/1.1\r\nHost: 127.0.0.1:{resp_port}\r\n\r\n"
            );
            client.write_all(req.as_bytes()).unwrap();
            let mut raw = Vec::new();
            client.read_to_end(&mut raw).unwrap();
            let raw_s = String::from_utf8_lossy(&raw);
            assert!(
                !raw_s.contains("2a\n")
                    && !raw_s.contains("+5\r\n")
                    && !raw_s.contains("X-Tr: a\n"),
                "malformed chunk/trailer leaked to client: {raw_s:?}"
            );
            assert!(
                !raw_s.ends_with("\r\n0\r\n\r\n"),
                "response stream must fail closed without valid chunk terminator: {raw_s:?}"
            );
        }
    }

    #[test]
    fn http_proxy_rejects_header_name_whitespace_and_obs_fold() {
        assert!(has_invalid_http_header_names(
            "POST / HTTP/1.1\r\nTransfer-Encoding : chunked\r\n\r\n"
        ));
        assert!(has_invalid_http_header_names(
            "POST / HTTP/1.1\r\nContent-Length : 5\r\n\r\n"
        ));
        assert!(has_invalid_http_header_names(
            "GET / HTTP/1.1\r\nHost: a\r\n obs-fold\r\n\r\n"
        ));
        assert!(has_invalid_http_header_names(
            "GET / HTTP/1.1\r\n\tHost: a\r\n\r\n"
        ));
        assert!(has_invalid_http_header_names(
            "GET / HTTP/1.1\r\nMissingColon\r\n\r\n"
        ));
        assert!(!has_invalid_http_header_names(
            "GET / HTTP/1.1\r\nHost: example.com:8080\r\nX-Custom_1: val\r\n\r\n"
        ));

        assert!(parse_request_body_framing(
            "POST / HTTP/1.1\r\nTransfer-Encoding : chunked\r\nContent-Length: 5\r\n\r\n"
        )
        .is_err());
        assert!(parse_response_body_framing(
            "HTTP/1.1 200 OK\r\nContent-Length : 5\r\n\r\n",
            "GET",
            200,
        )
        .is_err());

        let (origin_port, origin_seen) = spawn_http_origin(b"OK");
        let proxy = VpnProxyServer::start_unauth_for_test(VpnConfig::default()).unwrap();

        let bad_requests = [
            format!(
                "POST http://127.0.0.1:{origin_port}/sp-te HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nTransfer-Encoding : chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n"
            ),
            format!(
                "POST http://127.0.0.1:{origin_port}/sp-cl HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nContent-Length : 5\r\n\r\nhello"
            ),
            format!(
                "GET http://127.0.0.1:{origin_port}/fold HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n continued\r\n\r\n"
            ),
            format!(
                "GET http://127.0.0.1:{origin_port}/fold2 HTTP/1.1\r\n Transfer-Encoding: chunked\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
            ),
            format!(
                "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nTransfer-Encoding : chunked\r\n\r\n"
            ),
        ];

        for req in &bad_requests {
            let mut client = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
            client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            client.write_all(req.as_bytes()).unwrap();
            let resp = read_http_response_msg(&mut client);
            assert!(
                String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 400 Bad Request"),
                "expected 400 Bad Request for {req:?}, got: {}",
                String::from_utf8_lossy(&resp)
            );
        }

        assert!(
            origin_seen.lock().unwrap().is_empty(),
            "malformed header-name / obs-fold requests must never reach origin"
        );

        // Malformed response headers (200 OK and 100 Continue) must fail closed
        for bad_resp in [
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding : chunked\r\nContent-Length: 2\r\n\r\nOK".as_slice(),
            b"HTTP/1.1 100 Continue\r\nX-Fold : 1\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".as_slice(),
            b"HTTP/1.1 200 OK\r\nHost: x\r\n obs-fold\r\nContent-Length: 2\r\n\r\nOK".as_slice(),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let resp_port = listener.local_addr().unwrap().port();
            let payload = bad_resp.to_vec();
            std::thread::spawn(move || {
                if let Ok((mut s, _)) = listener.accept() {
                    let _ = read_http_head(&mut s);
                    let _ = s.write_all(&payload);
                }
            });

            let mut client = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
            client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let req = format!(
                "GET http://127.0.0.1:{resp_port}/bad-resp HTTP/1.1\r\nHost: 127.0.0.1:{resp_port}\r\n\r\n"
            );
            client.write_all(req.as_bytes()).unwrap();
            let mut raw = Vec::new();
            client.read_to_end(&mut raw).unwrap();
            assert!(
                raw.is_empty(),
                "expected malformed response headers to fail closed, got: {}",
                String::from_utf8_lossy(&raw)
            );
        }

        // Upstream HTTP CONNECT response with header-name whitespace must fail closed
        let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = up_listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = up_listener.accept() {
                let _ = read_http_head(&mut s);
                let _ = s.write_all(
                    b"HTTP/1.1 200 Connection Established\r\nX-Bad : 1\r\n\r\n",
                );
            }
        });
        let up_stream = TcpStream::connect(("127.0.0.1", up_port)).unwrap();
        let srv = VpnServer {
            id: "up-bad".to_string(),
            name: "UpBad".to_string(),
            country: "US".to_string(),
            protocol: VpnProtocol::Http,
            host: "127.0.0.1".to_string(),
            port: up_port,
            username: None,
            password: None,
            builtin: false,
        };
        assert!(
            connect_http_connect_over_with_auth(Box::new(up_stream), &srv, "example.com", 443, true)
                .is_err()
        );
    }

    #[test]
    fn parse_public_region_proxies_parses_proxyscrape_and_geonode_with_caps() {
        let proxyscrape = r#"{
            "proxies": [
                {"ip":"127.0.0.1","port":1080,"protocol":"socks5","alive":true,"ip_data":{"countryCode":"US","city":"Local"}},
                {"ip":"198.51.100.1","port":1080,"protocol":"socks4","alive":true,"ip_data":{"countryCode":"US","city":"New York"}},
                {"ip":"198.51.100.2","port":1080,"protocol":"socks5","alive":true,"ip_data":{"countryCode":"US","city":"Los Angeles"}},
                {"ip":"198.51.100.3","port":8080,"protocol":"http","alive":true,"ip_data":{"countryCode":"US","city":"Miami"}},
                {"ip":"203.0.113.10","port":1080,"protocol":"socks5","alive":true,"ip_data":{"countryCode":"JP","city":"Tokyo"}},
                {"ip":"203.0.113.11","port":1080,"protocol":"socks5","alive":false,"ip_data":{"countryCode":"DE","city":"Berlin"}}
            ]
        }"#;
        let parsed = parse_public_region_proxies(proxyscrape, 1, 10);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].country_code, "US");
        assert_eq!(parsed[0].protocol, VpnProtocol::Socks5);
        assert_eq!(parsed[0].city, "Los Angeles");
        assert_eq!(parsed[1].country_code, "JP");
        assert_eq!(parsed[1].city, "Tokyo");

        let geonode = r#"{
            "data": [
                {"ip":"198.51.100.20","port":"1080","protocols":["socks5"],"country":"DE","city":"Frankfurt"},
                {"ip":"198.51.100.21","port":"8080","protocols":["http"],"country":"SG","city":"Singapore"}
            ]
        }"#;
        let parsed_geo = parse_public_region_proxies(geonode, 2, 10);
        assert_eq!(parsed_geo.len(), 2);
        assert_eq!(parsed_geo[0].country_code, "SG");
        assert_eq!(parsed_geo[1].country_code, "DE");
    }

    #[test]
    fn select_region_picks_fastest_server_in_requested_country() {
        let mut cfg = VpnConfig::default();
        cfg.servers.push(VpnServer {
            id: "pub-us-slow".to_string(),
            name: "United States â€” Slow".to_string(),
            country: "US".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "198.51.100.1".to_string(),
            port: 1080,
            username: None,
            password: None,
            builtin: false,
        });
        cfg.servers.push(VpnServer {
            id: "pub-us-fast".to_string(),
            name: "United States â€” Fast".to_string(),
            country: "US".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "198.51.100.2".to_string(),
            port: 1080,
            username: None,
            password: None,
            builtin: false,
        });
        let proxy = VpnProxyServer::start_unauth_for_test(cfg).unwrap();
        if let Ok(mut metrics) = proxy.runtime.server_metrics.write() {
            metrics.insert(
                "pub-us-slow".to_string(),
                VpnServerMetrics {
                    country_code: "US".to_string(),
                    reachable: true,
                    latency_ms: Some(250),
                    jitter_ms: Some(10),
                    ..Default::default()
                },
            );
            metrics.insert(
                "pub-us-fast".to_string(),
                VpnServerMetrics {
                    country_code: "US".to_string(),
                    reachable: true,
                    latency_ms: Some(42),
                    jitter_ms: Some(4),
                    ..Default::default()
                },
            );
        }
        let chosen = proxy.select_region("us").unwrap();
        assert_eq!(chosen, "pub-us-fast");
        let snap = proxy.snapshot();
        assert_eq!(snap.active_server_id, "pub-us-fast");
        assert!(snap.enabled);
        assert!(proxy.select_region("ZZ").is_err());
    }

    #[test]
    fn public_proxy_fails_over_within_same_region_and_preserves_region_lock() {
        let dead_port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let (live_port, _seen) = spawn_mock_socks5(None, 0);
        let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_port = target_listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = target_listener.accept() {
                let _ = s.write_all(b"US-FAILOVER-OK");
            }
        });

        let mut cfg = VpnConfig {
            enabled: true,
            active_server_id: "pub-us-dead".to_string(),
            kill_switch: true,
            auto_optimize_route: false,
            ..VpnConfig::default()
        };
        cfg.servers.push(VpnServer {
            id: "pub-us-dead".to_string(),
            name: "United States â€” Dead".to_string(),
            country: "US".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: dead_port,
            username: None,
            password: None,
            builtin: false,
        });
        cfg.servers.push(VpnServer {
            id: "pub-us-live".to_string(),
            name: "United States â€” Live".to_string(),
            country: "US".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: live_port,
            username: None,
            password: None,
            builtin: false,
        });
        let proxy = VpnProxyServer::start_unauth_for_test(cfg.clone()).unwrap();
        let mut stream = connect_via_vpn(
            &cfg,
            "127.0.0.1",
            target_port,
            &proxy.runtime.doh,
            Some(proxy.runtime.as_ref()),
        )
        .expect("should fail over to live US backup");
        let mut buf = [0u8; 14];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"US-FAILOVER-OK");
        assert_eq!(proxy.snapshot().active_server_id, "pub-us-live");
    }

    #[test]
    fn dpi_split_payload_classifier_matches_tls_client_hello_and_http_requests() {
        assert!(!should_dpi_split_payload(b"short"));
        assert!(should_dpi_split_payload(&[0x16, 0x03, 0x01, 0x00, 0x20, 0x01, 0x00]));
        assert!(!should_dpi_split_payload(&[0x17, 0x03, 0x03, 0x00, 0x20, 0x01, 0x00]));
        assert!(should_dpi_split_payload(b"GET / HTTP/1.1\r\nHost: store.steampowered.com\r\n\r\n"));
        assert!(should_dpi_split_payload(b"HEAD / HTTP/1.1\r\nHost: www.bbc.com\r\n\r\n"));
        assert!(!should_dpi_split_payload(b"\x05\x01\x00\x03\x04test"));
    }

    #[test]
    fn dpi_split_stream_splits_first_tls_client_hello_and_passes_subsequent_writes() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            let mut received = Vec::new();
            peer.read_to_end(&mut received).unwrap();
            received
        });

        let client_hello = vec![0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 0xaa, 0xbb, 0xcc, 0xdd];
        let raw = TcpStream::connect(addr).unwrap();
        let mut split = DpiSplitStream::new_force_split(raw);
        let first_written = split.write(&client_hello).unwrap();
        assert_eq!(first_written, 2);
        split.write_all(&client_hello[first_written..]).unwrap();
        split.shutdown_write().unwrap();

        let received = handle.join().unwrap();
        assert_eq!(received, client_hello);
    }

    #[test]
    #[ignore = "requires live internet and python"]
    fn live_vietnam_blocked_sites_via_direct_doh_proxy() {
        let cfg = VpnConfig {
            enabled: true,
            active_server_id: "direct-doh".to_string(),
            kill_switch: true,
            auto_optimize_route: false,
            ..VpnConfig::default()
        };
        let proxy = VpnProxyServer::start_unauth_for_test(cfg).unwrap();
        let proxy_url = format!("http://127.0.0.1:{}", proxy.port());
        let script = r#"
import sys, urllib.request
proxy = sys.argv[1]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
targets = [
    "https://store.steampowered.com/",
    "http://store.steampowered.com/",
    "https://steamcommunity.com/",
    "https://www.bbc.com/",
    "https://telegram.org/",
    "https://www.google.com/",
]
for url in targets:
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "Mozilla/5.0"})
    with opener.open(req, timeout=15) as r:
        print(f"OK {r.status} {url}")
        assert r.status in (200, 301, 302, 303, 307, 308), f"unexpected status {r.status} for {url}"
"#;
        let out = std::process::Command::new("python")
            .args(["-c", script, &proxy_url])
            .output()
            .expect("python must be installed to run live proxy verification");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        println!("{stdout}");
        if !stderr.is_empty() {
            eprintln!("{stderr}");
        }
        assert!(out.status.success(), "live proxy verification failed: {stderr}");
    }

    #[test]
    fn quick_connect_prefers_foreign_tunnel_over_vn_and_direct_doh() {
        let (vn_port, _) = spawn_mock_socks5(None, 0);
        let (sg_port, _) = spawn_mock_socks5(None, 10);

        let mut cfg = VpnConfig {
            enabled: false,
            active_server_id: "direct-doh".to_string(),
            auto_optimize_route: false,
            ..VpnConfig::default()
        };
        cfg.servers.push(VpnServer {
            id: "local-vn".to_string(),
            name: "Vietnam Proxy".to_string(),
            country: "VN".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: vn_port,
            username: None,
            password: None,
            builtin: false,
        });
        cfg.servers.push(VpnServer {
            id: "foreign-sg".to_string(),
            name: "Singapore Proxy".to_string(),
            country: "SG".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: sg_port,
            username: None,
            password: None,
            builtin: false,
        });

        let proxy = VpnProxyServer::start_unauth_for_test(cfg).unwrap();
        proxy.quick_connect();
        let snap = proxy.snapshot();
        assert!(snap.enabled);
        assert_eq!(snap.active_server_id, "foreign-sg");
    }

    #[test]
    fn probe_remote_tunnel_candidate_returns_measured_latency_for_live_socks5() {
        let (port, _) = spawn_mock_socks5(None, 0);
        let cand = DiscoveryCandidate {
            id: "test-socks5".to_string(),
            name: "Test SOCKS5".to_string(),
            country: "SG".to_string(),
            country_code: "SG".to_string(),
            city: "Singapore".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port,
            secure_core_entry: false,
        };
        let rtt = probe_remote_tunnel_candidate(&cand);
        assert!(rtt.is_some_and(|ms| ms >= 1));
    }

    #[test]
    fn verify_tunneled_tls_integrity_rejects_plain_or_invalid_tls_mitm_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            if let Ok((mut peer, _)) = listener.accept() {
                let mut req_buf = [0u8; 256];
                let _ = peer.read(&mut req_buf);
                let _ = peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            }
        });
        let stream = TcpStream::connect(addr).unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        assert!(!verify_tunneled_tls_integrity(Box::new(stream)));
        let _ = handle.join();
    }

    #[test]
    #[ignore = "requires live internet and python"]
    fn live_sync_public_region_servers_returns_tls_clean_foreign_proxies() {
        let proxy = VpnProxyServer::start_unauth_for_test(VpnConfig {
            enabled: false,
            auto_optimize_route: false,
            ..VpnConfig::default()
        })
        .unwrap();
        let count = proxy
            .sync_public_region_servers()
            .expect("should find at least one TLS-clean public proxy");
        assert!(count >= 1);
        proxy.quick_connect();
        let snap = proxy.snapshot();
        assert!(snap.enabled);
        println!(
            "Selected TLS-clean foreign proxy: {} ({})",
            snap.active_server_name, snap.active_server_id
        );
        let proxy_url = format!("http://127.0.0.1:{}", proxy.port());
        let script = r#"
import sys, urllib.request
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"https": sys.argv[1]}))
req = urllib.request.Request("https://www.google.com/generate_204", method="HEAD")
with opener.open(req, timeout=15) as r:
    print("GOOGLE_TLS_OK", r.status)
    assert r.status in (200, 204)
"#;
        let out = std::process::Command::new("python")
            .args(["-c", script, &proxy_url])
            .output()
            .expect("python required");
        println!("{}", String::from_utf8_lossy(&out.stdout));
        assert!(
            out.status.success(),
            "Google HTTPS through TLS-clean public proxy failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn public_proxy_never_hops_cross_region_when_same_region_exhausted() {
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = closed.local_addr().unwrap().port();
        drop(closed);

        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_port = echo.local_addr().unwrap().port();
        let (sg_port, _) = spawn_mock_socks5(None, 0);

        let mut cfg = VpnConfig {
            enabled: true,
            active_server_id: "pub-hk-dead".to_string(),
            kill_switch: true,
            auto_optimize_route: true,
            ..VpnConfig::default()
        };
        cfg.servers.push(VpnServer {
            id: "pub-hk-dead".to_string(),
            name: "Hong Kong â€” Dead".to_string(),
            country: "HK".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: dead_port,
            username: None,
            password: None,
            builtin: false,
        });
        cfg.servers.push(VpnServer {
            id: "pub-sg-live".to_string(),
            name: "Singapore â€” Live".to_string(),
            country: "SG".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: sg_port,
            username: None,
            password: None,
            builtin: false,
        });

        let proxy = VpnProxyServer::start_unauth_for_test(cfg.clone()).unwrap();
        proxy.wait_for_startup_optimize();
        // Force active back to dead HK server while keeping SG marked reachable in metrics.
        if let Ok(mut wcfg_arc) = proxy.runtime.config.write() {
            Arc::make_mut(&mut wcfg_arc).active_server_id = "pub-hk-dead".to_string();
        }
        let cfg_now = proxy.runtime.config_arc();
        let res = connect_via_vpn(
            &cfg_now,
            "127.0.0.1",
            target_port,
            &proxy.runtime.doh,
            Some(proxy.runtime.as_ref()),
        );
        assert!(res.is_err(), "must not silently hop from HK to SG");
        assert_eq!(proxy.snapshot().active_server_id, "pub-hk-dead");
        drop(echo);
    }

    #[test]
    fn optimize_route_does_not_flap_healthy_public_proxy_on_small_jitter() {
        let mut cfg = VpnConfig {
            enabled: true,
            active_server_id: "pub-hk-a".to_string(),
            auto_optimize_route: true,
            ..VpnConfig::default()
        };
        cfg.servers.push(VpnServer {
            id: "pub-hk-a".to_string(),
            name: "Hong Kong A".to_string(),
            country: "HK".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "198.51.100.1".to_string(),
            port: 1080,
            username: None,
            password: None,
            builtin: false,
        });
        cfg.servers.push(VpnServer {
            id: "pub-sg-b".to_string(),
            name: "Singapore B".to_string(),
            country: "SG".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "198.51.100.2".to_string(),
            port: 1080,
            username: None,
            password: None,
            builtin: false,
        });
        let rt = Arc::new(VpnRuntime::new(cfg));
        {
            let mut m = rt.server_metrics.write().unwrap();
            m.insert(
                "pub-hk-a".to_string(),
                VpnServerMetrics {
                    country_code: "HK".to_string(),
                    latency_ms: Some(220),
                    route_score: Some(220),
                    reachable: true,
                    ..Default::default()
                },
            );
            m.insert(
                "pub-sg-b".to_string(),
                VpnServerMetrics {
                    country_code: "SG".to_string(),
                    latency_ms: Some(180),
                    route_score: Some(180),
                    reachable: true,
                    ..Default::default()
                },
            );
        }
        optimize_route_internal_inner(&rt, false, None, false);
        assert_eq!(rt.config.read().unwrap().active_server_id, "pub-hk-a");
    }

    #[test]
    fn optimize_route_stays_in_selected_region_even_when_other_region_is_faster() {
        let mut cfg = VpnConfig {
            enabled: true,
            active_server_id: "pub-us-slow".to_string(),
            auto_optimize_route: true,
            ..VpnConfig::default()
        };
        for (id, name, country, ip) in [
            ("pub-us-slow", "US Slow", "US", "198.51.100.10"),
            ("pub-us-fast", "US Fast", "US", "198.51.100.11"),
            ("pub-sg-fast", "SG Fast", "SG", "198.51.100.12"),
        ] {
            cfg.servers.push(VpnServer {
                id: id.to_string(),
                name: name.to_string(),
                country: country.to_string(),
                protocol: VpnProtocol::Socks5,
                host: ip.to_string(),
                port: 1080,
                username: None,
                password: None,
                builtin: false,
            });
        }
        let rt = Arc::new(VpnRuntime::new(cfg));
        {
            let mut m = rt.server_metrics.write().unwrap();
            m.insert(
                "pub-us-slow".to_string(),
                VpnServerMetrics {
                    country_code: "US".to_string(),
                    latency_ms: Some(260),
                    route_score: Some(260),
                    reachable: true,
                    ..Default::default()
                },
            );
            m.insert(
                "pub-us-fast".to_string(),
                VpnServerMetrics {
                    country_code: "US".to_string(),
                    latency_ms: Some(50),
                    route_score: Some(50),
                    reachable: true,
                    ..Default::default()
                },
            );
            m.insert(
                "pub-sg-fast".to_string(),
                VpnServerMetrics {
                    country_code: "SG".to_string(),
                    latency_ms: Some(10),
                    route_score: Some(10),
                    reachable: true,
                    ..Default::default()
                },
            );
        }
        optimize_route_internal_inner(&rt, false, None, false);
        assert_eq!(rt.config.read().unwrap().active_server_id, "pub-us-fast");

        // Even if pub-us-fast is removed and pub-us-slow becomes unreachable, optimizer must stay in US.
        {
            let mut w_arc = rt.config.write().unwrap();
            let w = Arc::make_mut(&mut w_arc);
            w.servers.retain(|s| s.id != "pub-us-fast");
            w.active_server_id = "pub-us-slow".to_string();
        }
        if let Some(m) = rt.server_metrics.write().unwrap().get_mut("pub-us-slow") {
            m.reachable = false;
        }
        optimize_route_internal_inner(&rt, false, None, false);
        assert_eq!(rt.config.read().unwrap().active_server_id, "pub-us-slow");
    }

    #[test]
    fn transient_http_503_retries_and_succeeds_without_tripping_kill_switch() {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let attempts_srv = Arc::clone(&attempts);
        std::thread::spawn(move || {
            for stream in proxy_listener.incoming().flatten() {
                let attempts_inner = Arc::clone(&attempts_srv);
                std::thread::spawn(move || {
                    let mut s = stream;
                    let mut buf = [0u8; 512];
                    let r = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..r]);
                    if req.starts_with("CONNECT example.com:443") {
                        let n = attempts_inner.fetch_add(1, Ordering::AcqRel);
                        if n == 0 {
                            let _ = s.write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        } else {
                            let _ = s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                            let _ = s.write_all(b"RETRY-OK");
                        }
                    } else {
                        let _ = s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                    }
                });
            }
        });

        let mut cfg = VpnConfig {
            enabled: true,
            active_server_id: "pub-hk-503".to_string(),
            kill_switch: true,
            auto_optimize_route: false,
            ..VpnConfig::default()
        };
        cfg.servers.push(VpnServer {
            id: "pub-hk-503".to_string(),
            name: "Hong Kong â€” 503".to_string(),
            country: "HK".to_string(),
            protocol: VpnProtocol::Http,
            host: "127.0.0.1".to_string(),
            port: proxy_port,
            username: None,
            password: None,
            builtin: false,
        });
        let proxy = VpnProxyServer::start_unauth_for_test(cfg.clone()).unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .unwrap();
        let mut head = [0u8; 64];
        let n = client.read(&mut head).unwrap();
        let reply = String::from_utf8_lossy(&head[..n]);
        assert!(reply.starts_with("HTTP/1.1 200 Connection Established"));
        assert!(reply.contains("RETRY-OK") || {
            let mut rest = [0u8; 16];
            let m = client.read(&mut rest).unwrap_or(0);
            String::from_utf8_lossy(&rest[..m]).contains("RETRY-OK")
        });
        assert_eq!(attempts.load(Ordering::Acquire), 2);
        assert_eq!(proxy.snapshot().last_error, None);
    }

    #[test]
    fn established_proxy_ignores_isolated_transient_503_and_clears_error_on_recovery() {
        let rt = Arc::new(VpnRuntime::new(VpnConfig::default()));
        let notifications = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let notif_cb = Arc::clone(&notifications);
        if let Ok(mut guard) = rt.on_state_change.write() {
            *guard = Some(Arc::new(move || {
                notif_cb.fetch_add(1, Ordering::AcqRel);
            }));
        }

        // Establish healthy state.
        rt.record_upstream_success();
        assert_eq!(*rt.last_error.lock().unwrap(), None);

        // 1st and 2nd transient 503s must not trip the red Kill Switch banner.
        assert!(!rt.record_upstream_kill_switch_failure(
            "HTTP proxy rejected CONNECT (status 503)".to_string()
        ));
        assert_eq!(*rt.last_error.lock().unwrap(), None);

        assert!(!rt.record_upstream_kill_switch_failure(
            "HTTP proxy rejected CONNECT (status 503)".to_string()
        ));
        assert_eq!(*rt.last_error.lock().unwrap(), None);

        // 3rd consecutive transient failure trips the banner and notifies UI.
        assert!(rt.record_upstream_kill_switch_failure(
            "HTTP proxy rejected CONNECT (status 503)".to_string()
        ));
        assert_eq!(
            rt.last_error.lock().unwrap().as_deref(),
            Some("HTTP proxy rejected CONNECT (status 503)")
        );
        let notifs_after_trip = notifications.load(Ordering::Acquire);
        assert!(notifs_after_trip >= 1);

        // Subsequent success clears last_error and notifies UI immediately.
        rt.record_upstream_success();
        assert_eq!(*rt.last_error.lock().unwrap(), None);
        assert!(notifications.load(Ordering::Acquire) > notifs_after_trip);
    }

    #[test]
    fn doh_wire_codec_rejects_header_pointers_and_oversized_names() {
        let mut hdr_ptr_pkt = vec![0u8; 14];
        hdr_ptr_pkt[0..2].copy_from_slice(&1u16.to_be_bytes());
        hdr_ptr_pkt[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        hdr_ptr_pkt[4..6].copy_from_slice(&1u16.to_be_bytes());
        hdr_ptr_pkt[12] = 0xC0;
        hdr_ptr_pkt[13] = 0x00;
        assert!(skip_dns_name(&hdr_ptr_pkt, 12).is_err());

        let mut long_name = vec![0u8; 12];
        long_name[0..2].copy_from_slice(&1u16.to_be_bytes());
        long_name[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        long_name[4..6].copy_from_slice(&1u16.to_be_bytes());
        for _ in 0..5 {
            long_name.push(60);
            long_name.extend_from_slice(&[b'a'; 60]);
        }
        long_name.push(0);
        assert!(skip_dns_name(&long_name, 12)
            .unwrap_err()
            .contains("255 wire bytes"));

        // Unspecified IP (0.0.0.0) returned by DoH must be filtered out
        let (doh_port, _) = spawn_mock_doh_server(Ipv4Addr::UNSPECIFIED);
        let resolver = DohResolver::default();
        let custom = format!("http://127.0.0.1:{doh_port}/dns-query");
        assert!(resolver
            .resolve("blocked.test", DohProvider::Custom, Some(&custom))
            .is_err());
    }

    #[test]
    fn parse_public_region_proxies_filters_private_metadata_and_invalid_hosts() {
        let payload = r#"{
            "proxies": [
                {"ip":"169.254.169.254","port":80,"protocol":"http","alive":true,"ip_data":{"countryCode":"US","city":"Meta"}},
                {"ip":"10.0.0.1","port":1080,"protocol":"socks5","alive":true,"ip_data":{"countryCode":"US","city":"Priv10"}},
                {"ip":"192.168.1.1","port":1080,"protocol":"socks5","alive":true,"ip_data":{"countryCode":"US","city":"Priv192"}},
                {"ip":"100.64.0.1","port":1080,"protocol":"socks5","alive":true,"ip_data":{"countryCode":"US","city":"CGNAT"}},
                {"ip":"0.0.0.0","port":1080,"protocol":"socks5","alive":true,"ip_data":{"countryCode":"US","city":"Zero"}},
                {"ip":"fe80::1","port":1080,"protocol":"socks5","alive":true,"ip_data":{"countryCode":"US","city":"LinkLocal"}},
                {"ip":"fc00::1","port":1080,"protocol":"socks5","alive":true,"ip_data":{"countryCode":"US","city":"ULA"}},
                {"ip":"bad host","port":1080,"protocol":"socks5","alive":true,"ip_data":{"countryCode":"US","city":"BadSpace"}},
                {"ip":"foo@198.51.100.9","port":1080,"protocol":"socks5","alive":true,"ip_data":{"countryCode":"US","city":"At"}},
                {"ip":"198.51.100.55","port":1080,"protocol":"socks5","alive":true,"ip_data":{"countryCode":"SG","city":"Sing\r\napore"}}
            ]
        }"#;
        let parsed = parse_public_region_proxies(payload, 10, 50);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].host, "198.51.100.55");
        assert_eq!(parsed[0].city, "Singapore");
    }

    #[test]
    fn http_proxy_rejects_userinfo_duplicate_host_and_authority_mismatch() {
        assert_eq!(parse_authority("good.com@evil.com:80", 80), None);
        assert_eq!(parse_authority("evil.com\\path:80", 80), None);
        assert_eq!(
            parse_http_target("https://evil.com/x", "GET https://evil.com/x HTTP/1.1\r\nHost: allowed.test\r\n\r\n"),
            None
        );
        assert_eq!(
            parse_http_target("/", "GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n"),
            None
        );
        assert_eq!(
            parse_http_target(
                "http://allowed.test/p",
                "GET http://allowed.test/p HTTP/1.1\r\nHost: ads.test\r\n\r\n"
            ),
            None
        );

        let (origin_port, origin_seen) = spawn_http_origin(b"OK");
        let proxy = VpnProxyServer::start_unauth_for_test(VpnConfig::default()).unwrap();
        let bad_reqs = [
            format!("GET http://allowed.test@{}:{origin_port}/ HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n", "127.0.0.1"),
            format!("GET http://127.0.0.1:{origin_port}/ HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nHost: evil.test\r\n\r\n"),
            format!("GET http://127.0.0.1:{origin_port}/ HTTP/1.1\r\nHost: evil.test:{origin_port}\r\n\r\n"),
            format!("GET https://127.0.0.1:{origin_port}/ HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"),
        ];
        for req in &bad_reqs {
            let mut c = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            c.write_all(req.as_bytes()).unwrap();
            let resp = read_http_response_msg(&mut c);
            assert!(
                String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 400 Bad Request"),
                "expected 400 for {req:?}, got {}",
                String::from_utf8_lossy(&resp)
            );
        }
        assert!(origin_seen.lock().unwrap().is_empty());
    }

    #[test]
    fn http_upgrade_non_101_does_not_open_raw_tunnel_bypass() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_port = listener.local_addr().unwrap().port();
        let requests_seen = Arc::new(AtomicUsize::new(0));
        let req_c = Arc::clone(&requests_seen);
        std::thread::spawn(move || {
            for incoming in listener.incoming().flatten() {
                let req_i = Arc::clone(&req_c);
                std::thread::spawn(move || {
                    let mut s = incoming;
                    let mut buf = Vec::new();
                    while let Some(head) = read_http_head_buffered(&mut s, &mut buf) {
                        req_i.fetch_add(1, Ordering::Relaxed);
                        let head_s = String::from_utf8_lossy(&head);
                        if head_s.contains(" /ws-ok ") {
                            let _ = s.write_all(
                                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                            );
                            let mut ping = [0u8; 4];
                            if s.read_exact(&mut ping).is_ok() {
                                let _ = s.write_all(&ping);
                            }
                            break;
                        } else {
                            let _ = s.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nNO",
                            );
                        }
                    }
                });
            }
        });

        let proxy = VpnProxyServer::start_unauth_for_test(VpnConfig::default()).unwrap();

        // 1) Upgrade rejected with 200 OK must close and NOT allow raw keep-alive tunnel smuggling
        let mut c1 = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c1.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req1 = format!(
            "GET http://127.0.0.1:{origin_port}/not-ws HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
        );
        c1.write_all(req1.as_bytes()).unwrap();
        let mut raw = Vec::new();
        c1.read_to_end(&mut raw).unwrap();
        let raw_s = String::from_utf8_lossy(&raw);
        assert!(raw_s.contains("200 OK") && raw_s.ends_with("NO"), "got: {raw_s}");
        // Attempting to write a smuggled second request on c1 must fail or not reach origin
        let _ = c1.write_all(b"GET /smuggled HTTP/1.1\r\nHost: ads.test\r\n\r\n");
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(requests_seen.load(Ordering::Relaxed), 1);

        // 2) Valid 101 Switching Protocols must relay bidirectionally
        let mut c2 = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req2 = format!(
            "GET http://127.0.0.1:{origin_port}/ws-ok HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
        );
        c2.write_all(req2.as_bytes()).unwrap();
        let mut buf = [0u8; 256];
        let n = c2.read(&mut buf).unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 101 Switching Protocols"));
        c2.write_all(b"PING").unwrap();
        let mut pong = [0u8; 4];
        c2.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"PING");
    }

    #[test]
    fn is_host_bypassed_normalizes_ipv4_mapped_ipv6_and_sub_localhost_avoids_doh() {
        let patterns = vec!["127.0.0.1".to_string(), "10.0.0.0/8".to_string()];
        assert!(is_host_bypassed("[::ffff:127.0.0.1]", &patterns));
        assert!(is_host_bypassed("::ffff:10.1.2.3", &patterns));
        assert!(!is_host_bypassed("::ffff:192.168.1.1", &patterns));

        let (origin_port, _) = spawn_http_origin(b"SUB_LOCAL_OK");
        let (doh_port, doh_hits) = spawn_mock_doh_server(Ipv4Addr::new(127, 0, 0, 1));
        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            doh_provider: DohProvider::Custom,
            doh_custom_url: Some(format!("http://127.0.0.1:{doh_port}/dns-query")),
            active_server_id: "direct-doh".to_string(),
            ..Default::default()
        };
        let proxy = VpnProxyServer::start_unauth_for_test(cfg).unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req = format!(
            "GET http://app.localhost:{origin_port}/hi HTTP/1.1\r\nHost: app.localhost:{origin_port}\r\nConnection: close\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).unwrap();
        assert!(String::from_utf8_lossy(&resp).contains("SUB_LOCAL_OK"));
        assert_eq!(doh_hits.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn chunked_trailers_over_limit_and_empty_schannel_host_rejected() {
        use std::io::Cursor;
        let mut raw = b"0\r\n".to_vec();
        for i in 0..2000 {
            raw.extend_from_slice(format!("X-Trailer-{i}: {}\r\n", "a".repeat(40)).as_bytes());
        }
        raw.extend_from_slice(b"\r\n");
        let mut src = Cursor::new(raw);
        let mut src_buf = Vec::new();
        let mut dst = Vec::new();
        let counter = AtomicU64::new(0);
        assert!(relay_chunked_body(&mut src, &mut src_buf, &mut dst, &counter).is_err());

        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let s = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        assert!(SchannelStream::connect(s, "   ").is_err());
    }

    #[test]
    fn optimize_route_switches_custom_servers_across_countries() {
        let (de_slow_port, _) = spawn_mock_socks5(None, 220);
        let (sg_fast_port, _) = spawn_mock_socks5(None, 0);

        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            auto_optimize_route: true,
            active_server_id: "custom-de".to_string(),
            servers: vec![
                VpnServer {
                    id: "custom-de".to_string(),
                    name: "Custom DE".to_string(),
                    country: "DE".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: de_slow_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
                VpnServer {
                    id: "custom-sg".to_string(),
                    name: "Custom SG".to_string(),
                    country: "SG".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: sg_fast_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
            ],
            ..Default::default()
        };
        let proxy = VpnProxyServer::start_unauth_for_test(cfg).unwrap();
        proxy.wait_for_startup_optimize();
        assert_eq!(proxy.snapshot().active_server_id, "custom-sg");
    }

    #[test]
    fn discovery_and_probing_handle_unbracketed_ipv6_and_reject_reserved_ranges() {
        let payload = r#"{
            "proxies": [
                {"ip":"0.1.2.3","port":1080,"protocol":"socks5","alive":true,"ip_data":{"countryCode":"US","city":"ThisNet"}},
                {"ip":"::127.0.0.1","port":1080,"protocol":"socks5","alive":true,"ip_data":{"countryCode":"US","city":"V4Compat"}},
                {"ip":"::ffff:0:127.0.0.1","port":1080,"protocol":"socks5","alive":true,"ip_data":{"countryCode":"US","city":"V4Trans"}},
                {"ip":"64:ff9b:1::1","port":1080,"protocol":"socks5","alive":true,"ip_data":{"countryCode":"US","city":"Nat64"}},
                {"ip":"2002:7f00:1::1","port":1080,"protocol":"socks5","alive":true,"ip_data":{"countryCode":"US","city":"SixToFourLoop"}},
                {"ip":"2002:0a00:1::1","port":1080,"protocol":"socks5","alive":true,"ip_data":{"countryCode":"US","city":"SixToFourPriv"}},
                {"ip":"[2001:4860:4860::8888]","port":1080,"protocol":"socks5","alive":true,"ip_data":{"countryCode":"US","city":"PublicV6"}}
            ]
        }"#;
        let parsed = parse_public_region_proxies(payload, 10, 50);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].host, "2001:4860:4860::8888");

        // Unbracketed IPv6 local SOCKS5 probing must parse SocketAddr cleanly
        if let Ok(l6) = TcpListener::bind("[::1]:0") {
            let p6 = l6.local_addr().unwrap().port();
            std::thread::spawn(move || {
                for incoming in l6.incoming().flatten() {
                    std::thread::spawn(move || {
                        let mut s = incoming;
                        let mut hdr = [0u8; 3];
                        if s.read_exact(&mut hdr).is_ok() && hdr[0] == 0x05 {
                            let _ = s.write_all(&[0x05, 0x00]);
                            let mut req = [0u8; 16];
                            if s.read(&mut req).is_ok() {
                                let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);
                            }
                        }
                    });
                }
            });
            let cand = DiscoveryCandidate {
                id: "v6-local".to_string(),
                name: "V6".to_string(),
                country: "US".to_string(),
                country_code: "US".to_string(),
                city: "Local".to_string(),
                protocol: VpnProtocol::Socks5,
                host: "::1".to_string(),
                port: p6,
                secure_core_entry: false,
            };
            assert!(probe_discovery_candidate(&cand));
            assert!(probe_remote_tunnel_candidate(&cand).is_some());
        }
    }

    #[test]
    fn is_host_bypassed_handles_ipv4_mapped_cidr_and_bracketed_ipv6_trailing_dot() {
        let patterns = vec!["::1".to_string(), "::ffff:127.0.0.0/104".to_string()];
        assert!(is_host_bypassed("[::1].", &patterns));
        assert!(is_host_bypassed("127.0.0.1", &patterns));
        assert!(is_host_bypassed("127.0.0.42", &patterns));
        assert!(is_host_bypassed("[::ffff:127.0.0.99].", &patterns));
        assert!(!is_host_bypassed("128.0.0.1", &patterns));
    }

    #[test]
    fn http_forwarding_does_not_record_success_on_premature_eof_and_sends_503() {
        let eof_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let eof_port = eof_listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for incoming in eof_listener.incoming().flatten() {
                drop(incoming);
            }
        });

        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            auto_optimize_route: false,
            active_server_id: "eof-http".to_string(),
            servers: vec![VpnServer {
                id: "eof-http".to_string(),
                name: "EOF HTTP".to_string(),
                country: "DE".to_string(),
                protocol: VpnProtocol::Http,
                host: "127.0.0.1".to_string(),
                port: eof_port,
                username: None,
                password: None,
                builtin: false,
            }],
            ..Default::default()
        };
        let proxy = VpnProxyServer::start_unauth_for_test(cfg).unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        c.write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .unwrap();
        let resp = read_http_response_msg(&mut c);
        assert!(
            String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 503 Service Unavailable"),
            "expected 503 on premature HTTP proxy EOF, got: {}",
            String::from_utf8_lossy(&resp)
        );
        assert_eq!(proxy.runtime.last_success_ms.load(Ordering::Acquire), 0);
        let snap = proxy.snapshot();
        assert!(snap.blocked_conns >= 1);
        assert!(snap.last_error.is_some());
    }

    #[test]
    fn skip_dns_name_counts_root_zero_label_and_options_star_forwarded() {
        // 4 labels of 63 bytes each = 4 * (1 + 63) = 256 -> Wait: 4 * 64 = 256 > 255.
        // Build exact 255 bytes before root 0x00: 3*(1+63) + (1+62) = 192 + 63 = 255, plus 0x00 = 256!
        let mut pkt = vec![0u8; 12];
        for _ in 0..3 {
            pkt.push(63);
            pkt.extend_from_slice(&[b'a'; 63]);
        }
        pkt.push(62);
        pkt.extend_from_slice(&[b'b'; 62]);
        pkt.push(0); // 256th wire byte!
        assert!(skip_dns_name(&pkt, 12)
            .unwrap_err()
            .contains("255 wire bytes"));

        // OPTIONS * over HTTP forwarding proxy must preserve "*" rather than "http://host*"
        let (http_port, _, seen) = spawn_delayed_http_proxy(0);
        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            auto_optimize_route: false,
            active_server_id: "hp".to_string(),
            servers: vec![VpnServer {
                id: "hp".to_string(),
                name: "HP".to_string(),
                country: "US".to_string(),
                protocol: VpnProtocol::Http,
                host: "127.0.0.1".to_string(),
                port: http_port,
                username: None,
                password: None,
                builtin: false,
            }],
            ..Default::default()
        };
        let proxy = VpnProxyServer::start_unauth_for_test(cfg).unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        c.write_all(b"OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .unwrap();
        let mut buf = [0u8; 64];
        let _ = c.read(&mut buf);
        assert!(seen.lock().unwrap().iter().any(|m| m == "OPTIONS"));
    }

    #[test]
    fn startup_auto_optimize_finishes_before_5s_gate_with_blackholed_remote_server() {
        let (live_port, _) = spawn_mock_socks5(None, 0);
        // Local loopback blackhole: accepts TCP connections and stalls without responding.
        let blackhole_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        blackhole_listener.set_nonblocking(true).unwrap();
        let blackhole_port = blackhole_listener.local_addr().unwrap().port();
        let stop_bh = Arc::new(AtomicBool::new(false));
        let stop_bh_thr = Arc::clone(&stop_bh);
        let bh_handle = std::thread::spawn(move || {
            let mut held = Vec::new();
            while !stop_bh_thr.load(Ordering::Relaxed) && held.len() < 16 {
                match blackhole_listener.accept() {
                    Ok((stream, _)) => held.push(stream),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            auto_optimize_route: true,
            active_server_id: "blackhole-remote".to_string(),
            servers: vec![
                VpnServer {
                    id: "blackhole-remote".to_string(),
                    name: "Blackhole Remote".to_string(),
                    country: "DE".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: blackhole_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
                VpnServer {
                    id: "live-local".to_string(),
                    name: "Live Local".to_string(),
                    country: "SG".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: live_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
            ],
            ..Default::default()
        };
        let start = Instant::now();
        let proxy = VpnProxyServer::start_unauth_for_test(cfg).unwrap();
        proxy.wait_for_startup_optimize();
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(3500),
            "startup optimize took {elapsed:?}, expected well below 5s gate"
        );
        assert_eq!(proxy.snapshot().active_server_id, "live-local");
        stop_bh.store(true, Ordering::Relaxed);
        let _ = bh_handle.join();
    }

    #[test]
    fn vpn_runtime_config_arc_reuses_allocation_until_mutated() {
        let rt = VpnRuntime::new(VpnConfig::default());
        let a = rt.config_arc();
        let b = rt.config_arc();
        assert!(Arc::ptr_eq(&a, &b));
    }

    #[test]
    fn discovery_rejects_well_known_nat64_prefix() {
        for bad in [
            "64:ff9b::127.0.0.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b::8.8.8.8",
        ] {
            assert!(
                !discovery::is_valid_public_proxy_host(bad),
                "expected NAT64 host {bad} to be rejected"
            );
        }
        let payload = r#"{
            "proxies": [
                {"ip":"64:ff9b::127.0.0.1","port":1080,"protocol":"socks5","alive":true,"ip_data":{"countryCode":"US","city":"Nat64Loop"}},
                {"ip":"64:ff9b::10.0.0.1","port":1080,"protocol":"socks5","alive":true,"ip_data":{"countryCode":"US","city":"Nat64Priv"}},
                {"ip":"64:ff9b::169.254.169.254","port":1080,"protocol":"socks5","alive":true,"ip_data":{"countryCode":"US","city":"Nat64Meta"}}
            ]
        }"#;
        assert!(parse_public_region_proxies(payload, 10, 50).is_empty());
    }

    #[test]
    fn ipv6_trailing_dot_and_ipv4_compatible_normalization() {
        assert!(is_loopback_host("[::1]."));
        assert!(is_loopback_host("::127.0.0.1"));
        assert!(is_loopback_host("[::127.0.0.1]."));
        assert!(!is_loopback_host("::"));
        assert!(!is_loopback_host("::10.0.0.1"));

        assert!(is_host_bypassed("::127.0.0.1", &["127.0.0.1".to_string()]));
        assert!(is_host_bypassed("::127.0.0.1", &["127.0.0.0/8".to_string()]));
        assert!(is_host_bypassed(
            "[::127.0.0.42].",
            &["::127.0.0.0/104".to_string()]
        ));
        assert!(is_host_bypassed("[::1].", &["::1".to_string()]));

        assert_eq!(
            parse_authority("[::1].:443", 443),
            Some(("::1".to_string(), 443))
        );
        assert_eq!(
            parse_authority("[::1].", 443),
            Some(("::1".to_string(), 443))
        );
        assert_eq!(parse_authority("[::1]..:443", 443), None);
    }

    #[test]
    fn http_framing_rejects_http09_and_duplicate_chunked_and_unexpected_101_closes_and_schannel_rejects_ctrl() {
        assert!(!has_chunked_transfer_encoding(
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked, chunked\r\n\r\n"
        ));
        assert!(parse_request_body_framing(
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked, chunked\r\n\r\n"
        )
        .is_err());
        assert!(parse_response_body_framing(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n",
            "GET",
            200,
        )
        .is_err());

        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let s1 = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        assert!(SchannelStream::connect(s1, "example.com\0evil.com").is_err());
        let s2 = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        assert!(SchannelStream::connect(s2, "example.com\r\n").is_err());
        let s3 = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        assert!(SchannelStream::connect(s3, "example.com\revil.com").is_err());

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_port = listener.local_addr().unwrap().port();
        let origin_hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&origin_hits);
        std::thread::spawn(move || {
            for incoming in listener.incoming().flatten() {
                let hits_i = Arc::clone(&hits_c);
                std::thread::spawn(move || {
                    let mut s = incoming;
                    let mut buf = Vec::new();
                    while let Some(head) = read_http_head_buffered(&mut s, &mut buf) {
                        hits_i.fetch_add(1, Ordering::Relaxed);
                        let head_s = String::from_utf8_lossy(&head);
                        if head_s.contains(" /unexpected-101 ") {
                            let _ = s.write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n");
                        } else {
                            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
                        }
                    }
                });
            }
        });

        let proxy = VpnProxyServer::start_unauth_for_test(VpnConfig::default()).unwrap();

        // 1) 2-token HTTP/0.9-style request missing version -> 400 Bad Request
        let mut c09 = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c09.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req09 = format!("GET http://127.0.0.1:{origin_port}/a\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n");
        c09.write_all(req09.as_bytes()).unwrap();
        let resp09 = read_http_response_msg(&mut c09);
        assert!(
            String::from_utf8_lossy(&resp09).starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 for HTTP/0.9 request line, got: {}",
            String::from_utf8_lossy(&resp09)
        );

        // 2) Duplicate chunked TE -> 400 Bad Request
        let mut cdup = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        cdup.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let reqdup = format!(
            "POST http://127.0.0.1:{origin_port}/a HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n"
        );
        cdup.write_all(reqdup.as_bytes()).unwrap();
        let respdup = read_http_response_msg(&mut cdup);
        assert!(
            String::from_utf8_lossy(&respdup).starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 for duplicate chunked TE, got: {}",
            String::from_utf8_lossy(&respdup)
        );
        assert_eq!(origin_hits.load(Ordering::Relaxed), 0);

        // 3) Unexpected 101 Switching Protocols on non-Upgrade request must close connection
        let mut c101 = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c101.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req101 = format!(
            "GET http://127.0.0.1:{origin_port}/unexpected-101 HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
        );
        c101.write_all(req101.as_bytes()).unwrap();
        let mut resp101 = Vec::new();
        c101.read_to_end(&mut resp101).unwrap();
        let resp101_s = String::from_utf8_lossy(&resp101);
        assert!(resp101_s.starts_with("HTTP/1.1 101 Switching Protocols"));
        assert!(
            resp101_s.contains("Connection: close\r\n") && !resp101_s.contains("Connection: keep-alive"),
            "unexpected 101 must force Connection: close, got: {resp101_s}"
        );
        assert_eq!(origin_hits.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn normalize_clears_dangling_entry_server_id() {
        let mut cfg = VpnConfig {
            entry_server_id: Some("nonexistent-server".to_string()),
            ..Default::default()
        };
        cfg.normalize();
        assert_eq!(cfg.entry_server_id, None);

        let mut valid_cfg = VpnConfig {
            entry_server_id: Some("tor-local".to_string()),
            ..Default::default()
        };
        valid_cfg.normalize();
        assert_eq!(valid_cfg.entry_server_id.as_deref(), Some("tor-local"));
    }

    #[test]
    fn bypassed_and_dot_local_hosts_use_system_dns() {
        let cfg = VpnConfig {
            enabled: true,
            doh_provider: DohProvider::Cloudflare,
            ..Default::default()
        };
        assert_eq!(
            effective_direct_doh_provider(&cfg, true),
            DohProvider::System
        );
        assert_eq!(
            effective_direct_doh_provider(&cfg, false),
            DohProvider::Cloudflare
        );
        let custom_cfg = VpnConfig {
            enabled: true,
            doh_provider: DohProvider::Custom,
            ..Default::default()
        };
        assert_eq!(
            effective_direct_doh_provider(&custom_cfg, true),
            DohProvider::Custom
        );
        assert!(!should_use_system_dns_for_host(
            "printer.local",
            DohProvider::Cloudflare,
            false,
        ));
        assert!(should_use_system_dns_for_host(
            "printer.local",
            DohProvider::Cloudflare,
            true,
        ));
        assert!(should_use_system_dns_for_host(
            "MyNas.LOCAL",
            DohProvider::Google,
            true,
        ));
        assert!(!should_use_system_dns_for_host(
            "example.com",
            DohProvider::Cloudflare,
            false,
        ));
    }

    #[test]
    fn loopback_http_connect_probe_rejects_non_2xx_local_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let server = VpnServer {
            id: "test-local".to_string(),
            name: "Test".to_string(),
            country: "US".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: VpnProtocol::Http,
            username: None,
            password: None,
            builtin: false,
        };
        let outcome = probe_http_connect_over(Box::new(stream), &server, port, true);
        assert!(matches!(outcome, ProbeOutcome::Failed));
    }

    #[test]
    fn schannel_handshake_flush_drains_partial_writes_and_wouldblock() {
        struct ShortWriteStream {
            inner: TcpStream,
            calls: usize,
        }
        impl Read for ShortWriteStream {
            fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
                self.inner.read(buf)
            }
        }
        impl Write for ShortWriteStream {
            fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
                self.calls += 1;
                if self.calls % 2 == 1 {
                    return Err(Error::new(ErrorKind::WouldBlock, "simulated EWOULDBLOCK"));
                }
                let n = buf.len().min(3);
                self.inner.write(&buf[..n])
            }
            fn flush(&mut self) -> IoResult<()> {
                self.inner.flush()
            }
        }
        impl TunnelStream for ShortWriteStream {
            fn raw_socket(&self) -> u64 {
                self.inner.raw_socket()
            }
            fn set_nonblocking(&self, nb: bool) -> IoResult<()> {
                self.inner.set_nonblocking(nb)
            }
            fn set_io_timeouts(&self, t: Option<Duration>) -> IoResult<()> {
                self.inner.set_io_timeouts(t)
            }
            fn has_buffered_read(&self) -> bool {
                false
            }
            fn has_pending_write(&self) -> bool {
                false
            }
            fn shutdown_write(&mut self) -> IoResult<()> {
                self.inner.shutdown_write()
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let _ = server.set_read_timeout(Some(Duration::from_secs(2)));

        let mut tls = SchannelStream {
            inner: ShortWriteStream {
                inner: client,
                calls: 0,
            },
            cred: SecHandle::default(),
            ctx: SecHandle::default(),
            has_ctx: false,
            sizes: SecPkgContext_StreamSizes::default(),
            target_w: to_wide_null("localhost"),
            enc_in: Vec::new(),
            dec_in: Vec::new(),
            dec_pos: 0,
            enc_out: b"QUEUED_DATA".to_vec(),
            enc_out_pos: 0,
            eof: false,
        };
        let deadline = Instant::now() + Duration::from_secs(3);
        tls.flush_enc_out_for_handshake(true, deadline).unwrap();
        assert!(tls.enc_out.is_empty());
        assert_eq!(tls.enc_out_pos, 0);
        tls.write_all_for_handshake(b"+TOKEN", true, deadline)
            .unwrap();
        drop(tls);

        let mut got = Vec::new();
        server.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"QUEUED_DATA+TOKEN");
    }

    #[test]
    fn parse_server_import_percent_decodes_credentials_and_fragment() {
        let imported = parse_server_import(
            "socks5://user%40mail.com:p%3Ass%2F1+ok@1.2.3.4:1080#US|New%20York|My%20VPN",
        )
        .expect("import should succeed");
        assert_eq!(imported.len(), 1);
        let (srv, meta) = &imported[0];
        assert_eq!(srv.username.as_deref(), Some("user@mail.com"));
        assert_eq!(srv.password.as_deref(), Some("p:ss/1+ok"));
        assert_eq!(srv.name, "My VPN");
        assert_eq!(meta.country_code, "US");
        assert_eq!(meta.city, "New York");
    }

    #[test]
    fn normalize_prunes_orphaned_server_meta_and_kill_switch_blocks_after_connect_or_multihop() {
        let mut cfg = VpnConfig::default();
        cfg.server_meta
            .insert("deleted-pub-node".to_string(), VpnServerMeta::default());
        cfg.normalize();
        assert!(!cfg.server_meta.contains_key("deleted-pub-node"));

        cfg.enabled = true;
        cfg.kill_switch = true;
        cfg.active_server_id = "proton-local".to_string();
        cfg.normalize();

        let rt = VpnRuntime::new(cfg.clone());
        // Kill switch is ALWAYS honored unconditionally, even on fresh unconfigured builtin presets
        assert!(should_hard_block_kill_switch(&cfg, &rt));

        let mut ks_off = cfg.clone();
        ks_off.kill_switch = false;
        assert!(!should_hard_block_kill_switch(&ks_off, &rt));

        // Multi-hop also honors kill switch
        let mut mh_cfg = cfg.clone();
        mh_cfg.multihop_enabled = true;
        assert!(should_hard_block_kill_switch(&mh_cfg, &rt));

        // Once the local daemon succeeded at least once, switching presets while enabled keeps hard-blocking
        rt.record_upstream_success();
        assert!(should_hard_block_kill_switch(&cfg, &rt));
        rt.last_success_ms.store(0, Ordering::Release);
        assert!(should_hard_block_kill_switch(&cfg, &rt));
    }

    #[test]
    fn test_doh_url_https_and_metadata_ip_block() {
        assert!(!is_valid_doh_url("http://dns.example/dns-query"));
        assert!(is_valid_doh_url("https://dns.example/dns-query"));
        assert!(is_valid_doh_url("https://1.1.1.1/dns-query"));
        assert!(is_valid_doh_url("http://127.0.0.1:8053/dns-query"));
        assert!(!is_valid_doh_url("https://127.0.0.1/dns-query"));
        assert!(!is_valid_doh_url("https://localhost/dns-query"));
        assert!(!is_valid_doh_url("https://10.0.0.1/dns-query"));
        assert!(!is_valid_doh_url("https://169.254.169.254/dns-query"));
        assert!(!is_valid_doh_url("https://[::ffff:169.254.169.254]/dns-query"));
        assert!(!is_valid_doh_url("https://[::1]/dns-query"));
        assert!(is_link_local_metadata_host("169.254.169.254"));
        assert!(is_link_local_metadata_host("169.254.169.254."));
        assert!(is_link_local_metadata_host("::ffff:169.254.169.254"));
        assert!(is_link_local_metadata_host("[::169.254.169.254]"));
        assert!(is_link_local_metadata_host("[::ffff:0:169.254.169.254]"));
        assert!(is_link_local_metadata_host("[64:ff9b::169.254.169.254]"));
        assert!(is_link_local_metadata_host("[fe80::1%eth0]"));
        assert!(is_link_local_metadata_host("[fd00:ec2::254]"));
        assert!(!is_link_local_metadata_host("1.1.1.1"));
        assert!(!is_link_local_metadata_host("127.0.0.1"));

        // AdGuard wire round-trip
        assert_eq!(DohProvider::from_wire("adguard"), DohProvider::AdGuard);
        assert_eq!(DohProvider::from_wire("ad_guard"), DohProvider::AdGuard);
        let serialized = serde_json::to_string(&DohProvider::AdGuard).unwrap();
        assert_eq!(
            DohProvider::from_wire(serialized.trim_matches('"')),
            DohProvider::AdGuard
        );

        // Auto HTTPS must treat TLS handshake failures as definitive (never downgrade to plaintext)
        assert!(is_definitive_protocol_rejection(
            VpnProtocol::Https,
            "SChannel TLS handshake failed (HRESULT 0x80090325)"
        ));

        // Self-loop and link-local metadata IP blocked at resolved SocketAddr check
        let doh = DohResolver::default();
        let meta_err = connect_host_port_with_doh_checked(
            "169.254.169.254.",
            80,
            Duration::from_millis(200),
            DohProvider::System,
            None,
            &doh,
            0,
        )
        .unwrap_err();
        assert_eq!(meta_err.kind(), ErrorKind::PermissionDenied);
        let loop_err = connect_host_port_with_doh_checked(
            "localhost",
            41234,
            Duration::from_millis(200),
            DohProvider::System,
            None,
            &doh,
            41234,
        )
        .unwrap_err();
        assert_eq!(loop_err.kind(), ErrorKind::PermissionDenied);
        let mapped_loop_err = connect_host_port_with_doh_checked(
            "::ffff:127.0.0.1",
            41234,
            Duration::from_millis(200),
            DohProvider::System,
            None,
            &doh,
            41234,
        )
        .unwrap_err();
        assert_eq!(mapped_loop_err.kind(), ErrorKind::PermissionDenied);
        let mapped_meta_err = connect_host_port_with_doh_checked(
            "::ffff:169.254.169.254",
            80,
            Duration::from_millis(200),
            DohProvider::System,
            None,
            &doh,
            0,
        )
        .unwrap_err();
        assert_eq!(mapped_meta_err.kind(), ErrorKind::PermissionDenied);
    }

    #[test]
    fn test_probe_discovery_candidate_auto_and_strict_probes() {
        let spawn_once = |reply: &'static [u8]| -> u16 {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let p = l.local_addr().unwrap().port();
            std::thread::spawn(move || {
                if let Ok((mut s, _)) = l.accept() {
                    let mut buf = [0u8; 256];
                    let _ = s.read(&mut buf);
                    let _ = s.write_all(reply);
                    let _ = s.flush();
                }
            });
            p
        };
        let mk = |port: u16, protocol: VpnProtocol| DiscoveryCandidate {
            id: "t".to_string(),
            name: "t".to_string(),
            country: "US".to_string(),
            country_code: "US".to_string(),
            city: String::new(),
            host: "127.0.0.1".to_string(),
            port,
            protocol,
            secure_core_entry: false,
        };
        // Auto accepts SOCKS5 0x05 0x00
        let s5_ok = spawn_once(&[0x05, 0x00]);
        assert!(probe_discovery_candidate(&mk(s5_ok, VpnProtocol::Auto)));
        // SOCKS5 rejects 0x05 0xFF (no acceptable methods)
        let s5_rej = spawn_once(&[0x05, 0xFF]);
        assert!(!probe_discovery_candidate(&mk(s5_rej, VpnProtocol::Socks5)));
        // HTTP accepts 200 and 407, rejects 403 dev server
        let http_ok = spawn_once(b"HTTP/1.1 200 Connection Established\r\n\r\n");
        assert!(probe_discovery_candidate(&mk(http_ok, VpnProtocol::Http)));
        let http_403 = spawn_once(b"HTTP/1.1 403 Forbidden\r\n\r\n");
        assert!(!probe_discovery_candidate(&mk(http_403, VpnProtocol::Http)));
    }

    #[test]
    fn connect_via_vpn_skips_unreachable_pub_backups_and_marks_failed_backup() {
        let echo_port = spawn_echo_server();
        let (live_port, _) = spawn_mock_socks5(None, 0);
        let dead_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = dead_listener.local_addr().unwrap().port();
        drop(dead_listener);

        let make_srv = |id: &str, port: u16| VpnServer {
            id: id.to_string(),
            name: id.to_string(),
            country: "SG".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port,
            username: None,
            password: None,
            builtin: false,
        };
        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            active_server_id: "pub-primary".to_string(),
            servers: vec![
                make_srv("pub-primary", dead_port),
                make_srv("pub-bad-backup", dead_port),
                make_srv("pub-good-backup", live_port),
                make_srv("pub-unreach-backup", dead_port),
            ],
            ..VpnConfig::default()
        };
        let rt = VpnRuntime::new(cfg.clone());
        {
            let mut m = rt.server_metrics.write().unwrap();
            for (id, reach, lat) in [
                ("pub-primary", false, 50),
                ("pub-bad-backup", true, 10),
                ("pub-good-backup", true, 20),
                ("pub-unreach-backup", false, 5),
            ] {
                m.insert(
                    id.to_string(),
                    VpnServerMetrics {
                        country_code: "SG".to_string(),
                        reachable: reach,
                        loss_pct: if reach { 0 } else { 100 },
                        latency_ms: Some(lat),
                        ..VpnServerMetrics::default()
                    },
                );
            }
        }
        rt.mark_pub_unreachable("pub-primary");
        rt.mark_pub_unreachable("pub-unreach-backup");
        let doh = DohResolver::default();
        let mut stream = connect_via_vpn(&cfg, "127.0.0.1", echo_port, &doh, Some(&rt))
            .expect("should fail over to pub-good-backup");
        stream.write_all(b"ok").unwrap();
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ok");

        let m = rt.server_metrics.read().unwrap();
        assert!(!m.get("pub-bad-backup").unwrap().reachable);
        assert!(m.get("pub-good-backup").unwrap().reachable);
        assert_eq!(rt.config.read().unwrap().active_server_id, "pub-good-backup");
    }

    #[test]
    fn test_head_has_upgrade_requires_connection_token() {
        assert!(head_has_upgrade(
            "GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n\r\n"
        ));
        assert!(!head_has_upgrade(
            "GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: h2c\r\nConnection: keep-alive\r\n\r\n"
        ));
        assert!(!head_has_upgrade(
            "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: upgrade\r\n\r\n"
        ));
    }

    #[test]
    fn test_relay_chunked_body_trims_bws_before_semicolon() {
        let input = b"5 ;ext=1\r\nhello\r\n0 \t;final=yes\r\n\r\n";
        let mut reader = &input[..];
        let mut buf = Vec::new();
        let mut out = Vec::new();
        let counter = AtomicU64::new(0);
        relay_chunked_body(&mut reader, &mut buf, &mut out, &counter)
            .expect("chunked body with BWS before semicolon should succeed");
        assert_eq!(out, input);
        assert_eq!(counter.load(Ordering::Relaxed), input.len() as u64);
    }

    #[test]
    fn test_socks5_auth_rejection_0xff_and_bad_password() {
        use std::net::TcpListener;

        let make_srv = |port: u16, pass: &str| VpnServer {
            id: "test-socks".to_string(),
            name: "Test SOCKS".to_string(),
            country: "SG".to_string(),
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port,
            username: Some("user".to_string()),
            password: Some(pass.to_string()),
            builtin: false,
        };

        // Case 1: server rejects all auth methods with 0x05 0xFF
        let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr1 = l1.local_addr().unwrap();
        let h1 = std::thread::spawn(move || {
            let (mut s, _) = l1.accept().unwrap();
            let mut g = [0u8; 4];
            let _ = s.read(&mut g);
            let _ = s.write_all(&[0x05, 0xFF]);
        });
        let s1 = TcpStream::connect(addr1).unwrap();
        let err1 = match connect_socks5_over(Box::new(s1), &make_srv(addr1.port(), "pass"), "example.com", 443) {
            Ok(_) => panic!("expected auth rejection for 0x05 0xFF"),
            Err(e) => e,
        };
        h1.join().unwrap();
        assert!(
            err1.to_lowercase().contains("auth"),
            "unexpected error for 0xFF: {err1}"
        );

        // Case 2: server picks user/pass (0x02) and rejects credentials (0x01 0x01)
        let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = l2.local_addr().unwrap();
        let h2 = std::thread::spawn(move || {
            let (mut s, _) = l2.accept().unwrap();
            let mut g = [0u8; 4];
            let _ = s.read(&mut g);
            let _ = s.write_all(&[0x05, 0x02]);
            let mut a = [0u8; 64];
            let _ = s.read(&mut a);
            let _ = s.write_all(&[0x01, 0x01]);
        });
        let s2 = TcpStream::connect(addr2).unwrap();
        let err2 = match connect_socks5_over(Box::new(s2), &make_srv(addr2.port(), "wrong"), "example.com", 443) {
            Ok(_) => panic!("expected auth rejection for bad password"),
            Err(e) => e,
        };
        h2.join().unwrap();
        assert!(
            err2.to_lowercase().contains("auth"),
            "unexpected error for bad password: {err2}"
        );
    }

    #[test]
    fn test_localhost_proxy_requires_per_session_basic_auth() {
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_port = target.local_addr().unwrap().port();
        let target_handle = std::thread::spawn(move || {
            if let Ok((mut s, _)) = target.accept() {
                let mut req = [0u8; 2048];
                let n = s.read(&mut req).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req[..n]).into_owned();
                let leaked_auth = req_str.to_ascii_lowercase().contains("proxy-authorization");
                let body = if leaked_auth { "LEAKED" } else { "OK" };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let proxy_a = VpnProxyServer::start(VpnConfig::default()).unwrap();
        let proxy_b = VpnProxyServer::start(VpnConfig::default()).unwrap();
        assert_ne!(proxy_a.proxy_auth_credentials().1, proxy_b.proxy_auth_credentials().1);
        assert_ne!(proxy_a.proxy_auth_realm(), proxy_b.proxy_auth_realm());

        // 1) Unauthenticated CONNECT is rejected with 407 and session realm
        let mut s1 = TcpStream::connect(("127.0.0.1", proxy_a.port())).unwrap();
        s1.write_all(format!("CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n").as_bytes()).unwrap();
        let mut resp1 = String::new();
        let _ = s1.read_to_string(&mut resp1);
        assert!(resp1.starts_with("HTTP/1.1 407 "), "expected 407, got: {resp1}");
        assert!(resp1.contains(proxy_a.proxy_auth_realm()), "missing realm in: {resp1}");

        // 2) Wrong credentials are rejected with 407
        let mut s2 = TcpStream::connect(("127.0.0.1", proxy_a.port())).unwrap();
        s2.write_all(
            format!(
                "GET http://127.0.0.1:{target_port}/test HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nProxy-Authorization: {}\r\n\r\n",
                proxy_b.proxy_auth_header()
            )
            .as_bytes(),
        )
        .unwrap();
        let mut resp2 = String::new();
        let _ = s2.read_to_string(&mut resp2);
        assert!(resp2.starts_with("HTTP/1.1 407 "), "expected 407 for wrong session creds, got: {resp2}");

        // 3) Valid per-session credentials succeed and are stripped before forwarding upstream
        let mut s3 = TcpStream::connect(("127.0.0.1", proxy_a.port())).unwrap();
        s3.write_all(
            format!(
                "GET http://127.0.0.1:{target_port}/test HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nProxy-Authorization: {}\r\nConnection: close\r\n\r\n",
                proxy_a.proxy_auth_header()
            )
            .as_bytes(),
        )
        .unwrap();
        let mut resp3 = String::new();
        let _ = s3.read_to_string(&mut resp3);
        assert!(resp3.contains("HTTP/1.1 200 OK"), "expected 200 OK, got: {resp3}");
        assert!(resp3.ends_with("OK"), "proxy credential leaked or bad body: {resp3}");
        target_handle.join().unwrap();
    }

    #[test]
    fn test_dial_time_dns_rebinding_guard_checks_actual_resolved_ip() {
        // Public hostname resolving to loopback / RFC1918 / IPv4-mapped private IP is blocked at dial time
        assert!(should_block_resolved_ip_for_host(
            "rebind.nip.io",
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            true,
        ));
        assert!(should_block_resolved_ip_for_host(
            "evil.example",
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            true,
        ));
        assert!(should_block_resolved_ip_for_host(
            "evil6.example",
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0001)),
            true,
        ));
        // Public hostname resolving to a public IP is allowed
        assert!(!should_block_resolved_ip_for_host(
            "example.com",
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            true,
        ));
        // Literal local/private hostnames are allowed when dialed directly
        assert!(!should_block_resolved_ip_for_host(
            "localhost",
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            true,
        ));
        assert!(!should_block_resolved_ip_for_host(
            "127.0.0.1",
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            true,
        ));
        // Opting out (block_local_network = false) allows split-horizon LAN DNS
        assert!(!should_block_resolved_ip_for_host(
            "intranet.corp.example",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            false,
        ));

        // End-to-end proxy test: public hostname resolving via DoH to 127.0.0.1 is rejected at dial time
        let (origin_port, origin_hits) = spawn_http_origin(b"SECRET_LOCAL");
        let (doh_port, _) = spawn_mock_doh_server(Ipv4Addr::new(127, 0, 0, 1));
        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            doh_provider: DohProvider::Custom,
            doh_custom_url: Some(format!("http://127.0.0.1:{doh_port}/dns-query")),
            active_server_id: "direct-doh".to_string(),
            ..Default::default()
        };
        let proxy = VpnProxyServer::start(cfg).unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "CONNECT rebind.example:{origin_port} HTTP/1.1\r\nHost: rebind.example:{origin_port}\r\nProxy-Authorization: {}\r\n\r\n",
            proxy.proxy_auth_header()
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = c.read_to_string(&mut resp);
        assert!(
            resp.starts_with("HTTP/1.1 502 ") || resp.starts_with("HTTP/1.1 503 "),
            "expected 502/503 on DNS rebinding, got: {resp}"
        );
        assert_eq!(origin_hits.lock().unwrap().len(), 0, "loopback origin must never be dialed");

        // Allowing an intranet hostname in per-site allowlist permits it to resolve & connect to LAN/loopback
        let mut allowed = std::collections::HashSet::new();
        allowed.insert("rebind.example".to_string());
        proxy.set_allowed_local_network_hosts(allowed);
        let mut c2 = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        c2.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req2 = format!(
            "GET http://rebind.example:{origin_port}/ok HTTP/1.1\r\nHost: rebind.example:{origin_port}\r\nProxy-Authorization: {}\r\nConnection: close\r\n\r\n",
            proxy.proxy_auth_header()
        );
        c2.write_all(req2.as_bytes()).unwrap();
        let mut resp2 = String::new();
        let _ = c2.read_to_string(&mut resp2);
        assert!(resp2.contains("HTTP/1.1 200 OK"), "allowed intranet host should succeed, got: {resp2}");
        assert_eq!(origin_hits.lock().unwrap().len(), 1);
    }

    #[test]
    fn test_multihop_rejects_metadata_ssrf_and_duplicate_endpoint() {
        // Metadata IP import is rejected
        assert!(parse_server_import("socks5://169.254.169.254:1080").is_err());
        assert!(parse_server_import(r#"{"host":"169.254.169.254","port":1080}"#).is_err());

        let doh = DohResolver::default();
        // Multi-hop exit pointing to metadata IP is rejected
        let meta_cfg = VpnConfig {
            enabled: true,
            multihop_enabled: true,
            entry_server_id: Some("entry".to_string()),
            active_server_id: "exit-meta".to_string(),
            servers: vec![
                VpnServer {
                    id: "entry".to_string(),
                    name: "Entry".to_string(),
                    country: "CH".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: 1080,
                    username: None,
                    password: None,
                    builtin: false,
                },
                VpnServer {
                    id: "exit-meta".to_string(),
                    name: "Meta".to_string(),
                    country: "US".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "169.254.169.254".to_string(),
                    port: 80,
                    username: None,
                    password: None,
                    builtin: false,
                },
            ],
            ..Default::default()
        };
        let err_meta = connect_via_vpn(&meta_cfg, "example.com", 443, &doh, None)
            .err()
            .expect("metadata exit must fail");
        assert!(err_meta.contains("metadata"), "got: {err_meta}");

        // Multi-hop entry and exit sharing identical (host, port) under different IDs is rejected
        let dup_cfg = VpnConfig {
            enabled: true,
            multihop_enabled: true,
            entry_server_id: Some("entry".to_string()),
            active_server_id: "exit-dup".to_string(),
            servers: vec![
                VpnServer {
                    id: "entry".to_string(),
                    name: "Entry".to_string(),
                    country: "CH".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: 1080,
                    username: None,
                    password: None,
                    builtin: false,
                },
                VpnServer {
                    id: "exit-dup".to_string(),
                    name: "Dup".to_string(),
                    country: "US".to_string(),
                    protocol: VpnProtocol::Socks5,
                    host: "127.0.0.1".to_string(),
                    port: 1080,
                    username: None,
                    password: None,
                    builtin: false,
                },
            ],
            ..Default::default()
        };
        let err_dup = connect_via_vpn(&dup_cfg, "example.com", 443, &doh, None)
            .err()
            .expect("duplicate endpoint must fail");
        assert!(err_dup.contains("same endpoint"), "got: {err_dup}");
    }

    #[test]
    fn test_destination_socks5_error_does_not_demote_proxy_or_trip_kill_switch() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socks_port = listener.local_addr().unwrap().port();
        let _socks_thread = std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut s = stream;
                    let mut g = [0u8; 4];
                    if s.read(&mut g).is_err() {
                        return;
                    }
                    let _ = s.write_all(&[0x05, 0x00]);
                    let mut req = [0u8; 256];
                    if s.read(&mut req).is_err() {
                        return;
                    }
                    // Reply with RFC 1928 code 3 (Network unreachable, e.g. IPv6 target on IPv4-only proxy)
                    let _ = s.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                });
            }
        });

        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            active_server_id: "pub-id-test".to_string(),
            auto_optimize_route: false,
            bypass_domains: vec![],
            servers: vec![VpnServer {
                id: "pub-id-test".to_string(),
                name: "ID Test".to_string(),
                country: "ID".to_string(),
                protocol: VpnProtocol::Socks5,
                host: "127.0.0.1".to_string(),
                port: socks_port,
                username: None,
                password: None,
                builtin: false,
            }],
            ..VpnConfig::default()
        };
        let proxy = VpnProxyServer::start(cfg).unwrap();
        {
            let mut m = proxy.runtime.server_metrics.write().unwrap();
            m.insert(
                "pub-id-test".to_string(),
                VpnServerMetrics {
                    country_code: "ID".to_string(),
                    reachable: true,
                    loss_pct: 0,
                    latency_ms: Some(42),
                    ..VpnServerMetrics::default()
                },
            );
        }

        let mut client = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "CONNECT ipv6.ipleak.net:443 HTTP/1.1\r\nHost: ipv6.ipleak.net:443\r\nProxy-Authorization: {}\r\n\r\n",
            proxy.proxy_auth_header()
        );
        client.write_all(req.as_bytes()).unwrap();
        let mut resp = [0u8; 256];
        let n = client.read(&mut resp).unwrap();
        let resp_str = String::from_utf8_lossy(&resp[..n]);
        assert!(resp_str.starts_with("HTTP/1.1 502"), "expected 502, got: {resp_str}");

        let snap = proxy.snapshot();
        assert_eq!(snap.blocked_conns, 0, "destination error must not trip kill switch");
        assert!(snap.last_error.is_none(), "destination error must not set last_error: {:?}", snap.last_error);
        let m = proxy.runtime.server_metrics.read().unwrap();
        assert!(
            m.get("pub-id-test").unwrap().reachable,
            "destination error must not demote healthy public proxy"
        );
    }

    #[test]
    fn test_relay_bidirectional_aborts_stale_tunnel_on_route_change() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        let _echo_thread = std::thread::spawn(move || {
            if let Ok((mut s, _)) = echo_listener.accept() {
                let mut buf = [0u8; 16];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                }
            }
        });

        let cfg = VpnConfig {
            enabled: false,
            kill_switch: true,
            bypass_domains: vec![],
            ..VpnConfig::default()
        };
        let proxy = VpnProxyServer::start(cfg.clone()).unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\nProxy-Authorization: {}\r\n\r\n",
            proxy.proxy_auth_header()
        );
        client.write_all(req.as_bytes()).unwrap();
        let mut resp = [0u8; 128];
        let n = client.read(&mut resp).unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 200"));

        // Toggle VPN ON -> must tear down the stale pre-VPN direct tunnel within ~250ms
        let mut next_cfg = cfg;
        next_cfg.enabled = true;
        proxy.update_config(next_cfg);

        let start = Instant::now();
        let mut eof_buf = [0u8; 16];
        let read_res = client.read(&mut eof_buf);
        assert!(
            matches!(read_res, Ok(0) | Err(_)),
            "expected stale tunnel to close after VPN enable, got {read_res:?}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "stale tunnel took too long to abort: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn test_inflight_direct_connect_aborts_when_vpn_enabled_mid_handshake() {
        let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = up_listener.local_addr().unwrap().port();
        let up_thread = std::thread::spawn(move || {
            if let Ok((mut s, _)) = up_listener.accept() {
                let mut buf = [0u8; 16];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                }
            }
        });

        let c_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let c_port = c_listener.local_addr().unwrap().port();
        let mut client_conn = TcpStream::connect(("127.0.0.1", c_port)).unwrap();
        client_conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let (server_client_side, _) = c_listener.accept().unwrap();
        let upstream_side = TcpStream::connect(("127.0.0.1", up_port)).unwrap();

        let runtime = Arc::new(VpnRuntime::new(VpnConfig::default()));
        let start_epoch = runtime.tunnel_epoch.load(Ordering::Acquire);
        // Simulate VPN enabling while the direct connect handshake was in flight.
        runtime.tunnel_epoch.fetch_add(1, Ordering::Release);

        let rt_c = Arc::clone(&runtime);
        let relay_handle = std::thread::spawn(move || {
            relay_bidirectional(server_client_side, Box::new(upstream_side), &[], &rt_c, start_epoch);
        });

        let started = Instant::now();
        let mut buf = [0u8; 16];
        let res = client_conn.read(&mut buf);
        relay_handle.join().unwrap();
        let _ = up_thread.join();
        assert!(matches!(res, Ok(0) | Err(_)), "expected immediate abort on stale epoch, got {res:?}");
        assert!(started.elapsed() < Duration::from_secs(1), "stale in-flight tunnel took too long: {:?}", started.elapsed());
    }

    #[test]
    fn test_connect_tunnel_survives_same_region_public_failover() {
        let dead_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = dead_listener.local_addr().unwrap().port();
        drop(dead_listener);

        let echo_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        let echo_thread = std::thread::spawn(move || {
            if let Ok((mut s, _)) = echo_listener.accept() {
                let mut b = [0u8; 4];
                if s.read_exact(&mut b).is_ok() {
                    let _ = s.write_all(&b);
                    let _ = s.flush();
                }
            }
        });

        let backup_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let backup_port = backup_listener.local_addr().unwrap().port();
        let backup_thread = std::thread::spawn(move || {
            let (mut client, _) = backup_listener.accept().unwrap();
            let mut req = [0u8; 512];
            let _ = client.read(&mut req);
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .unwrap();
            let mut target = TcpStream::connect(("127.0.0.1", echo_port)).unwrap();
            let mut b = [0u8; 4];
            if client.read_exact(&mut b).is_ok() {
                let _ = target.write_all(&b);
                let mut reply = [0u8; 4];
                if target.read_exact(&mut reply).is_ok() {
                    let _ = client.write_all(&reply);
                }
            }
        });

        let mut cfg = VpnConfig {
            enabled: true,
            active_server_id: "pub-us-dead".to_string(),
            auto_optimize_route: false,
            kill_switch: true,
            bypass_domains: vec![],
            servers: vec![
                VpnServer {
                    id: "pub-us-dead".to_string(),
                    name: "US Dead".to_string(),
                    country: "US".to_string(),
                    protocol: VpnProtocol::Http,
                    host: "127.0.0.1".to_string(),
                    port: dead_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
                VpnServer {
                    id: "pub-us-good".to_string(),
                    name: "US Good".to_string(),
                    country: "US".to_string(),
                    protocol: VpnProtocol::Http,
                    host: "127.0.0.1".to_string(),
                    port: backup_port,
                    username: None,
                    password: None,
                    builtin: false,
                },
            ],
            ..VpnConfig::default()
        };
        cfg.server_meta.insert(
            "pub-us-dead".to_string(),
            VpnServerMeta {
                country_code: "US".to_string(),
                ..VpnServerMeta::default()
            },
        );
        cfg.server_meta.insert(
            "pub-us-good".to_string(),
            VpnServerMeta {
                country_code: "US".to_string(),
                ..VpnServerMeta::default()
            },
        );
        let proxy = VpnProxyServer::start_unauth_for_test(cfg).unwrap();
        let mut conn = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        conn.write_all(format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n").as_bytes())
            .unwrap();
        let mut resp = [0u8; 128];
        let n = conn.read(&mut resp).unwrap();
        let head = String::from_utf8_lossy(&resp[..n]);
        assert!(
            head.starts_with("HTTP/1.1 200"),
            "CONNECT tunnel must survive same-region failover, got: {head:?}"
        );
        conn.write_all(b"PING").unwrap();
        let mut echo = [0u8; 4];
        conn.read_exact(&mut echo).unwrap();
        assert_eq!(&echo, b"PING");
        proxy.shutdown();
        let _ = backup_thread.join();
        let _ = echo_thread.join();
    }

    #[test]
    fn test_bypassed_dot_local_with_custom_doh_uses_system_dns() {
        let doh_hits = Arc::new(AtomicUsize::new(0));
        let doh_hits_srv = Arc::clone(&doh_hits);
        let doh_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let doh_port = doh_listener.local_addr().unwrap().port();
        doh_listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !stop_srv.load(Ordering::Acquire) {
                if let Ok((mut s, _)) = doh_listener.accept() {
                    doh_hits_srv.fetch_add(1, Ordering::SeqCst);
                    let _ = s.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        let cfg = VpnConfig {
            doh_provider: DohProvider::Custom,
            doh_custom_url: Some(format!("http://127.0.0.1:{doh_port}/dns-query")),
            ..VpnConfig::default()
        };
        let doh = DohResolver::default();
        let _ = connect_direct_with_doh_checked(
            &cfg,
            "nonexistent-tpt-mdns-device.local",
            80,
            &doh,
            true,
            0,
            false,
        );
        stop.store(true, Ordering::Release);
        let _ = srv.join();
        assert_eq!(
            doh_hits.load(Ordering::SeqCst),
            0,
            "bypassed .local hostname under Custom DoH must use system DNS instead of remote DoH"
        );
    }

    #[test]
    fn test_metadata_hostnames_and_nat64_slash48_and_cgnat_doh_rejected() {
        assert!(is_link_local_metadata_host("metadata.google.internal"));
        assert!(is_link_local_metadata_host("METADATA.GOOGLE.INTERNAL."));
        assert!(is_link_local_metadata_host("metadata"));
        assert!(is_link_local_metadata_host("instance-data"));
        assert!(!is_valid_doh_url("https://100.64.0.1/dns-query"));
        assert!(!is_valid_doh_url("https://[64:ff9b:1::7f00:1]/dns-query"));
        // NAT64 /48 local-use encoding for 10.0.1.5: segs[3]=0x0a00, segs[4]=0x0001, segs[5]=0x0500
        let nat64_48: IpAddr = "64:ff9b:1:a00:1:500::".parse().unwrap();
        assert!(crate::helpers::is_non_public_ip(nat64_48));
        // NAT64 /48 local-use encoding for public 1.1.1.1: segs[3]=0x0101, segs[4]=0x0001, segs[5]=0x0100
        let nat64_48_pub: IpAddr = "64:ff9b:1:101:1:100::".parse().unwrap();
        assert!(!crate::helpers::is_non_public_ip(nat64_48_pub));
    }

    #[test]
    fn test_pub_kill_switch_recovers_after_unreachable_cooldown_expires() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        let echo_thread = std::thread::spawn(move || {
            if let Ok((mut s, _)) = echo_listener.accept() {
                let mut b = [0u8; 2];
                if s.read_exact(&mut b).is_ok() {
                    let _ = s.write_all(&b);
                }
            }
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let proxy_thread = std::thread::spawn(move || {
            let (mut c, _) = proxy_listener.accept().unwrap();
            let mut req = [0u8; 512];
            let _ = c.read(&mut req);
            let _ = c.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
            let mut dst = TcpStream::connect(("127.0.0.1", echo_port)).unwrap();
            let mut b = [0u8; 2];
            if c.read_exact(&mut b).is_ok() {
                let _ = dst.write_all(&b);
                let mut rep = [0u8; 2];
                if dst.read_exact(&mut rep).is_ok() {
                    let _ = c.write_all(&rep);
                }
            }
        });

        let cfg = VpnConfig {
            enabled: true,
            kill_switch: true,
            auto_optimize_route: true,
            active_server_id: "pub-recover".to_string(),
            servers: vec![VpnServer {
                id: "pub-recover".to_string(),
                name: "Pub Recover".to_string(),
                country: "SG".to_string(),
                protocol: VpnProtocol::Http,
                host: "127.0.0.1".to_string(),
                port: proxy_port,
                username: None,
                password: None,
                builtin: false,
            }],
            ..VpnConfig::default()
        };
        let rt = VpnRuntime::new(cfg.clone());
        rt.mark_pub_unreachable("pub-recover");
        let doh = DohResolver::default();

        // While inside cooldown, primary is short-circuited without dialing proxy_listener.
        let err = connect_via_vpn(&cfg, "127.0.0.1", echo_port, &doh, Some(&rt))
            .err()
            .expect("should short-circuit during unreachable cooldown");
        assert!(err.contains("unreachable"), "unexpected err: {err}");

        // Expire cooldown and verify recovery dial succeeds and clears loss_pct.
        rt.pub_unreachable_until
            .write()
            .unwrap()
            .insert("pub-recover".to_string(), Instant::now() - Duration::from_secs(1));
        let mut s = connect_via_vpn(&cfg, "127.0.0.1", echo_port, &doh, Some(&rt))
            .expect("must recover after cooldown expires");
        s.write_all(b"hi").unwrap();
        let mut out = [0u8; 2];
        s.read_exact(&mut out).unwrap();
        assert_eq!(&out, b"hi");
        let m = rt.server_metrics.read().unwrap();
        let rec = m.get("pub-recover").unwrap();
        assert!(rec.reachable);
        assert_eq!(rec.loss_pct, 0);
        let _ = proxy_thread.join();
        let _ = echo_thread.join();
    }

    #[test]
    fn test_plain_http_exchange_aborts_when_tunnel_epoch_changes() {
        let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = up_listener.local_addr().unwrap().port();
        let up_received = Arc::new(AtomicUsize::new(0));
        let up_received_srv = Arc::clone(&up_received);
        let up_thread = std::thread::spawn(move || {
            if let Ok((mut s, _)) = up_listener.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_millis(250)));
                let mut b = [0u8; 64];
                if let Ok(n) = s.read(&mut b) {
                    up_received_srv.store(n, Ordering::SeqCst);
                }
            }
        });

        let c_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let c_port = c_listener.local_addr().unwrap().port();
        let _client_peer = TcpStream::connect(("127.0.0.1", c_port)).unwrap();
        let (mut server_client, _) = c_listener.accept().unwrap();
        let upstream = TcpStream::connect(("127.0.0.1", up_port)).unwrap();

        let rt = Arc::new(VpnRuntime::new(VpnConfig::default()));
        let start_epoch = rt.tunnel_epoch.load(Ordering::Acquire);
        rt.tunnel_epoch.fetch_add(1, Ordering::Release);

        let mut cbuf = Vec::new();
        let outcome = forward_http_exchange(
            &mut server_client,
            &mut cbuf,
            Box::new(upstream),
            "GET /secret HTTP/1.1\r\nHost: example.com\r\nCookie: sid=1\r\n\r\n",
            HttpBodyFraming::None,
            "GET",
            true,
            &rt,
            start_epoch,
        );
        assert!(matches!(outcome, HttpExchangeOutcome::Close { got_resp_head: false, .. }));
        let _ = up_thread.join();
        assert_eq!(
            up_received.load(Ordering::SeqCst),
            0,
            "plain HTTP request must not be sent after tunnel_epoch changed"
        );
    }

    #[test]
    fn test_update_config_bumps_tunnel_epoch_for_bypass_netshield_and_endpoint_edits() {
        let mut cfg = VpnConfig {
            enabled: true,
            kill_switch: false,
            active_server_id: "custom-1".to_string(),
            bypass_domains: vec!["corp.example".to_string()],
            netshield: NetShieldMode::Off,
            servers: vec![VpnServer {
                id: "custom-1".to_string(),
                name: "Custom".to_string(),
                country: "US".to_string(),
                protocol: VpnProtocol::Socks5,
                host: "127.0.0.1".to_string(),
                port: 1080,
                username: None,
                password: None,
                builtin: false,
            }],
            ..VpnConfig::default()
        };
        let proxy = VpnProxyServer::start_unauth_for_test(cfg.clone()).unwrap();
        proxy.runtime.fallback_active.store(true, Ordering::Relaxed);

        let ep0 = proxy.runtime.tunnel_epoch.load(Ordering::Acquire);
        cfg.bypass_domains.clear();
        proxy.update_config(cfg.clone());
        let ep1 = proxy.runtime.tunnel_epoch.load(Ordering::Acquire);
        assert!(ep1 > ep0, "shrinking bypass_domains must bump tunnel_epoch");

        cfg.netshield = NetShieldMode::AdsTrackersMalware;
        proxy.update_config(cfg.clone());
        let ep2 = proxy.runtime.tunnel_epoch.load(Ordering::Acquire);
        assert!(ep2 > ep1, "changing netshield must bump tunnel_epoch");

        cfg.servers[0].port = 1081;
        proxy.update_config(cfg.clone());
        let ep3 = proxy.runtime.tunnel_epoch.load(Ordering::Acquire);
        assert!(ep3 > ep2, "editing active server port in-place must bump tunnel_epoch");

        cfg.kill_switch = true;
        proxy.update_config(cfg);
        assert!(
            !proxy.runtime.fallback_active.load(Ordering::Relaxed),
            "enabling kill_switch must clear stale fallback_active"
        );
        proxy.shutdown();
    }
}
