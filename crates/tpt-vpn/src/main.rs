#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Deserialize;
use std::collections::HashSet;
use std::io::{self, BufRead, BufWriter, Write};
use std::sync::{Arc, Mutex};
use tpt_vpn::{NetShieldCategory, NetShieldMode, VpnConfig, VpnProxyServer};

#[derive(Deserialize)]
struct InitRequest {
    config: VpnConfig,
}

#[derive(Deserialize)]
struct RpcRequest {
    id: u64,
    #[serde(flatten)]
    cmd: RpcCommand,
}

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum RpcCommand {
    UpdateConfig {
        config: VpnConfig,
    },
    SetBlockLocalNetwork {
        enabled: bool,
    },
    SetAllowedLocalNetworkHosts {
        hosts: HashSet<String>,
    },
    SetNetshieldDomains {
        malware: HashSet<String>,
        trackers: HashSet<String>,
        ads: HashSet<String>,
    },
    SetLastError {
        error: Option<String>,
    },
    ProbeActiveServer,
    ProbeAllServers,
    DiscoverLocalServers,
    SyncPublicRegionServers,
    ConnectRegion {
        country: String,
    },
    ImportServers {
        raw: String,
    },
    QuickConnect,
    OptimizeRoute,
    WaitForStartupOptimize,
    Snapshot,
    Shutdown,
}

const BLOCKED_SUBDOMAIN_LABELS: &[(&str, NetShieldCategory)] = &[
    ("ads", NetShieldCategory::Ad),
    ("adserver", NetShieldCategory::Ad),
    ("adservice", NetShieldCategory::Ad),
    ("adsystem", NetShieldCategory::Ad),
    ("adverts", NetShieldCategory::Ad),
    ("advertising", NetShieldCategory::Ad),
    ("beacon", NetShieldCategory::Tracker),
    ("beacons", NetShieldCategory::Tracker),
    ("clicktrack", NetShieldCategory::Tracker),
    ("clicktracker", NetShieldCategory::Tracker),
    ("popads", NetShieldCategory::Ad),
    ("popunder", NetShieldCategory::Ad),
];

const AUTH_EXEMPT_DOMAINS: &[&str] = &[
    "accounts.google.com",
    "myaccount.google.com",
    "ogs.google.com",
    "accounts.youtube.com",
    "appleid.apple.com",
    "idmsa.apple.com",
    "appleid.cdn-apple.com",
    "login.microsoftonline.com",
    "login.live.com",
    "account.microsoft.com",
    "msauth.net",
    "msftauth.net",
    "msauthimages.net",
    "msftauthimages.net",
    "msidentity.com",
    "msftidentity.com",
    "challenges.cloudflare.com",
    "arkoselabs.com",
    "funcaptcha.com",
    "hcaptcha.com",
    "recaptcha.net",
    "oktacdn.com",
];

fn harden_dll_search_path() {
    #[cfg(all(windows, target_env = "gnu", target_arch = "x86_64"))]
    {
        extern "C" {
            fn tpt_vpn_load_config_ptr() -> *const std::ffi::c_void;
        }
        // Keep `_load_config_used` reachable through GNU ld `--gc-sections` and LTO.
        std::hint::black_box(unsafe { tpt_vpn_load_config_ptr() });
    }
    #[cfg(windows)]
    {
        use windows::core::PCWSTR;
        use windows::Win32::System::LibraryLoader::{
            SetDefaultDllDirectories, SetDllDirectoryW, LOAD_LIBRARY_SEARCH_SYSTEM32,
        };
        const EMPTY: [u16; 1] = [0];
        // SAFETY: `EMPTY` is a valid null-terminated UTF-16 string; flags are standard Win32 constants.
        unsafe {
            let _ = SetDllDirectoryW(PCWSTR(EMPTY.as_ptr()));
            let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
        }
    }
}

fn set_matches_host(set: &HashSet<String>, clean: &str) -> bool {
    if set.contains(clean) {
        return true;
    }
    let mut rem = clean;
    while let Some((_, tail)) = rem.split_once('.') {
        if set.contains(tail) {
            return true;
        }
        rem = tail;
    }
    false
}

fn host_matches_domain(clean: &str, domain: &str) -> bool {
    clean == domain
        || clean
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn is_auth_exempt_host(clean: &str) -> bool {
    AUTH_EXEMPT_DOMAINS
        .iter()
        .any(|d| host_matches_domain(clean, d))
}

fn classify_subdomain_label(clean: &str) -> Option<NetShieldCategory> {
    let parts: Vec<&str> = clean.split('.').collect();
    // Only inspect subdomain labels left of the last two labels (registrable suffix).
    if parts.len() <= 2 {
        return None;
    }
    for &label in &parts[..parts.len() - 2] {
        if let Some(&(_, cat)) = BLOCKED_SUBDOMAIN_LABELS
            .iter()
            .find(|&&(entry, _)| label.eq_ignore_ascii_case(entry))
        {
            return Some(cat);
        }
    }
    None
}

// shortcut: sidecar NetShield uses built-in domain sets + subdomain labels + auth exemptions
// (full EasyList stays in WebView2 ShieldEngine to keep tpt-vpn.exe RAM minimal); sync if
// non-WebView2 clients ever share this proxy.
fn classify_sidecar_netshield(
    malware: &HashSet<String>,
    trackers: &HashSet<String>,
    ads: &HashSet<String>,
    host: &str,
    mode: NetShieldMode,
) -> Option<NetShieldCategory> {
    if mode == NetShieldMode::Off {
        return None;
    }
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || clean == "localhost" || clean.ends_with(".localhost") {
        return None;
    }
    if set_matches_host(malware, &clean) {
        return Some(NetShieldCategory::Malware);
    }
    if mode == NetShieldMode::MalwareOnly {
        return None;
    }
    if is_auth_exempt_host(&clean) {
        return None;
    }
    if set_matches_host(trackers, &clean) {
        return Some(NetShieldCategory::Tracker);
    }
    if set_matches_host(ads, &clean) {
        return Some(NetShieldCategory::Ad);
    }
    classify_subdomain_label(&clean)
}

fn parse_rpc_line(trimmed: &str) -> Result<RpcRequest, (Option<u64>, String)> {
    let val: serde_json::Value =
        serde_json::from_str(trimmed).map_err(|e| (None, format!("Invalid RPC JSON: {e}")))?;
    let id = val.get("id").and_then(|v| v.as_u64());
    serde_json::from_value::<RpcRequest>(val)
        .map_err(|e| (id, format!("Unsupported or invalid RPC request: {e}")))
}

fn write_json_line(out: &Arc<Mutex<BufWriter<io::Stdout>>>, val: &serde_json::Value) {
    if let Ok(line) = serde_json::to_string(val) {
        if let Ok(mut w) = out.lock() {
            let _ = writeln!(w, "{line}");
            let _ = w.flush();
        }
    }
}

fn main() {
    harden_dll_search_path();

    let stdin = io::stdin();
    let mut lines = stdin.lock().lines();
    let out = Arc::new(Mutex::new(BufWriter::new(io::stdout())));

    let Some(Ok(init_line)) = lines.next() else {
        return;
    };
    let init: InitRequest = match serde_json::from_str(&init_line) {
        Ok(v) => v,
        Err(e) => {
            write_json_line(
                &out,
                &serde_json::json!({ "event": "error", "message": format!("Invalid init config: {e}") }),
            );
            return;
        }
    };

    let server = match VpnProxyServer::start(init.config) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            write_json_line(
                &out,
                &serde_json::json!({ "event": "error", "message": e.to_string() }),
            );
            return;
        }
    };

    // Write the ready handshake before registering on_state_change so background probes can never
    // emit a `state` event ahead of `ready` on stdout.
    let (username, password) = server.proxy_auth_credentials();
    write_json_line(
        &out,
        &serde_json::json!({
            "event": "ready",
            "port": server.port(),
            "username": username,
            "password": password,
            "realm": server.proxy_auth_realm(),
            "snapshot": server.snapshot(),
            "chrome_summary": server.chrome_summary(),
        }),
    );

    let cb_out = Arc::clone(&out);
    let cb_srv = Arc::downgrade(&server);
    server.set_on_state_change(Arc::new(move || {
        let Some(srv) = cb_srv.upgrade() else {
            return;
        };
        write_json_line(
            &cb_out,
            &serde_json::json!({
                "event": "state",
                "snapshot": srv.snapshot(),
                "chrome_summary": srv.chrome_summary(),
            }),
        );
    }));

    let net_op_lock = Arc::new(Mutex::new(()));

    for line_res in lines {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req = match parse_rpc_line(trimmed) {
            Ok(r) => r,
            Err((Some(id), err)) => {
                write_json_line(&out, &serde_json::json!({ "id": id, "ok": false, "error": err }));
                continue;
            }
            Err((None, _)) => continue,
        };
        let id = req.id;
        match req.cmd {
            RpcCommand::Shutdown => {
                server.shutdown();
                write_json_line(&out, &serde_json::json!({ "id": id, "ok": true }));
                break;
            }
            RpcCommand::UpdateConfig { config } => {
                server.update_config(config);
                write_json_line(
                    &out,
                    &serde_json::json!({
                        "id": id,
                        "ok": true,
                        "snapshot": server.snapshot(),
                        "chrome_summary": server.chrome_summary(),
                    }),
                );
            }
            RpcCommand::SetBlockLocalNetwork { enabled } => {
                server.set_block_local_network(enabled);
                write_json_line(&out, &serde_json::json!({ "id": id, "ok": true }));
            }
            RpcCommand::SetAllowedLocalNetworkHosts { hosts } => {
                server.set_allowed_local_network_hosts(hosts);
                write_json_line(&out, &serde_json::json!({ "id": id, "ok": true }));
            }
            RpcCommand::SetNetshieldDomains {
                malware,
                trackers,
                ads,
            } => {
                let malware = Arc::new(malware);
                let trackers = Arc::new(trackers);
                let ads = Arc::new(ads);
                server.set_netshield_checker(Arc::new(move |host, mode| {
                    classify_sidecar_netshield(&malware, &trackers, &ads, host, mode)
                }));
                write_json_line(&out, &serde_json::json!({ "id": id, "ok": true }));
            }
            RpcCommand::SetLastError { error } => {
                server.set_last_error(error);
                write_json_line(&out, &serde_json::json!({ "id": id, "ok": true }));
            }
            RpcCommand::ProbeActiveServer => {
                server.probe_active_server();
                write_json_line(&out, &serde_json::json!({ "id": id, "ok": true }));
            }
            RpcCommand::Snapshot => {
                write_json_line(
                    &out,
                    &serde_json::json!({
                        "id": id,
                        "ok": true,
                        "snapshot": server.snapshot(),
                        "chrome_summary": server.chrome_summary(),
                    }),
                );
            }
            RpcCommand::WaitForStartupOptimize => {
                let srv = Arc::clone(&server);
                let out_w = Arc::clone(&out);
                if let Err(e) = std::thread::Builder::new()
                    .name("tpt-vpn-wait-opt".to_string())
                    .spawn(move || {
                        srv.wait_for_startup_optimize();
                        write_json_line(
                            &out_w,
                            &serde_json::json!({
                                "id": id,
                                "ok": true,
                                "snapshot": srv.snapshot(),
                                "chrome_summary": srv.chrome_summary(),
                            }),
                        );
                    })
                {
                    write_json_line(
                        &out,
                        &serde_json::json!({
                            "id": id,
                            "ok": false,
                            "error": format!("Failed to spawn startup optimize waiter: {e}"),
                        }),
                    );
                }
            }
            // Blocking network operations run on a serialized worker so fast RPCs never stall
            // and rapid clicks cannot stack overlapping probe storms.
            other => {
                let srv = Arc::clone(&server);
                let out_w = Arc::clone(&out);
                let op_lock = Arc::clone(&net_op_lock);
                if let Err(e) = std::thread::Builder::new()
                    .name("tpt-vpn-rpc-op".to_string())
                    .spawn(move || {
                        let _guard = op_lock.lock().unwrap_or_else(|e| e.into_inner());
                        let resp = match other {
                            RpcCommand::ProbeAllServers => {
                                srv.probe_all_servers();
                                serde_json::json!({
                                    "id": id,
                                    "ok": true,
                                    "snapshot": srv.snapshot(),
                                    "chrome_summary": srv.chrome_summary(),
                                })
                            }
                            RpcCommand::DiscoverLocalServers => {
                                let count = srv.discover_local_servers();
                                serde_json::json!({
                                    "id": id,
                                    "ok": true,
                                    "count": count,
                                    "snapshot": srv.snapshot(),
                                    "chrome_summary": srv.chrome_summary(),
                                })
                            }
                            RpcCommand::SyncPublicRegionServers => {
                                match srv.sync_public_region_servers() {
                                    Ok(count) => serde_json::json!({
                                        "id": id,
                                        "ok": true,
                                        "count": count,
                                        "snapshot": srv.snapshot(),
                                        "chrome_summary": srv.chrome_summary(),
                                    }),
                                    Err(err) => serde_json::json!({
                                        "id": id,
                                        "ok": false,
                                        "error": err,
                                        "snapshot": srv.snapshot(),
                                        "chrome_summary": srv.chrome_summary(),
                                    }),
                                }
                            }
                            RpcCommand::ConnectRegion { country } => {
                                match srv.select_region(&country) {
                                    Ok(server_id) => serde_json::json!({
                                        "id": id,
                                        "ok": true,
                                        "server_id": server_id,
                                        "snapshot": srv.snapshot(),
                                        "chrome_summary": srv.chrome_summary(),
                                    }),
                                    Err(err) => serde_json::json!({
                                        "id": id,
                                        "ok": false,
                                        "error": err,
                                        "snapshot": srv.snapshot(),
                                        "chrome_summary": srv.chrome_summary(),
                                    }),
                                }
                            }
                            RpcCommand::ImportServers { raw } => match srv.import_servers(&raw) {
                                Ok(count) => serde_json::json!({
                                    "id": id,
                                    "ok": true,
                                    "count": count,
                                    "snapshot": srv.snapshot(),
                                    "chrome_summary": srv.chrome_summary(),
                                }),
                                Err(err) => serde_json::json!({
                                    "id": id,
                                    "ok": false,
                                    "error": err,
                                    "snapshot": srv.snapshot(),
                                    "chrome_summary": srv.chrome_summary(),
                                }),
                            },
                            RpcCommand::QuickConnect => {
                                srv.quick_connect();
                                serde_json::json!({
                                    "id": id,
                                    "ok": true,
                                    "snapshot": srv.snapshot(),
                                    "chrome_summary": srv.chrome_summary(),
                                })
                            }
                            RpcCommand::OptimizeRoute => {
                                srv.optimize_route();
                                serde_json::json!({
                                    "id": id,
                                    "ok": true,
                                    "snapshot": srv.snapshot(),
                                    "chrome_summary": srv.chrome_summary(),
                                })
                            }
                            _ => unreachable!(),
                        };
                        write_json_line(&out_w, &resp);
                    })
                {
                    write_json_line(
                        &out,
                        &serde_json::json!({
                            "id": id,
                            "ok": false,
                            "error": format!("Failed to spawn VPN RPC worker: {e}"),
                        }),
                    );
                }
            }
        }
    }
    server.shutdown();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_rpc_line_returns_id_for_unknown_command_and_parses_wait_opt() {
        let err = parse_rpc_line(r#"{"id":42,"cmd":"future_unknown_op"}"#).err().unwrap();
        assert_eq!(err.0, Some(42));
        assert!(err.1.contains("RPC"));

        let bad_json = parse_rpc_line("{not-json").err().unwrap();
        assert_eq!(bad_json.0, None);

        let req = parse_rpc_line(r#"{"id":7,"cmd":"wait_for_startup_optimize"}"#).unwrap();
        assert_eq!(req.id, 7);
        assert!(matches!(req.cmd, RpcCommand::WaitForStartupOptimize));
    }

    #[test]
    fn test_classify_sidecar_netshield_subdomains_and_auth_exemptions() {
        let malware: HashSet<String> = ["evil.test".to_string()].into_iter().collect();
        let trackers: HashSet<String> = ["track.test".to_string()].into_iter().collect();
        let ads: HashSet<String> = ["adnet.test".to_string()].into_iter().collect();

        assert_eq!(
            classify_sidecar_netshield(&malware, &trackers, &ads, "sub.evil.test", NetShieldMode::MalwareOnly),
            Some(NetShieldCategory::Malware)
        );
        assert_eq!(
            classify_sidecar_netshield(&malware, &trackers, &ads, "ads.news.example", NetShieldMode::AdsTrackersMalware),
            Some(NetShieldCategory::Ad)
        );
        assert_eq!(
            classify_sidecar_netshield(&malware, &trackers, &ads, "beacon.site.example", NetShieldMode::AdsTrackersMalware),
            Some(NetShieldCategory::Tracker)
        );
        assert_eq!(
            classify_sidecar_netshield(&malware, &trackers, &ads, "ads.accounts.google.com", NetShieldMode::AdsTrackersMalware),
            None
        );
        assert_eq!(
            classify_sidecar_netshield(&malware, &trackers, &ads, "challenges.cloudflare.com", NetShieldMode::AdsTrackersMalware),
            None
        );
    }
}
