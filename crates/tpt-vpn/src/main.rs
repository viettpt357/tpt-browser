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
    Snapshot,
    Shutdown,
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

fn write_json_line(out: &Arc<Mutex<BufWriter<io::Stdout>>>, val: &serde_json::Value) {
    if let Ok(line) = serde_json::to_string(val) {
        if let Ok(mut w) = out.lock() {
            let _ = writeln!(w, "{line}");
            let _ = w.flush();
        }
    }
}

fn main() {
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

    let cb_out = Arc::clone(&out);
    let cb_srv = Arc::clone(&server);
    server.set_on_state_change(Arc::new(move || {
        write_json_line(
            &cb_out,
            &serde_json::json!({
                "event": "state",
                "snapshot": cb_srv.snapshot(),
                "chrome_summary": cb_srv.chrome_summary(),
            }),
        );
    }));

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

    for line_res in lines {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: RpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let id = req.id;
        match req.cmd {
            RpcCommand::Shutdown => {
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
                    if mode == NetShieldMode::Off || host.is_empty() {
                        return None;
                    }
                    if set_matches_host(&malware, host) {
                        return Some(NetShieldCategory::Malware);
                    }
                    if mode == NetShieldMode::MalwareOnly {
                        return None;
                    }
                    if set_matches_host(&trackers, host) {
                        return Some(NetShieldCategory::Tracker);
                    }
                    if set_matches_host(&ads, host) {
                        return Some(NetShieldCategory::Ad);
                    }
                    None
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
            // Blocking network operations run on a worker thread so fast RPCs never stall.
            other => {
                let srv = Arc::clone(&server);
                let out_w = Arc::clone(&out);
                std::thread::spawn(move || {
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
                });
            }
        }
    }
}
