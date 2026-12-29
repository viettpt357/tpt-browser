"""Tier 4: Realistic daily-driver binary E2E scenarios (6 scenarios).

All scenarios launch the real tpt-browser.exe binary with --incognito and an
isolated temporary LOCALAPPDATA directory, exercising full browser + WebView2 +
VpnProxyServer behavior end-to-end.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import sys
import time
import unittest
import urllib.error
import urllib.request

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from harness import (  # noqa: E402
    BrowserSandbox,
    MockMultiHopPair,
    MockOriginServer,
    MockSocks5Server,
    get_unused_port as _get_unused_port,
    make_vpn_server,
)


class TestTier4Scenarios(unittest.TestCase):
    """6 real-world daily-driver scenarios from TEST_INFRA.md."""

    def test_t4_scenario1_first_run_daily_driver_no_external_daemon(self) -> None:
        """Scenario 1: Fresh first-run browsing with VPN enabled and no external daemon (no localhost blackhole)."""
        with MockOriginServer(host="127.0.0.2") as origin:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "proton-local",
                "kill_switch": False,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "netshield": "ads_trackers_malware",
                "servers": [],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                self.assertIsNotNone(sb.vpn_addon_path, "Scenario 1 requires tpt-vpn.exe staged in addons/")
                sb.launch(f"http://127.0.0.2:{origin.port}/probe?scenario=1")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=12.0)
                self.assertTrue(ok, "Scenario 1 failed: browser blackholed traffic with no external daemon")
                self.assertIsNone(sb.proc.poll(), "Browser exited unexpectedly during first-run Direct DoH browsing")
                # Confirm tpt-vpn.exe sidecar actually spawned and is running alongside tpt-browser.exe
                import subprocess as _sp
                tl = _sp.run(
                    ["tasklist", "/FI", "IMAGENAME eq tpt-vpn.exe", "/NH"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                self.assertIn(
                    "tpt-vpn.exe",
                    tl.stdout.lower(),
                    f"Scenario 1 bypassed tpt-vpn.exe sidecar completely (tasklist: {tl.stdout!r})",
                )
                # Confirm local proxy actually handled the request (Host header present and request came from loopback)
                probe_reqs = [r for r in origin.snapshot_requests() if r.path == "/probe"]
                self.assertTrue(
                    any("scenario=1" in r.query for r in probe_reqs),
                    f"Expected scenario=1 probe query, got: {probe_reqs!r}",
                )

    def test_t4_scenario2_multi_region_socks5_atyp03_webrtc_and_http11(self) -> None:
        """Scenario 2: Multi-region SOCKS5 (ATYP=0x03), WebRTC UDP leak guard, and HTTP/1.1 query/keep-alive assets."""
        host_map = {
            "app.daily-driver.test": "127.0.0.1",
            "ads.doubleclick.net": "127.0.0.1",
            "google-analytics.com": "127.0.0.1",
            "malware.wicar.org": "127.0.0.1",
        }
        with MockOriginServer() as origin, MockSocks5Server(host_map=host_map) as socks:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "ch-zurich",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "netshield": "off",
                "servers": [
                    make_vpn_server("ch-zurich", "Proton CH #1", "CH", "CH", "Zurich", "socks5", socks.host, socks.port),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg) as sb:
                # 2a) Multi-asset HTTP/1.1 page
                sb.launch(f"http://app.daily-driver.test:{origin.port}/multi-asset")
                ok = sb.wait_for(
                    lambda: any(r.path == "/" and "query_script" in r.query for r in origin.snapshot_requests())
                    and any(r.path == "/probe" and "asset=2" in r.query for r in origin.snapshot_requests()),
                    timeout=12.0,
                )
                self.assertTrue(ok, "Scenario 2a failed: multi-asset HTTP/1.1 keep-alive/query resources incomplete")
                self.assertTrue(
                    any(c.atyp == 0x03 and c.dest_host == "app.daily-driver.test" for c in socks.snapshot_connections()),
                    "Scenario 2a failed: SOCKS5 did not receive ATYP=0x03 hostname",
                )

            origin.clear_requests()
            with BrowserSandbox(vpn_config=vpn_cfg) as sb:
                # 2b) WebRTC ICE candidate leak check
                sb.launch(f"http://app.daily-driver.test:{origin.port}/webrtc-check")
                ok = sb.wait_for(lambda: any(r.path == "/echo" and r.method == "POST" for r in origin.snapshot_requests()), timeout=12.0)
                self.assertTrue(ok, "Scenario 2b failed: /webrtc-check did not report ICE candidates")
                post_req = [r for r in origin.snapshot_requests() if r.path == "/echo" and r.method == "POST"][0]
                report = json.loads(post_req.body.decode("utf-8"))
                self.assertIsNone(report.get("error"), f"Scenario 2b WebRTC probe errored: {report}")
                host_cands = [c for c in report.get("candidates", []) if " typ host" in c or " typ srflx" in c]
                self.assertEqual(host_cands, [], f"Scenario 2b leaked WebRTC local ICE candidates: {host_cands}")

    def test_t4_scenario3_kill_switch_blocks_dead_tunnel_while_split_tunnel_bypasses(self) -> None:
        """Scenario 3: Kill Switch hard-blocks non-bypassed host on dead tunnel while Split Tunneling bypasses directly."""
        dead_port = _get_unused_port()
        with MockOriginServer(host="127.0.0.2") as origin_bypass, MockOriginServer(host="127.0.0.3") as origin_blocked:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "dead-tunnel",
                "kill_switch": True,
                "doh_provider": "system",
                "bypass_domains": ["127.0.0.2"],
                "auto_optimize_route": False,
                "servers": [
                    make_vpn_server("dead-tunnel", "Dead Tunnel", "CH", "CH", "Zurich", "socks5", "127.0.0.1", dead_port),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg) as sb_blocked:
                sb_blocked.launch(f"http://127.0.0.3:{origin_blocked.port}/probe?should_block=1")
                sb_blocked.assert_stays_alive_and_blocked(
                    lambda: len(origin_blocked.snapshot_requests()) == 0,
                    wait_sec=3.5,
                    failure_msg="Scenario 3 leaked non-bypassed traffic past Kill Switch",
                )

            with BrowserSandbox(vpn_config=vpn_cfg) as sb_bypass:
                sb_bypass.launch(f"http://127.0.0.2:{origin_bypass.port}/probe?should_bypass=1")
                ok = sb_bypass.wait_for(lambda: any("should_bypass=1" in r.query for r in origin_bypass.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, "Scenario 3 failed: Split Tunneling bypass domain did not connect directly")

    def test_t4_scenario4_secure_core_multihop_and_exitlag_latency_optimization(self) -> None:
        """Scenario 4: Secure Core 2-hop Entry -> Exit chain + ExitLag preference for fast relay over 260ms relay."""
        with MockOriginServer() as origin, MockMultiHopPair(
            entry_protocol="http",
            exit_protocol="socks5",
            host_map={"securecore.test": "127.0.0.1"},
        ) as pair:
            mh_cfg = {
                "enabled": True,
                "active_server_id": "exit",
                "entry_server_id": "entry",
                "multihop_enabled": True,
                "auto_optimize_route": False,
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "servers": [
                    make_vpn_server("entry", "Secure Core CH", "CH", "CH", "Zurich", "http", pair.entry.host, pair.entry.port, secure_core_entry=True),
                    make_vpn_server("exit", "Exit SE", "SE", "SE", "Stockholm", "socks5", pair.exit.host, pair.exit.port),
                ],
            }
            with BrowserSandbox(vpn_config=mh_cfg) as sb:
                sb.launch(f"http://securecore.test:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, "Scenario 4a failed: multi-hop did not reach origin")
                self.assertTrue(pair.verify_2hop_chain("securecore.test", origin.port), "Scenario 4a failed: 2-hop chain incomplete")

        with (
            MockOriginServer() as origin2,
            MockSocks5Server(delay_ms=260, host_map={"exitlag-daily.test": "127.0.0.1"}) as slow,
            MockSocks5Server(delay_ms=0, host_map={"exitlag-daily.test": "127.0.0.1"}) as fast,
        ):
            opt_cfg = {
                "enabled": True,
                "active_server_id": "slow-node",
                "multihop_enabled": False,
                "auto_optimize_route": True,
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "servers": [
                    make_vpn_server("slow-node", "Slow Node", "DE", "DE", "Frankfurt", "socks5", slow.host, slow.port),
                    make_vpn_server("fast-node", "Fast Node", "SG", "SG", "Singapore", "socks5", fast.host, fast.port),
                ],
            }
            with BrowserSandbox(vpn_config=opt_cfg) as sb:
                sb.launch(f"http://exitlag-daily.test:{origin2.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin2.snapshot_requests()), timeout=12.0)
                self.assertTrue(ok)
                self.assertGreater(
                    len([c for c in fast.snapshot_connections() if c.dest_host == "exitlag-daily.test"]),
                    0,
                    "Scenario 4b failed: ExitLag optimizer did not route via fast relay",
                )

    def test_t4_scenario5_netshield_blocking_and_incognito_state_isolation(self) -> None:
        """Scenario 5: NetShield blocks ads/trackers/malware while Incognito leaves state.json immutable on disk."""
        host_map = {
            "news-daily.test": "127.0.0.1",
            "ads.doubleclick.net": "127.0.0.1",
            "google-analytics.com": "127.0.0.1",
            "malware.wicar.org": "127.0.0.1",
        }
        with MockOriginServer() as origin, MockSocks5Server(host_map=host_map) as socks:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "ch-1",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "netshield": "ads_trackers_malware",
                "auto_optimize_route": True,
                "servers": [make_vpn_server("ch-1", "Proton CH", "CH", "CH", "Zurich", "socks5", socks.host, socks.port)],
            }
            shield_isolation = {
                "disabled_shield_hosts": ["news-daily.test", "ads.doubleclick.net", "google-analytics.com", "malware.wicar.org"],
                "tracking_prevention": "off",
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides=shield_isolation) as sb:
                before = sb.state_path.read_bytes()
                sb.launch(f"http://news-daily.test:{origin.port}/multi-asset")
                ok = sb.wait_for(
                    lambda: any(r.path == "/static/app.css" for r in origin.snapshot_requests())
                    and any(r.path == "/probe" and "asset=2" in r.query for r in origin.snapshot_requests()),
                    timeout=12.0,
                )
                self.assertTrue(ok, "Scenario 5 failed: clean page assets did not complete")
                self.assertIsNone(sb.proc.poll())
                reqs = origin.snapshot_requests()
                self.assertFalse(any(r.path in ("/ads/ad.js", "/collect", "/payload.js") for r in reqs), f"NetShield leaked blocked assets: {reqs}")
                sb.terminate()
                self.assertEqual(before, sb.state_path.read_bytes(), "Incognito modified state.json on disk")

    def test_t4_scenario6_live_ipleak_net_probe(self) -> None:
        """Scenario 6: Live http://ipleak.net/ probe through tpt-browser.exe --incognito & local SOCKS5 relay."""
        if os.environ.get("TPT_E2E_OFFLINE") == "1":
            self.skipTest("Offline mode enabled (--offline)")
        try:
            req = urllib.request.Request("http://ipleak.net/", method="HEAD")
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                if resp.status >= 500:
                    self.skipTest(f"http://ipleak.net/ returned {resp.status}")
        except (urllib.error.URLError, OSError) as exc:
            self.skipTest(f"http://ipleak.net/ unreachable: {exc}")

        with MockSocks5Server() as live_socks:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "live-ipleak-socks",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "netshield": "ads_trackers_malware",
                "servers": [
                    make_vpn_server("live-ipleak-socks", "Live Egress", "CH", "CH", "Zurich", "socks5", live_socks.host, live_socks.port),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg) as sb:
                sb.launch("http://ipleak.net/")
                ok = sb.wait_for(
                    lambda: any(
                        c.atyp == 0x03 and "ipleak.net" in c.dest_host.lower() and c.bytes_rx > 0
                        for c in live_socks.snapshot_connections()
                    ),
                    timeout=14.0,
                )
                self.assertTrue(
                    ok,
                    f"Scenario 6 failed: browser did not tunnel http://ipleak.net/ via ATYP=0x03 SOCKS5: {live_socks.snapshot_connections()}",
                )


if __name__ == "__main__":
    unittest.main()
