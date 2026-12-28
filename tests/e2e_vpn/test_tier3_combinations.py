"""Tier 3: Pairwise cross-feature combination tests (12 tests).

Exercises meaningful interactions across pairs/triples of features F1-F11
on both UI surfaces (Patchright + Edge) and live tpt-browser.exe + mock servers.
"""

from __future__ import annotations

import json
from pathlib import Path
import socket
import sys
import time
import unittest

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from harness import (  # noqa: E402
    BrowserSandbox,
    EdgeBrowserManager,
    MockDohServer,
    MockHttpProxyServer,
    MockMultiHopPair,
    MockOriginServer,
    MockSocks5Server,
    get_unused_port as _get_unused_port,
    make_ui_state,
    make_vpn_server,
    make_vpn_snapshot,
)


class TestTier3Combinations(unittest.TestCase):
    """12 pairwise combinations spanning F1-F11."""

    def test_t3_01_f6_kill_switch_on_plus_f7_split_tunneling_bypass_vs_blocked(self) -> None:
        dead_port = _get_unused_port()
        with MockOriginServer(host="127.0.0.2") as origin_bypass, MockOriginServer(host="127.0.0.3") as origin_blocked:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "dead",
                "kill_switch": True,
                "doh_provider": "system",
                "bypass_domains": ["127.0.0.2"],
                "auto_optimize_route": False,
                "servers": [make_vpn_server("dead", "Dead", "CH", "CH", "Zurich", "socks5", "127.0.0.1", dead_port)],
            }
            # Bypassed 127.0.0.2 succeeds
            with BrowserSandbox(vpn_config=vpn_cfg) as sb1:
                sb1.launch(f"http://127.0.0.2:{origin_bypass.port}/probe?bypass=1")
                ok = sb1.wait_for(lambda: any("bypass=1" in r.query for r in origin_bypass.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, "Bypassed 127.0.0.2 failed under Kill Switch ON")

            # Non-bypassed 127.0.0.3 is blocked
            with BrowserSandbox(vpn_config=vpn_cfg) as sb2:
                sb2.launch(f"http://127.0.0.3:{origin_blocked.port}/probe?blocked=1")
                sb2.assert_stays_alive_and_blocked(
                    lambda: len(origin_blocked.snapshot_requests()) == 0,
                    wait_sec=3.0,
                    failure_msg="Non-bypassed 127.0.0.3 leaked under Kill Switch ON",
                )

    def test_t3_02_f10_multihop_plus_f11_exitlag_optimizer(self) -> None:
        with MockOriginServer() as origin, MockMultiHopPair(
            entry_protocol="http",
            exit_protocol="socks5",
            host_map={"mhop-opt.test": "127.0.0.1"},
        ) as pair:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "exit",
                "entry_server_id": "entry",
                "multihop_enabled": True,
                "auto_optimize_route": True,
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "servers": [
                    make_vpn_server("entry", "Entry CH", "CH", "CH", "Zurich", "http", pair.entry.host, pair.entry.port, secure_core_entry=True),
                    make_vpn_server("exit", "Exit NL", "NL", "NL", "Amsterdam", "socks5", pair.exit.host, pair.exit.port),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"http://mhop-opt.test:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok)
                self.assertTrue(pair.verify_2hop_chain("mhop-opt.test", origin.port))

    def test_t3_03_f9_netshield_plus_f8_socks5_atyp03_plus_f7_bypass(self) -> None:
        host_map = {
            "clean-combo.test": "127.0.0.1",
            "ads.doubleclick.net": "127.0.0.1",
            "google-analytics.com": "127.0.0.1",
            "malware.wicar.org": "127.0.0.1",
        }
        with MockOriginServer() as origin, MockSocks5Server(host_map=host_map) as socks:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "s1",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": ["127.0.0.1"],
                "netshield": "ads_trackers_malware",
                "servers": [make_vpn_server("s1", "S1", "CH", "CH", "Zurich", "socks5", socks.host, socks.port)],
            }
            shield_isolation = {
                "disabled_shield_hosts": ["clean-combo.test", "ads.doubleclick.net", "google-analytics.com", "malware.wicar.org"],
                "tracking_prevention": "off",
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides=shield_isolation) as sb:
                sb.launch(f"http://clean-combo.test:{origin.port}/multi-asset")
                ok = sb.wait_for(
                    lambda: any(r.path == "/static/app.css" for r in origin.snapshot_requests())
                    and any(r.path == "/probe" and "asset=2" in r.query for r in origin.snapshot_requests()),
                    timeout=10.0,
                )
                self.assertTrue(ok)
                self.assertIsNone(sb.proc.poll())
                reqs = origin.snapshot_requests()
                self.assertFalse(any(r.path in ("/ads/ad.js", "/collect", "/payload.js") for r in reqs))
                self.assertTrue(any(c.atyp == 0x03 and c.dest_host == "clean-combo.test" for c in socks.snapshot_connections()))

    def test_t3_04_f1_narrow_640px_toolbar_plus_f6_kill_switch_blocked_error_state(self) -> None:
        with EdgeBrowserManager() as mgr, mgr.new_page(640, 200) as ui:
            ui.open_surface("chrome.html")
            ui.push_chrome_state(make_ui_state(
                find_open=True,
                is_default_browser=False,
                vpn=make_vpn_snapshot(enabled=True, kill_switch=True, last_error="503 Blocked", blocked_conns=2),
            ))
            has_find_bar = ui.eval_main("() => { const fb = document.getElementById('find-bar'); if (!fb) return false; fb.classList.add('open'); return true; }")
            self.assertTrue(has_find_bar, "Expected #find-bar in chrome.html")
            cls = ui.page.get_attribute("#btn-vpn", "class") or ""
            self.assertIn("error", cls)
            self.assertTrue(ui.element_from_point_hits("#btn-vpn"))

    def test_t3_05_f2_popup_focus_preservation_plus_f5_quick_connect_update(self) -> None:
        with EdgeBrowserManager() as mgr, mgr.new_page(380, 680) as ui:
            ui.open_surface("bookmark_popup.html")
            ui.push_popup_state({"mode": "vpn_menu", "is_incognito": False, "vpn": make_vpn_snapshot(enabled=False)})
            ui.page.click("#vpn-menu-more-btn")
            ui.eval_main(
                """() => {
                    const ks = Array.from(document.querySelectorAll('#main-card .menu-item')).find((el) => /kill switch/i.test(el.textContent || ''));
                    if (ks) { ks.focus(); window.__focusNode = ks; }
                }"""
            )
            ui.push_popup_state({
                "mode": "vpn_menu",
                "is_incognito": False,
                "vpn": make_vpn_snapshot(enabled=True, active_server_id="proton-us", active_server_name="Proton US #2", latency_ms=33),
            })
            preserved = ui.eval_main("() => Boolean(window.__focusNode && document.activeElement === window.__focusNode)")
            self.assertTrue(preserved, "Focus lost across Quick Connect status sync")
            self.assertIn("Proton US #2", ui.page.inner_text("#main-card"))

    def test_t3_06_f3_settings_scroll_plus_add_server_plus_search_filter(self) -> None:
        with EdgeBrowserManager() as mgr, mgr.new_page(1200, 600) as ui:
            ui.open_surface("settings.html")
            ui.push_settings_state(make_ui_state(settings_section="vpn", settings_section_seq=1))
            ui.page.wait_for_timeout(120)
            rect = ui.bounding_box("#vpn-section")
            self.assertIsNotNone(rect)
            assert rect is not None
            self.assertGreater(rect["width"], 0.0, f"#vpn-section is hidden: {rect}")
            self.assertGreater(rect["height"], 0.0, f"#vpn-section is hidden: {rect}")
            self.assertLess(rect["top"], 500.0)
            ui.page.fill("#settings-search", "New York")
            vis = ui.eval_main(
                """() => Array.from(document.querySelectorAll('#vpn-servers-list .ext-item')).map((el) => ({
                    text: el.textContent || '',
                    visible: el.offsetParent !== null && getComputedStyle(el).display !== 'none'
                }))"""
            )
            us = [v for v in vis if "Proton US" in v["text"]]
            ch = [v for v in vis if "Proton CH" in v["text"]]
            self.assertTrue(us and us[0]["visible"], f"Expected Proton US visible for 'New York' search: {vis}")
            self.assertTrue(ch and not ch[0]["visible"], f"Expected Proton CH hidden for 'New York' search: {vis}")

    def test_t3_07_f4_http11_query_only_keepalive_plus_f10_http_proxy_protocol(self) -> None:
        with MockOriginServer() as origin, MockHttpProxyServer(
            host_map={
                "combo-http.test": "127.0.0.1",
                "ads.doubleclick.net": "127.0.0.1",
                "google-analytics.com": "127.0.0.1",
                "malware.wicar.org": "127.0.0.1",
            }
        ) as proxy:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "h1",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "netshield": "off",
                "servers": [make_vpn_server("h1", "HTTP", "NL", "NL", "AMS", "http", proxy.host, proxy.port)],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"http://combo-http.test:{origin.port}/multi-asset")
                ok = sb.wait_for(
                    lambda: any(r.path == "/" and "query_script" in r.query for r in origin.snapshot_requests())
                    and any(r.path == "/probe" and "asset=2" in r.query for r in origin.snapshot_requests()),
                    timeout=12.0,
                )
                self.assertTrue(ok)
                proxy_reqs = proxy.snapshot_requests()
                self.assertGreater(len(proxy_reqs), 0)
                self.assertFalse(
                    any(r.had_proxy_connection for r in proxy_reqs),
                    f"VpnProxyServer leaked Proxy-Connection header to upstream HTTP proxy: {proxy_reqs}",
                )
                for req in origin.snapshot_requests():
                    self.assertNotIn("proxy-connection", req.headers)

    def test_t3_08_f5_multi_region_plus_f6_kill_switch_live_relay_recovery(self) -> None:
        dead_port = _get_unused_port()
        with MockOriginServer() as origin, MockSocks5Server(host_map={"recover.test": "127.0.0.1"}) as live_proxy:
            # First server dead, second live; active_server_id selects live region
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "live-jp",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "auto_optimize_route": False,
                "servers": [
                    make_vpn_server("dead-de", "Dead DE", "DE", "DE", "Berlin", "socks5", "127.0.0.1", dead_port),
                    make_vpn_server("live-jp", "Live JP", "JP", "JP", "Tokyo", "socks5", live_proxy.host, live_proxy.port),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"http://recover.test:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok)
                self.assertGreater(len(live_proxy.snapshot_connections()), 0)

    def test_t3_09_f8_doh_plus_f4_direct_doh_no_external_daemon(self) -> None:
        with (
            MockOriginServer(host="127.0.0.2") as origin,
            MockDohServer(records={"direct-doh-combo.test": "127.0.0.2"}) as doh,
        ):
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "direct-doh",
                "kill_switch": True,
                "doh_provider": "custom",
                "doh_custom_url": doh.url,
                "bypass_domains": [],
                "servers": [
                    make_vpn_server("direct-doh", "Direct Encrypted DoH", "DOH", "DOH", "Auto", "direct_doh", "doh-resolver", 443, builtin=True),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"http://direct-doh-combo.test:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok)
                self.assertTrue(
                    any(q.qname.rstrip(".") == "direct-doh-combo.test" for q in doh.snapshot_queries()),
                    f"Direct DoH did not query MockDohServer: {doh.snapshot_queries()}",
                )

    def test_t3_10_f9_netshield_counters_sync_across_popup_and_settings(self) -> None:
        snap = make_vpn_snapshot(
            enabled=True,
            netshield="ads_trackers_malware",
            netshield_ads_blocked=14,
            netshield_trackers_blocked=9,
            netshield_malware_blocked=2,
        )
        with EdgeBrowserManager() as mgr:
            with mgr.new_page(380, 700) as popup:
                popup.open_surface("bookmark_popup.html")
                popup.push_popup_state({"mode": "vpn_menu", "is_incognito": False, "vpn": snap})
                popup.page.click("#vpn-menu-more-btn")
                popup.page.click("#vpn-menu-advanced-btn")
                ptxt = popup.page.inner_text("#vpn-menu-netshield-stats")
                self.assertIn("14", ptxt)
                self.assertIn("9", ptxt)
                self.assertIn("2", ptxt)
            with mgr.new_page(1200, 800) as settings:
                settings.open_surface("settings.html")
                settings.push_settings_state(make_ui_state(vpn=snap, settings_section="vpn", settings_section_seq=1))
                stxt = settings.page.inner_text("#vpn-netshield-counters")
                self.assertIn("14", stxt)
                self.assertIn("9", stxt)
                self.assertIn("2", stxt)

    def test_t3_11_f11_exitlag_fast_vs_slow_plus_f9_netshield_active(self) -> None:
        host_map = {
            "fastshield.test": "127.0.0.1",
            "ads.doubleclick.net": "127.0.0.1",
            "google-analytics.com": "127.0.0.1",
            "malware.wicar.org": "127.0.0.1",
        }
        with (
            MockOriginServer() as origin,
            MockSocks5Server(delay_ms=260, host_map=host_map) as slow,
            MockSocks5Server(delay_ms=0, host_map=host_map) as fast,
        ):
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "slow",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "netshield": "ads_trackers_malware",
                "auto_optimize_route": True,
                "servers": [
                    make_vpn_server("slow", "Slow", "DE", "DE", "Berlin", "socks5", slow.host, slow.port),
                    make_vpn_server("fast", "Fast", "SG", "SG", "Singapore", "socks5", fast.host, fast.port),
                ],
            }
            shield_isolation = {
                "disabled_shield_hosts": ["fastshield.test", "ads.doubleclick.net", "google-analytics.com", "malware.wicar.org"],
                "tracking_prevention": "off",
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides=shield_isolation) as sb:
                sb.launch(f"http://fastshield.test:{origin.port}/multi-asset")
                ok = sb.wait_for(
                    lambda: any(r.path == "/static/app.css" for r in origin.snapshot_requests())
                    and any(r.path == "/probe" and "asset=2" in r.query for r in origin.snapshot_requests()),
                    timeout=12.0,
                )
                self.assertTrue(ok)
                self.assertIsNone(sb.proc.poll())
                self.assertGreater(len([c for c in fast.snapshot_connections() if c.dest_host == "fastshield.test"]), 0)
                self.assertFalse(any(r.path in ("/ads/ad.js", "/collect", "/payload.js") for r in origin.snapshot_requests()))

    def test_t3_12_f3_incognito_ui_guard_plus_f11_binary_state_json_immutable(self) -> None:
        with EdgeBrowserManager() as mgr, mgr.new_page() as ui:
            ui.open_surface("settings.html")
            ui.push_settings_state(make_ui_state(is_incognito=True, settings_section="vpn", settings_section_seq=1))
            guarded = ui.eval_main(
                """() => {
                    const note = document.getElementById('vpn-incognito-note');
                    return Boolean(
                        document.getElementById('vpn-enabled-toggle')?.disabled
                        && document.getElementById('vpn-kill-switch-toggle')?.disabled
                        && document.getElementById('btn-vpn-add-server')?.disabled
                        && note && getComputedStyle(note).display !== 'none'
                    );
                }"""
            )
            self.assertTrue(guarded, "settings.html did not guard VPN mutations in Incognito")

        with MockOriginServer() as origin:
            with BrowserSandbox(vpn_config={"enabled": True, "kill_switch": False, "bypass_domains": [], "servers": []}) as sb:
                before = sb.state_path.read_bytes()
                sb.launch(f"{origin.base_url}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, "Incognito probe request never reached origin")
                sb.terminate()
                self.assertEqual(before, sb.state_path.read_bytes())


if __name__ == "__main__":
    unittest.main()
