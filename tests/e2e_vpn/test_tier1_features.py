"""Tier 1: Isolated happy-path feature tests (55 tests, 5 per feature F1-F11).

All tests are strictly opaque-box:
- UI tests drive real src/ui/{chrome,bookmark_popup,settings}.html in headless msedge.
- Binary tests launch tpt-browser.exe --incognito with isolated LOCALAPPDATA and
  local ephemeral mock origin/SOCKS5/HTTP/MultiHop/DoH servers.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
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
    PatchrightUiPage,
    get_unused_port as _get_unused_port,
    make_ui_state,
    make_vpn_server,
    make_vpn_snapshot,
)


def _find_and_trigger_control(ui: PatchrightUiPage, scope: str, kind_hint: str, keywords: list[str], value_choice: str | None = None) -> bool:
    """Locate a control in `scope` by id/aria-label/text/nearby label and interact with it."""
    return bool(
        ui.eval_main(
            """({ scope, kindHint, keywords, valueChoice }) => {
                const root = document.querySelector(scope) || document.body;
                const re = new RegExp(keywords.join('|'), 'i');
                const EXCLUDED_IDS = new Set([
                    'vpn-srv-name',
                    'vpn-srv-country',
                    'vpn-srv-proto',
                    'vpn-srv-host',
                    'vpn-srv-port',
                    'vpn-srv-user',
                    'vpn-srv-pass',
                    'btn-vpn-add-server',
                ]);
                const candidates = Array.from(
                    root.querySelectorAll('button, select, input, [role="switch"]')
                ).filter((el) => !EXCLUDED_IDS.has(el.id || '') && el.offsetParent !== null);
                const matchEl = (el) => {
                    const id = el.id || '';
                    const aria = el.getAttribute('aria-label') || '';
                    const title = el.title || '';
                    const text = el.textContent || '';
                    const dsKeys = Object.keys(el.dataset || {}).join(' ');
                    const row = el.closest('.setting-row, .menu-item, .vpn-row, .vpn-control-row, .form-field');
                    const rowText = row ? (row.textContent || '') : '';
                    if (re.test(id) || re.test(aria) || re.test(title) || re.test(text) || re.test(dsKeys)) return true;
                    if (row && re.test(rowText)) return true;
                    return false;
                };
                const normVal = (s) => String(s || '').trim().toLowerCase().replace(/_/g, ' ');
                const escapeRe = (s) => s.replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&');
                // Prefer SELECT if valueChoice provided and a matching select exists
                if (valueChoice !== null && valueChoice !== undefined) {
                    const vLow = String(valueChoice).trim().toLowerCase();
                    const targetNorm = normVal(valueChoice);
                    const tokenRe = new RegExp('(?:^|\\\\s)' + escapeRe(targetNorm) + '(?:$|\\\\s)', 'i');
                    const sel = candidates.find((el) => el.tagName === 'SELECT' && matchEl(el));
                    if (sel) {
                        const opts = Array.from(sel.options);
                        const opt = opts.find(
                            (o) => (o.value || '').trim().toLowerCase() === vLow || normVal(o.textContent) === targetNorm
                        ) || opts.find((o) => tokenRe.test(normVal(o.textContent)));
                        if (opt) {
                            sel.value = opt.value;
                            sel.dispatchEvent(new Event('change', { bubbles: true }));
                            return true;
                        }
                    }
                    const btnWithVal = candidates.find(
                        (el) => el.tagName === 'BUTTON' && matchEl(el) && (
                            (el.dataset && (
                                (el.dataset.mode || '').toLowerCase() === vLow
                                || (el.dataset.protocol || '').toLowerCase() === vLow
                                || (el.dataset.value || '').toLowerCase() === vLow
                            ))
                            || normVal(el.textContent) === targetNorm
                        )
                    ) || candidates.find(
                        (el) => el.tagName === 'BUTTON' && matchEl(el) && tokenRe.test(normVal(el.textContent))
                    );
                    if (btnWithVal) {
                        btnWithVal.click();
                        return true;
                    }
                }
                const target = candidates.find((el) => el.tagName !== 'SELECT' && matchEl(el)) || candidates.find(matchEl);
                if (!target) return false;
                if (target.tagName === 'INPUT' && target.type === 'checkbox') {
                    target.checked = !target.checked;
                    target.dispatchEvent(new Event('change', { bubbles: true }));
                    return true;
                }
                if (target.tagName === 'SELECT') {
                    const opts = Array.from(target.options || []);
                    if (opts.length > 1) {
                        target.selectedIndex = (target.selectedIndex + 1) % opts.length;
                        target.dispatchEvent(new Event('change', { bubbles: true }));
                        return true;
                    }
                    if (opts.length === 1 && target.selectedIndex < 0) {
                        target.selectedIndex = 0;
                        target.dispatchEvent(new Event('change', { bubbles: true }));
                        return true;
                    }
                    return false;
                }
                target.click();
                return true;
            }""",
            {"scope": scope, "kindHint": kind_hint, "keywords": keywords, "valueChoice": value_choice},
        )
    )


class _BaseUiTier1(unittest.TestCase):
    _mgr: EdgeBrowserManager

    @classmethod
    def setUpClass(cls) -> None:
        cls._mgr = EdgeBrowserManager()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._mgr.close()

    def setUp(self) -> None:
        self.ui = self._mgr.new_page()

    def tearDown(self) -> None:
        self.ui.close()


class TestTier1F1ToolbarButton(_BaseUiTier1):
    """F1: Toolbar #btn-vpn clickability, state badge & narrow-window visibility."""

    def test_f1_01_btn_vpn_click_emits_show_bookmark_popup_vpn_menu(self) -> None:
        self.ui.open_surface("chrome.html")
        self.ui.push_chrome_state(make_ui_state())
        self.ui.clear_ipc()
        self.ui.page.click("#btn-vpn")
        evs = self.ui.ipc_of_kind("show_bookmark_popup")
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["mode"], "vpn_menu")
        self.assertIsNone(evs[0]["target_id"])
        self.assertGreater(evs[0]["x"], 0)
        self.assertGreater(evs[0]["y"], 0)
        self.assertGreater(evs[0]["anchor_height"], 0)

    def test_f1_02_btn_vpn_disconnected_state_css_and_tooltip(self) -> None:
        self.ui.open_surface("chrome.html")
        self.ui.push_chrome_state(make_ui_state(vpn=make_vpn_snapshot(enabled=False, last_error=None)))
        cls = self.ui.page.get_attribute("#btn-vpn", "class") or ""
        title = self.ui.page.get_attribute("#btn-vpn", "title") or ""
        self.assertNotIn("connected", cls)
        self.assertNotIn("error", cls)
        self.assertRegex(title, r"(?i)disconnected|off")

    def test_f1_03_btn_vpn_connected_state_css_and_tooltip_with_latency(self) -> None:
        self.ui.open_surface("chrome.html")
        self.ui.push_chrome_state(make_ui_state(
            vpn=make_vpn_snapshot(enabled=True, last_error=None, active_server_name="Proton CH #1", latency_ms=14)
        ))
        cls = self.ui.page.get_attribute("#btn-vpn", "class") or ""
        title = self.ui.page.get_attribute("#btn-vpn", "title") or ""
        self.assertIn("connected", cls)
        self.assertNotIn("error", cls)
        self.assertIn("Proton CH #1", title)
        self.assertIn("14 ms", title)

    def test_f1_04_btn_vpn_error_state_css_and_tooltip(self) -> None:
        self.ui.open_surface("chrome.html")
        self.ui.push_chrome_state(make_ui_state(
            vpn=make_vpn_snapshot(enabled=True, last_error="Tunnel unreachable", latency_ms=None)
        ))
        cls = self.ui.page.get_attribute("#btn-vpn", "class") or ""
        title = self.ui.page.get_attribute("#btn-vpn", "title") or ""
        self.assertIn("error", cls)
        self.assertNotIn("connected", cls)
        self.assertIn("Tunnel unreachable", title)

    def test_f1_05_btn_vpn_narrow_640px_with_open_tray_and_find_bar_hittable(self) -> None:
        self.ui.open_surface("chrome.html", width=640, height=200)
        self.ui.push_chrome_state(make_ui_state(
            is_default_browser=False,
            active_download={
                "id": 1, "filename": "report.zip", "state": "in_progress",
                "percent": 40, "bytes_received": 400000, "speed_bytes_per_sec": 100000,
                "eta_seconds": 5, "can_resume": True,
            },
            active_downloads_count=1,
            vpn=make_vpn_snapshot(enabled=True, latency_ms=19, active_server_name="Proton CH #1"),
        ))
        has_find_bar = self.ui.eval_main(
            """() => {
                const fb = document.getElementById('find-bar');
                if (!fb) return false;
                fb.classList.add('open');
                return true;
            }"""
        )
        self.assertTrue(has_find_bar, "Expected #find-bar in chrome.html")
        box = self.ui.bounding_box("#btn-vpn")
        self.assertIsNotNone(box)
        assert box is not None
        self.assertGreaterEqual(box["width"], 24.0)
        self.assertLessEqual(box["right"], 640.0)
        self.assertTrue(
            self.ui.element_from_point_hits("#btn-vpn"),
            f"#btn-vpn is clipped or covered at 640px: {box}",
        )


class TestTier1F2VpnMenuPopup(_BaseUiTier1):
    """F2: vpn_menu popup state sync, error feedback & non-destructive DOM interaction."""

    def test_f2_01_vpn_menu_connect_and_disconnect_toggle_emit_ipc(self) -> None:
        self.ui.open_surface("bookmark_popup.html", width=360, height=640)
        self.ui.push_popup_state({"mode": "vpn_menu", "is_incognito": False, "vpn": make_vpn_snapshot(enabled=False)})
        self.ui.clear_ipc()
        self.ui.page.click("#vpn-menu-toggle-btn")
        evs = self.ui.ipc_of_kind("toggle_vpn")
        self.assertEqual(len(evs), 1)
        self.assertIs(evs[0]["enabled"], True)

        self.ui.push_popup_state({"mode": "vpn_menu", "is_incognito": False, "vpn": make_vpn_snapshot(enabled=True)})
        self.ui.clear_ipc()
        self.ui.page.click("#vpn-menu-toggle-btn")
        evs = self.ui.ipc_of_kind("toggle_vpn")
        self.assertEqual(len(evs), 1)
        self.assertIs(evs[0]["enabled"], False)

    def test_f2_02_vpn_menu_proton_exitlag_controls_present_and_emit_ipc(self) -> None:
        self.ui.open_surface("bookmark_popup.html", width=380, height=700)
        self.ui.push_popup_state({"mode": "vpn_menu", "is_incognito": False, "vpn": make_vpn_snapshot(enabled=True)})
        self.ui.page.click("#vpn-menu-more-btn")
        self.ui.page.click("#vpn-menu-advanced-btn")
        self.ui.clear_ipc()
        self.assertTrue(
            _find_and_trigger_control(self.ui, "#main-card", "quick_connect_vpn", ["quick.?connect", "fastest"]),
            "Quick Connect control missing in vpn_menu",
        )
        self.assertTrue(self.ui.ipc_of_kind("quick_connect_vpn"), "quick_connect_vpn IPC not emitted")

        self.ui.clear_ipc()
        self.assertTrue(
            _find_and_trigger_control(self.ui, "#main-card", "optimize_vpn_route", ["optimi[sz]e", "exitlag"]),
            "ExitLag Optimize control missing in vpn_menu",
        )
        self.assertTrue(self.ui.ipc_of_kind("optimize_vpn_route"), "optimize_vpn_route IPC not emitted")

    def test_f2_03_vpn_menu_non_destructive_dom_preserves_focus_across_state_updates(self) -> None:
        self.ui.open_surface("bookmark_popup.html", width=360, height=640)
        snap = make_vpn_snapshot(enabled=True, latency_ms=22, rx_bytes=2048)
        self.ui.push_popup_state({"mode": "vpn_menu", "is_incognito": False, "vpn": snap})
        self.ui.page.click("#vpn-menu-more-btn")
        self.ui.eval_main(
            """() => {
                const items = Array.from(document.querySelectorAll('#main-card .menu-item'));
                const ks = items.find((el) => /kill switch/i.test(el.textContent || '')) || items[0];
                if (ks) {
                    ks.focus();
                    window.__focusedTargetRef = ks;
                }
            }"""
        )
        # Push live telemetry update while menu is open
        snap2 = make_vpn_snapshot(enabled=True, latency_ms=17, rx_bytes=8192)
        self.ui.push_popup_state({"mode": "vpn_menu", "is_incognito": False, "vpn": snap2})
        preserved = self.ui.eval_main(
            "() => Boolean(window.__focusedTargetRef && document.activeElement === window.__focusedTargetRef)"
        )
        self.assertTrue(preserved, "vpn_menu wiped DOM and destroyed keyboard focus on __veloSetPopupState update")

    def test_f2_04_vpn_menu_shows_last_error_when_disconnected_and_test_emits_ipc(self) -> None:
        self.ui.open_surface("bookmark_popup.html", width=360, height=640)
        self.ui.push_popup_state({
            "mode": "vpn_menu",
            "is_incognito": False,
            "vpn": make_vpn_snapshot(enabled=False, last_error="Probe timeout after 1500ms"),
        })
        body_text = self.ui.page.inner_text("#main-card")
        self.assertIn("Probe timeout after 1500ms", body_text)
        self.ui.page.click("#vpn-menu-more-btn")
        self.ui.page.click("#vpn-menu-advanced-btn")
        self.ui.clear_ipc()
        self.assertTrue(_find_and_trigger_control(self.ui, "#main-card", "test_vpn_connection", [r"\btest\b", "vpn-menu-test-btn"]))
        self.assertTrue(self.ui.ipc_of_kind("test_vpn_connection"))

    def test_f2_05_vpn_menu_check_ip_navigates_to_ipleak_and_settings_opens_vpn(self) -> None:
        self.ui.open_surface("bookmark_popup.html", width=360, height=640)
        self.ui.push_popup_state({"mode": "vpn_menu", "is_incognito": False, "vpn": make_vpn_snapshot(enabled=True)})
        self.ui.page.click("#vpn-menu-more-btn")
        self.ui.page.click("#vpn-menu-advanced-btn")
        self.ui.clear_ipc()
        self.assertTrue(_find_and_trigger_control(self.ui, "#main-card", "navigate", ["check ip", "ipleak", "leak"]))
        nav = self.ui.ipc_of_kind("navigate")
        self.assertTrue(nav, "navigate IPC not emitted")
        self.assertIn("ipleak.net", nav[0]["input"].lower())

        self.ui.clear_ipc()
        self.assertTrue(_find_and_trigger_control(self.ui, "#main-card", "open_settings", ["settings"]))
        op = self.ui.ipc_of_kind("open_settings")
        self.assertTrue(op, "open_settings IPC not emitted")
        self.assertEqual(op[0].get("site"), "vpn")


class TestTier1F3SettingsSection(_BaseUiTier1):
    """F3: settings.html #vpn-section controls, Add Server & persistence UI."""

    def test_f3_01_settings_toggles_doh_and_bypass_save_emit_ipc(self) -> None:
        self.ui.open_surface("settings.html")
        self.ui.push_settings_state(make_ui_state(vpn=make_vpn_snapshot(enabled=False, kill_switch=False), settings_section="vpn", settings_section_seq=1))
        self.ui.clear_ipc()
        self.ui.eval_main("() => { const e = document.getElementById('vpn-enabled-toggle'); e.checked = true; e.dispatchEvent(new Event('change')); }")
        self.ui.eval_main("() => { const e = document.getElementById('vpn-kill-switch-toggle'); e.checked = true; e.dispatchEvent(new Event('change')); }")
        self.ui.page.select_option("#vpn-doh-select", "quad9")
        self.ui.page.fill("#vpn-bypass-input", "localhost, *.corp.local")
        self.ui.page.click("#btn-vpn-save-bypass")

        self.assertEqual(self.ui.ipc_of_kind("toggle_vpn")[0]["enabled"], True)
        self.assertEqual(self.ui.ipc_of_kind("set_vpn_kill_switch")[0]["enabled"], True)
        self.assertEqual(self.ui.ipc_of_kind("set_doh_provider")[0]["provider"], "quad9")
        self.assertEqual(
            self.ui.ipc_of_kind("set_vpn_bypass_domains")[0]["domains"],
            ["localhost", "*.corp.local"],
        )

    def test_f3_02_settings_add_and_remove_custom_server_emit_ipc(self) -> None:
        self.ui.open_surface("settings.html")
        self.ui.push_settings_state(make_ui_state(settings_section="vpn", settings_section_seq=1))
        self.ui.clear_ipc()
        self.ui.page.fill("#vpn-srv-name", "My Custom CH")
        self.ui.page.fill("#vpn-srv-country", "CH")
        self.ui.page.select_option("#vpn-srv-proto", "socks5")
        self.ui.page.fill("#vpn-srv-host", "127.0.0.1")
        self.ui.page.fill("#vpn-srv-port", "1085")
        self.ui.page.fill("#vpn-srv-user", "u1")
        self.ui.page.fill("#vpn-srv-pass", "p1")
        self.ui.page.click("#btn-vpn-add-server")
        adds = self.ui.ipc_of_kind("add_vpn_server")
        self.assertEqual(len(adds), 1)
        self.assertEqual(adds[0]["name"], "My Custom CH")
        self.assertEqual(adds[0]["host"], "127.0.0.1")
        self.assertEqual(adds[0]["port"], 1085)

        self.ui.clear_ipc()
        self.ui.page.locator("#vpn-servers-list button", has_text="Remove").first.click()
        rems = self.ui.ipc_of_kind("remove_vpn_server")
        self.assertEqual(len(rems), 1)
        self.assertEqual(rems[0]["id"], "proton-ch")

    def test_f3_03_settings_proton_exitlag_controls_present_and_emit_ipc(self) -> None:
        self.ui.open_surface("settings.html")
        self.ui.push_settings_state(make_ui_state(vpn=make_vpn_snapshot(enabled=True), settings_section="vpn", settings_section_seq=1))
        self.ui.clear_ipc()

        self.assertTrue(_find_and_trigger_control(self.ui, "#vpn-section", "set_net_shield_mode", ["net.?shield"], "malware_only"))
        self.assertTrue(self.ui.ipc_of_kind("set_net_shield_mode"), "set_net_shield_mode IPC missing")

        self.ui.clear_ipc()
        self.assertTrue(_find_and_trigger_control(self.ui, "#vpn-section", "set_vpn_multihop", ["secure.?core", "multi.?hop"]))
        self.assertTrue(self.ui.ipc_of_kind("set_vpn_multihop"), "set_vpn_multihop IPC missing")

        self.ui.clear_ipc()
        self.assertTrue(_find_and_trigger_control(self.ui, "#vpn-section", "set_vpn_protocol_port", ["protocol"], "http"))
        self.assertTrue(self.ui.ipc_of_kind("set_vpn_protocol_port"), "set_vpn_protocol_port IPC missing")

        self.ui.clear_ipc()
        self.assertTrue(_find_and_trigger_control(self.ui, "#vpn-section", "optimize_vpn_route", ["optimi[sz]e", "exitlag"]))
        self.assertTrue(self.ui.ipc_of_kind("optimize_vpn_route"), "optimize_vpn_route IPC missing")

    def test_f3_04_settings_section_vpn_scrolls_into_view(self) -> None:
        self.ui.open_surface("settings.html", width=1200, height=600)
        self.ui.push_settings_state(make_ui_state(settings_section="vpn", settings_section_seq=1))
        self.ui.page.wait_for_timeout(150)
        rect = self.ui.bounding_box("#vpn-section")
        self.assertIsNotNone(rect)
        assert rect is not None
        self.assertGreater(rect["width"], 0.0, f"#vpn-section is hidden: {rect}")
        self.assertGreater(rect["height"], 0.0, f"#vpn-section is hidden: {rect}")
        self.assertLess(rect["top"], 500.0, f"#vpn-section did not scroll into view: {rect}")

    def test_f3_05_settings_search_filter_shows_matching_vpn_server_items(self) -> None:
        self.ui.open_surface("settings.html")
        self.ui.push_settings_state(make_ui_state())
        self.ui.page.fill("#settings-search", "Zurich")
        vis = self.ui.eval_main(
            """() => Array.from(document.querySelectorAll('#vpn-servers-list .ext-item')).map((el) => ({
                text: el.textContent || '',
                visible: el.offsetParent !== null && getComputedStyle(el).display !== 'none'
            }))"""
        )
        self.assertGreaterEqual(len(vis), 2)
        ch = [v for v in vis if "Proton CH" in v["text"]]
        us = [v for v in vis if "Proton US" in v["text"]]
        self.assertTrue(ch and ch[0]["visible"], f"Matching server row hidden: {vis}")
        self.assertTrue(us and not us[0]["visible"], f"Non-matching server row not filtered out: {vis}")


class TestTier1F4OutOfBoxConnectivity(unittest.TestCase):
    """F4: Out-of-the-box connectivity (no localhost-only blackhole when no daemon runs)."""

    def test_f4_01_browser_enabled_no_external_daemon_reaches_local_origin(self) -> None:
        with MockOriginServer(host="127.0.0.2") as origin:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "proton-local",
                "kill_switch": False,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "servers": [],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"{origin.base_url}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, "Browser blackholed traffic with default enabled VPN and no local daemon")

    def test_f4_02_discover_vpn_servers_ui_control_emits_ipc(self) -> None:
        with PatchrightUiPage_ctx("settings.html") as ui:
            ui.push_settings_state(make_ui_state(settings_section="vpn", settings_section_seq=1))
            ui.clear_ipc()
            self.assertTrue(
                _find_and_trigger_control(ui, "#vpn-section", "discover_vpn_servers", ["discover", "detect", "scan"]),
                "Discover VPN servers control missing in #vpn-section",
            )
            self.assertTrue(ui.ipc_of_kind("discover_vpn_servers"), "discover_vpn_servers IPC not emitted")

    def test_f4_03_ui_displays_direct_doh_or_fallback_reachable_status(self) -> None:
        with PatchrightUiPage_ctx("bookmark_popup.html", width=360, height=640) as ui:
            # 1) Direct DoH mode shows .is-doh and explicitly states IP is not hidden
            ui.push_popup_state({
                "mode": "vpn_menu",
                "is_incognito": False,
                "vpn": make_vpn_snapshot(
                    enabled=True,
                    active_server_id="direct-doh",
                    active_server_name="Direct Encrypted DoH",
                    fallback_active=False,
                    last_error=None,
                ),
            })
            doh_txt = ui.page.inner_text("#vpn-menu-title")
            self.assertRegex(doh_txt, r"(?i)Encrypted DNS Only|IP Not Hidden")
            is_doh = ui.eval_main("() => Boolean(document.querySelector('.vpn-hero.is-doh'))")
            self.assertTrue(is_doh, "Expected .vpn-hero.is-doh class for Direct DoH status")

            # 2) Fallback active (proxy failed with Kill Switch OFF) shows .is-error and Real IP Exposed warning
            ui.push_popup_state({
                "mode": "vpn_menu",
                "is_incognito": False,
                "vpn": make_vpn_snapshot(
                    enabled=True,
                    active_server_id="direct-doh",
                    active_server_name="Direct Encrypted DoH",
                    fallback_active=True,
                    last_error="Upstream unreachable",
                ),
            })
            fb_txt = ui.page.inner_text("#vpn-menu-title")
            self.assertRegex(fb_txt, r"(?i)Fallback Active|Real IP Exposed")
            is_err = ui.eval_main("() => Boolean(document.querySelector('.vpn-hero.is-error'))")
            self.assertTrue(is_err, "Expected .vpn-hero.is-error class when fallback_active is true")

    def test_f4_04_browser_http11_query_only_and_keepalive_subresources(self) -> None:
        host_map = {
            "assets.test": "127.0.0.1",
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
                "bypass_domains": [],
                "netshield": "off",
                "servers": [
                    make_vpn_server("s1", "S1", "CH", "CH", "Zurich", "socks5", socks.host, socks.port),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"http://assets.test:{origin.port}/multi-asset")
                ok = sb.wait_for(
                    lambda: any(r.path == "/" and "query_script" in r.query for r in origin.snapshot_requests())
                    and any(r.path == "/probe" and "asset=2" in r.query for r in origin.snapshot_requests()),
                    timeout=12.0,
                )
                self.assertTrue(ok, f"Query-only/keep-alive subresources missing: {origin.snapshot_requests()}")

    def test_f4_05_browser_dead_preset_with_kill_switch_off_reaches_origin(self) -> None:
        unused_port = _get_unused_port()
        with MockOriginServer(host="127.0.0.2") as origin:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "dead-local",
                "kill_switch": False,
                "doh_provider": "system",
                "bypass_domains": [],
                "servers": [
                    make_vpn_server("dead-local", "Dead Local", "US", "US", "NYC", "socks5", "127.0.0.1", unused_port),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"{origin.base_url}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, "Browser failed to fall back when kill_switch=False and upstream closed")


class TestTier1F5MultiRegionAndQuickConnect(unittest.TestCase):
    """F5: Multi-region country/city picker metadata & Quick Connect."""

    def test_f5_01_vpn_menu_renders_country_city_load_and_ping(self) -> None:
        with PatchrightUiPage_ctx("bookmark_popup.html", width=380, height=680) as ui:
            ui.push_popup_state({"mode": "vpn_menu", "is_incognito": False, "vpn": make_vpn_snapshot(enabled=True)})
            ui.page.click("#vpn-menu-more-btn")
            txt = ui.page.inner_text("#main-card")
            self.assertIn("Zurich", txt)
            self.assertIn("24%", txt)
            self.assertIn("18 ms", txt)

    def test_f5_02_settings_renders_country_city_load_and_ping(self) -> None:
        with PatchrightUiPage_ctx("settings.html") as ui:
            ui.push_settings_state(make_ui_state(settings_section="vpn", settings_section_seq=1))
            txt = ui.page.inner_text("#vpn-servers-list")
            self.assertIn("Zurich", txt)
            self.assertIn("24%", txt)
            self.assertIn("18 ms", txt)

    def test_f5_03_quick_connect_ipc_and_ui_sync(self) -> None:
        with PatchrightUiPage_ctx("bookmark_popup.html", width=380, height=680) as ui:
            ui.push_popup_state({"mode": "vpn_menu", "is_incognito": False, "vpn": make_vpn_snapshot(enabled=False)})
            ui.page.click("#vpn-menu-more-btn")
            ui.clear_ipc()
            self.assertTrue(_find_and_trigger_control(ui, "#main-card", "quick_connect_vpn", ["quick.?connect", "fastest"]))
            self.assertTrue(ui.ipc_of_kind("quick_connect_vpn"))
            ui.push_popup_state({
                "mode": "vpn_menu",
                "is_incognito": False,
                "vpn": make_vpn_snapshot(enabled=True, active_server_id="proton-us", active_server_name="Proton US #2"),
            })
            self.assertIn("Proton US #2", ui.page.inner_text("#main-card"))

    def test_f5_04_select_vpn_server_emits_ipc_for_specific_region(self) -> None:
        with PatchrightUiPage_ctx("bookmark_popup.html", width=380, height=680) as ui:
            ui.push_popup_state({"mode": "vpn_menu", "is_incognito": False, "vpn": make_vpn_snapshot()})
            ui.page.click("#vpn-menu-more-btn")
            us_chev = ui.page.locator('#vpn-menu-servers-list .vpn-country-group[data-country-code="US"] .vpn-country-chev-btn')
            if us_chev.count() > 0 and us_chev.get_attribute("aria-expanded") != "true":
                us_chev.click()
            ui.clear_ipc()
            ui.page.locator("#main-card .menu-item", has_text="Proton US #2").first.click()
            sels = ui.ipc_of_kind("select_vpn_server")
            self.assertEqual(len(sels), 1)
            self.assertEqual(sels[0]["id"], "proton-us")

    def test_f5_05_browser_routes_through_selected_region_socks5_server(self) -> None:
        with (
            MockOriginServer() as origin,
            MockSocks5Server(host_map={"region.test": "127.0.0.1"}) as us_proxy,
            MockSocks5Server(host_map={"region.test": "127.0.0.1"}) as ch_proxy,
        ):
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "ch-zurich",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "auto_optimize_route": False,
                "servers": [
                    make_vpn_server("us-east", "US East", "US", "US", "NYC", "socks5", us_proxy.host, us_proxy.port),
                    make_vpn_server("ch-zurich", "CH Zurich", "CH", "CH", "Zurich", "socks5", ch_proxy.host, ch_proxy.port),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"http://region.test:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, "Origin did not receive /probe via selected CH proxy")
                self.assertGreater(len(ch_proxy.snapshot_connections()), 0)
                self.assertEqual(len(us_proxy.snapshot_connections()), 0)


class TestTier1F6KillSwitch(unittest.TestCase):
    """F6: Kill Switch UI toggle, Blocked badge, and live traffic blocking vs fallback."""

    def test_f6_01_kill_switch_toggle_in_popup_and_settings_emits_ipc(self) -> None:
        with PatchrightUiPage_ctx("bookmark_popup.html", width=360, height=640) as ui:
            ui.push_popup_state({"mode": "vpn_menu", "is_incognito": False, "vpn": make_vpn_snapshot(kill_switch=True)})
            ui.page.click("#vpn-menu-more-btn")
            ui.clear_ipc()
            ui.page.locator("#main-card .menu-item", has_text="Kill Switch").first.click()
            evs = ui.ipc_of_kind("set_vpn_kill_switch")
            self.assertEqual(len(evs), 1)
            self.assertIs(evs[0]["enabled"], False)

    def test_f6_02_settings_shows_blocked_badge_and_count_on_kill_switch_error(self) -> None:
        with PatchrightUiPage_ctx("settings.html") as ui:
            ui.push_settings_state(make_ui_state(
                vpn=make_vpn_snapshot(enabled=True, kill_switch=True, last_error="503 Blocked", blocked_conns=4),
                settings_section="vpn",
                settings_section_seq=1,
            ))
            self.assertEqual(ui.page.inner_text("#vpn-status-badge").strip(), "Blocked")
            self.assertIn("4", ui.page.inner_text("#vpn-telemetry-desc"))

    def test_f6_03_browser_kill_switch_on_dead_proxy_blocks_non_bypassed_origin(self) -> None:
        dead_port = _get_unused_port()
        with MockOriginServer(host="127.0.0.2") as origin:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "dead-custom",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "auto_optimize_route": False,
                "servers": [
                    make_vpn_server("dead-custom", "Dead Custom", "CH", "CH", "Zurich", "socks5", "127.0.0.1", dead_port),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"http://127.0.0.2:{origin.port}/probe")
                sb.assert_stays_alive_and_blocked(
                    lambda: len(origin.snapshot_requests()) == 0,
                    wait_sec=3.5,
                    failure_msg=lambda: f"Kill Switch ON leaked request to origin: {origin.snapshot_requests()}",
                )

    def test_f6_04_browser_kill_switch_off_dead_proxy_falls_back_to_origin(self) -> None:
        dead_port = _get_unused_port()
        with MockOriginServer(host="127.0.0.2") as origin:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "dead-custom",
                "kill_switch": False,
                "doh_provider": "system",
                "bypass_domains": [],
                "auto_optimize_route": False,
                "servers": [
                    make_vpn_server("dead-custom", "Dead Custom", "CH", "CH", "Zurich", "socks5", "127.0.0.1", dead_port),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"http://127.0.0.2:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, "Kill Switch OFF should fall back to direct connection")

    def test_f6_05_browser_kill_switch_on_live_proxy_allows_traffic(self) -> None:
        with MockOriginServer() as origin, MockSocks5Server(host_map={"live.test": "127.0.0.1"}) as socks:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "live-s",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "servers": [make_vpn_server("live-s", "Live", "CH", "CH", "Zurich", "socks5", socks.host, socks.port)],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"http://live.test:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, "Kill Switch ON with live proxy failed to reach origin")


class TestTier1F7SplitTunneling(unittest.TestCase):
    """F7: Split Tunneling bypass domains UI and direct routing."""

    def test_f7_01_settings_save_bypass_domains_exact_wildcard_cidr(self) -> None:
        with PatchrightUiPage_ctx("settings.html") as ui:
            ui.push_settings_state(make_ui_state(settings_section="vpn", settings_section_seq=1))
            ui.clear_ipc()
            ui.page.fill("#vpn-bypass-input", "localhost, *.internal.test, 10.0.0.0/8")
            ui.page.click("#btn-vpn-save-bypass")
            evs = ui.ipc_of_kind("set_vpn_bypass_domains")
            self.assertEqual(len(evs), 1)
            self.assertEqual(evs[0]["domains"], ["localhost", "*.internal.test", "10.0.0.0/8"])

    def test_f7_02_browser_exact_bypass_reaches_origin_with_kill_switch_on_dead_proxy(self) -> None:
        dead_port = _get_unused_port()
        with MockOriginServer(host="127.0.0.2") as origin:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "dead-custom",
                "kill_switch": True,
                "doh_provider": "system",
                "bypass_domains": ["127.0.0.2"],
                "auto_optimize_route": False,
                "servers": [make_vpn_server("dead-custom", "Dead", "CH", "CH", "Zurich", "socks5", "127.0.0.1", dead_port)],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"http://127.0.0.2:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, "Bypassed 127.0.0.2 did not reach origin directly")

    def test_f7_03_browser_wildcard_bypass_skips_live_proxy(self) -> None:
        with (
            MockOriginServer(host="127.0.0.2") as origin,
            MockDohServer(records={"sub.split-bypass.test": "127.0.0.2"}) as doh,
            MockSocks5Server(host_map={"sub.split-bypass.test": "127.0.0.2"}) as socks,
        ):
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "live-s",
                "kill_switch": True,
                "doh_provider": "custom",
                "doh_custom_url": doh.url,
                "bypass_domains": ["*.split-bypass.test"],
                "servers": [make_vpn_server("live-s", "Live", "CH", "CH", "Zurich", "socks5", socks.host, socks.port)],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"http://sub.split-bypass.test:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, "Wildcard *.split-bypass.test bypass did not reach origin")
                self.assertEqual(len(socks.snapshot_connections()), 0, "Bypassed *.split-bypass.test went through proxy")
                self.assertTrue(
                    any(q.qname.lower() == "sub.split-bypass.test" for q in doh.snapshot_queries()),
                    f"Expected DoH lookup for bypassed host, got {doh.snapshot_queries()}",
                )

    def test_f7_04_browser_cidr_bypass_skips_live_proxy(self) -> None:
        with MockOriginServer(host="127.0.0.2") as origin, MockSocks5Server() as socks:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "live-s",
                "kill_switch": True,
                "doh_provider": "system",
                "bypass_domains": ["127.0.0.0/8"],
                "servers": [make_vpn_server("live-s", "Live", "CH", "CH", "Zurich", "socks5", socks.host, socks.port)],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"http://127.0.0.2:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, "CIDR 127.0.0.0/8 bypass did not reach origin")
                self.assertEqual(len(socks.snapshot_connections()), 0, "Bypassed CIDR hit proxy")

    def test_f7_05_browser_non_bypassed_host_still_uses_proxy(self) -> None:
        with MockOriginServer() as origin, MockSocks5Server(host_map={"proxied.test": "127.0.0.1"}) as socks:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "live-s",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": ["other.local"],
                "servers": [make_vpn_server("live-s", "Live", "CH", "CH", "Zurich", "socks5", socks.host, socks.port)],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"http://proxied.test:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok)
                self.assertTrue(any(c.dest_host == "proxied.test" for c in socks.snapshot_connections()))


class TestTier1F8DnsDohAndWebRtc(unittest.TestCase):
    """F8: DoH provider selection, ipleak.net target, ATYP=0x03 remote DNS & WebRTC guard."""

    def test_f8_01_settings_doh_provider_selection_emits_all_providers(self) -> None:
        with PatchrightUiPage_ctx("settings.html") as ui:
            ui.push_settings_state(make_ui_state(settings_section="vpn", settings_section_seq=1))
            for prov in ["quad9", "mullvad", "adguard", "system", "cloudflare"]:
                ui.clear_ipc()
                ui.page.select_option("#vpn-doh-select", prov)
                evs = ui.ipc_of_kind("set_doh_provider")
                self.assertEqual(len(evs), 1)
                self.assertEqual(evs[0]["provider"], prov)

    def test_f8_02_vpn_menu_leak_check_targets_ipleak_net(self) -> None:
        with PatchrightUiPage_ctx("bookmark_popup.html", width=360, height=640) as ui:
            ui.push_popup_state({"mode": "vpn_menu", "is_incognito": False, "vpn": make_vpn_snapshot(enabled=True)})
            ui.page.click("#vpn-menu-more-btn")
            ui.page.click("#vpn-menu-advanced-btn")
            ui.clear_ipc()
            self.assertTrue(_find_and_trigger_control(ui, "#main-card", "navigate", ["check ip", "ipleak", "leak"]))
            navs = ui.ipc_of_kind("navigate")
            self.assertEqual(len(navs), 1)
            self.assertRegex(navs[0]["input"].rstrip("/"), r"^https?://ipleak\.net$")

    def test_f8_03_browser_socks5_sends_atyp03_hostname_no_local_dns_leak(self) -> None:
        with MockOriginServer() as origin, MockSocks5Server(host_map={"dns-leak-check.test": "127.0.0.1"}) as socks:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "live-s",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "servers": [make_vpn_server("live-s", "Live", "CH", "CH", "Zurich", "socks5", socks.host, socks.port)],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"http://dns-leak-check.test:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok)
                conns = [c for c in socks.snapshot_connections() if c.dest_host == "dns-leak-check.test"]
                self.assertTrue(conns, f"Expected ATYP=0x03 hostname connection, got {socks.snapshot_connections()}")
                self.assertEqual(conns[0].atyp, 0x03)

    def test_f8_04_browser_webrtc_check_zero_local_host_ice_candidates(self) -> None:
        with MockOriginServer() as origin, MockSocks5Server(host_map={"webrtc.test": "127.0.0.1"}) as socks:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "live-s",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "servers": [make_vpn_server("live-s", "Live", "CH", "CH", "Zurich", "socks5", socks.host, socks.port)],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"http://webrtc.test:{origin.port}/webrtc-check")
                ok = sb.wait_for(lambda: any(r.path == "/echo" and r.method == "POST" for r in origin.snapshot_requests()), timeout=12.0)
                self.assertTrue(ok, "WebRTC check page did not post ICE candidate report to /echo")
                post_req = [r for r in origin.snapshot_requests() if r.path == "/echo" and r.method == "POST"][0]
                report = json.loads(post_req.body.decode("utf-8"))
                self.assertIsNone(report.get("error"), f"WebRTC probe errored: {report}")
                host_cands = [c for c in report.get("candidates", []) if " typ host" in c or " typ srflx" in c]
                self.assertEqual(host_cands, [], f"WebRTC leaked local ICE candidates: {host_cands}")

    def test_f8_05_direct_doh_mode_selectable_and_routes_without_socks_daemon(self) -> None:
        with (
            MockOriginServer(host="127.0.0.2") as origin,
            MockDohServer(records={"directdoh.test": "127.0.0.2"}) as doh,
        ):
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "direct-doh",
                "kill_switch": True,
                "doh_provider": "custom",
                "doh_custom_url": doh.url,
                "bypass_domains": [],
                "servers": [
                    make_vpn_server("direct-doh", "Direct DoH", "INTL", "INTL", "Auto", "direct_doh", "127.0.0.1", 0, builtin=True),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"http://directdoh.test:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, "DirectDoh mode failed to reach origin")
                self.assertTrue(
                    any(q.qname.lower() == "directdoh.test" for q in doh.snapshot_queries()),
                    f"DirectDoh did not query MockDohServer: {doh.snapshot_queries()}",
                )


class TestTier1F9NetShield(unittest.TestCase):
    """F9: NetShield ad/tracker/malware blocking & counters."""

    def test_f9_01_ui_netshield_mode_switch_emits_ipc(self) -> None:
        with PatchrightUiPage_ctx("settings.html") as ui:
            ui.push_settings_state(make_ui_state(settings_section="vpn", settings_section_seq=1))
            for mode in ["malware_only", "ads_trackers_malware", "off"]:
                ui.clear_ipc()
                self.assertTrue(
                    _find_and_trigger_control(ui, "#vpn-section", "set_net_shield_mode", ["net.?shield"], mode),
                    f"NetShield mode selector/button for {mode} missing",
                )
                evs = ui.ipc_of_kind("set_net_shield_mode")
                self.assertTrue(evs and evs[0]["mode"] == mode, f"Expected {mode}, got {evs}")

    def test_f9_02_ui_displays_netshield_block_counters(self) -> None:
        with PatchrightUiPage_ctx("bookmark_popup.html", width=380, height=700) as ui:
            ui.push_popup_state({
                "mode": "vpn_menu",
                "is_incognito": False,
                "vpn": make_vpn_snapshot(
                    enabled=True,
                    netshield="ads_trackers_malware",
                    netshield_ads_blocked=12,
                    netshield_trackers_blocked=7,
                    netshield_malware_blocked=3,
                ),
            })
            ui.page.click("#vpn-menu-more-btn")
            ui.page.click("#vpn-menu-advanced-btn")
            txt = ui.page.inner_text("#vpn-menu-netshield-stats")
            self.assertIn("12", txt)
            self.assertIn("7", txt)
            self.assertIn("3", txt)

    def test_f9_03_browser_netshield_ads_trackers_malware_blocks_ad_tracker_malware(self) -> None:
        host_map = {
            "clean.test": "127.0.0.1",
            "ads.doubleclick.net": "127.0.0.1",
            "google-analytics.com": "127.0.0.1",
            "malware.wicar.org": "127.0.0.1",
        }
        with MockOriginServer() as origin, MockSocks5Server(host_map=host_map) as socks:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "live-s",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "netshield": "ads_trackers_malware",
                "servers": [make_vpn_server("live-s", "Live", "CH", "CH", "Zurich", "socks5", socks.host, socks.port)],
            }
            shield_isolation = {
                "disabled_shield_hosts": ["clean.test", "ads.doubleclick.net", "google-analytics.com", "malware.wicar.org"],
                "tracking_prevention": "off",
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides=shield_isolation) as sb:
                sb.launch(f"http://clean.test:{origin.port}/multi-asset")
                ok = sb.wait_for(
                    lambda: any(r.path == "/static/app.css" for r in origin.snapshot_requests())
                    and any(r.path == "/probe" and "asset=2" in r.query for r in origin.snapshot_requests()),
                    timeout=10.0,
                )
                self.assertTrue(ok, "Clean subresources did not complete")
                self.assertIsNone(sb.proc.poll() if sb.proc else 0, "Browser exited unexpectedly")
                reqs = origin.snapshot_requests()
                blocked_hits = [r for r in reqs if r.path in ("/ads/ad.js", "/collect", "/payload.js")]
                self.assertEqual(blocked_hits, [], f"NetShield failed to block ad/tracker/malware requests: {blocked_hits}")

    def test_f9_04_browser_netshield_malware_only_blocks_malware_allows_ads(self) -> None:
        host_map = {
            "clean.test": "127.0.0.1",
            "ads.doubleclick.net": "127.0.0.1",
            "google-analytics.com": "127.0.0.1",
            "malware.wicar.org": "127.0.0.1",
        }
        with MockOriginServer() as origin, MockSocks5Server(host_map=host_map) as socks:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "live-s",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "netshield": "malware_only",
                "servers": [make_vpn_server("live-s", "Live", "CH", "CH", "Zurich", "socks5", socks.host, socks.port)],
            }
            shield_isolation = {
                "disabled_shield_hosts": ["clean.test", "ads.doubleclick.net", "google-analytics.com", "malware.wicar.org"],
                "tracking_prevention": "off",
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides=shield_isolation) as sb:
                sb.launch(f"http://clean.test:{origin.port}/multi-asset")
                ok = sb.wait_for(
                    lambda: any(r.path == "/ads/ad.js" for r in origin.snapshot_requests())
                    and any(r.path == "/probe" and "asset=2" in r.query for r in origin.snapshot_requests()),
                    timeout=10.0,
                )
                self.assertTrue(ok, "MalwareOnly should allow ad script and trailing fetch subresource")
                self.assertIsNone(sb.proc.poll() if sb.proc else 0, "Browser exited unexpectedly")
                malware_hits = [r for r in origin.snapshot_requests() if r.path == "/payload.js"]
                self.assertEqual(malware_hits, [], f"MalwareOnly failed to block malware payload: {malware_hits}")

    def test_f9_05_browser_netshield_off_allows_clean_and_subresources(self) -> None:
        host_map = {
            "clean.test": "127.0.0.1",
            "ads.doubleclick.net": "127.0.0.1",
            "google-analytics.com": "127.0.0.1",
            "malware.wicar.org": "127.0.0.1",
        }
        with MockOriginServer() as origin, MockSocks5Server(host_map=host_map) as socks:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "live-s",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "netshield": "off",
                "servers": [make_vpn_server("live-s", "Live", "CH", "CH", "Zurich", "socks5", socks.host, socks.port)],
            }
            shield_isolation = {
                "disabled_shield_hosts": ["clean.test", "ads.doubleclick.net", "google-analytics.com", "malware.wicar.org"],
                "tracking_prevention": "off",
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides=shield_isolation) as sb:
                sb.launch(f"http://clean.test:{origin.port}/multi-asset")
                ok = sb.wait_for(lambda: any(r.path == "/static/app.css" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok)
                # Ensure malware/ad under netshield=off isn't blocked by VPN proxy hook
                ok_mal = sb.wait_for(lambda: any(r.path == "/payload.js" for r in origin.snapshot_requests()), timeout=6.0)
                self.assertTrue(ok_mal, "NetShield Off unexpectedly blocked /payload.js")


class TestTier1F10MultiHopAndProtocolPort(unittest.TestCase):
    """F10: Secure Core multi-hop & Protocol/Port selection."""

    def test_f10_01_ui_multihop_toggle_and_entry_server_emit_ipc(self) -> None:
        with PatchrightUiPage_ctx("settings.html") as ui:
            ui.push_settings_state(make_ui_state(settings_section="vpn", settings_section_seq=1))
            ui.clear_ipc()
            self.assertTrue(_find_and_trigger_control(ui, "#vpn-section", "set_vpn_multihop", ["secure.?core", "multi.?hop"]))
            evs = ui.ipc_of_kind("set_vpn_multihop")
            self.assertEqual(len(evs), 1)
            self.assertIs(evs[0].get("enabled"), True)
            # Also verify selecting an entry server emits set_vpn_multihop with entry_server_id
            ui.push_settings_state(
                make_ui_state(
                    vpn=make_vpn_snapshot(multihop_enabled=True, entry_server_id="proton-ch"),
                    settings_section="vpn",
                    settings_section_seq=2,
                )
            )
            ui.clear_ipc()
            ui.page.select_option("#vpn-entry-server-select", "proton-us")
            evs2 = ui.ipc_of_kind("set_vpn_multihop")
            self.assertTrue(evs2 and evs2[-1].get("entry_server_id") == "proton-us", f"Expected entry_server_id=proton-us, got {evs2}")

    def test_f10_02_ui_protocol_selection_emits_ipc(self) -> None:
        with PatchrightUiPage_ctx("settings.html") as ui:
            ui.push_settings_state(make_ui_state(settings_section="vpn", settings_section_seq=1))
            for proto in ["auto", "socks5", "http", "https", "direct_doh"]:
                ui.clear_ipc()
                self.assertTrue(
                    _find_and_trigger_control(ui, "#vpn-section", "set_vpn_protocol_port", ["protocol"], proto),
                    f"Protocol selector for {proto} missing",
                )
                evs = ui.ipc_of_kind("set_vpn_protocol_port")
                self.assertTrue(evs and evs[0]["protocol"] == proto, f"Expected {proto}, got {evs}")

    def test_f10_03_browser_multihop_2hop_entry_to_exit_to_origin(self) -> None:
        with MockOriginServer() as origin, MockMultiHopPair(
            entry_protocol="http",
            exit_protocol="socks5",
            host_map={"multihop.test": "127.0.0.1"},
        ) as pair:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "exit",
                "entry_server_id": "entry",
                "multihop_enabled": True,
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "auto_optimize_route": False,
                "servers": [
                    make_vpn_server("entry", "Entry CH", "CH", "CH", "Zurich", "http", pair.entry.host, pair.entry.port, secure_core_entry=True),
                    make_vpn_server("exit", "Exit US", "US", "US", "NYC", "socks5", pair.exit.host, pair.exit.port),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"http://multihop.test:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, "Origin did not receive /probe over multi-hop chain")
                self.assertTrue(pair.verify_2hop_chain("multihop.test", origin.port), "2-hop Entry -> Exit chain not traversed")

    def test_f10_04_browser_http_proxy_protocol_strips_proxy_connection(self) -> None:
        with MockOriginServer() as origin, MockHttpProxyServer(host_map={"httprelay.test": "127.0.0.1"}) as http_proxy:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "http1",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "servers": [
                    make_vpn_server("http1", "HTTP Relay", "NL", "NL", "Amsterdam", "http", http_proxy.host, http_proxy.port),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"http://httprelay.test:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, "HTTP proxy relay failed to deliver /probe")
                proxy_reqs = http_proxy.snapshot_requests()
                self.assertGreater(len(proxy_reqs), 0)
                self.assertFalse(
                    any(r.had_proxy_connection for r in proxy_reqs),
                    f"VpnProxyServer leaked Proxy-Connection header to upstream HTTP proxy: {proxy_reqs}",
                )
                req = [r for r in origin.snapshot_requests() if r.path == "/probe"][0]
                self.assertNotIn("proxy-connection", req.headers)

    def test_f10_05_browser_port_override_routes_to_overridden_port(self) -> None:
        dead_port = _get_unused_port()
        with MockOriginServer() as origin, MockSocks5Server(host_map={"portov.test": "127.0.0.1"}) as socks:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "s1",
                "port_override": socks.port,
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "servers": [
                    make_vpn_server("s1", "Override Target", "CH", "CH", "Zurich", "socks5", "127.0.0.1", dead_port),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"http://portov.test:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, "port_override did not route traffic to overridden live SOCKS5 port")
                self.assertGreater(len(socks.snapshot_connections()), 0)


class TestTier1F11ExitLagOptimizer(unittest.TestCase):
    """F11: ExitLag ping & route optimizer."""

    def test_f11_01_ui_optimize_button_emits_optimize_vpn_route_ipc(self) -> None:
        with PatchrightUiPage_ctx("settings.html") as ui:
            ui.push_settings_state(make_ui_state(vpn=make_vpn_snapshot(enabled=True), settings_section="vpn", settings_section_seq=1))
            ui.clear_ipc()
            self.assertTrue(_find_and_trigger_control(ui, "#vpn-section", "optimize_vpn_route", ["optimi[sz]e", "exitlag"]))
            self.assertTrue(ui.ipc_of_kind("optimize_vpn_route"))

    def test_f11_02_ui_renders_route_telemetry_metrics(self) -> None:
        with PatchrightUiPage_ctx("bookmark_popup.html", width=380, height=700) as ui:
            ui.push_popup_state({
                "mode": "vpn_menu",
                "is_incognito": False,
                "vpn": make_vpn_snapshot(
                    enabled=True,
                    route_telemetry={
                        "active_route_label": "CH-Zurich (ExitLag)",
                        "direct_latency_ms": 95,
                        "optimized_latency_ms": 18,
                        "jitter_ms": 2,
                        "saved_ms": 77,
                        "candidates_probed": 4,
                        "last_optimized_epoch_ms": 1700000000000,
                    },
                ),
            })
            ui.page.click("#vpn-menu-more-btn")
            ui.page.click("#vpn-menu-advanced-btn")
            txt = ui.page.inner_text("#main-card")
            self.assertIn("CH-Zurich", txt)
            self.assertIn("77", txt)

    def test_f11_03_browser_auto_optimize_prefers_fast_proxy_over_delayed_proxy(self) -> None:
        with (
            MockOriginServer() as origin,
            MockSocks5Server(delay_ms=260, host_map={"exitlag.test": "127.0.0.1"}) as slow_proxy,
            MockSocks5Server(delay_ms=0, host_map={"exitlag.test": "127.0.0.1"}) as fast_proxy,
        ):
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "slow",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "auto_optimize_route": True,
                "servers": [
                    make_vpn_server("slow", "Slow Node", "DE", "DE", "Frankfurt", "socks5", slow_proxy.host, slow_proxy.port),
                    make_vpn_server("fast", "Fast Node", "SG", "SG", "Singapore", "socks5", fast_proxy.host, fast_proxy.port),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"http://exitlag.test:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=12.0)
                self.assertTrue(ok, "Origin did not receive /probe")
                fast_hits = [c for c in fast_proxy.snapshot_connections() if c.dest_host == "exitlag.test"]
                self.assertGreater(len(fast_hits), 0, "ExitLag optimizer did not switch to fast_proxy over 260ms slow_proxy")

    def test_f11_04_browser_auto_optimize_skips_unreachable_and_uses_fast_relay(self) -> None:
        dead_port = _get_unused_port()
        with MockOriginServer() as origin, MockSocks5Server(delay_ms=0, host_map={"exitlag2.test": "127.0.0.1"}) as fast_proxy:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "dead",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "auto_optimize_route": True,
                "servers": [
                    make_vpn_server("dead", "Dead Node", "FR", "FR", "Paris", "socks5", "127.0.0.1", dead_port),
                    make_vpn_server("fast", "Fast Node", "JP", "JP", "Tokyo", "socks5", fast_proxy.host, fast_proxy.port),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                sb.launch(f"http://exitlag2.test:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=12.0)
                self.assertTrue(ok, "ExitLag optimizer failed to route around dead candidate to fast relay")
                self.assertTrue(
                    any(c.dest_host == "exitlag2.test" for c in fast_proxy.snapshot_connections()),
                    f"Traffic reached origin without traversing fast_proxy: {fast_proxy.snapshot_connections()!r}",
                )

    def test_f11_05_browser_incognito_preserves_state_json_on_disk(self) -> None:
        with MockOriginServer() as origin, MockSocks5Server(host_map={"incog.test": "127.0.0.1"}) as socks:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "s1",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "auto_optimize_route": True,
                "servers": [make_vpn_server("s1", "S1", "CH", "CH", "Zurich", "socks5", socks.host, socks.port)],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"block_local_network": False}) as sb:
                before_bytes = sb.state_path.read_bytes()
                sb.launch(f"http://incog.test:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, "Incognito probe request never reached origin")
                sb.terminate()
                after_bytes = sb.state_path.read_bytes()
                self.assertEqual(before_bytes, after_bytes, "Incognito session mutated state.json on disk")


class PatchrightUiPage_ctx:
    """Lightweight context manager for standalone UI tests outside _BaseUiTier1."""

    def __init__(self, surface: str, width: int = 1280, height: int = 800) -> None:
        self._surface = surface
        self._width = width
        self._height = height
        self._mgr: EdgeBrowserManager | None = None
        self._page: PatchrightUiPage | None = None

    def __enter__(self) -> PatchrightUiPage:
        self._mgr = EdgeBrowserManager()
        try:
            self._page = self._mgr.new_page(width=self._width, height=self._height)
            self._page.open_surface(self._surface)
            return self._page
        except BaseException:
            if self._page is not None:
                try:
                    self._page.close()
                finally:
                    self._page = None
            self._mgr.close()
            raise

    def __exit__(self, *_: object) -> None:
        try:
            if self._page is not None:
                self._page.close()
        finally:
            self._page = None
            if self._mgr is not None:
                self._mgr.close()


if __name__ == "__main__":
    unittest.main()
