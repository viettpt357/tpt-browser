"""Tier 2: Boundary, negative, and error-handling tests (55 tests, 5 per feature F1-F11).

All tests are strictly opaque-box and verify edge cases, invalid inputs,
error states, boundary values, and security/leak failure modes.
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


class _BaseUiTier2(unittest.TestCase):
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


class TestTier2F1ToolbarBoundaries(_BaseUiTier2):
    """F1 boundaries: extreme narrow viewport, null snapshot, long strings, error precedence."""

    def test_f1_b1_extreme_narrow_480px_all_pills_open_btn_vpn_hittable(self) -> None:
        self.ui.open_surface("chrome.html", width=480, height=200)
        self.ui.push_chrome_state(make_ui_state(
            is_default_browser=False,
            active_zoom_percent=150,
            active_download={
                "id": 1, "filename": "huge_bundle_archive.tar.gz", "state": "in_progress",
                "percent": 75, "bytes_received": 1200000, "speed_bytes_per_sec": 250000,
                "eta_seconds": 3, "can_resume": True,
            },
            active_downloads_count=2,
            vpn=make_vpn_snapshot(enabled=True, latency_ms=25),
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
        self.assertGreaterEqual(box["width"], 20.0)
        self.assertLessEqual(box["right"], 480.0)
        self.assertTrue(self.ui.element_from_point_hits("#btn-vpn"), f"#btn-vpn clipped at 480px: {box}")

    def test_f1_b2_incognito_with_zoom_pill_visible_no_vpn_clipping(self) -> None:
        self.ui.open_surface("chrome.html", width=640, height=200)
        self.ui.push_chrome_state(make_ui_state(
            is_incognito=True,
            active_zoom_percent=175,
            vpn=make_vpn_snapshot(enabled=True, latency_ms=15),
        ))
        self.assertTrue(self.ui.element_from_point_hits("#btn-vpn"))

    def test_f1_b3_null_or_missing_vpn_snapshot_does_not_throw(self) -> None:
        self.ui.open_surface("chrome.html")
        self.ui.push_chrome_state(make_ui_state(vpn=None))
        self.assertEqual(self.ui.page_errors, [])
        self.ui.page.click("#btn-vpn")
        self.assertEqual(len(self.ui.ipc_of_kind("show_bookmark_popup")), 1)

    def test_f1_b4_error_class_takes_precedence_over_connected(self) -> None:
        self.ui.open_surface("chrome.html")
        self.ui.push_chrome_state(make_ui_state(
            vpn=make_vpn_snapshot(enabled=True, latency_ms=10, last_error="Auth rejected")
        ))
        cls = self.ui.page.get_attribute("#btn-vpn", "class") or ""
        self.assertIn("error", cls)
        self.assertNotIn("connected", cls)

    def test_f1_b5_very_long_server_name_does_not_push_app_menu_offscreen(self) -> None:
        self.ui.open_surface("chrome.html", width=800, height=200)
        long_name = "Proton-" + ("X" * 180)
        self.ui.push_chrome_state(make_ui_state(
            vpn=make_vpn_snapshot(enabled=True, active_server_name=long_name, latency_ms=12)
        ))
        vpn_box = self.ui.bounding_box("#btn-vpn")
        menu_box = self.ui.bounding_box("#btn-app-menu")
        self.assertIsNotNone(vpn_box)
        self.assertIsNotNone(menu_box)
        assert vpn_box is not None and menu_box is not None
        self.assertLessEqual(vpn_box["width"], 240.0)
        self.assertLessEqual(menu_box["right"], 800.0)

    def test_f1_b6_vpn_addon_inactive_hides_toolbar_button(self) -> None:
        self.ui.open_surface("chrome.html", width=1024, height=200)
        self.ui.push_chrome_state(make_ui_state(
            vpn_addon_installed=False,
            vpn_addon_enabled=False,
            vpn_addon_active=False,
            vpn=make_vpn_snapshot(enabled=False),
        ))
        hidden = self.ui.eval_main(
            "() => getComputedStyle(document.getElementById('btn-vpn')).display === 'none'"
        )
        self.assertTrue(hidden, "#btn-vpn must be hidden when vpn_addon_active is false")


class TestTier2F2VpnMenuBoundaries(_BaseUiTier2):
    """F2 boundaries: empty server list, disconnected error, Escape key, focus retention, XSS escaping."""

    def test_f2_b1_empty_servers_list_renders_gracefully(self) -> None:
        self.ui.open_surface("bookmark_popup.html", width=360, height=640)
        self.ui.push_popup_state({"mode": "vpn_menu", "is_incognito": False, "vpn": make_vpn_snapshot(servers=[])})
        self.assertEqual(self.ui.page_errors, [])
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline and not self.ui.ipc_of_kind("resize_bookmark_popup"):
            self.ui.page.wait_for_timeout(25)
        self.assertTrue(self.ui.ipc_of_kind("resize_bookmark_popup"))

    def test_f2_b2_disconnected_with_last_error_shows_error_message(self) -> None:
        self.ui.open_surface("bookmark_popup.html", width=360, height=640)
        self.ui.push_popup_state({
            "mode": "vpn_menu",
            "is_incognito": False,
            "vpn": make_vpn_snapshot(enabled=False, last_error="SOCKS5 connection refused"),
        })
        self.assertIn("SOCKS5 connection refused", self.ui.page.inner_text("#main-card"))

    def test_f2_b3_escape_key_emits_close_bookmark_popup(self) -> None:
        self.ui.open_surface("bookmark_popup.html", width=360, height=640)
        self.ui.push_popup_state({"mode": "vpn_menu", "is_incognito": False, "vpn": make_vpn_snapshot()})
        self.ui.clear_ipc()
        self.ui.page.keyboard.press("Escape")
        self.assertEqual(len(self.ui.ipc_of_kind("close_bookmark_popup")), 1)

    def test_f2_b4_keyboard_arrow_navigation_survives_live_refresh(self) -> None:
        self.ui.open_surface("bookmark_popup.html", width=360, height=640)
        self.ui.push_popup_state({"mode": "vpn_menu", "is_incognito": False, "vpn": make_vpn_snapshot(enabled=True, rx_bytes=100)})
        self.ui.page.click("#vpn-menu-more-btn")
        self.ui.page.keyboard.press("ArrowDown")
        self.ui.page.keyboard.press("ArrowDown")
        focused_menu_item = self.ui.eval_main(
            """() => {
                window.__navFocused = document.activeElement;
                return Boolean(
                    window.__navFocused
                    && window.__navFocused !== document.body
                    && window.__navFocused.classList.contains('menu-item')
                );
            }"""
        )
        self.assertTrue(focused_menu_item, "ArrowDown did not focus a visible .menu-item")
        self.ui.push_popup_state({"mode": "vpn_menu", "is_incognito": False, "vpn": make_vpn_snapshot(enabled=True, rx_bytes=9999)})
        same = self.ui.eval_main("() => Boolean(window.__navFocused && document.activeElement === window.__navFocused)")
        self.assertTrue(same, "Live telemetry push broke keyboard navigation focus")

    def test_f2_b5_xss_payload_in_server_name_and_error_is_escaped(self) -> None:
        self.ui.open_surface("bookmark_popup.html", width=360, height=640)
        xss_srv = make_vpn_server("xss", "<img src=x onerror=\"window.__xss=1\">", "XX", "XX", "City", "socks5", "127.0.0.1", 1080)
        self.ui.push_popup_state({
            "mode": "vpn_menu",
            "is_incognito": False,
            "vpn": make_vpn_snapshot(
                enabled=True,
                active_server_id="xss",
                active_server_name="<script>window.__xss=2</script>",
                last_error="<img src=x onerror=\"window.__xss=3\">",
                servers=[xss_srv],
            ),
        })
        more_btn = self.ui.page.locator("#vpn-menu-more-btn")
        if more_btn.count() > 0 and more_btn.first.is_visible():
            more_btn.first.click()
        xss_flag = self.ui.eval_main("() => window.__xss || null")
        self.assertIsNone(xss_flag)
        card_text = self.ui.page.inner_text("#main-card")
        self.assertIn("onerror", card_text)
        self.assertIn("<script>", card_text)

    def test_f2_b6_incognito_popup_has_incognito_class_and_renders(self) -> None:
        self.ui.open_surface("bookmark_popup.html", width=380, height=680)
        self.ui.push_popup_state({"mode": "vpn_menu", "is_incognito": True, "vpn": make_vpn_snapshot(enabled=True)})
        has_incog = self.ui.eval_main("() => document.body.classList.contains('incognito')")
        self.assertTrue(has_incog)
        self.assertEqual(self.ui.page_errors, [])
        self.assertTrue(self.ui.page.inner_text("#main-card").strip())


class TestTier2F3SettingsBoundaries(_BaseUiTier2):
    """F3 boundaries: empty host, invalid ports 0/65536, .policy-select width, Incognito guard, builtin remove."""

    def _assert_inline_validation_error(self, before_txt: str, pattern: str) -> None:
        import re

        inline_err = self.ui.eval_main(
            """() => {
                const sels = ['#vpn-srv-error', '.form-error.visible', '[role="alert"]', '[data-vpn-error]', '[class*="error"]'];
                for (const s of sels) {
                    for (const el of document.querySelectorAll('#vpn-section ' + s)) {
                        if (el && el.offsetParent !== null && getComputedStyle(el).display !== 'none' && (el.textContent || '').trim()) {
                            return (el.textContent || '').trim();
                        }
                    }
                }
                return '';
            }"""
        )
        if inline_err:
            self.assertRegex(inline_err, pattern)
            return
        after_txt = self.ui.page.inner_text("#vpn-section")
        self.assertNotEqual(after_txt, before_txt, "No inline validation error appeared in #vpn-section after invalid submit")
        delta = "\n".join(line for line in after_txt.splitlines() if line not in before_txt.splitlines())
        self.assertRegex(delta or after_txt, pattern)

    def test_f3_b1_add_server_empty_host_shows_inline_error_and_blocks_ipc(self) -> None:
        self.ui.open_surface("settings.html")
        self.ui.push_settings_state(make_ui_state(settings_section="vpn", settings_section_seq=1))
        self.ui.clear_ipc()
        self.ui.page.fill("#vpn-srv-name", "NoHost")
        self.ui.page.fill("#vpn-srv-host", "")
        self.ui.page.fill("#vpn-srv-port", "1080")
        before_txt = self.ui.page.inner_text("#vpn-section")
        self.ui.page.click("#btn-vpn-add-server")
        self.assertEqual(self.ui.ipc_of_kind("add_vpn_server"), [])
        self._assert_inline_validation_error(before_txt, r"(?i)host|invalid|required|enter")

    def test_f3_b2_add_server_port_bounds_0_and_65536_rejected_1_and_65535_accepted(self) -> None:
        self.ui.open_surface("settings.html")
        self.ui.push_settings_state(make_ui_state(settings_section="vpn", settings_section_seq=1))
        initial_txt = self.ui.page.inner_text("#vpn-section")
        for bad_port in ("0", "65536", "-5"):
            self.ui.clear_ipc()
            self.ui.eval_main("() => { const e = document.getElementById('vpn-srv-error'); if (e) { e.textContent = ''; e.classList.remove('visible'); } }")
            self.ui.page.fill("#vpn-srv-host", "127.0.0.1")
            self.ui.page.fill("#vpn-srv-port", bad_port)
            self.ui.page.click("#btn-vpn-add-server")
            self.assertEqual(self.ui.ipc_of_kind("add_vpn_server"), [], f"Accepted bad port {bad_port}")
            self._assert_inline_validation_error(initial_txt, r"(?i)port|1.*65535|invalid")

        for good_port in (1, 65535):
            self.ui.clear_ipc()
            self.ui.page.fill("#vpn-srv-name", f"Port{good_port}")
            self.ui.page.fill("#vpn-srv-host", "127.0.0.1")
            self.ui.page.fill("#vpn-srv-port", str(good_port))
            self.ui.page.click("#btn-vpn-add-server")
            evs = self.ui.ipc_of_kind("add_vpn_server")
            self.assertEqual(len(evs), 1, f"Rejected valid boundary port {good_port}")
            self.assertEqual(evs[0]["port"], good_port)

    def test_f3_b3_policy_select_width_not_forced_175px_on_compact_inputs(self) -> None:
        self.ui.open_surface("settings.html")
        self.ui.push_settings_state(make_ui_state(settings_section="vpn", settings_section_seq=1))
        country_box = self.ui.bounding_box("#vpn-srv-country")
        port_box = self.ui.bounding_box("#vpn-srv-port")
        self.assertIsNotNone(country_box)
        self.assertIsNotNone(port_box)
        assert country_box is not None and port_box is not None
        self.assertGreater(country_box["width"], 0.0, f"#vpn-srv-country is hidden: {country_box}")
        self.assertGreater(port_box["width"], 0.0, f"#vpn-srv-port is hidden: {port_box}")
        self.assertLess(country_box["width"], 120.0, f"#vpn-srv-country overridden by .policy-select min-width: {country_box}")
        self.assertLess(port_box["width"], 120.0, f"#vpn-srv-port overridden by .policy-select min-width: {port_box}")

    def test_f3_b4_incognito_mode_disables_or_guards_persistent_vpn_controls(self) -> None:
        self.ui.open_surface("settings.html")
        self.ui.push_settings_state(make_ui_state(is_incognito=True, settings_section="vpn", settings_section_seq=1))
        disabled_state = self.ui.eval_main(
            """() => {
                const note = document.getElementById('vpn-incognito-note');
                return {
                    toggleDisabled: Boolean(document.getElementById('vpn-enabled-toggle')?.disabled),
                    ksDisabled: Boolean(document.getElementById('vpn-kill-switch-toggle')?.disabled),
                    addDisabled: Boolean(document.getElementById('btn-vpn-add-server')?.disabled),
                    noteVisible: Boolean(note && getComputedStyle(note).display !== 'none'),
                };
            }"""
        )
        self.assertTrue(
            disabled_state["toggleDisabled"]
            and disabled_state["ksDisabled"]
            and disabled_state["addDisabled"]
            and disabled_state["noteVisible"],
            f"Incognito mode did not guard persistent VPN controls in settings.html: {disabled_state}",
        )

    def test_f3_b5_builtin_server_renders_no_remove_button(self) -> None:
        self.ui.open_surface("settings.html")
        builtin_srv = make_vpn_server("proton-local", "Proton Local", "CH", "CH", "Zurich", "socks5", "127.0.0.1", 1080, builtin=True)
        self.ui.push_settings_state(make_ui_state(vpn=make_vpn_snapshot(active_server_id="proton-local", servers=[builtin_srv]), settings_section="vpn", settings_section_seq=1))
        self.assertEqual(self.ui.page.locator("#vpn-servers-list button", has_text="Remove").count(), 0)

    def test_f3_b6_vpn_addon_inactive_and_restart_required_states(self) -> None:
        self.ui.open_surface("settings.html")
        self.ui.push_settings_state(make_ui_state(
            vpn_addon_installed=False,
            vpn_addon_enabled=False,
            vpn_addon_active=False,
            vpn_addon_restart_required=False,
            vpn_addon_status={"state": "idle"},
            settings_section="vpn",
            settings_section_seq=1,
        ))
        uninstalled = self.ui.eval_main(
            """() => ({
                badge: document.getElementById('vpn-addon-badge')?.textContent?.trim(),
                installShown: getComputedStyle(document.getElementById('btn-vpn-addon-install')).display !== 'none',
                controlsHidden: getComputedStyle(document.getElementById('vpn-controls-wrap')).display === 'none',
            })"""
        )
        self.assertEqual(uninstalled["badge"], "Not installed")
        self.assertTrue(uninstalled["installShown"])
        self.assertTrue(uninstalled["controlsHidden"])

        self.ui.push_settings_state(make_ui_state(
            vpn_addon_installed=True,
            vpn_addon_enabled=True,
            vpn_addon_active=False,
            vpn_addon_restart_required=True,
            vpn_addon_status={"state": "installed"},
            settings_section="vpn",
            settings_section_seq=1,
        ))
        restart_state = self.ui.eval_main(
            """() => ({
                badge: document.getElementById('vpn-addon-badge')?.textContent?.trim(),
                restartShown: getComputedStyle(document.getElementById('btn-vpn-addon-restart')).display !== 'none',
                controlsHidden: getComputedStyle(document.getElementById('vpn-controls-wrap')).display === 'none',
            })"""
        )
        self.assertEqual(restart_state["badge"], "Installed")
        self.assertTrue(restart_state["restartShown"])
        self.assertTrue(restart_state["controlsHidden"])


class TestTier2F4ConnectivityBoundaries(unittest.TestCase):
    """F4 boundaries: corrupt state.json, missing state.json, all localhost ports closed, 128KB response, trailing bytes."""

    def test_f4_b1_corrupt_state_json_falls_back_cleanly_and_reaches_origin(self) -> None:
        with MockOriginServer() as origin:
            with BrowserSandbox(raw_state_text="{not valid json!!!") as sb:
                sb.launch(f"{origin.base_url}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, "Browser failed to start/browse when state.json was corrupt")

    def test_f4_b2_missing_state_json_fresh_profile_reaches_origin(self) -> None:
        with MockOriginServer() as origin:
            with BrowserSandbox(seed_state=False) as sb:
                self.assertFalse(sb.state_path.exists())
                sb.launch(f"{origin.base_url}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, "Browser failed on completely fresh profile without state.json")

    def test_f4_b3_all_builtin_localhost_ports_closed_with_vpn_enabled_still_reaches_origin(self) -> None:
        with MockOriginServer(host="127.0.0.2") as origin:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "proton-local",
                "kill_switch": False,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "servers": [
                    make_vpn_server("proton-local", "Proton Local", "CH", "CH", "Local", "socks5", "127.0.0.1", _get_unused_port(), builtin=True),
                    make_vpn_server("warp-local", "WARP Local", "US", "US", "Local", "socks5", "127.0.0.1", _get_unused_port(), builtin=True),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg) as sb:
                sb.launch(f"{origin.base_url}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, "Unreachable builtin localhost presets blackholed traffic")

    def test_f4_b4_large_128kb_response_through_http_proxy_not_truncated(self) -> None:
        with MockOriginServer() as origin, MockHttpProxyServer(host_map={"large.test": "127.0.0.1"}) as proxy:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "h1",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "servers": [make_vpn_server("h1", "HTTP1", "NL", "NL", "AMS", "http", proxy.host, proxy.port)],
            }
            with BrowserSandbox(vpn_config=vpn_cfg) as sb:
                sb.launch(f"http://large.test:{origin.port}/large?bytes=131072")
                ok = sb.wait_for(
                    lambda: any(r.bytes_rx >= 131072 for r in proxy.snapshot_requests()),
                    timeout=10.0,
                )
                self.assertTrue(ok, f"128KB response was truncated through HTTP proxy: {proxy.snapshot_requests()}")

    def test_f4_b5_http_proxy_connect_with_query_only_path_succeeds(self) -> None:
        with MockOriginServer() as origin, MockHttpProxyServer(host_map={"qonly.test": "127.0.0.1"}) as proxy:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "h1",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "servers": [make_vpn_server("h1", "HTTP1", "NL", "NL", "AMS", "http", proxy.host, proxy.port)],
            }
            with BrowserSandbox(vpn_config=vpn_cfg) as sb:
                sb.launch(f"http://qonly.test:{origin.port}?alpha=1&beta=2")
                ok = sb.wait_for(lambda: any("alpha=1" in r.query for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, f"Query-only URL failed over HTTP proxy: {origin.snapshot_requests()}")


class TestTier2F5MultiRegionBoundaries(unittest.TestCase):
    """F5 boundaries: all relays dead fallback, 100% load/None ping UI, Unicode name, legacy state.json, unknown active_id."""

    def test_f5_b1_all_custom_relays_unreachable_kill_switch_off_falls_back(self) -> None:
        with MockOriginServer(host="127.0.0.2") as origin:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "s1",
                "kill_switch": False,
                "doh_provider": "system",
                "bypass_domains": [],
                "servers": [
                    make_vpn_server("s1", "Dead 1", "CH", "CH", "Zurich", "socks5", "127.0.0.1", _get_unused_port()),
                    make_vpn_server("s2", "Dead 2", "US", "US", "NYC", "socks5", "127.0.0.1", _get_unused_port()),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg) as sb:
                sb.launch(f"{origin.base_url}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok)

    def test_f5_b2_ui_100pct_load_and_null_latency_renders_without_nan(self) -> None:
        with EdgeBrowserManager() as mgr, mgr.new_page(380, 680) as ui:
            ui.open_surface("bookmark_popup.html")
            s = make_vpn_server("s-max", "MaxLoad", "DE", "DE", "Berlin", "socks5", "127.0.0.1", 1080, load_pct=100, latency_ms=None, reachable=False)
            ui.push_popup_state({"mode": "vpn_menu", "is_incognito": False, "vpn": make_vpn_snapshot(active_server_id="s-max", servers=[s], latency_ms=None)})
            ui.page.click("#vpn-menu-more-btn")
            ui.page.click("#vpn-menu-advanced-btn")
            txt = ui.page.inner_text("#main-card")
            self.assertNotIn("NaN", txt)
            self.assertNotIn("undefined", txt)
            self.assertEqual(ui.page_errors, [])

    def test_f5_b3_unicode_server_name_preserved_in_add_vpn_server_ipc(self) -> None:
        with EdgeBrowserManager() as mgr, mgr.new_page() as ui:
            ui.open_surface("settings.html")
            ui.push_settings_state(make_ui_state(settings_section="vpn", settings_section_seq=1))
            ui.clear_ipc()
            ui.page.fill("#vpn-srv-name", "Zürich-01 日本")
            ui.page.fill("#vpn-srv-country", "CH")
            ui.page.fill("#vpn-srv-host", "127.0.0.1")
            ui.page.fill("#vpn-srv-port", "1080")
            ui.page.click("#btn-vpn-add-server")
            evs = ui.ipc_of_kind("add_vpn_server")
            self.assertEqual(len(evs), 1)
            self.assertEqual(evs[0]["name"], "Zürich-01 日本")

    def test_f5_b4_legacy_state_json_without_new_m1_fields_routes_cleanly(self) -> None:
        with MockOriginServer() as origin, MockSocks5Server(host_map={"legacy.test": "127.0.0.1"}) as socks:
            legacy_cfg = {
                "enabled": True,
                "active_server_id": "legacy-1",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": ["localhost", "127.0.0.1"],
                "servers": [
                    make_vpn_server("legacy-1", "Legacy SOCKS5", "CH", "CH", "Zurich", "socks5", socks.host, socks.port, include_extended=False)
                ],
            }
            with BrowserSandbox(vpn_config=legacy_cfg) as sb:
                sb.launch(f"http://legacy.test:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, "Legacy VpnConfig without M1 fields failed")

    def test_f5_b5_unknown_active_server_id_renders_ui_safely(self) -> None:
        with EdgeBrowserManager() as mgr, mgr.new_page() as ui:
            ui.open_surface("settings.html")
            ui.push_settings_state(make_ui_state(vpn=make_vpn_snapshot(active_server_id="does-not-exist"), settings_section="vpn", settings_section_seq=1))
            self.assertEqual(ui.page_errors, [])
            txt = ui.page.inner_text("#vpn-section")
            self.assertTrue(txt.strip())
            self.assertNotIn("undefined", txt)
            self.assertNotIn("NaN", txt)


class TestTier2F6KillSwitchBoundaries(unittest.TestCase):
    """F6 boundaries: SOCKS5 auth fail, HTTP 407 auth fail, EOF fail-close ON/OFF, VPN disabled."""

    def test_f6_b1_kill_switch_on_socks5_wrong_password_blocks_origin(self) -> None:
        with MockOriginServer(host="127.0.0.2") as origin, MockSocks5Server(username="u", password="correct") as socks:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "s1",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "servers": [make_vpn_server("s1", "AuthSocks", "CH", "CH", "Zurich", "socks5", socks.host, socks.port, username="u", password="WRONG")],
            }
            with BrowserSandbox(vpn_config=vpn_cfg) as sb:
                sb.launch(f"http://127.0.0.2:{origin.port}/probe")
                sb.assert_stays_alive_and_blocked(
                    lambda: len(origin.snapshot_requests()) == 0,
                    wait_sec=2.0,
                    readiness_fn=lambda: any(not c.auth_ok for c in socks.snapshot_connections()),
                    failure_msg="SOCKS5 auth failure leaked request to origin",
                )

    def test_f6_b2_kill_switch_on_http_proxy_407_blocks_origin(self) -> None:
        with MockOriginServer(host="127.0.0.2") as origin, MockHttpProxyServer(username="u", password="correct") as proxy:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "h1",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "servers": [make_vpn_server("h1", "AuthHttp", "CH", "CH", "Zurich", "http", proxy.host, proxy.port, username="u", password="WRONG")],
            }
            with BrowserSandbox(vpn_config=vpn_cfg) as sb:
                sb.launch(f"http://127.0.0.2:{origin.port}/probe")
                sb.assert_stays_alive_and_blocked(
                    lambda: len(origin.snapshot_requests()) == 0,
                    wait_sec=2.0,
                    readiness_fn=lambda: any(not r.auth_ok for r in proxy.snapshot_requests()),
                    failure_msg="HTTP 407 auth failure leaked request to origin",
                )

    def test_f6_b3_kill_switch_on_proxy_eof_fail_close_blocks_origin(self) -> None:
        with MockOriginServer(host="127.0.0.2") as origin, MockSocks5Server(fail_close=True) as socks:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "s1",
                "kill_switch": True,
                "doh_provider": "system",
                "bypass_domains": [],
                "servers": [make_vpn_server("s1", "FailClose", "CH", "CH", "Zurich", "socks5", socks.host, socks.port)],
            }
            with BrowserSandbox(vpn_config=vpn_cfg) as sb:
                sb.launch(f"http://127.0.0.2:{origin.port}/probe")
                sb.assert_stays_alive_and_blocked(
                    lambda: len(origin.snapshot_requests()) == 0,
                    wait_sec=2.5,
                    readiness_fn=lambda: socks.raw_accepts > 0,
                    failure_msg="EOF fail-close proxy leaked request to origin",
                )

    def test_f6_b4_kill_switch_off_proxy_eof_fail_close_falls_back_to_origin(self) -> None:
        with MockOriginServer(host="127.0.0.2") as origin, MockSocks5Server(fail_close=True) as socks:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "s1",
                "kill_switch": False,
                "doh_provider": "system",
                "bypass_domains": [],
                "servers": [make_vpn_server("s1", "FailClose", "CH", "CH", "Zurich", "socks5", socks.host, socks.port)],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"vpn_addon_enabled": True}) as sb:
                sb.launch(f"http://127.0.0.2:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok)

    def test_f6_b5_vpn_disabled_ignores_dead_proxy_with_kill_switch_true(self) -> None:
        with MockOriginServer(host="127.0.0.2") as origin:
            vpn_cfg = {
                "enabled": False,
                "active_server_id": "dead",
                "kill_switch": True,
                "doh_provider": "system",
                "bypass_domains": [],
                "servers": [make_vpn_server("dead", "Dead", "CH", "CH", "Zurich", "socks5", "127.0.0.1", _get_unused_port())],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"vpn_addon_enabled": True}) as sb:
                sb.launch(f"http://127.0.0.2:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok)


class TestTier2F7SplitTunnelingBoundaries(unittest.TestCase):
    """F7 boundaries: empty/whitespace input, case-insensitivity, malformed CIDR, non-matching suffix, /32 CIDR."""

    def test_f7_b1_empty_and_whitespace_bypass_domains_trimmed_in_ui(self) -> None:
        with EdgeBrowserManager() as mgr, mgr.new_page() as ui:
            ui.open_surface("settings.html")
            ui.push_settings_state(make_ui_state(settings_section="vpn", settings_section_seq=1))
            ui.clear_ipc()
            ui.page.fill("#vpn-bypass-input", " , , ")
            ui.page.click("#btn-vpn-save-bypass")
            self.assertEqual(ui.ipc_of_kind("set_vpn_bypass_domains")[0]["domains"], [])

            ui.clear_ipc()
            ui.page.fill("#vpn-bypass-input", " , localhost , , *.local , ")
            ui.page.click("#btn-vpn-save-bypass")
            self.assertEqual(ui.ipc_of_kind("set_vpn_bypass_domains")[0]["domains"], ["localhost", "*.local"])

    def test_f7_b2_bypass_case_insensitive_host_reaches_origin(self) -> None:
        with (
            MockOriginServer(host="127.0.0.2") as origin,
            MockDohServer(records={"case-split.test": "127.0.0.2"}) as doh,
        ):
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "dead",
                "kill_switch": True,
                "doh_provider": "custom",
                "doh_custom_url": doh.url,
                "bypass_domains": ["CASE-SPLIT.TEST"],
                "auto_optimize_route": False,
                "servers": [make_vpn_server("dead", "Dead", "CH", "CH", "Zurich", "socks5", "127.0.0.1", _get_unused_port())],
            }
            with BrowserSandbox(vpn_config=vpn_cfg) as sb:
                sb.launch(f"http://case-split.test:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok, "Case-insensitive split tunnel bypass did not reach origin directly")
                self.assertTrue(
                    any(q.qname.lower() == "case-split.test" for q in doh.snapshot_queries()),
                    f"Expected DoH lookup for case-split.test, got {doh.snapshot_queries()}",
                )

    def test_f7_b3_malformed_cidr_does_not_crash_or_bypass_kill_switch(self) -> None:
        with MockOriginServer(host="127.0.0.2") as origin:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "dead",
                "kill_switch": True,
                "doh_provider": "system",
                "bypass_domains": ["999.999.999.999/99", "not-a-cidr"],
                "auto_optimize_route": False,
                "servers": [make_vpn_server("dead", "Dead", "CH", "CH", "Zurich", "socks5", "127.0.0.1", _get_unused_port())],
            }
            with BrowserSandbox(vpn_config=vpn_cfg) as sb:
                sb.launch(f"http://127.0.0.2:{origin.port}/probe")
                sb.assert_stays_alive_and_blocked(
                    lambda: len(origin.snapshot_requests()) == 0,
                    wait_sec=3.0,
                    failure_msg="Malformed CIDR bypassed Kill Switch",
                )

    def test_f7_b4_wildcard_does_not_match_hyphen_prefix_lookalike(self) -> None:
        with MockOriginServer() as origin, MockSocks5Server(host_map={"evil-localhost": "127.0.0.1"}) as socks:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "s1",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": ["*.localhost"],
                "servers": [make_vpn_server("s1", "S1", "CH", "CH", "Zurich", "socks5", socks.host, socks.port)],
            }
            with BrowserSandbox(vpn_config=vpn_cfg) as sb:
                sb.launch(f"http://evil-localhost:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok)
                self.assertGreater(len(socks.snapshot_connections()), 0, "evil-localhost wrongly bypassed proxy via *.localhost")

    def test_f7_b5_cidr_32_boundary_bypasses_exact_ipv4_only(self) -> None:
        with MockOriginServer(host="127.0.0.2") as origin:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "dead",
                "kill_switch": True,
                "doh_provider": "system",
                "bypass_domains": ["127.0.0.2/32"],
                "auto_optimize_route": False,
                "servers": [make_vpn_server("dead", "Dead", "CH", "CH", "Zurich", "socks5", "127.0.0.1", _get_unused_port())],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"vpn_addon_enabled": True}) as sb:
                sb.launch(f"http://127.0.0.2:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok)


class TestTier2F8DnsWebRtcBoundaries(unittest.TestCase):
    """F8 boundaries: AdGuard wire value, unknown DoH value, IPv4 ATYP=0x01, WebRTC with VPN off, nxdomain."""

    def test_f8_b1_doh_adguard_wire_consistency_in_settings_ui(self) -> None:
        with EdgeBrowserManager() as mgr, mgr.new_page() as ui:
            ui.open_surface("settings.html")
            ui.push_settings_state(make_ui_state(vpn=make_vpn_snapshot(doh_provider="ad_guard"), settings_section="vpn", settings_section_seq=1))
            # Either adguard or ad_guard value should select AdGuard cleanly
            val = ui.page.input_value("#vpn-doh-select")
            self.assertIn(
                val,
                ("adguard", "ad_guard"),
                f"AdGuard snapshot 'ad_guard' failed to sync #vpn-doh-select (got {val!r})",
            )
            sel_info = ui.eval_main(
                """() => {
                    const sel = document.getElementById('vpn-doh-select');
                    const opt = sel && sel.selectedIndex >= 0 ? sel.options[sel.selectedIndex] : null;
                    return { index: sel ? sel.selectedIndex : -1, text: opt ? (opt.textContent || '') : '' };
                }"""
            )
            self.assertGreaterEqual(sel_info["index"], 0)
            self.assertIn("adguard", sel_info["text"].lower())

    def test_f8_b2_unknown_doh_provider_in_snapshot_no_js_error(self) -> None:
        with EdgeBrowserManager() as mgr, mgr.new_page() as ui:
            ui.open_surface("settings.html")
            ui.push_settings_state(make_ui_state(vpn=make_vpn_snapshot(doh_provider="custom_unknown"), settings_section="vpn", settings_section_seq=1))
            self.assertEqual(ui.page_errors, [])
            txt = ui.page.inner_text("#vpn-section")
            self.assertTrue(txt.strip())
            self.assertNotIn("undefined", txt)
            self.assertNotIn("NaN", txt)

    def test_f8_b3_socks5_ipv4_literal_uses_atyp01_without_error(self) -> None:
        with MockOriginServer(host="127.0.0.2") as origin, MockSocks5Server() as socks:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "s1",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "servers": [make_vpn_server("s1", "S1", "CH", "CH", "Zurich", "socks5", socks.host, socks.port)],
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides={"vpn_addon_enabled": True}) as sb:
                sb.launch(f"http://127.0.0.2:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok)
                self.assertTrue(any(c.atyp == 0x01 and c.dest_host == "127.0.0.2" for c in socks.snapshot_connections()))

    def test_f8_b4_webrtc_leak_guard_active_even_when_vpn_disabled(self) -> None:
        with MockOriginServer() as origin:
            with BrowserSandbox(
                vpn_config={"enabled": False, "bypass_domains": [], "servers": []},
                state_overrides={"vpn_addon_enabled": True},
            ) as sb:
                sb.launch(f"http://127.0.0.1:{origin.port}/webrtc-check")
                ok = sb.wait_for(lambda: any(r.path == "/echo" and r.method == "POST" for r in origin.snapshot_requests()), timeout=12.0)
                self.assertTrue(ok)
                post_req = [r for r in origin.snapshot_requests() if r.path == "/echo" and r.method == "POST"][0]
                report = json.loads(post_req.body.decode("utf-8"))
                self.assertIsNone(report.get("error"), f"WebRTC probe errored: {report}")
                host_cands = [c for c in report.get("candidates", []) if " typ host" in c or " typ srflx" in c]
                self.assertEqual(host_cands, [], f"WebRTC leaked local ICE candidates: {host_cands}")

    def test_f8_b5_nxdomain_doh_response_with_kill_switch_on_fails_closed(self) -> None:
        with (
            MockOriginServer(host="127.0.0.2") as origin,
            MockDohServer(force_nxdomain=True) as doh,
        ):
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "direct-doh",
                "kill_switch": True,
                "doh_provider": "custom",
                "doh_custom_url": doh.url,
                "bypass_domains": [],
                "servers": [make_vpn_server("direct-doh", "Direct DoH", "INTL", "INTL", "Auto", "direct_doh", "127.0.0.1", 0, builtin=True)],
            }
            with BrowserSandbox(vpn_config=vpn_cfg) as sb:
                sb.launch(f"http://nxdomain-check.test:{origin.port}/probe")
                sb.assert_stays_alive_and_blocked(
                    lambda: len(origin.snapshot_requests()) == 0,
                    wait_sec=2.0,
                    readiness_fn=lambda: any(q.qname.lower() == "nxdomain-check.test" for q in doh.snapshot_queries()),
                    failure_msg="NXDOMAIN DoH response unexpectedly reached origin",
                )


class TestTier2F9NetShieldBoundaries(unittest.TestCase):
    """F9 boundaries: subdomain blocking, clean lookalike allowed, zero counters, malware subdomain, popup toggle."""

    def test_f9_b1_netshield_blocks_subdomains_of_ad_domains(self) -> None:
        host_map = {"clean.test": "127.0.0.1", "sub.doubleclick.net": "127.0.0.1"}
        with MockOriginServer() as origin, MockSocks5Server(host_map=host_map) as socks:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "s1",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "netshield": "ads_trackers_malware",
                "servers": [make_vpn_server("s1", "S1", "CH", "CH", "Zurich", "socks5", socks.host, socks.port)],
            }
            shield_isolation = {
                "disabled_shield_hosts": ["clean.test", "sub.doubleclick.net"],
                "tracking_prevention": "off",
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides=shield_isolation) as sb:
                sub_url = f"http://sub.doubleclick.net:{origin.port}/ads/ad.js"
                sb.launch(f"http://clean.test:{origin.port}/subresource-check?sub={sub_url}")
                sb.assert_stays_alive_and_blocked(
                    lambda: not any(r.path == "/ads/ad.js" for r in origin.snapshot_requests()),
                    wait_sec=2.0,
                    readiness_fn=lambda: any(r.path == "/static/app.css" for r in origin.snapshot_requests()),
                    failure_msg="NetShield failed to block ad subdomain sub.doubleclick.net",
                )

    def test_f9_b2_netshield_allows_clean_lookalike_domain(self) -> None:
        host_map = {"myanalytics-clean.test": "127.0.0.1"}
        with MockOriginServer() as origin, MockSocks5Server(host_map=host_map) as socks:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "s1",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "netshield": "ads_trackers_malware",
                "servers": [make_vpn_server("s1", "S1", "CH", "CH", "Zurich", "socks5", socks.host, socks.port)],
            }
            with BrowserSandbox(vpn_config=vpn_cfg) as sb:
                sb.launch(f"http://myanalytics-clean.test:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok)

    def test_f9_b3_ui_zero_netshield_counters_render_without_nan(self) -> None:
        with EdgeBrowserManager() as mgr, mgr.new_page(380, 680) as ui:
            ui.open_surface("bookmark_popup.html")
            ui.push_popup_state({
                "mode": "vpn_menu",
                "is_incognito": False,
                "vpn": make_vpn_snapshot(
                    enabled=True,
                    netshield_ads_blocked=0,
                    netshield_trackers_blocked=0,
                    netshield_malware_blocked=0,
                ),
            })
            ui.page.click("#vpn-menu-more-btn")
            ui.page.click("#vpn-menu-advanced-btn")
            txt = ui.page.inner_text("#vpn-menu-netshield-stats")
            self.assertIn("0", txt)
            self.assertNotIn("NaN", txt)
            self.assertNotIn("undefined", txt)

    def test_f9_b4_netshield_malware_only_blocks_malware_subdomain(self) -> None:
        host_map = {"clean.test": "127.0.0.1", "dl.malware.wicar.org": "127.0.0.1"}
        with MockOriginServer() as origin, MockSocks5Server(host_map=host_map) as socks:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "s1",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "netshield": "malware_only",
                "servers": [make_vpn_server("s1", "S1", "CH", "CH", "Zurich", "socks5", socks.host, socks.port)],
            }
            shield_isolation = {
                "disabled_shield_hosts": ["clean.test", "dl.malware.wicar.org"],
                "tracking_prevention": "off",
            }
            with BrowserSandbox(vpn_config=vpn_cfg, state_overrides=shield_isolation) as sb:
                sub_url = f"http://dl.malware.wicar.org:{origin.port}/payload.js"
                sb.launch(f"http://clean.test:{origin.port}/subresource-check?sub={sub_url}")
                sb.assert_stays_alive_and_blocked(
                    lambda: not any(r.path == "/payload.js" for r in origin.snapshot_requests()),
                    wait_sec=2.0,
                    readiness_fn=lambda: any(r.path == "/static/app.css" for r in origin.snapshot_requests()),
                    failure_msg="NetShield MalwareOnly failed to block malware subdomain dl.malware.wicar.org",
                )

    def test_f9_b5_netshield_toggling_in_popup_emits_set_net_shield_mode(self) -> None:
        with EdgeBrowserManager() as mgr, mgr.new_page(380, 700) as ui:
            ui.open_surface("bookmark_popup.html")
            ui.push_popup_state({"mode": "vpn_menu", "is_incognito": False, "vpn": make_vpn_snapshot(enabled=True, netshield="ads_trackers_malware")})
            ui.page.click("#vpn-menu-more-btn")
            ui.page.click("#vpn-menu-advanced-btn")
            ui.clear_ipc()
            ok = ui.eval_main(
                r"""() => {
                    const root = document.getElementById('main-card');
                    const els = Array.from(root.querySelectorAll('select, button, input, [role="switch"]')).filter((e) => e.offsetParent !== null);
                    const matchNetShield = (e) => /net.?shield/i.test(
                        (e.id || '') + ' ' +
                        (e.getAttribute('aria-label') || '') + ' ' +
                        (e.textContent || '') + ' ' +
                        (e.closest('.setting-row, .menu-item, .vpn-row, .vpn-control-row, label')?.textContent || '')
                    );
                    const sel = els.find((e) => e.tagName === 'SELECT' && matchNetShield(e));
                    if (sel) {
                        const opt = Array.from(sel.options || []).find((o) => (o.value || '').toLowerCase() === 'off')
                            || Array.from(sel.options || []).find((o) => (o.value || '').toLowerCase() === 'malware_only');
                        sel.value = opt ? opt.value : 'off';
                        sel.dispatchEvent(new Event('change', { bubbles: true }));
                        return true;
                    }
                    const nsBtns = els.filter((e) => e.tagName === 'BUTTON' && matchNetShield(e));
                    if (nsBtns.length > 0) {
                        const isTargetMode = (e, mode, re) => (
                            ((e.dataset?.mode || '').toLowerCase() === mode)
                            || ((e.dataset?.value || '').toLowerCase() === mode)
                            || re.test((e.id || '') + ' ' + (e.getAttribute('aria-label') || '') + ' ' + (e.textContent || ''))
                        );
                        const isInactive = (e) => (
                            !e.classList.contains('active')
                            && e.getAttribute('aria-pressed') !== 'true'
                            && e.getAttribute('aria-checked') !== 'true'
                        );
                        const targetBtn = nsBtns.find((e) => isTargetMode(e, 'off', /\boff\b/i))
                            || nsBtns.find((e) => isTargetMode(e, 'malware_only', /\bmalware/i))
                            || nsBtns.find(isInactive)
                            || nsBtns[0];
                        targetBtn.click();
                        return true;
                    }
                    const cb = els.find((e) => e.tagName === 'INPUT' && e.type === 'checkbox' && matchNetShield(e));
                    if (cb) {
                        cb.checked = !cb.checked;
                        cb.dispatchEvent(new Event('change', { bubbles: true }));
                        return true;
                    }
                    const sw = els.find((e) => e.getAttribute('role') === 'switch' && matchNetShield(e));
                    if (sw) { sw.click(); return true; }
                    return false;
                }"""
            )
            self.assertTrue(ok, "NetShield control missing in vpn_menu")
            self.assertTrue(ui.ipc_of_kind("set_net_shield_mode"))


class TestTier2F10MultihopProtocolBoundaries(unittest.TestCase):
    """F10 boundaries: dead entry, dead exit, missing entry_server_id, port bounds, https protocol mismatch."""

    def test_f10_b1_multihop_dead_entry_kill_switch_on_blocks_exit_and_origin(self) -> None:
        with MockOriginServer(host="127.0.0.2") as origin, MockSocks5Server() as exit_proxy:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "exit",
                "entry_server_id": "dead-entry",
                "multihop_enabled": True,
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "auto_optimize_route": False,
                "servers": [
                    make_vpn_server("dead-entry", "Dead Entry", "CH", "CH", "Zurich", "http", "127.0.0.1", _get_unused_port(), secure_core_entry=True),
                    make_vpn_server("exit", "Exit US", "US", "US", "NYC", "socks5", exit_proxy.host, exit_proxy.port),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg) as sb:
                sb.launch(f"http://127.0.0.2:{origin.port}/probe")
                sb.assert_stays_alive_and_blocked(
                    lambda: len(exit_proxy.snapshot_connections()) == 0 and len(origin.snapshot_requests()) == 0,
                    wait_sec=3.0,
                    failure_msg="Multihop with dead entry leaked to exit or origin",
                )

    def test_f10_b2_multihop_dead_exit_kill_switch_on_blocks_origin(self) -> None:
        with MockOriginServer(host="127.0.0.2") as origin, MockHttpProxyServer() as entry_proxy:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "dead-exit",
                "entry_server_id": "entry",
                "multihop_enabled": True,
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "auto_optimize_route": False,
                "servers": [
                    make_vpn_server("entry", "Entry", "CH", "CH", "Zurich", "http", entry_proxy.host, entry_proxy.port, secure_core_entry=True),
                    make_vpn_server("dead-exit", "Dead Exit", "US", "US", "NYC", "socks5", "127.0.0.1", _get_unused_port()),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg) as sb:
                sb.launch(f"http://127.0.0.2:{origin.port}/probe")
                sb.assert_stays_alive_and_blocked(
                    lambda: len(origin.snapshot_requests()) == 0,
                    wait_sec=3.0,
                    readiness_fn=lambda: entry_proxy.raw_accepts > 0,
                    failure_msg="Multihop with dead exit leaked to origin",
                )

    def test_f10_b3_multihop_missing_entry_server_id_handled_safely_in_ui(self) -> None:
        with EdgeBrowserManager() as mgr, mgr.new_page() as ui:
            ui.open_surface("settings.html")
            ui.push_settings_state(make_ui_state(vpn=make_vpn_snapshot(multihop_enabled=True, entry_server_id=None), settings_section="vpn", settings_section_seq=1))
            self.assertEqual(ui.page_errors, [])
            txt = ui.page.inner_text("#vpn-section")
            self.assertTrue(txt.strip())
            self.assertNotIn("undefined", txt)
            self.assertNotIn("NaN", txt)

    def test_f10_b4_protocol_port_override_boundary_1_and_65535_in_ui(self) -> None:
        with EdgeBrowserManager() as mgr, mgr.new_page() as ui:
            ui.open_surface("settings.html")
            ui.push_settings_state(make_ui_state(vpn=make_vpn_snapshot(port_override=65535), settings_section="vpn", settings_section_seq=1))
            self.assertEqual(ui.page_errors, [])
            self.assertEqual(ui.page.input_value("#vpn-port-override-input"), "65535")
            ui.push_settings_state(make_ui_state(vpn=make_vpn_snapshot(port_override=1), settings_section="vpn", settings_section_seq=2))
            self.assertEqual(ui.page_errors, [])
            self.assertEqual(ui.page.input_value("#vpn-port-override-input"), "1")
            for invalid in ["0", "65536"]:
                ui.clear_ipc()
                ui.eval_main("() => { const e = document.getElementById('vpn-port-error'); if (e) { e.textContent = ''; e.classList.remove('visible'); } }")
                ui.page.fill("#vpn-port-override-input", invalid)
                ui.page.click("#btn-vpn-apply-port")
                self.assertEqual(ui.ipc_of_kind("set_vpn_protocol_port"), [], f"Invalid port {invalid} emitted IPC")
                self.assertTrue(ui.page.inner_text("#vpn-port-error").strip(), f"Missing inline error for port {invalid}")
            for valid in [1, 65535]:
                ui.clear_ipc()
                ui.page.fill("#vpn-port-override-input", str(valid))
                ui.page.click("#btn-vpn-apply-port")
                evs = ui.ipc_of_kind("set_vpn_protocol_port")
                self.assertEqual(len(evs), 1, f"Expected IPC for port {valid}, got {evs}")
                self.assertEqual(evs[0].get("port"), valid)

    def test_f10_b5_https_protocol_against_plain_http_port_fails_closed(self) -> None:
        with MockOriginServer(host="127.0.0.2") as origin, MockHttpProxyServer() as plain_http_proxy:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "https-bad",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "auto_optimize_route": False,
                "servers": [
                    make_vpn_server("https-bad", "TLS Bad", "CH", "CH", "Zurich", "https", plain_http_proxy.host, plain_http_proxy.port),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg) as sb:
                sb.launch(f"http://127.0.0.2:{origin.port}/probe")
                sb.assert_stays_alive_and_blocked(
                    lambda: len(origin.snapshot_requests()) == 0,
                    wait_sec=2.5,
                    readiness_fn=lambda: plain_http_proxy.raw_accepts > 0,
                    failure_msg="HTTPS proxy protocol against plain HTTP port failed to fail closed",
                )


class TestTier2F11ExitLagBoundaries(unittest.TestCase):
    """F11 boundaries: all candidates dead, tied latency, null/negative telemetry, auto_optimize=False."""

    def test_f11_b1_all_candidates_dead_kill_switch_on_blocks_cleanly(self) -> None:
        with MockOriginServer(host="127.0.0.2") as origin:
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "d1",
                "kill_switch": True,
                "doh_provider": "system",
                "bypass_domains": [],
                "auto_optimize_route": True,
                "servers": [
                    make_vpn_server("d1", "Dead1", "CH", "CH", "Zurich", "socks5", "127.0.0.1", _get_unused_port()),
                    make_vpn_server("d2", "Dead2", "US", "US", "NYC", "socks5", "127.0.0.1", _get_unused_port()),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg) as sb:
                sb.launch(f"http://127.0.0.2:{origin.port}/probe")
                sb.assert_stays_alive_and_blocked(
                    lambda: len(origin.snapshot_requests()) == 0,
                    wait_sec=3.0,
                    failure_msg="All dead candidates with Kill Switch ON leaked request to 127.0.0.2",
                )

    def test_f11_b2_tied_latency_candidates_route_deterministically(self) -> None:
        with (
            MockOriginServer() as origin,
            MockSocks5Server(delay_ms=0, host_map={"tied.test": "127.0.0.1"}) as p1,
            MockSocks5Server(delay_ms=0, host_map={"tied.test": "127.0.0.1"}) as p2,
        ):
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "n1",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "auto_optimize_route": True,
                "servers": [
                    make_vpn_server("n1", "Node1", "CH", "CH", "Zurich", "socks5", p1.host, p1.port),
                    make_vpn_server("n2", "Node2", "DE", "DE", "Berlin", "socks5", p2.host, p2.port),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg) as sb:
                sb.launch(f"http://tied.test:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=10.0)
                self.assertTrue(ok)
                p1_hits = [c for c in p1.snapshot_connections() if c.dest_host == "tied.test"]
                p2_hits = [c for c in p2.snapshot_connections() if c.dest_host == "tied.test"]
                self.assertTrue(
                    (len(p1_hits) > 0) ^ (len(p2_hits) > 0),
                    f"Expected tied candidates to route deterministically to one node, got p1={len(p1_hits)}, p2={len(p2_hits)}",
                )

    def test_f11_b3_ui_null_telemetry_values_render_without_nan_or_null(self) -> None:
        with EdgeBrowserManager() as mgr, mgr.new_page(380, 680) as ui:
            ui.open_surface("bookmark_popup.html")
            ui.push_popup_state({
                "mode": "vpn_menu",
                "is_incognito": False,
                "vpn": make_vpn_snapshot(
                    enabled=True,
                    route_telemetry={
                        "active_route_label": "Auto",
                        "direct_latency_ms": None,
                        "optimized_latency_ms": None,
                        "jitter_ms": None,
                        "saved_ms": None,
                        "candidates_probed": 0,
                        "last_optimized_epoch_ms": 0,
                    },
                ),
            })
            ui.page.click("#vpn-menu-more-btn")
            ui.page.click("#vpn-menu-advanced-btn")
            txt = ui.page.inner_text("#main-card")
            self.assertNotIn("NaN", txt)
            self.assertNotIn("null", txt.lower())
            self.assertEqual(ui.page_errors, [])

    def test_f11_b4_ui_negative_saved_ms_renders_safely(self) -> None:
        with EdgeBrowserManager() as mgr, mgr.new_page(380, 680) as ui:
            ui.open_surface("settings.html")
            ui.push_settings_state(make_ui_state(
                settings_section="vpn",
                settings_section_seq=1,
                vpn=make_vpn_snapshot(
                    enabled=True,
                    route_telemetry={
                        "active_route_label": "Direct",
                        "direct_latency_ms": 20,
                        "optimized_latency_ms": 25,
                        "jitter_ms": 1,
                        "saved_ms": -5,
                        "candidates_probed": 2,
                        "last_optimized_epoch_ms": 1700000000000,
                    },
                ),
            ))
            txt = ui.page.inner_text("#vpn-section")
            self.assertIn("Direct", txt)
            self.assertNotIn("NaN", txt)
            self.assertEqual(ui.page_errors, [])

    def test_f11_b5_browser_auto_optimize_false_honors_selected_server(self) -> None:
        with (
            MockOriginServer() as origin,
            MockSocks5Server(delay_ms=120, host_map={"opt-off.test": "127.0.0.1"}) as slow_proxy,
            MockSocks5Server(delay_ms=0, host_map={"opt-off.test": "127.0.0.1"}) as fast_proxy,
        ):
            vpn_cfg = {
                "enabled": True,
                "active_server_id": "slow",
                "kill_switch": True,
                "doh_provider": "cloudflare",
                "bypass_domains": [],
                "auto_optimize_route": False,
                "servers": [
                    make_vpn_server("slow", "Selected Slow", "DE", "DE", "Frankfurt", "socks5", slow_proxy.host, slow_proxy.port),
                    make_vpn_server("fast", "Unselected Fast", "SG", "SG", "Singapore", "socks5", fast_proxy.host, fast_proxy.port),
                ],
            }
            with BrowserSandbox(vpn_config=vpn_cfg) as sb:
                sb.launch(f"http://opt-off.test:{origin.port}/probe")
                ok = sb.wait_for(lambda: any(r.path == "/probe" for r in origin.snapshot_requests()), timeout=12.0)
                self.assertTrue(ok, "Origin did not receive /probe")
                slow_hits = [c for c in slow_proxy.snapshot_connections() if c.dest_host == "opt-off.test"]
                fast_hits = [c for c in fast_proxy.snapshot_connections() if c.dest_host == "opt-off.test"]
                self.assertGreater(len(slow_hits), 0, "auto_optimize_route=False did not use selected server")
                self.assertEqual(len(fast_hits), 0, "auto_optimize_route=False unexpectedly auto-switched to fast server")


if __name__ == "__main__":
    unittest.main()
