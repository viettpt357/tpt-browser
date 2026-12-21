"""Self-check suite for tests/e2e_vpn/harness.py.

Verifies MockOriginServer, MockSocks5Server (ATYP=0x03, auth, delay_ms),
MockHttpProxyServer (CONNECT + plain HTTP + trailing bytes + Basic auth),
MockMultiHopPair (2-hop Entry -> Exit -> Origin), MockDohServer (GET & POST),
and PatchrightUiSession (headless msedge + window.ipc spy).
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
import socket
import struct
import sys
import time
import unittest
import urllib.request

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from harness import (  # noqa: E402
    BrowserSandbox,
    MockDohServer,
    MockHttpProxyServer,
    MockMultiHopPair,
    MockOriginServer,
    MockSocks5Server,
    PatchrightUiSession,
    build_dns_query,
    make_ui_state,
    make_vpn_snapshot,
    resolve_tpt_binary,
)


def _socks5_http_get(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    target_port: int,
    path: str,
    username: str | None = None,
    password: str | None = None,
) -> bytes:
    with socket.create_connection((proxy_host, proxy_port), timeout=5.0) as s:
        if username is not None:
            s.sendall(b"\x05\x01\x02")
            ver_method = s.recv(2)
            assert ver_method == b"\x05\x02", f"Unexpected method reply: {ver_method!r}"
            u = username.encode("utf-8")
            p = (password or "").encode("utf-8")
            s.sendall(bytes([0x01, len(u)]) + u + bytes([len(p)]) + p)
            auth_rep = s.recv(2)
            assert auth_rep == b"\x01\x00", f"SOCKS5 auth failed: {auth_rep!r}"
        else:
            s.sendall(b"\x05\x01\x00")
            assert s.recv(2) == b"\x05\x00"

        host_b = target_host.encode("utf-8")
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack("!H", target_port))
        rep = s.recv(10)
        assert len(rep) >= 2 and rep[1] == 0x00, f"SOCKS5 connect failed: {rep!r}"

        req = f"GET {path} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\nConnection: close\r\n\r\n"
        s.sendall(req.encode("ascii"))
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)


class TestHarnessSelfCheck(unittest.TestCase):
    def test_mock_origin_server_probe_multi_asset_and_echo(self) -> None:
        with MockOriginServer() as origin:
            with urllib.request.urlopen(f"{origin.base_url}/probe?x=1", timeout=4.0) as resp:
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(data["ok"])
            with urllib.request.urlopen(f"{origin.base_url}/multi-asset", timeout=4.0) as resp:
                html = resp.read().decode("utf-8")
                self.assertIn("ads.doubleclick.net", html)
                self.assertIn("google-analytics.com", html)
                self.assertIn("malware.wicar.org", html)
            with urllib.request.urlopen(f"{origin.base_url}/webrtc-check", timeout=4.0) as resp:
                self.assertIn("RTCPeerConnection", resp.read().decode("utf-8"))
            reqs = origin.snapshot_requests()
            self.assertEqual(len(reqs), 3)
            self.assertEqual(reqs[0].path, "/probe")
            self.assertEqual(reqs[0].query, "x=1")

    def test_mock_socks5_atyp03_auth_and_latency(self) -> None:
        with MockOriginServer() as origin, MockSocks5Server(
            username="alice",
            password="secret",
            delay_ms=120,
            host_map={"synthetic.test": "127.0.0.1"},
        ) as socks:
            t0 = time.monotonic()
            raw = _socks5_http_get(
                socks.host, socks.port, "synthetic.test", origin.port, "/probe",
                username="alice", password="secret",
            )
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            self.assertIn(b"200 OK", raw)
            self.assertGreaterEqual(elapsed_ms, 95.0)
            conns = socks.snapshot_connections()
            self.assertEqual(len(conns), 1)
            self.assertEqual(conns[0].atyp, 0x03)
            self.assertEqual(conns[0].dest_host, "synthetic.test")
            self.assertEqual(conns[0].dest_port, origin.port)
            self.assertTrue(conns[0].auth_ok)
            self.assertEqual(len(origin.snapshot_requests()), 1)

    def test_mock_http_proxy_connect_trailing_bytes_and_plain_http(self) -> None:
        with MockOriginServer() as origin, MockHttpProxyServer(
            username="bob",
            password="pw",
            host_map={"tunnel.test": "127.0.0.1"},
        ) as proxy:
            auth = base64.b64encode(b"bob:pw").decode("ascii")
            # 1) CONNECT with trailing HTTP request bytes in same TCP write
            with socket.create_connection((proxy.host, proxy.port), timeout=5.0) as s:
                connect_and_get = (
                    f"CONNECT tunnel.test:{origin.port} HTTP/1.1\r\n"
                    f"Host: tunnel.test:{origin.port}\r\n"
                    f"Proxy-Authorization: Basic {auth}\r\n"
                    f"Proxy-Connection: keep-alive\r\n\r\n"
                    f"GET /probe?via=connect HTTP/1.1\r\nHost: tunnel.test:{origin.port}\r\nConnection: close\r\n\r\n"
                ).encode("ascii")
                s.sendall(connect_and_get)
                resp = b""
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
                self.assertIn(b"200 Connection Established", resp)
                self.assertIn(b'"ok": true', resp)

            # 2) Two sequential plain HTTP keep-alive requests on same socket both record & strip Proxy-Connection
            with socket.create_connection((proxy.host, proxy.port), timeout=5.0) as s:
                plain1 = (
                    f"GET http://tunnel.test:{origin.port}/echo?n=1 HTTP/1.1\r\n"
                    f"Host: tunnel.test:{origin.port}\r\n"
                    f"Proxy-Authorization: Basic {auth}\r\n"
                    f"Proxy-Connection: keep-alive\r\n\r\n"
                ).encode("ascii")
                s.sendall(plain1)
                resp1 = b""
                while b'"/echo?n=1"' not in resp1:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    resp1 += chunk
                self.assertIn(b'"method": "GET"', resp1)

                plain2 = (
                    f"GET http://tunnel.test:{origin.port}/echo?n=2 HTTP/1.1\r\n"
                    f"Host: tunnel.test:{origin.port}\r\n"
                    f"Proxy-Authorization: Basic {auth}\r\n"
                    f"Proxy-Connection: keep-alive\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                s.sendall(plain2)
                resp2 = b""
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    resp2 += chunk
                self.assertIn(b'"/echo?n=2"', resp2)

            proxy_reqs = proxy.snapshot_requests()
            self.assertEqual(len(proxy_reqs), 3)
            self.assertEqual(proxy_reqs[0].kind, "CONNECT")
            self.assertTrue(proxy_reqs[0].had_proxy_connection)
            self.assertEqual(proxy_reqs[1].kind, "HTTP")
            self.assertTrue(proxy_reqs[1].had_proxy_connection)
            self.assertEqual(proxy_reqs[2].kind, "HTTP")
            self.assertTrue(proxy_reqs[2].had_proxy_connection)
            origin_reqs = origin.snapshot_requests()
            self.assertEqual(len(origin_reqs), 3)
            self.assertNotIn("proxy-connection", origin_reqs[1].headers)
            self.assertNotIn("proxy-connection", origin_reqs[2].headers)

    def test_mock_multihop_pair_2hop_chain_and_rejects_bypass(self) -> None:
        # 1) Bypass attempt: probe Entry targeting Exit, close 0 bytes, then connect directly to Exit
        with MockOriginServer() as origin, MockMultiHopPair(
            entry_protocol="http",
            exit_protocol="socks5",
            host_map={"mh-bypass.test": "127.0.0.1"},
        ) as bypass_pair:
            with socket.create_connection((bypass_pair.entry.host, bypass_pair.entry.port), timeout=5.0) as s_entry:
                s_entry.sendall(
                    f"CONNECT {bypass_pair.exit.host}:{bypass_pair.exit.port} HTTP/1.1\r\n"
                    f"Host: {bypass_pair.exit.host}:{bypass_pair.exit.port}\r\n\r\n".encode("ascii")
                )
                self.assertIn(b"200 Connection Established", s_entry.recv(4096))
            raw = _socks5_http_get(
                bypass_pair.exit.host, bypass_pair.exit.port, "mh-bypass.test", origin.port, "/probe"
            )
            self.assertIn(b"200 OK", raw)
            self.assertFalse(
                bypass_pair.verify_2hop_chain("mh-bypass.test", origin.port),
                "verify_2hop_chain must reject Entry-probe + direct-to-Exit bypass",
            )

        # 2) Genuine 2-hop Entry -> Exit -> Origin chain
        with MockOriginServer() as origin, MockMultiHopPair(
            entry_protocol="http",
            exit_protocol="socks5",
            host_map={"hop.test": "127.0.0.1"},
        ) as pair:
            with socket.create_connection((pair.entry.host, pair.entry.port), timeout=5.0) as s:
                s.sendall(
                    f"CONNECT {pair.exit.host}:{pair.exit.port} HTTP/1.1\r\n"
                    f"Host: {pair.exit.host}:{pair.exit.port}\r\n\r\n".encode("ascii")
                )
                hdr = s.recv(4096)
                self.assertIn(b"200 Connection Established", hdr)
                s.sendall(b"\x05\x01\x00")
                self.assertEqual(s.recv(2), b"\x05\x00")
                host_b = b"hop.test"
                s.sendall(b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack("!H", origin.port))
                rep = s.recv(10)
                self.assertEqual(rep[1], 0x00)
                s.sendall(f"GET /probe HTTP/1.1\r\nHost: hop.test:{origin.port}\r\nConnection: close\r\n\r\n".encode("ascii"))
                body = b""
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    body += chunk
                self.assertIn(b'"ok": true', body)

            self.assertTrue(pair.verify_2hop_chain("hop.test", origin.port))
            self.assertEqual(len(origin.snapshot_requests()), 1)

    def test_mock_doh_server_get_and_post(self) -> None:
        with MockDohServer(records={"doh-test.local": "10.20.30.40"}) as doh:
            pkt = build_dns_query("doh-test.local", qtype=1, txid=0x4242)
            req = urllib.request.Request(
                doh.url,
                data=pkt,
                headers={"Content-Type": "application/dns-message", "Accept": "application/dns-message"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=4.0) as resp:
                self.assertEqual(resp.status, 200)
                raw = resp.read()
                self.assertEqual(raw[-4:], bytes([10, 20, 30, 40]))

            b64 = base64.urlsafe_b64encode(pkt).decode("ascii").rstrip("=")
            with urllib.request.urlopen(f"{doh.url}?dns={b64}", timeout=4.0) as resp:
                self.assertEqual(resp.status, 200)
                raw = resp.read()
                self.assertEqual(raw[-4:], bytes([10, 20, 30, 40]))

            qs = doh.snapshot_queries()
            self.assertEqual(len(qs), 2)
            self.assertEqual(qs[0].method, "POST")
            self.assertEqual(qs[1].method, "GET")
            self.assertEqual(qs[0].qname, "doh-test.local")

    def test_patchright_ui_session_and_binary_discovery(self) -> None:
        binary = resolve_tpt_binary()
        self.assertTrue(binary.is_file())
        with BrowserSandbox() as sb:
            self.assertTrue(sb.state_path.is_file())
            doc = json.loads(sb.state_path.read_text(encoding="utf-8"))
            self.assertEqual(doc["disabled_shield_hosts"], [])
            self.assertEqual(doc["saved_tabs"], [])

        with PatchrightUiSession() as ui:
            ui.open_surface("chrome.html")
            ui.push_chrome_state(make_ui_state(vpn=make_vpn_snapshot(enabled=True, latency_ms=11)))
            ui.page.click("#btn-vpn")
            ev = ui.ipc_of_kind("show_bookmark_popup")
            self.assertEqual(len(ev), 1)
            self.assertEqual(ev[0]["mode"], "vpn_menu")
            self.assertEqual(ui.page_errors, [])


if __name__ == "__main__":
    unittest.main()
