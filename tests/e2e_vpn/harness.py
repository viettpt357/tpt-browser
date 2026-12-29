"""Opaque-box E2E test harness for tpt-browser Built-in VPN & Proton/ExitLag.

Provides:
- MockOriginServer: Local HTTP/1.1 origin supporting /probe, /multi-asset, /webrtc-check, /echo.
- MockSocks5Server: Local SOCKS5 server (no-auth & RFC 1929 user/pass, ATYP=0x01/0x03/0x04,
  latency injection, fail-close mode, optional host_map for offline .test domains).
- MockHttpProxyServer: Local HTTP forward + HTTPS CONNECT proxy (Basic auth, latency injection,
  fail-close mode, trailing-byte CONNECT relay, Proxy-Connection tracking).
- MockMultiHopPair: Composes Entry -> Exit -> Target 2-hop proxy chain.
- MockDohServer: Local RFC 8484 DNS-over-HTTPS responder (GET & POST).
- PatchrightUiSession: Headless msedge driver for src/ui/{chrome,bookmark_popup,settings}.html
  with window.ipc.postMessage spy and __velo* state push helpers.
- BrowserSandbox: Isolated LOCALAPPDATA + --incognito launcher for tpt-browser.exe with
  process-tree teardown and temp directory cleanup.
"""

from __future__ import annotations

import atexit
import base64
from dataclasses import dataclass, field
import http.server
import ipaddress
import json
import os
from pathlib import Path
import select
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[2]
UI_DIR = REPO_ROOT / "src" / "ui"


def get_unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"Expected {n} bytes, got {len(buf)}")
        buf.extend(chunk)
    return bytes(buf)


def _relay_bidirectional(
    a: socket.socket,
    b: socket.socket,
    idle_timeout: float = 8.0,
    on_bytes: Callable[[int, int], None] | None = None,
) -> tuple[int, int]:
    """Relay bytes between two sockets until both close or timeout."""
    a.settimeout(idle_timeout)
    b.settimeout(idle_timeout)
    a_to_b = 0
    b_to_a = 0
    cnt_lock = threading.Lock()
    done = threading.Event()

    def pump(src: socket.socket, dst: socket.socket, counter_idx: int) -> None:
        nonlocal a_to_b, b_to_a
        try:
            while not done.is_set():
                try:
                    data = src.recv(16384)
                except socket.timeout:
                    break
                except OSError:
                    break
                if not data:
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    break
                dst.sendall(data)
                with cnt_lock:
                    if counter_idx == 0:
                        a_to_b += len(data)
                    else:
                        b_to_a += len(data)
                    cur_tx, cur_rx = a_to_b, b_to_a
                if on_bytes is not None:
                    on_bytes(cur_tx, cur_rx)
        except OSError:
            pass

    t1 = threading.Thread(target=pump, args=(a, b, 0), daemon=True)
    t2 = threading.Thread(target=pump, args=(b, a, 1), daemon=True)
    t1.start()
    t2.start()
    t1.join(timeout=idle_timeout + 1.0)
    t2.join(timeout=1.0)
    done.set()
    return a_to_b, b_to_a


@dataclass
class OriginRequestRecord:
    method: str
    path: str
    query: str
    host: str
    headers: dict[str, str]
    body: bytes
    client_addr: tuple[str, int]
    timestamp: float


class _OriginTCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


class MockOriginServer:
    """Local HTTP/1.1 origin server recording all received requests."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.requests: list[OriginRequestRecord] = []
        self._lock = threading.Lock()
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _read_body(self) -> bytes:
                length = int(self.headers.get("Content-Length") or "0")
                if length <= 0:
                    return b""
                return self.rfile.read(length)

            def _record(self, body: bytes) -> OriginRequestRecord:
                parsed = urllib.parse.urlsplit(self.path)
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                rec = OriginRequestRecord(
                    method=self.command,
                    path=parsed.path or "/",
                    query=parsed.query,
                    host=hdrs.get("host", ""),
                    headers=hdrs,
                    body=body,
                    client_addr=self.client_address,
                    timestamp=time.time(),
                )
                with parent._lock:
                    parent.requests.append(rec)
                return rec

            def _send(self, status: int, content_type: str, data: bytes, extra_headers: dict[str, str] | None = None) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            def do_OPTIONS(self) -> None:  # noqa: N802
                self._record(b"")
                self._send(204, "text/plain", b"", {
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
                    "Access-Control-Allow-Headers": "*",
                })

            def do_GET(self) -> None:  # noqa: N802
                body = self._record(b"")
                parsed = urllib.parse.urlsplit(self.path)
                p = parsed.path or "/"
                if p == "/" and parsed.query:
                    payload = json.dumps({"ok": True, "query_only": True, "query": parsed.query}).encode("utf-8")
                    self._send(200, "application/json", payload)
                    return
                if p == "/probe":
                    payload = json.dumps({
                        "ok": True,
                        "host": body.host,
                        "path": self.path,
                        "headers": body.headers,
                    }).encode("utf-8")
                    self._send(200, "application/json", payload)
                    return
                if p == "/multi-asset":
                    host_hdr = body.host or f"127.0.0.1:{parent.port}"
                    port_part = f":{parent.port}" if ":" not in host_hdr else ":" + host_hdr.split(":", 1)[1]
                    html = f"""<!DOCTYPE html>
<html>
<head>
  <title>Multi Asset Test</title>
  <link rel="stylesheet" href="/static/app.css">
</head>
<body>
  <h1>Multi Asset Page</h1>
  <img src="/static/logo.png" alt="logo">
  <a id="qlink" href="/?q=hello&amp;v=2">QueryLink</a>
  <script src="/?q=query_script&amp;v=1"></script>
  <script src="http://ads.doubleclick.net{port_part}/ads/ad.js"></script>
  <img src="http://google-analytics.com{port_part}/collect?t=pageview" alt="trk">
  <script src="http://malware.wicar.org{port_part}/payload.js"></script>
  <script>
    Promise.all([
      fetch('/?q=keepalive1').catch(() => null),
      fetch('/probe?asset=2').catch(() => null),
    ]).then(() => {{
      window.__multiAssetDone = true;
      document.title = 'Multi Asset Done';
    }});
  </script>
</body>
</html>"""
                    self._send(200, "text/html; charset=utf-8", html.encode("utf-8"))
                    return
                if p == "/subresource-check":
                    qs = urllib.parse.parse_qs(parsed.query)
                    sub_url = qs.get("sub", [""])[0]
                    import html as html_mod
                    safe_sub = html_mod.escape(sub_url, quote=True)
                    html = f"""<!DOCTYPE html>
<html>
<head>
  <title>Subresource Check</title>
  <link rel="stylesheet" href="/static/app.css">
</head>
<body>
  <img src="/static/logo.png" alt="logo">
  <script src="{safe_sub}"></script>
</body>
</html>"""
                    self._send(200, "text/html; charset=utf-8", html.encode("utf-8"))
                    return
                if p == "/webrtc-check":
                    html = """<!DOCTYPE html>
<html>
<head><title>WebRTC Check</title></head>
<body>
  <pre id="out">running</pre>
  <script>
    (async () => {
      const candidates = [];
      let error = null;
      try {
        const pc = new RTCPeerConnection({ iceServers: [] });
        pc.createDataChannel('leak-test');
        pc.onicecandidate = (ev) => {
          if (ev && ev.candidate && ev.candidate.candidate) {
            candidates.push(ev.candidate.candidate);
          }
        };
        const offer = await pc.createOffer();
        await pc.setLocalDescription(offer);
        await new Promise((r) => setTimeout(r, 1200));
        pc.close();
      } catch (e) {
        error = String(e);
      }
      document.getElementById('out').textContent = JSON.stringify({ candidates, error });
      try {
        await fetch('/echo?webrtc=1', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ candidates, error }),
        });
      } catch (_) {}
      document.title = 'WebRTC Done';
    })();
  </script>
</body>
</html>"""
                    self._send(200, "text/html; charset=utf-8", html.encode("utf-8"))
                    return
                if p == "/static/app.css":
                    self._send(200, "text/css", b"body { font-family: sans-serif; }\n")
                    return
                if p == "/static/logo.png":
                    # 1x1 transparent PNG
                    png = base64.b64decode(
                        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="
                    )
                    self._send(200, "image/png", png)
                    return
                if p == "/large":
                    size = int(urllib.parse.parse_qs(parsed.query).get("bytes", ["131072"])[0])
                    self._send(200, "application/octet-stream", b"A" * max(1, size))
                    return
                if p in ("/ads/ad.js", "/collect", "/payload.js"):
                    self._send(200, "application/javascript", b"window.__adLoaded = true;\n")
                    return
                if p == "/echo":
                    payload = json.dumps({
                        "method": "GET",
                        "path": self.path,
                        "headers": body.headers,
                    }).encode("utf-8")
                    self._send(200, "application/json", payload)
                    return
                self._send(200, "text/plain", f"ok:{self.path}".encode("utf-8"))

            def do_POST(self) -> None:  # noqa: N802
                raw = self._read_body()
                rec = self._record(raw)
                payload = json.dumps({
                    "method": "POST",
                    "path": self.path,
                    "headers": rec.headers,
                    "body": raw.decode("utf-8", errors="replace"),
                }).encode("utf-8")
                self._send(200, "application/json", payload)

        self._server = _OriginTCPServer((host, port), Handler)
        self.host, self.port = self._server.server_address
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def snapshot_requests(self) -> list[OriginRequestRecord]:
        with self._lock:
            return list(self.requests)

    def clear_requests(self) -> None:
        with self._lock:
            self.requests.clear()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)

    def __enter__(self) -> "MockOriginServer":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


@dataclass
class Socks5ConnectionRecord:
    atyp: int
    dest_host: str
    dest_port: int
    auth_method: int
    username: str | None
    auth_ok: bool
    bytes_tx: int = 0
    bytes_rx: int = 0
    client_addr: tuple[str, int] = ("", 0)
    upstream_local_addr: tuple[str, int] | None = None
    timestamp: float = field(default_factory=time.time)


class _ReusableThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


class MockSocks5Server:
    """Local SOCKS5 server recording ATYP, destination host:port, and auth.

    Note: `delay_ms` injects latency into the SOCKS5 handshake/relay path
    (post-TCP accept, as OS kernel listen backlog completes TCP SYN/ACK).
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        username: str | None = None,
        password: str | None = None,
        delay_ms: int = 0,
        fail_close: bool = False,
        host_map: dict[str, str] | None = None,
    ) -> None:
        self.username = username
        self.password = password
        self.delay_ms = delay_ms
        self.fail_close = fail_close
        self.host_map = dict(host_map or {})
        self.connections: list[Socks5ConnectionRecord] = []
        self.raw_accepts: int = 0
        self._lock = threading.Lock()
        parent = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                client: socket.socket = self.request
                client.settimeout(6.0)
                client_addr = (str(self.client_address[0]), int(self.client_address[1]))
                with parent._lock:
                    parent.raw_accepts += 1
                try:
                    if parent.fail_close:
                        return
                    if parent.delay_ms > 0:
                        time.sleep(parent.delay_ms / 1000.0)
                    ver_nmethods = _recv_exact(client, 2)
                    ver, nmethods = ver_nmethods[0], ver_nmethods[1]
                    if ver != 0x05:
                        return
                    methods = _recv_exact(client, nmethods)
                    require_auth = parent.username is not None
                    chosen = 0x02 if require_auth else 0x00
                    if chosen not in methods:
                        client.sendall(b"\x05\xff")
                        return
                    client.sendall(bytes([0x05, chosen]))

                    auth_user: str | None = None
                    auth_ok = True
                    if chosen == 0x02:
                        aver_ulen = _recv_exact(client, 2)
                        ulen = aver_ulen[1]
                        u = _recv_exact(client, ulen).decode("utf-8", errors="replace")
                        plen = _recv_exact(client, 1)[0]
                        p = _recv_exact(client, plen).decode("utf-8", errors="replace")
                        auth_user = u
                        auth_ok = (u == parent.username and p == (parent.password or ""))
                        client.sendall(b"\x01\x00" if auth_ok else b"\x01\x01")
                        if not auth_ok:
                            with parent._lock:
                                parent.connections.append(Socks5ConnectionRecord(
                                    atyp=0, dest_host="", dest_port=0, auth_method=chosen,
                                    username=auth_user, auth_ok=False, client_addr=client_addr,
                                ))
                            return

                    req_hdr = _recv_exact(client, 4)
                    rver, cmd, _rsv, atyp = req_hdr
                    if rver != 0x05 or cmd != 0x01:
                        client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                        return
                    if atyp == 0x01:
                        dest_host = str(ipaddress.IPv4Address(_recv_exact(client, 4)))
                    elif atyp == 0x03:
                        dlen = _recv_exact(client, 1)[0]
                        dest_host = _recv_exact(client, dlen).decode("utf-8", errors="replace")
                    elif atyp == 0x04:
                        dest_host = str(ipaddress.IPv6Address(_recv_exact(client, 16)))
                    else:
                        client.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                        return
                    dest_port = struct.unpack("!H", _recv_exact(client, 2))[0]

                    rec = Socks5ConnectionRecord(
                        atyp=atyp,
                        dest_host=dest_host,
                        dest_port=dest_port,
                        auth_method=chosen,
                        username=auth_user,
                        auth_ok=auth_ok,
                        client_addr=client_addr,
                    )
                    with parent._lock:
                        parent.connections.append(rec)

                    dial_host = parent.host_map.get(dest_host.lower(), dest_host)
                    upstream = socket.create_connection((dial_host, dest_port), timeout=5.0)
                    try:
                        local_addr = upstream.getsockname()
                        rec.upstream_local_addr = (str(local_addr[0]), int(local_addr[1]))
                        client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")

                        def _on_bytes(tx: int, rx: int) -> None:
                            rec.bytes_tx = tx
                            rec.bytes_rx = rx

                        tx, rx = _relay_bidirectional(client, upstream, on_bytes=_on_bytes)
                        rec.bytes_tx = tx
                        rec.bytes_rx = rx
                    finally:
                        upstream.close()
                except (EOFError, OSError):
                    return

        self._server = _ReusableThreadingTCPServer((host, port), Handler)
        self.host, self.port = self._server.server_address
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def snapshot_connections(self) -> list[Socks5ConnectionRecord]:
        with self._lock:
            return list(self.connections)

    def clear_connections(self) -> None:
        with self._lock:
            self.connections.clear()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)

    def __enter__(self) -> "MockSocks5Server":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


@dataclass
class HttpProxyRequestRecord:
    kind: str  # "CONNECT" or "HTTP"
    target_host: str
    target_port: int
    raw_target: str
    headers: dict[str, str]
    had_proxy_connection: bool
    auth_ok: bool
    client_addr: tuple[str, int] = ("", 0)
    upstream_local_addr: tuple[str, int] | None = None
    bytes_tx: int = 0
    bytes_rx: int = 0
    timestamp: float = field(default_factory=time.time)


def _read_until_hdr_end(sock: socket.socket, buf: bytearray) -> bytes | None:
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            return None
        buf.extend(chunk)
        if len(buf) > 65536:
            return None
    hdr_end = buf.index(b"\r\n\r\n") + 4
    head = bytes(buf[:hdr_end])
    del buf[:hdr_end]
    return head


def _read_exact_from_buf(sock: socket.socket, buf: bytearray, n: int) -> bytes:
    while len(buf) < n:
        chunk = sock.recv(max(4096, n - len(buf)))
        if not chunk:
            raise EOFError("Unexpected EOF reading body")
        buf.extend(chunk)
    out = bytes(buf[:n])
    del buf[:n]
    return out


def _read_line_from_buf(sock: socket.socket, buf: bytearray) -> bytes:
    while b"\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise EOFError("Unexpected EOF reading line")
        buf.extend(chunk)
    idx = buf.index(b"\r\n") + 2
    line = bytes(buf[:idx])
    del buf[:idx]
    return line


def _read_http_response(upstream: socket.socket, up_buf: bytearray, req_method: str) -> tuple[bytes, bool]:
    head = _read_until_hdr_end(upstream, up_buf)
    if head is None:
        return b"", False
    lines = head.decode("latin-1").split("\r\n")
    status_parts = lines[0].split()
    status = int(status_parts[1]) if len(status_parts) >= 2 and status_parts[1].isdigit() else 200
    hdrs: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()

    conn_hdr = hdrs.get("connection", "").lower()
    want_close = "close" in conn_hdr

    if req_method.upper() == "HEAD" or status in (204, 304) or (100 <= status < 200):
        return head, not want_close

    te = hdrs.get("transfer-encoding", "").lower()
    if "chunked" in te:
        body_parts = bytearray()
        while True:
            sz_line = _read_line_from_buf(upstream, up_buf)
            body_parts.extend(sz_line)
            sz_str = sz_line.split(b";", 1)[0].strip()
            sz = int(sz_str, 16)
            if sz == 0:
                while True:
                    trl = _read_line_from_buf(upstream, up_buf)
                    body_parts.extend(trl)
                    if trl == b"\r\n":
                        break
                break
            body_parts.extend(_read_exact_from_buf(upstream, up_buf, sz + 2))
        return head + bytes(body_parts), not want_close

    if "content-length" in hdrs:
        cl = int(hdrs["content-length"] or "0")
        body = _read_exact_from_buf(upstream, up_buf, cl) if cl > 0 else b""
        return head + body, not want_close

    # EOF-delimited body
    rest = bytearray(up_buf)
    up_buf.clear()
    while True:
        chunk = upstream.recv(16384)
        if not chunk:
            break
        rest.extend(chunk)
    return head + bytes(rest), False


class MockHttpProxyServer:
    """Local HTTP forward & HTTPS CONNECT proxy with optional Basic auth, keep-alive, & latency."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        username: str | None = None,
        password: str | None = None,
        delay_ms: int = 0,
        fail_close: bool = False,
        host_map: dict[str, str] | None = None,
    ) -> None:
        self.username = username
        self.password = password
        self.delay_ms = delay_ms
        self.fail_close = fail_close
        self.host_map = dict(host_map or {})
        self.requests: list[HttpProxyRequestRecord] = []
        self.raw_accepts: int = 0
        self._lock = threading.Lock()
        parent = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                client: socket.socket = self.request
                client.settimeout(6.0)
                client_addr = (str(self.client_address[0]), int(self.client_address[1]))
                with parent._lock:
                    parent.raw_accepts += 1
                upstream: socket.socket | None = None
                upstream_target: tuple[str, int] | None = None
                up_buf = bytearray()
                cli_buf = bytearray()
                try:
                    if parent.fail_close:
                        return
                    if parent.delay_ms > 0:
                        time.sleep(parent.delay_ms / 1000.0)
                    while True:
                        head_bytes = _read_until_hdr_end(client, cli_buf)
                        if head_bytes is None:
                            return
                        lines = head_bytes.decode("latin-1").split("\r\n")
                        req_line = lines[0].split()
                        if len(req_line) < 3:
                            return
                        method, raw_target, version = req_line[0], req_line[1], req_line[2]
                        hdrs: dict[str, str] = {}
                        raw_hdr_lines: list[tuple[str, str]] = []
                        for ln in lines[1:]:
                            if ":" in ln:
                                k, v = ln.split(":", 1)
                                hdrs[k.strip().lower()] = v.strip()
                                raw_hdr_lines.append((k.strip(), v.strip()))

                        auth_ok = True
                        if parent.username is not None:
                            expected = base64.b64encode(
                                f"{parent.username}:{parent.password or ''}".encode("utf-8")
                            ).decode("ascii")
                            got = hdrs.get("proxy-authorization", "")
                            auth_ok = got == f"Basic {expected}"

                        had_proxy_conn = "proxy-connection" in hdrs

                        if method.upper() == "CONNECT":
                            if raw_target.startswith("["):
                                bracket_end = raw_target.find("]")
                                if bracket_end != -1 and raw_target[bracket_end + 1:].startswith(":"):
                                    thost = raw_target[1:bracket_end]
                                    tport = int(raw_target[bracket_end + 2:])
                                else:
                                    thost = raw_target.strip("[]")
                                    tport = 443
                            elif ":" in raw_target:
                                thost, tport_s = raw_target.rsplit(":", 1)
                                tport = int(tport_s)
                            else:
                                thost, tport = raw_target, 443
                            thost_clean = thost.strip("[]")
                            rec = HttpProxyRequestRecord(
                                kind="CONNECT",
                                target_host=thost_clean,
                                target_port=tport,
                                raw_target=raw_target,
                                headers=hdrs,
                                had_proxy_connection=had_proxy_conn,
                                auth_ok=auth_ok,
                                client_addr=client_addr,
                            )
                            with parent._lock:
                                parent.requests.append(rec)
                            if not auth_ok:
                                client.sendall(
                                    b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                                    b"Proxy-Authenticate: Basic realm=\"Proxy\"\r\n"
                                    b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                                )
                                return
                            dial_host = parent.host_map.get(thost_clean.lower(), thost_clean)
                            conn_up = socket.create_connection((dial_host, tport), timeout=5.0)
                            try:
                                local_addr = conn_up.getsockname()
                                rec.upstream_local_addr = (str(local_addr[0]), int(local_addr[1]))
                                client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                                trailing = bytes(cli_buf)
                                cli_buf.clear()
                                base_tx = len(trailing)
                                if trailing:
                                    conn_up.sendall(trailing)
                                    rec.bytes_tx = base_tx

                                def _on_bytes(tx: int, rx: int) -> None:
                                    rec.bytes_tx = base_tx + tx
                                    rec.bytes_rx = rx

                                tx, rx = _relay_bidirectional(client, conn_up, on_bytes=_on_bytes)
                                rec.bytes_tx = base_tx + tx
                                rec.bytes_rx = rx
                            finally:
                                conn_up.close()
                            return

                        # Plain HTTP forward proxy request (supports HTTP/1.1 keep-alive loop)
                        req_cl = int(hdrs.get("content-length") or "0")
                        req_body = _read_exact_from_buf(client, cli_buf, req_cl) if req_cl > 0 else b""

                        parsed = urllib.parse.urlsplit(raw_target)
                        thost = parsed.hostname or hdrs.get("host", "").split(":")[0]
                        tport = parsed.port or (443 if parsed.scheme == "https" else 80)
                        rel_path = parsed.path or "/"
                        if parsed.query:
                            rel_path = f"{rel_path}?{parsed.query}"
                        rec = HttpProxyRequestRecord(
                            kind="HTTP",
                            target_host=thost,
                            target_port=tport,
                            raw_target=raw_target,
                            headers=hdrs,
                            had_proxy_connection=had_proxy_conn,
                            auth_ok=auth_ok,
                            client_addr=client_addr,
                        )
                        with parent._lock:
                            parent.requests.append(rec)
                        if not auth_ok:
                            client.sendall(
                                b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                                b"Proxy-Authenticate: Basic realm=\"Proxy\"\r\n"
                                b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                            )
                            return

                        dial_host = parent.host_map.get(thost.lower(), thost)
                        if upstream is None or upstream_target != (dial_host, tport):
                            if upstream is not None:
                                try:
                                    upstream.close()
                                except OSError:
                                    pass
                                up_buf.clear()
                            upstream = socket.create_connection((dial_host, tport), timeout=5.0)
                            upstream.settimeout(6.0)
                            upstream_target = (dial_host, tport)

                        local_addr = upstream.getsockname()
                        rec.upstream_local_addr = (str(local_addr[0]), int(local_addr[1]))

                        out_lines = [f"{method} {rel_path} {version}"]
                        for k, v in raw_hdr_lines:
                            kl = k.lower()
                            if kl in ("proxy-connection", "proxy-authorization"):
                                continue
                            out_lines.append(f"{k}: {v}")
                        rebuilt = ("\r\n".join(out_lines) + "\r\n\r\n").encode("latin-1") + req_body
                        upstream.sendall(rebuilt)
                        rec.bytes_tx = len(rebuilt)

                        resp_bytes, up_keepalive = _read_http_response(upstream, up_buf, method)
                        if not resp_bytes:
                            return
                        client.sendall(resp_bytes)
                        rec.bytes_rx = len(resp_bytes)

                        cli_close = "close" in hdrs.get("connection", "").lower() or version.upper() == "HTTP/1.0"
                        if cli_close or not up_keepalive:
                            return
                except (EOFError, OSError, ValueError):
                    return
                finally:
                    if upstream is not None:
                        try:
                            upstream.close()
                        except OSError:
                            pass

        self._server = _ReusableThreadingTCPServer((host, port), Handler)
        self.host, self.port = self._server.server_address
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def snapshot_requests(self) -> list[HttpProxyRequestRecord]:
        with self._lock:
            return list(self.requests)

    def clear_requests(self) -> None:
        with self._lock:
            self.requests.clear()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)

    def __enter__(self) -> "MockHttpProxyServer":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


class MockMultiHopPair:
    """2-hop proxy chain: Entry (HTTP/SOCKS5) -> Exit (SOCKS5/HTTP) -> Target."""

    def __init__(
        self,
        entry_protocol: str = "http",
        exit_protocol: str = "socks5",
        entry_delay_ms: int = 0,
        exit_delay_ms: int = 0,
        host_map: dict[str, str] | None = None,
    ) -> None:
        self.exit_protocol = exit_protocol
        self.entry_protocol = entry_protocol
        self.exit = (
            MockSocks5Server(delay_ms=exit_delay_ms, host_map=host_map)
            if exit_protocol == "socks5"
            else MockHttpProxyServer(delay_ms=exit_delay_ms, host_map=host_map)
        )
        self.entry = (
            MockSocks5Server(delay_ms=entry_delay_ms, host_map=host_map)
            if entry_protocol == "socks5"
            else MockHttpProxyServer(delay_ms=entry_delay_ms, host_map=host_map)
        )

    def entry_connections(self) -> list[Any]:
        if isinstance(self.entry, MockSocks5Server):
            return self.entry.snapshot_connections()
        return self.entry.snapshot_requests()

    def exit_connections(self) -> list[Any]:
        if isinstance(self.exit, MockSocks5Server):
            return self.exit.snapshot_connections()
        return self.exit.snapshot_requests()

    def verify_2hop_chain(self, target_host: str, target_port: int) -> bool:
        entry_candidates = []
        for c in self.entry_connections():
            h = c.dest_host if hasattr(c, "dest_host") else c.target_host
            p = c.dest_port if hasattr(c, "dest_port") else c.target_port
            if (
                h in (self.exit.host, "127.0.0.1", "localhost")
                and p == self.exit.port
                and c.upstream_local_addr is not None
                and c.bytes_tx > 0
                and c.bytes_rx > 0
            ):
                entry_candidates.append(c)
        if not entry_candidates:
            return False

        exit_candidates = []
        for c in self.exit_connections():
            h = c.dest_host if hasattr(c, "dest_host") else c.target_host
            p = c.dest_port if hasattr(c, "dest_port") else c.target_port
            if (
                h.lower() == target_host.lower()
                and p == target_port
                and c.bytes_tx > 0
                and c.bytes_rx > 0
            ):
                exit_candidates.append(c)
        if not exit_candidates:
            return False

        return any(
            e.upstream_local_addr == x.client_addr
            for e in entry_candidates
            for x in exit_candidates
        )

    def close(self) -> None:
        self.entry.close()
        self.exit.close()

    def __enter__(self) -> "MockMultiHopPair":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


def build_dns_query(domain: str, qtype: int = 1, txid: int = 0x1234) -> bytes:
    """Build a minimal RFC 1035 DNS wire query packet."""
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    labels = bytearray()
    for part in domain.strip(".").split("."):
        enc = part.encode("ascii")
        labels.append(len(enc))
        labels.extend(enc)
    labels.append(0)
    question = bytes(labels) + struct.pack("!HH", qtype, 1)
    return header + question


def parse_dns_query(packet: bytes) -> tuple[int, str, int]:
    """Return (txid, qname, qtype) from a minimal DNS query packet."""
    if len(packet) < 12:
        raise ValueError("DNS packet too short")
    txid = struct.unpack("!H", packet[:2])[0]
    idx = 12
    parts: list[str] = []
    while idx < len(packet):
        ln = packet[idx]
        idx += 1
        if ln == 0:
            break
        parts.append(packet[idx:idx + ln].decode("ascii", errors="replace"))
        idx += ln
    qtype = struct.unpack("!H", packet[idx:idx + 2])[0] if idx + 2 <= len(packet) else 1
    return txid, ".".join(parts), qtype


def build_dns_response(query_packet: bytes, ipv4: str | None = "127.0.0.1", nxdomain: bool = False) -> bytes:
    """Build a minimal RFC 1035 A/NXDOMAIN response for a DNS query."""
    txid, _qname, qtype = parse_dns_query(query_packet)
    # Find end of question
    idx = 12
    while idx < len(query_packet):
        ln = query_packet[idx]
        idx += 1
        if ln == 0:
            break
        idx += ln
    q_end = min(len(query_packet), idx + 4)
    question = query_packet[12:q_end]
    if nxdomain or ipv4 is None or qtype != 1:
        flags = 0x8183 if nxdomain else 0x8180
        hdr = struct.pack("!HHHHHH", txid, flags, 1, 0, 0, 0)
        return hdr + question
    hdr = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
    rdata = ipaddress.IPv4Address(ipv4).packed
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + rdata
    return hdr + question + answer


@dataclass
class DohQueryRecord:
    method: str
    qname: str
    qtype: int
    timestamp: float = field(default_factory=time.time)


class MockDohServer:
    """Local RFC 8484 DNS-over-HTTPS responder (GET ?dns= & POST application/dns-message)."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        records: dict[str, str] | None = None,
        default_ip: str = "127.0.0.1",
        force_nxdomain: bool = False,
    ) -> None:
        self.records = {k.lower(): v for k, v in (records or {}).items()}
        self.default_ip = default_ip
        self.force_nxdomain = force_nxdomain
        self.queries: list[DohQueryRecord] = []
        self._lock = threading.Lock()
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _handle_dns(self, method: str, dns_bytes: bytes) -> None:
                try:
                    _txid, qname, qtype = parse_dns_query(dns_bytes)
                except ValueError:
                    self.send_response(400)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                with parent._lock:
                    parent.queries.append(DohQueryRecord(method=method, qname=qname, qtype=qtype))
                if parent.force_nxdomain:
                    resp = build_dns_response(dns_bytes, ipv4=None, nxdomain=True)
                else:
                    ip = parent.records.get(qname.lower(), parent.default_ip)
                    resp = build_dns_response(dns_bytes, ipv4=ip, nxdomain=False)
                self.send_response(200)
                self.send_header("Content-Type", "application/dns-message")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def do_GET(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path != "/dns-query":
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                qs = urllib.parse.parse_qs(parsed.query)
                b64 = qs.get("dns", [""])[0]
                pad = "=" * (-len(b64) % 4)
                try:
                    raw = base64.urlsafe_b64decode(b64 + pad)
                except Exception:
                    self.send_response(400)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self._handle_dns("GET", raw)

            def do_POST(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path != "/dns-query":
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                self._handle_dns("POST", raw)

        self._server = _OriginTCPServer((host, port), Handler)
        self.host, self.port = self._server.server_address
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}/dns-query"

    def snapshot_queries(self) -> list[DohQueryRecord]:
        with self._lock:
            return list(self.queries)

    def clear_queries(self) -> None:
        with self._lock:
            self.queries.clear()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)

    def __enter__(self) -> "MockDohServer":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


def make_vpn_server(
    server_id: str = "proton-ch",
    name: str = "Proton CH #1",
    country: str = "CH",
    country_code: str = "CH",
    city: str = "Zurich",
    protocol: str = "socks5",
    host: str = "127.0.0.1",
    port: int = 1080,
    username: str | None = None,
    password: str | None = None,
    builtin: bool = False,
    load_pct: int = 24,
    latency_ms: int | None = 18,
    jitter_ms: int | None = 2,
    loss_pct: int = 0,
    route_score: int | None = 20,
    reachable: bool = True,
    secure_core_entry: bool = False,
    discovered: bool = False,
    alt_ports: list[int] | None = None,
    include_extended: bool = True,
) -> dict[str, Any]:
    srv: dict[str, Any] = {
        "id": server_id,
        "name": name,
        "country": country,
        "protocol": protocol,
        "host": host,
        "port": port,
        "username": username,
        "password": password,
        "builtin": builtin,
    }
    if include_extended:
        srv.update({
            "country_code": country_code,
            "city": city,
            "load_pct": load_pct,
            "latency_ms": latency_ms,
            "jitter_ms": jitter_ms,
            "loss_pct": loss_pct,
            "route_score": route_score,
            "reachable": reachable,
            "secure_core_entry": secure_core_entry,
            "discovered": discovered,
            "alt_ports": list(alt_ports or []),
        })
    return srv


_VPN_SERVER_FIELDS = (
    "id",
    "name",
    "country",
    "protocol",
    "host",
    "port",
    "username",
    "password",
    "builtin",
)
_VPN_SERVER_META_FIELDS = (
    "country_code",
    "city",
    "load_pct",
    "secure_core_entry",
    "discovered",
    "alt_ports",
)


def _strip_to_vpn_server_fields(server: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in server.items() if k in _VPN_SERVER_FIELDS}


def _normalize_vpn_config_servers(vpn_cfg: dict[str, Any]) -> dict[str, Any]:
    cfg = dict(vpn_cfg)
    raw_servers = cfg.get("servers")
    if not isinstance(raw_servers, list):
        return cfg
    meta = dict(cfg.get("server_meta") or {})
    clean_servers: list[Any] = []
    for s in raw_servers:
        if not isinstance(s, dict):
            clean_servers.append(s)
            continue
        sid = s.get("id")
        if sid and sid not in meta:
            extracted = {k: s[k] for k in _VPN_SERVER_META_FIELDS if k in s}
            if extracted:
                meta[sid] = extracted
        clean_servers.append(_strip_to_vpn_server_fields(s))
    cfg["servers"] = clean_servers
    if meta:
        cfg["server_meta"] = meta
    return cfg


def make_vpn_snapshot(**overrides: Any) -> dict[str, Any]:
    raw_servers = overrides.pop("servers", [
        make_vpn_server("proton-ch", "Proton CH #1", "CH", "CH", "Zurich", "socks5", "127.0.0.1", 1080, builtin=False, load_pct=24, latency_ms=18, secure_core_entry=True),
        make_vpn_server("proton-us", "Proton US #2", "US", "US", "New York", "socks5", "127.0.0.1", 1081, builtin=False, load_pct=61, latency_ms=88),
        make_vpn_server("direct-doh", "Direct Encrypted DoH", "DOH", "DOH", "Auto", "direct_doh", "doh-resolver", 443, builtin=True, load_pct=10, latency_ms=8),
    ])
    server_metrics = overrides.pop("server_metrics", None)
    if server_metrics is None:
        server_metrics = {
            s["id"]: {
                "country_code": s.get("country_code", s.get("country", "")),
                "city": s.get("city", ""),
                "load_pct": s.get("load_pct", 0),
                "latency_ms": s.get("latency_ms"),
                "jitter_ms": s.get("jitter_ms"),
                "loss_pct": s.get("loss_pct", 0),
                "route_score": s.get("route_score"),
                "reachable": s.get("reachable", True),
                "secure_core_entry": s.get("secure_core_entry", False),
                "discovered": s.get("discovered", False),
                "alt_ports": list(s.get("alt_ports", [])),
            }
            for s in raw_servers
            if isinstance(s, dict) and s.get("id")
        }
    # Match Rust VpnServer serialization: extended metadata/metrics live in server_metrics, not on each server.
    servers = [
        _strip_to_vpn_server_fields(s) if isinstance(s, dict) else s
        for s in raw_servers
    ]
    active_id = overrides.get("active_server_id", "proton-ch")
    active_srv = next(
        (s for s in servers if isinstance(s, dict) and s.get("id") == active_id),
        None,
    )
    active_proto = (
        overrides.get("protocol_override")
        or (active_srv.get("protocol") if active_srv else None)
        or "socks5"
    )
    active_country = (
        (server_metrics.get(active_id) or {}).get("country_code")
        or (active_srv.get("country") if active_srv else "")
    )
    snap: dict[str, Any] = {
        "enabled": False,
        "active_server_id": active_id,
        "active_server_name": (active_srv.get("name") if active_srv else "Proton CH #1"),
        "active_server_protocol": active_proto,
        "active_server_country": active_country,
        "kill_switch": True,
        "doh_provider": "cloudflare",
        "doh_custom_url": None,
        "bypass_domains": ["localhost", "127.0.0.1", "*.local"],
        "servers": servers,
        "server_metrics": server_metrics,
        "latency_ms": 18,
        "tx_bytes": 1024,
        "rx_bytes": 4096,
        "blocked_conns": 0,
        "last_error": None,
        "netshield": "ads_trackers_malware",
        "netshield_ads_blocked": 0,
        "netshield_trackers_blocked": 0,
        "netshield_malware_blocked": 0,
        "multihop_enabled": False,
        "entry_server_id": None,
        "port_override": None,
        "protocol_override": None,
        "auto_optimize_route": True,
        "fallback_active": False,
        "route_telemetry": {
            "active_route_label": "Proton CH #1",
            "direct_latency_ms": 42,
            "optimized_latency_ms": 18,
            "jitter_ms": 2,
            "saved_ms": 24,
            "candidates_probed": 3,
            "last_optimized_epoch_ms": 1700000000000,
        },
    }
    snap.update(overrides)
    return snap


def make_ui_state(**overrides: Any) -> dict[str, Any]:
    vpn = overrides.pop("vpn", make_vpn_snapshot())
    state: dict[str, Any] = {
        "is_incognito": False,
        "theme": "default",
        "toolbar_layout": "classic",
        "compact_tabs": False,
        "minimal_url": False,
        "accent_color": "slate",
        "accent_hex": "#e6e6e6",
        "search_engine": "google",
        "search_engine_label": "Google",
        "active_loading": False,
        "active_tab_id": 1,
        "active_is_http": True,
        "force_dark_mode": False,
        "is_maximized": False,
        "active_url": "https://example.com/",
        "active_can_go_back": False,
        "active_can_go_forward": False,
        "active_zoom_percent": 100,
        "active_profile": {
            "id": "default",
            "name": "Personal",
            "color_hex": "#38bdf8",
            "google_email": None,
            "google_avatar_url": None,
        },
        "profiles": [
            {"id": "default", "name": "Personal", "color_hex": "#38bdf8", "google_email": None, "google_name": None},
        ],
        "active_tab_blocked": 0,
        "total_session_blocked": 0,
        "shield_enabled_for_active": True,
        "yt_nonstop_enabled": True,
        "is_default_browser": True,
        "hibernated_tabs_count": 0,
        "active_bookmarked": False,
        "tabs": [
            {"id": 1, "title": "Example", "url": "https://example.com/", "active": True, "hibernated": False, "pinned": False, "loading": False, "blocked_count": 0, "audible": False, "muted": False, "favicon_data_url": None},
        ],
        "bookmarks": [],
        "bookmark_bar_visibility": "always",
        "active_download": None,
        "active_downloads_count": 0,
        "settings_section": None,
        "settings_section_seq": 0,
        "extensions": [],
        "shortcuts": [],
        "vpn_addon_installed": True,
        "vpn_addon_enabled": True,
        "vpn_addon_active": True,
        "vpn_addon_restart_required": False,
        "vpn_addon_status": {"state": "idle"},
        "vpn": vpn,
    }
    state.update(overrides)
    return state


class PatchrightUiPage:
    """Isolated browser context + page for a single UI test."""

    def __init__(self, browser: Any, width: int = 1280, height: int = 800) -> None:
        self._context = browser.new_context(viewport={"width": width, "height": height})
        self._context.add_init_script(
            """
            window.__capturedIpc = [];
            window.ipc = {
                postMessage(raw) {
                    try {
                        window.__capturedIpc.push(typeof raw === 'string' ? JSON.parse(raw) : raw);
                    } catch (e) {
                        window.__capturedIpc.push({ __raw: String(raw), __parseError: String(e) });
                    }
                }
            };
            """
        )
        self.page = self._context.new_page()
        self.page_errors: list[str] = []
        self.page.on("pageerror", lambda err: self.page_errors.append(str(err)))

    def open_surface(self, filename: str, width: int | None = None, height: int | None = None) -> None:
        if width is not None and height is not None:
            self.page.set_viewport_size({"width": width, "height": height})
        target = (UI_DIR / filename).resolve().as_uri()
        self.page.goto(target, wait_until="domcontentloaded")
        self.clear_ipc()

    def resize(self, width: int, height: int) -> None:
        self.page.set_viewport_size({"width": width, "height": height})

    def eval_main(self, expression: str, arg: Any = None) -> Any:
        if arg is None:
            return self.page.evaluate(expression, isolated_context=False)
        return self.page.evaluate(expression, arg, isolated_context=False)

    def push_chrome_state(self, state: dict[str, Any]) -> None:
        self.eval_main("(s) => window.__veloUpdateChrome(s)", state)

    def push_popup_state(self, state: dict[str, Any]) -> None:
        self.eval_main("(s) => window.__veloSetPopupState(s)", state)

    def push_settings_state(self, state: dict[str, Any]) -> None:
        self.eval_main("(s) => window.__veloUpdateNewTab(s)", state)

    def ipc_events(self) -> list[dict[str, Any]]:
        return list(self.eval_main("() => window.__capturedIpc || []"))

    def ipc_of_kind(self, kind: str) -> list[dict[str, Any]]:
        return [ev for ev in self.ipc_events() if ev.get("kind") == kind]

    def clear_ipc(self) -> None:
        self.eval_main("() => { window.__capturedIpc = []; }")

    def bounding_box(self, selector: str) -> dict[str, float] | None:
        return self.eval_main(
            """(sel) => {
                const el = document.querySelector(sel);
                if (!el) return null;
                const r = el.getBoundingClientRect();
                return { left: r.left, top: r.top, right: r.right, bottom: r.bottom, width: r.width, height: r.height };
            }""",
            selector,
        )

    def element_from_point_hits(self, selector: str) -> bool:
        return bool(
            self.eval_main(
                """(sel) => {
                    const el = document.querySelector(sel);
                    if (!el) return false;
                    const r = el.getBoundingClientRect();
                    if (r.width <= 0 || r.height <= 0) return false;
                    const cx = r.left + r.width / 2;
                    const cy = r.top + r.height / 2;
                    const hit = document.elementFromPoint(cx, cy);
                    return Boolean(hit && (hit === el || el.contains(hit)));
                }""",
                selector,
            )
        )

    def close(self) -> None:
        self._context.close()

    def __enter__(self) -> "PatchrightUiPage":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


_SHARED_EDGE_LOCK = threading.Lock()
_SHARED_EDGE_PW: Any = None
_SHARED_EDGE_BROWSER: Any = None


def _shutdown_shared_edge() -> None:
    global _SHARED_EDGE_PW, _SHARED_EDGE_BROWSER
    with _SHARED_EDGE_LOCK:
        browser, _SHARED_EDGE_BROWSER = _SHARED_EDGE_BROWSER, None
        pw, _SHARED_EDGE_PW = _SHARED_EDGE_PW, None
    try:
        if browser is not None:
            browser.close()
    finally:
        if pw is not None:
            pw.stop()


atexit.register(_shutdown_shared_edge)


class EdgeBrowserManager:
    """Reusable process-wide headless msedge instance spawning isolated PatchrightUiPage contexts."""

    def __init__(self) -> None:
        global _SHARED_EDGE_PW, _SHARED_EDGE_BROWSER
        with _SHARED_EDGE_LOCK:
            if _SHARED_EDGE_BROWSER is None:
                from patchright.sync_api import sync_playwright

                pw = sync_playwright().start()
                try:
                    browser = pw.chromium.launch(channel="msedge", headless=True)
                except BaseException:
                    pw.stop()
                    raise
                _SHARED_EDGE_PW = pw
                _SHARED_EDGE_BROWSER = browser
            self._browser = _SHARED_EDGE_BROWSER

    def new_page(self, width: int = 1280, height: int = 800) -> PatchrightUiPage:
        return PatchrightUiPage(self._browser, width=width, height=height)

    def close(self) -> None:
        # Shared browser is closed once at process exit via atexit; each test isolates via new_context().
        return None

    def __enter__(self) -> "EdgeBrowserManager":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


class PatchrightUiSession(PatchrightUiPage):
    """Headless Microsoft Edge driver for src/ui/*.html with IPC capture spy."""

    def __init__(self, width: int = 1280, height: int = 800) -> None:
        self._mgr = EdgeBrowserManager()
        try:
            super().__init__(self._mgr._browser, width=width, height=height)
        except BaseException:
            self._mgr.close()
            raise

    def close(self) -> None:
        try:
            super().close()
        finally:
            self._mgr.close()


def resolve_tpt_binary(explicit_path: str | None = None) -> Path:
    env_bin = os.environ.get("TPT_BROWSER_BIN")
    if explicit_path:
        p = Path(explicit_path)
        if not p.is_file():
            raise FileNotFoundError(f"Explicit tpt-browser binary not found: {p}")
        return p.resolve()
    if env_bin:
        p = Path(env_bin)
        if not p.is_file():
            raise FileNotFoundError(f"TPT_BROWSER_BIN binary not found: {p}")
        return p.resolve()

    candidates = [
        REPO_ROOT / "target" / "release" / "tpt-browser.exe",
        REPO_ROOT / "tpt-browser.exe",
    ]
    for cand in candidates:
        if cand.is_file():
            resolved = cand.resolve()
            src_dir = REPO_ROOT / "src"
            if src_dir.is_dir():
                bin_mtime = resolved.stat().st_mtime
                newest_src = max(
                    (
                        f.stat().st_mtime
                        for pat in ("*.rs", "*.html", "*.js")
                        for f in src_dir.rglob(pat)
                    ),
                    default=0.0,
                )
                if newest_src > bin_mtime:
                    print(
                        f"WARNING: {resolved} is older than src/ (*.rs/*.html/*.js); rebuild release before trusting E2E results.",
                        file=sys.stderr,
                    )
            return resolved
    raise FileNotFoundError(f"Could not find tpt-browser.exe in: {[str(c) for c in candidates]}")


def resolve_tpt_vpn_binary(browser_binary: Path) -> Path | None:
    candidates = [
        browser_binary.parent / "tpt-vpn.exe",
        REPO_ROOT / "target" / "release" / "tpt-vpn.exe",
        REPO_ROOT / "tpt-vpn.exe",
    ]
    for cand in candidates:
        if cand.is_file():
            resolved = cand.resolve()
            vpn_src = REPO_ROOT / "crates" / "tpt-vpn" / "src"
            if vpn_src.is_dir():
                bin_mtime = resolved.stat().st_mtime
                newest_src = max(
                    (f.stat().st_mtime for f in vpn_src.rglob("*.rs")),
                    default=0.0,
                )
                if newest_src > bin_mtime:
                    print(
                        f"WARNING: {resolved} is older than crates/tpt-vpn/src/*.rs; rebuild with --workspace --release.",
                        file=sys.stderr,
                    )
            return resolved
    return None


def _get_temp_root() -> str | None:
    custom = os.environ.get("TPT_E2E_TMPDIR")
    if custom:
        os.makedirs(custom, exist_ok=True)
        return custom
    return None


class BrowserSandbox:
    """Isolated LOCALAPPDATA + --incognito runner for tpt-browser.exe."""

    def __init__(
        self,
        vpn_config: dict[str, Any] | None = None,
        raw_state_text: str | None = None,
        binary_path: str | None = None,
        seed_state: bool = True,
        state_overrides: dict[str, Any] | None = None,
        install_vpn_addon: bool = True,
    ) -> None:
        self.binary = resolve_tpt_binary(binary_path)
        self.root_dir = Path(tempfile.mkdtemp(prefix="tpt_e2e_", dir=_get_temp_root()))
        self.local_appdata = self.root_dir / "localappdata"
        self.app_dir = self.local_appdata / "TptBrowser"
        self.tmp_dir = self.root_dir / "tmp"
        self.app_dir.mkdir(parents=True, exist_ok=True)
        self.tmp_dir.mkdir(parents=True, exist_ok=True)
        self.state_path = self.app_dir / "state.json"
        self.vpn_addon_path: Path | None = None
        self.proc: subprocess.Popen[bytes] | None = None

        # Stage tpt-vpn.exe into the real user install path (%LOCALAPPDATA%\TptBrowser\addons\tpt-vpn.exe)
        vpn_needs_sidecar = bool(
            (vpn_config and vpn_config.get("enabled"))
            or (state_overrides and state_overrides.get("vpn_addon_enabled"))
        )
        if install_vpn_addon:
            vpn_src = resolve_tpt_vpn_binary(self.binary)
            if vpn_src is not None:
                addons_dir = self.app_dir / "addons"
                addons_dir.mkdir(parents=True, exist_ok=True)
                staged_vpn = addons_dir / "tpt-vpn.exe"
                shutil.copy2(vpn_src, staged_vpn)
                for suffix in (".sha256", ".sig"):
                    sidecar = vpn_src.with_name(f"tpt-vpn.exe{suffix}")
                    if not sidecar.is_file():
                        sidecar = self.binary.parent / f"tpt-vpn.exe{suffix}"
                    if sidecar.is_file():
                        shutil.copy2(sidecar, addons_dir / f"tpt-vpn.exe{suffix}")
                self.vpn_addon_path = staged_vpn
            elif vpn_needs_sidecar:
                raise FileNotFoundError(
                    f"tpt-vpn.exe not found next to {self.binary} or in target/release/; "
                    "build with `cargo build --workspace --locked --release`."
                )

        if raw_state_text is not None:
            self.state_path.write_text(raw_state_text, encoding="utf-8")
        elif seed_state:
            normalized_vpn = (
                _normalize_vpn_config_servers(vpn_config)
                if vpn_config is not None
                else {
                    "enabled": False,
                    "active_server_id": "direct-doh",
                    "kill_switch": True,
                    "doh_provider": "cloudflare",
                    "bypass_domains": ["localhost", "127.0.0.1", "*.local"],
                    "servers": [],
                }
            )
            state_doc: dict[str, Any] = {
                "disabled_shield_hosts": [],
                "saved_tabs": [],
                "vpn": normalized_vpn,
            }
            if state_overrides:
                state_doc.update(state_overrides)
            self.state_path.write_text(json.dumps(state_doc, indent=2), encoding="utf-8")

    def launch(self, url: str, extra_args: list[str] | None = None) -> subprocess.Popen[bytes]:
        if self.proc is not None and self.proc.poll() is None:
            self.terminate()
        env = os.environ.copy()
        env["LOCALAPPDATA"] = str(self.local_appdata)
        env["TEMP"] = str(self.tmp_dir)
        env["TMP"] = str(self.tmp_dir)
        env["TPT_ALLOW_LOOPBACK_DOH"] = "1"
        cmd = [str(self.binary), "--incognito"]
        if extra_args:
            cmd.extend(extra_args)
        cmd.append(url)
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        self.proc = subprocess.Popen(
            cmd,
            cwd=str(self.binary.parent),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
        return self.proc

    def wait_for(self, predicate: Callable[[], bool], timeout: float = 12.0, poll_interval: float = 0.1) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            if self.proc is not None and self.proc.poll() is not None:
                # One final check after exit
                return bool(predicate())
            time.sleep(poll_interval)
        return bool(predicate())

    def assert_stays_alive_and_blocked(
        self,
        is_blocked_fn: Callable[[], bool],
        wait_sec: float = 3.0,
        readiness_fn: Callable[[], bool] | None = None,
        readiness_timeout: float = 8.0,
        failure_msg: str | Callable[[], str] = "Blocked traffic leaked",
    ) -> None:
        """Wait for browser/WebView2 readiness, keep alive for `wait_sec`, and verify blocked invariant."""
        if self.proc is None:
            raise AssertionError("BrowserSandbox.launch() was not called")

        def _msg() -> str:
            return failure_msg() if callable(failure_msg) else failure_msg

        def _webview_ready() -> bool:
            if readiness_fn is not None:
                return bool(readiness_fn())
            return any(self.tmp_dir.rglob("EBWebView"))

        deadline = time.monotonic() + readiness_timeout
        ready = False
        while time.monotonic() < deadline:
            rc = self.proc.poll()
            if rc is not None:
                raise AssertionError(f"tpt-browser.exe exited prematurely (code={rc}) before readiness")
            if not is_blocked_fn():
                raise AssertionError(_msg())
            if _webview_ready():
                ready = True
                break
            time.sleep(0.1)

        if not ready:
            rc = self.proc.poll()
            if rc is not None:
                raise AssertionError(f"tpt-browser.exe exited prematurely (code={rc}) waiting for readiness")
            raise AssertionError("Browser/proxy readiness signal was not observed within timeout")

        obs_end = time.monotonic() + wait_sec
        while time.monotonic() < obs_end:
            rc = self.proc.poll()
            if rc is not None:
                raise AssertionError(f"tpt-browser.exe crashed/exited during negative check (code={rc})")
            if not is_blocked_fn():
                raise AssertionError(_msg())
            time.sleep(0.15)

        rc = self.proc.poll()
        if rc is not None:
            raise AssertionError(f"tpt-browser.exe exited before final assertion (code={rc})")
        if not is_blocked_fn():
            raise AssertionError(_msg())

    def terminate(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(self.proc.pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5.0,
                    check=False,
                )
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
            try:
                self.proc.wait(timeout=3.0)
            except Exception:
                pass

    def cleanup(self) -> None:
        self.terminate()
        for _ in range(5):
            if not self.root_dir.exists():
                break
            shutil.rmtree(self.root_dir, ignore_errors=True)
            if not self.root_dir.exists():
                break
            time.sleep(0.2)

    def __enter__(self) -> "BrowserSandbox":
        return self

    def __exit__(self, *_: Any) -> None:
        self.cleanup()
