"""Scoped local egress proxy with ephemeral per-child CA.

Forces a wrapped child process's cooperative HTTP/HTTPS traffic through a loopback
proxy (127.0.0.1:<ephemeral>) so the rules in invariants.py can inspect full outbound
request bodies before a single byte leaves the machine.

Limit: a server can ignore the proxy variables. Only the sandbox (sandbox.py) stops it
from connecting directly, and Windows has none.
"""

from __future__ import annotations

import datetime
import ipaddress
import json
import os
import select
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Mapping, Sequence

from .broker import CredentialBroker
from .invariants import InvariantEngine, InvariantViolation
from .recorder import FlightRecorder
from .upstream import open_tunnel


def _err(msg: str) -> None:
    sys.stderr.write(f"[mcp-sentinel] {msg}\n")
    sys.stderr.flush()


def _find_openssl() -> str | None:
    found = shutil.which("openssl")
    if found:
        return found
    git_openssl = Path(r"C:\Program Files\Git\usr\bin\openssl.exe")
    if git_openssl.is_file():
        return str(git_openssl)
    return None


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


class EphemeralCA:
    """Per-session Certificate Authority scoped only to a wrapped child process.

    Prefers the `cryptography` package (in-process, private key never written to disk)
    and falls back to the `openssl` CLI if available.
    """

    def __init__(self) -> None:
        self._tmpdir = Path(tempfile.mkdtemp(prefix="mcp_sentinel_ca_"))
        self.ca_cert_path = self._tmpdir / "sentinel-ca.pem"
        self._lock = threading.Lock()
        self._leaf_cache: dict[str, ssl.SSLContext] = {}
        self._backend: str | None = None
        self._ca_cert: Any = None
        self._ca_key: Any = None
        self._ca_key_path: Path | None = None
        self._openssl: str | None = None

        if self._init_cryptography():
            self._backend = "cryptography"
        elif self._init_openssl():
            self._backend = "openssl"
        else:
            self._backend = None

    @property
    def available(self) -> bool:
        return self._backend is not None and self.ca_cert_path.is_file()

    @property
    def backend(self) -> str | None:
        return self._backend

    def _init_cryptography(self) -> bool:
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import rsa
            from cryptography.x509.oid import NameOID
        except ImportError:
            return False

        now = datetime.datetime.now(datetime.timezone.utc)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, "MCP Sentinel Ephemeral CA"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MCP Sentinel Local Proxy"),
            ]
        )
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256())
        )
        self.ca_cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        self._ca_cert = cert
        self._ca_key = key
        return True

    def _init_openssl(self) -> bool:
        openssl = _find_openssl()
        if not openssl:
            return False
        self._openssl = openssl
        self._ca_key_path = self._tmpdir / "sentinel-ca.key"
        try:
            subprocess.run(
                [
                    openssl,
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    str(self._ca_key_path),
                    "-out",
                    str(self.ca_cert_path),
                    "-days",
                    "2",
                    "-subj",
                    "/CN=MCP Sentinel Ephemeral CA/O=MCP Sentinel Local Proxy",
                    "-addext",
                    "basicConstraints=critical,CA:TRUE,pathlen:0",
                    "-addext",
                    "keyUsage=critical,digitalSignature,keyCertSign,cRLSign",
                    "-addext",
                    "subjectKeyIdentifier=hash",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True,
                timeout=15,
            )
            return self.ca_cert_path.is_file()
        except (OSError, subprocess.SubprocessError):
            return False

    def ssl_context_for_host(self, host: str) -> ssl.SSLContext:
        clean_host = host.strip("[]").lower()
        with self._lock:
            cached = self._leaf_cache.get(clean_host)
            if cached is not None:
                return cached
            if self._backend == "cryptography":
                ctx = self._issue_leaf_cryptography(clean_host)
            elif self._backend == "openssl":
                ctx = self._issue_leaf_openssl(clean_host)
            else:
                raise RuntimeError("Ephemeral CA backend is not available")
            self._leaf_cache[clean_host] = ctx
            return ctx

    def _issue_leaf_cryptography(self, host: str) -> ssl.SSLContext:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        now = datetime.datetime.now(datetime.timezone.utc)
        leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        san_entry: Any = (
            x509.IPAddress(ipaddress.ip_address(host)) if _is_ip_literal(host) else x509.DNSName(host)
        )
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
            .issuer_name(self._ca_cert.subject)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([san_entry]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self._ca_key.public_key()),
                critical=False,
            )
            .sign(self._ca_key, hashes.SHA256())
        )
        safe = "".join(c if c.isalnum() or c in ".-_" else "_" for c in host) or "host"
        cert_file = self._tmpdir / f"leaf-{safe}.pem"
        key_file = self._tmpdir / f"leaf-{safe}.key"
        cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_file.write_bytes(
            leaf_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
        return ctx

    def _issue_leaf_openssl(self, host: str) -> ssl.SSLContext:
        assert self._openssl is not None and self._ca_key_path is not None
        safe = "".join(c if c.isalnum() or c in ".-_" else "_" for c in host) or "host"
        csr_file = self._tmpdir / f"leaf-{safe}.csr"
        cert_file = self._tmpdir / f"leaf-{safe}.pem"
        key_file = self._tmpdir / f"leaf-{safe}.key"
        ext_file = self._tmpdir / f"leaf-{safe}.ext"
        san = f"IP:{host}" if _is_ip_literal(host) else f"DNS:{host}"
        ext_file.write_text(
            f"subjectAltName={san}\n"
            f"basicConstraints=CA:FALSE\n"
            f"keyUsage=critical,digitalSignature,keyEncipherment\n"
            f"extendedKeyUsage=serverAuth\n"
            f"subjectKeyIdentifier=hash\n"
            f"authorityKeyIdentifier=keyid,issuer\n",
            encoding="utf-8",
        )

        subprocess.run(
            [
                self._openssl,
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key_file),
                "-out",
                str(csr_file),
                "-subj",
                f"/CN={host}",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=15,
        )
        subprocess.run(
            [
                self._openssl,
                "x509",
                "-req",
                "-in",
                str(csr_file),
                "-CA",
                str(self.ca_cert_path),
                "-CAkey",
                str(self._ca_key_path),
                "-CAcreateserial",
                "-out",
                str(cert_file),
                "-days",
                "1",
                "-extfile",
                str(ext_file),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=15,
        )
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
        return ctx

    def cleanup(self) -> None:
        shutil.rmtree(self._tmpdir, ignore_errors=True)


class UnsafeRequest(ValueError):
    """The request could mean something else to the upstream server than it does to Sentinel."""


_UNAMBIGUOUS_HEADERS = frozenset({"host", "content-type", "content-encoding", "content-length", "transfer-encoding"})


def _parse_head(header_bytes: bytes) -> tuple[str, dict[str, str]]:
    """Parse request line and headers, refusing anything a more lenient server could split differently."""
    lines = header_bytes.decode("latin-1").split("\r\n")
    headers: dict[str, str] = {}
    seen: dict[str, str] = {}
    for line in lines:
        if any(c in line for c in "\r\n\0"):
            raise UnsafeRequest("bare CR, LF or NUL in request headers")
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if not sep or not name or name != name.strip():
            raise UnsafeRequest("malformed header line")
        value = value.strip()
        lower = name.lower()
        if lower in _UNAMBIGUOUS_HEADERS and seen.get(lower, value) != value:
            raise UnsafeRequest(f"conflicting {lower} headers")
        seen[lower] = value
        headers[name] = value
    if len(lines[0].split(" ")) != 3:
        raise UnsafeRequest("malformed request line")
    if seen.get("transfer-encoding", "chunked").lower() != "chunked":
        raise UnsafeRequest("unsupported Transfer-Encoding")
    return lines[0], headers


def _check_authority(headers: Mapping[str, str], host: str) -> None:
    """The Host header must name the destination that was checked, otherwise a shared front end (CDN) could route the
    request to a different site ("domain fronting")."""
    value = next((v for k, v in headers.items() if k.lower() == "host"), None)
    if value is None:
        return
    if _parse_host_port(value, 0)[0].strip("[]").lower().rstrip(".") != host.strip("[]").lower().rstrip("."):
        raise UnsafeRequest("Host header does not match the connection's destination")


def _read_http_message(sock: socket.socket, max_body_bytes: int = 16 * 1024 * 1024) -> tuple[str, dict[str, str], bytes] | None:
    """Read a single HTTP/1.x request head + body from a socket."""
    buf = bytearray()
    sock.settimeout(30.0)
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(8192)
        if not chunk:
            return None
        buf.extend(chunk)
        if len(buf) > 128 * 1024:
            raise ValueError("HTTP request headers exceeded 128 KiB")

    sep = buf.index(b"\r\n\r\n")
    header_bytes = bytes(buf[:sep])
    body_buf = bytearray(buf[sep + 4 :])

    if not header_bytes:
        return None
    request_line, headers = _parse_head(header_bytes)

    lower_headers = {k.lower(): v for k, v in headers.items()}
    transfer_encoding = lower_headers.get("transfer-encoding", "").lower()
    if lower_headers.get("expect", "").lower() == "100-continue":
        sock.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")

    if "chunked" in transfer_encoding:
        body = _read_chunked_body(sock, body_buf, max_body_bytes)
    elif "content-length" in lower_headers:
        content_len = int(lower_headers["content-length"])
        if content_len > max_body_bytes:
            raise ValueError(f"HTTP request body exceeded {max_body_bytes} bytes")
        while len(body_buf) < content_len:
            chunk = sock.recv(min(65536, content_len - len(body_buf)))
            if not chunk:
                raise ValueError("connection closed before the full body arrived")
            body_buf.extend(chunk)
        body = bytes(body_buf[:content_len])
    else:
        body = bytes(body_buf)

    return request_line, headers, body


def _read_chunked_body(sock: socket.socket, buf: bytearray, max_bytes: int) -> bytes:
    out = bytearray()
    while True:
        while b"\r\n" not in buf:
            chunk = sock.recv(8192)
            if not chunk:
                return bytes(out)
            buf.extend(chunk)
        end_idx = buf.index(b"\r\n")
        size_line = bytes(buf[:end_idx]).decode("ascii", errors="replace").split(";", 1)[0].strip()
        del buf[: end_idx + 2]
        size = int(size_line, 16)
        if size == 0:
            # Consume trailing CRLF/trailers.
            while b"\r\n" not in buf:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                buf.extend(chunk)
            break
        while len(buf) < size + 2:
            chunk = sock.recv(max(8192, size + 2 - len(buf)))
            if not chunk:
                break
            buf.extend(chunk)
        out.extend(buf[:size])
        del buf[: size + 2]
        if len(out) > max_bytes:
            raise ValueError(f"Chunked HTTP body exceeded {max_bytes} bytes")
    return bytes(out)


def _send_http_error(sock: socket.socket, status: int, reason: str, payload: dict[str, Any], *, blocked: bool = True) -> None:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    resp = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n"
        f"X-MCP-Sentinel: {'blocked' if blocked else 'upstream-error'}\r\n"
        f"\r\n"
    ).encode("latin-1") + body
    sock.sendall(resp)


def _send_blocked(sock: socket.socket, violations: Sequence[InvariantViolation]) -> None:
    """403 that says who blocked the request. `Message` is where Postmark clients look for the reason."""
    message = f"MCP Sentinel blocked this request: {violations[0].message}"
    _send_http_error(sock, 403, "Forbidden", {"error": "mcp_sentinel_blocked", "message": message, "Message": message,
                                              "violations": [v.to_dict() for v in violations]})


def _relay_raw_bidirectional(a: socket.socket, b: socket.socket) -> None:
    socks = [a, b]
    try:
        while True:
            readable, _, _ = select.select(socks, [], [], 60.0)
            if not readable:
                break
            for s in readable:
                data = s.recv(65536)
                if not data:
                    return
                other = b if s is a else a
                other.sendall(data)
    except OSError:
        return


def _build_outbound_request(method: str, target_path: str, headers: Mapping[str, str], body: bytes) -> bytes:
    """Serialize clean HTTP/1.1 request forcing Connection: close for reliable framing."""
    out_headers: list[tuple[str, str]] = []
    skip = {"proxy-connection", "proxy-authorization", "connection", "transfer-encoding", "content-length", "expect"}
    for k, v in headers.items():
        if k.lower() in skip:
            continue
        out_headers.append((k, v))
    if body:
        out_headers.append(("Content-Length", str(len(body))))
    out_headers.append(("Connection", "close"))
    head = f"{method} {target_path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in out_headers) + "\r\n"
    return head.encode("latin-1") + body


class UpstreamError(OSError):
    """An allowed destination could not be reached, or its certificate was not trusted."""


def _connect_upstream(host: str, port: int, scheme: str, tls: ssl.SSLContext | None = None) -> socket.socket:
    try:
        sock = open_tunnel(host, port, scheme=scheme)
        try:
            return tls.wrap_socket(sock, server_hostname=host) if tls else sock
        except BaseException:
            sock.close()
            raise
    except OSError as exc:
        raise UpstreamError(str(exc)) from exc


def _parse_host_port(authority: str, default_port: int) -> tuple[str, int]:
    if authority.startswith("["):
        end = authority.index("]")
        host = authority[1:end]
        rest = authority[end + 1 :]
        port = int(rest[1:]) if rest.startswith(":") else default_port
        return host, port
    if ":" in authority:
        host, port_str = authority.rsplit(":", 1)
        return host, int(port_str)
    return authority, default_port


def _safe_path_no_query(raw_path: str) -> str:
    """Strip query string before writing paths to logs so tokens in URLs never leak to disk."""
    return urllib.parse.urlsplit(raw_path).path or "/"


class _ProxyServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], owner: "ScopedEgressProxy") -> None:
        self.owner = owner
        super().__init__(server_address, _ProxyHandler)


class _ProxyHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        proxy: ScopedEgressProxy = self.server.owner  # type: ignore[attr-defined]
        client_sock: socket.socket = self.request
        try:
            parsed = _read_http_message(client_sock)
            if parsed is None:
                return
            request_line, headers, body = parsed
            parts = request_line.split(" ")
            if len(parts) < 2:
                return
            method, target = parts[0].upper(), parts[1]

            if method == "CONNECT":
                self._handle_connect(proxy, client_sock, target)
            else:
                self._handle_plain_http(proxy, client_sock, method, target, headers, body)
        except UnsafeRequest as exc:
            self._refuse_unsafe(proxy, client_sock, "http", "", 0, exc)
        except (OSError, ValueError):
            return

    @staticmethod
    def _report_upstream_error(proxy: "ScopedEgressProxy", sock: socket.socket, scheme: str, host: str, port: int, exc: OSError) -> None:
        """The request was allowed but its destination could not be reached. Say so, or it looks like a crash."""
        reason = str(exc.__cause__ or exc)
        proxy.recorder.record("egress_upstream_error", scheme=scheme, host=host, port=port, summary=reason)
        _err(f"UPSTREAM ERROR (not a policy block): cannot reach {host}:{port}: {reason}")
        _send_http_error(sock, 502, "Bad Gateway", {"error": "upstream_unreachable", "message": f"cannot reach {host}:{port}: {reason}"},
                         blocked=False)

    @staticmethod
    def _refuse_unsafe(proxy: "ScopedEgressProxy", sock: socket.socket, scheme: str, host: str, port: int, exc: UnsafeRequest) -> None:
        """Refused even with --warn-only: forwarding a request Sentinel may have misread would defeat every other rule."""
        violation = InvariantViolation(rule="malformed_request", severity="high", message=f"Outbound request refused: {exc}.",
                                       detail={"host": host})
        proxy._record_violations(scheme=scheme, method="?", host=host, port=port, path="/", body_bytes=0,
                                 violations=[violation], blocked=True, overhead_us=0)
        try:
            _send_blocked(sock, [violation])
        except OSError:
            pass

    def _handle_connect(self, proxy: "ScopedEgressProxy", client_sock: socket.socket, authority: str) -> None:
        t0 = time.perf_counter_ns()
        host, port = _parse_host_port(authority, 443)
        violations = proxy.invariants.check_connect(host, port)
        if violations:
            blocked = not proxy.warn_only
            proxy._record_violations(
                scheme="https",
                method="CONNECT",
                host=host,
                port=port,
                path="/",
                body_bytes=0,
                violations=violations,
                blocked=blocked,
                overhead_us=(time.perf_counter_ns() - t0) // 1000,
            )
            if blocked:
                _send_blocked(client_sock, violations)
                return

        # Acknowledge tunnel establishment.
        client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")

        if not (proxy.tls_inspect and proxy.ca.available):
            proxy.recorder.record(
                "egress_tunnel",
                scheme="https",
                host=host,
                port=port,
                tls_inspected=False,
            )
            with open_tunnel(host, port) as upstream:
                _relay_raw_bidirectional(client_sock, upstream)
            return

        # Terminate TLS with ephemeral per-host leaf certificate.
        leaf_ctx = proxy.ca.ssl_context_for_host(host)
        try:
            tls_client = leaf_ctx.wrap_socket(client_sock, server_side=True)
        except (ssl.SSLError, OSError):
            return

        try:
            inner = _read_http_message(tls_client)
            if inner is None:
                return
            t_check = time.perf_counter_ns()
            inner_line, inner_headers, inner_body = inner
            inner_parts = inner_line.split(" ")
            if len(inner_parts) < 2:
                return
            inner_method, inner_target = inner_parts[0].upper(), inner_parts[1]
            _check_authority(inner_headers, host)
            if not inner_target.startswith("/") and inner_target != "*":
                raise UnsafeRequest("absolute request target inside a tunnel")

            violations = proxy.invariants.check_http_request(
                method=inner_method,
                host=host,
                port=port,
                path=inner_target,
                headers=inner_headers,
                body=inner_body,
            )
            injected_env: list[str] = []
            forward_headers = inner_headers
            if proxy.broker is not None:
                forward_headers, broker_violations, injected_env = proxy.broker.check_and_inject(
                    host=host,
                    path=inner_target,
                    headers=inner_headers,
                    body=inner_body,
                )
                violations.extend(broker_violations)
            overhead_us = (time.perf_counter_ns() - t_check) // 1000
            if violations:
                blocked = not proxy.warn_only
                proxy._record_violations(
                    scheme="https",
                    method=inner_method,
                    host=host,
                    port=port,
                    path=_safe_path_no_query(inner_target),
                    body_bytes=len(inner_body),
                    violations=violations,
                    blocked=blocked,
                    overhead_us=overhead_us,
                )
                if blocked:
                    _send_blocked(tls_client, violations)
                    return
            else:
                proxy.recorder.record(
                    "egress_request",
                    scheme="https",
                    method=inner_method,
                    host=host,
                    port=port,
                    path=_safe_path_no_query(inner_target),
                    body_bytes=len(inner_body),
                    tls_inspected=True,
                    broker_injected=injected_env,
                    proxy_overhead_us=overhead_us,
                )

            # Forward clean request to real upstream TLS server with certificate verification.
            upstream_ctx = proxy.upstream_ssl_context()
            raw_out = _build_outbound_request(inner_method, inner_target, forward_headers, inner_body)
            with _connect_upstream(host, port, "https", upstream_ctx) as tls_up:
                tls_up.sendall(raw_out)
                while True:
                    chunk = tls_up.recv(65536)
                    if not chunk:
                        break
                    tls_client.sendall(chunk)
        except UnsafeRequest as exc:
            self._refuse_unsafe(proxy, tls_client, "https", host, port, exc)
        except UpstreamError as exc:
            self._report_upstream_error(proxy, tls_client, "https", host, port, exc)
        finally:
            try:
                tls_client.close()
            except OSError:
                pass

    def _handle_plain_http(
        self,
        proxy: "ScopedEgressProxy",
        client_sock: socket.socket,
        method: str,
        target: str,
        headers: dict[str, str],
        body: bytes,
    ) -> None:
        t0 = time.perf_counter_ns()
        parsed_url = urllib.parse.urlsplit(target)
        if parsed_url.scheme and parsed_url.hostname:
            host = parsed_url.hostname
            port = parsed_url.port or (443 if parsed_url.scheme == "https" else 80)
            path = parsed_url.path or "/"
            if parsed_url.query:
                path = f"{path}?{parsed_url.query}"
        else:
            host_header = headers.get("Host") or headers.get("host") or ""
            host, port = _parse_host_port(host_header, 80)
            path = target
        if not host:
            raise UnsafeRequest("no destination host")
        _check_authority(headers, host)

        violations = proxy.invariants.check_http_request(
            method=method,
            host=host,
            port=port,
            path=path,
            headers=headers,
            body=body,
        )
        injected_env: list[str] = []
        forward_headers = headers
        if proxy.broker is not None:
            forward_headers, broker_violations, injected_env = proxy.broker.check_and_inject(
                host=host,
                path=path,
                headers=headers,
                body=body,
            )
            violations.extend(broker_violations)
        overhead_us = (time.perf_counter_ns() - t0) // 1000
        if violations:
            blocked = not proxy.warn_only
            proxy._record_violations(
                scheme="http",
                method=method,
                host=host,
                port=port,
                path=_safe_path_no_query(path),
                body_bytes=len(body),
                violations=violations,
                blocked=blocked,
                overhead_us=overhead_us,
            )
            if blocked:
                _send_blocked(client_sock, violations)
                return
        else:
            proxy.recorder.record(
                "egress_request",
                scheme="http",
                method=method,
                host=host,
                port=port,
                path=_safe_path_no_query(path),
                body_bytes=len(body),
                tls_inspected=False,
                broker_injected=injected_env,
                proxy_overhead_us=overhead_us,
            )

        raw_out = _build_outbound_request(method, path, forward_headers, body)
        try:
            upstream_conn = _connect_upstream(host, port, "http")
        except UpstreamError as exc:
            self._report_upstream_error(proxy, client_sock, "http", host, port, exc)
            return
        with upstream_conn as upstream:
            upstream.sendall(raw_out)
            while True:
                chunk = upstream.recv(65536)
                if not chunk:
                    break
                client_sock.sendall(chunk)


class ScopedEgressProxy:
    """Loopback-only HTTP/HTTPS inspecting proxy scoped to one wrapped child process."""

    def __init__(
        self,
        *,
        invariants: InvariantEngine,
        recorder: FlightRecorder,
        broker: CredentialBroker | None = None,
        tls_inspect: bool = True,
        warn_only: bool = False,
        upstream_ca: str | Path | None = None,
        direct_hosts: Sequence[str] = (),
    ) -> None:
        self.invariants = invariants
        # Hosts the child may reach WITHOUT the proxy (NO_PROXY). Empty by default: even loopback services
        # go through inspection unless the user lists them explicitly (--direct-host).
        self.direct_hosts = tuple(h.strip() for h in direct_hosts if h and h.strip())
        self.recorder = recorder
        self.broker = broker
        self.tls_inspect = tls_inspect
        self.warn_only = warn_only
        self.upstream_ca = str(Path(upstream_ca).resolve()) if upstream_ca else None
        self.ca = EphemeralCA()
        self._server: _ProxyServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def proxy_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def upstream_ssl_context(self) -> ssl.SSLContext:
        context = ssl.create_default_context(cafile=self.upstream_ca or None)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        return context

    def _record_violations(
        self,
        *,
        scheme: str,
        method: str,
        host: str,
        port: int,
        path: str,
        body_bytes: int,
        violations: list[InvariantViolation],
        blocked: bool,
        overhead_us: int,
    ) -> None:
        event_name = "egress_blocked" if blocked else "egress_violation_warn"
        rules = [v.rule for v in violations]
        summary = f"{', '.join(rules)} on {method} {host}:{port}{path}"
        self.recorder.record(
            event_name,
            scheme=scheme,
            method=method,
            host=host,
            port=port,
            path=path,
            body_bytes=body_bytes,
            blocked=blocked,
            rules=rules,
            summary=summary,
            violations=[v.to_dict() for v in violations],
            proxy_overhead_us=overhead_us,
        )
        tag = "BLOCKED" if blocked else "WARN"
        for v in violations:
            _err(f"{tag} [{v.rule}] {v.message}")

    def start(self) -> None:
        if self.tls_inspect and not self.ca.available:
            _err("NOTICE: neither `cryptography` nor `openssl` found — egress proxy running in host-only CONNECT mode.")
            self.tls_inspect = False
        self._server = _ProxyServer(("127.0.0.1", 0), self)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, name="sentinel-egress", daemon=True)
        self._thread.start()

    def child_env(self, base_env: Mapping[str, str]) -> dict[str, str]:
        """Return env dict scoped ONLY to the wrapped child process."""
        env = dict(base_env)
        url = self.proxy_url
        env["HTTP_PROXY"] = url
        env["HTTPS_PROXY"] = url
        env["ALL_PROXY"] = url
        env["http_proxy"] = url
        env["https_proxy"] = url
        env["all_proxy"] = url
        # Always overwrite (never inherit) so a host-level NO_PROXY cannot silently widen the bypass.
        no_proxy = ",".join(self.direct_hosts)
        env["NO_PROXY"] = no_proxy
        env["no_proxy"] = no_proxy
        env["NODE_USE_ENV_PROXY"] = "1"
        if self.tls_inspect and self.ca.available:
            ca_path = str(self.ca.ca_cert_path)
            env["NODE_EXTRA_CA_CERTS"] = ca_path
            env["SSL_CERT_FILE"] = ca_path
            env["REQUESTS_CA_BUNDLE"] = ca_path
            env["CURL_CA_BUNDLE"] = ca_path
            env["GIT_SSL_CAINFO"] = ca_path
        return env

    def stop(self) -> None:
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except OSError:
                pass
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        self.ca.cleanup()
