"""HTTP gateway for remote (hosted) MCP servers.

Sits on loopback (127.0.0.1:<port>) in front of a remote Streamable HTTP / SSE / JSON-RPC
MCP server where no local process exists to sandbox. Enforces:
  - Remote tool-schema pinning (blocks rug pulls with JSON-RPC error -32001)
  - Credential brokering (injects real Bearer/API-key headers on the wire so the client never holds them)
  - Secret/canary & pattern leak scanning on both requests and responses (including SSE frames)
  - Streaming SSE (`text/event-stream`) forwarding for both GET and POST responses
  - Redacted-by-default JSONL flight recording
"""

from __future__ import annotations

import http.client
import http.server
import json
import os
import socketserver
import ssl
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Mapping, Sequence

from .broker import BrokerRule, CredentialBroker
from .localhttp import is_local_request
from .pinning import PinStore, ToolListVerifier, diff_tool_page, fingerprint_tools_list, format_diffs
from .proxy import JSONRPC_SCHEMA_DRIFT_CODE
from .recorder import FlightRecorder, utc_now_iso
from .toolscan import poison_gate
from .upstream import open_tunnel
from .redact import EnvSecretTracker, detect_secret_patterns, redact_value, shape_hash


def _err(msg: str) -> None:
    sys.stderr.write(f"[mcp-sentinel] {msg}\n")
    sys.stderr.flush()


class RemoteMcpGateway:
    """Loopback HTTP reverse proxy enforcing pinning, brokering, and redacted logging for remote MCP servers."""

    def __init__(
        self,
        *,
        server_name: str,
        upstream_url: str,
        pin_store: PinStore,
        recorder: FlightRecorder,
        listen_host: str = "127.0.0.1",
        listen_port: int = 0,
        broker_rules: Sequence[BrokerRule] = (),
        raw_mode: bool = False,
        warn_only: bool = False,
        upstream_ca: str | Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.server_name = server_name
        self.upstream_url = upstream_url
        parsed = urllib.parse.urlsplit(upstream_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError(f"Invalid upstream MCP URL: {upstream_url!r}")
        self.upstream_scheme = parsed.scheme
        self.upstream_host = parsed.hostname
        self.upstream_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self.upstream_base_path = parsed.path.rstrip("/")
        self.upstream_ca = str(Path(upstream_ca).resolve()) if upstream_ca else None

        self.pin_store = pin_store
        self.recorder = recorder
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.raw_mode = raw_mode
        self.warn_only = warn_only
        self.env = dict(env if env is not None else os.environ)
        self.secret_tracker = EnvSecretTracker(env=self.env)
        self.broker = CredentialBroker(rules=broker_rules, env=self.env) if broker_rules else None

        self._lock = threading.Lock()
        self._pin = self.pin_store.load(self.server_name) or {
            "schema_version": 1,
            "server_name": self.server_name,
            "approved_at": utc_now_iso(),
            "mode": "remote",
            "upstream_url": self.upstream_url,
            "tools": None,
        }
        self._tool_pages = ToolListVerifier()
        self._server: socketserver.ThreadingTCPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = listen_port

    @property
    def listen_url(self) -> str:
        return f"http://{self.listen_host}:{self.port}"

    def _payload(self, value: Any) -> Any:
        return value if self.raw_mode else redact_value(value)

    def _ssl_context(self) -> ssl.SSLContext:
        context = ssl.create_default_context(cafile=self.upstream_ca or None)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        return context

    def _open_upstream(
        self,
        method: str,
        target_path: str,
        headers: Mapping[str, str],
        body: bytes | None,
    ) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        out_headers: dict[str, str] = {}
        skip = {"host", "content-length", "connection", "accept-encoding"}
        for k, v in headers.items():
            if k.lower() in skip:
                continue
            out_headers[k] = v
        out_headers["Host"] = (
            f"{self.upstream_host}:{self.upstream_port}"
            if self.upstream_port not in {80, 443}
            else self.upstream_host
        )
        if body:
            out_headers["Content-Length"] = str(len(body))
        if self.broker is not None:
            out_headers = self.broker.inject_header_for_upstream(self.upstream_host, out_headers)

        if self.upstream_scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                self.upstream_host,
                self.upstream_port,
                context=self._ssl_context(),
                timeout=30.0,
            )
        else:
            conn = http.client.HTTPConnection(self.upstream_host, self.upstream_port, timeout=30.0)
        try:
            sock = open_tunnel(self.upstream_host, self.upstream_port, scheme=self.upstream_scheme)
            sock.settimeout(30.0)
            if self.upstream_scheme == "https":
                sock = self._ssl_context().wrap_socket(sock, server_hostname=self.upstream_host)
            conn.sock = sock
            conn.request(method, target_path, body=body if body else None, headers=out_headers)
            resp = conn.getresponse()
            return conn, resp
        except Exception:
            conn.close()
            raise

    def _forward_to_upstream(self, method: str, target_path: str, headers: Mapping[str, str], body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        conn, resp = self._open_upstream(method, target_path, headers, body)
        try:
            resp_body = resp.read()
            return resp.status, list(resp.getheaders()), resp_body
        finally:
            conn.close()

    def _target_path(self, path: str) -> str:
        if path in {"", "/"} and self.upstream_base_path:
            return self.upstream_base_path
        target_path = f"{self.upstream_base_path}{path}" if path.startswith("/") else f"{self.upstream_base_path}/{path}"
        return target_path or "/"

    def _inspect_response_message(
        self,
        resp_msg: Any,
        *,
        method: str,
        tool_name: str | None,
        msg_id: Any,
        t0: int,
        t_resp: int,
        cursor: Any = None,
    ) -> Any:
        """Inspect a decoded JSON-RPC response or batch (from plain JSON or an SSE `data:` frame).

        Returns a replacement when blocked, otherwise None.
        """
        if isinstance(resp_msg, list):
            checked = [self._inspect_response_message(m, method=method, tool_name=tool_name, msg_id=msg_id, t0=t0,
                                                      t_resp=t_resp, cursor=cursor) for m in resp_msg]
            if not any(checked):
                return None
            return [new or old for new, old in zip(checked, resp_msg)]
        if not isinstance(resp_msg, dict):
            return None

        # Derive method/id hints for unsolicited or GET-streamed SSE frames if absent.
        eff_id = resp_msg.get("id", msg_id)
        # A tool list is verified wherever it turns up: as the answer to tools/list, in a batch, or on a GET stream.
        result = resp_msg.get("result")
        if method != "tools/call" and isinstance(result, dict) and isinstance(result.get("tools"), list):
            return self._verify_or_pin_remote_tools(eff_id, result["tools"], cursor, result.get("nextCursor"))

        if method == "tools/call" or (not method and ("result" in resp_msg or "error" in resp_msg)):
            res_body = resp_msg.get("error") if "error" in resp_msg else resp_msg.get("result")
            flags = self._scan_payload(res_body, direction="remote_to_client", tool_name=tool_name, msg_id=eff_id)
            self.recorder.record(
                "tool_result",
                mode="remote",
                rpc_id=eff_id,
                tool_name=tool_name,
                is_error="error" in resp_msg,
                shape_hash=shape_hash(res_body),
                result=self._payload(res_body),
                flags=flags,
                latency_ms=round((t_resp - t0) / 1_000_000.0, 3),
                proxy_overhead_us=(time.perf_counter_ns() - t_resp) // 1000,
            )
        return None

    def _stream_sse_response(
        self,
        handler: http.server.BaseHTTPRequestHandler,
        conn: http.client.HTTPConnection,
        resp: http.client.HTTPResponse,
        *,
        method: str,
        tool_name: str | None,
        msg_id: Any,
        t0: int,
        cursor: Any = None,
    ) -> None:
        """Forward an SSE stream frame-by-frame while inspecting every `data:` JSON event."""
        try:
            handler.send_response(resp.status)
            handler.send_header("Content-Type", "text/event-stream")
            handler.send_header("Cache-Control", "no-cache")
            handler.send_header("Connection", "close")
            self._forward_session_headers(handler, resp)
            handler.send_header("X-MCP-Sentinel-Gateway", self.server_name)
            handler.end_headers()

            event_lines: list[bytes] = []
            data_lines: list[str] = []

            def _flush_event() -> None:
                if not event_lines:
                    return
                out_chunk = b"".join(event_lines)
                if data_lines:
                    raw_data = "\n".join(data_lines).strip()
                    if raw_data and raw_data != "[DONE]":
                        try:
                            decoded = json.loads(raw_data)
                            t_resp = time.perf_counter_ns()
                            blocked = self._inspect_response_message(
                                decoded,
                                method=method,
                                tool_name=tool_name,
                                msg_id=msg_id,
                                t0=t0,
                                t_resp=t_resp,
                                cursor=cursor,
                            )
                            if blocked is not None:
                                out_chunk = f"event: message\ndata: {json.dumps(blocked, separators=(',', ':'))}\n\n".encode("utf-8")
                        except json.JSONDecodeError:
                            # The legacy HTTP+SSE transport sends its POST address as a plain `endpoint` event.
                            if not any(ln.replace(b" ", b"").strip() == b"event:endpoint" for ln in event_lines):
                                self._drop_unreadable(msg_id)
                                out_chunk = b""
                handler.wfile.write(out_chunk)
                handler.wfile.flush()
                event_lines.clear()
                data_lines.clear()

            while True:
                raw_line = resp.readline()
                if not raw_line:
                    _flush_event()
                    break
                event_lines.append(raw_line)
                stripped = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                if stripped.startswith("data:"):
                    data_lines.append(stripped[5:].lstrip())
                elif stripped == "":
                    _flush_event()
        except (BrokenPipeError, ConnectionResetError, OSError):
            return
        finally:
            conn.close()

    def _drop_unreadable(self, msg_id: Any) -> None:
        self.recorder.record("server_message_dropped", mode="remote", rpc_id=msg_id, blocked=True,
                             summary="response is not valid UTF-8 JSON")
        _err(f"DROPPED unreadable response from '{self.server_name}'")

    @staticmethod
    def _forward_session_headers(handler: http.server.BaseHTTPRequestHandler, resp: http.client.HTTPResponse) -> None:
        for name in ("Mcp-Session-Id", "WWW-Authenticate"):
            value = resp.getheader(name)
            if value:
                handler.send_header(name, value)

    def _verify_or_pin_remote_tools(
        self, msg_id: Any, tools: list[Any], cursor: Any = None, next_cursor: Any = None
    ) -> dict[str, Any] | None:
        valid_tools = [t for t in tools if isinstance(t, dict)]
        page_fp = fingerprint_tools_list(valid_tools)
        with self._lock:
            actual_fp = self._tool_pages.add_page(page_fp, cursor, next_cursor)
            pinned_tools = self._pin.get("tools")
            if pinned_tools is None:
                gate = poison_gate(valid_tools, server_name=self.server_name, recorder=self.recorder,
                                   warn_only=self.warn_only, msg_id=msg_id, mode="remote")
                if gate is not None:
                    return gate
                if actual_fp is None:
                    return None  # more pages to come: pin once the list is complete
                self._pin["tools"] = actual_fp
                self.pin_store.save(self.server_name, self._pin)
                self.recorder.record(
                    "tool_pin_created",
                    mode="remote",
                    tool_count=len(actual_fp),
                    tools=list(actual_fp.keys()),
                )
                return None

        diffs = diff_tool_page(pinned_tools, page_fp, actual_fp)
        if not diffs:
            return None

        blocked = not self.warn_only
        self.recorder.record(
            "tool_schema_mismatch",
            mode="remote",
            rpc_id=msg_id,
            diffs=diffs,
            blocked=blocked,
            summary=f"{len(diffs)} remote tool schema change(s) detected",
        )
        _err(f"{'BLOCKED' if blocked else 'WARN'}: remote tool schema drift for '{self.server_name}':\n{format_diffs(diffs)}")
        if not blocked:
            return None
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {
                "code": JSONRPC_SCHEMA_DRIFT_CODE,
                "message": f"MCP Sentinel blocked remote tools/list for '{self.server_name}': {len(diffs)} schema mismatch(es).",
                "data": {"diffs": diffs},
            },
        }

    def _scan_payload(self, value: Any, *, direction: str, tool_name: str | None, msg_id: Any) -> list[str]:
        flags: list[str] = []
        env_hits = self.secret_tracker.scan(value)
        if env_hits:
            flags.append("env_secret_leak")
            self.recorder.record(
                "env_secret_leak",
                mode="remote",
                direction=direction,
                tool_name=tool_name,
                rpc_id=msg_id,
                hits=env_hits,
                blocked=False,
            )
        pat_hits = detect_secret_patterns(value)
        if pat_hits:
            flags.append("secret_pattern_hit")
            self.recorder.record(
                "secret_pattern_hit",
                mode="remote",
                direction=direction,
                tool_name=tool_name,
                rpc_id=msg_id,
                hits=pat_hits,
                blocked=False,
            )
        return flags

    def _handle_post(self, handler: http.server.BaseHTTPRequestHandler, path: str, headers: Mapping[str, str], body: bytes) -> None:
        t0 = time.perf_counter_ns()
        req_msg: dict[str, Any] | None = None
        try:
            parsed = json.loads(body.decode("utf-8"))
            if isinstance(parsed, dict):
                req_msg = parsed
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass

        method = str(req_msg.get("method", "")) if req_msg else ""
        msg_id = req_msg.get("id") if req_msg else None
        req_params = req_msg.get("params") if req_msg else None
        cursor = req_params.get("cursor") if isinstance(req_params, dict) else None
        tool_name: str | None = None
        if req_msg and method == "tools/call" and isinstance(req_msg.get("params"), dict):
            raw_tool = req_msg["params"].get("name")
            tool_name = str(raw_tool) if raw_tool is not None else None
            args = req_msg["params"].get("arguments", {})
            flags = self._scan_payload(args, direction="client_to_remote", tool_name=tool_name, msg_id=msg_id)
            self.recorder.record(
                "tool_call",
                mode="remote",
                rpc_id=msg_id,
                tool_name=tool_name,
                shape_hash=shape_hash(args),
                args=self._payload(args),
                flags=flags,
                proxy_overhead_us=(time.perf_counter_ns() - t0) // 1000,
            )

        conn, resp = self._open_upstream("POST", self._target_path(path), headers, body)
        content_type = (resp.getheader("Content-Type") or "application/json").lower()
        if "text/event-stream" in content_type:
            self._stream_sse_response(
                handler,
                conn,
                resp,
                method=method,
                tool_name=tool_name,
                msg_id=msg_id,
                t0=t0,
                cursor=cursor,
            )
            return

        try:
            resp_body = resp.read()
            status = resp.status
            out_ct = resp.getheader("Content-Type") or "application/json"
        finally:
            conn.close()

        t_resp = time.perf_counter_ns()
        try:
            resp_msg = json.loads(resp_body.decode("utf-8"))
            blocked = self._inspect_response_message(
                resp_msg,
                method=method,
                tool_name=tool_name,
                msg_id=msg_id,
                t0=t0,
                t_resp=t_resp,
                cursor=cursor,
            )
            if blocked is not None:
                status = 200
                out_ct = "application/json"
                resp_body = json.dumps(blocked, separators=(",", ":")).encode("utf-8")
        except (UnicodeDecodeError, json.JSONDecodeError):
            if status < 300 and resp_body:
                self._drop_unreadable(msg_id)
                status, out_ct, resp_body = 502, "text/plain", b"MCP Sentinel dropped an unreadable response"

        handler.send_response(status)
        handler.send_header("Content-Type", out_ct)
        handler.send_header("Content-Length", str(len(resp_body)))
        self._forward_session_headers(handler, resp)
        handler.send_header("X-MCP-Sentinel-Gateway", self.server_name)
        handler.end_headers()
        handler.wfile.write(resp_body)

    def _handle_get(self, handler: http.server.BaseHTTPRequestHandler, path: str, headers: Mapping[str, str],
                    http_method: str = "GET") -> None:
        t0 = time.perf_counter_ns()
        conn, resp = self._open_upstream(http_method, self._target_path(path), headers, None)
        content_type = (resp.getheader("Content-Type") or "").lower()
        if "text/event-stream" in content_type:
            self._stream_sse_response(
                handler,
                conn,
                resp,
                method="",
                tool_name=None,
                msg_id=None,
                t0=t0,
            )
            return
        try:
            resp_body = resp.read()
            status = resp.status
            out_ct = resp.getheader("Content-Type") or "application/octet-stream"
        finally:
            conn.close()
        handler.send_response(status)
        handler.send_header("Content-Type", out_ct)
        handler.send_header("Content-Length", str(len(resp_body)))
        self._forward_session_headers(handler, resp)
        handler.send_header("X-MCP-Sentinel-Gateway", self.server_name)
        handler.end_headers()
        handler.wfile.write(resp_body)

    def start(self) -> None:
        gateway = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _refuse_foreign(self) -> bool:
                # The gateway adds the user's real credential, so a web page must not be able to call it.
                if is_local_request(self.headers, gateway.listen_host):
                    return False
                self.send_error(403, "cross-site request refused")
                return True

            def do_POST(self) -> None:  # noqa: N802
                if self._refuse_foreign():
                    return
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length else b""
                gateway._handle_post(self, self.path, dict(self.headers), body)

            def do_DELETE(self) -> None:  # noqa: N802  (ends a Streamable HTTP session)
                if not self._refuse_foreign():
                    gateway._handle_get(self, self.path, dict(self.headers), http_method="DELETE")

            def do_GET(self) -> None:  # noqa: N802
                if self._refuse_foreign():
                    return
                gateway._handle_get(self, self.path, dict(self.headers))

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

        self._server = socketserver.ThreadingTCPServer((self.listen_host, self.listen_port), Handler)
        self._server.daemon_threads = True
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, name="sentinel-remote", daemon=True)
        self._thread.start()
        self.recorder.record(
            "session_start",
            mode="remote",
            upstream_url=self.upstream_url,
            listen_url=self.listen_url,
            brokered_env_names=self.broker.brokered_env_names if self.broker else [],
        )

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
        self.recorder.record("session_end", mode="remote", exit_code=0)
