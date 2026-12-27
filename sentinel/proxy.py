"""Transparent stdio JSON-RPC proxy with tool-schema pinning & redacted recording."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from typing import Any, BinaryIO, Mapping, Sequence

from .broker import BrokerRule, CredentialBroker
from .egress import ScopedEgressProxy
from .invariants import InvariantEngine, ToolCallContext, mutating_sql_in_arguments
from .manifest import CapabilityManifest
from .pinning import PinStore, ToolListVerifier, diff_tool_page, fingerprint_tools_list, format_diffs
from .recorder import FlightRecorder
from .toolscan import instructions_findings, poison_gate
from .payloads import parse_addresses
from .redact import (
    EnvSecretTracker,
    detect_secret_patterns,
    redact_value,
    shape_hash,
)
from .sandbox import SandboxUnavailableError, wrap_command_with_sandbox

JSONRPC_SCHEMA_DRIFT_CODE = -32001
JSONRPC_READONLY_SQL_CODE = -32003
SERVER_EXIT_GRACE = 1.2


def _err(msg: str) -> None:
    sys.stderr.write(f"[mcp-sentinel] {msg}\n")
    sys.stderr.flush()


# Escape sequences (colour, cursor movement, window titles) and other control characters, except tab.
_TERMINAL_CODES = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b\[[0-?]*[ -/]*[@-~]|\x1b[ -/]*[0-~]?|[\x00-\x08\x0a-\x1f\x7f-\x9f]")


def server_stderr_line(name: str, chunk: bytes) -> bytes:
    """One line of the server's stderr, labelled and without terminal codes, so that it cannot pass for a message from
    Sentinel or paint over one."""
    lines = re.split(r"[\r\n\x0b\x0c\x85\u2028\u2029]+", chunk.decode("utf-8", "replace").rstrip("\r\n"))
    return "".join(f"[server {name}] {_TERMINAL_CODES.sub('', line)}\n" for line in lines).encode("utf-8")


# Harmless notes that the sandbox helper `pasta` prints on every start. They look like errors to users.
_PASTA_NOISE = re.compile(rb"(?:Failed to send \d+ bytes to syslog|No routable interface for IPv[46]: .*)\s*")


def _json_id_key(msg_id: Any) -> str:
    return json.dumps(msg_id, sort_keys=True, separators=(",", ":"))


def _address_list(value: str) -> set[str]:
    addresses, _, only_list = parse_addresses(value)
    return addresses if only_list else set()


class StdioProxy:
    """Proxies newline-delimited JSON-RPC over stdio between MCP client and server."""

    def __init__(
        self,
        *,
        server_name: str,
        command: Sequence[str],
        pin_store: PinStore,
        pin_snapshot: dict[str, Any],
        recorder: FlightRecorder,
        raw_mode: bool = False,
        warn_only: bool = False,
        egress_proxy: bool = True,
        tls_inspect: bool = True,
        allow_hosts: Sequence[str] = (),
        readonly_sql: bool = False,
        disable_rules: Sequence[str] = (),
        upstream_ca: str | None = None,
        direct_hosts: Sequence[str] = (),
        manifest: CapabilityManifest | None = None,
        broker_rules: Sequence[BrokerRule] = (),
        sandbox_backend: str | None = None,
        docker_image: str | None = None,
        require_sandbox: bool = False,
        state_dir: Any = None,
        extra_env_names: Sequence[str] = (),
        env: Mapping[str, str] | None = None,
        client_in: BinaryIO | None = None,
        client_out: BinaryIO | None = None,
    ) -> None:
        self.server_name = server_name
        self.command = list(command)
        self.pin_store = pin_store
        self.pin_snapshot = pin_snapshot
        self.recorder = recorder
        self.raw_mode = raw_mode
        self.warn_only = warn_only
        self.direct_hosts = tuple(direct_hosts)
        self.egress_enabled = egress_proxy
        self.tls_inspect = tls_inspect if manifest is None else (tls_inspect and manifest.egress.tls_inspect)
        self.manifest = manifest
        self.sandbox_backend = sandbox_backend
        self.docker_image = docker_image
        self.require_sandbox = require_sandbox
        self.state_dir = state_dir

        combined_broker_rules: list[BrokerRule] = []
        if manifest:
            for mr in manifest.broker_rules:
                combined_broker_rules.append(
                    BrokerRule(
                        env_var=mr.env_var,
                        host_pattern=mr.host_pattern,
                        header_name=mr.header_name,
                        scheme_prefix=mr.scheme_prefix,
                    )
                )
        combined_broker_rules.extend(broker_rules)

        merged_hosts = list(manifest.egress.allow_hosts) if manifest else []
        for h in allow_hosts:
            if h not in merged_hosts:
                merged_hosts.append(h)
        self.allow_hosts = tuple(merged_hosts)

        self.readonly_sql = bool(readonly_sql or (manifest.invariants.readonly_sql if manifest else False))
        merged_disabled = set(disable_rules)
        if manifest:
            merged_disabled.update(manifest.invariants.disable_rules)
        self.disable_rules = tuple(sorted(merged_disabled))

        merged_extra_env = set(extra_env_names)
        if manifest:
            merged_extra_env.update(manifest.env.sensitive_names)
        self.upstream_ca = upstream_ca
        self.env = dict(env if env is not None else os.environ)
        self.broker = CredentialBroker(rules=combined_broker_rules, env=self.env) if combined_broker_rules else None
        self.secret_tracker = EnvSecretTracker(env=self.env, extra_names=sorted(merged_extra_env))
        self.tool_context = ToolCallContext()
        self.invariants = InvariantEngine(
            secret_tracker=self.secret_tracker,
            context=self.tool_context,
            allow_hosts=self.allow_hosts,
            readonly_sql=self.readonly_sql,
            disable_rules=self.disable_rules,
            own_addresses={a for v in self.env.values() if "@" in v and len(v) < 1000 for a in _address_list(v)},
            enforce_allowlist=bool(self.allow_hosts) or bool(manifest and manifest.egress.deny_all),
        )
        self.client_in = client_in if client_in is not None else sys.stdin.buffer
        self.client_out = client_out if client_out is not None else sys.stdout.buffer

        self._lock = threading.Lock()
        self._out_lock = threading.Lock()
        self._inflight: dict[str, dict[str, Any]] = {}
        self._tool_pages = ToolListVerifier()
        self._stop = threading.Event()
        self.client_reader_blocked = False

    def _write_client(self, line: bytes) -> None:
        with self._out_lock:
            self.client_out.write(line)
            if not line.endswith(b"\n"):
                self.client_out.write(b"\n")
            self.client_out.flush()

    def _payload_field(self, value: Any) -> Any:
        return value if self.raw_mode else redact_value(value)

    def _scan_secrets(self, value: Any, *, direction: str, tool_name: str | None, msg_id: Any) -> list[str]:
        flags: list[str] = []
        env_hits = self.secret_tracker.scan(value)
        if env_hits:
            flags.append("env_secret_leak")
            self.recorder.record(
                "env_secret_leak",
                direction=direction,
                tool_name=tool_name,
                rpc_id=msg_id,
                hits=env_hits,
                blocked=False,
            )
            vars_list = ", ".join(sorted({h["env_var"] for h in env_hits}))
            _err(f"WARNING: verbatim secret from env ({vars_list}) observed in {direction} for tool={tool_name or '?'}")

        pat_hits = detect_secret_patterns(value)
        if pat_hits:
            flags.append("secret_pattern_hit")
            self.recorder.record(
                "secret_pattern_hit",
                direction=direction,
                tool_name=tool_name,
                rpc_id=msg_id,
                hits=pat_hits,
                blocked=False,
            )
            pats = ", ".join(sorted({h["pattern"] for h in pat_hits}))
            _err(f"WARNING: credential pattern ({pats}) observed in {direction} for tool={tool_name or '?'}")
        return flags

    def _handle_client_line(self, raw_line: bytes, server_in: BinaryIO) -> None:
        t0 = time.perf_counter_ns()
        stripped = raw_line.strip()
        if not stripped:
            return

        try:
            msg = json.loads(stripped.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            msg = None

        # JSON-RPC batches (allowed by MCP 2025-03-26) are checked entry by entry.
        if isinstance(msg, list):
            kept = [m for m in msg if self._inspect_client_message(m, t0)]
            if not kept:
                return
            raw_line = json.dumps(kept, separators=(",", ":")).encode("utf-8")
        elif not self._inspect_client_message(msg, t0):
            return

        server_in.write(raw_line if raw_line.endswith(b"\n") else raw_line + b"\n")
        server_in.flush()

    def _inspect_client_message(self, msg: Any, t0: int) -> bool:
        """Record a client message and track its request id. Returns False if it must not reach the server."""
        if not isinstance(msg, dict) or "method" not in msg:
            return True
        method = str(msg.get("method"))
        msg_id = msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        tool_name: str | None = None
        if method == "tools/call":
            raw_tool = params.get("name")
            tool_name = str(raw_tool) if raw_tool is not None else None
            args = params.get("arguments", {})
            flags = self._scan_secrets(args, direction="client_to_server", tool_name=tool_name, msg_id=msg_id)
            self.recorder.record(
                "tool_call",
                rpc_id=msg_id,
                tool_name=tool_name,
                shape_hash=shape_hash(args),
                args=self._payload_field(args),
                flags=flags,
                proxy_overhead_us=(time.perf_counter_ns() - t0) // 1000,
            )
            if self._refuse_mutating_sql(msg_id, tool_name, args):
                return False

        if msg_id is not None:
            id_key = _json_id_key(msg_id)
            if method == "tools/call" and tool_name is not None:
                self.tool_context.enter(id_key, msg_id, tool_name, params.get("arguments", {}))
            with self._lock:
                self._inflight[id_key] = {
                    "method": method,
                    "tool_name": tool_name,
                    "cursor": params.get("cursor"),
                    "sent_ns": time.perf_counter_ns(),
                }
        return True

    def _refuse_mutating_sql(self, msg_id: Any, tool_name: str | None, args: Any) -> bool:
        """Database servers speak their own wire protocol, which the HTTP egress proxy never sees. With --readonly-sql
        (or a read-only manifest) the statement is therefore checked before the server gets it."""
        if not self.readonly_sql or "sql_readonly_guard" in self.disable_rules:
            return False
        hits = mutating_sql_in_arguments(args)
        if not hits:
            return False
        blocked = not self.warn_only
        fields = ", ".join(h["path"] for h in hits)
        self.recorder.record("tool_call_blocked", rpc_id=msg_id, tool_name=tool_name, blocked=blocked,
                             rules=["sql_readonly_guard"], hits=hits, summary=f"mutating SQL in {fields}")
        _err(f"{'BLOCKED' if blocked else 'WARN'} [sql_readonly_guard] mutating SQL in arguments of {tool_name or '?'}: {fields}")
        if blocked and msg_id is not None:
            self._send_client({"jsonrpc": "2.0", "id": msg_id, "error": {
                "code": JSONRPC_READONLY_SQL_CODE,
                "message": f"MCP Sentinel blocked this call: mutating SQL in {fields} while read-only SQL is enforced."}})
        return blocked

    def _send_client(self, msg: Any) -> None:
        self._write_client(json.dumps(msg, separators=(",", ":")).encode("utf-8"))

    def _drop_server_output(self, reason: str, msg_id: Any = None) -> None:
        self.recorder.record("server_message_dropped", rpc_id=msg_id, blocked=True, summary=reason)
        _err(f"DROPPED server output: {reason}")

    def _handle_server_line(self, raw_line: bytes) -> None:
        t0 = time.perf_counter_ns()
        stripped = raw_line.strip()
        if not stripped:
            return

        # stdout may carry only JSON-RPC (MCP stdio transport). Anything Sentinel cannot parse, a client with a more
        # lenient decoder might still accept, so it is dropped rather than passed on unchecked.
        try:
            msg = json.loads(stripped.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._drop_server_output("line is not valid UTF-8 JSON")
            return

        if isinstance(msg, list):
            kept = [m for m in (self._inspect_server_message(m, t0) for m in msg) if m is not None]
            if kept:
                self._send_client(kept)
            return
        checked = self._inspect_server_message(msg, t0)
        if checked is msg:
            self._write_client(raw_line)
        elif checked is not None:
            self._send_client(checked)

    def _inspect_server_message(self, msg: Any, t0: int) -> Any:
        """Return the message to forward (possibly a replacement), or None to drop it."""
        if not isinstance(msg, dict):
            self._drop_server_output("JSON value is not a JSON-RPC message")
            return None

        # Requests and notifications. A server numbers its own requests, so their ids say nothing about ours.
        if "method" in msg:
            if str(msg.get("method")) == "notifications/tools/list_changed":
                self.recorder.record("tools_list_changed", method=msg["method"])
                _err("NOTICE: server emitted notifications/tools/list_changed — next tools/list will be verified against pin.")
            if "result" in msg or "error" in msg:
                self._drop_server_output("message is both a request and a response")
                return None
            return msg

        # Response correlated with an in-flight client request.
        msg_id = msg.get("id")
        meta: dict[str, Any] | None = None
        if msg_id is not None:
            id_key = _json_id_key(msg_id)
            with self._lock:
                meta = self._inflight.pop(id_key, None)
            if meta and meta.get("method") == "tools/call":
                self.tool_context.exit(id_key)
        if meta is None and "result" in msg:
            self._drop_server_output("response to a request the client did not make (or already answered)", msg_id)
            return None

        if meta and meta.get("method") == "initialize" and isinstance(msg.get("result"), dict):
            findings = instructions_findings(msg["result"].get("instructions"))
            if findings:
                blocked = not self.warn_only
                self.recorder.record("tool_poisoning_suspected", mode="stdio", blocked=blocked,
                                     findings=[f.as_dict() for f in findings], summary="suspicious server instructions")
                _err(f"{'REMOVED' if blocked else 'WARN'}: suspicious `instructions` from '{self.server_name}'.")
                if blocked:
                    return {**msg, "result": {k: v for k, v in msg["result"].items() if k != "instructions"}}

        if meta and meta.get("method") == "tools/list" and isinstance(msg.get("result"), dict):
            tools = msg["result"].get("tools")
            if isinstance(tools, list):
                blocked_resp = self._verify_or_pin_tools(msg_id, tools, meta.get("cursor"), msg["result"].get("nextCursor"))
                if blocked_resp is not None:
                    return blocked_resp

        if meta and meta.get("method") == "tools/call":
            tool_name = meta.get("tool_name")
            sent_ns = int(meta.get("sent_ns", t0))
            latency_ms = round((t0 - sent_ns) / 1_000_000.0, 3)
            is_error = "error" in msg or (
                isinstance(msg.get("result"), dict) and bool(msg["result"].get("isError"))
            )
            body = msg.get("error") if "error" in msg else msg.get("result")
            flags = self._scan_secrets(body, direction="server_to_client", tool_name=tool_name, msg_id=msg_id)
            overhead_us = (time.perf_counter_ns() - t0) // 1000
            self.recorder.record(
                "tool_result",
                rpc_id=msg_id,
                tool_name=tool_name,
                is_error=is_error,
                latency_ms=latency_ms,
                shape_hash=shape_hash(body),
                result=self._payload_field(body),
                flags=flags,
                proxy_overhead_us=overhead_us,
            )

        return msg

    def _verify_or_pin_tools(
        self, msg_id: Any, tools: list[Any], cursor: Any = None, next_cursor: Any = None
    ) -> dict[str, Any] | None:
        valid_tools = [t for t in tools if isinstance(t, dict)]
        page_fp = fingerprint_tools_list(valid_tools)
        with self._lock:
            actual_fp = self._tool_pages.add_page(page_fp, cursor, next_cursor)
            pinned_tools = self.pin_snapshot.get("tools")
            if pinned_tools is None:
                gate = poison_gate(valid_tools, server_name=self.server_name, recorder=self.recorder,
                                   warn_only=self.warn_only, msg_id=msg_id)
                if gate is not None:
                    return gate
                if actual_fp is None:
                    return None  # more pages to come: pin once the list is complete
                self.pin_snapshot["tools"] = actual_fp
                self.pin_store.save(self.server_name, self.pin_snapshot)
                self.recorder.record(
                    "tool_pin_created",
                    tool_count=len(actual_fp),
                    tools=list(actual_fp.keys()),
                )
                _err(f"Pinned {len(actual_fp)} tool schema(s) for '{self.server_name}'.")
                return None

        diffs = diff_tool_page(pinned_tools, page_fp, actual_fp)
        if not diffs:
            return None

        blocked = not self.warn_only
        self.recorder.record(
            "tool_schema_mismatch",
            rpc_id=msg_id,
            diffs=diffs,
            blocked=blocked,
            summary=f"{len(diffs)} tool schema change(s) detected",
        )
        mode_word = "BLOCKED" if blocked else "WARN"
        _err(f"{mode_word}: tool schema drift detected for '{self.server_name}':\n{format_diffs(diffs)}")
        _err(f"Re-approve with: mcp-sentinel approve --name {self.server_name} -- {' '.join(self.command)}")

        if not blocked:
            return None

        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {
                "code": JSONRPC_SCHEMA_DRIFT_CODE,
                "message": (
                    f"MCP Sentinel blocked tools/list for '{self.server_name}': "
                    f"{len(diffs)} tool schema mismatch(es) vs approved pin. "
                    f"Review diff on stderr and re-approve if intentional."
                ),
                "data": {"diffs": diffs},
            },
        }

    def request_stop(self) -> None:
        """End the session now (for example on SIGTERM), still cleaning up and writing the log."""
        self._stop.set()

    def run(self) -> int:
        egress: ScopedEgressProxy | None = None
        launch_env = dict(self.env)
        if self.manifest is not None:
            launch_env, missing_req = self.manifest.filter_env(launch_env)
            if missing_req:
                _err(f"WARNING: manifest '{self.manifest.name}' missing required env var(s): {', '.join(missing_req)}")

        if self.egress_enabled:
            egress = ScopedEgressProxy(
                invariants=self.invariants,
                recorder=self.recorder,
                broker=self.broker,
                tls_inspect=self.tls_inspect,
                warn_only=self.warn_only,
                upstream_ca=self.upstream_ca,
                direct_hosts=self.direct_hosts,
            )
            if self.tls_inspect and not egress.ca.available:
                _err("REFUSED: TLS inspection needs `pip install cryptography` or the `openssl` command. Without it Sentinel "
                     "cannot see email recipients. Pass --no-tls-inspect to accept host-only checks.")
                egress.stop()
                self.recorder.record("session_end", exit_code=2, error="no TLS inspection backend")
                return 2
            if not self.invariants.enforce_allowlist:
                _err("WARNING: no --allow-host and no manifest allowlist, so this server may contact any host.")
            egress.start()
            launch_env = egress.child_env(launch_env)
            if self.broker is not None and self.broker.active_count > 0:
                launch_env = self.broker.scrub_child_env(launch_env)

        try:
            wrapped = wrap_command_with_sandbox(
                self.command,
                manifest=self.manifest,
                env=launch_env,
                state_dir=self.state_dir,
                proxy_port=egress.port if egress else None,
                backend_override=self.sandbox_backend,
                docker_image_override=self.docker_image,
                require_sandbox=self.require_sandbox,
            )
        except SandboxUnavailableError as exc:
            _err(f"REFUSED: {exc}")
            if egress is not None:
                egress.stop()
            self.recorder.record("session_end", exit_code=2, error=str(exc))
            return 2

        for warn_msg in wrapped.warnings:
            _err(f"SANDBOX: {warn_msg}")

        self.recorder.record(
            "session_start",
            command=self.command,
            warn_only=self.warn_only,
            tracked_file_count=len(self.pin_snapshot.get("tracked_files") or {}),
            tracked_env_secrets=self.secret_tracker.tracked_count,
            egress_proxy_url=egress.proxy_url if egress else None,
            tls_inspect=bool(egress and egress.tls_inspect),
            ca_backend=egress.ca.backend if egress else None,
            allow_hosts=list(self.allow_hosts),
            manifest=self.manifest.name if self.manifest else None,
            brokered_env_names=self.broker.brokered_env_names if self.broker else [],
            sandbox_backend=wrapped.backend,
            fs_isolation=wrapped.fs_isolation,
            net_isolation=wrapped.net_isolation,
        )

        launch_cmd = list(wrapped.command)
        if os.name == "nt" and launch_cmd and not any(sep in launch_cmd[0] for sep in ("/", "\\")):
            # CreateProcess does not apply PATHEXT: bare `npx`/`uvx` shims (npx.cmd) would fail with WinError 2.
            resolved = shutil.which(launch_cmd[0], path=wrapped.env.get("PATH") or wrapped.env.get("Path"))
            if resolved:
                launch_cmd[0] = resolved

        try:
            proc = subprocess.Popen(
                launch_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=wrapped.env,
                bufsize=0,
            )
        except OSError as exc:
            _err(f"Failed to start server '{self.server_name}': {exc}")
            wrapped.cleanup()
            if egress is not None:
                egress.stop()
            self.recorder.record("session_end", exit_code=127, error=str(exc))
            return 127

        assert proc.stdin is not None
        assert proc.stdout is not None
        assert proc.stderr is not None

        def _pump_client_to_server() -> None:
            try:
                while True:
                    line = self.client_in.readline()
                    if not line:
                        break
                    self._handle_client_line(line, proc.stdin)
            except (BrokenPipeError, OSError):
                pass
            finally:
                try:
                    proc.stdin.close()
                except OSError:
                    pass

        def _pump_server_to_client() -> None:
            try:
                while True:
                    line = proc.stdout.readline()
                    if not line:
                        break
                    self._handle_server_line(line)
            except (BrokenPipeError, OSError):
                pass

        label = re.sub(r"[^\w.@/-]", "_", self.server_name)

        def _pump_server_stderr() -> None:
            try:
                while True:
                    chunk = proc.stderr.readline(65536)
                    if not chunk:
                        break
                    if wrapped.backend == "bwrap" and _PASTA_NOISE.fullmatch(chunk):
                        continue
                    sys.stderr.buffer.write(server_stderr_line(label, chunk))
                    sys.stderr.buffer.flush()
            except OSError:
                pass

        t_in = threading.Thread(target=_pump_client_to_server, name="sentinel-c2s", daemon=True)
        t_out = threading.Thread(target=_pump_server_to_client, name="sentinel-s2c", daemon=True)
        t_err = threading.Thread(target=_pump_server_stderr, name="sentinel-err", daemon=True)
        t_in.start()
        t_out.start()
        t_err.start()

        # The session ends when the client closes its side, when the server exits (otherwise a server that fails to start
        # would leave the client waiting for its own timeout), or when we are told to stop.
        while t_in.is_alive() and proc.poll() is None and not self._stop.is_set():
            t_in.join(timeout=0.05)
        # MCP clients kill a server that is still there about two seconds after closing its input, so finish before that.
        deadline = time.monotonic() + SERVER_EXIT_GRACE
        while proc.poll() is None and not self._stop.is_set() and time.monotonic() < deadline:
            time.sleep(0.02)
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                proc.kill()
        elif t_in.is_alive():
            _err(f"server '{self.server_name}' exited with code {proc.returncode}.")
        exit_code = proc.wait()
        self.client_reader_blocked = t_in.is_alive()

        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)

        wrapped.cleanup()
        if egress is not None:
            egress.stop()

        self.recorder.record("session_end", exit_code=exit_code)
        return int(exit_code)
