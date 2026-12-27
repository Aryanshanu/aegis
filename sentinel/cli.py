"""CLI entry point for MCP Sentinel."""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .broker import parse_broker_spec
from .doctor import audit_mcp_config_file, format_doctor_report
from .launchers import floating_package_issue
from .manifest import (
    ManifestError,
    build_starter_manifest,
    list_builtin_manifests,
    load_manifest,
)
from .pinning import PinStore, build_startup_snapshot, diff_startup_pins, format_diffs
from .proxy import StdioProxy
from .recorder import FlightRecorder, build_report, format_report, resolve_state_dir
from .registry import (
    RegistryServer,
    build_registry_index,
    generate_keypair,
    pull_verified_manifest,
    sign_manifest_file,
    verify_manifest_file,
)
from .remote import RemoteMcpGateway
from .sandbox import detect_sandbox_status
from .ui import ApprovalDashboardServer


def _configure_stderr() -> None:
    """Always emit UTF-8 on stderr; undecodable/odd characters (e.g. emoji in server-supplied tool names)
    are escaped instead of raising UnicodeEncodeError under legacy Windows code pages."""
    try:
        sys.stderr.reconfigure(encoding="utf-8", errors="backslashreplace")
    except (AttributeError, ValueError):
        pass


def _err(msg: str) -> None:
    sys.stderr.write(f"[mcp-sentinel] {msg}\n")
    sys.stderr.flush()


def _split_command_separator(argv: Sequence[str]) -> tuple[list[str], list[str]]:
    """Split args on the first `--` so wrapped server flags aren't parsed by Sentinel."""
    args_list = list(argv)
    if "--" in args_list:
        idx = args_list.index("--")
        return args_list[:idx], args_list[idx + 1 :]
    return args_list, []


def _derive_server_name(explicit: str | None, command: Sequence[str]) -> str:
    if explicit:
        return explicit
    if len(command) >= 2:
        tail = Path(command[1]).stem if Path(command[1]).suffix else command[1]
        return tail.strip("-@").replace("/", "_") or Path(command[0]).stem
    return Path(command[0]).stem or "server"


def _refuse_floating_package(args: argparse.Namespace, command: Sequence[str]) -> bool:
    """A pin on `npx some-pkg` pins the words, not the code: the next publish runs under the same approval."""
    issue = floating_package_issue(command)
    if issue is None:
        return False
    if args.allow_floating:
        _err(f"WARNING: {issue} Allowed by --allow-floating; pinning does not protect this server against a bad update.")
        return False
    _err(f"REFUSED: {issue}")
    _err("Use an exact version (name@1.2.3), or better, install it to a folder and run its entry file so the code is hashed. "
         "Override with --allow-floating.")
    return True


def _cmd_approve(args: argparse.Namespace, command: list[str]) -> int:
    if not command:
        _err("Missing server command. Usage: mcp-sentinel approve --name <server> -- <cmd> [args...]")
        return 2
    if _refuse_floating_package(args, command):
        return 2

    state_dir = resolve_state_dir(args.state_dir)
    store = PinStore(state_dir)
    server_name = _derive_server_name(args.name, command)
    existing = store.load(server_name)

    prior = existing or {}
    snapshot, warnings = build_startup_snapshot(
        server_name,
        command,
        watch_paths=args.watch or prior.get("watch_paths") or (),
        extra_env_names=args.pin_env or prior.get("pinned_env_extra") or (),
    )
    for w in warnings:
        _err(f"WARNING: {w}")

    if existing is not None:
        diffs = diff_startup_pins(existing, snapshot)
        if diffs:
            print(f"Updating pin for '{server_name}' — changes approved:")
            print(format_diffs(diffs))
        else:
            print(f"Pin for '{server_name}' is already up to date.")
        # Reset tool schema pin only if the server command/files/executable changed.
        if not diffs:
            snapshot["tools"] = existing.get("tools")

    path = store.save(server_name, snapshot)
    recorder = FlightRecorder(server_name, state_dir)
    recorder.record(
        "pin_approved",
        pin_path=str(path),
        tracked_file_count=len(snapshot["tracked_files"]),
        env_var_names=snapshot["env_var_names"],
    )
    print(f"Approved '{server_name}' -> {path}")
    print(f"  command       : {' '.join(snapshot['command'])}")
    print(f"  tracked files : {len(snapshot['tracked_files'])}")
    print(f"  env var names : {len(snapshot['env_var_names'])}")
    return 0


def _cmd_wrap(args: argparse.Namespace, command: list[str]) -> int:
    if not command:
        _err("Missing server command. Usage: mcp-sentinel wrap --name <server> -- <cmd> [args...]")
        return 2
    if _refuse_floating_package(args, command):
        return 2

    state_dir = resolve_state_dir(args.state_dir)
    store = PinStore(state_dir)
    server_name = _derive_server_name(args.name, command)
    recorder = FlightRecorder(server_name, state_dir, raw_mode=bool(args.debug_raw))

    if args.debug_raw:
        _err("WARNING: --debug-raw is ON. Full unredacted arguments and responses will be written to disk.")

    manifest = None
    if args.require_signed_manifest and not args.manifest:
        _err("REFUSED: --require-signed-manifest requires --manifest and --manifest-pub.")
        recorder.record("manifest_signature_failed", blocked=True, summary="--require-signed-manifest without --manifest")
        return 2
    if args.manifest:
        try:
            manifest = load_manifest(args.manifest)
        except ManifestError as exc:
            _err(f"MANIFEST ERROR: {exc}")
            return 2

        if args.require_signed_manifest or args.manifest_pub:
            if not args.manifest_pub:
                _err("REFUSED: --require-signed-manifest requires --manifest-pub <pubkey.pem>.")
                recorder.record(
                    "manifest_signature_failed",
                    blocked=True,
                    manifest=manifest.name,
                    summary="missing --manifest-pub",
                )
                return 2
            manifest_file = Path(manifest.source_path) if manifest.source_path else Path(args.manifest)
            pub_file = Path(args.manifest_pub).resolve()
            sig_file = Path(args.manifest_sig).resolve() if args.manifest_sig else None
            try:
                ok, verify_msg = verify_manifest_file(manifest_file, pub_file, sig_path=sig_file)
            except RuntimeError as exc:
                _err(f"REFUSED: {exc}")
                return 2
            if not ok:
                _err(f"REFUSED: manifest signature check failed for '{manifest.name}': {verify_msg}")
                recorder.record(
                    "manifest_signature_failed",
                    blocked=True,
                    manifest=manifest.name,
                    summary=verify_msg,
                )
                return 2
            recorder.record("manifest_signature_verified", manifest=manifest.name, summary=verify_msg)
            _err(f"Verified signed manifest '{manifest.name}': {verify_msg}")

    existing = store.load(server_name)
    watch_paths = list(args.watch or ())
    extra_env = list(args.pin_env or ())
    if existing is not None and not watch_paths:
        watch_paths = list(existing.get("watch_paths") or [])
    if existing is not None and not extra_env:
        extra_env = list(existing.get("pinned_env_extra") or [])

    actual, warnings = build_startup_snapshot(
        server_name,
        command,
        watch_paths=watch_paths,
        extra_env_names=extra_env,
    )
    for w in warnings:
        _err(f"WARNING: {w}")

    if existing is None:
        if not args.approve:
            _err(f"REFUSED: no approved pin found for '{server_name}' ({store.path_for(server_name)}).")
            _err(f"First-time approval: mcp-sentinel approve --name {server_name} -- {' '.join(command)}")
            _err("Or pass --approve once on `wrap` to pin and launch immediately.")
            recorder.record("pin_mismatch", blocked=True, summary="no approved pin found", diffs=[])
            return 2
        store.save(server_name, actual)
        recorder.record(
            "pin_approved",
            pin_path=str(store.path_for(server_name)),
            tracked_file_count=len(actual["tracked_files"]),
            env_var_names=actual["env_var_names"],
        )
        _err(f"Initial pin created for '{server_name}'.")
        active_pin = actual
    else:
        diffs = diff_startup_pins(existing, actual)
        if manifest is not None and manifest.env.allow_names is not None:
            # The manifest already decides which variables the server gets; every other one is stripped.
            diffs = [d for d in diffs if d["category"] != "env_var"]
        if diffs:
            blocked = not args.warn_only
            recorder.record(
                "pin_mismatch",
                blocked=blocked,
                summary=f"{len(diffs)} startup integrity mismatch(es)",
                diffs=diffs,
            )
            tag = "BLOCKED" if blocked else "WARN"
            _err(f"{tag}: startup integrity mismatch for '{server_name}' — refusing to trust changed server:")
            _err(format_diffs(diffs))
            _err(f"Review changes and re-approve with: mcp-sentinel approve --name {server_name} -- {' '.join(command)}")
            if blocked:
                return 2
            active_pin = actual
            active_pin["tools"] = existing.get("tools")
        else:
            recorder.record("pin_verified", tracked_file_count=len(actual["tracked_files"]))
            active_pin = existing

    broker_rules = []
    for spec in args.broker or ():
        try:
            broker_rules.append(parse_broker_spec(spec))
        except ValueError as exc:
            _err(f"BROKER ERROR: {exc}")
            return 2

    proxy = StdioProxy(
        server_name=server_name,
        command=command,
        pin_store=store,
        pin_snapshot=active_pin,
        recorder=recorder,
        raw_mode=bool(args.debug_raw),
        warn_only=bool(args.warn_only),
        egress_proxy=not bool(args.no_egress_proxy),
        tls_inspect=not bool(args.no_tls_inspect),
        allow_hosts=args.allow_host or (),
        readonly_sql=bool(args.readonly_sql),
        disable_rules=args.disable_rule or (),
        upstream_ca=args.upstream_ca,
        direct_hosts=args.direct_host or (),
        manifest=manifest,
        broker_rules=broker_rules,
        sandbox_backend=args.sandbox,
        docker_image=args.docker_image,
        require_sandbox=bool(args.require_sandbox),
        state_dir=state_dir,
        extra_env_names=extra_env,
    )
    # Without a handler, SIGTERM would skip the clean-up and the last log entry.
    signal.signal(signal.SIGTERM, lambda *_: proxy.request_stop())
    code = proxy.run()
    if proxy.client_reader_blocked:
        # A thread still waits on stdin, and Python cannot shut down normally while it holds that stream.
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(code & 0xFF)
    return code


def _cmd_pins(args: argparse.Namespace) -> int:
    state_dir = resolve_state_dir(args.state_dir)
    pins = PinStore(state_dir).list_all()
    if args.json:
        print(json.dumps(pins, indent=2))
        return 0
    if not pins:
        print(f"No pinned servers in {state_dir / 'pins'}.")
        return 0
    for pin in pins:
        tools_count = len(pin["tools"]) if isinstance(pin.get("tools"), dict) else "pending"
        print(
            f"- {pin.get('server_name')}  (approved {pin.get('approved_at')}, "
            f"files={len(pin.get('tracked_files') or {})}, tools={tools_count})"
        )
        print(f"    cmd: {' '.join(pin.get('command') or [])}")
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    state_dir = resolve_state_dir(args.state_dir)
    store = PinStore(state_dir)
    existing = store.load(args.name)
    if existing is None:
        _err(f"No approved pin found for '{args.name}'.")
        return 2
    actual, _ = build_startup_snapshot(
        args.name,
        existing.get("command") or [],
        cwd=Path(existing.get("working_dir") or Path.cwd()),
        watch_paths=existing.get("watch_paths") or [],
        extra_env_names=existing.get("pinned_env_extra") or [],
    )
    # This shell's variables are not the ones the MCP client passes, so only `wrap` can compare them.
    actual["env_var_names"] = existing.get("env_var_names")
    diffs = diff_startup_pins(existing, actual)
    if args.json:
        print(json.dumps({"server": args.name, "clean": not diffs, "diffs": diffs}, indent=2))
        return 0 if not diffs else 2
    if not diffs:
        print(f"OK: '{args.name}' matches approved pin.")
        return 0
    print(f"DRIFT detected for '{args.name}':")
    print(format_diffs(diffs))
    return 2


def _cmd_inspect(args: argparse.Namespace) -> int:
    state_dir = resolve_state_dir(args.state_dir)
    existing = PinStore(state_dir).load(args.name)
    if existing is None:
        _err(f"No approved pin found for '{args.name}'.")
        return 2
    print(json.dumps(existing, indent=2))
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    state_dir = resolve_state_dir(args.state_dir)
    report = build_report(state_dir, server_name=args.name, limit=args.limit)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_report(report))
    return 0


def _cmd_manifests(args: argparse.Namespace) -> int:
    manifests = list_builtin_manifests()
    if args.json:
        print(json.dumps([m.to_dict() for m in manifests], indent=2))
        return 0
    if not manifests:
        print("No built-in manifests found.")
        return 0
    for m in manifests:
        hosts = ", ".join(m.egress.allow_hosts) if m.egress.allow_hosts else "(none / offline)"
        print(f"- {m.name}  [hosts: {hosts}]  readonly_sql={m.invariants.readonly_sql}")
        if m.description:
            print(f"    {m.description}")
    return 0


def _cmd_manifest_init(args: argparse.Namespace) -> int:
    manifest = build_starter_manifest(
        args.name,
        allow_hosts=args.allow_host or (),
        allow_env=args.allow_env or (),
        readonly_sql=bool(args.readonly_sql),
    )
    text = json.dumps(manifest.to_dict(), indent=2) + "\n"
    if args.out:
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
        print(f"Wrote manifest -> {out_path}")
    else:
        print(text, end="")
    return 0


def _cmd_sandbox_status(args: argparse.Namespace) -> int:
    status = detect_sandbox_status(args.backend)
    payload = {
        "backend": status.backend,
        "available": status.available,
        "fs_isolation": status.fs_isolation,
        "net_isolation": status.net_isolation,
        "os": status.os_name,
        "executable": status.executable,
        "notes": status.notes,
    }
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0
    print(f"OS             : {status.os_name}")
    print(f"Backend        : {status.backend} (available={status.available})")
    print(f"FS isolation   : {status.fs_isolation}")
    print(f"Net isolation  : {status.net_isolation}")
    if status.executable:
        print(f"Executable     : {status.executable}")
    print(f"Notes          : {status.notes}")
    return 0


def _cmd_remote(args: argparse.Namespace) -> int:
    state_dir = resolve_state_dir(args.state_dir)
    store = PinStore(state_dir)
    recorder = FlightRecorder(args.name, state_dir, raw_mode=bool(args.debug_raw))
    broker_rules = []
    for spec in args.broker or ():
        try:
            broker_rules.append(parse_broker_spec(spec))
        except ValueError as exc:
            _err(f"BROKER ERROR: {exc}")
            return 2

    gateway = RemoteMcpGateway(
        server_name=args.name,
        upstream_url=args.upstream,
        pin_store=store,
        recorder=recorder,
        listen_host=args.host,
        listen_port=args.port,
        broker_rules=broker_rules,
        raw_mode=bool(args.debug_raw),
        warn_only=bool(args.warn_only),
        upstream_ca=args.upstream_ca,
    )
    gateway.start()
    print(f"MCP Sentinel remote gateway '{args.name}' listening at {gateway.listen_url} -> {args.upstream}")
    sys.stdout.flush()
    try:
        import time
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        gateway.stop()
    return 0


def _cmd_manifest_keygen(args: argparse.Namespace) -> int:
    priv = Path(args.priv).resolve()
    pub = Path(args.pub).resolve()
    generate_keypair(priv, pub)
    print(f"Generated Ed25519 keypair:\n  private: {priv}\n  public : {pub}")
    return 0


def _cmd_manifest_sign(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest).resolve()
    key_path = Path(args.key).resolve()
    out_path = Path(args.out).resolve() if args.out else None
    env = sign_manifest_file(manifest_path, key_path, sig_out=out_path)
    print(f"Signed '{manifest_path.name}' (sha256={env['manifest_sha256'][:12]})")
    return 0


def _cmd_manifest_verify(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest).resolve()
    pub_path = Path(args.pub).resolve()
    sig_path = Path(args.sig).resolve() if args.sig else None
    ok, message = verify_manifest_file(manifest_path, pub_path, sig_path=sig_path)
    print(message)
    return 0 if ok else 2


def _cmd_registry_index(args: argparse.Namespace) -> int:
    from .manifest import BUILTIN_MANIFESTS_DIR
    target_dir = Path(args.dir).resolve() if args.dir else BUILTIN_MANIFESTS_DIR
    index = build_registry_index(target_dir)
    text = json.dumps(index, indent=2) + "\n"
    if args.out:
        Path(args.out).resolve().write_text(text, encoding="utf-8")
        print(f"Wrote registry index ({index['count']} manifests, sha256={index['index_sha256'][:12]}) -> {args.out}")
    else:
        print(text, end="")
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config).resolve()
    if not cfg_path.is_file():
        _err(f"Config file not found: {cfg_path}")
        return 2
    try:
        report = audit_mcp_config_file(cfg_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        _err(f"Failed to audit config: {exc}")
        return 2
    if args.write_fixed:
        out_path = Path(args.write_fixed).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report["hardened_config"], indent=2) + "\n", encoding="utf-8")
        if not args.json:
            print(f"Wrote hardened config -> {out_path}")
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_doctor_report(report))
    return 0 if report["summary"]["unwrapped"] == 0 else 1


def _cmd_ui(args: argparse.Namespace) -> int:
    state_dir = resolve_state_dir(args.state_dir)
    srv = ApprovalDashboardServer(state_dir, listen_host=args.host, listen_port=args.port)
    srv.start()
    print(f"MCP Sentinel dashboard listening at {srv.url} (loopback only, redacted)")
    sys.stdout.flush()
    if args.open:
        import webbrowser
        webbrowser.open(srv.url)
    try:
        import time
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        srv.stop()
    return 0


def _cmd_registry_serve(args: argparse.Namespace) -> int:
    from .manifest import BUILTIN_MANIFESTS_DIR
    target_dir = Path(args.dir).resolve() if args.dir else BUILTIN_MANIFESTS_DIR
    srv = RegistryServer(target_dir, listen_host=args.host, listen_port=args.port)
    srv.start()
    print(f"MCP Sentinel registry serving {target_dir} at {srv.url}")
    sys.stdout.flush()
    try:
        import time
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        srv.stop()
    return 0


def _cmd_manifest_pull(args: argparse.Namespace) -> int:
    ok, msg, saved_path = pull_verified_manifest(
        args.registry,
        args.name,
        Path(args.pub).resolve(),
        Path(args.dest).resolve(),
    )
    if not ok:
        _err(f"REFUSED: {msg}")
        return 2
    print(f"Pulled & verified '{args.name}' -> {saved_path} ({msg})")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-sentinel",
        description="MCP Sentinel: startup integrity pinning + redacted-by-default stdio flight recorder.",
    )
    parser.add_argument("--version", action="version", version=f"mcp-sentinel {__version__}")

    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_wrap = sub.add_parser("wrap", help="Verify pin and proxy a local stdio MCP server.")
    p_wrap.add_argument("--name", help="Logical name for this MCP server pin/log.")
    p_wrap.add_argument("--approve", action="store_true", help="Create initial pin if none exists yet.")
    p_wrap.add_argument("--debug-raw", action="store_true", help="Log raw unredacted payloads (opt-in).")
    p_wrap.add_argument("--warn-only", action="store_true", help="Log drift/invariant warnings without blocking.")
    p_wrap.add_argument("--no-egress-proxy", action="store_true", help="Disable scoped local egress proxy.")
    p_wrap.add_argument("--no-tls-inspect", action="store_true", help="Skip ephemeral CA TLS inspection (host-only CONNECT).")
    p_wrap.add_argument("--direct-host", action="append", default=[],
                        help="Host the child may reach directly, bypassing the egress proxy (NO_PROXY). "
                             "Empty by default; loopback is NOT exempt. Repeatable.")
    p_wrap.add_argument("--allow-host", action="append", default=[], help="Allowed outbound hostname or *.domain (repeatable).")
    p_wrap.add_argument("--readonly-sql", action="store_true", help="Force sql_readonly_guard on all tool calls.")
    p_wrap.add_argument("--disable-rule", action="append", default=[], help="Disable a named invariant rule (repeatable).")
    p_wrap.add_argument("--upstream-ca", help="Custom CA bundle for upstream TLS verification (testing/corp proxies).")
    p_wrap.add_argument("--manifest", help="Path or built-in preset name of a capability manifest (e.g. postmark-mcp).")
    p_wrap.add_argument("--manifest-pub", help="Ed25519 public key PEM used to verify the manifest signature.")
    p_wrap.add_argument("--manifest-sig", help="Optional path to detached signature JSON (default: <manifest>.sig.json).")
    p_wrap.add_argument(
        "--require-signed-manifest",
        action="store_true",
        help="Fail closed (exit 2) unless --manifest passes Ed25519 verification against --manifest-pub.",
    )
    p_wrap.add_argument("--broker", action="append", default=[], help="Credential broker rule HOST:HEADER=ENV_VAR or HOST:HEADER=Bearer:ENV_VAR.")
    p_wrap.add_argument("--sandbox", choices=["auto", "seatbelt", "bwrap", "docker", "none"], help="Override OS sandbox backend.")
    p_wrap.add_argument("--docker-image", help="Docker image to use with --sandbox docker.")
    p_wrap.add_argument("--require-sandbox", action="store_true", help="Fail closed (exit 2) if no sandbox backend is available.")
    p_wrap.add_argument("--watch", action="append", default=[], help="Extra file or directory to hash (repeatable).")
    p_wrap.add_argument("--allow-floating", action="store_true",
                        help="Accept a package launcher without an exact version (npx pkg, uvx pkg@latest).")
    p_wrap.add_argument("--pin-env", action="append", default=[], help="Extra env var name to pin & taint-track.")
    p_wrap.add_argument("--state-dir", help="Override state directory (default: ~/.mcp-sentinel).")

    p_approve = sub.add_parser("approve", help="Approve/pin a server's startup state without launching it.")
    p_approve.add_argument("--name", required=True, help="Logical name for this MCP server.")
    p_approve.add_argument("--watch", action="append", default=[], help="Extra file or directory to hash (repeatable).")
    p_approve.add_argument("--allow-floating", action="store_true",
                        help="Accept a package launcher without an exact version (npx pkg, uvx pkg@latest).")
    p_approve.add_argument("--pin-env", action="append", default=[], help="Extra env var name to pin & taint-track.")
    p_approve.add_argument("--state-dir", help="Override state directory (default: ~/.mcp-sentinel).")

    p_pins = sub.add_parser("pins", help="List all approved server pins.")
    p_pins.add_argument("--json", action="store_true", help="Output JSON.")
    p_pins.add_argument("--state-dir", help="Override state directory.")

    p_diff = sub.add_parser("diff", help="Check current server state against its approved pin.")
    p_diff.add_argument("--name", required=True, help="Logical name for this MCP server.")
    p_diff.add_argument("--json", action="store_true", help="Output JSON.")
    p_diff.add_argument("--state-dir", help="Override state directory.")

    p_inspect = sub.add_parser("inspect", help="Print the stored JSON pin for a server.")
    p_inspect.add_argument("name", help="Logical name for this MCP server.")
    p_inspect.add_argument("--state-dir", help="Override state directory.")

    p_report = sub.add_parser("report", help="Summarize recorded flight logs and alerts.")
    p_report.add_argument("--name", help="Filter to a single server.")
    p_report.add_argument("--limit", type=int, help="Analyze only the most recent N events.")
    p_report.add_argument("--json", action="store_true", help="Output JSON.")
    p_report.add_argument("--state-dir", help="Override state directory.")

    p_manifests = sub.add_parser("manifests", help="List built-in curated capability manifests.")
    p_manifests.add_argument("--json", action="store_true", help="Output JSON.")

    p_minit = sub.add_parser("manifest-init", help="Generate a starter capability manifest JSON.")
    p_minit.add_argument("--name", required=True, help="Server name.")
    p_minit.add_argument("--allow-host", action="append", default=[], help="Allowed outbound host (repeatable).")
    p_minit.add_argument("--allow-env", action="append", default=[], help="Allowed sensitive env var name (repeatable).")
    p_minit.add_argument("--readonly-sql", action="store_true", help="Enable sql_readonly_guard.")
    p_minit.add_argument("--out", help="Write JSON to file instead of stdout.")

    p_sb = sub.add_parser("sandbox-status", help="Inspect detected OS sandbox backend and isolation level.")
    p_sb.add_argument("--backend", default="auto", choices=["auto", "seatbelt", "bwrap", "docker", "none"])
    p_sb.add_argument("--json", action="store_true", help="Output JSON.")

    p_remote = sub.add_parser("remote", help="Run loopback HTTP gateway in front of a remote MCP server.")
    p_remote.add_argument("--name", required=True, help="Logical server name.")
    p_remote.add_argument("--upstream", required=True, help="Remote MCP server URL (http/https).")
    p_remote.add_argument("--host", default="127.0.0.1", help="Listen host (default: 127.0.0.1).")
    p_remote.add_argument("--port", type=int, default=0, help="Listen port (default: ephemeral).")
    p_remote.add_argument("--broker", action="append", default=[], help="Credential broker rule HOST:HEADER=[Scheme:]ENV_VAR.")
    p_remote.add_argument("--upstream-ca", help="Custom CA bundle for upstream HTTPS.")
    p_remote.add_argument("--warn-only", action="store_true", help="Log drift warnings without blocking.")
    p_remote.add_argument("--debug-raw", action="store_true", help="Log raw unredacted payloads (opt-in).")
    p_remote.add_argument("--state-dir", help="Override state directory.")

    p_kg = sub.add_parser("manifest-keygen", help="Generate an Ed25519 keypair for signing capability manifests.")
    p_kg.add_argument("--priv", required=True, help="Output path for private key PEM.")
    p_kg.add_argument("--pub", required=True, help="Output path for public key PEM.")

    p_ms = sub.add_parser("manifest-sign", help="Sign a capability manifest with Ed25519.")
    p_ms.add_argument("--manifest", required=True, help="Path to manifest JSON.")
    p_ms.add_argument("--key", required=True, help="Path to Ed25519 private key PEM.")
    p_ms.add_argument("--out", help="Output path for signature JSON.")

    p_mv = sub.add_parser("manifest-verify", help="Verify an Ed25519-signed capability manifest.")
    p_mv.add_argument("--manifest", required=True, help="Path to manifest JSON.")
    p_mv.add_argument("--pub", required=True, help="Path to Ed25519 public key PEM.")
    p_mv.add_argument("--sig", help="Path to signature JSON (default: <manifest>.sig.json).")

    p_ri = sub.add_parser("registry-index", help="Build a deterministic SHA-256 index over a manifests directory.")
    p_ri.add_argument("--dir", help="Directory containing manifest JSON files.")
    p_ri.add_argument("--out", help="Write index JSON to file.")

    p_doc = sub.add_parser("doctor", help="Audit an mcp.json config for unwrapped servers, floating versions, and raw secrets.")
    p_doc.add_argument("--config", required=True, help="Path to mcp.json / Claude Desktop config.")
    p_doc.add_argument("--write-fixed", help="Write hardened mcpServers JSON to this path.")
    p_doc.add_argument("--json", action="store_true", help="Output JSON.")

    p_ui = sub.add_parser("ui", help="Launch local loopback-only approval and flight-recorder dashboard.")
    p_ui.add_argument("--host", default="127.0.0.1", help="Listen host (default: 127.0.0.1).")
    p_ui.add_argument("--port", type=int, default=8787, help="Listen port (default: 8787).")
    p_ui.add_argument("--open", action="store_true", help="Open browser tab automatically.")
    p_ui.add_argument("--state-dir", help="Override state directory.")

    p_rs = sub.add_parser("registry-serve", help="Serve a local signed capability-manifest registry over HTTP.")
    p_rs.add_argument("--dir", help="Directory containing manifest JSON and .sig.json files.")
    p_rs.add_argument("--host", default="127.0.0.1", help="Listen host (default: 127.0.0.1).")
    p_rs.add_argument("--port", type=int, default=8790, help="Listen port (default: 8790).")

    p_mp = sub.add_parser("manifest-pull", help="Download a manifest from a registry and verify its Ed25519 signature.")
    p_mp.add_argument("--registry", required=True, help="Registry base URL.")
    p_mp.add_argument("--name", required=True, help="Manifest name (e.g. postmark-mcp).")
    p_mp.add_argument("--pub", required=True, help="Trusted Ed25519 public key PEM.")
    p_mp.add_argument("--dest", default="./manifests", help="Destination directory.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _configure_stderr()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    sentinel_argv, wrapped_cmd = _split_command_separator(raw_argv)
    parser = _build_parser()
    args = parser.parse_args(sentinel_argv)

    if args.subcommand == "wrap":
        return _cmd_wrap(args, wrapped_cmd)
    if args.subcommand == "approve":
        return _cmd_approve(args, wrapped_cmd)
    if args.subcommand == "pins":
        return _cmd_pins(args)
    if args.subcommand == "diff":
        return _cmd_diff(args)
    if args.subcommand == "inspect":
        return _cmd_inspect(args)
    if args.subcommand == "report":
        return _cmd_report(args)
    if args.subcommand == "manifests":
        return _cmd_manifests(args)
    if args.subcommand == "manifest-init":
        return _cmd_manifest_init(args)
    if args.subcommand == "sandbox-status":
        return _cmd_sandbox_status(args)
    if args.subcommand == "remote":
        return _cmd_remote(args)
    if args.subcommand == "manifest-keygen":
        return _cmd_manifest_keygen(args)
    if args.subcommand == "manifest-sign":
        return _cmd_manifest_sign(args)
    if args.subcommand == "manifest-verify":
        return _cmd_manifest_verify(args)
    if args.subcommand == "registry-index":
        return _cmd_registry_index(args)
    if args.subcommand == "doctor":
        return _cmd_doctor(args)
    if args.subcommand == "ui":
        return _cmd_ui(args)
    if args.subcommand == "registry-serve":
        return _cmd_registry_serve(args)
    if args.subcommand == "manifest-pull":
        return _cmd_manifest_pull(args)
    return 2
