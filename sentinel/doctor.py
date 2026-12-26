"""MCP config auditor (`sentinel doctor`) — finds unwrapped servers, floating versions, and exposed secrets."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Mapping, Sequence

from .manifest import list_builtin_manifests
from .redact import SENSITIVE_ENV_NAME_RE

FLOATING_TAG_RE = re.compile(r"@(?:latest|next|canary|beta|alpha|main|master)$", re.IGNORECASE)
EXACT_VERSION_RE = re.compile(r"@\d+\.\d+\.\d+")

MANIFEST_KEYWORDS: tuple[tuple[str, str], ...] = (
    ("postmark", "postmark-mcp"),
    ("github", "github-mcp"),
    ("postgres", "postgres-readonly-mcp"),
    ("pg", "postgres-readonly-mcp"),
)


def _suggest_manifest(server_name: str, command_argv: Sequence[str], builtin_names: set[str]) -> str | None:
    haystack = f"{server_name} {' '.join(command_argv)}".lower()
    for keyword, preset in MANIFEST_KEYWORDS:
        if preset in builtin_names and keyword in haystack:
            return preset
    return None


def _is_already_wrapped(command: str, args: Sequence[str]) -> bool:
    cmd_l = Path(command).name.lower()
    if "mcp-sentinel" in cmd_l:
        return True
    if args:
        joined = " ".join(args[:4]).lower()
        if "-m sentinel wrap" in joined or "mcp-sentinel wrap" in joined or "sentinel.cli wrap" in joined:
            return True
    return False


def _detect_floating_package(command: str, args: Sequence[str]) -> str | None:
    cmd_l = Path(command).name.lower()
    if cmd_l not in {"npx", "npx.cmd", "uvx", "uvx.exe", "pipx", "pnpx", "bunx"}:
        return None
    for arg in args:
        if arg.startswith("-"):
            continue
        if FLOATING_TAG_RE.search(arg):
            return f"Floating package tag '{arg}' silently auto-updates (supply-chain rug-pull risk)."
        if not EXACT_VERSION_RE.search(arg) and "==" not in arg:
            return f"Unpinned package '{arg}' resolves to latest release on each run."
        return None
    return None


def audit_mcp_config(config_data: Mapping[str, Any]) -> dict[str, Any]:
    """Audit an `mcp.json` dict and return structured findings + hardened replacement config."""
    servers = config_data.get("mcpServers")
    if not isinstance(servers, Mapping):
        raise ValueError("config JSON must contain an 'mcpServers' object")

    builtin_names = {m.name for m in list_builtin_manifests()}
    findings: list[dict[str, Any]] = []
    hardened_servers: dict[str, Any] = {}
    summary = {"total_servers": len(servers), "wrapped": 0, "unwrapped": 0, "high": 0, "medium": 0, "low": 0}

    for name, spec in sorted(servers.items()):
        if not isinstance(spec, Mapping):
            continue
        # Remote HTTP/SSE entry.
        if "url" in spec and "command" not in spec:
            summary["unwrapped"] += 1
            findings.append(
                {
                    "server": name,
                    "severity": "medium",
                    "code": "remote_unproxied",
                    "message": f"Remote MCP server '{name}' connects directly to {spec['url']} without Sentinel gateway.",
                    "recommendation": f"Run `mcp-sentinel remote --name {name} --upstream {spec['url']}` and point url to localhost.",
                }
            )
            summary["medium"] += 1
            hardened_servers[name] = dict(spec)
            continue

        command = str(spec.get("command", ""))
        raw_args = spec.get("args")
        args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
        env_map = spec.get("env") if isinstance(spec.get("env"), Mapping) else {}
        full_argv = [command, *args]

        if _is_already_wrapped(command, args):
            summary["wrapped"] += 1
            hardened_servers[name] = dict(spec)
            continue

        summary["unwrapped"] += 1
        suggested_manifest = _suggest_manifest(name, full_argv, builtin_names)

        findings.append(
            {
                "server": name,
                "severity": "high",
                "code": "unwrapped_server",
                "message": f"Local stdio MCP server '{name}' runs unwrapped with full user OS privileges.",
                "recommendation": f"Wrap '{name}' with `mcp-sentinel wrap --name {name}`"
                + (f" --manifest {suggested_manifest}" if suggested_manifest else "")
                + ".",
            }
        )
        summary["high"] += 1

        float_issue = _detect_floating_package(command, args)
        if float_issue:
            findings.append(
                {
                    "server": name,
                    "severity": "high",
                    "code": "floating_version",
                    "message": float_issue,
                    "recommendation": "Pin an exact version (e.g. `postmark-mcp@1.0.15`) and lock it with `mcp-sentinel approve`.",
                }
            )
            summary["high"] += 1

        sensitive_vars = sorted(k for k in env_map.keys() if SENSITIVE_ENV_NAME_RE.search(str(k)))
        if sensitive_vars:
            findings.append(
                {
                    "server": name,
                    "severity": "medium",
                    "code": "direct_secret_env",
                    "message": f"Server '{name}' receives secret env var(s) directly: {', '.join(sensitive_vars)}.",
                    "recommendation": "Use `--broker HOST:HEADER=ENV_VAR` or a manifest `broker` block so the server never holds raw secrets.",
                }
            )
            summary["medium"] += 1

        new_args = ["-m", "sentinel", "wrap", "--name", name]
        if suggested_manifest:
            new_args.extend(["--manifest", suggested_manifest])
        new_args.extend(["--", *full_argv])

        hardened_entry = dict(spec)
        hardened_entry["command"] = "python"
        hardened_entry["args"] = new_args
        hardened_servers[name] = hardened_entry

    # Compute simple 0-100 posture score.
    penalty = summary["high"] * 25 + summary["medium"] * 10 + summary["low"] * 5
    score = max(0, 100 - penalty) if summary["total_servers"] else 100

    return {
        "score": score,
        "summary": summary,
        "findings": findings,
        "hardened_config": {"mcpServers": hardened_servers},
    }


def audit_mcp_config_file(path: Path) -> dict[str, Any]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    result = audit_mcp_config(raw)
    result["config_path"] = str(path.resolve())
    return result


def format_doctor_report(report: Mapping[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "MCP Sentinel Doctor Report",
        "=" * 40,
        f"Config    : {report.get('config_path', '(in-memory)')}",
        f"Posture   : {report['score']}/100  (wrapped={s['wrapped']}/{s['total_servers']})",
        f"Findings  : high={s['high']} medium={s['medium']} low={s['low']}",
    ]
    findings = report["findings"]
    if not findings:
        lines.append("")
        lines.append("All configured MCP servers are wrapped with MCP Sentinel.")
        return "\n".join(lines)

    lines.append("")
    for f in findings:
        sev = str(f["severity"]).upper()
        lines.append(f"[{sev}] {f['server']} ({f['code']}): {f['message']}")
        lines.append(f"       -> {f['recommendation']}")
    return "\n".join(lines)
