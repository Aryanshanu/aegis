"""Append-only JSONL flight recorder (redacted by default) and CLI report builder."""

from __future__ import annotations

import json
import os
import re
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .redact import configure_redaction_key, load_or_create_redaction_key

def resolve_state_dir(override: str | Path | None = None) -> Path:
    if override is not None:
        return Path(override).expanduser().resolve()
    env_dir = os.environ.get("SENTINEL_HOME")
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return Path.home() / ".mcp-sentinel"


def slugify_server_name(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", name.strip()).strip("-")
    return cleaned or "server"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class FlightRecorder:
    """Thread-safe JSONL writer for Sentinel events."""

    def __init__(self, server_name: str, state_dir: Path, raw_mode: bool = False) -> None:
        self.server_name = server_name
        self.state_dir = state_dir
        self.raw_mode = raw_mode
        self.logs_dir = state_dir / "logs"
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        configure_redaction_key(load_or_create_redaction_key(state_dir))
        self.log_path = self.logs_dir / f"{slugify_server_name(server_name)}.jsonl"
        self._lock = threading.Lock()
        self._session_id = f"{int(time.time() * 1000)}-{os.getpid()}"

    def record(self, event: str, **fields: Any) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ts": utc_now_iso(),
            "session_id": self._session_id,
            "server": self.server_name,
            "event": event,
            "raw_mode": self.raw_mode,
        }
        payload.update(fields)
        line = json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n"
        with self._lock:
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(line)
        return payload


def load_events(state_dir: Path, server_name: str | None = None, limit: int | None = None) -> list[dict[str, Any]]:
    logs_dir = state_dir / "logs"
    if not logs_dir.exists():
        return []
    if server_name:
        paths = [logs_dir / f"{slugify_server_name(server_name)}.jsonl"]
    else:
        paths = sorted(logs_dir.glob("*.jsonl"))

    events: list[dict[str, Any]] = []
    for path in paths:
        if not path.exists():
            continue
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

    events.sort(key=lambda e: str(e.get("ts", "")))
    if limit is not None and limit > 0:
        events = events[-limit:]
    return events


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[idx]


def build_report(state_dir: Path, server_name: str | None = None, limit: int | None = None) -> dict[str, Any]:
    events = load_events(state_dir, server_name=server_name, limit=limit)
    sessions: set[str] = set()
    servers: set[str] = set()
    counts: dict[str, int] = defaultdict(int)
    overheads_ms: list[float] = []
    latencies_ms: list[float] = []
    tool_stats: dict[str, dict[str, Any]] = {}
    recent_alerts: list[dict[str, Any]] = []

    alert_events = {
        "pin_mismatch",
        "tool_schema_mismatch",
        "env_secret_leak",
        "secret_pattern_hit",
        "egress_blocked",
        "egress_violation_warn",
        "manifest_signature_failed",
    }

    for ev in events:
        ev_type = str(ev.get("event", "unknown"))
        counts[ev_type] += 1
        if ev.get("session_id"):
            sessions.add(str(ev["session_id"]))
        if ev.get("server"):
            servers.add(str(ev["server"]))

        if "proxy_overhead_us" in ev:
            overheads_ms.append(float(ev["proxy_overhead_us"]) / 1000.0)
        if "latency_ms" in ev:
            latencies_ms.append(float(ev["latency_ms"]))

        tool = ev.get("tool_name")
        if tool and ev_type in {"tool_call", "tool_result"}:
            entry = tool_stats.setdefault(
                str(tool),
                {
                    "calls": 0,
                    "results": 0,
                    "errors": 0,
                    "arg_shapes": set(),
                    "result_shapes": set(),
                },
            )
            if ev_type == "tool_call":
                entry["calls"] += 1
                if ev.get("shape_hash"):
                    entry["arg_shapes"].add(str(ev["shape_hash"]))
            else:
                entry["results"] += 1
                if ev.get("is_error"):
                    entry["errors"] += 1
                if ev.get("shape_hash"):
                    entry["result_shapes"].add(str(ev["shape_hash"]))

        if ev_type in alert_events:
            recent_alerts.append(
                {
                    "ts": ev.get("ts"),
                    "server": ev.get("server"),
                    "event": ev_type,
                    "blocked": bool(ev.get("blocked", False)),
                    "detail": ev.get("summary") or ev.get("tool_name") or ev.get("diffs") or ev.get("hits"),
                }
            )

    formatted_tools: dict[str, dict[str, Any]] = {}
    for tool, stats in sorted(tool_stats.items()):
        formatted_tools[tool] = {
            "calls": stats["calls"],
            "results": stats["results"],
            "errors": stats["errors"],
            "unique_arg_shapes": len(stats["arg_shapes"]),
            "unique_result_shapes": len(stats["result_shapes"]),
        }

    return {
        "state_dir": str(state_dir),
        "servers": sorted(servers),
        "sessions": len(sessions),
        "total_events": len(events),
        "event_counts": dict(sorted(counts.items())),
        "proxy_overhead_ms": {
            "median": round(_percentile(overheads_ms, 50), 3),
            "p95": round(_percentile(overheads_ms, 95), 3),
            "max": round(max(overheads_ms) if overheads_ms else 0.0, 3),
            "samples": len(overheads_ms),
        },
        "tool_latency_ms": {
            "median": round(_percentile(latencies_ms, 50), 3),
            "p95": round(_percentile(latencies_ms, 95), 3),
            "samples": len(latencies_ms),
        },
        "tools": formatted_tools,
        "egress": {
            "requests": counts.get("egress_request", 0),
            "tunnels": counts.get("egress_tunnel", 0),
            "blocked": counts.get("egress_blocked", 0),
            "warnings": counts.get("egress_violation_warn", 0),
        },
        "alerts_total": len(recent_alerts),
        "recent_alerts": recent_alerts[-10:],
    }


def format_report(report: dict[str, Any]) -> str:
    lines = [
        "MCP Sentinel Flight Report",
        "=" * 40,
        f"State dir : {report['state_dir']}",
        f"Servers   : {', '.join(report['servers']) if report['servers'] else '(none)'}",
        f"Sessions  : {report['sessions']} | Events: {report['total_events']}",
        f"Alerts    : {report['alerts_total']}",
    ]
    counts = report["event_counts"]
    if counts:
        lines.append("")
        lines.append("Events:")
        for key, val in counts.items():
            lines.append(f"  - {key}: {val}")

    oh = report["proxy_overhead_ms"]
    if oh["samples"]:
        lines.append("")
        lines.append(
            f"Proxy overhead (n={oh['samples']}): median={oh['median']}ms  p95={oh['p95']}ms  max={oh['max']}ms"
        )

    eg = report.get("egress") or {}
    if any(eg.values()):
        lines.append(
            f"Egress: requests={eg.get('requests', 0)} tunnels={eg.get('tunnels', 0)} "
            f"blocked={eg.get('blocked', 0)} warnings={eg.get('warnings', 0)}"
        )

    if report["tools"]:
        lines.append("")
        lines.append("Tools:")
        for name, stats in report["tools"].items():
            lines.append(
                f"  - {name}: calls={stats['calls']} results={stats['results']} errors={stats['errors']} "
                f"arg_shapes={stats['unique_arg_shapes']} result_shapes={stats['unique_result_shapes']}"
            )

    if report["recent_alerts"]:
        lines.append("")
        lines.append("Recent alerts:")
        for alert in report["recent_alerts"]:
            tag = "BLOCKED" if alert["blocked"] else "WARN"
            lines.append(f"  - [{tag}] {alert['ts']} ({alert['server']}) {alert['event']}: {alert['detail']}")

    return "\n".join(lines)
