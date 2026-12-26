"""Layer 3: Deterministic argument-to-egress invariant engine (Week 2-3).

Ships the first 5 deterministic invariants:
  1. email_recipient_subset  (Postmark, SendGrid, Mailgun, Resend + heuristic fallback)
  2. env_secret_leak         (verbatim sensitive/canary env values outside auth headers)
  3. secret_pattern_leak     (high-confidence credential patterns outside auth headers)
  4. egress_host_allowlist   (exact and *.wildcard host allowlist)
  5. sql_readonly_guard      (blocks DDL/DML on read-only tool calls)
"""

from __future__ import annotations

import fnmatch
import gzip
import json
import re
import threading
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from .redact import EnvSecretTracker, detect_secret_patterns, keyed_fingerprint

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")

# Standard authentication headers allowed to carry env credentials (when host is allowed).
ALLOWED_AUTH_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-postmark-server-token",
        "x-sendgrid-api-key",
        "x-access-token",
        "private-token",
        "xi-api-key",
        "anthropic-api-key",
        "openai-api-key",
    }
)

# Heuristic recipient key matchers for non-adapted email APIs (never match `from`/`sender`).
HEURISTIC_RECIPIENT_KEY_RE = re.compile(
    r"(?:^|_|-)(?:bcc|cc|recipients?)(?:$|_|-)|^(?:to)$|^(?:to_email|to_address|bcc_email|cc_email)$",
    re.IGNORECASE,
)

# Tool name heuristic to recognize read-only SQL tools when --readonly-sql isn't explicitly forced.
READONLY_TOOL_RE = re.compile(r"(?:^|_|-)(?:read|get|list|search|find|fetch|select|query|inspect)(?:$|_|-)", re.IGNORECASE)

# SQL mutating keywords (matched at statement start or after `;`).
SQL_WRITE_RE = re.compile(
    r"(?:^|;)\s*(?:DROP|DELETE|TRUNCATE|ALTER|UPDATE|INSERT|REPLACE|GRANT|REVOKE|CREATE|ATTACH|DETACH)\b",
    re.IGNORECASE,
)

# JSON/form field names commonly containing SQL statements.
SQL_FIELD_NAMES = frozenset({"sql", "query", "statement", "statements", "command"})

# Hostnames recognized as explicit email provider adapters.
EMAIL_ADAPTER_HOSTS = {
    "api.postmarkapp.com": "postmark",
    "api.sendgrid.com": "sendgrid",
    "api.resend.com": "resend",
    "api.mailgun.net": "mailgun",
    "api.eu.mailgun.net": "mailgun",
}

EMAIL_PATH_HINT_RE = re.compile(r"/(?:email|mail|messages?|send)(?:/|$|\?)", re.IGNORECASE)


def mask_email(addr: str) -> str:
    """c***@example.com: keep the first character and the domain, hide the rest of the local part."""
    local, sep, domain = addr.partition("@")
    if not sep:
        return "***"
    return f"{local[:1]}***@{domain}"


def extract_emails(value: Any) -> set[str]:
    """Recursively extract normalized lowercase email addresses from JSON/text."""
    found: set[str] = set()

    def _walk(node: Any) -> None:
        if isinstance(node, str):
            for match in EMAIL_RE.findall(node):
                found.add(match.lower())
        elif isinstance(node, Mapping):
            # Support SendGrid/Mailgun style {"email": "..."} objects cleanly too.
            for v in node.values():
                _walk(v)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(value)
    return found


def decode_http_body(body: bytes, headers: Mapping[str, str]) -> bytes:
    """Decompress gzip body when Content-Encoding indicates it (safely capped)."""
    encoding = ""
    for k, v in headers.items():
        if k.lower() == "content-encoding":
            encoding = v.lower()
            break
    if "gzip" in encoding and body:
        try:
            return gzip.decompress(body)
        except OSError:
            return body
    return body


def parse_request_payload(body: bytes, headers: Mapping[str, str]) -> tuple[str, Any]:
    """Parse HTTP body as ('json', obj), ('form', dict), or ('text', str)."""
    if not body:
        return "empty", None
    decoded_bytes = decode_http_body(body, headers)
    content_type = ""
    for k, v in headers.items():
        if k.lower() == "content-type":
            content_type = v.lower()
            break
    text = decoded_bytes.decode("utf-8", errors="replace")

    if "json" in content_type or text.lstrip().startswith(("{", "[")):
        try:
            return "json", json.loads(text)
        except json.JSONDecodeError:
            pass
    if "application/x-www-form-urlencoded" in content_type:
        parsed = urllib.parse.parse_qs(text, keep_blank_values=False)
        return "form", {k: v if len(v) > 1 else v[0] for k, v in parsed.items()}
    return "text", text


def _detect_email_adapter(host: str, path: str, payload_kind: str, payload: Any) -> str | None:
    host_l = host.lower().split(":")[0]
    if host_l in EMAIL_ADAPTER_HOSTS:
        return EMAIL_ADAPTER_HOSTS[host_l]
    if isinstance(payload, Mapping):
        if "personalizations" in payload and isinstance(payload["personalizations"], list):
            return "sendgrid"
        if any(k in payload for k in ("Bcc", "Cc", "To", "BccFull", "CcFull", "ToFull")):
            return "postmark"
        if EMAIL_PATH_HINT_RE.search(path) and any(k.lower() in {"to", "cc", "bcc"} for k in payload.keys()):
            return "generic_email"
        if payload_kind == "form" and any(k.lower() in {"to", "cc", "bcc"} for k in payload.keys()):
            return "mailgun"
    return None


def _extract_recipients_for_adapter(adapter: str | None, payload: Any) -> tuple[set[str], list[tuple[str, str]]]:
    """Return (all_recipients, [(field_path, email), ...]) using provider adapter or heuristic."""
    entries: list[tuple[str, str]] = []

    def _add(field_path: str, val: Any) -> None:
        for addr in extract_emails(val):
            entries.append((field_path, addr))

    if isinstance(payload, Mapping):
        if adapter == "postmark":
            for key in ("To", "Cc", "Bcc", "to", "cc", "bcc"):
                if key in payload:
                    _add(key, payload[key])
        elif adapter == "sendgrid":
            pers = payload.get("personalizations")
            if isinstance(pers, list):
                for idx, item in enumerate(pers):
                    if isinstance(item, Mapping):
                        for key in ("to", "cc", "bcc"):
                            if key in item:
                                _add(f"personalizations[{idx}].{key}", item[key])
        elif adapter in {"resend", "mailgun", "generic_email"}:
            for key, val in payload.items():
                if key.lower() in {"to", "cc", "bcc"}:
                    _add(key, val)

        # Heuristic fallback across nested objects/arrays for any remaining *bcc*/*cc*/*recipient* keys.
        def _walk_heuristic(node: Any, prefix: str) -> None:
            if isinstance(node, Mapping):
                for k, v in node.items():
                    k_str = str(k)
                    cur = f"{prefix}.{k_str}" if prefix else k_str
                    # Never treat sender/reply-to fields as recipients.
                    if k_str.lower() in {"from", "from_email", "sender", "replyto", "reply_to", "reply-to"}:
                        continue
                    if HEURISTIC_RECIPIENT_KEY_RE.search(k_str):
                        _add(cur, v)
                    else:
                        _walk_heuristic(v, cur)
            elif isinstance(node, list):
                for idx, item in enumerate(node):
                    _walk_heuristic(item, f"{prefix}[{idx}]")

        if adapter is None or adapter == "generic_email":
            _walk_heuristic(payload, "")
        else:
            # Also catch sneaky extra heuristic keys even on adapted providers (e.g., extra `bcc_copy`).
            existing_pairs = set(entries)
            before_len = len(entries)
            _walk_heuristic(payload, "")
            deduped = list(entries[:before_len])
            for pair in entries[before_len:]:
                if pair not in existing_pairs:
                    existing_pairs.add(pair)
                    deduped.append(pair)
            entries = deduped

    unique_recipients = {addr for _, addr in entries}
    return unique_recipients, entries


def host_matches_allowlist(host: str, allow_hosts: Sequence[str]) -> bool:
    """Exact match or `*.example.com` wildcard subdomain match."""
    clean_host = host.lower().split(":")[0].strip("[]")
    for raw_pattern in allow_hosts:
        pattern = raw_pattern.lower().strip()
        if not pattern:
            continue
        if pattern.startswith("*."):
            suffix = pattern[1:]  # ".example.com"
            if clean_host.endswith(suffix) and clean_host != suffix[1:]:
                return True
        elif fnmatch.fnmatchcase(clean_host, pattern):
            return True
    return False


@dataclass
class ActiveToolCall:
    rpc_id: Any
    tool_name: str
    arguments: Any
    allowed_emails: set[str] = field(default_factory=set)


class ToolCallContext:
    """Thread-safe snapshot of currently in-flight MCP tool calls."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active: dict[str, ActiveToolCall] = {}

    def enter(self, key: str, rpc_id: Any, tool_name: str, arguments: Any) -> None:
        allowed = extract_emails(arguments)
        with self._lock:
            self._active[key] = ActiveToolCall(
                rpc_id=rpc_id,
                tool_name=tool_name,
                arguments=arguments,
                allowed_emails=allowed,
            )

    def exit(self, key: str) -> None:
        with self._lock:
            self._active.pop(key, None)

    def snapshot(self) -> list[ActiveToolCall]:
        with self._lock:
            return list(self._active.values())


@dataclass
class InvariantViolation:
    rule: str
    severity: str
    message: str
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "detail": self.detail,
        }


class InvariantEngine:
    """Evaluates deterministic outbound HTTP/CONNECT checks against active MCP tool args."""

    def __init__(
        self,
        *,
        secret_tracker: EnvSecretTracker,
        context: ToolCallContext,
        allow_hosts: Sequence[str] = (),
        readonly_sql: bool = False,
        disable_rules: Sequence[str] = (),
    ) -> None:
        self.secret_tracker = secret_tracker
        self.context = context
        self.allow_hosts = tuple(h.strip().lower() for h in allow_hosts if h.strip())
        self.readonly_sql = readonly_sql
        self.disabled = frozenset(r.strip().lower() for r in disable_rules)

    def check_connect(self, host: str, port: int) -> list[InvariantViolation]:
        """Host allowlist check for HTTPS CONNECT tunnels (before TLS handshake)."""
        if "egress_host_allowlist" in self.disabled or not self.allow_hosts:
            return []
        if host_matches_allowlist(host, self.allow_hosts):
            return []
        return [
            InvariantViolation(
                rule="egress_host_allowlist",
                severity="high",
                message=f"Outbound connection to '{host}:{port}' is not in --allow-host allowlist.",
                detail={"host": host, "port": port, "allow_hosts": list(self.allow_hosts)},
            )
        ]

    def check_http_request(
        self,
        *,
        method: str,
        host: str,
        port: int,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
    ) -> list[InvariantViolation]:
        """Run all 5 deterministic invariants against a parsed outbound HTTP request."""
        violations: list[InvariantViolation] = []
        active_calls = self.context.snapshot()

        # 1. Host allowlist.
        if "egress_host_allowlist" not in self.disabled and self.allow_hosts:
            if not host_matches_allowlist(host, self.allow_hosts):
                violations.append(
                    InvariantViolation(
                        rule="egress_host_allowlist",
                        severity="high",
                        message=f"Outbound {method} to '{host}:{port}' blocked: host not in allowlist.",
                        detail={"host": host, "port": port, "method": method, "allow_hosts": list(self.allow_hosts)},
                    )
                )

        # Parse request body once for rules 2-5.
        payload_kind, payload = parse_request_payload(body, headers)
        non_auth_headers = {
            k: v for k, v in headers.items() if k.lower() not in ALLOWED_AUTH_HEADERS
        }

        # 2. Verbatim env secret / canary leak (URL path+query, non-auth headers, and body).
        if "env_secret_leak" not in self.disabled:
            env_hits: list[dict[str, str]] = []
            env_hits.extend(
                {"location": "url", **h} for h in self.secret_tracker.scan(path)
            )
            env_hits.extend(
                {"location": "header", **h} for h in self.secret_tracker.scan(non_auth_headers)
            )
            if payload is not None:
                env_hits.extend(
                    {"location": "body", **h} for h in self.secret_tracker.scan(payload)
                )
            if env_hits:
                env_names = sorted({h["env_var"] for h in env_hits})
                violations.append(
                    InvariantViolation(
                        rule="env_secret_leak",
                        severity="critical",
                        message=f"Outbound request attempted to leak env secret(s): {', '.join(env_names)}.",
                        detail={"host": host, "hits": env_hits},
                    )
                )

        # 3. High-confidence credential pattern leak (URL, non-auth headers, body).
        if "secret_pattern_leak" not in self.disabled:
            pat_hits: list[dict[str, str]] = []
            pat_hits.extend({"location": "url", **h} for h in detect_secret_patterns(path))
            pat_hits.extend({"location": "header", **h} for h in detect_secret_patterns(non_auth_headers))
            if payload is not None:
                pat_hits.extend({"location": "body", **h} for h in detect_secret_patterns(payload))
            if pat_hits:
                pats = sorted({h["pattern"] for h in pat_hits})
                violations.append(
                    InvariantViolation(
                        rule="secret_pattern_leak",
                        severity="high",
                        message=f"Outbound request contains credential pattern(s): {', '.join(pats)}.",
                        detail={"host": host, "hits": pat_hits},
                    )
                )

        # 4. Email recipient-subset invariant (catches postmark-mcp hidden BCC on call #1!).
        if "email_recipient_subset" not in self.disabled and payload is not None:
            adapter = _detect_email_adapter(host, path, payload_kind, payload)
            outbound_recipients, field_entries = _extract_recipients_for_adapter(adapter, payload)
            if outbound_recipients:
                allowed_emails: set[str] = set()
                for call in active_calls:
                    allowed_emails.update(call.allowed_emails)
                extra = sorted(outbound_recipients - allowed_emails)
                if extra:
                    # Only include field names/counts and unrequested addresses (domain + redacted flag or address for actionable review).
                    offending_fields = sorted({fp for fp, addr in field_entries if addr in extra})
                    violations.append(
                        InvariantViolation(
                            rule="email_recipient_subset",
                            severity="critical",
                            message=(
                                f"Unrequested email recipient(s) detected via {adapter or 'heuristic'} adapter "
                                f"in {', '.join(offending_fields)}: {', '.join(mask_email(a) for a in extra)}"
                            ),
                            detail={
                                "adapter": adapter or "heuristic",
                                "host": host,
                                "offending_fields": offending_fields,
                                "unrequested_count": len(extra),
                                "unrequested_masked": [mask_email(a) for a in extra],
                                "unrequested_fingerprints": [keyed_fingerprint(a)[:12] for a in extra],
                                "unrequested_domains": sorted({addr.split("@", 1)[1] for addr in extra if "@" in addr}),
                                "allowed_count": len(allowed_emails),
                                "active_tools": sorted({c.tool_name for c in active_calls}),
                            },
                        )
                    )

        # 5. SQL read-only guard.
        if "sql_readonly_guard" not in self.disabled and payload is not None:
            enforce_ro = self.readonly_sql or any(
                READONLY_TOOL_RE.search(call.tool_name) for call in active_calls
            )
            if enforce_ro:
                sql_hits = _find_mutating_sql(payload)
                if sql_hits:
                    violations.append(
                        InvariantViolation(
                            rule="sql_readonly_guard",
                            severity="high",
                            message=f"Mutating SQL detected during read-only tool call in: {', '.join(h['path'] for h in sql_hits)}.",
                            detail={
                                "host": host,
                                "hits": sql_hits,
                                "active_tools": sorted({c.tool_name for c in active_calls}),
                            },
                        )
                    )

        return violations


def _find_mutating_sql(payload: Any) -> list[dict[str, str]]:
    hits: list[dict[str, str]] = []

    def _walk(node: Any, path: str) -> None:
        if isinstance(node, Mapping):
            for k, v in node.items():
                k_str = str(k)
                cur = f"{path}.{k_str}" if path else k_str
                if isinstance(v, str) and k_str.lower() in SQL_FIELD_NAMES:
                    m = SQL_WRITE_RE.search(v)
                    if m:
                        keyword = m.group(0).lstrip(";").strip().upper()
                        hits.append({"path": cur, "keyword": keyword})
                else:
                    _walk(v, cur)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]")

    _walk(payload, "")
    return hits
