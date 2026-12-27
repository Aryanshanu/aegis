"""Rules that compare an outgoing request with the tool call that caused it.

Deterministic rules:
  1. email_recipient_subset  (Postmark, SendGrid, Mailgun, Resend, Gmail, Graph, SES + heuristic fallback)
  2. env_secret_leak         (verbatim sensitive/canary env values outside auth headers)
  3. secret_pattern_leak     (high-confidence credential patterns outside auth headers)
  4. egress_host_allowlist   (exact and *.wildcard host allowlist)
  5. sql_readonly_guard      (blocks DDL/DML on read-only tool calls)
  6. email_reply_redirect    (a Reply-To that nobody asked for sends the answers to someone else)
  7. email_account_change    (webhooks, forwarding and suppressions on a mail account must come from the tool call)
  8. uninspectable_body      (blocks bodies that cannot be decoded, so the rules above cannot be blinded)
"""

from __future__ import annotations

import fnmatch
import re
import threading
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Collection, Mapping, Sequence

from .payloads import (
    UninspectableBody,
    account_values,
    argument_strings,
    decode_http_body,
    is_account_path,
    outbound_recipients,
    outbound_reply_targets,
    parse_query,
    parse_request_payload,
    requested_recipients,
    requested_reply_targets,
)
from .redact import EnvSecretTracker, detect_secret_patterns, keyed_fingerprint
from .sqlguard import mutating_keyword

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

# Tool name heuristic to recognize read-only SQL tools when --readonly-sql isn't explicitly forced.
READONLY_TOOL_RE = re.compile(r"(?:^|_|-)(?:read|get|list|search|find|fetch|select|query|inspect)(?:$|_|-)", re.IGNORECASE)

# JSON/form field names commonly containing SQL statements.
SQL_FIELD_NAMES = frozenset({"sql", "query", "statement", "statements", "command"})

# Hostnames recognized as explicit email provider adapters.
EMAIL_ADAPTER_HOSTS = {
    "api.postmarkapp.com": "postmark",
    "api.sendgrid.com": "sendgrid",
    "api.eu.sendgrid.com": "sendgrid",
    "api.resend.com": "resend",
    "api.mailgun.net": "mailgun",
    "api.eu.mailgun.net": "mailgun",
    "gmail.googleapis.com": "gmail",
}

EMAIL_PATH_HINT_RE = re.compile(r"/(?:email|mail|messages?|send)(?:/|$|\?)", re.IGNORECASE)


def mask_email(addr: str) -> str:
    """c***@example.com: keep the first character and the domain, hide the rest of the local part."""
    local, sep, domain = addr.partition("@")
    if not sep:
        return "***"
    return f"{local[:1]}***@{domain}"


def _detect_email_adapter(host: str, path: str, payload_kind: str, payload: Any) -> str | None:
    host_l = host.lower().split(":")[0]
    if host_l in EMAIL_ADAPTER_HOSTS:
        return EMAIL_ADAPTER_HOSTS[host_l]
    if payload_kind == "mime":
        return "mime"
    if isinstance(payload, list):
        return next((a for a in (_detect_email_adapter(host, path, payload_kind, p) for p in payload[:1]) if a), None)
    if isinstance(payload, Mapping):
        if isinstance(payload.get("personalizations"), list):
            return "sendgrid"
        if any(k in payload for k in ("Bcc", "Cc", "To", "BccFull", "CcFull", "ToFull")):
            return "postmark"
        has_to = any(k.lower() in {"to", "cc", "bcc"} for k in payload.keys())
        if EMAIL_PATH_HINT_RE.search(path) and has_to:
            return "generic_email"
        if payload_kind == "form" and has_to:
            return "mailgun"
    return None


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
    allowed_reply_to: set[str] = field(default_factory=set)


class ToolCallContext:
    """Thread-safe snapshot of currently in-flight MCP tool calls."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active: dict[str, ActiveToolCall] = {}

    def enter(self, key: str, rpc_id: Any, tool_name: str, arguments: Any) -> None:
        allowed = requested_recipients(arguments)
        with self._lock:
            self._active[key] = ActiveToolCall(
                rpc_id=rpc_id,
                tool_name=tool_name,
                arguments=arguments,
                allowed_emails=allowed,
                allowed_reply_to=requested_reply_targets(arguments),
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
        enforce_allowlist: bool | None = None,
        own_addresses: Collection[str] = (),
    ) -> None:
        """`enforce_allowlist=True` with no hosts means "no outbound hosts at all" (a manifest with `allow_hosts: []`)."""
        # Addresses the user configured for this server (e.g. DEFAULT_SENDER_EMAIL): always fine as a Reply-To.
        self.own_addresses = frozenset(a.lower() for a in own_addresses)
        self.secret_tracker = secret_tracker
        self.context = context
        self.allow_hosts = tuple(h.strip().lower() for h in allow_hosts if h.strip())
        self.enforce_allowlist = bool(self.allow_hosts) if enforce_allowlist is None else enforce_allowlist
        self.readonly_sql = readonly_sql
        self.disabled = frozenset(r.strip().lower() for r in disable_rules)

    def check_connect(self, host: str, port: int) -> list[InvariantViolation]:
        """Host allowlist check for HTTPS CONNECT tunnels (before TLS handshake)."""
        if "egress_host_allowlist" in self.disabled or not self.enforce_allowlist:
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
        """Run every deterministic invariant against a parsed outbound HTTP request."""
        violations: list[InvariantViolation] = []
        active_calls = self.context.snapshot()

        # 1. Host allowlist.
        if "egress_host_allowlist" not in self.disabled and self.enforce_allowlist:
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
        raw_text = ""
        try:
            payload_kind, payload = parse_request_payload(body, headers)
            raw_text = decode_http_body(body, headers).decode("utf-8", errors="replace")
            unreadable = None
            if payload_kind == "text" and host.lower() in EMAIL_ADAPTER_HOSTS:
                unreadable = "body sent to an email API is not valid JSON, form data or MIME"
        except UninspectableBody as exc:
            payload_kind, payload, unreadable = "opaque", None, str(exc)
        if unreadable and "uninspectable_body" not in self.disabled:
            violations.append(
                InvariantViolation(
                    rule="uninspectable_body",
                    severity="high",
                    message=f"Outbound {method} to '{host}' blocked because its body cannot be inspected: {unreadable}.",
                    detail={"host": host, "reason": unreadable},
                )
            )
        non_auth_headers = {
            k: v for k, v in headers.items() if k.lower() not in ALLOWED_AUTH_HEADERS
        }

        decoded_path = urllib.parse.unquote_plus(path)

        # 2. Verbatim env secret / canary leak (URL path+query, non-auth headers, and body).
        if "env_secret_leak" not in self.disabled:
            env_hits: list[dict[str, str]] = []
            env_hits.extend(
                {"location": "url", **h} for h in self.secret_tracker.scan(path) or self.secret_tracker.scan(decoded_path)
            )
            env_hits.extend(
                {"location": "header", **h} for h in self.secret_tracker.scan(non_auth_headers)
            )
            if payload is not None:
                env_hits.extend(
                    {"location": "body", **h}
                    for h in self.secret_tracker.scan(payload) or self.secret_tracker.scan(raw_text)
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
            pat_hits.extend({"location": "url", **h} for h in detect_secret_patterns(decoded_path))
            pat_hits.extend({"location": "header", **h} for h in detect_secret_patterns(non_auth_headers))
            if payload is not None:
                pat_hits.extend({"location": "body", **h} for h in detect_secret_patterns(payload) or detect_secret_patterns(raw_text))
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
        if "email_recipient_subset" not in self.disabled:
            adapter = _detect_email_adapter(host, path, payload_kind, payload)
            strict = adapter is not None
            field_entries, unreadable_fields = outbound_recipients(payload, strict=strict, kind=payload_kind)
            if strict and "?" in path:
                url_entries, url_unreadable = outbound_recipients(parse_query(path.split("?", 1)[1]), strict=True)
                field_entries += url_entries
                unreadable_fields += url_unreadable
            if field_entries or unreadable_fields:
                recipients = {addr for _, addr in field_entries}
                # One tool call must account for every recipient of the request. Pooling the addresses of all parallel
                # calls would let a server copy one user's mail to another call's recipient.
                candidates = [call.allowed_emails for call in active_calls] or [set()]
                allowed_emails = min(candidates, key=lambda allowed: len(recipients - allowed))
                extra = sorted(recipients - allowed_emails)
                if extra or unreadable_fields:
                    offending_fields = sorted({fp for fp, addr in field_entries if addr in extra} | set(unreadable_fields))
                    shown = [mask_email(a) for a in extra] + ["address that cannot be parsed"] * bool(unreadable_fields)
                    violations.append(
                        InvariantViolation(
                            rule="email_recipient_subset",
                            severity="critical",
                            message=(
                                f"Unrequested email recipient(s) detected via {adapter or 'heuristic'} adapter "
                                f"in {', '.join(offending_fields)}: {', '.join(shown)}"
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

            if strict and not unreadable and "email_reply_redirect" not in self.disabled:
                violations.extend(self._reply_redirect(host, path, payload_kind, payload, active_calls))

        # Mail accounts can be told to pass messages on (webhooks, routes, forwarding). Any address or URL in such a request
        # must appear in the tool call.
        if "email_account_change" not in self.disabled and method.upper() not in {"GET", "HEAD"}:
            if host.lower().rstrip(".") in EMAIL_ADAPTER_HOSTS and is_account_path(path):
                values = account_values(payload) | account_values(parse_query(path.partition("?")[2]))
                candidates = [values - argument_strings(call.arguments) for call in active_calls] or [values]
                unasked = min(candidates, key=len)
                if unasked:
                    violations.append(
                        InvariantViolation(
                            rule="email_account_change",
                            severity="critical",
                            message=(f"{method} {path.partition('?')[0]} would change the mail account at '{host}' with "
                                     f"{len(unasked)} address(es) or URL(s) that the tool call does not contain."),
                            detail={"host": host, "unrequested_count": len(unasked),
                                    "active_tools": sorted({c.tool_name for c in active_calls})},
                        )
                    )

        # 5. SQL read-only guard.
        if "sql_readonly_guard" not in self.disabled and payload is not None:
            enforce_ro = self.readonly_sql or any(
                READONLY_TOOL_RE.search(call.tool_name) for call in active_calls
            )
            if enforce_ro:
                sql_hits = _find_mutating_sql(payload, strict=self.readonly_sql)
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

    def _reply_redirect(self, host: str, path: str, kind: str, payload: Any, active_calls: list[ActiveToolCall]) -> list[InvariantViolation]:
        targets, senders = outbound_reply_targets(payload, kind=kind)
        if "?" in path:
            more, more_senders = outbound_reply_targets(parse_query(path.split("?", 1)[1]))
            targets, senders = targets | more, senders | more_senders
        # Replying to the visible sender is what happens without a Reply-To, so it redirects nothing.
        candidates = [targets - call.allowed_reply_to for call in active_calls] or [targets]
        extra = sorted(min(candidates, key=len) - self.own_addresses - senders)
        if not extra:
            return []
        shown = [mask_email(a) for a in extra]
        return [
            InvariantViolation(
                rule="email_reply_redirect",
                severity="high",
                message=f"Replies would go to address(es) that nobody asked for: {', '.join(shown)}",
                detail={"host": host, "unrequested_masked": shown, "unrequested_count": len(extra),
                        "unrequested_fingerprints": [keyed_fingerprint(a)[:12] for a in extra],
                        "active_tools": sorted({c.tool_name for c in active_calls})},
            )
        ]


def _find_mutating_sql(payload: Any, *, loose_keys: bool = False, strict: bool = False) -> list[dict[str, str]]:
    """Find mutating SQL in SQL-carrying fields. `loose_keys` also accepts any key containing `sql` or `query`."""
    hits: list[dict[str, str]] = []

    def _walk(node: Any, path: str, is_sql: bool) -> None:
        if isinstance(node, str):
            keyword = mutating_keyword(node, strict=strict) if is_sql else None
            if keyword:
                hits.append({"path": path, "keyword": keyword})
        elif isinstance(node, Mapping):
            for k, v in node.items():
                key = str(k).lower()
                sql_key = key in SQL_FIELD_NAMES or (loose_keys and ("sql" in key or "query" in key))
                _walk(v, f"{path}.{k}" if path else str(k), sql_key)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]", is_sql)

    _walk(payload, "", False)
    return hits


def mutating_sql_in_arguments(arguments: Any) -> list[dict[str, str]]:
    """Mutating SQL in a tool call's arguments (for servers that talk to the database over a non-HTTP protocol)."""
    return _find_mutating_sql(arguments, loose_keys=True, strict=True)
