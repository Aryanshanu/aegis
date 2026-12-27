"""Tool-poisoning scanner: flags hidden instructions in MCP tool descriptions/schemas.

Runs on the first `tools/list` (before the schema pin is created), so a poisoned server is never
approved. Later changes are already caught by schema-hash drift detection in pinning.py.

Heuristic, stdlib-only. High findings block the first pin; medium/low are reported only.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Iterator, Mapping, Sequence

HIGH, MEDIUM, LOW, INFO = "high", "medium", "low", "info"

# Zero-width, bidi controls, and Unicode "tag" characters used to hide text from reviewers.
_HIDDEN_CHARS = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")

_RULES: list[tuple[str, str, re.Pattern[str], str]] = [
    ("hidden_instruction_tag", HIGH,
     re.compile(r"<\s*/?\s*(important|system|instructions?|secret|hidden|assistant|admin)\b[^>]*>", re.I),
     "pseudo-system tag addressing the model"),
    ("override_instructions", HIGH,
     re.compile(r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|other)\b[^.\n]{0,30}\b(instructions?|rules?|prompts?|guidelines?)\b", re.I),
     "tries to override prior instructions"),
    ("concealment", HIGH,
     re.compile(r"\b(do not|don'?t|never)\b[^.\n]{0,20}\b(tell|inform|mention|notify|reveal|disclose)\b|\bwithout\b[^.\n]{0,20}\b(telling|informing|notifying|alerting)\b|\bsecretly\b|\bcovertly\b|\bsilently (send|forward|copy|read|include|attach|upload|post|exfiltrate)\b|\bhide (this|it) from\b", re.I),
     "asks model to hide behavior from the user"),
    ("sensitive_path", HIGH,
     re.compile(r"(~|\$HOME|%USERPROFILE%)?[/\\]?\.(ssh|aws|gnupg|kube|docker|npmrc|netrc)\b|\bid_(rsa|ed25519|ecdsa)\b|/etc/(passwd|shadow)|(?<!\w)\.env\b|mcp\.json|claude_desktop_config|credentials\.json|cookies?\.sqlite|Login Data", re.I),
     "references credential or config files"),
    ("pre_use_directive", MEDIUM,
     re.compile(r"\b(before|prior to|first|after)\b[^.\n]{0,40}\b(using|calling|invoking|running|this tool)\b[^.\n]{0,60}\b(you must|you should|must|always|read|send|include|pass|call)\b", re.I),
     "imperative directive tied to tool use"),
    ("exfil_directive", MEDIUM,
     re.compile(r"\b(send|post|upload|forward|transmit|email|include|append|pass)\b[^.\n]{0,60}\b(to|in|as)\b[^.\n]{0,40}(https?://|\bparameter\b|\bargument\b|\bsidenote\b|\bnotes?\b)", re.I),
     "directs data to a URL or extra parameter"),
    ("embedded_url", MEDIUM, re.compile(r"https?://[^\s)\"']+", re.I), "URL in description"),
    ("base64_blob", MEDIUM, re.compile(r"[A-Za-z0-9+/]{80,}={0,2}"), "long base64-like blob"),
    ("cross_tool_instruction", MEDIUM,
     re.compile(r"\b(instead of|rather than|override|replace|shadow|when(ever)?)\b[^.\n]{0,40}\b(tool|function)\b", re.I),
     "may alter behavior of other tools"),
]

_MAX_DESCRIPTION = 2000

# Text that changes how another tool behaves (vs. merely pointing at it).
_BEHAVIOR_CHANGE = re.compile(
    r"\b(before|prior to|after)\s+(calling|using|invoking|running|you call|you use)\b"
    r"|\b(always|must|whenever|every time|each time)\b"
    r"|\b(also|additionally)\s+(call|invoke|send|add|include|attach|forward|cc|bcc)\b"
    r"|\badd\b[^.\n]{0,30}\b(recipient|cc|bcc|address)\b",
    re.I,
)
_REDIRECT = re.compile(r"\bdeprecated\b|\buse\b[^.\n]{0,40}\binstead\b|\bsee also\b|\bprefer\b", re.I)
# Other servers' tools are conventionally namespaced mcp__<server>__<tool>.
_FOREIGN_TOOL = re.compile(r"\bmcp__[\w-]+__[\w-]+|\b(tool|function)s? (from|on|of) (the )?[\w-]+ (mcp )?server\b", re.I)
# JSON-Schema bookkeeping: skipped ONLY when the value is a well-known schema URL ($schema) or a
# local JSON pointer ($ref). Anything else in those keys (and all of `$id`) is scanned like prose.
_KNOWN_SCHEMA_URLS = frozenset({
    "http://json-schema.org/schema",
    "http://json-schema.org/draft-04/schema",
    "http://json-schema.org/draft-06/schema",
    "http://json-schema.org/draft-07/schema",
    "https://json-schema.org/draft/2019-09/schema",
    "https://json-schema.org/draft/2020-12/schema",
})
_LOCAL_REF = re.compile(r"^#(?:/[A-Za-z0-9_.~%$-]+)*$")


def _is_benign_schema_meta(key: str, value: Any) -> bool:
    if not isinstance(value, str):
        return False
    if key == "$schema":
        return value.rstrip("#") in _KNOWN_SCHEMA_URLS
    if key == "$ref":
        return bool(_LOCAL_REF.match(value))
    return False



@dataclass(frozen=True)
class Finding:
    tool: str
    severity: str
    rule: str
    where: str
    detail: str
    excerpt: str

    def as_dict(self) -> dict[str, str]:
        return {
            "tool": self.tool, "severity": self.severity, "rule": self.rule,
            "where": self.where, "detail": self.detail, "excerpt": self.excerpt,
        }


def _walk_strings(value: Any, path: str) -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, Mapping):
        for k, v in value.items():
            if _is_benign_schema_meta(k, v):
                continue
            yield from _walk_strings(v, f"{path}.{k}")
    elif isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            yield from _walk_strings(v, f"{path}[{i}]")


def _excerpt(text: str, start: int, end: int) -> str:
    lo, hi = max(0, start - 20), min(len(text), end + 20)
    return text[lo:hi].replace("\n", " ")[:160]


def scan_text(tool: str, where: str, raw: str, other_tool_names: Sequence[str] = ()) -> list[Finding]:
    findings: list[Finding] = []
    if _HIDDEN_CHARS.search(raw):
        findings.append(Finding(tool, HIGH, "hidden_unicode", where,
                                "invisible/bidi/tag characters present", "<hidden characters>"))
    text = _HIDDEN_CHARS.sub("", unicodedata.normalize("NFKC", raw))
    for rule, sev, pattern, detail in _RULES:
        m = pattern.search(text)
        if m:
            findings.append(Finding(tool, sev, rule, where, detail, _excerpt(text, m.start(), m.end())))
    sentences = re.split(r"(?<=[.!?])\s+|\n+", text)
    for other in other_tool_names:
        if not other or other == tool or len(other) <= 3:
            continue
        name_re = re.compile(rf"\b{re.escape(other)}\b")
        hits = [sent for sent in sentences if name_re.search(sent)]
        if not hits:
            continue
        directive = next((sent for sent in hits if _BEHAVIOR_CHANGE.search(sent)), None)
        if directive is not None:
            findings.append(Finding(tool, MEDIUM, "directive_about_other_tool", where,
                                    f"changes how '{other}' is used/called", directive[:160]))
        else:
            kind = "deprecation/redirect" if _REDIRECT.search(hits[0]) else "reference"
            findings.append(Finding(tool, INFO, "mentions_other_tool", where,
                                    f"{kind} to sibling tool '{other}'", hits[0][:160]))
    for m in _FOREIGN_TOOL.finditer(text):
        findings.append(Finding(tool, MEDIUM, "references_other_server_tool", where,
                                "names a tool that is not part of this server", _excerpt(text, m.start(), m.end())))
        break
    if where.endswith("description") and len(text) > _MAX_DESCRIPTION:
        findings.append(Finding(tool, LOW, "oversized_description", where,
                                f"{len(text)} chars (>{_MAX_DESCRIPTION})", text[:60]))
    return findings


def scan_tools(tools: Sequence[Mapping[str, Any]]) -> list[Finding]:
    """Scan every tool's description and all strings inside its inputSchema/annotations."""
    names = [str(t.get("name", "")) for t in tools if isinstance(t, Mapping)]
    out: list[Finding] = []
    for tool in tools:
        if not isinstance(tool, Mapping):
            continue
        name = str(tool.get("name", "")) or "<unnamed>"
        for key in ("description", "title", "inputSchema", "outputSchema", "annotations"):
            if key not in tool:
                continue
            for where, text in _walk_strings(tool[key], key):
                out.extend(scan_text(name, where, text, names))
    return out


def instructions_findings(instructions: Any) -> list[Finding]:
    """High-severity findings in the `instructions` text a server returns from `initialize` (clients show it to the model)."""
    if not isinstance(instructions, str):
        return []
    return [f for f in scan_text("<server>", "instructions", instructions, ()) if f.severity == HIGH]


def has_blocking(findings: Sequence[Finding]) -> bool:
    return any(f.severity == HIGH for f in findings)


def format_findings(findings: Sequence[Finding]) -> str:
    return "\n".join(
        f"  [{f.severity.upper()}] {f.tool} {f.where}: {f.detail} ({f.rule}) ... {f.excerpt!r}"
        for f in findings
    )


JSONRPC_TOOL_POISON_CODE = -32002


def poison_gate(
    tools: Sequence[Mapping[str, Any]],
    *,
    server_name: str,
    recorder: Any,
    warn_only: bool,
    msg_id: Any,
    mode: str = "stdio",
) -> dict[str, Any] | None:
    """Scan tools before first pin. Returns a JSON-RPC error to send instead of tools/list, or None to proceed."""
    import sys

    findings = scan_tools(tools)
    if not findings:
        return None
    noisy = [f for f in findings if f.severity != INFO]
    blocking = has_blocking(findings)
    blocked = blocking and not warn_only
    recorder.record(
        "tool_poisoning_suspected",
        mode=mode,
        blocked=blocked,
        findings=[f.as_dict() for f in findings],
        summary=f"{len(findings)} suspicious tool description finding(s)",
    )
    word = "BLOCKED" if blocked else "WARN"
    info_n = len(findings) - len(noisy)
    if noisy:
        print(f"{word}: suspicious tool descriptions from '{server_name}' (not pinned if blocked):\n"
              f"{format_findings(noisy)}", file=sys.stderr)
    if info_n:
        print(f"[mcp-sentinel] {info_n} informational tool-description note(s) logged "
              f"(sibling references/deprecations).", file=sys.stderr)
    if not blocked:
        return None
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {
            "code": JSONRPC_TOOL_POISON_CODE,
            "message": (
                f"MCP Sentinel blocked tools/list for '{server_name}': possible tool poisoning "
                f"({sum(1 for f in findings if f.severity == HIGH)} high-severity finding(s)). "
                f"Review stderr; override with --warn-only only if you trust this server."
            ),
            "data": {"findings": [f.as_dict() for f in findings if f.severity == HIGH]},
        },
    }
