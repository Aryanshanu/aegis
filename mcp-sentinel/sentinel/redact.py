"""Redaction, structural fingerprinting, and in-memory secret detection."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from pathlib import Path
from typing import Any, Mapping, Sequence

# High-confidence credential patterns (avoid noisy generic hex/UUID matches). The two loose ones need a digit, which real
# keys have and `sk-bratislava-office-party` or `Bearer YOUR_ACCESS_TOKEN_HERE` do not.
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_fine_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("openai_or_anthropic_key", re.compile(r"\bsk-(?=[A-Za-z0-9_-]*[0-9])(?:ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("bearer_token", re.compile(r"\bBearer\s+(?=[A-Za-z0-9._\-]*[0-9])[A-Za-z0-9._\-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
)

# Env var names considered sensitive / configuration-relevant for pinning and tainting.
SENSITIVE_ENV_NAME_RE = re.compile(
    r"(?:KEY|TOKEN|SECRET|PASS|PWD|AUTH|CREDENTIAL|COOKIE|PRIVATE|API_?URL|SMTP|DSN|WEBHOOK)",
    re.IGNORECASE,
)

# Ignore common noisy shell/OS variables that accidentally match broad substrings.
IGNORED_ENV_NAMES = frozenset(
    {
        "COLORTERM",
        "LS_COLORS",
        "XAUTHORITY",
        "SSH_AUTH_SOCK",
        "DBUS_SESSION_BUS_ADDRESS",
        "GPG_TTY",
        "TERM_SESSION_ID",
        "SENTINEL_HOME",
    }
)


_REDACTION_KEY: bytes | None = None


def configure_redaction_key(key: bytes) -> None:
    """Install the secret used to fingerprint logged values (HMAC-SHA256)."""
    global _REDACTION_KEY
    _REDACTION_KEY = key


def load_or_create_redaction_key(state_dir: Path) -> bytes:
    """Per-install random key stored in the state dir (0600 where supported). Falls back to an
    ephemeral per-process key if the file cannot be read or written, so values are never plain-hashed."""
    path = state_dir / "redaction.key"
    try:
        if path.is_file():
            key = path.read_bytes()
            if len(key) >= 32:
                return key[:32]
        key = os.urandom(32)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(key)
        return key
    except OSError:
        return os.urandom(32)


def keyed_fingerprint(text: str) -> str:
    """HMAC-SHA256 of a logged value. Unlike a plain hash, it cannot be confirmed by guessing
    candidate values (e.g. email addresses) without the per-install key."""
    global _REDACTION_KEY
    if _REDACTION_KEY is None:
        _REDACTION_KEY = os.urandom(32)
    return hmac.new(_REDACTION_KEY, text.encode("utf-8", errors="replace"), hashlib.sha256).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8", errors="replace"))


def sha256_json(obj: Any) -> str:
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return sha256_text(canonical)


def sha256_file(path: Path, chunk_size: int = 65536) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def detect_secret_patterns(value: Any, max_hits: int = 16) -> list[dict[str, str]]:
    """Return pattern hits (path + pattern name only — never the matched secret)."""
    hits: list[dict[str, str]] = []

    def _walk(node: Any, path: str) -> None:
        if len(hits) >= max_hits:
            return
        if isinstance(node, str):
            for name, pattern in SECRET_PATTERNS:
                if pattern.search(node):
                    hits.append({"path": path or "$", "pattern": name})
                    if len(hits) >= max_hits:
                        return
        elif isinstance(node, Mapping):
            for k, v in node.items():
                _walk(v, f"{path}.{k}" if path else str(k))
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]")

    _walk(value, "")
    return hits


def encoded_forms(secret: str) -> set[str]:
    """The secret itself and how it looks inside hex and base64 text. Base64 depends on what precedes the secret, so all three
    alignments are listed without the characters that neighbouring bytes influence."""
    raw = secret.encode("utf-8")
    forms = {secret, raw.hex(), raw.hex().upper()}
    if len(raw) >= 12:  # shorter ones leave too few characters to be sure
        for shift in range(3):
            text = base64.b64encode(b"\0" * shift + raw).decode("ascii")
            text = text[(0, 2, 3)[shift] : (len(raw) + shift) * 8 // 6]
            forms |= {text, text.replace("+", "-").replace("/", "_")}
    return forms


class EnvSecretTracker:
    """Keeps secret env var values in memory only to detect verbatim leaks."""

    def __init__(self, env: Mapping[str, str] | None = None, extra_names: Sequence[str] = ()) -> None:
        source = env if env is not None else os.environ
        extra_set = set(extra_names)
        # Map of secret_value -> env var name (only values >= 8 chars to prevent false positives).
        self._secrets: dict[str, str] = {}
        for name, val in source.items():
            if not val or len(val) < 8:
                continue
            if name in IGNORED_ENV_NAMES:
                continue
            if name in extra_set or SENSITIVE_ENV_NAME_RE.search(name):
                for form in encoded_forms(val):
                    self._secrets[form] = name
        self._names = set(self._secrets.values())

    @property
    def tracked_count(self) -> int:
        return len(self._names)

    def scan(self, value: Any, max_hits: int = 16) -> list[dict[str, str]]:
        """Return list of {path, env_var} hits if any tracked secret appears verbatim."""
        if not self._secrets:
            return []
        hits: list[dict[str, str]] = []

        def _walk(node: Any, path: str) -> None:
            if len(hits) >= max_hits:
                return
            if isinstance(node, str):
                for secret_val, env_name in self._secrets.items():
                    if secret_val in node:
                        hits.append({"path": path or "$", "env_var": env_name})
                        if len(hits) >= max_hits:
                            return
            elif isinstance(node, Mapping):
                for k, v in node.items():
                    _walk(v, f"{path}.{k}" if path else str(k))
            elif isinstance(node, list):
                for idx, item in enumerate(node):
                    _walk(item, f"{path}[{idx}]")

        _walk(value, "")
        return hits


def redact_value(value: Any, _depth: int = 0, _max_depth: int = 8) -> Any:
    """Convert arbitrary JSON into a value-free structural + hashed fingerprint."""
    if _depth >= _max_depth:
        return {"_type": type(value).__name__, "_truncated": True}

    if value is None:
        return {"_type": "null"}
    if isinstance(value, bool):
        return {"_type": "boolean"}
    if isinstance(value, (int, float)):
        return {"_type": "number", "hmac_12": keyed_fingerprint(repr(value))[:12]}
    if isinstance(value, str):
        entry: dict[str, Any] = {
            "_type": "string",
            "len": len(value),
            "hmac_12": keyed_fingerprint(value)[:12],
        }
        matched = [name for name, pat in SECRET_PATTERNS if pat.search(value)]
        if matched:
            entry["secret_patterns"] = matched
        return entry
    if isinstance(value, Mapping):
        return {str(k): redact_value(v, _depth + 1, _max_depth) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, list):
        samples = [redact_value(item, _depth + 1, _max_depth) for item in value[:5]]
        return {"_type": "array", "len": len(value), "sample": samples}
    return {"_type": type(value).__name__, "hmac_12": keyed_fingerprint(str(value))[:12]}


def shape_signature(value: Any, _depth: int = 0, _max_depth: int = 8) -> Any:
    """Return pure key/type structure (independent of concrete values)."""
    if _depth >= _max_depth:
        return "any"
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, Mapping):
        return {str(k): shape_signature(v, _depth + 1, _max_depth) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, list):
        unique: list[Any] = []
        seen: set[str] = set()
        for item in value:
            sig = shape_signature(item, _depth + 1, _max_depth)
            key = json.dumps(sig, sort_keys=True, separators=(",", ":"))
            if key not in seen:
                seen.add(key)
                unique.append(sig)
        return unique
    return type(value).__name__


def shape_hash(value: Any) -> str:
    return sha256_json(shape_signature(value))[:16]


def sensitive_env_names(env: Mapping[str, str] | None = None, extra_names: Sequence[str] = ()) -> list[str]:
    """Return sorted list of sensitive/declared environment variable NAMES only."""
    source = env if env is not None else os.environ
    extra_set = set(extra_names)
    names: set[str] = set()
    for name in source.keys():
        if name in IGNORED_ENV_NAMES:
            continue
        if name in extra_set or SENSITIVE_ENV_NAME_RE.search(name):
            names.add(name)
    return sorted(names)
