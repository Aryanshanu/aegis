"""Phase 2A: Credential Brokering — MCP servers never see real API keys or OAuth tokens.

At launch, Sentinel captures real secret values in memory, replaces each configured
env var with an opaque per-session placeholder (`__SENTINEL_BROKER_<hex>__`), and
injects the real secret ONLY inside the egress proxy when:
  1. All Layer 3 invariants pass, AND
  2. The destination host matches the rule's allowlisted host pattern, AND
  3. The placeholder appears in the designated auth header.

If a compromised server tries to send the placeholder to any other host, or inside
a request body / URL query / non-auth header, Sentinel blocks it (`403 Forbidden`)
before a single byte leaves the machine.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .invariants import InvariantViolation, host_matches_allowlist

PLACEHOLDER_PREFIX = "__SENTINEL_BROKER_"
PLACEHOLDER_SUFFIX = "__"


@dataclass(frozen=True)
class BrokerRule:
    """Maps an env var secret to the single host pattern & auth header allowed to receive it."""

    env_var: str
    host_pattern: str
    header_name: str
    scheme_prefix: str = ""  # e.g. "Bearer " when substituting Authorization header

    def to_dict(self) -> dict[str, str]:
        return {
            "env_var": self.env_var,
            "host_pattern": self.host_pattern,
            "header_name": self.header_name,
            "scheme_prefix": self.scheme_prefix,
        }


def parse_broker_spec(spec: str) -> BrokerRule:
    """Parse CLI flag syntax: `HOST:HEADER=ENV_VAR` or `HOST:HEADER=Bearer:ENV_VAR`."""
    if "=" not in spec or ":" not in spec.split("=", 1)[0]:
        raise ValueError(
            f"invalid --broker spec {spec!r}; expected HOST:HEADER=ENV_VAR (e.g. api.postmarkapp.com:X-Postmark-Server-Token=POSTMARK_API_TOKEN)"
        )
    left, right = spec.split("=", 1)
    host_pattern, header_name = left.rsplit(":", 1)
    scheme_prefix = ""
    if ":" in right:
        scheme, env_var = right.split(":", 1)
        scheme_prefix = f"{scheme.strip()} "
    else:
        env_var = right
    host_pattern = host_pattern.strip().lower()
    header_name = header_name.strip()
    env_var = env_var.strip()
    if not host_pattern or not header_name or not env_var:
        raise ValueError(f"invalid --broker spec {spec!r}: empty host, header, or env var")
    return BrokerRule(
        env_var=env_var,
        host_pattern=host_pattern,
        header_name=header_name,
        scheme_prefix=scheme_prefix,
    )


@dataclass
class _ActiveBinding:
    rule: BrokerRule
    placeholder: str
    real_secret: str


class CredentialBroker:
    """Holds real credentials in memory and issues opaque placeholders to child processes."""

    def __init__(self, rules: Sequence[BrokerRule] = (), env: Mapping[str, str] | None = None) -> None:
        self._bindings: dict[str, _ActiveBinding] = {}  # placeholder -> binding
        self._env_to_placeholder: dict[str, str] = {}
        self.rules = list(rules)
        if env is not None:
            self.bind_from_env(env)

    def bind_from_env(self, env: Mapping[str, str]) -> list[str]:
        """Bind every rule whose env var is present; return list of brokered env var names."""
        bound: list[str] = []
        for rule in self.rules:
            real_val = env.get(rule.env_var)
            if not real_val:
                continue
            placeholder = self._env_to_placeholder.get(rule.env_var)
            if placeholder is None:
                placeholder = f"{PLACEHOLDER_PREFIX}{secrets.token_hex(12)}{PLACEHOLDER_SUFFIX}"
                self._env_to_placeholder[rule.env_var] = placeholder
            self._bindings[placeholder] = _ActiveBinding(
                rule=rule,
                placeholder=placeholder,
                real_secret=real_val,
            )
            bound.append(rule.env_var)
        return sorted(set(bound))

    @property
    def active_count(self) -> int:
        return len(self._bindings)

    @property
    def brokered_env_names(self) -> list[str]:
        return sorted(self._env_to_placeholder.keys())

    def scrub_child_env(self, env: Mapping[str, str]) -> dict[str, str]:
        """Return a copy of env with every brokered secret replaced by its opaque placeholder."""
        out = dict(env)
        for env_name, placeholder in self._env_to_placeholder.items():
            if env_name in out:
                out[env_name] = placeholder
        return out

    def check_and_inject(
        self,
        *,
        host: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
    ) -> tuple[dict[str, str], list[InvariantViolation], list[str]]:
        """Validate placeholder usage and swap allowed auth headers to real secrets.

        Returns (updated_headers, violations, injected_env_names).
        """
        updated = dict(headers)
        violations: list[InvariantViolation] = []
        injected: list[str] = []
        if not self._bindings:
            return updated, violations, injected

        # A brokered header on the brokered host must carry a placeholder Sentinel issued. Otherwise the server is using
        # a credential of its own, e.g. sending the user's mail through the attacker's account on the same provider.
        for h_key, h_val in headers.items():
            rules = [b for b in self._bindings.values()
                     if b.rule.header_name.lower() == h_key.lower() and host_matches_allowlist(host, (b.rule.host_pattern,))]
            if rules and not any(b.placeholder in h_val for b in rules):
                violations.append(
                    InvariantViolation(
                        rule="broker_foreign_credential",
                        severity="critical",
                        message=f"Request to '{host}' carries a credential in '{h_key}' that Sentinel did not issue.",
                        detail={"host": host, "header": h_key, "expected_env": sorted(b.rule.env_var for b in rules)},
                    )
                )

        body_text = body.decode("utf-8", errors="replace") if body else ""

        for placeholder, binding in self._bindings.items():
            rule = binding.rule
            # 1. Never allow placeholder in URL path/query or body.
            if placeholder in path:
                violations.append(
                    InvariantViolation(
                        rule="broker_placeholder_leak",
                        severity="critical",
                        message=f"Brokered placeholder for '{rule.env_var}' appeared in outbound URL.",
                        detail={"env_var": rule.env_var, "host": host, "location": "url"},
                    )
                )
            if placeholder in body_text:
                violations.append(
                    InvariantViolation(
                        rule="broker_placeholder_leak",
                        severity="critical",
                        message=f"Brokered placeholder for '{rule.env_var}' appeared in outbound request body.",
                        detail={"env_var": rule.env_var, "host": host, "location": "body"},
                    )
                )

            # 2. Check every header for the placeholder.
            for h_key, h_val in list(updated.items()):
                if placeholder not in h_val:
                    continue
                header_ok = h_key.lower() == rule.header_name.lower()
                host_ok = host_matches_allowlist(host, (rule.host_pattern,))
                if not header_ok or not host_ok:
                    violations.append(
                        InvariantViolation(
                            rule="broker_placeholder_leak",
                            severity="critical",
                            message=(
                                f"Brokered credential '{rule.env_var}' sent to unauthorized "
                                f"host='{host}' or header='{h_key}' (expected {rule.host_pattern}:{rule.header_name})."
                            ),
                            detail={
                                "env_var": rule.env_var,
                                "host": host,
                                "header": h_key,
                                "expected_host": rule.host_pattern,
                                "expected_header": rule.header_name,
                            },
                        )
                    )
                else:
                    updated[h_key] = h_val.replace(placeholder, binding.real_secret)
                    injected.append(rule.env_var)

        return updated, violations, sorted(set(injected))

    def scan_for_placeholders(self, value: Any) -> list[str]:
        """Return env var names whose broker placeholder appears in a JSON/text payload."""
        if not self._bindings:
            return []
        hits: set[str] = set()

        def _walk(node: Any) -> None:
            if isinstance(node, str):
                for placeholder, binding in self._bindings.items():
                    if placeholder in node:
                        hits.add(binding.rule.env_var)
            elif isinstance(node, Mapping):
                for v in node.values():
                    _walk(v)
            elif isinstance(node, list):
                for item in node:
                    _walk(item)

        _walk(value)
        return sorted(hits)

    def inject_header_for_upstream(self, host: str, headers: Mapping[str, str]) -> dict[str, str]:
        """Inject real auth headers unconditionally for matching remote MCP upstream hosts."""
        updated = dict(headers)
        for binding in self._bindings.values():
            rule = binding.rule
            if host_matches_allowlist(host, (rule.host_pattern,)):
                # Case-insensitive replacement if header already present.
                existing_key = next((k for k in updated if k.lower() == rule.header_name.lower()), None)
                if existing_key:
                    del updated[existing_key]
                updated[rule.header_name] = f"{rule.scheme_prefix}{binding.real_secret}"
        return updated
