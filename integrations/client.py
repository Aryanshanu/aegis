"""Lightweight Python client for the Aegis Zero-Trust Gateway."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
import warnings
from typing import Any


class AegisSecurityError(PermissionError):
    """Raised when the Aegis Gateway blocks, vetoes, or isolates an agent action."""

    def __init__(self, verdict: str, reasons: list[str] | None = None, response: dict[str, Any] | None = None):
        self.verdict = verdict
        self.reasons = reasons or []
        self.response = response or {}
        detail = ", ".join(self.reasons) if self.reasons else verdict
        super().__init__(f"Aegis blocked action [{verdict}]: {detail}")


def _request(url: str, *, method: str, headers: dict[str, str], body: dict[str, Any] | None, timeout: float) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", **headers}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8")
        try:
            return err.code, json.loads(raw)
        except json.JSONDecodeError:
            return err.code, {"verdict": "HTTP_ERROR", "allowed": False, "reasons": [raw or str(err)]}


class AegisClient:
    """Framework-agnostic HTTP client for routing agent tool calls through Aegis."""

    def __init__(self, gateway_url: str = "http://localhost:8080", agent_token: str = "", timeout: float = 10.0):
        self.gateway_url = gateway_url.rstrip("/")
        self.agent_token = agent_token
        self.timeout = timeout

    def intercept(
        self,
        *,
        tool: str,
        target: str = "",
        arguments: dict[str, Any] | None = None,
        prompt_context: str = "",
        framework: str = "custom",
        session_id: str = "",
        risk_hint: str = "",
        raise_on_block: bool = True,
        raise_on_quarantine: bool = False,
    ) -> dict[str, Any]:
        """Submit a tool invocation to Aegis /v1/intercept.

        ``risk_hint`` can only raise the risk Aegis assigns. When the tool's output
        contained prompt injection, the response has ``output_quarantined: True`` and
        ``upstream_result`` is withheld; set ``raise_on_quarantine`` to raise instead.
        """
        payload: dict[str, Any] = {
            "tool": tool,
            "target": target,
            "arguments": arguments or {},
            "prompt_context": prompt_context,
            "framework": framework,
        }
        if session_id:
            payload["session_id"] = session_id
        if risk_hint:
            payload["risk_hint"] = risk_hint

        headers = {"Authorization": f"Bearer {self.agent_token}"} if self.agent_token else {}
        _, data = _request(f"{self.gateway_url}/v1/intercept", method="POST", headers=headers, body=payload, timeout=self.timeout)

        if raise_on_block and not data.get("allowed", False):
            raise AegisSecurityError(
                verdict=str(data.get("verdict", "DENY")),
                reasons=list(data.get("reasons") or []),
                response=data,
            )
        if raise_on_quarantine and data.get("output_quarantined"):
            raise AegisSecurityError(verdict="OUTPUT_QUARANTINED", reasons=list(data.get("reasons") or []), response=data)
        return data


class AegisAdmin:
    """Operator control-plane client. Requires the gateway's AEGIS_ADMIN_TOKEN."""

    def __init__(self, gateway_url: str = "http://localhost:8080", admin_token: str = "", timeout: float = 10.0):
        self.gateway_url = gateway_url.rstrip("/")
        self.admin_token = admin_token
        self.timeout = timeout

    def _call(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        headers = {"X-Aegis-Admin-Token": self.admin_token} if self.admin_token else {}
        status, data = _request(f"{self.gateway_url}{path}", method=method, headers=headers, body=body, timeout=self.timeout)
        if status >= 300 and not (path == "/v1/audit/verify" and status == 409):
            raise PermissionError(f"Aegis control plane {method} {path} returned HTTP {status}: {data}")
        return data

    def mint_token(
        self,
        agent_id: str,
        *,
        allowed_tools: list[str],
        allowed_targets: list[str] | None = None,
        scopes: list[str] | None = None,
        role: str = "",
        max_risk: str = "medium",
        ttl_seconds: int = 3600,
        allowed_commands: list[str | dict[str, Any]] | None = None,
    ) -> str:
        """Mint a scoped agent JWT (lifetime capped at 24h by the gateway).

        List every target the agent may use. With none, all its calls are denied;
        pass ["*"] to allow any target except protected system paths.

        allowed_commands, if given, is the only set of commands the agent's shell-like
        and code tools may run: "ls" or {"command": "git", "args": ["status"]}.
        None leaves the allowlist off; [] allows no command.
        """
        if not allowed_targets:
            warnings.warn(
                'allowed_targets is empty: Aegis will deny every call by this agent (use ["*"] to allow any)',
                stacklevel=2,
            )
        body: dict[str, Any] = {
            "agent_id": agent_id,
            "role": role,
            "allowed_tools": allowed_tools,
            "allowed_targets": allowed_targets or [],
            "scopes": scopes or [],
            "max_risk": max_risk,
            "ttl_seconds": ttl_seconds,
        }
        if allowed_commands is not None:
            body["allowed_commands"] = allowed_commands
        return str(self._call("POST", "/v1/tokens/mint", body)["token"])

    def kill(self, agent_id: str, reason: str = "manual_operator_kill_switch") -> dict[str, Any]:
        return self._call("POST", "/v1/killswitch/trigger", {"agent_id": agent_id, "reason": reason})

    def restore(self, agent_id: str) -> dict[str, Any]:
        return self._call("POST", "/v1/killswitch/restore", {"agent_id": agent_id})

    def agents(self) -> list[dict[str, Any]]:
        return self._call("GET", "/v1/agents")

    def verify_audit(self) -> dict[str, Any]:
        """Recompute the audit hash chain; ``valid`` is False if tampering was detected."""
        return self._call("GET", "/v1/audit/verify")
