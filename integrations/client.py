"""Lightweight Python client for the Aegis Zero-Trust Gateway."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any


class AegisSecurityError(PermissionError):
    """Raised when the Aegis Gateway blocks, vetoes, or isolates an agent action."""

    def __init__(self, verdict: str, reasons: list[str] | None = None, response: dict[str, Any] | None = None):
        self.verdict = verdict
        self.reasons = reasons or []
        self.response = response or {}
        detail = ", ".join(self.reasons) if self.reasons else verdict
        super().__init__(f"Aegis blocked action [{verdict}]: {detail}")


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
    ) -> dict[str, Any]:
        """Submit a tool invocation to Aegis /v1/intercept."""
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

        headers = {"Content-Type": "application/json"}
        if self.agent_token:
            headers["Authorization"] = f"Bearer {self.agent_token}"

        req = urllib.request.Request(
            f"{self.gateway_url}/v1/intercept",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8")
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                data = {"verdict": "HTTP_ERROR", "allowed": False, "reasons": [raw or str(err)]}

        if raise_on_block and not data.get("allowed", False):
            raise AegisSecurityError(
                verdict=str(data.get("verdict", "DENY")),
                reasons=list(data.get("reasons") or []),
                response=data,
            )
        return data
