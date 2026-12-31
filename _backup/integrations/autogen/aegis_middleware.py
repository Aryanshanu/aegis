"""Microsoft AutoGen Zero-Trust Middleware for Project Aegis.

Usage:
    from integrations.autogen.aegis_middleware import AegisAutoGenGuard
    guard = AegisAutoGenGuard(gateway_url="http://localhost:8080", agent_token="eyJ...")
    safe_sql_tool = guard.wrap_tool(run_sql_query, tool_name="execute_sql", target="analytics.users")
"""

from __future__ import annotations

from collections.abc import Callable
from functools import wraps
from typing import Any, TypeVar

from integrations.client import AegisClient

F = TypeVar("F", bound=Callable[..., Any])


class AegisAutoGenGuard:
    """Wraps AutoGen callable tools with Aegis Zero-Trust interception & DLP sanitization."""

    def __init__(self, gateway_url: str = "http://localhost:8080", agent_token: str = "", session_id: str = "") -> None:
        self.client = AegisClient(gateway_url=gateway_url, agent_token=agent_token)
        self.session_id = session_id

    def wrap_tool(
        self,
        fn: F,
        *,
        tool_name: str | None = None,
        target: str = "",
        risk_hint: str = "",
    ) -> F:
        """Return a Zero-Trust guarded wrapper preserving function signature/metadata."""
        resolved_name = tool_name or getattr(fn, "__name__", "autogen_tool")

        @wraps(fn)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            payload_args: dict[str, Any] = dict(kwargs)
            if args:
                payload_args["_positional"] = list(args)

            decision = self.client.intercept(
                tool=resolved_name,
                target=str(kwargs.get("target", target)),
                arguments=payload_args,
                framework="autogen",
                session_id=self.session_id,
                risk_hint=risk_hint,
            )

            # Forward sanitized keyword arguments returned by Aegis DLP when present.
            sanitized_args = (decision.get("sanitization") or {}).get("sanitized_arguments")
            if isinstance(sanitized_args, dict):
                clean_kwargs = {k: v for k, v in sanitized_args.items() if k != "_positional"}
                clean_args = tuple(sanitized_args.get("_positional", args))
                return fn(*clean_args, **clean_kwargs)
            return fn(*args, **kwargs)

        return wrapped  # type: ignore[return-value]
