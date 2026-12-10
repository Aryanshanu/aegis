"""CrewAI Zero-Trust Tool Guard for Project Aegis.

Usage:
    from integrations.crewai.aegis_tool_guard import AegisCrewGuard
    crew_guard = AegisCrewGuard(gateway_url="http://localhost:8080", agent_token="eyJ...")

    @crew_guard.protect(tool_name="http_get", target="https://api.internal/")
    def fetch_internal_docs(url: str) -> str:
        ...
"""

from __future__ import annotations

from collections.abc import Callable
from functools import wraps
from typing import Any, TypeVar

from integrations.client import AegisClient

F = TypeVar("F", bound=Callable[..., Any])


class AegisCrewGuard:
    """Decorator and wrapper enforcing Aegis governance on CrewAI agent tools."""

    def __init__(self, gateway_url: str = "http://localhost:8080", agent_token: str = "", session_id: str = "") -> None:
        self.client = AegisClient(gateway_url=gateway_url, agent_token=agent_token)
        self.session_id = session_id

    def protect(self, *, tool_name: str | None = None, target: str = "", risk_hint: str = "") -> Callable[[F], F]:
        """Decorator protecting any CrewAI tool function."""

        def decorator(fn: F) -> F:
            resolved_name = tool_name or getattr(fn, "__name__", "crewai_tool")

            @wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                arg_map: dict[str, Any] = dict(kwargs)
                if args:
                    arg_map["_positional"] = list(args)

                decision = self.client.intercept(
                    tool=resolved_name,
                    target=str(kwargs.get("target") or kwargs.get("url") or target),
                    arguments=arg_map,
                    framework="crewai",
                    session_id=self.session_id,
                    risk_hint=risk_hint,
                )

                sanitized = (decision.get("sanitization") or {}).get("sanitized_arguments")
                if isinstance(sanitized, dict):
                    clean_kwargs = {k: v for k, v in sanitized.items() if k != "_positional"}
                    clean_args = tuple(sanitized.get("_positional", args))
                    return fn(*clean_args, **clean_kwargs)
                return fn(*args, **kwargs)

            return wrapper  # type: ignore[return-value]

        return decorator
