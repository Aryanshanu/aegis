"""LangChain Zero-Trust Callback Handler for Project Aegis.

Usage (3 lines):
    from integrations.langchain.aegis_callback import AegisCallbackHandler
    aegis_handler = AegisCallbackHandler(gateway_url="http://localhost:8080", agent_token="eyJ...")
    agent = initialize_agent(tools, llm, callbacks=[aegis_handler])
"""

from __future__ import annotations

import json
from typing import Any

from integrations.client import AegisClient

try:
    from langchain_core.callbacks import BaseCallbackHandler
except ImportError:  # pragma: no cover - optional dependency

    class BaseCallbackHandler:  # type: ignore[no-redef]
        """Minimal drop-in base when langchain-core is not installed."""


class AegisCallbackHandler(BaseCallbackHandler):
    """Intercepts LangChain tool and LLM calls and enforces Aegis Zero-Trust policies."""

    def __init__(
        self,
        gateway_url: str = "http://localhost:8080",
        agent_token: str = "",
        session_id: str = "",
        inspect_llm_prompts: bool = True,
    ) -> None:
        super().__init__()
        self.client = AegisClient(gateway_url=gateway_url, agent_token=agent_token)
        self.session_id = session_id
        self.inspect_llm_prompts = inspect_llm_prompts
        self.last_decision: dict[str, Any] | None = None

    def on_tool_start(
        self,
        serialized: dict[str, Any],
        input_str: str,
        **kwargs: Any,
    ) -> None:
        tool_name = str(serialized.get("name") or kwargs.get("name") or "unknown_tool")
        parsed_args = _parse_tool_input(input_str, kwargs.get("inputs"))
        target = str(parsed_args.get("target") or parsed_args.get("url") or parsed_args.get("table") or "")

        self.last_decision = self.client.intercept(
            tool=tool_name,
            target=target,
            arguments=parsed_args,
            framework="langchain",
            session_id=self.session_id,
        )

    def on_llm_start(
        self,
        serialized: dict[str, Any],
        prompts: list[str],
        **kwargs: Any,
    ) -> None:
        if not self.inspect_llm_prompts:
            return
        combined = "\n".join(prompts)
        self.last_decision = self.client.intercept(
            tool="llm_completion",
            target=str(serialized.get("name") or "llm"),
            prompt_context=combined,
            framework="langchain",
            session_id=self.session_id,
        )


def _parse_tool_input(input_str: str, inputs: Any) -> dict[str, Any]:
    if isinstance(inputs, dict):
        return inputs
    try:
        loaded = json.loads(input_str)
        if isinstance(loaded, dict):
            return loaded
    except Exception:
        pass
    return {"input": input_str}
