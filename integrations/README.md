# Framework Integrations

Drop-in Zero-Trust wrappers for **LangChain**, **Microsoft AutoGen**, and **CrewAI**.

## LangChain (3 lines)
```python
from integrations.langchain.aegis_callback import AegisCallbackHandler

aegis_handler = AegisCallbackHandler(gateway_url="http://localhost:8080", agent_token="eyJ...")
# Pass callbacks=[aegis_handler] to any LangChain agent, chain, or tool invocation
```

## Microsoft AutoGen
```python
from integrations.autogen.aegis_middleware import AegisAutoGenGuard

guard = AegisAutoGenGuard(gateway_url="http://localhost:8080", agent_token="eyJ...")
safe_query = guard.wrap_tool(run_sql, tool_name="execute_sql", target="analytics.users")
```

## CrewAI
```python
from integrations.crewai.aegis_tool_guard import AegisCrewGuard

crew_guard = AegisCrewGuard(gateway_url="http://localhost:8080", agent_token="eyJ...")

@crew_guard.protect(tool_name="http_get", target="https://api.internal/")
def fetch_data(url: str) -> str:
    return "..."
```
