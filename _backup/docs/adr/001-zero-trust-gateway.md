# ADR 001: Out-of-Band Zero-Trust Gateway Architecture

## Status
Accepted

## Context
Embedding safety checks inside the agent framework (LangChain callbacks, AutoGen hooks, etc.) fails when an agent's context window is hijacked via Indirect Prompt Injection (IPI) or when different teams use heterogeneous frameworks.

## Decision
Implement Aegis as an out-of-band Go HTTP gateway (`cmd/gateway`) positioned between any agent framework and tool execution environments. Every tool call must present a short-lived, scoped JWT (`internal/auth`) and pass deterministic sanitization (`internal/sanitizer`), OPA Rego policy (`internal/policy`), Redis velocity/drift heuristics (`internal/anomaly`), and optional Asymmetric Council review (`internal/council`).

## Consequences
- Framework-agnostic protection across LangChain, AutoGen, CrewAI, and custom runtimes.
- Sub-millisecond policy/sanitization overhead on low-risk tool calls.
- Single choke point enabling <50ms credential revocation and forensic dumps (`internal/killswitch`).
