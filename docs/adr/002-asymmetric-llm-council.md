# ADR 002: Asymmetric LLM Council with Unanimous Veto

## Status
Accepted

## Context
Deterministic Rego rules cannot reliably evaluate subtle semantic intent (e.g., an authorized SQL query designed to stage sensitive records for external exfiltration). Conversely, relying on a single LLM judge introduces single-model blind spots and high latency on routine traffic.

## Decision
Only escalate requests classified as `high`/`critical` risk, anomaly-flagged, or targeting sensitive tools to the Asymmetric LLM Council (`internal/council`). Fan out concurrently to diverse model families (OpenAI, Anthropic, Ollama/vLLM) alongside a fast deterministic local skeptic. Apply a **single-veto rule**: if any member rejects or fails closed, execution halts and the Kill Switch isolates the agent.

## Consequences
- Routine read-only calls remain sub-millisecond.
- High-risk operations gain defense-in-depth across independent model providers.
