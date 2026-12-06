---
description: Aegis Zero-Trust governance architecture invariants, language boundaries, and security guardrails.
---

# Aegis Workspace Rules

Aegis is an out-of-band Zero-Trust governance gateway (`cmd/gateway`), CLI console (`cmd/cli`), and kill-switch daemon (`cmd/killswitch`) for autonomous AI agents. The v1.0 MVP in `internal/` and `cmd/` is complete and tested—do not rewrite working code there unless explicitly asked to refactor.

## Security & Architectural Invariants

1. **Out-of-Band & Policy Opacity**:
   - Aegis sits strictly out-of-band between agent frameworks and execution environments. Never expose OPA Rego policy internals to the monitored agent's LLM context window; the gateway intercepts tool calls and returns only enforcement verdicts/sanitized payloads.
2. **Zero-Trust & Fail-Closed Defaults**:
   - OPA policies (`policies/aegis.rego`) must keep `default allow := false`.
   - Asymmetric LLM Council voters (`internal/council/council.go`) apply a **single-veto, fail-closed** rule: unreachable, timed-out, or unparseable external responses must return `Approve: false` via `failOpenOrClosedVote` / `parseVoteJSON`.
3. **OPA & Embedded Fallback Parity**:
   - Whenever modifying `policies/aegis.rego`, keep `evaluateEmbedded` in `internal/policy/opa.go` in exact behavioral parity and update `policies/aegis_test.rego` (per `CONTRIBUTING.md`).
4. **Gateway Interception Order**:
   - Preserve the pipeline order in `internal/gateway/server.go` (`handleIntercept`):
     1. Parse & validate `ToolCallRequest` (`tool` required)
     2. Sanitize & DLP/IPI scan (`internal/sanitizer`) + risk classification
     3. Verify scoped JWT (`internal/auth`) + check Kill Switch revocation (`internal/killswitch`)
     4. Block immediately on `IPIDetected` (`VerdictDenyIPI`)
     5. Evaluate deterministic OPA policy (`internal/policy`)
     6. Check velocity/payload/budget/drift anomalies (`internal/anomaly`; trigger Kill Switch on `TriggerKill`)
     7. Convene Asymmetric LLM Council (`internal/council`) when `ShouldConvene` is true (veto triggers Kill Switch)
     8. Forward sanitized payload (`X-Aegis-Verified: true`) or simulate sandbox ack
5. **Immutable Audit Trail & Secret Hygiene**:
   - `aegis_audit_log` (`deploy/init.sql`) enforces append-only immutability via database trigger (`prevent_audit_mutation`), and `internal/audit/logger.go` maintains a SHA-256 `PrevHash` -> `RecordHash` chain. Never bypass `finalize` / `audit.Record` or log unredacted secrets in `RedactionRecord` or `AuditEvent`.
   - Never commit real API keys, tokens, or real PII in code or test fixtures (`CONTRIBUTING.md`).

## Language Boundaries & Stack Conventions

- **Go (`1.23+`)**: Core gateway, security engines, CLI, kill-switch daemon, and Go SDK (`cmd/`, `internal/`, `pkg/aegis/`). Empty `AEGIS_OPA_URL`, `AEGIS_REDIS_ADDR`, and `AEGIS_POSTGRES_DSN` enable zero-dependency local dev/testing (embedded policy fallback and in-memory anomaly/revocation/audit stores).
- **Python (`3.11+`)**: Strictly for framework integrations (`integrations/` for LangChain, AutoGen, CrewAI) and attack simulation scripts (`examples/`).
- **Rego (`OPA 0.68.0`)**: All deterministic authorization policy logic and policy unit tests (`policies/`).
- **TypeScript / React (`web/`)**: Governance dashboard (Vite dev server proxies `/v1` and `/healthz` to `http://localhost:8080` per `web/vite.config.ts`).
