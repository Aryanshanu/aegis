# ADR-003: Authenticated control plane, fail-closed defaults and tool-output scanning

**Status:** Accepted (v1.1.0)

## Context
A review of v1.0 found that the gateway's own control plane was unauthenticated (anyone who could
reach it could mint an all-powerful agent token or lift a kill switch), several "fail-closed"
paths actually failed open (unknown risk ceilings, a council with no members, OPA outages), agents
could lower their own risk or choose where Aegis forwarded traffic, and tool outputs, the main
channel for indirect prompt injection, were never scanned.

## Decision
1. Every route except `/healthz`, `/readyz` and `/v1/intercept` requires `AEGIS_ADMIN_TOKEN`.
   The gateway refuses to start without strong secrets unless `AEGIS_DEV_MODE=true`.
2. Agent-supplied fields can only tighten protection: `risk_hint` only escalates and
   `upstream_url` must match `AEGIS_UPSTREAM_ALLOWLIST`. Redirects are never followed.
3. Every failure of a protective component denies: OPA errors (unless explicitly configured
   otherwise), an empty council, unknown ceilings, unparseable or late judges.
4. Repeated policy denials are treated as an attack signal and fire the kill switch.
5. Tool outputs get the same DLP and prompt-injection scan as inputs; injected output is
   withheld and the decision is marked `output_quarantined`. The call is not reported as denied
   because it already executed.
6. OPA and the embedded Go policy share one fixture (`policies/testdata/parity/data.json`) that
   both test suites must pass.

## Consequences
Local demos need `AEGIS_DEV_MODE=true` (Docker Compose sets it). Clients of the control plane
must send the admin token. A restored agent needs a fresh token. These are deliberate: an AI
security gateway must not be the weakest link in the systems it protects.
