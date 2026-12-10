# 🛡️ Aegis: Zero-Trust Governance for Autonomous AI Agents

[![Go Report Card](https://goreportcard.com/badge/github.com/Aryanshanu/aegis)](https://goreportcard.com/report/github.com/Aryanshanu/aegis)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF.svg)](.github/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-0B5CAD.svg)](https://aryanshanu.github.io/aegis/)

**▶ Try it in your browser:** [aryanshanu.github.io/aegis](https://aryanshanu.github.io/aegis/) — an in-browser simulation of the gateway, including the HR vs Finance policy-gate playground. No install needed.

![Aegis Demo GIF](./docs/assets/demo-killswitch.gif)

**Stop autonomous AI agents from going rogue.**

Aegis is an out-of-band, Zero-Trust governance engine, policy gate, and automated kill-switch for multi-agent systems. We don't build agents; we build the immune system that keeps them from destroying your infrastructure.

> "We do not build agents. We build the immune system that keeps them from destroying your company."

## 🚨 The Problem
When you give LLM agents tools (code execution, DB access, APIs), they become massive security liabilities:
* **Indirect Prompt Injection (IPI):** Targets hijack agents via malicious tool outputs or hidden Unicode payloads.
* **Scope Creep & Hallucination:** Agents hallucinate and execute out-of-bounds actions outside their scoped permissions.
* **Data Exfiltration:** Agents send internal PII and cloud secrets (AWS keys, API tokens, JWTs) to external LLM providers.
* **Infinite Loops & DoS:** Rogue agents burn through API credits and compute resources in minutes.

## 💡 The Solution
Aegis sits between your Agent Framework (LangChain, AutoGen, CrewAI, or custom agents) and the Execution Environment / LLM Provider. It intercepts *every* tool call and enforces strict multi-layered security:

1. 🛡️ **Deterministic Policy Gate (OPA):** Open Policy Agent / Rego enforces strict Rules of Engagement (RoE) mapped to each agent's scoped JWT.
2. 🧠 **Asymmetric LLM Council:** High-risk tool calls fan out to diverse models (OpenAI, Anthropic, Mistral, Ollama/vLLM, plus a deterministic local skeptic). **One veto halts execution**, and an unreachable or confused judge counts as a veto.
3. ⚡ **Automated Kill Switch:** Instantly revokes credentials, severs execution access, broadcasts isolation signals, and dumps forensic state in **<50ms**.
4. 📊 **Real-Time Anomaly Engine:** Redis-backed velocity, payload size, budget, and semantic drift heuristics catch rogue loops before execution.
5. 🧼 **Sanitizer & DLP, both directions:** Masks PII and secrets (cloud keys, tokens, passwords, Luhn-valid cards, IBANs) and detects prompt injection, including fullwidth, homoglyph, leetspeak, zero-width, base64 and Unicode-tag evasions. **Tool outputs are scanned too**: a web page or document carrying injected instructions is withheld before it reaches the model.
6. 📜 **Immutable Audit Trail:** Hash-chained, append-only PostgreSQL ledger recording every decision; every field is covered by the hash and `GET /v1/audit/verify` proves the chain is intact.
7. 📈 **Operable:** Prometheus `/metrics` (latency histogram, verdicts), `/readyz` dependency checks, a Grafana SOC dashboard, alert rules, and a Helm chart with an OPA sidecar and a kill-switch NetworkPolicy that cuts a compromised agent off the network.

## 🏗️ Architecture
```mermaid
graph TD
    Agent[Agent Framework] -->|Tool Call + Scoped JWT| Gateway[Aegis Gateway]
    Gateway -->|1. Sanitize & PII Redact| Sanitizer[Sanitizer & IPI Guard]
    Sanitizer -->|2. Verify JWT & Scopes| PDP[OPA Policy Gate]
    PDP -->|3. Check Velocity & Drift| Anomaly[Anomaly Engine / Redis]
    Anomaly -->|4. High Risk?| Council[Asymmetric LLM Council]
    Council -->|Vetoed| KillSwitch[🚨 KILL SWITCH <50ms]
    Council -->|Approved| Sandbox[Execution Sandbox / Upstream]
    Sandbox -->|5. Scan tool output| OutputScan[Output DLP & IPI quarantine]
    OutputScan --> Agent
    PDP -->|Denied| Audit[PostgreSQL Audit Ledger]
    PDP -->|Repeated denials| KillSwitch
    Anomaly -->|Over Limit| KillSwitch
    KillSwitch --> Audit
```

## 🚀 Quick Start (60-Second Magic)

### Option 1: Zero-Config Interactive CLI Demo
See Aegis intercept, sanitize, veto, and isolate a rogue agent in under 5 seconds with zero external dependencies:
```bash
go run ./cmd/cli demo --scenario=rogue-agent
```

### Option 2: One-Line Installer / Full Docker Stack
Launch the full distributed stack (**Gateway + KillSwitch Daemon + OPA + Redis + PostgreSQL + React Dashboard**):

```bash
curl -sSL https://raw.githubusercontent.com/Aryanshanu/aegis/main/install.sh | bash
# Or from a local clone:
docker compose up --build
```

- **Governance Dashboard:** `http://localhost:3000`
- **Aegis Gateway:** `http://localhost:8080`
- **OPA Server:** `http://localhost:8181`

### Option 3: Kubernetes (Helm)
```bash
helm install aegis deploy/helm/aegis -n aegis-system --create-namespace \
  --set secrets.jwtSecret=$(openssl rand -hex 32) \
  --set secrets.adminToken=$(openssl rand -hex 32) \
  --set redis.addr=my-redis:6379 --set killswitch.enabled=true
```
The chart runs OPA as a sidecar, autoscales the gateway, and installs a NetworkPolicy that drops all traffic for any agent pod the kill switch labels `aegis.dev/quarantined=true`. Agent pods need the label `aegis.agent_id=<id>`. See [docs/OPERATIONS.md](docs/OPERATIONS.md) for the production checklist, metrics and runbooks.

### Option 4: Local Dev Mode
```bash
# Start the Gateway (dev mode: open control plane, dev JWT secret; local use only)
AEGIS_DEV_MODE=true go run ./cmd/gateway

# In another terminal, start the React Dashboard
cd web && npm install && npm run dev

# Or launch the live terminal console
go run ./cmd/cli
```

## 🧩 Drop-In Framework Integrations (3 Lines)

### LangChain
```python
from integrations.langchain.aegis_callback import AegisCallbackHandler

aegis_handler = AegisCallbackHandler(gateway_url="http://localhost:8080", agent_token="eyJ...")
# Pass callbacks=[aegis_handler] to initialize_agent / AgentExecutor
```

### Go
```go
import "github.com/Aryanshanu/aegis/pkg/aegis"

client := aegis.NewClient("http://aegis:8080", agentToken)
resp, err := client.Execute(ctx, aegis.ToolCallRequest{Tool: "read_doc", Target: "hr/handbook"})
if errors.Is(err, aegis.ErrBlocked) { /* denied, vetoed or isolated */ }
```
`aegis.NewAdminClient` covers minting tokens, the kill switch and audit verification.

### Microsoft AutoGen & CrewAI
See [integrations/README.md](integrations/README.md) for `AegisAutoGenGuard`, `AegisCrewGuard` and the `AegisAdmin` control-plane client.

## 🔌 API Overview

| Endpoint | Method | Auth | Description |
| --- | --- | --- | --- |
| `/v1/intercept` | `POST` | Agent JWT | Intercept, sanitize, evaluate, and forward/execute an agent tool call |
| `/v1/tokens/mint` | `POST` | Admin | Mint a scoped JWT for an agent (max 24h lifetime) |
| `/v1/killswitch/trigger` | `POST` | Admin | Manually isolate an agent and dump forensic state |
| `/v1/killswitch/restore` | `POST` | Admin | Restore an isolated agent after incident review |
| `/v1/agents` | `GET` | Admin | List tracked agents, velocity metrics, and isolation status |
| `/v1/audit` | `GET` | Admin | Query the immutable decision & forensic audit trail |
| `/v1/audit/verify` | `GET` | Admin | Recompute the SHA-256 hash chain; `409` if tampering is detected |
| `/v1/stats` | `GET` | Admin | Aggregate gateway telemetry (latency, blocks, redactions, vetoes) |
| `/v1/stream` | `GET` | Admin | Server-sent stream of audit events |
| `/metrics` | `GET` | Admin | Prometheus counters (requests, blocks, vetoes, kill switches, latency) |
| `/healthz` | `GET` | None | Liveness: the process is up |
| `/readyz` | `GET` | None | Readiness: OPA, Redis and PostgreSQL (when configured) are reachable |

**Admin** routes need `Authorization: Bearer $AEGIS_ADMIN_TOKEN` (or `X-Aegis-Admin-Token`). Agent JWTs are never accepted there.

### Production configuration

The gateway refuses to start unless `AEGIS_JWT_SECRET` and `AEGIS_ADMIN_TOKEN` are each at least 32 random characters (`openssl rand -hex 32`). `AEGIS_DEV_MODE=true` lifts that check, opens the control plane and allows any CORS origin. It is meant for local demos only, and `docker compose` turns it on by default.

| Setting | Default | Effect |
| --- | --- | --- |
| `AEGIS_UPSTREAM_ALLOWLIST` | empty | URL prefixes an agent may name in `upstream_url`; anything else is refused (prevents SSRF) |
| `AEGIS_CORS_ORIGINS` | empty | Browser origins allowed to call the API outside dev mode |
| `AEGIS_MAX_DENIALS_PER_WINDOW` | `3` | Policy denials within the velocity window that fire the kill switch (`0` disables) |
| `AEGIS_OPA_FALLBACK` | `false` | Use the embedded policy when the configured OPA is unreachable; by default such calls are denied |
| `AEGIS_TOKEN_BUDGET_WINDOW_SEC` | `3600` | Window over which `AEGIS_MAX_TOKEN_BUDGET` applies |

The full configuration reference is in [docs/OPERATIONS.md](docs/OPERATIONS.md).

A request's `risk_hint` can only raise the risk Aegis derives itself, never lower it. When the kill switch fires, the token the agent was using stays revoked after the agent is restored, so the agent needs a freshly minted token.

## 🔒 Security & Threat Model

| Threat Vector | Aegis Mitigation | Implementation |
| --- | --- | --- |
| Indirect Prompt Injection | Tool Sanitizer + LLM Council | Strips zero-width/bidi chars, catches override phrases, council evaluates semantic intent |
| Agent Scope Creep | Deterministic Policy Gate (OPA) | Rego policies map scoped JWT claims to allowed tools, targets, and max risk; path traversal (`..`, `%2e`) is denied, and repeated denials fire the kill switch |
| Data Exfiltration | Pre-Context DLP Redaction | Masks AWS keys, OpenAI/Anthropic tokens, private keys, JWTs, SSNs, and emails |
| Infinite Loops / DoS | Anomaly Engine + Kill Switch | Sliding-window velocity & payload/budget tracking triggers instant JWT revocation |
| Cross-Agent Hijacking | Orchestrator Broker Pattern | All inter-agent and tool traffic routes through Aegis Gateway |

## 📁 Repository Layout
- `cmd/gateway` — Core Zero-Trust proxy & governance API server
- `cmd/cli` — Interactive terminal UI (Bubble Tea) for live monitoring & kill-switch ops
- `cmd/killswitch` — Standalone isolation & forensic dump daemon
- `internal/` — Sanitizer, Auth/JWT, OPA Policy, Redis Anomaly Engine, LLM Council, Kill Switch, Postgres Audit
- `pkg/aegis` — Public Go client SDK
- `policies/` — OPA Rego Rules of Engagement & unit tests
- `web/` — React + TypeScript + Tailwind CSS Governance Dashboard
- `deploy/` — Postgres schema, Kubernetes manifests, and Helm chart
- `docs/adr/` — Architecture Decision Records

## 🧪 Running Tests
```bash
go test -race ./...
go test ./internal/sanitizer -run '^$' -fuzz FuzzSanitizeNeverPanicsAndRedacts -fuzztime 30s
go test ./internal/gateway -run '^$' -bench Intercept   # ~0.4 ms per full decision
python -m unittest integrations/test_integrations.py -v
docker run --rm -v ${PWD}/policies:/policies openpolicyagent/opa:0.68.0 test /policies -v
```

`policies/testdata/parity/data.json` is a shared fixture: `opa test` runs it against the Rego policy and `go test ./internal/policy` runs it against the embedded Go fallback. Every policy change has to keep both engines returning the same decision.

## 🤝 Community & Security
- [Contributing Guide](CONTRIBUTING.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Security Policy](SECURITY.md)

## 📄 License
MIT — see [LICENSE](LICENSE).
