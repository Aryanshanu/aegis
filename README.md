# 🛡️ Aegis: Zero-Trust Governance for Autonomous AI Agents

[![Go Report Card](https://goreportcard.com/badge/github.com/Aryanshanu/aegis)](https://goreportcard.com/report/github.com/Aryanshanu/aegis)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF.svg)](.github/workflows/ci.yml)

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
2. 🧠 **Asymmetric LLM Council:** High-risk tool calls fan out to diverse models (OpenAI, Anthropic, Ollama/vLLM, plus a deterministic local skeptic). **One veto halts execution.**
3. ⚡ **Automated Kill Switch:** Instantly revokes credentials, severs execution access, broadcasts isolation signals, and dumps forensic state in **<50ms**.
4. 📊 **Real-Time Anomaly Engine:** Redis-backed velocity, payload size, budget, and semantic drift heuristics catch rogue loops before execution.
5. 🧼 **Pre-Context Sanitizer & DLP:** Strips hidden characters, detects indirect prompt injections, and masks PII/secrets before payloads leave your boundary.
6. 📜 **Immutable Audit Trail:** Hash-chained, append-only PostgreSQL ledger recording every decision tree, veto, and forensic dump.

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
    PDP -->|Denied| Audit[PostgreSQL Audit Ledger]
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

### Option 3: Local Dev Mode
```bash
# Start the Gateway
go run ./cmd/gateway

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

### Microsoft AutoGen & CrewAI
See [integrations/README.md](integrations/README.md) for `AegisAutoGenGuard` and `AegisCrewGuard`.

## 🔌 API Overview

| Endpoint | Method | Description |
| --- | --- | --- |
| `/v1/intercept` | `POST` | Intercept, sanitize, evaluate, and forward/execute an agent tool call |
| `/v1/tokens/mint` | `POST` | Mint a scoped JWT for an agent (dev/demo control plane) |
| `/v1/killswitch/trigger` | `POST` | Manually isolate an agent and dump forensic state |
| `/v1/killswitch/restore` | `POST` | Restore an isolated agent after incident review |
| `/v1/agents` | `GET` | List tracked agents, velocity metrics, and isolation status |
| `/v1/audit` | `GET` | Query the immutable decision & forensic audit trail |
| `/v1/stats` | `GET` | Aggregate gateway telemetry (latency, blocks, redactions, vetoes) |
| `/healthz` | `GET` | Health and dependency readiness probe |

## 🔒 Security & Threat Model

| Threat Vector | Aegis Mitigation | Implementation |
| --- | --- | --- |
| Indirect Prompt Injection | Tool Sanitizer + LLM Council | Strips zero-width/bidi chars, catches override phrases, council evaluates semantic intent |
| Agent Scope Creep | Deterministic Policy Gate (OPA) | Rego policies map scoped JWT claims to allowed tools, targets, and max risk |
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
go test -v ./...
python -m unittest integrations/test_integrations.py -v
docker run --rm -v ${PWD}/policies:/policies openpolicyagent/opa:0.68.0-rootless test /policies -v
```

## 🤝 Community & Security
- [Contributing Guide](CONTRIBUTING.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Security Policy](SECURITY.md)

## 📄 License
MIT — see [LICENSE](LICENSE).
