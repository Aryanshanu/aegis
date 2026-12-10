# 🏛️ PROJECT AEGIS: MASTER CONTEXT & PDR

- **Document Version:** 1.1.0
- **Project Status:** v1.1 hardened (see CHANGELOG.md and docs/adr/003)
- **Core Philosophy:** *"We do not build agents. We build the immune system that keeps them from destroying your infrastructure."*

---

## 1. EXECUTIVE SUMMARY

Project Aegis is an open-source, out-of-band, Zero-Trust governance engine, policy gate, and automated kill-switch for autonomous multi-agent AI systems.

Unlike traditional AI security tools that attempt to "prompt-engineer" safety, Aegis treats LLM agents as inherently untrusted, highly privileged service accounts. It sits between the Agent Framework (LangChain, AutoGen, CrewAI) and the Execution Environment (LLM APIs, Databases, Code Sandboxes), intercepting every tool call to enforce deterministic policies, detect semantic anomalies, and physically isolate the agent in `<50ms` if it goes rogue.

---

## 2. PROBLEM STATEMENT & THREAT MODEL

When autonomous AI agents are given tools (code execution, DB access, APIs), they introduce massive enterprise security liabilities:

| Threat Vector | Description | Aegis Mitigation |
| :--- | :--- | :--- |
| **Indirect Prompt Injection (IPI)** | Targets hijack agents via malicious tool outputs (e.g., hidden text in scraped web pages). | **Tool Sanitizer (`internal/sanitizer`):** Strips stealth Unicode (zero-width/bidi) and detects IPI patterns before context injection. |
| **Scope Creep & Hallucination** | Agents hallucinate context and execute out-of-bounds actions (e.g., HR agent accessing Finance DB). | **OPA Policy Gate (`internal/policy`, `policies/`):** Deterministic Rego policies enforce strict Rules of Engagement (RoE). |
| **Data Exfiltration** | Agents leak PII, AWS keys, or internal secrets to the cloud LLM provider's context window. | **Pre-Context DLP (`internal/sanitizer`):** Real-time regex redaction masks secrets and PII before payloads leave the boundary. |
| **Infinite Loops / DoS** | Rogue agents get stuck in loops, burning through API credits and compute resources. | **Anomaly Engine (`internal/anomaly`):** Redis-backed (with in-memory fallback) velocity, payload, drift, and token budget tracking. |
| **Cross-Agent Hijacking** | Compromised Agent A tricks Agent B into executing a malicious payload. | **Orchestrator Broker (`internal/gateway`):** All agent tool requests route through the Aegis Gateway. |

---

## 3. SOLUTION ARCHITECTURE

Aegis operates on a **Zero-Trust, Fail-Closed** architecture. The LLM never sees the policy rules; it only experiences the enforcement verdicts and sanitized outputs.

### 3.1 The Request Lifecycle (`internal/gateway/server.go`)

1. **Parse & Validate:** Parse `ToolCallRequest` (`tool` required).
2. **Sanitize & Risk Classify:** `internal/sanitizer` strips stealth Unicode, redacts PII/secrets, detects IPI, and classifies request risk (`low` / `medium` / `high` / `critical`).
3. **Identify & Revocation Check:** `internal/auth` verifies the agent's scoped HS256 JWT; `internal/killswitch` checks whether the agent is already isolated.
4. **IPI Block:** Block immediately (`403` / `DENY_IPI`) if indirect prompt injection was detected.
5. **Policy Check (PDP):** `internal/policy` queries OPA (or `evaluateEmbedded` fallback). If denied → return `403` (`DENY_POLICY`) and log to audit.
6. **Anomaly Check:** `internal/anomaly` checks velocity, payload size, token budget, and semantic drift. If `TriggerKill` → fire Kill Switch (`429` / `KILL_SWITCH`).
7. **Council Check:** If high/critical risk, anomaly-flagged, or targeting a configured high-risk tool, `internal/council` fans out concurrently to the Asymmetric LLM Council. If vetoed → fire Kill Switch (`403` / `VETOED_BY_COUNCIL`).
8. **Execute & Audit:** Forward the sanitized payload (`X-Aegis-Verified: true`) to upstream (or return `aegis-sandbox-ack`) and record the hash-chained event (`PrevHash` → `RecordHash`) in `internal/audit`.

### 3.2 The Asymmetric LLM Council (`internal/council/council.go`)

To prevent single-model blind spots, the Council fans out concurrently across independent evaluators:

- **Proprietary Cloud Judges:** OpenAI (`OPENAI_API_KEY`, default `gpt-4o-mini`) and Anthropic (`ANTHROPIC_API_KEY`, default `claude-3-5-sonnet-latest`).
- **Open-Source / Self-Hosted Judge:** Ollama (`AEGIS_OLLAMA_URL`, default `llama3`).
- **Local Skeptic (`aegis-local-skeptic`):** Fast deterministic heuristic reviewer (`AEGIS_ENABLE_LOCAL_SKEPTIC`, enabled by default) checking destructive/exfiltration signals and non-admin critical actions.
- **Rule:** **Single-veto, fail-closed enforcement.** If any active member rejects—or fails/times out/returns unparseable output—execution halts and the Kill Switch isolates the agent.

---

## 4. TECHNICAL STACK & REPOSITORY STRUCTURE

### 4.1 Technology Stack

- **Core Gateway & Middleware:** Go (`1.23+`) — Sub-millisecond latency, high concurrency.
- **Policy Engine:** Open Policy Agent (`OPA 0.68.0`) / Rego — Deterministic policy enforcement (with Go embedded fallback).
- **State & Anomaly Tracking:** Redis — Sliding-window velocity, token budget, and revocation pub/sub (with in-memory fallback).
- **Audit & Forensics:** PostgreSQL — Hash-chained, trigger-enforced append-only audit logs (`deploy/init.sql`) plus forensic JSON dumps.
- **Dashboard / UI:** React + TypeScript + Tailwind CSS + Vite (`web/`).
- **Integrations:** Python (`3.11+`) SDK and wrappers for LangChain, AutoGen, and CrewAI (`integrations/`).
- **Infrastructure:** Docker Compose, Kubernetes, Helm, GoReleaser, GitHub Actions (including Trivy CVE scanning).

### 4.2 Directory Structure

```text
aegis/
├── .agents/skills/         # Antigravity workspace skills (aegis-verify, aegis-policy-change)
├── AGENTS.md               # Antigravity workspace rules & security invariants
├── cmd/                    # Entry points
│   ├── gateway/            # Zero-Trust HTTP governance proxy
│   ├── killswitch/         # Standalone isolation daemon (Redis pub/sub)
│   └── cli/                # Interactive Bubble Tea terminal UI & demo
├── internal/               # Core Security Engines
│   ├── gateway/            # HTTP proxy logic & control-plane API
│   ├── policy/             # OPA REST evaluator & embedded Rego fallback
│   ├── council/            # Asymmetric LLM router and veto logic
│   ├── anomaly/            # Redis-backed velocity & drift tracker
│   ├── sanitizer/          # Pre-context DLP & IPI stripping
│   ├── killswitch/         # Sub-50ms credential revocation & isolator
│   ├── auth/               # Scoped HS256 JWT minting/verification
│   ├── audit/              # Hash-chained Postgres logger
│   ├── config/             # Environment-driven configuration loader
│   └── models/             # Shared request/response/audit types
├── pkg/aegis/              # Public Go SDK
├── web/                    # React/TS Frontend Governance Dashboard
├── policies/               # OPA Rego policies & unit tests
├── integrations/           # Python SDK & Framework Wrappers (LangChain, AutoGen, CrewAI)
├── deploy/                 # K8s manifests, Helm charts, init.sql
├── docs/                   # ADRs, VHS demo tapes, demo GIF & social assets
├── examples/               # Attack simulation script & curl scenarios
└── .github/workflows/      # CI/CD (Go tests, OPA, Web, Trivy, GoReleaser, E2E Docker)
```

---

## 5. CURRENT IMPLEMENTATION STATUS (v1.0 MVP)

### ✅ Completed & Verified

- **Go Backend:** Gateway, Killswitch daemon, and CLI build and pass `go vet` and `go test`.
- **OPA Policies:** `policies/aegis.rego` and `policies/aegis_test.rego` pass OPA `0.68.0` unit tests (scoped reads, SQL mutation blocks, metadata SSRF denial, risk ranking).
- **Sanitizer:** Passes unit tests for PII/secret redaction, stealth Unicode stripping, and IPI detection.
- **CLI Demo:** `go run ./cmd/cli demo --scenario=rogue-agent` executes the multi-stage rogue-agent simulation (`DLP → OPA Deny → IPI Block → Council Veto → Killswitch Dump`) with zero external dependencies.
- **Python Integrations:** LangChain Callback, AutoGen Guard, and CrewAI Guard pass `integrations/test_integrations.py`.
- **Frontend & Assets:** React/TS dashboard builds cleanly via Vite (`web/`), and `docs/assets/demo-killswitch.gif` is present for README documentation.
- **CI/CD:** GitHub Actions runs Go tests, Python integrations, OPA tests, Web build, Trivy scans, Docker Compose E2E, and GoReleaser on `v*` tags.

### ✅ v1.1 (hardening release)

- Authenticated control plane, fail-closed defaults, tool-output scanning, evasion-resistant IPI detection, Mistral judge, Kubernetes pod quarantine, Helm chart, Prometheus metrics, Grafana dashboard, alert rules. Details in `CHANGELOG.md`.

### ⏳ Pending / Next Steps

- **Local Docker E2E:** `docker compose up --build` has been blocked locally by Windows Docker service privileges; CI (`e2e-docker` job in `.github/workflows/ci.yml`) runs full Docker Compose verification in GitHub Actions.
- **Real Infrastructure Isolation:** The Killswitch currently revokes tokens in Redis/memory, writes forensic dumps, and pauses Docker containers when configured. Future versions will integrate eBPF/Cilium for kernel-level network dropping.

---

## 6. INTEGRATION ECOSYSTEM

Developers integrate Aegis in a few lines of code:

- **LangChain:** `AegisCallbackHandler` (`integrations/langchain/aegis_callback.py`)
- **AutoGen:** `AegisAutoGenGuard` (`integrations/autogen/aegis_middleware.py`)
- **CrewAI:** `AegisCrewGuard` (`integrations/crewai/aegis_tool_guard.py`)
- **Raw HTTP / cURL:** `POST http://localhost:8080/v1/intercept` with `Authorization: Bearer <Agent JWT>`

---

## 7. FUTURE ROADMAP

### v1.1: Kernel-Level Isolation & Advanced Telemetry
- Integrate Cilium/eBPF to physically drop network packets at the kernel level if an agent attempts unauthorized egress.
- ~~Prometheus `/metrics`, Grafana dashboard, Mistral judge, Helm templates~~ (done in v1.1).
- Replace pattern-based IPI detection with an optional classifier model for paraphrased attacks.

### v1.2: MicroVM Execution Sandbox
- Integrate Firecracker MicroVMs to replace standard Docker containers for the agent execution environment, providing hardware-level isolation against container escapes.

### v1.3: Enterprise Compliance & SIEM
- Add SAML/OIDC SSO to the React dashboard.
- Implement SIEM exporters to stream immutable Postgres audit logs to Splunk, Datadog, or AWS S3 for SOC teams.

---

## 8. CONTEXT RECOVERY INSTRUCTIONS (FOR LLMs & NEW DEVS)

1. **Acknowledge the State:** The v1.0 MVP code in `internal/` and `cmd/` is complete and tested. Do not rewrite existing working code unless explicitly asked to refactor.
2. **Respect the Architecture:** Aegis is strictly out-of-band. The monitored LLM context window must never contain OPA Rego policies; the Gateway intercepts and returns only verdicts/sanitized payloads. Keep `policies/aegis.rego`, `internal/policy/opa.go` (`evaluateEmbedded`), and `policies/aegis_test.rego` in strict parity.
3. **Language Boundaries:**
   - **Go:** Core gateway, security engines, CLI, kill-switch daemon, and Go SDK.
   - **Python:** Framework integrations (`integrations/`) and simulation scripts (`examples/`).
   - **Rego:** Deterministic authorization policies (`policies/`).
   - **TypeScript / React:** Governance dashboard (`web/`).
4. **Next Action:** Ask the user what specific feature, bug fix, or roadmap item (e.g. from v1.1 / `docs/LAUNCH_CHECKLIST.md`) they want to tackle next.
