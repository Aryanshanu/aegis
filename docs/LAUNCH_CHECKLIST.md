# 🚀 Project Aegis Launch & Repository Polish Checklist

## 1. GitHub Repository Settings
- **Social Preview Image (`1280x640`)**: Upload [docs/assets/social-preview.png](./assets/social-preview.png) under **Settings → General → Social preview**.
- **Repository Topics** (copy-paste into GitHub **About → Topics**):
  `ai-security`, `llm-agents`, `zero-trust`, `open-policy-agent`, `langchain`, `autogen`, `crewai`, `prompt-injection`, `golang`, `cybersecurity`
- **Features**: Enable **GitHub Discussions** and **Private Vulnerability Reporting**.

## 2. Three "Good First Issues" to Pin

### Issue 1: Add support for Mistral AI in the Asymmetric LLM Council
- **Labels**: `good first issue`, `help wanted`, `enhancement`
- **Body**:
  Add a `MistralAPIKey` / `MistralModel` option in `internal/config/config.go` and a concurrent `queryMistral` voter in `internal/council/council.go` following the existing `queryOpenAI` pattern (strict JSON vote parsing + fail-closed timeout handling).

### Issue 2: Add AWS EKS production overlay & IRSA values to the Helm chart
- **Labels**: `good first issue`, `help wanted`, `kubernetes`
- **Body**:
  Expand `deploy/helm/aegis/` with `templates/` manifests (Gateway Deployment, Service, HPA, ConfigMap for `policies/aegis.rego`, and NetworkPolicy isolating agent pods when KillSwitch fires) tested against AWS EKS.

### Issue 3: Add a Grafana dashboard template for Aegis Audit & KillSwitch metrics
- **Labels**: `good first issue`, `help wanted`, `observability`
- **Body**:
  Expose a `/metrics` Prometheus endpoint in `internal/gateway/server.go` (or query `aegis_audit_log` in PostgreSQL) and ship a ready-to-import Grafana JSON dashboard under `deploy/grafana/aegis-soc.json`.

## 3. Launch Copy (Day 1 & Day 2)
- **Hacker News (`Show HN`)**:
  `Show HN: Aegis – Open-source Zero-Trust kill-switch and OPA policy gate for AI agents`
- **Reddit (`r/MachineLearning`, `r/LocalLLaMA`, `r/cybersecurity`)**:
  Attach [docs/assets/demo-killswitch.gif](./assets/demo-killswitch.gif) showing the sub-50ms rogue-agent isolation.
- **Technical Deep-Dive Article**:
  *"How we built a sub-50ms Kill-Switch for Rogue AI Agents using Go, OPA, and Asymmetric LLMs"*
