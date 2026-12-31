# 🚀 Project Aegis Launch & Repository Polish Checklist

## 1. GitHub Repository Settings
- **Social Preview Image (`1280x640`)**: Upload [docs/assets/social-preview.png](./assets/social-preview.png) under **Settings → General → Social preview**.
- **Repository Topics** (copy-paste into GitHub **About → Topics**):
  `ai-security`, `llm-agents`, `zero-trust`, `open-policy-agent`, `langchain`, `autogen`, `crewai`, `prompt-injection`, `golang`, `cybersecurity`
- **Features**: Enable **GitHub Discussions** and **Private Vulnerability Reporting**.

## 2. Three "Good First Issues" to Pin

The v1.0 issues (Mistral judge, Helm chart, Grafana dashboard) shipped in v1.1. New ones:

### Issue 1: Add a Gemini judge to the Asymmetric LLM Council
- **Labels**: `good first issue`, `help wanted`, `enhancement`
- **Body**: Add `GEMINI_API_KEY` / `AEGIS_GEMINI_MODEL` in `internal/config/config.go` and a `queryGemini` voter in `internal/council/council.go` built on `postJSON`, with an `httptest` fake provider in `council_test.go` (approve, veto, HTTP error, garbage reply).

### Issue 2: Phone-number and passport redaction with validation
- **Labels**: `good first issue`, `help wanted`, `dlp`
- **Body**: Add `secretRules` entries in `internal/sanitizer/sanitizer.go` with a `Validate` function that cuts false positives, plus positive and negative cases in `evasion_test.go`.

### Issue 3: SIEM exporter for the audit ledger
- **Labels**: `good first issue`, `help wanted`, `observability`
- **Body**: Stream sealed `AuditEvent`s from `internal/audit` to an S3 bucket or Splunk HEC endpoint, keeping `prev_hash`/`record_hash` so the chain can be verified downstream with `internal/audit/chain.Verify`.

## 3. Launch Copy (Day 1 & Day 2)
- **Hacker News (`Show HN`)**:
  `Show HN: Aegis – Open-source Zero-Trust kill-switch and OPA policy gate for AI agents`
- **Reddit (`r/MachineLearning`, `r/LocalLLaMA`, `r/cybersecurity`)**:
  Attach [docs/assets/demo-killswitch.gif](./assets/demo-killswitch.gif) showing the sub-50ms rogue-agent isolation.
- **Technical Deep-Dive Article**:
  *"How we built a sub-50ms Kill-Switch for Rogue AI Agents using Go, OPA, and Asymmetric LLMs"*
