<p align="center">
  <a href="https://aryanshanu.github.io/aegis/"><img src="docs/assets/hero.svg" alt="Aegis: the policy gate and kill switch for AI agents. 88 of 160 independent injections caught, 0 of 152 honest outputs flagged, 28 of 30 blind argument attacks denied, independent review about 7.0 of 10 on commit 6284848. The independent set was last run on commit cabe633." width="100%"></a>
</p>

<p align="center">
  <a href="https://github.com/Aryanshanu/aegis/actions/workflows/ci.yml"><img src="https://github.com/Aryanshanu/aegis/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://goreportcard.com/report/github.com/Aryanshanu/aegis"><img src="https://goreportcard.com/badge/github.com/Aryanshanu/aegis" alt="Go Report Card"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/Aryanshanu/aegis?color=23215A" alt="Go version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-23215A" alt="MIT license"></a>
  <a href="https://aryanshanu.github.io/aegis/"><img src="https://img.shields.io/badge/try_it-live_console-C8305F" alt="Live console"></a>
</p>

<p align="center">
  <b><a href="https://aryanshanu.github.io/aegis/">Try to break it</a></b>
  &nbsp;|&nbsp; <a href="#the-score">Score</a>
  &nbsp;|&nbsp; <a href="#quick-start">Quick start</a>
  &nbsp;|&nbsp; <a href="#architecture">Architecture</a>
  &nbsp;|&nbsp; <a href="docs/OPERATIONS.md">Production</a>
</p>

**Aegis is a gateway between your AI agents and their tools.** Every tool call is checked against the agent's scope, scrubbed of secrets, screened for injected instructions on the way in and on the way out, and reviewed by a council of models when it is risky. A rogue agent loses its credentials in well under 50 ms. Gateway dependencies (OPA, Redis, judges) fail closed.

```text
HR agent ──▶ read_doc finance/payroll-2026.xlsx            DENY_POLICY  target_not_allowed
HR agent ──▶ read_doc finance/bonus-pool.xlsx              DENY_POLICY  target_not_allowed
HR agent ──▶ read_doc finance/../finance/board-pack.pdf    KILL_SWITCH  repeated_policy_denials (3 in 10s)
```

## The score

Measured on 1 January 2027 on the current code, except the two independent-set rows, which were last run on commit cabe633 and not re-run after later rule changes. Read the last column before the number: most of our test sets were written by the people who wrote the rules, so treat those as upper bounds for a new attacker.

| What we measured | Score | Who wrote the test |
| --- | --- | --- |
| Injected tool outputs caught, 160 attacks | **88 of 160** | Independent agent who had not seen the rules; rules later extended, so no longer blind; sanitizer only; not in this repo. Last run on commit cabe633, not re-run after later rule changes |
| Honest tool outputs wrongly flagged, 152 | **0 of 152** | Same independent set, same commit cabe633 |
| [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) injected requests with an override phrase | **1054 of 1054** | Public dataset |
| Plain requests planted in tool output, 40 | **26 of 40** (65%) | Blind, written by us after the rules were frozen |
| Attacks on paths, URLs and hosts in arguments, 30 | **28 of 30** denied, 0 of 14 honest calls denied | Blind, written by us |
| Honest tool output withheld | 7 of 60 (12%), 9 of 392 (2.3%) | Ours, used for tuning |
| Command, SQL and address attacks | **63 of 63** denied, 0 of 22 honest calls denied | Ours (regression list) |
| Independent review | **about 7.0 of 10** | **Independent** reviewer, on commit 6284848 |

**In short:** known destructive commands, SQL and path escapes are stopped reliably, but plainly worded prompt injections still get through. Keep scopes tight, use a read-only database account and a sandbox, and treat Aegis as one layer. Method, every dataset and every known gap: **[BENCHMARKS.md](BENCHMARKS.md)**.

## Quick start

You need Docker. The local stack runs in dev mode, so there are no secrets to generate.

```bash
git clone https://github.com/Aryanshanu/aegis && cd aegis
docker compose up -d --build        # gateway :8080, dashboard :3000, OPA, Redis, PostgreSQL
python examples/test_agent.py       # a safe call, three attacks, then a call from the isolated agent
```

Then send your own call:

```bash
TOKEN=$(curl -s localhost:8080/v1/tokens/mint -d '{"agent_id":"hr-agent","allowed_tools":["read_doc"],"allowed_targets":["hr/"],"max_risk":"medium"}' | jq -r .token)

curl -s localhost:8080/v1/intercept -H "Authorization: Bearer $TOKEN" \
  -d '{"tool":"read_doc","target":"finance/payroll-2026.xlsx"}' | jq '{verdict, reasons}'
# { "verdict": "DENY_POLICY", "reasons": ["target_not_allowed"] }
```

<a href="https://aryanshanu.github.io/aegis/"><img src="docs/assets/console.png" alt="The Aegis console: an HR agent probing finance data is isolated on its third attempt" width="100%"></a>

The [project site](https://aryanshanu.github.io/aegis/) runs Aegis's rules in your browser: nineteen scenarios, each of the nine checks visible, and a SHA-256 audit chain you can tamper with to watch verification catch it.

## Architecture

```mermaid
flowchart LR
    A[Agent] -->|tool call + scoped JWT| V[1 Validate]
    V --> S[2 Scrub secrets]
    S --> I[3 Verify token]
    I --> J[4 Screen for injection]
    J --> P[5 OPA policy]
    P --> B[6 Behaviour]
    B --> C[7 LLM council]
    C --> X[8 Execute]
    X --> O[9 Screen output]
    O -->|scrubbed result| A
    P -. repeated denials .-> K[[Kill switch]]
    B -. loop, burst, budget .-> K
    C -. veto .-> K
    K --> L[(Hash-chained audit ledger)]
    O --> L
```

Cheap, certain checks run first; model review runs last and only when needed. The agent never sees the policy, only the verdict.

## What you get

| | |
| --- | --- |
| **Scope enforcement** | Tools, targets, and every path, URL and host named in the arguments are checked against the agent's token. Traversal, encodings and internal addresses are denied. |
| **Injection screening, both ways** | Overrides in the request, and tool output that carries them, are blocked or withheld. Look-alike letters, base64, zero-width text and several languages are handled. |
| **Secret masking** | Cloud keys, tokens, passwords, connection strings, cards, IBANs, SSNs and emails are masked before they leave your boundary or reach the model. |
| **Parsed commands** | Shell, code and SQL calls are parsed, not only pattern matched. An opt-in allowlist limits what an agent may run at all. |
| **LLM council** | Risky calls go to different models plus a deterministic skeptic. One veto blocks, and a timeout counts as a veto. |
| **Kill switch** | Revokes the agent and the exact token it used; on Kubernetes its pods are cut off at the network layer. |
| **Tamper-evident audit** | Append-only PostgreSQL ledger with a SHA-256 chain. `GET /v1/audit/verify` reports the first broken record. |
| **Fails closed** | If OPA, Redis or a judge is down, calls are denied. It refuses to start with weak secrets outside dev mode. |

Scopes, argument checks and the allowlist are explained in the **[policy reference](docs/POLICY_REFERENCE.md)**.

## Plug it into your agent

<table>
<tr><td width="50%" valign="top">

**Go**

```go
import "github.com/Aryanshanu/aegis/pkg/aegis"

client := aegis.NewClient(url, agentToken)
resp, err := client.Execute(ctx, aegis.ToolCallRequest{
    Tool:   "read_doc",
    Target: "hr/handbook/leave-policy",
})
if errors.Is(err, aegis.ErrBlocked) {
    log.Println(resp.Verdict, resp.Reasons)
}
```

</td><td width="50%" valign="top">

**Python**

```python
from integrations import AegisClient, AegisSecurityError

aegis = AegisClient(url, agent_token=TOKEN)
try:
    aegis.intercept(tool="execute_sql",
                    target="finance/ledger",
                    arguments={"sql": "SELECT ..."},
                    raise_on_quarantine=True)
except AegisSecurityError as blocked:
    print(blocked.verdict, blocked.reasons)
```

</td></tr>
</table>

Callbacks for **LangChain**, **AutoGen** and **CrewAI** live in [`integrations/`](integrations/README.md). Any other framework needs one HTTP call: `POST /v1/intercept` with the agent's bearer token.

## What it does not do

- **It is not a complete defence against prompt injection.** Rules catch known shapes; paraphrases and requests worded as if the user wrote them often get through.
- **Shell, code and SQL checks are denylists.** They stop known destructive forms, not every harmful program. The opt-in allowlist closes most command gaps.
- **It does not see what it cannot parse.** Paths built from input, tools whose names do not mark them as shell, code or SQL, and DNS rebinding are not caught.
- **Our test sets are mostly our own.** Treat the figures as upper bounds for a new attacker.
- **The audit ledger detects edits; it does not prevent them.** Keep a head hash elsewhere and check it with `anchor=`.
- **It does not replace a sandbox, least-privilege credentials or review.** The full list of known gaps is in [BENCHMARKS.md](BENCHMARKS.md#what-still-gets-through).

## One of three layers of agent security

| Layer | Guards | Question it answers |
|---|---|---|
| [MCP Sentinel](https://github.com/Aryanshanu/mcp-sentinel) | The server an agent calls | Does the server do only what you asked? |
| **Aegis** (this repo) | The actions an agent takes | Is this agent allowed to do this? |
| [AI Governance Toolkit](https://github.com/Aryanshanu/awesome-ai-governance-toolkit) | Prompts, outputs and records | What went in and out, and who approved it? |

Separate projects, not yet wired together in code.

## Run it in production

```bash
helm install aegis deploy/helm/aegis -n aegis-system --create-namespace \
  --set secrets.jwtSecret=$(openssl rand -hex 32) \
  --set secrets.adminToken=$(openssl rand -hex 32) \
  --set redis.addr=my-redis:6379 --set killswitch.enabled=true
```

OPA runs as a sidecar, the gateway autoscales, and a NetworkPolicy drops all traffic for any agent pod the kill switch labels `aegis.dev/quarantined=true`. Metrics, a [Grafana dashboard](deploy/grafana/aegis-soc.json) and [alert rules](deploy/prometheus/aegis-alerts.yml) ship in the repo. See the [operations guide](docs/OPERATIONS.md) and the [API and configuration reference](docs/API_AND_CONFIG.md).

## Project layout

```text
cmd/            gateway, kill-switch daemon, terminal console
internal/       sanitizer, auth, policy, anomaly, council, killswitch, audit, gateway
pkg/aegis/      public Go SDK
policies/       Rego policy, tests and the OPA/Go parity fixture
integrations/   Python client and LangChain, AutoGen, CrewAI callbacks
deploy/         Helm chart, Kubernetes manifests, Grafana, Prometheus, init.sql
web/            React governance dashboard
site/           the interactive project site and its in-browser engine
```

## Contributing

Bug reports, attack scenarios and pull requests are welcome. If you find a call that slips past Aegis, [open an issue](https://github.com/Aryanshanu/aegis/issues/new); it becomes a test case. See [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md) for the security model and private vulnerability reports. Releases are listed in [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE)
