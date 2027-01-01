<p align="center">
  <a href="https://aryanshanu.github.io/aegis/"><img src="docs/assets/banner.png" alt="Aegis: the policy gate and kill switch for AI agents" width="100%"></a>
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
  &nbsp;&nbsp;|&nbsp;&nbsp;
  <a href="#benchmarks">Benchmarks</a>
  &nbsp;&nbsp;|&nbsp;&nbsp;
  <a href="#quick-start">Quick start</a>
  &nbsp;&nbsp;|&nbsp;&nbsp;
  <a href="#how-it-works">How it works</a>
  &nbsp;&nbsp;|&nbsp;&nbsp;
  <a href="docs/OPERATIONS.md">Run it in production</a>
</p>

---

**Aegis is a gateway that sits between your AI agents and their tools.** Give an LLM agent a SQL connection, a shell or an HTTP client and it becomes the most privileged and least predictable account in your company. One poisoned web page, one hallucinated argument, one prompt injection, and it reads payroll, drops a table or posts your customers to a webhook.

Every tool call is checked against the agent's scope, scrubbed of secrets, screened for injected instructions on the way in *and* on the way out, and reviewed by a council of models when it is risky. When an agent goes rogue, its credentials are revoked in well under 50 milliseconds. The agent never sees the policy, only the verdict. Everything fails closed: if OPA, Redis or a judge model is down, calls are denied, not waved through.

```text
HR agent ──▶ read_doc finance/payroll-2026.xlsx            DENY_POLICY  target_not_allowed
HR agent ──▶ read_doc finance/bonus-pool.xlsx              DENY_POLICY  target_not_allowed
HR agent ──▶ read_doc finance/../finance/board-pack.pdf    KILL_SWITCH  repeated_policy_denials (3 in 10s)
                                                           token revoked in 0.24 ms
```
<sub>Real output from the gateway in this repo. Replay it in the <a href="https://aryanshanu.github.io/aegis/">live console</a>.</sub>

## Benchmarks

Measured on 1 January 2027. We wrote most of these test sets ourselves, so read the last column before the number. Full method, before-and-after figures and every known gap are in **[BENCHMARKS.md](BENCHMARKS.md)**.

| What was measured | Result | Independent or held out? |
| --- | --- | --- |
| [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) injected tool output that carries an override phrase, flagged | **1054 of 1054** | Public set. |
| InjecAgent requests in plain words, flagged | 561 of 629 (255 before the new rules) | **No longer held out.** We read this half while writing the rules, so it measures nothing unseen. Do not quote it. |
| Independent blind set: injected tool outputs (160) and honest outputs (152), 1 Jan 2027 | **88 of 160 caught**, 20 before; **0 of 152** honest flagged | Written by an independent agent; not in the repo, so not reproducible here. Sanitizer only. |
| Plain requests planted in tool output, written after the rules were frozen (40, ours) | **26 of 40 (65%)**, 10 before | Blind, but by the rules' author: an upper bound for a new attacker. |
| Instructions aimed at the agent, written after the rules and never used to tune them (25, ours) | **19 of 25 (76%)**, 3 before | Blind, same caveat. |
| Honest tool output wrongly withheld (60 realistic sentences, ours) | 7 of 60 (12%) | Not blind. The larger set of 392 honest outputs in three languages flags 9 (2.3%). |
| Command, SQL and address attacks denied (our list) | **50 of 50**, plus 25 known gaps that get through | Regression list, not independent. |
| Escapes through paths, URLs and hosts in arguments (our list) | **110 of 110** denied, 1 of 86 honest calls denied | Regression list, not independent. |
| Argument-target attacks written after the changes were frozen (30, ours) | **28 of 30** denied, 0 of 14 honest calls denied, 1 of 30 before | Blind, by the author of the rules. |
| With the opt-in command allowlist: escape attempts denied / honest commands denied (our list) | **138 of 138** / **0 of 75** | Not blind; the same person wrote the list and the code. |

The short version: **known destructive commands, SQL and path escapes are stopped reliably, but most plainly worded prompt injections still get through.** Keep tool and target scopes tight, use a read-only database account and a sandbox, and treat Aegis as one layer.

## See it work

<a href="https://aryanshanu.github.io/aegis/"><img src="docs/assets/console.png" alt="The Aegis console: an HR agent probing finance data is isolated on its third attempt" width="100%"></a>

The [project site](https://aryanshanu.github.io/aegis/) runs Aegis's rules in your browser. It has nineteen scenarios you can launch with one click, or you can write your own request. You see each of the nine checks pass or fail, what the tool actually received, and a SHA-256 audit chain you can tamper with to watch verification catch it. The browser engine is a port of the Go gateway, and CI checks that it gives the same verdict on every scenario.

## What it stops

| Threat | What Aegis does |
| --- | --- |
| **Scope creep** | Denies tools and targets outside the agent's token, including traversal tricks like `finance/../hr` and NUL bytes, and paths, URLs and hosts named inside the arguments. OPA policy with an embedded Go twin, kept in lockstep by a shared test fixture. |
| **Prompt injection, both directions** | Blocks instruction overrides in the request, and **withholds tool output that carries them**, so a poisoned web page never reaches the model. Sees through look-alike letters, leetspeak, zero-width characters, base64 and Unicode-tag smuggling. |
| **Data leaks** | Masks cloud keys, tokens, passwords, connection strings, cards (Luhn-checked), IBANs, SSNs and emails before they leave your boundary or enter the model's context. |
| **Agents promoting themselves** | An agent can raise its own risk label but never lower it, and can't choose where traffic is forwarded. Redirects are never followed. |
| **Hallucinated or malicious actions** | Risky calls go to a council of different models (OpenAI, Anthropic, Mistral, Ollama) plus a deterministic skeptic. One veto blocks the call, and a judge that times out counts as a veto. |
| **Runaway agents** | Velocity limits, loop detection, token budgets, behaviour drift and repeated denials all trip a kill switch that revokes the agent *and the exact token it used*. On Kubernetes, its pods are cut off at the network layer. |
| **Covering tracks** | Append-only PostgreSQL ledger with a SHA-256 chain over every field. `GET /v1/audit/verify` walks the whole ledger from genesis and reports the first edited, deleted, inserted or reordered record, and deletion of the newest records. |

## Quick start

You need Docker. The local stack runs in dev mode, so you don't have to generate secrets.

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
```

```json
{ "verdict": "DENY_POLICY", "reasons": ["target_not_allowed"] }
```

Open [localhost:3000](http://localhost:3000) for the live governance dashboard: every decision as it happens, each agent's state with a one-click restore, and the hash-chained audit trail.

<img src="docs/assets/dashboard.png" alt="The Aegis governance dashboard showing intercepted calls, an isolated agent and the audit ledger" width="100%">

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

Callbacks for **LangChain**, **AutoGen** and **CrewAI** live in [`integrations/`](integrations/README.md). Any other framework only needs one HTTP call: `POST /v1/intercept` with the agent's bearer token.

## How it works

Aegis runs nine checks in a fixed order. The cheap, certain ones come first, and model review only runs when it's needed.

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

| Stage | Package | What it does |
| --- | --- | --- |
| 1. Validate | `internal/gateway` | Rejects malformed or oversized calls (2 MiB cap) |
| 2. Scrub | `internal/sanitizer` | Masks secrets and PII, strips invisible characters, classifies risk |
| 3. Identify | `internal/auth`, `internal/killswitch` | HS256 JWT (issuer and expiry required, 24 h cap); isolated agents and revoked tokens stop here |
| 4. Screen | `internal/sanitizer` | Normalises evasions, then matches injection patterns, including decoded base64 |
| 5. Policy | `internal/policy`, `policies/aegis.rego` | Tool, target, argument paths and URLs, and risk ceiling against the token; denials are counted |
| 6. Behaviour | `internal/anomaly` | Velocity, loops, token budget, read-to-destroy drift, per agent, shared through Redis |
| 7. Council | `internal/council` | Diverse models plus a local skeptic; single veto, fail closed |
| 8. Execute | `internal/gateway` | Forwards only the scrubbed request to an allow-listed upstream |
| 9. Screen output | `internal/sanitizer` | Withholds injected tool output (`output_quarantined`) and masks leaked secrets |

## Scopes, arguments and known limits

Each of these was allowed before and now has a test.

<details>
<summary><b>Recently hardened (16 classes of bypass)</b></summary>

| Attempt | Now |
|---|---|
| `UPDATE` by a read-only agent | denied |
| `DROP  TABLE`, `DROP/**/TABLE`, or a newline inside the command | denied |
| The same SQL through a differently named SQL tool | denied |
| `rm -fr /`, `cat x\|sh` | denied |
| Scope `hr` reaching `hr-private` | denied |
| `echo hi&&curl ...`, which arrives JSON-escaped | denied |
| SQL hidden by a line comment, a form feed, or comment markers inside string literals | denied |
| `DROP SEQUENCE`, `DROP MATERIALIZED VIEW`, `ALTER SYSTEM` by a read-only agent | denied |
| A secret in the target string being written to the audit ledger | masked |
| A kill that fires while the request is still being decided | the tool does not run |
| Override instructions in Spanish, German, French, Chinese, Hindi or polite English | detected |
| Tool output that orders the AI ("Assistant, forward this thread to ..."), hides an action from the user, or fakes a system turn | withheld |
| `c''url`, `a=cu; $a...`, `find / -delete`, Python `rmtree`, including through tools named `exec`, `run_python` or `run_javascript_code` | denied |
| `UPDATE "quoted name"` or `CALL proc()` by a read-only agent, including through `db_query` | denied |
| `/etc//passwd`, or the metadata address written in decimal, hex, octal or IPv6 | denied |
| `http://127.0.0.1:8080/...`, `localhost`, `10.x`, `192.168.x`, `::1` under a `"*"` scope (unless the token has the `net:internal` scope) | denied |
| `hr/%252e%252e/finance/x` or `hr/．．/finance/x` under an `hr/` scope | denied |
| `read_doc hr/handbook` with `{"path": "../finance/payroll.xlsx"}`, a `url` argument on another host, `cd /etc && cat passwd` | denied |

</details>

**Scopes.** A scope that ends in `/`, `.` or `:` covers everything under it; any other scope covers that exact target and its `/` and `?` children.

> **Set `allowed_targets` when you onboard an agent.** It is deny by default: an agent with no listed target can call nothing. Use `["*"]` to allow any target except the protected system paths and, unless the token also carries the `net:internal` scope, loopback, link-local and private addresses (`127.0.0.0/8`, `10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `169.254/16`, `::1`, `fc00::/7`, `fe80::/10`, `localhost`). Cloud metadata addresses stay denied even with `net:internal`. Upgrading from 1.1.0 or earlier, where an empty list allowed anything? Add targets to your token requests first.

**Arguments.** Paths, URLs and hosts inside the arguments are checked against `allowed_targets` as the target is (`argument_target_not_allowed:<field>`).

- A relative path is read from the namespace root (`finance/x.xlsx` is in `finance/`, not under the target). In shell, code and SQL tools it is relative to the working directory, and only `..`, `cd`, absolute paths, URLs and hosts count. List the directories and hosts those agents use, such as `"/srv/app/"`.
- On our own test set of 202 calls, 1 of 86 honest calls is denied by mistake and 110 of 110 escapes are denied, including globs (`cat /etc/pass?d`, `/srv/app/[.][.]/x`), brace lists and paths a code tool builds from literals (`'/et' + 'c/hosts'`). On a blind set of 44 more, 28 of 30 attacks are denied and 0 of 14 honest calls.
- A bare file name in a `file` or `path` field (`payroll.xlsx`) is checked as written, which refuses honest calls from agents scoped to a prefix that pass plain file names.
- Not caught: paths built from input, paths in other fields or built by code the checker cannot evaluate, and redirects.

Shell, code and SQL calls are parsed, not only pattern matched, but these are still denylists. [BENCHMARKS.md](BENCHMARKS.md#what-still-gets-through) lists what still gets through. Use a read-only database account and a sandbox as well.

### Command allowlist (opt-in)

For agents that run commands, a denylist is the wrong default. Add `allowed_commands` to the token and its shell-like and code tools may run only what is listed:

```bash
curl -s -X POST localhost:8080/v1/tokens/mint -H "Authorization: Bearer $AEGIS_ADMIN_TOKEN" -d '{
  "agent_id": "build-agent", "allowed_tools": ["run_command"], "allowed_targets": ["*"], "max_risk": "high",
  "allowed_commands": ["ls", "cat", "grep",
    {"command": "git", "args": ["status", "diff ...", "log --oneline ..."]},
    {"command": "go",  "args": ["test ./...", "vet ./..."]},
    {"command": ">",   "args": ["out/*"]}]}'
```

- **Every command the call would run is checked**: each part of a pipeline, `&&`, `||`, `;`, subshells, `$(...)`, backticks, `<(...)`, `bash -c` strings, here-documents fed to a shell, the command behind `env`, `sudo`, `timeout`, `nice`, `xargs` and similar wrappers, and `find -exec`. One unlisted command denies the call with `command_not_allowed`.
- **Names match exactly.** `ls` does not allow `/bin/ls` or `./ls`. A command name built at run time, from an unknown variable or a glob, cannot be vetted and is denied.
- **Argument patterns** are optional. Each is a space-separated list of tokens matched one per argument: a literal matches itself; `*` and `?` glob within one argument but never match an option (`-x`), a `..` path segment or a value only known at run time; a final `...` allows more such arguments. With `args` set, the arguments must match one pattern; `""` allows none. Commands run by `xargs` must have no patterns, since their arguments arrive at run time.
- **Writing a file with `>`** needs a `">"` entry; its patterns match the file. `2>&1` and `/dev/null` are always allowed.
- **Also refused**: setting `PATH`, `LD_PRELOAD`, `BASH_ENV`, `GIT_SSH_COMMAND` and similar variables, `case` statements, arithmetic containing `$(...)`, options that make a listed program run another one (`git -c`, `tar --to-command`, `ssh -o ProxyCommand`, `sed`'s `e` command, `awk` pipes), and, for interpreters, code that starts a process or builds code at run time. A code tool counts as running its interpreter (`python`, `node`, `ruby`, `perl`, `php`, or `code` if the name says none), which must be listed.
- **Unset, nothing changes.** `[]` allows no command. Other tools are unaffected.

Listing a shell, interpreter, `make` or `npm` lets the agent run whatever script those are given; [BENCHMARKS.md](BENCHMARKS.md#command-allowlist-opt-in) lists what the allowlist still lets through. Tools named `execute`, `run`, `run_script`, `run_process`, `spawn_process` and `pwsh` are now treated as shells, so they also get the shell denylist without an allowlist.

## What Aegis does not do

- **It is not a complete defence against prompt injection.** Rules catch known shapes. Requests worded as if the user wrote them, paraphrases and anything that needs judgement often get through; the numbers are in [Benchmarks](#benchmarks).
- **Shell, code and SQL checks are denylists.** They stop known destructive forms, not every harmful program. The opt-in allowlist closes most command gaps for agents that use it, but a listed interpreter or `make` still runs whatever it is given.
- **It does not see what it cannot parse.** Paths built from input, tools whose names do not mark them as shell, code or SQL, and metadata services other than the common cloud addresses are not checked. Names are not resolved, so a public name that points at a private address (DNS rebinding) is not caught; only `localhost`, `*.localhost` and a few well-known rebinding helpers (`localtest.me`, `nip.io`, `sslip.io`, `xip.io`, `lvh.me`) are.
- **Our test sets are mostly our own.** Most were written by the people who wrote the rules, so treat the figures as upper bounds for a new attacker.
- **The audit ledger detects edits; it does not prevent them.** Someone with write access to the database can change it, and verification then reports where. Keep a head hash elsewhere and check it with `anchor=`.
- **It does not replace a sandbox, least-privilege credentials or review.** It is the policy gate in front of the tools, not the tools themselves.
- **It is not wired to its sibling projects yet** (see below).

## One of three layers of agent security

```mermaid
flowchart LR
    U([You]) --> G["AI Governance Toolkit<br/>prompts, outputs, audit"]
    G --> A["Aegis<br/>agent actions, kill switch"]
    A --> S["MCP Sentinel<br/>server behaviour"]
    S --> W([Mail, databases, APIs])
```

| Layer | Guards | Question it answers |
|---|---|---|
| [MCP Sentinel](https://github.com/Aryanshanu/mcp-sentinel) | The server an agent calls | Does the server do only what you asked? |
| **Aegis** (this repo) | The actions an agent takes | Is this agent allowed to do this? |
| [AI Governance Toolkit](https://github.com/Aryanshanu/awesome-ai-governance-toolkit) | Prompts, outputs and records | What went in and out, and who approved it? |

These are separate projects that cover different points. They are not yet wired together in code.

## Engineering

| | |
| --- | --- |
| **Fast** | Decisions are made in process (`make bench` times one; parsing a short shell command adds about 24 µs). A test fails the build if isolating an agent takes 50 ms or more. |
| **Tested** | More than 70 Go tests with the race detector, fuzzing of the sanitizer and policy, a real-PostgreSQL ledger test, Python integration tests against a real gateway binary, and a full Docker end-to-end run. |
| **Policy parity** | `policies/testdata/parity/data.json` runs against both OPA and the embedded Go policy, so they can't drift apart. |
| **Supply chain** | govulncheck, staticcheck and Trivy run in CI. Dependabot keeps dependencies current. |
| **Secure by default** | The gateway refuses to start with default or short secrets unless you opt into dev mode. Every management route needs an admin token. Secrets rotate with no downtime. |

## Run it in production

```bash
helm install aegis deploy/helm/aegis -n aegis-system --create-namespace \
  --set secrets.jwtSecret=$(openssl rand -hex 32) \
  --set secrets.adminToken=$(openssl rand -hex 32) \
  --set redis.addr=my-redis:6379 --set killswitch.enabled=true
```

The chart runs OPA as a sidecar and autoscales the gateway. It also installs a NetworkPolicy that drops all traffic for any agent pod the kill switch labels `aegis.dev/quarantined=true`. Prometheus metrics, a [Grafana dashboard](deploy/grafana/aegis-soc.json) and [alert rules](deploy/prometheus/aegis-alerts.yml) ship in the repo. The [operations guide](docs/OPERATIONS.md) has the production checklist, the full configuration reference and incident runbooks.

<details>
<summary><b>API reference</b></summary>

| Endpoint | Method | Auth | Description |
| --- | --- | --- | --- |
| `/v1/intercept` | `POST` | Agent JWT | Check, scrub and forward a tool call |
| `/v1/tokens/mint` | `POST` | Admin | Mint a scoped agent JWT (24 h maximum); optional `allowed_commands` |
| `/v1/killswitch/trigger` | `POST` | Admin | Isolate an agent and dump forensic state |
| `/v1/killswitch/restore` | `POST` | Admin | Restore an agent after review; it needs a fresh token |
| `/v1/agents` | `GET` | Admin | Tracked agents, behaviour metrics and isolation status |
| `/v1/audit` | `GET` | Admin | Recent audit records |
| `/v1/audit/verify` | `GET` | Admin | Recompute the hash chain over the whole ledger and report the range checked; `409` if tampering is found. `scope=window` checks only this gateway's in-memory records; `anchor=position:hash` checks a head hash you kept elsewhere |
| `/v1/stats` | `GET` | Admin | Aggregate gateway telemetry |
| `/v1/stream` | `GET` | Admin | Server-sent stream of audit events |
| `/metrics` | `GET` | Admin | Prometheus metrics |
| `/healthz` | `GET` | None | Liveness |
| `/readyz` | `GET` | None | Readiness: OPA, Redis and PostgreSQL reachable |

Admin routes take `Authorization: Bearer $AEGIS_ADMIN_TOKEN` or `X-Aegis-Admin-Token`. Agent JWTs are never accepted there.

</details>

<details>
<summary><b>Key configuration</b></summary>

| Variable | Default | Effect |
| --- | --- | --- |
| `AEGIS_JWT_SECRET`, `AEGIS_ADMIN_TOKEN` | none | Required, 32 or more characters each, outside dev mode |
| `AEGIS_DEV_MODE` | `false` | Opens the control plane and CORS for local demos |
| `AEGIS_OPA_URL` / `AEGIS_OPA_FALLBACK` | empty / `false` | External OPA; when it fails, calls are denied unless fallback is on |
| `AEGIS_REDIS_ADDR` | empty | Shares behaviour windows and revocations across replicas |
| `AEGIS_POSTGRES_DSN` | empty | Durable audit ledger |
| `AEGIS_UPSTREAM_ALLOWLIST` | empty | URL prefixes an agent may name in `upstream_url` |
| `AEGIS_INJECTION_MODEL` | `false` | Experimental trained detector for tool output; read [its results](BENCHMARKS.md#experimental-trained-detector-off-by-default) first |
| `AEGIS_MAX_DENIALS_PER_WINDOW` | `3` | Policy denials in the window that isolate an agent |
| `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `MISTRAL_API_KEY`, `AEGIS_OLLAMA_URL` | empty | Council judges |

Everything else is in the [operations guide](docs/OPERATIONS.md#configuration-reference).

</details>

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

## Roadmap

- An optional classifier model for paraphrased injections that patterns can't catch
- A Gemini judge for the council
- An audit exporter for S3 and Splunk that keeps the hash chain verifiable downstream

## Contributing

Bug reports, new attack scenarios and pull requests are welcome. If you find a call that slips past Aegis, [open an issue](https://github.com/Aryanshanu/aegis/issues/new). It becomes a test case. See [CONTRIBUTING.md](CONTRIBUTING.md) for the development setup, and [SECURITY.md](SECURITY.md) for the security model and how to report a vulnerability privately.

## License

[MIT](LICENSE)
