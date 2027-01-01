# Operating Aegis in production

## Production checklist

- [ ] `AEGIS_JWT_SECRET` and `AEGIS_ADMIN_TOKEN` are random values of at least 32 characters (`openssl rand -hex 32`). The gateway refuses to start otherwise.
- [ ] `AEGIS_DEV_MODE` is unset or `false`.
- [ ] OPA is configured (`AEGIS_OPA_URL`) and `AEGIS_OPA_FALLBACK=false`, so an OPA outage denies calls instead of silently switching to the embedded default policy.
- [ ] Redis is configured (`AEGIS_REDIS_ADDR`) whenever more than one gateway replica runs. Velocity windows, denial counts and kill-switch revocations are shared through it; without it each replica only knows what it saw itself.
- [ ] PostgreSQL is configured (`AEGIS_POSTGRES_DSN`) and `deploy/init.sql` has been applied (re-apply it on upgrade; it is idempotent). Alert on `aegis_audit_persist_failures_total`.
- [ ] `AEGIS_UPSTREAM_ALLOWLIST` lists the only tool endpoints agents may name in `upstream_url`.
- [ ] `AEGIS_CORS_ORIGINS` lists the dashboard origin, if the dashboard is served from another origin.
- [ ] The load balancer routes on `/readyz`, not `/healthz`.
- [ ] Prometheus scrapes `/metrics` with the admin token, and `deploy/prometheus/aegis-alerts.yml` is loaded.
- [ ] Agent workloads carry the label `aegis.agent_id=<id>` so the kill switch can find them.

## Configuration reference

| Variable | Default | Purpose |
| --- | --- | --- |
| `AEGIS_LISTEN_ADDR` | `:8080` | Listen address |
| `AEGIS_JWT_SECRET` | dev value | HS256 key for agent tokens (≥ 32 chars outside dev mode) |
| `AEGIS_ADMIN_TOKEN` | empty | Control-plane bearer token (≥ 32 chars outside dev mode) |
| `AEGIS_JWT_PREVIOUS_SECRETS` | empty | Comma-separated old JWT secrets still accepted while rotating (drop after 24h) |
| `AEGIS_ADMIN_TOKEN_PREVIOUS` | empty | Comma-separated old admin tokens still accepted while rotating |
| `AEGIS_DEV_MODE` | `false` | Open control plane, wildcard CORS, dev secrets allowed |
| `AEGIS_OPA_URL` / `AEGIS_OPA_POLICY_PATH` | empty / `/v1/data/aegis/authz/decision` | External OPA |
| `AEGIS_OPA_FALLBACK` | `false` | Use the embedded policy when OPA fails |
| `AEGIS_REDIS_ADDR` / `AEGIS_REDIS_PASSWORD` | empty | Shared anomaly and revocation state |
| `AEGIS_POSTGRES_DSN` | empty | Durable audit ledger |
| `AEGIS_AUDIT_HMAC_KEY` | empty | Opt-in: seal the audit chain with HMAC-SHA256 instead of plain SHA-256 (at least 16 characters; a shorter non-empty value makes the gateway refuse to start, so the chain is never unkeyed by accident). Enable it on a new ledger; see "Keyed audit chain" below |
| `AEGIS_UPSTREAM_URL` | empty | Default tool executor; empty returns a sandbox acknowledgement |
| `AEGIS_UPSTREAM_ALLOWLIST` | empty | URL prefixes allowed in a request's `upstream_url` |
| `AEGIS_CORS_ORIGINS` | empty | Allowed browser origins |
| `AEGIS_FORENSIC_DIR` | `forensics` | Kill-switch forensic dumps (mode 0600) |
| `AEGIS_VELOCITY_WINDOW_SEC` | `10` | Sliding window for velocity and denial counting |
| `AEGIS_MAX_REQ_PER_WINDOW` | `15` | Calls per window before the kill switch fires |
| `AEGIS_MAX_DENIALS_PER_WINDOW` | `3` | Policy denials per window before the kill switch fires (`0` disables) |
| `AEGIS_MAX_PAYLOAD_BYTES` | `65536` | Payload size that flags (does not kill) |
| `AEGIS_MAX_TOKEN_BUDGET` / `AEGIS_TOKEN_BUDGET_WINDOW_SEC` | `100000` / `3600` | Token budget per agent per window |
| `AEGIS_DRIFT_THRESHOLD` | `0.75` | Semantic drift score that flags a call for council review |
| `AEGIS_HIGH_RISK_TOOLS` | see `.env.example` | Tools that always go to the council |
| `AEGIS_ENABLE_LOCAL_SKEPTIC` | `true` | Deterministic council member |
| `AEGIS_COUNCIL_TIMEOUT_MS` | `4500` | Council deadline; a judge that misses it vetoes |
| `OPENAI_API_KEY`, `AEGIS_OPENAI_MODEL`, `AEGIS_OPENAI_BASE_URL` | | OpenAI or any OpenAI-compatible endpoint (Azure, vLLM) |
| `ANTHROPIC_API_KEY`, `AEGIS_ANTHROPIC_MODEL`, `AEGIS_ANTHROPIC_BASE_URL` | | Anthropic judge |
| `MISTRAL_API_KEY`, `AEGIS_MISTRAL_MODEL`, `AEGIS_MISTRAL_BASE_URL` | | Mistral judge |
| `AEGIS_OLLAMA_URL`, `AEGIS_OLLAMA_MODEL` | | Self-hosted judge |

Kill-switch daemon: `AEGIS_ISOLATION_MODE` (`lockfile`, `webhook`, `kubernetes`, `docker`), `AEGIS_ISOLATION_WEBHOOK_URL`, `AEGIS_AGENT_NAMESPACE`, `DOCKER_HOST`.

## Metrics

| Metric | Type | Meaning |
| --- | --- | --- |
| `aegis_requests_total`, `_allowed_total`, `_blocked_total` | counter | Calls intercepted |
| `aegis_decisions_total{verdict}` | counter | Calls by verdict |
| `aegis_decision_latency_seconds` | histogram | Full decision latency |
| `aegis_redactions_total` | counter | PII and secret redactions (inputs and outputs) |
| `aegis_ipi_detections_total` | counter | Prompt injection in inputs |
| `aegis_output_quarantines_total` | counter | Tool outputs withheld for prompt injection |
| `aegis_council_vetoes_total` | counter | Council vetoes |
| `aegis_killswitch_fired_total`, `aegis_killswitch_denial_kills_total` | counter | Kill-switch activations (all, and from repeated denials) |
| `aegis_agents_isolated` | gauge | Agents currently isolated on this replica |
| `aegis_policy_engine_errors_total` | counter | Failed OPA queries |
| `aegis_audit_persist_failures_total` | counter | Audit records that did not reach PostgreSQL |
| `aegis_audit_checkpoint_failures_total` | counter | Chain registrations or checkpoints that did not reach PostgreSQL |

Import `deploy/grafana/aegis-soc.json` into Grafana and load `deploy/prometheus/aegis-alerts.yml`.

## Runbooks

### Rotating secrets
1. Set the new value in `AEGIS_JWT_SECRET` (or `AEGIS_ADMIN_TOKEN`) and move the old one to `AEGIS_JWT_PREVIOUS_SECRETS` (or `AEGIS_ADMIN_TOKEN_PREVIOUS`). Roll the gateways.
2. Update operators and tooling to the new admin token; agents receive new tokens as they are re-minted.
3. After 24 hours (the maximum agent-token lifetime) remove the previous values and roll again.

### Redis is down
Revocation checks deny every call with `revocation_state_unavailable`, because another replica may have isolated the agent. This is deliberate; restore Redis to resume traffic.

### The kill switch fired
1. `GET /v1/agents` shows the isolated agent and the reason. Every decision is also logged as an `aegis decision` JSON line with its `event_id`.
2. Read the forensic dump named in the response (`kill_switch.dump_path`) and, in Kubernetes mode, the `aegis.dev/quarantine-reason` annotation on the agent's pods.
3. Decide. To restore: `POST /v1/killswitch/restore`, remove the `aegis.dev/quarantined` label from the pods, and mint a **new** token. The token in use when the kill switch fired stays revoked.

### `/v1/audit/verify` returns 409
The response lists the chains and positions it checked and, under `broken`, the first problem: its `kind` (`modified`, `missing`, `fork`, `checkpoint`, `unreachable` or `unregistered`), chain position, `event_id` and row id. A failed run is repeated once before it is reported, so a record still being written is not mistaken for a gap. Save `head_hash` and `to_position` from healthy runs outside the database and pass them back as `anchor=position:hash` (or `anchor=root:position:hash` when there are several chains). Records that failed to persist (`aegis_audit_persist_failures_total`) also show up as `missing`. Treat it as an incident: preserve the database, compare against backups, and check who had write access. The database trigger blocks UPDATE, DELETE and TRUNCATE for ordinary roles, so a break means someone with owner or superuser rights acted.

### Keyed audit chain and anchors
The default chain is plain SHA-256: it detects edits, deletions and reordering, but anyone who can write the whole table can recompute every hash and the result verifies. With `AEGIS_AUDIT_HMAC_KEY` set, each record hash is `HMAC-SHA256(key, record)`. A person who can write the database but does not hold the key can no longer produce a chain that verifies, including a full rewrite from the first record. Tests: `internal/audit/keyed_test.go`, `internal/audit/postgres_keyed_test.go`.

What it does not do:
- It **detects**; it does not prevent anyone from changing or deleting rows.
- Whoever holds the key (the gateway process, or anyone who can read its environment or secret) can forge records that verify. Keep the key out of the database host's reach.
- Truncating the newest records is caught only through checkpoints and anchors, not by the MAC.
- Turn it on with a fresh ledger. Records written before the key was set are plain SHA-256 and fail verification under the key (`modified`, position 1).
- Changing or losing the key makes old records fail verification. Keep the old key to verify old ledgers.

Anchors give you a checkpoint stored outside the gateway and the database. Export one on a schedule and keep it where neither can write (object lock, a separate account, a ticket):

```
AEGIS_ADMIN_TOKEN=... aegis audit anchor --gateway https://aegis.internal --out anchor-$(date +%F).json
```

The file holds the chain root, position, head hash, a timestamp and a MAC over them. `--out` writes it with mode 0600. The timestamp is covered by the MAC but not checked for freshness, so an old anchor still verifies (it proves the chain held that record then, not that the chain is current); compare positions and dates yourself. To check the ledger against one or more anchors (set the same key in this shell; a tampered or wrongly signed anchor is refused before the gateway is asked):

```
AEGIS_ADMIN_TOKEN=... AEGIS_AUDIT_HMAC_KEY=... aegis audit verify --gateway https://aegis.internal --anchor anchor-2027-01-01.json
```

Exit code 0: verified. 1: the chain or an anchor failed. 2: the check could not run. The gateway serves the same data at `GET /v1/audit/anchor` (admin token; 409 without a key) and `GET /v1/audit/verify?anchor=root:position:hash`. An anchor proves the chain still contains that record; it does not prove the records before it were honest when written.

### `AegisPolicyEngineUnavailable`
Calls are being denied with `policy_engine_unavailable`. Restore OPA (`/readyz` shows its status). Only set `AEGIS_OPA_FALLBACK=true` if the embedded default policy is acceptable for your deployment.

### `AegisToolOutputInjection`
A tool returned content with injected instructions. The decision log entry has `output_quarantined=true` and the target that produced it. Review the source (web page, document, ticket) and consider blocking it in policy.
