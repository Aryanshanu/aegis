# API and configuration reference

## API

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

## Key configuration

| Variable | Default | Effect |
| --- | --- | --- |
| `AEGIS_JWT_SECRET`, `AEGIS_ADMIN_TOKEN` | none | Required, 32 or more characters each, outside dev mode |
| `AEGIS_DEV_MODE` | `false` | Opens the control plane and CORS for local demos |
| `AEGIS_OPA_URL` / `AEGIS_OPA_FALLBACK` | empty / `false` | External OPA; when it fails, calls are denied unless fallback is on |
| `AEGIS_REDIS_ADDR` | empty | Shares behaviour windows and revocations across replicas |
| `AEGIS_POSTGRES_DSN` | empty | Durable audit ledger |
| `AEGIS_UPSTREAM_ALLOWLIST` | empty | URL prefixes an agent may name in `upstream_url` |
| `AEGIS_INJECTION_MODEL` | `false` | Experimental trained detector for tool output; read [its results](../BENCHMARKS.md#experimental-trained-detector-off-by-default) first |
| `AEGIS_MAX_DENIALS_PER_WINDOW` | `3` | Policy denials in the window that isolate an agent |
| `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `MISTRAL_API_KEY`, `AEGIS_OLLAMA_URL` | empty | Council judges |

Everything else is in the [operations guide](OPERATIONS.md#configuration-reference).
