---
name: aegis-verify
description: >-
  Runs Aegis verification suites across Go, Python framework integrations,
  OPA Rego policies, the React/Vite dashboard, and the Docker Compose E2E stack.
  Use when asked to test, verify, validate CI checks, or smoke-test changes in Aegis.
---

# Aegis Multi-Stack Verification

Run the checks relevant to your changes (or all of them for cross-cutting changes), mirroring `.github/workflows/ci.yml` and `CONTRIBUTING.md`.

## 1. Go Unit Tests, Vet & CLI Smoke Test

1. Run static analysis and race-enabled unit tests:
   - `go vet ./...`
   - `go test -v -race ./...`
2. Smoke-test the zero-config rogue-agent scenario:
   - `go run ./cmd/cli demo --scenario=rogue-agent --plain`
3. Verify all three binaries compile if `cmd/` or `internal/` changed:
   - `go build ./cmd/gateway`
   - `go build ./cmd/killswitch`
   - `go build ./cmd/cli`

## 2. Python Framework Integration Tests

- Run from repo root:
  `python -m unittest integrations/test_integrations.py -v`
- Note: `test_integrations.py` launches `go run ./cmd/gateway` on `127.0.0.1:18082` with empty `AEGIS_OPA_URL`, `AEGIS_REDIS_ADDR`, and `AEGIS_POSTGRES_DSN`. Ensure `go` is available on `PATH` and port `18082` is free.

## 3. OPA Rego Policy Tests

- With local `opa` (`0.68.0`):
  `opa test ./policies -v`
- Or via Docker:
  `docker run --rm -v "${PWD}/policies:/policies" openpolicyagent/opa:0.68.0-rootless test /policies -v`

## 4. Web Dashboard Build

- From `web/`:
  `npm run build` (runs `tsc -b && vite build`)

## 5. Full Docker Compose E2E Verification

- Note on Windows: local `docker compose` / Docker OPA runs may be blocked if Docker Desktop service privileges are unavailable; in that case run checks 1–4 locally and rely on the `e2e-docker` job in `.github/workflows/ci.yml`.
- When Docker is available:
  1. Boot stack: `docker compose up --build -d`
  2. Confirm `/healthz` reports `"redis_connected":true` and `"opa_configured":true` on `http://localhost:8080/healthz`, and `http://localhost:3000/v1/stats` responds.
  3. Run attack simulation & verify persistence/isolation:
     - `python examples/test_agent.py`
     - `docker compose exec -T postgres psql -U aegis -d aegis_audit -tAc "SELECT COUNT(*) FROM aegis_audit_log;"` (expect `>= 5`)
     - `docker compose logs killswitch` (expect `"AGENT ISOLATED BY KILLSWITCH"`)
  4. Tear down: `docker compose down -v`
