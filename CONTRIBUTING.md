# Contributing to Project Aegis

Thank you for helping secure autonomous AI agents!

## Development Setup
1. Install Go 1.23+, Node 20+, Python 3.11+, and Docker Desktop.
2. Run the Go test suite:
   ```bash
   go test -v ./...
   ```
3. Run the zero-config CLI demo:
   ```bash
   go run ./cmd/cli demo --scenario=rogue-agent
   ```
4. Run Python framework integration tests:
   ```bash
   python -m unittest integrations/test_integrations.py -v
   ```
5. Run OPA Rego policy tests:
   ```bash
   docker run --rm -v ${PWD}/policies:/policies openpolicyagent/opa:0.68.0-rootless test /policies -v
   ```

## Pull Request Guidelines
- Keep changes focused, tested, and documented.
- Update `policies/aegis_test.rego` whenever modifying `policies/aegis.rego` (and keep `internal/policy/opa.go` embedded fallback in parity).
- Never commit API keys, tokens, or real PII in test fixtures.
