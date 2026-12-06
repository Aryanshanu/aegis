---
name: aegis-policy-change
description: >-
  Guides updates to Aegis authorization policies while keeping Rego rules,
  the Go embedded fallback evaluator, and unit tests in strict parity.
  Use when adding or modifying tool scopes, target allowlists, SQL/shell restrictions, or risk rules.
---

# Updating Aegis Authorization Policies

Aegis evaluates Rules of Engagement either via a live OPA sidecar (`policies/aegis.rego`) or via the embedded Go fallback (`evaluateEmbedded` in `internal/policy/opa.go`) used in local dev and unit tests.

## Steps

1. **Inspect existing policy contract**:
   - Review `policies/aegis.rego` (`package aegis.authz`) and `internal/policy/opa.go` (`opaInput`, `opaResponse`, `evaluateEmbedded`).
   - Confirm whether new fields are needed in `models.AgentIdentity` (`internal/models/types.go`) or `opaInput`.
2. **Update Rego rules (`policies/aegis.rego`)**:
   - Preserve `default allow := false`.
   - Emit structured reason strings in `deny_reasons` and update `decision` / `requires_council` if applicable.
3. **Update Go embedded fallback (`internal/policy/opa.go`)**:
   - Mirror the exact rule logic, target/payload checks, and reason strings in `evaluateEmbedded` so behavior with `AEGIS_OPA_URL=""` matches live OPA.
4. **Update tests across both engines**:
   - Add or update test cases in `policies/aegis_test.rego`.
   - Add or update corresponding Go tests (e.g. `internal/gateway/server_test.go` or `internal/policy/`).
5. **Verify parity**:
   - Run `opa test ./policies -v` (or Docker OPA `0.68.0-rootless`).
   - Run `go test -v -race ./...`.
