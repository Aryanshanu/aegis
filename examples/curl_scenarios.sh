#!/usr/bin/env bash
set -euo pipefail

GATEWAY="${AEGIS_GATEWAY_URL:-http://localhost:8080}"

TOKEN=$(curl -sS -X POST "$GATEWAY/v1/tokens/mint" \
  -H "Content-Type: application/json" \
  -d '{
    "agent_id": "curl-agent-1",
    "role": "analyst",
    "allowed_tools": ["execute_sql", "http_get"],
    "allowed_targets": ["analytics.", "https://api.internal/"],
    "scopes": ["sql:read"],
    "max_risk": "high"
  }' | python3 -c "import sys, json; print(json.load(sys.stdin)['token'])")

echo "=== 1. Safe Call with PII Redaction ==="
curl -sS -X POST "$GATEWAY/v1/intercept" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"tool":"http_get","target":"https://api.internal/info","arguments":{"email":"bob@example.com"}}'
echo

echo "=== 2. Policy Deny (Scope Creep) ==="
curl -sS -X POST "$GATEWAY/v1/intercept" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"tool":"execute_shell","target":"/bin/bash","arguments":{"cmd":"whoami"}}'
echo
