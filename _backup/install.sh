#!/usr/bin/env bash
set -euo pipefail

REPO_URL="${AEGIS_REPO_URL:-https://github.com/Aryanshanu/aegis.git}"
INSTALL_DIR="${AEGIS_INSTALL_DIR:-aegis}"

echo "🛡️  Installing Aegis Zero-Trust Governance Engine..."

if ! command -v docker >/dev/null 2>&1; then
  echo "❌ Docker is required. Please install Docker Desktop or Docker Engine first."
  exit 1
fi

if ! docker compose version >/dev/null 2>&1; then
  echo "❌ Docker Compose v2 is required ('docker compose')."
  exit 1
fi

if [ ! -f "docker-compose.yml" ]; then
  if [ -d "$INSTALL_DIR" ]; then
    cd "$INSTALL_DIR"
  else
    git clone "$REPO_URL" "$INSTALL_DIR"
    cd "$INSTALL_DIR"
  fi
fi

echo "🚀 Starting Aegis stack (Gateway, KillSwitch, OPA, Redis, Postgres, Dashboard)..."
docker compose up --build -d

echo "⏳ Waiting for Aegis Gateway health check..."
for i in $(seq 1 30); do
  if curl -fsS http://localhost:8080/healthz >/dev/null 2>&1; then
    echo "✅ Aegis Gateway is ONLINE!"
    echo ""
    echo "   🌐 Governance Dashboard: http://localhost:3000"
    echo "   🛡️  Aegis Gateway API:    http://localhost:8080"
    echo "   📜 OPA Policy Server:    http://localhost:8181"
    echo ""
    echo "   Run the attack simulation: python3 examples/test_agent.py"
    exit 0
  fi
  sleep 2
done

echo "⚠️  Gateway did not respond in time. Inspect logs with: docker compose logs -f gateway"
exit 1
