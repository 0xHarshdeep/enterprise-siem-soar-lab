#!/usr/bin/env bash
set -euo pipefail
# Lab bring-up: Wazuh + Suricata + SOAR
command -v docker >/dev/null || { echo "install docker first"; exit 1; }
echo "[*] starting stack..."
docker compose up -d --build
echo "[*] waiting for dashboard http://localhost:5601 (admin/admin)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
python3 "$SCRIPT_DIR/../soar/soar_daemon.py" --once "$SCRIPT_DIR/../soar/tests/sample_alert.json" --dry-run || true
