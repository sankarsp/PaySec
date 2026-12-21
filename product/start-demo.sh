#!/usr/bin/env bash
# PaySec Review laptop demo. Usage: ./start-demo.sh [--reset]
set -euo pipefail
cd "$(dirname "$0")"
DATA="${PAYSEC_DATA:-$HOME/.paysec-demo}"
if [[ "${1:-}" == "--reset" ]]; then rm -rf "$DATA"; echo "Demo data cleared."; fi
mkdir -p "$DATA"
if [[ ! -d .venv ]]; then
  echo "First run: installing PaySec Review (about a minute)..."
  python3 -m venv .venv
  .venv/bin/pip install -q --upgrade pip
  .venv/bin/pip install -q ./backend
fi
[[ -f demo-licence.json && ! -f "$DATA/licence.json" ]] && cp demo-licence.json "$DATA/licence.json"
export PAYSEC_DATA="$DATA" PAYSEC_DEMO=1
( sleep 3; (command -v open >/dev/null && open http://127.0.0.1:8080) || (command -v xdg-open >/dev/null && xdg-open http://127.0.0.1:8080) || true ) &
exec .venv/bin/paysec serve --demo --host 127.0.0.1 --port 8080
