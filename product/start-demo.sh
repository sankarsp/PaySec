#!/usr/bin/env bash
# PaySec Review laptop demo. Usage: ./start-demo.sh [--reset]
# Another port: PAYSEC_PORT=9000 ./start-demo.sh
set -euo pipefail
cd "$(dirname "$0")"
DATA="${PAYSEC_DATA:-$HOME/.paysec-demo}"
PORT="${PAYSEC_PORT:-8090}"
if [[ "${1:-}" == "--reset" ]]; then rm -rf "$DATA"; echo "Demo data cleared."; fi
mkdir -p "$DATA"
if [[ ! -d .venv ]]; then
  echo "First run: installing PaySec Review (about a minute)..."
  python3 -m venv .venv
  .venv/bin/pip install -q --upgrade pip
  .venv/bin/pip install -q --only-binary cryptography ./backend
  echo "Adding the Semgrep data-flow engine (optional)..."
  .venv/bin/pip install -q "semgrep>=1.190" || echo "Semgrep could not be installed here; PaySec's built-in rules will be used."
fi
# Pick up a newer version after a git pull
if [[ ! -f .venv/.installed || -n "$(find backend/paysec backend/pyproject.toml -newer .venv/.installed -print -quit)" ]]; then
  echo "Installing this version of PaySec Review..."
  rm -rf backend/build
  .venv/bin/pip install -q --only-binary cryptography ./backend
  .venv/bin/pip install -q --force-reinstall --no-deps ./backend
  touch .venv/.installed
fi
[[ -f demo-licence.json && ! -f "$DATA/licence.json" ]] && cp demo-licence.json "$DATA/licence.json"
# Optional: single sign-on settings, kept in your home folder so they never reach Git. See docs/SINGLE-SIGN-ON.md
HOST_NAME=127.0.0.1
SIGNIN="$HOME/.paysec-signin.env"
if [[ -f "$SIGNIN" ]]; then set -a; . "$SIGNIN"; set +a; HOST_NAME=localhost; echo "Single sign-on settings read from $SIGNIN"; fi
export PAYSEC_DATA="$DATA" PAYSEC_DEMO=1 PAYSEC_TRIVY_DB_UPDATE=0
( sleep 3; (command -v open >/dev/null && open http://$HOST_NAME:$PORT) || (command -v xdg-open >/dev/null && xdg-open http://$HOST_NAME:$PORT) || true ) &
exec .venv/bin/paysec serve --demo --host 127.0.0.1 --port "$PORT"
