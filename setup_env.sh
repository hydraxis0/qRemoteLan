#!/bin/sh
# Create a local Python virtual environment and install dependencies.
set -eu
ROOT="$(cd "$(dirname "$0")" && pwd)"
VENV="$ROOT/.venv"
PY="${PYTHON:-python3}"

if [ ! -x "$VENV/bin/python" ]; then
  echo "[*] Creating virtual environment in $VENV"
  "$PY" -m venv "$VENV"
fi
echo "[*] Installing dependencies..."
"$VENV/bin/python" -m pip install --upgrade pip >/dev/null
"$VENV/bin/python" -m pip install -r "$ROOT/requirements.txt"
echo "[OK] Environment ready. Start the guided wizard with: python3 qremotelan.py"
