#!/usr/bin/env bash
set -euo pipefail

echo "[1/4] Verifying SHA-256 checksums..."
sha256sum -c --strict CHECKSUMS.sha256

PY="${PYTHON:-python3}"
if command -v uv >/dev/null 2>&1; then
  RUN_PY=(uv run --python 3.12 python -O)
  RUN_PYTEST=(uv run --python 3.12 --with pytest pytest -v -W error)
else
  RUN_PY=("$PY" -O)
  RUN_PYTEST=("$PY" -m pytest -v -W error)
fi

echo "[2/4] Offline dual-engine certification check (python -O)..."
"${RUN_PY[@]}" scripts/certify_codetables_q2_phase7.py --check --threads 3

echo "[3/4] Deterministic note check (python -O)..."
"${RUN_PY[@]}" scripts/render_codetables_q2_phase7_note.py --check

echo "[4/4] Running verification test suite..."
"${RUN_PYTEST[@]}" tests/test_codetables_q2_phase7.py

echo "ALL CHECKS PASSED."
