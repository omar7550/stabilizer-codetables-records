#!/usr/bin/env bash
set -euo pipefail

echo "[1/7] Verifying SHA-256 checksums..."
sha256sum -c --strict CHECKSUMS.sha256

PY="${PYTHON:-python3}"
if command -v uv >/dev/null 2>&1; then
  RUN_PY=(uv run --python 3.12 python -O)
  RUN_PYTEST=(uv run --python 3.12 --with pytest pytest -v -W error)
else
  RUN_PY=("$PY" -O)
  RUN_PYTEST=("$PY" -m pytest -v -W error)
fi

echo "[2/7] Phase 7 offline dual-engine certification check (python -O)..."
"${RUN_PY[@]}" scripts/certify_codetables_q2_phase7.py --check --threads 3

echo "[3/7] Phase 7 deterministic note check (python -O)..."
"${RUN_PY[@]}" scripts/render_codetables_q2_phase7_note.py --check

echo "[4/7] Phase 7 verification test suite..."
"${RUN_PYTEST[@]}" tests/test_codetables_q2_phase7.py

echo "[5/7] Phase 8 offline dual-engine replay check (python -O)..."
"${RUN_PY[@]}" scripts/certify_codetables_q2_phase8.py --replay --threads 4

echo "[6/7] Phase 8 deterministic note check (python -O)..."
"${RUN_PY[@]}" scripts/render_codetables_q2_phase8_note.py --check

echo "[7/7] Phase 8 verification test suite..."
"${RUN_PYTEST[@]}" tests/test_codetables_q2_phase8.py

echo "ALL CHECKS PASSED."
