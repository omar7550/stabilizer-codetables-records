#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

export PYTHONDONTWRITEBYTECODE=1
PY="${PYTHON:-$(command -v python3.12 || command -v python3)}"

if command -v uv >/dev/null 2>&1; then
  RUN_PY=(uv run --python 3.12 python -O)
  RUN_PYTEST=(uv run --python 3.12 --with pytest pytest -v -W error)
else
  RUN_PY=("$PY" -O)
  RUN_PYTEST=("$PY" -m pytest -v -W error)
fi

echo "==> [1/10] Verifying SHA-256 checksums"
sha256sum -c --strict CHECKSUMS.sha256

echo "==> [2/10] Phase 7 offline dual-engine certification check (python -O)"
"${RUN_PY[@]}" scripts/certify_codetables_q2_phase7.py --check --threads 3

echo "==> [3/10] Phase 7 deterministic note check (python -O)"
"${RUN_PY[@]}" scripts/render_codetables_q2_phase7_note.py --check

echo "==> [4/10] Phase 7 verification test suite (-W error)"
"${RUN_PYTEST[@]}" tests/test_codetables_q2_phase7.py

echo "==> [5/10] Phase 8 offline dual-engine replay check (python -O)"
"${RUN_PY[@]}" scripts/certify_codetables_q2_phase8.py --replay --threads 4

echo "==> [6/10] Phase 8 deterministic note check (python -O)"
"${RUN_PY[@]}" scripts/render_codetables_q2_phase8_note.py --check

echo "==> [7/10] Phase 8 verification test suite (-W error)"
"${RUN_PYTEST[@]}" tests/test_codetables_q2_phase8.py

echo "==> [8/10] Phase 9 offline dual-engine certification check (python -O)"
"${RUN_PY[@]}" scripts/certify_codetables_q2_phase9.py --check --threads 3

echo "==> [9/10] Phase 9 deterministic note check + live Engine 1/2 binding (python -O)"
"${RUN_PY[@]}" scripts/render_codetables_q2_phase9_note.py --check

echo "==> [10/10] Phase 9 verification test suite (-W error)"
"${RUN_PYTEST[@]}" tests/test_codetables_q2_phase9.py

echo "==> ALL 10/10 CHECKS PASSED"
