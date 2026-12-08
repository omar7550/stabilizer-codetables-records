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

echo "==> [1/7] Verifying SHA-256 checksums"
sha256sum -c --strict CHECKSUMS.sha256

echo "==> [2/7] Phase 1 deterministic note check (read-only, python -O)"
"${RUN_PY[@]}" scripts/render_codetables_q3_note.py --check

echo "==> [3/7] Phase 1 dual-engine strict-UBSan certification check (read-only, python -O)"
"${RUN_PY[@]}" scripts/certify_codetables_q3.py --check --threads 3

echo "==> [4/7] Phase 1 pytest suite (-W error)"
"${RUN_PYTEST[@]}" tests/test_codetables_q3.py

echo "==> [5/7] Phase 2 deterministic note check + live Engine 1 enumerator binding (read-only, python -O)"
"${RUN_PY[@]}" scripts/render_codetables_q3_phase2_note.py --check

echo "==> [6/7] Phase 2 dual-engine strict-UBSan + PG(5,9) completeness certification check (read-only, python -O)"
"${RUN_PY[@]}" scripts/certify_codetables_q3_phase2.py --check --threads 3

echo "==> [7/7] Phase 2 pytest suite (-W error)"
"${RUN_PYTEST[@]}" tests/test_codetables_q3_phase2.py

echo "==> ALL 7/7 CHECKS PASSED"
