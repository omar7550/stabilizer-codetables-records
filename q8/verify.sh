#!/usr/bin/env bash
set -euo pipefail

export PYTHONDONTWRITEBYTECODE=1
PY="${PYTHON:-$(command -v python3.12 || command -v python3)}"

echo "==> 1. Verifying SHA-256 checksums"
sha256sum -c CHECKSUMS.sha256

echo "==> 2. Checking deterministic note (read-only, python -O)"
"$PY" -O scripts/render_codetables_q8_note.py --check

echo "==> 3. Running full dual-engine strict-UBSan certification check (read-only, python -O)"
"$PY" -O scripts/certify_codetables_q8.py --check --threads 3

echo "==> 4. Running full pytest suite (-W error)"
if command -v pytest >/dev/null 2>&1; then
    pytest -v -W error tests/test_codetables_q8.py
elif command -v uv >/dev/null 2>&1; then
    uv run --python 3.12 pytest -v -W error tests/test_codetables_q8.py
else
    "$PY" -m pytest -v -W error tests/test_codetables_q8.py
fi

echo "==> ALL CHECKS PASSED"
