#!/usr/bin/env bash
set -euo pipefail

export PYTHONDONTWRITEBYTECODE=1
PY="${PYTHON:-$(command -v python3.12 || command -v python3)}"

echo "==> 1. Verifying SHA-256 checksums"
sha256sum -c CHECKSUMS.sha256

echo "==> 2. Checking deterministic note (byte-exact, python -O)"
"$PY" -O scripts/render_codetables_q7_note.py --check

echo "==> 3. Running full dual-engine strict-UBSan certification check with f49==f7 cross-check (python -O)"
"$PY" -O scripts/certify_codetables_q7.py --check --cross-check-f7 --threads 3

echo "==> 4. Running differential fuzz, EAGAIN pthread, tamper, hardening, and hygiene pytest suite (-W error)"
if command -v pytest >/dev/null 2>&1; then
    pytest -v -W error tests/test_codetables_q7.py -k "not full_certification"
elif command -v uv >/dev/null 2>&1; then
    uv run --python 3.12 pytest -v -W error tests/test_codetables_q7.py -k "not full_certification"
else
    "$PY" -m pytest -v -W error tests/test_codetables_q7.py -k "not full_certification"
fi

echo "==> ALL CHECKS PASSED"
