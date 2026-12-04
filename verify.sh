#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

echo "[1/4] Verifying SHA-256 checksums..."
sha256sum -c CHECKSUMS

echo "[2/4] Replaying dual-engine exact certification across all 15 codes..."
python3 scripts/certify_codetables_q3.py --check --threads 3

echo "[3/4] Checking deterministic technical note renderer..."
python3 scripts/render_codetables_q3_note.py --check

echo "[4/4] Running full offline pytest suite..."
if command -v pytest >/dev/null 2>&1; then
    pytest -v -W error tests/test_codetables_q3.py
elif python3 -c "import pytest" >/dev/null 2>&1; then
    python3 -m pytest -v -W error tests/test_codetables_q3.py
elif command -v uv >/dev/null 2>&1; then
    uv run --no-project --with pytest pytest -v -W error tests/test_codetables_q3.py
else
    echo "ERROR: pytest is required (install pytest or uv)." >&2
    exit 1
fi

echo "ALL CHECKS PASSED."
