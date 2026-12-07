#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

echo "[1/4] Verifying SHA-256 checksums..."
sha256sum -c CHECKSUMS.sha256

PYTHON_BIN="${PYTHON_BIN:-python3}"
if command -v uv >/dev/null 2>&1 && [[ -z "${PYTHON_BIN_EXPLICIT:-}" ]]; then
  RUN_PY=(env PYTHONDONTWRITEBYTECODE=1 uv run --python 3.12 python)
  RUN_PYTEST=(env PYTHONDONTWRITEBYTECODE=1 uv run --python 3.12 pytest)
else
  RUN_PY=(env PYTHONDONTWRITEBYTECODE=1 "$PYTHON_BIN")
  RUN_PYTEST=(env PYTHONDONTWRITEBYTECODE=1 "$PYTHON_BIN" -m pytest)
fi

echo "[2/4] Verifying deterministic note rendering (read-only, python -O)..."
"${RUN_PY[@]}" -O scripts/render_codetables_q5_note.py --check

echo "[3/4] Running full dual-engine certification + f25/f5 cross-check (read-only, python -O)..."
"${RUN_PY[@]}" -O scripts/certify_codetables_q5.py --check --cross-check-f5 --threads 3

echo "[4/4] Running offline test suite..."
"${RUN_PYTEST[@]}" -v -W error tests/test_codetables_q5.py

echo "ALL CHECKS PASSED."
