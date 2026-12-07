#!/usr/bin/env python3
"""Fetch and pin the live codetables.de quinary (q=5, GF(25)) quantum table and baseline cell.

Writes data/codetables_q5/codetables_q5_pin.json with exact URLs, SHA-256 digests,
table Last change date, cell-page footer date, baseline last-modified date, and
all 1,325 (n, k) bounds for 1 <= n <= 50, 0 <= k <= n.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_DEFAULT = REPO_ROOT / "data" / "codetables_q5" / "codetables_q5_pin.json"

TABLE_URL = "https://www.codetables.de/QECC/Tables_color.php?q=25&n0=1&n1=50&k0=0&k1=50"
BASELINE_N = 20
BASELINE_K = 10
BASELINE_URL = f"https://www.codetables.de/QECC/QECC.php?q=25&n={BASELINE_N}&k={BASELINE_K}"


def fetch_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "quinary-codetables-pin/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def parse_last_change(html: str) -> str:
    m = re.search(r"Last change:\s*([0-9]{2}\.[0-9]{2}\.[0-9]{4})", html)
    if not m:
        raise ValueError("Could not locate 'Last change:' date in HTML")
    return m.group(1)


RAW_BOUND_RE = re.compile(r"\A(\d+)(?:\s*-\s*(\d+))?\Z")


def parse_table_cells(html: str) -> dict[str, dict[str, object]]:
    cells: dict[str, dict[str, object]] = {}
    for m in re.finditer(r'title="n=(\d+),\s*k=(\d+)"[^>]*>([^<]+)</A>', html):
        n, k = int(m.group(1)), int(m.group(2))
        if not (1 <= n <= 50 and 0 <= k <= n):
            raise ValueError(f"Out-of-range cell coordinates ({n}, {k})")
        key = f"{n},{k}"
        if key in cells:
            raise ValueError(f"Duplicate table cell entry for {key}")
        raw = m.group(3).strip()
        rm = RAW_BOUND_RE.fullmatch(raw)
        if rm is None:
            raise ValueError(f"Unparseable raw bound {raw!r} at {key}")
        lo = int(rm.group(1))
        hi = int(rm.group(2)) if rm.group(2) is not None else lo
        if not (1 <= lo <= hi <= n + 1):
            raise ValueError(f"Invalid bounds [{lo}, {hi}] at {key}")
        cells[key] = {
            "n": n,
            "k": k,
            "d_lower": lo,
            "d_upper": hi,
            "raw": raw,
        }
    return cells


def parse_baseline_matrix(html: str, n: int, expected_rows: int) -> tuple[list[str], str]:
    m_mod = re.search(r"last modified:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})", html)
    if not m_mod:
        raise ValueError("Could not locate baseline 'last modified:' date in HTML")
    last_mod = m_mod.group(1)
    rows: list[str] = []
    for m in re.finditer(r"\[([0-4 ]+)\|([0-4 ]+)\]", html):
        xs = m.group(1).split()
        zs = m.group(2).split()
        if len(xs) != n or len(zs) != n:
            raise ValueError(f"Unexpected baseline row length {len(xs)},{len(zs)} != {n}")
        if any(len(tok) != 1 or tok not in "01234" for tok in xs + zs):
            raise ValueError("Unexpected baseline GF(5) token")
        rows.append("".join(xs) + "".join(zs))
    if len(rows) != expected_rows:
        raise ValueError(f"Expected {expected_rows} baseline stabilizer rows, got {len(rows)}")
    return rows, last_mod


def build_pin(table_bytes: bytes, baseline_bytes: bytes) -> dict[str, object]:
    table_html = table_bytes.decode("latin-1", errors="replace")
    baseline_html = baseline_bytes.decode("latin-1", errors="replace")
    cells = parse_table_cells(table_html)
    expected_cell_count = sum(n + 1 for n in range(1, 51))
    if len(cells) != expected_cell_count:
        raise ValueError(f"Expected exact {expected_cell_count} cells, got {len(cells)}")
    for n in range(1, 51):
        for k in range(0, n + 1):
            if f"{n},{k}" not in cells:
                raise ValueError(f"Missing required grid cell ({n}, {k})")
    baseline_rows, baseline_last_mod = parse_baseline_matrix(
        baseline_html, BASELINE_N, expected_rows=BASELINE_N - BASELINE_K
    )
    return {
        "schema_version": 1,
        "q_code": 25,
        "alphabet_size": 5,
        "n_min": 1,
        "n_max": 50,
        "table_url": TABLE_URL,
        "table_html_sha256": hashlib.sha256(table_bytes).hexdigest(),
        "table_last_change": parse_last_change(table_html),
        "baseline_n": BASELINE_N,
        "baseline_k": BASELINE_K,
        "baseline_url": BASELINE_URL,
        "baseline_html_sha256": hashlib.sha256(baseline_bytes).hexdigest(),
        "baseline_cell_footer_last_change": parse_last_change(baseline_html),
        "baseline_entry_last_modified": baseline_last_mod,
        "baseline_H_f5": baseline_rows,
        "cell_count": len(cells),
        "cells": cells,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pin live codetables.de q=25 (quinary) bounds.")
    parser.add_argument("--out", type=Path, default=OUT_DEFAULT)
    parser.add_argument("--table-html", type=Path, help="Optional cached table HTML file")
    parser.add_argument("--baseline-html", type=Path, help="Optional cached baseline cell HTML file")
    args = parser.parse_args(argv)

    table_bytes = args.table_html.read_bytes() if args.table_html else fetch_bytes(TABLE_URL)
    baseline_bytes = args.baseline_html.read_bytes() if args.baseline_html else fetch_bytes(BASELINE_URL)
    pin = build_pin(table_bytes, baseline_bytes)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(pin, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        f"Pinned {pin['cell_count']} cells to {args.out} "
        f"(table_last_change={pin['table_last_change']}, "
        f"cell_footer={pin['baseline_cell_footer_last_change']}, "
        f"sha256={pin['table_html_sha256'][:16]}...)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
