#!/usr/bin/env python3
"""Fetch and pin live codetables.de ququart (q=4, codetables q=16) bounds and baseline cell.

Writes data/codetables_q4/codetables_q4_pin.json with exact URLs, SHA-256 hashes,
table_last_change, baseline cell footer date, and parsed (n, k) bounds for 1 <= n <= 50.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = REPO_ROOT / "data" / "codetables_q4" / "codetables_q4_pin.json"

TABLE_URL = "https://www.codetables.de/QECC/Tables_color.php?q=16&n0=1&n1=50&k0=0&k1=50"
BASELINE_URL = "https://www.codetables.de/QECC/QECC.php?q=16&n=10&k=2"


def fetch_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "ququart-codetables-pin/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


VALID_GF4_TOKENS = frozenset({"0", "1", "a", "a^2"})
EXPECTED_GRID_KEYS = frozenset(f"{n},{k}" for n in range(1, 51) for k in range(n + 1))


def parse_last_change(html: str) -> str:
    m = re.search(r"Last change:\s*([0-9]{2}\.[0-9]{2}\.[0-9]{4})(?![0-9])", html)
    if not m:
        raise ValueError("Could not parse valid 'Last change' footer date from HTML")
    date_str = m.group(1)
    try:
        datetime.datetime.strptime(date_str, "%d.%m.%Y")
    except ValueError as exc:
        raise ValueError(f"Invalid calendar date in 'Last change': {date_str!r}") from exc
    return date_str


def parse_table_cells(html: str) -> dict[str, dict[str, int | str]]:
    cells: dict[str, dict[str, int | str]] = {}
    pat = re.compile(
        r'HREF="QECC\.php\?q=16&n=(\d+)&k=(\d+)">\s*([^<]+?)\s*</A>',
        re.IGNORECASE,
    )
    bound_pat = re.compile(r"\A([0-9]+)(?:-([0-9]+))?\Z")
    for m in pat.finditer(html):
        n = int(m.group(1))
        k = int(m.group(2))
        if not (1 <= n <= 50 and 0 <= k <= n):
            raise ValueError(f"Out-of-grid cell coordinates ({n}, {k})")
        key = f"{n},{k}"
        if key in cells:
            raise ValueError(f"Duplicate table cell entry for {key}")
        raw = m.group(3).strip()
        bm = bound_pat.fullmatch(raw)
        if bm is None:
            raise ValueError(f"Malformed distance bound {raw!r} at cell {key}")
        d_lo = int(bm.group(1))
        d_hi = int(bm.group(2)) if bm.group(2) is not None else d_lo
        if not (1 <= d_lo <= d_hi <= n):
            raise ValueError(f"Invalid distance bounds [{d_lo}, {d_hi}] at cell {key}")
        canonical_raw = str(d_lo) if d_lo == d_hi else f"{d_lo}-{d_hi}"
        if raw != canonical_raw:
            raise ValueError(f"Non-canonical bound string {raw!r} at cell {key} (expected {canonical_raw!r})")
        cells[key] = {
            "n": n,
            "k": k,
            "d_lower": d_lo,
            "d_upper": d_hi,
            "raw": raw,
        }
    if set(cells) != EXPECTED_GRID_KEYS:
        raise ValueError(f"Incomplete or mismatched 1<=n<=50 grid: got {len(cells)} cells (expected 1325)")
    return cells


def parse_baseline_matrix(html: str) -> tuple[list[str], str]:
    mod_m = re.search(r"last modified:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})(?![0-9])", html)
    if not mod_m:
        raise ValueError("Could not parse baseline matrix 'last modified' date from HTML")
    last_mod = mod_m.group(1)
    try:
        datetime.datetime.strptime(last_mod, "%Y-%m-%d")
    except ValueError as exc:
        raise ValueError(f"Invalid calendar date in 'last modified': {last_mod!r}") from exc
    rows: list[str] = []
    for m in re.finditer(r"\[\s*([^|\[\]\n]+?)\|\s*([^\[\]\n]+?)\]", html):
        left = m.group(1).strip().split()
        right = m.group(2).strip().split()
        if len(left) == 10 and len(right) == 10:
            if any(tok not in VALID_GF4_TOKENS for tok in left + right):
                raise ValueError(f"Invalid GF(4) token in baseline matrix row: {m.group(0)!r}")
            rows.append(" ".join(left) + " | " + " ".join(right))
    if len(rows) != 16:
        raise ValueError(f"Expected 16 stabilizer rows on baseline cell page, got {len(rows)}")
    return rows, last_mod


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fetch and pin live codetables.de q=16 (q=4) table.")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args(argv)

    table_bytes = fetch_bytes(TABLE_URL)
    table_html = table_bytes.decode("utf-8", errors="replace")
    table_sha = hashlib.sha256(table_bytes).hexdigest()
    table_last_change = parse_last_change(table_html)
    cells = parse_table_cells(table_html)

    base_bytes = fetch_bytes(BASELINE_URL)
    base_html = base_bytes.decode("utf-8", errors="replace")
    base_sha = hashlib.sha256(base_bytes).hexdigest()
    base_last_change = parse_last_change(base_html)
    base_rows, base_last_mod = parse_baseline_matrix(base_html)

    payload = {
        "alphabet_size": 4,
        "q_code": 16,
        "n_min": 1,
        "n_max": 50,
        "table_url": TABLE_URL,
        "table_html_sha256": table_sha,
        "table_last_change": table_last_change,
        "baseline_10_2_url": BASELINE_URL,
        "baseline_10_2_html_sha256": base_sha,
        "baseline_10_2_last_change": base_last_change,
        "baseline_10_2_last_modified": base_last_mod,
        "baseline_10_2_stored_rows": base_rows,
        "cell_count": len(cells),
        "cells": cells,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        f"Pinned {len(cells)} cells from {TABLE_URL} "
        f"(last_change={table_last_change}, sha256={table_sha[:16]}...)"
    )
    print(
        f"Pinned baseline [[10,2,4]]_4 from {BASELINE_URL} "
        f"(last_change={base_last_change}, last_modified={base_last_mod}, sha256={base_sha[:16]}...)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
