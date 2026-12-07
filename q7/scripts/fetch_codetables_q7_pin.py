#!/usr/bin/env python3
"""Fetch and pin live codetables.de septenary (q=7, codetables q=49) bounds and baseline cell.

Writes data/codetables_q7/codetables_q7_pin.json with exact URLs, SHA-256 hashes,
table_last_change, baseline cell footer date, and parsed (n, k) bounds for 1 <= n <= 50.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = REPO_ROOT / "data" / "codetables_q7" / "codetables_q7_pin.json"

TABLE_URL = "https://www.codetables.de/QECC/Tables_color.php?q=49&n0=1&n1=50&k0=0&k1=50"
BASELINE_URL = "https://www.codetables.de/QECC/QECC.php?q=49&n=10&k=2"


def fetch_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "septenary-codetables-pin/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def parse_last_change(html: str) -> str:
    m = re.search(r"Last change:\s*([0-9]{2}\.[0-9]{2}\.[0-9]{4})", html)
    if not m:
        raise ValueError("Could not parse 'Last change' footer date from HTML")
    return m.group(1)


def parse_table_cells(html: str) -> dict[str, dict[str, int | str]]:
    cells: dict[str, dict[str, int | str]] = {}
    pat = re.compile(
        r'HREF="QECC\.php\?q=49&n=(\d+)&k=(\d+)">\s*([0-9]+(?:-[0-9]+)?)\s*</A>',
        re.IGNORECASE,
    )
    for m in pat.finditer(html):
        n = int(m.group(1))
        k = int(m.group(2))
        raw = m.group(3).strip()
        if "-" in raw:
            lo_s, hi_s = raw.split("-", 1)
            d_lo, d_hi = int(lo_s), int(hi_s)
        else:
            d_lo = d_hi = int(raw)
        cells[f"{n},{k}"] = {
            "n": n,
            "k": k,
            "d_lower": d_lo,
            "d_upper": d_hi,
            "raw": raw,
        }
    if len(cells) < 1200:
        raise ValueError(f"Expected >= 1200 parsed cells for 1<=n<=50, got {len(cells)}")
    return cells


def parse_baseline_matrix(html: str) -> tuple[list[str], str]:
    mod_m = re.search(r"last modified:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})", html)
    last_mod = mod_m.group(1) if mod_m else ""
    rows: list[str] = []
    for m in re.finditer(r"\[\s*([^|\[\]]+?)\|\s*([^\[\]]+?)\]", html):
        left = m.group(1).strip().split()
        right = m.group(2).strip().split()
        if len(left) == 10 and len(right) == 10 and all(
            tok.isdigit() and 0 <= int(tok) <= 6 for tok in left + right
        ):
            rows.append("".join(left) + "".join(right))
    if len(rows) != 8:
        raise ValueError(f"Expected 8 GF(7) stabilizer rows on baseline cell page, got {len(rows)}")
    return rows, last_mod


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fetch and pin live codetables.de q=49 (q=7) table.")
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
        "alphabet_size": 7,
        "q_code": 49,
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
        f"Pinned baseline [[10,2,5]]_7 from {BASELINE_URL} "
        f"(last_change={base_last_change}, last_modified={base_last_mod}, sha256={base_sha[:16]}...)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
