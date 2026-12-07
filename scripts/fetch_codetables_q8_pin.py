#!/usr/bin/env python3
"""Fetch and pin the live codetables.de octonary (q=8, GF(64)) quantum table and baseline cell.

Writes data/codetables_q8/codetables_q8_pin.json with exact URLs, SHA-256 digests,
table Last change date, cell-page footer date, baseline last-modified date,
all 5,150 (n, k) bounds for 1 <= n <= 100, 0 <= k <= n, and the verbatim
[[10, 2, 5]]_8 stabilizer matrix from codetables.de.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_DEFAULT = REPO_ROOT / "data" / "codetables_q8" / "codetables_q8_pin.json"

TABLE_URL = "https://www.codetables.de/QECC/Tables_color.php?q=64&n0=1&n1=100&k0=0&k1=100"
BASELINE_N = 10
BASELINE_K = 2
BASELINE_URL = f"https://www.codetables.de/QECC/QECC.php?q=64&n={BASELINE_N}&k={BASELINE_K}"


def fetch_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "octonary-codetables-pin/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def parse_last_change(html: str) -> str:
    m = re.search(r"Last change:\s*([0-9]{2}\.[0-9]{2}\.[0-9]{4})", html)
    if not m:
        raise ValueError("Could not locate 'Last change:' date in HTML")
    return m.group(1)


def parse_table_cells(html: str) -> dict[str, dict[str, object]]:
    cells: dict[str, dict[str, object]] = {}
    for m in re.finditer(r'title="n=(\d+),\s*k=(\d+)"[^>]*>([^<]+)</A>', html):
        n, k = int(m.group(1)), int(m.group(2))
        raw = m.group(3).strip()
        if "-" in raw:
            lo_s, hi_s = raw.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
        else:
            lo = hi = int(raw)
        cells[f"{n},{k}"] = {
            "n": n,
            "k": k,
            "d_lower": lo,
            "d_upper": hi,
            "raw": raw,
        }
    return cells


def parse_baseline_gf8_matrix(html: str, n: int) -> tuple[list[dict[str, list[str]]], str]:
    m_mod = re.search(r"last modified:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})", html)
    last_mod = m_mod.group(1) if m_mod else "unknown"
    rows: list[dict[str, list[str]]] = []
    for m in re.finditer(r"\[([01w\^2-6 ]+)\|([01w\^2-6 ]+)\]", html):
        xs = m.group(1).split()
        zs = m.group(2).split()
        if len(xs) != n or len(zs) != n:
            raise ValueError(f"Unexpected baseline row length {len(xs)},{len(zs)} != {n}")
        rows.append({"x": xs, "z": zs})
    if not rows:
        raise ValueError("Could not extract stabilizer matrix rows from baseline cell HTML")
    return rows, last_mod


def build_pin(table_bytes: bytes, baseline_bytes: bytes) -> dict[str, object]:
    table_html = table_bytes.decode("latin-1", errors="replace")
    baseline_html = baseline_bytes.decode("latin-1", errors="replace")
    cells = parse_table_cells(table_html)
    if len(cells) < 5100:
        raise ValueError(f"Expected >= 5100 cells, got {len(cells)}")
    baseline_rows, baseline_last_mod = parse_baseline_gf8_matrix(baseline_html, BASELINE_N)
    return {
        "schema_version": 1,
        "q_code": 64,
        "alphabet_size": 8,
        "n_min": 1,
        "n_max": 100,
        "table_url": TABLE_URL,
        "table_html_sha256": hashlib.sha256(table_bytes).hexdigest(),
        "table_last_change": parse_last_change(table_html),
        "baseline_url": BASELINE_URL,
        "baseline_html_sha256": hashlib.sha256(baseline_bytes).hexdigest(),
        "baseline_cell_footer_last_change": parse_last_change(baseline_html),
        "baseline_last_modified": baseline_last_mod,
        "baseline": {
            "n": BASELINE_N,
            "k": BASELINE_K,
            "d": 5,
            "q": 8,
            "gf8_rows": baseline_rows,
            "source_construction": (
                "Shortening of [[12,0,7]]_8 QC over GF(64) with generators "
                "1, u^7*x^5 + u^17*x^4 + u^15*x^3 + u^56*x^2 + u^32*x + u^18 at {11, 12}"
            ),
        },
        "cell_count": len(cells),
        "cells": cells,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=OUT_DEFAULT)
    args = parser.parse_args()
    table_bytes = fetch_bytes(TABLE_URL)
    baseline_bytes = fetch_bytes(BASELINE_URL)
    pin = build_pin(table_bytes, baseline_bytes)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(pin, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        f"Wrote {args.out}: {pin['cell_count']} cells, "
        f"table_last_change={pin['table_last_change']}, "
        f"baseline_rows={len(pin['baseline']['gf8_rows'])}, "
        f"baseline_last_modified={pin['baseline_last_modified']}"
    )


if __name__ == "__main__":
    main()
