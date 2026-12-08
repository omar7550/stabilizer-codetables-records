#!/usr/bin/env python3
"""Fetch and pin live codetables.de q=3 (table q=9) grid (1 <= n <= 100),
verbatim [[28, 8, 7]]_3 baseline cell page, and all 17 Phase 2 candidate cell pages.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_DEFAULT = REPO_ROOT / "data" / "codetables_q3_phase2" / "codetables_q3_phase2_pin.json"

TABLE_URL = "https://www.codetables.de/QECC/Tables_color.php?q=9&n0=1&n1=100&k0=0&k1=100"
BASELINE_N = 28
BASELINE_K = 8
BASELINE_URL = f"https://www.codetables.de/QECC/QECC.php?q=9&n={BASELINE_N}&k={BASELINE_K}"

CANDIDATE_CELLS: tuple[tuple[int, int], ...] = (
    # Family 1: r=6, s=12, d=5 exact-optimal closures [4, 5] -> 5
    (69, 57),
    (70, 58),
    (71, 59),
    (72, 60),
    (73, 61),
    (74, 62),
    # Family 2: r=8, s=16, d=6 exact-optimal closures [5, 6] -> 6
    (81, 65),
    (82, 66),
    (83, 67),
    # Family 3: r=7, s=14, d=5 contiguous records [4, 6] -> 5
    (93, 79),
    (94, 80),
    (95, 81),
    (96, 82),
    (97, 83),
    (98, 84),
    (99, 85),
    (100, 86),
)

VALID_GF3_TOKENS = frozenset({"0", "1", "2"})


def cell_page_url(n: int, k: int) -> str:
    return f"https://www.codetables.de/QECC/QECC.php?q=9&n={n}&k={k}"


def fetch_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "qc-lab-q3-p2-pin/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def parse_last_change(html: str) -> str:
    m = re.search(r"Last change:\s*([0-9]{2}\.[0-9]{2}\.[0-9]{4})", html)
    if not m:
        raise ValueError("Could not parse Last change date from HTML")
    return m.group(1)


def parse_last_modified(html: str) -> str:
    m = re.search(r"last modified:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})", html)
    return m.group(1) if m else "unknown"


def parse_table_cells(html: str) -> dict[str, dict[str, Any]]:
    cells: dict[str, dict[str, Any]] = {}
    pat = re.compile(r"QECC\.php\?q=9&(?:amp;)?n=(\d+)&(?:amp;)?k=(\d+)[^>]*>([^<]+)<")
    for m in pat.finditer(html):
        n = int(m.group(1))
        k = int(m.group(2))
        raw = m.group(3).strip()
        if "-" in raw:
            parts = raw.split("-")
            if len(parts) != 2:
                raise ValueError(f"Malformed cell range {raw!r} at ({n}, {k})")
            lo, hi = int(parts[0]), int(parts[1])
        else:
            lo = hi = int(raw)
        key = f"{n},{k}"
        if key in cells:
            raise ValueError(f"Duplicate cell ({n}, {k}) in table HTML")
        cells[key] = {"n": n, "k": k, "d_lower": lo, "d_upper": hi, "raw": raw}
    return cells


def parse_cell_page_bounds(html: str, n: int, k: int) -> tuple[int, int, str, str]:
    header_pat = rf"Bounds on \[\[{n},{k}\]\]<SUB>3</SUB>"
    if not re.search(header_pat, html):
        raise ValueError(f"Cell page header mismatch for ({n}, {k})")
    m_lo = re.search(r"lower bound:\s*</TD>\s*<TD>\s*(\d+)\s*</TD>", html, re.I)
    m_hi = re.search(r"upper bound:\s*</TD>\s*<TD>\s*(\d+)\s*</TD>", html, re.I)
    if not m_lo or not m_hi:
        raise ValueError(f"Could not parse lower/upper bounds on cell page ({n}, {k})")
    return int(m_lo.group(1)), int(m_hi.group(1)), parse_last_change(html), parse_last_modified(html)


def parse_baseline_gf3_matrix(html: str, n: int) -> tuple[list[dict[str, list[str]]], str]:
    last_mod = parse_last_modified(html)
    rows: list[dict[str, list[str]]] = []
    for m in re.finditer(r"\[\s*([^|\[\]\n]+?)\|\s*([^\[\]\n]+?)\]", html):
        left = m.group(1).strip().split()
        right = m.group(2).strip().split()
        if len(left) == n and len(right) == n:
            if any(tok not in VALID_GF3_TOKENS for tok in left + right):
                raise ValueError(f"Invalid GF(3) token in baseline matrix row: {m.group(0)!r}")
            rows.append({"x": left, "z": right})
    if len(rows) != 20:
        raise ValueError(f"Expected 20 GF(3) stabilizer rows on baseline cell HTML, got {len(rows)}")
    return rows, last_mod


def build_pin(
    table_bytes: bytes,
    baseline_bytes: bytes,
    candidate_bytes: dict[tuple[int, int], bytes],
) -> dict[str, Any]:
    table_html = table_bytes.decode("latin-1", errors="replace")
    baseline_html = baseline_bytes.decode("latin-1", errors="replace")
    cells = parse_table_cells(table_html)
    if len(cells) != 5150:
        raise ValueError(f"Expected exactly 5150 cells for 1 <= n <= 100, got {len(cells)}")

    b_lo, b_hi, b_footer, _b_mod = parse_cell_page_bounds(baseline_html, BASELINE_N, BASELINE_K)
    b_cell = cells[f"{BASELINE_N},{BASELINE_K}"]
    if b_lo != b_cell["d_lower"] or b_hi != b_cell["d_upper"]:
        raise ValueError(
            f"Baseline cell page bounds [{b_lo}, {b_hi}] != table [{b_cell['d_lower']}, {b_cell['d_upper']}]"
        )
    baseline_rows, baseline_last_mod = parse_baseline_gf3_matrix(baseline_html, BASELINE_N)

    candidate_pages: dict[str, dict[str, Any]] = {}
    for n, k in CANDIDATE_CELLS:
        if (n, k) not in candidate_bytes:
            raise ValueError(f"Missing candidate cell page bytes for ({n}, {k})")
        raw_bytes = candidate_bytes[(n, k)]
        html = raw_bytes.decode("latin-1", errors="replace")
        lo, hi, footer, last_mod = parse_cell_page_bounds(html, n, k)
        t_cell = cells[f"{n},{k}"]
        if lo != t_cell["d_lower"] or hi != t_cell["d_upper"]:
            raise ValueError(
                f"Candidate cell ({n}, {k}) page bounds [{lo}, {hi}] != table [{t_cell['d_lower']}, {t_cell['d_upper']}]"
            )
        candidate_pages[f"{n},{k}"] = {
            "n": n,
            "k": k,
            "url": cell_page_url(n, k),
            "html_sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "d_lower": lo,
            "d_upper": hi,
            "cell_footer_last_change": footer,
            "last_modified": last_mod,
        }

    return {
        "schema_version": 1,
        "q_code": 9,
        "alphabet_size": 3,
        "n_min": 1,
        "n_max": 100,
        "table_url": TABLE_URL,
        "table_html_sha256": hashlib.sha256(table_bytes).hexdigest(),
        "table_last_change": parse_last_change(table_html),
        "baseline_url": BASELINE_URL,
        "baseline_html_sha256": hashlib.sha256(baseline_bytes).hexdigest(),
        "baseline_cell_footer_last_change": b_footer,
        "baseline_last_modified": baseline_last_mod,
        "baseline": {
            "n": BASELINE_N,
            "k": BASELINE_K,
            "d": b_lo,
            "q": 3,
            "gf3_rows": baseline_rows,
            "source_construction": (
                "Live codetables.de verbatim [[28, 8, 7]]_3 stabilizer matrix over GF(3) "
                "(20 GF(3)-symplectic rows, last modified 2008-01-24)"
            ),
        },
        "candidate_cell_pages": candidate_pages,
        "cell_count": len(cells),
        "cells": cells,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=OUT_DEFAULT)
    args = parser.parse_args()
    table_bytes = fetch_bytes(TABLE_URL)
    baseline_bytes = fetch_bytes(BASELINE_URL)
    candidate_bytes: dict[tuple[int, int], bytes] = {}
    for n, k in CANDIDATE_CELLS:
        candidate_bytes[(n, k)] = fetch_bytes(cell_page_url(n, k))
    pin = build_pin(table_bytes, baseline_bytes, candidate_bytes)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(pin, indent=2, sort_keys=True) + "\n")
    print(
        f"Wrote {args.out}: {pin['cell_count']} cells, "
        f"table_last_change={pin['table_last_change']}, "
        f"candidate_pages={len(pin['candidate_cell_pages'])}, "
        f"baseline_rows={len(pin['baseline']['gf3_rows'])}, "
        f"baseline_last_modified={pin['baseline_last_modified']}"
    )


if __name__ == "__main__":
    main()
