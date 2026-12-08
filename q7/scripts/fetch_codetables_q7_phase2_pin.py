#!/usr/bin/env python3
"""Fetch and pin the live codetables.de septenary (q=7, GF(49)) Phase 2 table and cell pages.

Writes data/codetables_q7_phase2/codetables_q7_phase2_pin.json with exact URLs,
SHA-256 digests, table Last change date, individual candidate cell pages for all 16
Phase 2 primary records ((55, 43)..(64, 52) at r=6 and (64, 54)..(69, 59) at r=5),
the verbatim [[10, 2, 5]]_7 baseline cell, and all 5,150 (n, k) bounds for
1 <= n <= 100, 0 <= k <= n.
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
OUT_DEFAULT = REPO_ROOT / "data" / "codetables_q7_phase2" / "codetables_q7_phase2_pin.json"

TABLE_URL = "https://www.codetables.de/QECC/Tables_color.php?q=49&n0=1&n1=100&k0=0&k1=100"
BASELINE_N = 10
BASELINE_K = 2
BASELINE_URL = f"https://www.codetables.de/QECC/QECC.php?q=49&n={BASELINE_N}&k={BASELINE_K}"
CANDIDATE_CELLS: tuple[tuple[int, int], ...] = (
    (55, 43),
    (56, 44),
    (57, 45),
    (58, 46),
    (59, 47),
    (60, 48),
    (61, 49),
    (62, 50),
    (63, 51),
    (64, 52),
    (64, 54),
    (65, 55),
    (66, 56),
    (67, 57),
    (68, 58),
    (69, 59),
)


def cell_page_url(n: int, k: int) -> str:
    return f"https://www.codetables.de/QECC/QECC.php?q=49&n={n}&k={k}"


def fetch_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "qc-lab-codetables-q7-phase2-pin/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def parse_last_change(html: str) -> str:
    m = re.search(r"Last change:\s*([0-9]{2}\.[0-9]{2}\.[0-9]{4})", html)
    if not m:
        raise ValueError("Could not locate 'Last change:' date in HTML")
    return m.group(1)


def parse_last_modified(html: str) -> str:
    m = re.search(r"last modified:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})", html)
    if not m:
        raise ValueError("Could not locate 'last modified:' date in HTML")
    return m.group(1)


def parse_table_cells(html: str) -> dict[str, dict[str, Any]]:
    cells: dict[str, dict[str, Any]] = {}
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


def parse_cell_page_bounds(html: str, expected_n: int, expected_k: int) -> tuple[int, int, str, str]:
    m_hdr = re.search(r"Bounds on \[\[(\d+),(\d+)\]\]<SUB>7</SUB>", html)
    if not m_hdr:
        raise ValueError(f"Could not locate Bounds header on cell page ({expected_n}, {expected_k})")
    hdr_n, hdr_k = int(m_hdr.group(1)), int(m_hdr.group(2))
    if hdr_n != expected_n or hdr_k != expected_k:
        raise ValueError(f"Cell page header ({hdr_n}, {hdr_k}) != expected ({expected_n}, {expected_k})")
    m_lo = re.search(r"<TD>lower bound:</TD><TD>(\d+)</TD>", html)
    m_hi = re.search(r"<TD>upper bound:</TD><TD>(\d+)</TD>", html)
    if not m_lo or not m_hi:
        raise ValueError(f"Could not locate lower/upper bounds on cell page ({expected_n}, {expected_k})")
    return int(m_lo.group(1)), int(m_hi.group(1)), parse_last_change(html), parse_last_modified(html)


def parse_baseline_gf7_matrix(html: str, n: int) -> tuple[list[dict[str, list[int]]], str]:
    last_mod = parse_last_modified(html)
    rows: list[dict[str, list[int]]] = []
    for m in re.finditer(r"\[\s*([^|\[\]]+?)\|\s*([^\[\]]+?)\]", html):
        left = m.group(1).strip().split()
        right = m.group(2).strip().split()
        if (
            len(left) == n
            and len(right) == n
            and all(tok.isdigit() and 0 <= int(tok) <= 6 for tok in left + right)
        ):
            rows.append({"x": [int(tok) for tok in left], "z": [int(tok) for tok in right]})
    if len(rows) != 8:
        raise ValueError(f"Expected 8 GF(7) stabilizer rows on baseline cell HTML, got {len(rows)}")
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
    baseline_rows, baseline_last_mod = parse_baseline_gf7_matrix(baseline_html, BASELINE_N)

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
        "q_code": 49,
        "alphabet_size": 7,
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
            "q": 7,
            "gf7_rows": baseline_rows,
            "source_construction": (
                "Live codetables.de verbatim [[10, 2, 5]]_7 stabilizer matrix over GF(7) "
                "(8 symplectic rows, last modified 2014-10-23)"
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
        f"baseline_rows={len(pin['baseline']['gf7_rows'])}, "
        f"baseline_last_modified={pin['baseline_last_modified']}"
    )


if __name__ == "__main__":
    main()
