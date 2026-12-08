#!/usr/bin/env python3
"""Fetch and pin the live codetables.de ququart (q=4, GF(16)) Phase 2 table and cell pages.

Writes data/codetables_q4_phase2/codetables_q4_phase2_pin.json with exact URLs,
SHA-256 digests, table Last change date, individual candidate cell pages for all 36
Phase 2 primary records ((65, 60) at s4=5, (65, 54) at s4=11, and (67, 51)..(100, 84) at r=8),
the verbatim [[10, 2, 4]]_4 baseline cell, and all 5,150 (n, k) bounds for
1 <= n <= 100, 0 <= k <= n.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_DEFAULT = REPO_ROOT / "data" / "codetables_q4_phase2" / "codetables_q4_phase2_pin.json"

TABLE_URL = "https://www.codetables.de/QECC/Tables_color.php?q=16&n0=1&n1=100&k0=0&k1=100"
BASELINE_N = 10
BASELINE_K = 2
BASELINE_URL = f"https://www.codetables.de/QECC/QECC.php?q=16&n={BASELINE_N}&k={BASELINE_K}"
VALID_GF4_TOKENS = frozenset({"0", "1", "a", "a^2"})
EXPECTED_GRID_KEYS = frozenset(f"{n},{k}" for n in range(1, 101) for k in range(n + 1))

CANDIDATE_CELLS: tuple[tuple[int, int], ...] = (
    (65, 60),
    (65, 54),
    *tuple((n, n - 16) for n in range(67, 101)),
)


def cell_page_url(n: int, k: int) -> str:
    return f"https://www.codetables.de/QECC/QECC.php?q=16&n={n}&k={k}"


def fetch_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "qc-lab-codetables-q4-phase2-pin/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def parse_last_change(html: str) -> str:
    m = re.search(r"Last change:\s*([0-9]{2}\.[0-9]{2}\.[0-9]{4})(?![0-9])", html)
    if not m:
        raise ValueError("Could not locate 'Last change:' date in HTML")
    date_str = m.group(1)
    try:
        datetime.datetime.strptime(date_str, "%d.%m.%Y")
    except ValueError as exc:
        raise ValueError(f"Invalid calendar date in 'Last change': {date_str!r}") from exc
    return date_str


def parse_last_modified(html: str) -> str:
    m = re.search(r"last modified:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})(?![0-9])", html)
    if not m:
        raise ValueError("Could not locate 'last modified:' date in HTML")
    date_str = m.group(1)
    try:
        datetime.datetime.strptime(date_str, "%Y-%m-%d")
    except ValueError as exc:
        raise ValueError(f"Invalid calendar date in 'last modified': {date_str!r}") from exc
    return date_str


def parse_table_cells(html: str) -> dict[str, dict[str, Any]]:
    cells: dict[str, dict[str, Any]] = {}
    pat = re.compile(r'title="n=(\d+),\s*k=(\d+)"[^>]*>([^<]+)</A>')
    bound_pat = re.compile(r"\A([0-9]+)(?:-([0-9]+))?\Z")
    for m in pat.finditer(html):
        n, k = int(m.group(1)), int(m.group(2))
        if not (1 <= n <= 100 and 0 <= k <= n):
            raise ValueError(f"Out-of-grid cell coordinates ({n}, {k})")
        key = f"{n},{k}"
        if key in cells:
            raise ValueError(f"Duplicate table cell entry for {key}")
        raw = m.group(3).strip()
        bm = bound_pat.fullmatch(raw)
        if bm is None:
            raise ValueError(f"Malformed distance bound {raw!r} at cell {key}")
        lo = int(bm.group(1))
        hi = int(bm.group(2)) if bm.group(2) is not None else lo
        if not (1 <= lo <= hi <= n):
            raise ValueError(f"Invalid distance bounds [{lo}, {hi}] at cell {key}")
        canonical_raw = str(lo) if lo == hi else f"{lo}-{hi}"
        if raw != canonical_raw:
            raise ValueError(f"Non-canonical bound string {raw!r} at cell {key} (expected {canonical_raw!r})")
        cells[key] = {
            "n": n,
            "k": k,
            "d_lower": lo,
            "d_upper": hi,
            "raw": raw,
        }
    if set(cells) != EXPECTED_GRID_KEYS:
        raise ValueError(f"Incomplete or mismatched 1<=n<=100 grid: got {len(cells)} cells (expected 5150)")
    return cells


def parse_cell_page_bounds(html: str, expected_n: int, expected_k: int) -> tuple[int, int, str, str]:
    m_hdr = re.search(r"Bounds on \[\[(\d+),(\d+)\]\]<SUB>4</SUB>", html)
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


def parse_baseline_gf4_matrix(html: str, n: int) -> tuple[list[dict[str, list[str]]], str]:
    last_mod = parse_last_modified(html)
    rows: list[dict[str, list[str]]] = []
    for m in re.finditer(r"\[\s*([^|\[\]\n]+?)\|\s*([^\[\]\n]+?)\]", html):
        left = m.group(1).strip().split()
        right = m.group(2).strip().split()
        if len(left) == n and len(right) == n:
            if any(tok not in VALID_GF4_TOKENS for tok in left + right):
                raise ValueError(f"Invalid GF(4) token in baseline matrix row: {m.group(0)!r}")
            rows.append({"x": left, "z": right})
    if len(rows) != 16:
        raise ValueError(f"Expected 16 GF(4) stabilizer rows on baseline cell HTML, got {len(rows)}")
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
    baseline_rows, baseline_last_mod = parse_baseline_gf4_matrix(baseline_html, BASELINE_N)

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
        "q_code": 16,
        "alphabet_size": 4,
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
            "q": 4,
            "gf4_rows": baseline_rows,
            "source_construction": (
                "Live codetables.de verbatim [[10, 2, 4]]_4 stabilizer matrix over GF(4) "
                "(16 GF(2)-basis rows spanning 8 GF(4)-additive rows, last modified 2010-05-06)"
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
        f"baseline_rows={len(pin['baseline']['gf4_rows'])}, "
        f"baseline_last_modified={pin['baseline_last_modified']}"
    )


if __name__ == "__main__":
    main()
