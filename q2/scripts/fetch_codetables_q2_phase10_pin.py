#!/usr/bin/env python3
"""Fetch and pin the live codetables.de binary (q=2, GF(4)) quantum table for 1 <= n <= 256.

Writes data/codetables_q2_phase10/codetables_q2_phase10_pin.json with exact URLs, UTC timestamp,
SHA-256 digests, table Last change date, cell-page footer date, baseline last-modified date,
all 33,152 (n, k) bounds for 1 <= n <= 256, 0 <= k <= n, the verbatim [[25, 5, 7]]_2 binary
[X|Z] stabilizer matrix, and optional pinned exact cell pages for candidate records.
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
OUT_DEFAULT = REPO_ROOT / "data" / "codetables_q2_phase10" / "codetables_q2_phase10_pin.json"

N_MIN = 1
N_MAX = 256
TABLE_URL = f"https://www.codetables.de/QECC/Tables_color.php?q=4&n0={N_MIN}&n1={N_MAX}&k0=0&k1={N_MAX}"
BASELINE_N = 25
BASELINE_K = 5
BASELINE_D = 7
BASELINE_URL = f"https://www.codetables.de/QECC/QECC.php?q=4&n={BASELINE_N}&k={BASELINE_K}"

EXPECTED_GRID_KEYS = frozenset(f"{n},{k}" for n in range(N_MIN, N_MAX + 1) for k in range(n + 1))
BOUND_RE = re.compile(r"\A([0-9]+)(?:-([0-9]+))?\Z")


def fetch_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "qc-lab-codetables-q2-phase10-pin/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def parse_last_change(html: str) -> str:
    m = re.search(r"Last change:\s*([0-9]{2}\.[0-9]{2}\.[0-9]{4})(?![0-9])", html)
    if not m:
        raise ValueError("Could not locate valid 'Last change:' date in HTML")
    date_str = m.group(1)
    try:
        datetime.datetime.strptime(date_str, "%d.%m.%Y")
    except ValueError as exc:
        raise ValueError(f"Invalid calendar date in 'Last change:': {date_str!r}") from exc
    return date_str


def parse_bound_str(raw: str, n: int, key: str) -> tuple[int, int]:
    bm = BOUND_RE.fullmatch(raw)
    if bm is None:
        raise ValueError(f"Unparseable distance bound {raw!r} at cell {key}")
    lo = int(bm.group(1))
    hi = int(bm.group(2)) if bm.group(2) is not None else lo
    if not (1 <= lo <= hi <= n):
        raise ValueError(f"Invalid bounds [{lo}, {hi}] at cell {key}")
    canonical = str(lo) if lo == hi else f"{lo}-{hi}"
    if raw != canonical:
        raise ValueError(f"Non-canonical bound string {raw!r} at cell {key}")
    return lo, hi


def parse_table_cells(html: str) -> dict[str, str]:
    cells: dict[str, str] = {}
    for m in re.finditer(r'title="n=(\d+),\s*k=(\d+)"[^>]*>([^<]+)</A>', html):
        n, k = int(m.group(1)), int(m.group(2))
        if not (N_MIN <= n <= N_MAX and 0 <= k <= n):
            raise ValueError(f"Out-of-domain table cell ({n}, {k})")
        key = f"{n},{k}"
        if key in cells:
            raise ValueError(f"Duplicate table cell entry for {key}")
        raw = m.group(3).strip()
        parse_bound_str(raw, n, key)
        cells[key] = raw
    expected_count = len(EXPECTED_GRID_KEYS)
    if set(cells) != EXPECTED_GRID_KEYS:
        raise ValueError(
            f"Incomplete or mismatched 1<=n<={N_MAX} grid: got {len(cells)} cells (expected {expected_count})"
        )
    return cells


def parse_baseline_binary_matrix(
    html: str,
    n: int,
    k: int = BASELINE_K,
    d: int = BASELINE_D,
) -> tuple[list[dict[str, str]], str]:
    m_head = re.search(r"Construction of a\s*\[\[\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\]\]", html)
    if not m_head:
        raise ValueError("Could not locate baseline 'Construction of a [[n,k,d]]' heading in HTML")
    hn, hk, hd = int(m_head.group(1)), int(m_head.group(2)), int(m_head.group(3))
    if (hn, hk, hd) != (n, k, d):
        raise ValueError(f"Baseline HTML heading [[{hn},{hk},{hd}]] != expected [[{n},{k},{d}]]")
    m_mod = re.search(r"last modified:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})(?![0-9])", html)
    if not m_mod:
        raise ValueError("Could not locate valid baseline 'last modified:' date in HTML")
    last_mod = m_mod.group(1)
    try:
        datetime.datetime.strptime(last_mod, "%Y-%m-%d")
    except ValueError as exc:
        raise ValueError(f"Invalid calendar date in 'last modified:': {last_mod!r}") from exc
    rows: list[dict[str, str]] = []
    for m in re.finditer(r"\[([01 ]+)\|([01 ]+)\]", html):
        xs = m.group(1).split()
        zs = m.group(2).split()
        if len(xs) != n or len(zs) != n or any(c not in ("0", "1") for c in xs + zs):
            raise ValueError(f"Unexpected baseline row length/tokens {len(xs)},{len(zs)} != {n}")
        rows.append({"x": "".join(xs), "z": "".join(zs)})
    if len(rows) != n - k:
        raise ValueError(f"Expected {n - k} stabilizer matrix rows from baseline HTML, got {len(rows)}")
    return rows, last_mod


def parse_cell_page(
    html: str,
    raw_bytes: bytes,
    url: str,
    n: int,
    k: int,
    expected_lo: int,
    expected_hi: int,
) -> dict[str, Any]:
    m_lb = re.search(r"Lower\s+bound.*?:\s*(?:<[^>]+>\s*)*(\d+)", html, re.S | re.I)
    m_ub = re.search(r"Upper\s+bound.*?:\s*(?:<[^>]+>\s*)*(\d+)", html, re.S | re.I)
    m_head = re.search(r"Construction of a\s*\[\[\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\]\]", html)
    if m_head:
        hn, hk, hd = int(m_head.group(1)), int(m_head.group(2)), int(m_head.group(3))
        if (hn, hk) != (n, k):
            raise ValueError(f"Cell page heading [[{hn},{hk},{hd}]] != ({n},{k})")
    if m_lb and m_ub:
        lo, hi = int(m_lb.group(1)), int(m_ub.group(1))
    elif m_head:
        lo = int(m_head.group(3))
        m_ub2 = re.search(r"upper bound on the minimum distance is\s*(\d+)", html, re.I)
        if not m_ub2:
            raise ValueError(f"Cell page ({n},{k}) lacks an explicit upper bound on fallback path")
        hi = int(m_ub2.group(1))
    else:
        raise ValueError(f"Could not parse bounds from cell page for ({n},{k})")
    if lo != expected_lo or hi != expected_hi:
        raise ValueError(f"Cell page ({n},{k}) bounds [{lo},{hi}] != table bounds [{expected_lo},{expected_hi}]")
    m_mod = re.search(r"last modified:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})(?![0-9])", html)
    last_mod = m_mod.group(1) if m_mod else ""
    if last_mod:
        try:
            datetime.datetime.strptime(last_mod, "%Y-%m-%d")
        except ValueError as exc:
            raise ValueError(f"Invalid calendar date in cell ({n},{k}) last_modified: {last_mod!r}") from exc
    return {
        "n": n,
        "k": k,
        "url": url,
        "html_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "d_lower": lo,
        "d_upper": hi,
        "cell_footer_last_change": parse_last_change(html),
        "last_modified": last_mod,
    }


def build_pin(
    table_bytes: bytes,
    baseline_bytes: bytes,
    *,
    fetched_utc: str,
    candidate_pages: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    table_html = table_bytes.decode("latin-1", errors="replace")
    baseline_html = baseline_bytes.decode("latin-1", errors="replace")
    cells = parse_table_cells(table_html)
    baseline_rows, baseline_last_mod = parse_baseline_binary_matrix(
        baseline_html, BASELINE_N, BASELINE_K, BASELINE_D
    )
    return {
        "schema_version": 1,
        "q_code": 4,
        "alphabet_size": 2,
        "n_min": N_MIN,
        "n_max": N_MAX,
        "fetched_utc": fetched_utc,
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
            "d": BASELINE_D,
            "q": 2,
            "rows": baseline_rows,
            "source_construction": (
                "Verbatim [[25, 5, 7]]_2 binary stabilizer matrix from "
                "codetables.de QECC.php?q=4&n=25&k=5"
            ),
        },
        "candidate_cell_pages": candidate_pages if candidate_pages is not None else {},
        "cell_count": len(cells),
        "cells": cells,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=OUT_DEFAULT)
    parser.add_argument(
        "--candidate-cells",
        nargs="*",
        default=[],
        help="Optional list of 'n,k' candidate cells whose exact QECC.php pages to pin.",
    )
    args = parser.parse_args(argv)

    fetched_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    table_bytes = fetch_bytes(TABLE_URL)
    baseline_bytes = fetch_bytes(BASELINE_URL)
    pin = build_pin(table_bytes, baseline_bytes, fetched_utc=fetched_utc)

    cand_pages: dict[str, dict[str, Any]] = {}
    for spec in args.candidate_cells:
        parts = spec.split(",")
        if len(parts) != 2:
            raise ValueError(f"Invalid --candidate-cells item {spec!r}; expected 'n,k'")
        cn, ck = int(parts[0]), int(parts[1])
        key = f"{cn},{ck}"
        if key not in pin["cells"]:
            raise ValueError(f"Candidate cell {key} outside pinned grid")
        lo, hi = parse_bound_str(pin["cells"][key], cn, key)
        url = f"https://www.codetables.de/QECC/QECC.php?q=4&n={cn}&k={ck}"
        c_bytes = fetch_bytes(url)
        c_html = c_bytes.decode("latin-1", errors="replace")
        cand_pages[key] = parse_cell_page(c_html, c_bytes, url, cn, ck, lo, hi)
    pin["candidate_cell_pages"] = cand_pages

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes((json.dumps(pin, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    print(
        f"Pinned {pin['cell_count']} cells (n={N_MIN}..{N_MAX}), table_last_change={pin['table_last_change']}, "
        f"table_html_sha256={pin['table_html_sha256']}, fetched_utc={fetched_utc}, "
        f"baseline=[[{BASELINE_N},{BASELINE_K},{BASELINE_D}]]_2 ({len(pin['baseline']['rows'])} rows), "
        f"candidate_pages={len(cand_pages)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
