#!/usr/bin/env python3
"""Dual-engine exact certifier for septenary (q=7, GF(49)/GF(7)) quantum stabilizer codes.

Engine 1: Strict UBSan C11 bit-sliced exact stabilizer weight enumerator
          (scripts/codetables_q7_macwilliams.c) + exact arbitrary-precision
          Python integer quantum MacWilliams / Krawtchouk transform over Q=49.
Engine 2: Completely independent strict UBSan C11 exact Midpoint-Pivot
          Syndrome Meet-in-the-Middle verifier (scripts/codetables_q7_mitm.c)
          proving zero nontrivial logicals of symplectic weight < d and
          producing an explicit weight-d nontrivial logical witness L in
          S^{perp_s} \\ S, independently checked in Python.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data" / "codetables_q7"
MACWILLIAMS_SRC = REPO_ROOT / "scripts" / "codetables_q7_macwilliams.c"
MITM_SRC = REPO_ROOT / "scripts" / "codetables_q7_mitm.c"

STRICT_CFLAGS = [
    "-std=c11",
    "-O3",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-DNDEBUG",
    "-fsanitize=undefined",
    "-fno-sanitize-recover=all",
]

# GF(49) = GF(7)[i]/(i^2 + 1), element u = a + 7*b (a, b in {0..6})
F49_ADD = [[((u % 7 + v % 7) % 7) + 7 * ((u // 7 + v // 7) % 7) for v in range(49)] for u in range(49)]
F49_SUB = [[((u % 7 - v % 7) % 7) + 7 * ((u // 7 - v // 7) % 7) for v in range(49)] for u in range(49)]
F49_MUL = [
    [
        (((u % 7) * (v % 7) - (u // 7) * (v // 7)) % 7)
        + 7 * (((u % 7) * (v // 7) + (u // 7) * (v % 7)) % 7)
        for v in range(49)
    ]
    for u in range(49)
]
F49_INV = [0] + [next(v for v in range(1, 49) if F49_MUL[u][v] == 1) for u in range(1, 49)]
F49_CONJ = [(u % 7) + 7 * ((7 - (u // 7)) % 7) for u in range(49)]
F7_INV = [0, 1, 4, 5, 2, 3, 6]
RAW_BOUND_RE = re.compile(r"\A(\d+)(?:\s*-\s*(\d+))?\Z")
SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
DATE_DMY_RE = re.compile(r"\A\d{2}\.\d{2}\.\d{4}\Z")


def require_nonempty_pattern(val: Any, pat: re.Pattern[str], name: str) -> str:
    if not isinstance(val, str) or pat.fullmatch(val) is None:
        raise ValueError(f"{name}: missing or invalid format: {val!r}")
    return val


def require_strict_int(val: Any, name: str) -> int:
    if not isinstance(val, int) or isinstance(val, bool):
        raise ValueError(f"{name} must be an integer, got {type(val).__name__}: {val!r}")
    return val


def recompute_q7_prior_art_closure(
    sources: list[dict[str, Any]],
    ct_cells: dict[tuple[int, int], tuple[int, int]],
    n_max: int = 50,
) -> dict[str, dict[str, int]]:
    """Recompute exact max-distance closure under lengthening, subcode, and conservative pure shortening."""
    seeds: list[tuple[int, int, int]] = []
    for src in sources:
        if not isinstance(src, dict):
            raise ValueError("prior_art_pin: source entry must be a dict")
        sid = src.get("id", "<unknown>")
        triples = src.get("all_triples_q7")
        if not isinstance(triples, list):
            raise ValueError(f"prior_art_pin: source {sid} missing all_triples_q7 list")
        for t in triples:
            if not isinstance(t, list) or len(t) != 3:
                raise ValueError(f"prior_art_pin: malformed triple {t!r} in {sid}")
            tn = require_strict_int(t[0], f"{sid}.n")
            tk = require_strict_int(t[1], f"{sid}.k")
            td = require_strict_int(t[2], f"{sid}.d")
            if tn < 1 or tk < 0 or tk > tn or td < 1:
                raise ValueError(f"prior_art_pin: out-of-range triple {t!r} in {sid}")
            seeds.append((tn, tk, td))

    n_cap = max([n_max] + [n for n, _, _ in seeds])
    best: dict[tuple[int, int], int] = {}
    for n, k, d in seeds:
        if d > best.get((n, k), 0):
            best[(n, k)] = d

    changed = True
    while changed:
        changed = False
        for (n, k), d in list(best.items()):
            cands: list[tuple[int, int, int]] = []
            if n + 1 <= n_cap:
                cands.append((n + 1, k, d))
            if k >= 1:
                cands.append((n, k - 1, d))
            if n >= 2 and d >= 2 and k + 1 <= n - 1:
                cands.append((n - 1, k + 1, d - 1))
            for nc, kc, dc in cands:
                if dc > best.get((nc, kc), 0):
                    best[(nc, kc)] = dc
                    changed = True

    return {
        f"{n},{k}": {
            "n": n,
            "k": k,
            "prior_art_closed_d_lower": d,
            "codetables_d_lower": ct_cells[(n, k)][0],
            "codetables_d_upper": ct_cells[(n, k)][1],
        }
        for (n, k), d in sorted(best.items())
        if (n, k) in ct_cells and d > ct_cells[(n, k)][0]
    }


def validate_q7_pins_and_prior_art(
    pin_doc: dict[str, Any],
    prior_doc: dict[str, Any],
    records_doc: dict[str, Any],
) -> tuple[dict[tuple[int, int], tuple[int, int]], dict[str, dict[str, int]]]:
    """Fail-closed validation of table pin, baseline pin rows, prior-art pin linkage, and recomputed closure."""
    if not isinstance(pin_doc, dict) or not isinstance(prior_doc, dict) or not isinstance(records_doc, dict):
        raise ValueError("Pin and records JSON roots must be objects")
    if pin_doc.get("q_code") != 49 or pin_doc.get("alphabet_size") != 7:
        raise ValueError("codetables_q7_pin: expected q_code=49 and alphabet_size=7")
    if pin_doc.get("n_min") != 1 or pin_doc.get("n_max") != 50:
        raise ValueError("codetables_q7_pin: expected n_min=1 and n_max=50")
    cells_raw = pin_doc.get("cells")
    if not isinstance(cells_raw, dict):
        raise ValueError("codetables_q7_pin: cells must be a dict")
    expected_cells = sum(n + 1 for n in range(1, 51))
    if pin_doc.get("cell_count") != expected_cells or len(cells_raw) != expected_cells:
        raise ValueError(
            f"codetables_q7_pin: expected {expected_cells} cells, got {pin_doc.get('cell_count')} / {len(cells_raw)}"
        )

    ct_cells: dict[tuple[int, int], tuple[int, int]] = {}
    for key, cell in cells_raw.items():
        if not isinstance(cell, dict):
            raise ValueError(f"codetables_q7_pin: cell {key!r} is not a dict")
        n = require_strict_int(cell.get("n"), f"cell[{key}].n")
        k = require_strict_int(cell.get("k"), f"cell[{key}].k")
        lo = require_strict_int(cell.get("d_lower"), f"cell[{key}].d_lower")
        hi = require_strict_int(cell.get("d_upper"), f"cell[{key}].d_upper")
        raw = cell.get("raw")
        if key != f"{n},{k}":
            raise ValueError(f"codetables_q7_pin: cell key {key!r} disagrees with ({n},{k})")
        if not (1 <= n <= 50 and 0 <= k <= n):
            raise ValueError(f"codetables_q7_pin: out-of-range cell ({n},{k})")
        if not (1 <= lo <= hi <= n + 1):
            raise ValueError(f"codetables_q7_pin: invalid bounds [{lo},{hi}] at ({n},{k})")
        if not isinstance(raw, str):
            raise ValueError(f"codetables_q7_pin: raw must be str at {key!r}")
        m = RAW_BOUND_RE.fullmatch(raw)
        if m is None:
            raise ValueError(f"codetables_q7_pin: unparseable raw bound {raw!r} at {key!r}")
        raw_lo = int(m.group(1))
        raw_hi = int(m.group(2)) if m.group(2) is not None else raw_lo
        if (raw_lo, raw_hi) != (lo, hi):
            raise ValueError(f"codetables_q7_pin: raw {raw!r} disagrees with ({lo},{hi}) at {key!r}")
        ct_cells[(n, k)] = (lo, hi)

    for n in range(1, 51):
        for k in range(0, n + 1):
            if (n, k) not in ct_cells:
                raise ValueError(f"codetables_q7_pin: missing grid cell ({n},{k})")

    # Validate pinned verbatim baseline [[10,2,5]]_7 rows match records.json
    pin_base_rows = pin_doc.get("baseline_10_2_stored_rows")
    if not isinstance(pin_base_rows, list) or len(pin_base_rows) != 8:
        raise ValueError("codetables_q7_pin: baseline_10_2_stored_rows must be an 8-row list")
    parse_f7_matrix(pin_base_rows, 10)

    codes = records_doc.get("codes")
    if not isinstance(codes, list) or not codes:
        raise ValueError("records.json: codes must be a non-empty list")
    base_entries = [c for c in codes if isinstance(c, dict) and c.get("id") == "baseline_10_2_5"]
    if len(base_entries) != 1 or base_entries[0].get("role") != "baseline":
        raise ValueError("records.json: missing unique baseline_10_2_5 entry")
    if base_entries[0].get("H_f7") != pin_base_rows:
        raise ValueError("records.json: baseline_10_2_5 H_f7 disagrees with codetables_q7_pin baseline_10_2_stored_rows")

    # Validate prior_art_pin linkage and recompute closure from source triples
    if prior_doc.get("schema_version") != 1 or prior_doc.get("alphabet_size") != 7:
        raise ValueError("prior_art_pin: expected schema_version=1 and alphabet_size=7")
    pin_sha = require_nonempty_pattern(pin_doc.get("table_html_sha256"), SHA256_RE, "codetables_q7_pin.table_html_sha256")
    prior_sha = require_nonempty_pattern(prior_doc.get("codetables_pin_sha256"), SHA256_RE, "prior_art_pin.codetables_pin_sha256")
    require_nonempty_pattern(pin_doc.get("baseline_10_2_html_sha256"), SHA256_RE, "codetables_q7_pin.baseline_10_2_html_sha256")
    pin_date = require_nonempty_pattern(pin_doc.get("table_last_change"), DATE_DMY_RE, "codetables_q7_pin.table_last_change")
    prior_date = require_nonempty_pattern(prior_doc.get("codetables_last_change"), DATE_DMY_RE, "prior_art_pin.codetables_last_change")
    if prior_sha != pin_sha:
        raise ValueError("prior_art_pin: codetables_pin_sha256 disagrees with codetables_q7_pin table_html_sha256")
    if prior_date != pin_date:
        raise ValueError("prior_art_pin: codetables_last_change disagrees with codetables_q7_pin table_last_change")
    sources = prior_doc.get("sources")
    if not isinstance(sources, list) or not sources:
        raise ValueError("prior_art_pin: sources must be a non-empty list")

    recomputed = recompute_q7_prior_art_closure(sources, ct_cells, n_max=50)
    pinned_excl = prior_doc.get("excluded_cells_above_codetables")
    if not isinstance(pinned_excl, dict):
        raise ValueError("prior_art_pin: excluded_cells_above_codetables must be a dict")
    if (
        prior_doc.get("excluded_cells_above_codetables_count") != len(pinned_excl)
        or len(pinned_excl) != len(recomputed)
    ):
        raise ValueError(
            f"prior_art_pin: excluded count mismatch "
            f"(count={prior_doc.get('excluded_cells_above_codetables_count')}, "
            f"len={len(pinned_excl)}, recomputed={len(recomputed)})"
        )

    for key, expected_val in recomputed.items():
        if key not in pinned_excl or not isinstance(pinned_excl[key], dict):
            raise ValueError(f"prior_art_pin: missing recomputed exclusion cell {key!r}")
        got = pinned_excl[key]
        for field in ("n", "k", "prior_art_closed_d_lower", "codetables_d_lower", "codetables_d_upper"):
            if require_strict_int(got.get(field), f"excluded[{key}].{field}") != expected_val[field]:
                raise ValueError(
                    f"prior_art_pin: exclusion mismatch at {key}.{field}: {got.get(field)!r} != {expected_val[field]!r}"
                )

    return ct_cells, recomputed


def compile_engines(build_dir: Path) -> tuple[Path, Path]:
    mac_bin = build_dir / "codetables_q7_macwilliams"
    mitm_bin = build_dir / "codetables_q7_mitm"
    subprocess.run(
        ["gcc", *STRICT_CFLAGS, "-pthread", str(MACWILLIAMS_SRC), "-o", str(mac_bin)],
        check=True,
    )
    subprocess.run(
        ["gcc", *STRICT_CFLAGS, str(MITM_SRC), "-o", str(mitm_bin)],
        check=True,
    )
    return mac_bin, mitm_bin


def parse_f49_matrix(rows: list[list[int]], n: int) -> list[list[int]]:
    if not isinstance(rows, list):
        raise ValueError("GF(49) matrix must be a list of rows")
    mat: list[list[int]] = []
    for r_idx, row in enumerate(rows):
        if not isinstance(row, list) or len(row) != n:
            raise ValueError(f"GF(49) row {r_idx} length {len(row) if isinstance(row, list) else 'invalid'} != n={n}")
        vals = [require_strict_int(v, f"G_f49[{r_idx}][{c_idx}]") for c_idx, v in enumerate(row)]
        if any(v < 0 or v > 48 for v in vals):
            raise ValueError("GF(49) entry out of range 0..48")
        mat.append(vals)
    return mat


def verify_f49_hermitian_and_rank(G: list[list[int]], n: int) -> int:
    r = len(G)
    for i in range(r):
        for j in range(i, r):
            acc = 0
            for c in range(n):
                acc = F49_ADD[acc][F49_MUL[G[i][c]][F49_CONJ[G[j][c]]]]
            if acc != 0:
                raise ValueError(f"Not GF(49) Hermitian self-orthogonal at rows ({i}, {j}): inner={acc}")
    M = [row[:] for row in G]
    rank = 0
    for col in range(n):
        piv = next((rr for rr in range(rank, r) if M[rr][col] != 0), -1)
        if piv == -1:
            continue
        M[rank], M[piv] = M[piv], M[rank]
        iv = F49_INV[M[rank][col]]
        M[rank] = [F49_MUL[x][iv] for x in M[rank]]
        for rr in range(r):
            if rr != rank and M[rr][col] != 0:
                f = M[rr][col]
                M[rr] = [F49_SUB[M[rr][c]][F49_MUL[f][M[rank][c]]] for c in range(n)]
        rank += 1
    if rank != r:
        raise ValueError(f"GF(49) generator matrix rank-deficient: rank={rank} < r={r}")
    return rank


def f49_to_f7_symplectic(G: list[list[int]]) -> list[list[int]]:
    """Map GF(49) Hermitian generator rows to GF(7) symplectic rows via u = a + b*i -> (a, b)."""
    H: list[list[int]] = []
    for row in G:
        xs = [v % 7 for v in row]
        zs = [v // 7 for v in row]
        # 1 * row -> (a, b)
        H.append(xs + zs)
        # i * row -> (-b mod 7, a)
        H.append([(7 - z) % 7 for z in zs] + xs)
    return H


def parse_f7_matrix(rows: list[str], n: int) -> list[list[int]]:
    if not isinstance(rows, list):
        raise ValueError("GF(7) matrix must be a list of strings")
    mat: list[list[int]] = []
    for r_idx, row in enumerate(rows):
        if not isinstance(row, str) or len(row) != 2 * n:
            raise ValueError(f"GF(7) symplectic row {r_idx} invalid length != 2n={2 * n}")
        if any(ch not in "0123456" for ch in row):
            raise ValueError("GF(7) entry out of range 0..6")
        mat.append([int(ch) for ch in row])
    return mat


def rref_f7(mat: list[list[int]]) -> tuple[list[list[int]], list[int]]:
    M = [row[:] for row in mat]
    m = len(M)
    cols = len(M[0]) if m else 0
    piv_cols: list[int] = []
    row = 0
    for col in range(cols):
        piv = next((r for r in range(row, m) if M[r][col] != 0), -1)
        if piv == -1:
            continue
        M[row], M[piv] = M[piv], M[row]
        inv = F7_INV[M[row][col]]
        if inv != 1:
            M[row] = [(inv * x) % 7 for x in M[row]]
        for r in range(m):
            if r != row and M[r][col] != 0:
                f = M[r][col]
                M[r] = [(M[r][c] - f * M[row][c]) % 7 for c in range(cols)]
        piv_cols.append(col)
        row += 1
    return M[:row], piv_cols


def verify_f7_symplectic_and_rank(H: list[list[int]], n: int) -> tuple[list[list[int]], list[int]]:
    s = len(H)
    for i in range(s):
        for j in range(i, s):
            ip = sum(H[i][c] * H[j][n + c] - H[i][n + c] * H[j][c] for c in range(n)) % 7
            if ip != 0:
                raise ValueError(f"Stabilizer rows ({i}, {j}) fail symplectic commutation mod 7 (ip={ip})")
    rref, piv_cols = rref_f7(H)
    if len(rref) != s:
        raise ValueError(f"GF(7) stabilizer matrix rank-deficient: rank={len(rref)} < s={s}")
    return rref, piv_cols


def is_in_f7_rowspace(rref: list[list[int]], piv_cols: list[int], vec: list[int]) -> bool:
    v = vec[:]
    cols = len(v)
    for row, pc in zip(rref, piv_cols):
        c = v[pc]
        if c != 0:
            v = [(v[j] - c * row[j]) % 7 for j in range(cols)]
    return all(x == 0 for x in v)


def verify_logical_witness(
    H: list[list[int]],
    rref: list[list[int]],
    piv_cols: list[int],
    n: int,
    witness: dict[str, Any],
    expected_d: int,
) -> None:
    if not isinstance(witness, dict):
        raise ValueError("Witness must be a dict")
    x = witness.get("x")
    z = witness.get("z")
    w_decl = require_strict_int(witness.get("weight"), "witness.weight")
    if not isinstance(x, list) or not isinstance(z, list) or len(x) != n or len(z) != n:
        raise ValueError("Witness vector length mismatch")
    for idx, v in enumerate(x):
        iv = require_strict_int(v, f"witness.x[{idx}]")
        if iv < 0 or iv > 6:
            raise ValueError("Witness vector contains non-GF(7) entries")
    for idx, v in enumerate(z):
        iv = require_strict_int(v, f"witness.z[{idx}]")
        if iv < 0 or iv > 6:
            raise ValueError("Witness vector contains non-GF(7) entries")
    wt = sum(1 for j in range(n) if x[j] != 0 or z[j] != 0)
    if wt != expected_d or w_decl != expected_d:
        raise ValueError(f"Witness symplectic weight {wt} != expected d={expected_d}")
    for i, row in enumerate(H):
        ip = sum(row[j] * z[j] - row[n + j] * x[j] for j in range(n)) % 7
        if ip != 0:
            raise ValueError(f"Witness fails to commute with stabilizer row {i} (ip={ip})")
    if is_in_f7_rowspace(rref, piv_cols, x + z):
        raise ValueError("Witness lies inside stabilizer group S (trivial logical)")


def exact_quantum_macwilliams(A: list[int], n: int, Q: int = 49) -> list[int]:
    """Exact arbitrary-precision integer MacWilliams transform over Q=49."""
    total = sum(A)
    B: list[int] = []
    for j in range(n + 1):
        s = 0
        for w, aw in enumerate(A):
            if aw == 0:
                continue
            kj = 0
            t_lo = max(0, j - (n - w))
            t_hi = min(j, w)
            for t in range(t_lo, t_hi + 1):
                term = math.comb(w, t) * math.comb(n - w, j - t) * ((Q - 1) ** (j - t))
                kj = kj - term if (t & 1) else kj + term
            s += aw * kj
        if s % total != 0:
            raise ValueError(f"MacWilliams integrality failure at j={j}: {s} % {total} != 0")
        bj = s // total
        if bj < A[j]:
            raise ValueError(f"MacWilliams monotonicity failure at j={j}: B_j={bj} < A_j={A[j]}")
        B.append(bj)
    return B


def certify_code_entry(
    entry: dict[str, Any],
    mac_bin: Path,
    mitm_bin: Path,
    threads: int = 3,
    cross_check_f7: bool = False,
) -> dict[str, Any]:
    n = require_strict_int(entry.get("n"), f"{entry.get('id')}.n")
    k = require_strict_int(entry.get("k"), f"{entry.get('id')}.k")
    s = n - k
    expected_d = require_strict_int(entry.get("d"), f"{entry.get('id')}.d")
    if n < 1 or k < 0 or k > n or s < 1 or expected_d < 1 or expected_d > n:
        raise ValueError(f"{entry.get('id')}: invalid code parameters (n={n}, k={k}, d={expected_d})")
    is_f49 = "G_f49" in entry and entry["G_f49"] is not None

    if is_f49:
        if s % 2 != 0:
            raise ValueError(f"GF(49)-linear code {entry['id']} has odd n-k={s}")
        r = s // 2
        G_f49 = parse_f49_matrix(entry["G_f49"], n)
        if len(G_f49) != r:
            raise ValueError(f"{entry['id']}: len(G_f49)={len(G_f49)} != r={r}")
        verify_f49_hermitian_and_rank(G_f49, n)
        H_f7 = f49_to_f7_symplectic(G_f49)
    else:
        G_f49 = None
        H_f7 = parse_f7_matrix(entry["H_f7"], n)
        if len(H_f7) != s:
            raise ValueError(f"{entry['id']}: len(H_f7)={len(H_f7)} != s={s}")

    rref, piv_cols = verify_f7_symplectic_and_rank(H_f7, n)

    # Engine 1: Exact bit-sliced weight enumerator + exact integer MacWilliams
    t0 = time.perf_counter()
    if is_f49:
        inp_mac = "\n".join(" ".join(str(v) for v in row) for row in G_f49) + "\n"
        cmd_mac = [str(mac_bin), "f49", str(n), str(s // 2), str(threads)]
    else:
        inp_mac = "\n".join(" ".join(str(v) for v in row) for row in H_f7) + "\n"
        cmd_mac = [str(mac_bin), "f7", str(n), str(s), str(threads)]
    res_mac = subprocess.run(cmd_mac, input=inp_mac, text=True, capture_output=True, check=True)
    dt_mac = time.perf_counter() - t0
    mac_out = json.loads(res_mac.stdout)
    expected_mode = "f49" if is_f49 else "f7"
    expected_nrows = s // 2 if is_f49 else s
    if (
        not isinstance(mac_out, dict)
        or mac_out.get("mode") != expected_mode
        or require_strict_int(mac_out.get("n"), "mac_out.n") != n
        or require_strict_int(mac_out.get("nrows"), "mac_out.nrows") != expected_nrows
        or require_strict_int(mac_out.get("total"), "mac_out.total") != 7**s
    ):
        raise ValueError(f"{entry['id']}: Engine 1 metadata mismatch: {mac_out}")
    A_raw = mac_out.get("A")
    if not isinstance(A_raw, list) or len(A_raw) != n + 1:
        raise ValueError(f"{entry['id']}: Engine 1 A histogram length invalid")
    A = [require_strict_int(x, f"mac_out.A[{idx}]") for idx, x in enumerate(A_raw)]
    if any(x < 0 for x in A):
        raise ValueError(f"{entry['id']}: Engine 1 A contains negative count")
    if sum(A) != 7**s:
        raise ValueError(f"{entry['id']}: sum(A)={sum(A)} != 7^{s}")

    if cross_check_f7 and is_f49 and s <= 12:
        inp_f7_mac = "\n".join(" ".join(str(v) for v in row) for row in H_f7) + "\n"
        res_f7_mac = subprocess.run(
            [str(mac_bin), "f7", str(n), str(s), str(threads)],
            input=inp_f7_mac,
            text=True,
            capture_output=True,
            check=True,
        )
        f7_out = json.loads(res_f7_mac.stdout)
        if (
            not isinstance(f7_out, dict)
            or f7_out.get("mode") != "f7"
            or require_strict_int(f7_out.get("n"), "f7_out.n") != n
            or require_strict_int(f7_out.get("nrows"), "f7_out.nrows") != s
            or require_strict_int(f7_out.get("total"), "f7_out.total") != 7**s
        ):
            raise ValueError(f"{entry['id']}: f7 cross-check metadata mismatch: {f7_out}")
        A_f7_raw = f7_out.get("A")
        if not isinstance(A_f7_raw, list) or len(A_f7_raw) != n + 1:
            raise ValueError(f"{entry['id']}: f7 cross-check A length invalid")
        A_f7 = [require_strict_int(x, f"f7_out.A[{idx}]") for idx, x in enumerate(A_f7_raw)]
        if any(x < 0 for x in A_f7):
            raise ValueError(f"{entry['id']}: f7 cross-check A contains negative count")
        if A_f7 != A:
            raise ValueError(f"{entry['id']}: f49 vs f7 MacWilliams A_w mismatch!")

    B = exact_quantum_macwilliams(A, n, Q=49)
    if sum(B) != 7 ** (2 * n - s):
        raise ValueError(f"{entry['id']}: sum(B)={sum(B)} != 7^{2 * n - s}")
    if B[0] != 1 or A[0] != 1:
        raise ValueError(f"{entry['id']}: A_0/B_0 != 1")

    d_engine1 = next(w for w in range(1, n + 1) if B[w] > A[w])
    if d_engine1 != expected_d:
        raise ValueError(f"{entry['id']}: Engine 1 d={d_engine1} != expected d={expected_d}")
    pure = all(A[w] == 0 for w in range(1, d_engine1))

    # Engine 2: Independent Exact Midpoint-Pivot Syndrome MITM (exhaustive 1..d-1 + witness at d)
    t1 = time.perf_counter()
    inp_mitm = "\n".join(" ".join(str(v) for v in row) for row in H_f7) + "\n"
    res_mitm = subprocess.run(
        [str(mitm_bin), str(n), str(s), str(expected_d), "1"],
        input=inp_mitm,
        text=True,
        capture_output=True,
        check=True,
    )
    dt_mitm = time.perf_counter() - t1
    mitm_out = json.loads(res_mitm.stdout)
    if (
        not isinstance(mitm_out, dict)
        or require_strict_int(mitm_out.get("n"), "mitm_out.n") != n
        or require_strict_int(mitm_out.get("s"), "mitm_out.s") != s
        or require_strict_int(mitm_out.get("k"), "mitm_out.k") != k
        or require_strict_int(mitm_out.get("max_w"), "mitm_out.max_w") != expected_d
        or require_strict_int(mitm_out.get("checked_up_to"), "mitm_out.checked_up_to") != expected_d
        or require_strict_int(mitm_out.get("exhaustive_up_to"), "mitm_out.exhaustive_up_to") != expected_d - 1
        or mitm_out.get("final_weight_partial") is not True
        or require_strict_int(mitm_out.get("stop_on_first"), "mitm_out.stop_on_first") != 1
    ):
        raise ValueError(f"{entry['id']}: Engine 2 metadata/coverage mismatch: {mitm_out}")
    stab_counts_raw = mitm_out.get("stab_counts")
    log_counts_raw = mitm_out.get("logical_counts")
    if (
        not isinstance(stab_counts_raw, list)
        or not isinstance(log_counts_raw, list)
        or len(stab_counts_raw) != expected_d
        or len(log_counts_raw) != expected_d
    ):
        raise ValueError(f"{entry['id']}: Engine 2 count array lengths mismatch")
    stab_counts = [require_strict_int(x, f"mitm.stab_counts[{i}]") for i, x in enumerate(stab_counts_raw)]
    log_counts = [require_strict_int(x, f"mitm.logical_counts[{i}]") for i, x in enumerate(log_counts_raw)]
    if any(x < 0 for x in stab_counts) or any(x < 0 for x in log_counts):
        raise ValueError(f"{entry['id']}: Engine 2 reported negative counts")

    if log_counts[: expected_d - 1] != [0] * (expected_d - 1):
        raise ValueError(f"{entry['id']}: Engine 2 found logical of weight < {expected_d}: {mitm_out}")
    if stab_counts[: expected_d - 1] != A[1:expected_d]:
        raise ValueError(
            f"{entry['id']}: Engine 2 stab counts {stab_counts[:expected_d - 1]} "
            f"!= Engine 1 A[1..d-1] {A[1:expected_d]}"
        )
    if log_counts[expected_d - 1] <= 0:
        raise ValueError(f"{entry['id']}: Engine 2 reported zero logicals at weight {expected_d}")
    witness = mitm_out["witness"]
    if witness is None:
        raise ValueError(f"{entry['id']}: Engine 2 did not find weight-{expected_d} logical witness")
    verify_logical_witness(H_f7, rref, piv_cols, n, witness, expected_d)

    if "witness" in entry and entry["witness"] is not None:
        verify_logical_witness(H_f7, rref, piv_cols, n, entry["witness"], expected_d)

    gen_payload = json.dumps(entry.get("G_f49") if is_f49 else entry.get("H_f7"), separators=(",", ":")).encode("utf-8")
    return {
        "id": entry["id"],
        "role": entry["role"],
        "n": n,
        "k": k,
        "s": s,
        "d": d_engine1,
        "f49_linear": is_f49,
        "pure": pure,
        "generator_sha256": hashlib.sha256(gen_payload).hexdigest(),
        "engine1_mode": "f49" if is_f49 else "f7",
        "engine1_total_stabilizers": sum(A),
        "engine1_A_below_d": A[1:d_engine1],
        "engine1_B_below_d": B[1:d_engine1],
        "engine1_A_d": A[d_engine1],
        "engine1_B_d": B[d_engine1],
        "engine1_logicals_at_d": B[d_engine1] - A[d_engine1],
        "engine1_A_full": A,
        "engine1_seconds": round(dt_mac, 4),
        "engine2_stab_counts_below_d": mitm_out["stab_counts"][: d_engine1 - 1],
        "engine2_logical_counts_below_d": mitm_out["logical_counts"][: d_engine1 - 1],
        "engine2_witness": witness,
        "engine2_seconds": round(dt_mitm, 4),
        "dual_engine_agreement": True,
    }


def run_tamper_controls(sample_entry: dict[str, Any], mac_bin: Path, mitm_bin: Path) -> dict[str, Any]:
    """Verify negative controls: non-commuting tamper rejected & dropped row detected."""
    n = int(sample_entry["n"])
    k = int(sample_entry["k"])
    s = n - k
    H = (
        f49_to_f7_symplectic(parse_f49_matrix(sample_entry["G_f49"], n))
        if "G_f49" in sample_entry and sample_entry["G_f49"] is not None
        else parse_f7_matrix(sample_entry["H_f7"], n)
    )

    # Control 1: Flip a single entry to break symplectic commutation mod 7
    H_bad = [row[:] for row in H]
    broke = False
    for col in range(2 * n):
        H_bad[0][col] = (H_bad[0][col] + 1) % 7
        try:
            verify_f7_symplectic_and_rank(H_bad, n)
            H_bad[0][col] = H[0][col]
        except ValueError:
            broke = True
            break
    if not broke:
        raise RuntimeError("Could not construct non-commuting tamper control")

    inp_bad = "\n".join(" ".join(str(v) for v in row) for row in H_bad) + "\n"
    res_bad = subprocess.run(
        [str(mitm_bin), str(n), str(s), "2", "1"],
        input=inp_bad,
        text=True,
        capture_output=True,
        check=False,
    )
    if res_bad.returncode == 0:
        raise RuntimeError("Engine 2 failed to reject non-commuting tampered stabilizer matrix!")

    # Control 2: Drop last stabilizer row -> Engine 1 must give 7^{s-1} total and Engine 2 agrees on d_drop
    H_drop = H[:-1]
    inp_drop = "\n".join(" ".join(str(v) for v in row) for row in H_drop) + "\n"
    res_drop_mac = subprocess.run(
        [str(mac_bin), "f7", str(n), str(s - 1), "2"],
        input=inp_drop,
        text=True,
        capture_output=True,
        check=True,
    )
    A_drop = [int(x) for x in json.loads(res_drop_mac.stdout)["A"]]
    B_drop = exact_quantum_macwilliams(A_drop, n, Q=49)
    d_drop = next(w for w in range(1, n + 1) if B_drop[w] > A_drop[w])
    res_drop_mitm = subprocess.run(
        [str(mitm_bin), str(n), str(s - 1), str(d_drop), "1"],
        input=inp_drop,
        text=True,
        capture_output=True,
        check=True,
    )
    mitm_drop = json.loads(res_drop_mitm.stdout)
    if mitm_drop["witness"] is None or mitm_drop["witness"]["weight"] != d_drop:
        raise RuntimeError("Tamper control 2: Engine 1 and Engine 2 disagreed on dropped-row code")

    return {
        "tamper_noncommuting_rejected_python": True,
        "tamper_noncommuting_rejected_engine2": True,
        "tamper_dropped_row_total": sum(A_drop),
        "tamper_dropped_row_d": d_drop,
        "tamper_dropped_row_dual_engine_match": True,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Dual-engine exact certifier for septenary codetables records.")
    parser.add_argument("--records", type=Path, default=DATA_DIR / "records.json")
    parser.add_argument("--pin", type=Path, default=DATA_DIR / "codetables_q7_pin.json")
    parser.add_argument("--prior-art", type=Path, default=DATA_DIR / "prior_art_pin.json")
    parser.add_argument("--out", type=Path, default=DATA_DIR / "certificates.json")
    parser.add_argument("--threads", type=int, default=3)
    parser.add_argument("--ids", nargs="*", help="Optional subset of record IDs to certify")
    parser.add_argument("--cross-check-f7", action="store_true")
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument("--write", action="store_true", help="Write deterministic certificates.json")
    mode_group.add_argument("--check", action="store_true", help="Verify against committed certificates.json")
    args = parser.parse_args(argv)

    records_doc = json.loads(args.records.read_text(encoding="utf-8"))
    pin_doc = json.loads(args.pin.read_text(encoding="utf-8"))
    prior_doc = json.loads(args.prior_art.read_text(encoding="utf-8"))
    _, excluded = validate_q7_pins_and_prior_art(pin_doc, prior_doc, records_doc)

    entries = records_doc["codes"]
    if args.ids:
        want = set(args.ids)
        entries = [e for e in entries if e["id"] in want]
        if not entries:
            raise SystemExit(f"No matching IDs in {args.records}")

    with tempfile.TemporaryDirectory(prefix="q7_cert_") as td:
        mac_bin, mitm_bin = compile_engines(Path(td))
        certs = []
        for entry in entries:
            cert = certify_code_entry(
                entry,
                mac_bin,
                mitm_bin,
                threads=args.threads,
                cross_check_f7=args.cross_check_f7,
            )
            key = f"{cert['n']},{cert['k']}"
            cell = pin_doc["cells"][key]
            cert["codetables_before"] = [cell["d_lower"], cell["d_upper"]]
            cert["codetables_gain"] = cert["d"] - cell["d_lower"]
            cert["exact_optimal_closure"] = cert["d"] == cell["d_upper"]
            if entry["role"] == "baseline":
                if cert["d"] != cell["d_lower"]:
                    raise ValueError(f"Baseline {cert['id']} d={cert['d']} != codetables d_lower={cell['d_lower']}")
            elif entry["role"] == "record":
                if cert["d"] <= cell["d_lower"]:
                    raise ValueError(f"Record {cert['id']} d={cert['d']} does not beat d_lower={cell['d_lower']}")
                if cert["d"] > cell["d_upper"]:
                    raise ValueError(f"Record {cert['id']} d={cert['d']} exceeds d_upper={cell['d_upper']}!")
                if key in excluded and cert["d"] <= excluded[key]["prior_art_closed_d_lower"]:
                    raise ValueError(
                        f"Record {cert['id']} d={cert['d']} collides with recomputed prior-art closure "
                        f"d={excluded[key]['prior_art_closed_d_lower']}"
                    )
            certs.append(cert)
            opt_tag = " [OPTIMAL]" if cert["exact_optimal_closure"] and entry["role"] == "record" else ""
            print(
                f"CERTIFIED {cert['id']:26s} [[{cert['n']:2d},{cert['k']:2d},{cert['d']:2d}]]_7 "
                f"(was [{cell['d_lower']},{cell['d_upper']}], +{cert['codetables_gain']}){opt_tag} "
                f"pure={cert['pure']} B_d-A_d={cert['engine1_logicals_at_d']} "
                f"t1={cert['engine1_seconds']:.2f}s t2={cert['engine2_seconds']:.2f}s",
                flush=True,
            )

        tamper = run_tamper_controls(entries[0], mac_bin, mitm_bin)

    deterministic_certs = [
        {k: v for k, v in c.items() if k not in ("engine1_seconds", "engine2_seconds")}
        for c in certs
    ]

    payload = {
        "schema_version": 1,
        "codetables_pin_sha256": pin_doc["table_html_sha256"],
        "codetables_last_change": pin_doc["table_last_change"],
        "prior_art_pin_sha256": hashlib.sha256(args.prior_art.read_bytes()).hexdigest(),
        "macwilliams_c_sha256": hashlib.sha256(MACWILLIAMS_SRC.read_bytes()).hexdigest(),
        "mitm_c_sha256": hashlib.sha256(MITM_SRC.read_bytes()).hexdigest(),
        "tamper_controls": tamper,
        "certificates": deterministic_certs,
    }
    rendered = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    rendered_bytes = rendered.encode("utf-8")

    if args.write:
        args.out.write_bytes(rendered_bytes)
        print(f"Wrote {args.out}")
    elif args.check:
        committed_bytes = args.out.read_bytes()
        if committed_bytes != rendered_bytes:
            print(f"ERROR: {args.out} does not match freshly computed certificates byte-for-byte!", file=sys.stderr)
            return 1
        print(f"CHECK PASSED: {args.out} matches fresh dual-engine certification byte-for-byte.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
