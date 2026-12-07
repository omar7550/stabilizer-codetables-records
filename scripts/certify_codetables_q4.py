#!/usr/bin/env python3
"""Dual-engine exact certifier for ququart (q=4, GF(16)/GF(4)/GF(2)-symplectic) stabilizer codes.

Engine 1: Strict UBSan C11 bit-sliced exact stabilizer weight enumerator
          (scripts/codetables_q4_macwilliams.c) + exact arbitrary-precision
          Python integer quantum MacWilliams / Krawtchouk transform over Q=16.
Engine 2: Completely independent strict UBSan C11 exact Midpoint-Pivot
          Syndrome Meet-in-the-Middle verifier (scripts/codetables_q4_mitm.c)
          directly on the GF(2)-symplectic parity-check matrix H J, proving
          zero nontrivial logicals of ququart weight < d, exact stab_counts
          agreement with A[1..d-1], and outputting an explicit weight-d
          nontrivial logical witness L in S^{perp_s} \\ S.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import math
import re
import subprocess
import sys
import tempfile
import time
from collections import deque
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data" / "codetables_q4"
MACWILLIAMS_SRC = REPO_ROOT / "scripts" / "codetables_q4_macwilliams.c"
MITM_SRC = REPO_ROOT / "scripts" / "codetables_q4_mitm.c"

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

# GF(16) = GF(2)[a] / (a^4 + a + 1), integer encoding u = u0 + 2*u1 + 4*u2 + 8*u3 in 0..15.
# Subfield GF(4) = {0, 1, w=a^5=6, w^2=a^10=7} with w^2 + w + 1 = 0.
F4_ELEMS = (0, 1, 6, 7)

SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
COMMIT_SHA_RE = re.compile(r"\A[0-9a-f]{40}\Z")
DMY_DATE_RE = re.compile(r"\A[0-9]{2}\.[0-9]{2}\.[0-9]{4}\Z")
ISO_DATE_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")
VALID_GF4_TOKENS = frozenset({"0", "1", "a", "a^2"})
EXPECTED_GRID_KEYS = frozenset(f"{n},{k}" for n in range(1, 51) for k in range(n + 1))


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON object key: {k!r}")
        out[k] = v
    return out


def load_json_strict(path: Path) -> Any:
    return json.loads(path.read_bytes().decode("utf-8"), object_pairs_hook=_no_duplicate_keys)


def _validate_sha256(val: Any, label: str) -> str:
    if not isinstance(val, str) or SHA256_RE.fullmatch(val) is None:
        raise ValueError(f"Invalid SHA-256 digest for {label}: {val!r}")
    return val


def _validate_commit_sha(val: Any, label: str) -> str:
    if not isinstance(val, str) or COMMIT_SHA_RE.fullmatch(val) is None:
        raise ValueError(f"Invalid commit SHA for {label}: {val!r}")
    return val


def _validate_date(val: Any, pat: re.Pattern[str], fmt: str, label: str) -> str:
    if not isinstance(val, str) or pat.fullmatch(val) is None:
        raise ValueError(f"Invalid date format for {label}: {val!r}")
    try:
        datetime.datetime.strptime(val, fmt)
    except ValueError as exc:
        raise ValueError(f"Invalid calendar date for {label}: {val!r}") from exc
    return val


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def compute_prior_art_closure(
    sources: list[dict[str, Any]],
    pin_cells: dict[str, dict[str, Any]],
) -> dict[str, dict[str, int]]:
    seeds: set[tuple[int, int, int]] = set()
    for src in sources:
        for triple in src["all_triples_q4"]:
            seeds.add((int(triple[0]), int(triple[1]), int(triple[2])))
    if not seeds:
        return {}
    max_n = 50 + max(d for _, _, d in seeds) - 1
    seen = set(seeds)
    todo: deque[tuple[int, int, int]] = deque(seeds)
    while todo:
        n, k, d = todo.popleft()
        for nn, kk, dd in ((n + 1, k, d), (n, k - 1, d), (n - 1, k + 1, d - 1)):
            if 1 <= nn <= max_n and 0 <= kk <= nn and 1 <= dd <= nn:
                nxt = (nn, kk, dd)
                if nxt not in seen:
                    seen.add(nxt)
                    todo.append(nxt)
    best: dict[str, int] = {}
    for n, k, d in seen:
        if 1 <= n <= 50 and 0 <= k <= n:
            key = f"{n},{k}"
            if d > best.get(key, 0):
                best[key] = d
    excluded: dict[str, dict[str, int]] = {}
    for key in sorted(best):
        cell = pin_cells[key]
        if best[key] > cell["d_lower"]:
            n_s, k_s = key.split(",")
            excluded[key] = {
                "n": int(n_s),
                "k": int(k_s),
                "codetables_d_lower": int(cell["d_lower"]),
                "prior_art_closed_d_lower": int(best[key]),
            }
    return excluded


def validate_pin_prior_and_records(
    pin_doc: Any,
    prior_doc: Any,
    records_doc: Any,
) -> dict[str, dict[str, int]]:
    if not isinstance(pin_doc, dict):
        raise ValueError("codetables pin must be a JSON object")
    if pin_doc.get("alphabet_size") != 4 or pin_doc.get("q_code") != 16:
        raise ValueError("codetables pin must have alphabet_size=4 and q_code=16")
    if pin_doc.get("n_min") != 1 or pin_doc.get("n_max") != 50:
        raise ValueError("codetables pin must cover n_min=1..n_max=50")
    table_sha = _validate_sha256(pin_doc.get("table_html_sha256"), "pin.table_html_sha256")
    _validate_sha256(pin_doc.get("baseline_10_2_html_sha256"), "pin.baseline_10_2_html_sha256")
    _validate_date(pin_doc.get("table_last_change"), DMY_DATE_RE, "%d.%m.%Y", "pin.table_last_change")
    _validate_date(pin_doc.get("baseline_10_2_last_change"), DMY_DATE_RE, "%d.%m.%Y", "pin.baseline_10_2_last_change")
    _validate_date(pin_doc.get("baseline_10_2_last_modified"), ISO_DATE_RE, "%Y-%m-%d", "pin.baseline_10_2_last_modified")

    cells = pin_doc.get("cells")
    if not isinstance(cells, dict) or pin_doc.get("cell_count") != len(cells) or set(cells) != EXPECTED_GRID_KEYS:
        raise ValueError("codetables pin must contain exact 1,325-cell grid for 1<=n<=50, 0<=k<=n")
    for key, cell in cells.items():
        if not isinstance(cell, dict):
            raise ValueError(f"Malformed cell object at {key}")
        n_s, k_s = key.split(",")
        n_i, k_i = int(n_s), int(k_s)
        d_lo, d_hi = cell.get("d_lower"), cell.get("d_upper")
        if cell.get("n") != n_i or cell.get("k") != k_i:
            raise ValueError(f"Cell coordinate mismatch at {key}")
        if not (_is_strict_int(d_lo) and _is_strict_int(d_hi) and 1 <= d_lo <= d_hi <= n_i):
            raise ValueError(f"Invalid bounds [{d_lo}, {d_hi}] at cell {key}")
        expected_raw = str(d_lo) if d_lo == d_hi else f"{d_lo}-{d_hi}"
        if cell.get("raw") != expected_raw:
            raise ValueError(f"Non-canonical raw bound {cell.get('raw')!r} at cell {key}")

    stored_rows = pin_doc.get("baseline_10_2_stored_rows")
    if not isinstance(stored_rows, list) or len(stored_rows) != 16:
        raise ValueError("pin.baseline_10_2_stored_rows must contain exactly 16 rows")
    expected_base_h = codetables_gf4_rows_to_f2(stored_rows, 10)
    expected_base_h_str = ["".join(str(b) for b in row) for row in expected_base_h]

    if not isinstance(prior_doc, dict):
        raise ValueError("prior_art_pin must be a JSON object")
    if prior_doc.get("alphabet_size") != 4:
        raise ValueError("prior_art_pin.alphabet_size must be 4")
    prior_pin_sha = _validate_sha256(prior_doc.get("codetables_pin_sha256"), "prior_art.codetables_pin_sha256")
    if prior_pin_sha != table_sha:
        raise ValueError(f"prior_art codetables_pin_sha256 {prior_pin_sha} != pin table_html_sha256 {table_sha}")
    _validate_date(prior_doc.get("pin_date"), ISO_DATE_RE, "%Y-%m-%d", "prior_art.pin_date")
    sources = prior_doc.get("sources")
    if not isinstance(sources, list) or len(sources) == 0:
        raise ValueError("prior_art.sources must be a non-empty list")
    seen_src_ids: set[str] = set()
    for src in sources:
        if not isinstance(src, dict):
            raise ValueError("Each prior-art source must be an object")
        sid = src.get("id")
        if not isinstance(sid, str) or not sid or sid in seen_src_ids:
            raise ValueError(f"Missing or duplicate prior-art source id: {sid!r}")
        seen_src_ids.add(sid)
        for req_str in ("venue", "reference"):
            if not isinstance(src.get(req_str), str) or not src[req_str].strip():
                raise ValueError(f"Source {sid} missing non-empty {req_str}")
        _validate_date(src.get("date"), ISO_DATE_RE, "%Y-%m-%d", f"source[{sid}].date")
        for key_name, val in src.items():
            if key_name == "commit_sha":
                _validate_commit_sha(val, f"source[{sid}].commit_sha")
            elif key_name.endswith("_sha256"):
                _validate_sha256(val, f"source[{sid}].{key_name}")
        for list_name in ("direct_triples_q4", "all_triples_q4"):
            triples = src.get(list_name)
            if not isinstance(triples, list):
                raise ValueError(f"Source {sid} missing list {list_name}")
            for t in triples:
                if (
                    not isinstance(t, list)
                    or len(t) != 3
                    or not all(_is_strict_int(x) for x in t)
                    or not (t[0] >= 1 and 0 <= t[1] <= t[0] and 1 <= t[2] <= t[0])
                ):
                    raise ValueError(f"Invalid triple {t!r} in source {sid}.{list_name}")
        direct_set = {tuple(t) for t in src["direct_triples_q4"]}
        all_set = {tuple(t) for t in src["all_triples_q4"]}
        if not direct_set.issubset(all_set):
            raise ValueError(f"Source {sid} has direct_triples_q4 not contained in all_triples_q4")
        if "derived_triples_q4" in src:
            derived = src["derived_triples_q4"]
            if not isinstance(derived, list):
                raise ValueError(f"Source {sid}.derived_triples_q4 must be a list")
            for t in derived:
                if (
                    not isinstance(t, list)
                    or len(t) != 3
                    or not all(_is_strict_int(x) for x in t)
                    or tuple(t) not in all_set
                ):
                    raise ValueError(f"Invalid derived triple {t!r} in source {sid}")

    recomputed_excluded = compute_prior_art_closure(sources, cells)
    pinned_excluded = prior_doc.get("excluded_cells_above_codetables")
    pinned_count = prior_doc.get("excluded_cells_above_codetables_count")
    if not isinstance(pinned_excluded, dict) or not _is_strict_int(pinned_count):
        raise ValueError("prior_art excluded_cells_above_codetables / count malformed")
    if pinned_count != len(recomputed_excluded) or pinned_excluded != recomputed_excluded:
        raise ValueError(
            f"prior_art excluded_cells_above_codetables mismatch "
            f"(pinned={len(pinned_excluded)} / declared={pinned_count} vs recomputed={len(recomputed_excluded)})"
        )

    if not isinstance(records_doc, dict) or not isinstance(records_doc.get("codes"), list) or not records_doc["codes"]:
        raise ValueError("records.json must contain a non-empty 'codes' list")
    seen_ids: set[str] = set()
    seen_record_nk: set[tuple[int, int]] = set()
    found_base_10_2 = False
    for entry in records_doc["codes"]:
        if not isinstance(entry, dict):
            raise ValueError("Each entry in records.json must be an object")
        cid = entry.get("id")
        if not isinstance(cid, str) or not cid or cid in seen_ids:
            raise ValueError(f"Missing or duplicate record ID in records.json: {cid!r}")
        seen_ids.add(cid)
        role = entry.get("role")
        if role not in ("baseline", "record"):
            raise ValueError(f"Invalid role {role!r} for {cid}")
        n_v, k_v, d_v = entry.get("n"), entry.get("k"), entry.get("d")
        if not (_is_strict_int(n_v) and _is_strict_int(k_v) and _is_strict_int(d_v)):
            raise ValueError(f"Non-integer parameters for {cid}")
        if f"{n_v},{k_v}" not in cells:
            raise ValueError(f"Parameters ({n_v},{k_v}) for {cid} outside pinned grid")
        if role == "record":
            if (n_v, k_v) in seen_record_nk:
                raise ValueError(f"Duplicate record cell ({n_v},{k_v}) for {cid}")
            seen_record_nk.add((n_v, k_v))
        if cid == "baseline_10_2_4":
            if entry.get("H_f2") != expected_base_h_str:
                raise ValueError("baseline_10_2_4 H_f2 does not match pin.baseline_10_2_stored_rows")
            found_base_10_2 = True
    if not found_base_10_2:
        raise ValueError("records.json is missing baseline_10_2_4 bound to codetables_q4_pin.json")

    return recomputed_excluded


def _f16_mul_raw(u: int, v: int) -> int:
    res = 0
    for _ in range(4):
        if v & 1:
            res ^= u
        hi = u & 8
        u = (u << 1) & 15
        if hi:
            u ^= 3
        v >>= 1
    return res


F16_MUL = [[_f16_mul_raw(u, v) for v in range(16)] for u in range(16)]
F16_INV = [0] + [next(v for v in range(1, 16) if F16_MUL[u][v] == 1) for u in range(1, 16)]
F16_CONJ = [F16_MUL[F16_MUL[u][u]][F16_MUL[u][u]] for u in range(16)]  # u^4
F16_TR2 = [(u >> 3) & 1 for u in range(16)]  # Tr_{16/2}(u) = u + u^2 + u^4 + u^8

# Symplectic basis [e0=1, e1=3, f0=8, f1=5] of GF(16) over GF(2) for omega_2(u, v) = Tr_{16/2}(u * v^4)
SYMP_BASIS = (1, 3, 8, 5)


def _build_phi_table() -> list[tuple[int, int, int, int]]:
    tbl: dict[int, tuple[int, int, int, int]] = {}
    e0, e1, f0, f1 = SYMP_BASIS
    for bits in range(16):
        x0 = (bits >> 0) & 1
        x1 = (bits >> 1) & 1
        z0 = (bits >> 2) & 1
        z1 = (bits >> 3) & 1
        u = (x0 * e0) ^ (x1 * e1) ^ (z0 * f0) ^ (z1 * f1)
        tbl[u] = (x0, x1, z0, z1)
    return [tbl[u] for u in range(16)]


PHI_F16_TO_F2 = _build_phi_table()


def compile_engines(build_dir: Path) -> tuple[Path, Path]:
    mac_bin = build_dir / "codetables_q4_macwilliams"
    mitm_bin = build_dir / "codetables_q4_mitm"
    subprocess.run(
        ["gcc", *STRICT_CFLAGS, "-pthread", str(MACWILLIAMS_SRC), "-o", str(mac_bin)],
        check=True,
    )
    subprocess.run(
        ["gcc", *STRICT_CFLAGS, str(MITM_SRC), "-o", str(mitm_bin)],
        check=True,
    )
    return mac_bin, mitm_bin


def parse_f16_matrix(rows: list[str], n: int) -> list[list[int]]:
    mat: list[list[int]] = []
    for row in rows:
        if len(row) != n:
            raise ValueError(f"GF(16) hex row length {len(row)} != n={n}")
        vals = [int(ch, 16) for ch in row]
        mat.append(vals)
    return mat


def verify_f16_hermitian_and_rank(G: list[list[int]], n: int) -> int:
    r = len(G)
    for i in range(r):
        for j in range(i, r):
            acc = 0
            for c in range(n):
                acc ^= F16_MUL[G[i][c]][F16_CONJ[G[j][c]]]
            if acc != 0:
                raise ValueError(f"Not GF(16) Hermitian self-orthogonal at rows ({i}, {j}): inner={acc}")
    M = [row[:] for row in G]
    rank = 0
    for col in range(n):
        piv = next((rr for rr in range(rank, r) if M[rr][col] != 0), -1)
        if piv == -1:
            continue
        M[rank], M[piv] = M[piv], M[rank]
        iv = F16_INV[M[rank][col]]
        M[rank] = [F16_MUL[x][iv] for x in M[rank]]
        for rr in range(r):
            if rr != rank and M[rr][col] != 0:
                f = M[rr][col]
                M[rr] = [M[rr][c] ^ F16_MUL[f][M[rank][c]] for c in range(n)]
        rank += 1
    if rank != r:
        raise ValueError(f"GF(16) generator matrix rank-deficient: rank={rank} < r={r}")
    return rank


def f16_vec_to_f2_row(vec: list[int]) -> list[int]:
    x0: list[int] = []
    x1: list[int] = []
    z0: list[int] = []
    z1: list[int] = []
    for u in vec:
        a, b, c, d = PHI_F16_TO_F2[u]
        x0.append(a)
        x1.append(b)
        z0.append(c)
        z1.append(d)
    return x0 + x1 + z0 + z1


def f16_to_f2_symplectic(G: list[list[int]]) -> list[list[int]]:
    H: list[list[int]] = []
    for row in G:
        for sc in (1, 2, 4, 8):  # GF(2)-basis {1, a, a^2, a^3} of GF(16)
            scaled = [F16_MUL[u][sc] for u in row]
            H.append(f16_vec_to_f2_row(scaled))
    return H


def f4_to_f2_symplectic(G_f4: list[list[int]]) -> list[list[int]]:
    H: list[list[int]] = []
    for row in G_f4:
        for sc in (1, 6):  # GF(2)-basis {1, w} of GF(4) inside GF(16)
            scaled = [F16_MUL[u][sc] for u in row]
            H.append(f16_vec_to_f2_row(scaled))
    return H


def parse_f2_matrix(rows: list[str], n: int) -> list[list[int]]:
    mat: list[list[int]] = []
    for row in rows:
        if len(row) != 4 * n:
            raise ValueError(f"GF(2) symplectic row length {len(row)} != 4n={4 * n}")
        vals = [int(ch) for ch in row]
        if any(v not in (0, 1) for v in vals):
            raise ValueError("GF(2) entry out of range 0..1")
        mat.append(vals)
    return mat


def codetables_gf4_rows_to_f2(stored_rows: list[str], n: int) -> list[list[int]]:
    """Convert codetables.de GF(4) symplectic rows (X | Z) with Tr_{4/2}(x z' + z x') to GF(2)^{s2 x 4n}."""
    tok_map = {"0": (0, 0), "1": (1, 0), "a": (0, 1), "a^2": (1, 1)}
    H: list[list[int]] = []
    for line in stored_rows:
        if not isinstance(line, str) or line.count("|") != 1:
            raise ValueError(f"Malformed stored codetables row: {line!r}")
        lhs, rhs = line.split("|")
        l_toks = lhs.split()
        r_toks = rhs.split()
        if any(t not in tok_map for t in l_toks + r_toks):
            raise ValueError(f"Invalid GF(4) token in stored codetables row: {line!r}")
        xs = [tok_map[t] for t in l_toks]
        zs = [tok_map[t] for t in r_toks]
        if len(xs) != n or len(zs) != n:
            raise ValueError(f"Stored codetables row length mismatch (expected n={n})")
        x0 = [p[0] for p in xs]
        x1 = [p[1] for p in xs]
        z0 = [p[1] for p in zs]
        z1 = [p[0] ^ p[1] for p in zs]
        H.append(x0 + x1 + z0 + z1)
    return H


def rref_f2(mat: list[list[int]]) -> tuple[list[list[int]], list[int]]:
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
        for r in range(m):
            if r != row and M[r][col] != 0:
                M[r] = [M[r][c] ^ M[row][c] for c in range(cols)]
        piv_cols.append(col)
        row += 1
    return M[:row], piv_cols


def verify_f2_symplectic_and_rank(H: list[list[int]], n: int) -> tuple[list[list[int]], list[int]]:
    s2 = len(H)
    half = 2 * n
    for i in range(s2):
        for j in range(i, s2):
            acc = 0
            for c in range(half):
                acc ^= (H[i][c] & H[j][half + c]) ^ (H[i][half + c] & H[j][c])
            if acc != 0:
                raise ValueError(f"Stabilizer rows ({i}, {j}) fail GF(2) symplectic commutation")
    rref, piv_cols = rref_f2(H)
    if len(rref) != s2:
        raise ValueError(f"GF(2) stabilizer matrix rank-deficient: rank={len(rref)} < s2={s2}")
    return rref, piv_cols


def is_in_f2_rowspace(rref: list[list[int]], piv_cols: list[int], vec: list[int]) -> bool:
    v = vec[:]
    cols = len(v)
    for row, pc in zip(rref, piv_cols):
        if v[pc] != 0:
            v = [v[j] ^ row[j] for j in range(cols)]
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
        raise ValueError("Witness must be a JSON object")
    for key in ("x0", "x1", "z0", "z1", "weight"):
        if key not in witness:
            raise ValueError(f"Witness missing required field {key!r}")
    x0 = witness["x0"]
    x1 = witness["x1"]
    z0 = witness["z0"]
    z1 = witness["z1"]
    if not all(isinstance(arr, list) and len(arr) == n for arr in (x0, x1, z0, z1)):
        raise ValueError("Witness vector length mismatch")
    if any((not _is_strict_int(v)) or v not in (0, 1) for v in x0 + x1 + z0 + z1):
        raise ValueError("Witness vector contains non-GF(2) entries")
    wt = sum(1 for j in range(n) if (x0[j] | x1[j] | z0[j] | z1[j]) != 0)
    if (not _is_strict_int(witness["weight"])) or wt != expected_d or witness["weight"] != expected_d:
        raise ValueError(f"Witness ququart weight {wt} != expected d={expected_d}")
    vec = x0 + x1 + z0 + z1
    half = 2 * n
    for i, row in enumerate(H):
        acc = 0
        for c in range(half):
            acc ^= (row[c] & vec[half + c]) ^ (row[half + c] & vec[c])
        if acc != 0:
            raise ValueError(f"Witness fails to commute with stabilizer row {i}")
    if is_in_f2_rowspace(rref, piv_cols, vec):
        raise ValueError("Witness lies inside stabilizer group S (trivial logical)")


def exact_quantum_macwilliams(A: list[int], n: int, Q: int = 16) -> list[int]:
    """Exact arbitrary-precision integer MacWilliams transform over Q=16."""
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


def extract_entry_matrices(entry: dict[str, Any]) -> tuple[str, list[list[int]] | None, list[list[int]]]:
    n = int(entry["n"])
    k = int(entry["k"])
    s4 = n - k
    s2 = 2 * s4
    if entry.get("G_f16") is not None:
        if s4 % 2 != 0:
            raise ValueError(f"GF(16)-linear code {entry['id']} has odd n-k={s4}")
        r = s4 // 2
        G_f16 = parse_f16_matrix(entry["G_f16"], n)
        if len(G_f16) != r:
            raise ValueError(f"{entry['id']}: len(G_f16)={len(G_f16)} != r={r}")
        verify_f16_hermitian_and_rank(G_f16, n)
        return "f16", G_f16, f16_to_f2_symplectic(G_f16)
    if entry.get("G_f4") is not None:
        G_f4 = parse_f16_matrix(entry["G_f4"], n)
        if len(G_f4) != s4:
            raise ValueError(f"{entry['id']}: len(G_f4)={len(G_f4)} != s4={s4}")
        return "f4", G_f4, f4_to_f2_symplectic(G_f4)
    if entry.get("H_f2") is not None:
        H_f2 = parse_f2_matrix(entry["H_f2"], n)
        if len(H_f2) != s2:
            raise ValueError(f"{entry['id']}: len(H_f2)={len(H_f2)} != s2={s2}")
        return "f2", None, H_f2
    raise ValueError(f"{entry['id']}: missing G_f16, G_f4, or H_f2")


def certify_code_entry(
    entry: dict[str, Any],
    mac_bin: Path,
    mitm_bin: Path,
    threads: int = 3,
    cross_check_f4_f2: bool = False,
) -> dict[str, Any]:
    n = int(entry["n"])
    k = int(entry["k"])
    s4 = n - k
    s2 = 2 * s4
    expected_d = int(entry["d"])

    mode, G_src, H_f2 = extract_entry_matrices(entry)
    rref, piv_cols = verify_f2_symplectic_and_rank(H_f2, n)

    # Engine 1: Exact bit-sliced weight enumerator + exact integer MacWilliams over Q=16
    t0 = time.perf_counter()
    if mode == "f16":
        if G_src is None:
            raise RuntimeError(f"{entry['id']}: internal error: G_src is None in f16 mode")
        inp_mac = "\n".join(" ".join(str(v) for v in row) for row in G_src) + "\n"
        cmd_mac = [str(mac_bin), "f16", str(n), str(s4 // 2), str(threads)]
    elif mode == "f4":
        if G_src is None:
            raise RuntimeError(f"{entry['id']}: internal error: G_src is None in f4 mode")
        inp_mac = "\n".join(" ".join(str(v) for v in row) for row in G_src) + "\n"
        cmd_mac = [str(mac_bin), "f4", str(n), str(s4), str(threads)]
    else:
        inp_mac = "\n".join(" ".join(str(v) for v in row) for row in H_f2) + "\n"
        cmd_mac = [str(mac_bin), "f2", str(n), str(s2), str(threads)]
    res_mac = subprocess.run(cmd_mac, input=inp_mac, text=True, capture_output=True, check=True)
    dt_mac = time.perf_counter() - t0
    mac_out = json.loads(res_mac.stdout)
    A = [int(x) for x in mac_out["A"]]
    if sum(A) != 4**s4:
        raise ValueError(f"{entry['id']}: sum(A)={sum(A)} != 4^{s4}")

    if cross_check_f4_f2 and mode == "f16" and s2 <= 24:
        # Cross-check f16 vs f4 AND f2 mode exact A_w agreement
        if G_src is None:
            raise RuntimeError(f"{entry['id']}: internal error: G_src is None for f4/f2 cross-check")
        G_f4_rows: list[list[int]] = []
        for row in G_src:
            G_f4_rows.append(row[:])
            G_f4_rows.append([F16_MUL[u][2] for u in row])  # {1, a} is GF(4)-basis of GF(16)
        inp_f4 = "\n".join(" ".join(str(v) for v in row) for row in G_f4_rows) + "\n"
        res_f4 = subprocess.run(
            [str(mac_bin), "f4", str(n), str(s4), str(threads)],
            input=inp_f4,
            text=True,
            capture_output=True,
            check=True,
        )
        A_f4 = [int(x) for x in json.loads(res_f4.stdout)["A"]]
        if A_f4 != A:
            raise ValueError(f"{entry['id']}: f16 vs f4 MacWilliams A_w mismatch!")

        inp_f2 = "\n".join(" ".join(str(v) for v in row) for row in H_f2) + "\n"
        res_f2 = subprocess.run(
            [str(mac_bin), "f2", str(n), str(s2), str(threads)],
            input=inp_f2,
            text=True,
            capture_output=True,
            check=True,
        )
        A_f2 = [int(x) for x in json.loads(res_f2.stdout)["A"]]
        if A_f2 != A:
            raise ValueError(f"{entry['id']}: f16 vs f2 MacWilliams A_w mismatch!")

    B = exact_quantum_macwilliams(A, n, Q=16)
    if sum(B) != 4 ** (2 * n - s4):
        raise ValueError(f"{entry['id']}: sum(B)={sum(B)} != 4^{2*n-s4}")
    if B[0] != 1 or A[0] != 1:
        raise ValueError(f"{entry['id']}: A_0/B_0 != 1")

    d_engine1 = next(w for w in range(1, n + 1) if B[w] > A[w])
    if d_engine1 != expected_d:
        raise ValueError(f"{entry['id']}: Engine 1 d={d_engine1} != expected d={expected_d}")
    pure = all(A[w] == 0 for w in range(1, d_engine1))

    # Engine 2: Independent Exact Midpoint-Pivot Syndrome MITM (exhaustive 1..d-1 + witness at d)
    t1 = time.perf_counter()
    inp_mitm = "\n".join(" ".join(str(v) for v in row) for row in H_f2) + "\n"
    res_mitm = subprocess.run(
        [str(mitm_bin), str(n), str(s2), str(expected_d), "1"],
        input=inp_mitm,
        text=True,
        capture_output=True,
        check=True,
    )
    dt_mitm = time.perf_counter() - t1
    mitm_out = json.loads(res_mitm.stdout)

    if (
        mitm_out.get("n") != n
        or mitm_out.get("s2") != s2
        or mitm_out.get("s4") != s4
        or mitm_out.get("k") != k
        or mitm_out.get("log2_dim") != 2 * n - s2
        or mitm_out.get("checked_up_to") != expected_d
        or mitm_out.get("exhaustive_up_to") != expected_d - 1
        or mitm_out.get("final_weight_partial") is not True
    ):
        raise ValueError(f"{entry['id']}: Engine 2 metadata mismatch: {mitm_out}")
    if mitm_out["logical_counts"][: expected_d - 1] != [0] * (expected_d - 1):
        raise ValueError(f"{entry['id']}: Engine 2 found logical of weight < {expected_d}: {mitm_out}")
    if mitm_out["stab_counts"][: expected_d - 1] != A[1:expected_d]:
        raise ValueError(
            f"{entry['id']}: Engine 2 stab counts {mitm_out['stab_counts'][:expected_d-1]} "
            f"!= Engine 1 A[1..d-1] {A[1:expected_d]}"
        )
    witness = mitm_out["witness"]
    if witness is None:
        raise ValueError(f"{entry['id']}: Engine 2 did not find weight-{expected_d} logical witness")
    verify_logical_witness(H_f2, rref, piv_cols, n, witness, expected_d)

    if entry.get("witness") is not None:
        verify_logical_witness(H_f2, rref, piv_cols, n, entry["witness"], expected_d)

    gen_obj = entry.get("G_f16") if mode == "f16" else (entry.get("G_f4") if mode == "f4" else entry.get("H_f2"))
    gen_payload = json.dumps(gen_obj, separators=(",", ":")).encode("utf-8")
    return {
        "id": entry["id"],
        "role": entry["role"],
        "n": n,
        "k": k,
        "s4": s4,
        "s2": s2,
        "d": d_engine1,
        "f16_linear": mode == "f16",
        "f4_linear": mode in ("f16", "f4"),
        "pure": pure,
        "generator_sha256": hashlib.sha256(gen_payload).hexdigest(),
        "engine1_mode": mode,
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
    """Verify negative controls: non-commuting tamper rejected & dropped-row control matches dual engines."""
    n = int(sample_entry["n"])
    _, _, H = extract_entry_matrices(sample_entry)
    s2 = len(H)

    # Control 1: Flip a single bit to break GF(2) symplectic commutation
    H_bad = [row[:] for row in H]
    broke = False
    for col in range(4 * n):
        H_bad[0][col] ^= 1
        try:
            verify_f2_symplectic_and_rank(H_bad, n)
            H_bad[0][col] ^= 1
        except ValueError:
            broke = True
            break
    if not broke:
        raise RuntimeError("Could not construct non-commuting tamper control")

    inp_bad = "\n".join(" ".join(str(v) for v in row) for row in H_bad) + "\n"
    res_bad = subprocess.run(
        [str(mitm_bin), str(n), str(s2), "2", "1"],
        input=inp_bad,
        text=True,
        capture_output=True,
        check=False,
    )
    if res_bad.returncode == 0:
        raise RuntimeError("Engine 2 failed to reject non-commuting tampered stabilizer matrix!")

    # Control 2: Drop last GF(2) stabilizer row -> Engine 1 & Engine 2 must agree on 2^{s2-1} and d_drop
    H_drop = H[:-1]
    inp_drop = "\n".join(" ".join(str(v) for v in row) for row in H_drop) + "\n"
    res_drop_mac = subprocess.run(
        [str(mac_bin), "f2", str(n), str(s2 - 1), "2"],
        input=inp_drop,
        text=True,
        capture_output=True,
        check=True,
    )
    A_drop = [int(x) for x in json.loads(res_drop_mac.stdout)["A"]]
    B_drop = exact_quantum_macwilliams(A_drop, n, Q=16)
    d_drop = next(w for w in range(1, n + 1) if B_drop[w] > A_drop[w])

    res_drop_mitm = subprocess.run(
        [str(mitm_bin), str(n), str(s2 - 1), str(d_drop), "1"],
        input=inp_drop,
        text=True,
        capture_output=True,
        check=True,
    )
    mitm_drop = json.loads(res_drop_mitm.stdout)
    if (
        mitm_drop.get("s2") != s2 - 1
        or mitm_drop.get("log2_dim") != 2 * n - (s2 - 1)
        or mitm_drop.get("s4") is not None
        or mitm_drop.get("k") is not None
        or mitm_drop.get("checked_up_to") != d_drop
        or mitm_drop.get("exhaustive_up_to") != d_drop - 1
        or mitm_drop.get("final_weight_partial") is not True
    ):
        raise RuntimeError(f"Tamper control 2: unexpected MITM odd-s2 metadata: {mitm_drop}")
    if mitm_drop["witness"] is None or mitm_drop["witness"]["weight"] != d_drop:
        raise RuntimeError("Tamper control 2: Engine 1 and Engine 2 disagreed on dropped-row code")
    if mitm_drop["stab_counts"][: d_drop - 1] != A_drop[1:d_drop]:
        raise RuntimeError("Tamper control 2: Engine 1 and Engine 2 stab_counts mismatch on dropped-row code")

    return {
        "tamper_noncommuting_rejected_python": True,
        "tamper_noncommuting_rejected_engine2": True,
        "tamper_dropped_row_total": sum(A_drop),
        "tamper_dropped_row_d": d_drop,
        "tamper_dropped_row_dual_engine_match": True,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Dual-engine exact certifier for ququart codetables records.")
    parser.add_argument("--records", type=Path, default=DATA_DIR / "records.json")
    parser.add_argument("--pin", type=Path, default=DATA_DIR / "codetables_q4_pin.json")
    parser.add_argument("--prior-art", type=Path, default=DATA_DIR / "prior_art_pin.json")
    parser.add_argument("--out", type=Path, default=DATA_DIR / "certificates.json")
    parser.add_argument("--threads", type=int, default=3)
    parser.add_argument("--ids", nargs="+", help="Optional subset of unique known record IDs (dry-run only; incompatible with --write/--check)")
    parser.add_argument("--cross-check-f4-f2", action="store_true")
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument("--write", action="store_true", help="Write deterministic certificates.json")
    mode_group.add_argument("--check", action="store_true", help="Verify against committed certificates.json")
    args = parser.parse_args(argv)

    if args.threads < 1 or args.threads > 16:
        raise SystemExit(f"Invalid --threads {args.threads} (must be in 1..16)")
    if args.ids is not None and (args.write or args.check):
        raise SystemExit("--ids cannot be combined with --write or --check (full corpus required)")

    records_doc = load_json_strict(args.records)
    pin_doc = load_json_strict(args.pin)
    prior_doc = load_json_strict(args.prior_art)
    excluded_cells = validate_pin_prior_and_records(pin_doc, prior_doc, records_doc)

    entries = records_doc["codes"]
    if args.ids is not None:
        if len(args.ids) != len(set(args.ids)):
            raise SystemExit("Duplicate IDs passed to --ids")
        by_id = {e["id"]: e for e in entries}
        unknown = [cid for cid in args.ids if cid not in by_id]
        if unknown:
            raise SystemExit(f"Unknown record ID(s) in --ids: {unknown}")
        want = set(args.ids)
        entries = [e for e in entries if e["id"] in want]

    with tempfile.TemporaryDirectory(prefix="q4_cert_") as td:
        mac_bin, mitm_bin = compile_engines(Path(td))
        certs = []
        for entry in entries:
            cert = certify_code_entry(
                entry,
                mac_bin,
                mitm_bin,
                threads=args.threads,
                cross_check_f4_f2=args.cross_check_f4_f2,
            )
            key = f"{cert['n']},{cert['k']}"
            cell = pin_doc["cells"][key]
            cert["codetables_before"] = [cell["d_lower"], cell["d_upper"]]
            cert["codetables_gain"] = cert["d"] - cell["d_lower"]
            if entry["role"] == "baseline":
                if cert["d"] != cell["d_lower"]:
                    raise ValueError(f"Baseline {cert['id']} d={cert['d']} != codetables d_lower={cell['d_lower']}")
            elif entry["role"] == "record":
                if cert["d"] <= cell["d_lower"]:
                    raise ValueError(f"Record {cert['id']} d={cert['d']} does not beat d_lower={cell['d_lower']}")
                if cert["d"] > cell["d_upper"]:
                    raise ValueError(f"Record {cert['id']} d={cert['d']} exceeds d_upper={cell['d_upper']}!")
                if key in excluded_cells and cert["d"] <= excluded_cells[key]["prior_art_closed_d_lower"]:
                    raise ValueError(
                        f"Record {cert['id']} [[{cert['n']},{cert['k']},{cert['d']}]]_4 collides with "
                        f"pinned prior-art closure (d <= {excluded_cells[key]['prior_art_closed_d_lower']})!"
                    )
            certs.append(cert)
            print(
                f"CERTIFIED {cert['id']:26s} [[{cert['n']:2d},{cert['k']:2d},{cert['d']:2d}]]_4 "
                f"(was [{cell['d_lower']},{cell['d_upper']}], +{cert['codetables_gain']}) "
                f"pure={cert['pure']} B_d-A_d={cert['engine1_logicals_at_d']} "
                f"t1={cert['engine1_seconds']:.2f}s t2={cert['engine2_seconds']:.2f}s",
                flush=True,
            )

        sample_for_tamper = min(entries, key=lambda e: int(e["n"]) - int(e["k"]))
        tamper = run_tamper_controls(sample_for_tamper, mac_bin, mitm_bin)

    deterministic_certs = [
        {k: v for k, v in c.items() if k not in ("engine1_seconds", "engine2_seconds")}
        for c in certs
    ]

    payload = {
        "schema_version": 1,
        "codetables_pin_sha256": pin_doc["table_html_sha256"],
        "codetables_pin_json_sha256": hashlib.sha256(args.pin.read_bytes()).hexdigest(),
        "baseline_10_2_html_sha256": pin_doc["baseline_10_2_html_sha256"],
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
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_bytes(rendered_bytes)
        print(f"Wrote {args.out}")
    elif args.check:
        if not args.out.exists():
            print(f"ERROR: {args.out} does not exist!", file=sys.stderr)
            return 1
        committed_bytes = args.out.read_bytes()
        if committed_bytes != rendered_bytes:
            print(f"ERROR: {args.out} does not match freshly computed certificates byte-for-byte!", file=sys.stderr)
            return 1
        print(f"CHECK PASSED: {args.out} matches fresh dual-engine certification byte-for-byte.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
