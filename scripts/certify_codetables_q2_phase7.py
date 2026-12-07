#!/usr/bin/env python3
"""Dual-engine exact certification and prior-art/independence auditor for binary (q=2) Phase 7 records.

Independently verifies every baseline and primary record via:
  1. Pure-Python exact GF(2) symplectic commutation, rank, RREF, arbitrary-precision
     integer binary quantum MacWilliams transform (Q=4), witness check, and symmetry check.
  2. Engine 1 (scripts/codetables_q2_phase7_macwilliams.c, strict UBSan C11): exact Gray-code
     2^r stabilizer weight enumerator A_0..A_n.
  3. Engine 2 (scripts/codetables_q2_phase7_mitm.c, strict UBSan C11): completely independent
     direct centralizer middle-pivot Meet-in-the-Middle (zero MacWilliams transform) verifying
     0 nontrivial logical operators of weight < d, exact agreement stab_counts[1..d-1] == A[1..d-1],
     and an explicit weight-d logical witness v in C \\ S.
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
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data" / "codetables_q2_phase7"
MAC_SRC = REPO_ROOT / "scripts" / "codetables_q2_phase7_macwilliams.c"
MITM_SRC = REPO_ROOT / "scripts" / "codetables_q2_phase7_mitm.c"

STRICT_CFLAGS = [
    "-std=c11",
    "-O3",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-DNDEBUG",
    "-fsanitize=undefined",
    "-fno-sanitize-recover=all",
    "-pthread",
]

SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
DMY_DATE_RE = re.compile(r"\A[0-9]{2}\.[0-9]{2}\.[0-9]{4}\Z")
ISO_DATE_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")
EXPECTED_GRID_KEYS = frozenset(f"{n},{k}" for n in range(1, 66) for k in range(n + 1))


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON object key: {k!r}")
        out[k] = v
    return out


def load_json_strict(path: Path) -> Any:
    return json.loads(path.read_bytes().decode("utf-8"), object_pairs_hook=_no_duplicate_keys)


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _validate_sha256(val: Any, label: str) -> str:
    if not isinstance(val, str) or SHA256_RE.fullmatch(val) is None:
        raise ValueError(f"Invalid SHA-256 digest for {label}: {val!r}")
    return val


def _validate_date(val: Any, pat: re.Pattern[str], fmt: str, label: str) -> str:
    if not isinstance(val, str) or pat.fullmatch(val) is None:
        raise ValueError(f"Invalid date format for {label}: {val!r}")
    try:
        datetime.datetime.strptime(val, fmt)
    except ValueError as exc:
        raise ValueError(f"Invalid calendar date for {label}: {val!r}") from exc
    return val


def compile_engines(build_dir: Path) -> tuple[Path, Path]:
    build_dir.mkdir(parents=True, exist_ok=True)
    mac_bin = build_dir / "codetables_q2_phase7_macwilliams"
    mitm_bin = build_dir / "codetables_q2_phase7_mitm"
    subprocess.run(["gcc", *STRICT_CFLAGS, str(MAC_SRC), "-o", str(mac_bin)], check=True)
    subprocess.run(["gcc", *STRICT_CFLAGS, str(MITM_SRC), "-o", str(mitm_bin)], check=True)
    return mac_bin, mitm_bin


def pauli_to_xz(pauli: str) -> tuple[str, str]:
    x = "".join("1" if ch in ("X", "Y") else "0" for ch in pauli)
    z = "".join("1" if ch in ("Z", "Y") else "0" for ch in pauli)
    return x, z


def xz_to_pauli(x: str, z: str) -> str:
    lut = {("0", "0"): "I", ("1", "0"): "X", ("0", "1"): "Z", ("1", "1"): "Y"}
    return "".join(lut[(a, b)] for a, b in zip(x, z, strict=True))


def parse_entry_rows(entry: dict[str, object]) -> list[tuple[str, str]]:
    n = int(entry["n"])
    has_rows = "rows" in entry and entry["rows"] is not None
    has_pauli = "pauli_rows" in entry and entry["pauli_rows"] is not None
    if not has_rows and not has_pauli:
        raise ValueError("Entry must contain 'rows' or 'pauli_rows'")

    parsed_rows: list[tuple[str, str]] | None = None
    if has_rows:
        out: list[tuple[str, str]] = []
        raw_rows = entry["rows"]
        if not isinstance(raw_rows, list) or not raw_rows:
            raise ValueError("Entry 'rows' must be a non-empty list")
        for row in raw_rows:
            if not isinstance(row, dict) or "x" not in row or "z" not in row:
                raise ValueError("Each row in 'rows' must be an object with 'x' and 'z'")
            xs, zs = row["x"], row["z"]
            if not isinstance(xs, str) or not isinstance(zs, str):
                raise ValueError("Row 'x'/'z' must be strings")
            if len(xs) != n or len(zs) != n or set(xs) - {"0", "1"} or set(zs) - {"0", "1"}:
                raise ValueError(f"Invalid binary row length/chars for n={n}")
            out.append((xs, zs))
        parsed_rows = out

    parsed_pauli: list[tuple[str, str]] | None = None
    if has_pauli:
        out_p: list[tuple[str, str]] = []
        raw_pauli = entry["pauli_rows"]
        if not isinstance(raw_pauli, list) or not raw_pauli:
            raise ValueError("Entry 'pauli_rows' must be a non-empty list")
        for p in raw_pauli:
            if not isinstance(p, str):
                raise ValueError("Pauli row must be a string")
            if len(p) != n or set(p) - {"I", "X", "Y", "Z"}:
                raise ValueError(f"Invalid Pauli row for n={n}: {p!r}")
            out_p.append(pauli_to_xz(p))
        parsed_pauli = out_p

    if parsed_rows is not None and parsed_pauli is not None and parsed_rows != parsed_pauli:
        raise ValueError(f"Entry {entry.get('id')!r} has inconsistent 'rows' and 'pauli_rows'")
    return parsed_rows if parsed_rows is not None else parsed_pauli  # type: ignore[return-value]


def rows_to_int_masks(rows: list[tuple[str, str]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for xs, zs in rows:
        xm = sum((1 << i) for i, ch in enumerate(xs) if ch == "1")
        zm = sum((1 << i) for i, ch in enumerate(zs) if ch == "1")
        out.append((xm, zm))
    return out


def verify_gf2_symplectic_and_rank(rows: list[tuple[str, str]], n: int) -> tuple[list[int], list[int]]:
    """Independently verify S J S^T == 0 mod 2 and exact GF(2) rank == len(rows).

    Returns (rref_vecs, piv_cols) where each vector packs X in bits 0..n-1 and Z in bits n..2n-1.
    """
    r = len(rows)
    masks = rows_to_int_masks(rows)
    for i in range(r):
        xi, zi = masks[i]
        for j in range(i + 1, r):
            xj, zj = masks[j]
            if ((xi & zj) ^ (zi & xj)).bit_count() & 1:
                raise ValueError(f"Symplectic commutation failed for rows ({i}, {j})")

    vecs = [x | (z << n) for x, z in masks]
    piv_cols: list[int] = []
    row = 0
    for col in range(2 * n):
        if row >= r:
            break
        piv = -1
        for i in range(row, r):
            if (vecs[i] >> col) & 1:
                piv = i
                break
        if piv < 0:
            continue
        vecs[row], vecs[piv] = vecs[piv], vecs[row]
        piv_cols.append(col)
        for i in range(r):
            if i != row and ((vecs[i] >> col) & 1):
                vecs[i] ^= vecs[row]
        row += 1
    if row != r:
        raise ValueError(f"GF(2) rank {row} != expected {r}")
    return vecs, piv_cols


def in_rowspace_gf2(vec: int, rref: list[int], piv_cols: list[int]) -> bool:
    v = vec
    for rv, col in zip(rref, piv_cols, strict=True):
        if (v >> col) & 1:
            v ^= rv
    return v == 0


def verify_logical_witness(
    rows: list[tuple[str, str]],
    rref: list[int],
    piv_cols: list[int],
    n: int,
    witness: dict[str, object],
    expected_d: int,
) -> None:
    if not isinstance(witness, dict):
        raise ValueError("Witness must be a JSON object")
    for req in ("x", "z", "weight"):
        if req not in witness:
            raise ValueError(f"Witness missing required field {req!r}")
    xs = witness["x"]
    zs = witness["z"]
    if not isinstance(xs, str) or not isinstance(zs, str):
        raise ValueError("Witness x/z must be strings")
    if len(xs) != n or len(zs) != n or set(xs) - {"0", "1"} or set(zs) - {"0", "1"}:
        raise ValueError("Invalid witness bitstring")
    xm = sum((1 << i) for i, ch in enumerate(xs) if ch == "1")
    zm = sum((1 << i) for i, ch in enumerate(zs) if ch == "1")
    wt = (xm | zm).bit_count()
    if (not _is_strict_int(witness["weight"])) or wt != expected_d or witness["weight"] != expected_d:
        raise ValueError(f"Witness weight {wt} != expected {expected_d}")
    for idx, (rx, rz) in enumerate(rows_to_int_masks(rows)):
        if ((rx & zm) ^ (rz & xm)).bit_count() & 1:
            raise ValueError(f"Witness anticommutes with stabilizer generator {idx}")
    if in_rowspace_gf2(xm | (zm << n), rref, piv_cols):
        raise ValueError("Witness lies inside stabilizer rowspace S (not a nontrivial logical)")


def verify_cyclic_invariance(
    rows: list[tuple[str, str]],
    rref: list[int],
    piv_cols: list[int],
    n: int,
    cycle_len: int,
    cycles: int,
) -> bool:
    if cycle_len <= 1 or cycles <= 0:
        return True
    lmask = (1 << cycle_len) - 1
    fixed_mask = ((1 << n) - 1) ^ ((1 << (cycle_len * cycles)) - 1)

    def rot_mask(v: int) -> int:
        out = v & fixed_mask
        for c in range(cycles):
            seg = (v >> (c * cycle_len)) & lmask
            rot = ((seg << 1) | (seg >> (cycle_len - 1))) & lmask
            out |= rot << (c * cycle_len)
        return out

    for rx, rz in rows_to_int_masks(rows):
        sx, sz = rot_mask(rx), rot_mask(rz)
        if not in_rowspace_gf2(sx | (sz << n), rref, piv_cols):
            return False
    return True


def krawtchouk(j: int, i: int, n: int, q: int = 4) -> int:
    total = 0
    for s in range(min(j, i) + 1):
        if j - s <= n - i:
            term = math.comb(i, s) * math.comb(n - i, j - s) * ((q - 1) ** (j - s))
            if s & 1:
                total -= term
            else:
                total += term
    return total


def exact_macwilliams_b(A: list[int], n: int, r: int) -> list[int]:
    denom = 1 << r
    if len(A) != n + 1 or sum(A) != denom or A[0] != 1:
        raise ValueError("Invalid stabilizer weight enumerator A")
    B: list[int] = []
    for j in range(n + 1):
        num = 0
        for i, ai in enumerate(A):
            if ai:
                num += ai * krawtchouk(j, i, n, 4)
        if num % denom != 0 or num < 0:
            raise ValueError(f"Non-integer or negative MacWilliams B[{j}]")
        B.append(num // denom)
    if sum(B) != (4**n) // denom:
        raise ValueError("MacWilliams sum(B) != 4^n / 2^r")
    return B


def generator_sha256(rows: list[tuple[str, str]]) -> str:
    payload = "\n".join(f"{x} {z}" for x, z in rows) + "\n"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def certify_code_entry(
    entry: dict[str, object],
    mac_bin: Path,
    mitm_bin: Path,
    *,
    threads: int = 3,
) -> dict[str, object]:
    n = int(entry["n"])
    k = int(entry["k"])
    d_expected = int(entry["d"])
    r = n - k
    rows = parse_entry_rows(entry)
    if len(rows) != r:
        raise ValueError(f"{entry['id']}: expected {r} rows, got {len(rows)}")

    rref, piv_cols = verify_gf2_symplectic_and_rank(rows, n)
    inp = "\n".join(f"{x} {z}" for x, z in rows) + "\n"

    # Engine 1: Exact Gray-code stabilizer enumerator + arbitrary-precision Python MacWilliams
    t0 = time.perf_counter()
    p1 = subprocess.run(
        [str(mac_bin), str(n), str(r), str(threads)],
        input=inp,
        text=True,
        capture_output=True,
        check=True,
    )
    t1 = time.perf_counter() - t0
    m1 = json.loads(p1.stdout)
    A = [int(v) for v in m1["A"]]
    B = exact_macwilliams_b(A, n, r)
    d_mac = next(w for w in range(1, n + 1) if B[w] > A[w])
    if d_mac != d_expected:
        raise ValueError(f"{entry['id']}: Engine 1 distance {d_mac} != expected {d_expected}")
    min_stab_wt = int(m1["min_stab_wt"])
    pure = min_stab_wt >= d_mac

    # Engine 2: Completely independent direct centralizer middle-pivot MITM (zero MacWilliams)
    t0 = time.perf_counter()
    p2 = subprocess.run(
        [str(mitm_bin), str(n), str(r), str(d_expected), str(threads)],
        input=inp,
        text=True,
        capture_output=True,
        check=True,
    )
    t2 = time.perf_counter() - t0
    m2 = json.loads(p2.stdout)
    if int(m2["d_verified"]) != d_expected:
        raise ValueError(f"{entry['id']}: Engine 2 d_verified {m2['d_verified']} != {d_expected}")
    if m2["stab_counts_below_d"] != A[1:d_expected]:
        raise ValueError(f"{entry['id']}: Engine 2 stab_counts_below_d != Engine 1 A[1:d]")
    if any(v != 0 for v in m2["logical_counts_below_d"]):
        raise ValueError(f"{entry['id']}: Engine 2 found nonzero logicals below d")
    witness = m2["witness"]
    if witness is None:
        raise ValueError(f"{entry['id']}: Engine 2 returned null witness")
    verify_logical_witness(rows, rref, piv_cols, n, witness, d_expected)

    sym_verified = True
    sym = entry.get("symmetry")
    if isinstance(sym, dict) and sym.get("cycle_len"):
        sym_verified = verify_cyclic_invariance(
            rows, rref, piv_cols, n, int(sym["cycle_len"]), int(sym["cycles"])
        )
        if not sym_verified:
            raise ValueError(f"{entry['id']}: cyclic symmetry invariance failed")

    return {
        "id": entry["id"],
        "role": entry["role"],
        "n": n,
        "k": k,
        "r": r,
        "d": d_mac,
        "pure": pure,
        "min_stab_wt": min_stab_wt,
        "generator_sha256": generator_sha256(rows),
        "symmetry_verified": sym_verified,
        "engine1_total_stabilizers": int(m1["total"]),
        "engine1_A_below_d": A[1:d_mac],
        "engine1_B_below_d": B[1:d_mac],
        "engine1_A_d": A[d_mac],
        "engine1_B_d": B[d_mac],
        "engine1_logicals_at_d": B[d_mac] - A[d_mac],
        "engine1_A_full": A,
        "engine1_seconds": round(t1, 4),
        "engine2_stab_counts_below_d": m2["stab_counts_below_d"],
        "engine2_logical_counts_below_d": m2["logical_counts_below_d"],
        "engine2_witness": witness,
        "engine2_seconds": round(t2, 4),
        "dual_engine_agreement": True,
    }


def run_tamper_controls(sample: dict[str, object], mac_bin: Path, mitm_bin: Path) -> dict[str, bool]:
    n = int(sample["n"])
    rows = parse_entry_rows(sample)
    r = len(rows)

    # 1. Non-commuting tamper: flip one bit to break commutation with row 0
    bad_rows = list(rows)
    x0, z0 = bad_rows[0]
    for idx in range(1, r):
        xi, zi = bad_rows[idx]
        # Find a position where row 0 has X or Z and flip the opposite half in row idx
        flipped = False
        for q in range(n):
            if x0[q] == "1":
                nzi = zi[:q] + ("0" if zi[q] == "1" else "1") + zi[q + 1 :]
                bad_rows[idx] = (xi, nzi)
                flipped = True
                break
            if z0[q] == "1":
                nxi = xi[:q] + ("0" if xi[q] == "1" else "1") + xi[q + 1 :]
                bad_rows[idx] = (nxi, zi)
                flipped = True
                break
        if flipped:
            break

    py_rejected = False
    try:
        verify_gf2_symplectic_and_rank(bad_rows, n)
    except ValueError:
        py_rejected = True

    bad_inp = "\n".join(f"{x} {z}" for x, z in bad_rows) + "\n"
    p1 = subprocess.run([str(mac_bin), str(n), str(r), "2"], input=bad_inp, text=True, capture_output=True)
    p2 = subprocess.run(
        [str(mitm_bin), str(n), str(r), str(sample["d"]), "2"],
        input=bad_inp,
        text=True,
        capture_output=True,
    )

    # 2. Dropped-row tamper: drop last row (r -> r-1); both engines must agree on new distance <= d
    sub_rows = rows[:-1]
    sub_inp = "\n".join(f"{x} {z}" for x, z in sub_rows) + "\n"
    sp1 = subprocess.run(
        [str(mac_bin), str(n), str(r - 1), "2"], input=sub_inp, text=True, capture_output=True, check=True
    )
    sm1 = json.loads(sp1.stdout)
    sA = [int(v) for v in sm1["A"]]
    sB = exact_macwilliams_b(sA, n, r - 1)
    sd_mac = next(w for w in range(1, n + 1) if sB[w] > sA[w])
    sp2 = subprocess.run(
        [str(mitm_bin), str(n), str(r - 1), str(sd_mac), "2"],
        input=sub_inp,
        text=True,
        capture_output=True,
        check=True,
    )
    sm2 = json.loads(sp2.stdout)
    dropped_match = (int(sm2["d_verified"]) == sd_mac) and (sm2["stab_counts_below_d"] == sA[1:sd_mac])

    return {
        "tamper_noncommuting_rejected_python": py_rejected,
        "tamper_noncommuting_rejected_engine1": p1.returncode != 0,
        "tamper_noncommuting_rejected_engine2": p2.returncode != 0,
        "tamper_dropped_row_dual_engine_match": dropped_match,
    }


def propagate_closure(
    seeds: list[tuple[int, int, int]],
    *,
    n_max: int = 65,
    include_classical_shorten: bool = False,
) -> dict[tuple[int, int], int]:
    best: dict[tuple[int, int], int] = {}
    for n, k, d in seeds:
        if 1 <= n <= n_max and 0 <= k <= n and d >= 1:
            if d > best.get((n, k), 0):
                best[(n, k)] = d
    changed = True
    while changed:
        changed = False
        for (n, k), d in list(best.items()):
            cands: list[tuple[int, int, int]] = []
            if n + 1 <= n_max:
                cands.append((n + 1, k, d))
                if k >= 1:
                    cands.append((n + 1, k - 1, d))
            if k >= 1:
                cands.append((n, k - 1, d))
            if d >= 2 and n >= 2:
                if k + 1 <= n - 1:
                    cands.append((n - 1, k + 1, d - 1))
                if k <= n - 1:
                    cands.append((n - 1, k, d - 1))
            if include_classical_shorten and n >= 2 and k >= 1:
                cands.append((n - 1, k - 1, d))
            for nc, kc, dc in cands:
                if dc > best.get((nc, kc), 0):
                    best[(nc, kc)] = dc
                    changed = True
        cur = [((n, k), d) for (n, k), d in best.items() if d >= 3]
        for i in range(len(cur)):
            (n1, k1), d1 = cur[i]
            for j in range(i, len(cur)):
                (n2, k2), d2 = cur[j]
                if n1 + n2 > n_max:
                    continue
                ns, ks, ds = n1 + n2, k1 + k2, min(d1, d2)
                if ds > best.get((ns, ks), 0):
                    best[(ns, ks)] = ds
                    changed = True
    return best


def propagate_standard(seeds: list[tuple[int, int, int]], n_max: int = 65) -> dict[tuple[int, int], int]:
    return propagate_closure(seeds, n_max=n_max, include_classical_shorten=False)


def validate_pin_prior_and_records(
    pin: Any,
    pa: Any,
    rec: Any,
) -> tuple[dict[str, int], dict[str, int], set[tuple[int, int, int]]]:
    if not isinstance(pin, dict):
        raise ValueError("codetables_q2_pin.json must be a JSON object")
    if pin.get("schema_version") != 1 or pin.get("q_code") != 4 or pin.get("alphabet_size") != 2:
        raise ValueError("codetables_q2_pin.json schema/alphabet mismatch")
    if pin.get("n_min") != 1 or pin.get("n_max") != 65:
        raise ValueError("codetables_q2_pin.json must cover n=1..65")
    table_sha = _validate_sha256(pin.get("table_html_sha256"), "pin.table_html_sha256")
    _validate_sha256(pin.get("baseline_html_sha256"), "pin.baseline_html_sha256")
    _validate_date(pin.get("table_last_change"), DMY_DATE_RE, "%d.%m.%Y", "pin.table_last_change")
    _validate_date(
        pin.get("baseline_cell_footer_last_change"),
        DMY_DATE_RE,
        "%d.%m.%Y",
        "pin.baseline_cell_footer_last_change",
    )
    _validate_date(pin.get("baseline_last_modified"), ISO_DATE_RE, "%Y-%m-%d", "pin.baseline_last_modified")

    cells = pin.get("cells")
    if not isinstance(cells, dict) or pin.get("cell_count") != len(cells) or set(cells) != EXPECTED_GRID_KEYS:
        raise ValueError("codetables_q2_pin.json must contain exact 2,210-cell grid for 1<=n<=65, 0<=k<=n")
    for key, cell in cells.items():
        if not isinstance(cell, dict):
            raise ValueError(f"Malformed cell at {key}")
        n_s, k_s = key.split(",")
        n_i, k_i = int(n_s), int(k_s)
        d_lo, d_hi = cell.get("d_lower"), cell.get("d_upper")
        if cell.get("n") != n_i or cell.get("k") != k_i:
            raise ValueError(f"Cell coordinate mismatch at {key}")
        if not (_is_strict_int(d_lo) and _is_strict_int(d_hi) and 1 <= d_lo <= d_hi <= n_i):
            raise ValueError(f"Invalid bounds [{d_lo}, {d_hi}] at {key}")
        exp_raw = str(d_lo) if d_lo == d_hi else f"{d_lo}-{d_hi}"
        if cell.get("raw") != exp_raw:
            raise ValueError(f"Non-canonical raw bound {cell.get('raw')!r} at {key}")

    pin_base = pin.get("baseline")
    if (
        not isinstance(pin_base, dict)
        or pin_base.get("n") != 25
        or pin_base.get("k") != 5
        or pin_base.get("d") != 7
        or pin_base.get("q") != 2
        or not isinstance(pin_base.get("rows"), list)
        or len(pin_base["rows"]) != 20
    ):
        raise ValueError("codetables_q2_pin.json baseline [[25,5,7]]_2 malformed")

    if not isinstance(pa, dict):
        raise ValueError("prior_art_pin.json must be a JSON object")
    if pa.get("schema_version") != 1 or pa.get("q") != 2 or pa.get("n_max") != 65:
        raise ValueError("prior_art_pin.json schema/q/n_max mismatch")
    if _validate_sha256(pa.get("codetables_pin_sha256"), "prior_art.codetables_pin_sha256") != table_sha:
        raise ValueError("prior_art_pin.json codetables_pin_sha256 mismatch with pin table_html_sha256")
    _validate_date(pa.get("cutoff_date"), ISO_DATE_RE, "%Y-%m-%d", "prior_art.cutoff_date")

    sources = pa.get("sources")
    if not isinstance(sources, list) or not sources:
        raise ValueError("prior_art_pin.json sources must be a non-empty list")
    seen_src_ids: set[str] = set()
    seed_union: set[tuple[int, int, int]] = set()
    for src in sources:
        if not isinstance(src, dict):
            raise ValueError("Each prior-art source must be an object")
        sid = src.get("id")
        if not isinstance(sid, str) or not sid or sid in seen_src_ids:
            raise ValueError(f"Missing or duplicate prior-art source id: {sid!r}")
        seen_src_ids.add(sid)
        for req_s in ("label", "url", "pinned_ref", "extraction_mode"):
            if not isinstance(src.get(req_s), str) or not src[req_s].strip():
                raise ValueError(f"Source {sid} missing non-empty {req_s}")
        s_codes = src.get("strictly_beating_codes")
        if not isinstance(s_codes, list):
            raise ValueError(f"Source {sid} strictly_beating_codes must be a list")
        s_set: set[tuple[int, int, int]] = set()
        for t in s_codes:
            if (
                not isinstance(t, list)
                or len(t) != 3
                or not all(_is_strict_int(x) for x in t)
            ):
                raise ValueError(f"Malformed triple {t!r} in source {sid}")
            tn, tk, td = t
            key = f"{tn},{tk}"
            if key not in cells or not (cells[key]["d_lower"] < td <= tn):
                raise ValueError(f"Triple {t} in source {sid} does not strictly beat pinned cell {key}")
            tup = (tn, tk, td)
            if tup in s_set:
                raise ValueError(f"Duplicate triple {t} in source {sid}")
            s_set.add(tup)
        if src.get("strictly_beating_codetables_count") != len(s_set):
            raise ValueError(f"Source {sid} strictly_beating_codetables_count mismatch")
        if not _is_strict_int(src.get("total_q2_n_le_65")) or src["total_q2_n_le_65"] < len(s_set):
            raise ValueError(f"Source {sid} total_q2_n_le_65 invalid")
        seed_union |= s_set

    raw_seeds = pa.get("direct_seeds")
    if not isinstance(raw_seeds, list):
        raise ValueError("prior_art_pin.json direct_seeds must be a list")
    parsed_direct: list[tuple[int, int, int]] = []
    for t in raw_seeds:
        if not isinstance(t, list) or len(t) != 3 or not all(_is_strict_int(x) for x in t):
            raise ValueError(f"Malformed direct_seeds triple: {t!r}")
        parsed_direct.append((t[0], t[1], t[2]))
    if len(parsed_direct) != len(set(parsed_direct)) or set(parsed_direct) != seed_union or pa.get("direct_seed_count") != len(seed_union):
        raise ValueError("prior_art_pin.json direct_seeds / direct_seed_count do not match source union")

    seed_list = sorted(seed_union)
    std_raw = propagate_closure(seed_list, n_max=65, include_classical_shorten=False)
    cons_raw = propagate_closure(seed_list, n_max=65, include_classical_shorten=True)
    recomp_std = {
        f"{n},{k}": d for (n, k), d in sorted(std_raw.items()) if d > cells[f"{n},{k}"]["d_lower"]
    }
    recomp_cons = {
        f"{n},{k}": d for (n, k), d in sorted(cons_raw.items()) if d > cells[f"{n},{k}"]["d_lower"]
    }
    if (
        pa.get("standard_propagation_improved_cells") != recomp_std
        or pa.get("standard_propagation_improved_count") != len(recomp_std)
    ):
        raise ValueError("prior_art_pin.json standard_propagation_improved_cells does not match recomputed closure")
    if (
        pa.get("conservative_propagation_improved_cells") != recomp_cons
        or pa.get("conservative_propagation_improved_count") != len(recomp_cons)
    ):
        raise ValueError("prior_art_pin.json conservative_propagation_improved_cells does not match recomputed closure")

    if not isinstance(rec, dict) or rec.get("schema_version") != 1 or rec.get("q") != 2:
        raise ValueError("records.json schema/q mismatch")
    if _validate_sha256(rec.get("codetables_pin_sha256"), "records.codetables_pin_sha256") != table_sha:
        raise ValueError("records.json codetables_pin_sha256 mismatch with pin table_html_sha256")
    codes = rec.get("codes")
    if not isinstance(codes, list) or not codes:
        raise ValueError("records.json must contain a non-empty 'codes' list")

    seen_ids: set[str] = set()
    seen_record_nk: set[tuple[int, int]] = set()
    found_base_25_5 = False
    for entry in codes:
        if not isinstance(entry, dict):
            raise ValueError("Each entry in records.json must be an object")
        cid = entry.get("id")
        if not isinstance(cid, str) or not cid or cid in seen_ids:
            raise ValueError(f"Missing or duplicate ID in records.json: {cid!r}")
        seen_ids.add(cid)
        role = entry.get("role")
        if role not in ("baseline", "record"):
            raise ValueError(f"Invalid role {role!r} for {cid}")
        n_v, k_v, d_v = entry.get("n"), entry.get("k"), entry.get("d")
        if not (_is_strict_int(n_v) and _is_strict_int(k_v) and _is_strict_int(d_v)):
            raise ValueError(f"Non-integer n/k/d for {cid}")
        if f"{n_v},{k_v}" not in cells:
            raise ValueError(f"Cell ({n_v},{k_v}) for {cid} outside pinned grid")
        rows = parse_entry_rows(entry)
        if len(rows) != n_v - k_v:
            raise ValueError(f"{cid}: expected {n_v - k_v} rows, got {len(rows)}")
        if role == "record":
            if (n_v, k_v) in seen_record_nk:
                raise ValueError(f"Duplicate record cell ({n_v},{k_v}) for {cid}")
            seen_record_nk.add((n_v, k_v))
        if cid == "baseline_25_5_7":
            if entry.get("rows") != pin_base["rows"]:
                raise ValueError("baseline_25_5_7 rows do not match codetables_q2_pin.json baseline rows")
            found_base_25_5 = True
    if not found_base_25_5:
        raise ValueError("records.json is missing baseline_25_5_7 bound to codetables_q2_pin.json")

    return recomp_std, recomp_cons, seed_union


def verify_mutual_independence(records: list[dict[str, object]], n_max: int = 65) -> list[str]:
    """Return list of violations if any record is derivable from the others via standard propagation."""
    violations: list[str] = []
    triples = [(int(r["n"]), int(r["k"]), int(r["d"])) for r in records]
    for idx, (n, k, d) in enumerate(triples):
        others = [t for j, t in enumerate(triples) if j != idx]
        closure = propagate_standard(others, n_max=n_max)
        if closure.get((n, k), 0) >= d:
            violations.append(f"{records[idx]['id']} [[{n},{k},{d}]]_2 is implied by remaining records")
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--records", type=Path, default=DATA_DIR / "records.json")
    parser.add_argument("--pin", type=Path, default=DATA_DIR / "codetables_q2_pin.json")
    parser.add_argument("--prior-art", type=Path, default=DATA_DIR / "prior_art_pin.json")
    parser.add_argument("--out", type=Path, default=DATA_DIR / "certificates.json")
    parser.add_argument("--threads", type=int, default=3)
    parser.add_argument("--ids", nargs="+", help="Optional subset of unique known IDs (dry-run only; incompatible with --write/--check)")
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument("--write", action="store_true", help="Write deterministic certificates.json")
    mode_group.add_argument("--check", action="store_true", help="Verify against committed certificates.json byte-for-byte")
    args = parser.parse_args(argv)

    if args.threads < 1 or args.threads > 16:
        raise SystemExit(f"Invalid --threads {args.threads} (must be in 1..16)")
    if args.ids is not None and (args.write or args.check):
        raise SystemExit("--ids cannot be combined with --write or --check (full corpus required)")

    pin = load_json_strict(args.pin)
    pa = load_json_strict(args.prior_art)
    rec = load_json_strict(args.records)
    std_imp, cons_imp, seed_union = validate_pin_prior_and_records(pin, pa, rec)

    codes = rec["codes"]
    primary = [c for c in codes if c["role"] == "record"]
    indep_violations = verify_mutual_independence(primary, n_max=int(pin["n_max"]))
    if indep_violations:
        raise SystemExit("Mutual independence FAILED:\n  " + "\n  ".join(indep_violations))

    nonex = {(int(x["n"]), int(x["k"])): int(x["d_upper_proven"]) for x in pa.get("nonexistence_upper_bounds", [])}
    for c in primary:
        n_v, k_v, d_v = int(c["n"]), int(c["k"]), int(c["d"])
        key = f"{n_v},{k_v}"
        cell = pin["cells"][key]
        ub = min(int(cell["d_upper"]), nonex.get((n_v, k_v), int(cell["d_upper"])))
        if not (int(cell["d_lower"]) < d_v <= ub):
            raise SystemExit(f"{c['id']}: d={d_v} not strictly beating {cell} within ub={ub}")
        if any(sn == n_v and sk == k_v and sd >= d_v for (sn, sk, sd) in seed_union):
            raise SystemExit(f"{c['id']}: directly collides with direct seed in prior_art_pin.json!")
        if std_imp.get(key, 0) >= d_v or cons_imp.get(key, 0) >= d_v:
            raise SystemExit(f"{c['id']}: overlaps recomputed prior-art closure!")

    entries = codes
    if args.ids is not None:
        if len(args.ids) != len(set(args.ids)):
            raise SystemExit("Duplicate IDs passed to --ids")
        by_id = {e["id"]: e for e in entries}
        unknown = [cid for cid in args.ids if cid not in by_id]
        if unknown:
            raise SystemExit(f"Unknown record ID(s) in --ids: {unknown}")
        want = set(args.ids)
        entries = [e for e in entries if e["id"] in want]

    with tempfile.TemporaryDirectory(prefix="q2_p7_cert_") as td:
        mac_bin, mitm_bin = compile_engines(Path(td))
        certs = []
        for entry in entries:
            cert = certify_code_entry(entry, mac_bin, mitm_bin, threads=args.threads)
            certs.append(cert)
            print(
                f"CERTIFIED {cert['id']:22s} [[{cert['n']},{cert['k']},{cert['d']}]]_2 "
                f"pure={cert['pure']} (min_stab={cert['min_stab_wt']}) "
                f"B_d-A_d={cert['engine1_logicals_at_d']} "
                f"Eng1={cert['engine1_seconds']}s Eng2={cert['engine2_seconds']}s",
                flush=True,
            )
        sample = min(entries, key=lambda e: int(e["n"]) - int(e["k"]))
        tamper = run_tamper_controls(sample, mac_bin, mitm_bin)

    deterministic_certs = [
        {k: v for k, v in c.items() if k not in ("engine1_seconds", "engine2_seconds")}
        for c in certs
    ]
    out_obj = {
        "schema_version": 1,
        "q": 2,
        "codetables_pin_sha256": pin["table_html_sha256"],
        "codetables_pin_json_sha256": hashlib.sha256(args.pin.read_bytes()).hexdigest(),
        "baseline_html_sha256": pin["baseline_html_sha256"],
        "prior_art_pin_sha256": hashlib.sha256(args.prior_art.read_bytes()).hexdigest(),
        "macwilliams_c_sha256": hashlib.sha256(MAC_SRC.read_bytes()).hexdigest(),
        "mitm_c_sha256": hashlib.sha256(MITM_SRC.read_bytes()).hexdigest(),
        "prior_art_direct_seeds": pa["direct_seed_count"],
        "prior_art_standard_cells": pa["standard_propagation_improved_count"],
        "prior_art_conservative_cells": pa["conservative_propagation_improved_count"],
        "mutual_independence_verified": True,
        "zero_prior_art_overlap_verified": True,
        "tamper_controls": tamper,
        "certificates": deterministic_certs,
    }
    rendered = json.dumps(out_obj, indent=2, sort_keys=True) + "\n"
    rendered_bytes = rendered.encode("utf-8")

    if args.write:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_bytes(rendered_bytes)
        print(f"Wrote {len(deterministic_certs)} deterministic dual-engine certificates to {args.out}")
    elif args.check:
        if not args.out.exists():
            print(f"ERROR: {args.out} does not exist!", file=sys.stderr)
            return 1
        if args.out.read_bytes() != rendered_bytes:
            print(f"ERROR: {args.out} does not match fresh dual-engine certification byte-for-byte!", file=sys.stderr)
            return 1
        print(f"CHECK PASSED: {args.out} matches fresh dual-engine certification byte-for-byte.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
