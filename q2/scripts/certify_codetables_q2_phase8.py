#!/usr/bin/env python3
"""Dual-engine exact certification and prior-art/independence auditor for binary (q=2) Phase 8 records.

Strict Grade A exact verification (zero floats, zero ast.Assert, zero network calls):
  1. Pure-Python exact GF(2) symplectic commutation, rank, RREF, GF(4)-linearity check,
     arbitrary-precision integer binary quantum MacWilliams transform (Q=4), witness check,
     and cyclic/twisted symmetry check.
  2. Engine 1 (scripts/codetables_q2_phase8_macwilliams.c, strict UBSan C11): exact 128-bit
     Gray-code 2^r stabilizer weight enumerator A_0..A_n.
  3. Engine 2 (scripts/codetables_q2_phase8_direct.c, strict UBSan C11): completely independent
     128-bit direct centralizer middle-pivot Meet-in-the-Middle (zero MacWilliams transform)
     verifying 0 nontrivial logical operators of weight < d, exact agreement
     stab_counts[1..d-1] == A[1..d-1], and an explicit weight-d logical witness v in C \\ S.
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
DATA_DIR = REPO_ROOT / "data" / "codetables_q2_phase8"
MAC_SRC = REPO_ROOT / "scripts" / "codetables_q2_phase8_macwilliams.c"
DIRECT_SRC = REPO_ROOT / "scripts" / "codetables_q2_phase8_direct.c"

STRICT_CFLAGS: tuple[str, ...] = (
    "-std=c11",
    "-pedantic-errors",
    "-O3",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-DNDEBUG",
    "-fsanitize=undefined",
    "-fno-sanitize-recover=all",
    "-pthread",
)

EXPECTED_BASELINE_SPECS: dict[str, tuple[int, int, int, str]] = {
    "baseline_25_5_7": (25, 5, 7, "a4735a2fc6d03788746d9bf677da692147d262d2b1c225d7b81e829eb42f2e47"),
    "baseline_22_9_5": (22, 9, 5, "d9d8b4395a61adba446ad0cb347d3b91d6e0ec95747caaf363f3e0353669b594"),
}
EXPECTED_BASELINE_IDS: tuple[str, ...] = tuple(EXPECTED_BASELINE_SPECS.keys())
EXPECTED_RECORD_SPECS: dict[str, tuple[int, int, int]] = {
    "rec_62_35_7": (62, 35, 7),
    "rec_75_47_7": (75, 47, 7),
    "rec_78_49_7": (78, 49, 7),
    "rec_90_60_7": (90, 60, 7),
    "rec_91_61_7": (91, 61, 7),
    "rec_92_62_7": (92, 62, 7),
    "rec_119_93_6": (119, 93, 6),
}
EXPECTED_RECORD_IDS: tuple[str, ...] = tuple(EXPECTED_RECORD_SPECS.keys())

N_MIN = 1
N_MAX = 128
EXPECTED_CUTOFF_DATE = "2026-12-07"
SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
DMY_DATE_RE = re.compile(r"\A[0-9]{2}\.[0-9]{2}\.[0-9]{4}\Z")
ISO_DATE_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")
UTC_TS_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
EXPECTED_GRID_KEYS = frozenset(f"{n},{k}" for n in range(N_MIN, N_MAX + 1) for k in range(n + 1))


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _strict_type_eq(a: Any, b: Any) -> bool:
    """Recursive type-sensitive equality (rejects bool/int coercion like False == 0)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return len(a) == len(b) and all(k in b and _strict_type_eq(v, b[k]) for k, v in a.items())
    if isinstance(a, (list, tuple)):
        return len(a) == len(b) and all(_strict_type_eq(x, y) for x, y in zip(a, b, strict=True))
    return bool(a == b)


def reject_symlinks(path: Path, root: Path | None = None) -> Path:
    """Reject any symlink anywhere along path (leaf or leading directories), optionally confined to root."""
    if root is not None:
        reject_symlinks(root)
        if not path.is_absolute():
            if ".." in path.parts:
                raise ValueError(f"Parent traversal rejected: {path.name}")
            candidate = root / path
        else:
            candidate = path
        if candidate.is_absolute():
            cur = Path(candidate.anchor)
            for part in candidate.parts[1:]:
                cur = cur / part
                if cur.is_symlink():
                    raise ValueError(f"Symlink component rejected: {part}")
        else:
            cur = Path()
            for part in candidate.parts:
                cur = cur / part
                if cur.is_symlink():
                    raise ValueError(f"Symlink component rejected: {part}")
        root_resolved = root.resolve(strict=True)
        cand_resolved = candidate.resolve(strict=True)
        if not cand_resolved.is_relative_to(root_resolved):
            raise ValueError(f"Path escapes fixed root: {path.name}")
        return candidate

    if path.is_absolute():
        cur = Path(path.anchor)
        for part in path.parts[1:]:
            cur = cur / part
            if cur.is_symlink():
                raise ValueError(f"Symlink component rejected: {part}")
    else:
        cur = Path()
        for part in path.parts:
            cur = cur / part
            if cur.is_symlink():
                raise ValueError(f"Symlink component rejected: {part}")
    return path


def read_lf_bytes_strict(path: Path, root: Path | None = None) -> bytes:
    """Read a regular LF-only file strictly (rejecting symlinks, CR/CRLF, and NUL bytes)."""
    checked = reject_symlinks(path, root=root)
    if not checked.is_file():
        raise ValueError(f"Regular file required: {checked.name}")
    raw = checked.read_bytes()
    if b"\r" in raw:
        raise ValueError(f"CR/CRLF line endings rejected in {checked.name}")
    if b"\x00" in raw:
        raise ValueError(f"Embedded NUL byte rejected in {checked.name}")
    return raw


def strict_json_load(path: Path, root: Path | None = None) -> Any:
    """Load JSON strictly: reject symlinks, CR/CRLF, NUL, duplicate keys, floats, and NaN/Infinity."""
    text = read_lf_bytes_strict(path, root=root).decode("utf-8")

    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"Duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _no_const(tok: str) -> Any:
        raise ValueError(f"Disallowed JSON constant: {tok}")

    def _no_float(tok: str) -> Any:
        raise ValueError(f"Floating-point JSON number rejected: {tok}")

    return json.loads(
        text,
        object_pairs_hook=_no_dups,
        parse_constant=_no_const,
        parse_float=_no_float,
    )


def strict_json_loads_text(text: str) -> Any:
    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"Duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _no_const(tok: str) -> Any:
        raise ValueError(f"Disallowed JSON constant: {tok}")

    def _no_float(tok: str) -> Any:
        raise ValueError(f"Floating-point JSON number rejected: {tok}")

    return json.loads(
        text,
        object_pairs_hook=_no_dups,
        parse_constant=_no_const,
        parse_float=_no_float,
    )


def sha256_file_strict(path: Path, root: Path | None = None) -> str:
    raw = read_lf_bytes_strict(path, root=root)
    return hashlib.sha256(raw).hexdigest()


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
    reject_symlinks(MAC_SRC, root=REPO_ROOT)
    reject_symlinks(DIRECT_SRC, root=REPO_ROOT)
    build_dir.mkdir(parents=True, exist_ok=True)
    mac_bin = build_dir / "codetables_q2_phase8_macwilliams"
    direct_bin = build_dir / "codetables_q2_phase8_direct"
    subprocess.run(["gcc", *STRICT_CFLAGS, str(MAC_SRC), "-o", str(mac_bin)], check=True)
    subprocess.run(["gcc", *STRICT_CFLAGS, str(DIRECT_SRC), "-o", str(direct_bin)], check=True)
    return mac_bin, direct_bin


def pauli_to_xz(pauli: str) -> tuple[str, str]:
    x = "".join("1" if ch in ("X", "Y") else "0" for ch in pauli)
    z = "".join("1" if ch in ("Z", "Y") else "0" for ch in pauli)
    return x, z


def xz_to_pauli(x: str, z: str) -> str:
    lut = {("0", "0"): "I", ("1", "0"): "X", ("0", "1"): "Z", ("1", "1"): "Y"}
    return "".join(lut[(a, b)] for a, b in zip(x, z, strict=True))


def parse_entry_rows(entry: dict[str, Any]) -> list[tuple[str, str]]:
    n = entry.get("n")
    _require(_is_strict_int(n) and N_MIN <= n <= N_MAX, f"Invalid n in entry: {n!r}")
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
    if parsed_rows is not None:
        return parsed_rows
    if parsed_pauli is not None:
        return parsed_pauli
    raise ValueError("No rows parsed")


def rows_to_int_masks(rows: list[tuple[str, str]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for xs, zs in rows:
        xm = sum((1 << i) for i, ch in enumerate(xs) if ch == "1")
        zm = sum((1 << i) for i, ch in enumerate(zs) if ch == "1")
        out.append((xm, zm))
    return out


def verify_gf2_symplectic_and_rank(rows: list[tuple[str, str]], n: int) -> tuple[list[int], list[int]]:
    """Independently verify S J S^T == 0 mod 2 and exact GF(2) rank == len(rows)."""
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


def check_gf4_linear(rows: list[tuple[str, str]], rref: list[int], piv_cols: list[int], n: int) -> bool:
    """Return True iff the stabilizer group S is closed under multiplication by omega (X->Z->Y->X)."""
    for rx, rz in rows_to_int_masks(rows):
        # Multiply each qubit Pauli by omega: 1(X)->2(Z), 2(Z)->3(Y), 3(Y)->1(X) => (x', z') = (z, x ^ z)
        nx = rz
        nz = rx ^ rz
        if not in_rowspace_gf2(nx | (nz << n), rref, piv_cols):
            return False
    return True


def verify_logical_witness(
    rows: list[tuple[str, str]],
    rref: list[int],
    piv_cols: list[int],
    n: int,
    witness: Any,
    expected_d: int,
) -> None:
    if not isinstance(witness, dict):
        raise ValueError("Witness must be a JSON object")
    if set(witness.keys()) != {"x", "z", "weight"}:
        raise ValueError(f"Witness has unexpected or missing keys: {sorted(witness.keys())}")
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


def verify_equivariant_symmetry(
    rows: list[tuple[str, str]],
    rref: list[int],
    piv_cols: list[int],
    n: int,
    cycle_len: int,
    cycles: int,
    twist_lam: int = 1,
) -> bool:
    """Verify invariance under cyclic (lam=1) or GF(4)-constacyclic (lam=2,3) shift on 'cycles' blocks of length 'cycle_len'."""
    if not (_is_strict_int(cycle_len) and _is_strict_int(cycles) and _is_strict_int(twist_lam)):
        return False
    if cycle_len < 2 or cycles < 1 or cycle_len * cycles > n:
        return False
    if twist_lam not in (1, 2, 3):
        return False
    lmask = (1 << cycle_len) - 1
    fixed_mask = ((1 << n) - 1) ^ ((1 << (cycle_len * cycles)) - 1)

    for rx, rz in rows_to_int_masks(rows):
        sx = rx & fixed_mask
        sz = rz & fixed_mask
        for c in range(cycles):
            off = c * cycle_len
            seg_x = (rx >> off) & lmask
            seg_z = (rz >> off) & lmask
            wrap_x = (seg_x >> (cycle_len - 1)) & 1
            wrap_z = (seg_z >> (cycle_len - 1)) & 1
            # Apply twist_lam to the wrapped-around coordinate:
            # lam=1: (wx, wz) -> (wx, wz)
            # lam=2 (w): (wx, wz) -> (wz, wx ^ wz)
            # lam=3 (w^2): (wx, wz) -> (wx ^ wz, wx)
            if twist_lam == 2:
                nw_x, nw_z = wrap_z, wrap_x ^ wrap_z
            elif twist_lam == 3:
                nw_x, nw_z = wrap_x ^ wrap_z, wrap_x
            else:
                nw_x, nw_z = wrap_x, wrap_z
            rot_x = ((seg_x << 1) & lmask) | nw_x
            rot_z = ((seg_z << 1) & lmask) | nw_z
            sx |= rot_x << off
            sz |= rot_z << off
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


def validate_and_normalize_symmetry(entry: dict[str, Any], n: int) -> dict[str, int] | None:
    """Strictly validate symmetry geometry; required on all primary records, optional on baselines."""
    cid = entry.get("id", "<unknown>")
    role = entry.get("role")
    sym = entry.get("symmetry")
    if sym is None:
        _require(role != "record", f"Primary record {cid} missing required symmetry specification")
        return None
    _require(isinstance(sym, dict), f"{cid}: symmetry must be a JSON object")
    _require(set(sym.keys()) == {"cycle_len", "cycles", "twist_lam"}, f"{cid}: symmetry keys mismatch: {sorted(sym.keys())}")
    cycle_len = sym["cycle_len"]
    cycles = sym["cycles"]
    twist_lam = sym["twist_lam"]
    _require(
        _is_strict_int(cycle_len)
        and _is_strict_int(cycles)
        and _is_strict_int(twist_lam)
        and cycle_len >= 2
        and cycles >= 1
        and cycle_len * cycles <= n
        and twist_lam in (1, 2, 3),
        f"{cid}: invalid symmetry geometry {sym!r} for n={n}",
    )
    return {
        "cycle_len": cycle_len,
        "cycles": cycles,
        "twist_lam": twist_lam,
        "fixed_coords": n - cycle_len * cycles,
    }


def format_symmetry_label(sym: dict[str, int] | None, gf4_lin: bool, odd_add: bool) -> str | None:
    """Derive canonical human-readable symmetry label strictly from validated algebraic symmetry data."""
    if sym is None:
        return None
    cl = sym["cycle_len"]
    cy = sym["cycles"]
    lam = sym["twist_lam"]
    fixed = sym["fixed_coords"]
    geom = f"{cy}x{cl}" + (f" + {fixed} fixed" if fixed > 0 else "")
    if lam != 1:
        order_pauli = 3 * cl
        return (
            f"`GF(4)`-constacyclic length-{cl} shift "
            f"(`{geom}`, `lambda={lam}`, order {order_pauli} on Pauli space / {cl} mod `GF(4)*`)"
        )
    prefix = "Strictly additive" if odd_add else ("`GF(4)`-linear" if gf4_lin else "Additive")
    return f"{prefix} `C_{{{cl}}}` (`{geom}`)"


def certify_code_entry(
    entry: dict[str, Any],
    mac_bin: Path,
    direct_bin: Path,
    *,
    threads: int = 4,
) -> tuple[dict[str, Any], int, int]:
    """Run full dual-engine certification on a single entry. Returns (cert_dict, eng1_ms, eng2_ms)."""
    n = entry["n"]
    k = entry["k"]
    d_expected = entry["d"]
    _require(_is_strict_int(n) and _is_strict_int(k) and _is_strict_int(d_expected), "Non-int n/k/d")
    r = n - k
    rows = parse_entry_rows(entry)
    _require(len(rows) == r, f"{entry['id']}: expected {r} rows, got {len(rows)}")

    rref, piv_cols = verify_gf2_symplectic_and_rank(rows, n)
    gf4_lin = check_gf4_linear(rows, rref, piv_cols, n)
    inp = "\n".join(f"{x} {z}" for x, z in rows) + "\n"

    # Engine 1: Exact 128-bit Gray-code stabilizer enumerator + arbitrary-precision Python MacWilliams
    t0 = time.perf_counter_ns()
    p1 = subprocess.run(
        [str(mac_bin), str(n), str(r), str(threads)],
        input=inp,
        text=True,
        capture_output=True,
        check=True,
    )
    t1_ms = (time.perf_counter_ns() - t0) // 1_000_000
    m1 = strict_json_loads_text(p1.stdout)
    A = m1["A"]
    _require(isinstance(A, list) and all(_is_strict_int(v) and v >= 0 for v in A), "Malformed Engine 1 A")
    B = exact_macwilliams_b(A, n, r)
    d_mac = next(w for w in range(1, n + 1) if B[w] > A[w])
    _require(d_mac == d_expected, f"{entry['id']}: Engine 1 distance {d_mac} != expected {d_expected}")
    min_stab_wt = m1["min_stab_wt"]
    _require(_is_strict_int(min_stab_wt), "Non-int min_stab_wt")
    pure = min_stab_wt >= d_mac

    # Engine 2: Completely independent 128-bit direct centralizer middle-pivot MITM (zero MacWilliams)
    t0 = time.perf_counter_ns()
    p2 = subprocess.run(
        [str(direct_bin), str(n), str(r), str(d_expected), str(threads)],
        input=inp,
        text=True,
        capture_output=True,
        check=True,
    )
    t2_ms = (time.perf_counter_ns() - t0) // 1_000_000
    m2 = strict_json_loads_text(p2.stdout)
    _require(_strict_type_eq(m2["d_verified"], d_expected), f"{entry['id']}: Engine 2 d_verified != {d_expected}")
    _require(
        _strict_type_eq(m2["stab_counts_below_d"], A[1:d_expected]),
        f"{entry['id']}: Engine 2 stab_counts_below_d != Engine 1 A[1:d]",
    )
    _require(
        _strict_type_eq(m2["logical_counts_below_d"], [0] * (d_expected - 1)),
        f"{entry['id']}: Engine 2 found nonzero logicals below d",
    )
    witness = m2["witness"]
    _require(witness is not None, f"{entry['id']}: Engine 2 returned null witness")
    verify_logical_witness(rows, rref, piv_cols, n, witness, d_expected)

    sym_norm = validate_and_normalize_symmetry(entry, n)
    if sym_norm is not None:
        sym_verified = verify_equivariant_symmetry(
            rows, rref, piv_cols, n, sym_norm["cycle_len"], sym_norm["cycles"], sym_norm["twist_lam"]
        )
        _require(sym_verified, f"{entry['id']}: equivariant symmetry invariance failed")
    else:
        sym_verified = True
    odd_add = (r % 2 == 1) and (not gf4_lin)
    sym_label = format_symmetry_label(sym_norm, gf4_lin, odd_add)
    if entry["role"] == "record":
        _require(
            _strict_type_eq(entry.get("symmetry_label"), sym_label),
            f"{entry['id']}: symmetry_label {entry.get('symmetry_label')!r} != derived {sym_label!r}",
        )

    cert = {
        "id": entry["id"],
        "role": entry["role"],
        "n": n,
        "k": k,
        "r": r,
        "d": d_mac,
        "pure": pure,
        "min_stab_wt": min_stab_wt,
        "gf4_linear": gf4_lin,
        "odd_rank_strictly_additive": odd_add,
        "generator_sha256": generator_sha256(rows),
        "symmetry": sym_norm,
        "symmetry_label": sym_label,
        "symmetry_verified": sym_verified,
        "engine1_total_stabilizers": m1["total"],
        "engine1_A_below_d": A[1:d_mac],
        "engine1_B_below_d": B[1:d_mac],
        "engine1_A_d": A[d_mac],
        "engine1_B_d": B[d_mac],
        "engine1_logicals_at_d": B[d_mac] - A[d_mac],
        "engine1_A_full": A,
        "engine2_stab_counts_below_d": m2["stab_counts_below_d"],
        "engine2_logical_counts_below_d": m2["logical_counts_below_d"],
        "engine2_witness": witness,
        "dual_engine_agreement": True,
    }
    return cert, t1_ms, t2_ms


def run_tamper_controls(sample: dict[str, Any], mac_bin: Path, direct_bin: Path) -> dict[str, bool]:
    n = sample["n"]
    rows = parse_entry_rows(sample)
    r = len(rows)

    # 1. Non-commuting tamper: flip one bit to break commutation with row 0
    bad_rows = list(rows)
    x0, z0 = bad_rows[0]
    for idx in range(1, r):
        xi, zi = bad_rows[idx]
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
        [str(direct_bin), str(n), str(r), str(sample["d"]), "2"],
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
    sm1 = strict_json_loads_text(sp1.stdout)
    sA = sm1["A"]
    sB = exact_macwilliams_b(sA, n, r - 1)
    sd_mac = next(w for w in range(1, n + 1) if sB[w] > sA[w])
    sp2 = subprocess.run(
        [str(direct_bin), str(n), str(r - 1), str(sd_mac), "2"],
        input=sub_inp,
        text=True,
        capture_output=True,
        check=True,
    )
    sm2 = strict_json_loads_text(sp2.stdout)
    dropped_match = _strict_type_eq(sm2["d_verified"], sd_mac) and _strict_type_eq(
        sm2["stab_counts_below_d"], sA[1:sd_mac]
    )

    return {
        "tamper_noncommuting_rejected_python": py_rejected,
        "tamper_noncommuting_rejected_engine1": p1.returncode != 0,
        "tamper_noncommuting_rejected_engine2": p2.returncode != 0,
        "tamper_dropped_row_dual_engine_match": dropped_match,
    }


def propagate_closure(
    seeds: list[tuple[int, int, int]],
    *,
    n_max: int = N_MAX,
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
        cur = [((n, k), d) for (n, k), d in best.items() if d >= 3 and n <= n_max - 1]
        cur.sort(key=lambda x: x[0][0])
        ncur = len(cur)
        for i in range(ncur):
            (n1, k1), d1 = cur[i]
            if n1 + n1 > n_max:
                break
            for j in range(i, ncur):
                (n2, k2), d2 = cur[j]
                ns = n1 + n2
                if ns > n_max:
                    break
                ks = k1 + k2
                ds = d1 if d1 < d2 else d2
                if ds > best.get((ns, ks), 0):
                    best[(ns, ks)] = ds
                    changed = True
    return best


def propagate_standard(seeds: list[tuple[int, int, int]], n_max: int = N_MAX) -> dict[tuple[int, int], int]:
    return propagate_closure(seeds, n_max=n_max, include_classical_shorten=False)


def validate_pin_prior_and_records(
    pin: Any,
    pa: Any,
    rec: Any,
    *,
    enforce_expected_portfolio: bool = True,
) -> tuple[dict[str, int], dict[str, int], set[tuple[int, int, int]]]:
    _require(isinstance(pin, dict), "codetables_q2_pin.json must be a JSON object")
    _require(
        _strict_type_eq(pin.get("schema_version"), 1)
        and _strict_type_eq(pin.get("q_code"), 4)
        and _strict_type_eq(pin.get("alphabet_size"), 2),
        "codetables_q2_pin.json schema/alphabet mismatch",
    )
    _require(
        _strict_type_eq(pin.get("n_min"), N_MIN) and _strict_type_eq(pin.get("n_max"), N_MAX),
        f"codetables_q2_pin.json must cover n={N_MIN}..{N_MAX}",
    )
    table_sha = _validate_sha256(pin.get("table_html_sha256"), "pin.table_html_sha256")
    _validate_sha256(pin.get("baseline_html_sha256"), "pin.baseline_html_sha256")
    _validate_date(pin.get("fetched_utc"), UTC_TS_RE, "%Y-%m-%dT%H:%M:%SZ", "pin.fetched_utc")
    _validate_date(pin.get("table_last_change"), DMY_DATE_RE, "%d.%m.%Y", "pin.table_last_change")
    _validate_date(
        pin.get("baseline_cell_footer_last_change"),
        DMY_DATE_RE,
        "%d.%m.%Y",
        "pin.baseline_cell_footer_last_change",
    )
    _validate_date(pin.get("baseline_last_modified"), ISO_DATE_RE, "%Y-%m-%d", "pin.baseline_last_modified")

    cells = pin.get("cells")
    _require(
        isinstance(cells, dict)
        and _strict_type_eq(pin.get("cell_count"), len(cells))
        and set(cells) == EXPECTED_GRID_KEYS,
        f"codetables_q2_pin.json must contain exact {len(EXPECTED_GRID_KEYS)}-cell grid for {N_MIN}<=n<={N_MAX}",
    )
    for key, cell in cells.items():
        _require(isinstance(cell, dict), f"Malformed cell at {key}")
        n_s, k_s = key.split(",")
        n_i, k_i = int(n_s), int(k_s)
        d_lo, d_hi = cell.get("d_lower"), cell.get("d_upper")
        _require(_strict_type_eq(cell.get("n"), n_i) and _strict_type_eq(cell.get("k"), k_i), f"Cell coord mismatch at {key}")
        _require(_is_strict_int(d_lo) and _is_strict_int(d_hi) and 1 <= d_lo <= d_hi <= n_i, f"Invalid bounds at {key}")
        exp_raw = str(d_lo) if d_lo == d_hi else f"{d_lo}-{d_hi}"
        _require(cell.get("raw") == exp_raw, f"Non-canonical raw bound {cell.get('raw')!r} at {key}")

    pin_base = pin.get("baseline")
    _require(
        isinstance(pin_base, dict)
        and _strict_type_eq(pin_base.get("n"), 25)
        and _strict_type_eq(pin_base.get("k"), 5)
        and _strict_type_eq(pin_base.get("d"), 7)
        and _strict_type_eq(pin_base.get("q"), 2)
        and isinstance(pin_base.get("rows"), list)
        and len(pin_base["rows"]) == 20,
        "codetables_q2_pin.json baseline [[25,5,7]]_2 malformed",
    )

    cand_pages = pin.get("candidate_cell_pages")
    _require(isinstance(cand_pages, dict), "codetables_q2_pin.json candidate_cell_pages must be a dict")
    for key, page in cand_pages.items():
        _require(key in cells and isinstance(page, dict), f"Invalid candidate_cell_pages entry {key}")
        cell = cells[key]
        _require(
            _strict_type_eq(page.get("n"), cell["n"])
            and _strict_type_eq(page.get("k"), cell["k"])
            and _strict_type_eq(page.get("d_lower"), cell["d_lower"])
            and _strict_type_eq(page.get("d_upper"), cell["d_upper"])
            and _strict_type_eq(
                page.get("url"),
                f"https://www.codetables.de/QECC/QECC.php?q=4&n={cell['n']}&k={cell['k']}",
            ),
            f"Candidate cell page {key} bounds or URL mismatch with pinned table",
        )
        _validate_sha256(page.get("html_sha256"), f"candidate_cell_pages[{key}].html_sha256")
        _validate_date(
            page.get("cell_footer_last_change"),
            DMY_DATE_RE,
            "%d.%m.%Y",
            f"candidate_cell_pages[{key}].cell_footer_last_change",
        )
        if page.get("last_modified"):
            _validate_date(page.get("last_modified"), ISO_DATE_RE, "%Y-%m-%d", f"candidate_cell_pages[{key}].last_modified")

    _require(isinstance(pa, dict), "prior_art_pin.json must be a JSON object")
    _require(
        _strict_type_eq(pa.get("schema_version"), 1)
        and _strict_type_eq(pa.get("q"), 2)
        and _strict_type_eq(pa.get("n_max"), N_MAX),
        "prior_art_pin.json schema/q/n_max mismatch",
    )
    _require(
        _validate_sha256(pa.get("codetables_pin_sha256"), "prior_art.codetables_pin_sha256") == table_sha,
        "prior_art_pin.json codetables_pin_sha256 mismatch with pin table_html_sha256",
    )
    _validate_date(pa.get("cutoff_date"), ISO_DATE_RE, "%Y-%m-%d", "prior_art.cutoff_date")
    _require(
        _strict_type_eq(pa.get("cutoff_date"), EXPECTED_CUTOFF_DATE),
        f"prior_art_pin.json cutoff_date mismatch: got {pa.get('cutoff_date')!r}, expected {EXPECTED_CUTOFF_DATE!r}",
    )

    sources = pa.get("sources")
    _require(isinstance(sources, list) and len(sources) > 0, "prior_art_pin.json sources must be a non-empty list")
    seen_src_ids: set[str] = set()
    seed_union: set[tuple[int, int, int]] = set()
    for src in sources:
        _require(isinstance(src, dict), "Each prior-art source must be an object")
        sid = src.get("id")
        _require(isinstance(sid, str) and bool(sid) and sid not in seen_src_ids, f"Missing/dup source id: {sid!r}")
        seen_src_ids.add(sid)
        for req_s in ("label", "url", "pinned_ref", "extraction_mode"):
            _require(isinstance(src.get(req_s), str) and bool(src[req_s].strip()), f"Source {sid} missing {req_s}")
        s_codes = src.get("strictly_beating_codes")
        _require(isinstance(s_codes, list), f"Source {sid} strictly_beating_codes must be a list")
        s_set: set[tuple[int, int, int]] = set()
        for t in s_codes:
            _require(isinstance(t, list) and len(t) == 3 and all(_is_strict_int(x) for x in t), f"Malformed triple {t!r}")
            tn, tk, td = t
            key = f"{tn},{tk}"
            _require(key in cells and cells[key]["d_lower"] < td <= tn, f"Triple {t} in {sid} does not beat {key}")
            tup = (tn, tk, td)
            _require(tup not in s_set, f"Duplicate triple {t} in source {sid}")
            s_set.add(tup)
        _require(_strict_type_eq(src.get("strictly_beating_codetables_count"), len(s_set)), f"Source {sid} count mismatch")
        _require(
            _is_strict_int(src.get("total_q2_n_le_128")) and src["total_q2_n_le_128"] >= len(s_set),
            f"Source {sid} total_q2_n_le_128 invalid",
        )
        seed_union |= s_set

    raw_seeds = pa.get("direct_seeds")
    _require(isinstance(raw_seeds, list), "prior_art_pin.json direct_seeds must be a list")
    parsed_direct: list[tuple[int, int, int]] = []
    for t in raw_seeds:
        _require(isinstance(t, list) and len(t) == 3 and all(_is_strict_int(x) for x in t), f"Malformed direct_seeds: {t!r}")
        parsed_direct.append((t[0], t[1], t[2]))
    _require(
        len(parsed_direct) == len(set(parsed_direct))
        and set(parsed_direct) == seed_union
        and _strict_type_eq(pa.get("direct_seed_count"), len(seed_union)),
        "prior_art_pin.json direct_seeds / direct_seed_count do not match source union",
    )

    seed_list = sorted(seed_union)
    std_raw = propagate_closure(seed_list, n_max=N_MAX, include_classical_shorten=False)
    cons_raw = propagate_closure(seed_list, n_max=N_MAX, include_classical_shorten=True)
    recomp_std = {
        f"{n},{k}": d for (n, k), d in sorted(std_raw.items()) if d > cells[f"{n},{k}"]["d_lower"]
    }
    recomp_cons = {
        f"{n},{k}": d for (n, k), d in sorted(cons_raw.items()) if d > cells[f"{n},{k}"]["d_lower"]
    }
    _require(
        _strict_type_eq(pa.get("standard_propagation_improved_cells"), recomp_std)
        and _strict_type_eq(pa.get("standard_propagation_improved_count"), len(recomp_std)),
        "prior_art_pin.json standard_propagation_improved_cells mismatch",
    )
    _require(
        _strict_type_eq(pa.get("conservative_propagation_improved_cells"), recomp_cons)
        and _strict_type_eq(pa.get("conservative_propagation_improved_count"), len(recomp_cons)),
        "prior_art_pin.json conservative_propagation_improved_cells mismatch",
    )

    _require(
        isinstance(rec, dict) and _strict_type_eq(rec.get("schema_version"), 1) and _strict_type_eq(rec.get("q"), 2),
        "records.json schema/q mismatch",
    )
    _require(
        _validate_sha256(rec.get("codetables_pin_sha256"), "records.codetables_pin_sha256") == table_sha,
        "records.json codetables_pin_sha256 mismatch",
    )
    codes = rec.get("codes")
    _require(isinstance(codes, list) and len(codes) > 0, "records.json must contain a non-empty 'codes' list")

    seen_ids: set[str] = set()
    seen_record_nk: set[tuple[int, int]] = set()
    baseline_ids: list[str] = []
    record_ids: list[str] = []
    found_base_25_5 = False
    for entry in codes:
        _require(isinstance(entry, dict), "Each entry in records.json must be an object")
        cid = entry.get("id")
        _require(isinstance(cid, str) and bool(cid) and cid not in seen_ids, f"Missing/dup ID: {cid!r}")
        seen_ids.add(cid)
        role = entry.get("role")
        _require(role in ("baseline", "record"), f"Invalid role {role!r} for {cid}")
        n_v, k_v, d_v = entry.get("n"), entry.get("k"), entry.get("d")
        _require(_is_strict_int(n_v) and _is_strict_int(k_v) and _is_strict_int(d_v), f"Non-int n/k/d for {cid}")
        key = f"{n_v},{k_v}"
        _require(key in cells, f"Cell ({n_v},{k_v}) for {cid} outside pinned grid")
        rows = parse_entry_rows(entry)
        _require(len(rows) == n_v - k_v, f"{cid}: expected {n_v - k_v} rows, got {len(rows)}")
        validate_and_normalize_symmetry(entry, n_v)
        if role == "record":
            _require((n_v, k_v) not in seen_record_nk, f"Duplicate record cell ({n_v},{k_v}) for {cid}")
            seen_record_nk.add((n_v, k_v))
            _require(key in cand_pages, f"Primary record {cid} missing pinned QECC.php cell page in codetables_q2_pin.json")
            if enforce_expected_portfolio and cid in EXPECTED_RECORD_SPECS:
                exp_n, exp_k, exp_d = EXPECTED_RECORD_SPECS[cid]
                _require(
                    _strict_type_eq((n_v, k_v, d_v), (exp_n, exp_k, exp_d)),
                    f"Record {cid} parameter mismatch: got ({n_v},{k_v},{d_v}), expected ({exp_n},{exp_k},{exp_d})",
                )
            record_ids.append(cid)
        else:
            baseline_ids.append(cid)
            if cid in EXPECTED_BASELINE_SPECS:
                exp_n, exp_k, exp_d, exp_sha = EXPECTED_BASELINE_SPECS[cid]
                _require(
                    _strict_type_eq((n_v, k_v, d_v), (exp_n, exp_k, exp_d)),
                    f"Baseline {cid} parameter mismatch: got ({n_v},{k_v},{d_v}), expected ({exp_n},{exp_k},{exp_d})",
                )
                _require(
                    _strict_type_eq(generator_sha256(rows), exp_sha),
                    f"Baseline {cid} generator_sha256 mismatch (substituted baseline rejected)",
                )
        if cid == "baseline_25_5_7":
            _require(
                _strict_type_eq(n_v, pin_base["n"])
                and _strict_type_eq(k_v, pin_base["k"])
                and _strict_type_eq(d_v, pin_base["d"])
                and _strict_type_eq(entry.get("rows"), pin_base["rows"]),
                "baseline_25_5_7 parameters/rows mismatch with pin",
            )
            found_base_25_5 = True
    _require(found_base_25_5, "records.json is missing baseline_25_5_7 bound to codetables_q2_pin.json")

    if enforce_expected_portfolio and EXPECTED_BASELINE_IDS and EXPECTED_RECORD_IDS:
        _require(
            tuple(baseline_ids) == EXPECTED_BASELINE_IDS,
            f"Baseline portfolio completeness mismatch: got {tuple(baseline_ids)}, expected {EXPECTED_BASELINE_IDS}",
        )
        _require(
            tuple(record_ids) == EXPECTED_RECORD_IDS,
            f"Record portfolio completeness mismatch: got {tuple(record_ids)}, expected {EXPECTED_RECORD_IDS}",
        )

    return recomp_std, recomp_cons, seed_union


def verify_mutual_independence(records: list[dict[str, Any]], n_max: int = N_MAX) -> list[str]:
    """Return list of violations if any record is derivable from the others via standard propagation."""
    violations: list[str] = []
    triples = [(r["n"], r["k"], r["d"]) for r in records]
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
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--ids", nargs="+", help="Optional subset of unique known IDs (dry-run only)")
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument("--write", action="store_true", help="Write deterministic certificates.json")
    mode_group.add_argument("--check", action="store_true", help="Verify against committed certificates.json")
    mode_group.add_argument("--replay", action="store_true", help="Alias for --check with strict type-sensitive replay")
    args = parser.parse_args(argv)

    is_check = args.check or args.replay
    _require(1 <= args.threads <= 16, f"Invalid --threads {args.threads} (must be in 1..16)")
    if args.ids is not None and (args.write or is_check):
        raise ValueError("--ids cannot be combined with --write, --check, or --replay")

    pin = strict_json_load(args.pin, root=REPO_ROOT if args.pin.resolve().is_relative_to(REPO_ROOT) else None)
    pa = strict_json_load(args.prior_art, root=REPO_ROOT if args.prior_art.resolve().is_relative_to(REPO_ROOT) else None)
    rec = strict_json_load(args.records, root=REPO_ROOT if args.records.resolve().is_relative_to(REPO_ROOT) else None)
    std_imp, cons_imp, seed_union = validate_pin_prior_and_records(
        pin, pa, rec, enforce_expected_portfolio=(args.ids is None)
    )

    codes = rec["codes"]
    primary = [c for c in codes if c["role"] == "record"]
    indep_violations = verify_mutual_independence(primary, n_max=pin["n_max"])
    if indep_violations:
        raise ValueError("Mutual independence FAILED:\n  " + "\n  ".join(indep_violations))

    nonex = {(x["n"], x["k"]): x["d_upper_proven"] for x in pa.get("nonexistence_upper_bounds", [])}
    for c in primary:
        n_v, k_v, d_v = c["n"], c["k"], c["d"]
        key = f"{n_v},{k_v}"
        cell = pin["cells"][key]
        ub = min(cell["d_upper"], nonex.get((n_v, k_v), cell["d_upper"]))
        _require(cell["d_lower"] < d_v <= ub, f"{c['id']}: d={d_v} not strictly beating {cell} within ub={ub}")
        _require(
            not any(sn == n_v and sk == k_v and sd >= d_v for (sn, sk, sd) in seed_union),
            f"{c['id']}: directly collides with direct seed in prior_art_pin.json",
        )
        _require(
            std_imp.get(key, 0) < d_v and cons_imp.get(key, 0) < d_v,
            f"{c['id']}: overlaps recomputed prior-art closure",
        )

    entries = codes
    if args.ids is not None:
        _require(len(args.ids) == len(set(args.ids)), "Duplicate IDs passed to --ids")
        by_id = {e["id"]: e for e in entries}
        unknown = [cid for cid in args.ids if cid not in by_id]
        _require(not unknown, f"Unknown record ID(s) in --ids: {unknown}")
        want = set(args.ids)
        entries = [e for e in entries if e["id"] in want]

    with tempfile.TemporaryDirectory(prefix="q2_p8_cert_") as td:
        mac_bin, direct_bin = compile_engines(Path(td))
        certs: list[dict[str, Any]] = []
        for entry in entries:
            cert, t1_ms, t2_ms = certify_code_entry(entry, mac_bin, direct_bin, threads=args.threads)
            certs.append(cert)
            print(
                f"CERTIFIED {cert['id']:24s} [[{cert['n']},{cert['k']},{cert['d']}]]_2 "
                f"pure={cert['pure']} (min_stab={cert['min_stab_wt']}) "
                f"odd_add={cert['odd_rank_strictly_additive']} "
                f"B_d-A_d={cert['engine1_logicals_at_d']} "
                f"Eng1={t1_ms}ms Eng2={t2_ms}ms",
                flush=True,
            )
        sample = min(entries, key=lambda e: e["n"] - e["k"])
        tamper = run_tamper_controls(sample, mac_bin, direct_bin)

    out_obj: dict[str, Any] = {
        "schema_version": 1,
        "q": 2,
        "n_max": pin["n_max"],
        "codetables_pin_sha256": pin["table_html_sha256"],
        "codetables_pin_json_sha256": sha256_file_strict(args.pin),
        "baseline_html_sha256": pin["baseline_html_sha256"],
        "prior_art_pin_sha256": sha256_file_strict(args.prior_art),
        "compiler_flags": list(STRICT_CFLAGS),
        "engine_sources": {
            "scripts/codetables_q2_phase8_macwilliams.c": sha256_file_strict(MAC_SRC, root=REPO_ROOT),
            "scripts/codetables_q2_phase8_direct.c": sha256_file_strict(DIRECT_SRC, root=REPO_ROOT),
        },
        "prior_art_direct_seeds": pa["direct_seed_count"],
        "prior_art_standard_cells": pa["standard_propagation_improved_count"],
        "prior_art_conservative_cells": pa["conservative_propagation_improved_count"],
        "expected_baseline_count": len([c for c in certs if c["role"] == "baseline"]),
        "expected_record_count": len([c for c in certs if c["role"] == "record"]),
        "mutual_independence_verified": True,
        "zero_prior_art_overlap_verified": True,
        "tamper_controls": tamper,
        "certificates": certs,
    }
    rendered = json.dumps(out_obj, indent=2, sort_keys=True) + "\n"
    rendered_bytes = rendered.encode("utf-8")

    if args.write:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_bytes(rendered_bytes)
        print(f"Wrote {len(certs)} deterministic dual-engine certificates to {args.out}")
        return 0
    if is_check:
        committed_root = REPO_ROOT if args.out.resolve().is_relative_to(REPO_ROOT) else None
        committed_bytes = read_lf_bytes_strict(args.out, root=committed_root)
        committed_obj = strict_json_load(args.out, root=committed_root)
        _require(_strict_type_eq(committed_obj, out_obj), f"Type-sensitive replay mismatch against {args.out.name}")
        _require(committed_bytes == rendered_bytes, f"Raw byte mismatch against {args.out.name}")
        print(f"DUAL-ENGINE REPLAY PASS: {args.out.name} matches fresh verification type-sensitively and byte-for-byte.")
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
