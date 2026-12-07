#!/usr/bin/env python3
"""Construct, dual-engine exact-certify, and package 12 exact-optimal q=8 (GF(64)) stabilizer records.

Produces:
  - data/codetables_q8/records.json
  - data/codetables_q8/certificates.json

All 12 primary records are pure GF(64)-linear Hermitian stabilizer codes derived from
the maximal supersingular elliptic curve E: y^2 + y = x^3 over GF(64) (#E(GF(64)) = 81):
  - [[71, 59, 6]]_8 .. [[80, 68, 6]]_8 (10 affine weighted elliptic AG codes, L(6 P_inf))
  - [[81, 69, 6]]_8 (full 81-point weighted elliptic AG code, pole-free divisor 3(x + 2)_0)
  - [[81, 71, 5]]_8 (full 81-point weighted elliptic AG code, pole-free divisor (x + 2)_0 + (y + 6)_0)

Every record strictly beats live codetables.de and closes the exact optimal upper bound
d = d_upper, has zero direct or propagation-implied overlap with prior_art_pin.json
(both standard and ultra-conservative closures), and is mutually independent of all
other primary records under standard quantum propagation rules.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data" / "codetables_q8"
PIN_PATH = DATA_DIR / "codetables_q8_pin.json"
PRIOR_ART_PATH = DATA_DIR / "prior_art_pin.json"
RECORDS_PATH = DATA_DIR / "records.json"
CERTS_PATH = DATA_DIR / "certificates.json"
ENG1_SRC = REPO_ROOT / "scripts" / "codetables_q8_macwilliams.c"
ENG2_SRC = REPO_ROOT / "scripts" / "codetables_q8_direct.c"

GF64_POLY = 0x5B  # u^6 + u^4 + u^3 + u + 1 (Conway polynomial for GF(2^6))
GF8_POLY = 0x0B   # w^3 + w + 1 (Conway polynomial for GF(2^3))

STRICT_CFLAGS = [
    "-std=c11",
    "-O3",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-DNDEBUG",
    "-fsanitize=undefined",
    "-fno-sanitize-recover=undefined",
    "-pthread",
]

RAW_BOUND_RE = re.compile(r"\A(\d+)(?:\s*-\s*(\d+))?\Z")
SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
DATE_DMY_RE = re.compile(r"\A\d{2}\.\d{2}\.\d{4}\Z")
DATE_YMD_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
HEX_SHORT_RE = re.compile(r"\A[0-9a-f]{7,40}\Z")


def require_nonempty_pattern(val: object, pat: re.Pattern[str], name: str) -> str:
    if not isinstance(val, str) or pat.fullmatch(val) is None:
        raise RuntimeError(f"{name}: invalid or missing value {val!r}")
    return val


def require_strict_int(val: object, name: str) -> int:
    if not isinstance(val, int) or isinstance(val, bool):
        raise RuntimeError(f"{name}: expected int, got {val!r}")
    return val


def require(cond: bool, msg: str) -> None:
    """Fail-closed validation helper that remains active under python -O / PYTHONOPTIMIZE."""
    if not cond:
        raise RuntimeError(msg)


def strip_elapsed(obj: object) -> object:
    """Recursively remove non-deterministic elapsed_s timing fields for deterministic checks."""
    if isinstance(obj, dict):
        return {k: strip_elapsed(v) for k, v in obj.items() if k != "elapsed_s"}
    if isinstance(obj, list):
        return [strip_elapsed(v) for v in obj]
    return obj


class GF64:
    """Exact arithmetic for GF(64) = GF(2)[u]/(u^6 + u^4 + u^3 + u + 1) and subfield GF(8)."""

    def __init__(self) -> None:
        self.exp64 = [0] * 128
        self.log64 = [-1] * 64
        x = 1
        for i in range(63):
            self.exp64[i] = x
            self.exp64[i + 63] = x
            self.log64[x] = i
            x <<= 1
            if x & 64:
                x ^= GF64_POLY
        require(x == 1 and len(set(self.exp64[:63])) == 63, "GF(64) generator failed order-63 check")

        self.gf8_elts = [0] + [self.exp64[9 * k] for k in range(7)]
        self.gf8_set = set(self.gf8_elts)
        self.u = self.exp64[1]
        self.w = self.exp64[9]  # primitive element of GF(8), satisfies w^3 + w + 1 = 0
        require((self.mul(self.mul(self.w, self.w), self.w) ^ self.w ^ 1) == 0, "GF(8) primitive relation failed")

        # Map between GF(8) subfield embedded in GF(64) and standard 0..7 polynomial reps of GF(8)
        self.gf8_to_sub: list[int] = [0] * 8
        self.sub_to_gf8: dict[int, int] = {0: 0}
        # 0->0, 1->1, 2->w, 3->w+1, 4->w^2, ...
        w_pows = [1, self.w, self.mul(self.w, self.w)]
        for v in range(8):
            elt = 0
            for bit in range(3):
                if (v >> bit) & 1:
                    elt ^= w_pows[bit]
            self.gf8_to_sub[v] = elt
            self.sub_to_gf8[elt] = v
        require(len(self.sub_to_gf8) == 8, "GF(8) subfield bijection check failed")

        # Basis splitting x = a + u * b with a, b in GF(8)
        self.u_diff_inv = self.inv(self.u ^ self.frob(self.u))

        # Self-dual basis of GF(8)/GF(2): {w^3, w^5, w^6} (in 0..7 reps: w^3=3, w^5=7, w^6=5)
        self.self_dual_basis_gf8 = [self.gf8_pow_int(3), self.gf8_pow_int(5), self.gf8_pow_int(6)]
        for i, ei in enumerate(self.self_dual_basis_gf8):
            for j, ej in enumerate(self.self_dual_basis_gf8):
                expected = 1 if i == j else 0
                require(
                    self.gf8_tr_int(self.gf8_mul_int(ei, ej)) == expected,
                    f"GF(8) self-dual basis check failed at ({i},{j})",
                )

    def mul(self, a: int, b: int) -> int:
        if a == 0 or b == 0:
            return 0
        return self.exp64[self.log64[a] + self.log64[b]]

    def inv(self, a: int) -> int:
        require(a != 0, "Division by zero in GF(64)")
        return self.exp64[(63 - self.log64[a]) % 63]

    def frob(self, a: int) -> int:
        if a == 0:
            return 0
        return self.exp64[(self.log64[a] * 8) % 63]

    def pow(self, a: int, e: int) -> int:
        if a == 0:
            return 1 if e == 0 else 0
        return self.exp64[(self.log64[a] * e) % 63]

    def split_gf8_sub(self, x: int) -> tuple[int, int]:
        b = self.mul(x ^ self.frob(x), self.u_diff_inv)
        a = x ^ self.mul(self.u, b)
        return a, b

    def split_gf8_int(self, x: int) -> tuple[int, int]:
        a, b = self.split_gf8_sub(x)
        return self.sub_to_gf8[a], self.sub_to_gf8[b]

    def ninth_root(self, a_sub: int) -> int:
        require(a_sub in self.gf8_set and a_sub != 0, f"Invalid GF(8)* element {a_sub} for ninth root")
        e = self.log64[a_sub]
        require(e % 9 == 0, f"Log {e} not divisible by 9")
        return self.exp64[e // 9]

    @staticmethod
    def gf8_mul_int(a: int, b: int) -> int:
        res = 0
        for _ in range(3):
            if b & 1:
                res ^= a
            a <<= 1
            if a & 8:
                a ^= GF8_POLY
            b >>= 1
        return res

    @classmethod
    def gf8_pow_int(cls, e: int) -> int:
        v = 1
        for _ in range(e):
            v = cls.gf8_mul_int(v, 2)
        return v

    @classmethod
    def gf8_tr_int(cls, a: int) -> int:
        a2 = cls.gf8_mul_int(a, a)
        a4 = cls.gf8_mul_int(a2, a2)
        return a ^ a2 ^ a4

    def gf8_to_sd_bits(self, a: int) -> list[int]:
        """Coordinates of a in GF(8) with respect to self-dual basis {e0, e1, e2}: c_i = Tr(a * e_i)."""
        return [self.gf8_tr_int(self.gf8_mul_int(a, e)) for e in self.self_dual_basis_gf8]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_hermitian_hso_and_rank(F: GF64, H: list[list[int]]) -> tuple[bool, int]:
    r, n = len(H), len(H[0])
    for a in range(r):
        for b in range(a, r):
            acc = 0
            for j in range(n):
                acc ^= F.mul(H[a][j], F.frob(H[b][j]))
            if acc != 0:
                return False, -1
    M = [row[:] for row in H]
    row_i = 0
    for col in range(n):
        if row_i == r:
            break
        piv = next((rr for rr in range(row_i, r) if M[rr][col] != 0), None)
        if piv is None:
            continue
        M[row_i], M[piv] = M[piv], M[row_i]
        iv = F.inv(M[row_i][col])
        M[row_i] = [F.mul(v, iv) for v in M[row_i]]
        for rr in range(r):
            if rr != row_i and M[rr][col] != 0:
                f = M[rr][col]
                M[rr] = [M[rr][c] ^ F.mul(f, M[row_i][c]) for c in range(n)]
        row_i += 1
    return True, row_i


def verify_symplectic_conversions(F: GF64, H: list[list[int]]) -> dict[str, object]:
    """Convert r x n GF(64) H to 2r x 2n GF(8)-symplectic and 6r x 6n GF(2)-symplectic matrices."""
    r, n = len(H), len(H[0])
    # 1) 2r x 2n over GF(8): rows are {h, u*h} split into (a | b) in GF(8)^n x GF(8)^n
    S8_X: list[list[int]] = []
    S8_Z: list[list[int]] = []
    for row in H:
        for mult in (1, F.u):
            xs: list[int] = []
            zs: list[int] = []
            for val in row:
                a, b = F.split_gf8_int(F.mul(mult, val))
                xs.append(a)
                zs.append(b)
            S8_X.append(xs)
            S8_Z.append(zs)
    s8_rows = len(S8_X)
    require(s8_rows == 2 * r, f"Expected {2 * r} GF(8) rows, got {s8_rows}")

    # Check exact GF(8)-symplectic isotropy: sum_j (X_a[j]*Z_b[j] + Z_a[j]*X_b[j]) == 0 in GF(8)
    for a in range(s8_rows):
        for b in range(a, s8_rows):
            acc = 0
            for j in range(n):
                acc ^= F.gf8_mul_int(S8_X[a][j], S8_Z[b][j]) ^ F.gf8_mul_int(S8_Z[a][j], S8_X[b][j])
            require(acc == 0, f"GF(8) symplectic isotropy failed at ({a},{b})")

    # Check exact GF(8) rank == 2r
    M8 = [S8_X[i] + S8_Z[i] for i in range(s8_rows)]
    # GF(8) inverse table
    gf8_inv = [0] * 8
    for a in range(1, 8):
        for b in range(1, 8):
            if F.gf8_mul_int(a, b) == 1:
                gf8_inv[a] = b
    rk8 = 0
    for col in range(2 * n):
        if rk8 == s8_rows:
            break
        piv = next((rr for rr in range(rk8, s8_rows) if M8[rr][col] != 0), None)
        if piv is None:
            continue
        M8[rk8], M8[piv] = M8[piv], M8[rk8]
        iv = gf8_inv[M8[rk8][col]]
        M8[rk8] = [F.gf8_mul_int(v, iv) for v in M8[rk8]]
        for rr in range(s8_rows):
            if rr != rk8 and M8[rr][col] != 0:
                f = M8[rr][col]
                M8[rr] = [M8[rr][c] ^ F.gf8_mul_int(f, M8[rk8][c]) for c in range(2 * n)]
        rk8 += 1
    require(rk8 == 2 * r, f"Expected GF(8) rank {2 * r}, got {rk8}")

    # 2) 6r x 6n over GF(2) via self-dual basis {w^3, w^5, w^6} of GF(8)/GF(2)
    S2_X: list[int] = []
    S2_Z: list[int] = []
    for i in range(s8_rows):
        for e in F.self_dual_basis_gf8:
            xb = 0
            zb = 0
            for j in range(n):
                ex = F.gf8_to_sd_bits(F.gf8_mul_int(e, S8_X[i][j]))
                ez = F.gf8_to_sd_bits(F.gf8_mul_int(e, S8_Z[i][j]))
                for bit in range(3):
                    if ex[bit]:
                        xb |= 1 << (3 * j + bit)
                    if ez[bit]:
                        zb |= 1 << (3 * j + bit)
            S2_X.append(xb)
            S2_Z.append(zb)
    s2_rows = len(S2_X)
    require(s2_rows == 6 * r, f"Expected {6 * r} GF(2) rows, got {s2_rows}")

    for a in range(s2_rows):
        for b in range(a, s2_rows):
            ip = ((S2_X[a] & S2_Z[b]).bit_count() ^ (S2_Z[a] & S2_X[b]).bit_count()) & 1
            require(ip == 0, f"GF(2) symplectic isotropy failed at ({a},{b})")

    # Exact GF(2) rank of 6r x 6n matrix
    basis2: list[int] = []
    for i in range(s2_rows):
        v = (S2_X[i] << (3 * n)) | S2_Z[i]
        for b in basis2:
            v = min(v, v ^ b)
        if v:
            basis2.append(v)
    rk2 = len(basis2)
    require(rk2 == 6 * r, f"Expected GF(2) rank {6 * r}, got {rk2}")
    return {
        "gf8_symplectic_shape": [2 * r, 2 * n],
        "gf8_symplectic_rank": rk8,
        "gf8_symplectic_isotropic": True,
        "gf2_symplectic_shape": [6 * r, 6 * n],
        "gf2_symplectic_rank": rk2,
        "gf2_symplectic_isotropic": True,
    }


def verify_witness_python(
    F: GF64,
    H: list[list[int]],
    pos: list[int],
    val: list[int],
    expected_w: int | None = None,
) -> bool:
    r, n = len(H), len(H[0])
    if len(pos) == 0 or len(pos) != len(val) or len(set(pos)) != len(pos):
        return False
    if expected_w is not None and len(pos) != expected_w:
        return False
    if any(not isinstance(p, int) or isinstance(p, bool) or p < 0 or p >= n for p in pos):
        return False
    if any(not isinstance(v, int) or isinstance(v, bool) or v < 1 or v >= 64 for v in val):
        return False
    # 1) H * (v^{(8)})^T == 0
    for i in range(r):
        acc = 0
        for p, v in zip(pos, val):
            acc ^= F.mul(H[i][p], F.frob(v))
        if acc != 0:
            return False
    # 2) v not in rowspace(H): rank([H; v]) == r + 1
    v_full = [0] * n
    for p, v in zip(pos, val):
        v_full[p] = v
    M = [row[:] for row in H] + [v_full]
    row_i = 0
    for col in range(n):
        if row_i == r + 1:
            break
        piv = next((rr for rr in range(row_i, r + 1) if M[rr][col] != 0), None)
        if piv is None:
            continue
        M[row_i], M[piv] = M[piv], M[row_i]
        iv = F.inv(M[row_i][col])
        M[row_i] = [F.mul(x, iv) for x in M[row_i]]
        for rr in range(r + 1):
            if rr != row_i and M[rr][col] != 0:
                f = M[rr][col]
                M[rr] = [M[rr][c] ^ F.mul(f, M[row_i][c]) for c in range(n)]
        row_i += 1
    return row_i == r + 1


def macwilliams_q64_prefix(A: list[int], n: int, max_j: int) -> list[int]:
    """Exact arbitrary-precision integer quantum MacWilliams B_0..B_{max_j} over Q = 64."""
    total = sum(A)
    B: list[int] = []
    for j in range(max_j + 1):
        acc = 0
        for i, ai in enumerate(A):
            if ai == 0:
                continue
            k_ji = 0
            for t in range(min(i, j) + 1):
                if j - t <= n - i:
                    term = (63 ** (j - t)) * math.comb(i, t) * math.comb(n - i, j - t)
                    k_ji += -term if (t & 1) else term
            acc += ai * k_ji
        require(total > 0 and acc % total == 0, f"MacWilliams B[{j}] non-integer")
        B.append(acc // total)
    return B


def solve_hermitian_weights(F: GF64, G: list[list[int]], seed: int) -> list[int]:
    """Deterministically find v in (GF(64)^*)^n making G * diag(v) Hermitian self-orthogonal."""
    r, n = len(G), len(G[0])
    eqs: list[list[int]] = []
    for i in range(r):
        eqs.append([F.mul(G[i][k], F.frob(G[i][k])) for k in range(n)])
        for j in range(i + 1, r):
            ra: list[int] = []
            rb: list[int] = []
            for k in range(n):
                a, b = F.split_gf8_sub(F.mul(G[i][k], F.frob(G[j][k])))
                ra.append(a)
                rb.append(b)
            eqs.append(ra)
            eqs.append(rb)

    M = [row[:] for row in eqs]
    m = len(M)
    piv_cols: list[int] = []
    row_i = 0
    for col in range(n):
        if row_i == m:
            break
        piv = next((rr for rr in range(row_i, m) if M[rr][col] != 0), None)
        if piv is None:
            continue
        M[row_i], M[piv] = M[piv], M[row_i]
        iv = F.inv(M[row_i][col])
        M[row_i] = [F.mul(v, iv) for v in M[row_i]]
        for rr in range(m):
            if rr != row_i and M[rr][col] != 0:
                f = M[rr][col]
                M[rr] = [M[rr][c] ^ F.mul(f, M[row_i][c]) for c in range(n)]
        piv_cols.append(col)
        row_i += 1

    piv_set = set(piv_cols)
    free_cols = [c for c in range(n) if c not in piv_set]
    basis: list[list[int]] = []
    for fc in free_cols:
        vec = [0] * n
        vec[fc] = 1
        for ip, pc in enumerate(piv_cols):
            vec[pc] = M[ip][fc]
        basis.append(vec)

    rng = random.Random(seed)
    nz = F.gf8_elts[1:]
    for _ in range(300):
        u = [0] * n
        for bv in basis:
            c = rng.choice(F.gf8_elts)
            if c:
                for k in range(n):
                    u[k] ^= F.mul(c, bv[k])
        for _ in range(500):
            zeros = [k for k in range(n) if u[k] == 0]
            if not zeros:
                return [F.ninth_root(val) for val in u]
            z0 = rng.choice(zeros)
            cands = [bv for bv in basis if bv[z0] != 0]
            if not cands:
                break
            bv = rng.choice(cands)
            best_c = min(nz, key=lambda c: sum(1 for k in range(n) if (u[k] ^ F.mul(c, bv[k])) == 0))
            for k in range(n):
                u[k] ^= F.mul(best_c, bv[k])
    raise RuntimeError(f"Failed to find strictly-nonzero Hermitian weights for r={r}, n={n}")


def build_elliptic_points(F: GF64) -> tuple[list[tuple[int, int]], int, tuple[int, int]]:
    """Return the 80 affine GF(64)-rational points of E: y^2 + y = x^3, pole-free x0, and line (a, b)."""
    aff: list[tuple[int, int]] = []
    x_with: set[int] = set()
    for xv in range(64):
        rhs = F.pow(xv, 3)
        for yv in range(64):
            if (F.mul(yv, yv) ^ yv) == rhs:
                aff.append((xv, yv))
                x_with.add(xv)
    require(len(aff) == 80, f"Expected 80 affine elliptic points, got {len(aff)}")
    x0 = next(xv for xv in range(64) if xv not in x_with)
    line = None
    for a in range(64):
        for b in range(64):
            if all((yv ^ F.mul(a, xv) ^ b) != 0 for (xv, yv) in aff):
                line = (a, b)
                break
        if line is not None:
            break
    require(line is not None, "Failed to find pole-free line on elliptic curve")
    return aff, x0, line


def build_elliptic_record(
    F: GF64,
    aff: list[tuple[int, int]],
    x0: int,
    line: tuple[int, int],
    r: int,
    n: int,
    seed: int,
) -> tuple[list[list[int]], str, dict[str, object]]:
    if n <= 80:
        pts = aff[:n]
        G: list[list[int]] = []
        for idx in range(r):
            row: list[int] = []
            for xv, yv in pts:
                if idx == 0:
                    val = 1
                elif idx == 1:
                    val = xv
                elif idx == 2:
                    val = yv
                elif idx == 3:
                    val = F.mul(xv, xv)
                elif idx == 4:
                    val = F.mul(xv, yv)
                elif idx == 5:
                    val = F.pow(xv, 3)
                else:
                    raise ValueError(idx)
                row.append(val)
            G.append(row)
        structure = f"Weighted Elliptic AG E(y^2+y=x^3)/GF(64), L({r} P_inf), {n} affine pts"
        meta: dict[str, object] = {"curve": "y^2 + y = x^3", "divisor": f"{r} * P_inf", "points": n, "seed": seed}
    elif n == 81 and r == 6:
        G = []
        for idx in range(6):
            row = []
            for xv, yv in aff:
                di = F.inv(F.pow(xv ^ x0, 3))
                if idx == 0:
                    num = 1
                elif idx == 1:
                    num = xv
                elif idx == 2:
                    num = yv
                elif idx == 3:
                    num = F.mul(xv, xv)
                elif idx == 4:
                    num = F.mul(xv, yv)
                else:
                    num = F.pow(xv, 3)
                row.append(F.mul(num, di))
            row.append(1 if idx == 5 else 0)
            G.append(row)
        structure = f"Weighted Elliptic AG E(y^2+y=x^3)/GF(64), L(3(x+{x0})_0), all 81 pts"
        meta = {"curve": "y^2 + y = x^3", "divisor": f"3 * (x + {x0})_0", "x0": x0, "points": 81, "seed": seed}
    elif n == 81 and r == 5:
        a_l, b_l = line
        G = []
        for idx in range(5):
            row = []
            for xv, yv in aff:
                di = F.inv(F.mul(xv ^ x0, yv ^ F.mul(a_l, xv) ^ b_l))
                if idx == 0:
                    num = 1
                elif idx == 1:
                    num = xv
                elif idx == 2:
                    num = yv
                elif idx == 3:
                    num = F.mul(xv, xv)
                else:
                    num = F.mul(xv, yv)
                row.append(F.mul(num, di))
            row.append(1 if idx == 4 else 0)
            G.append(row)
        structure = f"Weighted Elliptic AG E(y^2+y=x^3)/GF(64), L((x+{x0})_0+(y+{a_l}x+{b_l})_0), all 81 pts"
        meta = {
            "curve": "y^2 + y = x^3",
            "divisor": f"(x + {x0})_0 + (y + {a_l}x + {b_l})_0",
            "x0": x0,
            "line": [a_l, b_l],
            "points": 81,
            "seed": seed,
        }
    else:
        raise ValueError(f"Unsupported (r={r}, n={n})")

    v = solve_hermitian_weights(F, G, seed)
    H = [[F.mul(G[i][j], v[j]) for j in range(n)] for i in range(r)]
    return H, structure, meta


def build_baseline_h10(F: GF64) -> list[list[int]]:
    """Construct exact 4 x 10 GF(64) H10 from live codetables.de [[10,2,5]]_8 QC shortening."""
    g = [F.exp64[18], F.exp64[32], F.exp64[56], F.exp64[15], F.exp64[17], F.exp64[7]]
    M = [[1 if j == i else 0 for j in range(6)] + [g[(j - i) % 6] for j in range(6)] for i in range(6)]
    pivs: list[int] = []
    for col in (10, 11):
        piv = next(rr for rr in range(6) if rr not in pivs and M[rr][col] != 0)
        iv = F.inv(M[piv][col])
        M[piv] = [F.mul(v, iv) for v in M[piv]]
        for rr in range(6):
            if rr != piv and M[rr][col] != 0:
                f = M[rr][col]
                M[rr] = [M[rr][c] ^ F.mul(f, M[piv][c]) for c in range(12)]
        pivs.append(piv)
    return [M[rr][:10] for rr in range(6) if rr not in pivs]


def parse_gf8_str(s: str) -> int:
    if s == "0":
        return 0
    if s == "1":
        return 1
    if s == "w":
        return 2
    require(s.startswith("w^"), f"Unexpected GF(8) token: {s!r}")
    return GF64.gf8_pow_int(int(s[2:]))


def propagate_closure_exact(
    seeds: list[tuple[int, int, int]],
    *,
    n_max: int = 100,
    include_classical_shorten: bool = False,
    include_direct_sum: bool = True,
) -> dict[tuple[int, int], int]:
    """Exact propagation fixpoint matching build_prior_art_q8_pin.propagate_closure."""
    best: dict[tuple[int, int], int] = {}
    for n, k, d in seeds:
        if 1 <= n <= n_max and 0 <= k <= n and d >= 1:
            if d > best.get((n, k), 0):
                best[(n, k)] = d

    changed = True
    while changed:
        changed = False
        unary_changed = True
        while unary_changed:
            unary_changed = False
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
                        unary_changed = True
                        changed = True

        if include_direct_sum:
            # Because best is closed under Subcode ((n,k,d) -> (n,k-1,d)), for any fixed (n, d)
            # only the maximum k is Pareto-undominated for Direct Sum.
            frontier: dict[tuple[int, int], int] = {}
            for (n, k), d in best.items():
                if d >= 3:
                    prev_k = frontier.get((n, d), -1)
                    if k > prev_k:
                        frontier[(n, d)] = k
            pts = sorted((n, k, d) for (n, d), k in frontier.items())
            for i in range(len(pts)):
                n1, k1, d1 = pts[i]
                for j in range(i, len(pts)):
                    n2, k2, d2 = pts[j]
                    ns = n1 + n2
                    if ns > n_max:
                        break
                    ks = k1 + k2
                    ds = d1 if d1 <= d2 else d2
                    if ds > best.get((ns, ks), 0):
                        best[(ns, ks)] = ds
                        changed = True
    return best


def validate_pins_and_recompute_prior_art(
    pin: dict[str, object],
    prior: dict[str, object],
) -> tuple[dict[tuple[int, int], tuple[int, int]], set[str], set[str]]:
    """Fail-closed validation of codetables_q8_pin.json and prior_art_pin.json with exact closure recomputation."""
    require(pin.get("schema_version") == 1, "codetables_q8_pin: unexpected schema_version")
    require(pin.get("q_code") == 64 and pin.get("alphabet_size") == 8, "codetables_q8_pin: wrong q_code/alphabet_size")
    require(pin.get("n_min") == 1 and pin.get("n_max") == 100, "codetables_q8_pin: wrong n range")
    cells_raw = pin.get("cells")
    require(isinstance(cells_raw, dict), "codetables_q8_pin: cells must be a dict")
    expected_cell_count = sum(n + 1 for n in range(1, 101))
    require(
        pin.get("cell_count") == expected_cell_count and len(cells_raw) == expected_cell_count,
        f"codetables_q8_pin: expected {expected_cell_count} cells, got {pin.get('cell_count')} / {len(cells_raw)}",
    )

    ct_cells: dict[tuple[int, int], tuple[int, int]] = {}
    for key, cell in cells_raw.items():
        require(isinstance(cell, dict), f"codetables_q8_pin: cell {key!r} is not a dict")
        n = cell.get("n")
        k = cell.get("k")
        lo = cell.get("d_lower")
        hi = cell.get("d_upper")
        raw = cell.get("raw")
        require(
            all(isinstance(x, int) and not isinstance(x, bool) for x in (n, k, lo, hi)),
            f"codetables_q8_pin: non-integer bounds in cell {key!r}",
        )
        require(key == f"{n},{k}", f"codetables_q8_pin: key mismatch {key!r} vs ({n},{k})")
        require(1 <= n <= 100 and 0 <= k <= n, f"codetables_q8_pin: out-of-range cell ({n},{k})")
        require(1 <= lo <= hi <= n + 1, f"codetables_q8_pin: invalid bounds [{lo},{hi}] at ({n},{k})")
        require(isinstance(raw, str), f"codetables_q8_pin: missing raw string at {key!r}")
        m = RAW_BOUND_RE.fullmatch(raw)
        require(m is not None, f"codetables_q8_pin: unparseable raw string {raw!r} at {key!r}")
        raw_lo = int(m.group(1))
        raw_hi = int(m.group(2)) if m.group(2) is not None else raw_lo
        require(
            (raw_lo, raw_hi) == (lo, hi),
            f"codetables_q8_pin: raw {raw!r} disagrees with ({lo},{hi}) at {key!r}",
        )
        ct_cells[(n, k)] = (lo, hi)

    for n in range(1, 101):
        for k in range(0, n + 1):
            require((n, k) in ct_cells, f"codetables_q8_pin: missing grid cell ({n},{k})")

    require(prior.get("schema_version") == 1, "prior_art_pin: unexpected schema_version")
    require(prior.get("q") == 8 and prior.get("n_max") == 100, "prior_art_pin: wrong q or n_max")
    pin_html_sha = require_nonempty_pattern(pin.get("table_html_sha256"), SHA256_RE, "codetables_q8_pin.table_html_sha256")
    prior_html_sha = require_nonempty_pattern(
        prior.get("codetables_table_html_sha256"), SHA256_RE, "prior_art_pin.codetables_table_html_sha256"
    )
    require_nonempty_pattern(pin.get("baseline_html_sha256"), SHA256_RE, "codetables_q8_pin.baseline_html_sha256")
    pin_last_change = require_nonempty_pattern(pin.get("table_last_change"), DATE_DMY_RE, "codetables_q8_pin.table_last_change")
    prior_last_change = require_nonempty_pattern(
        prior.get("codetables_last_change"), DATE_DMY_RE, "prior_art_pin.codetables_last_change"
    )
    require_nonempty_pattern(
        pin.get("baseline_last_modified"), DATE_YMD_RE, "codetables_q8_pin.baseline_last_modified"
    )
    require_nonempty_pattern(
        pin.get("baseline_cell_footer_last_change"), DATE_DMY_RE, "codetables_q8_pin.baseline_cell_footer_last_change"
    )
    require(
        prior_last_change == pin_last_change,
        "prior_art_pin: codetables_last_change disagrees with codetables_q8_pin",
    )
    require(
        prior_html_sha == pin_html_sha,
        "prior_art_pin: codetables_table_html_sha256 disagrees with codetables_q8_pin",
    )

    sources = prior.get("sources")
    require(isinstance(sources, list) and len(sources) > 0, "prior_art_pin: sources must be a non-empty list")

    all_seeds: list[tuple[int, int, int]] = []
    for src in sources:
        require(isinstance(src, dict), "prior_art_pin: source entry must be a dict")
        sid = src.get("id")
        stype = src.get("type")
        require(isinstance(sid, str) and len(sid) > 0, "prior_art_pin: source missing id")
        require(isinstance(stype, str) and len(stype) > 0, f"prior_art_pin: source {sid} missing type")
        triples = src.get("triples")
        require(isinstance(triples, list), f"prior_art_pin: source {sid} missing triples list")
        parsed_triples: list[tuple[int, int, int]] = []
        for t in triples:
            require(
                isinstance(t, list) and len(t) == 3 and all(isinstance(x, int) and not isinstance(x, bool) for x in t),
                f"prior_art_pin: malformed triple {t!r} in {sid}",
            )
            tn, tk, td = t
            require(1 <= tn <= 100 and 0 <= tk <= tn and td >= 1, f"prior_art_pin: out-of-range triple {t!r} in {sid}")
            parsed_triples.append((tn, tk, td))

        if sid == "hashimoto_qecc_codetables_2026":
            require("parent_count" in src, f"prior_art_pin: missing required parent_count in {sid}")
            require("claimed_transitive_count" in src, f"prior_art_pin: missing required claimed_transitive_count in {sid}")
            require("claimed_transitive_triples" in src, f"prior_art_pin: missing required claimed_transitive_triples in {sid}")
            require_nonempty_pattern(src.get("impact_report_sha256"), SHA256_RE, f"prior_art_pin.{sid}.impact_report_sha256")
            require_nonempty_pattern(src.get("commit_sha"), HEX_SHORT_RE, f"prior_art_pin.{sid}.commit_sha")
        elif stype == "github_zenodo":
            require_nonempty_pattern(src.get("commit_sha"), HEX_SHORT_RE, f"prior_art_pin.{sid}.commit_sha")
        elif stype in ("arxiv", "arxiv_theorem_instantiation"):
            require("extracted_n_le_100_count" in src, f"prior_art_pin: missing required extracted_n_le_100_count in {sid}")
            require("beating_codetables_count" in src, f"prior_art_pin: missing required beating_codetables_count in {sid}")

        if "parent_count" in src:
            require(
                require_strict_int(src["parent_count"], f"{sid}.parent_count") == len(parsed_triples),
                f"prior_art_pin: parent_count mismatch in {sid}",
            )
        if "extracted_n_le_100_count" in src:
            require(
                require_strict_int(src["extracted_n_le_100_count"], f"{sid}.extracted_n_le_100_count") == len(parsed_triples),
                f"prior_art_pin: extracted_n_le_100_count mismatch in {sid}",
            )
        if "beating_codetables_count" in src:
            actual_beating = sum(1 for (tn, tk, td) in parsed_triples if td > ct_cells[(tn, tk)][0])
            require(
                require_strict_int(src["beating_codetables_count"], f"{sid}.beating_codetables_count") == actual_beating,
                f"prior_art_pin: beating_codetables_count mismatch in {sid}",
            )
        all_seeds.extend(parsed_triples)

        if "claimed_transitive_triples" in src:
            ct_triples = src["claimed_transitive_triples"]
            require(isinstance(ct_triples, list), f"prior_art_pin: claimed_transitive_triples must be list in {sid}")
            require("claimed_transitive_count" in src, f"prior_art_pin: missing claimed_transitive_count in {sid}")
            require(
                require_strict_int(src["claimed_transitive_count"], f"{sid}.claimed_transitive_count") == len(ct_triples),
                f"prior_art_pin: claimed_transitive_count mismatch in {sid}",
            )
            for t in ct_triples:
                require(
                    isinstance(t, list) and len(t) == 3 and all(isinstance(x, int) and not isinstance(x, bool) for x in t),
                    f"prior_art_pin: malformed transitive triple {t!r} in {sid}",
                )
                tn, tk, td = t
                require(
                    1 <= tn <= 100 and 0 <= tk <= tn and td >= 1,
                    f"prior_art_pin: out-of-range transitive triple {t!r} in {sid}",
                )
                all_seeds.append((tn, tk, td))

    std_best = propagate_closure_exact(all_seeds, n_max=100, include_classical_shorten=False, include_direct_sum=True)
    beating_seeds = [(n, k, d) for (n, k, d) in all_seeds if (n, k) in ct_cells and d > ct_cells[(n, k)][0]]
    ultra_best = propagate_closure_exact(beating_seeds, n_max=100, include_classical_shorten=True, include_direct_sum=True)

    recomputed_std = {
        f"{n},{k}": {
            "n": n,
            "k": k,
            "d_prior_art": d,
            "codetables_d_lower": ct_cells[(n, k)][0],
            "codetables_d_upper": ct_cells[(n, k)][1],
        }
        for (n, k), d in sorted(std_best.items())
        if (n, k) in ct_cells and d > ct_cells[(n, k)][0]
    }
    recomputed_ultra = {
        f"{n},{k}": {
            "n": n,
            "k": k,
            "d_prior_art": d,
            "codetables_d_lower": ct_cells[(n, k)][0],
            "codetables_d_upper": ct_cells[(n, k)][1],
        }
        for (n, k), d in sorted(ultra_best.items())
        if (n, k) in ct_cells and d > ct_cells[(n, k)][0]
    }

    pinned_std = prior.get("excluded_cells_standard")
    pinned_ultra = prior.get("excluded_cells_ultra_conservative")
    require(isinstance(pinned_std, dict), "prior_art_pin: excluded_cells_standard must be a dict")
    require(isinstance(pinned_ultra, dict), "prior_art_pin: excluded_cells_ultra_conservative must be a dict")
    require(
        prior.get("excluded_cells_standard_count") == len(pinned_std) == len(recomputed_std),
        f"prior_art_pin: standard exclusion count mismatch ({prior.get('excluded_cells_standard_count')} vs {len(pinned_std)} vs recomputed {len(recomputed_std)})",
    )
    require(
        prior.get("excluded_cells_ultra_conservative_count") == len(pinned_ultra) == len(recomputed_ultra),
        f"prior_art_pin: ultra exclusion count mismatch ({prior.get('excluded_cells_ultra_conservative_count')} vs {len(pinned_ultra)} vs recomputed {len(recomputed_ultra)})",
    )
    require(pinned_std == recomputed_std, "prior_art_pin: excluded_cells_standard disagrees with recomputed closure")
    require(
        pinned_ultra == recomputed_ultra,
        "prior_art_pin: excluded_cells_ultra_conservative disagrees with recomputed closure",
    )

    return ct_cells, set(recomputed_std.keys()), set(recomputed_ultra.keys())


def check_mutual_independence(triples: list[tuple[int, int, int]], n_max: int = 100) -> bool:
    """Verify no claimed triple is reachable from the remaining triples via standard propagation."""
    for idx, target in enumerate(triples):
        others = [t for j, t in enumerate(triples) if j != idx]
        best: dict[tuple[int, int], int] = {}
        for n, k, d in others:
            best[(n, k)] = max(best.get((n, k), 0), d)
        changed = True
        while changed:
            changed = False
            # Fast unary propagation fixpoint (Extend, Subcode, Pure Puncture, Puncture)
            unary_changed = True
            while unary_changed:
                unary_changed = False
                for (n, k), d in list(best.items()):
                    cands: list[tuple[int, int, int]] = []
                    if n + 1 <= n_max:
                        cands.append((n + 1, k, d))
                    if k >= 1:
                        cands.append((n, k - 1, d))
                    if d >= 2 and n >= 2:
                        if k + 1 <= n - 1:
                            cands.append((n - 1, k + 1, d - 1))
                        if k <= n - 1:
                            cands.append((n - 1, k, d - 1))
                    for nc, kc, dc in cands:
                        if dc > best.get((nc, kc), 0):
                            best[(nc, kc)] = dc
                            unary_changed = True
                            changed = True
            # Direct sum pass (only pairs with n1 + n2 <= n_max and d >= 3)
            small = [((n, k), d) for (n, k), d in best.items() if d >= 3 and n <= n_max]
            if small:
                min_n = min(n for (n, _), _ in small)
                elig = [((n, k), d) for (n, k), d in small if n + min_n <= n_max]
                for i in range(len(elig)):
                    (n1, k1), d1 = elig[i]
                    for j in range(i, len(elig)):
                        (n2, k2), d2 = elig[j]
                        if n1 + n2 > n_max:
                            continue
                        ns, ks, ds = n1 + n2, k1 + k2, min(d1, d2)
                        if ds > best.get((ns, ks), 0):
                            best[(ns, ks)] = ds
                            changed = True
        tn, tk, td = target
        if best.get((tn, tk), 0) >= td:
            return False
    return True


def write_f64_mat(path: Path, H: list[list[int]]) -> None:
    r, n = len(H), len(H[0])
    lines = [f"{r} {n}"] + [" ".join(str(x) for x in row) for row in H]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def run_engine1_f64(eng1_bin: Path, mat_path: Path, threads: int) -> dict[str, object]:
    cmd = ["nice", "-n", "15", str(eng1_bin), "--threads", str(threads), str(mat_path)]
    out = subprocess.check_output(cmd, text=True)
    return json.loads(out)


def run_engine1_gf8(eng1_bin: Path, mat_path: Path, threads: int) -> dict[str, object]:
    cmd = ["nice", "-n", "15", str(eng1_bin), "--gf8", "--threads", str(threads), str(mat_path)]
    out = subprocess.check_output(cmd, text=True)
    return json.loads(out)


def run_engine2(eng2_bin: Path, mat_path: Path, max_w: int, threads: int, find_witness: bool = True) -> dict[str, object]:
    cmd = ["nice", "-n", "15", str(eng2_bin), "--max-w", str(max_w), "--threads", str(threads)]
    if find_witness:
        cmd.append("--find-witness")
    cmd.append(str(mat_path))
    out = subprocess.check_output(cmd, text=True)
    return json.loads(out)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--threads", type=int, default=3)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify committed records.json and certificates.json without modifying repository files (compiles engines in a temporary scratch directory).",
    )
    args = parser.parse_args()
    threads = max(1, min(3, args.threads))

    F = GF64()
    pin = json.loads(PIN_PATH.read_text(encoding="utf-8"))
    prior = json.loads(PRIOR_ART_PATH.read_text(encoding="utf-8"))
    ct_cells, excl_std, excl_ultra = validate_pins_and_recompute_prior_art(pin, prior)
    print(
        f"[PINS] Validated {len(ct_cells)} codetables cells and recomputed exact prior-art closures "
        f"(standard={len(excl_std)}, ultra_conservative={len(excl_ultra)})"
    )

    # Target 12 exact-optimal mutually independent records:
    # 11 contiguous r=6 exact-optimal closures [[71,59,6]]_8 .. [[81,69,6]]_8
    # + 1 full-curve r=5 exact-optimal closure [[81,71,5]]_8
    target_specs: list[tuple[int, int, int, int]] = [
        (6, 71, 6, 1071),
        (6, 72, 6, 1072),
        (6, 73, 6, 1073),
        (6, 74, 6, 1074),
        (6, 75, 6, 1075),
        (6, 76, 6, 1076),
        (6, 77, 6, 1077),
        (6, 78, 6, 1078),
        (6, 79, 6, 1079),
        (6, 80, 6, 1080),
        (6, 81, 6, 1081),
        (5, 81, 5, 2081),
    ]

    aff, x0, line = build_elliptic_points(F)

    with tempfile.TemporaryDirectory(prefix="qc_q8_cert_") as td:
        tmp = Path(td)
        eng1_bin = tmp / "q8_macwilliams"
        eng2_bin = tmp / "q8_direct"
        subprocess.check_call(["gcc", *STRICT_CFLAGS, str(ENG1_SRC), "-o", str(eng1_bin)])
        subprocess.check_call(["gcc", *STRICT_CFLAGS, str(ENG2_SRC), "-o", str(eng2_bin)])

        # 1. Baseline reproduction: live codetables.de [[10, 2, 5]]_8
        H10 = build_baseline_h10(F)
        ok_b, rk_b = verify_hermitian_hso_and_rank(F, H10)
        require(ok_b and rk_b == 4, "Baseline H10 failed HSO/rank check")
        symp_b = verify_symplectic_conversions(F, H10)
        b_f64_path = tmp / "base_f64.txt"
        write_f64_mat(b_f64_path, H10)

        b_gf8_path = tmp / "base_gf8.txt"
        b_rows = pin["baseline"]["gf8_rows"]
        gf8_lines = [f"{len(b_rows)} 10"]
        for row in b_rows:
            xs = [str(parse_gf8_str(s)) for s in row["x"]]
            zs = [str(parse_gf8_str(s)) for s in row["z"]]
            gf8_lines.append(" ".join(xs + zs))
        b_gf8_path.write_text("\n".join(gf8_lines) + "\n", encoding="utf-8")

        e1_b_f64 = run_engine1_f64(eng1_bin, b_f64_path, threads)
        e1_b_gf8 = run_engine1_gf8(eng1_bin, b_gf8_path, threads)
        require(e1_b_f64["A"] == e1_b_gf8["A"], "Baseline GF(64) vs verbatim GF(8) A_w mismatch")
        require(e1_b_f64["A"][0] == 1 and sum(e1_b_f64["A"]) == 64**4, "Baseline A_w normalization check failed")
        B_b = macwilliams_q64_prefix(e1_b_f64["A"], 10, 6)
        require(B_b[0] == 1 and all(B_b[w] == e1_b_f64["A"][w] for w in range(1, 5)), "Baseline B_w != A_w below d=5")
        require(B_b[5] > e1_b_f64["A"][5], "Baseline B_5 <= A_5")
        d_b = next(w for w in range(1, 7) if B_b[w] > e1_b_f64["A"][w])
        require(d_b == 5, f"Baseline distance {d_b} != 5")
        e2_b = run_engine2(eng2_bin, b_f64_path, 4, threads, find_witness=True)
        require(e2_b["logicals_le_max_w"] == 0, "Baseline Engine 2 found logicals below d=5")
        require(e2_b["stab_counts"] == e1_b_f64["A"][1:5], "Baseline Engine 2 stab_counts mismatch")
        require(e2_b["witness"] is not None and e2_b["witness"]["w"] == 5, "Baseline missing weight-5 witness")
        require(
            verify_witness_python(F, H10, e2_b["witness"]["pos"], e2_b["witness"]["val"], expected_w=5),
            "Baseline witness failed Python oracle check",
        )
        print(
            f"[BASELINE] [[10, 2, 5]]_8: verbatim GF(8) == GF(64) H10 exact match, "
            f"B_5-A_5={B_b[5]-e1_b_f64['A'][5]}, Eng1={e1_b_f64['elapsed_s']:.4f}s, "
            f"Eng1_gf8={e1_b_gf8['elapsed_s']:.4f}s, Eng2={e2_b['elapsed_s']:.4f}s"
        )

        baseline_record = {
            "id": "baseline_10_2_5",
            "n": 10,
            "k": 2,
            "r": 4,
            "d": 5,
            "q": 8,
            "field": "GF(64) = GF(2)[u]/(u^6 + u^4 + u^3 + u + 1)",
            "source": f"Live codetables.de [[10,2,5]]_8 ({pin['baseline_last_modified']})",
            "H_gf64": H10,
            "witness": e2_b["witness"],
        }
        baseline_cert = {
            "id": "baseline_10_2_5",
            "n": 10,
            "k": 2,
            "r": 4,
            "d": 5,
            "pure": all(e1_b_f64["A"][w] == 0 for w in range(1, 5)),
            "B_d_minus_A_d": B_b[5] - e1_b_f64["A"][5],
            "A_dual": e1_b_f64["A"],
            "B_prefix": B_b,
            "verbatim_gf8_A_matches_gf64": True,
            "symplectic_verification": symp_b,
            "engine1_f64": {
                "total": e1_b_f64["total"],
                "projective_visited": e1_b_f64["projective_visited"],
                "elapsed_s": e1_b_f64["elapsed_s"],
            },
            "engine1_gf8_verbatim": {
                "total": e1_b_gf8["total"],
                "elapsed_s": e1_b_gf8["elapsed_s"],
            },
            "engine2_direct": e2_b,
            "agreement": True,
        }

        # 2. Negative controls
        # (a) Tampered non-HSO single entry on H10
        H_tamper = [row[:] for row in H10]
        H_tamper[0][9] ^= 1
        ok_t, _ = verify_hermitian_hso_and_rank(F, H_tamper)
        require(not ok_t, "Tampered H10 unexpectedly passed Python HSO check")
        t_path = tmp / "tamper.txt"
        write_f64_mat(t_path, H_tamper)
        rc1 = subprocess.run([str(eng1_bin), str(t_path)], capture_output=True).returncode
        rc2 = subprocess.run([str(eng2_bin), "--max-w", "4", str(t_path)], capture_output=True).returncode
        require(rc1 == 2 and rc2 == 2, f"Expected tamper exit codes (2,2), got ({rc1},{rc2})")

        # (b) Dropped-row control: first 3 rows of H10 -> [[10, 4, d_drop]]_8
        H_drop = [row[:] for row in H10[:3]]
        ok_d, rk_d = verify_hermitian_hso_and_rank(F, H_drop)
        require(ok_d and rk_d == 3, "Dropped-row control failed HSO/rank check")
        d_path = tmp / "drop.txt"
        write_f64_mat(d_path, H_drop)
        e1_drop = run_engine1_f64(eng1_bin, d_path, threads)
        B_drop = macwilliams_q64_prefix(e1_drop["A"], 10, 5)
        d_drop = next(w for w in range(1, 6) if B_drop[w] > e1_drop["A"][w])
        e2_drop = run_engine2(eng2_bin, d_path, d_drop, threads, find_witness=False)
        require(sum(e2_drop["logical_counts"][: d_drop - 1]) == 0, "Dropped-row control logicals below d_drop")
        require(
            e2_drop["logical_counts"][d_drop - 1] == B_drop[d_drop] - e1_drop["A"][d_drop],
            "Dropped-row control B_d - A_d mismatch",
        )
        require(e2_drop["stab_counts"] == e1_drop["A"][1 : d_drop + 1], "Dropped-row control stab_counts mismatch")
        print(
            f"[NEG CONTROLS] tamper rejected (rc1={rc1}, rc2={rc2}); "
            f"dropped-row [[10,4,{d_drop}]]_8 dual-engine exact match "
            f"(total={e1_drop['total']}, B_d-A_d={B_drop[d_drop]-e1_drop['A'][d_drop]})"
        )

        # 3. Construct and dual-engine exact-certify all 12 records
        records: list[dict[str, object]] = []
        certs: list[dict[str, object]] = []
        claimed_triples: list[tuple[int, int, int]] = []

        for r, n, d_target, seed in target_specs:
            k = n - 2 * r
            key = f"{n},{k}"
            ct_lo, ct_hi = ct_cells[(n, k)]
            require(
                d_target > ct_lo and d_target == ct_hi,
                f"Unexpected codetables bounds for {key}: {(ct_lo, ct_hi)}",
            )
            require(key not in excl_std and key not in excl_ultra, f"Prior-art collision at {key}")

            H, structure, meta = build_elliptic_record(F, aff, x0, line, r, n, seed)
            ok_h, rk_h = verify_hermitian_hso_and_rank(F, H)
            require(ok_h and rk_h == r, f"Record {key} failed HSO/rank check")
            symp = verify_symplectic_conversions(F, H)

            rec_id = f"q8_{n}_{k}_{d_target}"
            m_path = tmp / f"{rec_id}.txt"
            write_f64_mat(m_path, H)

            e1 = run_engine1_f64(eng1_bin, m_path, threads)
            A = e1["A"]
            require(A[0] == 1 and sum(A) == 64**r, f"Engine 1 A_w normalization failed for {rec_id}")
            B_pref = macwilliams_q64_prefix(A, n, d_target)
            require(
                B_pref[0] == 1 and all(B_pref[w] == A[w] for w in range(1, d_target)),
                f"Engine 1 B_w != A_w below d={d_target} for {rec_id}",
            )
            require(B_pref[d_target] > A[d_target], f"Engine 1 B_d <= A_d for {rec_id}")
            d_e1 = next(w for w in range(1, d_target + 1) if B_pref[w] > A[w])
            require(d_e1 == d_target, f"Engine 1 got d={d_e1} != {d_target} for {rec_id}")
            pure = all(A[w] == 0 for w in range(1, d_e1))
            b_minus_a = B_pref[d_e1] - A[d_e1]

            e2 = run_engine2(eng2_bin, m_path, d_target - 1, threads, find_witness=True)
            require(e2["rank"] == r, f"Engine 2 rank mismatch for {rec_id}")
            require(e2["logicals_le_max_w"] == 0, f"Engine 2 found logicals below d for {rec_id}")
            require(e2["stab_counts"] == A[1:d_target], f"Engine 2 stab_counts mismatch for {rec_id}")
            require(e2["witness"] is not None and e2["witness"]["w"] == d_target, f"Missing weight-{d_target} witness for {rec_id}")
            require(
                verify_witness_python(F, H, e2["witness"]["pos"], e2["witness"]["val"], expected_w=d_target),
                f"Witness failed Python oracle check for {rec_id}",
            )

            print(
                f"[CERTIFIED] [[{n}, {k}, {d_e1}]]_8 (was [{ct_lo},{ct_hi}], OPTIMAL) "
                f"pure={pure} B_d-A_d={b_minus_a:,} Eng1={e1['elapsed_s']:.3f}s Eng2={e2['elapsed_s']:.3f}s"
            )

            claimed_triples.append((n, k, d_e1))
            records.append(
                {
                    "id": rec_id,
                    "n": n,
                    "k": k,
                    "r": r,
                    "d": d_e1,
                    "q": 8,
                    "codetables_before": [ct_lo, ct_hi],
                    "gain": d_e1 - ct_lo,
                    "exact_optimal": d_e1 == ct_hi,
                    "pure": pure,
                    "structure": structure,
                    "construction_meta": meta,
                    "H_gf64": H,
                    "witness": e2["witness"],
                    "prior_art_overlap_standard": False,
                    "prior_art_overlap_ultra_conservative": False,
                }
            )
            certs.append(
                {
                    "id": rec_id,
                    "n": n,
                    "k": k,
                    "r": r,
                    "d": d_e1,
                    "pure": pure,
                    "exact_optimal": d_e1 == ct_hi,
                    "codetables_before": [ct_lo, ct_hi],
                    "B_d_minus_A_d": b_minus_a,
                    "A_dual_nonzero": {str(w): A[w] for w in range(n + 1) if A[w] != 0},
                    "B_prefix": B_pref,
                    "symplectic_verification": symp,
                    "engine1_macwilliams": {
                        "total": e1["total"],
                        "projective_visited": e1["projective_visited"],
                        "elapsed_s": e1["elapsed_s"],
                        "d_exact": d_e1,
                    },
                    "engine2_direct": {
                        "rank": e2["rank"],
                        "max_w": e2["max_w"],
                        "logicals_le_max_w": e2["logicals_le_max_w"],
                        "stab_counts": e2["stab_counts"],
                        "logical_counts": e2["logical_counts"],
                        "witness": e2["witness"],
                        "elapsed_s": e2["elapsed_s"],
                    },
                    "dual_engine_agreement": True,
                }
            )

        require(check_mutual_independence(claimed_triples), "Mutual independence check failed!")
        print(f"[INDEPENDENCE] All {len(claimed_triples)} primary records verified 100% mutually independent!")

    records_payload = {
        "schema_version": 1,
        "q": 8,
        "field": "GF(64) = GF(2)[u]/(u^6 + u^4 + u^3 + u + 1)",
        "gf64_primitive_poly_hex": "0x5b",
        "gf8_primitive_poly_hex": "0x0b",
        "gf8_self_dual_basis": ["w^3", "w^5", "w^6"],
        "codetables_pin_sha256": sha256_file(PIN_PATH),
        "prior_art_pin_sha256": sha256_file(PRIOR_ART_PATH),
        "baseline": baseline_record,
        "record_count": len(records),
        "exact_optimal_count": sum(1 for r in records if r["exact_optimal"]),
        "mutually_independent": True,
        "records": records,
    }

    certs_payload = {
        "schema_version": 1,
        "q": 8,
        "field": "GF(64) = GF(2)[u]/(u^6 + u^4 + u^3 + u + 1)",
        "compiler_flags": STRICT_CFLAGS,
        "engine1_source": "scripts/codetables_q8_macwilliams.c",
        "engine1_sha256": sha256_file(ENG1_SRC),
        "engine2_source": "scripts/codetables_q8_direct.c",
        "engine2_sha256": sha256_file(ENG2_SRC),
        "codetables_pin_sha256": sha256_file(PIN_PATH),
        "prior_art_pin_sha256": sha256_file(PRIOR_ART_PATH),
        "baseline_certificate": baseline_cert,
        "negative_controls": {
            "tamper_single_entry_rejected_python_and_both_engines": True,
            "tamper_engine1_exit_code": rc1,
            "tamper_engine2_exit_code": rc2,
            "dropped_row_baseline_dual_engine_agreement": True,
            "dropped_row_params": [10, 4, d_drop],
            "dropped_row_total": e1_drop["total"],
            "dropped_row_B_d_minus_A_d": B_drop[d_drop] - e1_drop["A"][d_drop],
        },
        "mutual_independence_verified": True,
        "prior_art_direct_and_propagation_overlaps": 0,
        "certificates": certs,
    }

    records_text = json.dumps(records_payload, indent=2, sort_keys=True) + "\n"
    certs_text = json.dumps(certs_payload, indent=2, sort_keys=True) + "\n"
    records_bytes = records_text.encode("utf-8")
    certs_bytes = certs_text.encode("utf-8")

    if args.check:
        if not RECORDS_PATH.exists() or not CERTS_PATH.exists():
            print("ERROR: committed records.json or certificates.json missing", file=sys.stderr)
            sys.exit(1)
        existing_records_bytes = RECORDS_PATH.read_bytes()
        if existing_records_bytes != records_bytes:
            print(f"ERROR: {RECORDS_PATH} does not match freshly certified records byte-for-byte", file=sys.stderr)
            sys.exit(1)
        existing_certs_bytes = CERTS_PATH.read_bytes()
        if b"\r\n" in existing_certs_bytes:
            print(f"ERROR: {CERTS_PATH} contains CRLF line endings", file=sys.stderr)
            sys.exit(1)
        existing_certs = json.loads(existing_certs_bytes.decode("utf-8"))
        if strip_elapsed(existing_certs) != strip_elapsed(certs_payload):
            print(f"ERROR: {CERTS_PATH} does not match freshly certified certificates (modulo elapsed_s)", file=sys.stderr)
            sys.exit(1)
        print(f"OK: {RECORDS_PATH} (byte-exact) and {CERTS_PATH} (exact LF modulo elapsed_s) verified without modifying repository files.")
        return

    RECORDS_PATH.write_bytes(records_bytes)
    CERTS_PATH.write_bytes(certs_bytes)
    print(f"Wrote {RECORDS_PATH} and {CERTS_PATH}")


if __name__ == "__main__":
    main()
