#!/usr/bin/env python3
"""Dual-engine exact certifier for octonary (q = 8, GF(64)) codetables.de Phase 2 records.

Certifies mutually independent exact-optimal pure stabilizer closures strictly beyond the
n = 81 maximal elliptic ceiling ([[82, 72, 5]]_8 and [[83, 73, 5]]_8) plus the verbatim
live codetables.de baseline [[10, 2, 5]]_8.

Security & audit invariants:
  - Zero ast.Assert in runtime code (all checks use fail-closed require()).
  - Zero floating-point literals, parsing, or JSON outputs (integer elapsed_us only).
  - Strict LF-only reads (rejecting CR, CRLF, NUL) and leading-symlink rejection.
  - Exact bound provenance linking main table, individual QECC.php cell pages, and records.
  - Exact algebraic reconstruction binding of construction_meta -> H_gf64 -> construction_label.
  - Dual strict ISO C11 UBSan engines (MacWilliams + Direct MITM) with negative controls.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data" / "codetables_q8_phase2"
PIN_PATH = DATA_DIR / "codetables_q8_phase2_pin.json"
PRIOR_PATH = DATA_DIR / "prior_art_pin.json"
RECORDS_PATH = DATA_DIR / "records.json"
CERTS_PATH = DATA_DIR / "certificates.json"
PHASE1_CERTS_PATH = REPO_ROOT / "data" / "codetables_q8" / "certificates.json"

MAC_SRC = REPO_ROOT / "scripts" / "codetables_q8_phase2_macwilliams.c"
DIRECT_SRC = REPO_ROOT / "scripts" / "codetables_q8_phase2_direct.c"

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

EXPECTED_TABLE_URL = "https://www.codetables.de/QECC/Tables_color.php?q=64&n0=1&n1=100&k0=0&k1=100"
EXPECTED_TABLE_HTML_SHA256 = "532cb98d51749fa57337356a19b655fed6a2ee4c054d1b0cdae4c6987bbc3462"
EXPECTED_TABLE_LAST_CHANGE = "23.05.2024"
EXPECTED_BASELINE_URL = "https://www.codetables.de/QECC/QECC.php?q=64&n=10&k=2"
EXPECTED_BASELINE_HTML_SHA256 = "020e7ed674def5251272b7998810d8d7ca4668fa6062505603eb737eaed010bc"
EXPECTED_BASELINE_LAST_MODIFIED = "2015-02-09"
EXPECTED_BASELINE_CELL_FOOTER = "10.06.2024"
EXPECTED_BASELINE_BOUNDS: tuple[int, int] = (5, 5)
EXPECTED_CUTOFF_DATE = "2026-12-08"
EXPECTED_BASELINE_COUNT = 1
EXPECTED_PRIMARY_COUNT = 2
PG4_PROJECTIVE_POINTS = 17_043_521
EXPECTED_PRIMARY_TARGETS: dict[tuple[int, int], dict[str, Any]] = {
    (82, 72): {
        "id": "rec_82_72_5",
        "r": 5,
        "d": 5,
        "d_lower": 4,
        "d_upper": 5,
        "html_sha256": "5dabfda89a0ff34dab23492f73bcb06740d1cae75b119f085e14d9c3c56d2392",
        "last_modified": "2024-04-18",
        "cell_footer_last_change": "10.06.2024",
    },
    (83, 73): {
        "id": "rec_83_73_5",
        "r": 5,
        "d": 5,
        "d_lower": 4,
        "d_upper": 5,
        "html_sha256": "114192d30068bca7f41096b33411daa7c6474bb6005ef6ecddf0e6b7675335a9",
        "last_modified": "2024-04-18",
        "cell_footer_last_change": "10.06.2024",
    },
}
REQUIRED_PHASE1_SOURCE_ID = "qc_lab_codetables_q8_phase1"
EXPECTED_PHASE1_CERTS_SHA256 = "275e2a217eba66959f45e81db4257906803d30987d0ecfb992ef698a88599057"
EXPECTED_HASHIMOTO_COMMIT = "bb3d3e13307e"
EXPECTED_HASHIMOTO_IMPACT_SHA256 = "22270d6ba3e2446f1ee3ced051308a2cc9a064a690b3708fe79c2633a1dbae35"
EXPECTED_MIZOPL_COMMIT = "5bf14dbcee07"
EXPECTED_SOURCE_IDS: frozenset[str] = frozenset(
    {
        "hashimoto_qecc_codetables_2026",
        "mizopl_clss_quantum_ame_mds",
        "arxiv_2405_15057v2",
        "arxiv_2606_14253v1",
        "arxiv_2512_16482v1",
        "arxiv_2503_13069v1",
        "arxiv_2410_17280v1_even_q_mds",
        REQUIRED_PHASE1_SOURCE_ID,
    }
)
REQUIRED_PHASE1_TRIPLES: frozenset[tuple[int, int, int]] = frozenset(
    {
        (71, 59, 6),
        (72, 60, 6),
        (73, 61, 6),
        (74, 62, 6),
        (75, 63, 6),
        (76, 64, 6),
        (77, 65, 6),
        (78, 66, 6),
        (79, 67, 6),
        (80, 68, 6),
        (81, 69, 6),
        (81, 71, 5),
    }
)

SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
DATE_DMY_RE = re.compile(r"\A[0-9]{2}\.[0-9]{2}\.[0-9]{4}\Z")
DATE_YMD_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")
RAW_BOUND_RE = re.compile(r"\A(\d+)(?:-(\d+))?\Z")


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _strict_type_eq(a: Any, b: Any) -> bool:
    if type(a) is not type(b):
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(_strict_type_eq(x, y) for x, y in zip(a, b, strict=True))
    if isinstance(a, dict):
        if set(a.keys()) != set(b.keys()):
            return False
        return all(_strict_type_eq(a[k], b[k]) for k in a)
    return bool(a == b)


def reject_symlinks(path: Path, *, root: Path | None = None) -> Path:
    """Reject any symlink component in path (from root down, or all parents)."""
    raw_path = Path(os.path.abspath(str(path)))
    if root is not None:
        root_res = root.resolve()
        try:
            rel = raw_path.relative_to(root_res)
        except ValueError as exc:
            raise ValueError(f"Path {path} escapes root {root_res}") from exc
        cur = root_res
        if cur.is_symlink():
            raise ValueError(f"Symlink rejected: {cur}")
        for part in rel.parts:
            cur = cur / part
            if cur.is_symlink():
                raise ValueError(f"Symlink component rejected: {cur}")
    else:
        cur = Path(raw_path.anchor)
        for part in raw_path.parts[1:]:
            cur = cur / part
            if cur.is_symlink():
                raise ValueError(f"Symlink component rejected: {cur}")
    return raw_path


def read_bytes_strict(path: Path, *, root: Path | None = None) -> bytes:
    checked = reject_symlinks(path, root=root)
    return checked.read_bytes()


def read_text_lf_strict(path: Path, *, root: Path | None = None) -> str:
    raw = read_bytes_strict(path, root=root)
    if b"\r" in raw:
        raise ValueError(f"CR/CRLF rejected in {path}")
    if b"\x00" in raw:
        raise ValueError(f"NUL byte rejected in {path}")
    return raw.decode("utf-8")


def sha256_file_strict(path: Path, *, root: Path | None = None) -> str:
    return hashlib.sha256(read_bytes_strict(path, root=root)).hexdigest()


def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key rejected: {k!r}")
        out[k] = v
    return out


def _reject_float(token: str) -> Any:
    raise ValueError(f"Floating-point JSON literal rejected: {token!r}")


def _reject_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {token!r}")


def strict_json_loads(text: str) -> Any:
    return json.loads(
        text,
        object_pairs_hook=_reject_dup_keys,
        parse_float=_reject_float,
        parse_constant=_reject_constant,
    )


def strict_json_load(path: Path, *, root: Path | None = None) -> Any:
    return strict_json_loads(read_text_lf_strict(path, root=root))


def write_text_lf_atomic(path: Path, text: str) -> None:
    require("\r" not in text and "\x00" not in text, f"Refusing non-LF/NUL write to {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_q8_p2_", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def require_pattern(val: Any, pattern: re.Pattern[str], label: str) -> str:
    require(isinstance(val, str) and pattern.fullmatch(val) is not None, f"{label}: invalid value {val!r}")
    return val


def cell_page_url(n: int, k: int) -> str:
    return f"https://www.codetables.de/QECC/QECC.php?q=64&n={n}&k={k}"


# ---------------------------------------------------------------------------
# Exact GF(64) and GF(8) arithmetic matching codetables.de / Magma Conway poly
# ---------------------------------------------------------------------------


class GF64:
    """GF(64) = GF(2)[u]/(u^6 + u^4 + u^3 + u + 1), with GF(8) = GF(2)[w]/(w^3 + w + 1), w = u^9."""

    POLY = 0x5B  # u^6 + u^4 + u^3 + u + 1
    GF8_POLY = 0x0B  # w^3 + w + 1

    def __init__(self) -> None:
        self.exp = [0] * 126
        self.log = [-1] * 64
        x = 1
        for i in range(63):
            self.exp[i] = x
            self.exp[i + 63] = x
            self.log[x] = i
            x <<= 1
            if x & 64:
                x ^= self.POLY

        self.mul_tbl = [[0] * 64 for _ in range(64)]
        self.inv_tbl = [0] * 64
        self.frob_tbl = [0] * 64
        for a in range(1, 64):
            self.inv_tbl[a] = self.exp[(63 - self.log[a]) % 63]
            self.frob_tbl[a] = self.exp[(8 * self.log[a]) % 63]
            for b in range(1, 64):
                self.mul_tbl[a][b] = self.exp[(self.log[a] + self.log[b]) % 63]

        # GF(8) subfield inside GF(64): w = u^9 satisfies w^3 + w + 1 = 0
        self.w = self.exp[9]
        self.gf8_to_gf64 = [0] * 8
        self.gf64_to_gf8: dict[int, int] = {0: 0}
        for c0 in range(2):
            for c1 in range(2):
                for c2 in range(2):
                    val8 = c0 | (c1 << 1) | (c2 << 2)
                    val64 = (c0 * 1) ^ (c1 * self.w) ^ (c2 * self.mul(self.w, self.w))
                    self.gf8_to_gf64[val8] = val64
                    self.gf64_to_gf8[val64] = val8
        require(len(self.gf64_to_gf8) == 8, "GF(8) subfield embedding failed")

        # Basis {1, u} of GF(64) over GF(8)
        self.decomp_1u: dict[int, tuple[int, int]] = {}
        for a8 in range(8):
            a64 = self.gf8_to_gf64[a8]
            for b8 in range(8):
                b64 = self.gf8_to_gf64[b8]
                z = a64 ^ self.mul(b64, 2)
                self.decomp_1u[z] = (a8, b8)
        require(len(self.decomp_1u) == 64, "GF(64)/GF(8) basis {1, u} failed")

        # Trace-dual basis of {1, u} for Tr_{64/8}(x * y^8)
        self.trace_dual_basis = self._build_symplectic_map()

        # Exact ninth-root table for GF(8)^* -> GF(64)^* (since x^9 in GF(8)^*)
        self.ninth_root_of_gf8: dict[int, int] = {}
        for g8 in range(1, 8):
            g64 = self.gf8_to_gf64[g8]
            e = self.log[g64]
            require(e % 9 == 0, f"GF(8)^* element {g8} log {e} not divisible by 9")
            r64 = self.exp[e // 9]
            require(self.pow(r64, 9) == g64, "Ninth-root verification failed")
            self.ninth_root_of_gf8[g8] = r64

    def mul(self, a: int, b: int) -> int:
        return self.mul_tbl[a][b]

    def inv(self, a: int) -> int:
        require(a != 0, "Division by zero in GF(64)")
        return self.inv_tbl[a]

    def frob(self, a: int) -> int:
        return self.frob_tbl[a]

    def pow(self, a: int, e: int) -> int:
        if e == 0:
            return 1
        if a == 0:
            return 0
        return self.exp[(self.log[a] * e) % 63]

    def tr_64_2(self, a: int) -> int:
        t = 0
        cur = a
        for _ in range(6):
            t ^= cur
            cur = self.mul(cur, cur)
        require(t in (0, 1), f"Non-binary absolute trace {t}")
        return t

    @classmethod
    def gf8_mul(cls, a: int, b: int) -> int:
        res = 0
        for _ in range(3):
            if b & 1:
                res ^= a
            a <<= 1
            if a & 8:
                a ^= cls.GF8_POLY
            b >>= 1
        return res

    @classmethod
    def gf8_inv(cls, a: int) -> int:
        require(a != 0, "Division by zero in GF(8)")
        for b in range(1, 8):
            if cls.gf8_mul(a, b) == 1:
                return b
        raise ValueError("GF(8) inverse not found")

    @classmethod
    def gf8_pow_int(cls, e: int) -> int:
        x = 1
        for _ in range(e % 7):
            x = cls.gf8_mul(x, 2)
        return x

    @classmethod
    def gf8_tr2(cls, a: int) -> int:
        t = a ^ cls.gf8_mul(a, a) ^ cls.gf8_mul(cls.gf8_mul(a, a), cls.gf8_mul(a, a))
        require(t in (0, 1), f"Non-binary GF(8) trace {t}")
        return t

    def split_gf8_sub(self, z: int) -> tuple[int, int]:
        """Express z = a + b*u with a, b in GF(8) (as ints 0..7)."""
        return self.decomp_1u[z]

    def _build_symplectic_map(self) -> tuple[int, int]:
        """Verify {1, u} -> GF(8)^2 trace-symplectic correspondence."""
        u = 2
        u8 = self.frob(u)
        kappa = u ^ u8
        require(kappa != 0 and self.frob(kappa) == kappa, "u + u^8 must lie in GF(8)^*")
        for x in range(64):
            a, b = self.decomp_1u[x]
            for y in range(64):
                c, d = self.decomp_1u[y]
                z = self.mul(x, self.frob(y))
                tr_h = z ^ self.frob(z)
                symp8 = self.gf8_mul(a, d) ^ self.gf8_mul(b, c)
                expected = self.mul(kappa, self.gf8_to_gf64[symp8])
                require(tr_h == expected, "GF(64) Hermitian -> GF(8) symplectic identity failed")
        return (1, u)


def generator_sha256(H: list[list[int]]) -> str:
    canonical = "\n".join(" ".join(str(x) for x in row) for row in H) + "\n"
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def verify_hermitian_hso_and_rank(F: GF64, H: list[list[int]]) -> tuple[int, int]:
    r = len(H)
    require(r >= 1, "Empty generator matrix")
    n = len(H[0])
    require(n >= 2 * r, f"Expected n >= 2r, got n={n}, r={r}")
    for row in H:
        require(len(row) == n, "Ragged generator matrix")
        for x in row:
            require(_is_strict_int(x) and 0 <= x < 64, f"Invalid GF(64) entry {x!r}")

    for i in range(r):
        for j in range(r):
            acc = 0
            for c in range(n):
                acc ^= F.mul(H[i][c], F.frob(H[j][c]))
            require(acc == 0, f"Hermitian inner product H[{i}] . H[{j}]^(8) = {acc} != 0")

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
        M[row_i] = [F.mul(x, iv) for x in M[row_i]]
        for rr in range(r):
            if rr != row_i and M[rr][col] != 0:
                f = M[rr][col]
                M[rr] = [M[rr][c] ^ F.mul(f, M[row_i][c]) for c in range(n)]
        row_i += 1
    require(row_i == r, f"Generator matrix rank {row_i} != r={r}")
    return r, n


def verify_symplectic_conversions(F: GF64, H: list[list[int]]) -> dict[str, Any]:
    """Verify exact GF(8) (2r x 2n) and GF(2) (6r x 6n) symplectic stabilizer conversions."""
    r, n = len(H), len(H[0])
    u = 2

    S8: list[tuple[list[int], list[int]]] = []
    for row in H:
        for mult in (1, u):
            xs: list[int] = []
            zs: list[int] = []
            for v in row:
                a, b = F.split_gf8_sub(F.mul(mult, v))
                xs.append(a)
                zs.append(b)
            S8.append((xs, zs))

    m8 = len(S8)
    for a in range(m8):
        xa, za = S8[a]
        for b in range(a, m8):
            xb, zb = S8[b]
            ip = 0
            for c in range(n):
                ip ^= F.gf8_mul(xa[c], zb[c]) ^ F.gf8_mul(za[c], xb[c])
            require(ip == 0, f"GF(8) symplectic isotropy failed at ({a},{b})")

    M8 = [xs + zs for xs, zs in S8]
    rk8 = 0
    for col in range(2 * n):
        if rk8 == m8:
            break
        piv = next((rr for rr in range(rk8, m8) if M8[rr][col] != 0), None)
        if piv is None:
            continue
        M8[rk8], M8[piv] = M8[piv], M8[rk8]
        iv = F.gf8_inv(M8[rk8][col])
        M8[rk8] = [F.gf8_mul(x, iv) for x in M8[rk8]]
        for rr in range(m8):
            if rr != rk8 and M8[rr][col] != 0:
                f = M8[rr][col]
                M8[rr] = [M8[rr][c] ^ F.gf8_mul(f, M8[rk8][c]) for c in range(2 * n)]
        rk8 += 1
    require(rk8 == 2 * r, f"Expected GF(8) symplectic rank {2 * r}, got {rk8}")

    # Self-dual basis of GF(8)/GF(2): {w^3, w^5, w^6} = {3, 7, 5}
    sd_basis = [3, 7, 5]
    for i in range(3):
        for j in range(3):
            require(
                F.gf8_tr2(F.gf8_mul(sd_basis[i], sd_basis[j])) == (1 if i == j else 0),
                "GF(8) self-dual basis check failed",
            )

    S2_X: list[int] = []
    S2_Z: list[int] = []
    for xs, zs in S8:
        for b_el in sd_basis:
            xb_bits = 0
            zb_bits = 0
            for c in range(n):
                xm = F.gf8_mul(b_el, xs[c])
                zm = F.gf8_mul(b_el, zs[c])
                for t in range(3):
                    bit_idx = 3 * c + t
                    if F.gf8_tr2(F.gf8_mul(xm, sd_basis[t])):
                        xb_bits |= 1 << bit_idx
                    if F.gf8_tr2(F.gf8_mul(zm, sd_basis[t])):
                        zb_bits |= 1 << bit_idx
            S2_X.append(xb_bits)
            S2_Z.append(zb_bits)

    s2_rows = len(S2_X)
    for a in range(s2_rows):
        for b in range(a, s2_rows):
            ip = ((S2_X[a] & S2_Z[b]).bit_count() ^ (S2_Z[a] & S2_X[b]).bit_count()) & 1
            require(ip == 0, f"GF(2) symplectic isotropy failed at ({a},{b})")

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
    if any(not _is_strict_int(p) or p < 0 or p >= n for p in pos):
        return False
    if any(not _is_strict_int(v) or v < 1 or v >= 64 for v in val):
        return False
    if pos != sorted(pos):
        return False
    for i in range(r):
        acc = 0
        for p, v in zip(pos, val, strict=True):
            acc ^= F.mul(H[i][p], F.frob(v))
        if acc != 0:
            return False
    v_full = [0] * n
    for p, v in zip(pos, val, strict=True):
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


# ---------------------------------------------------------------------------
# Exact algebraic constructions: Osculating-Plane Surgery on E_5 subset PG(4, 64)
# ---------------------------------------------------------------------------


def solve_hermitian_weights(F: GF64, G: list[list[int]], seed: int) -> list[int]:
    """Deterministically find v in (GF(64)^*)^n making G * diag(v) Hermitian self-orthogonal."""
    r, n = len(G), len(G[0])
    eqs: list[list[int]] = []
    for i in range(r):
        eqs.append([F.gf64_to_gf8[F.mul(G[i][k], F.frob(G[i][k]))] for k in range(n)])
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
        iv = F.gf8_inv(M[row_i][col])
        M[row_i] = [F.gf8_mul(x, iv) for x in M[row_i]]
        for rr in range(m):
            if rr != row_i and M[rr][col] != 0:
                f = M[rr][col]
                M[rr] = [M[rr][c] ^ F.gf8_mul(f, M[row_i][c]) for c in range(n)]
        piv_cols.append(col)
        row_i += 1

    piv_set = set(piv_cols)
    free_cols = [c for c in range(n) if c not in piv_set]
    null_basis: list[list[int]] = []
    for fc in free_cols:
        vec = [0] * n
        vec[fc] = 1
        for idx, pc in enumerate(piv_cols):
            vec[pc] = M[idx][fc]
        null_basis.append(vec)

    rng = random.Random(seed)
    k_null = len(null_basis)
    require(k_null > 0, "Hermitian weight nullspace is trivial")
    for _ in range(2000):
        coeffs = [rng.randrange(1, 8) for _ in range(k_null)]
        u = [0] * n
        for cf, bv in zip(coeffs, null_basis, strict=True):
            for c in range(n):
                if bv[c]:
                    u[c] ^= F.gf8_mul(cf, bv[c])
        if all(x != 0 for x in u):
            return [F.ninth_root_of_gf8[x] for x in u]
    raise ValueError("Could not find strictly nonzero GF(8)^* Hermitian weight vector")


def elliptic_e5_affine_columns(F: GF64) -> list[list[int]]:
    """Canonical 80 affine points of E: y^2 + y = x^3 over GF(64) embedded in PG(4, 64) via [1, x, y, x^2, x*y]."""
    cols: list[list[int]] = []
    for x in range(64):
        x2 = F.mul(x, x)
        x3 = F.mul(x2, x)
        for y in range(64):
            if (F.mul(y, y) ^ y) == x3:
                cols.append([1, x, y, x2, F.mul(x, y)])
    require(len(cols) == 80, f"Expected 80 affine rational points on E: y^2 + y = x^3 over GF(64), got {len(cols)}")
    return cols


def build_e5_surgery_generator(
    F: GF64,
    *,
    include_p_inf: bool,
    exterior_points: list[list[int]],
    seed: int,
) -> list[list[int]]:
    """Build exact Hermitian-weighted 5 x n generator matrix from E_5 plus osculating-plane exterior points."""
    cols = elliptic_e5_affine_columns(F)
    if include_p_inf:
        cols.append([0, 0, 0, 0, 1])
    for pt in exterior_points:
        require(
            isinstance(pt, list)
            and len(pt) == 5
            and all(_is_strict_int(c) and 0 <= c < 64 for c in pt)
            and pt[0] == 0
            and pt[1] == 0
            and any(c != 0 for c in pt),
            f"Exterior point must lie in osculating plane {{c0=c1=0}}: {pt!r}",
        )
        cols.append(pt[:])
    n = len(cols)
    G = [[cols[c][row] for c in range(n)] for row in range(5)]
    weights = solve_hermitian_weights(F, G, seed=seed)
    return [[F.mul(G[row][c], weights[c]) for c in range(n)] for row in range(5)]


def format_construction_label(meta: dict[str, Any]) -> str:
    family = meta.get("family")
    if family == "elliptic_e5_gf4_nucleus_extension":
        return "E_5 (81 pts) + 1 GF(4)-nucleus pt in {c0=c1=0} (complete 82-arc, Hermitian-weighted)"
    if family == "elliptic_e5_osculating_plane_surgery":
        return "E_5 \\ {P_inf} (80 pts) + 3 osculating-plane pts in {c0=c1=0} (complete 83-arc, Hermitian-weighted)"
    raise ValueError(f"Unknown construction family: {family!r}")


def validate_construction_binding(F: GF64, entry: dict[str, Any], H: list[list[int]]) -> str:
    """Independently validate construction_meta, reconstruct H_gf64, and check canonical construction_label."""
    meta = entry.get("construction_meta")
    require(isinstance(meta, dict), f"{entry['id']}: missing construction_meta dict")
    expected_keys = {
        "family",
        "curve",
        "affine_points",
        "include_p_inf",
        "exterior_points",
        "seed",
        "complete_in_pg4_64",
    }
    require(set(meta.keys()) == expected_keys, f"{entry['id']}: unexpected construction_meta keys")
    require(meta["curve"] == "y^2 + y = x^3 over GF(64)", f"{entry['id']}: invalid curve equation")
    require(_strict_type_eq(meta["affine_points"], 80), f"{entry['id']}: affine_points must be 80")
    require(isinstance(meta["include_p_inf"], bool), f"{entry['id']}: include_p_inf must be bool")
    require(isinstance(meta["complete_in_pg4_64"], bool), f"{entry['id']}: complete_in_pg4_64 must be bool")
    require(_is_strict_int(meta["seed"]) and meta["seed"] >= 0, f"{entry['id']}: invalid seed")
    ext = meta["exterior_points"]
    require(isinstance(ext, list) and len(ext) >= 1, f"{entry['id']}: exterior_points must be non-empty list")

    # Verify algebraic properties of each exterior point in {c0 = c1 = 0}
    omega4 = F.exp[21]
    omega4_sq = F.exp[42]
    require(omega4 == 14 and omega4_sq == 15, "GF(4) primitive elements mismatch")
    gf4_nonzero = {1, omega4, omega4_sq}

    family = meta["family"]
    if family == "elliptic_e5_gf4_nucleus_extension":
        require(meta["include_p_inf"] is True, f"{entry['id']}: E_5 extension must include P_inf")
        require(len(ext) == 1, f"{entry['id']}: E_5 extension must have 1 exterior point")
        pt = ext[0]
        require(
            isinstance(pt, list)
            and len(pt) == 5
            and pt[0] == 0
            and pt[1] == 0
            and pt[4] == 1
            and pt[2] in gf4_nonzero
            and pt[3] in gf4_nonzero
            and F.mul(pt[2], pt[3]) != 1,
            f"{entry['id']}: exterior point {pt!r} is not a valid GF(4)-nucleus point",
        )
        require(meta["complete_in_pg4_64"] is True, f"{entry['id']}: n=82 is complete in PG(4,64)")
    elif family == "elliptic_e5_osculating_plane_surgery":
        require(meta["include_p_inf"] is False, f"{entry['id']}: surgery must replace P_inf")
        require(len(ext) == 3, f"{entry['id']}: surgery must add 3 exterior points")
        # Verify the 3 points in {c0=c1=0} are non-collinear (3x3 determinant != 0)
        p0, p1, p2 = ext[0], ext[1], ext[2]
        for pt in (p0, p1, p2):
            require(
                isinstance(pt, list)
                and len(pt) == 5
                and all(_is_strict_int(c) and 0 <= c < 64 for c in pt)
                and pt[0] == 0
                and pt[1] == 0
                and pt[4] == 1,
                f"{entry['id']}: invalid osculating-plane point {pt!r}",
            )
        # p0 is a missing-x secant point [0, 0, a, 0, 1] with Tr_{64/2}((1/a)^3) == 1
        require(p0[3] == 0 and p0[2] != 0, f"{entry['id']}: first surgery point must be [0,0,a,0,1]")
        x0 = F.inv(p0[2])
        require(F.tr_64_2(F.pow(x0, 3)) == 1, f"{entry['id']}: x0=1/{p0[2]} must have Tr(x0^3)=1")
        # p1, p2 are GF(4)-nucleus points [0, 0, a, b, 1] with a, b in GF(4)^* and a*b != 1
        for pt in (p1, p2):
            require(
                pt[2] in gf4_nonzero and pt[3] in gf4_nonzero and F.mul(pt[2], pt[3]) != 1,
                f"{entry['id']}: point {pt!r} is not a valid GF(4)-nucleus point",
            )
        # 3x3 determinant over GF(64) of (c2, c3, c4)
        det = (
            F.mul(p0[2], F.mul(p1[3], p2[4]) ^ F.mul(p1[4], p2[3]))
            ^ F.mul(p0[3], F.mul(p1[2], p2[4]) ^ F.mul(p1[4], p2[2]))
            ^ F.mul(p0[4], F.mul(p1[2], p2[3]) ^ F.mul(p1[3], p2[2]))
        )
        require(det != 0, f"{entry['id']}: osculating-plane exterior points are collinear")
        require(meta["complete_in_pg4_64"] is True, f"{entry['id']}: n=83 is complete in PG(4,64)")
    else:
        raise ValueError(f"{entry['id']}: unknown construction family {family!r}")

    H_expected = build_e5_surgery_generator(
        F,
        include_p_inf=meta["include_p_inf"],
        exterior_points=ext,
        seed=meta["seed"],
    )
    require(_strict_type_eq(H, H_expected), f"{entry['id']}: H_gf64 does not match deterministic algebraic reconstruction")
    label = format_construction_label(meta)
    require(
        _strict_type_eq(entry.get("construction_label"), label),
        f"{entry['id']}: construction_label {entry.get('construction_label')!r} != canonical {label!r}",
    )
    return label


def build_baseline_10_2_5_gf64(F: GF64) -> list[list[int]]:
    """Build exact 4 x 10 GF(64) generator for the live codetables.de [[10, 2, 5]]_8 baseline."""
    g_pows = [18, 32, 56, 15, 17, 7]
    g = [F.exp[e] for e in g_pows]
    C12: list[list[int]] = []
    for sh in range(6):
        left = [1 if i == sh else 0 for i in range(6)]
        right = [g[(j - sh) % 6] for j in range(6)]
        C12.append(left + right)
    M = [row[:] for row in C12]
    pivs: list[int] = []
    for col in (10, 11):
        piv = next(rr for rr in range(6) if rr not in pivs and M[rr][col] != 0)
        pivs.append(piv)
        iv = F.inv(M[piv][col])
        M[piv] = [F.mul(x, iv) for x in M[piv]]
        for rr in range(6):
            if rr != piv and M[rr][col] != 0:
                f = M[rr][col]
                M[rr] = [M[rr][c] ^ F.mul(f, M[piv][c]) for c in range(12)]
    return [M[rr][:10] for rr in range(6) if rr not in pivs]


def parse_gf8_str(s: str) -> int:
    if s == "0":
        return 0
    if s == "1":
        return 1
    if s == "w":
        return 2
    require(isinstance(s, str) and s.startswith("w^") and s[2:].isdigit(), f"Unexpected GF(8) token: {s!r}")
    exp = int(s[2:])
    require(2 <= exp <= 6, f"Unexpected GF(8) exponent: {s!r}")
    return GF64.gf8_pow_int(exp)


# ---------------------------------------------------------------------------
# Exact propagation closure, pin validation, and mutual independence
# ---------------------------------------------------------------------------


def propagate_closure_exact(
    seeds: list[tuple[int, int, int]],
    *,
    n_max: int = 100,
    include_classical_shorten: bool = False,
    include_direct_sum: bool = True,
) -> dict[tuple[int, int], int]:
    """Exact transitive propagation fixpoint over 1 <= n <= n_max, 0 <= k <= n."""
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


def verify_mutual_independence(
    primary_records: list[dict[str, Any]],
    *,
    ct_cells: dict[tuple[int, int], tuple[int, int]],
    n_max: int = 100,
) -> list[str]:
    """Verify no primary record can be derived from the remaining primary records + codetables.de."""
    base_seeds = [(n, k, lo) for (n, k), (lo, _hi) in ct_cells.items()]
    violations: list[str] = []
    for idx, target in enumerate(primary_records):
        others = [
            (r["n"], r["k"], r["d"])
            for j, r in enumerate(primary_records)
            if j != idx
        ]
        closure = propagate_closure_exact(
            base_seeds + others,
            n_max=n_max,
            include_classical_shorten=False,
            include_direct_sum=True,
        )
        implied = closure.get((target["n"], target["k"]), 0)
        if implied >= target["d"]:
            violations.append(
                f"{target['id']} ([[{target['n']},{target['k']},{target['d']}]]_8) "
                f"is implied with d={implied} by other primary records"
            )
    return violations


def validate_pins_and_recompute_prior_art(
    pin: dict[str, Any],
    prior: dict[str, Any],
) -> tuple[dict[tuple[int, int], tuple[int, int]], dict[tuple[int, int], dict[str, Any]], set[str], set[str]]:
    """Fail-closed validation of codetables_q8_phase2_pin.json and prior_art_pin.json."""
    require(isinstance(pin, dict), "codetables_q8_phase2_pin must be a JSON object")
    require(isinstance(prior, dict), "prior_art_pin must be a JSON object")
    require(_strict_type_eq(pin.get("schema_version"), 1), "pin: unexpected schema_version")
    require(
        _strict_type_eq(pin.get("q_code"), 64) and _strict_type_eq(pin.get("alphabet_size"), 8),
        "pin: wrong q_code/alphabet_size",
    )
    require(
        _strict_type_eq(pin.get("n_min"), 1) and _strict_type_eq(pin.get("n_max"), 100),
        "pin: wrong n_min/n_max",
    )
    require(pin.get("table_url") == EXPECTED_TABLE_URL, f"pin: unexpected table_url {pin.get('table_url')!r}")
    require(pin.get("baseline_url") == EXPECTED_BASELINE_URL, f"pin: unexpected baseline_url {pin.get('baseline_url')!r}")

    cells_raw = pin.get("cells")
    require(isinstance(cells_raw, dict), "pin: cells must be a dict")
    expected_cell_count = sum(n + 1 for n in range(1, 101))
    require(
        _strict_type_eq(pin.get("cell_count"), expected_cell_count) and len(cells_raw) == expected_cell_count,
        f"pin: expected {expected_cell_count} cells, got {pin.get('cell_count')} / {len(cells_raw)}",
    )

    ct_cells: dict[tuple[int, int], tuple[int, int]] = {}
    for key, cell in cells_raw.items():
        require(isinstance(cell, dict), f"pin: cell {key!r} is not a dict")
        n, k, lo, hi, raw = cell.get("n"), cell.get("k"), cell.get("d_lower"), cell.get("d_upper"), cell.get("raw")
        require(all(_is_strict_int(x) for x in (n, k, lo, hi)), f"pin: non-int bounds in {key!r}")
        require(key == f"{n},{k}", f"pin: key mismatch {key!r} vs ({n},{k})")
        require(1 <= n <= 100 and 0 <= k <= n, f"pin: out-of-range cell ({n},{k})")
        require(1 <= lo <= hi <= n + 1, f"pin: invalid bounds [{lo},{hi}] at ({n},{k})")
        require(isinstance(raw, str), f"pin: missing raw string at {key!r}")
        m = RAW_BOUND_RE.fullmatch(raw)
        require(m is not None, f"pin: unparseable raw string {raw!r} at {key!r}")
        raw_lo = int(m.group(1))
        raw_hi = int(m.group(2)) if m.group(2) is not None else raw_lo
        require((raw_lo, raw_hi) == (lo, hi), f"pin: raw {raw!r} disagrees with ({lo},{hi}) at {key!r}")
        ct_cells[(n, k)] = (lo, hi)

    for n in range(1, 101):
        for k in range(0, n + 1):
            require((n, k) in ct_cells, f"pin: missing grid cell ({n},{k})")

    # Validate pinned digests & dates against exact live codetables.de snapshot metadata
    pin_html_sha = require_pattern(pin.get("table_html_sha256"), SHA256_RE, "pin.table_html_sha256")
    require(
        pin_html_sha == EXPECTED_TABLE_HTML_SHA256,
        f"pin: table_html_sha256 {pin_html_sha!r} != expected {EXPECTED_TABLE_HTML_SHA256!r}",
    )
    baseline_html_sha = require_pattern(pin.get("baseline_html_sha256"), SHA256_RE, "pin.baseline_html_sha256")
    require(
        baseline_html_sha == EXPECTED_BASELINE_HTML_SHA256,
        f"pin: baseline_html_sha256 {baseline_html_sha!r} != expected {EXPECTED_BASELINE_HTML_SHA256!r}",
    )
    pin_last_change = require_pattern(pin.get("table_last_change"), DATE_DMY_RE, "pin.table_last_change")
    require(
        pin_last_change == EXPECTED_TABLE_LAST_CHANGE,
        f"pin: table_last_change {pin_last_change!r} != expected {EXPECTED_TABLE_LAST_CHANGE!r}",
    )
    base_lm = require_pattern(pin.get("baseline_last_modified"), DATE_YMD_RE, "pin.baseline_last_modified")
    require(
        base_lm == EXPECTED_BASELINE_LAST_MODIFIED,
        f"pin: baseline_last_modified {base_lm!r} != expected {EXPECTED_BASELINE_LAST_MODIFIED!r}",
    )
    base_footer = require_pattern(
        pin.get("baseline_cell_footer_last_change"), DATE_DMY_RE, "pin.baseline_cell_footer_last_change"
    )
    require(
        base_footer == EXPECTED_BASELINE_CELL_FOOTER,
        f"pin: baseline_cell_footer_last_change {base_footer!r} != expected {EXPECTED_BASELINE_CELL_FOOTER!r}",
    )
    require(
        ct_cells[(10, 2)] == EXPECTED_BASELINE_BOUNDS,
        f"pin: baseline table cell (10,2) bounds {ct_cells[(10, 2)]} != expected {EXPECTED_BASELINE_BOUNDS}",
    )

    # Validate baseline matrix inside pin
    baseline_pin = pin.get("baseline")
    require(isinstance(baseline_pin, dict), "pin: missing baseline dict")
    require(
        _strict_type_eq(baseline_pin.get("n"), 10)
        and _strict_type_eq(baseline_pin.get("k"), 2)
        and _strict_type_eq(baseline_pin.get("d"), 5)
        and _strict_type_eq(baseline_pin.get("q"), 8),
        "pin: unexpected baseline parameters",
    )
    gf8_rows = baseline_pin.get("gf8_rows")
    require(isinstance(gf8_rows, list) and len(gf8_rows) == 24, "pin: expected 24 GF(8) rows for baseline")
    for idx, row in enumerate(gf8_rows):
        require(isinstance(row, dict) and set(row.keys()) == {"x", "z"}, f"pin: bad baseline row {idx}")
        require(
            isinstance(row["x"], list) and isinstance(row["z"], list) and len(row["x"]) == 10 and len(row["z"]) == 10,
            f"pin: bad baseline row length at {idx}",
        )
        for tok in row["x"] + row["z"]:
            parse_gf8_str(tok)

    # Validate individual candidate cell pages
    cand_pages_raw = pin.get("candidate_cell_pages")
    require(isinstance(cand_pages_raw, dict) and len(cand_pages_raw) > 0, "pin: missing candidate_cell_pages")
    cand_pages: dict[tuple[int, int], dict[str, Any]] = {}
    expected_cp_keys = {"n", "k", "url", "html_sha256", "d_lower", "d_upper", "cell_footer_last_change", "last_modified"}
    for key, cp in cand_pages_raw.items():
        require(isinstance(cp, dict) and set(cp.keys()) == expected_cp_keys, f"pin: malformed candidate page {key!r}")
        cn, ck, clo, chi = cp["n"], cp["k"], cp["d_lower"], cp["d_upper"]
        require(all(_is_strict_int(x) for x in (cn, ck, clo, chi)), f"pin: non-int candidate page {key!r}")
        require(key == f"{cn},{ck}", f"pin: candidate page key mismatch {key!r}")
        require((cn, ck) in ct_cells, f"pin: candidate page ({cn},{ck}) not in table")
        require(cp["url"] == cell_page_url(cn, ck), f"pin: forged candidate page URL {cp['url']!r}")
        require_pattern(cp["html_sha256"], SHA256_RE, f"pin.candidate_cell_pages[{key}].html_sha256")
        require_pattern(cp["cell_footer_last_change"], DATE_DMY_RE, f"pin.candidate_cell_pages[{key}].footer")
        require_pattern(cp["last_modified"], DATE_YMD_RE, f"pin.candidate_cell_pages[{key}].last_modified")
        t_lo, t_hi = ct_cells[(cn, ck)]
        require((clo, chi) == (t_lo, t_hi), f"pin: candidate page ({cn},{ck}) bounds [{clo},{chi}] != table [{t_lo},{t_hi}]")
        require((cn, ck) in EXPECTED_PRIMARY_TARGETS, f"pin: unexpected candidate page ({cn},{ck})")
        exp_t = EXPECTED_PRIMARY_TARGETS[(cn, ck)]
        require(
            (clo, chi) == (exp_t["d_lower"], exp_t["d_upper"]),
            f"pin: candidate page ({cn},{ck}) bounds [{clo},{chi}] != pinned live bounds [{exp_t['d_lower']},{exp_t['d_upper']}]",
        )
        require(
            cp["html_sha256"] == exp_t["html_sha256"],
            f"pin: candidate page ({cn},{ck}) html_sha256 mismatch with pinned live digest",
        )
        require(
            cp["last_modified"] == exp_t["last_modified"],
            f"pin: candidate page ({cn},{ck}) last_modified mismatch with pinned live metadata",
        )
        require(
            cp["cell_footer_last_change"] == exp_t["cell_footer_last_change"],
            f"pin: candidate page ({cn},{ck}) footer mismatch with pinned live metadata",
        )
        cand_pages[(cn, ck)] = cp

    require(
        set(cand_pages.keys()) == set(EXPECTED_PRIMARY_TARGETS.keys()),
        f"pin: candidate_cell_pages keys {sorted(cand_pages.keys())} != expected {sorted(EXPECTED_PRIMARY_TARGETS.keys())}",
    )

    # Validate prior_art_pin.json
    require(_strict_type_eq(prior.get("schema_version"), 1), "prior_art_pin: unexpected schema_version")
    require(_strict_type_eq(prior.get("q"), 8) and _strict_type_eq(prior.get("n_max"), 100), "prior_art_pin: wrong q/n_max")
    require(prior.get("field") == "GF(64)", "prior_art_pin: wrong field")
    audit_date = require_pattern(prior.get("audit_date"), DATE_YMD_RE, "prior_art_pin.audit_date")
    cutoff_date = require_pattern(prior.get("cutoff_date"), DATE_YMD_RE, "prior_art_pin.cutoff_date")
    require(
        audit_date == EXPECTED_CUTOFF_DATE and cutoff_date == EXPECTED_CUTOFF_DATE,
        f"prior_art_pin: audit_date={audit_date!r} / cutoff_date={cutoff_date!r} != {EXPECTED_CUTOFF_DATE!r}",
    )
    prior_html_sha = require_pattern(
        prior.get("codetables_table_html_sha256"), SHA256_RE, "prior_art_pin.codetables_table_html_sha256"
    )
    prior_last_change = require_pattern(
        prior.get("codetables_last_change"), DATE_DMY_RE, "prior_art_pin.codetables_last_change"
    )
    require(prior_html_sha == pin_html_sha, "prior_art_pin: table SHA-256 mismatch with pin")
    require(prior_last_change == pin_last_change, "prior_art_pin: codetables_last_change mismatch with pin")

    sources = prior.get("sources")
    require(isinstance(sources, list) and len(sources) >= 8, "prior_art_pin: sources list incomplete")

    all_seeds: list[tuple[int, int, int]] = []
    seen_sids: set[str] = set()
    p1_triples_found: set[tuple[int, int, int]] = set()
    for src in sources:
        require(isinstance(src, dict), "prior_art_pin: source entry must be a dict")
        sid = src.get("id")
        require(isinstance(sid, str) and bool(sid) and sid not in seen_sids, f"prior_art_pin: bad/dup source id {sid!r}")
        seen_sids.add(sid)
        src_type = src.get("type")
        require(isinstance(src_type, str) and bool(src_type.strip()), f"prior_art_pin: source {sid!r} invalid type {src_type!r}")
        src_ref = src.get("reference")
        require(isinstance(src_ref, str) and bool(src_ref.strip()), f"prior_art_pin: source {sid!r} invalid reference {src_ref!r}")
        require_pattern(src.get("date"), DATE_YMD_RE, f"prior_art_pin.sources[{sid}].date")
        triples = src.get("triples")
        require(isinstance(triples, list), f"prior_art_pin: source {sid!r} missing triples list")
        for t in triples:
            require(
                isinstance(t, list) and len(t) == 3 and all(_is_strict_int(x) for x in t),
                f"prior_art_pin: malformed triple {t!r} in {sid!r}",
            )
            triple = (t[0], t[1], t[2])
            all_seeds.append(triple)
            if sid == REQUIRED_PHASE1_SOURCE_ID:
                p1_triples_found.add(triple)
        if "claimed_transitive_triples" in src:
            ct_list = src["claimed_transitive_triples"]
            require(isinstance(ct_list, list), f"prior_art_pin: bad claimed_transitive_triples in {sid!r}")
            for t in ct_list:
                require(
                    isinstance(t, list) and len(t) == 3 and all(_is_strict_int(x) for x in t),
                    f"prior_art_pin: malformed claimed triple {t!r} in {sid!r}",
                )
                all_seeds.append((t[0], t[1], t[2]))
        if sid == REQUIRED_PHASE1_SOURCE_ID:
            p1_sha = require_pattern(
                src.get("certificates_sha256"), SHA256_RE, f"prior_art_pin.sources[{sid}].certificates_sha256"
            )
            require(
                p1_sha == EXPECTED_PHASE1_CERTS_SHA256,
                f"prior_art_pin: Phase 1 certificates_sha256 {p1_sha!r} != expected {EXPECTED_PHASE1_CERTS_SHA256!r}",
            )
            require(
                PHASE1_CERTS_PATH.is_file(),
                f"prior_art_pin: checked-in Phase 1 certificates file missing at {PHASE1_CERTS_PATH}",
            )
            disk_p1_sha = sha256_file_strict(PHASE1_CERTS_PATH, root=REPO_ROOT)
            require(
                disk_p1_sha == EXPECTED_PHASE1_CERTS_SHA256,
                f"prior_art_pin: on-disk Phase 1 certificates SHA-256 {disk_p1_sha!r} != expected {EXPECTED_PHASE1_CERTS_SHA256!r}",
            )
        elif sid == "hashimoto_qecc_codetables_2026":
            require(
                src.get("commit_sha") == EXPECTED_HASHIMOTO_COMMIT,
                f"prior_art_pin: Hashimoto commit_sha mismatch {src.get('commit_sha')!r}",
            )
            require(
                src.get("impact_report_sha256") == EXPECTED_HASHIMOTO_IMPACT_SHA256,
                f"prior_art_pin: Hashimoto impact_report_sha256 mismatch {src.get('impact_report_sha256')!r}",
            )
            require(
                _strict_type_eq(src.get("parent_count"), len(triples))
                and _strict_type_eq(src.get("claimed_transitive_count"), len(src.get("claimed_transitive_triples", []))),
                "prior_art_pin: Hashimoto triple counts disagree with list lengths",
            )
        elif sid == "mizopl_clss_quantum_ame_mds":
            require(
                src.get("commit_sha") == EXPECTED_MIZOPL_COMMIT,
                f"prior_art_pin: mizopl commit_sha mismatch {src.get('commit_sha')!r}",
            )

    require(
        EXPECTED_SOURCE_IDS.issubset(seen_sids),
        f"prior_art_pin: missing required pinned sources: {sorted(EXPECTED_SOURCE_IDS - seen_sids)}",
    )
    require(
        REQUIRED_PHASE1_SOURCE_ID in seen_sids and REQUIRED_PHASE1_TRIPLES.issubset(p1_triples_found),
        "prior_art_pin: missing Phase 1 Q13 excluded source or triples",
    )

    zero_hit = prior.get("checked_zero_hit_sources")
    require(isinstance(zero_hit, list) and len(zero_hit) > 0, "prior_art_pin: checked_zero_hit_sources must be non-empty list")
    for idx, z in enumerate(zero_hit):
        require(isinstance(z, dict), f"prior_art_pin: checked_zero_hit_sources[{idx}] must be dict")
        for zf in ("date", "reference", "description"):
            zv = z.get(zf)
            require(isinstance(zv, str) and bool(zv.strip()), f"prior_art_pin: checked_zero_hit_sources[{idx}].{zf} invalid {zv!r}")

    base_seeds = [(n, k, lo) for (n, k), (lo, _hi) in ct_cells.items()]
    std_map = propagate_closure_exact(
        base_seeds + all_seeds,
        n_max=100,
        include_classical_shorten=False,
        include_direct_sum=True,
    )
    cons_map = propagate_closure_exact(
        base_seeds + all_seeds,
        n_max=100,
        include_classical_shorten=True,
        include_direct_sum=True,
    )

    exp_std: dict[str, dict[str, int]] = {}
    exp_cons: dict[str, dict[str, int]] = {}
    for (n, k), (lo, hi) in ct_cells.items():
        ds = std_map.get((n, k), lo)
        if ds > lo:
            exp_std[f"{n},{k}"] = {
                "n": n,
                "k": k,
                "codetables_d_lower": lo,
                "codetables_d_upper": hi,
                "d_prior_art": ds,
            }
        dc = cons_map.get((n, k), lo)
        if dc > lo:
            exp_cons[f"{n},{k}"] = {
                "n": n,
                "k": k,
                "codetables_d_lower": lo,
                "codetables_d_upper": hi,
                "d_prior_art": dc,
            }

    require(
        _strict_type_eq(prior.get("excluded_cells_standard_count"), len(exp_std))
        and _strict_type_eq(prior.get("excluded_cells_standard"), exp_std),
        "prior_art_pin: excluded_cells_standard disagrees with exact recomputation",
    )
    require(
        _strict_type_eq(prior.get("excluded_cells_ultra_conservative_count"), len(exp_cons))
        and _strict_type_eq(prior.get("excluded_cells_ultra_conservative"), exp_cons),
        "prior_art_pin: excluded_cells_ultra_conservative disagrees with exact recomputation",
    )

    return ct_cells, cand_pages, set(exp_std.keys()), set(exp_cons.keys())


# ---------------------------------------------------------------------------
# Strict C11 dual-engine compilation and execution
# ---------------------------------------------------------------------------


def compile_engines(build_dir: Path) -> tuple[Path, Path]:
    reject_symlinks(MAC_SRC, root=REPO_ROOT)
    reject_symlinks(DIRECT_SRC, root=REPO_ROOT)
    mac_bin = build_dir / "q8_p2_macwilliams"
    direct_bin = build_dir / "q8_p2_direct"
    for src, out_bin in ((MAC_SRC, mac_bin), (DIRECT_SRC, direct_bin)):
        cmd = ["gcc", *STRICT_CFLAGS, "-o", str(out_bin), str(src)]
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        require(
            res.returncode == 0,
            f"C11 compilation failed for {src.name} (rc={res.returncode}):\n{res.stderr}",
        )
    return mac_bin, direct_bin


def write_gf64_matrix_file(path: Path, H: list[list[int]]) -> None:
    r, n = len(H), len(H[0])
    lines = [f"{r} {n}"]
    for row in H:
        lines.append(" ".join(str(x) for x in row))
    with path.open("w", encoding="ascii", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


def write_gf8_matrix_file(path: Path, gf8_rows: list[dict[str, list[str]]], n: int) -> None:
    m = len(gf8_rows)
    lines = [f"{m} {n}"]
    for row in gf8_rows:
        xs = [str(parse_gf8_str(s)) for s in row["x"]]
        zs = [str(parse_gf8_str(s)) for s in row["z"]]
        lines.append(" ".join(xs + zs))
    with path.open("w", encoding="ascii", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


def run_engine_macwilliams(
    mac_bin: Path,
    matrix_path: Path,
    *,
    threads: int,
    gf8_mode: bool = False,
) -> dict[str, Any]:
    cmd = [str(mac_bin), str(matrix_path), "--threads", str(threads)]
    if gf8_mode:
        cmd.append("--gf8")
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    require(res.returncode == 0, f"Engine 1 failed (rc={res.returncode}): {res.stderr.strip()}")
    data = strict_json_loads(res.stdout)
    require(isinstance(data, dict), "Engine 1 returned non-dict JSON")
    require(_is_strict_int(data.get("elapsed_us")) and data["elapsed_us"] >= 0, "Engine 1 missing integer elapsed_us")
    return data


def run_engine_direct(
    direct_bin: Path,
    matrix_path: Path,
    *,
    max_w: int,
    threads: int,
    find_witness: bool = True,
) -> dict[str, Any]:
    cmd = [str(direct_bin), str(matrix_path), "--max-w", str(max_w), "--threads", str(threads)]
    if find_witness:
        cmd.append("--find-witness")
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    require(res.returncode == 0, f"Engine 2 failed (rc={res.returncode}): {res.stderr.strip()}")
    data = strict_json_loads(res.stdout)
    require(isinstance(data, dict), "Engine 2 returned non-dict JSON")
    require(_is_strict_int(data.get("elapsed_us")) and data["elapsed_us"] >= 0, "Engine 2 missing integer elapsed_us")
    return data


def run_engine_pg4_complete(
    direct_bin: Path,
    matrix_path: Path,
    *,
    threads: int,
) -> dict[str, Any]:
    cmd = [str(direct_bin), str(matrix_path), "--pg4-complete", "--threads", str(threads)]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    require(res.returncode == 0, f"Engine 2 --pg4-complete failed (rc={res.returncode}): {res.stderr.strip()}")
    data = strict_json_loads(res.stdout)
    require(isinstance(data, dict), "Engine 2 --pg4-complete returned non-dict JSON")
    require(
        _strict_type_eq(data.get("mode"), "pg4_complete")
        and _strict_type_eq(data.get("r"), 5)
        and _strict_type_eq(data.get("projective_points"), PG4_PROJECTIVE_POINTS)
        and _is_strict_int(data.get("covered"))
        and _is_strict_int(data.get("missing"))
        and data["covered"] + data["missing"] == PG4_PROJECTIVE_POINTS
        and isinstance(data.get("complete"), bool)
        and data["complete"] == (data["missing"] == 0)
        and _is_strict_int(data.get("elapsed_us"))
        and data["elapsed_us"] >= 0
        and isinstance(data.get("uncovered_points"), list),
        "Engine 2 --pg4-complete returned malformed JSON",
    )
    return data


# ---------------------------------------------------------------------------
# Phase 2 records definition & verification
# ---------------------------------------------------------------------------


def build_phase2_records_doc(F: GF64, pin: dict[str, Any]) -> dict[str, Any]:
    """Deterministically build data/codetables_q8_phase2/records.json."""
    ct_cells = {
        (int(c["n"]), int(c["k"])): (int(c["d_lower"]), int(c["d_upper"]))
        for c in pin["cells"].values()
    }
    cand_pages = pin["candidate_cell_pages"]

    records: list[dict[str, Any]] = []

    # 1. Baseline: verbatim live codetables.de [[10, 2, 5]]_8
    H_base = build_baseline_10_2_5_gf64(F)
    verify_hermitian_hso_and_rank(F, H_base)
    b_lo, b_hi = ct_cells[(10, 2)]
    records.append(
        {
            "id": "baseline_10_2_5",
            "role": "baseline",
            "n": 10,
            "k": 2,
            "r": 4,
            "d": 5,
            "codetables_before": [b_lo, b_hi],
            "cell_page_url": pin["baseline_url"],
            "cell_page_html_sha256": pin["baseline_html_sha256"],
            "construction_label": "Live codetables.de [[10, 2, 5]]_8 shortened QC over GF(64) (baseline)",
            "construction_meta": {
                "family": "codetables_shortened_qc_baseline",
                "source_construction": pin["baseline"]["source_construction"],
            },
            "generator_sha256": generator_sha256(H_base),
            "H_gf64": H_base,
        }
    )

    # 2. Primary Record 1: [[82, 72, 5]]_8 (E_5 + 1 GF(4)-nucleus point; complete 82-arc in PG(4, 64))
    meta_82: dict[str, Any] = {
        "family": "elliptic_e5_gf4_nucleus_extension",
        "curve": "y^2 + y = x^3 over GF(64)",
        "affine_points": 80,
        "include_p_inf": True,
        "exterior_points": [[0, 0, 14, 1, 1]],
        "seed": 2082,
        "complete_in_pg4_64": True,
    }
    H_82 = build_e5_surgery_generator(
        F,
        include_p_inf=True,
        exterior_points=meta_82["exterior_points"],
        seed=2082,
    )
    verify_hermitian_hso_and_rank(F, H_82)
    lo82, hi82 = ct_cells[(82, 72)]
    cp82 = cand_pages["82,72"]
    records.append(
        {
            "id": "rec_82_72_5",
            "role": "record",
            "n": 82,
            "k": 72,
            "r": 5,
            "d": 5,
            "codetables_before": [lo82, hi82],
            "cell_page_url": cp82["url"],
            "cell_page_html_sha256": cp82["html_sha256"],
            "construction_label": format_construction_label(meta_82),
            "construction_meta": meta_82,
            "generator_sha256": generator_sha256(H_82),
            "H_gf64": H_82,
        }
    )

    # 3. Primary Record 2: [[83, 73, 5]]_8 (E_5 \ {P_inf} + 3 osculating-plane exterior points)
    meta_83: dict[str, Any] = {
        "family": "elliptic_e5_osculating_plane_surgery",
        "curve": "y^2 + y = x^3 over GF(64)",
        "affine_points": 80,
        "include_p_inf": False,
        "exterior_points": [
            [0, 0, 24, 0, 1],
            [0, 0, 14, 1, 1],
            [0, 0, 1, 15, 1],
        ],
        "seed": 2083,
        "complete_in_pg4_64": True,
    }
    H_83 = build_e5_surgery_generator(
        F,
        include_p_inf=False,
        exterior_points=meta_83["exterior_points"],
        seed=2083,
    )
    verify_hermitian_hso_and_rank(F, H_83)
    lo83, hi83 = ct_cells[(83, 73)]
    cp83 = cand_pages["83,73"]
    records.append(
        {
            "id": "rec_83_73_5",
            "role": "record",
            "n": 83,
            "k": 73,
            "r": 5,
            "d": 5,
            "codetables_before": [lo83, hi83],
            "cell_page_url": cp83["url"],
            "cell_page_html_sha256": cp83["html_sha256"],
            "construction_label": format_construction_label(meta_83),
            "construction_meta": meta_83,
            "generator_sha256": generator_sha256(H_83),
            "H_gf64": H_83,
        }
    )

    return {
        "schema_version": 1,
        "q": 8,
        "field": "GF(64)",
        "poly_hex": "0x5B",
        "poly_desc": "u^6 + u^4 + u^3 + u + 1 (Conway polynomial over GF(2))",
        "sub_poly_desc": "w^3 + w + 1 with w = u^9",
        "records": records,
    }


def validate_records_doc(
    F: GF64,
    rec_doc: dict[str, Any],
    pin: dict[str, Any],
    ct_cells: dict[tuple[int, int], tuple[int, int]],
    cand_pages: dict[tuple[int, int], dict[str, Any]],
    excl_std: set[str],
    excl_cons: set[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Validate records.json structure, bound provenance, algebraic reconstruction, and prior-art disjointness."""
    require(isinstance(rec_doc, dict), "records.json must be a JSON object")
    expected_top_keys = {"schema_version", "q", "field", "poly_hex", "poly_desc", "sub_poly_desc", "records"}
    require(set(rec_doc.keys()) == expected_top_keys, "records.json unexpected top-level keys")
    require(_strict_type_eq(rec_doc["schema_version"], 1), "records.json: schema_version != 1")
    require(_strict_type_eq(rec_doc["q"], 8) and rec_doc["field"] == "GF(64)", "records.json: wrong q/field")
    require(rec_doc["poly_hex"] == "0x5B", "records.json: wrong poly_hex")

    entries = rec_doc.get("records")
    require(isinstance(entries, list) and len(entries) > 0, "records.json: records must be a non-empty list")

    expected_entry_keys = {
        "id",
        "role",
        "n",
        "k",
        "r",
        "d",
        "codetables_before",
        "cell_page_url",
        "cell_page_html_sha256",
        "construction_label",
        "construction_meta",
        "generator_sha256",
        "H_gf64",
    }

    baselines: list[dict[str, Any]] = []
    primaries: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_primary_cells: set[tuple[int, int]] = set()

    for entry in entries:
        require(isinstance(entry, dict) and set(entry.keys()) == expected_entry_keys, "records.json: bad entry keys")
        cid = entry["id"]
        role = entry["role"]
        require(isinstance(cid, str) and bool(cid) and cid not in seen_ids, f"records.json: bad/dup id {cid!r}")
        seen_ids.add(cid)
        require(role in ("baseline", "record"), f"records.json: invalid role {role!r} on {cid}")

        n, k, r, d = entry["n"], entry["k"], entry["r"], entry["d"]
        require(all(_is_strict_int(x) for x in (n, k, r, d)), f"{cid}: non-int parameters")
        require(1 <= n <= 100 and 1 <= r <= 6 and k == n - 2 * r and k >= 0 and d >= 1, f"{cid}: inconsistent params")

        H = entry["H_gf64"]
        require(isinstance(H, list), f"{cid}: H_gf64 must be a list")
        hr, hn = verify_hermitian_hso_and_rank(F, H)
        require((hr, hn) == (r, n), f"{cid}: H_gf64 shape ({hr},{hn}) != ({r},{n})")
        require(
            _strict_type_eq(entry["generator_sha256"], generator_sha256(H)),
            f"{cid}: generator_sha256 mismatch",
        )

        before = entry["codetables_before"]
        require(
            isinstance(before, list) and len(before) == 2 and all(_is_strict_int(x) for x in before),
            f"{cid}: malformed codetables_before",
        )
        t_lo, t_hi = ct_cells[(n, k)]
        require((before[0], before[1]) == (t_lo, t_hi), f"{cid}: codetables_before {before} != table [{t_lo},{t_hi}]")

        if role == "baseline":
            require((n, k, r, d) == (10, 2, 4, 5), f"{cid}: unexpected baseline params")
            require(entry["cell_page_url"] == pin["baseline_url"], f"{cid}: baseline URL mismatch")
            require(
                entry["cell_page_html_sha256"] == pin["baseline_html_sha256"],
                f"{cid}: baseline cell_page_html_sha256 mismatch",
            )
            H_expected = build_baseline_10_2_5_gf64(F)
            require(_strict_type_eq(H, H_expected), f"{cid}: baseline H_gf64 mismatch")
            baselines.append(entry)
        else:
            require(n > 81, f"{cid}: Phase 2 primary record must satisfy n > 81 (beyond elliptic ceiling)")
            require((n, k) not in seen_primary_cells, f"{cid}: duplicate primary cell ({n},{k})")
            seen_primary_cells.add((n, k))
            require((n, k) in EXPECTED_PRIMARY_TARGETS, f"{cid}: unexpected primary target cell ({n},{k})")
            exp_t = EXPECTED_PRIMARY_TARGETS[(n, k)]
            require(
                cid == exp_t["id"] and r == exp_t["r"] and d == exp_t["d"],
                f"{cid}: primary target parameters (id={cid}, r={r}, d={d}) != expected {exp_t}",
            )
            require((n, k) in cand_pages, f"{cid}: missing individual pinned candidate cell page for ({n},{k})")
            cp = cand_pages[(n, k)]
            require(entry["cell_page_url"] == cp["url"], f"{cid}: cell_page_url mismatch with pin")
            require(entry["cell_page_html_sha256"] == cp["html_sha256"], f"{cid}: cell_page_html_sha256 mismatch")
            require(t_lo < d <= t_hi, f"{cid}: d={d} does not improve ({t_lo}, {t_hi}]")
            require(
                d == t_hi,
                f"{cid}: Phase 2 requires exact-optimal closure d == d_upper ({d} != {t_hi})",
            )
            key = f"{n},{k}"
            require(key not in excl_std, f"{cid}: cell {key} collides with standard prior-art closure")
            require(key not in excl_cons, f"{cid}: cell {key} collides with ultra-conservative prior-art closure")
            validate_construction_binding(F, entry, H)
            primaries.append(entry)

    require(len(baselines) == EXPECTED_BASELINE_COUNT, f"Expected {EXPECTED_BASELINE_COUNT} baseline, got {len(baselines)}")
    require(len(primaries) == EXPECTED_PRIMARY_COUNT, f"Expected {EXPECTED_PRIMARY_COUNT} primary records, got {len(primaries)}")
    require(
        seen_primary_cells == set(EXPECTED_PRIMARY_TARGETS.keys()),
        f"records.json primary cells {sorted(seen_primary_cells)} != expected {sorted(EXPECTED_PRIMARY_TARGETS.keys())}",
    )

    mi_violations = verify_mutual_independence(primaries, ct_cells=ct_cells, n_max=100)
    require(mi_violations == [], f"Mutual independence violated: {mi_violations}")
    return baselines, primaries


def run_negative_controls(
    F: GF64,
    mac_bin: Path,
    direct_bin: Path,
    baseline_entry: dict[str, Any],
    work_dir: Path,
    threads: int,
) -> dict[str, Any]:
    """Run non-Hermitian tamper control and dropped-row distance-drop control."""
    H_base: list[list[int]] = [row[:] for row in baseline_entry["H_gf64"]]

    # Control 1: flip a single entry to break Hermitian self-orthogonality
    H_bad = [row[:] for row in H_base]
    H_bad[0][0] ^= 1
    py_rejected = False
    try:
        verify_hermitian_hso_and_rank(F, H_bad)
    except ValueError:
        py_rejected = True
    require(py_rejected, "Negative control failed: Python accepted non-Hermitian matrix")

    bad_path = work_dir / "tamper_non_hso.txt"
    write_gf64_matrix_file(bad_path, H_bad)
    res1 = subprocess.run([str(mac_bin), str(bad_path), "--threads", "1"], capture_output=True, text=True, check=False)
    res2 = subprocess.run(
        [str(direct_bin), str(bad_path), "--max-w", "2", "--threads", "1"],
        capture_output=True,
        text=True,
        check=False,
    )
    require(res1.returncode == 2, f"Negative control: Engine 1 expected rc=2, got {res1.returncode}")
    require(res2.returncode == 2, f"Negative control: Engine 2 expected rc=2, got {res2.returncode}")

    # Control 2: rank-3 Hermitian self-orthogonal subcode of [[10, 2, 5]]_8 (drops 1 stabilizer) -> [[10, 4, d_drop]]_8
    H_drop = [[H_base[i][c] ^ H_base[3][c] for c in range(10)] for i in range(3)]
    verify_hermitian_hso_and_rank(F, H_drop)
    drop_path = work_dir / "tamper_dropped_row.txt"
    write_gf64_matrix_file(drop_path, H_drop)
    e1 = run_engine_macwilliams(mac_bin, drop_path, threads=threads)
    A_drop = e1["A"]
    B_drop = macwilliams_q64_prefix(A_drop, 10, 5)
    d_drop = next(w for w in range(1, 6) if B_drop[w] > A_drop[w])
    require(2 <= d_drop < 5, f"Dropped-row control should yield 2 <= d_drop < 5, got {d_drop}")
    e2_cnt = run_engine_direct(direct_bin, drop_path, max_w=d_drop, threads=threads, find_witness=False)
    require(
        e2_cnt["stab_counts"] == A_drop[1 : d_drop + 1],
        "Dropped-row control: Engine 2 stab_counts disagrees with Engine 1",
    )
    require(
        e2_cnt["logical_counts"] == [B_drop[w] - A_drop[w] for w in range(1, d_drop + 1)],
        "Dropped-row control: Engine 2 logical_counts disagrees with MacWilliams",
    )
    e2_wit = run_engine_direct(direct_bin, drop_path, max_w=d_drop - 1, threads=threads, find_witness=True)
    require(
        _strict_type_eq(e2_wit["logicals_le_max_w"], 0)
        and e2_wit["stab_counts"] == A_drop[1:d_drop],
        "Dropped-row control: Engine 2 below-d_drop verification failed",
    )
    wit = e2_wit.get("witness")
    require(
        isinstance(wit, dict)
        and _strict_type_eq(wit.get("w"), d_drop)
        and verify_witness_python(F, H_drop, wit["pos"], wit["val"], expected_w=d_drop),
        "Dropped-row control: witness verification failed",
    )

    return {
        "non_hermitian_tamper_rejected_python": True,
        "non_hermitian_tamper_rejected_engine1": True,
        "non_hermitian_tamper_rejected_engine2": True,
        "dropped_row_baseline_n": 10,
        "dropped_row_baseline_k": 4,
        "dropped_row_baseline_d": d_drop,
        "dropped_row_dual_engine_match": True,
    }


def certify_all(
    F: GF64,
    pin: dict[str, Any],
    prior: dict[str, Any],
    rec_doc: dict[str, Any],
    *,
    threads: int,
) -> dict[str, Any]:
    """Run full dual-engine certification on all records and return certificates.json payload."""
    ct_cells, cand_pages, excl_std, excl_cons = validate_pins_and_recompute_prior_art(pin, prior)
    baselines, primaries = validate_records_doc(F, rec_doc, pin, ct_cells, cand_pages, excl_std, excl_cons)

    tmp_root = os.environ.get("TMPDIR") or None
    with tempfile.TemporaryDirectory(prefix="qc_q8_p2_cert_", dir=tmp_root) as td:
        work_dir = Path(td)
        mac_bin, direct_bin = compile_engines(work_dir)

        # Live exhaustive PG(4, 64) completeness baseline on full E_5 (81 points)
        e5_cols = elliptic_e5_affine_columns(F) + [[0, 0, 0, 0, 1]]
        e5_mat = [[e5_cols[c][row] for c in range(81)] for row in range(5)]
        e5_path = work_dir / "e5_81.txt"
        write_gf64_matrix_file(e5_path, e5_mat)
        e5_pg4 = run_engine_pg4_complete(direct_bin, e5_path, threads=threads)
        require(
            _strict_type_eq(e5_pg4["n"], 81)
            and _strict_type_eq(e5_pg4["missing"], 6)
            and e5_pg4["complete"] is False
            and len(e5_pg4["uncovered_points"]) == 6,
            f"E_5 PG(4,64) completeness baseline unexpected: missing={e5_pg4['missing']}",
        )
        expected_e5_uncov_c4 = sorted(
            [0, 0, a, b, 1]
            for a in (1, 14, 15)
            for b in (1, 14, 15)
            if F.mul(a, b) != 1
        )
        expected_e5_uncov_lead = sorted(
            [0, 0, 1, F.mul(pt[3], F.inv(pt[2])), F.inv(pt[2])]
            for pt in expected_e5_uncov_c4
        )
        require(
            sorted(e5_pg4["uncovered_points"]) == expected_e5_uncov_lead,
            f"E_5 uncovered points {e5_pg4['uncovered_points']} != expected GF(4)-nucleus set {expected_e5_uncov_lead}",
        )

        certs: list[dict[str, Any]] = []
        for entry in rec_doc["records"]:
            cid = entry["id"]
            n, k, r, d = entry["n"], entry["k"], entry["r"], entry["d"]
            H = entry["H_gf64"]
            symp_info = verify_symplectic_conversions(F, H)

            mat_path = work_dir / f"{cid}.txt"
            write_gf64_matrix_file(mat_path, H)

            # Engine 1: Exhaustive MacWilliams over GF(64)
            e1 = run_engine_macwilliams(mac_bin, mat_path, threads=threads, gf8_mode=False)
            require(
                _strict_type_eq(e1.get("mode"), "f64")
                and _strict_type_eq(e1.get("r"), r)
                and _strict_type_eq(e1.get("n"), n)
                and _strict_type_eq(e1.get("k"), k)
                and _strict_type_eq(e1.get("total"), 64**r)
                and _strict_type_eq(e1.get("projective_visited"), (64**r - 1) // 63),
                f"{cid}: Engine 1 metadata mismatch",
            )
            A = e1["A"]
            require(
                isinstance(A, list)
                and len(A) == n + 1
                and all(_is_strict_int(x) and x >= 0 for x in A)
                and A[0] == 1
                and sum(A) == 64**r,
                f"{cid}: Engine 1 malformed A_w",
            )
            min_stab_wt = next((w for w in range(1, n + 1) if A[w] > 0), 0)
            require(_strict_type_eq(e1.get("min_stab_wt"), min_stab_wt), f"{cid}: Engine 1 min_stab_wt mismatch")

            B_prefix = macwilliams_q64_prefix(A, n, d)
            require(B_prefix[0] == 1, f"{cid}: MacWilliams B[0] != 1")
            require(A[1:d] == B_prefix[1:d], f"{cid}: MacWilliams found logical weight < {d}")
            require(B_prefix[d] > A[d], f"{cid}: MacWilliams found zero logicals at weight d={d}")

            # Baseline also cross-checked verbatim against live codetables.de GF(8) matrix
            verbatim_gf8_match: bool | None = None
            if entry["role"] == "baseline":
                gf8_path = work_dir / f"{cid}_verbatim_gf8.txt"
                write_gf8_matrix_file(gf8_path, pin["baseline"]["gf8_rows"], n)
                e1_gf8 = run_engine_macwilliams(mac_bin, gf8_path, threads=threads, gf8_mode=True)
                require(
                    _strict_type_eq(e1_gf8.get("mode"), "gf8")
                    and _strict_type_eq(e1_gf8.get("A"), A),
                    f"{cid}: Verbatim codetables.de GF(8) matrix A_w disagrees with GF(64) generator",
                )
                verbatim_gf8_match = True

            # Engine 2: Direct MITM syndrome enumeration up to d - 1 + explicit weight-d witness
            e2 = run_engine_direct(direct_bin, mat_path, max_w=d - 1, threads=threads, find_witness=True)
            require(
                _strict_type_eq(e2.get("r"), r)
                and _strict_type_eq(e2.get("n"), n)
                and _strict_type_eq(e2.get("k"), k)
                and _strict_type_eq(e2.get("rank"), r)
                and _strict_type_eq(e2.get("max_w"), d - 1)
                and _strict_type_eq(e2.get("logicals_le_max_w"), 0)
                and _strict_type_eq(e2.get("stab_counts"), A[1:d])
                and _strict_type_eq(e2.get("logical_counts"), [0] * (d - 1)),
                f"{cid}: Engine 2 disagrees with Engine 1 / MacWilliams",
            )
            wit = e2.get("witness")
            require(
                isinstance(wit, dict)
                and set(wit.keys()) == {"w", "pos", "val"}
                and _strict_type_eq(wit["w"], d)
                and verify_witness_python(F, H, wit["pos"], wit["val"], expected_w=d),
                f"{cid}: Engine 2 logical witness failed independent Python verification",
            )

            # Live exhaustive PG(4, 64) completeness verification for r=5 primary records
            pg4_missing: int | None = None
            pg4_complete: bool | None = None
            if entry["role"] == "record":
                pg4_res = run_engine_pg4_complete(direct_bin, mat_path, threads=threads)
                require(
                    _strict_type_eq(pg4_res["n"], n)
                    and _strict_type_eq(pg4_res["missing"], 0)
                    and pg4_res["complete"] is True
                    and pg4_res["uncovered_points"] == [],
                    f"{cid}: expected complete arc in PG(4,64), got missing={pg4_res['missing']}",
                )
                require(
                    entry["construction_meta"]["complete_in_pg4_64"] is pg4_res["complete"],
                    f"{cid}: construction_meta.complete_in_pg4_64 disagrees with live PG(4,64) scan",
                )
                pg4_missing = pg4_res["missing"]
                pg4_complete = pg4_res["complete"]

            t_lo, t_hi = ct_cells[(n, k)]
            cert_obj: dict[str, Any] = {
                "id": cid,
                "role": entry["role"],
                "n": n,
                "k": k,
                "r": r,
                "d": d,
                "pure": min_stab_wt >= d,
                "exact_optimal": d == t_hi,
                "codetables_before": [t_lo, t_hi],
                "gain": d - t_lo,
                "cell_page_url": entry["cell_page_url"],
                "cell_page_html_sha256": entry["cell_page_html_sha256"],
                "construction_label": entry["construction_label"],
                "generator_sha256": entry["generator_sha256"],
                "min_stab_wt": min_stab_wt,
                "symplectic_conversions": symp_info,
                "engine1_total_stabilizers": 64**r,
                "engine1_projective_visited": (64**r - 1) // 63,
                "engine1_A_below_d": A[1:d],
                "engine1_B_below_d": B_prefix[1:d],
                "engine1_A_d": A[d],
                "engine1_B_d": B_prefix[d],
                "engine1_logicals_at_d": B_prefix[d] - A[d],
                "engine1_A_full": A,
                "engine2_max_w": d - 1,
                "engine2_stab_counts_below_d": e2["stab_counts"],
                "engine2_logical_counts_below_d": e2["logical_counts"],
                "engine2_witness": wit,
                "pg4_64_missing": pg4_missing,
                "pg4_64_complete": pg4_complete,
                "verbatim_gf8_baseline_match": verbatim_gf8_match,
                "dual_engine_agreement": True,
            }
            certs.append(cert_obj)

        tamper_controls = run_negative_controls(F, mac_bin, direct_bin, baselines[0], work_dir, threads)

    return {
        "schema_version": 1,
        "q": 8,
        "field": "GF(64)",
        "n_max": 100,
        "cutoff_date": EXPECTED_CUTOFF_DATE,
        "codetables_table_url": pin["table_url"],
        "codetables_pin_html_sha256": pin["table_html_sha256"],
        "codetables_pin_json_sha256": sha256_file_strict(PIN_PATH, root=REPO_ROOT),
        "baseline_html_sha256": pin["baseline_html_sha256"],
        "prior_art_pin_sha256": sha256_file_strict(PRIOR_PATH, root=REPO_ROOT),
        "records_json_sha256": hashlib.sha256(
            (json.dumps(rec_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
        ).hexdigest(),
        "engine_sources": {
            "scripts/codetables_q8_phase2_macwilliams.c": sha256_file_strict(MAC_SRC, root=REPO_ROOT),
            "scripts/codetables_q8_phase2_direct.c": sha256_file_strict(DIRECT_SRC, root=REPO_ROOT),
        },
        "compiler_flags": list(STRICT_CFLAGS),
        "prior_art_source_count": len(prior["sources"]),
        "prior_art_standard_cells": prior["excluded_cells_standard_count"],
        "prior_art_ultra_conservative_cells": prior["excluded_cells_ultra_conservative_count"],
        "expected_baseline_count": len(baselines),
        "expected_record_count": len(primaries),
        "mutual_independence_verified": True,
        "zero_prior_art_overlap_verified": True,
        "pg4_64_coverage": {
            "projective_points": PG4_PROJECTIVE_POINTS,
            "e5_n": 81,
            "e5_missing": e5_pg4["missing"],
            "e5_complete": e5_pg4["complete"],
            "e5_uncovered_points_c4_norm": expected_e5_uncov_c4,
            "e5_uncovered_points_lead_norm": expected_e5_uncov_lead,
        },
        "tamper_controls": tamper_controls,
        "certificates": certs,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="Generate records.json and certificates.json")
    mode.add_argument("--check", action="store_true", help="Replay dual-engine certification and check against disk")
    parser.add_argument("--threads", type=int, default=3)
    args = parser.parse_args()
    require(1 <= args.threads <= 4, "--threads must be in 1..4")

    F = GF64()
    pin = strict_json_load(PIN_PATH, root=REPO_ROOT)
    prior = strict_json_load(PRIOR_PATH, root=REPO_ROOT)

    if args.write:
        rec_doc = build_phase2_records_doc(F, pin)
        rec_text = json.dumps(rec_doc, indent=2, sort_keys=True) + "\n"
        write_text_lf_atomic(RECORDS_PATH, rec_text)
        cert_doc = certify_all(F, pin, prior, rec_doc, threads=args.threads)
        cert_text = json.dumps(cert_doc, indent=2, sort_keys=True) + "\n"
        write_text_lf_atomic(CERTS_PATH, cert_text)
        print(
            f"Wrote {RECORDS_PATH.name} and {CERTS_PATH.name}: "
            f"{cert_doc['expected_record_count']} primary exact-optimal records + "
            f"{cert_doc['expected_baseline_count']} baseline certified."
        )
    else:
        rec_doc = strict_json_load(RECORDS_PATH, root=REPO_ROOT)
        disk_cert_doc = strict_json_load(CERTS_PATH, root=REPO_ROOT)
        fresh_cert_doc = certify_all(F, pin, prior, rec_doc, threads=args.threads)
        require(
            _strict_type_eq(fresh_cert_doc, disk_cert_doc),
            "certificates.json on disk differs from fresh dual-engine replay",
        )
        print(
            f"CHECK PASS: {fresh_cert_doc['expected_record_count']} primary exact-optimal records + "
            f"{fresh_cert_doc['expected_baseline_count']} baseline verified bit-for-bit across both C11 UBSan engines."
        )


if __name__ == "__main__":
    main()
