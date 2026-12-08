#!/usr/bin/env python3
"""Dual-engine exact certifier for quinary (q=5, GF(25)) codetables.de Phase 2 (n = 51..100).

Strict Q32-class verification discipline:
  - Engine 1 (scripts/codetables_q5_phase2_macwilliams.c): strict ISO C11 UBSan bit-sliced
    exact stabilizer weight enumerator (f25 + --gf5) + exact arbitrary-precision Python integer
    quantum MacWilliams / Krawtchouk transform over Q = 25.
  - Engine 2 (scripts/codetables_q5_phase2_direct.c): completely independent strict ISO C11 UBSan
    exact Midpoint-Pivot Syndrome Meet-in-the-Middle verifier (f25 + --gf5) proving zero
    nontrivial logicals of weight < d and producing an explicit weight-d logical witness
    independently verified in pure Python.
  - Zero ast.Assert, zero floating-point arithmetic, LF-strict / symlink-safe I/O, fail-closed
    live codetables.de + prior-art pin verification (including on-disk Phase 1 certificates.json
    SHA-256 verification and exact standard + ultra-conservative transitive closures), deterministic
    algebraic reconstruction bound to canonical construction_label, mutual-independence verification,
    and live negative controls.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data" / "codetables_q5_phase2"
PIN_PATH = DATA_DIR / "codetables_q5_phase2_pin.json"
PRIOR_PATH = DATA_DIR / "prior_art_pin.json"
RECORDS_PATH = DATA_DIR / "records.json"
CERTS_PATH = DATA_DIR / "certificates.json"
PHASE1_CERTS_PATH = REPO_ROOT / "data" / "codetables_q5" / "certificates.json"

MAC_SRC = REPO_ROOT / "scripts" / "codetables_q5_phase2_macwilliams.c"
DIRECT_SRC = REPO_ROOT / "scripts" / "codetables_q5_phase2_direct.c"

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

EXPECTED_TABLE_URL = "https://www.codetables.de/QECC/Tables_color.php?q=25&n0=1&n1=100&k0=0&k1=100"
EXPECTED_TABLE_HTML_SHA256 = "e75b04d22fa73aab8659cbc1f67c184c0fa205ecd959e7fe0e60bcc84c354c26"
EXPECTED_TABLE_LAST_CHANGE = "23.05.2024"

EXPECTED_BASELINE_URL = "https://www.codetables.de/QECC/QECC.php?q=25&n=20&k=10"
EXPECTED_BASELINE_HTML_SHA256 = "13de17cbf32f8c0700d91c945d5f51e024b09c859a979627cf2b29bd00d964f9"
EXPECTED_BASELINE_LAST_MODIFIED = "2014-10-16"
EXPECTED_BASELINE_CELL_FOOTER = "10.06.2024"
EXPECTED_BASELINE_BOUNDS = (5, 6)

EXPECTED_CUTOFF_DATE = "2026-12-08"
EXPECTED_PHASE1_CERTS_SHA256 = "9ba02a21afdc6853d6d73393a1e186d75ee1f0c8fa88d751ac7eb137b99e2200"
EXPECTED_HASHIMOTO_COMMIT = "bb3d3e13307e"
EXPECTED_HASHIMOTO_IMPACT_SHA256 = "22270d6ba3e2446f1ee3ced051308a2cc9a064a690b3708fe79c2633a1dbae35"
EXPECTED_MIZOPL_COMMIT = "5bf14dbcee07"
EXPECTED_MIZOPL_REPORT_SHA256 = "5a90df15d5349d5d5d3fd1b313482b398a45e15fdeaf3311f1cf6d37af308f45"

REQUIRED_PHASE1_SOURCE_ID = "qc_lab_codetables_q5_phase1"
REQUIRED_PHASE1_TRIPLES: frozenset[tuple[int, int, int]] = frozenset(
    {
        (21, 9, 6),
        (23, 11, 6),
        (29, 13, 7),
        (30, 14, 7),
        (37, 27, 5),
        (38, 28, 5),
        (39, 29, 5),
        (40, 30, 5),
        (44, 34, 5),
    }
)
EXPECTED_PRIOR_ART_SOURCE_SPECS: dict[str, dict[str, Any]] = {
    "hashimoto_qecc_codetables_2026": {
        "extracted_n_le_100_count": 93,
        "beating_codetables_count": 93,
        "triples_sha256": "29bf89beb9f738fa0bd7ba99cf7b032899e42cfa89d36c801f5893da0ea96062",
        "upstream_key": "impact_report_sha256",
        "upstream_sha256": EXPECTED_HASHIMOTO_IMPACT_SHA256,
    },
    "mizopl_clss_quantum_ame_mds": {
        "extracted_n_le_100_count": 5,
        "beating_codetables_count": 0,
        "triples_sha256": "697cc0532793a68802f0379819f4622a1c1495a3bbd1c36bc96df9a51a92b112",
        "upstream_key": "verification_report_sha256",
        "upstream_sha256": EXPECTED_MIZOPL_REPORT_SHA256,
    },
    "quantavane_quantum_codes_2026": {
        "extracted_n_le_100_count": 2,
        "beating_codetables_count": 2,
        "triples_sha256": "dd1e08aee4b98a546c109f54786a0c4ad0fb33c875d4e7b7e588d9a3979445d9",
        "upstream_key": "html_sha256",
        "upstream_sha256": "77d8190e48d50e8631139cbf72b702d6101aae3f9fbb2aa7cd588b7e5ed56736",
    },
    "arxiv_2405_15057v2": {
        "extracted_n_le_100_count": 80,
        "beating_codetables_count": 0,
        "triples_sha256": "44f9f9ab16c6a7a332843e218958cbb5f532489a0922fcf1c08330ea420aada5",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "a2440762f2c03a7089bd2ad36fcc151ebc4fb634312f8f20dfb637222f7a87d7",
    },
    "arxiv_2412_13613v3": {
        "extracted_n_le_100_count": 91,
        "beating_codetables_count": 90,
        "triples_sha256": "168e178f7d71410157f4708faf20f3378c6368d2a34b8179454c68333f1cd7b4",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "b0ab9646d4db8df4db7235d9a9294e12c7c61f5df190b8cbc4646a756c5e2d02",
    },
    "arxiv_2606_14253v1": {
        "extracted_n_le_100_count": 48,
        "beating_codetables_count": 18,
        "triples_sha256": "d6e79099cddad2a6103e02160765036f806a0a8f11933830b3543a818338c13a",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "073b2b531bbedb5c08ac9d9b64db282178193007c4357325b2cd2a0453f63780",
    },
    "arxiv_2503_13069v1": {
        "extracted_n_le_100_count": 6,
        "beating_codetables_count": 0,
        "triples_sha256": "3f381a617bec5e0bce07190b59940f00263412afa269e24fb5efbb6c3e0ddc53",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "58b22c2b99c03c0426b2e9b66c1c837d72d51b54fffbe6f637e68cbf00943ca3",
    },
    "arxiv_2606_22069v1": {
        "extracted_n_le_100_count": 6,
        "beating_codetables_count": 0,
        "triples_sha256": "8d958dfdee95db37ae963831922487ec5ddc13e2c92be55b12dc4faaf59a867d",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "f0b6dac67598760a35f04f011bc4f93590dec5cf88077d402a8fd8b5f05d5a21",
    },
    "arxiv_2311_18432v2": {
        "extracted_n_le_100_count": 0,
        "beating_codetables_count": 0,
        "triples_sha256": "038e003f4fc76f8008f6e5686409518032655c4478100efca4fbb744e85b1098",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "b8f165e4292c62f4eb53f2bd723c7a64d52c68d1ceaa91d710a568f1a973408f",
    },
    "arxiv_2608_21852v1": {
        "extracted_n_le_100_count": 10,
        "beating_codetables_count": 0,
        "triples_sha256": "492da07187fe4e33fd567801746196ee1f21e1d0ed92887ae3cff6da8c94f60c",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "80e8fbddfc500db72ce3d2954d1b10ab367b18188d232a4f2063ea62f8aefe9a",
    },
    "arxiv_2609_22503v1": {
        "extracted_n_le_100_count": 1,
        "beating_codetables_count": 0,
        "triples_sha256": "4d4990017e31749c9a8eba86a718b3f45dc71bbdcc605301d640e028caa4b8a3",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "a73044829e44cba2853e601469b499714c97ca529904adee5e6bcee94faaefcf",
    },
    "arxiv_2610_02392v1": {
        "extracted_n_le_100_count": 2,
        "beating_codetables_count": 0,
        "triples_sha256": "57c9b7d90428c79834583bce1c170deaff54130faf0187883e206464ce1ac5dc",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "609848620866a8dd2e12d93ab2ae6394ff3b656e64afef7b2112dd43abb35106",
    },
    "arxiv_2611_31953v1": {
        "extracted_n_le_100_count": 2,
        "beating_codetables_count": 0,
        "triples_sha256": "b10e96d07c873faf67afcc88d7f07b94d7b3b759c0468d22b8105003a1fac143",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "67dd9b76128e5de2dcc6033c69b728376841de57f87ed0a4f04234082acd700d",
    },
    REQUIRED_PHASE1_SOURCE_ID: {
        "extracted_n_le_100_count": 9,
        "beating_codetables_count": 9,
        "triples_sha256": "804b243d476310229a2f1170f29d246ec5ea2ab03e390cccb514d6e532c1c6ca",
        "upstream_key": "certificates_sha256",
        "upstream_sha256": EXPECTED_PHASE1_CERTS_SHA256,
    },
}
EXPECTED_SOURCE_IDS: frozenset[str] = frozenset(EXPECTED_PRIOR_ART_SOURCE_SPECS.keys())

# Algebraic generator constants for Phase 2 automatic-HSO prime-block cyclic families over GF(25)
# GF(25) = GF(5)[w] / (w^2 - 2), integer encoding v = a + 5*b (0 <= a, b < 5).
# For m = 17: x^17 - 1 = (x - 1) * f8(x) * f8*(x) with f8*(x) disjoint; G17(x) = (x^17 - 1) / f8(x).
G17_COEFFS: tuple[int, ...] = (4, 13, 3, 4, 14, 16, 1, 2, 17, 1)

# For m = 13: x^13 - 1 = (x - 1) * f0 * f0* * f1 * f1* * f2 * f2*; CRT idempotents for f0, f0*, f1, f2.
IDEM13_COEFFS: tuple[tuple[int, ...], ...] = (
    (4, 18, 22, 7, 19, 13, 14, 14, 13, 19, 7, 22, 18),
    (4, 13, 7, 22, 14, 18, 19, 19, 18, 14, 22, 7, 13),
    (4, 19, 13, 18, 7, 14, 22, 22, 14, 7, 18, 13, 19),
    (4, 7, 14, 19, 18, 22, 13, 13, 22, 18, 19, 14, 7),
)

# Pinned primary targets (mutually independent, zero prior-art collisions, live-pinned individual cell pages)
EXPECTED_PRIMARY_TARGETS: dict[tuple[int, int], dict[str, Any]] = {
    (65, 47): {
        "id": "rec_65_47_7",
        "r": 9,
        "d": 7,
        "d_lower": 6,
        "d_upper": 9,
        "html_sha256": "8986618a5f5f6229081466e66572be969543e50d0dbee57f5572b37e784b98bb",
        "last_modified": "2024-04-15",
        "cell_footer_last_change": "10.06.2024",
    },
    (68, 50): {
        "id": "rec_68_50_7",
        "r": 9,
        "d": 7,
        "d_lower": 6,
        "d_upper": 9,
        "html_sha256": "a76fe849e12e1be9f792b979d9c93cb65de613f8d7688805252e7deef806f780",
        "last_modified": "2024-04-17",
        "cell_footer_last_change": "10.06.2024",
    },
}
EXPECTED_BASELINE_COUNT = 1
EXPECTED_PRIMARY_COUNT = len(EXPECTED_PRIMARY_TARGETS)

RAW_BOUND_RE = re.compile(r"\A(\d+)(?:\s*-\s*(\d+))?\Z")
SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
DATE_DMY_RE = re.compile(r"\A\d{2}\.\d{2}\.\d{4}\Z")
DATE_YMD_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")


# ---------------------------------------------------------------------------
# Fail-closed helpers, strict JSON, symlink rejection, LF-strict I/O
# ---------------------------------------------------------------------------


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _strict_type_eq(a: Any, b: Any) -> bool:
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        if set(a.keys()) != set(b.keys()):
            return False
        return all(_strict_type_eq(a[k], b[k]) for k in a)
    if isinstance(a, list):
        if len(a) != len(b):
            return False
        return all(_strict_type_eq(x, y) for x, y in zip(a, b, strict=True))
    return bool(a == b)


def require_pattern(val: Any, pat: re.Pattern[str], name: str) -> str:
    require(isinstance(val, str) and pat.fullmatch(val) is not None, f"{name}: invalid value {val!r}")
    return str(val)


def cell_page_url(n: int, k: int) -> str:
    return f"https://www.codetables.de/QECC/QECC.php?q=25&n={n}&k={k}"


def reject_symlinks(path: Path, *, root: Path) -> Path:
    root_res = root.resolve()
    cur = path
    if not cur.is_absolute():
        cur = root_res / cur
    try:
        rel = cur.relative_to(root_res)
    except ValueError as exc:
        raise ValueError(f"Path {path} escapes root {root_res}") from exc
    walk = root_res
    require(not walk.is_symlink(), f"Symlink rejected at root: {walk}")
    for part in rel.parts:
        walk = walk / part
        require(not walk.is_symlink(), f"Symlink rejected at {walk}")
    resolved = cur.resolve()
    try:
        resolved.relative_to(root_res)
    except ValueError as exc:
        raise ValueError(f"Resolved path {resolved} escapes root {root_res}") from exc
    return resolved


def read_text_lf_strict(path: Path, *, root: Path) -> str:
    resolved = reject_symlinks(path, root=root)
    raw = resolved.read_bytes()
    require(b"\r" not in raw, f"CR/CRLF rejected in {path}")
    require(b"\x00" not in raw, f"NUL byte rejected in {path}")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Invalid UTF-8 in {path}") from exc


def sha256_file_strict(path: Path, *, root: Path) -> str:
    resolved = reject_symlinks(path, root=root)
    raw = resolved.read_bytes()
    require(b"\r" not in raw and b"\x00" not in raw, f"CR/NUL rejected in {path}")
    return hashlib.sha256(raw).hexdigest()


def write_text_lf_atomic(path: Path, text: str) -> None:
    require("\r" not in text and "\x00" not in text, f"Refusing to write CR/NUL to {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    reject_symlinks(path, root=REPO_ROOT)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    with tmp_path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    os.replace(tmp_path, path)


def _reject_float(token: str) -> Any:
    raise ValueError(f"Floating-point JSON token rejected: {token!r}")


def _reject_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant rejected: {token!r}")


def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON object key rejected: {k!r}")
        out[k] = v
    return out


def strict_json_loads(text: str) -> Any:
    require("\r" not in text and "\x00" not in text, "CR/NUL rejected in JSON text")
    return json.loads(
        text,
        parse_float=_reject_float,
        parse_constant=_reject_constant,
        object_pairs_hook=_reject_dup_keys,
    )


def strict_json_load(path: Path, *, root: Path) -> Any:
    return strict_json_loads(read_text_lf_strict(path, root=root))


# ---------------------------------------------------------------------------
# Exact GF(25) = GF(5)[w]/(w^2 - 2) and GF(5) symplectic arithmetic
# ---------------------------------------------------------------------------


class GF25:
    """Exact lookup-table arithmetic for GF(25) = GF(5)[w] / (w^2 - 2)."""

    def __init__(self) -> None:
        self.add_tbl: list[list[int]] = [
            [((u % 5 + v % 5) % 5) + 5 * ((u // 5 + v // 5) % 5) for v in range(25)]
            for u in range(25)
        ]
        self.sub_tbl: list[list[int]] = [
            [((u % 5 - v % 5) % 5) + 5 * ((u // 5 - v // 5) % 5) for v in range(25)]
            for u in range(25)
        ]
        self.mul_tbl: list[list[int]] = [
            [
                (((u % 5) * (v % 5) + 2 * (u // 5) * (v // 5)) % 5)
                + 5 * (((u % 5) * (v // 5) + (u // 5) * (v % 5)) % 5)
                for v in range(25)
            ]
            for u in range(25)
        ]
        self.conj_tbl: list[int] = [(u % 5) + 5 * ((5 - (u // 5)) % 5) for u in range(25)]
        self.inv_tbl: list[int] = [0] + [
            next(v for v in range(1, 25) if self.mul_tbl[u][v] == 1) for u in range(1, 25)
        ]
        self.gf5_inv: tuple[int, ...] = (0, 1, 3, 2, 4)

    def add(self, u: int, v: int) -> int:
        return self.add_tbl[u][v]

    def sub(self, u: int, v: int) -> int:
        return self.sub_tbl[u][v]

    def mul(self, u: int, v: int) -> int:
        return self.mul_tbl[u][v]

    def inv(self, u: int) -> int:
        require(1 <= u < 25, f"GF(25) inverse of invalid element {u}")
        return self.inv_tbl[u]

    def conj(self, u: int) -> int:
        return self.conj_tbl[u]

    def norm(self, u: int) -> int:
        prod = self.mul_tbl[u][self.conj_tbl[u]]
        require(prod < 5, f"GF(25) norm not in GF(5): {prod}")
        return prod


def generator_sha256_f25(H: list[list[int]]) -> str:
    lines = [f"{len(H)} {len(H[0])}"] + [" ".join(str(x) for x in row) for row in H]
    return hashlib.sha256(("\n".join(lines) + "\n").encode("ascii")).hexdigest()


def generator_sha256_f5(rows: list[str], n: int) -> str:
    lines = [f"{len(rows)} {n}"] + [
        " ".join(ch for ch in row) for row in rows
    ]
    return hashlib.sha256(("\n".join(lines) + "\n").encode("ascii")).hexdigest()


def verify_hermitian_hso_and_rank(F: GF25, H: list[list[int]]) -> tuple[int, int]:
    require(isinstance(H, list) and len(H) > 0, "H_gf25 must be a non-empty list of rows")
    r = len(H)
    require(isinstance(H[0], list) and len(H[0]) > 0, "H_gf25 rows must be non-empty")
    n = len(H[0])
    require(1 <= n <= 100 and 1 <= r <= 10 and 2 * r <= n, f"Invalid H_gf25 shape ({r}, {n})")
    for i, row in enumerate(H):
        require(isinstance(row, list) and len(row) == n, f"H_gf25 row {i} length != {n}")
        for j, v in enumerate(row):
            require(_is_strict_int(v) and 0 <= v < 25, f"H_gf25[{i}][{j}] invalid: {v!r}")

    for a in range(r):
        for b in range(a, r):
            acc = 0
            for j in range(n):
                acc = F.add(acc, F.mul(H[a][j], F.conj(H[b][j])))
            require(acc == 0, f"H_gf25 fails Hermitian self-orthogonality at ({a}, {b}): {acc}")

    M = [row[:] for row in H]
    rank = 0
    for col in range(n):
        piv = next((rr for rr in range(rank, r) if M[rr][col] != 0), -1)
        if piv == -1:
            continue
        M[rank], M[piv] = M[piv], M[rank]
        iv = F.inv(M[rank][col])
        M[rank] = [F.mul(x, iv) for x in M[rank]]
        for rr in range(r):
            if rr != rank and M[rr][col] != 0:
                fac = M[rr][col]
                M[rr] = [F.sub(M[rr][c], F.mul(fac, M[rank][c])) for c in range(n)]
        rank += 1
    require(rank == r, f"H_gf25 rank-deficient: rank={rank} < r={r}")
    return r, n


def f25_to_gf5_symplectic(H: list[list[int]]) -> list[list[int]]:
    out: list[list[int]] = []
    for row in H:
        xs = [v % 5 for v in row]
        zs = [v // 5 for v in row]
        out.append(xs + zs)
        out.append([(2 * z) % 5 for z in zs] + xs)
    return out


def parse_f5_rows(rows: list[str], n: int) -> list[list[int]]:
    require(isinstance(rows, list) and len(rows) > 0, "H_f5 must be a non-empty list")
    out: list[list[int]] = []
    for idx, row in enumerate(rows):
        require(isinstance(row, str) and len(row) == 2 * n, f"H_f5 row {idx} length != {2 * n}")
        require(all(ch in "01234" for ch in row), f"H_f5 row {idx} contains non-GF(5) char")
        out.append([int(ch) for ch in row])
    return out


def rref_gf5(mat: list[list[int]], gf5_inv: tuple[int, ...]) -> tuple[list[list[int]], list[int]]:
    M = [row[:] for row in mat]
    m = len(M)
    cols = len(M[0]) if m else 0
    piv_cols: list[int] = []
    row = 0
    for col in range(cols):
        piv = next((rr for rr in range(row, m) if M[rr][col] != 0), -1)
        if piv == -1:
            continue
        M[row], M[piv] = M[piv], M[row]
        iv = gf5_inv[M[row][col]]
        if iv != 1:
            M[row] = [(x * iv) % 5 for x in M[row]]
        for rr in range(m):
            if rr != row and M[rr][col] != 0:
                fac = M[rr][col]
                M[rr] = [(M[rr][c] - fac * M[row][c]) % 5 for c in range(cols)]
        piv_cols.append(col)
        row += 1
    return M[:row], piv_cols


def verify_gf5_symplectic_and_rank(F: GF25, H_f5: list[list[int]], n: int) -> tuple[list[list[int]], list[int]]:
    s = len(H_f5)
    require(1 <= s <= n, f"Invalid GF(5) symplectic row count s={s} for n={n}")
    for i in range(s):
        for j in range(i, s):
            ip = sum(H_f5[i][c] * H_f5[j][n + c] - H_f5[i][n + c] * H_f5[j][c] for c in range(n)) % 5
            require(ip == 0, f"GF(5) symplectic rows ({i}, {j}) do not commute (ip={ip})")
    rref, piv_cols = rref_gf5(H_f5, F.gf5_inv)
    require(len(rref) == s, f"GF(5) symplectic matrix rank-deficient: {len(rref)} < {s}")
    return rref, piv_cols


def verify_symplectic_conversions(F: GF25, H: list[list[int]]) -> dict[str, Any]:
    r, n = verify_hermitian_hso_and_rank(F, H)
    H_f5 = f25_to_gf5_symplectic(H)
    rref, _pivs = verify_gf5_symplectic_and_rank(F, H_f5, n)
    return {
        "gf5_symplectic_rows": len(H_f5),
        "gf5_symplectic_cols": 2 * n,
        "gf5_symplectic_rank": len(rref),
        "gf5_symplectic_commuting": True,
    }


def verify_witness_f25_python(
    F: GF25,
    H: list[list[int]],
    pos: list[int],
    val: list[int],
    *,
    expected_w: int,
) -> bool:
    r, n = len(H), len(H[0])
    if not (isinstance(pos, list) and isinstance(val, list)):
        return False
    if len(pos) != expected_w or len(val) != expected_w:
        return False
    if not all(_is_strict_int(p) and 0 <= p < n for p in pos):
        return False
    if len(set(pos)) != expected_w or pos != sorted(pos):
        return False
    if not all(_is_strict_int(v) and 1 <= v < 25 for v in val):
        return False

    # 1. Zero Hermitian syndrome against every row of H
    for row in H:
        acc = 0
        for p, v in zip(pos, val, strict=True):
            acc = F.add(acc, F.mul(row[p], F.conj(v)))
        if acc != 0:
            return False

    # 2. Not in rowspan_{25}(H)
    M = [row[:] for row in H]
    piv_cols: list[int] = []
    rk = 0
    for col in range(n):
        piv = next((rr for rr in range(rk, r) if M[rr][col] != 0), -1)
        if piv == -1:
            continue
        M[rk], M[piv] = M[piv], M[rk]
        iv = F.inv(M[rk][col])
        M[rk] = [F.mul(x, iv) for x in M[rk]]
        for rr in range(r):
            if rr != rk and M[rr][col] != 0:
                fac = M[rr][col]
                M[rr] = [F.sub(M[rr][c], F.mul(fac, M[rk][c])) for c in range(n)]
        piv_cols.append(col)
        rk += 1

    vec = [0] * n
    for p, v in zip(pos, val, strict=True):
        vec[p] = v
    for rr, pc in enumerate(piv_cols):
        coeff = vec[pc]
        if coeff != 0:
            vec = [F.sub(vec[c], F.mul(coeff, M[rr][c])) for c in range(n)]
    return any(x != 0 for x in vec)


def verify_witness_f5_python(
    F: GF25,
    H_f5: list[list[int]],
    n: int,
    pos: list[int],
    val: list[int],
    *,
    expected_w: int,
) -> bool:
    if not (isinstance(pos, list) and isinstance(val, list)):
        return False
    if len(pos) != expected_w or len(val) != expected_w:
        return False
    if not all(_is_strict_int(p) and 0 <= p < n for p in pos):
        return False
    if len(set(pos)) != expected_w or pos != sorted(pos):
        return False
    if not all(_is_strict_int(v) and 1 <= v < 25 for v in val):
        return False

    # Build 2n-length GF(5) vector (x | z) with x = v % 5, z = v // 5
    vec = [0] * (2 * n)
    for p, v in zip(pos, val, strict=True):
        vec[p] = v % 5
        vec[n + p] = v // 5

    # 1. Symplectic-orthogonal to every row of H_f5
    for row in H_f5:
        ip = sum(row[c] * vec[n + c] - row[n + c] * vec[c] for c in range(n)) % 5
        if ip != 0:
            return False

    # 2. Not in rowspan_5(H_f5)
    rref, piv_cols = rref_gf5(H_f5, F.gf5_inv)
    rem = vec[:]
    for rr, pc in enumerate(piv_cols):
        coeff = rem[pc]
        if coeff != 0:
            rem = [(rem[c] - coeff * rref[rr][c]) % 5 for c in range(2 * n)]
    return any(x != 0 for x in rem)


def krawtchouk_int(k: int, x: int, n: int, q: int = 25) -> int:
    total = 0
    for j in range(k + 1):
        if j <= x and k - j <= n - x:
            term = math.comb(x, j) * math.comb(n - x, k - j) * ((q - 1) ** (k - j))
            total = total - term if (j & 1) else total + term
    return total


def macwilliams_q25_prefix(A: list[int], n: int, max_w: int) -> list[int]:
    total = sum(A)
    require(total > 0, "MacWilliams enumerator sum must be positive")
    B: list[int] = []
    for w in range(max_w + 1):
        num = 0
        for x, ax in enumerate(A):
            if ax != 0:
                num += ax * krawtchouk_int(w, x, n, 25)
        require(num % total == 0, f"Non-integer MacWilliams dual coefficient at w={w}")
        val = num // total
        require(val >= 0, f"Negative MacWilliams dual coefficient at w={w}: {val}")
        B.append(val)
    return B


# ---------------------------------------------------------------------------
# Deterministic algebraic reconstruction & canonical construction labels
# ---------------------------------------------------------------------------


def build_qc_m17_conjugate_disjoint_hso(
    F: GF25,
    *,
    row0_block_scalars: list[int],
    u_polys: list[list[int]],
) -> list[list[int]]:
    """Deterministically reconstruct 9 x 68 automatic-HSO 4x17 quasi-cyclic GF(25) matrix."""
    require(isinstance(row0_block_scalars, list) and len(row0_block_scalars) == 4, "row0_block_scalars must have len 4")
    require(isinstance(u_polys, list) and len(u_polys) == 4, "u_polys must have len 4")
    norm_sum = 0
    for s in row0_block_scalars:
        require(_is_strict_int(s) and 1 <= s < 25, f"Invalid row0 block scalar {s!r}")
        norm_sum = (norm_sum + 17 * F.norm(s)) % 5
    require(norm_sum == 0, f"row0_block_scalars norm sum != 0 mod 5: {norm_sum}")

    row0: list[int] = []
    for s in row0_block_scalars:
        row0.extend([s] * 17)
    H: list[list[int]] = [row0] + [[0] * 68 for _ in range(8)]

    for b in range(4):
        ub = u_polys[b]
        require(isinstance(ub, list) and len(ub) == 8, f"u_polys[{b}] must have len 8")
        for c in ub:
            require(_is_strict_int(c) and 0 <= c < 25, f"Invalid u_polys entry {c!r}")
        pb = [0] * 17
        for i in range(8):
            if ub[i] == 0:
                continue
            for k in range(10):
                pos = (i + k) % 17
                pb[pos] = F.add(pb[pos], F.mul(ub[i], G17_COEFFS[k]))
        for i in range(8):
            for j in range(17):
                H[1 + i][b * 17 + j] = pb[(j - i) % 17]
    return H


def build_qc_m13_crt_idempotent_hso(
    F: GF25,
    *,
    row0_block_scalars: list[int],
    crt_params: list[list[list[int]]],
) -> list[list[int]]:
    """Deterministically reconstruct 9 x 65 automatic-HSO 5x13 CRT-idempotent GF(25) matrix."""
    require(isinstance(row0_block_scalars, list) and len(row0_block_scalars) == 5, "row0_block_scalars must have len 5")
    require(isinstance(crt_params, list) and len(crt_params) == 5, "crt_params must have len 5")
    norm_sum = 0
    for s in row0_block_scalars:
        require(_is_strict_int(s) and 1 <= s < 25, f"Invalid row0 block scalar {s!r}")
        norm_sum = (norm_sum + 13 * F.norm(s)) % 5
    require(norm_sum == 0, f"row0_block_scalars norm sum != 0 mod 5: {norm_sum}")

    for k in range(5):
        require(isinstance(crt_params[k], list) and len(crt_params[k]) == 4, f"crt_params[{k}] must have 4 components")
        for id_idx in range(4):
            pair = crt_params[k][id_idx]
            require(
                isinstance(pair, list) and len(pair) == 2 and all(_is_strict_int(v) and 0 <= v < 25 for v in pair),
                f"Invalid crt_params[{k}][{id_idx}]",
            )
    require(crt_params[0][0] == [1, 0] and crt_params[0][1] == [0, 0], "crt_params[0][0..1] must be canonical [[1,0],[0,0]]")

    def r_mul_deg1(c: list[int], e: tuple[int, ...]) -> list[int]:
        return [F.add(F.mul(c[0], e[i]), F.mul(c[1], e[(i - 1) % 13])) for i in range(13)]

    def r_mul_full(x: list[int], y: list[int] | tuple[int, ...]) -> list[int]:
        out = [0] * 13
        for i in range(13):
            if x[i] == 0:
                continue
            for j in range(13):
                if y[j] != 0:
                    pos = (i + j) % 13
                    out[pos] = F.add(out[pos], F.mul(x[i], y[j]))
        return out

    def r_star(x: list[int]) -> list[int]:
        return [F.conj(x[(13 - i) % 13]) for i in range(13)]

    S = [0] * 13
    blocks: list[list[int]] = [[0] * 13 for _ in range(5)]
    for k in range(1, 5):
        t0 = r_mul_deg1(crt_params[k][0], IDEM13_COEFFS[0])
        t1 = r_mul_deg1(crt_params[k][1], IDEM13_COEFFS[1])
        t1s = r_star(t1)
        pr = r_mul_full(t0, t1s)
        S = [F.add(S[i], pr[i]) for i in range(13)]
        t2 = r_mul_deg1(crt_params[k][2], IDEM13_COEFFS[2])
        t3 = r_mul_deg1(crt_params[k][3], IDEM13_COEFFS[3])
        blocks[k] = [F.add(F.add(t0[i], t1[i]), F.add(t2[i], t3[i])) for i in range(13)]

    negS = [F.sub(0, x) for x in S]
    b0e1 = r_star(r_mul_full(negS, IDEM13_COEFFS[0]))
    t0_0 = r_mul_deg1([1, 0], IDEM13_COEFFS[0])
    t2_0 = r_mul_deg1(crt_params[0][2], IDEM13_COEFFS[2])
    t3_0 = r_mul_deg1(crt_params[0][3], IDEM13_COEFFS[3])
    blocks[0] = [F.add(F.add(t0_0[i], b0e1[i]), F.add(t2_0[i], t3_0[i])) for i in range(13)]

    row0: list[int] = []
    for s in row0_block_scalars:
        row0.extend([s] * 13)
    H: list[list[int]] = [row0]
    for i in range(8):
        row: list[int] = []
        for k in range(5):
            for j in range(13):
                row.append(blocks[k][(j - i) % 13])
        H.append(row)
    return H


def format_construction_label(meta: dict[str, Any]) -> str:
    fam = meta.get("family")
    if fam == "qc_m17_conjugate_disjoint_hso":
        return "4x17 prime-block quasi-cyclic conjugate-disjoint auto-HSO over GF(25) (r=9)"
    if fam == "qc_m13_crt_idempotent_hso":
        return "5x13 prime-block quasi-cyclic CRT-idempotent auto-HSO over GF(25) (r=9)"
    raise ValueError(f"Unknown construction family: {fam!r}")


def validate_construction_binding(F: GF25, entry: dict[str, Any], H: list[list[int]]) -> str:
    meta = entry.get("construction_meta")
    require(isinstance(meta, dict), f"{entry['id']}: missing construction_meta dict")
    fam = meta.get("family")
    if fam == "qc_m17_conjugate_disjoint_hso":
        expected_keys = {"family", "block_length", "num_blocks", "generator_poly_G17", "row0_block_scalars", "u_polys"}
        require(set(meta.keys()) == expected_keys, f"{entry['id']}: unexpected construction_meta keys")
        require(
            _strict_type_eq(meta["block_length"], 17)
            and _strict_type_eq(meta["num_blocks"], 4)
            and _strict_type_eq(meta["generator_poly_G17"], list(G17_COEFFS)),
            f"{entry['id']}: construction_meta G17 constants mismatch",
        )
        H_exp = build_qc_m17_conjugate_disjoint_hso(
            F,
            row0_block_scalars=meta["row0_block_scalars"],
            u_polys=meta["u_polys"],
        )
    elif fam == "qc_m13_crt_idempotent_hso":
        expected_keys = {"family", "block_length", "num_blocks", "crt_idempotents_13", "row0_block_scalars", "crt_params"}
        require(set(meta.keys()) == expected_keys, f"{entry['id']}: unexpected construction_meta keys")
        require(
            _strict_type_eq(meta["block_length"], 13)
            and _strict_type_eq(meta["num_blocks"], 5)
            and _strict_type_eq(meta["crt_idempotents_13"], [list(e) for e in IDEM13_COEFFS]),
            f"{entry['id']}: construction_meta IDEM13 constants mismatch",
        )
        H_exp = build_qc_m13_crt_idempotent_hso(
            F,
            row0_block_scalars=meta["row0_block_scalars"],
            crt_params=meta["crt_params"],
        )
    else:
        raise ValueError(f"{entry['id']}: unknown construction_meta.family {fam!r}")

    require(_strict_type_eq(H, H_exp), f"{entry['id']}: H_gf25 does not match deterministic algebraic reconstruction")
    label = format_construction_label(meta)
    require(
        _strict_type_eq(entry.get("construction_label"), label),
        f"{entry['id']}: construction_label {entry.get('construction_label')!r} != canonical {label!r}",
    )
    return label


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
                f"{target['id']} ([[{target['n']},{target['k']},{target['d']}]]_5) "
                f"is implied with d={implied} by other primary records"
            )
    return violations


def validate_pins_and_recompute_prior_art(
    pin: dict[str, Any],
    prior: dict[str, Any],
) -> tuple[dict[tuple[int, int], tuple[int, int]], dict[tuple[int, int], dict[str, Any]], set[str], set[str]]:
    """Fail-closed validation of codetables_q5_phase2_pin.json and prior_art_pin.json."""
    require(isinstance(pin, dict), "codetables_q5_phase2_pin must be a JSON object")
    require(isinstance(prior, dict), "prior_art_pin must be a JSON object")
    require(_strict_type_eq(pin.get("schema_version"), 1), "pin: unexpected schema_version")
    require(
        _strict_type_eq(pin.get("q_code"), 25) and _strict_type_eq(pin.get("alphabet_size"), 5),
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
        ct_cells[(20, 10)] == EXPECTED_BASELINE_BOUNDS,
        f"pin: baseline table cell (20,10) bounds {ct_cells[(20, 10)]} != expected {EXPECTED_BASELINE_BOUNDS}",
    )

    baseline_pin = pin.get("baseline")
    require(isinstance(baseline_pin, dict), "pin: missing baseline dict")
    require(
        _strict_type_eq(baseline_pin.get("n"), 20)
        and _strict_type_eq(baseline_pin.get("k"), 10)
        and _strict_type_eq(baseline_pin.get("d"), 5)
        and _strict_type_eq(baseline_pin.get("d_upper"), 6)
        and _strict_type_eq(baseline_pin.get("q"), 5),
        "pin: unexpected baseline parameters",
    )
    base_rows = baseline_pin.get("H_f5")
    require(isinstance(base_rows, list) and len(base_rows) == 10, "pin: expected 10 GF(5) rows for baseline")
    parse_f5_rows(base_rows, 20)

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
    require(_strict_type_eq(prior.get("q"), 5) and _strict_type_eq(prior.get("n_max"), 100), "prior_art_pin: wrong q/n_max")
    require(prior.get("field") == "GF(25)", "prior_art_pin: wrong field")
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
    require(isinstance(sources, list) and len(sources) == len(EXPECTED_PRIOR_ART_SOURCE_SPECS), "prior_art_pin: sources list incomplete")

    all_seeds: list[tuple[int, int, int]] = []
    seen_sids: set[str] = set()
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
        parsed_triples: list[tuple[int, int, int]] = []
        for t in triples:
            require(
                isinstance(t, list) and len(t) == 3 and all(_is_strict_int(x) for x in t),
                f"prior_art_pin: malformed triple {t!r} in {sid!r}",
            )
            tn, tk, td = t[0], t[1], t[2]
            require(1 <= tn <= 100 and 0 <= tk <= tn and td >= 1, f"prior_art_pin: out-of-range triple {t!r} in {sid!r}")
            parsed_triples.append((tn, tk, td))
            all_seeds.append((tn, tk, td))
        require(
            parsed_triples == sorted(set(parsed_triples)),
            f"prior_art_pin: sources[{sid}].triples must be strictly sorted and deduplicated",
        )

        parsed_trans: list[tuple[int, int, int]] = []
        if "claimed_transitive_triples" in src:
            ct_list = src["claimed_transitive_triples"]
            require(isinstance(ct_list, list), f"prior_art_pin: bad claimed_transitive_triples in {sid!r}")
            for t in ct_list:
                require(
                    isinstance(t, list) and len(t) == 3 and all(_is_strict_int(x) for x in t),
                    f"prior_art_pin: malformed claimed triple {t!r} in {sid!r}",
                )
                tn, tk, td = t[0], t[1], t[2]
                require(1 <= tn <= 100 and 0 <= tk <= tn and td >= 1, f"prior_art_pin: out-of-range claimed triple {t!r} in {sid!r}")
                parsed_trans.append((tn, tk, td))
                all_seeds.append((tn, tk, td))
            require(
                parsed_trans == sorted(set(parsed_trans)),
                f"prior_art_pin: sources[{sid}].claimed_transitive_triples must be strictly sorted and deduplicated",
            )

        spec = EXPECTED_PRIOR_ART_SOURCE_SPECS.get(sid)
        require(spec is not None, f"prior_art_pin: unexpected source id {sid!r}")
        union_triples = set(parsed_triples) | set(parsed_trans)
        require(
            _strict_type_eq(src.get("extracted_n_le_100_count"), len(union_triples))
            and _strict_type_eq(len(union_triples), spec["extracted_n_le_100_count"]),
            f"prior_art_pin: sources[{sid}].extracted_n_le_100_count mismatch",
        )
        actual_beating = sum(1 for tn, tk, td in union_triples if td > ct_cells[(tn, tk)][0])
        require(
            _strict_type_eq(src.get("beating_codetables_count"), actual_beating)
            and _strict_type_eq(actual_beating, spec["beating_codetables_count"]),
            f"prior_art_pin: sources[{sid}].beating_codetables_count mismatch",
        )
        canonical_payload = json.dumps(
            {
                "triples": [list(t) for t in parsed_triples],
                "claimed_transitive_triples": [list(t) for t in parsed_trans],
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        actual_triples_sha = hashlib.sha256(canonical_payload).hexdigest()
        require(
            actual_triples_sha == spec["triples_sha256"],
            f"prior_art_pin: sources[{sid}] canonical triples SHA-256 mismatch",
        )
        upstream_key = spec["upstream_key"]
        require(
            src.get(upstream_key) == spec["upstream_sha256"],
            f"prior_art_pin: sources[{sid}].{upstream_key} mismatch",
        )

        if sid == REQUIRED_PHASE1_SOURCE_ID:
            require(
                set(parsed_triples) == REQUIRED_PHASE1_TRIPLES,
                "prior_art_pin: Phase 1 Q15 source triples incomplete or altered",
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
                _strict_type_eq(src.get("parent_count"), len(parsed_triples))
                and _strict_type_eq(src.get("claimed_transitive_count"), len(parsed_trans)),
                "prior_art_pin: Hashimoto triple counts disagree with list lengths",
            )
        elif sid == "mizopl_clss_quantum_ame_mds":
            require(
                src.get("commit_sha") == EXPECTED_MIZOPL_COMMIT,
                f"prior_art_pin: mizopl commit_sha mismatch {src.get('commit_sha')!r}",
            )

    require(
        seen_sids == EXPECTED_SOURCE_IDS,
        f"prior_art_pin: sources list mismatch: missing={sorted(EXPECTED_SOURCE_IDS - seen_sids)} extra={sorted(seen_sids - EXPECTED_SOURCE_IDS)}",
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
    mac_bin = build_dir / "q5_p2_macwilliams"
    direct_bin = build_dir / "q5_p2_direct"
    for src, out_bin in ((MAC_SRC, mac_bin), (DIRECT_SRC, direct_bin)):
        cmd = ["gcc", *STRICT_CFLAGS, "-o", str(out_bin), str(src)]
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        require(
            res.returncode == 0,
            f"C11 compilation failed for {src.name} (rc={res.returncode}):\n{res.stderr}",
        )
    return mac_bin, direct_bin


def write_gf25_matrix_file(path: Path, H: list[list[int]]) -> None:
    r, n = len(H), len(H[0])
    lines = [f"{r} {n}"]
    for row in H:
        lines.append(" ".join(str(x) for x in row))
    with path.open("w", encoding="ascii", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


def write_gf5_matrix_file(path: Path, H_f5: list[list[int]], n: int) -> None:
    s = len(H_f5)
    lines = [f"{s} {n}"]
    for row in H_f5:
        lines.append(" ".join(str(x) for x in row))
    with path.open("w", encoding="ascii", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


def run_engine_macwilliams(
    mac_bin: Path,
    matrix_path: Path,
    *,
    threads: int,
    gf5_mode: bool = False,
) -> dict[str, Any]:
    cmd = [str(mac_bin), str(matrix_path), "--threads", str(threads)]
    if gf5_mode:
        cmd.append("--gf5")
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
    gf5_mode: bool = False,
) -> dict[str, Any]:
    cmd = [str(direct_bin), str(matrix_path), "--max-w", str(max_w), "--threads", str(threads)]
    if find_witness:
        cmd.append("--find-witness")
    if gf5_mode:
        cmd.append("--gf5")
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    require(res.returncode == 0, f"Engine 2 failed (rc={res.returncode}): {res.stderr.strip()}")
    data = strict_json_loads(res.stdout)
    require(isinstance(data, dict), "Engine 2 returned non-dict JSON")
    require(_is_strict_int(data.get("elapsed_us")) and data["elapsed_us"] >= 0, "Engine 2 missing integer elapsed_us")
    return data


# ---------------------------------------------------------------------------
# Phase 2 records definition & validation
# ---------------------------------------------------------------------------


def build_phase2_records_doc(F: GF25, pin: dict[str, Any]) -> dict[str, Any]:
    """Deterministically build data/codetables_q5_phase2/records.json."""
    ct_cells = {
        (int(c["n"]), int(c["k"])): (int(c["d_lower"]), int(c["d_upper"]))
        for c in pin["cells"].values()
    }
    cand_pages = pin["candidate_cell_pages"]

    records: list[dict[str, Any]] = []

    # 1. Baseline: verbatim live codetables.de [[20, 10, 5]]_5 additive GF(5) symplectic code
    base_rows_str: list[str] = list(pin["baseline"]["H_f5"])
    H_base_f5 = parse_f5_rows(base_rows_str, 20)
    verify_gf5_symplectic_and_rank(F, H_base_f5, 20)
    b_lo, b_hi = ct_cells[(20, 10)]
    records.append(
        {
            "id": "baseline_20_10_5",
            "role": "baseline",
            "representation": "gf5_symplectic",
            "n": 20,
            "k": 10,
            "s": 10,
            "d": 5,
            "codetables_before": [b_lo, b_hi],
            "cell_page_url": pin["baseline_url"],
            "cell_page_html_sha256": pin["baseline_html_sha256"],
            "construction_label": "Live codetables.de [[20, 10, 5]]_5 additive GF(5) stabilizer code (baseline)",
            "construction_meta": {
                "family": "codetables_gf5_additive_baseline",
                "source_construction": pin["baseline"]["source_construction"],
            },
            "generator_sha256": generator_sha256_f5(base_rows_str, 20),
            "H_f5": base_rows_str,
        }
    )

    # 2. Primary Record 1: [[65, 47, 7]]_5 (5x13 CRT-idempotent auto-HSO over GF(25), r=9)
    meta_65: dict[str, Any] = {
        "family": "qc_m13_crt_idempotent_hso",
        "block_length": 13,
        "num_blocks": 5,
        "crt_idempotents_13": [list(e) for e in IDEM13_COEFFS],
        "row0_block_scalars": [1, 1, 1, 1, 1],
        "crt_params": [
            [[1, 0], [0, 0], [2, 18], [8, 24]],
            [[10, 13], [9, 20], [9, 8], [9, 0]],
            [[20, 6], [7, 9], [15, 10], [17, 6]],
            [[24, 13], [14, 16], [11, 17], [17, 1]],
            [[6, 23], [20, 24], [1, 5], [13, 24]],
        ],
    }
    H_65 = build_qc_m13_crt_idempotent_hso(
        F,
        row0_block_scalars=meta_65["row0_block_scalars"],
        crt_params=meta_65["crt_params"],
    )
    verify_hermitian_hso_and_rank(F, H_65)
    lo65, hi65 = ct_cells[(65, 47)]
    cp65 = cand_pages["65,47"]
    records.append(
        {
            "id": "rec_65_47_7",
            "role": "record",
            "representation": "gf25_hermitian",
            "n": 65,
            "k": 47,
            "r": 9,
            "d": 7,
            "codetables_before": [lo65, hi65],
            "cell_page_url": cp65["url"],
            "cell_page_html_sha256": cp65["html_sha256"],
            "construction_label": format_construction_label(meta_65),
            "construction_meta": meta_65,
            "generator_sha256": generator_sha256_f25(H_65),
            "H_gf25": H_65,
        }
    )

    # 3. Primary Record 2: [[68, 50, 7]]_5 (4x17 conjugate-disjoint auto-HSO over GF(25), r=9)
    meta_68: dict[str, Any] = {
        "family": "qc_m17_conjugate_disjoint_hso",
        "block_length": 17,
        "num_blocks": 4,
        "generator_poly_G17": list(G17_COEFFS),
        "row0_block_scalars": [1, 1, 1, 10],
        "u_polys": [
            [1, 0, 0, 0, 0, 0, 0, 0],
            [17, 23, 10, 0, 9, 13, 9, 1],
            [18, 15, 19, 20, 1, 9, 6, 21],
            [3, 17, 7, 14, 11, 1, 8, 17],
        ],
    }
    H_68 = build_qc_m17_conjugate_disjoint_hso(
        F,
        row0_block_scalars=meta_68["row0_block_scalars"],
        u_polys=meta_68["u_polys"],
    )
    verify_hermitian_hso_and_rank(F, H_68)
    lo68, hi68 = ct_cells[(68, 50)]
    cp68 = cand_pages["68,50"]
    records.append(
        {
            "id": "rec_68_50_7",
            "role": "record",
            "representation": "gf25_hermitian",
            "n": 68,
            "k": 50,
            "r": 9,
            "d": 7,
            "codetables_before": [lo68, hi68],
            "cell_page_url": cp68["url"],
            "cell_page_html_sha256": cp68["html_sha256"],
            "construction_label": format_construction_label(meta_68),
            "construction_meta": meta_68,
            "generator_sha256": generator_sha256_f25(H_68),
            "H_gf25": H_68,
        }
    )

    return {
        "schema_version": 1,
        "q": 5,
        "field": "GF(25)",
        "poly_desc": "w^2 - 2 over GF(5), encoding a + 5*b (0 <= a, b < 5)",
        "records": records,
    }


def validate_records_doc(
    F: GF25,
    rec_doc: dict[str, Any],
    pin: dict[str, Any],
    ct_cells: dict[tuple[int, int], tuple[int, int]],
    cand_pages: dict[tuple[int, int], dict[str, Any]],
    excl_std: set[str],
    excl_cons: set[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Validate records.json structure, bound provenance, algebraic reconstruction, and prior-art disjointness."""
    require(isinstance(rec_doc, dict), "records.json must be a JSON object")
    expected_top_keys = {"schema_version", "q", "field", "poly_desc", "records"}
    require(set(rec_doc.keys()) == expected_top_keys, "records.json unexpected top-level keys")
    require(_strict_type_eq(rec_doc["schema_version"], 1), "records.json: schema_version != 1")
    require(_strict_type_eq(rec_doc["q"], 5) and rec_doc["field"] == "GF(25)", "records.json: wrong q/field")

    entries = rec_doc.get("records")
    require(isinstance(entries, list) and len(entries) > 0, "records.json: records must be a non-empty list")

    baselines: list[dict[str, Any]] = []
    primaries: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_primary_cells: set[tuple[int, int]] = set()

    for entry in entries:
        require(isinstance(entry, dict), "records.json: entry must be a dict")
        cid = entry.get("id")
        role = entry.get("role")
        require(isinstance(cid, str) and bool(cid) and cid not in seen_ids, f"records.json: bad/dup id {cid!r}")
        seen_ids.add(cid)
        require(role in ("baseline", "record"), f"records.json: invalid role {role!r} on {cid}")

        n, k, d = entry.get("n"), entry.get("k"), entry.get("d")
        require(all(_is_strict_int(x) for x in (n, k, d)), f"{cid}: non-int parameters")
        before = entry.get("codetables_before")
        require(
            isinstance(before, list) and len(before) == 2 and all(_is_strict_int(x) for x in before),
            f"{cid}: malformed codetables_before",
        )
        t_lo, t_hi = ct_cells[(n, k)]
        require((before[0], before[1]) == (t_lo, t_hi), f"{cid}: codetables_before {before} != table [{t_lo},{t_hi}]")

        if role == "baseline":
            expected_base_keys = {
                "id", "role", "representation", "n", "k", "s", "d",
                "codetables_before", "cell_page_url", "cell_page_html_sha256",
                "construction_label", "construction_meta", "generator_sha256", "H_f5",
            }
            require(set(entry.keys()) == expected_base_keys, f"{cid}: unexpected baseline keys")
            s = entry["s"]
            require(
                entry["representation"] == "gf5_symplectic"
                and (n, k, s, d) == (20, 10, 10, 5),
                f"{cid}: unexpected baseline params",
            )
            require(entry["cell_page_url"] == pin["baseline_url"], f"{cid}: baseline URL mismatch")
            require(
                entry["cell_page_html_sha256"] == pin["baseline_html_sha256"],
                f"{cid}: baseline cell_page_html_sha256 mismatch",
            )
            require(
                _strict_type_eq(entry["H_f5"], pin["baseline"]["H_f5"]),
                f"{cid}: baseline H_f5 disagrees with codetables_q5_phase2_pin.json",
            )
            H_f5 = parse_f5_rows(entry["H_f5"], n)
            verify_gf5_symplectic_and_rank(F, H_f5, n)
            require(
                _strict_type_eq(entry["generator_sha256"], generator_sha256_f5(entry["H_f5"], n)),
                f"{cid}: baseline generator_sha256 mismatch",
            )
            baselines.append(entry)
        else:
            expected_rec_keys = {
                "id", "role", "representation", "n", "k", "r", "d",
                "codetables_before", "cell_page_url", "cell_page_html_sha256",
                "construction_label", "construction_meta", "generator_sha256", "H_gf25",
            }
            require(set(entry.keys()) == expected_rec_keys, f"{cid}: unexpected record keys")
            r = entry["r"]
            require(
                entry["representation"] == "gf25_hermitian"
                and _is_strict_int(r)
                and 51 <= n <= 100
                and 1 <= r <= 10
                and k == n - 2 * r
                and k >= 0
                and d >= 1,
                f"{cid}: inconsistent Phase 2 record params",
            )
            H = entry["H_gf25"]
            hr, hn = verify_hermitian_hso_and_rank(F, H)
            require((hr, hn) == (r, n), f"{cid}: H_gf25 shape ({hr},{hn}) != ({r},{n})")
            require(
                _strict_type_eq(entry["generator_sha256"], generator_sha256_f25(H)),
                f"{cid}: generator_sha256 mismatch",
            )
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
    F: GF25,
    mac_bin: Path,
    direct_bin: Path,
    baseline_entry: dict[str, Any],
    primary_entry: dict[str, Any],
    work_dir: Path,
    threads: int,
) -> dict[str, Any]:
    """Run non-Hermitian tamper control, non-commuting GF(5) tamper control, and dropped-row baseline control."""
    # Control 1: flip a single entry of a GF(25) record to break Hermitian self-orthogonality
    H_bad = [row[:] for row in primary_entry["H_gf25"]]
    H_bad[0][0] = (H_bad[0][0] + 1) % 25
    py_hso_rejected = False
    try:
        verify_hermitian_hso_and_rank(F, H_bad)
    except ValueError:
        py_hso_rejected = True
    require(py_hso_rejected, "Negative control failed: Python accepted non-Hermitian GF(25) matrix")

    bad_f25_path = work_dir / "tamper_non_hso.txt"
    write_gf25_matrix_file(bad_f25_path, H_bad)
    r1_h = subprocess.run([str(mac_bin), str(bad_f25_path), "--threads", "1"], capture_output=True, text=True, check=False)
    r2_h = subprocess.run(
        [str(direct_bin), str(bad_f25_path), "--max-w", "2", "--threads", "1"],
        capture_output=True,
        text=True,
        check=False,
    )
    require(r1_h.returncode == 2, f"Negative control (f25): Engine 1 expected rc=2, got {r1_h.returncode}")
    require(r2_h.returncode == 2, f"Negative control (f25): Engine 2 expected rc=2, got {r2_h.returncode}")

    # Control 2: flip a single entry of the verbatim GF(5) baseline to break symplectic commutation
    H_base_f5 = parse_f5_rows(baseline_entry["H_f5"], 20)
    H_bad_f5 = [row[:] for row in H_base_f5]
    H_bad_f5[0][0] = (H_bad_f5[0][0] + 1) % 5
    py_f5_rejected = False
    try:
        verify_gf5_symplectic_and_rank(F, H_bad_f5, 20)
    except ValueError:
        py_f5_rejected = True
    require(py_f5_rejected, "Negative control failed: Python accepted non-commuting GF(5) matrix")

    bad_f5_path = work_dir / "tamper_non_comm_f5.txt"
    write_gf5_matrix_file(bad_f5_path, H_bad_f5, 20)
    r1_f = subprocess.run([str(mac_bin), str(bad_f5_path), "--gf5", "--threads", "1"], capture_output=True, text=True, check=False)
    r2_f = subprocess.run(
        [str(direct_bin), str(bad_f5_path), "--gf5", "--max-w", "2", "--threads", "1"],
        capture_output=True,
        text=True,
        check=False,
    )
    require(r1_f.returncode == 2, f"Negative control (gf5): Engine 1 expected rc=2, got {r1_f.returncode}")
    require(r2_f.returncode == 2, f"Negative control (gf5): Engine 2 expected rc=2, got {r2_f.returncode}")

    # Control 3: rank-9 supercode of [[20, 10, 5]]_5 baseline (rows[i] + rows[9] mod 5) -> [[20, 11, 3]]_5
    H_drop = [[(H_base_f5[i][c] + H_base_f5[9][c]) % 5 for c in range(40)] for i in range(9)]
    verify_gf5_symplectic_and_rank(F, H_drop, 20)
    drop_path = work_dir / "tamper_dropped_row_f5.txt"
    write_gf5_matrix_file(drop_path, H_drop, 20)
    e1 = run_engine_macwilliams(mac_bin, drop_path, threads=threads, gf5_mode=True)
    A_drop = e1["A"]
    B_drop = macwilliams_q25_prefix(A_drop, 20, 5)
    d_drop = next(w for w in range(1, 6) if B_drop[w] > A_drop[w])
    require(2 <= d_drop < 5, f"Dropped-row control should yield 2 <= d_drop < 5, got {d_drop}")
    e2_cnt = run_engine_direct(direct_bin, drop_path, max_w=d_drop, threads=threads, find_witness=False, gf5_mode=True)
    require(
        e2_cnt["stab_counts"] == A_drop[1 : d_drop + 1],
        "Dropped-row control: Engine 2 stab_counts disagrees with Engine 1",
    )
    require(
        e2_cnt["logical_counts"] == [B_drop[w] - A_drop[w] for w in range(1, d_drop + 1)],
        "Dropped-row control: Engine 2 logical_counts disagrees with MacWilliams",
    )
    e2_wit = run_engine_direct(direct_bin, drop_path, max_w=d_drop - 1, threads=threads, find_witness=True, gf5_mode=True)
    require(
        e2_wit["stab_counts"] == A_drop[1:d_drop] and e2_wit["logical_counts"] == [0] * (d_drop - 1),
        "Dropped-row control: Engine 2 below-d_drop verification failed",
    )
    wit = e2_wit.get("witness")
    require(
        isinstance(wit, dict)
        and _strict_type_eq(wit.get("w"), d_drop)
        and verify_witness_f5_python(F, H_drop, 20, wit["pos"], wit["val"], expected_w=d_drop),
        "Dropped-row control: witness verification failed",
    )

    return {
        "non_hermitian_tamper_rejected_python": True,
        "non_hermitian_tamper_rejected_engine1": True,
        "non_hermitian_tamper_rejected_engine2": True,
        "non_commuting_f5_tamper_rejected_python": True,
        "non_commuting_f5_tamper_rejected_engine1": True,
        "non_commuting_f5_tamper_rejected_engine2": True,
        "dropped_row_baseline_n": 20,
        "dropped_row_baseline_k": 11,
        "dropped_row_baseline_d": d_drop,
        "dropped_row_dual_engine_match": True,
    }


def certify_all(
    F: GF25,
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
    with tempfile.TemporaryDirectory(prefix="qc_q5_p2_cert_", dir=tmp_root) as td:
        work_dir = Path(td)
        mac_bin, direct_bin = compile_engines(work_dir)

        certs: list[dict[str, Any]] = []
        for entry in rec_doc["records"]:
            cid = entry["id"]
            role = entry["role"]
            n, k, d = entry["n"], entry["k"], entry["d"]
            t_lo, t_hi = ct_cells[(n, k)]

            if role == "baseline":
                s = entry["s"]
                H_f5 = parse_f5_rows(entry["H_f5"], n)
                mat_path = work_dir / f"{cid}.txt"
                write_gf5_matrix_file(mat_path, H_f5, n)

                e1 = run_engine_macwilliams(mac_bin, mat_path, threads=threads, gf5_mode=True)
                require(
                    _strict_type_eq(e1.get("mode"), "f5")
                    and _strict_type_eq(e1.get("s"), s)
                    and _strict_type_eq(e1.get("n"), n)
                    and _strict_type_eq(e1.get("total"), 5**s)
                    and _strict_type_eq(e1.get("projective_visited"), (5**s - 1) // 4),
                    f"{cid}: Engine 1 metadata mismatch",
                )
                A = e1["A"]
                require(
                    isinstance(A, list)
                    and len(A) == n + 1
                    and all(_is_strict_int(x) and x >= 0 for x in A)
                    and A[0] == 1
                    and sum(A) == 5**s,
                    f"{cid}: Engine 1 malformed A_w",
                )
                min_stab_wt = next((w for w in range(1, n + 1) if A[w] > 0), 0)
                B_prefix = macwilliams_q25_prefix(A, n, d)
                require(B_prefix[0] == 1, f"{cid}: MacWilliams B[0] != 1")
                require(A[1:d] == B_prefix[1:d], f"{cid}: MacWilliams found logical weight < {d}")
                require(B_prefix[d] > A[d], f"{cid}: MacWilliams found zero logicals at weight d={d}")

                e2 = run_engine_direct(direct_bin, mat_path, max_w=d - 1, threads=threads, find_witness=True, gf5_mode=True)
                require(
                    _strict_type_eq(e2.get("mode"), "f5")
                    and _strict_type_eq(e2.get("s"), s)
                    and _strict_type_eq(e2.get("n"), n)
                    and _strict_type_eq(e2.get("max_w"), d - 1)
                    and _strict_type_eq(e2.get("stab_counts"), A[1:d])
                    and _strict_type_eq(e2.get("logical_counts"), [0] * (d - 1)),
                    f"{cid}: Engine 2 disagrees with Engine 1 / MacWilliams",
                )
                wit = e2.get("witness")
                require(
                    isinstance(wit, dict)
                    and set(wit.keys()) == {"w", "pos", "val"}
                    and _strict_type_eq(wit["w"], d)
                    and verify_witness_f5_python(F, H_f5, n, wit["pos"], wit["val"], expected_w=d),
                    f"{cid}: Engine 2 logical witness failed independent Python verification",
                )
                certs.append(
                    {
                        "id": cid,
                        "role": role,
                        "representation": "gf5_symplectic",
                        "n": n,
                        "k": k,
                        "s": s,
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
                        "symplectic_conversions": {
                            "gf5_symplectic_rows": s,
                            "gf5_symplectic_cols": 2 * n,
                            "gf5_symplectic_rank": s,
                            "gf5_symplectic_commuting": True,
                        },
                        "engine1_total_stabilizers": 5**s,
                        "engine1_projective_visited": (5**s - 1) // 4,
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
                        "dual_engine_agreement": True,
                    }
                )
            else:
                r = entry["r"]
                H = entry["H_gf25"]
                symp_info = verify_symplectic_conversions(F, H)
                mat_path = work_dir / f"{cid}.txt"
                write_gf25_matrix_file(mat_path, H)

                e1 = run_engine_macwilliams(mac_bin, mat_path, threads=threads, gf5_mode=False)
                require(
                    _strict_type_eq(e1.get("mode"), "f25")
                    and _strict_type_eq(e1.get("r"), r)
                    and _strict_type_eq(e1.get("n"), n)
                    and _strict_type_eq(e1.get("total"), 25**r)
                    and _strict_type_eq(e1.get("projective_visited"), (25**r - 1) // 24),
                    f"{cid}: Engine 1 metadata mismatch",
                )
                A = e1["A"]
                require(
                    isinstance(A, list)
                    and len(A) == n + 1
                    and all(_is_strict_int(x) and x >= 0 for x in A)
                    and A[0] == 1
                    and sum(A) == 25**r,
                    f"{cid}: Engine 1 malformed A_w",
                )
                min_stab_wt = next((w for w in range(1, n + 1) if A[w] > 0), 0)
                B_prefix = macwilliams_q25_prefix(A, n, d)
                require(B_prefix[0] == 1, f"{cid}: MacWilliams B[0] != 1")
                require(A[1:d] == B_prefix[1:d], f"{cid}: MacWilliams found logical weight < {d}")
                require(B_prefix[d] > A[d], f"{cid}: MacWilliams found zero logicals at weight d={d}")

                e2 = run_engine_direct(direct_bin, mat_path, max_w=d - 1, threads=threads, find_witness=True, gf5_mode=False)
                require(
                    _strict_type_eq(e2.get("mode"), "f25")
                    and _strict_type_eq(e2.get("r"), r)
                    and _strict_type_eq(e2.get("n"), n)
                    and _strict_type_eq(e2.get("max_w"), d - 1)
                    and _strict_type_eq(e2.get("stab_counts"), A[1:d])
                    and _strict_type_eq(e2.get("logical_counts"), [0] * (d - 1)),
                    f"{cid}: Engine 2 disagrees with Engine 1 / MacWilliams",
                )
                wit = e2.get("witness")
                require(
                    isinstance(wit, dict)
                    and set(wit.keys()) == {"w", "pos", "val"}
                    and _strict_type_eq(wit["w"], d)
                    and verify_witness_f25_python(F, H, wit["pos"], wit["val"], expected_w=d),
                    f"{cid}: Engine 2 logical witness failed independent Python verification",
                )
                certs.append(
                    {
                        "id": cid,
                        "role": role,
                        "representation": "gf25_hermitian",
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
                        "engine1_total_stabilizers": 25**r,
                        "engine1_projective_visited": (25**r - 1) // 24,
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
                        "dual_engine_agreement": True,
                    }
                )

        tamper_controls = run_negative_controls(F, mac_bin, direct_bin, baselines[0], primaries[0], work_dir, threads)

    return {
        "schema_version": 1,
        "q": 5,
        "field": "GF(25)",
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
            "scripts/codetables_q5_phase2_macwilliams.c": sha256_file_strict(MAC_SRC, root=REPO_ROOT),
            "scripts/codetables_q5_phase2_direct.c": sha256_file_strict(DIRECT_SRC, root=REPO_ROOT),
        },
        "compiler_flags": list(STRICT_CFLAGS),
        "prior_art_source_count": len(prior["sources"]),
        "prior_art_standard_cells": prior["excluded_cells_standard_count"],
        "prior_art_ultra_conservative_cells": prior["excluded_cells_ultra_conservative_count"],
        "expected_baseline_count": len(baselines),
        "expected_record_count": len(primaries),
        "mutual_independence_verified": True,
        "zero_prior_art_overlap_verified": True,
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

    F = GF25()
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
            f"{cert_doc['expected_record_count']} primary Phase 2 records + "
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
            f"CHECK PASS: {fresh_cert_doc['expected_record_count']} primary Phase 2 records + "
            f"{fresh_cert_doc['expected_baseline_count']} baseline verified bit-for-bit across both C11 UBSan engines."
        )


if __name__ == "__main__":
    main()
