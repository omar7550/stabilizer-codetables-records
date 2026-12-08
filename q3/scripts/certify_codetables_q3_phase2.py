#!/usr/bin/env python3
"""Dual-engine exact certifier for Ternary (q=3, GF(9) / GF(3)-additive) codetables.de Phase 2 (n = 51..100).

Zero floats, zero ast.Assert, strict JSON + symlink rejection, strict ISO C11 UBSan dual engines:
  - Engine 1 (scripts/codetables_q3_phase2_macwilliams.c): bit-sliced GF(3)^128 projective weight
    enumerator (GF(9) + GF(3) modes) + exact arbitrary-precision Python quantum MacWilliams over Q = 9.
  - Engine 2 (scripts/codetables_q3_phase2_direct.c): independent direct syndrome MITM + RREF
    membership + explicit weight-d logical witness finder (GF(9) + GF(3) modes) + live PG(5, 9)
    projective completeness scanner.

Certifies 17 mutually independent pure GF(9)-linear Hermitian stabilizer records (69 <= n <= 100):
  - Family 1 (r=6, s=12, d=5, 6 exact-optimal closures [4, 5] -> 5): [[69,57,5]]_3 .. [[74,62,5]]_3
    from punctured [73,66,6]_9 -> [72,66,5]_9 + 2 exterior points in PG(5, 9) (complete at n=74).
  - Family 2 (r=8, s=16, d=6, 3 exact-optimal closures [5, 6] -> 6): [[81,65,6]]_3 .. [[83,67,6]]_3
    from N=80 {0,10,1,3,4} + e_0 + 2-point PG(1, 9) extension (Hermitian Gram rank 40).
  - Family 3 (r=7, s=14, d=5, 8 contiguous records [4, 6] -> 5): [[93,79,5]]_3 .. [[100,86,5]]_3
    from N=91 {0,1,8} + zero-tail PG(3, 9) 10-arc lengthening (Hermitian Gram rank 37).
Plus the live verbatim codetables.de [[28, 8, 7]]_3 baseline (20 GF(3)-symplectic rows).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data" / "codetables_q3_phase2"
PIN_DEFAULT = DATA_DIR / "codetables_q3_phase2_pin.json"
PRIOR_ART_DEFAULT = DATA_DIR / "prior_art_pin.json"
RECORDS_DEFAULT = DATA_DIR / "records.json"
CERTS_DEFAULT = DATA_DIR / "certificates.json"
PHASE1_CERTS_DEFAULT = REPO_ROOT / "data" / "codetables_q3" / "certificates.json"

MACWILLIAMS_SRC = REPO_ROOT / "scripts" / "codetables_q3_phase2_macwilliams.c"
DIRECT_SRC = REPO_ROOT / "scripts" / "codetables_q3_phase2_direct.c"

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

EXPECTED_TABLE_URL = "https://www.codetables.de/QECC/Tables_color.php?q=9&n0=1&n1=100&k0=0&k1=100"
EXPECTED_TABLE_HTML_SHA256 = "3a2c42888fb7f49b15d88133a154bb6f190d1387f50b0555afb0d97e4331a3f6"
EXPECTED_FULL_GRID_CELLS_SHA256 = "5132aabe12a9335de883ef8060bc67689b0276f31e86cd08c94ea664d1188ece"
EXPECTED_TABLE_LAST_CHANGE = "23.05.2024"
EXPECTED_BASELINE_URL = "https://www.codetables.de/QECC/QECC.php?q=9&n=28&k=8"
EXPECTED_BASELINE_HTML_SHA256 = "bf741634accf715de794005197c1d545703714617a8141832082fa604cb7087f"
EXPECTED_BASELINE_LAST_MODIFIED = "2008-01-24"
EXPECTED_BASELINE_FOOTER_LAST_CHANGE = "10.06.2024"
EXPECTED_CUTOFF_DATE = "2026-12-08"

EXPECTED_PHASE1_CERTS_SHA256 = "45f1ab5130491118862551c1bd9f747c3a9a2809f8bd3fccd5f96565098f73ec"
EXPECTED_PHASE1_TRIPLES: tuple[tuple[int, int, int], ...] = (
    (21, 5, 7),
    (22, 5, 7),
    (22, 6, 7),
    (23, 6, 7),
    (25, 5, 8),
    (28, 8, 8),
    (29, 8, 8),
    (31, 9, 8),
    (35, 13, 8),
    (35, 17, 7),
    (36, 14, 8),
    (37, 14, 8),
    (42, 22, 7),
    (43, 22, 7),
)

EXPECTED_PRIOR_ART_SOURCE_SPECS: dict[str, dict[str, Any]] = {
    "hashimoto_qecc_codetables_2026": {
        "extracted_n_le_100_count": 5,
        "beating_codetables_count": 5,
        "triples_sha256": "b6b737d26e1e3bfcbeced24f5afc732ba7f735f4bebb1bf6939ce3f34a64975d",
        "claimed_transitive_count": 7,
        "claimed_transitive_sha256": "ca7f585f0eaa55ad853c714acb9b8b7899ff4e2bc75f45a24ab726587d727932",
        "digest_field": "impact_report_sha256",
        "digest_value": "22270d6ba3e2446f1ee3ced051308a2cc9a064a690b3708fe79c2633a1dbae35",
    },
    "certbounds_and_zenodo_24603361": {
        "extracted_n_le_100_count": 1,
        "beating_codetables_count": 1,
        "triples_sha256": "c3611ba1f076deb4f0ce4879fb6884eb76eb8816a1f950d47bbb25ef5e8c45d2",
        "digest_field": "claim_sha256",
        "digest_value": "981c874d55eded87c3008630b930de0748592487cd8eab9cfae11f258008091e",
    },
    "zhang_li_xing_ijtp_2026": {
        "extracted_n_le_100_count": 6,
        "beating_codetables_count": 6,
        "triples_sha256": "13ed841c08e94b3ea3e7266c805e3e76514e59610a97c36d65902fc4ba3c9ec7",
        "digest_field": "doi",
        "digest_value": "10.1007/s10773-026-06280-x",
    },
    "arxiv_2405_15057v2": {
        "extracted_n_le_100_count": 60,
        "beating_codetables_count": 0,
        "triples_sha256": "5a41a34c8e2e9f5d344b0470f68e8f7e47e7dea66c8840b3ec4cd62095bcd6e2",
        "digest_field": "eprint_sha256",
        "digest_value": "a2440762f2c03a7089bd2ad36fcc151ebc4fb634312f8f20dfb637222f7a87d7",
    },
    "arxiv_2408_15558v1": {
        "extracted_n_le_100_count": 9,
        "beating_codetables_count": 0,
        "triples_sha256": "6b803244b9b25bef59625855c58108175c1387f392a3fc9ee10bef8e63666ecc",
        "digest_field": "eprint_sha256",
        "digest_value": "6d652b224ac18d2f938399c94b881bf6e6ec3f27ff1f47b8c1665c990bd5a5c7",
    },
    "arxiv_2412_13613v3": {
        "extracted_n_le_100_count": 17,
        "beating_codetables_count": 12,
        "triples_sha256": "9e45f3bb205c2fb7d1ade95c0ff04cd0687d253fe581aed2d519fc642497d604",
        "digest_field": "eprint_sha256",
        "digest_value": "b0ab9646d4db8df4db7235d9a9294e12c7c61f5df190b8cbc4646a756c5e2d02",
    },
    "arxiv_2507_17319v1": {
        "extracted_n_le_100_count": 2,
        "beating_codetables_count": 0,
        "triples_sha256": "f82af292716f3be6d1512989682bc8961d6de0e0d3733887aaef9114ed472378",
        "digest_field": "eprint_sha256",
        "digest_value": "310e8a8cc2b111096eca99c8477eee724a485ab0def0b550ad69c06a6f28ec47",
    },
    "arxiv_2606_14253v1": {
        "extracted_n_le_100_count": 5,
        "beating_codetables_count": 0,
        "triples_sha256": "0d6831ebc520eadb6ac9bd4197a31a028323f0ac14e19317611301ecfd0bab2b",
        "digest_field": "eprint_sha256",
        "digest_value": "073b2b531bbedb5c08ac9d9b64db282178193007c4357325b2cd2a0453f63780",
    },
    "arxiv_2607_12242v3": {
        "extracted_n_le_100_count": 19,
        "beating_codetables_count": 5,
        "triples_sha256": "4c06b3f6d43f84e31e331cee4463dc9673c326cf6dfd3c35e2855b9edad5be59",
        "digest_field": "eprint_sha256",
        "digest_value": "86a19f6c1288652e16a552cf33405d5d7a612d5819f22e86b1bf3003f6555638",
    },
    "arxiv_2608_21852v1": {
        "extracted_n_le_100_count": 8,
        "beating_codetables_count": 0,
        "triples_sha256": "b1d4d6c0e10c7cd63a3ac7a8307937724a9655e21038cba0904c9ea3db39f805",
        "digest_field": "eprint_sha256",
        "digest_value": "80e8fbddfc500db72ce3d2954d1b10ab367b18188d232a4f2063ea62f8aefe9a",
    },
    "arxiv_2609_22503v1": {
        "extracted_n_le_100_count": 1,
        "beating_codetables_count": 0,
        "triples_sha256": "56a1322b3e58a349cb253821dc92012b3f5117b7d422685aedd8f2fd59cfe309",
        "digest_field": "eprint_sha256",
        "digest_value": "a73044829e44cba2853e601469b499714c97ca529904adee5e6bcee94faaefcf",
    },
    "arxiv_2610_02392v1": {
        "extracted_n_le_100_count": 4,
        "beating_codetables_count": 0,
        "triples_sha256": "a608aee3b4c7e1d8c71f3a42163aceed1cc27e8745a47a55c25acbe353c193f0",
        "digest_field": "eprint_sha256",
        "digest_value": "609848620866a8dd2e12d93ab2ae6394ff3b656e64afef7b2112dd43abb35106",
    },
    "qc_lab_codetables_q3_phase1": {
        "extracted_n_le_100_count": 14,
        "beating_codetables_count": 14,
        "triples_sha256": "fc9f9a66491cead604f5b23df94c1139ed292d1014ba229e85021c894f5a75cf",
        "digest_field": "certificates_sha256",
        "digest_value": EXPECTED_PHASE1_CERTS_SHA256,
    },
}

EXPECTED_CANDIDATE_PAGES: dict[str, tuple[int, int, str, str]] = {
    "69,57": (4, 5, "5c8c978a45e8b55bdcb9e4441a62769920f226ff6a274c030e0209c9c3c61fb9", "2020-11-16"),
    "70,58": (4, 5, "9cdc2b6d864b9bc30ee1a86e0da8a4a4d74feca7bf95ea0bd6daea1721568385", "2020-11-16"),
    "71,59": (4, 5, "e56080a28bb9391b281e23e6d3f8e49607df6f6d593c1dba16121f6e7f7e6cd1", "2020-11-16"),
    "72,60": (4, 5, "0b897ee83b1984932e3e2dbc97bd1d18df0d8c1bac05911ba4fe0e9518b70f37", "2020-11-16"),
    "73,61": (4, 5, "d1c1e2f10ba2ebf99520a074f753c6f7ac52b96c2da175584fa762adc0c91831", "2020-11-16"),
    "74,62": (4, 5, "6eb20a0b0b6acf82f1c5bd1592b3f0c8c0770108556bfa69332f646b4c390b05", "2020-11-16"),
    "81,65": (5, 6, "5a255e7dc663ac9c621f145701da2e1e56853ceabe7fba5b008a76145bfe409d", "2022-02-24"),
    "82,66": (5, 6, "9d34f9de671f79c0141db7c9358e788682baed6cada7ad1ab95ad3dec922fcc3", "2022-02-24"),
    "83,67": (5, 6, "1dce8028d579157457e5c50b24cfc073de34c1d4d3a7ee145e9026bdd30bf6ac", "2022-02-24"),
    "93,79": (4, 6, "37580ce465f84379fc1b89eca7ffe42951ab818118ee07a2eda6a579099b869a", "2020-11-17"),
    "94,80": (4, 6, "861673a9ce96643b31b78602e1e44cb98e4178adef9de588a211f82bd9729644", "2020-11-17"),
    "95,81": (4, 6, "737f0fc1b7af8917e31ed8d6064a261c1565de4c81715fd9c0f381cc61705052", "2020-11-17"),
    "96,82": (4, 6, "13ef02d545529be5c8907ab55f1a768aec6ad2adeb27d88b481a9b813369bccd", "2020-11-17"),
    "97,83": (4, 6, "ae8af9d372a913e0544ee0d27ff4de057719c1fa68c091e1161c39242b9e967f", "2020-11-17"),
    "98,84": (4, 6, "0d5045f85715100405ae877404341d0ce4ad994f5ac2b2eee2d17cf275980ed4", "2020-11-17"),
    "99,85": (4, 6, "141a07817bd49dad69a98765cfea7fc41eed99361f9283211ddb023961b752fb", "2020-11-17"),
    "100,86": (4, 6, "43ef69b5ca3f8ac1e0f0d96030838990e551ae2469884cce44f30d58ad918873", "2020-11-17"),
}

EXPECTED_PG5_COMPLETENESS: dict[str, dict[str, int | bool]] = {
    "rec_74_62_5": {
        "n": 74,
        "r": 6,
        "pg_cardinality": 66430,
        "covered_points": 66430,
        "uncovered_points": 0,
        "is_complete": True,
        "uncovered_all_collinear": True,
    },
    "parent_72_66_5_punctured_n73": {
        "n": 72,
        "r": 6,
        "pg_cardinality": 66430,
        "covered_points": 66420,
        "uncovered_points": 10,
        "is_complete": False,
        "uncovered_all_collinear": True,
    },
}

# Exact deterministic Hermitian weight vectors w in {1, 2}^n (lifted via v_j = NORM_LIFT_F9[w_j], v_j^4 = w_j)
FAMILY1_WEIGHTS: dict[int, str] = {
    69: "112121112112222111121112212111112222121221211122121122221121122211111",
    70: "1222122121122221112211111222112212221122112221112212122212221211211111",
    71: "12212221212111112111212211212222222111212122211212121111211111221122112",
    72: "122122112222112211121222112211222112122221211111122212122112112121111212",
    73: "1112112221222221211221121212122121211122122221212111221121121122112212112",
    74: "11122221222222111111222111211122111211211211221221122211222222111121222111",
}

FAMILY2_WEIGHTS: dict[int, str] = {
    81: "122222111221221212211221212112122222221212222222121222112211221222222221112222221",
    82: "2212221211122112212222112111122122112121122222211211122211212221122121121221221221",
    83: "12111122222112222222112211222122221121111211212122211122122111112112121221212112212",
}

FAMILY3_WEIGHTS: dict[int, str] = {
    93: "222221221212212222111122222111221222212111212211211211122112222222212211112121222221221222221",
    94: "1111122112111221221122111121121222221112121212121121112112222211111111122211221212112111112211",
    95: "12222112211111121212211212212121112221222122121212111211111111122112221221212121221112121221111",
    96: "122221121212212122121221112221112211112222222211111121212121122221221222111122122111212111211112",
    97: "1112112122222122122212211111122221121121122112212121211111211122122222112121211121121211112212222",
    98: "22212222112112211112111111212212122211212111121211122112122111221121111212222222221121122112111212",
    99: "222121122112121111122111112221212211111212212122112111221111222121222111212221211122222222112122222",
    100: "1111121212211212121112111121111122112121121211221122111221212221121211221211111221221222111112212112",
}

FAMILY1_EXTRA_COLS: tuple[tuple[int, ...], ...] = (
    (0, 1, 8, 2, 0, 0),
    (1, 0, 1, 8, 7, 6),
)

FAMILY2_EXTRA_COLS: tuple[tuple[int, ...], ...] = (
    (1, 0, 0, 0, 0, 0, 0, 0),
    (0, 0, 0, 0, 0, 0, 1, 1),
    (0, 0, 0, 0, 0, 0, 1, 4),
)

FAMILY3_EXTRA_COLS: tuple[tuple[int, ...], ...] = (
    (1, 4, 8, 1, 0, 0, 0),
    (1, 8, 2, 6, 0, 0, 0),
    (1, 3, 8, 1, 0, 0, 0),
    (1, 3, 1, 5, 0, 0, 0),
    (1, 3, 1, 3, 0, 0, 0),
    (1, 6, 1, 0, 0, 0, 0),
    (1, 0, 5, 6, 0, 0, 0),
    (1, 6, 2, 3, 0, 0, 0),
    (1, 2, 8, 4, 0, 0, 0),
    (1, 6, 4, 5, 0, 0, 0),
)

# Canonical norm lift in GF(9): v * conj(v) = w for w in GF(3)* = {1, 2}
# 1 * conj(1) = 1; 4 = (1 + i) -> (1 + i)(1 - i) = 1 + 1 = 2 (mod 3).
NORM_LIFT_F9: dict[int, int] = {1: 1, 2: 4}


def is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def strict_json_equal(a: Any, b: Any) -> bool:
    """Type-sensitive deep equality for JSON values (rejects bool == int coercion)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(strict_json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(strict_json_equal(x, y) for x, y in zip(a, b, strict=True))
    return bool(a == b)


def canonical_cells_sha256(ct_cells: dict[tuple[int, int], tuple[int, int]]) -> str:
    rows = sorted((n, k, lo, hi) for (n, k), (lo, hi) in ct_cells.items())
    payload = "\n".join(f"{n},{k},{lo},{hi}" for n, k, lo, hi in rows).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def is_strict_str(val: Any) -> bool:
    return isinstance(val, str)


def reject_symlinks(path: Path, *, root: Path) -> Path:
    root_res = root.resolve(strict=True)
    abs_path = Path(os.path.abspath(str(path)))
    cur = abs_path
    while True:
        if cur.is_symlink():
            raise ValueError(f"Symlink rejected: {cur}")
        if cur == root_res:
            break
        parent = cur.parent
        if parent == cur:
            raise ValueError(f"Path {abs_path} escapes root {root_res}")
        cur = parent
    return abs_path


def read_text_lf_strict(path: Path, *, root: Path) -> str:
    safe = reject_symlinks(path, root=root)
    raw = safe.read_bytes()
    if b"\r" in raw:
        raise ValueError(f"CR/CRLF rejected in {safe}")
    if b"\x00" in raw:
        raise ValueError(f"NUL byte rejected in {safe}")
    return raw.decode("utf-8")


def _reject_float(tok: str) -> Any:
    raise ValueError(f"Floating-point token rejected in strict JSON: {tok!r}")


def _reject_constant(tok: str) -> Any:
    raise ValueError(f"Non-standard JSON constant rejected: {tok!r}")


def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON object key rejected: {k!r}")
        out[k] = v
    return out


def strict_json_loads(text: str) -> Any:
    return json.loads(
        text,
        parse_float=_reject_float,
        parse_constant=_reject_constant,
        object_pairs_hook=_no_dup_pairs,
    )


def strict_json_load(path: Path, *, root: Path) -> Any:
    return strict_json_loads(read_text_lf_strict(path, root=root))


def sha256_file_strict(path: Path, *, root: Path) -> str:
    safe = reject_symlinks(path, root=root)
    return hashlib.sha256(safe.read_bytes()).hexdigest()


def canonical_triples_sha256(triples: list[tuple[int, int, int]]) -> str:
    for a, b, c in triples:
        if not (is_strict_int(a) and is_strict_int(b) and is_strict_int(c)):
            raise ValueError(f"Non-strict-int element in triple {(a, b, c)!r}")
    canon = sorted({(a, b, c) for a, b, c in triples})
    payload = json.dumps([[a, b, c] for a, b, c in canon], separators=(",", ":")).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


class GF9:
    """Exact arithmetic in GF(9) = GF(3)[i] / (i^2 + 1), element u = a + 3*b (0..8)."""

    def __init__(self) -> None:
        self.add: list[list[int]] = [
            [((u % 3 + v % 3) % 3) + 3 * ((u // 3 + v // 3) % 3) for v in range(9)]
            for u in range(9)
        ]
        self.sub: list[list[int]] = [
            [((u % 3 - v % 3) % 3) + 3 * ((u // 3 - v // 3) % 3) for v in range(9)]
            for u in range(9)
        ]
        self.mul: list[list[int]] = [
            [
                (((u % 3) * (v % 3) - (u // 3) * (v // 3)) % 3)
                + 3 * (((u % 3) * (v // 3) + (u // 3) * (v % 3)) % 3)
                for v in range(9)
            ]
            for u in range(9)
        ]
        self.conj: list[int] = [(u % 3) + 3 * ((3 - (u // 3)) % 3) for u in range(9)]
        self.inv: list[int] = [0] + [
            next(v for v in range(1, 9) if self.mul[u][v] == 1) for u in range(1, 9)
        ]
        self._verify_axioms()

    def _verify_axioms(self) -> None:
        for w, v in NORM_LIFT_F9.items():
            if self.mul[v][self.conj[v]] != w:
                raise ValueError(f"Norm lift check failed for w={w}, v={v}")
        # Verify symplectic equivalence: Im(u * conj(v)) == z_u * x_v - x_u * z_v (mod 3) on all 81 pairs
        for u in range(9):
            xu, zu = u % 3, u // 3
            for v in range(9):
                xv, zv = v % 3, v // 3
                prod = self.mul[u][self.conj[v]]
                im_part = prod // 3
                symp = (zu * xv - xu * zv) % 3
                if im_part != symp:
                    raise ValueError(f"Symplectic equivalence failed at ({u}, {v})")

    def poly_mul_mod(self, a: list[int], b: list[int], mod: list[int]) -> list[int]:
        deg = len(mod) - 1
        res = [0] * (len(a) + len(b) - 1)
        for i, x in enumerate(a):
            if x:
                for j, y in enumerate(b):
                    if y:
                        res[i + j] = self.add[res[i + j]][self.mul[x][y]]
        for i in range(len(res) - 1, deg - 1, -1):
            c = res[i]
            if c:
                for j in range(deg + 1):
                    res[i - deg + j] = self.sub[res[i - deg + j]][self.mul[c][mod[j]]]
        return res[:deg]

    def poly_pow_mod(self, a: list[int], e: int, mod: list[int]) -> list[int]:
        deg = len(mod) - 1
        res = [1] + [0] * (deg - 1)
        base = a[:]
        while e > 0:
            if e & 1:
                res = self.poly_mul_mod(res, base, mod)
            base = self.poly_mul_mod(base, base, mod)
            e >>= 1
        return res


def build_family1_base_cols(f9: GF9) -> list[list[int]]:
    """Build 74 columns of [74, 68, 5]_9 = punctured [73, 66, 6]_9 + 2 exterior PG(5, 9) points."""
    prim6 = [7, 4, 1, 0, 0, 0, 1]
    w73 = f9.poly_pow_mod([0, 1, 0, 0, 0, 0], 531440 // 73, prim6)
    pows73: list[list[int]] = [[1, 0, 0, 0, 0, 0]]
    for _ in range(72):
        pows73.append(f9.poly_mul_mod(pows73[-1], w73, prim6))
    cols: list[list[int]] = [
        [f9.sub[pows73[j][0]][1]] + pows73[j][1:] for j in range(1, 73)
    ]
    for ext in FAMILY1_EXTRA_COLS:
        cols.append(list(ext))
    return cols


def build_family2_base_cols(f9: GF9) -> list[list[int]]:
    """Build 83 columns of [83, 75, 6]_9 = N=80 {0,10,1,3,4} + e_0 + 2-point PG(1, 9) extension."""
    prim2 = [4, 3, 1]
    g2: list[list[int]] = [[1, 0]]
    for _ in range(79):
        g2.append(f9.poly_mul_mod(g2[-1], [0, 1], prim2))
    cols: list[list[int]] = [
        [1, g2[(10 * m) % 80][0]] + g2[m] + g2[(3 * m) % 80] + g2[(4 * m) % 80]
        for m in range(80)
    ]
    for ext in FAMILY2_EXTRA_COLS:
        cols.append(list(ext))
    return cols


def build_family3_base_cols(f9: GF9) -> list[list[int]]:
    """Build 101 columns of [101, 94, 5]_9 = N=91 {0,1,8} + 10-arc zero-tail PG(3, 9) points."""
    prim3 = [4, 1, 0, 1]
    g3: list[list[int]] = [[1, 0, 0]]
    for _ in range(727):
        g3.append(f9.poly_mul_mod(g3[-1], [0, 1, 0], prim3))
    cols: list[list[int]] = [
        [1] + g3[(8 * j) % 728] + g3[(64 * j) % 728] for j in range(91)
    ]
    for ext in FAMILY3_EXTRA_COLS:
        cols.append(list(ext))
    return cols


def apply_hermitian_weight_lift(f9: GF9, cols: list[list[int]], w_str: str) -> list[list[int]]:
    n = len(cols)
    if len(w_str) != n:
        raise ValueError(f"Weight string length {len(w_str)} != n={n}")
    r = len(cols[0])
    v_diag = [NORM_LIFT_F9[int(ch)] for ch in w_str]
    return [[f9.mul[cols[j][i]][v_diag[j]] for j in range(n)] for i in range(r)]


def extract_baseline_gf3_from_pin(pin: dict[str, Any]) -> tuple[list[list[int]], list[list[int]]]:
    base = pin["baseline"]
    n = base["n"]
    if not is_strict_int(n):
        raise ValueError(f"Baseline n must be strict int, got {n!r}")
    rows = base["gf3_rows"]
    if len(rows) != 20:
        raise ValueError(f"Expected 20 baseline GF(3) rows, got {len(rows)}")
    x_mat: list[list[int]] = []
    z_mat: list[list[int]] = []
    for row in rows:
        raw_x = row["x"]
        raw_z = row["z"]
        if not (isinstance(raw_x, list) and isinstance(raw_z, list)):
            raise ValueError("Baseline GF(3) row x/z must be lists")
        if any(not (isinstance(tok, str) and tok in ("0", "1", "2")) for tok in raw_x + raw_z):
            raise ValueError("Baseline GF(3) row entry must be '0', '1', or '2'")
        xr = [int(tok) for tok in raw_x]
        zr = [int(tok) for tok in raw_z]
        if len(xr) != n or len(zr) != n:
            raise ValueError("Baseline GF(3) row length mismatch")
        if any(v < 0 or v > 2 for v in xr + zr):
            raise ValueError("Baseline GF(3) entry out of range 0..2")
        x_mat.append(xr)
        z_mat.append(zr)
    return x_mat, z_mat


def f9_to_gf3_symplectic(h_f9: list[list[int]]) -> tuple[list[list[int]], list[list[int]]]:
    x_mat: list[list[int]] = []
    z_mat: list[list[int]] = []
    for row in h_f9:
        xs = [v % 3 for v in row]
        zs = [v // 3 for v in row]
        x_mat.append(xs)
        z_mat.append(zs)
        x_mat.append([(2 * z) % 3 for z in zs])
        z_mat.append(xs[:])
    return x_mat, z_mat


def verify_hermitian_hso_and_rank(f9: GF9, h_mat: list[list[int]]) -> tuple[int, int]:
    r = len(h_mat)
    if r == 0:
        raise ValueError("Empty GF(9) matrix")
    n = len(h_mat[0])
    if 2 * r > n:
        raise ValueError(f"2*r={2*r} > n={n}")
    for i in range(r):
        if len(h_mat[i]) != n:
            raise ValueError("Ragged GF(9) matrix")
        for j in range(i, r):
            acc = 0
            for c in range(n):
                acc = f9.add[acc][f9.mul[h_mat[i][c]][f9.conj[h_mat[j][c]]]]
            if acc != 0:
                raise ValueError(f"Not GF(9) Hermitian self-orthogonal at rows ({i}, {j}): {acc}")
    work = [row[:] for row in h_mat]
    rank = 0
    for col in range(n):
        if rank == r:
            break
        piv = next((rr for rr in range(rank, r) if work[rr][col] != 0), -1)
        if piv == -1:
            continue
        work[rank], work[piv] = work[piv], work[rank]
        iv = f9.inv[work[rank][col]]
        work[rank] = [f9.mul[x][iv] for x in work[rank]]
        for rr in range(r):
            if rr != rank and work[rr][col] != 0:
                fac = work[rr][col]
                work[rr] = [f9.sub[work[rr][c]][f9.mul[fac][work[rank][c]]] for c in range(n)]
        rank += 1
    if rank != r:
        raise ValueError(f"GF(9) matrix rank-deficient: {rank} < {r}")
    return r, n


def verify_gf3_symplectic_and_rank(x_mat: list[list[int]], z_mat: list[list[int]]) -> tuple[int, int]:
    s = len(x_mat)
    if s == 0 or len(z_mat) != s:
        raise ValueError("Invalid GF(3) symplectic matrix dimensions")
    n = len(x_mat[0])
    if s > n:
        raise ValueError(f"s={s} > n={n}")
    for i in range(s):
        if len(x_mat[i]) != n or len(z_mat[i]) != n:
            raise ValueError("Ragged GF(3) matrix")
        for j in range(i + 1, s):
            acc = sum(x_mat[i][c] * z_mat[j][c] - z_mat[i][c] * x_mat[j][c] for c in range(n)) % 3
            if acc != 0:
                raise ValueError(f"Non-commuting GF(3) symplectic pair ({i}, {j})")
    work = [x_mat[i][:] + z_mat[i][:] for i in range(s)]
    rank = 0
    for col in range(2 * n):
        if rank == s:
            break
        piv = next((rr for rr in range(rank, s) if work[rr][col] != 0), -1)
        if piv == -1:
            continue
        work[rank], work[piv] = work[piv], work[rank]
        if work[rank][col] == 2:
            work[rank] = [(2 * x) % 3 for x in work[rank]]
        for rr in range(s):
            if rr != rank and work[rr][col] != 0:
                fac = work[rr][col]
                work[rr] = [(work[rr][c] - fac * work[rank][c]) % 3 for c in range(2 * n)]
        rank += 1
    if rank != s:
        raise ValueError(f"GF(3) symplectic matrix rank-deficient: {rank} < {s}")
    return s, n


def compute_hermitian_gram_rank(f9: GF9, h_mat: list[list[int]]) -> int:
    """Exact GF(3) rank of the r^2 Hermitian Gram equations G_i * conj(G_l) across columns 0..n-1."""
    r = len(h_mat)
    n = len(h_mat[0])
    eqs: list[list[int]] = []
    for i in range(r):
        row = [f9.mul[h_mat[i][j]][f9.conj[h_mat[i][j]]] % 3 for j in range(n)]
        if any(row):
            eqs.append(row)
        for l in range(i + 1, r):
            r_re = [f9.mul[h_mat[i][j]][f9.conj[h_mat[l][j]]] % 3 for j in range(n)]
            r_im = [f9.mul[h_mat[i][j]][f9.conj[h_mat[l][j]]] // 3 for j in range(n)]
            if any(r_re):
                eqs.append(r_re)
            if any(r_im):
                eqs.append(r_im)
    m = len(eqs)
    work = [row[:] for row in eqs]
    rank = 0
    for col in range(n):
        if rank == m:
            break
        piv = next((rr for rr in range(rank, m) if work[rr][col] != 0), -1)
        if piv == -1:
            continue
        work[rank], work[piv] = work[piv], work[rank]
        if work[rank][col] == 2:
            work[rank] = [(2 * x) % 3 for x in work[rank]]
        for rr in range(m):
            if rr != rank and work[rr][col] != 0:
                fac = work[rr][col]
                work[rr] = [(work[rr][c] - fac * work[rank][c]) % 3 for c in range(n)]
        rank += 1
    return rank


def macwilliams_q9_full(a_dist: list[int], n: int, total_stab: int) -> list[int]:
    """Exact arbitrary-precision integer full degree-0..n quantum MacWilliams transform over Q=9.

    Uses the exact 3-term Krawtchouk recurrence:
      K_0(i) = 1, K_1(i) = 8*n - 9*i,
      (j + 1) * K_{j+1}(i) = (8*n - 9*i - 7*j) * K_j(i) - 8*(n - j + 1) * K_{j-1}(i).
    Verifies every B[w] is an exact non-negative integer, B[w] >= A[w] for all 0 <= w <= n,
    and sum(B) * total_stab == 9**n.
    """
    if len(a_dist) != n + 1 or any(not is_strict_int(x) or x < 0 for x in a_dist):
        raise ValueError("Invalid stabilizer weight enumerator A_full")
    if a_dist[0] != 1 or sum(a_dist) != total_stab:
        raise ValueError(f"A_full[0]={a_dist[0]} or sum={sum(a_dist)} != total_stab={total_stab}")
    nums = [0] * (n + 1)
    for i, a_i in enumerate(a_dist):
        if a_i == 0:
            continue
        k_prev = 1
        nums[0] += a_i
        if n >= 1:
            k_cur = 8 * n - 9 * i
            nums[1] += a_i * k_cur
            for j in range(1, n):
                rhs = (8 * n - 9 * i - 7 * j) * k_cur - 8 * (n - j + 1) * k_prev
                if rhs % (j + 1) != 0:
                    raise ValueError(f"Non-integral Krawtchouk recurrence at i={i}, j={j}")
                k_nxt = rhs // (j + 1)
                nums[j + 1] += a_i * k_nxt
                k_prev, k_cur = k_cur, k_nxt
    b_full: list[int] = []
    for w in range(n + 1):
        if nums[w] % total_stab != 0:
            raise ValueError(f"Non-integral MacWilliams B_{w}: num={nums[w]}, denom={total_stab}")
        val = nums[w] // total_stab
        if val < 0:
            raise ValueError(f"Negative MacWilliams B_{w}={val}")
        if val < a_dist[w]:
            raise ValueError(f"MacWilliams dual violation B_{w}={val} < A_{w}={a_dist[w]}")
        b_full.append(val)
    if sum(b_full) * total_stab != 9**n:
        raise ValueError(f"MacWilliams sum identity failed: sum(B)*|S| != 9^{n}")
    return b_full


def krawtchouk_q9(j: int, i: int, n: int) -> int:
    """Exact integer Krawtchouk polynomial K_j(i; n, Q=9) = sum_{t=0}^j (-1)^t 8^{j-t} C(i,t) C(n-i, j-t)."""
    acc = 0
    t_min = max(0, j - (n - i))
    t_max = min(j, i)
    for t in range(t_min, t_max + 1):
        term = math.comb(i, t) * math.comb(n - i, j - t) * (8 ** (j - t))
        if t & 1:
            acc -= term
        else:
            acc += term
    return acc


def macwilliams_q9_prefix(a_dist: list[int], n: int, max_j: int, total_stab: int) -> list[int]:
    """Exact arbitrary-precision integer quantum MacWilliams dual weights B_0..B_{max_j} over Q=9."""
    if len(a_dist) != n + 1 or sum(a_dist) != total_stab:
        raise ValueError("Invalid stabilizer weight enumerator A")
    b_prefix: list[int] = []
    for j in range(max_j + 1):
        num = 0
        for i, a_i in enumerate(a_dist):
            if a_i:
                num += a_i * krawtchouk_q9(j, i, n)
        if num % total_stab != 0:
            raise ValueError(f"Non-integral MacWilliams B_{j}: num={num}, denom={total_stab}")
        val = num // total_stab
        if val < 0:
            raise ValueError(f"Negative MacWilliams B_{j}={val}")
        b_prefix.append(val)
    return b_prefix


def verify_witness_f9_python(f9: GF9, h_mat: list[list[int]], vec: list[int], expected_w: int) -> None:
    r = len(h_mat)
    n = len(h_mat[0])
    if len(vec) != n:
        raise ValueError("Witness vector length mismatch")
    wt = sum(1 for v in vec if v != 0)
    if wt != expected_w:
        raise ValueError(f"Witness weight {wt} != expected {expected_w}")
    if any(not is_strict_int(v) or v < 0 or v > 8 for v in vec):
        raise ValueError("Witness entry out of GF(9) range 0..8")
    # Verify orthogonality: H * conj(vec) == 0
    for i in range(r):
        acc = 0
        for c in range(n):
            acc = f9.add[acc][f9.mul[h_mat[i][c]][f9.conj[vec[c]]]]
        if acc != 0:
            raise ValueError(f"Witness fails Hermitian orthogonality on row {i}: {acc}")
    # Verify vec not in rowspace(H)
    work = [row[:] for row in h_mat] + [vec[:]]
    rank = 0
    for col in range(n):
        piv = next((rr for rr in range(rank, r + 1) if work[rr][col] != 0), -1)
        if piv == -1:
            continue
        work[rank], work[piv] = work[piv], work[rank]
        iv = f9.inv[work[rank][col]]
        work[rank] = [f9.mul[x][iv] for x in work[rank]]
        for rr in range(r + 1):
            if rr != rank and work[rr][col] != 0:
                fac = work[rr][col]
                work[rr] = [f9.sub[work[rr][c]][f9.mul[fac][work[rank][c]]] for c in range(n)]
        rank += 1
    if rank != r + 1:
        raise ValueError("Witness lies inside stabilizer rowspace S (trivial logical!)")


def verify_witness_gf3_python(
    x_mat: list[list[int]],
    z_mat: list[list[int]],
    sym_vec: list[int],
    expected_w: int,
) -> None:
    s = len(x_mat)
    n = len(x_mat[0])
    if len(sym_vec) != n:
        raise ValueError("GF(3) witness length mismatch")
    wt = sum(1 for v in sym_vec if v != 0)
    if wt != expected_w:
        raise ValueError(f"GF(3) witness weight {wt} != expected {expected_w}")
    if any(not is_strict_int(v) or v < 0 or v > 8 for v in sym_vec):
        raise ValueError("GF(3) witness symbol out of range 0..8")
    vx = [v % 3 for v in sym_vec]
    vz = [v // 3 for v in sym_vec]
    for i in range(s):
        acc = sum(x_mat[i][c] * vz[c] - z_mat[i][c] * vx[c] for c in range(n)) % 3
        if acc != 0:
            raise ValueError(f"GF(3) witness fails symplectic commutation on row {i}")
    work = [x_mat[i][:] + z_mat[i][:] for i in range(s)] + [vx + vz]
    rank = 0
    for col in range(2 * n):
        piv = next((rr for rr in range(rank, s + 1) if work[rr][col] != 0), -1)
        if piv == -1:
            continue
        work[rank], work[piv] = work[piv], work[rank]
        if work[rank][col] == 2:
            work[rank] = [(2 * x) % 3 for x in work[rank]]
        for rr in range(s + 1):
            if rr != rank and work[rr][col] != 0:
                fac = work[rr][col]
                work[rr] = [(work[rr][c] - fac * work[rank][c]) % 3 for c in range(2 * n)]
        rank += 1
    if rank != s + 1:
        raise ValueError("GF(3) witness lies inside stabilizer rowspace S (trivial logical!)")


def propagate_closure_exact(
    seeds: list[tuple[int, int, int]],
    *,
    n_max: int = 100,
    include_classical_shorten: bool = False,
    include_direct_sum: bool = True,
) -> dict[tuple[int, int], int]:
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
    records_nkd: list[tuple[int, int, int]],
    ct_cells: dict[tuple[int, int], tuple[int, int]],
) -> None:
    """Verify no record in records_nkd is derivable from the other records + live codetables.de
    under standard quantum propagation rules (Extend, Subcode, Pure Puncture, Puncture, Direct Sum)."""
    base_seeds = [(n, k, lo) for (n, k), (lo, _hi) in ct_cells.items()]
    for idx, (n, k, d) in enumerate(records_nkd):
        others = [t for j, t in enumerate(records_nkd) if j != idx]
        closure = propagate_closure_exact(
            base_seeds + others,
            n_max=100,
            include_classical_shorten=False,
            include_direct_sum=True,
        )
        if closure.get((n, k), 0) >= d:
            raise ValueError(
                f"Record [[{n}, {k}, {d}]]_3 is NOT mutually independent "
                f"(derived d={closure.get((n, k), 0)} from other records + codetables.de)"
            )


def validate_pins_and_recompute_prior_art(
    pin: dict[str, Any],
    prior: dict[str, Any],
    phase1_certs_path: Path,
    *,
    root: Path = REPO_ROOT,
) -> tuple[dict[tuple[int, int], tuple[int, int]], dict[tuple[int, int], int], dict[tuple[int, int], int]]:
    """Validate codetables_q3_phase2_pin.json and prior_art_pin.json against all pinned digests
    and on-disk Phase 1 certificates, and recompute exact standard & ultra-conservative closures."""
    if (
        not is_strict_int(pin.get("q_code"))
        or pin.get("q_code") != 9
        or not is_strict_int(pin.get("alphabet_size"))
        or pin.get("alphabet_size") != 3
    ):
        raise ValueError("Pin q_code/alphabet_size mismatch")
    if pin.get("table_url") != EXPECTED_TABLE_URL:
        raise ValueError("Pin table_url mismatch")
    if pin.get("table_html_sha256") != EXPECTED_TABLE_HTML_SHA256:
        raise ValueError("Pin table_html_sha256 mismatch")
    if pin.get("table_last_change") != EXPECTED_TABLE_LAST_CHANGE:
        raise ValueError("Pin table_last_change mismatch")
    if pin.get("baseline_url") != EXPECTED_BASELINE_URL:
        raise ValueError("Pin baseline_url mismatch")
    if pin.get("baseline_html_sha256") != EXPECTED_BASELINE_HTML_SHA256:
        raise ValueError("Pin baseline_html_sha256 mismatch")
    if pin.get("baseline_last_modified") != EXPECTED_BASELINE_LAST_MODIFIED:
        raise ValueError("Pin baseline_last_modified mismatch")
    if pin.get("baseline_cell_footer_last_change") != EXPECTED_BASELINE_FOOTER_LAST_CHANGE:
        raise ValueError("Pin baseline_cell_footer_last_change mismatch")
    if not is_strict_int(pin.get("cell_count")) or pin.get("cell_count") != 5150 or len(pin.get("cells", {})) != 5150:
        raise ValueError("Pin cell_count != 5150")

    ct_cells: dict[tuple[int, int], tuple[int, int]] = {}
    for key, val in pin["cells"].items():
        n, k, lo, hi = val["n"], val["k"], val["d_lower"], val["d_upper"]
        if not (is_strict_int(n) and is_strict_int(k) and is_strict_int(lo) and is_strict_int(hi)):
            raise ValueError(f"Non-integer cell bounds at {key}")
        if key != f"{n},{k}":
            raise ValueError(f"Cell key mismatch {key} vs {n},{k}")
        ct_cells[(n, k)] = (lo, hi)

    full_grid_sha = canonical_cells_sha256(ct_cells)
    if full_grid_sha != EXPECTED_FULL_GRID_CELLS_SHA256:
        raise ValueError(
            f"Full 5,150-cell grid digest mismatch: {full_grid_sha} != {EXPECTED_FULL_GRID_CELLS_SHA256}"
        )

    # Validate all 17 pinned individual candidate cell pages (reject widened upper bounds!)
    cand_pages = pin.get("candidate_cell_pages", {})
    if set(cand_pages.keys()) != set(EXPECTED_CANDIDATE_PAGES.keys()):
        raise ValueError("Candidate cell pages key set mismatch")
    for key, (exp_lo, exp_hi, exp_sha, exp_mod) in EXPECTED_CANDIDATE_PAGES.items():
        pg = cand_pages[key]
        n, k = int(key.split(",")[0]), int(key.split(",")[1])
        if (
            not is_strict_int(pg.get("n"))
            or pg.get("n") != n
            or not is_strict_int(pg.get("k"))
            or pg.get("k") != k
        ):
            raise ValueError(f"Candidate page coords mismatch at {key}")
        if (
            not is_strict_int(pg.get("d_lower"))
            or pg.get("d_lower") != exp_lo
            or not is_strict_int(pg.get("d_upper"))
            or pg.get("d_upper") != exp_hi
        ):
            raise ValueError(
                f"Candidate page bounds tampered at {key}: [{pg.get('d_lower')}, {pg.get('d_upper')}] "
                f"!= [{exp_lo}, {exp_hi}]"
            )
        if ct_cells[(n, k)] != (exp_lo, exp_hi):
            raise ValueError(f"Table cell bounds tampered at {key}: {ct_cells[(n, k)]} != {(exp_lo, exp_hi)}")
        if pg.get("html_sha256") != exp_sha or pg.get("last_modified") != exp_mod:
            raise ValueError(f"Candidate page SHA/last_modified mismatch at {key}")

    # Validate prior_art_pin.json header & on-disk Phase 1 certificates SHA-256
    if (
        not is_strict_int(prior.get("q"))
        or prior.get("q") != 3
        or prior.get("field") != "GF(9)"
        or not is_strict_int(prior.get("n_max"))
        or prior.get("n_max") != 100
    ):
        raise ValueError("Prior-art pin header mismatch")
    if prior.get("cutoff_date") != EXPECTED_CUTOFF_DATE:
        raise ValueError("Prior-art cutoff_date mismatch")
    if prior.get("codetables_table_html_sha256") != EXPECTED_TABLE_HTML_SHA256:
        raise ValueError("Prior-art codetables_table_html_sha256 mismatch")

    p1_disk_sha = sha256_file_strict(phase1_certs_path, root=root)
    if p1_disk_sha != EXPECTED_PHASE1_CERTS_SHA256:
        raise ValueError(
            f"On-disk Phase 1 certificates SHA-256 mismatch: {p1_disk_sha} != {EXPECTED_PHASE1_CERTS_SHA256}"
        )
    p1_doc = strict_json_load(phase1_certs_path, root=root)
    p1_list: list[tuple[int, int, int]] = []
    for c in p1_doc["certificates"]:
        if c["id"] != "baseline_28_8_7":
            cn, ck, cd = c["n"], c["k"], c["d"]
            if not (is_strict_int(cn) and is_strict_int(ck) and is_strict_int(cd)):
                raise ValueError(f"Non-strict-int Phase 1 certificate tuple in {c['id']!r}")
            p1_list.append((cn, ck, cd))
    p1_triples_disk = tuple(sorted(p1_list))
    if p1_triples_disk != EXPECTED_PHASE1_TRIPLES:
        raise ValueError("On-disk Phase 1 certificate triples mismatch")

    # Validate EVERY prior-art source's count, beating count, canonical triples_sha256, and upstream digest
    src_list = prior.get("sources", [])
    src_by_id: dict[str, dict[str, Any]] = {}
    for s in src_list:
        sid = s.get("id")
        if not is_strict_str(sid) or sid in src_by_id:
            raise ValueError(f"Invalid or duplicate prior-art source id: {sid!r}")
        src_by_id[sid] = s
    if set(src_by_id.keys()) != set(EXPECTED_PRIOR_ART_SOURCE_SPECS.keys()):
        raise ValueError(
            f"Prior-art source set mismatch: got {sorted(src_by_id.keys())}, "
            f"expected {sorted(EXPECTED_PRIOR_ART_SOURCE_SPECS.keys())}"
        )

    all_seeds: list[tuple[int, int, int]] = []
    for sid, spec in EXPECTED_PRIOR_ART_SOURCE_SPECS.items():
        s = src_by_id[sid]
        raw_triples = s.get("triples")
        if not isinstance(raw_triples, list):
            raise ValueError(f"Source {sid} missing triples list")
        parsed: list[tuple[int, int, int]] = []
        for t in raw_triples:
            if not (isinstance(t, list) and len(t) == 3 and all(is_strict_int(x) for x in t)):
                raise ValueError(f"Malformed triple {t!r} in source {sid}")
            parsed.append((t[0], t[1], t[2]))
        if parsed != sorted(set(parsed)):
            raise ValueError(f"Source {sid} triples are not strictly sorted & deduplicated")
        if (
            not is_strict_int(s.get("extracted_n_le_100_count"))
            or s.get("extracted_n_le_100_count") != spec["extracted_n_le_100_count"]
            or len(parsed) != spec["extracted_n_le_100_count"]
        ):
            raise ValueError(f"Source {sid} extracted_n_le_100_count mismatch")
        beat_cnt = sum(1 for n, k, d in parsed if d > ct_cells[(n, k)][0])
        if (
            not is_strict_int(s.get("beating_codetables_count"))
            or s.get("beating_codetables_count") != spec["beating_codetables_count"]
            or beat_cnt != spec["beating_codetables_count"]
        ):
            raise ValueError(f"Source {sid} beating_codetables_count mismatch")
        tsha = canonical_triples_sha256(parsed)
        if tsha != spec["triples_sha256"]:
            raise ValueError(f"Source {sid} triples_sha256 mismatch: {tsha} != {spec['triples_sha256']}")
        dfield = spec["digest_field"]
        if s.get(dfield) != spec["digest_value"]:
            raise ValueError(f"Source {sid} {dfield} mismatch: {s.get(dfield)!r} != {spec['digest_value']!r}")
        all_seeds.extend(parsed)
        if "claimed_transitive_count" in spec:
            ct_raw = s.get("claimed_transitive_triples")
            if not isinstance(ct_raw, list):
                raise ValueError(f"Source {sid} missing claimed_transitive_triples")
            ct_parsed: list[tuple[int, int, int]] = []
            for t in ct_raw:
                if not (isinstance(t, list) and len(t) == 3 and all(is_strict_int(x) for x in t)):
                    raise ValueError(f"Malformed claimed_transitive_triples entry {t!r} in source {sid}")
                ct_parsed.append((t[0], t[1], t[2]))
            if ct_parsed != sorted(set(ct_parsed)) or len(ct_parsed) != spec["claimed_transitive_count"]:
                raise ValueError(f"Source {sid} claimed_transitive_triples count/sort mismatch")
            if canonical_triples_sha256(ct_parsed) != spec["claimed_transitive_sha256"]:
                raise ValueError(f"Source {sid} claimed_transitive_triples SHA-256 mismatch")
            all_seeds.extend(ct_parsed)

    # Recompute exact standard and ultra-conservative exclusion closures and compare to pinned maps
    base_seeds = [(n, k, lo) for (n, k), (lo, _hi) in ct_cells.items()]
    std_map = propagate_closure_exact(base_seeds + all_seeds, n_max=100, include_classical_shorten=False, include_direct_sum=True)
    cons_map = propagate_closure_exact(base_seeds + all_seeds, n_max=100, include_classical_shorten=True, include_direct_sum=True)

    excl_std = {nk: d for nk, d in std_map.items() if d > ct_cells[nk][0]}
    excl_cons = {nk: d for nk, d in cons_map.items() if d > ct_cells[nk][0]}

    expected_std_obj = {
        f"{n},{k}": {
            "n": n,
            "k": k,
            "d_prior_art": d_pa,
            "codetables_d_lower": ct_cells[(n, k)][0],
            "codetables_d_upper": ct_cells[(n, k)][1],
        }
        for (n, k), d_pa in sorted(excl_std.items())
    }
    expected_cons_obj = {
        f"{n},{k}": {
            "n": n,
            "k": k,
            "d_prior_art": d_pa,
            "codetables_d_lower": ct_cells[(n, k)][0],
            "codetables_d_upper": ct_cells[(n, k)][1],
        }
        for (n, k), d_pa in sorted(excl_cons.items())
    }
    if (
        not strict_json_equal(prior.get("excluded_cells_standard"), expected_std_obj)
        or not is_strict_int(prior.get("excluded_cells_standard_count"))
        or prior.get("excluded_cells_standard_count") != len(excl_std)
    ):
        raise ValueError("Pinned standard exclusion map disagrees with recomputed fixpoint")
    if (
        not strict_json_equal(prior.get("excluded_cells_ultra_conservative"), expected_cons_obj)
        or not is_strict_int(prior.get("excluded_cells_ultra_conservative_count"))
        or prior.get("excluded_cells_ultra_conservative_count") != len(excl_cons)
    ):
        raise ValueError("Pinned ultra-conservative exclusion map disagrees with recomputed fixpoint")

    return ct_cells, excl_std, excl_cons


def compile_macwilliams_engine(build_dir: Path) -> Path:
    mac_bin = build_dir / "codetables_q3_phase2_macwilliams"
    subprocess.run(["gcc", *STRICT_CFLAGS, str(MACWILLIAMS_SRC), "-o", str(mac_bin)], check=True)
    return mac_bin


def compile_engines(build_dir: Path) -> tuple[Path, Path]:
    mac_bin = compile_macwilliams_engine(build_dir)
    direct_bin = build_dir / "codetables_q3_phase2_direct"
    subprocess.run(["gcc", *STRICT_CFLAGS, str(DIRECT_SRC), "-o", str(direct_bin)], check=True)
    return mac_bin, direct_bin


def write_f9_matrix_file(path: Path, h_mat: list[list[int]]) -> None:
    r = len(h_mat)
    n = len(h_mat[0])
    lines = [f"{r} {n}"] + [" ".join(str(v) for v in row) for row in h_mat]
    path.write_text("\n".join(lines) + "\n", encoding="ascii")


def write_gf3_matrix_file(path: Path, x_mat: list[list[int]], z_mat: list[list[int]]) -> None:
    s = len(x_mat)
    n = len(x_mat[0])
    lines = [f"{s} {n}"] + [
        " ".join(str(v) for v in x_mat[i] + z_mat[i]) for i in range(s)
    ]
    path.write_text("\n".join(lines) + "\n", encoding="ascii")


def run_engine_macwilliams(
    mac_bin: Path,
    mat_path: Path,
    *,
    mode_gf3: bool,
    threads: int,
) -> dict[str, Any]:
    cmd = ["nice", "-n", "15", str(mac_bin), "--threads", str(threads)]
    if mode_gf3:
        cmd.append("--gf3")
    cmd.append(str(mat_path))
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0 or "runtime error:" in res.stderr:
        raise RuntimeError(f"Engine 1 failed (rc={res.returncode}): {res.stderr}")
    return strict_json_loads(res.stdout)


def run_engine_direct(
    direct_bin: Path,
    mat_path: Path,
    *,
    mode_gf3: bool,
    max_w: int,
    find_witness: bool,
    threads: int,
) -> dict[str, Any]:
    cmd = ["nice", "-n", "15", str(direct_bin), "--max-w", str(max_w), "--threads", str(threads)]
    if mode_gf3:
        cmd.append("--gf3")
    if find_witness:
        cmd.append("--find-witness")
    cmd.append(str(mat_path))
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0 or "runtime error:" in res.stderr:
        raise RuntimeError(f"Engine 2 failed (rc={res.returncode}): {res.stderr}")
    return strict_json_loads(res.stdout)


def run_engine_pg5_complete(direct_bin: Path, mat_path: Path, *, threads: int) -> dict[str, Any]:
    cmd = ["nice", "-n", "15", str(direct_bin), "--pg5-complete", "--threads", str(threads), str(mat_path)]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0 or "runtime error:" in res.stderr:
        raise RuntimeError(f"Engine 2 --pg5-complete failed (rc={res.returncode}): {res.stderr}")
    return strict_json_loads(res.stdout)


def generator_sha256_f9(h_mat: list[list[int]]) -> str:
    payload = "\n".join("".join(str(v) for v in row) for row in h_mat).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def generator_sha256_gf3(x_mat: list[list[int]], z_mat: list[list[int]]) -> str:
    payload = "\n".join(
        "".join(str(v) for v in x_mat[i]) + "|" + "".join(str(v) for v in z_mat[i])
        for i in range(len(x_mat))
    ).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def build_records_document(
    f9: GF9,
    pin: dict[str, Any],
    ct_cells: dict[tuple[int, int], tuple[int, int]],
) -> dict[str, Any]:
    base_x, base_z = extract_baseline_gf3_from_pin(pin)
    verify_gf3_symplectic_and_rank(base_x, base_z)

    cols_f1 = build_family1_base_cols(f9)
    cols_f2 = build_family2_base_cols(f9)
    cols_f3 = build_family3_base_cols(f9)

    records: list[dict[str, Any]] = []

    # Family 1: r=6, s=12, d=5, n=69..74 (exact-optimal [4,5] -> 5)
    for n in range(69, 75):
        k = n - 12
        d = 5
        w_str = FAMILY1_WEIGHTS[n]
        h_f9 = apply_hermitian_weight_lift(f9, cols_f1[:n], w_str)
        verify_hermitian_hso_and_rank(f9, h_f9)
        lo, hi = ct_cells[(n, k)]
        records.append(
            {
                "id": f"rec_{n}_{k}_{d}",
                "family": "family1_n73_punctured_pg5_extension",
                "mode": "f9",
                "n": n,
                "k": k,
                "d": d,
                "r": 6,
                "s3": 12,
                "q": 3,
                "codetables_d_lower": lo,
                "codetables_d_upper": hi,
                "exact_optimal": d == hi,
                "pg5_complete": n == 74,
                "hermitian_weight_vector_gf3": w_str,
                "H_gf9": h_f9,
                "generator_sha256": generator_sha256_f9(h_f9),
                "construction": (
                    f"GF(9)-linear Hermitian weight lift of punctured [73, 66, 6]_9 -> [72, 66, 5]_9 "
                    f"+ {max(0, n - 72)} PG(5, 9) exterior point(s) (prefix n={n}, r=6, d_dual=5)"
                ),
            }
        )

    # Family 2: r=8, s=16, d=6, n=81..83 (exact-optimal [5,6] -> 6)
    for n in (81, 82, 83):
        k = n - 16
        d = 6
        w_str = FAMILY2_WEIGHTS[n]
        h_f9 = apply_hermitian_weight_lift(f9, cols_f2[:n], w_str)
        verify_hermitian_hso_and_rank(f9, h_f9)
        lo, hi = ct_cells[(n, k)]
        records.append(
            {
                "id": f"rec_{n}_{k}_{d}",
                "family": "family2_n80_cyclotomic_pg1_extension",
                "mode": "f9",
                "n": n,
                "k": k,
                "d": d,
                "r": 8,
                "s3": 16,
                "q": 3,
                "codetables_d_lower": lo,
                "codetables_d_upper": hi,
                "exact_optimal": d == hi,
                "pg5_complete": False,
                "hermitian_weight_vector_gf3": w_str,
                "H_gf9": h_f9,
                "generator_sha256": generator_sha256_f9(h_f9),
                "construction": (
                    f"GF(9)-linear Hermitian weight lift of N=80 {{0, 10, 1, 3, 4}} + e_0 "
                    f"+ {n - 81} PG(1, 9) exterior point(s) (n={n}, r=8, d_dual=6, Gram rank 40)"
                ),
            }
        )

    # Family 3: r=7, s=14, d=5, n=93..100 ([4,6] -> 5)
    for n in range(93, 101):
        k = n - 14
        d = 5
        w_str = FAMILY3_WEIGHTS[n]
        h_f9 = apply_hermitian_weight_lift(f9, cols_f3[:n], w_str)
        verify_hermitian_hso_and_rank(f9, h_f9)
        lo, hi = ct_cells[(n, k)]
        records.append(
            {
                "id": f"rec_{n}_{k}_{d}",
                "family": "family3_n91_zero_tail_pg3_lengthening",
                "mode": "f9",
                "n": n,
                "k": k,
                "d": d,
                "r": 7,
                "s3": 14,
                "q": 3,
                "codetables_d_lower": lo,
                "codetables_d_upper": hi,
                "exact_optimal": d == hi,
                "pg5_complete": False,
                "hermitian_weight_vector_gf3": w_str,
                "H_gf9": h_f9,
                "generator_sha256": generator_sha256_f9(h_f9),
                "construction": (
                    f"GF(9)-linear Hermitian weight lift of N=91 {{0, 1, 8}} + {n - 91} zero-tail "
                    f"PG(3, 9) exterior points (n={n}, r=7, d_dual=5, Gram rank 37)"
                ),
            }
        )

    b_lo, b_hi = ct_cells[(28, 8)]
    baseline = {
        "id": "baseline_28_8_7",
        "mode": "gf3",
        "n": 28,
        "k": 8,
        "d": 7,
        "s3": 20,
        "q": 3,
        "codetables_d_lower": b_lo,
        "codetables_d_upper": b_hi,
        "H_gf3": {"X": base_x, "Z": base_z},
        "generator_sha256": generator_sha256_gf3(base_x, base_z),
        "construction": pin["baseline"]["source_construction"],
    }

    return {
        "schema_version": 1,
        "q": 3,
        "field": "GF(9)",
        "gf9_encoding": "GF(9) = GF(3)[i]/(i^2 + 1), element u = a + 3*b (a, b in {0, 1, 2}), conj(u) = a + 3*((3 - b) % 3)",
        "norm_lift_table": {"1": 1, "2": 4},
        "codetables_last_change": pin["table_last_change"],
        "codetables_table_html_sha256": pin["table_html_sha256"],
        "baseline": baseline,
        "record_count": len(records),
        "exact_optimal_count": sum(1 for rec in records if rec["exact_optimal"]),
        "records": records,
    }


def validate_records_document(
    f9: GF9,
    rec_doc: dict[str, Any],
    pin: dict[str, Any],
    ct_cells: dict[tuple[int, int], tuple[int, int]],
) -> None:
    expected = build_records_document(f9, pin, ct_cells)
    if not strict_json_equal(rec_doc, expected):
        raise ValueError("Committed records.json does not match deterministic algebraic reconstruction")


def certify_all(
    *,
    pin_path: Path,
    prior_path: Path,
    phase1_certs_path: Path,
    records_path: Path,
    certs_path: Path,
    threads: int,
    check_mode: bool,
    root: Path = REPO_ROOT,
) -> dict[str, Any]:
    f9 = GF9()
    pin = strict_json_load(pin_path, root=root)
    prior = strict_json_load(prior_path, root=root)
    ct_cells, excl_std, excl_cons = validate_pins_and_recompute_prior_art(
        pin, prior, phase1_certs_path, root=root
    )

    if check_mode:
        rec_doc = strict_json_load(records_path, root=root)
        validate_records_document(f9, rec_doc, pin, ct_cells)
    else:
        rec_doc = build_records_document(f9, pin, ct_cells)
        records_path.parent.mkdir(parents=True, exist_ok=True)
        with records_path.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(rec_doc, indent=2, sort_keys=True) + "\n")

    records_nkd = [(int(r["n"]), int(r["k"]), int(r["d"])) for r in rec_doc["records"]]
    verify_mutual_independence(records_nkd, ct_cells)

    # Verify zero collisions against prior art (direct, standard, ultra-conservative)
    for rec in rec_doc["records"]:
        nk = (int(rec["n"]), int(rec["k"]))
        d = int(rec["d"])
        lo, hi = ct_cells[nk]
        if d <= lo or d > hi:
            raise ValueError(f"Record {rec['id']} distance d={d} invalid vs [{lo}, {hi}]")
        if nk in excl_std:
            raise ValueError(f"Record {rec['id']} collides with standard prior-art exclusion {excl_std[nk]}")
        if nk in excl_cons:
            raise ValueError(f"Record {rec['id']} collides with ultra-conservative prior-art exclusion {excl_cons[nk]}")

    tmp_base = Path(os.environ.get("TMPDIR", "/var/tmp"))
    with tempfile.TemporaryDirectory(prefix="qc_q3_p2_cert_", dir=str(tmp_base)) as td:
        build_dir = Path(td)
        mac_bin, direct_bin = compile_engines(build_dir)

        cert_entries: list[dict[str, Any]] = []

        # 1) Certify live verbatim baseline [[28, 8, 7]]_3 in GF(3) mode
        base = rec_doc["baseline"]
        bx, bz = base["H_gf3"]["X"], base["H_gf3"]["Z"]
        b_rank_gf3, _ = verify_gf3_symplectic_and_rank(bx, bz)
        b_mat_path = build_dir / "baseline_28_8_7.txt"
        write_gf3_matrix_file(b_mat_path, bx, bz)
        b_e1 = run_engine_macwilliams(mac_bin, b_mat_path, mode_gf3=True, threads=threads)
        b_e2 = run_engine_direct(
            direct_bin, b_mat_path, mode_gf3=True, max_w=6, find_witness=True, threads=threads
        )
        b_A = b_e1["A"]
        b_total = 3**20
        b_B_full = macwilliams_q9_full(b_A, 28, b_total)
        b_B = b_B_full[:8]
        if b_B != macwilliams_q9_prefix(b_A, 28, 7, b_total):
            raise ValueError("Baseline full MacWilliams prefix mismatch")
        b_diff = [b_B[w] - b_A[w] for w in range(1, 7)]
        if b_diff != b_e2["nontrivial_counts"] or any(x != 0 for x in b_diff):
            raise ValueError(f"Baseline Engine 1/Engine 2 mismatch below d=7: {b_diff} vs {b_e2['nontrivial_counts']}")
        b_num_d = b_B[7] - b_A[7]
        if b_num_d <= 0 or b_e2["witness"] is None:
            raise ValueError("Baseline missing weight-7 logical witness")
        verify_witness_gf3_python(bx, bz, b_e2["witness"]["vec"], 7)
        b_min_stab = int(b_e1["min_stab_weight"])
        cert_entries.append(
            {
                "id": base["id"],
                "role": "baseline",
                "mode": "gf3",
                "n": 28,
                "k": 8,
                "d": 7,
                "s3": 20,
                "rank_gf3": b_rank_gf3,
                "total_stabilizers": b_total,
                "codetables_d_lower": base["codetables_d_lower"],
                "codetables_d_upper": base["codetables_d_upper"],
                "pure": b_min_stab > 7,
                "min_stab_weight": b_min_stab,
                "sum_A": b_e1["sum_A"],
                "A_full": b_A,
                "B_prefix": b_B,
                "A_prefix": b_A[:8],
                "nontrivial_logicals_at_d": b_num_d,
                "direct_nontrivial_below_d": b_e2["nontrivial_counts"],
                "witness_weight": 7,
                "witness_vec": b_e2["witness"]["vec"],
                "generator_sha256": base["generator_sha256"],
            }
        )

        # 2) Certify all 17 Phase 2 GF(9)-linear Hermitian records
        for rec in rec_doc["records"]:
            n, k, d, r = int(rec["n"]), int(rec["k"]), int(rec["d"]), int(rec["r"])
            h_f9 = rec["H_gf9"]
            rank_gf9, _ = verify_hermitian_hso_and_rank(f9, h_f9)
            gram_rank = compute_hermitian_gram_rank(f9, h_f9)
            # Also independently verify GF(3) symplectic embedding of every GF(9) record!
            hx, hz = f9_to_gf3_symplectic(h_f9)
            rank_gf3, _ = verify_gf3_symplectic_and_rank(hx, hz)

            mat_path = build_dir / f"{rec['id']}.txt"
            write_f9_matrix_file(mat_path, h_f9)

            e1 = run_engine_macwilliams(mac_bin, mat_path, mode_gf3=False, threads=threads)
            e2 = run_engine_direct(
                direct_bin, mat_path, mode_gf3=False, max_w=d - 1, find_witness=True, threads=threads
            )
            a_dist = e1["A"]
            total_stab = 9**r
            b_full = macwilliams_q9_full(a_dist, n, total_stab)
            b_pref = b_full[: d + 1]
            if b_pref != macwilliams_q9_prefix(a_dist, n, d, total_stab):
                raise ValueError(f"{rec['id']}: full MacWilliams prefix mismatch")
            diff_below = [b_pref[w] - a_dist[w] for w in range(1, d)]
            if diff_below != e2["nontrivial_counts"] or any(x != 0 for x in diff_below):
                raise ValueError(
                    f"{rec['id']}: Engine 1/Engine 2 mismatch below d={d}: "
                    f"{diff_below} vs {e2['nontrivial_counts']}"
                )
            num_at_d = b_pref[d] - a_dist[d]
            if num_at_d <= 0 or e2["witness"] is None:
                raise ValueError(f"{rec['id']}: missing exact weight-{d} logical witness")
            verify_witness_f9_python(f9, h_f9, e2["witness"]["vec"], d)
            # Also verify witness via GF(3) symplectic embedding!
            verify_witness_gf3_python(hx, hz, e2["witness"]["vec"], d)

            min_stab_wt = int(e1["min_stab_weight"])
            if min_stab_wt <= d:
                raise ValueError(f"{rec['id']}: expected strictly pure code (min_stab_wt={min_stab_wt} <= d={d})")

            cert_entries.append(
                {
                    "id": rec["id"],
                    "role": "record",
                    "family": rec["family"],
                    "mode": "f9",
                    "n": n,
                    "k": k,
                    "d": d,
                    "r": r,
                    "s3": 2 * r,
                    "rank_gf9": rank_gf9,
                    "rank_gf3": rank_gf3,
                    "hermitian_gram_rank": gram_rank,
                    "total_stabilizers": total_stab,
                    "codetables_d_lower": rec["codetables_d_lower"],
                    "codetables_d_upper": rec["codetables_d_upper"],
                    "exact_optimal": rec["exact_optimal"],
                    "pg5_complete": rec["pg5_complete"],
                    "pure": min_stab_wt > d,
                    "min_stab_weight": min_stab_wt,
                    "sum_A": e1["sum_A"],
                    "A_full": a_dist,
                    "B_prefix": b_pref,
                    "A_prefix": a_dist[: d + 1],
                    "nontrivial_logicals_at_d": num_at_d,
                    "direct_nontrivial_below_d": e2["nontrivial_counts"],
                    "witness_weight": d,
                    "witness_vec": e2["witness"]["vec"],
                    "generator_sha256": rec["generator_sha256"],
                }
            )

        # 3) Live PG(5, 9) projective completeness certification for rec_74_62_5 and parent [72, 66, 5]_9
        rec74 = next(r for r in rec_doc["records"] if r["id"] == "rec_74_62_5")
        mat74_path = build_dir / "pg5_rec74.txt"
        write_f9_matrix_file(mat74_path, rec74["H_gf9"])
        pg74 = run_engine_pg5_complete(direct_bin, mat74_path, threads=threads)

        rec72 = next(r for r in rec_doc["records"] if r["id"] == "rec_72_60_5")
        mat72_path = build_dir / "pg5_rec72.txt"
        write_f9_matrix_file(mat72_path, rec72["H_gf9"])
        pg72 = run_engine_pg5_complete(direct_bin, mat72_path, threads=threads)

        pg_results = {
            "rec_74_62_5": {
                "n": pg74["n"],
                "r": pg74["r"],
                "pg_cardinality": pg74["pg_cardinality"],
                "covered_points": pg74["covered_points"],
                "uncovered_points": pg74["uncovered_points"],
                "is_complete": pg74["is_complete"],
                "uncovered_all_collinear": pg74["uncovered_all_collinear"],
            },
            "parent_72_66_5_punctured_n73": {
                "n": pg72["n"],
                "r": pg72["r"],
                "pg_cardinality": pg72["pg_cardinality"],
                "covered_points": pg72["covered_points"],
                "uncovered_points": pg72["uncovered_points"],
                "is_complete": pg72["is_complete"],
                "uncovered_all_collinear": pg72["uncovered_all_collinear"],
            },
        }
        if pg_results != EXPECTED_PG5_COMPLETENESS:
            raise ValueError(f"PG(5, 9) completeness results mismatch: {pg_results} != {EXPECTED_PG5_COMPLETENESS}")

    cert_doc: dict[str, Any] = {
        "schema_version": 1,
        "q": 3,
        "field": "GF(9)",
        "codetables_last_change": pin["table_last_change"],
        "codetables_pin_sha256": sha256_file_strict(pin_path, root=root),
        "prior_art_pin_sha256": sha256_file_strict(prior_path, root=root),
        "phase1_certificates_sha256": sha256_file_strict(phase1_certs_path, root=root),
        "records_sha256": sha256_file_strict(records_path, root=root),
        "macwilliams_c_sha256": sha256_file_strict(MACWILLIAMS_SRC, root=root),
        "direct_c_sha256": sha256_file_strict(DIRECT_SRC, root=root),
        "prior_art_source_count": len(EXPECTED_PRIOR_ART_SOURCE_SPECS),
        "excluded_cells_standard_count": len(excl_std),
        "excluded_cells_ultra_conservative_count": len(excl_cons),
        "direct_prior_art_collisions": 0,
        "standard_propagation_collisions": 0,
        "ultra_conservative_propagation_collisions": 0,
        "mutually_independent": True,
        "record_count": len(rec_doc["records"]),
        "exact_optimal_count": rec_doc["exact_optimal_count"],
        "pg5_completeness": pg_results,
        "tamper_controls": {
            "phase1_certificates_sha256_verified": True,
            "all_sources_triples_sha256_verified": True,
            "candidate_cell_pages_verified": True,
            "full_macwilliams_degree_n_verified": True,
            "pg5_completeness_verified": True,
            "mutually_independent": True,
            "zero_prior_art_collisions": True,
        },
        "certificates": cert_entries,
    }

    if check_mode:
        committed = strict_json_load(certs_path, root=root)
        if not strict_json_equal(committed, cert_doc):
            raise ValueError("Committed certificates.json does not match live dual-engine verification!")
    else:
        certs_path.parent.mkdir(parents=True, exist_ok=True)
        with certs_path.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(cert_doc, indent=2, sort_keys=True) + "\n")

    return cert_doc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pin", type=Path, default=PIN_DEFAULT)
    parser.add_argument("--prior-art", type=Path, default=PRIOR_ART_DEFAULT)
    parser.add_argument("--phase1-certs", type=Path, default=PHASE1_CERTS_DEFAULT)
    parser.add_argument("--records", type=Path, default=RECORDS_DEFAULT)
    parser.add_argument("--certs", type=Path, default=CERTS_DEFAULT)
    parser.add_argument("--threads", type=int, default=3)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)

    if args.threads < 1 or args.threads > 4:
        raise ValueError("--threads must be in 1..4")

    cert_doc = certify_all(
        pin_path=args.pin,
        prior_path=args.prior_art,
        phase1_certs_path=args.phase1_certs,
        records_path=args.records,
        certs_path=args.certs,
        threads=args.threads,
        check_mode=args.check,
    )
    mode_lbl = "CHECK OK" if args.check else "CERTIFIED"
    print(
        f"[{mode_lbl}] q=3 Phase 2: {cert_doc['record_count']} records "
        f"({cert_doc['exact_optimal_count']} exact-optimal), 1 verbatim baseline, "
        f"0/0/0 collisions, PG(5,9) complete at n=74 "
        f"(uncovered={cert_doc['pg5_completeness']['rec_74_62_5']['uncovered_points']})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
