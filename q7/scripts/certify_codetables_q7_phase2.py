#!/usr/bin/env python3
"""Dual-engine exact certifier for septenary (q = 7, GF(49)) codetables.de Phase 2 records.

Certifies 16 mutually independent, exact-optimal, pure GF(49)-linear Hermitian stabilizer
closures for n = 55..69:
  - 10 r = 6 exact-optimal closures [[55, 43, 6]]_7 .. [[64, 52, 6]]_7 ([5, 6] -> 6)
    from the maximal supersingular elliptic curve E: y^2 = x^3 + x over GF(49) (#E = 64).
  - 6 r = 5 exact-optimal closures [[64, 54, 5]]_7 .. [[69, 59, 5]]_7 ([4, 5] -> 5)
    from E_5 and exterior-point surgery in PG(4, 49), extending 5 lengths beyond the n = 64
    Hasse-Weil elliptic ceiling (with live PG(4, 49) completeness certificates).
Plus the verbatim live codetables.de baseline [[10, 2, 5]]_7 over GF(7).

Security & audit invariants:
  - Zero ast.Assert in runtime code (all checks use fail-closed require()).
  - Zero floating-point literals, parsing, or JSON outputs (integer elapsed_us only).
  - Strict LF-only reads (rejecting CR, CRLF, NUL) and leading-symlink rejection.
  - Exact bound provenance linking main table, individual QECC.php cell pages, and records.
  - Exact algebraic reconstruction binding of construction_meta -> H_gf49 -> construction_label.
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
DATA_DIR = REPO_ROOT / "data" / "codetables_q7_phase2"
PIN_PATH = DATA_DIR / "codetables_q7_phase2_pin.json"
PRIOR_PATH = DATA_DIR / "prior_art_pin.json"
RECORDS_PATH = DATA_DIR / "records.json"
CERTS_PATH = DATA_DIR / "certificates.json"
PHASE1_CERTS_PATH = REPO_ROOT / "data" / "codetables_q7" / "certificates.json"

MAC_SRC = REPO_ROOT / "scripts" / "codetables_q7_phase2_macwilliams.c"
DIRECT_SRC = REPO_ROOT / "scripts" / "codetables_q7_phase2_direct.c"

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

EXPECTED_TABLE_URL = "https://www.codetables.de/QECC/Tables_color.php?q=49&n0=1&n1=100&k0=0&k1=100"
EXPECTED_TABLE_HTML_SHA256 = "2c3e755218e25dd9a98b4c9fc7a2e91f1df45bba25e5d0037eb6dbad0a26ca89"
EXPECTED_TABLE_LAST_CHANGE = "23.05.2024"
EXPECTED_BASELINE_URL = "https://www.codetables.de/QECC/QECC.php?q=49&n=10&k=2"
EXPECTED_BASELINE_HTML_SHA256 = "170c9c23e70255b39269c46bce403d6ecc1f14fd406955cf49afe59413ed1cd6"
EXPECTED_BASELINE_LAST_MODIFIED = "2014-10-23"
EXPECTED_BASELINE_CELL_FOOTER = "10.06.2024"
EXPECTED_BASELINE_BOUNDS: tuple[int, int] = (5, 5)
EXPECTED_CUTOFF_DATE = "2026-12-08"
EXPECTED_BASELINE_COUNT = 1
EXPECTED_PRIMARY_COUNT = 16
PG4_PROJECTIVE_POINTS = (49**5 - 1) // 48  # 5_884_901

EXPECTED_PRIMARY_TARGETS: dict[tuple[int, int], dict[str, Any]] = {
    (55, 43): {
        "id": "rec_55_43_6",
        "r": 6,
        "d": 6,
        "d_lower": 5,
        "d_upper": 6,
        "html_sha256": "bbe4efd021918ab672211f25f81a0a17449956dcbb81e9fe98d0ee8664420e9d",
        "last_modified": "2024-04-17",
        "cell_footer_last_change": "10.06.2024",
    },
    (56, 44): {
        "id": "rec_56_44_6",
        "r": 6,
        "d": 6,
        "d_lower": 5,
        "d_upper": 6,
        "html_sha256": "cb42a97ad29b55548dbbd6a394019c9386df807cd1420fa2fd6669161da0d882",
        "last_modified": "2024-04-17",
        "cell_footer_last_change": "10.06.2024",
    },
    (57, 45): {
        "id": "rec_57_45_6",
        "r": 6,
        "d": 6,
        "d_lower": 5,
        "d_upper": 6,
        "html_sha256": "c057f234cae8d5b2471f8491cb4097215d5b15a6316866b2402b75e718490f83",
        "last_modified": "2024-04-15",
        "cell_footer_last_change": "10.06.2024",
    },
    (58, 46): {
        "id": "rec_58_46_6",
        "r": 6,
        "d": 6,
        "d_lower": 5,
        "d_upper": 6,
        "html_sha256": "3b620bbbeed1440b41443bc7208ea43399a585f03a448048df79a6383cd89523",
        "last_modified": "2024-04-15",
        "cell_footer_last_change": "10.06.2024",
    },
    (59, 47): {
        "id": "rec_59_47_6",
        "r": 6,
        "d": 6,
        "d_lower": 5,
        "d_upper": 6,
        "html_sha256": "a895ee6a3ef370811fb25f1a7e6738e569d0202ce55ee0a39f1387459b2e143d",
        "last_modified": "2024-04-15",
        "cell_footer_last_change": "10.06.2024",
    },
    (60, 48): {
        "id": "rec_60_48_6",
        "r": 6,
        "d": 6,
        "d_lower": 5,
        "d_upper": 6,
        "html_sha256": "f9a43ed4e740b3eb1c7ceac139303128373a34e7db0a65adccbbc4305d64a9b0",
        "last_modified": "2024-04-17",
        "cell_footer_last_change": "10.06.2024",
    },
    (61, 49): {
        "id": "rec_61_49_6",
        "r": 6,
        "d": 6,
        "d_lower": 5,
        "d_upper": 6,
        "html_sha256": "e31f88c8ba571d32116970919297f829f1300c416957eefeda222337debd4b39",
        "last_modified": "2024-04-17",
        "cell_footer_last_change": "10.06.2024",
    },
    (62, 50): {
        "id": "rec_62_50_6",
        "r": 6,
        "d": 6,
        "d_lower": 5,
        "d_upper": 6,
        "html_sha256": "e03a262cbc6ba5db0deefd83403592d0c2c8af2589096dad5b27f8f32654ea81",
        "last_modified": "2024-04-17",
        "cell_footer_last_change": "10.06.2024",
    },
    (63, 51): {
        "id": "rec_63_51_6",
        "r": 6,
        "d": 6,
        "d_lower": 5,
        "d_upper": 6,
        "html_sha256": "8f23062e4c846cb8365694c5c9615c72dc94d15bd5d911211db3e03f474244ed",
        "last_modified": "2024-04-17",
        "cell_footer_last_change": "10.06.2024",
    },
    (64, 52): {
        "id": "rec_64_52_6",
        "r": 6,
        "d": 6,
        "d_lower": 5,
        "d_upper": 6,
        "html_sha256": "a07d8499a56d79a9ba27d08a0f271d08817fbf87f1edc1f15dba4da73e1a8f80",
        "last_modified": "2024-04-17",
        "cell_footer_last_change": "10.06.2024",
    },
    (64, 54): {
        "id": "rec_64_54_5",
        "r": 5,
        "d": 5,
        "d_lower": 4,
        "d_upper": 5,
        "html_sha256": "02f860b8d9aaf11f9805d8f2b9a9c9cfdf0ba38065ff58de841317a676d77e65",
        "last_modified": "2024-04-17",
        "cell_footer_last_change": "10.06.2024",
    },
    (65, 55): {
        "id": "rec_65_55_5",
        "r": 5,
        "d": 5,
        "d_lower": 4,
        "d_upper": 5,
        "html_sha256": "2f5204c32bd917452b79f811a2c6d47050e89571964da3b1f0add94dffa83d03",
        "last_modified": "2024-04-17",
        "cell_footer_last_change": "10.06.2024",
    },
    (66, 56): {
        "id": "rec_66_56_5",
        "r": 5,
        "d": 5,
        "d_lower": 4,
        "d_upper": 5,
        "html_sha256": "491fef838c4ebc7a475b30f48ccdd026a4ec4ad0cb23182595fcc92cfc0d9b29",
        "last_modified": "2024-04-17",
        "cell_footer_last_change": "10.06.2024",
    },
    (67, 57): {
        "id": "rec_67_57_5",
        "r": 5,
        "d": 5,
        "d_lower": 4,
        "d_upper": 5,
        "html_sha256": "b8118eef26ab65e1afbfca21c3a041c635ba5650afe665ca5d35f75888685612",
        "last_modified": "2024-04-17",
        "cell_footer_last_change": "10.06.2024",
    },
    (68, 58): {
        "id": "rec_68_58_5",
        "r": 5,
        "d": 5,
        "d_lower": 4,
        "d_upper": 5,
        "html_sha256": "4b8eab531eb6886010ee8a163978353765039b79164c075816b255922795370e",
        "last_modified": "2024-04-17",
        "cell_footer_last_change": "10.06.2024",
    },
    (69, 59): {
        "id": "rec_69_59_5",
        "r": 5,
        "d": 5,
        "d_lower": 4,
        "d_upper": 5,
        "html_sha256": "872586547592bd2b574e41942fbb0ddfb51da6b41550e86bb7b402a1640a54f3",
        "last_modified": "2024-04-17",
        "cell_footer_last_change": "10.06.2024",
    },
}

REQUIRED_PHASE1_SOURCE_ID = "qc_lab_codetables_q7_phase1"
EXPECTED_PHASE1_CERTS_SHA256 = "d2e96b4ad6ef62b8eb23c1a156e498fe83f44ee430cb6aef4ad3c469cf52903e"
EXPECTED_HASHIMOTO_COMMIT = "bb3d3e13307e"
EXPECTED_HASHIMOTO_IMPACT_SHA256 = "22270d6ba3e2446f1ee3ced051308a2cc9a064a690b3708fe79c2633a1dbae35"
EXPECTED_MIZOPL_COMMIT = "5bf14dbcee07"
EXPECTED_MIZOPL_REPORT_SHA256 = "5a90df15d5349d5d5d3fd1b313482b398a45e15fdeaf3311f1cf6d37af308f45"
EXPECTED_PRIOR_ART_SOURCE_SPECS: dict[str, dict[str, Any]] = {
    "hashimoto_qecc_codetables_2026": {
        "extracted_n_le_100_count": 461,
        "beating_codetables_count": 461,
        "triples_sha256": "0f3d181de5825749b5f4aed3d6acdbc34bb3b31d5e628d3b78ddb2060f09d9f0",
        "upstream_key": "impact_report_sha256",
        "upstream_sha256": EXPECTED_HASHIMOTO_IMPACT_SHA256,
    },
    "mizopl_clss_quantum_ame_mds": {
        "extracted_n_le_100_count": 3,
        "beating_codetables_count": 0,
        "triples_sha256": "bbcd3855331b28dacbea2afb2da1544182b4c063c85cd9a689c52d4a0c2340cc",
        "upstream_key": "verification_report_sha256",
        "upstream_sha256": EXPECTED_MIZOPL_REPORT_SHA256,
    },
    "quantavane_quantum_codes_2026": {
        "extracted_n_le_100_count": 1,
        "beating_codetables_count": 1,
        "triples_sha256": "4092eedec088a5ead37e5d4126b25e21389fcf707193208751d38bef08d7ee40",
        "upstream_key": "html_sha256",
        "upstream_sha256": "1cdd9a561b557c090c27df21e5d5359db840c72192b8a18a4584ce3d56954a46",
    },
    "arxiv_2405_15057v2": {
        "extracted_n_le_100_count": 29,
        "beating_codetables_count": 0,
        "triples_sha256": "c9e9e12c24b866d538c96e35ceec812117e5aee2ad5d24d3a73cb2c5254e1486",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "a2440762f2c03a7089bd2ad36fcc151ebc4fb634312f8f20dfb637222f7a87d7",
    },
    "arxiv_2412_13613v3": {
        "extracted_n_le_100_count": 68,
        "beating_codetables_count": 68,
        "triples_sha256": "f1686232ea96b4cf43d8ff8f939150e184f4dd280372faa539655d0c06bdab00",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "b0ab9646d4db8df4db7235d9a9294e12c7c61f5df190b8cbc4646a756c5e2d02",
    },
    "arxiv_2501_17010v1": {
        "extracted_n_le_100_count": 4,
        "beating_codetables_count": 0,
        "triples_sha256": "f7004753f4da71fc315cd915cce12dee613d3b4b2d398751c022c4dac0711ae1",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "6dac010d834a53e4c827ec714aa1f16c8824b729e7a8b249bcb0941d72ad3750",
    },
    "arxiv_2512_16482v1": {
        "extracted_n_le_100_count": 40,
        "beating_codetables_count": 0,
        "triples_sha256": "a6b57a06d0882f9579b7d4098aa42dcb8d5ab65aa2cdb16f228a1c8886a54b90",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "2d3ce14d54c62b1855d876678dd8910167ec9b859f07528626a511eb49204d80",
    },
    "arxiv_2606_14253v1": {
        "extracted_n_le_100_count": 200,
        "beating_codetables_count": 96,
        "triples_sha256": "05a9fc478b598469bf7f43ba273e1e859bfe5140101cfedc528499d3b2f06ab4",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "073b2b531bbedb5c08ac9d9b64db282178193007c4357325b2cd2a0453f63780",
    },
    "arxiv_2606_22069v1": {
        "extracted_n_le_100_count": 2,
        "beating_codetables_count": 0,
        "triples_sha256": "e46fa31ceb990115074626bab084656d44ad5df0f57b1750301013508b947ce6",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "f0b6dac67598760a35f04f011bc4f93590dec5cf88077d402a8fd8b5f05d5a21",
    },
    "arxiv_2608_21852v1": {
        "extracted_n_le_100_count": 20,
        "beating_codetables_count": 0,
        "triples_sha256": "42edcdd7e149672f506886d35d6f8bc5815e93fe109a4823abc5ae175e8eed0c",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "80e8fbddfc500db72ce3d2954d1b10ab367b18188d232a4f2063ea62f8aefe9a",
    },
    "arxiv_2609_22503v1": {
        "extracted_n_le_100_count": 2,
        "beating_codetables_count": 0,
        "triples_sha256": "aab1959e8af5b656b6ed8d2fecf0ce478989a147ac52ebb1a96aa91b5b8dc166",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "a73044829e44cba2853e601469b499714c97ca529904adee5e6bcee94faaefcf",
    },
    "arxiv_2610_02392v1": {
        "extracted_n_le_100_count": 1,
        "beating_codetables_count": 0,
        "triples_sha256": "814027c1dcfd6d35f6e667a121762a3d1542e0667ab79b601fd9615fd49ad999",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "609848620866a8dd2e12d93ab2ae6394ff3b656e64afef7b2112dd43abb35106",
    },
    REQUIRED_PHASE1_SOURCE_ID: {
        "extracted_n_le_100_count": 8,
        "beating_codetables_count": 8,
        "triples_sha256": "8af81f5380e37b4017ede6e26d613b84db50def484d2f2a40cdafb7dd2c26786",
        "upstream_key": "certificates_sha256",
        "upstream_sha256": EXPECTED_PHASE1_CERTS_SHA256,
    },
}
EXPECTED_SOURCE_IDS: frozenset[str] = frozenset(EXPECTED_PRIOR_ART_SOURCE_SPECS.keys())
REQUIRED_PHASE1_TRIPLES: frozenset[tuple[int, int, int]] = frozenset(
    {
        (13, 3, 6),
        (15, 5, 6),
        (17, 7, 6),
        (23, 9, 7),
        (26, 14, 7),
        (27, 14, 7),
        (27, 15, 7),
        (29, 17, 7),
    }
)

EXTERIOR_POINTS_BY_N: dict[int, list[list[int]]] = {
    64: [],
    65: [[0, 0, 1, 0, 0], [2, 14, 0, 2, 1]],
    66: [[0, 0, 1, 0, 0], [2, 14, 0, 2, 1], [44, 0, 0, 12, 1]],
    67: [[0, 0, 1, 0, 0], [2, 14, 0, 2, 1], [44, 0, 0, 12, 1], [26, 17, 0, 26, 1]],
    68: [
        [0, 0, 1, 0, 0],
        [2, 14, 0, 2, 1],
        [44, 0, 0, 12, 1],
        [26, 17, 0, 26, 1],
        [42, 2, 6, 2, 1],
        [47, 35, 1, 14, 1],
    ],
    69: [
        [0, 0, 1, 0, 0],
        [2, 14, 0, 2, 1],
        [44, 0, 0, 12, 1],
        [42, 2, 6, 2, 1],
        [47, 35, 1, 14, 1],
        [17, 5, 6, 5, 1],
        [6, 14, 1, 35, 1],
    ],
}

EXPECTED_PG4_MISSING_BY_N: dict[int, int] = {
    64: 0,
    65: 13,
    66: 2,
    67: 0,
    68: 0,
    69: 0,
}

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
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_q7_p2_", dir=str(path.parent))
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
    return f"https://www.codetables.de/QECC/QECC.php?q=49&n={n}&k={k}"


# ---------------------------------------------------------------------------
# Exact GF(49) = GF(7)[i]/(i^2 + 1) and GF(7) arithmetic
# ---------------------------------------------------------------------------


class GF49:
    """Exact GF(49) = GF(7)[i]/(i^2 + 1), element u = a + 7*b (a, b in 0..6)."""

    F7_INV: tuple[int, ...] = (0, 1, 4, 5, 2, 3, 6)

    def __init__(self) -> None:
        self.add_tbl = [
            [((u % 7 + v % 7) % 7) + 7 * ((u // 7 + v // 7) % 7) for v in range(49)]
            for u in range(49)
        ]
        self.sub_tbl = [
            [((u % 7 - v % 7) % 7) + 7 * ((u // 7 - v // 7) % 7) for v in range(49)]
            for u in range(49)
        ]
        self.mul_tbl = [
            [
                (((u % 7) * (v % 7) - (u // 7) * (v // 7)) % 7)
                + 7 * (((u % 7) * (v // 7) + (u // 7) * (v % 7)) % 7)
                for v in range(49)
            ]
            for u in range(49)
        ]
        self.inv_tbl = [0] + [next(v for v in range(1, 49) if self.mul_tbl[u][v] == 1) for u in range(1, 49)]
        self.conj_tbl = [(u % 7) + 7 * ((7 - (u // 7)) % 7) for u in range(49)]
        self.neg_tbl = [((7 - (u % 7)) % 7) + 7 * ((7 - (u // 7)) % 7) for u in range(49)]

        # Canonical minimal-integer norm 8th-root table: N(v) = v * conj(v) = v^8 in GF(7)^*
        self.eighth_root_of_gf7: dict[int, int] = {}
        for v in range(1, 49):
            nv = self.mul_tbl[v][self.conj_tbl[v]]
            require(1 <= nv <= 6, f"Non-GF(7) norm {nv} for {v}")
            if nv not in self.eighth_root_of_gf7:
                self.eighth_root_of_gf7[nv] = v
        require(len(self.eighth_root_of_gf7) == 6, "Incomplete GF(7)^* norm root table")

    def add(self, a: int, b: int) -> int:
        return self.add_tbl[a][b]

    def sub(self, a: int, b: int) -> int:
        return self.sub_tbl[a][b]

    def mul(self, a: int, b: int) -> int:
        return self.mul_tbl[a][b]

    def inv(self, a: int) -> int:
        require(a != 0, "Division by zero in GF(49)")
        return self.inv_tbl[a]

    def conj(self, a: int) -> int:
        return self.conj_tbl[a]

    def neg(self, a: int) -> int:
        return self.neg_tbl[a]

    def pow(self, a: int, e: int) -> int:
        res = 1
        base = a
        exp = e
        while exp > 0:
            if exp & 1:
                res = self.mul_tbl[res][base]
            base = self.mul_tbl[base][base]
            exp >>= 1
        return res

    def tr_49_7(self, a: int) -> int:
        return (2 * (a % 7)) % 7


# ---------------------------------------------------------------------------
# Exact linear algebra, Hermitian/symplectic checks, MacWilliams, witnesses
# ---------------------------------------------------------------------------


def generator_sha256_f49(H: list[list[int]]) -> str:
    payload = "\n".join(" ".join(str(x) for x in row) for row in H) + "\n"
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def generator_sha256_gf7(rows: list[dict[str, list[int]]]) -> str:
    payload = "\n".join(" ".join(str(x) for x in row["x"] + row["z"]) for row in rows) + "\n"
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def rref_f49(F: GF49, H: list[list[int]]) -> tuple[list[list[int]], list[int]]:
    r = len(H)
    n = len(H[0])
    M = [row[:] for row in H]
    pivs: list[int] = []
    row = 0
    for col in range(n):
        if row == r:
            break
        piv = next((i for i in range(row, r) if M[i][col] != 0), None)
        if piv is None:
            continue
        M[row], M[piv] = M[piv], M[row]
        iv = F.inv(M[row][col])
        M[row] = [F.mul(x, iv) for x in M[row]]
        for i in range(r):
            if i != row and M[i][col] != 0:
                f = M[i][col]
                M[i] = [F.sub(M[i][j], F.mul(f, M[row][j])) for j in range(n)]
        pivs.append(col)
        row += 1
    return M, pivs


def rref_gf7(M_in: list[list[int]]) -> tuple[list[list[int]], list[int]]:
    s = len(M_in)
    cols = len(M_in[0])
    M = [[x % 7 for x in row] for row in M_in]
    pivs: list[int] = []
    row = 0
    for col in range(cols):
        if row == s:
            break
        piv = next((i for i in range(row, s) if M[i][col] != 0), None)
        if piv is None:
            continue
        M[row], M[piv] = M[piv], M[row]
        iv = GF49.F7_INV[M[row][col]]
        M[row] = [(x * iv) % 7 for x in M[row]]
        for i in range(s):
            if i != row and M[i][col] != 0:
                f = M[i][col]
                M[i] = [(M[i][j] - f * M[row][j]) % 7 for j in range(cols)]
        pivs.append(col)
        row += 1
    return M, pivs


def verify_hermitian_hso_and_rank(F: GF49, H: list[list[int]]) -> tuple[int, int]:
    require(isinstance(H, list) and len(H) >= 1, "H_gf49 must be a non-empty matrix")
    r = len(H)
    require(isinstance(H[0], list) and len(H[0]) >= 1, "H_gf49 rows must be non-empty")
    n = len(H[0])
    for row in H:
        require(
            isinstance(row, list) and len(row) == n and all(_is_strict_int(x) and 0 <= x < 49 for x in row),
            "H_gf49 contains malformed or out-of-range entry",
        )
    for a in range(r):
        for b in range(a, r):
            acc = 0
            for j in range(n):
                acc = F.add(acc, F.mul(H[a][j], F.conj(H[b][j])))
            require(acc == 0, f"H_gf49 is NOT Hermitian self-orthogonal at ({a},{b}): {acc}")
    _M, pivs = rref_f49(F, H)
    require(len(pivs) == r, f"H_gf49 is rank-deficient over GF(49): rank={len(pivs)} < r={r}")
    return r, n


def verify_gf7_symplectic_and_rank(rows: list[dict[str, list[int]]], n: int) -> int:
    require(isinstance(rows, list) and len(rows) >= 1, "GF(7) stabilizer rows must be non-empty")
    s = len(rows)
    M: list[list[int]] = []
    for row in rows:
        require(
            isinstance(row, dict)
            and set(row.keys()) == {"x", "z"}
            and isinstance(row["x"], list)
            and isinstance(row["z"], list)
            and len(row["x"]) == n
            and len(row["z"]) == n
            and all(_is_strict_int(v) and 0 <= v <= 6 for v in row["x"] + row["z"]),
            "Malformed GF(7) stabilizer row",
        )
        M.append(row["x"] + row["z"])
    for a in range(s):
        for b in range(a + 1, s):
            acc = sum(M[a][j] * M[b][n + j] - M[a][n + j] * M[b][j] for j in range(n)) % 7
            require(acc == 0, f"GF(7) stabilizer rows ({a},{b}) do not commute: {acc}")
    _R, pivs = rref_gf7(M)
    require(len(pivs) == s, f"GF(7) stabilizer matrix rank-deficient: rank={len(pivs)} < s={s}")
    return s


def verify_symplectic_conversions_f49(F: GF49, H: list[list[int]]) -> dict[str, Any]:
    """Verify exact GF(49) Hermitian -> GF(7) symplectic and trace-alternating conversions."""
    r, n = verify_hermitian_hso_and_rank(F, H)
    # Build 2r x 2n GF(7) symplectic matrix using rows h_a and i * h_a (i = 7 in GF(49))
    symp_rows: list[dict[str, list[int]]] = []
    for row in H:
        symp_rows.append({"x": [u % 7 for u in row], "z": [u // 7 for u in row]})
        irow = [F.mul(7, u) for u in row]
        symp_rows.append({"x": [u % 7 for u in irow], "z": [u // 7 for u in irow]})
    gf7_rank = verify_gf7_symplectic_and_rank(symp_rows, n)
    require(gf7_rank == 2 * r, f"GF(7) symplectic rank {gf7_rank} != 2*r={2*r}")

    # Trace-alternating check: Tr_{49/7}(i * <h_a, h_b>_H) == 0 and Tr_{49/7}(<h_a, h_b>_H) == 0
    for a in range(r):
        for b in range(r):
            ip = 0
            for j in range(n):
                ip = F.add(ip, F.mul(H[a][j], F.conj(H[b][j])))
            require(
                F.tr_49_7(ip) == 0 and F.tr_49_7(F.mul(7, ip)) == 0,
                f"Trace-alternating form nonzero at ({a},{b})",
            )
    return {
        "gf49_hermitian_rank": r,
        "gf7_symplectic_rank": gf7_rank,
        "gf7_symplectic_commutes": True,
        "trace_alternating_isotropic": True,
    }


def verify_symplectic_conversions_gf7(rows: list[dict[str, list[int]]], n: int) -> dict[str, Any]:
    s = verify_gf7_symplectic_and_rank(rows, n)
    return {
        "gf49_hermitian_rank": None,
        "gf7_symplectic_rank": s,
        "gf7_symplectic_commutes": True,
        "trace_alternating_isotropic": None,
    }


def macwilliams_q49_prefix(A: list[int], n: int, max_j: int, total_stab: int) -> list[int]:
    """Exact arbitrary-precision integer quantum MacWilliams / Krawtchouk transform over Q = 49."""
    require(len(A) == n + 1 and sum(A) == total_stab and total_stab >= 1, "Invalid A for MacWilliams")
    B: list[int] = []
    for j in range(max_j + 1):
        acc = 0
        for i in range(n + 1):
            ai = A[i]
            if ai == 0:
                continue
            # Krawtchouk K_j(i; n, 49) = sum_{t=0}^j (-1)^t * 48^(j-t) * C(i, t) * C(n-i, j-t)
            kval = 0
            t_max = j if j < i else i
            t_min = 0 if j <= n - i else j - (n - i)
            for t in range(t_min, t_max + 1):
                term = (48 ** (j - t)) * math.comb(i, t) * math.comb(n - i, j - t)
                if t & 1:
                    kval -= term
                else:
                    kval += term
            acc += ai * kval
        require(acc % total_stab == 0, f"MacWilliams integrality violated at j={j}: {acc} % {total_stab} != 0")
        B.append(acc // total_stab)
    return B


def verify_witness_f49_python(
    F: GF49,
    H: list[list[int]],
    pos: list[int],
    val: list[int],
    *,
    expected_w: int,
) -> bool:
    r, n = len(H), len(H[0])
    if (
        not isinstance(pos, list)
        or not isinstance(val, list)
        or len(pos) != expected_w
        or len(val) != expected_w
    ):
        return False
    if not all(_is_strict_int(p) and 0 <= p < n for p in pos):
        return False
    if pos != sorted(set(pos)):
        return False
    if not all(_is_strict_int(v) and 1 <= v < 49 for v in val):
        return False
    # Zero Hermitian syndrome: H * v^{(7)} == 0
    for i in range(r):
        acc = 0
        for p, v in zip(pos, val, strict=True):
            acc = F.add(acc, F.mul(H[i][p], F.conj(v)))
        if acc != 0:
            return False
    # Not in rowspace_{49}(H)
    vec = [0] * n
    for p, v in zip(pos, val, strict=True):
        vec[p] = v
    R, pivs = rref_f49(F, H)
    recon = [0] * n
    for i, pc in enumerate(pivs):
        cf = vec[pc]
        if cf:
            for j in range(n):
                recon[j] = F.add(recon[j], F.mul(cf, R[i][j]))
    return recon != vec


def verify_witness_gf7_python(
    rows: list[dict[str, list[int]]],
    wx: list[int],
    wz: list[int],
    *,
    expected_w: int,
) -> bool:
    n = len(rows[0]["x"])
    if not isinstance(wx, list) or not isinstance(wz, list) or len(wx) != n or len(wz) != n:
        return False
    if not all(_is_strict_int(v) and 0 <= v <= 6 for v in wx + wz):
        return False
    wt = sum(1 for j in range(n) if wx[j] != 0 or wz[j] != 0)
    if wt != expected_w:
        return False
    for row in rows:
        acc = sum(row["x"][j] * wz[j] - row["z"][j] * wx[j] for j in range(n)) % 7
        if acc != 0:
            return False
    M = [row["x"] + row["z"] for row in rows]
    R, pivs = rref_gf7(M)
    vec = wx + wz
    recon = [0] * (2 * n)
    for i, pc in enumerate(pivs):
        cf = vec[pc]
        if cf:
            for j in range(2 * n):
                recon[j] = (recon[j] + cf * R[i][j]) % 7
    return recon != vec


# ---------------------------------------------------------------------------
# Exact algebraic constructions on E: y^2 = x^3 + x over GF(49) (#E = 64)
# ---------------------------------------------------------------------------


def solve_hermitian_weights(F: GF49, G: list[list[int]], seed: int) -> list[int]:
    """Deterministically find v in (GF(49)^*)^n making G * diag(v) Hermitian self-orthogonal."""
    r, n = len(G), len(G[0])
    eqs: list[list[int]] = []
    for i in range(r):
        eqs.append([F.mul(G[i][c], F.conj(G[i][c])) % 7 for c in range(n)])
        for k in range(i + 1, r):
            r_re: list[int] = []
            r_im: list[int] = []
            for c in range(n):
                prod = F.mul(G[i][c], F.conj(G[k][c]))
                r_re.append(prod % 7)
                r_im.append(prod // 7)
            eqs.append(r_re)
            eqs.append(r_im)

    M, piv_cols = rref_gf7(eqs)
    piv_set = set(piv_cols)
    free_cols = [c for c in range(n) if c not in piv_set]
    require(len(free_cols) > 0, "Hermitian weight nullspace is trivial")

    rng = random.Random(seed)
    for _ in range(5000):
        w = [0] * n
        for fc in free_cols:
            w[fc] = rng.randint(1, 6)
        ok = True
        for i, pc in enumerate(piv_cols):
            acc = 0
            for fc in free_cols:
                acc = (acc + M[i][fc] * w[fc]) % 7
            val = (-acc) % 7
            if val == 0:
                ok = False
                break
            w[pc] = val
        if ok:
            return [F.eighth_root_of_gf7[u] for u in w]
    raise ValueError("Could not find strictly nonzero GF(7)^* Hermitian weight vector")


def elliptic_affine_points(F: GF49) -> list[tuple[int, int]]:
    """Canonical 63 affine rational points of E: y^2 = x^3 + x over GF(49), ordered by (x, y)."""
    squares: dict[int, list[int]] = {}
    for y in range(49):
        squares.setdefault(F.mul(y, y), []).append(y)
    pts: list[tuple[int, int]] = []
    for x in range(49):
        rhs = F.add(F.pow(x, 3), x)
        for y in squares.get(rhs, []):
            pts.append((x, y))
    require(len(pts) == 63, f"Expected 63 affine points on y^2 = x^3 + x over GF(49), got {len(pts)}")
    return pts


def elliptic_e5_affine_columns(F: GF49) -> list[list[int]]:
    """Canonical 63 affine columns of E_5 in PG(4, 49) via [1, x, y, x^2, x*y]."""
    return [[1, x, y, F.mul(x, x), F.mul(x, y)] for x, y in elliptic_affine_points(F)]


def elliptic_e6_columns(F: GF49, n: int) -> list[list[int]]:
    """Canonical n columns (55 <= n <= 64) of E_6 in PG(5, 49) via [1, x, y, x^2, x*y, x^3] (+ P_inf at n=64)."""
    require(55 <= n <= 64, f"E_6 length out of range: {n}")
    pts = elliptic_affine_points(F)
    cols = [[1, x, y, F.mul(x, x), F.mul(x, y), F.pow(x, 3)] for x, y in pts]
    cols.append([0, 0, 0, 0, 0, 1])
    return cols[:n]


def build_e6_generator(F: GF49, *, n: int, seed: int) -> list[list[int]]:
    cols = elliptic_e6_columns(F, n)
    G = [[cols[c][row] for c in range(n)] for row in range(6)]
    weights = solve_hermitian_weights(F, G, seed=seed)
    return [[F.mul(G[row][c], weights[c]) for c in range(n)] for row in range(6)]


def build_e5_surgery_generator(
    F: GF49,
    *,
    drop_affine_indices: list[int],
    include_p_inf: bool,
    exterior_points: list[list[int]],
    seed: int,
) -> list[list[int]]:
    aff = elliptic_e5_affine_columns(F)
    drop_set = set(drop_affine_indices)
    require(
        all(_is_strict_int(idx) and 0 <= idx < 63 for idx in drop_affine_indices)
        and len(drop_set) == len(drop_affine_indices),
        f"Invalid drop_affine_indices: {drop_affine_indices!r}",
    )
    cols = [col[:] for i, col in enumerate(aff) if i not in drop_set]
    if include_p_inf:
        cols.append([0, 0, 0, 0, 1])
    for pt in exterior_points:
        require(
            isinstance(pt, list)
            and len(pt) == 5
            and all(_is_strict_int(c) and 0 <= c < 49 for c in pt)
            and any(c != 0 for c in pt),
            f"Invalid PG(4, 49) exterior point: {pt!r}",
        )
        cols.append(pt[:])
    n = len(cols)
    G = [[cols[c][row] for c in range(n)] for row in range(5)]
    weights = solve_hermitian_weights(F, G, seed=seed)
    return [[F.mul(G[row][c], weights[c]) for c in range(n)] for row in range(5)]


def format_construction_label(meta: dict[str, Any]) -> str:
    family = meta.get("family")
    if family == "elliptic_e6_prefix":
        aff_n = meta["affine_prefix_count"]
        if meta["include_p_inf"]:
            return f"E_6 full maximal elliptic curve ({aff_n} affine + P_inf = 64 pts, Hermitian-weighted)"
        return f"E_6 maximal elliptic curve prefix ({aff_n} affine pts, Hermitian-weighted)"
    if family == "elliptic_e5_complete_curve":
        return (
            "E_5 full maximal elliptic curve (63 affine + P_inf = 64 pts, "
            "complete 4-column-independent 64-set in PG(4,49), Hermitian-weighted)"
        )
    if family == "elliptic_e5_exterior_surgery":
        drops = meta["drop_affine_indices"]
        m_ext = len(meta["exterior_points"])
        n = (63 - len(drops)) + m_ext
        comp = (
            f"complete 4-column-independent {n}-set in PG(4,49)"
            if meta["complete_in_pg4_49"]
            else f"incomplete 4-column-independent {n}-set in PG(4,49)"
        )
        if not drops:
            return f"E_5 \\ {{P_inf}} (63 pts) + {m_ext} exterior pts ({comp}, Hermitian-weighted)"
        return f"E_5 \\ {{P_inf, (0,0)}} (62 pts) + {m_ext} exterior pts ({comp}, Hermitian-weighted)"
    raise ValueError(f"Unknown construction family: {family!r}")


def validate_construction_binding(F: GF49, entry: dict[str, Any], H: list[list[int]]) -> str:
    """Validate construction_meta, reconstruct H_gf49 deterministically, and bind construction_label."""
    cid = entry["id"]
    meta = entry.get("construction_meta")
    require(isinstance(meta, dict), f"{cid}: missing construction_meta dict")
    family = meta.get("family")

    if family == "elliptic_e6_prefix":
        expected_keys = {"family", "curve", "r", "affine_prefix_count", "include_p_inf", "seed"}
        require(set(meta.keys()) == expected_keys, f"{cid}: unexpected E_6 construction_meta keys")
        require(meta["curve"] == "y^2 = x^3 + x over GF(49)", f"{cid}: invalid curve")
        require(_strict_type_eq(meta["r"], 6), f"{cid}: E_6 r must be 6")
        require(_is_strict_int(meta["affine_prefix_count"]), f"{cid}: invalid affine_prefix_count")
        require(isinstance(meta["include_p_inf"], bool), f"{cid}: include_p_inf must be bool")
        require(_is_strict_int(meta["seed"]) and meta["seed"] >= 0, f"{cid}: invalid seed")
        n = entry["n"]
        exp_aff = 63 if n == 64 else n
        exp_inf = n == 64
        require(
            meta["affine_prefix_count"] == exp_aff and meta["include_p_inf"] is exp_inf,
            f"{cid}: E_6 point counts inconsistent with n={n}",
        )
        H_expected = build_e6_generator(F, n=n, seed=meta["seed"])
    elif family in ("elliptic_e5_complete_curve", "elliptic_e5_exterior_surgery"):
        expected_keys = {
            "family",
            "curve",
            "r",
            "drop_affine_indices",
            "include_p_inf",
            "exterior_points",
            "seed",
            "complete_in_pg4_49",
        }
        require(set(meta.keys()) == expected_keys, f"{cid}: unexpected E_5 construction_meta keys")
        require(meta["curve"] == "y^2 = x^3 + x over GF(49)", f"{cid}: invalid curve")
        require(_strict_type_eq(meta["r"], 5), f"{cid}: E_5 r must be 5")
        require(isinstance(meta["include_p_inf"], bool), f"{cid}: include_p_inf must be bool")
        require(isinstance(meta["complete_in_pg4_49"], bool), f"{cid}: complete_in_pg4_49 must be bool")
        require(_is_strict_int(meta["seed"]) and meta["seed"] >= 0, f"{cid}: invalid seed")
        drops = meta["drop_affine_indices"]
        ext = meta["exterior_points"]
        require(isinstance(drops, list) and isinstance(ext, list), f"{cid}: drops/ext must be lists")
        n = entry["n"]
        if family == "elliptic_e5_complete_curve":
            require(
                n == 64 and drops == [] and meta["include_p_inf"] is True and ext == [] and meta["complete_in_pg4_49"] is True,
                f"{cid}: E_5 full curve metadata mismatch",
            )
        else:
            exp_drops = [] if n in (65, 66, 67) else [0]
            exp_ext = EXTERIOR_POINTS_BY_N[n]
            exp_comp = EXPECTED_PG4_MISSING_BY_N[n] == 0
            require(
                meta["include_p_inf"] is False
                and _strict_type_eq(drops, exp_drops)
                and _strict_type_eq(ext, exp_ext)
                and meta["complete_in_pg4_49"] is exp_comp,
                f"{cid}: E_5 surgery metadata or PG(4,49) completeness flag mismatch",
            )
        H_expected = build_e5_surgery_generator(
            F,
            drop_affine_indices=drops,
            include_p_inf=meta["include_p_inf"],
            exterior_points=ext,
            seed=meta["seed"],
        )
    else:
        raise ValueError(f"{cid}: unknown construction family {family!r}")

    require(_strict_type_eq(H, H_expected), f"{cid}: H_gf49 does not match deterministic algebraic reconstruction")
    label = format_construction_label(meta)
    require(
        _strict_type_eq(entry.get("construction_label"), label),
        f"{cid}: construction_label {entry.get('construction_label')!r} != canonical {label!r}",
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
                f"{target['id']} ([[{target['n']},{target['k']},{target['d']}]]_7) "
                f"is implied with d={implied} by other primary records"
            )
    return violations


def validate_pins_and_recompute_prior_art(
    pin: dict[str, Any],
    prior: dict[str, Any],
) -> tuple[dict[tuple[int, int], tuple[int, int]], dict[tuple[int, int], dict[str, Any]], set[str], set[str]]:
    """Fail-closed validation of live codetables pin, candidate cell pages, and prior-art closures."""
    require(isinstance(pin, dict) and isinstance(prior, dict), "Pin and prior-art JSON roots must be objects")
    require(_strict_type_eq(pin.get("schema_version"), 1), "codetables_pin: schema_version != 1")
    require(
        _strict_type_eq(pin.get("q_code"), 49) and _strict_type_eq(pin.get("alphabet_size"), 7),
        "codetables_pin: expected q_code=49 and alphabet_size=7",
    )
    require(
        _strict_type_eq(pin.get("n_min"), 1) and _strict_type_eq(pin.get("n_max"), 100),
        "codetables_pin: expected n_min=1 and n_max=100",
    )
    require(pin.get("table_url") == EXPECTED_TABLE_URL, "codetables_pin: table_url mismatch")
    require(
        require_pattern(pin.get("table_html_sha256"), SHA256_RE, "table_html_sha256") == EXPECTED_TABLE_HTML_SHA256,
        "codetables_pin: table_html_sha256 disagrees with pinned live table",
    )
    require(
        require_pattern(pin.get("table_last_change"), DATE_DMY_RE, "table_last_change") == EXPECTED_TABLE_LAST_CHANGE,
        "codetables_pin: table_last_change mismatch",
    )
    require(pin.get("baseline_url") == EXPECTED_BASELINE_URL, "codetables_pin: baseline_url mismatch")
    require(
        require_pattern(pin.get("baseline_html_sha256"), SHA256_RE, "baseline_html_sha256")
        == EXPECTED_BASELINE_HTML_SHA256,
        "codetables_pin: baseline_html_sha256 mismatch",
    )
    require(
        require_pattern(pin.get("baseline_last_modified"), DATE_YMD_RE, "baseline_last_modified")
        == EXPECTED_BASELINE_LAST_MODIFIED,
        "codetables_pin: baseline_last_modified mismatch",
    )
    require(
        require_pattern(pin.get("baseline_cell_footer_last_change"), DATE_DMY_RE, "baseline_cell_footer_last_change")
        == EXPECTED_BASELINE_CELL_FOOTER,
        "codetables_pin: baseline_cell_footer_last_change mismatch",
    )

    cells_raw = pin.get("cells")
    require(isinstance(cells_raw, dict) and _strict_type_eq(pin.get("cell_count"), 5150) and len(cells_raw) == 5150,
            "codetables_pin: expected exactly 5150 cells")
    ct_cells: dict[tuple[int, int], tuple[int, int]] = {}
    for key, cell in cells_raw.items():
        require(isinstance(cell, dict), f"codetables_pin: malformed cell {key!r}")
        n = cell.get("n")
        k = cell.get("k")
        lo = cell.get("d_lower")
        hi = cell.get("d_upper")
        raw = cell.get("raw")
        require(all(_is_strict_int(x) for x in (n, k, lo, hi)), f"codetables_pin: non-int field at {key!r}")
        require(key == f"{n},{k}" and 1 <= n <= 100 and 0 <= k <= n and 1 <= lo <= hi <= n + 1,
                f"codetables_pin: out-of-range cell {key!r}")
        require(isinstance(raw, str), f"codetables_pin: raw must be str at {key!r}")
        m = RAW_BOUND_RE.fullmatch(raw)
        require(m is not None, f"codetables_pin: unparseable raw bound {raw!r}")
        r_lo = int(m.group(1))
        r_hi = int(m.group(2)) if m.group(2) is not None else r_lo
        require((r_lo, r_hi) == (lo, hi), f"codetables_pin: raw {raw!r} != ({lo},{hi}) at {key!r}")
        ct_cells[(n, k)] = (lo, hi)

    for n in range(1, 101):
        for k in range(0, n + 1):
            require((n, k) in ct_cells, f"codetables_pin: missing grid cell ({n},{k})")

    require(ct_cells[(10, 2)] == EXPECTED_BASELINE_BOUNDS, "codetables_pin: baseline (10,2) bounds mismatch")
    base_obj = pin.get("baseline")
    require(
        isinstance(base_obj, dict)
        and _strict_type_eq(base_obj.get("n"), 10)
        and _strict_type_eq(base_obj.get("k"), 2)
        and _strict_type_eq(base_obj.get("d"), 5)
        and _strict_type_eq(base_obj.get("q"), 7),
        "codetables_pin: malformed baseline block",
    )
    verify_gf7_symplectic_and_rank(base_obj.get("gf7_rows"), 10)

    cand_raw = pin.get("candidate_cell_pages")
    require(isinstance(cand_raw, dict), "codetables_pin: missing candidate_cell_pages dict")
    expected_keys = {f"{n},{k}" for n, k in EXPECTED_PRIMARY_TARGETS}
    require(set(cand_raw.keys()) == expected_keys, "codetables_pin: candidate_cell_pages key set mismatch")
    cand_pages: dict[tuple[int, int], dict[str, Any]] = {}
    for (n, k), exp in EXPECTED_PRIMARY_TARGETS.items():
        key = f"{n},{k}"
        cp = cand_raw[key]
        require(isinstance(cp, dict), f"codetables_pin: candidate_cell_pages[{key}] not a dict")
        require(
            _strict_type_eq(cp.get("n"), n)
            and _strict_type_eq(cp.get("k"), k)
            and _strict_type_eq(cp.get("d_lower"), exp["d_lower"])
            and _strict_type_eq(cp.get("d_upper"), exp["d_upper"]),
            f"codetables_pin: candidate cell ({n},{k}) disagrees with pinned live bounds [{exp['d_lower']},{exp['d_upper']}]",
        )
        require(
            ct_cells[(n, k)] == (exp["d_lower"], exp["d_upper"]),
            f"codetables_pin: table cell ({n},{k}) disagrees with pinned live bounds [{exp['d_lower']},{exp['d_upper']}]",
        )
        require(cp.get("url") == cell_page_url(n, k), f"codetables_pin: forged candidate page URL at {key}")
        require(
            require_pattern(cp.get("html_sha256"), SHA256_RE, f"candidate[{key}].html_sha256") == exp["html_sha256"],
            f"codetables_pin: candidate cell ({n},{k}) html_sha256 mismatch",
        )
        require(
            require_pattern(cp.get("last_modified"), DATE_YMD_RE, f"candidate[{key}].last_modified")
            == exp["last_modified"],
            f"codetables_pin: candidate cell ({n},{k}) last_modified mismatch",
        )
        require(
            require_pattern(cp.get("cell_footer_last_change"), DATE_DMY_RE, f"candidate[{key}].footer")
            == exp["cell_footer_last_change"],
            f"codetables_pin: candidate cell ({n},{k}) cell_footer_last_change mismatch",
        )
        cand_pages[(n, k)] = cp

    # Validate prior_art_pin.json header, sources, Phase 1 on-disk SHA-256, and recompute closures
    require(_strict_type_eq(prior.get("schema_version"), 1), "prior_art_pin: schema_version != 1")
    require(_strict_type_eq(prior.get("q"), 7) and prior.get("field") == "GF(49)", "prior_art_pin: wrong q/field")
    require(_strict_type_eq(prior.get("n_max"), 100), "prior_art_pin: n_max != 100")
    require(
        require_pattern(prior.get("cutoff_date"), DATE_YMD_RE, "prior_art_pin.cutoff_date") == EXPECTED_CUTOFF_DATE
        and require_pattern(prior.get("audit_date"), DATE_YMD_RE, "prior_art_pin.audit_date") == EXPECTED_CUTOFF_DATE,
        f"prior_art_pin: cutoff_date/audit_date must equal {EXPECTED_CUTOFF_DATE}",
    )
    require(
        prior.get("codetables_last_change") == EXPECTED_TABLE_LAST_CHANGE
        and prior.get("codetables_table_html_sha256") == EXPECTED_TABLE_HTML_SHA256,
        "prior_art_pin: codetables pin linkage mismatch",
    )

    sources = prior.get("sources")
    require(isinstance(sources, list) and len(sources) == len(EXPECTED_SOURCE_IDS),
            "prior_art_pin: sources list incomplete or unexpected length")
    seen_sids: set[str] = set()
    all_seeds: list[tuple[int, int, int]] = []
    disk_phase1_sha = sha256_file_strict(PHASE1_CERTS_PATH, root=REPO_ROOT)
    require(
        disk_phase1_sha == EXPECTED_PHASE1_CERTS_SHA256,
        f"On-disk Phase 1 certificates.json SHA-256 mismatch: {disk_phase1_sha} != {EXPECTED_PHASE1_CERTS_SHA256}",
    )

    for src in sources:
        require(isinstance(src, dict), "prior_art_pin: source entry must be a dict")
        sid = src.get("id")
        require(isinstance(sid, str) and bool(sid) and sid not in seen_sids, f"prior_art_pin: bad/dup source id {sid!r}")
        seen_sids.add(sid)
        require(isinstance(src.get("type"), str) and bool(src["type"]), f"prior_art_pin: sources[{sid}].type invalid")
        require(
            isinstance(src.get("reference"), str) and bool(src["reference"]),
            f"prior_art_pin: sources[{sid}].reference invalid",
        )
        require_pattern(src.get("date"), DATE_YMD_RE, f"sources[{sid}].date")

        triples = src.get("triples")
        require(isinstance(triples, list), f"prior_art_pin: sources[{sid}].triples must be a list")
        parsed_triples: list[tuple[int, int, int]] = []
        for t in triples:
            require(isinstance(t, list) and len(t) == 3 and all(_is_strict_int(x) for x in t),
                    f"prior_art_pin: malformed triple {t!r} in {sid}")
            tn, tk, td = t[0], t[1], t[2]
            require(1 <= tn <= 100 and 0 <= tk <= tn and td >= 1, f"prior_art_pin: out-of-range triple {t!r} in {sid}")
            parsed_triples.append((tn, tk, td))
            all_seeds.append((tn, tk, td))
        require(
            parsed_triples == sorted(set(parsed_triples)),
            f"prior_art_pin: sources[{sid}].triples must be strictly sorted and deduplicated",
        )

        parsed_trans: list[tuple[int, int, int]] = []
        if "claimed_transitive_triples" in src:
            ct_list = src["claimed_transitive_triples"]
            require(isinstance(ct_list, list), f"prior_art_pin: sources[{sid}].claimed_transitive_triples must be list")
            for t in ct_list:
                require(isinstance(t, list) and len(t) == 3 and all(_is_strict_int(x) for x in t),
                        f"prior_art_pin: malformed transitive triple {t!r} in {sid}")
                tn, tk, td = t[0], t[1], t[2]
                require(1 <= tn <= 100 and 0 <= tk <= tn and td >= 1,
                        f"prior_art_pin: out-of-range transitive triple {t!r} in {sid}")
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

        if sid == "hashimoto_qecc_codetables_2026":
            require(
                src.get("commit") == EXPECTED_HASHIMOTO_COMMIT
                and src.get("impact_report_sha256") == EXPECTED_HASHIMOTO_IMPACT_SHA256,
                "prior_art_pin: Hashimoto commit or impact_report_sha256 mismatch",
            )
        elif sid == "mizopl_clss_quantum_ame_mds":
            require(
                src.get("commit") == EXPECTED_MIZOPL_COMMIT
                and src.get("verification_report_sha256") == EXPECTED_MIZOPL_REPORT_SHA256,
                "prior_art_pin: mizopl commit or verification_report_sha256 mismatch",
            )
        elif sid == REQUIRED_PHASE1_SOURCE_ID:
            require(
                src.get("certificates_sha256") == EXPECTED_PHASE1_CERTS_SHA256,
                "prior_art_pin: Phase 1 certificates_sha256 mismatch",
            )
            require(
                set(parsed_triples) == REQUIRED_PHASE1_TRIPLES,
                "prior_art_pin: Phase 1 Q7 source triples incomplete or altered",
            )

    require(seen_sids == EXPECTED_SOURCE_IDS, "prior_art_pin: sources list incomplete or mismatched")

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
    mac_bin = build_dir / "q7_p2_macwilliams"
    direct_bin = build_dir / "q7_p2_direct"
    for src, out_bin in ((MAC_SRC, mac_bin), (DIRECT_SRC, direct_bin)):
        cmd = ["gcc", *STRICT_CFLAGS, "-o", str(out_bin), str(src)]
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        require(
            res.returncode == 0,
            f"C11 compilation failed for {src.name} (rc={res.returncode}):\n{res.stderr}",
        )
    return mac_bin, direct_bin


def write_gf49_matrix_file(path: Path, H: list[list[int]]) -> None:
    r, n = len(H), len(H[0])
    lines = [f"{r} {n}"]
    for row in H:
        lines.append(" ".join(str(x) for x in row))
    with path.open("w", encoding="ascii", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


def write_gf7_matrix_file(path: Path, gf7_rows: list[dict[str, list[int]]], n: int) -> None:
    s = len(gf7_rows)
    lines = [f"{s} {n}"]
    for row in gf7_rows:
        lines.append(" ".join(str(v) for v in row["x"] + row["z"]))
    with path.open("w", encoding="ascii", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


def run_engine_macwilliams(
    mac_bin: Path,
    matrix_path: Path,
    *,
    threads: int,
    gf7_mode: bool = False,
) -> dict[str, Any]:
    cmd = [str(mac_bin), str(matrix_path), "--threads", str(threads)]
    if gf7_mode:
        cmd.append("--gf7")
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
    gf7_mode: bool = False,
) -> dict[str, Any]:
    cmd = [str(direct_bin), str(matrix_path), "--max-w", str(max_w), "--threads", str(threads)]
    if find_witness:
        cmd.append("--find-witness")
    if gf7_mode:
        cmd.append("--gf7")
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
# Phase 2 records definition & validation
# ---------------------------------------------------------------------------


def build_phase2_records_doc(F: GF49, pin: dict[str, Any]) -> dict[str, Any]:
    """Deterministically build data/codetables_q7_phase2/records.json."""
    ct_cells = {
        (int(c["n"]), int(c["k"])): (int(c["d_lower"]), int(c["d_upper"]))
        for c in pin["cells"].values()
    }
    cand_pages = pin["candidate_cell_pages"]

    records: list[dict[str, Any]] = []

    # 1. Baseline: verbatim live codetables.de [[10, 2, 5]]_7 over GF(7)
    base_rows = pin["baseline"]["gf7_rows"]
    verify_gf7_symplectic_and_rank(base_rows, 10)
    b_lo, b_hi = ct_cells[(10, 2)]
    records.append(
        {
            "id": "baseline_10_2_5",
            "role": "baseline",
            "f49_linear": False,
            "n": 10,
            "k": 2,
            "r": None,
            "s": 8,
            "d": 5,
            "codetables_before": [b_lo, b_hi],
            "cell_page_url": pin["baseline_url"],
            "cell_page_html_sha256": pin["baseline_html_sha256"],
            "construction_label": "Live codetables.de verbatim [[10, 2, 5]]_7 GF(7) stabilizer matrix (baseline)",
            "construction_meta": {
                "family": "codetables_verbatim_gf7_baseline",
                "source_construction": pin["baseline"]["source_construction"],
            },
            "generator_sha256": generator_sha256_gf7(base_rows),
            "H_gf49": None,
            "H_gf7": base_rows,
        }
    )

    # 2. Ten r = 6 exact-optimal closures [[55, 43, 6]]_7 .. [[64, 52, 6]]_7 from E_6
    for n in range(55, 65):
        k = n - 12
        seed = 6000 + n
        H = build_e6_generator(F, n=n, seed=seed)
        verify_hermitian_hso_and_rank(F, H)
        meta: dict[str, Any] = {
            "family": "elliptic_e6_prefix",
            "curve": "y^2 = x^3 + x over GF(49)",
            "r": 6,
            "affine_prefix_count": 63 if n == 64 else n,
            "include_p_inf": n == 64,
            "seed": seed,
        }
        lo, hi = ct_cells[(n, k)]
        cp = cand_pages[f"{n},{k}"]
        records.append(
            {
                "id": f"rec_{n}_{k}_6",
                "role": "record",
                "f49_linear": True,
                "n": n,
                "k": k,
                "r": 6,
                "s": 12,
                "d": 6,
                "codetables_before": [lo, hi],
                "cell_page_url": cp["url"],
                "cell_page_html_sha256": cp["html_sha256"],
                "construction_label": format_construction_label(meta),
                "construction_meta": meta,
                "generator_sha256": generator_sha256_f49(H),
                "H_gf49": H,
                "H_gf7": None,
            }
        )

    # 3. Six r = 5 exact-optimal closures [[64, 54, 5]]_7 .. [[69, 59, 5]]_7 from E_5 + PG(4, 49) surgery
    for n in range(64, 70):
        k = n - 10
        seed = 5000 + n
        if n == 64:
            meta5: dict[str, Any] = {
                "family": "elliptic_e5_complete_curve",
                "curve": "y^2 = x^3 + x over GF(49)",
                "r": 5,
                "drop_affine_indices": [],
                "include_p_inf": True,
                "exterior_points": [],
                "seed": seed,
                "complete_in_pg4_49": True,
            }
        else:
            meta5 = {
                "family": "elliptic_e5_exterior_surgery",
                "curve": "y^2 = x^3 + x over GF(49)",
                "r": 5,
                "drop_affine_indices": [] if n <= 67 else [0],
                "include_p_inf": False,
                "exterior_points": [pt[:] for pt in EXTERIOR_POINTS_BY_N[n]],
                "seed": seed,
                "complete_in_pg4_49": EXPECTED_PG4_MISSING_BY_N[n] == 0,
            }
        H5 = build_e5_surgery_generator(
            F,
            drop_affine_indices=meta5["drop_affine_indices"],
            include_p_inf=meta5["include_p_inf"],
            exterior_points=meta5["exterior_points"],
            seed=seed,
        )
        verify_hermitian_hso_and_rank(F, H5)
        lo, hi = ct_cells[(n, k)]
        cp = cand_pages[f"{n},{k}"]
        records.append(
            {
                "id": f"rec_{n}_{k}_5",
                "role": "record",
                "f49_linear": True,
                "n": n,
                "k": k,
                "r": 5,
                "s": 10,
                "d": 5,
                "codetables_before": [lo, hi],
                "cell_page_url": cp["url"],
                "cell_page_html_sha256": cp["html_sha256"],
                "construction_label": format_construction_label(meta5),
                "construction_meta": meta5,
                "generator_sha256": generator_sha256_f49(H5),
                "H_gf49": H5,
                "H_gf7": None,
            }
        )

    return {
        "schema_version": 1,
        "q": 7,
        "field": "GF(49)",
        "field_desc": "GF(7)[i]/(i^2 + 1), element u = a + 7*b (a, b in 0..6), conj(u) = u^7 = a - b*i",
        "curve_desc": "E: y^2 = x^3 + x over GF(49) (maximal supersingular elliptic curve, #E(GF(49)) = 64)",
        "records": records,
    }


def validate_records_doc(
    F: GF49,
    rec_doc: dict[str, Any],
    pin: dict[str, Any],
    ct_cells: dict[tuple[int, int], tuple[int, int]],
    cand_pages: dict[tuple[int, int], dict[str, Any]],
    excl_std: set[str],
    excl_cons: set[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Fail-closed validation of records.json provenance, algebraic binding, and prior-art disjointness."""
    require(isinstance(rec_doc, dict), "records.json must be a JSON object")
    expected_top_keys = {"schema_version", "q", "field", "field_desc", "curve_desc", "records"}
    require(set(rec_doc.keys()) == expected_top_keys, "records.json unexpected top-level keys")
    require(_strict_type_eq(rec_doc["schema_version"], 1), "records.json: schema_version != 1")
    require(_strict_type_eq(rec_doc["q"], 7) and rec_doc["field"] == "GF(49)", "records.json: wrong q/field")

    entries = rec_doc.get("records")
    require(isinstance(entries, list) and len(entries) > 0, "records.json: records must be a non-empty list")

    expected_entry_keys = {
        "id",
        "role",
        "f49_linear",
        "n",
        "k",
        "r",
        "s",
        "d",
        "codetables_before",
        "cell_page_url",
        "cell_page_html_sha256",
        "construction_label",
        "construction_meta",
        "generator_sha256",
        "H_gf49",
        "H_gf7",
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
        require(isinstance(entry["f49_linear"], bool), f"{cid}: f49_linear must be bool")

        n, k, s, d = entry["n"], entry["k"], entry["s"], entry["d"]
        require(all(_is_strict_int(x) for x in (n, k, s, d)), f"{cid}: non-int parameters")
        require(1 <= n <= 100 and 0 <= k <= n and s == n - k and d >= 1, f"{cid}: inconsistent (n,k,s,d)")

        before = entry["codetables_before"]
        require(
            isinstance(before, list) and len(before) == 2 and all(_is_strict_int(x) for x in before),
            f"{cid}: malformed codetables_before",
        )
        t_lo, t_hi = ct_cells[(n, k)]
        require((before[0], before[1]) == (t_lo, t_hi), f"{cid}: codetables_before {before} != table [{t_lo},{t_hi}]")

        if role == "baseline":
            require(
                cid == "baseline_10_2_5"
                and (n, k, s, d) == (10, 2, 8, 5)
                and entry["f49_linear"] is False
                and entry["r"] is None
                and entry["H_gf49"] is None,
                f"{cid}: unexpected baseline parameters",
            )
            require(entry["cell_page_url"] == pin["baseline_url"], f"{cid}: baseline URL mismatch")
            require(
                entry["cell_page_html_sha256"] == pin["baseline_html_sha256"],
                f"{cid}: baseline cell_page_html_sha256 mismatch",
            )
            H7 = entry["H_gf7"]
            verify_gf7_symplectic_and_rank(H7, 10)
            require(_strict_type_eq(H7, pin["baseline"]["gf7_rows"]), f"{cid}: H_gf7 disagrees with live pin")
            require(
                _strict_type_eq(entry["generator_sha256"], generator_sha256_gf7(H7)),
                f"{cid}: baseline generator_sha256 mismatch",
            )
            baselines.append(entry)
        else:
            r = entry["r"]
            require(
                entry["f49_linear"] is True
                and _is_strict_int(r)
                and s == 2 * r
                and entry["H_gf7"] is None,
                f"{cid}: Phase 2 record must be GF(49)-linear with s == 2*r",
            )
            require(51 <= n <= 100, f"{cid}: Phase 2 primary record must satisfy 51 <= n <= 100")
            require((n, k) not in seen_primary_cells, f"{cid}: duplicate primary cell ({n},{k})")
            seen_primary_cells.add((n, k))
            require((n, k) in EXPECTED_PRIMARY_TARGETS, f"{cid}: unexpected primary target cell ({n},{k})")
            exp_t = EXPECTED_PRIMARY_TARGETS[(n, k)]
            require(
                cid == exp_t["id"] and r == exp_t["r"] and d == exp_t["d"],
                f"{cid}: primary target parameters (id={cid}, r={r}, d={d}) != expected {exp_t}",
            )
            H = entry["H_gf49"]
            hr, hn = verify_hermitian_hso_and_rank(F, H)
            require((hr, hn) == (r, n), f"{cid}: H_gf49 shape ({hr},{hn}) != ({r},{n})")
            require(
                _strict_type_eq(entry["generator_sha256"], generator_sha256_f49(H)),
                f"{cid}: generator_sha256 mismatch",
            )
            require((n, k) in cand_pages, f"{cid}: missing individual pinned candidate cell page for ({n},{k})")
            cp = cand_pages[(n, k)]
            require(entry["cell_page_url"] == cp["url"], f"{cid}: cell_page_url mismatch with pin")
            require(entry["cell_page_html_sha256"] == cp["html_sha256"], f"{cid}: cell_page_html_sha256 mismatch")
            require(t_lo < d <= t_hi, f"{cid}: d={d} does not improve ({t_lo}, {t_hi}]")
            require(d == t_hi, f"{cid}: Phase 2 requires exact-optimal closure d == d_upper ({d} != {t_hi})")
            key = f"{n},{k}"
            require(key not in excl_std, f"{cid}: cell {key} collides with standard prior-art closure")
            require(key not in excl_cons, f"{cid}: cell {key} collides with ultra-conservative prior-art closure")
            validate_construction_binding(F, entry, H)
            primaries.append(entry)

    require(len(baselines) == EXPECTED_BASELINE_COUNT, f"Expected {EXPECTED_BASELINE_COUNT} baseline, got {len(baselines)}")
    require(len(primaries) == EXPECTED_PRIMARY_COUNT, f"Expected {EXPECTED_PRIMARY_COUNT} primary records, got {len(primaries)}")
    require(
        seen_primary_cells == set(EXPECTED_PRIMARY_TARGETS.keys()),
        f"records.json primary cells mismatch",
    )

    mi_violations = verify_mutual_independence(primaries, ct_cells=ct_cells, n_max=100)
    require(mi_violations == [], f"Mutual independence violated: {mi_violations}")
    return baselines, primaries


# ---------------------------------------------------------------------------
# Negative controls & full dual-engine certification
# ---------------------------------------------------------------------------


def run_negative_controls(
    F: GF49,
    mac_bin: Path,
    direct_bin: Path,
    work_dir: Path,
    base_entry: dict[str, Any],
    sample_f49_entry: dict[str, Any],
    *,
    threads: int,
) -> dict[str, Any]:
    # 1. Single-entry non-Hermitian tamper on a GF(49) primary record (col 1 has all 5 rows nonzero)
    H_bad = [row[:] for row in sample_f49_entry["H_gf49"]]
    H_bad[0][1] = F.add(H_bad[0][1], 1)
    py_rej_h = False
    try:
        verify_hermitian_hso_and_rank(F, H_bad)
    except ValueError:
        py_rej_h = True
    require(py_rej_h, "Negative control FAILED: Python accepted non-Hermitian tamper")

    bad_h_path = work_dir / "tamper_non_hermitian.txt"
    write_gf49_matrix_file(bad_h_path, H_bad)
    r1 = subprocess.run([str(mac_bin), str(bad_h_path), "--threads", "1"], capture_output=True, text=True, check=False)
    r2 = subprocess.run(
        [str(direct_bin), str(bad_h_path), "--max-w", "2", "--threads", "1"],
        capture_output=True,
        text=True,
        check=False,
    )
    require(r1.returncode == 2, f"Negative control FAILED: Engine 1 rc={r1.returncode} != 2 on non-Hermitian tamper")
    require(r2.returncode == 2, f"Negative control FAILED: Engine 2 rc={r2.returncode} != 2 on non-Hermitian tamper")

    # 2. Single-entry non-commuting tamper on GF(7) baseline
    rows_bad = [{"x": r["x"][:], "z": r["z"][:]} for r in base_entry["H_gf7"]]
    rows_bad[0]["x"][0] = (rows_bad[0]["x"][0] + 1) % 7
    py_rej_7 = False
    try:
        verify_gf7_symplectic_and_rank(rows_bad, 10)
    except ValueError:
        py_rej_7 = True
    require(py_rej_7, "Negative control FAILED: Python accepted non-commuting GF(7) tamper")
    bad_7_path = work_dir / "tamper_non_commuting_gf7.txt"
    write_gf7_matrix_file(bad_7_path, rows_bad, 10)
    r1_7 = subprocess.run(
        [str(mac_bin), str(bad_7_path), "--gf7", "--threads", "1"],
        capture_output=True,
        text=True,
        check=False,
    )
    r2_7 = subprocess.run(
        [str(direct_bin), str(bad_7_path), "--gf7", "--max-w", "2", "--threads", "1"],
        capture_output=True,
        text=True,
        check=False,
    )
    require(r1_7.returncode == 2, f"Negative control FAILED: Engine 1 --gf7 rc={r1_7.returncode} != 2")
    require(r2_7.returncode == 2, f"Negative control FAILED: Engine 2 --gf7 rc={r2_7.returncode} != 2")

    # 3. Dropped-row subcode of baseline [[10, 2, 5]]_7 -> [[10, 3, d_drop]]_7 with d_drop < 5
    rows_drop = [{"x": r["x"][:], "z": r["z"][:]} for r in base_entry["H_gf7"][:-1]]
    verify_gf7_symplectic_and_rank(rows_drop, 10)
    drop_path = work_dir / "tamper_dropped_row_gf7.txt"
    write_gf7_matrix_file(drop_path, rows_drop, 10)
    e1_drop = run_engine_macwilliams(mac_bin, drop_path, threads=threads, gf7_mode=True)
    A_drop = e1_drop["A"]
    B_drop = macwilliams_q49_prefix(A_drop, 10, 5, 7**7)
    d_drop = next(w for w in range(1, 6) if B_drop[w] > A_drop[w])
    require(1 <= d_drop < 5, f"Dropped-row baseline expected d < 5, got {d_drop}")
    e2_drop = run_engine_direct(
        direct_bin,
        drop_path,
        max_w=d_drop,
        threads=threads,
        find_witness=False,
        gf7_mode=True,
    )
    e2_log_match = e2_drop["logical_counts"] == [B_drop[w] - A_drop[w] for w in range(1, d_drop + 1)]
    e2_stab_match = e2_drop["stab_counts"] == A_drop[1 : d_drop + 1]
    require(e2_log_match and e2_stab_match, "Dropped-row baseline dual-engine mismatch")

    return {
        "non_hermitian_tamper_rejected_python": True,
        "non_hermitian_tamper_rejected_engine1": True,
        "non_hermitian_tamper_rejected_engine2": True,
        "non_commuting_gf7_tamper_rejected_python": True,
        "non_commuting_gf7_tamper_rejected_engine1": True,
        "non_commuting_gf7_tamper_rejected_engine2": True,
        "dropped_row_baseline_n": 10,
        "dropped_row_baseline_k": 3,
        "dropped_row_baseline_d": d_drop,
        "dropped_row_dual_engine_match": True,
    }


def certify_all(
    F: GF49,
    pin: dict[str, Any],
    prior: dict[str, Any],
    rec_doc: dict[str, Any],
    *,
    threads: int,
) -> dict[str, Any]:
    ct_cells, cand_pages, excl_std, excl_cons = validate_pins_and_recompute_prior_art(pin, prior)
    baselines, primaries = validate_records_doc(F, rec_doc, pin, ct_cells, cand_pages, excl_std, excl_cons)

    with tempfile.TemporaryDirectory(prefix="qc_q7_p2_cert_") as td:
        work_dir = Path(td)
        mac_bin, direct_bin = compile_engines(work_dir)

        # Live PG(4, 49) coverage of E_5 \ {P_inf} (63 affine points) -> 80 uncovered points
        aff_cols = elliptic_e5_affine_columns(F)
        e5_minus_inf_mat = [[aff_cols[c][row] for c in range(63)] for row in range(5)]
        e5_minus_inf_path = work_dir / "e5_minus_inf_63.txt"
        write_gf49_matrix_file(e5_minus_inf_path, e5_minus_inf_mat)
        e5_minus_inf_res = run_engine_pg4_complete(direct_bin, e5_minus_inf_path, threads=threads)
        require(
            e5_minus_inf_res["missing"] == 80 and e5_minus_inf_res["complete"] is False,
            f"Expected 80 uncovered points for E_5 \\ {{P_inf}}, got {e5_minus_inf_res['missing']}",
        )

        # Verify all 4 exterior points of rec_67_57_5 appear among the 80 uncovered points of E_5 \ {P_inf}
        uncov_set = {tuple(pt) for pt in e5_minus_inf_res["uncovered_points"]}
        for pt in EXTERIOR_POINTS_BY_N[67]:
            require(tuple(pt) in uncov_set, f"Exterior point {pt} not in uncovered set of E_5 \\ {{P_inf}}")

        certs: list[dict[str, Any]] = []
        for entry in rec_doc["records"]:
            cid = entry["id"]
            role = entry["role"]
            n, k, s, d = entry["n"], entry["k"], entry["s"], entry["d"]
            t_lo, t_hi = ct_cells[(n, k)]

            if not entry["f49_linear"]:
                H7 = entry["H_gf7"]
                symp_info = verify_symplectic_conversions_gf7(H7, n)
                mat_path = work_dir / f"{cid}.txt"
                write_gf7_matrix_file(mat_path, H7, n)
                e1 = run_engine_macwilliams(mac_bin, mat_path, threads=threads, gf7_mode=True)
                A = e1["A"]
                total_stab = 7**s
                require(e1["total_stabilizers"] == total_stab and sum(A) == total_stab and A[0] == 1,
                        f"{cid}: Engine 1 total stabilizer mismatch")
                B_prefix = macwilliams_q49_prefix(A, n, d, total_stab)
                require(A[1:d] == B_prefix[1:d] and B_prefix[d] > A[d],
                        f"{cid}: MacWilliams distance check failed for d={d}")
                e2 = run_engine_direct(direct_bin, mat_path, max_w=d - 1, threads=threads, find_witness=True, gf7_mode=True)
                require(
                    e2["stab_counts"] == A[1:d] and e2["logical_counts"] == [0] * (d - 1),
                    f"{cid}: Engine 2 --gf7 disagrees with Engine 1",
                )
                wit = e2["witness"]
                require(
                    isinstance(wit, dict)
                    and wit.get("weight") == d
                    and verify_witness_gf7_python(H7, wit["x"], wit["z"], expected_w=d),
                    f"{cid}: Engine 2 --gf7 witness failed independent Python check",
                )
                min_stab_wt = next(w for w in range(1, n + 1) if A[w] > 0)
                certs.append(
                    {
                        "id": cid,
                        "role": role,
                        "f49_linear": False,
                        "n": n,
                        "k": k,
                        "r": None,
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
                        "symplectic_conversions": symp_info,
                        "engine1_mode": "gf7",
                        "engine1_total_stabilizers": total_stab,
                        "engine1_projective_visited": (total_stab - 1) // 6,
                        "engine1_A_below_d": A[1:d],
                        "engine1_B_below_d": B_prefix[1:d],
                        "engine1_A_d": A[d],
                        "engine1_B_d": B_prefix[d],
                        "engine1_logicals_at_d": B_prefix[d] - A[d],
                        "engine1_A_full": A,
                        "engine2_mode": "gf7",
                        "engine2_max_w": d - 1,
                        "engine2_stab_counts_below_d": e2["stab_counts"],
                        "engine2_logical_counts_below_d": e2["logical_counts"],
                        "engine2_witness": {"weight": wit["weight"], "x": wit["x"], "z": wit["z"]},
                        "pg4_49_missing": None,
                        "pg4_49_complete": None,
                        "dual_engine_agreement": True,
                    }
                )
            else:
                r = entry["r"]
                H = entry["H_gf49"]
                symp_info = verify_symplectic_conversions_f49(F, H)
                mat_path = work_dir / f"{cid}.txt"
                write_gf49_matrix_file(mat_path, H)

                e1 = run_engine_macwilliams(mac_bin, mat_path, threads=threads, gf7_mode=False)
                A = e1["A"]
                total_stab = 49**r
                require(e1["total_stabilizers"] == total_stab and sum(A) == total_stab and A[0] == 1,
                        f"{cid}: Engine 1 total stabilizer mismatch")
                B_prefix = macwilliams_q49_prefix(A, n, d, total_stab)
                require(A[1:d] == B_prefix[1:d] and B_prefix[d] > A[d],
                        f"{cid}: MacWilliams distance check failed for d={d}")

                e2 = run_engine_direct(direct_bin, mat_path, max_w=d - 1, threads=threads, find_witness=True, gf7_mode=False)
                require(
                    e2["stab_counts"] == A[1:d] and e2["logical_counts"] == [0] * (d - 1),
                    f"{cid}: Engine 2 disagrees with Engine 1 below d={d}",
                )
                wit = e2["witness"]
                require(
                    isinstance(wit, dict)
                    and wit.get("weight") == d
                    and verify_witness_f49_python(F, H, wit["pos"], wit["val"], expected_w=d),
                    f"{cid}: Engine 2 witness failed independent Python verification",
                )

                pg4_missing: int | None = None
                pg4_complete: bool | None = None
                if r == 5:
                    pg4_res = run_engine_pg4_complete(direct_bin, mat_path, threads=threads)
                    pg4_missing = pg4_res["missing"]
                    pg4_complete = pg4_res["complete"]
                    require(
                        pg4_missing == EXPECTED_PG4_MISSING_BY_N[n]
                        and pg4_complete is entry["construction_meta"]["complete_in_pg4_49"],
                        f"{cid}: live PG(4, 49) missing={pg4_missing} disagrees with expected {EXPECTED_PG4_MISSING_BY_N[n]}",
                    )

                min_stab_wt = next(w for w in range(1, n + 1) if A[w] > 0)
                certs.append(
                    {
                        "id": cid,
                        "role": role,
                        "f49_linear": True,
                        "n": n,
                        "k": k,
                        "r": r,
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
                        "symplectic_conversions": symp_info,
                        "engine1_mode": "f49",
                        "engine1_total_stabilizers": total_stab,
                        "engine1_projective_visited": (total_stab - 1) // 48,
                        "engine1_A_below_d": A[1:d],
                        "engine1_B_below_d": B_prefix[1:d],
                        "engine1_A_d": A[d],
                        "engine1_B_d": B_prefix[d],
                        "engine1_logicals_at_d": B_prefix[d] - A[d],
                        "engine1_A_full": A,
                        "engine2_mode": "f49",
                        "engine2_max_w": d - 1,
                        "engine2_stab_counts_below_d": e2["stab_counts"],
                        "engine2_logical_counts_below_d": e2["logical_counts"],
                        "engine2_witness": {"w": wit["weight"], "pos": wit["pos"], "val": wit["val"]},
                        "pg4_49_missing": pg4_missing,
                        "pg4_49_complete": pg4_complete,
                        "dual_engine_agreement": True,
                    }
                )

        # Negative controls using baseline + rec_64_54_5
        rec_64_5 = next(e for e in primaries if e["id"] == "rec_64_54_5")
        tamper = run_negative_controls(F, mac_bin, direct_bin, work_dir, baselines[0], rec_64_5, threads=threads)

    return {
        "schema_version": 1,
        "q": 7,
        "field": "GF(49)",
        "n_max": 100,
        "cutoff_date": EXPECTED_CUTOFF_DATE,
        "codetables_table_url": EXPECTED_TABLE_URL,
        "codetables_pin_html_sha256": pin["table_html_sha256"],
        "codetables_pin_json_sha256": sha256_file_strict(PIN_PATH, root=REPO_ROOT),
        "baseline_html_sha256": pin["baseline_html_sha256"],
        "prior_art_pin_sha256": sha256_file_strict(PRIOR_PATH, root=REPO_ROOT),
        "records_json_sha256": sha256_file_strict(RECORDS_PATH, root=REPO_ROOT),
        "phase1_certificates_sha256": EXPECTED_PHASE1_CERTS_SHA256,
        "engine_sources": {
            "scripts/codetables_q7_phase2_macwilliams.c": sha256_file_strict(MAC_SRC, root=REPO_ROOT),
            "scripts/codetables_q7_phase2_direct.c": sha256_file_strict(DIRECT_SRC, root=REPO_ROOT),
        },
        "compiler_flags": list(STRICT_CFLAGS),
        "prior_art_source_count": len(prior["sources"]),
        "prior_art_standard_cells": prior["excluded_cells_standard_count"],
        "prior_art_ultra_conservative_cells": prior["excluded_cells_ultra_conservative_count"],
        "expected_baseline_count": len(baselines),
        "expected_record_count": len(primaries),
        "mutual_independence_verified": True,
        "zero_prior_art_overlap_verified": True,
        "pg4_49_coverage": {
            "projective_points": PG4_PROJECTIVE_POINTS,
            "e5_n": 64,
            "e5_missing": 0,
            "e5_complete": True,
            "e5_minus_p_inf_n": 63,
            "e5_minus_p_inf_missing": e5_minus_inf_res["missing"],
            "e5_minus_p_inf_complete": e5_minus_inf_res["complete"],
            "complete_4col_independent_lengths": [64, 67, 68, 69],
        },
        "tamper_controls": tamper,
        "certificates": certs,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--threads", type=int, default=3)
    parser.add_argument("--check", action="store_true", help="Verify committed records.json and certificates.json read-only")
    args = parser.parse_args(argv)
    require(1 <= args.threads <= 4, f"--threads must be in 1..4, got {args.threads}")

    F = GF49()
    pin = strict_json_load(PIN_PATH, root=REPO_ROOT)
    prior = strict_json_load(PRIOR_PATH, root=REPO_ROOT)

    if args.check:
        rec_doc = strict_json_load(RECORDS_PATH, root=REPO_ROOT)
        committed_certs = strict_json_load(CERTS_PATH, root=REPO_ROOT)
        fresh_certs = certify_all(F, pin, prior, rec_doc, threads=args.threads)
        require(
            _strict_type_eq(committed_certs, fresh_certs),
            "CHECK FAIL: recomputed certificates.json disagrees with committed data/codetables_q7_phase2/certificates.json",
        )
        print(
            f"CHECK PASS: verified {fresh_certs['expected_record_count']} mutually independent exact-optimal "
            f"q=7 Phase 2 records + {fresh_certs['expected_baseline_count']} live baseline, "
            f"0 prior-art collisions ({fresh_certs['prior_art_standard_cells']} std / "
            f"{fresh_certs['prior_art_ultra_conservative_cells']} ultra-cons), "
            f"dual C11 UBSan engines + negative controls + PG(4,49) completeness verified."
        )
        return 0

    rec_doc = build_phase2_records_doc(F, pin)
    write_text_lf_atomic(RECORDS_PATH, json.dumps(rec_doc, indent=2, sort_keys=True) + "\n")
    certs_doc = certify_all(F, pin, prior, rec_doc, threads=args.threads)
    write_text_lf_atomic(CERTS_PATH, json.dumps(certs_doc, indent=2, sort_keys=True) + "\n")
    print(
        f"CERTIFIED {certs_doc['expected_record_count']} exact-optimal q=7 Phase 2 records + "
        f"{certs_doc['expected_baseline_count']} live baseline -> {CERTS_PATH}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
