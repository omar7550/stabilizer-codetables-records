#!/usr/bin/env python3
"""Offline dual-engine exact certifier for Ququart (q=4, GF(16) / GF(4)-additive) codetables.de Phase 2.

Certifies 36 mutually independent pure stabilizer records for 65 <= n <= 100 plus the live
verbatim [[10, 2, 4]]_4 codetables.de baseline:
  - 2 exact-optimal GF(4)-additive closures breaking the n = 64 Bierbrauer-Edel ceiling via the
    P^1(GF(64)) Extended Reed-Solomon Subspace Construction + GF(4) symplectic weight lifting:
      * rec_65_60_3: [[65, 60, 3]]_4 (s4 = 5, [2, 3] -> 3, complete partial line spread in PG(4, 4))
      * rec_65_54_5: [[65, 54, 5]]_4 (s4 = 11, [4, 5] -> 5, complete 4-independent line-set in PG(10, 4))
  - 34 contiguous pure GF(16)-linear Hermitian records spanning 67 <= n <= 100 (r = 8,
    [[67, 51, 6]]_4 through [[100, 84, 6]]_4) from the Fermat-prime [257, 249, 6]_{16} cyclic code
    (N = 257 = 16^2 + 1, defining cosets {1, 15}) + Frobenius-orbit Hermitian weight lifting.

Zero ast.Assert, zero floats, strict LF-only/no-symlink/no-duplicate-key JSON I/O, strict ISO C11
UBSan dual-engine verification (Engine 1 bit-sliced MacWilliams + Engine 2 direct syndrome MITM
with explicit logical witnesses & live PG(4, 4) / PG(10, 4) projective line-completeness scans).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data" / "codetables_q4_phase2"
PIN_PATH_DEFAULT = DATA_DIR / "codetables_q4_phase2_pin.json"
PRIOR_ART_PATH_DEFAULT = DATA_DIR / "prior_art_pin.json"
RECORDS_PATH_DEFAULT = DATA_DIR / "records.json"
CERTS_PATH_DEFAULT = DATA_DIR / "certificates.json"
PHASE1_CERTS_PATH = REPO_ROOT / "data" / "codetables_q4" / "certificates.json"
MAC_C_PATH = REPO_ROOT / "scripts" / "codetables_q4_phase2_macwilliams.c"
DIRECT_C_PATH = REPO_ROOT / "scripts" / "codetables_q4_phase2_direct.c"

COMPILER_FLAGS: tuple[str, ...] = (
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

EXPECTED_TABLE_URL = "https://www.codetables.de/QECC/Tables_color.php?q=16&n0=1&n1=100&k0=0&k1=100"
EXPECTED_TABLE_HTML_SHA256 = "6a69d743f623e0eabcfd465f47909332be7c554e78470e03c61c31539e93129b"
EXPECTED_TABLE_LAST_CHANGE = "23.05.2024"
EXPECTED_BASELINE_URL = "https://www.codetables.de/QECC/QECC.php?q=16&n=10&k=2"
EXPECTED_BASELINE_HTML_SHA256 = "f4f7f2a23bdb0613af60382654529d426a855392b1f18f59fca0d8a5e9fee536"
EXPECTED_BASELINE_LAST_MODIFIED = "2010-05-06"
EXPECTED_BASELINE_FOOTER_LAST_CHANGE = "10.06.2024"
EXPECTED_CUTOFF_DATE = "2026-12-08"
REQUIRED_PHASE1_SOURCE_ID = "qc_lab_codetables_q4_phase1"
EXPECTED_PHASE1_CERTS_SHA256 = "989f6ad2d1d8943fc5a8b854ff901049ec561985a6af3634916431465f97dbc2"
EXPECTED_PHASE1_TRIPLES: tuple[tuple[int, int, int], ...] = (
    (16, 2, 7),
    (17, 2, 7),
    (20, 8, 6),
    (21, 3, 8),
    (21, 5, 7),
    (21, 8, 6),
    (22, 4, 8),
    (22, 6, 7),
    (31, 21, 5),
)

EXPECTED_PRIOR_ART_SOURCE_SPECS: dict[str, dict[str, Any]] = {
    "hashimoto_qecc_codetables_2026": {
        "extracted_n_le_100_count": 52,
        "beating_codetables_count": 52,
        "triples_sha256": "fd4c027db3a425cfa2b0ea82a442990c5949195f4c942914dbd9cbc859adf465",
        "upstream_key": "impact_report_sha256",
        "upstream_sha256": "22270d6ba3e2446f1ee3ced051308a2cc9a064a690b3708fe79c2633a1dbae35",
    },
    "joangorting_qecc_f16_hermitian_2026": {
        "extracted_n_le_100_count": 2,
        "beating_codetables_count": 2,
        "triples_sha256": "acfaff407f9203dd76bcf6e13664661e85e9b494b6883a075d2005b9bbd687d1",
        "upstream_key": "sha256sums_sha256",
        "upstream_sha256": "ed1855e0c5ee6e1f661f6cbe9abe87027b118e6d514436ac209824a0855c2b01",
    },
    "certbounds_and_zenodo_24613225": {
        "extracted_n_le_100_count": 6,
        "beating_codetables_count": 3,
        "triples_sha256": "09eca9ee8b56bf8effd7daf673030975bcf6b88a0d25cda6912b5c3097857281",
        "upstream_key": "claim_sha256",
        "upstream_sha256": "f4b3c05c5545cda43fdd734b1c927eaf13ba2f942908b4c2524dd8c921d08e8d",
    },
    "arxiv_2405_15057v2": {
        "extracted_n_le_100_count": 91,
        "beating_codetables_count": 0,
        "triples_sha256": "5e371f449d3c02c9242b6f63ff11434ab742465f4314378fde7ae32102378404",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "a2440762f2c03a7089bd2ad36fcc151ebc4fb634312f8f20dfb637222f7a87d7",
    },
    "arxiv_2408_15558v1": {
        "extracted_n_le_100_count": 1,
        "beating_codetables_count": 0,
        "triples_sha256": "0bb263299c60742d35498def4e1313c752c6e0d5d9cceb7f98abbe9ca32504a1",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "6d652b224ac18d2f938399c94b881bf6e6ec3f27ff1f47b8c1665c990bd5a5c7",
    },
    "arxiv_2512_17128v1": {
        "extracted_n_le_100_count": 3,
        "beating_codetables_count": 0,
        "triples_sha256": "947462db268f7a815094d3e082b3a6d5559725eab4815e20133391904986a7d3",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "5c434a8c2d5a9f66efedbf2202ba6828390c76f8db95eb5361f0bd58134b252a",
    },
    "arxiv_2606_14253v1": {
        "extracted_n_le_100_count": 14,
        "beating_codetables_count": 0,
        "triples_sha256": "2920ec9fdde8c1e30ff3c2f141d553122836277ae4d628d0e5c5cff619e949df",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "073b2b531bbedb5c08ac9d9b64db282178193007c4357325b2cd2a0453f63780",
    },
    "arxiv_2607_12242v3": {
        "extracted_n_le_100_count": 2,
        "beating_codetables_count": 0,
        "triples_sha256": "accf799d942e707cc745d5490dd4992ed6d14fa10a0ad04b2f8cef577d1a65b6",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "86a19f6c1288652e16a552cf33405d5d7a612d5819f22e86b1bf3003f6555638",
    },
    "arxiv_2608_21852v1": {
        "extracted_n_le_100_count": 11,
        "beating_codetables_count": 0,
        "triples_sha256": "0c7300ba2b292b8ec9517412a3b7cfc1f63c9e668304debda519dd9ed2de07d3",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "80e8fbddfc500db72ce3d2954d1b10ab367b18188d232a4f2063ea62f8aefe9a",
    },
    "arxiv_2609_22503v1": {
        "extracted_n_le_100_count": 2,
        "beating_codetables_count": 0,
        "triples_sha256": "c05db95dfe73d3cc3033d5430f3681efc0ae579063efc7fd0115c0262505dd63",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "a73044829e44cba2853e601469b499714c97ca529904adee5e6bcee94faaefcf",
    },
    "arxiv_2612_07093v1": {
        "extracted_n_le_100_count": 1,
        "beating_codetables_count": 0,
        "triples_sha256": "9c10dcdf7832bb32ab50c2c91c0234733beeb171b6b469809edd899116590cab",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "64c4298e2835fb3c2a1adc632bcf4b88325ef92ab45dac9a431485b45a2e65b2",
    },
    REQUIRED_PHASE1_SOURCE_ID: {
        "extracted_n_le_100_count": 9,
        "beating_codetables_count": 9,
        "triples_sha256": "44c10fe3c225322dd3d2b521d593bd559fcf3ced367e8b85a095d04b9fa54065",
        "upstream_key": "certificates_sha256",
        "upstream_sha256": EXPECTED_PHASE1_CERTS_SHA256,
    },
}

EXPECTED_CANDIDATE_PAGES: dict[str, tuple[int, int, str, str]] = {
    "65,60": (2, 3, "f2b14cbbba9d6050d1f90e74424791c180e637c3529d941014d4e6cb07ed9b18", "2024-04-16"),
    "65,54": (4, 5, "56d44336733cecdb1737725d1acf9534138cb0cf293c921782c359ffab1e6484", "2024-04-16"),
    "67,51": (5, 8, "820b2ddbd0ac935f84d890e3c49ea0a9216fb71f4cebe78c96a00d0964d1d303", "2024-04-15"),
    "68,52": (5, 8, "da2db07a40e97881114311914acc10b3d05d12d709b3fb6cb6bc72b56b680efa", "2024-04-15"),
    "69,53": (5, 8, "f5a6e354d639126496d52053d89679938d549686f73d9f09e7ef2d57e9798615", "2024-04-15"),
    "70,54": (5, 8, "9792bd1d52bebd1b99b48035161ec58fce54aaed6077702338a66778ea6c735d", "2024-05-13"),
    "71,55": (5, 8, "516091a83f7a066c810fa79b9d13ca9c42b059c0c379de37c57dc7354015aa8d", "2024-05-13"),
    "72,56": (5, 8, "1544f9c2606ea9981c444a9d04c2fde0da617d4ec3e2778e6018c263e5af63b9", "2024-05-13"),
    "73,57": (5, 8, "c93c21a531257cdb9682f3bc95cd0c0bb69a75943d6d8409ecc87fd6c4bc5a06", "2024-05-13"),
    "74,58": (5, 8, "c2dc0f612e63c3a56271e5848a5f830ef2d242eacbbc85a205f84278dcfa7477", "2024-05-13"),
    "75,59": (5, 8, "e924c2fe212e1d5e3dc1735b269b18593394a2fd9be90372737b2717df4a3380", "2024-05-13"),
    "76,60": (5, 8, "8f2ab0f8bb8abb3d89188125a064787a521c6e90e72f52a82335b6970d6d74e8", "2024-05-13"),
    "77,61": (5, 8, "80a50b280bda0657b3d2cb392b284e84a2a5e965532c5dc5d3781c6fef31ab52", "2024-05-13"),
    "78,62": (5, 7, "a6f10facd402ba0b886e3396b90bc4ce24e4f0076386f163b5723b52b15aa81b", "2024-05-13"),
    "79,63": (5, 7, "92e6b2fb01a3d8582570a71470b854fa1689df8e350a8ff36507b108cf6af9a4", "2024-05-13"),
    "80,64": (5, 7, "251aaa647b5f0f8399fbaa9beb9a89b38eea77251982a2e90b556df45479e661", "2024-05-13"),
    "81,65": (5, 7, "28e89a9aceabc7cf709269982e6af1538153d567f9d7bd7249e83b95bd8bd22e", "2024-05-13"),
    "82,66": (5, 7, "3f56b9fc79d19f166174b62882120ad924105638bd79890dfe48a84349052cb7", "2024-05-13"),
    "83,67": (5, 7, "cae79f06158c0f2f7774413123c94d9ba00d9a230cbb26852b074c9f501a37bd", "2024-05-13"),
    "84,68": (5, 7, "f2ef8eb3d743a123452bd0c836f1990c8f2aa6961f0e045d0b153fc831753d26", "2024-05-13"),
    "85,69": (5, 7, "5d8352f376e308757667425bc9275e868ae947a55552194d7397a164a0f3d321", "2024-04-17"),
    "86,70": (5, 7, "618f0553b5199cc78eb04c78f6d32326ee2d840725e1a86fb9653e568c4990da", "2024-04-17"),
    "87,71": (5, 7, "deb8e9015447b692ca22d99eddff001a97f41e9d765a14f9e81676aa1c414ac3", "2024-04-17"),
    "88,72": (5, 7, "eb6b52051ec7bfc2f387b7dd6b6d0d0443a278f5634433b58e66385e01c8ffa4", "2024-04-17"),
    "89,73": (5, 7, "ff48079b8deae041b49df1b2bd256bed54601e98de1638f68c97bfa4c7a81cac", "2024-05-13"),
    "90,74": (5, 7, "9102e08ed0592d424a8c22ce521dea3174a964e4bb0cd189332fdd83060d9742", "2024-05-13"),
    "91,75": (5, 7, "a312f06b00d047272ee88a909f79d75b398ed0182e9ca7d7bdab90c7e995862e", "2024-05-13"),
    "92,76": (5, 7, "5b824a53a6b4b64e41f3b9c34aae0d1bbd7032e56834e8093e73d88e29c66548", "2024-05-13"),
    "93,77": (5, 7, "ac0be0c57b9c11d123829bc762544d62b44d16392352c1a94345fac893ca50a0", "2024-05-13"),
    "94,78": (5, 7, "d3bc09647f00539e8927db4a48e7861e4e5414edfa1143fb0e81717d1474c1f0", "2024-05-13"),
    "95,79": (5, 7, "c5b9306de5abcce53df331bfe27b314cef086e329549bfcfb6243393ffd69e2c", "2024-05-13"),
    "96,80": (5, 7, "0d7ef3e90b139066ae1f3c381f182b5729877e6b7abbe76953cf03a73d4bcbbb", "2024-05-13"),
    "97,81": (5, 7, "4ff3ff1eaf73e52d459a7d502bc9a8f967f5f743a0f8c0e1196a9ba3634c90fb", "2024-05-13"),
    "98,82": (5, 7, "f51150de96b83599b75e71ecae9e47c85818ac01c65a2f746a0aa8504e398d25", "2024-05-13"),
    "99,83": (5, 7, "8214015df71e580bff204c3ff13e1a0d6a20f356ee705549889700249aff468b", "2024-05-13"),
    "100,84": (5, 7, "d633423c51513ff916e38dc1d5be626773625426e9cf5dd2785302da9f6fe0ef", "2024-05-13"),
}

P1_GF64_WEIGHTS_T1: tuple[int, ...] = (1, 2, 2, 2, 2, 2, 3, 1, 2, 1, 2, 3, 2, 1, 2, 3, 1, 1, 2, 1, 2, 1, 1, 2, 3, 3, 2, 3, 3, 2, 1, 2, 3, 2, 1, 3, 3, 3, 1, 1, 1, 1, 3, 2, 3, 3, 2, 1, 3, 3, 3, 3, 2, 3, 1, 3, 1, 1, 3, 3, 2, 1, 1, 1, 2)
P1_GF64_WEIGHTS_T3: tuple[int, ...] = (3, 3, 3, 2, 2, 2, 3, 1, 1, 2, 2, 1, 3, 2, 1, 3, 3, 1, 2, 1, 3, 1, 3, 3, 1, 1, 2, 2, 1, 3, 3, 2, 2, 1, 1, 1, 2, 1, 2, 1, 3, 1, 2, 2, 1, 1, 3, 2, 3, 3, 1, 2, 3, 3, 2, 2, 2, 2, 3, 1, 3, 1, 1, 2, 2)

FERMAT_257_R8_SPECS: dict[int, tuple[str, tuple[int, ...], tuple[int, ...]]] = {
    67: ("orbs2", (0, 52, 55, 86, 97, 20, 22, 127, 44, 34, 93, 84, 54, 70, 32, 57, 58, 36, 64, 9, 16, 33, 56, 82, 3, 67, 18, 111, 118, 38, 112, 105, 4, 76), (3, 2, 3, 1, 1, 2, 3, 3, 1, 2, 2, 1, 2, 1, 2, 2, 1, 2, 1, 1, 2, 2, 2, 1, 3, 2, 3, 2, 2, 1, 1, 3, 1, 1)),
    68: ("orbs2", (48, 89, 39, 64, 124, 75, 98, 2, 24, 87, 50, 70, 65, 120, 100, 30, 22, 66, 46, 43, 116, 79, 9, 125, 109, 80, 41, 12, 42, 110, 13, 55, 10, 91), (1, 2, 2, 3, 2, 2, 1, 1, 2, 2, 2, 1, 3, 1, 3, 3, 1, 3, 3, 3, 1, 3, 3, 3, 2, 2, 1, 2, 3, 2, 3, 1, 2, 1)),
    69: ("orbs4", (0, 74, 37, 5, 45, 120, 73, 9, 20, 55, 2, 54, 53, 25, 28, 1, 36, 7), (2, 3, 3, 1, 1, 2, 2, 2, 1, 3, 1, 1, 2, 3, 3, 1, 3, 2)),
    70: ("orbs2", (105, 6, 5, 28, 33, 102, 123, 26, 120, 51, 1, 14, 13, 112, 16, 15, 107, 73, 41, 74, 67, 75, 42, 35, 92, 108, 128, 78, 117, 43, 111, 125, 124, 118, 50), (1, 1, 2, 2, 1, 1, 2, 1, 2, 2, 2, 2, 2, 3, 1, 1, 2, 3, 3, 3, 2, 3, 1, 3, 2, 3, 3, 2, 2, 2, 2, 2, 2, 2, 1)),
    71: ("orbs2", (0, 18, 82, 66, 34, 128, 127, 47, 67, 85, 89, 105, 2, 32, 86, 39, 21, 90, 95, 36, 5, 107, 9, 60, 73, 63, 92, 41, 58, 119, 27, 79, 16, 124, 42, 126), (1, 2, 1, 3, 3, 3, 1, 1, 3, 1, 1, 2, 1, 1, 2, 2, 1, 2, 2, 3, 1, 3, 3, 1, 1, 1, 1, 3, 3, 1, 1, 1, 3, 3, 3, 1)),
    72: ("orbs8", (37, 38, 39, 41, 42, 43, 45, 86, 90), (2, 3, 1, 1, 2, 3, 2, 1, 1)),
    73: ("orbs8", (0, 2, 3, 5, 6, 7, 9, 10, 11, 13), (1, 2, 3, 3, 2, 1, 1, 3, 1, 2)),
    74: ("orbs2", (46, 62, 42, 74, 64, 53, 94, 48, 31, 51, 109, 6, 2, 86, 114, 47, 117, 93, 52, 96, 102, 100, 14, 21, 3, 77, 95, 119, 39, 106, 23, 127, 113, 71, 43, 67, 32), (3, 1, 2, 1, 1, 2, 2, 2, 2, 1, 1, 1, 1, 3, 2, 2, 3, 2, 3, 1, 3, 3, 1, 2, 3, 2, 1, 1, 1, 2, 3, 2, 1, 2, 2, 1, 2)),
    75: ("orbs2", (0, 4, 127, 82, 33, 113, 8, 58, 44, 78, 16, 93, 55, 81, 3, 96, 38, 103, 73, 122, 86, 105, 64, 110, 60, 53, 14, 36, 114, 51, 59, 23, 125, 1, 62, 99, 39, 47), (1, 1, 1, 2, 2, 1, 1, 3, 2, 1, 2, 2, 2, 2, 2, 2, 3, 2, 2, 1, 2, 3, 2, 2, 1, 2, 2, 2, 1, 1, 3, 1, 3, 1, 2, 1, 1, 1)),
    76: ("orbs4", (43, 3, 20, 18, 104, 39, 58, 73, 69, 30, 105, 120, 15, 53, 10, 29, 21, 23, 56), (3, 3, 2, 3, 3, 1, 3, 3, 3, 1, 3, 3, 3, 2, 1, 2, 1, 1, 2)),
    77: ("orbs4", (0, 70, 43, 18, 28, 36, 52, 56, 72, 44, 23, 38, 8, 57, 12, 104, 69, 88, 5, 22), (2, 2, 1, 2, 3, 1, 1, 1, 1, 2, 1, 3, 2, 1, 1, 3, 1, 1, 1, 2)),
    78: ("orbs2", (9, 121, 60, 108, 31, 68, 14, 64, 6, 29, 13, 46, 90, 109, 82, 57, 86, 8, 49, 11, 76, 119, 54, 24, 92, 5, 53, 74, 115, 95, 59, 112, 55, 98, 3, 32, 4, 128, 120), (1, 1, 1, 2, 1, 2, 3, 2, 1, 1, 3, 2, 2, 1, 2, 3, 2, 2, 2, 1, 2, 1, 3, 1, 3, 2, 3, 3, 1, 3, 3, 1, 1, 3, 2, 3, 2, 3, 2)),
    79: ("orbs2", (0, 2, 9, 126, 71, 16, 66, 99, 48, 20, 87, 120, 79, 1, 105, 93, 101, 82, 17, 6, 51, 21, 22, 97, 78, 88, 3, 10, 102, 63, 54, 118, 36, 23, 62, 60, 114, 18, 15, 74), (2, 3, 1, 2, 1, 1, 3, 3, 2, 2, 3, 2, 2, 3, 1, 1, 3, 2, 1, 1, 1, 2, 1, 3, 2, 2, 2, 3, 3, 3, 2, 1, 2, 3, 3, 1, 2, 3, 2, 3)),
    80: ("orbs8", (10, 11, 13, 14, 15, 18, 19, 21, 22, 23), (3, 3, 2, 2, 1, 3, 2, 2, 1, 2)),
    81: ("orbs8", (0, 2, 3, 5, 6, 7, 9, 10, 11, 13, 14), (1, 2, 3, 2, 2, 2, 1, 1, 1, 2, 3)),
    82: ("orbs2", (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41), (3, 1, 2, 1, 1, 3, 2, 1, 2, 2, 1, 3, 3, 2, 3, 2, 2, 1, 3, 1, 2, 3, 1, 2, 1, 2, 2, 1, 3, 3, 3, 2, 1, 2, 3, 3, 3, 1, 2, 1, 3)),
    83: ("orbs2", (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41), (3, 1, 2, 2, 2, 2, 1, 1, 3, 1, 1, 2, 3, 2, 3, 1, 1, 3, 2, 3, 3, 1, 3, 2, 1, 1, 1, 2, 3, 1, 1, 2, 1, 3, 2, 3, 1, 1, 2, 3, 3, 2)),
    84: ("orbs4", (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 18, 19, 20, 21, 22, 23), (2, 1, 3, 2, 2, 1, 1, 2, 2, 2, 1, 3, 1, 1, 2, 1, 3, 1, 1, 3, 1)),
    85: ("orbs4", (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 18, 19, 20, 21, 22, 23), (1, 2, 2, 1, 1, 1, 1, 2, 1, 3, 2, 3, 3, 2, 3, 1, 1, 1, 2, 1, 2, 1)),
    86: ("orbs2", (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43), (2, 1, 1, 3, 1, 3, 3, 1, 1, 3, 1, 3, 1, 2, 1, 2, 1, 3, 1, 1, 2, 3, 2, 2, 2, 3, 3, 3, 1, 2, 3, 1, 3, 1, 2, 3, 1, 2, 2, 3, 1, 2, 3)),
    87: ("orbs2", (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43), (2, 1, 2, 3, 1, 2, 2, 3, 2, 1, 2, 2, 2, 1, 2, 1, 3, 1, 2, 2, 2, 2, 1, 1, 2, 3, 3, 3, 1, 2, 1, 3, 3, 2, 2, 2, 2, 1, 1, 1, 1, 3, 1, 3)),
    88: ("orbs8", (2, 3, 5, 6, 7, 9, 10, 11, 13, 14, 15), (3, 3, 3, 3, 3, 1, 3, 1, 3, 1, 2)),
    89: ("orbs8", (0, 1, 2, 3, 5, 6, 7, 9, 10, 11, 13, 14), (3, 1, 3, 3, 1, 3, 1, 1, 1, 1, 1, 2)),
    90: ("orbs2", (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45), (1, 2, 1, 2, 3, 1, 2, 2, 3, 3, 3, 1, 3, 3, 2, 1, 2, 2, 2, 1, 3, 3, 2, 2, 1, 1, 2, 2, 3, 3, 2, 2, 3, 1, 2, 3, 1, 1, 3, 1, 1, 1, 2, 1, 1)),
    91: ("orbs2", (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45), (3, 2, 2, 2, 1, 2, 2, 3, 2, 2, 3, 2, 3, 3, 2, 2, 3, 3, 2, 1, 1, 1, 2, 1, 3, 3, 1, 2, 1, 2, 2, 2, 2, 1, 2, 3, 3, 1, 1, 1, 2, 1, 2, 2, 2, 3)),
    92: ("orbs4", (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 18, 19, 20, 21, 22, 23, 24, 25), (1, 3, 2, 1, 1, 2, 2, 3, 2, 1, 3, 3, 2, 3, 3, 1, 3, 1, 1, 2, 2, 1, 2)),
    93: ("orbs4", (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 18, 19, 20, 21, 22, 23, 24, 25), (1, 1, 3, 3, 3, 2, 3, 2, 1, 3, 1, 2, 3, 1, 3, 1, 1, 3, 1, 1, 2, 2, 1, 1)),
    94: ("orbs2", (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47), (2, 1, 2, 2, 2, 3, 1, 3, 2, 1, 2, 2, 1, 1, 1, 2, 3, 1, 1, 3, 2, 2, 3, 1, 2, 1, 3, 3, 1, 3, 3, 3, 3, 1, 2, 3, 1, 2, 3, 3, 2, 2, 3, 1, 1, 1, 1)),
    95: ("orbs2", (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47), (2, 2, 3, 2, 2, 2, 2, 1, 3, 2, 1, 2, 2, 3, 1, 1, 1, 1, 1, 3, 3, 1, 1, 2, 3, 2, 3, 1, 2, 2, 3, 1, 1, 3, 3, 1, 3, 2, 1, 1, 2, 1, 1, 2, 3, 1, 3, 2)),
    96: ("orbs8", (1, 2, 3, 5, 6, 7, 9, 10, 11, 13, 14, 15), (2, 2, 1, 3, 3, 3, 1, 1, 1, 2, 2, 1)),
    97: ("orbs8", (0, 1, 2, 3, 5, 6, 7, 9, 10, 11, 13, 14, 15), (3, 1, 3, 1, 1, 2, 2, 1, 1, 1, 2, 3, 2)),
    98: ("orbs2", (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49), (1, 1, 3, 2, 3, 1, 3, 1, 2, 1, 1, 3, 3, 3, 3, 3, 1, 1, 2, 3, 1, 3, 3, 3, 2, 2, 2, 3, 2, 2, 3, 3, 3, 3, 3, 3, 3, 2, 1, 1, 1, 3, 1, 1, 2, 2, 2, 1, 3)),
    99: ("orbs2", (0, 35, 38, 92, 95, 10, 25, 70, 54, 76, 53, 13, 83, 32, 36, 44, 77, 119, 115, 62, 125, 93, 86, 118, 51, 81, 43, 64, 91, 7, 20, 42, 65, 17, 27, 94, 117, 56, 8, 23, 4, 55, 97, 88, 80, 18, 12, 78, 49, 60), (3, 2, 3, 1, 2, 1, 3, 2, 2, 3, 1, 3, 3, 2, 1, 2, 1, 1, 3, 1, 2, 2, 1, 2, 3, 1, 3, 2, 1, 2, 3, 2, 1, 2, 3, 3, 3, 2, 3, 2, 1, 1, 2, 2, 3, 3, 1, 2, 2, 1)),
    100: ("orbs4", (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27), (1, 3, 1, 3, 1, 3, 1, 2, 1, 2, 3, 1, 1, 3, 2, 2, 3, 3, 3, 3, 3, 3, 2, 1, 2)),
}

GF4_TOK_TO_INT: dict[str, int] = {"0": 0, "1": 1, "a": 2, "a^2": 3}
EXPECTED_PG_LINE_COVERAGE: dict[str, dict[str, int | bool]] = {
    "pg4_4_affine_64": {"s4": 5, "n": 64, "projective_points": 341, "missing_points": 21, "missing_lines": 21, "complete_for_line_extension": False},
    "rec_65_60_3": {"s4": 5, "n": 65, "projective_points": 341, "missing_points": 16, "missing_lines": 0, "complete_for_line_extension": True},
    "pg10_4_affine_64": {"s4": 11, "n": 64, "projective_points": 1398101, "missing_points": 21, "missing_lines": 21, "complete_for_line_extension": False},
    "rec_65_54_5": {"s4": 11, "n": 65, "projective_points": 1398101, "missing_points": 16, "missing_lines": 0, "complete_for_line_extension": True},
}


# ---------- Strict I/O, Symlink, and JSON Helpers (Zero Floats, Zero ast.Assert) ----------


def is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def is_strict_str(val: Any) -> bool:
    return isinstance(val, str)


def reject_symlinks(path: Path, *, root: Path) -> Path:
    root_res = root.resolve()
    try:
        rel = path.relative_to(root)
    except ValueError:
        try:
            rel = path.resolve().relative_to(root_res)
        except ValueError as exc:
            raise ValueError(f"Path {path} escapes root {root}") from exc
    cur = root_res
    if root.is_symlink():
        raise ValueError(f"Symlink root rejected: {root}")
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"Symlink component rejected: {cur}")
    if not str(cur.resolve()).startswith(str(root_res)):
        raise ValueError(f"Resolved path {cur} escapes root {root_res}")
    return cur


def read_text_lf_strict(path: Path, *, root: Path) -> str:
    checked = reject_symlinks(path, root=root)
    raw = checked.read_bytes()
    if b"\r" in raw:
        raise ValueError(f"CR/CRLF rejected in {checked}")
    if b"\x00" in raw:
        raise ValueError(f"NUL byte rejected in {checked}")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Invalid UTF-8 in {checked}") from exc


def _reject_float(tok: str) -> Any:
    raise ValueError(f"Float token rejected in strict JSON: {tok!r}")


def _reject_constant(tok: str) -> Any:
    raise ValueError(f"Non-standard JSON constant rejected: {tok!r}")


def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key rejected: {k!r}")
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
    checked = reject_symlinks(path, root=root)
    return hashlib.sha256(checked.read_bytes()).hexdigest()


def canonical_triples_sha256(triples: list[tuple[int, int, int]]) -> str:
    canon = [[a, b, c] for a, b, c in sorted(set(triples))]
    payload = json.dumps(canon, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


# ---------- Exact Finite Fields (GF(4), GF(16), GF(64), GF(65536)) ----------


class GF4:
    """GF(4) = {0, 1, 2=w, 3=w^2} with w^2 = w + 1."""

    MUL: tuple[tuple[int, ...], ...] = (
        (0, 0, 0, 0),
        (0, 1, 2, 3),
        (0, 2, 3, 1),
        (0, 3, 1, 2),
    )
    INV: tuple[int, ...] = (0, 1, 3, 2)
    # Absolute trace Tr_{4/2}(u) = u + u^2: Tr(0)=0, Tr(1)=0, Tr(w)=1, Tr(w^2)=1
    TRACE2: tuple[int, ...] = (0, 0, 1, 1)

    def add(self, a: int, b: int) -> int:
        return a ^ b

    def mul(self, a: int, b: int) -> int:
        return self.MUL[a][b]

    def inv(self, a: int) -> int:
        if a == 0:
            raise ZeroDivisionError("GF(4) inverse of 0")
        return self.INV[a]


class GF16:
    """GF(16) = GF(2)[a] / (a^4 + a + 1), integer encoding u = u0 + 2*u1 + 4*u2 + 8*u3."""

    NORM_ROOT_FROM_GF4_IDX: tuple[int, ...] = (0, 1, 2, 4)  # idx 1->norm 1 (v=1), idx 2->norm 6 (v=2), idx 3->norm 7 (v=4)
    GF4_SUBFIELD_ELTS: tuple[int, ...] = (0, 1, 6, 7)

    def __init__(self) -> None:
        mul = [[0] * 16 for _ in range(16)]
        for x in range(16):
            for y in range(16):
                p, a, b = 0, x, y
                for _ in range(4):
                    if b & 1:
                        p ^= a
                    hi = a & 8
                    a = (a << 1) & 15
                    if hi:
                        a ^= 3
                    b >>= 1
                mul[x][y] = p
        self.mul_tbl = tuple(tuple(row) for row in mul)
        inv = [0] * 16
        for x in range(1, 16):
            for y in range(1, 16):
                if mul[x][y] == 1:
                    inv[x] = y
                    break
        self.inv_tbl = tuple(inv)
        self.conj_tbl = tuple(mul[mul[x][x]][mul[x][x]] for x in range(16))
        self.norm_tbl = tuple(mul[x][self.conj_tbl[x]] for x in range(16))
        self.trace2_tbl = tuple((x >> 3) & 1 for x in range(16))
        # Explicit GF(2)-symplectic bijection phi: GF(16) -> GF(2)^4 with basis (e0, e1, f0, f1) = (1, 3, 8, 5)
        self.phi_tbl = self._build_and_verify_symplectic_phi()

    def add(self, a: int, b: int) -> int:
        return a ^ b

    def mul(self, a: int, b: int) -> int:
        return self.mul_tbl[a][b]

    def inv(self, a: int) -> int:
        if a == 0:
            raise ZeroDivisionError("GF(16) inverse of 0")
        return self.inv_tbl[a]

    def conj(self, a: int) -> int:
        return self.conj_tbl[a]

    def _build_and_verify_symplectic_phi(self) -> tuple[tuple[int, int, int, int], ...]:
        basis = (1, 3, 8, 5)  # (e0, e1, f0, f1)
        mapping: dict[int, tuple[int, int, int, int]] = {}
        for x0 in (0, 1):
            for x1 in (0, 1):
                for z0 in (0, 1):
                    for z1 in (0, 1):
                        val = (basis[0] if x0 else 0) ^ (basis[1] if x1 else 0) ^ (basis[2] if z0 else 0) ^ (basis[3] if z1 else 0)
                        mapping[val] = (x0, x1, z0, z1)
        if len(mapping) != 16:
            raise RuntimeError("GF(16) symplectic basis failed bijectivity")
        tbl = tuple(mapping[u] for u in range(16))
        for u in range(16):
            for v in range(16):
                omega_h = self.trace2_tbl[self.mul_tbl[u][self.conj_tbl[v]]]
                ux0, ux1, uz0, uz1 = tbl[u]
                vx0, vx1, vz0, vz1 = tbl[v]
                omega_s = (ux0 * vz0 + ux1 * vz1 + uz0 * vx0 + uz1 * vx1) & 1
                if omega_h != omega_s:
                    raise RuntimeError(f"Symplectic equivalence failed at ({u}, {v})")
        return tbl


class GF64:
    """GF(64) = GF(2)[z] / (z^6 + z + 1) with GF(4)-basis {1, z, z^2}."""

    def __init__(self) -> None:
        exp = [0] * 126
        log = [0] * 64
        x = 1
        for i in range(63):
            exp[i] = x
            exp[i + 63] = x
            log[x] = i
            x <<= 1
            if x & 64:
                x ^= 0x43
        self.exp = tuple(exp)
        self.log = tuple(log)
        self.gf4_elts = (0, 1, exp[21], exp[42])
        decomp: dict[int, tuple[int, int, int]] = {}
        for c0 in range(4):
            for c1 in range(4):
                for c2 in range(4):
                    v = (
                        self.gf4_elts[c0]
                        ^ (self.mul(self.gf4_elts[c1], 2) if c1 else 0)
                        ^ (self.mul(self.gf4_elts[c2], 4) if c2 else 0)
                    )
                    decomp[v] = (c0, c1, c2)
        if len(decomp) != 64:
            raise RuntimeError("GF(64) decomposition over GF(4) failed")
        self.decomp = tuple(decomp[u] for u in range(64))

    def mul(self, a: int, b: int) -> int:
        if a == 0 or b == 0:
            return 0
        return self.exp[self.log[a] + self.log[b]]

    def pow(self, a: int, e: int) -> int:
        if e == 0:
            return 1
        if a == 0:
            return 0
        return self.exp[(self.log[a] * e) % 63]


class Fermat257Context:
    """Exact [257, 249, 6]_{16} cyclic code (defining cosets {1, 15}) over GF(16) inside GF(65536)."""

    def __init__(self, f16: GF16) -> None:
        self.f16 = f16
        exp16 = [0] * 131070
        log16 = [0] * 65536
        x = 1
        for i in range(65535):
            exp16[i] = x
            exp16[i + 65535] = x
            log16[x] = i
            x <<= 1
            if x & 65536:
                x ^= 0x1002D
        a16 = 0
        for j in range(1, 15):
            g = exp16[4369 * j]
            g2 = exp16[log16[g] * 2]
            g4 = exp16[log16[g2] * 2]
            if (g4 ^ g ^ 1) == 0:
                a16 = g
                break
        if a16 == 0:
            raise RuntimeError("Could not embed GF(16) into GF(65536)")
        a2 = exp16[log16[a16] * 2]
        a3 = exp16[log16[a16] * 3]
        map16 = [
            (1 if (u & 1) else 0)
            ^ (a16 if (u & 2) else 0)
            ^ (a2 if (u & 4) else 0)
            ^ (a3 if (u & 8) else 0)
            for u in range(16)
        ]
        decomp: list[tuple[int, int, int, int] | None] = [None] * 65536
        l2 = log16[2]
        l4 = log16[4]
        l8 = log16[8]
        for c0 in range(16):
            v0 = map16[c0]
            for c1 in range(16):
                m1 = map16[c1]
                v1 = v0 ^ (exp16[log16[m1] + l2] if m1 else 0)
                for c2 in range(16):
                    m2 = map16[c2]
                    v2 = v1 ^ (exp16[log16[m2] + l4] if m2 else 0)
                    for c3 in range(16):
                        m3 = map16[c3]
                        v3 = v2 ^ (exp16[log16[m3] + l8] if m3 else 0)
                        decomp[v3] = (c0, c1, c2, c3)
        g257 = [[0] * 257 for _ in range(8)]
        for j in range(257):
            d1 = decomp[exp16[(255 * 1 * j) % 65535]]
            d2 = decomp[exp16[(255 * 15 * j) % 65535]]
            if d1 is None or d2 is None:
                raise RuntimeError("GF(65536) decomposition incomplete")
            for i in range(4):
                g257[i][j] = d1[i]
                g257[4 + i][j] = d2[i]
        self.g257 = tuple(tuple(row) for row in g257)
        self.orbs8 = self._build_orbit_map(4)
        self.orbs4 = self._build_orbit_map(16)
        self.orbs2 = self._build_orbit_map(256)

    @staticmethod
    def _build_orbit_map(mult: int) -> dict[int, tuple[int, ...]]:
        seen: set[int] = set()
        out: dict[int, tuple[int, ...]] = {}
        for j in range(257):
            if j in seen:
                continue
            orb: list[int] = []
            cur = j
            while cur not in seen:
                seen.add(cur)
                orb.append(cur)
                cur = (cur * mult) % 257
            out[orb[0]] = tuple(orb)
        return out

    def reconstruct_h_gf16(
        self,
        orbit_mode: str,
        orbit_reps: list[int] | tuple[int, ...],
        orbit_weights_gf4: list[int] | tuple[int, ...],
    ) -> list[list[int]]:
        if orbit_mode == "orbs8":
            omap = self.orbs8
        elif orbit_mode == "orbs4":
            omap = self.orbs4
        elif orbit_mode == "orbs2":
            omap = self.orbs2
        else:
            raise ValueError(f"Unknown orbit_mode: {orbit_mode!r}")
        if len(orbit_reps) != len(orbit_weights_gf4):
            raise ValueError("orbit_reps and orbit_weights_gf4 length mismatch")
        cols: list[int] = []
        vs: list[int] = []
        seen_cols: set[int] = set()
        for rep, w_idx in zip(orbit_reps, orbit_weights_gf4, strict=True):
            if not is_strict_int(rep) or rep not in omap:
                raise ValueError(f"Invalid orbit representative {rep!r} for {orbit_mode}")
            if not is_strict_int(w_idx) or not (1 <= w_idx <= 3):
                raise ValueError(f"Invalid GF(4) orbit weight index {w_idx!r}")
            v_sc = self.f16.NORM_ROOT_FROM_GF4_IDX[w_idx]
            for c in omap[rep]:
                if c in seen_cols:
                    raise ValueError(f"Duplicate column {c} in orbit selection")
                seen_cols.add(c)
                cols.append(c)
                vs.append(v_sc)
        n = len(cols)
        return [[self.f16.mul(self.g257[i][cols[j]], vs[j]) for j in range(n)] for i in range(8)]


# ---------- Algebraic Constructions & Exact Linear Algebra Verification ----------


def build_p1_gf64_rs_subspace_gf4(
    f4: GF4,
    f64: GF64,
    t: int,
    weights_gf4: list[int] | tuple[int, ...],
    *,
    include_p_inf: bool = True,
) -> tuple[list[list[int]], list[list[int]]]:
    """Build (X, Z) in GF(4)^{s4 x n} (s4 = 2 + 3*t, n = 65 or 64) on P^1(GF(64))."""
    n_pts = 65 if include_p_inf else 64
    if len(weights_gf4) != n_pts:
        raise ValueError(f"Expected {n_pts} GF(4) weights, got {len(weights_gf4)}")
    s4 = 2 + 3 * t
    alpha = 2
    x_mat = [[0] * n_pts for _ in range(s4)]
    z_mat = [[0] * n_pts for _ in range(s4)]
    for j in range(64):
        w_j = weights_gf4[j]
        if not is_strict_int(w_j) or not (1 <= w_j <= 3):
            raise ValueError(f"Invalid GF(4) weight at coordinate {j}: {w_j!r}")
        x_mat[1][j] = 1
        z_mat[0][j] = w_j
        for k in range(1, t + 1):
            xk = f64.pow(j, k)
            axk = f64.mul(alpha, xk)
            dx = f64.decomp[xk]
            dax = f64.decomp[axk]
            for b in range(3):
                row = 2 + 3 * (k - 1) + b
                x_mat[row][j] = dax[b]
                z_mat[row][j] = f4.mul(w_j, dx[b])
    if include_p_inf:
        w_inf = weights_gf4[64]
        if not is_strict_int(w_inf) or not (1 <= w_inf <= 3):
            raise ValueError(f"Invalid GF(4) weight at P_inf: {w_inf!r}")
        d1 = f64.decomp[1]
        da = f64.decomp[alpha]
        for b in range(3):
            row = 2 + 3 * (t - 1) + b
            x_mat[row][64] = da[b]
            z_mat[row][64] = f4.mul(w_inf, d1[b])
    return x_mat, z_mat


def extract_baseline_gf4_from_pin(f4: GF4, pin: dict[str, Any]) -> tuple[list[list[int]], list[list[int]]]:
    """Extract the exact 8 GF(4)-independent rows from the pinned 16 verbatim codetables.de rows."""
    raw_rows = pin["baseline"]["gf4_rows"]
    if len(raw_rows) != 16:
        raise ValueError(f"Expected 16 baseline rows, got {len(raw_rows)}")
    parsed: list[tuple[list[int], list[int]]] = []
    for r in raw_rows:
        xv = [GF4_TOK_TO_INT[tok] for tok in r["x"]]
        zv = [GF4_TOK_TO_INT[tok] for tok in r["z"]]
        if len(xv) != 10 or len(zv) != 10:
            raise ValueError("Baseline row length must be 10")
        parsed.append((xv, zv))
    piv_row: dict[int, int] = {}
    t_mat: list[list[int]] = []
    basis_idx: list[int] = []
    for idx, (xv, zv) in enumerate(parsed):
        cur = xv + zv
        for c in range(20):
            if cur[c] and c in piv_row:
                f = cur[c]
                pr = t_mat[piv_row[c]]
                cur = [cur[j] ^ f4.mul(f, pr[j]) for j in range(20)]
        pc = next((c for c in range(20) if cur[c]), None)
        if pc is not None:
            invp = f4.inv(cur[pc])
            t_mat.append([f4.mul(v, invp) for v in cur])
            piv_row[pc] = len(t_mat) - 1
            basis_idx.append(idx)
    if len(basis_idx) != 8:
        raise ValueError(f"Expected GF(4)-rank 8 on baseline, got {len(basis_idx)}")
    x_mat = [parsed[i][0] for i in basis_idx]
    z_mat = [parsed[i][1] for i in basis_idx]
    return x_mat, z_mat


def verify_hermitian_hso_and_rank(f16: GF16, h_mat: list[list[int]]) -> tuple[int, int]:
    """Verify H * H^H == 0, full GF(16) rank r, and GF(2)-symplectic equivalence (rank 4r, isotropic)."""
    r = len(h_mat)
    if r < 1:
        raise ValueError("Empty H_gf16 matrix")
    n = len(h_mat[0])
    for row in h_mat:
        if len(row) != n or any((not is_strict_int(v)) or v < 0 or v > 15 for v in row):
            raise ValueError("Malformed H_gf16 entry")
    for i in range(r):
        for k in range(i, r):
            s = 0
            for j in range(n):
                s ^= f16.mul(h_mat[i][j], f16.conj(h_mat[k][j]))
            if s != 0:
                raise ValueError(f"H_gf16 not Hermitian self-orthogonal at ({i}, {k})")
    # Exact GF(16) rank
    a_mat = [row[:] for row in h_mat]
    cur = 0
    for col in range(n):
        if cur >= r:
            break
        piv = next((i for i in range(cur, r) if a_mat[i][col] != 0), None)
        if piv is None:
            continue
        a_mat[cur], a_mat[piv] = a_mat[piv], a_mat[cur]
        invp = f16.inv(a_mat[cur][col])
        a_mat[cur] = [f16.mul(v, invp) for v in a_mat[cur]]
        for i in range(cur + 1, r):
            if a_mat[i][col] != 0:
                f = a_mat[i][col]
                a_mat[i] = [a_mat[i][j] ^ f16.mul(f, a_mat[cur][j]) for j in range(n)]
        cur += 1
    if cur != r:
        raise ValueError(f"H_gf16 rank {cur} != {r}")

    # Convert to 4r x 4n GF(2)-symplectic matrix via phi and verify full GF(2) rank 4r & isotropy
    sym_rows: list[tuple[int, int]] = []  # (x_bits, z_bits) each 2n bits
    for i in range(r):
        for sc in (1, 2, 4, 8):
            xb = 0
            zb = 0
            for j in range(n):
                u = f16.mul(sc, h_mat[i][j])
                x0, x1, z0, z1 = f16.phi_tbl[u]
                if x0:
                    xb |= 1 << (2 * j)
                if x1:
                    xb |= 1 << (2 * j + 1)
                if z0:
                    zb |= 1 << (2 * j)
                if z1:
                    zb |= 1 << (2 * j + 1)
            sym_rows.append((xb, zb))
    for i in range(len(sym_rows)):
        xi, zi = sym_rows[i]
        for k in range(i + 1, len(sym_rows)):
            xk, zk = sym_rows[k]
            if (((xi & zk) ^ (zi & xk)).bit_count() & 1) != 0:
                raise ValueError(f"GF(2)-symplectic commutation failed at ({i}, {k})")
    # Exact GF(2) rank via bit-vector Gaussian elimination
    basis_bits: dict[int, int] = {}
    for xb, zb in sym_rows:
        vec = xb | (zb << (2 * n))
        while vec:
            msb = vec.bit_length() - 1
            if msb in basis_bits:
                vec ^= basis_bits[msb]
            else:
                basis_bits[msb] = vec
                break
    gf2_rank = len(basis_bits)
    if gf2_rank != 4 * r:
        raise ValueError(f"GF(2)-symplectic rank {gf2_rank} != {4 * r}")
    return r, gf2_rank


def verify_gf4_symplectic_and_rank(f4: GF4, x_mat: list[list[int]], z_mat: list[list[int]]) -> tuple[int, int]:
    """Verify X Z^T + Z X^T == 0 over GF(4), full GF(4) rank s4, and GF(2) trace-symplectic rank 2*s4."""
    s4 = len(x_mat)
    if s4 < 1 or len(z_mat) != s4:
        raise ValueError("Malformed GF(4) matrix dimensions")
    n = len(x_mat[0])
    for i in range(s4):
        if len(x_mat[i]) != n or len(z_mat[i]) != n:
            raise ValueError("Ragged GF(4) matrix")
        if any((not is_strict_int(v)) or v < 0 or v > 3 for v in x_mat[i] + z_mat[i]):
            raise ValueError("Out-of-range GF(4) entry")
    for i in range(s4):
        for k in range(i + 1, s4):
            s = 0
            for j in range(n):
                s ^= f4.mul(x_mat[i][j], z_mat[k][j]) ^ f4.mul(z_mat[i][j], x_mat[k][j])
            if s != 0:
                raise ValueError(f"GF(4) matrix not symplectic isotropic at ({i}, {k})")
    # Full GF(4) rank
    a_mat = [x_mat[i] + z_mat[i] for i in range(s4)]
    cur = 0
    for col in range(2 * n):
        if cur >= s4:
            break
        piv = next((i for i in range(cur, s4) if a_mat[i][col] != 0), None)
        if piv is None:
            continue
        a_mat[cur], a_mat[piv] = a_mat[piv], a_mat[cur]
        invp = f4.inv(a_mat[cur][col])
        a_mat[cur] = [f4.mul(v, invp) for v in a_mat[cur]]
        for i in range(cur + 1, s4):
            if a_mat[i][col] != 0:
                f = a_mat[i][col]
                a_mat[i] = [a_mat[i][j] ^ f4.mul(f, a_mat[cur][j]) for j in range(2 * n)]
        cur += 1
    if cur != s4:
        raise ValueError(f"GF(4) rank {cur} != {s4}")

    # Trace-symplectic GF(2) verification on all 2*s4 GF(2)-basis rows (1*row and w*row)
    # Using GF(4) trace-dual basis: x = (a0, a1) = a0 + a1*w, z = (b0, b1) = b0 + b1*w
    # Tr_{4/2}(x*z' + z*x') = (a0*b1' + a1*b0' + a1*b1') + (b0*a1' + b1*a0' + b1*a1') mod 2
    g2_rows: list[tuple[list[int], list[int]]] = []
    for i in range(s4):
        for sc in (1, 2):
            g2_rows.append(([f4.mul(sc, v) for v in x_mat[i]], [f4.mul(sc, v) for v in z_mat[i]]))
    for i in range(len(g2_rows)):
        xi, zi = g2_rows[i]
        for k in range(i + 1, len(g2_rows)):
            xk, zk = g2_rows[k]
            tr = 0
            for j in range(n):
                tr ^= f4.TRACE2[f4.mul(xi[j], zk[j]) ^ f4.mul(zi[j], xk[j])]
            if tr != 0:
                raise ValueError(f"GF(2) trace-symplectic commutation failed at ({i}, {k})")
    basis_bits: dict[int, int] = {}
    for xv, zv in g2_rows:
        vec = 0
        for j in range(n):
            vec |= (xv[j] << (2 * j)) | (zv[j] << (2 * n + 2 * j))
        while vec:
            msb = vec.bit_length() - 1
            if msb in basis_bits:
                vec ^= basis_bits[msb]
            else:
                basis_bits[msb] = vec
                break
    gf2_rank = len(basis_bits)
    if gf2_rank != 2 * s4:
        raise ValueError(f"GF(2) trace-symplectic rank {gf2_rank} != {2 * s4}")
    return s4, gf2_rank


def macwilliams_q16_prefix(a_dist: list[int], n: int, max_j: int, total_stab: int) -> list[int]:
    """Exact arbitrary-precision quantum MacWilliams transform over Q = 16 for B_0..B_{max_j}."""
    if sum(a_dist) != total_stab or a_dist[0] != 1:
        raise ValueError("Invalid weight enumerator A for MacWilliams transform")
    out: list[int] = []
    for j in range(max_j + 1):
        num = 0
        for w, aw in enumerate(a_dist):
            if aw == 0:
                continue
            kj = 0
            lim = j if j < w else w
            for t in range(lim + 1):
                if j - t <= n - w:
                    term = (15 ** (j - t)) * math.comb(w, t) * math.comb(n - w, j - t)
                    if t & 1:
                        kj -= term
                    else:
                        kj += term
            num += aw * kj
        if num % total_stab != 0:
            raise ValueError(f"MacWilliams divisibility failure at j={j}")
        bj = num // total_stab
        if bj < 0:
            raise ValueError(f"Negative MacWilliams coefficient B_{j} = {bj}")
        out.append(bj)
    return out


def verify_witness_f16_python(
    f16: GF16,
    h_mat: list[list[int]],
    pos: list[int],
    val: list[int],
    *,
    expected_w: int,
) -> bool:
    r = len(h_mat)
    n = len(h_mat[0])
    if len(pos) != expected_w or len(val) != expected_w:
        return False
    if len(set(pos)) != expected_w or any((not is_strict_int(p)) or p < 0 or p >= n for p in pos):
        return False
    if pos != sorted(pos):
        return False
    if any((not is_strict_int(v)) or v < 1 or v > 15 for v in val):
        return False
    for row in h_mat:
        s = 0
        for p, v in zip(pos, val, strict=True):
            s ^= f16.mul(row[p], f16.conj(v))
        if s != 0:
            return False
    # Verify witness is NOT in rowspan_{16}(H)
    vec = [0] * n
    for p, v in zip(pos, val, strict=True):
        vec[p] = v
    a_mat = [row[:] for row in h_mat] + [vec]
    cur = 0
    for col in range(n):
        if cur >= r + 1:
            break
        piv = next((i for i in range(cur, r + 1) if a_mat[i][col] != 0), None)
        if piv is None:
            continue
        a_mat[cur], a_mat[piv] = a_mat[piv], a_mat[cur]
        invp = f16.inv(a_mat[cur][col])
        a_mat[cur] = [f16.mul(x, invp) for x in a_mat[cur]]
        for i in range(cur + 1, r + 1):
            if a_mat[i][col] != 0:
                f = a_mat[i][col]
                a_mat[i] = [a_mat[i][j] ^ f16.mul(f, a_mat[cur][j]) for j in range(n)]
        cur += 1
    return cur == r + 1


def verify_witness_gf4_python(
    f4: GF4,
    x_mat: list[list[int]],
    z_mat: list[list[int]],
    pos: list[int],
    x_val: list[int],
    z_val: list[int],
    *,
    expected_w: int,
) -> bool:
    s4 = len(x_mat)
    n = len(x_mat[0])
    if len(pos) != expected_w or len(x_val) != expected_w or len(z_val) != expected_w:
        return False
    if len(set(pos)) != expected_w or any((not is_strict_int(p)) or p < 0 or p >= n for p in pos):
        return False
    if pos != sorted(pos):
        return False
    for xv, zv in zip(x_val, z_val, strict=True):
        if not is_strict_int(xv) or not is_strict_int(zv) or not (0 <= xv <= 3) or not (0 <= zv <= 3):
            return False
        if xv == 0 and zv == 0:
            return False
    for i in range(s4):
        s = 0
        for p, xv, zv in zip(pos, x_val, z_val, strict=True):
            s ^= f4.mul(x_mat[i][p], zv) ^ f4.mul(z_mat[i][p], xv)
        if s != 0:
            return False
    # Verify witness is NOT in rowspan_{GF(4)}([X | Z])
    vec = [0] * (2 * n)
    for p, xv, zv in zip(pos, x_val, z_val, strict=True):
        vec[p] = xv
        vec[n + p] = zv
    a_mat = [x_mat[i] + z_mat[i] for i in range(s4)] + [vec]
    cur = 0
    for col in range(2 * n):
        if cur >= s4 + 1:
            break
        piv = next((i for i in range(cur, s4 + 1) if a_mat[i][col] != 0), None)
        if piv is None:
            continue
        a_mat[cur], a_mat[piv] = a_mat[piv], a_mat[cur]
        invp = f4.inv(a_mat[cur][col])
        a_mat[cur] = [f4.mul(v, invp) for v in a_mat[cur]]
        for i in range(cur + 1, s4 + 1):
            if a_mat[i][col] != 0:
                f = a_mat[i][col]
                a_mat[i] = [a_mat[i][j] ^ f4.mul(f, a_mat[cur][j]) for j in range(2 * n)]
        cur += 1
    return cur == s4 + 1


# ---------- Exact Propagation & Mutual Independence ----------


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
        uch = True
        while uch:
            uch = False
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
                        uch = True
                        changed = True
        if include_direct_sum:
            frontier: dict[tuple[int, int], int] = {}
            for (n, k), d in best.items():
                if d >= 3:
                    if k > frontier.get((n, d), -1):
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
    primaries: list[dict[str, Any]],
    *,
    ct_cells: dict[tuple[int, int], tuple[int, int]],
    n_max: int = 100,
) -> list[str]:
    base_seeds = [(n, k, lo) for (n, k), (lo, _hi) in ct_cells.items()]
    violations: list[str] = []
    for idx, rec in enumerate(primaries):
        other_seeds = [
            (int(o["n"]), int(o["k"]), int(o["d"]))
            for j, o in enumerate(primaries)
            if j != idx
        ]
        closure = propagate_closure_exact(
            base_seeds + other_seeds,
            n_max=n_max,
            include_classical_shorten=False,
            include_direct_sum=True,
        )
        got = closure.get((int(rec["n"]), int(rec["k"])), 0)
        if got >= int(rec["d"]):
            violations.append(
                f"{rec['id']} [[{rec['n']},{rec['k']},{rec['d']}]]_4 derivable (d_closure={got}) from remaining records"
            )
    return violations


# ---------- Pin & Prior-Art Provenance Validation ----------


def validate_pins_and_recompute_prior_art(
    pin: dict[str, Any],
    prior: dict[str, Any],
) -> tuple[
    dict[tuple[int, int], tuple[int, int]],
    dict[tuple[int, int], int],
    dict[tuple[int, int], int],
    str,
]:
    if not is_strict_int(pin.get("schema_version")) or pin["schema_version"] != 1:
        raise ValueError("Invalid codetables pin schema_version")
    if pin.get("q_code") != 16 or pin.get("alphabet_size") != 4 or pin.get("n_min") != 1 or pin.get("n_max") != 100:
        raise ValueError("Invalid codetables pin alphabet/range metadata")
    if pin.get("table_url") != EXPECTED_TABLE_URL:
        raise ValueError("Unexpected table_url in codetables pin")
    if pin.get("table_html_sha256") != EXPECTED_TABLE_HTML_SHA256:
        raise ValueError("Unexpected table_html_sha256 in codetables pin")
    if pin.get("table_last_change") != EXPECTED_TABLE_LAST_CHANGE:
        raise ValueError("Unexpected table_last_change in codetables pin")
    if pin.get("baseline_url") != EXPECTED_BASELINE_URL:
        raise ValueError("Unexpected baseline_url in codetables pin")
    if pin.get("baseline_html_sha256") != EXPECTED_BASELINE_HTML_SHA256:
        raise ValueError("Unexpected baseline_html_sha256 in codetables pin")
    if pin.get("baseline_last_modified") != EXPECTED_BASELINE_LAST_MODIFIED:
        raise ValueError("Unexpected baseline_last_modified in codetables pin")
    if pin.get("baseline_cell_footer_last_change") != EXPECTED_BASELINE_FOOTER_LAST_CHANGE:
        raise ValueError("Unexpected baseline_cell_footer_last_change in codetables pin")

    cells_obj = pin.get("cells")
    if not isinstance(cells_obj, dict) or len(cells_obj) != 5150 or pin.get("cell_count") != 5150:
        raise ValueError("Codetables pin must contain exactly 5150 cells")
    ct_cells: dict[tuple[int, int], tuple[int, int]] = {}
    for key, c in cells_obj.items():
        if not isinstance(c, dict):
            raise ValueError(f"Malformed cell {key}")
        n, k, lo, hi = c.get("n"), c.get("k"), c.get("d_lower"), c.get("d_upper")
        if not all(is_strict_int(v) for v in (n, k, lo, hi)):
            raise ValueError(f"Non-int bounds at cell {key}")
        if key != f"{n},{k}" or not (1 <= n <= 100 and 0 <= k <= n and 1 <= lo <= hi <= n):
            raise ValueError(f"Invalid cell coordinates/bounds at {key}")
        ct_cells[(n, k)] = (lo, hi)
    if len(ct_cells) != 5150:
        raise ValueError("Incomplete 1<=n<=100 grid in codetables pin")

    cand_pages = pin.get("candidate_cell_pages")
    if not isinstance(cand_pages, dict) or set(cand_pages.keys()) != set(EXPECTED_CANDIDATE_PAGES.keys()):
        raise ValueError("candidate_cell_pages keys mismatch expected 36 Phase 2 targets")
    for key, (exp_lo, exp_hi, exp_sha, exp_mod) in EXPECTED_CANDIDATE_PAGES.items():
        cp = cand_pages[key]
        n_s, k_s = key.split(",")
        n_i, k_i = int(n_s), int(k_s)
        exp_url = f"https://www.codetables.de/QECC/QECC.php?q=16&n={n_i}&k={k_i}"
        if cp.get("url") != exp_url:
            raise ValueError(f"forged candidate page URL at {key}: {cp.get('url')!r}")
        if cp.get("html_sha256") != exp_sha or cp.get("last_modified") != exp_mod:
            raise ValueError(f"Candidate cell page digest/last_modified mismatch at {key}")
        if cp.get("d_lower") != exp_lo or cp.get("d_upper") != exp_hi:
            raise ValueError(f"Candidate cell page pinned live bounds mismatch at {key}")
        if ct_cells[(n_i, k_i)] != (exp_lo, exp_hi):
            raise ValueError(f"Table cell pinned live bounds mismatch at {key}")

    # Validate prior_art_pin.json
    if not is_strict_int(prior.get("schema_version")) or prior["schema_version"] != 1:
        raise ValueError("Invalid prior_art schema_version")
    if prior.get("cutoff_date") != EXPECTED_CUTOFF_DATE or prior.get("audit_date") != EXPECTED_CUTOFF_DATE:
        raise ValueError(f"Invalid cutoff_date/audit_date in prior_art_pin.json (expected {EXPECTED_CUTOFF_DATE})")
    if prior.get("q") != 4 or prior.get("field") != "GF(16)" or prior.get("n_max") != 100:
        raise ValueError("Invalid prior_art q/field/n_max metadata")
    if prior.get("codetables_last_change") != EXPECTED_TABLE_LAST_CHANGE:
        raise ValueError("prior_art codetables_last_change mismatch")
    if prior.get("codetables_table_html_sha256") != EXPECTED_TABLE_HTML_SHA256:
        raise ValueError("prior_art codetables_table_html_sha256 mismatch")

    p1_disk_sha = sha256_file_strict(PHASE1_CERTS_PATH, root=REPO_ROOT)
    if p1_disk_sha != EXPECTED_PHASE1_CERTS_SHA256:
        raise ValueError(f"On-disk Phase 1 certificates.json SHA-256 mismatch: {p1_disk_sha}")

    sources = prior.get("sources")
    if not isinstance(sources, list):
        raise ValueError("prior_art sources must be a list")
    seen_ids: set[str] = set()
    all_seeds: list[tuple[int, int, int]] = []
    for src in sources:
        if not isinstance(src, dict):
            raise ValueError("Malformed prior_art source entry")
        sid = src.get("id")
        if not is_strict_str(sid) or sid in seen_ids:
            raise ValueError(f"Duplicate or invalid source id {sid!r}")
        seen_ids.add(sid)
        if not is_strict_str(src.get("date")) or not src["date"]:
            raise ValueError(f"Invalid non-string date in sources[{sid}].date")
        if not is_strict_str(src.get("reference")) or not src["reference"]:
            raise ValueError(f"Invalid reference in sources[{sid}]")
        if sid not in EXPECTED_PRIOR_ART_SOURCE_SPECS:
            raise ValueError(f"Unexpected prior_art source id {sid!r}")
        spec = EXPECTED_PRIOR_ART_SOURCE_SPECS[sid]
        up_key = spec["upstream_key"]
        if src.get(up_key) != spec["upstream_sha256"]:
            raise ValueError(f"Upstream digest mismatch for {sid} ({up_key})")
        if sid == REQUIRED_PHASE1_SOURCE_ID and src.get("certificates_sha256") != p1_disk_sha:
            raise ValueError("Phase 1 certificates_sha256 mismatch against on-disk file")

        triples_raw = src.get("triples")
        if not isinstance(triples_raw, list):
            raise ValueError(f"Missing triples list in {sid}")
        combined: list[tuple[int, int, int]] = []
        for t in triples_raw:
            if not isinstance(t, list) or len(t) != 3 or not all(is_strict_int(v) for v in t):
                raise ValueError(f"Malformed triple in {sid}")
            combined.append((t[0], t[1], t[2]))
        if "claimed_transitive_triples" in src:
            trans_raw = src["claimed_transitive_triples"]
            if not isinstance(trans_raw, list):
                raise ValueError(f"Malformed claimed_transitive_triples in {sid}")
            for t in trans_raw:
                if not isinstance(t, list) or len(t) != 3 or not all(is_strict_int(v) for v in t):
                    raise ValueError(f"Malformed transitive triple in {sid}")
                combined.append((t[0], t[1], t[2]))

        uniq = sorted(set(combined))
        if src.get("extracted_n_le_100_count") != spec["extracted_n_le_100_count"] or len(uniq) != spec["extracted_n_le_100_count"]:
            raise ValueError(f"extracted_n_le_100_count mismatch for {sid}: got {len(uniq)}")
        beating = sum(1 for n, k, d in uniq if d > ct_cells[(n, k)][0])
        if src.get("beating_codetables_count") != spec["beating_codetables_count"] or beating != spec["beating_codetables_count"]:
            raise ValueError(f"beating_codetables_count mismatch for {sid}: got {beating}")
        got_t_sha = canonical_triples_sha256(uniq)
        if got_t_sha != spec["triples_sha256"]:
            raise ValueError(f"canonical triples SHA-256 mismatch for {sid}: {got_t_sha}")
        if sid == REQUIRED_PHASE1_SOURCE_ID and tuple(uniq) != EXPECTED_PHASE1_TRIPLES:
            raise ValueError("Phase 1 Q4 triples mismatch")
        all_seeds.extend(uniq)

    if seen_ids != set(EXPECTED_PRIOR_ART_SOURCE_SPECS.keys()):
        raise ValueError("prior_art sources list incomplete")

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
    excl_std_expected = {
        f"{n},{k}": {"n": n, "k": k, "codetables_d_lower": lo, "codetables_d_upper": hi, "d_prior_art": std_map[(n, k)]}
        for (n, k), (lo, hi) in sorted(ct_cells.items())
        if std_map.get((n, k), lo) > lo
    }
    excl_cons_expected = {
        f"{n},{k}": {"n": n, "k": k, "codetables_d_lower": lo, "codetables_d_upper": hi, "d_prior_art": cons_map[(n, k)]}
        for (n, k), (lo, hi) in sorted(ct_cells.items())
        if cons_map.get((n, k), lo) > lo
    }
    if prior.get("excluded_cells_standard") != excl_std_expected or prior.get("excluded_cells_standard_count") != len(excl_std_expected):
        raise ValueError("prior_art excluded_cells_standard does not match exact recomputation")
    if prior.get("excluded_cells_ultra_conservative") != excl_cons_expected or prior.get("excluded_cells_ultra_conservative_count") != len(excl_cons_expected):
        raise ValueError("prior_art excluded_cells_ultra_conservative does not match exact recomputation")

    return ct_cells, std_map, cons_map, p1_disk_sha


# ---------- C11 Engine Compilation & Invocation ----------


def compile_engines(build_dir: Path) -> tuple[Path, Path]:
    mac_bin = build_dir / "codetables_q4_phase2_macwilliams"
    direct_bin = build_dir / "codetables_q4_phase2_direct"
    for src, dst in ((MAC_C_PATH, mac_bin), (DIRECT_C_PATH, direct_bin)):
        cmd = ["gcc", *COMPILER_FLAGS, str(src), "-o", str(dst)]
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise RuntimeError(f"C11 compile failed for {src.name}:\n{res.stderr}")
    return mac_bin, direct_bin


def write_gf16_matrix_file(path: Path, h_mat: list[list[int]]) -> None:
    r = len(h_mat)
    n = len(h_mat[0])
    lines = [f"{r} {n}"]
    for row in h_mat:
        lines.append(" ".join(str(v) for v in row))
    path.write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")


def write_gf4_matrix_file(path: Path, x_mat: list[list[int]], z_mat: list[list[int]]) -> None:
    s4 = len(x_mat)
    n = len(x_mat[0])
    lines = [f"{s4} {n}"]
    for i in range(s4):
        lines.append(" ".join(str(v) for v in x_mat[i] + z_mat[i]))
    path.write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")


def run_engine_macwilliams(
    mac_bin: Path,
    mat_path: Path,
    *,
    gf4_mode: bool = False,
    threads: int = 3,
) -> dict[str, Any]:
    cmd = [str(mac_bin)]
    if gf4_mode:
        cmd.append("--gf4")
    cmd.extend(["--threads", str(threads), str(mat_path)])
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0 or "runtime error:" in res.stderr:
        raise RuntimeError(f"Engine 1 failed (rc={res.returncode}): {res.stderr}")
    return strict_json_loads(res.stdout)


def run_engine_direct(
    direct_bin: Path,
    mat_path: Path,
    *,
    max_w: int,
    gf4_mode: bool = False,
    threads: int = 3,
    find_witness: bool = True,
) -> dict[str, Any]:
    cmd = [str(direct_bin)]
    if gf4_mode:
        cmd.append("--gf4")
    cmd.extend(["--max-w", str(max_w), "--threads", str(threads)])
    if find_witness:
        cmd.append("--find-witness")
    cmd.append(str(mat_path))
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0 or "runtime error:" in res.stderr:
        raise RuntimeError(f"Engine 2 failed (rc={res.returncode}): {res.stderr}")
    return strict_json_loads(res.stdout)


def run_engine_pg_line_complete(
    direct_bin: Path,
    mat_path: Path,
    *,
    threads: int = 3,
) -> dict[str, Any]:
    cmd = [str(direct_bin), "--gf4", "--pg-line-complete", "--threads", str(threads), str(mat_path)]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0 or "runtime error:" in res.stderr:
        raise RuntimeError(f"Engine 2 --pg-line-complete failed (rc={res.returncode}): {res.stderr}")
    return strict_json_loads(res.stdout)


# ---------- Record Construction & Reconstruction Verification ----------


def expected_construction_label(rec_id: str, n: int, orbit_mode: str | None = None) -> str:
    if rec_id == "baseline_10_2_4":
        return "Live codetables.de verbatim [[10, 2, 4]]_4 stabilizer matrix over GF(4) (8 GF(4)-additive rows, last modified 2010-05-06)"
    if rec_id == "rec_65_60_3":
        return "P^1(GF(64)) extended RS-subspace (t=1, s4=5, Beutelspacher complete 65-line partial spread in PG(4,4), GF(4)-symplectic weighted)"
    if rec_id == "rec_65_54_5":
        return "P^1(GF(64)) extended RS-subspace (t=3, s4=11, complete 4-independent 65-line set in PG(10,4), GF(4)-symplectic weighted)"
    return (
        f"Fermat-prime [257, 249, 6]_16 cyclic code (cosets {{1, 15}}) {n}-column Frobenius-orbit "
        f"({orbit_mode}) Hermitian-weighted GF(16)-linear code"
    )


def generator_sha256_f16(h_mat: list[list[int]]) -> str:
    payload = json.dumps(h_mat, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def generator_sha256_gf4(x_mat: list[list[int]], z_mat: list[list[int]]) -> str:
    payload = json.dumps({"X": x_mat, "Z": z_mat}, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def build_records_document(
    f4: GF4,
    f16: GF16,
    f64: GF64,
    f257: Fermat257Context,
    pin: dict[str, Any],
) -> dict[str, Any]:
    records: list[dict[str, Any]] = []

    # 0) Baseline [[10, 2, 4]]_4
    bx, bz = extract_baseline_gf4_from_pin(f4, pin)
    verify_gf4_symplectic_and_rank(f4, bx, bz)
    records.append(
        {
            "id": "baseline_10_2_4",
            "role": "baseline",
            "mode": "gf4",
            "n": 10,
            "k": 2,
            "d": 4,
            "s4": 8,
            "r": None,
            "f16_linear": False,
            "f4_linear": True,
            "construction_label": expected_construction_label("baseline_10_2_4", 10),
            "construction_meta": {
                "family": "codetables_live_baseline",
                "baseline_url": EXPECTED_BASELINE_URL,
                "baseline_html_sha256": EXPECTED_BASELINE_HTML_SHA256,
            },
            "H_gf4": {"X": bx, "Z": bz},
            "generator_sha256": generator_sha256_gf4(bx, bz),
        }
    )

    # 1) rec_65_60_3 (t=1, s4=5, exact optimal [2,3] -> 3)
    x5, z5 = build_p1_gf64_rs_subspace_gf4(f4, f64, 1, P1_GF64_WEIGHTS_T1, include_p_inf=True)
    verify_gf4_symplectic_and_rank(f4, x5, z5)
    records.append(
        {
            "id": "rec_65_60_3",
            "role": "record",
            "mode": "gf4",
            "n": 65,
            "k": 60,
            "d": 3,
            "s4": 5,
            "r": None,
            "f16_linear": False,
            "f4_linear": True,
            "construction_label": expected_construction_label("rec_65_60_3", 65),
            "construction_meta": {
                "family": "p1_gf64_rs_subspace",
                "t": 1,
                "weights_gf4": list(P1_GF64_WEIGHTS_T1),
                "complete_in_pg_s4_minus_1_4": True,
            },
            "H_gf4": {"X": x5, "Z": z5},
            "generator_sha256": generator_sha256_gf4(x5, z5),
        }
    )

    # 2) rec_65_54_5 (t=3, s4=11, exact optimal [4,5] -> 5)
    x11, z11 = build_p1_gf64_rs_subspace_gf4(f4, f64, 3, P1_GF64_WEIGHTS_T3, include_p_inf=True)
    verify_gf4_symplectic_and_rank(f4, x11, z11)
    records.append(
        {
            "id": "rec_65_54_5",
            "role": "record",
            "mode": "gf4",
            "n": 65,
            "k": 54,
            "d": 5,
            "s4": 11,
            "r": None,
            "f16_linear": False,
            "f4_linear": True,
            "construction_label": expected_construction_label("rec_65_54_5", 65),
            "construction_meta": {
                "family": "p1_gf64_rs_subspace",
                "t": 3,
                "weights_gf4": list(P1_GF64_WEIGHTS_T3),
                "complete_in_pg_s4_minus_1_4": True,
            },
            "H_gf4": {"X": x11, "Z": z11},
            "generator_sha256": generator_sha256_gf4(x11, z11),
        }
    )

    # 3..36) rec_67_51_6 .. rec_100_84_6 (r=8, Fermat-prime [257,249,6]_{16} Hermitian-weighted)
    for n in range(67, 101):
        orbit_mode, orbit_reps, orbit_weights = FERMAT_257_R8_SPECS[n]
        h_mat = f257.reconstruct_h_gf16(orbit_mode, orbit_reps, orbit_weights)
        verify_hermitian_hso_and_rank(f16, h_mat)
        k = n - 16
        rid = f"rec_{n}_{k}_6"
        records.append(
            {
                "id": rid,
                "role": "record",
                "mode": "f16",
                "n": n,
                "k": k,
                "d": 6,
                "s4": 16,
                "r": 8,
                "f16_linear": True,
                "f4_linear": True,
                "construction_label": expected_construction_label(rid, n, orbit_mode),
                "construction_meta": {
                    "family": "fermat_257_cyclic_1_15",
                    "orbit_mode": orbit_mode,
                    "orbit_reps": list(orbit_reps),
                    "orbit_weights_gf4": list(orbit_weights),
                },
                "H_gf16": h_mat,
                "generator_sha256": generator_sha256_f16(h_mat),
            }
        )

    return {
        "schema_version": 1,
        "q": 4,
        "field": "GF(16)",
        "primary_record_count": 36,
        "exact_optimal_count": 2,
        "records": records,
    }


def validate_records_document(
    f4: GF4,
    f16: GF16,
    f64: GF64,
    f257: Fermat257Context,
    pin: dict[str, Any],
    rec_doc: dict[str, Any],
    ct_cells: dict[tuple[int, int], tuple[int, int]],
    std_map: dict[tuple[int, int], int],
    cons_map: dict[tuple[int, int], int],
) -> None:
    if not is_strict_int(rec_doc.get("schema_version")) or rec_doc["schema_version"] != 1:
        raise ValueError("Invalid records.json schema_version")
    if rec_doc.get("q") != 4 or rec_doc.get("field") != "GF(16)":
        raise ValueError("Invalid records.json q/field")
    recs = rec_doc.get("records")
    if not isinstance(recs, list) or len(recs) != 37:
        raise ValueError("Expected 37 entries (1 baseline + 36 primary records) in records.json")
    if rec_doc.get("primary_record_count") != 36 or rec_doc.get("exact_optimal_count") != 2:
        raise ValueError("Invalid summary counts in records.json")

    expected_ids = ["baseline_10_2_4", "rec_65_60_3", "rec_65_54_5"] + [f"rec_{n}_{n - 16}_6" for n in range(67, 101)]
    if [e.get("id") for e in recs] != expected_ids:
        raise ValueError("records.json entry IDs or ordering mismatch")

    for entry in recs:
        rid = entry["id"]
        role = entry.get("role")
        mode = entry.get("mode")
        n, k, d, s4 = entry.get("n"), entry.get("k"), entry.get("d"), entry.get("s4")
        if not all(is_strict_int(v) for v in (n, k, d, s4)):
            raise ValueError(f"Non-int parameters in {rid}")
        meta = entry.get("construction_meta")
        if not isinstance(meta, dict):
            raise ValueError(f"Missing construction_meta in {rid}")

        if rid == "baseline_10_2_4":
            if role != "baseline" or mode != "gf4" or (n, k, d, s4) != (10, 2, 4, 8):
                raise ValueError("Baseline metadata mismatch")
            bx, bz = extract_baseline_gf4_from_pin(f4, pin)
            if entry.get("H_gf4") != {"X": bx, "Z": bz}:
                raise ValueError("Baseline H_gf4 reconstruction mismatch")
            if entry.get("generator_sha256") != generator_sha256_gf4(bx, bz):
                raise ValueError("Baseline generator_sha256 mismatch")
            if entry.get("construction_label") != expected_construction_label(rid, 10):
                raise ValueError("Baseline construction_label mismatch")
            continue

        if role != "record":
            raise ValueError(f"Expected role='record' for {rid}")
        lo, hi = ct_cells[(n, k)]
        if d <= lo or d > hi:
            raise ValueError(f"{rid} distance {d} does not strictly beat codetables [{lo}, {hi}]")
        if std_map.get((n, k), lo) >= d:
            raise ValueError(f"{rid} collides with standard prior-art closure")
        if cons_map.get((n, k), lo) >= d:
            raise ValueError(f"{rid} collides with ultra-conservative prior-art closure")

        if rid in ("rec_65_60_3", "rec_65_54_5"):
            exp_t = 1 if rid == "rec_65_60_3" else 3
            exp_w = list(P1_GF64_WEIGHTS_T1 if exp_t == 1 else P1_GF64_WEIGHTS_T3)
            if mode != "gf4" or meta.get("family") != "p1_gf64_rs_subspace" or meta.get("t") != exp_t:
                raise ValueError(f"{rid} construction_meta family/t mismatch")
            if meta.get("weights_gf4") != exp_w:
                raise ValueError(f"{rid} reconstruction mismatch: altered weights_gf4")
            if meta.get("complete_in_pg_s4_minus_1_4") is not True:
                raise ValueError(f"{rid} completeness flag mismatch")
            rx, rz = build_p1_gf64_rs_subspace_gf4(f4, f64, exp_t, meta["weights_gf4"], include_p_inf=True)
            if entry.get("H_gf4") != {"X": rx, "Z": rz}:
                raise ValueError(f"{rid} H_gf4 reconstruction mismatch")
            if entry.get("generator_sha256") != generator_sha256_gf4(rx, rz):
                raise ValueError(f"{rid} generator_sha256 mismatch")
            if entry.get("construction_label") != expected_construction_label(rid, n):
                raise ValueError(f"{rid} construction_label mismatch")
        else:
            exp_mode, exp_reps, exp_w = FERMAT_257_R8_SPECS[n]
            if mode != "f16" or meta.get("family") != "fermat_257_cyclic_1_15":
                raise ValueError(f"{rid} construction_meta family mismatch")
            if (
                meta.get("orbit_mode") != exp_mode
                or meta.get("orbit_reps") != list(exp_reps)
                or meta.get("orbit_weights_gf4") != list(exp_w)
            ):
                raise ValueError(f"{rid} reconstruction mismatch: altered orbit/weight metadata")
            rh = f257.reconstruct_h_gf16(meta["orbit_mode"], meta["orbit_reps"], meta["orbit_weights_gf4"])
            if entry.get("H_gf16") != rh:
                raise ValueError(f"{rid} H_gf16 reconstruction mismatch")
            if entry.get("generator_sha256") != generator_sha256_f16(rh):
                raise ValueError(f"{rid} generator_sha256 mismatch")
            if entry.get("construction_label") != expected_construction_label(rid, n, exp_mode):
                raise ValueError(f"{rid} construction_label mismatch")


# ---------- Full Dual-Engine Certification & Negative Controls ----------


def run_negative_controls(
    f4: GF4,
    f16: GF16,
    mac_bin: Path,
    direct_bin: Path,
    rec_doc: dict[str, Any],
    work_dir: Path,
    *,
    threads: int,
) -> dict[str, Any]:
    # 1) Single-entry non-Hermitian GF(16) tamper on rec_67_51_6
    rec67 = next(e for e in rec_doc["records"] if e["id"] == "rec_67_51_6")
    tamper_f16 = [row[:] for row in rec67["H_gf16"]]
    tamper_f16[0][0] = tamper_f16[0][0] ^ 1
    py_f16_rej = False
    try:
        verify_hermitian_hso_and_rank(f16, tamper_f16)
    except ValueError:
        py_f16_rej = True
    tf16_path = work_dir / "tamper_f16.txt"
    write_gf16_matrix_file(tf16_path, tamper_f16)
    r1_f16 = subprocess.run([str(mac_bin), "--threads", "1", str(tf16_path)], capture_output=True, text=True, check=False)
    r2_f16 = subprocess.run(
        [str(direct_bin), "--max-w", "1", "--threads", "1", str(tf16_path)],
        capture_output=True,
        text=True,
        check=False,
    )

    # 2) Single-entry non-commuting GF(4) tamper on baseline_10_2_4
    base = next(e for e in rec_doc["records"] if e["id"] == "baseline_10_2_4")
    tx = [row[:] for row in base["H_gf4"]["X"]]
    tz = [row[:] for row in base["H_gf4"]["Z"]]
    tx[0][0] = (tx[0][0] + 1) % 4
    py_gf4_rej = False
    try:
        verify_gf4_symplectic_and_rank(f4, tx, tz)
    except ValueError:
        py_gf4_rej = True
    tgf4_path = work_dir / "tamper_gf4.txt"
    write_gf4_matrix_file(tgf4_path, tx, tz)
    r1_gf4 = subprocess.run([str(mac_bin), "--gf4", "--threads", "1", str(tgf4_path)], capture_output=True, text=True, check=False)
    r2_gf4 = subprocess.run(
        [str(direct_bin), "--gf4", "--max-w", "1", "--threads", "1", str(tgf4_path)],
        capture_output=True,
        text=True,
        check=False,
    )

    # 3) Dropped-row supercode of baseline [[10, 2, 4]]_4 -> s4=7 ([[10, 3, d_drop]]_4)
    dx = [row[:] for row in base["H_gf4"]["X"][:-1]]
    dz = [row[:] for row in base["H_gf4"]["Z"][:-1]]
    verify_gf4_symplectic_and_rank(f4, dx, dz)
    drop_path = work_dir / "dropped_baseline.txt"
    write_gf4_matrix_file(drop_path, dx, dz)
    e1_drop = run_engine_macwilliams(mac_bin, drop_path, gf4_mode=True, threads=min(threads, 2))
    a_drop = e1_drop["A"]
    b_drop = macwilliams_q16_prefix(a_drop, 10, 4, e1_drop["total_stabilizers"])
    d_drop = next(w for w in range(1, 5) if b_drop[w] > a_drop[w])
    e2_drop = run_engine_direct(
        direct_bin,
        drop_path,
        max_w=max(1, d_drop - 1) if d_drop > 1 else 1,
        gf4_mode=True,
        threads=min(threads, 2),
        find_witness=True,
    )
    if d_drop == 1:
        drop_match = (
            e1_drop["total_stabilizers"] == 4**7
            and e2_drop["stab_counts"] == [a_drop[1]]
            and e2_drop["logical_counts"] == [b_drop[1] - a_drop[1]]
        )
    else:
        drop_match = (
            e1_drop["total_stabilizers"] == 4**7
            and e2_drop["stab_counts"] == a_drop[1:d_drop]
            and e2_drop["logical_counts"] == [b_drop[w] - a_drop[w] for w in range(1, d_drop)]
            and e2_drop["witness"] is not None
            and verify_witness_gf4_python(
                f4,
                dx,
                dz,
                e2_drop["witness"]["pos"],
                e2_drop["witness"]["x"],
                e2_drop["witness"]["z"],
                expected_w=d_drop,
            )
        )

    controls = {
        "f16_tamper_rejected_python": py_f16_rej,
        "f16_tamper_rejected_engine1_rc": r1_f16.returncode,
        "f16_tamper_rejected_engine2_rc": r2_f16.returncode,
        "gf4_tamper_rejected_python": py_gf4_rej,
        "gf4_tamper_rejected_engine1_rc": r1_gf4.returncode,
        "gf4_tamper_rejected_engine2_rc": r2_gf4.returncode,
        "dropped_row_supercode_s4": 7,
        "dropped_row_supercode_total_stabilizers": e1_drop["total_stabilizers"],
        "dropped_row_supercode_d": d_drop,
        "dropped_row_dual_engine_match": drop_match,
    }
    if not (
        py_f16_rej
        and r1_f16.returncode == 2
        and r2_f16.returncode == 2
        and py_gf4_rej
        and r1_gf4.returncode == 2
        and r2_gf4.returncode == 2
        and drop_match
    ):
        raise ValueError(f"Negative controls failed: {controls}")
    return controls


def certify_all(
    pin_path: Path,
    prior_path: Path,
    rec_path: Path,
    *,
    threads: int = 3,
    build_records_if_needed: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    f4 = GF4()
    f16 = GF16()
    f64 = GF64()
    f257 = Fermat257Context(f16)

    pin = strict_json_load(pin_path, root=REPO_ROOT)
    prior = strict_json_load(prior_path, root=REPO_ROOT)
    ct_cells, std_map, cons_map, p1_disk_sha = validate_pins_and_recompute_prior_art(pin, prior)

    if build_records_if_needed:
        rec_doc = build_records_document(f4, f16, f64, f257, pin)
    else:
        rec_doc = strict_json_load(rec_path, root=REPO_ROOT)

    validate_records_document(f4, f16, f64, f257, pin, rec_doc, ct_cells, std_map, cons_map)

    primaries = [e for e in rec_doc["records"] if e["role"] == "record"]
    violations = verify_mutual_independence(primaries, ct_cells=ct_cells, n_max=100)
    if violations:
        raise ValueError(f"Mutual independence check failed: {violations}")

    with tempfile.TemporaryDirectory(prefix="q4_p2_cert_") as td:
        work_dir = Path(td)
        mac_bin, direct_bin = compile_engines(work_dir)

        cert_entries: list[dict[str, Any]] = []
        for entry in rec_doc["records"]:
            rid = entry["id"]
            role = entry["role"]
            mode = entry["mode"]
            n = entry["n"]
            k = entry["k"]
            d_exp = entry["d"]
            s4 = entry["s4"]
            mat_path = work_dir / f"{rid}.txt"

            if mode == "f16":
                h_mat = entry["H_gf16"]
                r_chk, gf2_rank = verify_hermitian_hso_and_rank(f16, h_mat)
                if r_chk != entry["r"] or 2 * r_chk != s4:
                    raise ValueError(f"{rid} rank metadata mismatch")
                write_gf16_matrix_file(mat_path, h_mat)
                e1 = run_engine_macwilliams(mac_bin, mat_path, gf4_mode=False, threads=threads)
                e2 = run_engine_direct(direct_bin, mat_path, max_w=d_exp - 1, gf4_mode=False, threads=threads, find_witness=True)
                total_stab = 16 ** r_chk
            else:
                x_mat = entry["H_gf4"]["X"]
                z_mat = entry["H_gf4"]["Z"]
                s4_chk, gf2_rank = verify_gf4_symplectic_and_rank(f4, x_mat, z_mat)
                if s4_chk != s4:
                    raise ValueError(f"{rid} s4 rank metadata mismatch")
                write_gf4_matrix_file(mat_path, x_mat, z_mat)
                e1 = run_engine_macwilliams(mac_bin, mat_path, gf4_mode=True, threads=threads)
                e2 = run_engine_direct(direct_bin, mat_path, max_w=d_exp - 1, gf4_mode=True, threads=threads, find_witness=True)
                total_stab = 4 ** s4

            if e1["total_stabilizers"] != total_stab:
                raise ValueError(f"{rid} Engine 1 total_stabilizers mismatch")
            a_full = e1["A"]
            b_prefix = macwilliams_q16_prefix(a_full, n, d_exp, total_stab)
            a_below = a_full[1:d_exp]
            b_below = b_prefix[1:d_exp]
            if a_below != b_below:
                raise ValueError(f"{rid} failed distance lower bound d >= {d_exp}: A={a_below}, B={b_below}")
            logicals_at_d = b_prefix[d_exp] - a_full[d_exp]
            if logicals_at_d <= 0:
                raise ValueError(f"{rid} has no weight-{d_exp} logicals (B_d - A_d = {logicals_at_d})")
            if e2["stab_counts"] != a_below:
                raise ValueError(f"{rid} Engine 2 stab_counts {e2['stab_counts']} != Engine 1 A_below {a_below}")
            if e2["logical_counts"] != [0] * (d_exp - 1):
                raise ValueError(f"{rid} Engine 2 found nontrivial logicals below d: {e2['logical_counts']}")
            wit = e2["witness"]
            if wit is None:
                raise ValueError(f"{rid} Engine 2 returned null witness at weight {d_exp}")
            if mode == "f16":
                wit_ok = verify_witness_f16_python(f16, entry["H_gf16"], wit["pos"], wit["val"], expected_w=d_exp)
            else:
                wit_ok = verify_witness_gf4_python(
                    f4, entry["H_gf4"]["X"], entry["H_gf4"]["Z"], wit["pos"], wit["x"], wit["z"], expected_w=d_exp
                )
            if not wit_ok:
                raise ValueError(f"{rid} Engine 2 logical witness failed independent Python verification")

            min_stab_wt = next(w for w in range(1, n + 1) if a_full[w] > 0)
            is_pure = min_stab_wt > d_exp
            lo, hi = ct_cells[(n, k)]
            exact_opt = (d_exp == hi) if role == "record" else (d_exp == lo == hi)

            cert_entries.append(
                {
                    "id": rid,
                    "role": role,
                    "mode": mode,
                    "n": n,
                    "k": k,
                    "d": d_exp,
                    "s4": s4,
                    "r": entry["r"],
                    "gf2_symplectic_rank": gf2_rank,
                    "codetables_before": [lo, hi],
                    "codetables_gain": d_exp - lo,
                    "exact_optimal": exact_opt,
                    "pure": is_pure,
                    "min_stab_wt": min_stab_wt,
                    "generator_sha256": entry["generator_sha256"],
                    "engine1_total_stabilizers": total_stab,
                    "engine1_A_below_d": a_below,
                    "engine1_B_below_d": b_below,
                    "engine1_A_d": a_full[d_exp],
                    "engine1_B_d": b_prefix[d_exp],
                    "engine1_logicals_at_d": logicals_at_d,
                    "engine2_stab_counts_below_d": e2["stab_counts"],
                    "engine2_logical_counts_below_d": e2["logical_counts"],
                    "engine2_witness": wit,
                    "dual_engine_agreement": True,
                }
            )

        # Live PG(4, 4) and PG(10, 4) projective line-completeness certificates
        pg_coverage: dict[str, dict[str, Any]] = {}
        aff64_t1_x, aff64_t1_z = build_p1_gf64_rs_subspace_gf4(f4, f64, 1, [1] * 64, include_p_inf=False)
        aff64_t3_x, aff64_t3_z = build_p1_gf64_rs_subspace_gf4(f4, f64, 3, [1] * 64, include_p_inf=False)
        r65_5 = next(e for e in rec_doc["records"] if e["id"] == "rec_65_60_3")
        r65_11 = next(e for e in rec_doc["records"] if e["id"] == "rec_65_54_5")
        for label, xm, zm in (
            ("pg4_4_affine_64", aff64_t1_x, aff64_t1_z),
            ("rec_65_60_3", r65_5["H_gf4"]["X"], r65_5["H_gf4"]["Z"]),
            ("pg10_4_affine_64", aff64_t3_x, aff64_t3_z),
            ("rec_65_54_5", r65_11["H_gf4"]["X"], r65_11["H_gf4"]["Z"]),
        ):
            p_path = work_dir / f"pg_{label}.txt"
            write_gf4_matrix_file(p_path, xm, zm)
            res_pg = run_engine_pg_line_complete(direct_bin, p_path, threads=threads)
            summary = {
                "s4": res_pg["s4"],
                "n": res_pg["n"],
                "projective_points": res_pg["projective_points"],
                "missing_points": res_pg["missing_points"],
                "missing_lines": res_pg["missing_lines"],
                "complete_for_line_extension": res_pg["complete_for_line_extension"],
            }
            if summary != EXPECTED_PG_LINE_COVERAGE[label]:
                raise ValueError(f"PG line-completeness mismatch for {label}: {summary} != {EXPECTED_PG_LINE_COVERAGE[label]}")
            pg_coverage[label] = summary

        tamper_controls = run_negative_controls(f4, f16, mac_bin, direct_bin, rec_doc, work_dir, threads=threads)

    rec_sha = hashlib.sha256((json.dumps(rec_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")).hexdigest()
    cert_doc: dict[str, Any] = {
        "schema_version": 1,
        "q": 4,
        "field": "GF(16)",
        "compiler_flags": list(COMPILER_FLAGS),
        "macwilliams_c_sha256": sha256_file_strict(MAC_C_PATH, root=REPO_ROOT),
        "direct_c_sha256": sha256_file_strict(DIRECT_C_PATH, root=REPO_ROOT),
        "codetables_pin_sha256": sha256_file_strict(pin_path, root=REPO_ROOT),
        "codetables_table_html_sha256": EXPECTED_TABLE_HTML_SHA256,
        "codetables_last_change": EXPECTED_TABLE_LAST_CHANGE,
        "baseline_html_sha256": EXPECTED_BASELINE_HTML_SHA256,
        "prior_art_pin_sha256": sha256_file_strict(prior_path, root=REPO_ROOT),
        "phase1_certificates_sha256": p1_disk_sha,
        "records_json_sha256": rec_sha,
        "primary_record_count": 36,
        "exact_optimal_count": 2,
        "mutual_independence_verified": True,
        "pg_line_coverage": pg_coverage,
        "tamper_controls": tamper_controls,
        "certificates": cert_entries,
    }
    return rec_doc, cert_doc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode_grp = parser.add_mutually_exclusive_group(required=True)
    mode_grp.add_argument("--build", action="store_true", help="Build records.json and certificates.json")
    mode_grp.add_argument("--check", action="store_true", help="Read-only offline certification replay")
    parser.add_argument("--threads", type=int, default=3)
    parser.add_argument("--pin", type=Path, default=PIN_PATH_DEFAULT)
    parser.add_argument("--prior", type=Path, default=PRIOR_ART_PATH_DEFAULT)
    parser.add_argument("--records", type=Path, default=RECORDS_PATH_DEFAULT)
    parser.add_argument("--certs", type=Path, default=CERTS_PATH_DEFAULT)
    args = parser.parse_args(argv)

    if not (1 <= args.threads <= 4):
        raise ValueError("--threads must be between 1 and 4")

    if args.build:
        rec_doc, cert_doc = certify_all(
            args.pin, args.prior, args.records, threads=args.threads, build_records_if_needed=True
        )
        args.records.parent.mkdir(parents=True, exist_ok=True)
        args.records.write_text(json.dumps(rec_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        args.certs.write_text(json.dumps(cert_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        print(
            f"BUILD PASS: certified {cert_doc['primary_record_count']} mutually independent records "
            f"({cert_doc['exact_optimal_count']} exact-optimal) + 1 live baseline."
        )
        return 0

    rec_doc, cert_doc = certify_all(
        args.pin, args.prior, args.records, threads=args.threads, build_records_if_needed=False
    )
    committed_rec_sha = sha256_file_strict(args.records, root=REPO_ROOT)
    if committed_rec_sha != cert_doc["records_json_sha256"]:
        raise ValueError("Committed records.json SHA-256 differs from canonical serialization")
    committed_cert = strict_json_load(args.certs, root=REPO_ROOT)
    if committed_cert != cert_doc:
        raise ValueError("Committed certificates.json does not match fresh dual-engine certification")
    print(
        f"CHECK PASS: verified {cert_doc['primary_record_count']} mutually independent records "
        f"({cert_doc['exact_optimal_count']} exact-optimal) + 1 live baseline (dual-engine exact match)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
