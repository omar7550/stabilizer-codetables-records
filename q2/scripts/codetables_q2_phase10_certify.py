#!/usr/bin/env python3
"""Dual-engine exact certifier and offline auditor for binary (q=2) codetables.de Phase 10 (d=6, r=10..13, n=56..127).

Strict Grade A exact verification (zero ast.Assert, zero floats, zero network calls, LF-only, symlink-safe):
  1. Verifies pinned live codetables.de q=4 (q=2) 1<=n<=256 grid (33,152 cells), verbatim [[25, 5, 7]]_2
     baseline, and all 7 individual candidate QECC.php cell pages.
  2. Verifies all 41 pinned post-May-2024 prior-art sources (including on-disk SHA-256 verification of local
     Phases 7-9 certificates.json and archived Quantavane sitemap.xml), recomputes standard (5-rule),
     conservative (seeds-only + classical shortening), and ultra-conservative (+ classical shortening on base
     and seeds) transitive closures over 1<=n<=256, and verifies 0 overlap under standard and conservative
     closures plus exact leave-one-out mutual independence of all 7 primary records.
  3. Verifies exact GF(4) Hermitian self-orthogonality / GF(2) symplectic commutation, exact ranks, GF(2)
     symplectic equivalence, exact C_m permutation invariance, and exact generator SHA-256 bindings.
  4. Compiles and executes two independent strict ISO C11 UBSan engines:
       - Engine 1 (scripts/codetables_q2_phase10_macwilliams.c): exact 2^s / 4^r stabilizer weight enumerator
         A_0..A_n + pure-Python full degree-0..n arbitrary-precision integer quantum MacWilliams (Q=4).
       - Engine 2 (scripts/codetables_q2_phase10_syndrome.c): independent direct centralizer MITM (zero
         MacWilliams) confirming exact stab/logical counts below d and canonical minimal-j0 weight-d witness.
  5. Executes negative tamper controls (GF(4) non-Hermitian tamper, GF(2) non-commuting tamper, and
     dropped-row supercode of baseline [[25, 5, 7]]_2 with dual-engine verification).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data" / "codetables_q2_phase10"
PIN_PATH_DEFAULT = DATA_DIR / "codetables_q2_phase10_pin.json"
PRIOR_ART_PATH_DEFAULT = DATA_DIR / "prior_art_pin.json"
RECORDS_PATH_DEFAULT = DATA_DIR / "records.json"
CERTS_PATH_DEFAULT = DATA_DIR / "certificates.json"
QUANTAVANE_SITEMAP_PATH = DATA_DIR / "quantavane_sitemap_pin.xml"
PHASE7_CERTS_PATH = REPO_ROOT / "data" / "codetables_q2_phase7" / "certificates.json"
PHASE8_CERTS_PATH = REPO_ROOT / "data" / "codetables_q2_phase8" / "certificates.json"
PHASE9_CERTS_PATH = REPO_ROOT / "data" / "codetables_q2_phase9" / "certificates.json"
MAC_C_PATH = REPO_ROOT / "scripts" / "codetables_q2_phase10_macwilliams.c"
DIRECT_C_PATH = REPO_ROOT / "scripts" / "codetables_q2_phase10_syndrome.c"

N_MIN = 1
N_MAX = 256
EXPECTED_CELL_COUNT = 33152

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

EXPECTED_TABLE_URL = "https://www.codetables.de/QECC/Tables_color.php?q=4&n0=1&n1=256&k0=0&k1=256"
EXPECTED_TABLE_HTML_SHA256 = "26245491ba119789eb338424ade4e6b5a74dd46e12df7cec47dd79845de4b0b6"
EXPECTED_FULL_GRID_CELLS_SHA256 = "2eab93a78cebf1f3b26463cd23288a8c9c350794dfce845f15db46390929d06b"
EXPECTED_TABLE_LAST_CHANGE = "23.05.2024"
EXPECTED_BASELINE_URL = "https://www.codetables.de/QECC/QECC.php?q=4&n=25&k=5"
EXPECTED_BASELINE_HTML_SHA256 = "62a08c3d6067da3421536b83b464a84238ba51c396fb1b7ef802ad43aaa2a4a4"
EXPECTED_BASELINE_LAST_MODIFIED = "2005-06-24"
EXPECTED_BASELINE_FOOTER_LAST_CHANGE = "10.06.2024"
EXPECTED_CUTOFF_DATE = "2026-12-08"

EXPECTED_PHASE7_CERTS_SHA256 = "a84bec54364af7930b846614fefd05f8d5b4ab413ae8bff14919414f21365c50"
EXPECTED_PHASE8_CERTS_SHA256 = "9c8053b9c8d13980751284957e56d958d6f17c823112981b1877f31dc180a26a"
EXPECTED_PHASE9_CERTS_SHA256 = "9fa5f69a46800f69bfd996c06e3cbfc7bc17909d6eae6fdb1b60ee07b00385b3"
EXPECTED_QUANTAVANE_SITEMAP_SHA256 = "7837cb2de00e42bff7ece36bf6b4f5669f17ef8f6481b5ec64ed8eec644897fb"
EXPECTED_ZERO_HIT_SOURCES_SHA256 = "f3bce9203d298b2375535b7f8d69c68d683356ad40c8813e0ffd497455a4cdc3"
EXPECTED_PRIOR_ART_SOURCE_META_SHA256 = "72c5980ba94831643761ff2f4b8daf09686338eaadbea38a1b4f40f1677b0a10"
EXPECTED_NONEXISTENCE_UPPER_BOUNDS_SHA256 = "a39851bb6de6b4ba5a00da106b8e7ed1c5d924f4b11d74cfd89d057950a2ac52"

# key -> (d_lower, d_upper, html_sha256, last_modified, cell_footer_last_change)
EXPECTED_CANDIDATE_PAGES: dict[str, tuple[int, int, str, str, str]] = {
    "56,36": (5, 7, "6072e00fd52cdc86a15d94d0529b857b1533bcfddc84bcd1b33b918e2ba1a2a4", "2006-04-03", "10.06.2024"),
    "60,40": (5, 6, "91fa294c7c19beaaf8e4d09c92dea98b1ba5b9cbe4ce70faf7981c36c6c32080", "2006-04-03", "10.06.2024"),
    "78,56": (5, 7, "d7f5cbfce022ef9ae38c3949576aead49dddc99dfbc9ce03b87292e61ea45a06", "2006-04-03", "10.06.2024"),
    "80,58": (5, 7, "cf5da9fff9c2b569bc59d6921713f3f952be86f4ef2d908acce75e455d0e3ee5", "2006-04-03", "10.06.2024"),
    "121,95": (5, 8, "344dc7fe65364b750e4f1d5392cc288de630c11ddfeb0ac8f620a1b587eeea98", "2006-04-03", "10.06.2024"),
    "123,97": (5, 8, "1fa9d9af3ab35f0926efede4b1fbaf182a6c2b20dc1d15964be8748a1ba4b94b", "2006-04-03", "10.06.2024"),
    "127,101": (5, 8, "e04f08ac8d48e3bea26323630d58d065d67345b847507497a3b32e71f641592f", "2006-04-03", "10.06.2024"),
}

EXPECTED_RECORD_SPECS: dict[str, dict[str, Any]] = {
    "baseline_25_5_7": {
        "role": "baseline",
        "mode": "gf2",
        "n": 25,
        "k": 5,
        "d": 7,
        "s": 20,
        "r": None,
        "gf4_linear": True,
        "odd_rank_strictly_additive": False,
        "symmetry": None,
        "construction_label": (
            "Live codetables.de verbatim [[25, 5, 7]]_2 binary stabilizer matrix "
            "(20 GF(2)-symplectic rows, last modified 2005-06-24)"
        ),
        "generator_sha256": "cb990591c8fe959bf6dd6928dd5138e2a59e29a0a36b57ab62894327a6de9ce1",
    },
    "rec_56_36_6": {
        "role": "record",
        "mode": "gf4",
        "n": 56,
        "k": 36,
        "d": 6,
        "s": 20,
        "r": 10,
        "gf4_linear": True,
        "odd_rank_strictly_additive": False,
        "symmetry": {"group": "C_13", "cycle_len": 13, "blocks": 4, "fixed_cols": 4},
        "construction_label": (
            "GF(4)-linear Hermitian C_{13}-equivariant bordered quasi-cyclic code "
            "(4x13 + 4 fixed, r=10; CRT dims: (x+1):4 + (x^6+wx^5+w^2x^3+wx+1):6)"
        ),
        "generator_sha256": "e1cef639ff1350f7decf9ee6b675a3d5a87d57231cf3f0aa5226c11609504e75",
    },
    "rec_60_40_6": {
        "role": "record",
        "mode": "gf4",
        "n": 60,
        "k": 40,
        "d": 6,
        "s": 20,
        "r": 10,
        "gf4_linear": True,
        "odd_rank_strictly_additive": False,
        "symmetry": {"group": "C_15", "cycle_len": 15, "blocks": 4, "fixed_cols": 0},
        "construction_label": (
            "GF(4)-linear Hermitian C_{15}-equivariant quasi-cyclic code "
            "(4x15, r=10; CRT dims: (x+1):2 + (x^2+x+w):2 + (x^2+x+w^2):2 + (x^2+wx+1):4; exact optimal [5, 6] -> 6)"
        ),
        "generator_sha256": "cc0a5c1739bb3d523f603d30d2fc47dc5de81d6841c1e46f02e1818d366a9561",
    },
    "rec_78_56_6": {
        "role": "record",
        "mode": "gf4",
        "n": 78,
        "k": 56,
        "d": 6,
        "s": 22,
        "r": 11,
        "gf4_linear": True,
        "odd_rank_strictly_additive": False,
        "symmetry": {"group": "C_15", "cycle_len": 15, "blocks": 5, "fixed_cols": 3},
        "construction_label": (
            "GF(4)-linear Hermitian C_{15}-equivariant bordered quasi-cyclic code "
            "(5x15 + 3 fixed, r=11; CRT dims: (x+1):4 + (x+w^2):1 + (x^2+x+w):2 + (x^2+x+w^2):2 + (x^2+wx+1):2)"
        ),
        "generator_sha256": "45ff2645dc82fc893a5ba516e26176436425dbf97da800273d48c74c56f384ac",
    },
    "rec_80_58_6": {
        "role": "record",
        "mode": "gf4",
        "n": 80,
        "k": 58,
        "d": 6,
        "s": 22,
        "r": 11,
        "gf4_linear": True,
        "odd_rank_strictly_additive": False,
        "symmetry": {"group": "C_15", "cycle_len": 15, "blocks": 5, "fixed_cols": 5},
        "construction_label": (
            "GF(4)-linear Hermitian C_{15}-equivariant bordered quasi-cyclic code "
            "(5x15 + 5 fixed, r=11; CRT dims: (x+1):5 + (x^2+x+w):2 + (x^2+x+w^2):2 + (x^2+wx+1):2)"
        ),
        "generator_sha256": "d15cdcc1d9add18115861eeebbc21e5207c5138302a745446f3bc42a3db77b3b",
    },
    "rec_121_95_6": {
        "role": "record",
        "mode": "gf4",
        "n": 121,
        "k": 95,
        "d": 6,
        "s": 26,
        "r": 13,
        "gf4_linear": True,
        "odd_rank_strictly_additive": False,
        "symmetry": {"group": "C_15", "cycle_len": 15, "blocks": 8, "fixed_cols": 1},
        "construction_label": (
            "GF(4)-linear Hermitian C_{15}-equivariant bordered quasi-cyclic code "
            "(8x15 + 1 fixed, r=13; CRT dims: (x+1):2 + (x+w):1 + (x^2+x+w):4 + (x^2+x+w^2):2 + (x^2+wx+1):4)"
        ),
        "generator_sha256": "24a934c11e8f97f6cbaa33ed801a652711f8202e528a10b6f48ebb6db0c285ed",
    },
    "rec_123_97_6": {
        "role": "record",
        "mode": "gf4",
        "n": 123,
        "k": 97,
        "d": 6,
        "s": 26,
        "r": 13,
        "gf4_linear": True,
        "odd_rank_strictly_additive": False,
        "symmetry": {"group": "C_15", "cycle_len": 15, "blocks": 8, "fixed_cols": 3},
        "construction_label": (
            "GF(4)-linear Hermitian C_{15}-equivariant bordered quasi-cyclic code "
            "(8x15 + 3 fixed, r=13; CRT dims: (x+1):3 + (x+w):1 + (x+w^2):1 + (x^2+x+w):2 + (x^2+x+w^2):2 + (x^2+wx+1):4)"
        ),
        "generator_sha256": "da62a1d431e6f9652d47857f498680698915b3a69620abb87c452f99fb3cdeb5",
    },
    "rec_127_101_6": {
        "role": "record",
        "mode": "gf4",
        "n": 127,
        "k": 101,
        "d": 6,
        "s": 26,
        "r": 13,
        "gf4_linear": True,
        "odd_rank_strictly_additive": False,
        "symmetry": {"group": "C_31", "cycle_len": 31, "blocks": 4, "fixed_cols": 3},
        "construction_label": (
            "GF(4)-linear Hermitian C_{31}-equivariant bordered quasi-cyclic code "
            "(4x31 + 3 fixed, r=13; CRT dims: (x+1):3 + (x^5+x^3+1):5 + (x^5+x^4+x^3+x^2+1):5)"
        ),
        "generator_sha256": "ebf555b3c1bda58d053503a5a215f9b4a9fa1431728479679e5109f5c193804e",
    },
}

EXPECTED_PRIOR_ART_SOURCE_SPECS: dict[str, dict[str, Any]] = {
    "qc_lab_q2_phase4_6": {
        "extracted_n_le_256_count": 13,
        "beating_codetables_count": 13,
        "triples_sha256": "33a6aac8d432ce31f4a7225958b47ad0e0eb24e01d33eb9a8a87186d8ebeb222",
        "beating_triples_sha256": "33a6aac8d432ce31f4a7225958b47ad0e0eb24e01d33eb9a8a87186d8ebeb222",
        "upstream_key": "artifacts_sha256",
        "upstream_sha256": "291fb474b370eac0f629cb8fc0bf341f6af43d4642bbac4f5e20edfd15f22769",
    },
    "qc_lab_q2_phase7": {
        "extracted_n_le_256_count": 7,
        "beating_codetables_count": 7,
        "triples_sha256": "8d0f8b80720eea1c40579c897a905489122400aa1b60599edfa4628a1d82c4f5",
        "beating_triples_sha256": "8d0f8b80720eea1c40579c897a905489122400aa1b60599edfa4628a1d82c4f5",
        "upstream_key": "certificates_sha256",
        "upstream_sha256": EXPECTED_PHASE7_CERTS_SHA256,
    },
    "qc_lab_q2_phase8": {
        "extracted_n_le_256_count": 7,
        "beating_codetables_count": 7,
        "triples_sha256": "283d07866a8d1d6249129a4798e6ee637a69f46bf1978e5d603f4275fbc2f22e",
        "beating_triples_sha256": "283d07866a8d1d6249129a4798e6ee637a69f46bf1978e5d603f4275fbc2f22e",
        "upstream_key": "certificates_sha256",
        "upstream_sha256": EXPECTED_PHASE8_CERTS_SHA256,
    },
    "qc_lab_q2_phase9": {
        "extracted_n_le_256_count": 5,
        "beating_codetables_count": 5,
        "triples_sha256": "23c74c7801e3ce4ae86519c088c977279ce0112be8221901b0a41c984bf78a31",
        "beating_triples_sha256": "23c74c7801e3ce4ae86519c088c977279ce0112be8221901b0a41c984bf78a31",
        "upstream_key": "certificates_sha256",
        "upstream_sha256": EXPECTED_PHASE9_CERTS_SHA256,
    },
    "hashimoto_2026": {
        "extracted_n_le_256_count": 10,
        "beating_codetables_count": 10,
        "triples_sha256": "ec242f445a40f9b98f96bdb185dc8cf7c7917e9924f578ab7cef9b8266db3b79",
        "beating_triples_sha256": "ec242f445a40f9b98f96bdb185dc8cf7c7917e9924f578ab7cef9b8266db3b79",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "22270d6ba3e2446f1ee3ced051308a2cc9a064a690b3708fe79c2633a1dbae35",
    },
    "brsanch_certbounds": {
        "extracted_n_le_256_count": 495,
        "beating_codetables_count": 0,
        "triples_sha256": "ae75221a991426be205554c23adb6fa182765a87c80afe8a15d49b5109dbd1df",
        "beating_triples_sha256": "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "2067eb6a850c48298fdb1297d5ca891ec61b0466cd312adfa9f0e7a84614eab6",
    },
    "thomasabirached1_2026": {
        "extracted_n_le_256_count": 72,
        "beating_codetables_count": 72,
        "triples_sha256": "a0b6bd149e4c5603beb2fcbc47d3d113bf60fc38549de67f158c6c2c1476a288",
        "beating_triples_sha256": "a0b6bd149e4c5603beb2fcbc47d3d113bf60fc38549de67f158c6c2c1476a288",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "9ca88a1af9f3685ef2c5501f157934721115bf2feb8f63f7d156f938f67b56a1",
    },
    "haosenwang1018_2026": {
        "extracted_n_le_256_count": 13,
        "beating_codetables_count": 13,
        "triples_sha256": "91cff7ceeebd6e785ce5b0f59acec87d9b99b84616ad79a95eb7e4b98862f7ea",
        "beating_triples_sha256": "91cff7ceeebd6e785ce5b0f59acec87d9b99b84616ad79a95eb7e4b98862f7ea",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "eb7b0b151a45d5ffa76d7a6e312e6e07ef13b709149ce1743b5bdb53606c52dc",
    },
    "hugo_polloli_2026": {
        "extracted_n_le_256_count": 1,
        "beating_codetables_count": 1,
        "triples_sha256": "7fbb16959d2f75ddfb005b5eaf71d0585bd3a6eaa21b12e4bd80a0cb410b16b6",
        "beating_triples_sha256": "7fbb16959d2f75ddfb005b5eaf71d0585bd3a6eaa21b12e4bd80a0cb410b16b6",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "d90be78dfa097591c51f1ab990119cd119a3dfbe89ec89928b38a5f8648f46c5",
    },
    "unitaryfoundation_qldpc_challenge": {
        "extracted_n_le_256_count": 2441,
        "beating_codetables_count": 30,
        "triples_sha256": "a4cb88ccde211dc8f3f1aad19f94bfa9710e63213e49f6e9eb66272c7155f41c",
        "beating_triples_sha256": "e4ad827c7ec7c96f7935beae4b9e78fc09c3bc4c64c0d60ea06e66c1c64e8296",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "1d7c0acd7431bed8416d1daf626a044aa3a33ffd7c4f4a18bfe81c806411a34d",
    },
    "girard_2026": {
        "extracted_n_le_256_count": 192,
        "beating_codetables_count": 192,
        "triples_sha256": "a0156ad5d24659cf499a8a796200467dea3c7d30c946d73ecb54a724e8640bd6",
        "beating_triples_sha256": "a0156ad5d24659cf499a8a796200467dea3c7d30c946d73ecb54a724e8640bd6",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "c56dc6bb22fae71e3c4cce9f84ba486264bee1519fb76eadebcc6021babf68df",
    },
    "v3r1t4s_2026": {
        "extracted_n_le_256_count": 10,
        "beating_codetables_count": 10,
        "triples_sha256": "979a72d530d10e459d09395c60a25ac5083310f52733ee03caea7b55155053dc",
        "beating_triples_sha256": "979a72d530d10e459d09395c60a25ac5083310f52733ee03caea7b55155053dc",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "2de9ef5264ea4bbbe334bf590f12f5ce89cb8f8ce30a464b4112e55f66a2927f",
    },
    "quantavane_2026": {
        "extracted_n_le_256_count": 27,
        "beating_codetables_count": 27,
        "triples_sha256": "6f40aaccd0a422fb9475bcc832ba28dd077f02cd64cf79b3458b353b0f0cf30d",
        "beating_triples_sha256": "6f40aaccd0a422fb9475bcc832ba28dd077f02cd64cf79b3458b353b0f0cf30d",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": EXPECTED_QUANTAVANE_SITEMAP_SHA256,
    },
    "zenodo_23303035": {
        "extracted_n_le_256_count": 38,
        "beating_codetables_count": 38,
        "triples_sha256": "b318c0c3ec8d64e27e728d2d5a9131526f5f12855a669ef8fba15c6525acd465",
        "beating_triples_sha256": "b318c0c3ec8d64e27e728d2d5a9131526f5f12855a669ef8fba15c6525acd465",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "9bc61ad76bdc14d3d42e4b1de8b8cb439281830686a4bccef23acf135388ba11",
    },
    "zenodo_23481970": {
        "extracted_n_le_256_count": 160,
        "beating_codetables_count": 160,
        "triples_sha256": "4878e7dc7253ccbf43fe9adcaffb06a4ff9006018b2c3787d410f9d6fe342ade",
        "beating_triples_sha256": "4878e7dc7253ccbf43fe9adcaffb06a4ff9006018b2c3787d410f9d6fe342ade",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "f7226ec383c2114e8ace29788d6cc2441b4f10fb900c32d121a08e7c12c4680f",
    },
    "zenodo_23295497": {
        "extracted_n_le_256_count": 15,
        "beating_codetables_count": 15,
        "triples_sha256": "aab1b7dfa199a6c8e0296e46e993287e1f4762f546e61bb5e2d069c1b8938112",
        "beating_triples_sha256": "aab1b7dfa199a6c8e0296e46e993287e1f4762f546e61bb5e2d069c1b8938112",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "3d6e0cb3d8b7b3c341d494f3d57a53bef81d280c9fb296a6e1b31f78772d36a4",
    },
    "zenodo_24768942": {
        "extracted_n_le_256_count": 3,
        "beating_codetables_count": 3,
        "triples_sha256": "013b458c0f48653d7ae15422f180160e0c09abd295976caac268da74375139d9",
        "beating_triples_sha256": "013b458c0f48653d7ae15422f180160e0c09abd295976caac268da74375139d9",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "4e7c2425fc2e05fa3fc82fbffbb037f43857f650a4b4c83ae4c47c8fd4e183bb",
    },
    "zenodo_24767806": {
        "extracted_n_le_256_count": 1,
        "beating_codetables_count": 1,
        "triples_sha256": "da4d0bc50cff7cda0ccbf4edb286f049a81c7eec58f3e6092264765f87ee6916",
        "beating_triples_sha256": "da4d0bc50cff7cda0ccbf4edb286f049a81c7eec58f3e6092264765f87ee6916",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "3fe40d50988579be51f13221128a752c75838d848b3e45ff3040f3381df7e73f",
    },
    "zenodo_24767422": {
        "extracted_n_le_256_count": 4,
        "beating_codetables_count": 4,
        "triples_sha256": "603d659bf7622339734cc41bdf1f2362f5190a8ffe0cc998fd09a2c6c565d843",
        "beating_triples_sha256": "603d659bf7622339734cc41bdf1f2362f5190a8ffe0cc998fd09a2c6c565d843",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "e6d0aa5d0fb13616cfecdd66fc0acb4edd9e7cf1de5deeb7e64c3a44d531bd89",
    },
    "zenodo_24734160": {
        "extracted_n_le_256_count": 7,
        "beating_codetables_count": 7,
        "triples_sha256": "2bfe0d3cbb67dec8428061794d73af72967e55cc3b90d875bbadf89ec51d239d",
        "beating_triples_sha256": "2bfe0d3cbb67dec8428061794d73af72967e55cc3b90d875bbadf89ec51d239d",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "647d53aaf7340d0d2ad2dbca72b33e9d5b555709381a11a2b6b0a66bcf16764c",
    },
    "zenodo_24777147": {
        "extracted_n_le_256_count": 1,
        "beating_codetables_count": 1,
        "triples_sha256": "f40d6e74728ab0b42f687d2e408836a7767e2f9b0149af0050e2baca69d03d44",
        "beating_triples_sha256": "f40d6e74728ab0b42f687d2e408836a7767e2f9b0149af0050e2baca69d03d44",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "73cabe9d72a4b4303a7e524edfde23743cde044d8f130b8bb765f9b182c86ede",
    },
    "zenodo_24807448": {
        "extracted_n_le_256_count": 5,
        "beating_codetables_count": 5,
        "triples_sha256": "99d402b3fcb52b44a99af2182fa70922ac2330da006e4334e24f900d71e6889a",
        "beating_triples_sha256": "99d402b3fcb52b44a99af2182fa70922ac2330da006e4334e24f900d71e6889a",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "eff30db8ca7d675e8c0b094f551452b2fef2074c28c0cb97345f48e366b0b9b5",
    },
    "zenodo_24807352": {
        "extracted_n_le_256_count": 4,
        "beating_codetables_count": 4,
        "triples_sha256": "754bc657a4e8481397ef4ec82fe4b89c345cb7abff845137b977724f23bac5d5",
        "beating_triples_sha256": "754bc657a4e8481397ef4ec82fe4b89c345cb7abff845137b977724f23bac5d5",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "636e9ee4f7b391ad6c0a59581186724a0967194037fb439709b766184362ba83",
    },
    "zenodo_24805913": {
        "extracted_n_le_256_count": 8,
        "beating_codetables_count": 8,
        "triples_sha256": "1cf9c8065b9f1bb55afa7211ffe8700e920be927009b5a1aed51d765a09931fe",
        "beating_triples_sha256": "1cf9c8065b9f1bb55afa7211ffe8700e920be927009b5a1aed51d765a09931fe",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "98503786d96662da74ced1ce3d55cea86d1771e3d9050884bf310193369347ed",
    },
    "zenodo_24805542": {
        "extracted_n_le_256_count": 9,
        "beating_codetables_count": 9,
        "triples_sha256": "057df6775fff49ee8449818232971e2bdd5aa928bf753974d34bc65117799ba1",
        "beating_triples_sha256": "057df6775fff49ee8449818232971e2bdd5aa928bf753974d34bc65117799ba1",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "c168caeaaf030068ca8e72687ee5ee42e0765f01d8be2ed55da837cd6ddded8c",
    },
    "zenodo_24804525": {
        "extracted_n_le_256_count": 3,
        "beating_codetables_count": 3,
        "triples_sha256": "1c90fc3c2e404b072c92c09e11ba4376b3760b2c5730a3df96624646edc194de",
        "beating_triples_sha256": "1c90fc3c2e404b072c92c09e11ba4376b3760b2c5730a3df96624646edc194de",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "748fbe068de92a9297d1533c3b7fc5902f03c44186b1e359b432e03510840c6d",
    },
    "zenodo_24485591": {
        "extracted_n_le_256_count": 4,
        "beating_codetables_count": 4,
        "triples_sha256": "1982bade856dffd9ae44e0a5b2ae5d37cefacceb18dd99077306ebc61c7fc250",
        "beating_triples_sha256": "1982bade856dffd9ae44e0a5b2ae5d37cefacceb18dd99077306ebc61c7fc250",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "1806605fc4e9bb9e59baa3bf6d5f243fff69d847a25c89dc558f833d7ba40cae",
    },
    "zenodo_21701542": {
        "extracted_n_le_256_count": 3,
        "beating_codetables_count": 1,
        "triples_sha256": "89cd09dfece6c667d75684015ecdf34e0b5a72e09050b4f2a8b573b9803bc61b",
        "beating_triples_sha256": "3e86ea9ed8f8b8b5961a78426da6187e171db70e70415f83d4353cc69b3f071c",
        "upstream_key": "artifact_sha256",
        "upstream_sha256": "5f502524b80895a0c822e29bdf54a4c606a32203b69a19843c294244c993d9c6",
    },
    "arxiv_2612_11065v1": {
        "extracted_n_le_256_count": 10,
        "beating_codetables_count": 8,
        "triples_sha256": "2a01083a988af65a6a5e786e5237dfa33011595f789fe52bf75d6a7b6529d806",
        "beating_triples_sha256": "00fe026685a16820ea611745ccc919ed1e4048d6ab02db5316a8074108d16923",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "e0b002fd9cc55658fb4899ab15efda65f806101df0bed739016a1ff7a91e4b51",
    },
    "arxiv_2611_30654v1": {
        "extracted_n_le_256_count": 6,
        "beating_codetables_count": 0,
        "triples_sha256": "9caa22b1a2c5b627d2cd8281ff5c2b34ef2e136e8b0e7a56f861593c96adc1a6",
        "beating_triples_sha256": "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "046b96060aadf542fb05f3c647a8aadf5ae9e39520da8f2a83d53f72a8c4e5f7",
    },
    "arxiv_2611_07962v1": {
        "extracted_n_le_256_count": 1,
        "beating_codetables_count": 1,
        "triples_sha256": "03801a5dc8da91680b104cd7d3c211d8516864d9f2b0c023db885217820a75a2",
        "beating_triples_sha256": "03801a5dc8da91680b104cd7d3c211d8516864d9f2b0c023db885217820a75a2",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "9a629a8e7642c972cff5f3bf5b9fcadfd007bc8e8ce8d554cc218ecf358e3b86",
    },
    "arxiv_2610_36700v1": {
        "extracted_n_le_256_count": 80,
        "beating_codetables_count": 55,
        "triples_sha256": "b626220fc08ce356d83d3096beb39af9ce858a38105054b6c65754b2f518158b",
        "beating_triples_sha256": "cd6415d0ec0113c1e28a979d03c3b01e0259194bb476354f1b421994338a1bee",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "b30b7b9f2a400cabb7a0437c25e4c855682eb6953598a4b4472b96886c330bb4",
    },
    "arxiv_2610_24025v1": {
        "extracted_n_le_256_count": 8,
        "beating_codetables_count": 2,
        "triples_sha256": "9714ea2fb9b1a99e35b6071b79a7022bea957cdd701a95503a23e9324e3c322a",
        "beating_triples_sha256": "cfa328cfdae1d46acfe58c1c2b2a0ce7266879ba11250a1f972686c2d4697463",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "c752839e0ed6e7ba9a70c5ea5ae643e094475d73960dcaa326c9f88ceed0f94c",
    },
    "arxiv_2610_02392v1": {
        "extracted_n_le_256_count": 10,
        "beating_codetables_count": 1,
        "triples_sha256": "735da2d22bf7062d434cbc04d0acfa63b63b9cd0a7f9a53d9f4a3dd00b0e9ea9",
        "beating_triples_sha256": "d0fb1a56738974e16efd6f5d745c2b4212f71612f12a9af49a7da2b209ec86a4",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "609848620866a8dd2e12d93ab2ae6394ff3b656e64afef7b2112dd43abb35106",
    },
    "arxiv_2607_12242v3": {
        "extracted_n_le_256_count": 85,
        "beating_codetables_count": 18,
        "triples_sha256": "138f3e3f3d64df89fc5b3bd9b77aed65829c4192020fbf883a79b632b4193760",
        "beating_triples_sha256": "e64f755a67fd919cffe9a808c744089701a123ecb53c3abc693f5f1f9944755e",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "86a19f6c1288652e16a552cf33405d5d7a612d5819f22e86b1bf3003f6555638",
    },
    "arxiv_2507_17319v2": {
        "extracted_n_le_256_count": 9,
        "beating_codetables_count": 0,
        "triples_sha256": "7cfed4eb54c885bb4d65dbc3f73cb006afd37bb1f6730917931f11ab93fc31c9",
        "beating_triples_sha256": "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "ba987979ade7c0aa94cbf9336ae22dca97549cb53b2c4faaa7c231dd23236833",
    },
    "arxiv_2412_09695v4": {
        "extracted_n_le_256_count": 0,
        "beating_codetables_count": 0,
        "triples_sha256": "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
        "beating_triples_sha256": "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "ddcc66a099a0008f09cb7f01983cc8265788e4170026ee0e9ef79796681af193",
    },
    "arxiv_2410_17754v3": {
        "extracted_n_le_256_count": 10,
        "beating_codetables_count": 5,
        "triples_sha256": "07fa453f220b30b4e355ceb3c7e5ef4048975edb9151c69e70d9595edb30c4e4",
        "beating_triples_sha256": "631a549d7a542193502183927ef6bd4b28dcf2b236236c235726e0ed3dfefaa6",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "f1bf03f5de793cb4907c50dcd05b46b1d6d9c211ad2527cb464afb490f84018a",
    },
    "arxiv_2409_13017v1": {
        "extracted_n_le_256_count": 3,
        "beating_codetables_count": 0,
        "triples_sha256": "66aaf149166555ba4c54c045dd70e6196542e1987c23770fd2d8be92c9ce0d1b",
        "beating_triples_sha256": "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "8d9f86be735b9cf1ad5bbae4062a95eebd1fe09dbde146f6a3315f2089cbe614",
    },
    "arxiv_2405_15057v2": {
        "extracted_n_le_256_count": 165,
        "beating_codetables_count": 0,
        "triples_sha256": "dbe6142913edc8331599d8228b8e1208586b8059087d0122210ea89760dbfca8",
        "beating_triples_sha256": "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
        "upstream_key": "eprint_sha256",
        "upstream_sha256": "a2440762f2c03a7089bd2ad36fcc151ebc4fb634312f8f20dfb637222f7a87d7",
    },
    "bartoli_dastbasteh_2012_2025": {
        "extracted_n_le_256_count": 11,
        "beating_codetables_count": 4,
        "triples_sha256": "9bbbb030f41693a6f5fa17a44c1fc25322853c30d38d7802fea3959c269c92d9",
        "beating_triples_sha256": "f6bc229370c125afdd3dbc465938775a7119abd9d806f6521b641b670695340e",
        "upstream_key": None,
        "upstream_sha256": None,
    },
}


# ---------- Strict I/O, Symlink, and JSON Helpers (Zero Floats, Zero ast.Assert) ----------


def is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def is_strict_str(val: Any) -> bool:
    return isinstance(val, str)


def strict_type_eq(a: Any, b: Any) -> bool:
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return len(a) == len(b) and all(k in b and strict_type_eq(v, b[k]) for k, v in a.items())
    if isinstance(a, (list, tuple)):
        return len(a) == len(b) and all(strict_type_eq(x, y) for x, y in zip(a, b, strict=True))
    return bool(a == b)


def canonical_cells_sha256(ct_cells: dict[tuple[int, int], tuple[int, int]]) -> str:
    rows = sorted((n, k, lo, hi) for (n, k), (lo, hi) in ct_cells.items())
    payload = "\n".join(f"{n},{k},{lo},{hi}" for n, k, lo, hi in rows).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def canonical_zero_hit_sources_sha256(zero_hit_sources: Any) -> str:
    if not isinstance(zero_hit_sources, list) or not zero_hit_sources:
        raise ValueError("checked_zero_hit_sources must be a non-empty list")
    for idx, entry in enumerate(zero_hit_sources):
        if not isinstance(entry, dict) or set(entry.keys()) != {"date", "reference", "description"}:
            raise ValueError(f"Malformed checked_zero_hit_sources[{idx}] schema")
        for fld in ("date", "reference", "description"):
            if not is_strict_str(entry.get(fld)) or not entry[fld]:
                raise ValueError(f"Invalid non-string field {fld!r} in checked_zero_hit_sources[{idx}]")
    payload = json.dumps(zero_hit_sources, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def reject_symlinks(path: Path, *, root: Path) -> Path:
    if root.is_symlink():
        raise ValueError(f"Symlink root rejected: {root}")
    root_res = root.resolve(strict=True)
    if path.is_absolute():
        cand = path
    else:
        if ".." in path.parts:
            raise ValueError(f"Parent traversal rejected: {path}")
        cand = root / path
    try:
        rel = cand.relative_to(root)
    except ValueError:
        try:
            rel = cand.resolve(strict=False).relative_to(root_res)
        except ValueError as exc:
            raise ValueError(f"Path {path} escapes root {root}") from exc
    cur = root_res
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"Symlink component rejected: {cur}")
    if not cur.resolve(strict=False).is_relative_to(root_res):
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


def parse_bound_str(raw: str, n: int, key: str) -> tuple[int, int]:
    if not is_strict_str(raw) or not raw:
        raise ValueError(f"Malformed bound string at {key}: {raw!r}")
    if "-" in raw:
        parts = raw.split("-")
        if len(parts) != 2 or not (parts[0].isdigit() and parts[1].isdigit()):
            raise ValueError(f"Unparseable bound string at {key}: {raw!r}")
        lo, hi = int(parts[0]), int(parts[1])
    else:
        if not raw.isdigit():
            raise ValueError(f"Unparseable bound string at {key}: {raw!r}")
        lo = hi = int(raw)
    if not (1 <= lo <= hi <= n):
        raise ValueError(f"Out-of-range bounds [{lo}, {hi}] at {key}")
    canonical = str(lo) if lo == hi else f"{lo}-{hi}"
    if raw != canonical:
        raise ValueError(f"Non-canonical bound string at {key}: {raw!r}")
    return lo, hi


# ---------- Exact GF(4) & GF(2) Linear Algebra and Witness Verification ----------


class GF4:
    """GF(4) = {0, 1, 2=w, 3=w^2} with w^2 = w + 1 and Hermitian conjugation conj(u) = u^2."""

    MUL: tuple[tuple[int, ...], ...] = (
        (0, 0, 0, 0),
        (0, 1, 2, 3),
        (0, 2, 3, 1),
        (0, 3, 1, 2),
    )
    INV: tuple[int, ...] = (0, 1, 3, 2)
    CONJ: tuple[int, ...] = (0, 1, 3, 2)
    TRACE2: tuple[int, ...] = (0, 0, 1, 1)

    def mul(self, a: int, b: int) -> int:
        return self.MUL[a][b]

    def inv(self, a: int) -> int:
        if a == 0:
            raise ZeroDivisionError("GF(4) inverse of 0")
        return self.INV[a]

    def conj(self, a: int) -> int:
        return self.CONJ[a]


def verify_gf4_hso_and_rank(f4: GF4, h_mat: list[list[int]]) -> tuple[int, int]:
    """Verify H * H^{2T} == 0, full GF(4) rank r, and exact GF(2)-symplectic equivalence (rank 2r, isotropic)."""
    r = len(h_mat)
    if r < 1:
        raise ValueError("Empty H_gf4 matrix")
    n = len(h_mat[0])
    if n < 2 or 2 * r > n:
        raise ValueError(f"Invalid GF(4) dimensions r={r}, n={n}")
    for row in h_mat:
        if len(row) != n or any((not is_strict_int(v)) or v < 0 or v > 3 for v in row):
            raise ValueError("Malformed H_gf4 entry")
    for i in range(r):
        for k in range(i, r):
            acc = 0
            for j in range(n):
                acc ^= f4.mul(h_mat[i][j], f4.conj(h_mat[k][j]))
            if acc != 0:
                raise ValueError(f"H_gf4 not Hermitian self-orthogonal at ({i}, {k})")
    # Exact GF(4) rank
    a_mat = [row[:] for row in h_mat]
    cur = 0
    for col in range(n):
        if cur >= r:
            break
        piv = next((i for i in range(cur, r) if a_mat[i][col] != 0), None)
        if piv is None:
            continue
        a_mat[cur], a_mat[piv] = a_mat[piv], a_mat[cur]
        invp = f4.inv(a_mat[cur][col])
        a_mat[cur] = [f4.mul(v, invp) for v in a_mat[cur]]
        for i in range(cur + 1, r):
            if a_mat[i][col] != 0:
                f = a_mat[i][col]
                a_mat[i] = [a_mat[i][j] ^ f4.mul(f, a_mat[cur][j]) for j in range(n)]
        cur += 1
    if cur != r:
        raise ValueError(f"H_gf4 rank {cur} != {r}")

    # Convert to 2r x 2n GF(2)-symplectic matrix via (x, z) = (u & 1, (u >> 1) & 1)
    sym_rows: list[tuple[int, int]] = []
    for i in range(r):
        for sc in (1, 2):
            xb = 0
            zb = 0
            for j in range(n):
                u = f4.mul(sc, h_mat[i][j])
                if u & 1:
                    xb |= 1 << j
                if u & 2:
                    zb |= 1 << j
            sym_rows.append((xb, zb))
    for i in range(len(sym_rows)):
        xi, zi = sym_rows[i]
        for k in range(i + 1, len(sym_rows)):
            xk, zk = sym_rows[k]
            if (((xi & zk) ^ (zi & xk)).bit_count() & 1) != 0:
                raise ValueError(f"GF(2)-symplectic commutation failed at ({i}, {k})")
    basis: dict[int, int] = {}
    for xb, zb in sym_rows:
        vec = xb | (zb << n)
        while vec:
            msb = vec.bit_length() - 1
            if msb in basis:
                vec ^= basis[msb]
            else:
                basis[msb] = vec
                break
    gf2_rank = len(basis)
    if gf2_rank != 2 * r:
        raise ValueError(f"GF(2)-symplectic rank {gf2_rank} != {2 * r}")
    return r, gf2_rank


def verify_gf2_symplectic_and_rank(x_mat: list[list[int]], z_mat: list[list[int]]) -> int:
    """Verify X Z^T + Z X^T == 0 (mod 2) and full GF(2) rank s."""
    s = len(x_mat)
    if s < 1 or len(z_mat) != s:
        raise ValueError("Malformed GF(2) matrix dimensions")
    n = len(x_mat[0])
    if n < 2 or s > n:
        raise ValueError(f"Invalid GF(2) dimensions s={s}, n={n}")
    sym_rows: list[tuple[int, int]] = []
    for i in range(s):
        if len(x_mat[i]) != n or len(z_mat[i]) != n:
            raise ValueError("Ragged GF(2) matrix")
        xb = 0
        zb = 0
        for j in range(n):
            xv, zv = x_mat[i][j], z_mat[i][j]
            if not (is_strict_int(xv) and is_strict_int(zv) and xv in (0, 1) and zv in (0, 1)):
                raise ValueError("Out-of-range GF(2) entry")
            if xv:
                xb |= 1 << j
            if zv:
                zb |= 1 << j
        sym_rows.append((xb, zb))
    for i in range(s):
        xi, zi = sym_rows[i]
        for k in range(i + 1, s):
            xk, zk = sym_rows[k]
            if (((xi & zk) ^ (zi & xk)).bit_count() & 1) != 0:
                raise ValueError(f"GF(2) symplectic commutation failed at ({i}, {k})")
    basis: dict[int, int] = {}
    for xb, zb in sym_rows:
        vec = xb | (zb << n)
        while vec:
            msb = vec.bit_length() - 1
            if msb in basis:
                vec ^= basis[msb]
            else:
                basis[msb] = vec
                break
    if len(basis) != s:
        raise ValueError(f"GF(2) rank {len(basis)} != {s}")
    return s


def rref_gf4(f4: GF4, h_mat: list[list[int]]) -> list[list[int]]:
    a_mat = [row[:] for row in h_mat]
    r = len(a_mat)
    n = len(a_mat[0])
    cur = 0
    for col in range(n):
        if cur >= r:
            break
        piv = next((i for i in range(cur, r) if a_mat[i][col] != 0), None)
        if piv is None:
            continue
        a_mat[cur], a_mat[piv] = a_mat[piv], a_mat[cur]
        invp = f4.inv(a_mat[cur][col])
        a_mat[cur] = [f4.mul(v, invp) for v in a_mat[cur]]
        for i in range(r):
            if i != cur and a_mat[i][col] != 0:
                f = a_mat[i][col]
                a_mat[i] = [a_mat[i][j] ^ f4.mul(f, a_mat[cur][j]) for j in range(n)]
        cur += 1
    return a_mat


def verify_gf4_cm_symmetry(f4: GF4, h_mat: list[list[int]], sym: dict[str, Any]) -> None:
    """Verify exact C_m cyclic block permutation invariance of rowspan_{GF(4)}(H)."""
    m = sym.get("cycle_len")
    blocks = sym.get("blocks")
    fixed = sym.get("fixed_cols")
    n = len(h_mat[0])
    if not (is_strict_int(m) and is_strict_int(blocks) and is_strict_int(fixed)):
        raise ValueError("Invalid non-integer symmetry metadata")
    if m < 2 or blocks < 1 or fixed < 0 or blocks * m + fixed != n:
        raise ValueError(f"Invalid C_m symmetry geometry: m={m}, blocks={blocks}, fixed={fixed}, n={n}")
    shifted: list[list[int]] = []
    for row in h_mat:
        nr: list[int] = []
        for blk in range(blocks):
            seg = row[blk * m : (blk + 1) * m]
            nr.append(seg[-1])
            nr.extend(seg[:-1])
        nr.extend(row[blocks * m :])
        shifted.append(nr)
    if rref_gf4(f4, h_mat) != rref_gf4(f4, shifted):
        raise ValueError(f"H_gf4 is NOT invariant under claimed C_{m} block shift")


def _gf4_poly_trim(p: list[int]) -> list[int]:
    out = list(p)
    while len(out) > 1 and out[-1] == 0:
        out.pop()
    return out


def _gf4_poly_mul(f4: GF4, a: list[int], b: list[int]) -> list[int]:
    out = [0] * (len(a) + len(b) - 1)
    for i, ca in enumerate(a):
        if ca:
            for j, cb in enumerate(b):
                if cb:
                    out[i + j] ^= f4.mul(ca, cb)
    return _gf4_poly_trim(out)


def _gf4_poly_mod(f4: GF4, a: list[int], b: list[int]) -> list[int]:
    rem = list(a)
    db = len(b) - 1
    lc_inv = f4.inv(b[-1])
    while len(rem) - 1 >= db and any(rem):
        coef = f4.mul(rem[-1], lc_inv)
        shift = len(rem) - 1 - db
        for i in range(db + 1):
            rem[shift + i] ^= f4.mul(coef, b[i])
        rem = _gf4_poly_trim(rem)
    return rem


def _gf4_poly_conj_recip(f4: GF4, p: list[int]) -> list[int]:
    q = [f4.conj(c) for c in reversed(p)]
    inv = f4.inv(q[-1])
    return [f4.mul(c, inv) for c in q]


def _gf4_poly_format(p: list[int]) -> str:
    tok = {1: "1", 2: "w", 3: "w^2"}
    terms: list[str] = []
    for d in range(len(p) - 1, -1, -1):
        c = p[d]
        if c == 0:
            continue
        if d == 0:
            terms.append(tok[c])
        elif d == 1:
            terms.append("x" if c == 1 else f"{tok[c]}x")
        else:
            terms.append(f"x^{d}" if c == 1 else f"{tok[c]}x^{d}")
    return "+".join(terms) if terms else "0"


def factor_xm_plus_1_gf4(f4: GF4, m: int) -> list[list[int]]:
    """Factor x^m + 1 into monic irreducibles over GF(4) and verify product == x^m + 1."""
    if not is_strict_int(m) or m < 3 or (m & 1) == 0:
        raise ValueError(f"Expected odd m >= 3 for GF(4) CRT factorization, got {m!r}")
    xm1 = [1] + [0] * (m - 1) + [1]
    rem = list(xm1)
    factors: list[list[int]] = []
    for deg in range(1, 7):
        if len(rem) - 1 < deg:
            break
        for mask in range(1 << (2 * deg)):
            p = [(mask >> (2 * i)) & 3 for i in range(deg)] + [1]
            if p[0] == 0:
                continue
            r = _gf4_poly_mod(f4, rem, p)
            if len(r) == 1 and r[0] == 0:
                factors.append(p)
                q = [0] * (len(rem) - deg)
                tmp = list(rem)
                for i in range(len(rem) - 1, deg - 1, -1):
                    c = tmp[i]
                    if c:
                        q[i - deg] = c
                        for j in range(deg + 1):
                            tmp[i - deg + j] ^= f4.mul(c, p[j])
                rem = _gf4_poly_trim(q)
    if rem != [1]:
        raise ValueError(f"Incomplete GF(4) factorization of x^{m}+1: leftover {rem}")
    prod = [1]
    for p in factors:
        prod = _gf4_poly_mul(f4, prod, p)
    if prod != xm1:
        raise ValueError(f"GF(4) factorization product check failed for x^{m}+1")
    return factors


def _gf4_rank(f4: GF4, rows: list[list[int]]) -> int:
    mat = rref_gf4(f4, rows)
    return sum(1 for row in mat if any(row))


def _apply_block_shift_gf4(vec: list[int], blocks: int, m: int) -> list[int]:
    out = list(vec)
    for b in range(blocks):
        base = b * m
        for j in range(m):
            out[base + ((j + 1) % m)] = vec[base + j]
    return out


def _apply_poly_shift_gf4(f4: GF4, vec: list[int], p: list[int], blocks: int, m: int) -> list[int]:
    acc = [0] * len(vec)
    cur = list(vec)
    for c in p:
        if c:
            for idx, v in enumerate(cur):
                if v:
                    acc[idx] ^= f4.mul(c, v)
        cur = _apply_block_shift_gf4(cur, blocks, m)
    return acc


def compute_gf4_crt_decomposition(
    f4: GF4, h_mat: list[list[int]], sym: dict[str, Any]
) -> list[dict[str, Any]]:
    """Compute exact GF(4) CRT constituent dimensions dim(S) - rank(p(T)|S) from H_gf4."""
    m = sym["cycle_len"]
    blocks = sym["blocks"]
    r = len(h_mat)
    factors = factor_xm_plus_1_gf4(f4, m)
    dims: dict[tuple[int, ...], int] = {}
    for p in factors:
        imgs = [_apply_poly_shift_gf4(f4, row, p, blocks, m) for row in h_mat]
        dims[tuple(p)] = r - _gf4_rank(f4, imgs)
    total_dim = sum(dims.values())
    if total_dim != r:
        raise ValueError(f"CRT constituent dimensions sum to {total_dim} != r={r}")
    occupied: list[dict[str, Any]] = []
    for p in factors:
        dp = dims[tuple(p)]
        if dp == 0:
            continue
        pr = _gf4_poly_conj_recip(f4, p)
        dpr = dims.get(tuple(pr), 0)
        is_self = p == pr
        if (not is_self) and dpr != 0:
            raise ValueError(
                f"Both conjugate-reciprocal partners {_gf4_poly_format(p)} and {_gf4_poly_format(pr)} are occupied"
            )
        occupied.append(
            {
                "factor": _gf4_poly_format(p),
                "deg": len(p) - 1,
                "dim": dp,
                "self_conjugate": is_self,
                "partner": _gf4_poly_format(pr),
                "partner_dim": dpr,
            }
        )
    return occupied


def format_crt_summary(decomp: list[dict[str, Any]]) -> str:
    return " + ".join(f"({item['factor']}):{item['dim']}" for item in decomp)


def macwilliams_q4_full(a_full: list[int], n: int, total_stab: int) -> list[int]:
    """Full degree-0..n exact arbitrary-precision integer binary quantum MacWilliams transform (Q=4).

    Uses the exact integer 3-term Krawtchouk recurrence for P_j(w; n, Q=4):
      P_0(w) = 1
      P_1(w) = 3*n - 4*w
      (j + 1) * P_{j+1}(w) = (3*n - 2*j - 4*w) * P_j(w) - 3 * (n - j + 1) * P_{j-1}(w)
    Verifies exact divisibility by total_stab, B[j] >= A[j] >= 0 for ALL 0 <= j <= n,
    and the global MacWilliams identity sum(B) * total_stab == 4^n.
    """
    if len(a_full) != n + 1:
        raise ValueError(f"Expected A_full length {n + 1}, got {len(a_full)}")
    if any((not is_strict_int(v)) or v < 0 for v in a_full):
        raise ValueError("Negative or non-integer entry in A_full")
    if a_full[0] != 1 or sum(a_full) != total_stab:
        raise ValueError(f"Invalid A_full normalization: A[0]={a_full[0]}, sum={sum(a_full)} != {total_stab}")

    nz_terms = [(w, aw) for w, aw in enumerate(a_full) if aw != 0]
    p_prev = [1] * len(nz_terms)
    p_curr = [3 * n - 4 * w for w, _ in nz_terms]
    b_full: list[int] = [0] * (n + 1)

    for j in range(n + 1):
        if j == 0:
            num = sum(aw for _, aw in nz_terms)
        elif j == 1:
            num = sum(aw * pc for (_, aw), pc in zip(nz_terms, p_curr, strict=True))
        else:
            p_next: list[int] = []
            jm1 = j - 1
            c_prev = 3 * (n - jm1 + 1)
            for idx, (w, _aw) in enumerate(nz_terms):
                rhs = (3 * n - 2 * jm1 - 4 * w) * p_curr[idx] - c_prev * p_prev[idx]
                if rhs % j != 0:
                    raise ValueError(f"Internal Krawtchouk integrality failure at j={j}, w={w}")
                p_next.append(rhs // j)
            p_prev = p_curr
            p_curr = p_next
            num = sum(aw * pc for (_, aw), pc in zip(nz_terms, p_curr, strict=True))

        if num % total_stab != 0:
            raise ValueError(f"MacWilliams divisibility failure at degree j={j}")
        bj = num // total_stab
        if bj < 0:
            raise ValueError(f"Negative MacWilliams coefficient B_{j} = {bj}")
        if bj < a_full[j]:
            raise ValueError(f"MacWilliams monotonicity violated at degree j={j}: B_{j}={bj} < A_{j}={a_full[j]}")
        b_full[j] = bj

    if sum(b_full) * total_stab != 4**n:
        raise ValueError("Global MacWilliams identity sum(B) * |S| != 4^n")
    return b_full


def verify_witness_gf2_python(
    x_mat: list[list[int]],
    z_mat: list[list[int]],
    pos: list[int],
    pauli: list[int],
    *,
    expected_w: int,
) -> bool:
    """Verify Pauli witness (pos, pauli in {1=X, 2=Z, 3=Y}) is in C \\ S over GF(2)."""
    s = len(x_mat)
    n = len(x_mat[0])
    if len(pos) != expected_w or len(pauli) != expected_w:
        return False
    if len(set(pos)) != expected_w or any((not is_strict_int(p)) or p < 0 or p >= n for p in pos):
        return False
    if pos != sorted(pos):
        return False
    if any((not is_strict_int(v)) or v < 1 or v > 3 for v in pauli):
        return False
    wx = 0
    wz = 0
    for p, v in zip(pos, pauli, strict=True):
        if v & 1:
            wx |= 1 << p
        if v & 2:
            wz |= 1 << p
    # Check commutation with every stabilizer row and build GF(2) basis of S
    basis: dict[int, int] = {}
    for i in range(s):
        rx = 0
        rz = 0
        for j in range(n):
            if x_mat[i][j]:
                rx |= 1 << j
            if z_mat[i][j]:
                rz |= 1 << j
        if (((rx & wz) ^ (rz & wx)).bit_count() & 1) != 0:
            return False
        vec = rx | (rz << n)
        while vec:
            msb = vec.bit_length() - 1
            if msb in basis:
                vec ^= basis[msb]
            else:
                basis[msb] = vec
                break
    # Check witness is NOT in rowspan(S)
    wvec = wx | (wz << n)
    while wvec:
        msb = wvec.bit_length() - 1
        if msb in basis:
            wvec ^= basis[msb]
        else:
            return True
    return False


def verify_witness_gf4_python(
    f4: GF4,
    h_mat: list[list[int]],
    pos: list[int],
    pauli: list[int],
    *,
    expected_w: int,
) -> bool:
    """Verify Pauli witness (pos, pauli in GF(4)^*={1,2,3}) is in S^{perp_H} \\ S over GF(4)."""
    r = len(h_mat)
    n = len(h_mat[0])
    if len(pos) != expected_w or len(pauli) != expected_w:
        return False
    if len(set(pos)) != expected_w or any((not is_strict_int(p)) or p < 0 or p >= n for p in pos):
        return False
    if pos != sorted(pos):
        return False
    if any((not is_strict_int(v)) or v < 1 or v > 3 for v in pauli):
        return False
    # Hermitian orthogonality: sum_j H[i][j] * conj(v_j) == 0 over GF(4)
    for row in h_mat:
        acc = 0
        for p, v in zip(pos, pauli, strict=True):
            acc ^= f4.mul(row[p], f4.conj(v))
        if acc != 0:
            return False
    # Check witness is NOT in rowspan_{GF(4)}(H)
    vec = [0] * n
    for p, v in zip(pos, pauli, strict=True):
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
        invp = f4.inv(a_mat[cur][col])
        a_mat[cur] = [f4.mul(x, invp) for x in a_mat[cur]]
        for i in range(cur + 1, r + 1):
            if a_mat[i][col] != 0:
                f = a_mat[i][col]
                a_mat[i] = [a_mat[i][j] ^ f4.mul(f, a_mat[cur][j]) for j in range(n)]
        cur += 1
    return cur == r + 1


# ---------- Exact Transitive Propagation & Mutual Independence ----------


def propagate_closure_exact(
    base_cells: dict[tuple[int, int], int],
    seeds: list[tuple[int, int, int]],
    *,
    n_max: int = N_MAX,
    include_classical_shorten: bool = False,
    include_direct_sum: bool = True,
) -> dict[tuple[int, int], int]:
    """Exact transitive quantum propagation closure over 1 <= n <= n_max, 0 <= k <= n."""
    best: list[list[int]] = [[0] * (n + 1) for n in range(n_max + 1)]
    for (n, k), d in base_cells.items():
        if 1 <= n <= n_max and 0 <= k <= n and d > best[n][k]:
            best[n][k] = d
    for n, k, d in seeds:
        if 1 <= n <= n_max and 0 <= k <= n and d > best[n][k]:
            best[n][k] = d

    changed = True
    while changed:
        changed = False
        unary_changed = True
        while unary_changed:
            unary_changed = False
            for n in range(1, n_max + 1):
                row = best[n]
                for k in range(n + 1):
                    d = row[k]
                    if d <= 0:
                        continue
                    if n + 1 <= n_max:
                        if d > best[n + 1][k]:
                            best[n + 1][k] = d
                            unary_changed = True
                            changed = True
                        if k >= 1 and d > best[n + 1][k - 1]:
                            best[n + 1][k - 1] = d
                            unary_changed = True
                            changed = True
                    if k >= 1 and d > row[k - 1]:
                        row[k - 1] = d
                        unary_changed = True
                        changed = True
                    if d >= 2 and n >= 2:
                        dm1 = d - 1
                        if k + 1 <= n - 1 and dm1 > best[n - 1][k + 1]:
                            best[n - 1][k + 1] = dm1
                            unary_changed = True
                            changed = True
                        if k <= n - 1 and dm1 > best[n - 1][k]:
                            best[n - 1][k] = dm1
                            unary_changed = True
                            changed = True
                    if include_classical_shorten and n >= 2 and k >= 1:
                        if d > best[n - 1][k - 1]:
                            best[n - 1][k - 1] = d
                            unary_changed = True
                            changed = True

        if include_direct_sum:
            by_d: dict[int, list[tuple[int, int]]] = {}
            for n in range(1, n_max):
                row = best[n]
                max_k_for_d: dict[int, int] = {}
                for k in range(n + 1):
                    d = row[k]
                    if d >= 3:
                        max_k_for_d[d] = k
                prev_k = -1
                for d in sorted(max_k_for_d.keys(), reverse=True):
                    mk = max_k_for_d[d]
                    if mk > prev_k:
                        by_d.setdefault(d, []).append((n, mk))
                        prev_k = mk
            best_k_ge: list[int] = [-1] * (n_max + 1)
            for d in sorted(by_d.keys(), reverse=True):
                pts = by_d[d]
                for n1, k1 in pts:
                    if k1 > best_k_ge[n1]:
                        best_k_ge[n1] = k1
                active_n2 = [(n2, best_k_ge[n2]) for n2 in range(1, n_max) if best_k_ge[n2] >= 0]
                for n1, k1 in pts:
                    lim = n_max - n1
                    for n2, k2 in active_n2:
                        if n2 > lim:
                            break
                        ns = n1 + n2
                        ks = k1 + k2
                        if d > best[ns][ks]:
                            best[ns][ks] = d
                            changed = True

    out: dict[tuple[int, int], int] = {}
    for n in range(1, n_max + 1):
        row = best[n]
        for k in range(n + 1):
            if row[k] > 0:
                out[(n, k)] = row[k]
    return out


def verify_mutual_independence(
    primaries: list[dict[str, Any]],
    *,
    ct_cells: dict[tuple[int, int], tuple[int, int]],
    n_max: int = N_MAX,
) -> list[str]:
    base_lo = {nk: lh[0] for nk, lh in ct_cells.items()}
    violations: list[str] = []
    for idx, rec in enumerate(primaries):
        other_seeds = [
            (int(o["n"]), int(o["k"]), int(o["d"]))
            for j, o in enumerate(primaries)
            if j != idx
        ]
        closure = propagate_closure_exact(
            base_lo,
            other_seeds,
            n_max=n_max,
            include_classical_shorten=False,
            include_direct_sum=True,
        )
        got = closure.get((int(rec["n"]), int(rec["k"])), 0)
        if got >= int(rec["d"]):
            violations.append(
                f"{rec['id']} [[{rec['n']},{rec['k']},{rec['d']}]]_2 derivable (d_closure={got}) from remaining records"
            )
    return violations


# ---------- Pin, Prior-Art & Records Provenance Validation ----------


def generator_sha256_gf2(x_mat: list[list[int]], z_mat: list[list[int]]) -> str:
    payload = json.dumps({"X": x_mat, "Z": z_mat}, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def generator_sha256_gf4(h_mat: list[list[int]]) -> str:
    payload = json.dumps(h_mat, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def extract_baseline_gf2_from_pin(pin: dict[str, Any]) -> tuple[list[list[int]], list[list[int]]]:
    base = pin.get("baseline")
    if not isinstance(base, dict):
        raise ValueError("Missing baseline object in codetables pin")
    if base.get("n") != 25 or base.get("k") != 5 or base.get("d") != 7 or base.get("q") != 2:
        raise ValueError("Invalid baseline metadata in codetables pin")
    rows = base.get("rows")
    if not isinstance(rows, list) or len(rows) != 20:
        raise ValueError("Expected 20 baseline rows in codetables pin")
    x_mat: list[list[int]] = []
    z_mat: list[list[int]] = []
    for row in rows:
        if not isinstance(row, dict) or not is_strict_str(row.get("x")) or not is_strict_str(row.get("z")):
            raise ValueError("Malformed baseline row in codetables pin")
        xs, zs = row["x"], row["z"]
        if len(xs) != 25 or len(zs) != 25 or any(c not in ("0", "1") for c in xs + zs):
            raise ValueError("Invalid baseline bitstring in codetables pin")
        x_mat.append([int(c) for c in xs])
        z_mat.append([int(c) for c in zs])
    return x_mat, z_mat


def validate_pins_and_recompute_prior_art(
    pin: dict[str, Any],
    prior: dict[str, Any],
) -> tuple[
    dict[tuple[int, int], tuple[int, int]],
    dict[tuple[int, int], int],
    dict[tuple[int, int], int],
    dict[str, str],
]:
    if not is_strict_int(pin.get("schema_version")) or pin["schema_version"] != 1:
        raise ValueError("Invalid codetables pin schema_version")
    if (
        not strict_type_eq(pin.get("q_code"), 4)
        or not strict_type_eq(pin.get("alphabet_size"), 2)
        or not strict_type_eq(pin.get("n_min"), N_MIN)
        or not strict_type_eq(pin.get("n_max"), N_MAX)
    ):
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
    if (
        not isinstance(cells_obj, dict)
        or len(cells_obj) != EXPECTED_CELL_COUNT
        or not strict_type_eq(pin.get("cell_count"), EXPECTED_CELL_COUNT)
    ):
        raise ValueError(f"Codetables pin must contain exactly {EXPECTED_CELL_COUNT} cells")
    ct_cells: dict[tuple[int, int], tuple[int, int]] = {}
    for key, raw in cells_obj.items():
        if not is_strict_str(key) or "," not in key:
            raise ValueError(f"Malformed cell key {key!r}")
        ns, ks = key.split(",", 1)
        if not (ns.isdigit() and ks.isdigit()):
            raise ValueError(f"Non-numeric cell key {key!r}")
        n, k = int(ns), int(ks)
        if key != f"{n},{k}" or not (N_MIN <= n <= N_MAX and 0 <= k <= n):
            raise ValueError(f"Out-of-range cell key {key!r}")
        ct_cells[(n, k)] = parse_bound_str(raw, n, key)
    if len(ct_cells) != EXPECTED_CELL_COUNT:
        raise ValueError(f"Incomplete 1<=n<={N_MAX} grid in codetables pin")

    full_grid_sha = canonical_cells_sha256(ct_cells)
    if full_grid_sha != EXPECTED_FULL_GRID_CELLS_SHA256:
        raise ValueError(
            f"Full {EXPECTED_CELL_COUNT}-cell grid digest mismatch: {full_grid_sha} != {EXPECTED_FULL_GRID_CELLS_SHA256}"
        )

    cand_pages = pin.get("candidate_cell_pages")
    if not isinstance(cand_pages, dict) or set(cand_pages.keys()) != set(EXPECTED_CANDIDATE_PAGES.keys()):
        raise ValueError("candidate_cell_pages keys mismatch expected 7 Phase 10 targets")
    for key, (exp_lo, exp_hi, exp_sha, exp_mod, exp_foot) in EXPECTED_CANDIDATE_PAGES.items():
        cp = cand_pages[key]
        if not isinstance(cp, dict):
            raise ValueError(f"Malformed candidate cell page entry at {key}")
        n_s, k_s = key.split(",")
        n_i, k_i = int(n_s), int(k_s)
        exp_url = f"https://www.codetables.de/QECC/QECC.php?q=4&n={n_i}&k={k_i}"
        if cp.get("url") != exp_url:
            raise ValueError(f"forged candidate page URL at {key}: {cp.get('url')!r}")
        if not strict_type_eq(cp.get("n"), n_i) or not strict_type_eq(cp.get("k"), k_i):
            raise ValueError(f"Candidate cell page (n,k) mismatch at {key}")
        if (
            cp.get("html_sha256") != exp_sha
            or cp.get("last_modified") != exp_mod
            or cp.get("cell_footer_last_change") != exp_foot
        ):
            raise ValueError(f"Candidate cell page digest/date mismatch at {key}")
        if not strict_type_eq(cp.get("d_lower"), exp_lo) or not strict_type_eq(cp.get("d_upper"), exp_hi):
            raise ValueError(f"Candidate cell page pinned live bounds mismatch at {key}")
        if ct_cells[(n_i, k_i)] != (exp_lo, exp_hi):
            raise ValueError(f"Table cell pinned live bounds mismatch at {key}")

    # Validate prior_art_pin.json + on-disk external/prior-phase SHA-256 bindings
    if not is_strict_int(prior.get("schema_version")) or prior["schema_version"] != 1:
        raise ValueError("Invalid prior_art schema_version")
    if prior.get("cutoff_date") != EXPECTED_CUTOFF_DATE or prior.get("audit_date") != EXPECTED_CUTOFF_DATE:
        raise ValueError(f"Invalid cutoff_date/audit_date in prior_art_pin.json (expected {EXPECTED_CUTOFF_DATE})")
    if not strict_type_eq(prior.get("q"), 2) or not strict_type_eq(prior.get("n_max"), N_MAX):
        raise ValueError("Invalid prior_art q/n_max metadata")
    if prior.get("codetables_last_change") != EXPECTED_TABLE_LAST_CHANGE:
        raise ValueError("prior_art codetables_last_change mismatch")
    if prior.get("codetables_table_html_sha256") != EXPECTED_TABLE_HTML_SHA256:
        raise ValueError("prior_art codetables_table_html_sha256 mismatch")

    p7_disk_sha = sha256_file_strict(PHASE7_CERTS_PATH, root=REPO_ROOT)
    if p7_disk_sha != EXPECTED_PHASE7_CERTS_SHA256:
        raise ValueError(f"On-disk Phase 7 certificates.json SHA-256 mismatch: {p7_disk_sha}")
    p8_disk_sha = sha256_file_strict(PHASE8_CERTS_PATH, root=REPO_ROOT)
    if p8_disk_sha != EXPECTED_PHASE8_CERTS_SHA256:
        raise ValueError(f"On-disk Phase 8 certificates.json SHA-256 mismatch: {p8_disk_sha}")
    p9_disk_sha = sha256_file_strict(PHASE9_CERTS_PATH, root=REPO_ROOT)
    if p9_disk_sha != EXPECTED_PHASE9_CERTS_SHA256:
        raise ValueError(f"On-disk Phase 9 certificates.json SHA-256 mismatch: {p9_disk_sha}")
    qv_disk_sha = sha256_file_strict(QUANTAVANE_SITEMAP_PATH, root=REPO_ROOT)
    if qv_disk_sha != EXPECTED_QUANTAVANE_SITEMAP_SHA256:
        raise ValueError(f"On-disk quantavane_sitemap_pin.xml SHA-256 mismatch: {qv_disk_sha}")

    sources = prior.get("sources")
    if not isinstance(sources, list):
        raise ValueError("prior_art sources must be a list")
    seen_ids: set[str] = set()
    all_beating_seeds: set[tuple[int, int, int]] = set()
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
        if up_key is not None and src.get(up_key) != spec["upstream_sha256"]:
            raise ValueError(f"Upstream digest mismatch for {sid} ({up_key})")
        if sid == "qc_lab_q2_phase7" and src.get("certificates_sha256") != p7_disk_sha:
            raise ValueError("Phase 7 certificates_sha256 mismatch against on-disk file")
        if sid == "qc_lab_q2_phase8" and src.get("certificates_sha256") != p8_disk_sha:
            raise ValueError("Phase 8 certificates_sha256 mismatch against on-disk file")
        if sid == "qc_lab_q2_phase9" and src.get("certificates_sha256") != p9_disk_sha:
            raise ValueError("Phase 9 certificates_sha256 mismatch against on-disk file")
        if sid == "quantavane_2026" and src.get("artifact_sha256") != qv_disk_sha:
            raise ValueError("Quantavane sitemap SHA-256 mismatch against on-disk pin")

        triples_raw = src.get("triples")
        if not isinstance(triples_raw, list):
            raise ValueError(f"Missing triples list in {sid}")
        parsed: list[tuple[int, int, int]] = []
        for t in triples_raw:
            if not isinstance(t, list) or len(t) != 3 or not all(is_strict_int(v) for v in t):
                raise ValueError(f"Malformed triple in {sid}")
            tn, tk, td = t[0], t[1], t[2]
            if not (N_MIN <= tn <= N_MAX and 0 <= tk <= tn and td >= 1):
                raise ValueError(f"Out-of-range triple in {sid}: {t}")
            parsed.append((tn, tk, td))
        uniq = sorted(set(parsed))
        if (
            not strict_type_eq(src.get("extracted_n_le_256_count"), spec["extracted_n_le_256_count"])
            or len(uniq) != spec["extracted_n_le_256_count"]
        ):
            raise ValueError(f"extracted_n_le_256_count mismatch for {sid}: got {len(uniq)}")
        got_t_sha = canonical_triples_sha256(uniq)
        if got_t_sha != spec["triples_sha256"] or src.get("triples_sha256") != spec["triples_sha256"]:
            raise ValueError(f"canonical triples SHA-256 mismatch for {sid}: {got_t_sha}")
        beating = [(n, k, d) for (n, k, d) in uniq if d > ct_cells[(n, k)][0]]
        if (
            not strict_type_eq(src.get("beating_codetables_count"), spec["beating_codetables_count"])
            or len(beating) != spec["beating_codetables_count"]
        ):
            raise ValueError(f"beating_codetables_count mismatch for {sid}: got {len(beating)}")
        got_b_sha = canonical_triples_sha256(beating)
        if got_b_sha != spec["beating_triples_sha256"] or src.get("beating_triples_sha256") != spec["beating_triples_sha256"]:
            raise ValueError(f"canonical beating_triples SHA-256 mismatch for {sid}: {got_b_sha}")
        expected_beating_list = [[n, k, d] for (n, k, d) in beating]
        if not strict_type_eq(src.get("beating_triples"), expected_beating_list):
            raise ValueError(f"stored beating_triples list mismatch for {sid}")
        for b_trip in beating:
            all_beating_seeds.add(b_trip)

    if seen_ids != set(EXPECTED_PRIOR_ART_SOURCE_SPECS.keys()):
        raise ValueError("prior_art sources list incomplete")

    meta_rows = [
        {k: src.get(k) for k in ("id", "type", "date", "reference", "url", "pinned_ref")}
        for src in sources
    ]
    meta_sha = hashlib.sha256(
        json.dumps(meta_rows, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    if meta_sha != EXPECTED_PRIOR_ART_SOURCE_META_SHA256:
        raise ValueError(
            f"prior_art source metadata digest mismatch: {meta_sha} != {EXPECTED_PRIOR_ART_SOURCE_META_SHA256}"
        )

    nub = prior.get("nonexistence_upper_bounds")
    if not isinstance(nub, list):
        raise ValueError("prior_art nonexistence_upper_bounds must be a list")
    for nb in nub:
        if (
            not isinstance(nb, dict)
            or set(nb.keys()) != {"n", "k", "d_upper_proven", "source"}
            or not is_strict_int(nb.get("n"))
            or not is_strict_int(nb.get("k"))
            or not is_strict_int(nb.get("d_upper_proven"))
            or not is_strict_str(nb.get("source"))
            or not nb["source"]
        ):
            raise ValueError(f"Malformed nonexistence_upper_bounds entry: {nb!r}")
    nub_sha = hashlib.sha256(
        json.dumps(nub, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    if nub_sha != EXPECTED_NONEXISTENCE_UPPER_BOUNDS_SHA256:
        raise ValueError(
            f"prior_art nonexistence_upper_bounds digest mismatch: {nub_sha} != {EXPECTED_NONEXISTENCE_UPPER_BOUNDS_SHA256}"
        )

    seed_list = sorted(all_beating_seeds)
    if not strict_type_eq(prior.get("direct_beating_seed_count"), len(seed_list)):
        raise ValueError("prior_art direct_beating_seed_count mismatch")
    if not strict_type_eq(prior.get("direct_beating_seeds"), [[n, k, d] for (n, k, d) in seed_list]):
        raise ValueError("prior_art direct_beating_seeds mismatch")

    base_lo = {nk: lh[0] for nk, lh in ct_cells.items()}
    std_map = propagate_closure_exact(
        base_lo, seed_list, n_max=N_MAX, include_classical_shorten=False, include_direct_sum=True
    )
    cons_seeds_map = propagate_closure_exact(
        {}, seed_list, n_max=N_MAX, include_classical_shorten=True, include_direct_sum=True
    )
    ultra_map = propagate_closure_exact(
        base_lo, seed_list, n_max=N_MAX, include_classical_shorten=True, include_direct_sum=True
    )
    excl_std_expected = {
        f"{n},{k}": d for (n, k), d in sorted(std_map.items()) if (n, k) in base_lo and d > base_lo[(n, k)]
    }
    excl_cons_expected = {
        f"{n},{k}": d for (n, k), d in sorted(cons_seeds_map.items()) if (n, k) in base_lo and d > base_lo[(n, k)]
    }
    excl_ultra_expected = {
        f"{n},{k}": d for (n, k), d in sorted(ultra_map.items()) if (n, k) in base_lo and d > base_lo[(n, k)]
    }
    if (
        not strict_type_eq(prior.get("excluded_cells_standard"), excl_std_expected)
        or not strict_type_eq(prior.get("excluded_cells_standard_count"), len(excl_std_expected))
    ):
        raise ValueError("prior_art excluded_cells_standard does not match exact recomputation")
    if (
        not strict_type_eq(prior.get("excluded_cells_conservative"), excl_cons_expected)
        or not strict_type_eq(prior.get("excluded_cells_conservative_count"), len(excl_cons_expected))
    ):
        raise ValueError("prior_art excluded_cells_conservative does not match exact recomputation")
    if (
        not strict_type_eq(prior.get("excluded_cells_ultra_conservative"), excl_ultra_expected)
        or not strict_type_eq(prior.get("excluded_cells_ultra_conservative_count"), len(excl_ultra_expected))
    ):
        raise ValueError("prior_art excluded_cells_ultra_conservative does not match exact recomputation")

    zh_sha = canonical_zero_hit_sources_sha256(prior.get("checked_zero_hit_sources"))
    if zh_sha != EXPECTED_ZERO_HIT_SOURCES_SHA256:
        raise ValueError(
            f"prior_art checked_zero_hit_sources digest mismatch: {zh_sha} != {EXPECTED_ZERO_HIT_SOURCES_SHA256}"
        )

    disk_digests = {
        "phase7_certificates_sha256": p7_disk_sha,
        "phase8_certificates_sha256": p8_disk_sha,
        "phase9_certificates_sha256": p9_disk_sha,
        "quantavane_sitemap_sha256": qv_disk_sha,
    }
    return ct_cells, std_map, cons_seeds_map, disk_digests


def validate_records_document(
    f4: GF4,
    pin: dict[str, Any],
    rec_doc: dict[str, Any],
    ct_cells: dict[tuple[int, int], tuple[int, int]],
    std_map: dict[tuple[int, int], int],
    cons_map: dict[tuple[int, int], int],
) -> None:
    if not is_strict_int(rec_doc.get("schema_version")) or rec_doc["schema_version"] != 1:
        raise ValueError("Invalid records.json schema_version")
    if not strict_type_eq(rec_doc.get("q"), 2) or rec_doc.get("field") != "GF(4) / GF(2)-additive":
        raise ValueError("Invalid records.json q/field")
    if not strict_type_eq(rec_doc.get("primary_record_count"), 7) or not strict_type_eq(
        rec_doc.get("exact_optimal_count"), 1
    ):
        raise ValueError("Invalid summary counts in records.json")
    recs = rec_doc.get("records")
    if not isinstance(recs, list) or len(recs) != len(EXPECTED_RECORD_SPECS):
        raise ValueError("Unexpected entry count in records.json")
    expected_ids = list(EXPECTED_RECORD_SPECS.keys())
    if [e.get("id") for e in recs] != expected_ids:
        raise ValueError("records.json entry IDs or ordering mismatch")

    bx_pin, bz_pin = extract_baseline_gf2_from_pin(pin)

    for entry in recs:
        rid = entry["id"]
        spec = EXPECTED_RECORD_SPECS[rid]
        for fld in (
            "role",
            "mode",
            "n",
            "k",
            "d",
            "s",
            "r",
            "gf4_linear",
            "odd_rank_strictly_additive",
            "symmetry",
            "construction_label",
            "generator_sha256",
        ):
            if not strict_type_eq(entry.get(fld), spec[fld]):
                raise ValueError(f"{rid} field {fld!r} mismatch against pinned specification")

        n, k, d = entry["n"], entry["k"], entry["d"]
        if entry["role"] == "baseline":
            h_gf2 = entry.get("H_gf2")
            if (
                not isinstance(h_gf2, dict)
                or not strict_type_eq(h_gf2.get("X"), bx_pin)
                or not strict_type_eq(h_gf2.get("Z"), bz_pin)
            ):
                raise ValueError("Baseline H_gf2 does not match pinned verbatim codetables.de matrix")
            verify_gf2_symplectic_and_rank(bx_pin, bz_pin)
            if generator_sha256_gf2(bx_pin, bz_pin) != spec["generator_sha256"]:
                raise ValueError("Baseline generator_sha256 mismatch")
        else:
            lo, hi = ct_cells[(n, k)]
            if d <= lo or d > hi:
                raise ValueError(f"{rid} distance {d} does not strictly beat codetables [{lo}, {hi}]")
            if std_map.get((n, k), lo) >= d:
                raise ValueError(f"{rid} collides with standard prior-art closure")
            if cons_map.get((n, k), lo) >= d:
                raise ValueError(f"{rid} collides with conservative prior-art closure")
            h_mat = entry.get("H_gf4")
            if not isinstance(h_mat, list):
                raise ValueError(f"{rid} missing H_gf4 matrix")
            r_chk, gf2_rk = verify_gf4_hso_and_rank(f4, h_mat)
            if r_chk != entry["r"] or gf2_rk != entry["s"] or n - gf2_rk != k:
                raise ValueError(f"{rid} rank/parameter consistency mismatch")
            verify_gf4_cm_symmetry(f4, h_mat, entry["symmetry"])
            crt_decomp = compute_gf4_crt_decomposition(f4, h_mat, entry["symmetry"])
            crt_tag = f"CRT dims: {format_crt_summary(crt_decomp)}"
            if crt_tag not in entry["construction_label"]:
                raise ValueError(
                    f"{rid} construction_label does not match matrix-derived CRT decomposition {crt_tag!r}"
                )
            if generator_sha256_gf4(h_mat) != spec["generator_sha256"]:
                raise ValueError(f"{rid} generator_sha256 mismatch")


# ---------- C11 Engine Compilation & Invocation ----------


def compile_macwilliams_engine(build_dir: Path) -> Path:
    mac_bin = build_dir / "codetables_q2_phase10_macwilliams"
    cmd = ["gcc", *COMPILER_FLAGS, str(MAC_C_PATH), "-o", str(mac_bin)]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"C11 compile failed for {MAC_C_PATH.name}:\n{res.stderr}")
    return mac_bin


def compile_engines(build_dir: Path) -> tuple[Path, Path]:
    mac_bin = compile_macwilliams_engine(build_dir)
    direct_bin = build_dir / "codetables_q2_phase10_syndrome"
    cmd = ["gcc", *COMPILER_FLAGS, str(DIRECT_C_PATH), "-o", str(direct_bin)]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"C11 compile failed for {DIRECT_C_PATH.name}:\n{res.stderr}")
    return mac_bin, direct_bin


def write_gf4_matrix_file(path: Path, h_mat: list[list[int]]) -> None:
    r = len(h_mat)
    n = len(h_mat[0])
    lines = [f"{r} {n}"]
    for row in h_mat:
        lines.append(" ".join(str(v) for v in row))
    path.write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")


def write_gf2_matrix_file(path: Path, x_mat: list[list[int]], z_mat: list[list[int]]) -> None:
    s = len(x_mat)
    n = len(x_mat[0])
    lines = [f"{s} {n}"]
    for i in range(s):
        lines.append(" ".join(str(v) for v in x_mat[i] + z_mat[i]))
    path.write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")


def run_engine_macwilliams(
    mac_bin: Path,
    mat_path: Path,
    *,
    mode: str,
    threads: int = 2,
) -> dict[str, Any]:
    flag = "--gf4" if mode == "gf4" else "--gf2"
    cmd = [str(mac_bin), flag, "--threads", str(threads), str(mat_path)]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0 or "runtime error:" in res.stderr:
        raise RuntimeError(f"Engine 1 failed (rc={res.returncode}): {res.stderr}")
    return strict_json_loads(res.stdout)


def run_engine_direct(
    direct_bin: Path,
    mat_path: Path,
    *,
    mode: str,
    max_w: int,
    threads: int = 2,
    find_witness_w: int | None = None,
) -> dict[str, Any]:
    flag = "--gf4" if mode == "gf4" else "--gf2"
    cmd = [str(direct_bin), flag, "--max-w", str(max_w), "--threads", str(threads)]
    if find_witness_w is not None:
        cmd.extend(["--find-witness", str(find_witness_w)])
    cmd.append(str(mat_path))
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0 or "runtime error:" in res.stderr:
        raise RuntimeError(f"Engine 2 failed (rc={res.returncode}): {res.stderr}")
    return strict_json_loads(res.stdout)


# ---------- Negative Tamper Controls ----------


def run_negative_controls(
    f4: GF4,
    mac_bin: Path,
    direct_bin: Path,
    rec_doc: dict[str, Any],
    work_dir: Path,
    *,
    threads: int,
) -> dict[str, Any]:
    # 1) Single-entry non-Hermitian GF(4) tamper on rec_60_40_6
    rec60 = next(e for e in rec_doc["records"] if e["id"] == "rec_60_40_6")
    t_gf4 = [row[:] for row in rec60["H_gf4"]]
    t_gf4[0][0] = (t_gf4[0][0] + 1) % 4
    py_gf4_rej = False
    try:
        verify_gf4_hso_and_rank(f4, t_gf4)
    except ValueError:
        py_gf4_rej = True
    tg4_path = work_dir / "tamper_gf4.txt"
    write_gf4_matrix_file(tg4_path, t_gf4)
    r1_gf4 = subprocess.run(
        [str(mac_bin), "--gf4", "--threads", "1", str(tg4_path)], capture_output=True, text=True, check=False
    )
    r2_gf4 = subprocess.run(
        [str(direct_bin), "--gf4", "--max-w", "1", "--threads", "1", str(tg4_path)],
        capture_output=True,
        text=True,
        check=False,
    )

    # 2) Single-entry non-commuting GF(2) tamper on baseline_25_5_7
    base = next(e for e in rec_doc["records"] if e["id"] == "baseline_25_5_7")
    tx = [row[:] for row in base["H_gf2"]["X"]]
    tz = [row[:] for row in base["H_gf2"]["Z"]]
    tx[0][0] ^= 1
    py_gf2_rej = False
    try:
        verify_gf2_symplectic_and_rank(tx, tz)
    except ValueError:
        py_gf2_rej = True
    tg2_path = work_dir / "tamper_gf2.txt"
    write_gf2_matrix_file(tg2_path, tx, tz)
    r1_gf2 = subprocess.run(
        [str(mac_bin), "--gf2", "--threads", "1", str(tg2_path)], capture_output=True, text=True, check=False
    )
    r2_gf2 = subprocess.run(
        [str(direct_bin), "--gf2", "--max-w", "1", "--threads", "1", str(tg2_path)],
        capture_output=True,
        text=True,
        check=False,
    )

    # 3) Dropped-row supercode of baseline [[25, 5, 7]]_2 -> s=19 ([[25, 6, d_drop]]_2)
    dx = [row[:] for row in base["H_gf2"]["X"][:-1]]
    dz = [row[:] for row in base["H_gf2"]["Z"][:-1]]
    verify_gf2_symplectic_and_rank(dx, dz)
    drop_path = work_dir / "dropped_baseline.txt"
    write_gf2_matrix_file(drop_path, dx, dz)
    e1_drop = run_engine_macwilliams(mac_bin, drop_path, mode="gf2", threads=min(threads, 2))
    a_drop = e1_drop["A"]
    b_drop = macwilliams_q4_full(a_drop, 25, e1_drop["total"])
    d_drop = next(w for w in range(1, 26) if b_drop[w] > a_drop[w])
    e2_drop = run_engine_direct(
        direct_bin,
        drop_path,
        mode="gf2",
        max_w=max(1, d_drop - 1) if d_drop > 1 else 1,
        threads=min(threads, 2),
        find_witness_w=d_drop,
    )
    if d_drop == 1:
        drop_match = (
            e1_drop["total"] == 2**19
            and e2_drop["stab_counts"] == [a_drop[1]]
            and e2_drop["logical_counts"] == [b_drop[1] - a_drop[1]]
            and e2_drop["witness"] is not None
            and verify_witness_gf2_python(dx, dz, e2_drop["witness"]["pos"], e2_drop["witness"]["pauli"], expected_w=1)
        )
    else:
        drop_match = (
            e1_drop["total"] == 2**19
            and e2_drop["stab_counts"] == a_drop[1:d_drop]
            and e2_drop["logical_counts"] == [b_drop[w] - a_drop[w] for w in range(1, d_drop)]
            and e2_drop["witness"] is not None
            and verify_witness_gf2_python(dx, dz, e2_drop["witness"]["pos"], e2_drop["witness"]["pauli"], expected_w=d_drop)
        )

    controls = {
        "gf4_tamper_rejected_python": py_gf4_rej,
        "gf4_tamper_rejected_engine1_rc": r1_gf4.returncode,
        "gf4_tamper_rejected_engine2_rc": r2_gf4.returncode,
        "gf2_tamper_rejected_python": py_gf2_rej,
        "gf2_tamper_rejected_engine1_rc": r1_gf2.returncode,
        "gf2_tamper_rejected_engine2_rc": r2_gf2.returncode,
        "dropped_row_supercode_s": 19,
        "dropped_row_supercode_total_stabilizers": e1_drop["total"],
        "dropped_row_supercode_d": d_drop,
        "dropped_row_dual_engine_match": drop_match,
    }
    if not (
        py_gf4_rej
        and r1_gf4.returncode == 2
        and r2_gf4.returncode == 2
        and py_gf2_rej
        and r1_gf2.returncode == 2
        and r2_gf2.returncode == 2
        and drop_match
    ):
        raise ValueError(f"Negative controls failed: {controls}")
    return controls


# ---------- Full Dual-Engine Certification ----------


def certify_all(
    pin_path: Path,
    prior_path: Path,
    rec_path: Path,
    *,
    threads: int = 2,
) -> dict[str, Any]:
    f4 = GF4()
    pin = strict_json_load(pin_path, root=REPO_ROOT)
    prior = strict_json_load(prior_path, root=REPO_ROOT)
    ct_cells, std_map, cons_map, disk_digests = validate_pins_and_recompute_prior_art(pin, prior)

    rec_doc = strict_json_load(rec_path, root=REPO_ROOT)
    validate_records_document(f4, pin, rec_doc, ct_cells, std_map, cons_map)

    primaries = [e for e in rec_doc["records"] if e["role"] == "record"]
    violations = verify_mutual_independence(primaries, ct_cells=ct_cells, n_max=N_MAX)
    if violations:
        raise ValueError(f"Mutual independence check failed: {violations}")

    with tempfile.TemporaryDirectory(prefix="q2_p10_cert_") as td:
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
            s = entry["s"]
            mat_path = work_dir / f"{rid}.txt"

            if mode == "gf4":
                h_mat = entry["H_gf4"]
                r_chk, gf2_rank = verify_gf4_hso_and_rank(f4, h_mat)
                if r_chk != entry["r"] or gf2_rank != s:
                    raise ValueError(f"{rid} GF(4) rank mismatch")
                write_gf4_matrix_file(mat_path, h_mat)
                total_stab = 4**r_chk
            else:
                x_mat = entry["H_gf2"]["X"]
                z_mat = entry["H_gf2"]["Z"]
                gf2_rank = verify_gf2_symplectic_and_rank(x_mat, z_mat)
                if gf2_rank != s:
                    raise ValueError(f"{rid} GF(2) rank mismatch")
                write_gf2_matrix_file(mat_path, x_mat, z_mat)
                total_stab = 2**s

            e1 = run_engine_macwilliams(mac_bin, mat_path, mode=mode, threads=threads)
            e2 = run_engine_direct(
                direct_bin,
                mat_path,
                mode=mode,
                max_w=d_exp - 1,
                threads=threads,
                find_witness_w=d_exp,
            )

            if e1["total"] != total_stab:
                raise ValueError(f"{rid} Engine 1 total stabilizers mismatch: {e1['total']} != {total_stab}")
            a_full = e1["A"]
            b_full = macwilliams_q4_full(a_full, n, total_stab)
            a_below = a_full[1:d_exp]
            b_below = b_full[1:d_exp]
            if a_below != b_below:
                raise ValueError(f"{rid} failed distance lower bound d >= {d_exp}: A={a_below}, B={b_below}")
            logicals_at_d = b_full[d_exp] - a_full[d_exp]
            if logicals_at_d <= 0:
                raise ValueError(f"{rid} has no weight-{d_exp} logicals (B_d - A_d = {logicals_at_d})")
            if e2["stab_counts"] != a_below:
                raise ValueError(f"{rid} Engine 2 stab_counts {e2['stab_counts']} != Engine 1 A_below {a_below}")
            if e2["logical_counts"] != [0] * (d_exp - 1):
                raise ValueError(f"{rid} Engine 2 found nontrivial logicals below d: {e2['logical_counts']}")
            wit = e2.get("witness")
            if not isinstance(wit, dict):
                raise ValueError(f"{rid} Engine 2 returned null witness at weight {d_exp}")
            if mode == "gf4":
                wit_ok = verify_witness_gf4_python(f4, entry["H_gf4"], wit["pos"], wit["pauli"], expected_w=d_exp)
            else:
                wit_ok = verify_witness_gf2_python(
                    entry["H_gf2"]["X"], entry["H_gf2"]["Z"], wit["pos"], wit["pauli"], expected_w=d_exp
                )
            if not wit_ok:
                raise ValueError(f"{rid} Engine 2 logical witness failed independent Python verification")

            min_stab_wt = next(w for w in range(1, n + 1) if a_full[w] > 0)
            if min_stab_wt != e1["min_stab_wt"]:
                raise ValueError(f"{rid} min_stab_wt mismatch against Engine 1")
            is_pure = min_stab_wt >= d_exp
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
                    "s": s,
                    "r": entry["r"],
                    "gf2_symplectic_rank": gf2_rank,
                    "codetables_before": [lo, hi],
                    "codetables_gain": d_exp - lo,
                    "exact_optimal": exact_opt,
                    "pure": is_pure,
                    "min_stab_wt": min_stab_wt,
                    "generator_sha256": entry["generator_sha256"],
                    "engine1_total_stabilizers": total_stab,
                    "engine1_A_full": a_full,
                    "engine1_A_below_d": a_below,
                    "engine1_B_below_d": b_below,
                    "engine1_A_d": a_full[d_exp],
                    "engine1_B_d": b_full[d_exp],
                    "engine1_logicals_at_d": logicals_at_d,
                    "engine2_stab_counts_below_d": e2["stab_counts"],
                    "engine2_logical_counts_below_d": e2["logical_counts"],
                    "engine2_witness": wit,
                    "dual_engine_agreement": True,
                }
            )

        tamper_controls = run_negative_controls(f4, mac_bin, direct_bin, rec_doc, work_dir, threads=threads)

    cert_doc: dict[str, Any] = {
        "schema_version": 1,
        "q": 2,
        "field": "GF(4) / GF(2)-additive",
        "compiler_flags": list(COMPILER_FLAGS),
        "macwilliams_c_sha256": sha256_file_strict(MAC_C_PATH, root=REPO_ROOT),
        "direct_c_sha256": sha256_file_strict(DIRECT_C_PATH, root=REPO_ROOT),
        "codetables_pin_sha256": sha256_file_strict(pin_path, root=REPO_ROOT),
        "codetables_table_html_sha256": EXPECTED_TABLE_HTML_SHA256,
        "codetables_last_change": EXPECTED_TABLE_LAST_CHANGE,
        "baseline_html_sha256": EXPECTED_BASELINE_HTML_SHA256,
        "prior_art_pin_sha256": sha256_file_strict(prior_path, root=REPO_ROOT),
        "phase7_certificates_sha256": disk_digests["phase7_certificates_sha256"],
        "phase8_certificates_sha256": disk_digests["phase8_certificates_sha256"],
        "phase9_certificates_sha256": disk_digests["phase9_certificates_sha256"],
        "quantavane_sitemap_sha256": disk_digests["quantavane_sitemap_sha256"],
        "records_json_sha256": sha256_file_strict(rec_path, root=REPO_ROOT),
        "primary_record_count": 7,
        "exact_optimal_count": 1,
        "mutual_independence_verified": True,
        "tamper_controls": tamper_controls,
        "certificates": cert_entries,
    }
    return cert_doc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode_grp = parser.add_mutually_exclusive_group(required=True)
    mode_grp.add_argument("--write", action="store_true", help="Certify all records and write certificates.json")
    mode_grp.add_argument("--check", action="store_true", help="Read-only offline dual-engine certification replay")
    mode_grp.add_argument("--verify-only", action="store_true", help="Read-only offline dual-engine verification (alias for --check)")
    parser.add_argument("--threads", type=int, default=2)
    parser.add_argument("--pin", type=Path, default=PIN_PATH_DEFAULT)
    parser.add_argument("--prior", type=Path, default=PRIOR_ART_PATH_DEFAULT)
    parser.add_argument("--records", type=Path, default=RECORDS_PATH_DEFAULT)
    parser.add_argument("--certs", type=Path, default=CERTS_PATH_DEFAULT)
    args = parser.parse_args(argv)

    if not (1 <= args.threads <= 4):
        raise ValueError("--threads must be between 1 and 4")

    cert_doc = certify_all(args.pin, args.prior, args.records, threads=args.threads)

    if args.write:
        args.certs.parent.mkdir(parents=True, exist_ok=True)
        args.certs.write_text(json.dumps(cert_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        print(
            f"WRITE PASS: certified {cert_doc['primary_record_count']} mutually independent binary records "
            f"+ 1 live baseline (dual-engine exact match)."
        )
        return 0

    committed_cert = strict_json_load(args.certs, root=REPO_ROOT)
    if not strict_type_eq(committed_cert, cert_doc):
        raise ValueError("Committed certificates.json does not match fresh dual-engine certification")
    print(
        f"CHECK PASS: verified {cert_doc['primary_record_count']} mutually independent binary records "
        f"+ 1 live baseline (dual-engine exact match)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
