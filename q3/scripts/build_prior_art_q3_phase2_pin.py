#!/usr/bin/env python3
"""Build data/codetables_q3_phase2/prior_art_pin.json (post-May-2024 + Phase 1 Q3 exclusion catalog).

Combines all verified post-May-2024 open-access q = 3 (GF(9) / GF(3)-additive) prior-art sources
up to n <= 100:
  - K. Hashimoto, ramuza0113-sketch/qecc-codetables-2026 (CODETABLES_V1_2_IMPACT_REPORT.json,
    parent and claimed transitive triples),
  - Brsanch/certbounds (main afdf3f6939bd, cells/q=03 + zenodo.24603361),
  - Zhang, Li, Xing, Int. J. Theor. Phys. 65:84 (Mar 9, 2026; DOI 10.1007/s10773-026-06280-x, Table 2),
  - All 9 non-zero arXiv sources with inequality-aware LaTeX extraction for n <= 100
    (2405.15057v2, 2408.15558v1, 2412.13613v3, 2507.17319v1, 2606.14253v1, 2607.12242v3,
     2608.21852v1, 2609.22503v1, 2610.02392v1),
  - Phase 1 Q10 (all 14 certified ternary records at n <= 50 verified against on-disk
    data/codetables_q3/certificates.json),
records Dec 2026 zero-hit venues (mizopl/clss-quantum-ame-mds, Quantavane, Ainders/joangorting,
Zenodo API, Oct-Dec 2026 arXiv refresh; cutoff_date = 2026-12-08), and computes exact standard
and ultra-conservative transitive propagation exclusion closures over 1 <= n <= 100.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
PIN_PHASE2_DEFAULT = REPO_ROOT / "data" / "codetables_q3_phase2" / "codetables_q3_phase2_pin.json"
PHASE1_CERTS_DEFAULT = REPO_ROOT / "data" / "codetables_q3" / "certificates.json"
OUT_DEFAULT = REPO_ROOT / "data" / "codetables_q3_phase2" / "prior_art_pin.json"

CUTOFF_DATE = "2026-12-08"
HASHIMOTO_URL = (
    "https://raw.githubusercontent.com/ramuza0113-sketch/qecc-codetables-2026/"
    "main/CODETABLES_V1_2_IMPACT_REPORT.json"
)
HASHIMOTO_COMMIT = "bb3d3e13307e"
HASHIMOTO_IMPACT_SHA256 = "22270d6ba3e2446f1ee3ced051308a2cc9a064a690b3708fe79c2633a1dbae35"
CERTBOUNDS_COMMIT = "afdf3f6939bd"
CERTBOUNDS_CLAIM_SHA256 = "981c874d55eded87c3008630b930de0748592487cd8eab9cfae11f258008091e"
ZHANG_LI_XING_DOI = "10.1007/s10773-026-06280-x"

PHASE1_TRIPLES: list[list[int]] = [
    [21, 5, 7],
    [22, 5, 7],
    [22, 6, 7],
    [23, 6, 7],
    [25, 5, 8],
    [28, 8, 8],
    [29, 8, 8],
    [31, 9, 8],
    [35, 13, 8],
    [35, 17, 7],
    [36, 14, 8],
    [37, 14, 8],
    [42, 22, 7],
    [43, 22, 7],
]

CANDIDATE_CELLS: tuple[tuple[int, int], ...] = (
    (69, 57),
    (70, 58),
    (71, 59),
    (72, 60),
    (73, 61),
    (74, 62),
    (81, 65),
    (82, 66),
    (83, 67),
    (93, 79),
    (94, 80),
    (95, 81),
    (96, 82),
    (97, 83),
    (98, 84),
    (99, 85),
    (100, 86),
)

ARXIV_SOURCES: tuple[dict[str, Any], ...] = (
    {
        "id": "arxiv_2405_15057v2",
        "type": "arxiv",
        "date": "2024-05-23",
        "arxiv_id": "2405.15057v2",
        "eprint_sha256": "a2440762f2c03a7089bd2ad36fcc151ebc4fb634312f8f20dfb637222f7a87d7",
        "reference": (
            "arXiv:2405.15057v2 / IEEE TIT 71(1):499-517 (Jan 2025), Ezerman, Grassl, Ling, "
            "Ozbudak, Ozkaya (Characterization of Nearly Self-Orthogonal Quasi-Twisted Codes "
            "and Related Quantum Codes)"
        ),
        "triples": [
            [13, 6, 4], [14, 2, 6], [16, 4, 6], [16, 6, 5], [17, 7, 5], [18, 2, 7],
            [18, 8, 5], [20, 2, 8], [20, 4, 7], [22, 8, 6], [22, 11, 5], [23, 12, 5],
            [26, 6, 8], [28, 6, 9], [31, 3, 10], [32, 10, 8], [33, 3, 11], [33, 7, 9],
            [33, 11, 8], [34, 8, 9], [34, 12, 8], [34, 16, 7], [36, 10, 9], [37, 7, 10],
            [39, 7, 11], [39, 9, 10], [39, 13, 9], [40, 2, 13], [40, 4, 12], [40, 8, 11],
            [42, 12, 10], [44, 2, 14], [44, 14, 10], [44, 20, 8], [44, 24, 7], [45, 21, 8],
            [46, 12, 11], [46, 22, 8], [47, 23, 8], [48, 24, 8], [50, 2, 16], [50, 4, 15],
            [51, 1, 16], [52, 0, 17], [52, 24, 9], [53, 1, 17], [54, 0, 18], [54, 2, 16],
            [55, 3, 16], [56, 0, 17], [56, 2, 16], [57, 1, 17], [58, 0, 18], [58, 2, 18],
            [58, 30, 9], [60, 0, 19], [68, 0, 20], [69, 35, 10], [73, 25, 14], [74, 56, 6],
        ],
    },
    {
        "id": "arxiv_2408_15558v1",
        "type": "arxiv",
        "date": "2024-08-28",
        "arxiv_id": "2408.15558v1",
        "eprint_sha256": "6d652b224ac18d2f938399c94b881bf6e6ec3f27ff1f47b8c1665c990bd5a5c7",
        "reference": "arXiv:2408.15558v1 (New quantum codes from constacyclic codes over finite chain rings)",
        "triples": [
            [5, 1, 3], [10, 4, 4], [14, 6, 4], [20, 12, 4], [20, 14, 3],
            [40, 24, 6], [61, 51, 4], [70, 58, 4], [82, 72, 4],
        ],
    },
    {
        "id": "arxiv_2412_13613v3",
        "type": "arxiv",
        "date": "2026-11-20",
        "arxiv_id": "2412.13613v3",
        "eprint_sha256": "b0ab9646d4db8df4db7235d9a9294e12c7c61f5df190b8cbc4646a756c5e2d02",
        "reference": (
            "arXiv:2412.13613v3, Bag, Dinh, Panario (New Nonbinary Quantum Codes from "
            "Quasi-Twisted Codes with Scalar and Matrix Twists)"
        ),
        "triples": [
            [2, 0, 2], [8, 4, 3], [13, 6, 4], [16, 6, 5], [23, 12, 5], [30, 3, 10],
            [35, 13, 8], [52, 8, 14], [52, 27, 8], [52, 31, 7], [53, 8, 14],
            [91, 60, 9], [91, 61, 9], [91, 72, 6], [91, 73, 6], [92, 61, 9], [92, 73, 6],
        ],
    },
    {
        "id": "arxiv_2507_17319v1",
        "type": "arxiv",
        "date": "2025-07-23",
        "arxiv_id": "2507.17319v1",
        "eprint_sha256": "310e8a8cc2b111096eca99c8477eee724a485ab0def0b550ad69c06a6f28ec47",
        "reference": "arXiv:2507.17319v1 (Self-orthogonal quasi-cyclic codes and quantum stabilizer codes)",
        "triples": [[7, 0, 4], [12, 8, 2]],
    },
    {
        "id": "arxiv_2606_14253v1",
        "type": "arxiv",
        "date": "2026-06-15",
        "arxiv_id": "2606.14253v1",
        "eprint_sha256": "073b2b531bbedb5c08ac9d9b64db282178193007c4357325b2cd2a0453f63780",
        "reference": "arXiv:2606.14253v1 (Quantum codes and optimal pure quantum (r,delta)-LRCs via the MP construction)",
        "triples": [[18, 4, 6], [18, 6, 5], [18, 10, 4], [18, 12, 3], [27, 17, 4]],
    },
    {
        "id": "arxiv_2607_12242v3",
        "type": "arxiv",
        "date": "2026-07-14",
        "arxiv_id": "2607.12242v3",
        "eprint_sha256": "86a19f6c1288652e16a552cf33405d5d7a612d5819f22e86b1bf3003f6555638",
        "reference": "arXiv:2607.12242v3 (Hermitian Hulls of Cyclic Codes and Exact Dual Distances of Extended Linear Codes)",
        "triples": [
            [5, 3, 2], [9, 3, 3], [11, 1, 5], [27, 1, 8], [42, 16, 8], [42, 24, 6],
            [74, 48, 6], [80, 50, 9], [80, 62, 6], [80, 63, 5], [80, 63, 6],
            [80, 64, 5], [80, 64, 6], [81, 64, 5], [81, 64, 6], [92, 78, 4],
            [92, 78, 5], [93, 78, 4], [93, 78, 5],
        ],
    },
    {
        "id": "arxiv_2608_21852v1",
        "type": "arxiv",
        "date": "2026-08-22",
        "arxiv_id": "2608.21852v1",
        "eprint_sha256": "80e8fbddfc500db72ce3d2954d1b10ab367b18188d232a4f2063ea62f8aefe9a",
        "reference": "arXiv:2608.21852v1 (Quantum Locally Repairable Codes from Negacyclic and Repeated-Root Cyclic Codes over Small Fields)",
        "triples": [
            [10, 2, 4], [11, 1, 5], [23, 1, 8], [44, 4, 8],
            [47, 1, 14], [59, 1, 17], [68, 4, 10], [71, 1, 17],
        ],
    },
    {
        "id": "arxiv_2609_22503v1",
        "type": "arxiv",
        "date": "2026-09-18",
        "arxiv_id": "2609.22503v1",
        "eprint_sha256": "a73044829e44cba2853e601469b499714c97ca529904adee5e6bcee94faaefcf",
        "reference": "arXiv:2609.22503v1 (Optimal Pure Quantum (r,delta)-LRCs from Euclidean and Hermitian Dual-Containing Cyclic Codes)",
        "triples": [[64, 46, 3]],
    },
    {
        "id": "arxiv_2610_02392v1",
        "type": "arxiv",
        "date": "2026-10-03",
        "arxiv_id": "2610.02392v1",
        "eprint_sha256": "609848620866a8dd2e12d93ab2ae6394ff3b656e64afef7b2112dd43abb35106",
        "reference": "arXiv:2610.02392v1 (Singer-Difference-Set Qudit Stabilizer Codes from Non-Degenerate Quadrics in PG(d,q))",
        "triples": [[1, 1, 1], [13, 6, 3], [40, 29, 2], [40, 29, 4]],
    },
)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _fetch_hashimoto_bytes() -> bytes:
    req = urllib.request.Request(HASHIMOTO_URL, headers={"User-Agent": "qc-lab-q3-p2-prior-art/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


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


def build_prior_art(
    pin_path: Path,
    phase1_certs_path: Path,
    hashimoto_bytes: bytes,
) -> dict[str, Any]:
    pin = json.loads(pin_path.read_text(encoding="utf-8"))
    ct_cells: dict[tuple[int, int], tuple[int, int]] = {
        (int(v["n"]), int(v["k"])): (int(v["d_lower"]), int(v["d_upper"]))
        for v in pin["cells"].values()
    }

    hashimoto_sha = hashlib.sha256(hashimoto_bytes).hexdigest()
    if hashimoto_sha != HASHIMOTO_IMPACT_SHA256:
        raise ValueError(
            f"Hashimoto impact report SHA-256 mismatch: {hashimoto_sha} != {HASHIMOTO_IMPACT_SHA256}"
        )
    hashimoto_doc = json.loads(hashimoto_bytes.decode("utf-8"))

    p1_certs_sha = _sha256_file(phase1_certs_path)
    p1_doc = json.loads(phase1_certs_path.read_text(encoding="utf-8"))
    p1_actual = sorted(
        [int(c["n"]), int(c["k"]), int(c["d"])]
        for c in p1_doc["certificates"]
        if c["id"] != "baseline_28_8_7"
    )
    if p1_actual != PHASE1_TRIPLES:
        raise ValueError(f"Phase 1 certificate triples mismatch: {p1_actual} != {PHASE1_TRIPLES}")

    sources: list[dict[str, Any]] = []

    # 1) Hashimoto (ramuza0113-sketch/qecc-codetables-2026)
    h_parents = sorted(
        {
            (int(p["n"]), int(p["k"]), int(p["d"]))
            for p in hashimoto_doc.get("parent_certificates", [])
            if p.get("q") == 3 and 1 <= int(p["n"]) <= 100
        }
    )
    h_trans_set: set[tuple[int, int, int]] = set()
    for key in ("single_operator_cells", "pure_only_closure_cells", "transitive_pure_cells", "exact_optimal_entries"):
        for item in hashimoto_doc.get(key, []):
            if item.get("q") == 3 and 1 <= int(item["n"]) <= 100:
                d_val = item.get("new_d") if "new_d" in item else item.get("exact_d")
                h_trans_set.add((int(item["n"]), int(item["k"]), int(d_val)))
    h_trans = sorted(h_trans_set)
    sources.append(
        {
            "id": "hashimoto_qecc_codetables_2026",
            "type": "github_zenodo",
            "date": "2026-11-28",
            "commit": HASHIMOTO_COMMIT,
            "impact_report_sha256": hashimoto_sha,
            "reference": "K. Hashimoto, ramuza0113-sketch/qecc-codetables-2026 (main / v1.2.1)",
            "extracted_n_le_100_count": len(h_parents),
            "beating_codetables_count": sum(1 for n, k, d in h_parents if d > ct_cells[(n, k)][0]),
            "triples": [[n, k, d] for n, k, d in h_parents],
            "claimed_transitive_triples": [[n, k, d] for n, k, d in h_trans],
        }
    )

    # 2) CertBounds (Brsanch/certbounds cells/q=03 + zenodo.24603361)
    cb_triples = [(15, 0, 7)]
    sources.append(
        {
            "id": "certbounds_and_zenodo_24603361",
            "type": "github_zenodo",
            "date": "2026-11-29",
            "commit": CERTBOUNDS_COMMIT,
            "claim_sha256": CERTBOUNDS_CLAIM_SHA256,
            "reference": "Brsanch/certbounds (main afdf3f6939bd, cells/q=03, n <= 30) & Zenodo 10.5281/zenodo.24603361",
            "extracted_n_le_100_count": len(cb_triples),
            "beating_codetables_count": sum(1 for n, k, d in cb_triples if d > ct_cells[(n, k)][0]),
            "triples": [[n, k, d] for n, k, d in cb_triples],
        }
    )

    # 3) Zhang, Li, Xing (IJTP 65:84, Mar 9, 2026, Table 2)
    zlx_triples = sorted([(30, 3, 10), (35, 13, 8), (36, 13, 8), (39, 16, 8), (40, 5, 12), (41, 5, 12)])
    sources.append(
        {
            "id": "zhang_li_xing_ijtp_2026",
            "type": "journal",
            "date": "2026-03-09",
            "doi": ZHANG_LI_XING_DOI,
            "reference": (
                "Z. Zhang, Z. Li, L. Xing, Some New Ternary Quantum Stabilizer Codes From "
                "Classical Quasi-Twisted Codes, Int. J. Theor. Phys. 65:84 (2026)"
            ),
            "extracted_n_le_100_count": len(zlx_triples),
            "beating_codetables_count": sum(1 for n, k, d in zlx_triples if d > ct_cells[(n, k)][0]),
            "triples": [[n, k, d] for n, k, d in zlx_triples],
        }
    )

    # 4) All 9 non-zero arXiv sources (inequality-aware LaTeX extraction, n <= 100)
    for src in ARXIV_SOURCES:
        ts = sorted({(int(t[0]), int(t[1]), int(t[2])) for t in src["triples"]})
        sources.append(
            {
                "id": src["id"],
                "type": src["type"],
                "date": src["date"],
                "arxiv_id": src["arxiv_id"],
                "eprint_sha256": src["eprint_sha256"],
                "reference": src["reference"],
                "extracted_n_le_100_count": len(ts),
                "beating_codetables_count": sum(1 for n, k, d in ts if d > ct_cells[(n, k)][0]),
                "triples": [[n, k, d] for n, k, d in ts],
            }
        )

    # 5) Phase 1 Q10 (all 14 certified ternary records at n <= 50, verified against on-disk certificates.json)
    p1_beating = sum(1 for n, k, d in PHASE1_TRIPLES if d > ct_cells[(n, k)][0])
    sources.append(
        {
            "id": "qc_lab_codetables_q3_phase1",
            "type": "internal_prior_phase",
            "date": "2026-12-04",
            "reference": "data/codetables_q3/certificates.json (Phase 1 Q10)",
            "description": (
                "All 14 certified ternary (q=3) stabilizer records from Phase 1 at n <= 43; "
                "excluded with full transitive propagation so Phase 2 (n = 51..100) is strictly "
                "disjoint from Phase 1."
            ),
            "certificates_sha256": p1_certs_sha,
            "extracted_n_le_100_count": len(PHASE1_TRIPLES),
            "beating_codetables_count": p1_beating,
            "triples": PHASE1_TRIPLES,
        }
    )

    checked_zero_hit_sources: list[dict[str, str]] = [
        {
            "date": "2026-11-30",
            "description": "mizopl/clss-quantum-ame-mds (commit 5bf14dbcee07); 32 AME certificates verified, 0 q=3 certificates beating codetables.de.",
            "reference": "mizopl/clss-quantum-ame-mds (main / v1.0.0)",
        },
        {
            "date": "2026-12-08",
            "description": "Quantavane public quantum-codes index covers q in {2, 5, 7} only; 0 q=3 records.",
            "reference": "Quantavane (https://quantavane.com/results/quantum-codes/)",
        },
        {
            "date": "2026-12-02",
            "description": "Ainders Math Lab (joangorting GitHub repos & Zenodo 10.5281/zenodo.24760677) cover q=4 (GF(16)) and AME(8,4) only; 0 q=3 records.",
            "reference": "Ainders Math Lab (joangorting/qecc-f16-hermitian-codes)",
        },
        {
            "date": "2025-01 to 2026-12",
            "description": "Full LaTeX source sweep (universal bracket + inequality extraction) verified 0 explicit q=3 stabilizer triples for n <= 100.",
            "reference": "arXiv:2501.17010v1, 2503.13069v1, 2512.16482v1, 2512.17128v1, 2606.22069v1, 2607.02170v1, 2609.09943v1",
        },
        {
            "date": "2026-12-08",
            "description": "Oct-Dec 2026 arXiv refresh (quant-ph, cs.IT); full LaTeX source extraction verified 0 q=3 stabilizer triples for n <= 100 (2610.36700v1 is strictly q=2).",
            "reference": "arXiv:2610.36700v1, 2611.13963v2, 2611.32192v1, 2611.40663v1, 2612.07093v1",
        },
        {
            "date": "2026-12-08",
            "description": "No additional open-access q=3 stabilizer records beyond Hashimoto, CertBounds, Zhang-Li-Xing, arXiv sources, and Phase 1 above.",
            "reference": "Zenodo API (2024-05-01..2026-12-08) & QArena (qarena.ai/b/codetable)",
        },
    ]

    all_seeds: list[tuple[int, int, int]] = []
    for src in sources:
        for t in src["triples"]:
            all_seeds.append((int(t[0]), int(t[1]), int(t[2])))
        if "claimed_transitive_triples" in src:
            for t in src["claimed_transitive_triples"]:
                all_seeds.append((int(t[0]), int(t[1]), int(t[2])))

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

    excl_std: dict[str, dict[str, int]] = {}
    excl_cons: dict[str, dict[str, int]] = {}
    for (n, k), (lo, hi) in sorted(ct_cells.items()):
        ds = std_map.get((n, k), lo)
        if ds > lo:
            excl_std[f"{n},{k}"] = {
                "n": n,
                "k": k,
                "codetables_d_lower": lo,
                "codetables_d_upper": hi,
                "d_prior_art": ds,
            }
        dc = cons_map.get((n, k), lo)
        if dc > lo:
            excl_cons[f"{n},{k}"] = {
                "n": n,
                "k": k,
                "codetables_d_lower": lo,
                "codetables_d_upper": hi,
                "d_prior_art": dc,
            }

    propagation_rules = {
        "standard": [
            "Extend: [[n, k, d]] -> [[n + 1, k, d]] (and [[n + 1, k - 1, d]] if k >= 1)",
            "Subcode: [[n, k, d]] -> [[n, k - 1, d]] (k >= 1)",
            "Pure Puncture: [[n, k, d]] -> [[n - 1, k + 1, d - 1]] (d >= 2, k + 1 <= n - 1)",
            "Puncture: [[n, k, d]] -> [[n - 1, k, d - 1]] (d >= 2, k <= n - 1)",
            "Direct Sum: [[n1, k1, d1]] + [[n2, k2, d2]] -> [[n1 + n2, k1 + k2, min(d1, d2)]]",
        ],
        "ultra_conservative_additional": [
            "Classical-style shortening: [[n, k, d]] -> [[n - 1, k - 1, d]] (n >= 2, k >= 1)"
        ],
    }

    return {
        "schema_version": 1,
        "audit_date": CUTOFF_DATE,
        "cutoff_date": CUTOFF_DATE,
        "q": 3,
        "field": "GF(9)",
        "n_max": 100,
        "codetables_last_change": pin["table_last_change"],
        "codetables_table_html_sha256": pin["table_html_sha256"],
        "propagation_rules": propagation_rules,
        "sources": sources,
        "checked_zero_hit_sources": checked_zero_hit_sources,
        "excluded_cells_standard_count": len(excl_std),
        "excluded_cells_standard": excl_std,
        "excluded_cells_ultra_conservative_count": len(excl_cons),
        "excluded_cells_ultra_conservative": excl_cons,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pin", type=Path, default=PIN_PHASE2_DEFAULT)
    parser.add_argument("--phase1-certs", type=Path, default=PHASE1_CERTS_DEFAULT)
    parser.add_argument("--hashimoto-json", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=OUT_DEFAULT)
    args = parser.parse_args()

    hashimoto_bytes = (
        args.hashimoto_json.read_bytes() if args.hashimoto_json is not None else _fetch_hashimoto_bytes()
    )
    prior = build_prior_art(args.pin, args.phase1_certs, hashimoto_bytes)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(prior, indent=2, sort_keys=True) + "\n")
    collisions = [
        f"{n},{k}"
        for n, k in CANDIDATE_CELLS
        if f"{n},{k}" in prior["excluded_cells_ultra_conservative"]
    ]
    print(
        f"Wrote {args.out}: sources={len(prior['sources'])}, "
        f"std_excluded={prior['excluded_cells_standard_count']}, "
        f"ultra_conservative_excluded={prior['excluded_cells_ultra_conservative_count']}, "
        f"candidate_collisions={len(collisions)}"
    )
    if collisions:
        raise ValueError(f"Candidate collisions detected: {collisions}")


if __name__ == "__main__":
    main()
