#!/usr/bin/env python3
"""Build data/codetables_q5_phase2/prior_art_pin.json (post-May-2024 + Phase 1 Q15 exclusion catalog).

Carries forward all verified post-May-2024 open-access q = 5 prior-art sources up to n <= 100
(including complete >=-inequality arXiv extractions, Quantavane q=5 records, mizopl, Hashimoto,
and Phase 1 Q15 pinned by its on-disk certificates.json SHA-256), pins exact upstream artifact
SHA-256 digests for every source, records Dec 2026 zero-hit venues (cutoff_date = 2026-12-08),
and computes exact standard and ultra-conservative transitive propagation exclusion closures
over 1 <= n <= 100.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
PIN_PHASE2_DEFAULT = REPO_ROOT / "data" / "codetables_q5_phase2" / "codetables_q5_phase2_pin.json"
PRIOR_PHASE1_DEFAULT = REPO_ROOT / "data" / "codetables_q5" / "prior_art_pin.json"
PHASE1_CERTS_DEFAULT = REPO_ROOT / "data" / "codetables_q5" / "certificates.json"
OUT_DEFAULT = REPO_ROOT / "data" / "codetables_q5_phase2" / "prior_art_pin.json"

CUTOFF_DATE = "2026-12-08"

MIZOPL_REPORT_SHA256 = "5a90df15d5349d5d5d3fd1b313482b398a45e15fdeaf3311f1cf6d37af308f45"
QUANTAVANE_INDEX_HTML_SHA256 = "77d8190e48d50e8631139cbf72b702d6101aae3f9fbb2aa7cd588b7e5ed56736"
QUANTAVANE_Q5_TRIPLES: list[list[int]] = [
    [70, 42, 9],
    [80, 48, 10],
]

# Complete q=5, n<=100 extraction from arXiv:2606.14253v1 (including all \geq\textbf{d} table rows)
ARXIV_2606_14253_TRIPLES: list[list[int]] = [
    [44, 5, 14],
    [44, 6, 13],
    [44, 6, 14],
    [44, 7, 13],
    [44, 8, 12],
    [44, 8, 13],
    [44, 17, 9],
    [44, 17, 10],
    [44, 18, 9],
    [44, 18, 10],
    [45, 6, 13],
    [45, 6, 14],
    [45, 8, 12],
    [45, 8, 13],
    [45, 18, 9],
    [45, 18, 10],
    [50, 1, 17],
    [50, 2, 16],
    [50, 2, 17],
    [50, 7, 14],
    [50, 7, 15],
    [50, 8, 14],
    [50, 8, 15],
    [50, 13, 12],
    [50, 13, 13],
    [50, 14, 12],
    [50, 14, 13],
    [50, 19, 10],
    [50, 19, 11],
    [50, 20, 10],
    [50, 20, 11],
    [50, 24, 9],
    [50, 24, 10],
    [50, 26, 9],
    [50, 30, 8],
    [50, 32, 7],
    [50, 36, 6],
    [50, 38, 5],
    [51, 2, 17],
    [51, 8, 14],
    [51, 8, 15],
    [51, 14, 12],
    [51, 14, 13],
    [51, 20, 10],
    [51, 20, 11],
    [75, 41, 10],
    [75, 49, 8],
    [75, 57, 6],
]

ARXIV_2608_21852_TRIPLES: list[list[int]] = [
    [5, 1, 3],
    [8, 2, 3],
    [10, 2, 4],
    [11, 1, 5],
    [12, 4, 4],
    [19, 1, 7],
    [24, 14, 4],
    [30, 16, 4],
    [48, 34, 4],
    [60, 46, 3],
]

ARXIV_2609_22503_TRIPLES: list[list[int]] = [
    [96, 78, 4],
]

ARXIV_2610_02392_TRIPLES: list[list[int]] = [
    [15, 15, 1],
    [31, 15, 6],
]

PHASE1_TRIPLES: list[list[int]] = [
    [21, 9, 6],
    [23, 11, 6],
    [29, 13, 7],
    [30, 14, 7],
    [37, 27, 5],
    [38, 28, 5],
    [39, 29, 5],
    [40, 30, 5],
    [44, 34, 5],
]

ARXIV_EPRINT_SHA256: dict[str, str] = {
    "arxiv_2405_15057v2": "a2440762f2c03a7089bd2ad36fcc151ebc4fb634312f8f20dfb637222f7a87d7",
    "arxiv_2412_13613v3": "b0ab9646d4db8df4db7235d9a9294e12c7c61f5df190b8cbc4646a756c5e2d02",
    "arxiv_2503_13069v1": "58b22c2b99c03c0426b2e9b66c1c837d72d51b54fffbe6f637e68cbf00943ca3",
    "arxiv_2606_14253v1": "073b2b531bbedb5c08ac9d9b64db282178193007c4357325b2cd2a0453f63780",
    "arxiv_2606_22069v1": "f0b6dac67598760a35f04f011bc4f93590dec5cf88077d402a8fd8b5f05d5a21",
    "arxiv_2311_18432v2": "b8f165e4292c62f4eb53f2bd723c7a64d52c68d1ceaa91d710a568f1a973408f",
    "arxiv_2608_21852v1": "80e8fbddfc500db72ce3d2954d1b10ab367b18188d232a4f2063ea62f8aefe9a",
    "arxiv_2609_22503v1": "a73044829e44cba2853e601469b499714c97ca529904adee5e6bcee94faaefcf",
    "arxiv_2610_02392v1": "609848620866a8dd2e12d93ab2ae6394ff3b656e64afef7b2112dd43abb35106",
    "arxiv_2611_31953v1": "67dd9b76128e5de2dcc6033c69b728376841de57f87ed0a4f04234082acd700d",
}

NORMALIZED_SOURCE_META: dict[str, dict[str, str]] = {
    "hashimoto_qecc_codetables_2026": {
        "type": "github_zenodo_repository",
        "date": "2026-11-28",
        "description": (
            "K. Hashimoto, ramuza0113-sketch/qecc-codetables-2026 (v1.2.1 / main bb3d3e13307e, "
            "Zenodo 10.5281/zenodo.24617669 & 10.5281/zenodo.24624905); all 42 q=5 parent "
            "certificates and all 93 claimed transitive q=5 cells for n <= 100."
        ),
    },
    "mizopl_clss_quantum_ame_mds": {
        "type": "github_zenodo_repository",
        "date": "2026-11-29",
        "description": (
            "mizopl/clss-quantum-ame-mds (v1.0.0 / main 5bf14dbcee07, Zenodo 10.5281/zenodo.24651265); "
            "all 5 q=5 AME/MDS triples for n <= 100."
        ),
    },
    "arxiv_2405_15057v2": {
        "type": "arxiv_preprint",
        "date": "2024-09-06",
        "description": (
            "Ezerman, Grassl, Ling, Ozbudak, Ozkaya (Nearly Self-Orthogonal Quasi-Twisted Codes; "
            "v1 2024-05-23, v2 2024-09-06, IEEE TIT 71(1):499-517 Jan 2025). Note: [[32,26,5]]_5 "
            "appears only as a refutation of an erroneous Singleton-violating entry and is excluded."
        ),
    },
    "arxiv_2412_13613v3": {
        "type": "arxiv_preprint",
        "date": "2026-11-20",
        "description": (
            "Bag, Dinh, Panario (New Nonbinary Quantum Codes from Quasi-Twisted Codes with Scalar "
            "and Matrix Twists; v1 2024-12-18, v2 2025-05-19, v3 2026-11-20); all 91 q=5 triples."
        ),
    },
    "arxiv_2606_14253v1": {
        "type": "arxiv_preprint",
        "date": "2026-06-12",
        "description": (
            "Quantum codes and optimal pure quantum (r,delta)-LRCs via the MP construction; "
            "all 48 q=5 triples for n <= 100 including all >=-inequality and boldface table entries."
        ),
    },
    "arxiv_2503_13069v1": {
        "type": "arxiv_preprint",
        "date": "2025-03-17",
        "description": "New quantum codes from homothetic-BCH codes; all 6 q=5 triples for n <= 100.",
    },
    "arxiv_2606_22069v1": {
        "type": "arxiv_preprint",
        "date": "2026-06-20",
        "description": (
            "Hulls and sums of separable constacyclic codes over F_q x (F_q+vF_q); "
            "all 6 n <= 100 q=5 triples extracted (remaining 10 triples have n >= 144, d <= 4)."
        ),
    },
    "arxiv_2311_18432v2": {
        "type": "arxiv_preprint",
        "date": "2024-11-10",
        "description": (
            "A new class of self-orthogonal linear codes and their applications (v2 2024-11-10); "
            "4 q=5 triples all have n >= 144, d = 3 (0 with n <= 100)."
        ),
    },
    "arxiv_2611_31953v1": {
        "type": "arxiv_preprint",
        "date": "2026-11-24",
        "description": "Schur saturation and the Clifford ceiling in qudit CSS codes; all 2 q=5 triples.",
    },
}


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sort_dedup(raw_list: list[list[int]]) -> list[list[int]]:
    return [list(t) for t in sorted({(int(x[0]), int(x[1]), int(x[2])) for x in raw_list if int(x[0]) <= 100})]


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
    prior_p1_path: Path,
    phase1_certs_path: Path,
) -> dict[str, Any]:
    pin = json.loads(pin_path.read_text(encoding="utf-8"))
    prior_p1 = json.loads(prior_p1_path.read_text(encoding="utf-8"))
    p1_certs_sha = _sha256_file(phase1_certs_path)

    ct_cells: dict[tuple[int, int], tuple[int, int]] = {}
    for cell in pin["cells"].values():
        ct_cells[(int(cell["n"]), int(cell["k"]))] = (int(cell["d_lower"]), int(cell["d_upper"]))

    sources: list[dict[str, Any]] = []
    for raw_src in prior_p1["sources"]:
        sid = str(raw_src["id"])
        if sid not in NORMALIZED_SOURCE_META:
            raise ValueError(f"Unexpected Phase 1 source id: {sid!r}")
        meta = NORMALIZED_SOURCE_META[sid]
        if sid == "hashimoto_qecc_codetables_2026":
            parent_triples = _sort_dedup(raw_src["q5_parent_triples"])
            trans_triples = _sort_dedup(raw_src["q5_transitive_claimed_triples"])
            union_triples = {(t[0], t[1], t[2]) for t in parent_triples} | {(t[0], t[1], t[2]) for t in trans_triples}
            beating = sum(1 for n, k, d in union_triples if d > ct_cells[(n, k)][0])
            sources.append(
                {
                    "id": sid,
                    "type": meta["type"],
                    "date": meta["date"],
                    "reference": str(raw_src["reference"]),
                    "description": meta["description"],
                    "commit_sha": str(raw_src["commit_sha_main"])[:12],
                    "impact_report_sha256": str(raw_src["impact_report_sha256"]),
                    "parent_count": len(parent_triples),
                    "claimed_transitive_count": len(trans_triples),
                    "extracted_n_le_100_count": len(union_triples),
                    "beating_codetables_count": beating,
                    "triples": parent_triples,
                    "claimed_transitive_triples": trans_triples,
                }
            )
        elif sid == "mizopl_clss_quantum_ame_mds":
            triples = _sort_dedup(raw_src["q5_triples"])
            beating = sum(1 for n, k, d in triples if d > ct_cells[(n, k)][0])
            sources.append(
                {
                    "id": sid,
                    "type": meta["type"],
                    "date": meta["date"],
                    "reference": str(raw_src["reference"]),
                    "description": meta["description"],
                    "commit_sha": str(raw_src["commit_sha_main"])[:12],
                    "verification_report_sha256": MIZOPL_REPORT_SHA256,
                    "extracted_n_le_100_count": len(triples),
                    "beating_codetables_count": beating,
                    "triples": triples,
                }
            )
        else:
            if sid == "arxiv_2606_14253v1":
                triples = _sort_dedup(ARXIV_2606_14253_TRIPLES)
            else:
                triples = _sort_dedup(raw_src["q5_triples_all"])
            beating = sum(1 for n, k, d in triples if d > ct_cells[(n, k)][0])
            sources.append(
                {
                    "id": sid,
                    "type": meta["type"],
                    "date": meta["date"],
                    "reference": str(raw_src["reference"]),
                    "description": meta["description"],
                    "eprint_sha256": ARXIV_EPRINT_SHA256[sid],
                    "extracted_n_le_100_count": len(triples),
                    "beating_codetables_count": beating,
                    "triples": triples,
                }
            )

    # Quantavane q=5 published records (n <= 100)
    qv_triples = _sort_dedup(QUANTAVANE_Q5_TRIPLES)
    qv_beating = sum(1 for n, k, d in qv_triples if d > ct_cells[(n, k)][0])
    sources.append(
        {
            "id": "quantavane_quantum_codes_2026",
            "type": "public_web_record",
            "date": "2026-11-09",
            "reference": "Quantavane (https://quantavane.com/results/quantum-codes/)",
            "description": (
                "Quantavane published quinary stabilizer code records [[70, 42, 9]]_5 and [[80, 48, 10]]_5 "
                "from the live quantum-codes index."
            ),
            "html_sha256": QUANTAVANE_INDEX_HTML_SHA256,
            "extracted_n_le_100_count": len(qv_triples),
            "beating_codetables_count": qv_beating,
            "triples": qv_triples,
        }
    )

    # Additional 2026 arXiv preprints with explicit q=5 triples (n <= 100)
    extra_arxiv: list[tuple[str, str, str, str, list[list[int]]]] = [
        (
            "arxiv_2608_21852v1",
            "2026-08-22",
            "arXiv:2608.21852v1 (Quantum Locally Repairable Codes from Negacyclic and Repeated-Root Cyclic Codes over Small Fields)",
            "All 10 explicit q=5 triples for n <= 100 extracted from LaTeX source.",
            ARXIV_2608_21852_TRIPLES,
        ),
        (
            "arxiv_2609_22503v1",
            "2026-09-18",
            "arXiv:2609.22503v1 (Optimal Pure Quantum (r,delta)-LRCs from Euclidean and Hermitian Dual-Containing Cyclic Codes)",
            "Explicit q=5 triple [[96, 78, 4]]_5 extracted from LaTeX source.",
            ARXIV_2609_22503_TRIPLES,
        ),
        (
            "arxiv_2610_02392v1",
            "2026-10-01",
            "arXiv:2610.02392v1 (Singer-Difference-Set Qudit Stabilizer Codes from Non-Degenerate Quadrics in PG(d,q))",
            "All 2 explicit q=5 triples ([[15, 15, 1]]_5, [[31, 15, 6]]_5) extracted from LaTeX source.",
            ARXIV_2610_02392_TRIPLES,
        ),
    ]
    for sid, dt, ref, desc, raw_tr in extra_arxiv:
        triples = _sort_dedup(raw_tr)
        beating = sum(1 for n, k, d in triples if d > ct_cells[(n, k)][0])
        sources.append(
            {
                "id": sid,
                "type": "arxiv_preprint",
                "date": dt,
                "reference": ref,
                "description": desc,
                "eprint_sha256": ARXIV_EPRINT_SHA256[sid],
                "extracted_n_le_100_count": len(triples),
                "beating_codetables_count": beating,
                "triples": triples,
            }
        )

    p1_triples = _sort_dedup(PHASE1_TRIPLES)
    p1_beating = sum(1 for n, k, d in p1_triples if d > ct_cells[(n, k)][0])
    sources.append(
        {
            "id": "qc_lab_codetables_q5_phase1",
            "type": "internal_prior_phase",
            "date": "2026-12-04",
            "reference": "docs/codetables_q5_records_note.md (Phase 1 Q15)",
            "description": (
                "All 9 quinary (q=5) stabilizer code records certified in Phase 1 (n <= 50, "
                "5 exact-optimal closures); excluded with full transitive propagation so Phase 2 "
                "is strictly disjoint from Phase 1."
            ),
            "certificates_sha256": p1_certs_sha,
            "extracted_n_le_100_count": len(p1_triples),
            "beating_codetables_count": p1_beating,
            "triples": p1_triples,
        }
    )

    checked_zero_hit_sources: list[dict[str, str]] = [
        {
            "date": "2025-12-18",
            "description": "Hermitian Hulls of Rational Algebraic Geometry Codes and Applications in Quantum Codes; 18 q=5 entries are all EAQECCs with c >= 2 (0 standard c=0 QECCs).",
            "reference": "arXiv:2512.17128v1",
        },
        {
            "date": "2024-05 to 2026-12",
            "description": "Full LaTeX source extraction verified 0 standard q=5 stabilizer code triples beating live codetables.de for n <= 100.",
            "reference": (
                "arXiv:2408.15558v1, 2410.17280v1, 2501.17010v1, 2506.00994v2, 2507.17319v2, "
                "2512.07354v1, 2512.16482v1, 2603.06309v2, 2604.11350v2, 2605.10534v1, "
                "2607.02170v1, 2607.12242v3, 2609.09943v1, 2609.31300v1, 2610.36700v1, "
                "2611.05335v1, 2611.13963v2, 2611.30654v1, 2611.41321v1, 2612.07093v1"
            ),
        },
        {
            "date": "2026-12-08",
            "description": "Machine-checked bounds repository refreshed to latest main; cells/ covers q in {2,3,4} only, 0 q=5 cells.",
            "reference": "Brsanch/certbounds (main afdf3f6939bd)",
        },
        {
            "date": "2026-12-08",
            "description": "No additional q=5 stabilizer records beyond Hashimoto, mizopl, Quantavane, arXiv sources, and Phase 1 above.",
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

    return {
        "schema_version": 1,
        "audit_date": CUTOFF_DATE,
        "cutoff_date": CUTOFF_DATE,
        "q": 5,
        "field": "GF(25)",
        "n_max": 100,
        "codetables_last_change": pin["table_last_change"],
        "codetables_table_html_sha256": pin["table_html_sha256"],
        "propagation_rules": {
            "standard": [
                "Extend: [[n,k,d]] -> [[n+1,k,d]] (and [[n+1,k-1,d]] for k>=1)",
                "Subcode: [[n,k,d]] -> [[n,k-1,d]] (for k>=1)",
                "Pure Puncture: [[n,k,d]] -> [[n-1,k+1,d-1]] (for d>=2, k+1<=n-1)",
                "Puncture: [[n,k,d]] -> [[n-1,k,d-1]] (for d>=2, k<=n-1)",
                "Direct Sum: [[n1,k1,d1]] + [[n2,k2,d2]] -> [[n1+n2,k1+k2,min(d1,d2)]]",
            ],
            "ultra_conservative_extra": [
                "Classical-style shortening: [[n,k,d]] -> [[n-1,k-1,d]] (for n>=2, k>=1)"
            ],
        },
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
    parser.add_argument("--prior-phase1", type=Path, default=PRIOR_PHASE1_DEFAULT)
    parser.add_argument("--phase1-certs", type=Path, default=PHASE1_CERTS_DEFAULT)
    parser.add_argument("--out", type=Path, default=OUT_DEFAULT)
    args = parser.parse_args()
    prior = build_prior_art(args.pin, args.prior_phase1, args.phase1_certs)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(prior, indent=2, sort_keys=True) + "\n")
    print(
        f"Wrote {args.out}: sources={len(prior['sources'])}, "
        f"std_excluded={prior['excluded_cells_standard_count']}, "
        f"ultra_conservative_excluded={prior['excluded_cells_ultra_conservative_count']}"
    )


if __name__ == "__main__":
    main()
