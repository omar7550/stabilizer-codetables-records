#!/usr/bin/env python3
"""Build data/codetables_q7_phase2/prior_art_pin.json (post-May-2024 + Phase 1 Q7 exclusion catalog).

Carries forward all verified post-May-2024 open-access q = 7 (GF(49)) prior-art sources up to
n <= 100, refreshes Hashimoto (ramuza0113-sketch/qecc-codetables-2026) with both parent and
claimed transitive triples, adds mizopl/clss-quantum-ame-mds, Quantavane, arXiv:2610.02392v1,
and Phase 1 (docs/codetables_q7_records_note.md, all 8 certified records at n <= 50) as explicit
excluded sources, refreshes Dec 2026 zero-hit venues (cutoff_date = 2026-12-08), and computes
exact standard and ultra-conservative transitive propagation exclusion closures on 1 <= n <= 100.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
PIN_PHASE2_DEFAULT = REPO_ROOT / "data" / "codetables_q7_phase2" / "codetables_q7_phase2_pin.json"
PRIOR_PHASE1_DEFAULT = REPO_ROOT / "data" / "codetables_q7" / "prior_art_pin.json"
PHASE1_CERTS_DEFAULT = REPO_ROOT / "data" / "codetables_q7" / "certificates.json"
OUT_DEFAULT = REPO_ROOT / "data" / "codetables_q7_phase2" / "prior_art_pin.json"

CUTOFF_DATE = "2026-12-08"
HASHIMOTO_URL = (
    "https://raw.githubusercontent.com/ramuza0113-sketch/qecc-codetables-2026/"
    "main/CODETABLES_V1_2_IMPACT_REPORT.json"
)
HASHIMOTO_COMMIT = "bb3d3e13307e"
HASHIMOTO_IMPACT_SHA256 = "22270d6ba3e2446f1ee3ced051308a2cc9a064a690b3708fe79c2633a1dbae35"
MIZOPL_COMMIT = "5bf14dbcee07"
MIZOPL_REPORT_SHA256 = "5a90df15d5349d5d5d3fd1b313482b398a45e15fdeaf3311f1cf6d37af308f45"

PHASE1_TRIPLES: list[list[int]] = [
    [13, 3, 6],
    [15, 5, 6],
    [17, 7, 6],
    [23, 9, 7],
    [26, 14, 7],
    [27, 14, 7],
    [27, 15, 7],
    [29, 17, 7],
]

PHASE1_ARXIV_KEEP_IDS: tuple[str, ...] = (
    "arxiv_2405_15057v2",
    "arxiv_2412_13613v3",
    "arxiv_2501_17010v1",
    "arxiv_2512_16482v1",
    "arxiv_2606_14253v1",
    "arxiv_2606_22069v1",
    "arxiv_2608_21852v1",
    "arxiv_2609_22503v1",
)

# Additional q=7 triples (n <= 100) from >=-bound / table rows beyond Phase 1's n <= 50 extraction
EXTRA_ARXIV_TRIPLES_N100: dict[str, tuple[tuple[int, int, int], ...]] = {
    "arxiv_2606_14253v1": (
        (66, 16, 18), (66, 21, 16), (66, 22, 16), (66, 27, 14), (66, 28, 14), (66, 33, 12), (66, 34, 12),
        (67, 16, 18), (67, 22, 16), (67, 28, 14), (67, 34, 12),
        (68, 23, 16), (68, 24, 16), (68, 29, 14), (68, 30, 14), (68, 35, 12), (68, 36, 12),
        (69, 24, 16), (69, 30, 14), (69, 36, 12),
        (70, 19, 18), (70, 20, 18), (70, 25, 16), (70, 26, 16),
        (71, 20, 18), (71, 26, 16),
        (72, 16, 20), (72, 21, 18), (72, 22, 18),
        (73, 16, 20), (73, 22, 18),
        (74, 17, 20), (74, 18, 20), (74, 23, 18), (74, 24, 18), (74, 29, 16), (74, 30, 16),
        (74, 35, 14), (74, 36, 14), (74, 41, 12), (74, 42, 12),
        (75, 18, 20), (75, 24, 18), (75, 30, 16), (75, 36, 14), (75, 42, 12),
        (76, 19, 20), (76, 20, 20), (76, 25, 18), (76, 26, 18), (76, 31, 16), (76, 32, 16),
        (76, 37, 14), (76, 38, 14), (76, 43, 12), (76, 44, 12),
        (77, 20, 20), (77, 26, 18), (77, 32, 16), (77, 38, 14), (77, 44, 12),
        (78, 21, 20), (78, 22, 20), (78, 27, 18), (78, 28, 18), (78, 33, 16), (78, 34, 16),
        (78, 39, 14), (78, 40, 14), (78, 45, 12), (78, 46, 12),
        (79, 22, 20), (79, 28, 18), (79, 34, 16), (79, 40, 14), (79, 46, 12),
        (80, 17, 22), (80, 18, 22), (80, 23, 20), (80, 24, 20), (80, 29, 18), (80, 30, 18),
        (80, 35, 16), (80, 36, 16), (80, 41, 14), (80, 42, 14), (80, 47, 12), (80, 48, 12),
        (81, 18, 22), (81, 24, 20), (81, 30, 18), (81, 36, 16), (81, 42, 14), (81, 48, 12),
        (98, 60, 14), (98, 62, 13),
    ),
    "arxiv_2608_21852v1": (
        (24, 16, 3),
    ),
}

CANDIDATE_CELLS: tuple[tuple[int, int], ...] = (
    (55, 43),
    (56, 44),
    (57, 45),
    (58, 46),
    (59, 47),
    (60, 48),
    (61, 49),
    (62, 50),
    (63, 51),
    (64, 52),
    (64, 54),
    (65, 55),
    (66, 56),
    (67, 57),
    (68, 58),
    (69, 59),
)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _fetch_hashimoto_bytes() -> bytes:
    req = urllib.request.Request(HASHIMOTO_URL, headers={"User-Agent": "qc-lab-q7-p2-prior-art/1.0"})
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
    prior_p1_path: Path,
    phase1_certs_path: Path,
    hashimoto_bytes: bytes,
) -> dict[str, Any]:
    pin = json.loads(pin_path.read_text(encoding="utf-8"))
    prior_p1 = json.loads(prior_p1_path.read_text(encoding="utf-8"))
    p1_certs_sha = _sha256_file(phase1_certs_path)

    h_sha = hashlib.sha256(hashimoto_bytes).hexdigest()
    if h_sha != HASHIMOTO_IMPACT_SHA256:
        raise ValueError(f"Hashimoto impact report SHA-256 mismatch: {h_sha} != {HASHIMOTO_IMPACT_SHA256}")
    h_doc = json.loads(hashimoto_bytes.decode("utf-8"))

    ct_cells: dict[tuple[int, int], tuple[int, int]] = {}
    for cell in pin["cells"].values():
        ct_cells[(int(cell["n"]), int(cell["k"]))] = (int(cell["d_lower"]), int(cell["d_upper"]))

    # 1) Hashimoto (both parent certificates and all claimed transitive q=7 triples up to n <= 100)
    h_parents = sorted(
        {
            (int(e["n"]), int(e["k"]), int(e["d"]))
            for e in h_doc["parent_certificates"]
            if e.get("q") == 7 and 1 <= int(e["n"]) <= 100
        }
    )
    h_trans = sorted(
        {
            (int(e["n"]), int(e["k"]), int(e["new_d"]))
            for key in ("single_operator_cells", "pure_only_closure_cells", "transitive_pure_cells")
            for e in h_doc[key]
            if e.get("q") == 7 and 1 <= int(e["n"]) <= 100
        }
    )
    h_parent_lists = [[n, k, d] for n, k, d in h_parents]
    h_trans_lists = [[n, k, d] for n, k, d in h_trans]
    h_union = set(h_parents) | set(h_trans)

    sources: list[dict[str, Any]] = [
        {
            "id": "hashimoto_qecc_codetables_2026",
            "type": "github_zenodo",
            "date": "2026-11-28",
            "commit": HASHIMOTO_COMMIT,
            "impact_report_sha256": HASHIMOTO_IMPACT_SHA256,
            "reference": "K. Hashimoto, ramuza0113-sketch/qecc-codetables-2026 (main / v1.2.1)",
            "description": (
                "Full q=7 extraction from CODETABLES_V1_2_IMPACT_REPORT.json covering both parent "
                "certificates and all claimed single-operator / transitive closure triples for n <= 100."
            ),
            "extracted_n_le_100_count": len(h_union),
            "beating_codetables_count": sum(1 for n, k, d in h_union if d > ct_cells[(n, k)][0]),
            "triples": h_parent_lists,
            "claimed_transitive_triples": h_trans_lists,
        },
        {
            "id": "mizopl_clss_quantum_ame_mds",
            "type": "github_zenodo",
            "date": "2026-11-30",
            "commit": MIZOPL_COMMIT,
            "verification_report_sha256": MIZOPL_REPORT_SHA256,
            "reference": "mizopl/clss-quantum-ame-mds (main / v1.0.0)",
            "description": (
                "All 3 pure septenary (q=7) AME graph-state certificates in VERIFICATION_REPORT.json "
                "([[15,0,8]]_7, [[17,0,9]]_7, [[18,0,10]]_7)."
            ),
            "extracted_n_le_100_count": 3,
            "beating_codetables_count": sum(
                1 for n, k, d in ((15, 0, 8), (17, 0, 9), (18, 0, 10)) if d > ct_cells[(n, k)][0]
            ),
            "triples": [[15, 0, 8], [17, 0, 9], [18, 0, 10]],
        },
        {
            "id": "quantavane_quantum_codes_2026",
            "type": "web_record",
            "date": "2026-11-09",
            "html_sha256": "1cdd9a561b557c090c27df21e5d5359db840c72192b8a18a4584ce3d56954a46",
            "reference": "Quantavane (https://quantavane.com/results/quantum-codes/q7-53-23-11/)",
            "description": "Published septenary (q=7) random Hermitian self-orthogonal record [[53,23,11]]_7.",
            "extracted_n_le_100_count": 1,
            "beating_codetables_count": 1 if 11 > ct_cells[(53, 23)][0] else 0,
            "triples": [[53, 23, 11]],
        },
    ]

    # 2) Carry forward all non-zero arXiv sources from Phase 1 (filtered to 1 <= n <= 100)
    p1_by_id = {s["id"]: s for s in prior_p1["sources"]}
    for sid in PHASE1_ARXIV_KEEP_IDS:
        if sid not in p1_by_id:
            raise ValueError(f"Expected Phase 1 source {sid} missing from {prior_p1_path}")
        src = p1_by_id[sid]
        triples_n100 = sorted(
            {
                (int(t[0]), int(t[1]), int(t[2]))
                for t in [*src["all_triples_q7"], *EXTRA_ARXIV_TRIPLES_N100.get(sid, ())]
                if 1 <= int(t[0]) <= 100 and 0 <= int(t[1]) <= int(t[0]) and int(t[2]) >= 1
            }
        )
        sources.append(
            {
                "id": sid,
                "type": "arxiv",
                "date": str(src["date"]),
                "arxiv_id": str(src["arxiv_id"]),
                "eprint_sha256": str(src["eprint_sha256"]),
                "reference": str(src["reference"]),
                "extracted_n_le_100_count": len(triples_n100),
                "beating_codetables_count": sum(1 for n, k, d in triples_n100 if d > ct_cells[(n, k)][0]),
                "triples": [[n, k, d] for n, k, d in triples_n100],
            }
        )

    # 3) Add Oct-Dec 2026 arXiv paper with explicit q=7 triple (arXiv:2610.02392v1)
    sources.append(
        {
            "id": "arxiv_2610_02392v1",
            "type": "arxiv",
            "date": "2026-10-01",
            "arxiv_id": "2610.02392v1",
            "eprint_sha256": "609848620866a8dd2e12d93ab2ae6394ff3b656e64afef7b2112dd43abb35106",
            "reference": "arXiv:2610.02392v1 (Singer-Difference-Set Qudit Stabilizer Codes from Non-Degenerate Quadrics in PG(d,q))",
            "extracted_n_le_100_count": 1,
            "beating_codetables_count": 1 if 8 > ct_cells[(57, 28)][0] else 0,
            "triples": [[57, 28, 8]],
        }
    )

    # 4) Explicitly exclude Phase 1 (all 8 certified records at n <= 50) with on-disk certificates SHA-256
    p1_beating = sum(1 for n, k, d in PHASE1_TRIPLES if d > ct_cells[(n, k)][0])
    sources.append(
        {
            "id": "qc_lab_codetables_q7_phase1",
            "type": "internal_prior_phase",
            "date": "2026-12-04",
            "reference": "docs/codetables_q7_records_note.md (Phase 1 Q7)",
            "description": (
                "All 8 certified septenary (q=7) stabilizer records from Phase 1 at n <= 50 "
                "([[13,3,6]]_7, [[15,5,6]]_7, [[17,7,6]]_7, [[23,9,7]]_7, [[26,14,7]]_7, "
                "[[27,14,7]]_7, [[27,15,7]]_7, [[29,17,7]]_7); excluded with full transitive "
                "propagation so Phase 2 (n = 51..100) is strictly disjoint from Phase 1."
            ),
            "certificates_sha256": p1_certs_sha,
            "extracted_n_le_100_count": len(PHASE1_TRIPLES),
            "beating_codetables_count": p1_beating,
            "triples": PHASE1_TRIPLES,
        }
    )

    checked_zero_hit_sources: list[dict[str, str]] = [
        {
            "date": "2025-12-18",
            "description": "Hermitian Hulls of Rational Algebraic Geometry Codes and Applications in Quantum Codes; EAQECCs only (c > 0), 0 standard q=7 stabilizer codes.",
            "reference": "arXiv:2512.17128v1",
        },
        {
            "date": "2025-03-17",
            "description": "New quantum codes from homothetic-BCH codes; full LaTeX source extraction verified 0 q=7 stabilizer triples for n <= 100.",
            "reference": "arXiv:2503.13069v1",
        },
        {
            "date": "2024-10-10",
            "description": "Two Classes of Quantum MDS Codes with Large Minimal Distance; even-q / no q=7 stabilizer triples beating codetables.de for n <= 100.",
            "reference": "arXiv:2410.17280v1",
        },
        {
            "date": "2024-08 to 2026-10",
            "description": "Phase 1 full LaTeX source sweep verified 0 q=7 stabilizer code triples for n <= 100.",
            "reference": "arXiv:2408.15558v1, 2412.13616v3, 2507.17319v2, 2512.07354v3, 2604.11350v2, 2607.12242v3, 2609.31300v1, 2610.36700v1",
        },
        {
            "date": "2026-12-08",
            "description": "Oct-Dec 2026 arXiv refresh (quant-ph, cs.IT, math.IT); full LaTeX source extraction verified 0 q=7 stabilizer triples for n <= 100.",
            "reference": "arXiv:2612.07093v1, 2611.05335v1, 2611.13963v2, 2611.41321v1, 2610.24025v1",
        },
        {
            "date": "2026-12-08",
            "description": "Machine-checked bounds repository refreshed to latest main; cells/ covers q in {2,3,4} only, 0 q=7 cells.",
            "reference": "Brsanch/certbounds (main afdf3f6939bd)",
        },
        {
            "date": "2026-12-08",
            "description": "No additional q=7 stabilizer records beyond Hashimoto, mizopl, Quantavane, arXiv sources, and Phase 1 above.",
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
        "q": 7,
        "field": "GF(49)",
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
    parser.add_argument("--prior-phase1", type=Path, default=PRIOR_PHASE1_DEFAULT)
    parser.add_argument("--phase1-certs", type=Path, default=PHASE1_CERTS_DEFAULT)
    parser.add_argument("--hashimoto-json", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=OUT_DEFAULT)
    args = parser.parse_args()

    hashimoto_bytes = (
        args.hashimoto_json.read_bytes() if args.hashimoto_json is not None else _fetch_hashimoto_bytes()
    )
    prior = build_prior_art(args.pin, args.prior_phase1, args.phase1_certs, hashimoto_bytes)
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


if __name__ == "__main__":
    main()
