#!/usr/bin/env python3
"""Build data/codetables_q8_phase2/prior_art_pin.json (post-May-2024 + Phase 1 Q13 exclusion catalog).

Carries forward all verified post-May-2024 open-access q = 8 prior-art sources, adds
Phase 1 (docs/codetables_q8_records_note.md, 12 certified exact-optimal records at n <= 81)
as an explicit excluded source, refreshes Dec 2026 zero-hit venues (cutoff_date = 2026-12-07),
and computes exact standard and ultra-conservative transitive propagation exclusion closures.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
PIN_PHASE2_DEFAULT = REPO_ROOT / "data" / "codetables_q8_phase2" / "codetables_q8_phase2_pin.json"
PRIOR_PHASE1_DEFAULT = REPO_ROOT / "data" / "codetables_q8" / "prior_art_pin.json"
PHASE1_CERTS_DEFAULT = REPO_ROOT / "data" / "codetables_q8" / "certificates.json"
OUT_DEFAULT = REPO_ROOT / "data" / "codetables_q8_phase2" / "prior_art_pin.json"

CUTOFF_DATE = "2026-12-08"

PHASE1_TRIPLES: list[list[int]] = [
    [71, 59, 6],
    [72, 60, 6],
    [73, 61, 6],
    [74, 62, 6],
    [75, 63, 6],
    [76, 64, 6],
    [77, 65, 6],
    [78, 66, 6],
    [79, 67, 6],
    [80, 68, 6],
    [81, 69, 6],
    [81, 71, 5],
]


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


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

    # Copy verified Phase 1 sources and append Phase 1 Q13 itself as an explicit excluded source.
    sources: list[dict[str, Any]] = [dict(s) for s in prior_p1["sources"]]
    p1_beating = sum(1 for n, k, d in PHASE1_TRIPLES if d > ct_cells[(n, k)][0])
    sources.append(
        {
            "id": "qc_lab_codetables_q8_phase1",
            "type": "internal_prior_phase",
            "date": "2026-12-04",
            "reference": "docs/codetables_q8_records_note.md (Phase 1 Q13)",
            "description": (
                "All 12 exact-optimal octonary (q=8) stabilizer closures certified in Phase 1 "
                "(n = 71..81 from maximal supersingular elliptic curve E: y^2 + y = x^3 over GF(64)); "
                "excluded with full transitive propagation so Phase 2 is strictly disjoint from Phase 1."
            ),
            "certificates_sha256": p1_certs_sha,
            "extracted_n_le_100_count": len(PHASE1_TRIPLES),
            "beating_codetables_count": p1_beating,
            "triples": PHASE1_TRIPLES,
        }
    )

    checked_zero_hit_sources: list[dict[str, str]] = [
        {
            "date": "2026-11-20",
            "description": "Bag, Dinh, Panario (New Nonbinary Quantum Codes from Quasi-Twisted Codes with Scalar and Matrix Twists); covers q in {3,5,7} only, 0 q=8 codes.",
            "reference": "arXiv:2412.13613v3",
        },
        {
            "date": "2025-12-18",
            "description": "Hermitian Hulls of Rational Algebraic Geometry Codes and Applications in Quantum Codes; covers q in {4,5,7} only, 0 q=8 codes.",
            "reference": "arXiv:2512.17128v1",
        },
        {
            "date": "2024-05 to 2026-11",
            "description": "Full LaTeX source extraction verified 0 q=8 stabilizer code triples beating live codetables.de for n <= 100.",
            "reference": "arXiv:2611.41321v1, 2609.09943v1, 2506.00994v2, 2604.11350v2, 2501.17010v1, 2401.08195v2, 2408.15558v1, 2611.13963v2, 2610.36700v1, 2606.22069v1, 2311.18432v2, 2611.31953v1, 2609.31300v1, 2607.12242v3, 2507.17319v2, 2605.23447v1, 2407.16814v1, 2312.06504v2, 2311.07265v5",
        },
        {
            "date": "2026-12-08",
            "description": "Dec 2026 arXiv refresh (quant-ph, cs.IT, math.IT); full LaTeX source extraction verified 0 q=8 stabilizer code triples for n <= 100.",
            "reference": "arXiv:2612.07093v1, 2611.05335v1",
        },
        {
            "date": "2026-12-08",
            "description": "Machine-checked bounds repository refreshed to latest main; cells/ covers q in {2,3,4} only, 0 q=8 cells.",
            "reference": "Brsanch/certbounds (main afdf3f6939bd)",
        },
        {
            "date": "2026-12-08",
            "description": "No additional q=8 stabilizer records beyond Hashimoto, mizopl, and Phase 1 above.",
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
        "q": 8,
        "field": "GF(64)",
        "n_max": 100,
        "codetables_last_change": pin["table_last_change"],
        "codetables_table_html_sha256": pin["table_html_sha256"],
        "propagation_rules": dict(prior_p1["propagation_rules"]),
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
        f"ultra_conservative_excluded={prior['excluded_cells_ultra_conservative_count']}, "
        f"(82,72)_in_cons={'82,72' in prior['excluded_cells_ultra_conservative']}, "
        f"(83,73)_in_cons={'83,73' in prior['excluded_cells_ultra_conservative']}"
    )


if __name__ == "__main__":
    main()
