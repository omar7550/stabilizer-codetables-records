#!/usr/bin/env python3
"""Build data/codetables_q4_phase2/prior_art_pin.json (post-May-2024 + Phase 1 Q4 exclusion catalog).

Carries forward all verified post-May-2024 open-access q = 4 (GF(16)) prior-art sources up to
n <= 100, refreshes Hashimoto (ramuza0113-sketch/qecc-codetables-2026) with both parent and
claimed transitive triples, includes Ainders Math Lab (joangorting/qecc-f16-hermitian-codes,
zenodo.24760677), CertBounds (Brsanch/certbounds refreshed to afdf3f6939bd) + zenodo.24613225,
all non-zero arXiv sources (with inequality-aware re-extraction for n <= 100, including
arXiv:2606.14253v1, arXiv:2608.21852v1, arXiv:2609.22503v1, arXiv:2612.07093v1), and Phase 1
(docs/codetables_q4_records_note.md, all 9 certified records at n <= 50 verified against on-disk
data/codetables_q4/certificates.json), refreshes Dec 2026 zero-hit venues (cutoff_date = 2026-12-08),
and computes exact standard and ultra-conservative transitive propagation exclusion closures on
1 <= n <= 100.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
PIN_PHASE2_DEFAULT = REPO_ROOT / "data" / "codetables_q4_phase2" / "codetables_q4_phase2_pin.json"
PRIOR_PHASE1_DEFAULT = REPO_ROOT / "data" / "codetables_q4" / "prior_art_pin.json"
PHASE1_CERTS_DEFAULT = REPO_ROOT / "data" / "codetables_q4" / "certificates.json"
OUT_DEFAULT = REPO_ROOT / "data" / "codetables_q4_phase2" / "prior_art_pin.json"

CUTOFF_DATE = "2026-12-08"
HASHIMOTO_URL = (
    "https://raw.githubusercontent.com/ramuza0113-sketch/qecc-codetables-2026/"
    "main/CODETABLES_V1_2_IMPACT_REPORT.json"
)
HASHIMOTO_COMMIT = "bb3d3e13307e"
HASHIMOTO_IMPACT_SHA256 = "22270d6ba3e2446f1ee3ced051308a2cc9a064a690b3708fe79c2633a1dbae35"
JOANGORTING_COMMIT = "5f0f95226db7"
JOANGORTING_SHA256SUMS_SHA256 = "ed1855e0c5ee6e1f661f6cbe9abe87027b118e6d514436ac209824a0855c2b01"
CERTBOUNDS_COMMIT = "afdf3f6939bd"
CERTBOUNDS_CLAIM_SHA256 = "f4b3c05c5545cda43fdd734b1c927eaf13ba2f942908b4c2524dd8c921d08e8d"

PHASE1_TRIPLES: list[list[int]] = [
    [16, 2, 7],
    [17, 2, 7],
    [20, 8, 6],
    [21, 3, 8],
    [21, 5, 7],
    [21, 8, 6],
    [22, 4, 8],
    [22, 6, 7],
    [31, 21, 5],
]

PHASE1_ARXIV_KEEP_IDS: tuple[str, ...] = (
    "arxiv_2405_15057v2",
    "arxiv_2408_15558v1",
    "arxiv_2512_17128v1",
    "arxiv_2606_14253v1",
    "arxiv_2607_12242v3",
)

# Additional q=4 triples (n <= 100) from inequality-aware & comparison-row re-extraction
EXTRA_ARXIV_TRIPLES_N100: dict[str, tuple[tuple[int, int, int], ...]] = {
    "arxiv_2606_14253v1": (
        (30, 5, 9),
        (30, 6, 9),
        (31, 6, 9),
    ),
}

CANDIDATE_CELLS: tuple[tuple[int, int], ...] = (
    (65, 60),
    (65, 54),
    *tuple((n, n - 16) for n in range(67, 101)),
)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _fetch_hashimoto_bytes() -> bytes:
    req = urllib.request.Request(HASHIMOTO_URL, headers={"User-Agent": "qc-lab-q4-p2-prior-art/1.0"})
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

    # 1) Hashimoto (both parent certificates and all claimed transitive q=4 triples up to n <= 100)
    h_parents = sorted(
        {
            (int(e["n"]), int(e["k"]), int(e["d"]))
            for e in h_doc["parent_certificates"]
            if e.get("q") == 4 and 1 <= int(e["n"]) <= 100
        }
    )
    h_trans = sorted(
        {
            (int(e["n"]), int(e["k"]), int(e["new_d"]))
            for key in ("single_operator_cells", "pure_only_closure_cells", "transitive_pure_cells")
            for e in h_doc[key]
            if e.get("q") == 4 and 1 <= int(e["n"]) <= 100
        }
    )
    h_union = set(h_parents) | set(h_trans)

    p1_by_id = {s["id"]: s for s in prior_p1["sources"]}
    jg_triples = sorted({(int(t[0]), int(t[1]), int(t[2])) for t in p1_by_id["joangorting_qecc_f16_hermitian_2026"]["all_triples_q4"]})
    cb_triples = sorted({(int(t[0]), int(t[1]), int(t[2])) for t in p1_by_id["certbounds_and_zenodo_24613225"]["all_triples_q4"]})

    sources: list[dict[str, Any]] = [
        {
            "id": "hashimoto_qecc_codetables_2026",
            "type": "github_zenodo",
            "date": "2026-11-28",
            "commit": HASHIMOTO_COMMIT,
            "impact_report_sha256": HASHIMOTO_IMPACT_SHA256,
            "reference": "K. Hashimoto, ramuza0113-sketch/qecc-codetables-2026 (main / v1.2.1)",
            "description": (
                "Full q=4 extraction from CODETABLES_V1_2_IMPACT_REPORT.json covering both parent "
                "certificates and all claimed single-operator / transitive closure triples for n <= 100."
            ),
            "extracted_n_le_100_count": len(h_union),
            "beating_codetables_count": sum(1 for n, k, d in h_union if d > ct_cells[(n, k)][0]),
            "triples": [[n, k, d] for n, k, d in h_parents],
            "claimed_transitive_triples": [[n, k, d] for n, k, d in h_trans],
        },
        {
            "id": "joangorting_qecc_f16_hermitian_2026",
            "type": "github_zenodo",
            "date": "2026-12-02",
            "commit": JOANGORTING_COMMIT,
            "sha256sums_sha256": JOANGORTING_SHA256SUMS_SHA256,
            "reference": "Ainders Math Lab, joangorting/qecc-f16-hermitian-codes (Zenodo 10.5281/zenodo.24760677)",
            "description": "Published GF(16)-Hermitian stabilizer records [[16,4,6]]_4 and [[25,11,6]]_4.",
            "extracted_n_le_100_count": len(jg_triples),
            "beating_codetables_count": sum(1 for n, k, d in jg_triples if d > ct_cells[(n, k)][0]),
            "triples": [[n, k, d] for n, k, d in jg_triples],
        },
        {
            "id": "certbounds_and_zenodo_24613225",
            "type": "github_zenodo",
            "date": "2026-12-08",
            "commit": CERTBOUNDS_COMMIT,
            "claim_sha256": CERTBOUNDS_CLAIM_SHA256,
            "reference": "Brsanch/certbounds (main afdf3f6939bd, cells/q=04, n <= 30) & Zenodo 10.5281/zenodo.24613225",
            "description": (
                "Machine-checked q=4 bounds refreshed to latest main afdf3f6939bd (495 cells for 1 <= n <= 30) "
                "combined with Zenodo 10.5281/zenodo.24613225 (6 triples up to n <= 17)."
            ),
            "extracted_n_le_100_count": len(cb_triples),
            "beating_codetables_count": sum(1 for n, k, d in cb_triples if d > ct_cells[(n, k)][0]),
            "triples": [[n, k, d] for n, k, d in cb_triples],
        },
    ]

    # 2) Carry forward all non-zero arXiv sources from Phase 1 (with inequality-aware n <= 100 refresh)
    for sid in PHASE1_ARXIV_KEEP_IDS:
        if sid not in p1_by_id:
            raise ValueError(f"Expected Phase 1 source {sid} missing from {prior_p1_path}")
        src = p1_by_id[sid]
        triples_n100 = sorted(
            {
                (int(t[0]), int(t[1]), int(t[2]))
                for t in [*src["all_triples_q4"], *EXTRA_ARXIV_TRIPLES_N100.get(sid, ())]
                if 1 <= int(t[0]) <= 100 and 0 <= int(t[1]) <= int(t[0]) and int(t[2]) >= 1
            }
        )
        aid = sid[len("arxiv_") :].replace("_", ".", 1)
        sources.append(
            {
                "id": sid,
                "type": "arxiv",
                "date": str(src["date"]),
                "arxiv_id": aid,
                "eprint_sha256": str(src["source_archive_sha256"]),
                "reference": str(src["reference"]),
                "extracted_n_le_100_count": len(triples_n100),
                "beating_codetables_count": sum(1 for n, k, d in triples_n100 if d > ct_cells[(n, k)][0]),
                "triples": [[n, k, d] for n, k, d in triples_n100],
            }
        )

    # 3) Add newly scanned Aug-Dec 2026 arXiv papers with explicit q=4 triples (n <= 100)
    extra_arxiv_sources: list[dict[str, Any]] = [
        {
            "id": "arxiv_2608_21852v1",
            "type": "arxiv",
            "date": "2026-08-22",
            "arxiv_id": "2608.21852v1",
            "eprint_sha256": "80e8fbddfc500db72ce3d2954d1b10ab367b18188d232a4f2063ea62f8aefe9a",
            "reference": "arXiv:2608.21852v1 (Quantum Locally Repairable Codes from Negacyclic and Repeated-Root Cyclic Codes over Small Fields)",
            "triples": [
                [11, 1, 5], [12, 2, 4], [19, 1, 7], [21, 1, 6], [23, 1, 7],
                [30, 2, 6], [31, 1, 7], [33, 1, 10], [42, 2, 9], [43, 1, 13], [47, 1, 11],
            ],
        },
        {
            "id": "arxiv_2609_22503v1",
            "type": "arxiv",
            "date": "2026-09-18",
            "arxiv_id": "2609.22503v1",
            "eprint_sha256": "a73044829e44cba2853e601469b499714c97ca529904adee5e6bcee94faaefcf",
            "reference": "arXiv:2609.22503v1 (Optimal Pure Quantum (r,delta)-LRCs from Euclidean and Hermitian Dual-Containing Cyclic Codes)",
            "triples": [[51, 33, 6], [51, 39, 3]],
        },
        {
            "id": "arxiv_2612_07093v1",
            "type": "arxiv",
            "date": "2026-12-03",
            "arxiv_id": "2612.07093v1",
            "eprint_sha256": "64c4298e2835fb3c2a1adc632bcf4b88325ef92ab45dac9a431485b45a2e65b2",
            "reference": "arXiv:2612.07093v1 (Dec 2026 quant-ph/cs.IT refresh, explicit [[16,4,5]]_4 example)",
            "triples": [[16, 4, 5]],
        },
    ]
    for es in extra_arxiv_sources:
        ts = sorted({(int(t[0]), int(t[1]), int(t[2])) for t in es["triples"]})
        sources.append(
            {
                "id": es["id"],
                "type": es["type"],
                "date": es["date"],
                "arxiv_id": es["arxiv_id"],
                "eprint_sha256": es["eprint_sha256"],
                "reference": es["reference"],
                "extracted_n_le_100_count": len(ts),
                "beating_codetables_count": sum(1 for n, k, d in ts if d > ct_cells[(n, k)][0]),
                "triples": [[n, k, d] for n, k, d in ts],
            }
        )

    # 4) Explicitly exclude Phase 1 (all 9 certified records at n <= 50) with on-disk certificates SHA-256
    p1_beating = sum(1 for n, k, d in PHASE1_TRIPLES if d > ct_cells[(n, k)][0])
    sources.append(
        {
            "id": "qc_lab_codetables_q4_phase1",
            "type": "internal_prior_phase",
            "date": "2026-12-04",
            "reference": "docs/codetables_q4_records_note.md (Phase 1 Q4)",
            "description": (
                "All 9 certified ququart (q=4) stabilizer records from Phase 1 at n <= 50 "
                "([[16,2,7]]_4, [[17,2,7]]_4, [[20,8,6]]_4, [[21,3,8]]_4, [[21,5,7]]_4, "
                "[[21,8,6]]_4, [[22,4,8]]_4, [[22,6,7]]_4, [[31,21,5]]_4); excluded with full "
                "transitive propagation so Phase 2 (n = 51..100) is strictly disjoint from Phase 1."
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
            "description": "mizopl/clss-quantum-ame-mds (commit 5bf14dbcee07, VERIFICATION_REPORT.json SHA-256 5a90df15d5349d5d...); 32 AME certificates across q in {2,3,5,7,8,9}, 0 q=4 certificates.",
            "reference": "mizopl/clss-quantum-ame-mds (main / v1.0.0)",
        },
        {
            "date": "2026-12-08",
            "description": "Quantavane public quantum-codes index covers q in {2, 5, 7} only; 0 q=4 records.",
            "reference": "Quantavane (https://quantavane.com/results/quantum-codes/)",
        },
        {
            "date": "2024-08 to 2026-11",
            "description": "Full LaTeX source sweep (universal bracket + inequality extraction) verified 0 q=4 stabilizer triples for n <= 100.",
            "reference": "arXiv:2410.17280v1, 2412.13613v3, 2412.13616v3, 2501.17010v1, 2503.13069v1, 2507.17319v2, 2512.07354v3, 2512.16482v1, 2604.11350v2, 2606.22069v1, 2609.31300v1",
        },
        {
            "date": "2026-12-08",
            "description": "Oct-Dec 2026 arXiv refresh (quant-ph, cs.IT, math.IT); full LaTeX source extraction verified 0 q=4 stabilizer triples for n <= 100.",
            "reference": "arXiv:2610.02392v1, 2610.24025v1, 2610.36700v1, 2611.05335v1, 2611.13963v2, 2611.41321v1",
        },
        {
            "date": "2026-12-08",
            "description": "No additional q=4 stabilizer records beyond Hashimoto, Ainders/joangorting, CertBounds, arXiv sources, and Phase 1 above.",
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
        "q": 4,
        "field": "GF(16)",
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
    if collisions:
        raise ValueError(f"Candidate collisions detected: {collisions}")


if __name__ == "__main__":
    main()
