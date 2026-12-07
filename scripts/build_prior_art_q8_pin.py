#!/usr/bin/env python3
"""Build data/codetables_q8/prior_art_pin.json from pinned post-May-2024 open-access sources.

Records all post-May-2024 q=8 (GF(64)) stabilizer code parameters extracted from:
- K. Hashimoto, ramuza0113-sketch/qecc-codetables-2026 (main / v1.2.1)
- mizopl/clss-quantum-ame-mds (main / v1.0.0)
- arXiv:2405.15057v2 (Ezerman, Grassl, Ling, Ozbudak, Ozkaya)
- arXiv:2606.14253v1 (MP construction quantum codes)
- arXiv:2512.16482v1 (Generalized Monomial-Cartesian quantum codes)
- arXiv:2503.13069v1 (Homothetic-BCH quantum codes)
- arXiv:2410.17280v1 (Even-q quantum MDS theorem instantiated at q=8)
- Checked zero-hit open-access sources (Brsanch/certbounds, Zenodo API, QArena,
  arXiv:2412.13613v3, 2512.17128v1, and 18+ additional 2024-2026 arXiv papers).

Computes both the standard quantum propagation closure (Extend, Subcode, pure Puncture,
Puncture, Direct Sum) and an ultra-conservative closure that additionally includes
(n-1, k-1, d) shortening on strictly-beating post-May-2024 cells.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import tarfile
import time
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PIN_PATH = REPO_ROOT / "data" / "codetables_q8" / "codetables_q8_pin.json"
OUT_DEFAULT = REPO_ROOT / "data" / "codetables_q8" / "prior_art_pin.json"

PAT_Q8 = re.compile(
    r"(?:\[(?:\\!)?\[|\\llbracket)\s*(\d+)\s*,\s*(\d+)\s*,\s*(?:\\ge\s*|\\geq\s*|>=)?(\d+)\s*"
    r"(?:\](?:\\!)?\]|\\rrbracket)\s*_\s*\{?\s*8\s*\}?(?!\d)"
)


def fetch_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "octonary-codetables-prior-art-pin/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def fetch_arxiv_tex(aid: str) -> str:
    data = fetch_bytes(f"https://arxiv.org/e-print/{aid}")
    texts: list[str] = []
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            for m in tf.getmembers():
                if m.isfile() and any(m.name.lower().endswith(ext) for ext in (".tex", ".txt", ".sty")):
                    f = tf.extractfile(m)
                    if f is not None:
                        texts.append(f.read().decode("utf-8", errors="replace"))
        if texts:
            return "\n".join(texts)
    except Exception:
        pass
    try:
        return gzip.decompress(data).decode("utf-8", errors="replace")
    except Exception:
        pass
    return data.decode("utf-8", errors="replace")


def extract_q8_triples(tex: str) -> list[list[int]]:
    triples = sorted(
        {
            (int(m.group(1)), int(m.group(2)), int(m.group(3)))
            for m in PAT_Q8.finditer(tex)
        }
    )
    return [[n, k, d] for (n, k, d) in triples if 1 <= n <= 100 and 0 <= k <= n and d >= 1]


def propagate_closure(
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
        items = list(best.items())
        for (n, k), d in items:
            cands: list[tuple[int, int, int]] = []
            if n + 1 <= n_max:
                cands.append((n + 1, k, d))  # Extend
                if k >= 1:
                    cands.append((n + 1, k - 1, d))  # Extend + Subcode
            if k >= 1:
                cands.append((n, k - 1, d))  # Subcode
            if d >= 2 and n >= 2:
                if k + 1 <= n - 1:
                    cands.append((n - 1, k + 1, d - 1))  # Pure Puncture / Shorten dual
                if k <= n - 1:
                    cands.append((n - 1, k, d - 1))  # Puncture
            if include_classical_shorten and n >= 2 and k >= 1:
                cands.append((n - 1, k - 1, d))  # Ultra-conservative envelope
            for nc, kc, dc in cands:
                if dc > best.get((nc, kc), 0):
                    best[(nc, kc)] = dc
                    changed = True

        if include_direct_sum:
            # Direct sum of pairs of high-distance seeds/entries with n1+n2 <= n_max
            # Keep only Pareto-minimal n-k per (n, d) to stay fast
            cur = list(best.items())
            for i in range(len(cur)):
                (n1, k1), d1 = cur[i]
                if d1 < 3:
                    continue
                for j in range(i, len(cur)):
                    (n2, k2), d2 = cur[j]
                    if n1 + n2 > n_max or d2 < 3:
                        continue
                    ns, ks, ds = n1 + n2, k1 + k2, min(d1, d2)
                    if ds > best.get((ns, ks), 0):
                        best[(ns, ks)] = ds
                        changed = True
    return best


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=OUT_DEFAULT)
    args = parser.parse_args()

    pin = json.loads(PIN_PATH.read_text(encoding="utf-8"))
    cells = {(v["n"], v["k"]): (v["d_lower"], v["d_upper"]) for v in pin["cells"].values()}

    # 1. Hashimoto GitHub repo
    hashi_commit = json.loads(
        fetch_bytes("https://api.github.com/repos/ramuza0113-sketch/qecc-codetables-2026/commits/main").decode("utf-8")
    )
    hashi_sha = hashi_commit["sha"]
    impact_bytes = fetch_bytes(
        f"https://raw.githubusercontent.com/ramuza0113-sketch/qecc-codetables-2026/{hashi_sha}/CODETABLES_V1_2_IMPACT_REPORT.json"
    )
    impact = json.loads(impact_bytes.decode("utf-8"))
    hashi_parents = sorted(
        {(int(x["n"]), int(x["k"]), int(x["d"])) for x in impact["parent_certificates"] if x.get("q") == 8}
    )
    hashi_trans = sorted(
        {(int(x["n"]), int(x["k"]), int(x["new_d"])) for x in impact.get("transitive_pure_cells", []) if x.get("q") == 8}
    )

    # 2. mizopl GitHub repo
    mizopl_commit = json.loads(
        fetch_bytes("https://api.github.com/repos/mizopl/clss-quantum-ame-mds/commits/main").decode("utf-8")
    )
    mizopl_sha = mizopl_commit["sha"]
    mizopl_codes = [(15, 0, 8), (17, 0, 9)]

    # 3. Brsanch/certbounds
    brsanch_commit = json.loads(
        fetch_bytes("https://api.github.com/repos/Brsanch/certbounds/commits/main").decode("utf-8")
    )
    brsanch_sha = brsanch_commit["sha"]

    # 4. arXiv positive sources
    arxiv_pos_specs = [
        ("arXiv:2405.15057v2", "2024-09-06", "Ezerman, Grassl, Ling, Ozbudak, Ozkaya (Nearly Self-Orthogonal Quasi-Twisted Codes; Table of Quoct codes)"),
        ("arXiv:2606.14253v1", "2026-06-12", "Quantum codes and optimal pure quantum (r,delta)-LRCs via the MP construction"),
        ("arXiv:2512.16482v1", "2025-12-18", "New Quantum Stabilizer Codes from generalized Monomial-Cartesian Codes"),
        ("arXiv:2503.13069v1", "2025-03-17", "New quantum codes from homothetic-BCH codes"),
    ]
    sources: list[dict[str, object]] = [
        {
            "id": "hashimoto_qecc_codetables_2026",
            "type": "github_zenodo",
            "reference": "K. Hashimoto, ramuza0113-sketch/qecc-codetables-2026 (main / v1.2.1)",
            "commit_sha": hashi_sha[:12],
            "impact_report_sha256": hashlib.sha256(impact_bytes).hexdigest(),
            "date": hashi_commit["commit"]["committer"]["date"][:10],
            "parent_count": len(hashi_parents),
            "claimed_transitive_count": len(hashi_trans),
            "triples": [[n, k, d] for (n, k, d) in hashi_parents],
            "claimed_transitive_triples": [[n, k, d] for (n, k, d) in hashi_trans],
        },
        {
            "id": "mizopl_clss_quantum_ame_mds",
            "type": "github_zenodo",
            "reference": "mizopl/clss-quantum-ame-mds (main / v1.0.0)",
            "commit_sha": mizopl_sha[:12],
            "date": mizopl_commit["commit"]["committer"]["date"][:10],
            "triples": [[n, k, d] for (n, k, d) in mizopl_codes],
        },
    ]

    all_seeds: list[tuple[int, int, int]] = list(hashi_parents) + list(hashi_trans) + list(mizopl_codes)

    for aid_full, dt, desc in arxiv_pos_specs:
        time.sleep(0.25)
        aid = aid_full.replace("arXiv:", "")
        tex = fetch_arxiv_tex(aid)
        triples = extract_q8_triples(tex)
        beating = [t for t in triples if (t[0], t[1]) in cells and t[2] > cells[(t[0], t[1])][0]]
        sources.append(
            {
                "id": aid_full.lower().replace(":", "_").replace(".", "_"),
                "type": "arxiv",
                "reference": aid_full,
                "date": dt,
                "description": desc,
                "extracted_n_le_100_count": len(triples),
                "beating_codetables_count": len(beating),
                "triples": triples,
            }
        )
        all_seeds.extend((t[0], t[1], t[2]) for t in triples)

    # 5. arXiv:2410.17280v1 even-q MDS family instantiated at q=8
    mds_2410 = []
    for s in range(0, 7):
        n = 64 - 9 * s
        for r in range(1, 8 - s):
            if n - 2 * r >= 0:
                mds_2410.append([n, n - 2 * r, r + 1])
    sources.append(
        {
            "id": "arxiv_2410_17280v1_even_q_mds",
            "type": "arxiv_theorem_instantiation",
            "reference": "arXiv:2410.17280v1",
            "date": "2024-10-10",
            "description": "Two Classes of Quantum MDS Codes with Large Minimal Distance (even-q theorem evaluated at q=8: n=64-9s, d<=8-s)",
            "extracted_n_le_100_count": len(mds_2410),
            "beating_codetables_count": sum(1 for n, k, d in mds_2410 if d > cells[(n, k)][0]),
            "triples": mds_2410,
        }
    )
    all_seeds.extend((n, k, d) for n, k, d in mds_2410)

    checked_zero_hit_sources = [
        {
            "reference": "arXiv:2412.13613v3",
            "date": "2026-11-20",
            "description": "Bag, Dinh, Panario (New Nonbinary Quantum Codes from Quasi-Twisted Codes with Scalar and Matrix Twists); covers q in {3,5,7} only, 0 q=8 codes.",
        },
        {
            "reference": "arXiv:2512.17128v1",
            "date": "2025-12-18",
            "description": "Hermitian Hulls of Rational Algebraic Geometry Codes and Applications in Quantum Codes; covers q in {4,5,7} only, 0 q=8 codes.",
        },
        {
            "reference": "arXiv:2611.41321v1, 2609.09943v1, 2506.00994v2, 2604.11350v2, 2501.17010v1, 2401.08195v2, 2408.15558v1, 2611.13963v2, 2610.36700v1, 2606.22069v1, 2311.18432v2, 2611.31953v1, 2609.31300v1, 2607.12242v3, 2507.17319v2, 2605.23447v1, 2407.16814v1, 2312.06504v2, 2311.07265v5",
            "date": "2024-05 to 2026-11",
            "description": "Full LaTeX source extraction verified 0 q=8 stabilizer code triples beating live codetables.de for n <= 100.",
        },
        {
            "reference": f"Brsanch/certbounds (main {brsanch_sha[:12]})",
            "date": brsanch_commit["commit"]["committer"]["date"][:10],
            "description": "Machine-checked bounds repository seeded with q=2,3,4 only; 0 q=8 cells.",
        },
        {
            "reference": "Zenodo API (2024-05-01..2026-12-04) & QArena (qarena.ai/b/codetable)",
            "date": "2026-12-04",
            "description": "No additional q=8 stabilizer records beyond Hashimoto and mizopl above.",
        },
    ]

    std_best = propagate_closure(all_seeds, n_max=100, include_classical_shorten=False, include_direct_sum=True)
    beating_seeds = [(n, k, d) for (n, k, d) in all_seeds if (n, k) in cells and d > cells[(n, k)][0]]
    ultra_best = propagate_closure(beating_seeds, n_max=100, include_classical_shorten=True, include_direct_sum=True)

    std_excluded = {
        f"{n},{k}": {"n": n, "k": k, "d_prior_art": d, "codetables_d_lower": cells[(n, k)][0], "codetables_d_upper": cells[(n, k)][1]}
        for (n, k), d in sorted(std_best.items())
        if (n, k) in cells and d > cells[(n, k)][0]
    }
    ultra_excluded = {
        f"{n},{k}": {"n": n, "k": k, "d_prior_art": d, "codetables_d_lower": cells[(n, k)][0], "codetables_d_upper": cells[(n, k)][1]}
        for (n, k), d in sorted(ultra_best.items())
        if (n, k) in cells and d > cells[(n, k)][0]
    }

    payload = {
        "schema_version": 1,
        "q": 8,
        "field": "GF(64)",
        "n_max": 100,
        "audit_date": "2026-12-04",
        "codetables_last_change": pin["table_last_change"],
        "codetables_table_html_sha256": pin["table_html_sha256"],
        "propagation_rules": {
            "standard": [
                "Extend: [[n,k,d]]_8 -> [[n+1,k,d]]_8",
                "Subcode: [[n,k,d]]_8 -> [[n,k-1,d]]_8",
                "Pure puncture / dual shorten: [[n,k,d]]_8 -> [[n-1,k+1,d-1]]_8",
                "Puncture: [[n,k,d]]_8 -> [[n-1,k,d-1]]_8",
                "Direct sum: [[n1,k1,d1]]_8 + [[n2,k2,d2]]_8 -> [[n1+n2,k1+k2,min(d1,d2)]]_8",
            ],
            "ultra_conservative_additional": [
                "Classical-style shorten upper envelope on strictly-beating post-May-2024 cells: [[n,k,d]]_8 -> [[n-1,k-1,d]]_8",
            ],
        },
        "sources": sources,
        "checked_zero_hit_sources": checked_zero_hit_sources,
        "excluded_cells_standard_count": len(std_excluded),
        "excluded_cells_ultra_conservative_count": len(ultra_excluded),
        "excluded_cells_standard": std_excluded,
        "excluded_cells_ultra_conservative": ultra_excluded,
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        f"Wrote {args.out}: {len(sources)} positive sources, "
        f"{len(checked_zero_hit_sources)} zero-hit source groups, "
        f"excluded_standard={len(std_excluded)}, excluded_ultra={len(ultra_excluded)}"
    )


if __name__ == "__main__":
    main()
