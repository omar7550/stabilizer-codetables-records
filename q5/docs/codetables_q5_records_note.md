# Quinary Quantum Stabilizer Code Records (`[[n, k, d]]_5`) vs. `codetables.de`

## 1. Executive Summary

Against the pinned live `codetables.de` ququint table (`q = 25`, `1 <= n <= 50`, `table_last_change = 23.05.2024`, cell-page footer `10.06.2024`, table SHA-256 `2d6851d1a0b6716e...`), this package certifies **9** explicit quinary stabilizer codes (**9** pure `GF(25)`-linear Hermitian stabilizer codes; **5** closing the exact optimal upper bound `d = d_upper`) that strictly improve `codetables.de` lower bounds, plus **1** live `codetables.de` baseline reproduction.
All **9** certified records have **zero direct or propagation-implied overlap** with the machine-pinned post-May-2024 open literature catalog (`data/codetables_q5/prior_art_pin.json`, covering 79 post-2024 improved or propagation-implied `n <= 50` cells across Hashimoto `v1.2.1`, `arXiv:2412.13613v3`, `arXiv:2405.15057v2`, `arXiv:2606.14253v1`, `mizopl/clss-quantum-ame-mds`, and additional 2024-2026 arXiv/GitHub/Zenodo sources itemized in Section 5).

## 2. Dual-Engine Exact Certification Protocol

Every code (baseline and record) is independently verified by two mathematically distinct exact engines:

1. **Engine 1 (`scripts/codetables_q5_macwilliams.c` + exact arbitrary-precision Python Krawtchouk transform):** Compiled with `-std=c11 -O3 -Wall -Wextra -Werror -DNDEBUG -fsanitize=undefined -fno-sanitize-recover=all -pthread` with strict `strtol` argument validation, fail-closed `pthread_create`/`pthread_join` error handling, and exact worker item accounting. Supports both `f25` (`GF(25) = GF(5)[w]/(w^2 - 2)`, projective orbit 24) and `f5` (`GF(5)`-symplectic, projective orbit 4) modes. Exhaustively enumerates `A_0..A_n` (`sum A_w = 5^{n-k}`), then applies the exact integer quantum MacWilliams transform over `Q = 25` to prove `B_w = A_w` for `1 <= w < d` and exact `B_d - A_d > 0`.
2. **Engine 2 (`scripts/codetables_q5_mitm.c` + Python `GF(5)` RREF/symplectic witness checker):** Compiled with the same strict UBSan C11 flags (`MAX_W = 9`, matching the 5-coordinate 11-bit `uint64_t` pack capacity with zero overflow risk). Independently verifies full `GF(5)` rank `s = n - k` and symplectic isotropy `H J H^T = 0 (mod 5)`, then applies the Exact Midpoint-Pivot Syndrome Meet-in-the-Middle partition theorem directly on `H J (mod 5)` (zero MacWilliams) to prove `0` nontrivial logical operators of weight `< d`, verify `stab_counts[1..d-1] == A[1..d-1]`, and output an explicit weight-`d` logical witness `L in S^{perp_s} \ S`.

## 3. Certified Records Table

| Code `[[n,k,d]]_5` | `codetables.de` Before | Gain | Optimal | Structure | Pure | `B_d - A_d` | Prior-Art Status |
|---|---:|---:|---|---|---|---:|---|
| `[[21, 9, 6]]_5` | `[5, 7]` | +1 | No | 3-blk QT (3x7, lam=1) | Pure | `49,056` | No direct or propagated hit in checked sources |
| `[[23, 11, 6]]_5` | `[5, 7]` | +1 | No | 1b-2-blk QT (2x11+1, lam=1) | Pure | `85,272` | No direct or propagated hit in checked sources |
| `[[29, 13, 7]]_5` | `[6, 9]` | +1 | No | 1b-2-blk QT (2x14+1, lam=1) | Pure | `59,808` | No direct or propagated hit in checked sources |
| `[[30, 14, 7]]_5` | `[6, 9]` | +1 | No | 2b-2-blk QT (2x14+2, lam=1) | Pure | `63,840` | No direct or propagated hit in checked sources |
| `[[37, 27, 5]]_5` | `[4, 5]` | +1 | Yes (`d=d_upper`) | 1b-3-blk QT (3x12+1, lam=1) | Pure | `379,152` | No direct or propagated hit in checked sources |
| `[[38, 28, 5]]_5` | `[4, 5]` | +1 | Yes (`d=d_upper`) | 2b-3-blk QT (3x12+2, lam=1) | Pure | `417,096` | No direct or propagated hit in checked sources |
| `[[39, 29, 5]]_5` | `[4, 5]` | +1 | Yes (`d=d_upper`) | 3-blk QT (3x13, lam=1) | Pure | `480,792` | No direct or propagated hit in checked sources |
| `[[40, 30, 5]]_5` | `[4, 5]` | +1 | Yes (`d=d_upper`) | 1b-3-blk QT (3x13+1, lam=1) | Pure | `544,440` | No direct or propagated hit in checked sources |
| `[[44, 34, 5]]_5` | `[4, 5]` | +1 | Yes (`d=d_upper`) | 4-blk QT (4x11, lam=4) | Pure | `919,248` | No direct or propagated hit in checked sources |

## 4. Live `codetables.de` Baseline Reproduction

| Baseline `[[n,k,d]]_5` | Source | Pure | `B_d - A_d` | Engine 1 & Engine 2 Agreement |
|---|---|---|---:|---|
| `[[20, 10, 5]]_5` | Live codetables.de [[20,10,5]]_5 (2014-10-16) | Pure | `10,272` | `d = 5` exact match (`0` logicals `< 5`) |

## 5. Pinned Post-May-2024 Literature & Propagation Audit

All prior-art records and their transitive propagation closure under Extend (`[[n+1,k,d]]_5`), Subcode (`[[n,k-1,d]]_5`), pure Shorten (`[[n-1,k+1,d-1]]_5`), and pure Puncture (`[[n-1,k,d-1]]_5`) are pinned in `data/codetables_q5/prior_art_pin.json` (SHA-256 `43c0e226e152cb93...`, audit date `2026-12-04`). Open-access sources (arXiv LaTeX sources, GitHub, Zenodo, live codetables.de, QArena) were extracted in full; paywalled journal parameter tables without open arXiv versions (such as closed-access 2024-2026 articles in IEEE TIT, FFA, DCC, or IJTP) could not be directly inspected.

- **GitHub & Zenodo (`K. Hashimoto, ramuza0113-sketch/qecc-codetables-2026 (v1.2.1 / main)`, main `bb3d3e13307e`, tag `v1.2.1` `a448048b8c4c`, Zenodo `10.5281/zenodo.24617669, 10.5281/zenodo.24624905`, 2026-11-28):** 42 `q = 5` parent certificates and 93 claimed transitive `q = 5` cells extracted; zero direct or propagated overlap with our 9 records.
- **GitHub & Zenodo (`mizopl/clss-quantum-ame-mds (v1.0.0)`, main `5bf14dbcee07`, Zenodo `10.5281/zenodo.24651265`, 2026-11-29):** 5 `q = 5` AME/MDS triples extracted (`[[13,1,7]]_5`, `[[13,0,7]]_5`, `[[14,0,8]]_5`, `[[17,0,9]]_5`, `[[18,0,10]]_5`); zero overlap.
- **arXiv (`arXiv:2405.15057v2`, v1 2024-05-23 / v2 2024-09-06 / IEEE TIT 71(1):499-517 (Jan 2025)):** Ezerman, Grassl, Ling, Ozbudak, Ozkaya (Nearly Self-Orthogonal Quasi-Twisted Codes). Note: [[32,26,5]]_5 appears only as a refutation of an erroneous Singleton-violating entry in Guan et al. 2022 and is excluded. Extracted 80 `q = 5` triples (47 with `n <= 50`, 0 beating live `codetables.de`); zero direct or propagated overlap.
- **arXiv (`arXiv:2412.13613v3`, v1 2024-12-18 / v2 2025-05-19 / v3 2026-11-20):** Bag, Dinh, Panario (New Nonbinary Quantum Codes from Quasi-Twisted Codes with Scalar and Matrix Twists). Extracted 91 `q = 5` triples (17 with `n <= 50`, 16 beating live `codetables.de`); zero direct or propagated overlap.
- **arXiv (`arXiv:2606.14253v1`, 2026-06-12):** Quantum codes and optimal pure quantum (r,delta)-LRCs via the MP construction. Extracted 30 `q = 5` triples (23 with `n <= 50`, 0 beating live `codetables.de`); zero direct or propagated overlap.
- **arXiv (`arXiv:2503.13069v1`, 2025-03-17):** New quantum codes from homothetic-BCH codes. Extracted 6 `q = 5` triples (0 with `n <= 50`, 0 beating live `codetables.de`); zero direct or propagated overlap.
- **arXiv (`arXiv:2606.22069v1`, 2026-06-20):** Hulls and sums of separable constacyclic codes over F_q x (F_q+vF_q). Extracted 16 `q = 5` triples (0 with `n <= 50`, 0 beating live `codetables.de`); zero direct or propagated overlap.
- **arXiv (`arXiv:2311.18432v2`, v2 2024-11-10):** A new class of self-orthogonal linear codes and their applications. Extracted 4 `q = 5` triples (0 with `n <= 50`, 0 beating live `codetables.de`); zero direct or propagated overlap.
- **arXiv (`arXiv:2611.31953v1`, 2026-11-24):** Schur saturation and the Clifford ceiling in qudit CSS codes. Extracted 2 `q = 5` triples (0 with `n <= 50`, 0 beating live `codetables.de`); zero direct or propagated overlap.
- **Checked zero-hit source (`arXiv:2412.13613v1 / v2`, v1 2024-12-18 / v2 2025-05-19):** Only q=5 code in v1/v2 is [[11,0,6]]_5 (already in live codetables.de); v3 (2026-11-20) added 90 further q=5 triples.
- **Checked zero-hit source (`arXiv:2604.11350v2`, 2026-04-25):** Hermitian self-orthogonal NMDS [10,3,7]_25 -> [[10,4,3]]_5 and [20,4,16]_25 -> [[20,12,4]]_5; neither beats live codetables.de.
- **Checked zero-hit source (`arXiv:2408.15558v1, 2507.17319v2, 2512.16482v1, 2607.02170, 2607.12242v3, 2609.31300v1, 2610.36700v1, 2611.13963v2, 2611.30654v1`, 2024-08 to 2026-11):** Full LaTeX source extraction verified 0 q=5 stabilizer code triples for n<=50.
- **Checked zero-hit source (`Brsanch/certbounds (Zenodo 10.5281/zenodo.24740076)`, 2026-12-04):** Machine-checked bounds repository seeded with q=3 and q=4 only; 0 q=5 cells.
- **Checked zero-hit source (`Zenodo API (2024-05-01..2026-12-04) & QArena (qarena.ai/b/codetable)`, 2026-12-04):** No additional q=5 stabilizer records beyond Hashimoto and mizopl above.

## 6. Negative Controls & Engine Provenance

- `codetables_q5_macwilliams.c` SHA-256: `705720a19c4b0521a20e05c2dabad83cb2a255936aee11ac26a1f4644c4c048a`
- `codetables_q5_mitm.c` SHA-256: `0087076146d52c3d1bac6476872cf960f6b9e9aa132142dbfe09fb2278cb3e65`
- Non-commuting single-entry tamper rejected by Python + Engine 2: `True`
- Dropped-row control (`baseline_20_10_5`) dual-engine agreement (`total = 1953125`, `d = 1`): `True`

## 7. Reproduction

```bash
uv run python scripts/certify_codetables_q5.py --check --cross-check-f5 --threads 3
uv run python scripts/render_codetables_q5_note.py --check
uv run pytest -v -W error tests/test_codetables_q5.py
```
