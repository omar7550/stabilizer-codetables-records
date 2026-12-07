# Ternary Quantum Stabilizer Code Records (`[[n, k, d]]_3`) vs. `codetables.de`

## 1. Executive Summary

Against the pinned live `codetables.de` qutrit table (`q = 9`, `1 <= n <= 50`, `table_last_change = 23.05.2024`, SHA-256 `4911919d4f5507fd...`), this package certifies **14** explicit ternary stabilizer codes that strictly improve `codetables.de` lower bounds (plus **1** live baseline reproduction).
After a post-May-2024 literature review across checked venues (arXiv 2024-2026, IEEE TIT / IJTP, Zenodo, GitHub, and QArena), **11** records have no prior claim found in `codetables.de` or the checked post-May-2024 sources listed in Section 5, while **3** triples beat live `codetables.de` (`23.05.2024`) but match independently published post-May-2024 sources and are explicitly attributed below.

## 2. Dual-Engine Exact Certification Protocol

Every code (baseline and record) is independently verified by two mathematically distinct exact engines:

1. **Engine 1 (`scripts/codetables_q3_macwilliams.c` + exact arbitrary-precision Python Krawtchouk transform):** Compiled with `-std=c11 -O3 -Wall -Wextra -Werror -DNDEBUG -fsanitize=undefined -fno-sanitize-recover=all -pthread` with fail-closed `pthread_create`/`pthread_join` error handling and exact worker item accounting. Exhaustively enumerates the stabilizer weight distribution `A_0..A_n` (`sum A_w = 3^{n-k}`), then applies the exact integer quantum MacWilliams transform over `Q = 9` to obtain `B_0..B_n` and prove `B_w = A_w` for all `1 <= w < d` and `B_d > A_d`.
2. **Engine 2 (`scripts/codetables_q3_mitm.c` + Python RREF/symplectic witness checker):** Compiled with the same strict UBSan C11 flags. Independently verifies full `GF(3)` rank `s = n - k` and symplectic isotropy `H J H^T = 0 (mod 3)`, then uses the Exact Midpoint-Pivot Syndrome Meet-in-the-Middle partition theorem directly on `H J` (zero use of MacWilliams or weight enumerators) to prove `0` nontrivial logical operators of weight `< d`, verify `stab_counts[1..d-1] == A[1..d-1]`, and output an explicit weight-`d` logical witness `L in S^{perp_s} \ S`.

## 3. Certified Records Table

Derived rows below are direct one-step `GF(3)`-additive lengthenings (`[[n, k, d]]_3 -> [[n+1, k, d]]_3`) of our pure parents; other propagation cells (such as `[[36, 13, 8]]_3`, already listed in Zhang, Li, Xing Table 2) are omitted.

| Code `[[n,k,d]]_3` | `codetables.de` Before | Gain | Structure | Pure | `B_d - A_d` | Post-May-2024 Literature Status |
|---|---:|---:|---|---|---:|---|
| `[[21, 5, 7]]_3` | `[6, 8]` | +1 | 1-bordered 2-block dihedral group algebra F_9[D_10] | Pure | `6,320` | No prior claim in `codetables.de` or checked post-May-2024 sources |
| `[[22, 5, 7]]_3` | `[6, 8]` | +1 | GF(3)-additive lengthening of [[21,5,7]]_3 (odd s=17) | Impure | `6,320` | No prior claim in `codetables.de` or checked post-May-2024 sources |
| `[[22, 6, 7]]_3` | `[6, 8]` | +1 | 1-bordered 3-block cyclic QT over F_9 (3x7+1, lam=1) | Pure | `9,128` | No prior claim in `codetables.de` or checked post-May-2024 sources |
| `[[23, 6, 7]]_3` | `[6, 8]` | +1 | GF(3)-additive lengthening of [[22,6,7]]_3 (odd s=17) | Impure | `9,128` | No prior claim in `codetables.de` or checked post-May-2024 sources |
| `[[25, 5, 8]]_3` | `[7, 10]` | +1 | Multi-gen 5-block cyclic QT over F_9 (5x5, lam=1) | Pure | `5,600` | No prior claim in `codetables.de` or checked post-May-2024 sources |
| `[[28, 8, 8]]_3` | `[7, 10]` | +1 | 2-block negacyclic QT over F_9 (2x14, lam=-1) | Pure | `16,520` | No prior claim in `codetables.de` or checked post-May-2024 sources |
| `[[29, 8, 8]]_3` | `[7, 10]` | +1 | GF(3)-additive lengthening of [[28,8,8]]_3 (odd s=21) | Impure | `16,520` | No prior claim in `codetables.de` or checked post-May-2024 sources |
| `[[31, 9, 8]]_3` | `[7, 11]` | +1 | 1-bordered 3-block cyclic QT over F_9 (3x10+1, lam=1) | Pure | `4,920` | No prior claim in `codetables.de` or checked post-May-2024 sources |
| `[[35, 13, 8]]_3` | `[7, 11]` | +1 | Multi-gen 5-block cyclic QT over F_9 (5x7, lam=1) | Pure | `12,208` | Beats codetables.de; first published by Zhang, Li, Xing (IJTP 65:84, Mar 9, 2026, Table 2) and arXiv:2412.13613v3 (Nov 20, 2026, Code O6) |
| `[[35, 17, 7]]_3` | `[6, 9]` | +1 | 1-bordered 2-block cyclic QT over F_9 (2x17+1, lam=1) | Pure | `37,264` | No prior claim in `codetables.de` or checked post-May-2024 sources |
| `[[36, 14, 8]]_3` | `[7, 11]` | +1 | 3-block cyclic QT over F_9 (3x12, lam=1) | Pure | `18,816` | No prior claim in `codetables.de` or checked post-May-2024 sources |
| `[[37, 14, 8]]_3` | `[7, 11]` | +1 | GF(3)-additive lengthening of [[36,14,8]]_3 (odd s=23) | Impure | `18,816` | No prior claim in `codetables.de` or checked post-May-2024 sources |
| `[[42, 22, 7]]_3` | `[6, 9]` | +1 | 3-block constacyclic QT over F_9 (3x14, lam=i) | Pure | `14,784` | Beats codetables.de; parameter triple matched by Hashimoto v1.2.0 (2026-11-28, Zenodo 10.5281/zenodo.24617669, B_7-A_7=17,224 vs. our inequivalent code 14,784) |
| `[[43, 22, 7]]_3` | `[6, 10]` | +1 | GF(3)-additive lengthening of [[42,22,7]]_3 (odd s=21) | Impure | `14,784` | Beats codetables.de; parameter triple matched by Hashimoto v1.2.0 (2026-11-28, Zenodo 10.5281/zenodo.24617669, Extend([[42,22,7]]_3, +1)) |

## 4. Live `codetables.de` Baseline Reproduction

| Baseline `[[n,k,d]]_3` | Source | Pure | `B_d - A_d` | Engine 1 & Engine 2 Agreement |
|---|---|---|---:|---|
| `[[28, 8, 7]]_3` | Live codetables.de stored GF(9) stabilizer matrix | Pure | `704` | `d = 7` exact match (`0` logicals `< 7`) |

## 5. Post-May-2024 Literature Review

Because `codetables.de` reports `Last change: 23.05.2024` (and individual cell pages report `10.06.2024`), every discovered triple was checked against the post-May-2024 sources itemized below (arXiv 2024-2026, IEEE TIT / IJTP, Zenodo, GitHub, and QArena). Absence of a hit in these checked sources is not a proof that no uninspected paywalled publication exists.

- **arXiv / IEEE TIT (arXiv:2405.15057 (May 2024) / IEEE TIT 71(1):499-517 (Jan 2025)):** Ezerman, Grassl, Ling, Ozbudak, Ozkaya (nearly self-orthogonal QT codes). All 60 distinct q=3 triples extracted from LaTeX source; all 42 with n<=50 are already reflected in live codetables.de (23.05.2024); zero overlap with our 14 records.
- **Journal (IJTP) (Zhang, Li, Xing, Int. J. Theor. Phys. 65:84 (Mar 9, 2026; DOI 10.1007/s10773-026-06280-x)):** Some New Ternary Quantum Stabilizer Codes From Classical Quasi-twisted Codes. Table 2 lists 6 record codes ([[30,3,10]]_3, [[35,13,8]]_3, [[36,13,8]]_3, [[39,16,8]]_3, [[40,5,12]]_3, [[41,5,12]]_3) and Table 1 lists 14 further codes; identifies [[35, 13, 8]]_3 as prior art; zero overlap with our other 13 records (Tables 1-2 inspected; full text behind paywall).
- **arXiv (arXiv:2412.13613v3 (Nov 20, 2026; v1 Dec 18, 2024)):** Bag, Dinh, Panario (New Nonbinary Quantum Codes from Quasi-Twisted Codes with Scalar and Matrix Twists). Source extraction of all 12 distinct q=3 triples in v3 (10 table entries plus 2 worked examples; [[35, 13, 8]]_3 appears as Code O6 in v3 Table 1 citing Zhang et al. 2026 and is absent from v1/v2); zero overlap with our other 13 records.
- **arXiv (arXiv:2503.13069, 2507.17319, 2607.02170, 2607.12242 (2025-2026)):** Homothetic-BCH, self-orthogonal QC, generalized extended EA, and Hermitian hull/Jordan canonical form preprints. Full LaTeX extraction confirms zero overlap with any of our 14 records (2607.12242 q=3 triples for n<=45 are [[5,3,2]]_3, [[9,3,3]]_3, [[11,1,5]]_3, [[27,1,8]]_3, [[42,16,8]]_3, [[42,24,6]]_3).
- **GitHub & Zenodo (Hashimoto, ramuza0113-sketch/qecc-codetables-2026 v1.2.0/v1.2.1 (Nov 28, 2026; Zenodo 10.5281/zenodo.24617669 & 24624905)):** Contains 5 qutrit parent codes ([[13,1,6]]_3, [[20,10,5]]_3, [[40,14,9]]_3, [[42,22,7]]_3, [[49,25,8]]_3). Identifies [[42, 22, 7]]_3 (pure, B_7-A_7=17,224, inequivalent to our code with B_7-A_7=14,784) and its lengthening [[43, 22, 7]]_3 (Extend([[42,22,7]]_3, +1)) as prior art published 2026-11-28; zero overlap with our other 12 records.
- **Zenodo, GitHub & Community Tables (Zenodo API (2024-2026), GitHub (Foundation-0/gfq-codes), QArena (qarena.ai/b/codetable)):** Checked additional Zenodo qutrit records (zenodo.23295497 [[16,9,4]]_3, zenodo.21705393 [[13,7,3]]_3, zenodo.24603361), Foundation-0/gfq-codes (classical linear codes), and QArena tables; zero additional overlaps. Scope limit: paywalled parameter tables in 10.1016/j.ffa.2026.102906, 10.1109/TIT.2026.3727257, and 10.1109/TIT.2025.3633795 were not directly inspectable.

## 6. Negative Controls & Engine Provenance

- `codetables_q3_macwilliams.c` SHA-256: `cb002702cca05ff22c1d3d418ba7ba1a695d86c6b6d61f60be7128bc8874e4eb`
- `codetables_q3_mitm.c` SHA-256: `d019cd80a3bec6dfe4d157ef67d8e4cf41e4564477487418b7258a92cc23ef10`
- Non-commuting single-entry tamper rejected by Python + Engine 2: `True`
- Dropped-row control dual-engine agreement (`total = 1162261467`, `d = 1`): `True`

## 7. Reproduction

```bash
uv run python scripts/certify_codetables_q3.py --check --threads 3
uv run python scripts/render_codetables_q3_note.py --check
uv run pytest -q tests/test_codetables_q3.py
```
