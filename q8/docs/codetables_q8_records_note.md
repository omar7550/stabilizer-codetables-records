# Octonary Quantum Stabilizer Code Records (`[[n, k, d]]_8`) vs. `codetables.de`

## 1. Executive Summary

Against the pinned live `codetables.de` octonary table (`q = 64`, `1 <= n <= 100`, `table_last_change = 23.05.2024`, cell-page footer `10.06.2024`, table SHA-256 `532cb98d51749fa5...`), this package certifies **12** explicit mutually independent octonary stabilizer codes (**12/12** pure `GF(64)`-linear Hermitian stabilizer codes; **12/12** closing the exact optimal upper bound `d = d_upper`) that strictly improve `codetables.de` lower bounds, plus **1** live `codetables.de` baseline reproduction (`[[10, 2, 5]]_8`).
All **12** certified records have **zero direct or propagation-implied overlap** with the machine-pinned post-May-2024 open literature catalog (`data/codetables_q8/prior_art_pin.json`, covering 1049 standard-propagation and 1188 ultra-conservative post-May-2024 improved `n <= 100` cells across Hashimoto `v1.2.1`, `mizopl/clss-quantum-ame-mds`, `arXiv:2405.15057v2`, `arXiv:2606.14253v1`, `arXiv:2512.16482v1`, `arXiv:2503.13069v1`, `arXiv:2410.17280v1`, and checked zero-hit sources itemized in Section 5).

## 2. Field Convention & Dual-Engine Exact Certification Protocol

All codes use the canonical Conway field representation matching `codetables.de`/Magma: `GF(64) = GF(2)[u]/(u^6 + u^4 + u^3 + u + 1)` (`0x5B`), Frobenius involution `x -> x^8`, Hermitian inner product `sum_j x_j y_j^8 = 0`, subfield `GF(8) = GF(2)[w]/(w^3 + w + 1)` (`w = u^9`), and exact `GF(8)/GF(2)` self-dual basis `{w^3, w^5, w^6}` for binary symplectic expansion (`6r x 6n`).

Every record is constructed from Hermitian-weighted Algebraic Geometry codes on the maximal supersingular elliptic curve `E: y^2 + y = x^3` over `GF(64)` (`#E(GF(64)) = 64 + 1 + 2*8 = 81` rational points), solving the exact `GF(8)` linear system `sum_P u_P f_i(P) f_j(P)^8 = 0` for strictly nonzero `u_P in GF(8)^*` and lifting via exact ninth roots `v_P^9 = u_P` in `GF(64)^*`. The two full-curve `n = 81` codes evaluate pole-free Riemann-Roch spaces `L(3(x + 2)_0)` (`r = 6`) and `L((x + 2)_0 + (y + 6)_0)` (`r = 5`) at all 81 rational points.

Every code (baseline and record) is independently verified by two mathematically distinct strict-UBSan C11 engines:

1. **Engine 1 (`scripts/codetables_q8_macwilliams.c` + exact arbitrary-precision Python Krawtchouk transform):** Compiled with `-std=c11 -O3 -Wall -Wextra -Werror -DNDEBUG -fsanitize=undefined -fno-sanitize-recover=undefined -pthread`. Supports `f64` projective enumeration (`(64^r - 1)/63` nonzero projective vectors via 6-bitplane SWAR, verifying `sum A_w == 64^r`) and `--gf8` direct `GF(8)`-trace-symplectic enumeration (for verbatim verification of `codetables.de` `GF(8)` matrices). Exact arbitrary-precision integer MacWilliams transform over `Q = 64` proves `B_w = A_w` for `1 <= w < d` and exact `B_d - A_d > 0`.
2. **Engine 2 (`scripts/codetables_q8_direct.c` + pure-Python `GF(64)` / `GF(8)` / `GF(2)` symplectic oracle):** Compiled with identical strict UBSan flags. Zero MacWilliams transform. Directly verifies `H (H^{(8)})^T = 0`, `rank(H) = r`, and applies exact disjoint-partition syndrome Meet-in-the-Middle on `H_bar = H^{(8)}` (`w = 1..d-1`: exact `(2)+(2)` for `w = 4`, exact middle-pivot `p = i_2` for `w = 5`, exact 3-case midpoint `M = n/2` partition for `w = 6`) to prove `0` nontrivial logical operators of weight `< d`, cross-check `stab_counts[1..d-1] == A[1..d-1]`, and output an explicit weight-`d` logical witness `v in C \ C^{perp_H}`.

## 3. Certified Records Table

| Code `[[n,k,d]]_8` | `codetables.de` Before | Gain | Optimal | Pure | `B_d - A_d` | Eng1 (s) | Eng2 (s) | Prior-Art Status |
|---|---:|---:|---|---|---:|---:|---:|---|
| `[[71, 59, 6]]_8` | `[5, 6]` | +1 | Yes (`d=d_upper`) | Pure | `111,395,088` | 1.730 | 5.108 | 0 direct / 0 propagated hits |
| `[[72, 60, 6]]_8` | `[5, 6]` | +1 | Yes (`d=d_upper`) | Pure | `121,522,212` | 1.728 | 5.252 | 0 direct / 0 propagated hits |
| `[[73, 61, 6]]_8` | `[5, 6]` | +1 | Yes (`d=d_upper`) | Pure | `132,403,698` | 1.739 | 5.390 | 0 direct / 0 propagated hits |
| `[[74, 62, 6]]_8` | `[5, 6]` | +1 | Yes (`d=d_upper`) | Pure | `144,086,166` | 1.735 | 5.662 | 0 direct / 0 propagated hits |
| `[[75, 63, 6]]_8` | `[5, 6]` | +1 | Yes (`d=d_upper`) | Pure | `156,614,913` | 1.734 | 5.996 | 0 direct / 0 propagated hits |
| `[[76, 64, 6]]_8` | `[5, 6]` | +1 | Yes (`d=d_upper`) | Pure | `170,039,016` | 1.737 | 6.237 | 0 direct / 0 propagated hits |
| `[[77, 65, 6]]_8` | `[5, 6]` | +1 | Yes (`d=d_upper`) | Pure | `184,408,119` | 1.736 | 6.355 | 0 direct / 0 propagated hits |
| `[[78, 66, 6]]_8` | `[5, 6]` | +1 | Yes (`d=d_upper`) | Pure | `199,775,331` | 1.682 | 6.566 | 0 direct / 0 propagated hits |
| `[[79, 67, 6]]_8` | `[5, 6]` | +1 | Yes (`d=d_upper`) | Pure | `216,195,147` | 1.581 | 6.460 | 0 direct / 0 propagated hits |
| `[[80, 68, 6]]_8` | `[5, 6]` | +1 | Yes (`d=d_upper`) | Pure | `233,724,456` | 1.723 | 6.763 | 0 direct / 0 propagated hits |
| `[[81, 69, 6]]_8` | `[5, 6]` | +1 | Yes (`d=d_upper`) | Pure | `252,422,352` | 1.720 | 6.977 | 0 direct / 0 propagated hits |
| `[[81, 71, 5]]_8` | `[4, 5]` | +1 | Yes (`d=d_upper`) | Pure | `19,927,908` | 0.028 | 0.060 | 0 direct / 0 propagated hits |

**Mutual Independence:** All **12** primary records are machine-verified mutually non-propagating (none is derivable from the remaining 11 records via Extend, Subcode, Pure Puncture, Puncture, or Direct Sum). Note further that the 11 `r = 6` codes `[[71,59,6]]_8 .. [[81,69,6]]_8` additionally imply via pure puncture the 11 `r = 5` exact-optimal cells `[[70,60,5]]_8 .. [[80,70,5]]_8`, which together with our independent primary `[[81,71,5]]_8` close all 12 contiguous `r = 5` cells `n = 70..81`.

## 4. Live `codetables.de` Baseline Reproduction

| Baseline `[[n,k,d]]_8` | Source | Pure | `B_d - A_d` | Verbatim `GF(8)` == `GF(64)` | Engine 1 / Engine 2 |
|---|---|---|---:|---|---|
| `[[10, 2, 5]]_8` | Live `codetables.de` (`2015-02-09`) | Pure | `15,876` | `True` (identical `A_0..A_10`) | `d = 5` exact match (`0` logicals `< 5`, Eng1 `0.0005s`, Eng1-gf8 `0.0185s`, Eng2 `0.0004s`) |

## 5. Pinned Post-May-2024 Literature & Propagation Audit

All prior-art records and their transitive propagation closures (both standard quantum rules and an ultra-conservative `(n-1, k-1, d)` upper envelope on strictly-beating post-May-2024 cells) are pinned in `data/codetables_q8/prior_art_pin.json` (SHA-256 `4ac830b1095ac947...`, audit date `2026-12-04`). Zero overlap is certified against this pinned catalog of open-access sources (arXiv LaTeX sources scanned for explicit bracketed `q = 8` triples plus theorem instantiations, GitHub, Zenodo, live `codetables.de`, and QArena); paywalled journal tables without open arXiv sources and non-standard notations outside the pinned catalog could not be directly inspected.

- **GitHub & Zenodo (`K. Hashimoto, ramuza0113-sketch/qecc-codetables-2026 (main / v1.2.1)`, main `bb3d3e13307e`, 2026-11-28):** 215 `q = 8` parent certificates and 1043 claimed transitive cells extracted; zero direct or propagated overlap with our 12 records.
- **GitHub & Zenodo (`mizopl/clss-quantum-ame-mds (main / v1.0.0)`, main `5bf14dbcee07`, 2026-11-30):** 2 `q = 8` AME/MDS triples extracted (`[[15,0,8]]_8`, `[[17,0,9]]_8`); zero overlap.
- **arXiv (`arXiv:2405.15057v2`, 2024-09-06):** Ezerman, Grassl, Ling, Ozbudak, Ozkaya (Nearly Self-Orthogonal Quasi-Twisted Codes; Table of Quoct codes). Extracted 65 `q = 8` (`n <= 100`) triples (1 beating live `codetables.de`); zero direct or propagated overlap.
- **arXiv (`arXiv:2606.14253v1`, 2026-06-12):** Quantum codes and optimal pure quantum (r,delta)-LRCs via the MP construction. Extracted 120 `q = 8` (`n <= 100`) triples (0 beating live `codetables.de`); zero direct or propagated overlap.
- **arXiv (`arXiv:2512.16482v1`, 2025-12-18):** New Quantum Stabilizer Codes from generalized Monomial-Cartesian Codes. Extracted 13 `q = 8` (`n <= 100`) triples (4 beating live `codetables.de`); zero direct or propagated overlap.
- **arXiv (`arXiv:2503.13069v1`, 2025-03-17):** New quantum codes from homothetic-BCH codes. Extracted 5 `q = 8` (`n <= 100`) triples (0 beating live `codetables.de`); zero direct or propagated overlap.
- **arXiv (`arXiv:2410.17280v1`, 2024-10-10):** Two Classes of Quantum MDS Codes with Large Minimal Distance (even-q theorem evaluated at q=8: n=64-9s, d<=8-s). Extracted 28 `q = 8` (`n <= 100`) triples (0 beating live `codetables.de`); zero direct or propagated overlap.
- **Checked zero-hit source (`arXiv:2412.13613v3`, 2026-11-20):** Bag, Dinh, Panario (New Nonbinary Quantum Codes from Quasi-Twisted Codes with Scalar and Matrix Twists); covers q in {3,5,7} only, 0 q=8 codes.
- **Checked zero-hit source (`arXiv:2512.17128v1`, 2025-12-18):** Hermitian Hulls of Rational Algebraic Geometry Codes and Applications in Quantum Codes; covers q in {4,5,7} only, 0 q=8 codes.
- **Checked zero-hit source (`arXiv:2611.41321v1, 2609.09943v1, 2506.00994v2, 2604.11350v2, 2501.17010v1, 2401.08195v2, 2408.15558v1, 2611.13963v2, 2610.36700v1, 2606.22069v1, 2311.18432v2, 2611.31953v1, 2609.31300v1, 2607.12242v3, 2507.17319v2, 2605.23447v1, 2407.16814v1, 2312.06504v2, 2311.07265v5`, 2024-05 to 2026-11):** Full LaTeX source extraction verified 0 q=8 stabilizer code triples beating live codetables.de for n <= 100.
- **Checked zero-hit source (`Brsanch/certbounds (main 657e6e50fd64)`, 2026-12-04):** Machine-checked bounds repository seeded with q=2,3,4 only; 0 q=8 cells.
- **Checked zero-hit source (`Zenodo API (2024-05-01..2026-12-04) & QArena (qarena.ai/b/codetable)`, 2026-12-04):** No additional q=8 stabilizer records beyond Hashimoto and mizopl above.

## 6. Negative Controls & Engine Provenance

- `scripts/codetables_q8_macwilliams.c` SHA-256: `dabf16f3a67310434c7a3aa33eb7624c307b0972b8b231bbc8f6ff2979e77699`
- `scripts/codetables_q8_direct.c` SHA-256: `9fe0fb84ba93b2b126bbb8b5903bb30085d3aa05f92cfcb81a3d6e305539ef92`
- Non-Hermitian single-entry tamper rejected by Python + Engine 1 (rc=2) + Engine 2 (rc=2): `True`
- Dropped-row control (`baseline_10_2_5` -> `[[10,4,1]]_8`) dual-engine agreement (`total = 262,144`, `B_d - A_d = 63`): `True`
