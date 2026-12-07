# Certified Septenary (`q = 7`) Stabilizer Code Records vs. Live `codetables.de`

## 1. Executive Summary

We report **8 machine-certified septenary (`q = 7`, `GF(49)`-Hermitian / `GF(7)`-symplectic) quantum stabilizer code records** (7 pure `GF(49)`-Hermitian and 1 impure odd-`s` `GF(7)`-additive, including **7 exact-optimal cell closure(s)** attaining the pinned `d = d_upper`) that strictly improve the lower bounds in our pinned snapshot of M. Grassl's `codetables.de` `q = 49` table (observed `table_last_change = 23.05.2024`, `1 <= n <= 50`) and have **zero direct or propagation-implied overlap** against `20` pinned open-access post-May-2024 literature and repository sources (catalog audited through `2026-12-04`).

## 2. Field, Symplectic Convention, and Dual-Engine Certification

We fix `GF(49) = GF(7)[i]/(i^2 + 1)` (since `-1` is a non-square modulo `7`), encoding `u = a + b*i` as `a + 7*b in {0..48}` with Hermitian conjugation `conj(a + b*i) = (a + b*i)^7 = a - b*i`. Under the Pauli map `a + b*i -> (x, z) = (a, b) in GF(7)^2`, the symplectic form satisfies `sum_j (u_x v_z - u_z v_x) = -Im(sum_j u_j conj(v_j)) (mod 7)` identically across all `49 * 49 = 2,401` pairs.

Every baseline and record matrix is certified independently by two strict UBSan C11 engines (`-std=c11 -O3 -Wall -Wextra -Werror -DNDEBUG -fsanitize=undefined -fno-sanitize-recover=all`):

1. **Engine 1 (`scripts/codetables_q7_macwilliams.c` + exact integer Krawtchouk over `Q = 49`):** bit-sliced one's-complement mod-7 exact stabilizer weight enumerator supporting both `f49` (48-scalar projective orbit, total `49^r`) and `f7` (6-scalar projective orbit, total `7^s`) modes, followed by exact arbitrary-precision Python integer quantum MacWilliams transform proving `B_w = A_w` for `1 <= w < d` and `B_d - A_d > 0`.
2. **Engine 2 (`scripts/codetables_q7_mitm.c` + Python `GF(7)` symplectic RREF/witness verifier):** independent exact Midpoint-Pivot Syndrome Meet-in-the-Middle directly on `H J (mod 7)` (zero MacWilliams), verifying exact `GF(7)` rank `s = n - k`, symplectic isotropy `H J H^T = 0 (mod 7)`, zero nontrivial logicals of symplectic weight `< d`, `stab_counts[1..d-1] == A[1..d-1]`, and outputting an explicit verified weight-`d` nontrivial logical witness `L in S^{perp_s} \ S`.

## 3. Certified Septenary (`q = 7`) Records

| Record `[[n,k,d]]_7` | `s = n-k` | `codetables.de` Before | Gain | Optimal | Pure | `A[1..d-1]` | `B_d - A_d` | Construction |
|---|---:|---|---:|---|---|---|---:|---|
| `[[13, 3, 6]]_7` | `10` | `[5, 6]` | `+1` | Yes (`d = d_upper`) | Pure | `[0, 0, 0, 0, 0]` | `82,368` | 1-bordered 3x4 cyclic Vandermonde-CRT (GF(49)-Hermitian) |
| `[[15, 5, 6]]_7` | `10` | `[5, 6]` | `+1` | Yes (`d = d_upper`) | Pure | `[0, 0, 0, 0, 0]` | `240,240` | 3x5 quadratic-conjugate GF(2401)-CRT quasi-cyclic (GF(49)-Hermitian) |
| `[[17, 7, 6]]_7` | `10` | `[5, 6]` | `+1` | Yes (`d = d_upper`) | Pure | `[0, 0, 0, 0, 0]` | `594,048` | Maximal elliptic curve y^2=x^3+x, L(5O) on H_odd (GF(49)-Hermitian) |
| `[[26, 14, 7]]_7` | `12` | `[6, 7]` | `+1` | Yes (`d = d_upper`) | Pure | `[0, 0, 0, 0, 0, 0]` | `31,574,400` | Maximal elliptic curve y^2=x^3+x, L(5O+Q) on H_even (GF(49)-Hermitian) |
| `[[27, 15, 7]]_7` | `12` | `[6, 7]` | `+1` | Yes (`d = d_upper`) | Pure | `[0, 0, 0, 0, 0, 0]` | `42,625,440` | Maximal elliptic curve y^2=x^3+x, L(5O+Q) on H_even (GF(49)-Hermitian) |
| `[[29, 17, 7]]_7` | `12` | `[6, 7]` | `+1` | Yes (`d = d_upper`) | Pure | `[0, 0, 0, 0, 0, 0]` | `74,917,440` | Maximal elliptic curve y^2=x^3+x, L(5O+Q) on H_even (GF(49)-Hermitian) |
| `[[27, 14, 7]]_7` | `13` | `[6, 7]` | `+1` | Yes (`d = d_upper`) | Impure | `[6, 0, 0, 0, 0, 0]` | `31,574,400` | Odd-s GF(7)-additive lengthening of [[26,14,7]]_7 (impure, A_1=6) |
| `[[23, 9, 7]]_7` | `14` | `[6, 8]` | `+1` | No | Pure | `[0, 0, 0, 0, 0, 0]` | `213,984` | 3-bordered 5x4 negacyclic Vandermonde-CRT (GF(49)-Hermitian) |

## 4. Live `codetables.de` Baseline Reproduction

| Baseline `[[n,k,d]]_7` | Source | Pure | `B_d - A_d` | Engine 1 & Engine 2 Agreement |
|---|---|---|---:|---|
| `[[10, 2, 5]]_7` | Live codetables.de stored [[10,2,5]]_7 baseline | Pure | `12,096` | `d = 5` exact match (`0` logicals `< 5`) |

Baseline cell pin: `https://www.codetables.de/QECC/QECC.php?q=49&n=10&k=2` (footer `Last change: 10.06.2024`, matrix `last modified: 2014-10-23`, SHA-256 `170c9c23e70255b3...`).

## 5. Post-May-2024 Prior-Art Audit & Propagation Exclusions

All candidate triples were checked against the pinned `codetables.de` snapshot (observed `table_last_change = 23.05.2024`) and the conservative exclusion envelope obtained by iterating lengthening (`[[n+1,k,d]]_7`), subcode (`[[n,k-1,d]]_7`), and conservative pure shortening (`[[n-1,k+1,d-1]]_7`, applied conservatively to all seed triples) over all `20` pinned open-access post-May-2024 sources (catalog audited through `2026-12-04`). Under these stated exclusion rules, `55` cells in `1 <= n <= 50` exceed the pinned `codetables.de` lower bound (zero overlap also holds if all `k = 0` cells are excluded from propagation):

- **GitHub + Zenodo (2026-11-28):** K. Hashimoto, ramuza0113-sketch/qecc-codetables-2026 (v1.2.1), Zenodo 10.5281/zenodo.24617669 & 10.5281/zenodo.24624905, commit `bb3d3e13307e` — `449` `q = 7` triple(s) extracted.
- **GitHub + Zenodo (2026-12-04):** Brsanch/certbounds (Zenodo 10.5281/zenodo.24810208 v4, checked cells/ q dirs: q=02, q=03, q=04; zero q=7 entries), commit `657e6e50fd64` — `0` `q = 7` triple(s) extracted.
- **arXiv (2024-09-06):** arXiv:2405.15057v2 / IEEE TIT 71(1):499-517 (Jan 2025), Ezerman, Grassl, Ling, Ozbudak, Ozkaya (Characterization of Nearly Self-Orthogonal Quasi-Twisted Codes and Related Quantum Codes) — `29` `q = 7` triple(s) extracted.
- **arXiv (2026-11-20):** arXiv:2412.13613v3, Bag, Dinh, Panario (New Nonbinary Quantum Codes from Quasi-Twisted Codes with Scalar and Matrix Twists) — `68` `q = 7` triple(s) extracted.
- **arXiv (2026-07-11):** arXiv:2412.13616v3 (Quantum Codes from Group Codes) — `0` `q = 7` triple(s) extracted.
- **arXiv (2024-08-28):** arXiv:2408.15558v1 (New quantum codes from constacyclic codes over finite chain rings) — `0` `q = 7` triple(s) extracted.
- **arXiv (2025-01-28):** arXiv:2501.17010v1 (New Quantum MDS Codes with Flexible Parameters from Hermitian Self-Orthogonal GRS Codes) — `4` `q = 7` triple(s) extracted.
- **arXiv (2025-03-17):** arXiv:2503.13069v1 (New quantum codes from homothetic-BCH codes) — `0` `q = 7` triple(s) extracted.
- **arXiv (2025-08-12):** arXiv:2507.17319v2 (Construction of Self-Orthogonal Quasi-Cyclic Codes and Their Application to QECCs) — `0` `q = 7` triple(s) extracted.
- **arXiv (2026-09-06):** arXiv:2512.07354v3 (Dualities of dihedral and generalised quaternion codes and applications to quantum codes) — `0` `q = 7` triple(s) extracted.
- **arXiv (2025-12-18):** arXiv:2512.16482v1 (New Quantum Stabilizer Codes from generalized Monomial-Cartesian Codes) — `42` `q = 7` triple(s) extracted.
- **arXiv (2025-12-18):** arXiv:2512.17128v1 (Hermitian Hulls of Rational Algebraic Geometry Codes and Applications in Quantum Codes; EAQECCs only, c>0) — `0` `q = 7` triple(s) extracted.
- **arXiv (2026-04-25):** arXiv:2604.11350v2 (Generalized Roth-Lempel Codes: NMDS Characterization, Hermitian Self-Orthogonality, and Quantum Constructions) — `0` `q = 7` triple(s) extracted.
- **arXiv (2026-06-12):** arXiv:2606.14253v1 (Quantum codes and optimal pure quantum (r,delta)-LRCs via the MP construction) — `104` `q = 7` triple(s) extracted.
- **arXiv (2026-06-20):** arXiv:2606.22069v1 (Hulls and sums of separable constacyclic codes and new quantum codes) — `16` `q = 7` triple(s) extracted.
- **arXiv (2026-10-14):** arXiv:2607.12242v3 (Hermitian Hulls of Cyclic Codes and Exact Dual Distances of Extended Linear Codes) — `0` `q = 7` triple(s) extracted.
- **arXiv (2026-08-22):** arXiv:2608.21852v1 (Quantum Locally Repairable Codes from Negacyclic and Repeated-Root Cyclic Codes over Small Fields) — `19` `q = 7` triple(s) extracted.
- **arXiv (2026-09-18):** arXiv:2609.22503v1 (Optimal Pure Quantum (r,delta)-LRCs from Euclidean and Hermitian Dual-Containing Cyclic Codes) — `2` `q = 7` triple(s) extracted.
- **arXiv (2026-09-25):** arXiv:2609.31300v1 (New distance bounds for one-generator quasi-cyclic codes with applications to Hermitian LCD codes) — `0` `q = 7` triple(s) extracted.
- **arXiv (2026-10-27):** arXiv:2610.36700v1 (Ancestor Lifting of Quasi-Cyclic Additive Codes and Certified Quantum Codes) — `0` `q = 7` triple(s) extracted.

**Uninspected paywalled literature disclosure:** This machine-readable sweep covers live codetables.de (q=49, table_last_change 23.05.2024), all open GitHub/Zenodo QECC repositories discovered through 2026-12-04 (including ramuza0113-sketch/qecc-codetables-2026 v1.2.1 and Brsanch/certbounds v4), and 18 open post-May-2024 arXiv e-print .tex sources. Closed-access paywalled journal articles without open arXiv/Zenodo/GitHub mirrors (for example paywalled IEEE TIT, Designs, Codes and Cryptography, Finite Fields and Their Applications, Quantum Information Processing, or Applicable Algebra in Engineering, Communication and Computing articles) were not inspected.

## 6. Negative Controls & Engine Provenance

- `codetables_q7_pin.json` table HTML SHA-256: `018e1aca6fe367b0fdb934df245ff6ef354a2a5a1367b458c087a61513f54717`
- `prior_art_pin.json` SHA-256: `054249f0a853f77b5a17530cb8fa193e04d05fcb29d39fcca901702d17ae1255`
- `codetables_q7_macwilliams.c` SHA-256: `da897cf07ab1d54de682513c144bc2c208d8a6f056f2425d6d38f0bcb5cac0f6`
- `codetables_q7_mitm.c` SHA-256: `538933d2a55b661408464274c774d6630ce41b06e361b30a94f163d92c0639af`
- Non-commuting single-entry tamper rejected by Python + Engine 2: `True`
- Dropped-row control dual-engine agreement (`total = 823543`, `d = 1`): `True`

## 7. Reproduction

```bash
uv run python scripts/certify_codetables_q7.py --check --threads 3
uv run python scripts/render_codetables_q7_note.py --check
uv run pytest -v -W error tests/test_codetables_q7.py
```
