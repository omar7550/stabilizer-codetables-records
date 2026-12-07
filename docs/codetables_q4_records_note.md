# Ququart Quantum Stabilizer Code Records (`[[n, k, d]]_4`) vs. `codetables.de`

## 1. Executive Summary

Against our pinned snapshot fetched from `codetables.de` (`q = 16`, `1 <= n <= 50`, observed `table_last_change = 23.05.2024`, table HTML SHA-256 `1c3a5791acd7bd0c...`), this package certifies offline **9** explicit ququart stabilizer codes (7 pure `GF(16)`-Hermitian and 2 impure `GF(4)`-additive) that strictly improve the pinned `codetables.de` lower bounds — including **1** exact-optimal closure (`d = d_upper`) — plus **1** offline reproduction of the pinned `codetables.de` baseline matrix.
Every record was screened against a machine-readable post-May-2024 prior-art pin (`data/codetables_q4/prior_art_pin.json`, 14 pinned open sources, 32 propagation-excluded cells above the pinned `codetables.de` bounds for `1 <= n <= 50`), with **zero direct and zero propagation-implied overlap** with Hashimoto `v1.2.1`, Ainders Math Lab (`qecc-f16-hermitian-codes`), CertBounds, or the checked 2024-2026 arXiv/Zenodo sources.

## 2. Mathematical Convention (`GF(16)` Hermitian & `GF(2)`-Symplectic Equivalence)

- Field representation: `GF(16) = GF(2)[a] / (a^4 + a + 1)` with integer encoding `u = u_0 + 2 u_1 + 4 u_2 + 8 u_3` (`0 <= u <= 15`), subfield `GF(4) = {0, 1, w = a^5 = 6, w^2 = a^10 = 7}`, Hermitian conjugation `u -> u^4`, and absolute trace `Tr_{16/2}(u) = u + u^2 + u^4 + u^8 = (u >> 3) & 1`.
- Symplectic equivalence: `omega_2(u, v) = Tr_{16/2}(u v^4)` is a nondegenerate alternating `GF(2)`-bilinear form on `GF(16)`. With explicit symplectic basis `(e_0, e_1, f_0, f_1) = (1, 3, 8, 5)`, the bijection `phi: GF(16) -> GF(2)^4` (`u |-> (x_0, x_1, z_0, z_1)`) satisfies `omega_2(u, v) = x_0 z_0' + x_1 z_1' + z_0 x_0' + z_1 x_1' (mod 2)` identically on all `256` pairs and preserves ququart Hamming weight (`u != 0 <=> (x_0, x_1, z_0, z_1) != 0`).
- Any `GF(16)`-linear Hermitian self-orthogonal `[n, r]_16` code yields a `[[n, n - 2r, d]]_4` stabilizer code with `s_4 = 2r` (`s_2 = 4r` independent commuting `GF(2)`-symplectic generators), while any `GF(4)`-additive or `GF(2)`-additive isotropic stabilizer matrix `H in GF(2)^{2(n-k) x 4n}` yields a `[[n, k, d]]_4` code satisfying the exact quantum MacWilliams identity over `Q = 16`: `B_j = |S|^{-1} sum_{w=0}^n A_w K_j(w; n, 16)`.

## 3. Dual-Engine Exact Certification Protocol

Every baseline and record is independently verified by two mathematically distinct exact engines:

1. **Engine 1 (`scripts/codetables_q4_macwilliams.c` + exact arbitrary-precision Python Krawtchouk over `Q = 16`):** Compiled with `-std=c11 -O3 -Wall -Wextra -Werror -DNDEBUG -fsanitize=undefined -fno-sanitize-recover=all -pthread`, strict digit-only CLI and stdin token parsing with EOF enforcement, fail-closed `pthread_create`/`pthread_join`, and exact worker item accounting. Supports `f16` (15-scalar orbit, `16^r`), `f4` (3-scalar orbit, `4^{s_4}`), and `f2` (`2^{s_2}`) bit-sliced XOR enumeration, then computes exact integer `B_0..B_n` over `Q = 16` to prove `B_w = A_w` for `1 <= w < d` and `B_d > A_d`.
2. **Engine 2 (`scripts/codetables_q4_mitm.c` + Python `GF(2)` symplectic RREF/witness checker):** Compiled single-threaded with `-std=c11 -O3 -Wall -Wextra -Werror -DNDEBUG -fsanitize=undefined -fno-sanitize-recover=all` (without `-pthread`), exact 128-bit counters, overflow-checked table allocations, strict token/EOF parsing, and bit-pack-safe `MAX_W = 10` (`<= 6` coords in 60 bits). Independently verifies full `GF(2)` rank `s_2 = 2(n - k)` and symplectic isotropy `H J H^T = 0 (mod 2)`, runs Exact Midpoint-Pivot Syndrome Meet-in-the-Middle directly on `H J` (zero MacWilliams), proves `0` nontrivial logicals of weight `< d`, confirms `stab_counts[1..d-1] == A[1..d-1]`, and emits an explicit verified weight-`d` logical witness `L in S^{perp_s} \ S`.

## 4. Certified Uncollided Records Table

| Code `[[n,k,d]]_4` | `codetables.de` Before | Gain | Optimal | Structure | Mode / Pure | `B_d - A_d` |
|---|---:|---:|---|---|---|---:|
| `[[16, 2, 7]]_4` | `[6, 8]` | +1 | No | 1-bordered 5x3 Vandermonde-CRT GF(16)-Hermitian | `f16` / Pure | `8,520` |
| `[[17, 2, 7]]_4` | `[6, 8]` | +1 | No | GF(4)-additive lengthening of [[16,2,7]]_4 (odd s_4=15) | `f4` / Impure | `8,520` |
| `[[20, 8, 6]]_4` | `[5, 7]` | +1 | No | Unbordered 4x5 Vandermonde-CRT GF(16)-Hermitian | `f16` / Pure | `28,500` |
| `[[21, 3, 8]]_4` | `[7, 9]` | +1 | No | 1-bordered 4x5 Vandermonde-CRT GF(16)-Hermitian | `f16` / Pure | `8,850` |
| `[[21, 5, 7]]_4` | `[6, 9]` | +1 | No | 1-bordered 4x5 Vandermonde-CRT GF(16)-Hermitian | `f16` / Pure | `4,350` |
| `[[21, 8, 6]]_4` | `[5, 7]` | +1 | No | GF(4)-additive lengthening of [[20,8,6]]_4 (odd s_4=13) | `f4` / Impure | `28,500` |
| `[[22, 4, 8]]_4` | `[7, 10]` | +1 | No | 2-bordered 4x5 Vandermonde-CRT GF(16)-Hermitian | `f16` / Pure | `11,850` |
| `[[22, 6, 7]]_4` | `[6, 9]` | +1 | No | 2-bordered 4x5 Vandermonde-CRT GF(16)-Hermitian | `f16` / Pure | `6,300` |
| `[[31, 21, 5]]_4` | `[4, 5]` | +1 | Yes | 1-bordered 2x15 Vandermonde-CRT GF(16)-Hermitian | `f16` / Pure | `125,325` |

Note on internal relationships and labels: `{[[16,2,7]]_4, [[20,8,6]]_4, [[21,3,8]]_4, [[22,4,8]]_4, [[22,6,7]]_4, [[31,21,5]]_4}` are six mutually independent pure `GF(16)`-Hermitian constructions under lengthening, subcode, and pure-shortening rules; `[[21,5,7]]_4` is an independently constructed pure `GF(16)`-Hermitian code (note `[[22,4,8]]_4` also pure-shortens to `(21,5,7)`); and `[[17,2,7]]_4` (`s_4 = 15`) and `[[21,8,6]]_4` (`s_4 = 13`) are explicit impure (`A_1 = 3`) `GF(4)`-additive lengthenings certifying odd-`s_4` open cells. The Vandermonde-CRT structure labels identify the family of the committed explicit generator matrices in `data/codetables_q4/records.json`; offline certification verifies those committed matrices directly rather than regenerating them from search parameters.

## 5. Pinned `codetables.de` Baseline Reproduction

| Baseline `[[n,k,d]]_4` | Source | Pure | `B_d - A_d` | Engine 1 & Engine 2 Agreement |
|---|---|---|---:|---|
| `[[10, 2, 4]]_4` | Live codetables.de stored GF(4)-additive matrix (q=16, n=10, k=2) | Pure | `156` | `d = 4` exact match (`0` logicals `< 4`) |

Baseline cell pin: `https://www.codetables.de/QECC/QECC.php?q=16&n=10&k=2` (footer `Last change: 10.06.2024`, matrix `last modified: 2010-05-06`, SHA-256 `f4f7f2a23bdb0613...`).

## 6. Post-May-2024 Prior-Art Audit & Propagation Exclusions

All candidate triples were checked offline against the pinned `codetables.de` snapshot (`table_last_change = 23.05.2024`) and the transitive closure under lengthening (`[[n+1,k,d]]_4`), subcode (`[[n,k-1,d]]_4`), and conservative pure shortening (`[[n-1,k+1,d-1]]_4`) applied to all `14` pinned open post-2024 sources (`32` excluded cells above the pinned `codetables.de` bounds in `1 <= n <= 50`):

- **GitHub + Zenodo (2026-11-28):** ramuza0113-sketch/qecc-codetables-2026 (v1.2.1), Zenodo 10.5281/zenodo.24617669 & 10.5281/zenodo.24624905, commit `bb3d3e13307e` — `52` `q = 4` triple(s) extracted.
- **GitHub + Zenodo (2026-12-02):** joangorting/qecc-f16-hermitian-codes, Zenodo 10.5281/zenodo.24760677, commit `5f0f95226db7` — `2` `q = 4` triple(s) extracted.
- **GitHub + Zenodo (2026-12-04):** Brsanch/certbounds (Zenodo 10.5281/zenodo.24740076 / 24740085) & Zenodo 10.5281/zenodo.24613225, commit `657e6e50fd64` — `6` `q = 4` triple(s) extracted.
- **arXiv (2024-09-06):** arXiv:2405.15057v2 (Ezerman, Grassl, Ling, Ozbudak, Ozkaya (IEEE TIT 71(1):499-517, Jan 2025)) — `91` `q = 4` triple(s) extracted.
- **arXiv (2026-11-20):** arXiv:2412.13613v3 (New Nonbinary Quantum Codes from Quasi-Twisted Codes with Scalar and Matrix Twists) — `0` `q = 4` triple(s) extracted.
- **arXiv (2026-07-11):** arXiv:2412.13616v3 (Quantum Codes from Group Codes) — `0` `q = 4` triple(s) extracted.
- **arXiv (2024-08-28):** arXiv:2408.15558v1 (New quantum codes from constacyclic codes over finite chain rings) — `1` `q = 4` triple(s) extracted.
- **arXiv (2025-08-12):** arXiv:2507.17319v2 (Construction of Self-Orthogonal Quasi-Cyclic Codes and Their Application to QECCs) — `0` `q = 4` triple(s) extracted.
- **arXiv (2026-09-06):** arXiv:2512.07354v3 (Dualities of dihedral and generalised quaternion codes and applications to quantum codes) — `0` `q = 4` triple(s) extracted.
- **arXiv (2025-12-18):** arXiv:2512.17128v1 (Hermitian Hulls of Rational Algebraic Geometry Codes and Applications in Quantum Codes) — `3` `q = 4` triple(s) extracted.
- **arXiv (2026-06-12):** arXiv:2606.14253v1 (Quantum codes and optimal pure quantum (r,delta)-LRCs via the MP construction) — `11` `q = 4` triple(s) extracted.
- **arXiv (2026-06-20):** arXiv:2606.22069v1 (Hulls and sums of separable constacyclic codes and new quantum codes) — `0` `q = 4` triple(s) extracted.
- **arXiv (2026-10-14):** arXiv:2607.12242v3 (Hermitian Hulls of Cyclic Codes and Exact Dual Distances of Extended Linear Codes) — `2` `q = 4` triple(s) extracted.
- **arXiv (2026-10-27):** arXiv:2610.36700v1 (Ancestor Lifting of Quasi-Cyclic Additive Codes and Certified Quantum Codes) — `0` `q = 4` triple(s) extracted.

**Uninspected paywalled literature disclosure:** This prior-art pin covers live codetables.de (q=16, 1<=n<=50), arXiv 2024-2026 preprints (extracted from .tex sources), Zenodo 2024-05-01..2026-12-04, GitHub repositories (Hashimoto v1.2.1, Ainders Math Lab qecc-f16-hermitian-codes, CertBounds), and IEEE TIT 71(1):499-517 via arXiv:2405.15057v2. Paywalled journal articles without open arXiv/Zenodo versions (e.g., closed-access issues of Designs, Codes and Cryptography, IEEE TIT, Quantum Information Processing, or Journal of Applied Mathematics and Computing) were not inspected.

## 7. Negative Controls & Engine Provenance

- `codetables_q4_pin.json` table HTML SHA-256: `1c3a5791acd7bd0c0217d637550ef900652f6f90bbbfa62cc87e5fb0ae441622`
- `codetables_q4_pin.json` file SHA-256: `40489e3f044c0cf6f91036cc24c11f9a1e36ea9e2d7f3dfe80f0538cba2ed501`
- Baseline `[[10,2,4]]_4` HTML SHA-256: `f4f7f2a23bdb0613af60382654529d426a855392b1f18f59fca0d8a5e9fee536`
- `prior_art_pin.json` SHA-256: `cd7eac21dd6af54a49dbab5ae41b6aa52638ecb6552da4db9b7017c3bf0c0db1`
- `codetables_q4_macwilliams.c` SHA-256: `a757ec8ee48945fa2c354ef19d7aab0524eca6cbd31cd1143cc50a38bf19a17f`
- `codetables_q4_mitm.c` SHA-256: `57aa6d6a44e7f16dbbb34358f24e5c5381cdedc668314d12bc6b0d72e007490d`
- Non-commuting single-bit tamper rejected by Python + Engine 2: `True`
- Dropped-row control dual-engine agreement (`total = 32768`, `d = 1`): `True`

## 8. Reproduction

```bash
uv run python scripts/certify_codetables_q4.py --check --threads 3
uv run python scripts/render_codetables_q4_note.py --check
uv run pytest -v -W error tests/test_codetables_q4.py
```
