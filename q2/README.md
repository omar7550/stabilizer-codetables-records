# Binary (`q = 2`) `codetables.de` Exact Stabilizer Code Records (Phases 7–8)

Self-contained, offline-verifiable package certifying **14 mutually independent pure binary (`q = 2`) quantum stabilizer codes `[[n, k, d]]_2`** strictly improving pinned `codetables.de` lower bounds (`q = 4`, observed `Last change: 23.05.2024`), plus verbatim offline reproductions of baselines (`[[25, 5, 7]]_2` and `[[22, 9, 5]]_2`):

- **Phase 7 (`n <= 65`, `7` records):** `[[41, 17, 7]]_2`, `[[57, 31, 7]]_2`, `[[60, 34, 7]]_2`, `[[49, 29, 6]]_2`, `[[50, 30, 6]]_2`, `[[52, 32, 6]]_2`, `[[61, 39, 6]]_2`.
- **Phase 8 (`62 <= n <= 119`, `r <= 30`, `7` records):** `[[62, 35, 7]]_2` (odd-rank additive `r = 27`), `[[75, 47, 7]]_2` (`r = 28`), `[[78, 49, 7]]_2` (odd-rank additive `r = 29`), `[[90, 60, 7]]_2` (`r = 30`, constacyclic `lambda = 2`), `[[91, 61, 7]]_2` (`r = 30`), `[[92, 62, 7]]_2` (`r = 30`), and `[[119, 93, 6]]_2` (`r = 26`).

## Certified Records

### Phase 8 (`62 <= n <= 119`, `r <= 30`)

| Code `[[n, k, d]]_2` | Rank `r` | Type | `codetables.de` `LB-UB` | Purity (`min_stab_wt`) | `B_d - A_d` | Symmetry |
|---|---:|---|---|---|---:|---|
| `[[62, 35, 7]]_2` | 27 | Odd-rank Additive | `6-9` | Pure (`29`) | `8,246` | Strictly additive `C_{31}` (`2x31`) |
| `[[75, 47, 7]]_2` | 28 | `GF(4)`-linear | `6-9` | Pure (`36`) | `16,785` | `GF(4)`-linear `C_{15}` (`5x15`) |
| `[[78, 49, 7]]_2` | 29 | Odd-rank Additive | `6-10` | Pure (`37`) | `10,725` | Strictly additive `C_{39}` (`2x39`) |
| `[[90, 60, 7]]_2` | 30 | `GF(4)`-linear | `6-10` | Pure (`46`) | `15,435` | `GF(4)`-constacyclic (`6x15`, `lambda = 2`, order 45 / 15 mod `GF(4)*`) |
| `[[91, 61, 7]]_2` | 30 | `GF(4)`-linear | `6-10` | Pure (`46`) | `16,575` | `GF(4)`-linear `C_{15}` (`6x15 + 1 fixed`) |
| `[[92, 62, 7]]_2` | 30 | `GF(4)`-linear | `6-10` | Pure (`40`) | `17,823` | `GF(4)`-linear `C_{13}` (`7x13 + 1 fixed`) |
| `[[119, 93, 6]]_2` | 26 | `GF(4)`-linear | `5-8` | Pure (`68`) | `37,791` | `GF(4)`-linear `C_{17}` (`7x17`) |

Every Phase 8 record has **0 direct overlaps**, **0 standard-envelope overlaps**, and **0 conservative-envelope overlaps** against the pinned post-May-2024 open-access beating-seed set (`data/codetables_q2_phase8/prior_art_pin.json`, cutoff `2026-12-07`, 25 checked sources including Phase 7, 357 direct beating seeds, 628 standard / 800 conservative excluded cells over `1 <= n <= 128`).

### Phase 7 (`n <= 65`)

| Code `[[n, k, d]]_2` | Rank `r` | `codetables.de` `LB-UB` | Purity (`min_stab_wt`) | `B_d - A_d` | Symmetry |
|---|---:|---|---|---:|---|
| `[[41, 17, 7]]_2` | 24 | `6-8` | Pure (`16`) | `3,240` | Cyclic `C_41` |
| `[[57, 31, 7]]_2` | 26 | `6-8` | Pure (`26`) | `8,508` | Equivariant `C_19` |
| `[[60, 34, 7]]_2` | 26 | `6-8` | Pure (`28`) | `12,465` | Equivariant `C_15` |
| `[[49, 29, 6]]_2` | 20 | `5-7` | Pure (`24`) | `9,807` | Equivariant `C_49` |
| `[[50, 30, 6]]_2` | 20 | `5-7` | Pure (`22`) | `15,456` | Equivariant `C_25` |
| `[[52, 32, 6]]_2` | 20 | `5-7` | Pure (`18`) | `19,380` | Equivariant `C_13` |
| `[[61, 39, 6]]_2` | 22 | `5-7` | Pure (`28`) | `10,185` | Cyclic `C_61` |

Every Phase 7 record has **0 direct overlaps** and **0 propagation-envelope overlaps** against `data/codetables_q2_phase7/prior_art_pin.json` (cutoff `2026-12-04`, 21 sources, 192 direct beating seeds, 194 standard / 257 conservative excluded cells).

## Dual-Engine Exact Verification

All engines compile with `-std=c11 -O3 -Wall -Wextra -Werror -pedantic-errors -DNDEBUG -fsanitize=undefined -fno-sanitize-recover=all -pthread` and use zero floating-point arithmetic:

1. **Engine 1 (`scripts/codetables_q2_phase{7,8}_macwilliams.c`):** Exhaustive Gray-code enumeration of all `2^r` stabilizers followed by exact arbitrary-precision integer binary quantum MacWilliams transform (`Q = 4`).
2. **Engine 2 (`scripts/codetables_q2_phase7_mitm.c`, `scripts/codetables_q2_phase8_direct.c`):** Independent direct enumeration (`w = 1..3`) and exact disjoint middle-pivot centralizer Meet-in-the-Middle (`4 <= w <= d - 1`), outputting explicit verified weight-`d` logical witnesses `v in C \ S`.

## One-Command Offline Verification

Requires Python 3.12+, `pytest`, and `gcc` with pthreads/UBSan:

```bash
./verify.sh
```

## Reports (PDF)

- Phase 8 full report: [docs/codetables_q2_phase8_note.pdf](docs/codetables_q2_phase8_note.pdf)
- Phase 7 full report: [docs/codetables_q2_phase7_note.pdf](docs/codetables_q2_phase7_note.pdf)
