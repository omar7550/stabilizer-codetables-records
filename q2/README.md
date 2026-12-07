# Binary (`q = 2`) `codetables.de` Exact Stabilizer Code Records (Phase 7)

Self-contained, offline-verifiable package certifying **7 mutually independent pure binary (`q = 2`) quantum stabilizer codes `[[n, k, d]]_2`** strictly improving the pinned `codetables.de` lower bounds (`q = 4`, `1 <= n <= 65`, observed `Last change: 23.05.2024`, table HTML SHA-256 `94311ad3437f4176a0c739e96cd26fe07f42610e547c174a62d14e7e46c89a08`), plus verbatim offline reproductions of two baselines (`[[25, 5, 7]]_2` and `[[22, 9, 5]]_2`).

## Certified Records

| Code `[[n, k, d]]_2` | Rank `r` | `codetables.de` `LB-UB` | Purity (`min_stab_wt`) | `B_d - A_d` | Symmetry |
|---|---:|---|---|---:|---|
| `[[41, 17, 7]]_2` | 24 | `6-8` | Pure (`16`) | `3,240` | Cyclic `C_41` |
| `[[57, 31, 7]]_2` | 26 | `6-8` | Pure (`26`) | `8,508` | Equivariant `C_19` |
| `[[60, 34, 7]]_2` | 26 | `6-8` | Pure (`28`) | `12,465` | Equivariant `C_15` |
| `[[49, 29, 6]]_2` | 20 | `5-7` | Pure (`24`) | `9,807` | Equivariant `C_49` |
| `[[50, 30, 6]]_2` | 20 | `5-7` | Pure (`22`) | `15,456` | Equivariant `C_25` |
| `[[52, 32, 6]]_2` | 20 | `5-7` | Pure (`18`) | `19,380` | Equivariant `C_13` |
| `[[61, 39, 6]]_2` | 22 | `5-7` | Pure (`28`) | `10,185` | Cyclic `C_61` |

Every record has **0 direct overlaps** and **0 propagation-envelope overlaps** against the pinned post-May-2024 open-access exclusion catalog (`data/codetables_q2_phase7/prior_art_pin.json`, cutoff `2026-12-04`, 21 sources, 192 direct beating seeds, 194 standard / 257 conservative excluded cells; paywalled closed-access journals without open mirrors are disclosed as out of scope).

## Dual-Engine Exact Verification

Both engines compile with `-std=c11 -O3 -Wall -Wextra -Werror -pedantic-errors -DNDEBUG -fsanitize=undefined -fno-sanitize-recover=all -pthread` and use zero floating-point arithmetic:

1. **Engine 1 (`scripts/codetables_q2_phase7_macwilliams.c`):** Exhaustive Gray-code enumeration of all `2^r` stabilizers followed by exact arbitrary-precision integer binary quantum MacWilliams transform (`Q = 4`).
2. **Engine 2 (`scripts/codetables_q2_phase7_mitm.c`):** Independent direct enumeration (`w = 1..3`) and exact disjoint middle-pivot centralizer Meet-in-the-Middle (`4 <= w <= d - 1`), outputting explicit verified weight-`d` logical witnesses `v in C \ S`.

## One-Command Offline Verification

Requires Python 3.12+, `pytest`, and `gcc` with pthreads/UBSan:

```bash
./verify.sh
```

See [docs/codetables_q2_phase7_note.pdf](docs/codetables_q2_phase7_note.pdf) for the complete mathematical report, explicit stabilizer generators, witnesses, and provenance digests.
