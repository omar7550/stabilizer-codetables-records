# Binary (`q = 2`) `codetables.de` Exact Stabilizer Code Records (Phases 7–10)

Self-contained, offline-verifiable package certifying **26 mutually independent pure binary (`q = 2`) quantum stabilizer codes `[[n, k, d]]_2`** across **Phases 7–10 (`n <= 218`, including exact-optimal `[[60, 40, 6]]_2`)** strictly improving pinned `codetables.de` lower bounds (`q = 4`, observed `Last change: 23.05.2024`), plus verbatim offline reproductions of baselines (`[[25, 5, 7]]_2` and `[[22, 9, 5]]_2`):

- **Phase 10 (`56 <= n <= 127`, `7` pure `d = 6` `GF(4)`-linear records, `1` exact-optimal):** `[[56, 36, 6]]_2` (`s = 20`, `C_{13}`), **`[[60, 40, 6]]_2`** (`s = 20`, `C_{15}`, **exact optimal `[5, 6] -> 6`**), `[[78, 56, 6]]_2` (`s = 22`, `C_{15}`), `[[80, 58, 6]]_2` (`s = 22`, `C_{15}`), `[[121, 95, 6]]_2` (`s = 26`, `C_{15}`), `[[123, 97, 6]]_2` (`s = 26`, `C_{15}`), and `[[127, 101, 6]]_2` (`s = 26`, `C_{31}`).

- **Phase 9 (`135 <= n <= 218`, `5` pure `GF(4)`-linear records):** `[[135, 115, 5]]_2` (`s = 20`, `C_15`), `[[207, 185, 5]]_2` (`s = 22`, `C_23`), `[[210, 188, 5]]_2` (`s = 22`, `C_35`), `[[217, 195, 5]]_2` (`s = 22`, `C_31`), and `[[218, 196, 5]]_2` (`s = 22`, `C_31` + 1 fixed column).
- **Phase 8 (`62 <= n <= 119`, `r <= 30`, `7` records):** `[[62, 35, 7]]_2` (odd-rank additive `r = 27`), `[[75, 47, 7]]_2` (`r = 28`), `[[78, 49, 7]]_2` (odd-rank additive `r = 29`), `[[90, 60, 7]]_2` (`r = 30`, constacyclic `lambda = 2`), `[[91, 61, 7]]_2` (`r = 30`), `[[92, 62, 7]]_2` (`r = 30`), and `[[119, 93, 6]]_2` (`r = 26`).
- **Phase 7 (`n <= 65`, `7` records):** `[[41, 17, 7]]_2`, `[[57, 31, 7]]_2`, `[[60, 34, 7]]_2`, `[[49, 29, 6]]_2`, `[[50, 30, 6]]_2`, `[[52, 32, 6]]_2`, `[[61, 39, 6]]_2`.

## Certified Records

### Phase 10 (`56 <= n <= 127`, `d = 6`, `s <= 26`)

| Code `[[n, k, d]]_2` | Rank `s` (`r`) | `codetables.de` `LB-UB` | Status | Purity (`min_stab_wt`) | `B_d - A_d` | Symmetry |
|---|---:|---|---|---|---:|---|
| `[[56, 36, 6]]_2` | 20 (10) | `5-7` | Record (`+1`) | Pure (`16`) | `46,137` | `GF(4)`-linear `C_{13}` (`4x13 + 4 fixed`) |
| `[[60, 40, 6]]_2` | 20 (10) | `5-6` | **Exact Optimal** | Pure (`24`) | `56,610` | `GF(4)`-linear `C_{15}` (`4x15`) |
| `[[78, 56, 6]]_2` | 22 (11) | `5-7` | Record (`+1`) | Pure (`18`) | `84,495` | `GF(4)`-linear `C_{15}` (`5x15 + 3 fixed`) |
| `[[80, 58, 6]]_2` | 22 (11) | `5-7` | Record (`+1`) | Pure (`20`) | `191,820` | `GF(4)`-linear `C_{15}` (`5x15 + 5 fixed`) |
| `[[121, 95, 6]]_2` | 26 (13) | `5-8` | Record (`+1`) | Pure (`66`) | `42,465` | `GF(4)`-linear `C_{15}` (`8x15 + 1 fixed`) |
| `[[123, 97, 6]]_2` | 26 (13) | `5-8` | Record (`+1`) | Pure (`62`) | `48,270` | `GF(4)`-linear `C_{15}` (`8x15 + 3 fixed`) |
| `[[127, 101, 6]]_2` | 26 (13) | `5-8` | Record (`+1`) | Pure (`34`) | `84,816` | `GF(4)`-linear `C_{31}` (`4x31 + 3 fixed`) |

Every Phase 10 record has **0 direct, 0 standard-propagation (`2,639` excluded cells), and 0 conservative seeds-shortening (`3,182` excluded cells) overlaps** against all 41 pinned sources in `data/codetables_q2_phase10/prior_art_pin.json` (cutoff `2026-12-08`, including on-disk SHA-256-verified Phases 7–9 certificates and archived Quantavane sitemap).

### Phase 9 (`135 <= n <= 218`, `s <= 22`)

| Code `[[n, k, d]]_2` | Rank `s` (`r`) | `codetables.de` `LB-UB` | Purity (`min_stab_wt`) | `B_d - A_d` | Symmetry |
|---|---:|---|---|---:|---|
| `[[135, 115, 5]]_2` | 20 (10) | `4-6` | Pure (`82`) | `81,801` | `GF(4)`-linear `C_{15}` (`9x15`) |
| `[[207, 185, 5]]_2` | 22 (11) | `4-6` | Pure (`126`) | `179,883` | `GF(4)`-linear `C_{23}` (`9x23`) |
| `[[210, 188, 5]]_2` | 22 (11) | `4-6` | Pure (`132`) | `191,625` | `GF(4)`-linear `C_{35}` (`6x35`) |
| `[[217, 195, 5]]_2` | 22 (11) | `4-6` | Pure (`136`) | `224,037` | `GF(4)`-linear `C_{31}` (`7x31`) |
| `[[218, 196, 5]]_2` | 22 (11) | `4-6` | Pure (`138`) | `224,316` | `GF(4)`-linear `C_{31}` (`7x31 + 1 fixed`) |

Every Phase 9 record has **0 direct, 0 standard-propagation (`2,626` excluded cells), and 0 ultra-conservative-propagation (`13,259` excluded cells) overlaps** against all 40 pinned sources in `data/codetables_q2_phase9/prior_art_pin.json` (cutoff `2026-12-08`, including on-disk Phase 7 & Phase 8 certificates and archived Quantavane sitemap).

### Phase 8 (`62 <= n <= 119`, `r <= 30`)

| Code `[[n, k, d]]_2` | Rank `r` | Type | `codetables.de` `LB-UB` | Purity (`min_stab_wt`) | `B_d - A_d` | Symmetry |
|---|---:|---|---|---|---:|---|
| `[[62, 35, 7]]_2` | 27 | Odd-rank Additive | `6-9` | Pure (`29`) | `8,246` | Strictly additive `C_{31}` (`2x31`) |
| `[[75, 47, 7]]_2` | 28 | `GF(4)`-linear | `6-9` | Pure (`36`) | `16,785` | `GF(4)`-linear `C_{15}` (`5x15`) |
| `[[78, 49, 7]]_2` | 29 | Odd-rank Additive | `6-10` | Pure (`37`) | `10,725` | Strictly additive `C_{39}` (`2x39`) |
| `[[90, 60, 7]]_2` | 30 | `GF(4)`-linear | `6-10` | Pure (`46`) | `15,435` | `GF(4)`-constacyclic (`6x15`, `lambda = 2`) |
| `[[91, 61, 7]]_2` | 30 | `GF(4)`-linear | `6-10` | Pure (`46`) | `16,575` | `GF(4)`-linear `C_{15}` (`6x15 + 1 fixed`) |
| `[[92, 62, 7]]_2` | 30 | `GF(4)`-linear | `6-10` | Pure (`40`) | `17,823` | `GF(4)`-linear `C_{13}` (`7x13 + 1 fixed`) |
| `[[119, 93, 6]]_2` | 26 | `GF(4)`-linear | `5-8` | Pure (`68`) | `37,791` | `GF(4)`-linear `C_{17}` (`7x17`) |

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

## Dual-Engine Exact Verification

All engines compile with `-std=c11 -O3 -Wall -Wextra -Werror -pedantic-errors -DNDEBUG -fsanitize=undefined -fno-sanitize-recover=all -pthread` and use zero floating-point arithmetic:

1. **Engine 1 (`scripts/codetables_q2_phase{7,8,9,10}_macwilliams.c` + exact Python integer quantum MacWilliams over `Q = 4`):** Exhaustive Gray-code enumeration of all stabilizers followed by exact arbitrary-precision Python quantum MacWilliams transform across degrees `0..n`.
2. **Engine 2 (`scripts/codetables_q2_phase7_mitm.c`, `scripts/codetables_q2_phase{8,9}_direct.c`, `scripts/codetables_q2_phase10_syndrome.c`):** Independent direct centralizer enumeration / Meet-in-the-Middle with zero MacWilliams, outputting explicit verified canonical weight-`d` logical witnesses `v in C \ S`.

## One-Command Offline Verification

Requires Python 3.12+, `pytest`, and `gcc` with pthreads/UBSan:

```bash
./verify.sh
```

## Reports (PDF)

- Phase 10 full report: [docs/codetables_q2_phase10_note.pdf](docs/codetables_q2_phase10_note.pdf)
- Phase 9 full report: [docs/codetables_q2_phase9_note.pdf](docs/codetables_q2_phase9_note.pdf)
- Phase 8 full report: [docs/codetables_q2_phase8_note.pdf](docs/codetables_q2_phase8_note.pdf)
- Phase 7 full report: [docs/codetables_q2_phase7_note.pdf](docs/codetables_q2_phase7_note.pdf)
