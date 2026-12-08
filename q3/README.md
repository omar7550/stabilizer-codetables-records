# Ternary (`q = 3`) Quantum Stabilizer Code Records (`[[n, k, d]]_3`) vs. `codetables.de`

Explicit generator matrices, deterministic exact dual-engine certificates, and standalone ISO C11/Python verification code for **31** ternary (`q = 3`, `GF(9)` / `GF(3)`-additive) quantum stabilizer codes across **Phases 1–2 (`n <= 100`)** strictly improving the live `codetables.de` qutrit table (`q = 9`, `Last change: 23.05.2024`), including **9 exact-optimal cell closures (`d = d_upper`)** and a live `PG(5, 9)` completeness certificate at `n = 74`, together with a verbatim reproduction of Grassl's `[[28, 8, 7]]_3` baseline.

## Phase 2 Certified Records (`n = 51..100`, 17 Strictly Pure Records / 9 Exact-Optimal Closures)

All 17 Phase 2 records are mutually independent, strictly pure `GF(9)`-linear Hermitian stabilizer codes (`min_stab_weight > d`) with `0` direct, `0` standard-propagation, and `0` ultra-conservative-propagation collisions against 13 pinned sources in the searched open-access corpus through `2026-12-08` (including all 14 Phase 1 records):

| Family | Codes `[[n, k, d]]_3` | `r` (`s_3`) | Live `codetables.de` | Status | Structure |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **Family 1** (6 codes) | `[[69, 57, 5]]_3 .. [[74, 62, 5]]_3` | `6` (`12`) | `[4, 5]` | **6 Exact-Optimal (`d = d_upper`)** | Punctured `[73,66,6]_9 -> [72,66,5]_9` + 2 `PG(5,9)` exterior points (`0/66,430` uncovered at `n = 74`), Gram rank `36` |
| **Family 2** (3 codes) | `[[81, 65, 6]]_3 .. [[83, 67, 6]]_3` | `8` (`16`) | `[5, 6]` | **3 Exact-Optimal (`d = d_upper`)** | `N = 80` cyclotomic `{0, 10, 1, 3, 4}` + `e_0` + 2 `PG(1,9)` exterior points, Gram rank `40` |
| **Family 3** (8 codes) | `[[93, 79, 5]]_3 .. [[100, 86, 5]]_3` | `7` (`14`) | `[4, 6]` | **8 Contiguous Records (`4 -> 5`)** | `N = 91` cyclic `{0, 1, 8}` + zero-tail `PG(3,9)` lengthening, Gram rank `37` |

Full Phase 2 derivations, per-code `B_d - A_d` counts, explicit logical witnesses, `PG(5, 9)` completeness details, and prior-art catalog: [`docs/codetables_q3_phase2_note.pdf`](./docs/codetables_q3_phase2_note.pdf).

## Phase 1 Certified Records (`n = 1..50`, 14 Records)

| Code `[[n,k,d]]_3` | `codetables.de` Before | Gain | Structure | Pure | `B_d - A_d` |
|---|---:|---:|---|---|---:|
| `[[21, 5, 7]]_3` | `[6, 8]` | +1 | 1-bordered 2-block dihedral group algebra `F_9[D_10]` | Pure | `6,320` |
| `[[22, 5, 7]]_3` | `[6, 8]` | +1 | `GF(3)`-additive lengthening of `[[21,5,7]]_3` (`s=17`) | Impure | `6,320` |
| `[[22, 6, 7]]_3` | `[6, 8]` | +1 | 1-bordered 3-block cyclic QT over `F_9` (`3x7+1`) | Pure | `9,128` |
| `[[23, 6, 7]]_3` | `[6, 8]` | +1 | `GF(3)`-additive lengthening of `[[22,6,7]]_3` (`s=17`) | Impure | `9,128` |
| `[[25, 5, 8]]_3` | `[7, 10]` | +1 | Multi-gen 5-block cyclic QT over `F_9` (`5x5`) | Pure | `5,600` |
| `[[28, 8, 8]]_3` | `[7, 10]` | +1 | 2-block negacyclic QT over `F_9` (`2x14`, `lam=-1`) | Pure | `16,520` |
| `[[29, 8, 8]]_3` | `[7, 10]` | +1 | `GF(3)`-additive lengthening of `[[28,8,8]]_3` (`s=21`) | Impure | `16,520` |
| `[[31, 9, 8]]_3` | `[7, 11]` | +1 | 1-bordered 3-block cyclic QT over `F_9` (`3x10+1`) | Pure | `4,920` |
| `[[35, 13, 8]]_3` | `[7, 11]` | +1 | Multi-gen 5-block cyclic QT over `F_9` (`5x7`) | Pure | `12,208` |
| `[[35, 17, 7]]_3` | `[6, 9]` | +1 | 1-bordered 2-block cyclic QT over `F_9` (`2x17+1`) | Pure | `37,264` |
| `[[36, 14, 8]]_3` | `[7, 11]` | +1 | 3-block cyclic QT over `F_9` (`3x12`) | Pure | `18,816` |
| `[[37, 14, 8]]_3` | `[7, 11]` | +1 | `GF(3)`-additive lengthening of `[[36,14,8]]_3` (`s=23`) | Impure | `18,816` |
| `[[42, 22, 7]]_3` | `[6, 9]` | +1 | 3-block constacyclic QT over `F_9` (`3x14`, `lam=i`) | Pure | `14,784` |
| `[[43, 22, 7]]_3` | `[6, 10]` | +1 | `GF(3)`-additive lengthening of `[[42,22,7]]_3` (`s=21`) | Impure | `14,784` |

Full Phase 1 technical note and post-May-2024 literature attribution: [`docs/codetables_q3_records_note.pdf`](./docs/codetables_q3_records_note.pdf). Live `codetables.de` baseline reproduced verbatim in both phases: `[[28, 8, 7]]_3` (`Pure`, `B_7 - A_7 = 704`).

## One-Command Offline Reproduction

Requirements: Linux/POSIX shell, `gcc`, `sha256sum`, `python3 >= 3.12`, and `pytest` (or `uv`). Runs completely offline in under 2 minutes:

```bash
./verify.sh
```

## License

MIT License — see [`LICENSE`](./LICENSE).
