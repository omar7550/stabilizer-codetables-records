# Ququart (`q = 4`, `GF(16)` / `GF(4)`-Additive) Quantum Stabilizer Code Records vs. `codetables.de`

This module contains **45 explicit, machine-certified ququart (`q = 4`) quantum stabilizer codes `[[n, k, d]]_4`** across two disjoint phases (**3 exact-optimal cell closures attaining `d = d_upper`**) improving pinned snapshots of M. Grassl's `codetables.de` `q = 16` table (`Last change: 23.05.2024`, `1 <= n <= 100`), together with an offline reproduction of Grassl's stored `[[10, 2, 4]]_4` baseline, dual strict ISO C11 UBSan exact verification engines, live `PG(4, 4)` / `PG(10, 4)` line-completeness scans, and machine-pinned post-May-2024 prior-art exclusion catalogs.

## Phase 1 Certified Records (`1 <= n <= 50`)

**9 records** (`1` exact-optimal, `7` pure `GF(16)`-linear Hermitian + `2` impure odd-`s_4` `GF(4)`-additive):

| Code `[[n, k, d]]_4` | `codetables.de` Before | Gain | Optimal | Mode / Pure | `B_d - A_d` |
|---|---:|---:|---|---|---:|
| `[[16, 2, 7]]_4` | `[6, 8]` | `+1` | No | `f16` / Pure | `8,520` |
| `[[17, 2, 7]]_4` | `[6, 8]` | `+1` | No | `f4` / Impure (`A_1 = 3`) | `8,520` |
| `[[20, 8, 6]]_4` | `[5, 7]` | `+1` | No | `f16` / Pure | `28,500` |
| `[[21, 3, 8]]_4` | `[7, 9]` | `+1` | No | `f16` / Pure | `8,850` |
| `[[21, 5, 7]]_4` | `[6, 9]` | `+1` | No | `f16` / Pure | `4,350` |
| `[[21, 8, 6]]_4` | `[5, 7]` | `+1` | No | `f4` / Impure (`A_1 = 3`) | `28,500` |
| `[[22, 4, 8]]_4` | `[7, 10]` | `+1` | No | `f16` / Pure | `11,850` |
| `[[22, 6, 7]]_4` | `[6, 9]` | `+1` | No | `f16` / Pure | `6,300` |
| `[[31, 21, 5]]_4` | `[4, 5]` | `+1` | Yes (`d = d_upper`) | `f16` / Pure | `125,325` |

## Phase 2 Certified Records (`51 <= n <= 100`, Mutually Independent & Disjoint from Phase 1)

**36 mutually independent pure ququart stabilizer codes** (`65 <= n <= 100`):

- **2 Exact-Optimal `GF(4)`-Additive Closures (`d = d_upper`)** extending beyond the `n <= q^3 = 64` length limit of the affine Bierbrauer–Edel quantum twisted construction via $\mathbb{P}^1(\mathbb{F}_{64})$:
  - `[[65, 60, 3]]_4` (`s_4 = 5`, `[2, 3] -> 3`, pure `min_stab_wt = 60`, `B_3 - A_3 = 148,320`; live `PG(4, 4)` scan confirms `341` points, `16` uncovered points, `0` uncovered lines).
  - `[[65, 54, 5]]_4` (`s_4 = 11`, `[4, 5] -> 5`, pure `min_stab_wt = 54`, `B_5 - A_5 = 1,554,192`; live `PG(10, 4)` scan confirms `1,398,101` points, `16` uncovered points, `0` uncovered lines).
- **34 Contiguous Pure `GF(16)`-Linear Hermitian Records (`r = 8`, `67 <= n <= 100`)** from the Fermat-prime `[257, 249, 6]_{16}` cyclic code (`N = 257 = 16^2 + 1`) via Frobenius-orbit Hermitian weight lifting:
  - `[[67, 51, 6]]_4 .. [[77, 61, 6]]_4` (`[5, 8] -> 6`) and `[[78, 62, 6]]_4 .. [[100, 84, 6]]_4` (`[5, 7] -> 6`), all pure (`min_stab_wt = 45..76`).
- **Baseline:** `[[10, 2, 4]]_4` (`codetables.de`, `2010-05-06`, pure `GF(4)`-additive, `B_4 - A_4 = 156`).
- **Prior-Art Scope (Phase 2):** Zero direct, standard-propagation (`70` excluded cells), or ultra-conservative-propagation (`1,066` excluded cells) overlap against all `12` pinned post-May-2024 sources through `2026-12-08` (including all 9 Phase 1 records verified on-disk by SHA-256).

## Verification

Requires GCC (C11 + pthreads + UBSan) and Python 3.12+ (with `uv` or `pytest`). Run:

```bash
./verify.sh
```

See [docs/codetables_q4_records_note.pdf](docs/codetables_q4_records_note.pdf) (Phase 1) and [docs/codetables_q4_phase2_note.pdf](docs/codetables_q4_phase2_note.pdf) (Phase 2) for full technical notes.
