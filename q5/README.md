# Quinary (`q = 5`) Quantum Stabilizer Code Records vs. `codetables.de`

This module provides **11 explicit, mutually independent, pure $\mathbb{F}_{25}$-linear Hermitian quinary (`q = 5`) quantum stabilizer codes `[[n, k, d]]_5`** across **Phases 1–2 (`n <= 100`)** that strictly improve the lower bounds in our pinned snapshot of M. Grassl's [`codetables.de`](https://www.codetables.de/QECC/Tables_color.php?q=25&n0=1&n1=100&k0=0&k1=100) (`q = 25`, `Last change: 23.05.2024`), including **5 exact-optimal cell closures (`d = d_upper`)**, together with a verbatim reproduction of Grassl's stored `[[20, 10, 5]]_5` baseline and a fully self-contained dual-engine exact verification suite.

## Phase 2 Certified Records (`n = 51..100`, 2 Pure `d = 7` Records)

| Code `[[n, k, d]]_5` | `codetables.de` Before | Gain | Structure | Pure (`min_stab_wt`) | `B_7 - A_7` |
|---|---:|---:|---|---|---:|
| `[[65, 47, 7]]_5` | `[6, 9]` | `+1` | 5-block $\mathbb{F}_{25}$ quasi-cyclic (`5x13`, `r = 9`) | Pure (`46`) | `860,184` |
| `[[68, 50, 7]]_5` | `[6, 9]` | `+1` | 4-block $\mathbb{F}_{25}$ quasi-cyclic (`4x17`, `r = 9`) | Pure (`51`) | `1,174,224` |

Full Phase 2 derivations, prior-art exclusion catalog (14 sources, 207 standard / 574 ultra-conservative excluded cells through `2026-12-08`, zero collisions), and explicit logical witnesses are documented in [`docs/codetables_q5_phase2_note.pdf`](./docs/codetables_q5_phase2_note.pdf).

## Phase 1 Certified Records (`n = 1..50`, 9 Records / 5 Exact-Optimal)

| Code `[[n, k, d]]_5` | `codetables.de` Before | Gain | Optimal | Structure | Pure | `B_d - A_d` |
|---|---:|---:|---|---|---|---:|
| `[[21, 9, 6]]_5` | `[5, 7]` | `+1` | No | 3-blk QT (`3x7`, $\lambda=1$) | Pure | `49,056` |
| `[[23, 11, 6]]_5` | `[5, 7]` | `+1` | No | 1b-2-blk QT (`2x11+1`, $\lambda=1$) | Pure | `85,272` |
| `[[29, 13, 7]]_5` | `[6, 9]` | `+1` | No | 1b-2-blk QT (`2x14+1`, $\lambda=1$) | Pure | `59,808` |
| `[[30, 14, 7]]_5` | `[6, 9]` | `+1` | No | 2b-2-blk QT (`2x14+2`, $\lambda=1$) | Pure | `63,840` |
| `[[37, 27, 5]]_5` | `[4, 5]` | `+1` | Yes (`d = d_upper`) | 1b-3-blk QT (`3x12+1`, $\lambda=1$) | Pure | `379,152` |
| `[[38, 28, 5]]_5` | `[4, 5]` | `+1` | Yes (`d = d_upper`) | 2b-3-blk QT (`3x12+2`, $\lambda=1$) | Pure | `417,096` |
| `[[39, 29, 5]]_5` | `[4, 5]` | `+1` | Yes (`d = d_upper`) | 3-blk QT (`3x13`, $\lambda=1$) | Pure | `480,792` |
| `[[40, 30, 5]]_5` | `[4, 5]` | `+1` | Yes (`d = d_upper`) | 1b-3-blk QT (`3x13+1`, $\lambda=1$) | Pure | `544,440` |
| `[[44, 34, 5]]_5` | `[4, 5]` | `+1` | Yes (`d = d_upper`) | 4-blk QT (`4x11`, $\lambda=4$) | Pure | `919,248` |

Full Phase 1 technical note: [`docs/codetables_q5_records_note.pdf`](./docs/codetables_q5_records_note.pdf). Baseline reproduced verbatim in both phases: `[[20, 10, 5]]_5` (`codetables.de`, `2014-10-16`, Pure, `B_5 - A_5 = 10,272`).

## Dual-Engine Exact Verification

Every baseline and record across Phases 1 and 2 is verified offline by two independent strict-UBSan ISO C11 engines (`-std=c11 -O3 -Wall -Wextra -Werror -DNDEBUG -fsanitize=undefined -fno-sanitize-recover=all -pthread`) plus exact arbitrary-precision Python checks:

1. **Engine 1 (Exhaustive Stabilizer Weight Enumerator + Exact Integer MacWilliams Transform over `Q = 25`):** Exhaustively enumerates all `25^r` (or `5^s`) stabilizers, proving `B_w = A_w` for `1 <= w < d` and exact `B_d - A_d > 0` across all degrees `0..n`.
2. **Engine 2 (Direct Syndrome Meet-in-the-Middle + Explicit Logical Witness):** Independently verifies full rank, Hermitian/symplectic isotropy, zero nontrivial logical operators of weight `< d` (without MacWilliams), exact low-weight stabilizer count agreement, and a schedule-independent canonical weight-`d` logical witness `v in S^{perp} \ S`.

## Quick Verification

Requires Python 3.12+, `pytest`, and a C11 compiler (`cc`/`gcc`/`clang` with UBSan and pthreads). Runs completely offline:

```bash
./verify.sh
```
