# Quinary (`q = 5`) Quantum Stabilizer Code Records vs. `codetables.de`

This repository provides **9 explicit, mutually independent, pure $\mathbb{F}_{25}$-linear Hermitian quinary (`q = 5`) quantum stabilizer codes `[[n, k, d]]_5`** that strictly improve the lower bounds in our pinned snapshot of M. Grassl's [`codetables.de`](https://www.codetables.de/QECC/Tables_color.php?q=25&n0=1&n1=50&k0=0&k1=50) (`q = 25`, `1 <= n <= 50`, `Last change: 23.05.2024`), including **5 exact-optimal cell closures (`d = d_upper`)**, together with a verbatim reproduction of Grassl's stored `[[20, 10, 5]]_5` baseline and a fully self-contained dual-engine exact verification suite.

## Certified Records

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

Baseline reproduced verbatim: `[[20, 10, 5]]_5` (`codetables.de`, `2014-10-16`, Pure, `B_5 - A_5 = 10,272`).

## Dual-Engine Exact Verification

Every baseline and record is verified offline by two mathematically independent strict-UBSan C11 engines (`-std=c11 -O3 -Wall -Wextra -Werror -DNDEBUG -fsanitize=undefined -fno-sanitize-recover=all -pthread`) plus exact arbitrary-precision Python checks:

1. **Engine 1 (`scripts/codetables_q5_macwilliams.c` + exact Python integer Krawtchouk/MacWilliams over `Q = 25`):** Exhaustively enumerates stabilizer weights `A_0..A_n` in both `GF(25)` (`f25`) and `GF(5)`-symplectic (`f5`) modes (`sum A_w = 5^{n-k}`), proving `B_w = A_w` for `1 <= w < d` and exact `B_d - A_d > 0`.
2. **Engine 2 (`scripts/codetables_q5_mitm.c` + exact `GF(5)` RREF & symplectic witness checker):** Directly verifies full `GF(5)` rank `s = n - k`, symplectic isotropy `H J H^T = 0 (mod 5)`, zero nontrivial logical operators of weight `< d` via exact Midpoint-Pivot Syndrome Meet-in-the-Middle (without MacWilliams), `stab_counts[1..d-1] == A[1..d-1]`, and an explicit weight-`d` logical witness `L in S^{perp_s} \ S`.

## Prior-Art Scope

All 9 records have zero direct or propagation-implied overlap against the machine-pinned post-May-2024 open-access literature and repository catalog in `data/codetables_q5/prior_art_pin.json` (79 excluded `n <= 50` cells across Hashimoto `v1.2.1`, `mizopl/clss-quantum-ame-mds`, `arXiv:2412.13613v3`, `arXiv:2405.15057v2`, `arXiv:2606.14253v1`, and 15+ additional open arXiv/GitHub/Zenodo sources audited through `2026-12-04`). Paywalled journal parameter tables without open arXiv/Zenodo/GitHub mirrors were not inspected. See `docs/codetables_q5_records_note.pdf` for full details.

## Quick Verification

Requires Python 3.12+, `pytest`, and a C11 compiler (`cc`/`gcc`/`clang` with UBSan and pthreads). Runs completely offline in under 1 minute:

```bash
./verify.sh
```
