# Ququart (`q = 4`) Quantum Stabilizer Code Records vs. `codetables.de`

This repository provides **9 explicit ququart (`q = 4`) quantum stabilizer codes `[[n, k, d]]_4`** (7 pure $\mathbb{F}_{16}$-linear Hermitian and 2 impure odd-$s_4$ $\mathbb{F}_4$-additive) that strictly improve the lower bounds in our pinned snapshot of M. Grassl's [`codetables.de`](https://www.codetables.de/QECC/Tables_color.php?q=16&n0=1&n1=50&k0=0&k1=50) (`q = 16`, `1 <= n <= 50`, `Last change: 23.05.2024`), including the **exact-optimal cell closure `[[31, 21, 5]]_4` (`d = d_upper`)**, together with an offline reproduction of Grassl's stored `[[10, 2, 4]]_4` baseline and a self-contained dual-engine exact verification suite.

## Certified Records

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

Baseline reproduced verbatim: `[[10, 2, 4]]_4` (`codetables.de`, `2010-05-06`, Pure, `B_4 - A_4 = 156`).

## Dual-Engine Exact Verification

Every baseline and record is verified offline by two mathematically independent strict-UBSan C11 engines plus exact arbitrary-precision Python checks:

1. **Engine 1 (`scripts/codetables_q4_macwilliams.c` + exact Python integer Krawtchouk/MacWilliams over `Q = 16`):** Compiled with `-std=c11 -O3 -Wall -Wextra -Werror -DNDEBUG -fsanitize=undefined -fno-sanitize-recover=all -pthread`. Exhaustively enumerates stabilizer weights `A_0..A_n` across `f16`, `f4`, and `f2` modes (`sum A_w = 4^{n-k}`), proving `B_w = A_w` for `1 <= w < d` and exact `B_d - A_d > 0`.
2. **Engine 2 (`scripts/codetables_q4_mitm.c` + exact `GF(2)` symplectic RREF & witness checker):** Compiled single-threaded with `-std=c11 -O3 -Wall -Wextra -Werror -DNDEBUG -fsanitize=undefined -fno-sanitize-recover=all` (exact 128-bit counters and overflow-checked table sizing). Directly verifies full `GF(2)` rank `s_2 = 2(n - k)`, symplectic isotropy `H J H^T = 0 (mod 2)`, zero nontrivial logical operators of weight `< d` via exact Midpoint-Pivot Syndrome Meet-in-the-Middle (without MacWilliams), `stab_counts[1..d-1] == A[1..d-1]`, and an explicit weight-`d` logical witness `L in S^{perp_s} \ S`.

## Prior-Art Scope

All 9 records have zero direct or propagation-implied overlap against the machine-pinned post-May-2024 open-access literature and repository catalog in `data/codetables_q4/prior_art_pin.json` (14 pinned sources, 32 excluded `n <= 50` cells across Hashimoto `v1.2.1`, Ainders Math Lab `qecc-f16-hermitian-codes`, CertBounds, and 11 arXiv 2024–2026 `.tex` sources). Paywalled journal parameter tables without open arXiv/Zenodo/GitHub mirrors were not inspected. See `docs/codetables_q4_records_note.pdf` for full details.

## Quick Verification

Requires Python 3.12+, `pytest`, and a C11 compiler (`gcc`/`clang` with UBSan and pthreads). Runs completely offline in under 1 minute:

```bash
./verify.sh
```
