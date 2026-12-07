# Octonary (`q = 8`, `GF(64)`) Quantum Stabilizer Code Records vs. `codetables.de`

This repository contains **12 explicit, mutually independent, pure `GF(64)`-linear Hermitian stabilizer codes `[[n, k, d]]_8`** — all **12/12 closing the exact optimal upper bound `d = d_upper`** against the pinned `codetables.de` octonary table (`q = 64`, `1 <= n <= 100`, `table_last_change = 23.05.2024`, cell-page footer `10.06.2024`) — together with an exact live reproduction of Grassl's stored `[[10, 2, 5]]_8` baseline, dual strict-UBSan C11 exact verification engines, explicit weight-`d` logical witnesses, and a machine-pinned post-May-2024 prior-art catalog.

## Summary of Certified Records

All 12 records are Hermitian-weighted Algebraic Geometry codes on the maximal supersingular elliptic curve $E: y^2 + y = x^3$ over $\mathbb{F}_{64} = \mathbb{F}_2[u]/(u^6 + u^4 + u^3 + u + 1)$ (`#E(GF(64)) = 81`):

| Code `[[n, k, d]]_8` | `codetables.de` Before | Gain | Optimal (`d = d_upper`) | Pure | Exact `B_d - A_d` |
|---|---:|---:|---|---|---:|
| `[[71, 59, 6]]_8` | `[5, 6]` | `+1` | Yes | Pure | `111,395,088` |
| `[[72, 60, 6]]_8` | `[5, 6]` | `+1` | Yes | Pure | `121,522,212` |
| `[[73, 61, 6]]_8` | `[5, 6]` | `+1` | Yes | Pure | `132,403,698` |
| `[[74, 62, 6]]_8` | `[5, 6]` | `+1` | Yes | Pure | `144,086,166` |
| `[[75, 63, 6]]_8` | `[5, 6]` | `+1` | Yes | Pure | `156,614,913` |
| `[[76, 64, 6]]_8` | `[5, 6]` | `+1` | Yes | Pure | `170,039,016` |
| `[[77, 65, 6]]_8` | `[5, 6]` | `+1` | Yes | Pure | `184,408,119` |
| `[[78, 66, 6]]_8` | `[5, 6]` | `+1` | Yes | Pure | `199,775,331` |
| `[[79, 67, 6]]_8` | `[5, 6]` | `+1` | Yes | Pure | `216,195,147` |
| `[[80, 68, 6]]_8` | `[5, 6]` | `+1` | Yes | Pure | `233,724,456` |
| `[[81, 69, 6]]_8` | `[5, 6]` | `+1` | Yes | Pure | `252,422,352` |
| `[[81, 71, 5]]_8` | `[4, 5]` | `+1` | Yes | Pure | `19,927,908` |

- **Live Baseline:** `[[10, 2, 5]]_8` (`codetables.de` revision `2015-02-09`) — verbatim `GF(8)` matrix matches the `GF(64)` shortening (`A_0..A_10` identical, pure, `B_5 - A_5 = 15,876`).
- **Mutual Independence & Pure-Puncture Implication:** All 12 primary records are machine-verified mutually non-propagating under Extend, Subcode, Pure Puncture, Puncture, and Direct Sum. Pure puncture of the 11 `r = 6` records additionally implies the 11 optimal `r = 5` cells `[[70, 60, 5]]_8 .. [[80, 70, 5]]_8`, which together with `[[81, 71, 5]]_8` close all 12 contiguous `r = 5` cells `n = 70..81`.
- **Prior-Art Scope:** Zero direct or propagation-implied overlap is verified against the pinned post-May-2024 open-access catalog (`data/codetables_q8/prior_art_pin.json`: `1,049` standard-propagation and `1,188` ultra-conservative excluded cells, recomputed fail-closed from source triples). Paywalled journal tables without open arXiv sources could not be directly inspected.

## Verification

Requires GCC (C11 + pthreads + UBSan) and Python 3.12+ (with `pytest` for the test suite). Run the complete offline check:

```bash
./verify.sh
```

`./verify.sh` checks `CHECKSUMS.sha256`, verifies `docs/codetables_q8_records_note.pdf` byte-for-byte under `python -O`, compiles both strict-UBSan C11 engines (`scripts/codetables_q8_macwilliams.c` and `scripts/codetables_q8_direct.c`), replays all 12 records + live baseline + negative controls + pin-closure recomputation read-only (`scripts/certify_codetables_q8.py --check`), and runs `pytest -v -W error tests/test_codetables_q8.py`.

See [docs/codetables_q8_records_note.pdf](docs/codetables_q8_records_note.pdf) for the full technical note.
