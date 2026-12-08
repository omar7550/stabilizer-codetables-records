# Octonary (`q = 8`, `GF(64)`) Quantum Stabilizer Code Records vs. `codetables.de`

This module contains **14 explicit, mutually independent, pure `GF(64)`-linear Hermitian stabilizer codes `[[n, k, d]]_8`** — all **14/14 closing the exact optimal upper bound `d = d_upper`** against the pinned `codetables.de` octonary table (`q = 64`, `1 <= n <= 100`, `table_last_change = 23.05.2024`, cell-page footer `10.06.2024`) — together with an exact live reproduction of Grassl's stored `[[10, 2, 5]]_8` baseline, dual strict-UBSan C11 exact verification engines, live exhaustive `PG(4, 64)` completeness verification, explicit weight-`d` logical witnesses, and machine-pinned post-May-2024 prior-art catalogs.

## Summary of Certified Records

### Phase 1 (`n = 71..81`, 12 exact-optimal closures)
All 12 Phase 1 records are Hermitian-weighted Algebraic Geometry codes on the maximal supersingular elliptic curve $E: y^2 + y = x^3$ over $\mathbb{F}_{64} = \mathbb{F}_2[u]/(u^6 + u^4 + u^3 + u + 1)$ (`#E(GF(64)) = 81`):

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

### Phase 2 (`n = 82..83`, 2 exact-optimal closures strictly beyond the `n = 81` elliptic ceiling)
Constructed via osculating-plane surgery in `PG(4, 64)` on `E_5` (`y^2 + y = x^3`), with live exhaustive `PG(4, 64)` completeness verification over all `17,043,521` projective points (`missing = 0` for both records; `missing = 6` for `E_5`) and zero direct/propagation collisions against all 8 pinned prior-art sources (including all 12 Phase 1 records):

| Code `[[n, k, d]]_8` | `codetables.de` Before | Gain | Optimal (`d = d_upper`) | Pure (`min_stab_wt`) | `PG(4, 64)` Complete | Exact `B_d - A_d` |
|---|---:|---:|---|---|---|---:|
| `[[82, 72, 5]]_8` | `[4, 5]` | `+1` | Yes | Pure (`76`) | Complete (`0` uncovered) | `21,449,988` |
| `[[83, 73, 5]]_8` | `[4, 5]` | `+1` | Yes | Pure (`76`) | Complete (`0` uncovered) | `23,309,118` |

- **Live Baseline:** `[[10, 2, 5]]_8` (`codetables.de` revision `2015-02-09`) — verbatim `GF(8)` matrix matches the `GF(64)` shortening (`A_0..A_10` identical, pure, `B_5 - A_5 = 15,876`).

## Verification

Requires GCC (C11 + pthreads + UBSan) and Python 3.12+ (with `pytest`). Run the complete 7-gate offline check:

```bash
./verify.sh
```

See [docs/codetables_q8_records_note.pdf](docs/codetables_q8_records_note.pdf) (Phase 1) and [docs/codetables_q8_phase2_note.pdf](docs/codetables_q8_phase2_note.pdf) (Phase 2) for the full technical notes.
