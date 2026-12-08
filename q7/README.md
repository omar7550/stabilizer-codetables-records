# Septenary (`q = 7`, `GF(49)`/`GF(7)`) Quantum Stabilizer Code Records vs. `codetables.de`

This module contains **24 explicit, machine-certified septenary quantum stabilizer codes `[[n, k, d]]_7`** across two disjoint phases (**23 exact-optimal cell closures attaining `d = d_upper`**) against pinned snapshots of M. Grassl's `codetables.de` `q = 49` table (`table_last_change = 23.05.2024`, `1 <= n <= 100`), together with an exact reproduction of Grassl's live `[[10, 2, 5]]_7` baseline, dual strict ISO C11 UBSan exact verification engines, explicit weight-`d` logical witnesses, live `PG(4, 49)` completeness scans, and machine-pinned post-May-2024 prior-art exclusion catalogs.

## Phase 1 Certified Records (`1 <= n <= 50`)

**8 records** (`7` exact-optimal, `7` pure `GF(49)`-linear Hermitian + `1` impure odd-`s` `GF(7)`-additive):

| Code `[[n, k, d]]_7` | `s = n - k` | `codetables.de` Before | Gain | Optimal | Pure | Exact `B_d - A_d` |
|---|---:|---|---:|---|---|---:|
| `[[13, 3, 6]]_7` | `10` | `[5, 6]` | `+1` | Yes | Pure | `82,368` |
| `[[15, 5, 6]]_7` | `10` | `[5, 6]` | `+1` | Yes | Pure | `240,240` |
| `[[17, 7, 6]]_7` | `10` | `[5, 6]` | `+1` | Yes | Pure | `594,048` |
| `[[26, 14, 7]]_7` | `12` | `[6, 7]` | `+1` | Yes | Pure | `31,574,400` |
| `[[27, 15, 7]]_7` | `12` | `[6, 7]` | `+1` | Yes | Pure | `42,625,440` |
| `[[29, 17, 7]]_7` | `12` | `[6, 7]` | `+1` | Yes | Pure | `74,917,440` |
| `[[27, 14, 7]]_7` | `13` | `[6, 7]` | `+1` | Yes | Impure (`A_1 = 6`) | `31,574,400` |
| `[[23, 9, 7]]_7` | `14` | `[6, 8]` | `+1` | No | Pure | `213,984` |

## Phase 2 Certified Records (`51 <= n <= 100`, Mutually Independent & Disjoint from Phase 1)

**16 mutually independent exact-optimal (`d = d_upper`) pure `GF(49)`-linear Hermitian closures** from the maximal supersingular elliptic curve `E: y^2 = x^3 + x` (`#E(GF(49)) = 64`) and exterior-point surgery in `PG(4, 49)` (`5,884,901 = (49^5 - 1)/48` projective points), extending **5 lengths beyond the `n = 64` Hasse–Weil ceiling**:

- **`r = 6` (`E_6` prefixes, `10` closures, `[5, 6] -> 6`):** `[[55, 43, 6]]_7`, `[[56, 44, 6]]_7`, `[[57, 45, 6]]_7`, `[[58, 46, 6]]_7`, `[[59, 47, 6]]_7`, `[[60, 48, 6]]_7`, `[[61, 49, 6]]_7`, `[[62, 50, 6]]_7`, `[[63, 51, 6]]_7`, `[[64, 52, 6]]_7` (`min_stab_wt = 43..52`).
- **`r = 5` (`E_5` + `PG(4, 49)` exterior surgery, `6` closures, `[4, 5] -> 5`):** `[[64, 54, 5]]_7` (`missing = 0`, complete 4-column-independent set), `[[65, 55, 5]]_7` (`missing = 13`), `[[66, 56, 5]]_7` (`missing = 2`), `[[67, 57, 5]]_7` (`missing = 0`, complete), `[[68, 58, 5]]_7` (`missing = 0`, complete), `[[69, 59, 5]]_7` (`missing = 0`, complete) (`min_stab_wt = 52..57`).
- **Baseline:** `[[10, 2, 5]]_7` (`codetables.de` revision `2014-10-23`, pure `GF(7)`-additive, `B_5 - A_5 = 12,096`).
- **Prior-Art Scope (Phase 2):** Zero direct or propagation-implied overlap against all `13` pinned post-May-2024 sources through `2026-12-08` (including all 8 Phase 1 records with on-disk SHA-256 verification; `639` standard / `1,140` ultra-conservative excluded cells across `1 <= n <= 100`).

## Verification

Requires GCC (C11 + pthreads + UBSan) and Python 3.12+ (with `uv` or `pytest`). Run:

```bash
./verify.sh
```

`./verify.sh` verifies `CHECKSUMS.sha256` and replays both Phase 1 and Phase 2 notes, dual strict-UBSan C11 certifications (including `f49 == f7` cross-checks and live `PG(4, 49)` completeness scans), and full pytest suites under `python -O` and `-W error`.

See [docs/codetables_q7_records_note.pdf](docs/codetables_q7_records_note.pdf) (Phase 1) and [docs/codetables_q7_phase2_note.pdf](docs/codetables_q7_phase2_note.pdf) (Phase 2) for full technical notes.
