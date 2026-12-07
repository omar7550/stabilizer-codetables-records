# Septenary (`q = 7`, `GF(49)`/`GF(7)`) Quantum Stabilizer Code Records vs. `codetables.de`

This repository contains **8 explicit, machine-certified septenary quantum stabilizer codes `[[n, k, d]]_7`** (`7` pure `GF(49)`-linear Hermitian and `1` impure odd-`s` `GF(7)`-additive lengthening) — including **7 exact-optimal cell closures attaining the pinned `d = d_upper`** against our pinned snapshot of M. Grassl's `codetables.de` `q = 49` table (`1 <= n <= 50`, observed `table_last_change = 23.05.2024`) — together with an exact reproduction of Grassl's stored `[[10, 2, 5]]_7` baseline, dual strict-UBSan C11 exact verification engines, explicit weight-`d` logical witnesses, and a machine-pinned post-May-2024 prior-art catalog.

## Summary of Certified Records

All codes use $\mathbb{F}_{49} = \mathbb{F}_7[i]/(i^2 + 1)$ (`a + b*i -> (a, b)`) and exact $\mathbb{F}_7$-symplectic verification:

| Code `[[n, k, d]]_7` | `s = n - k` | `codetables.de` Before | Gain | Optimal (`d = d_upper`) | Pure | Exact `B_d - A_d` |
|---|---:|---|---:|---|---|---:|
| `[[13, 3, 6]]_7` | `10` | `[5, 6]` | `+1` | Yes | Pure | `82,368` |
| `[[15, 5, 6]]_7` | `10` | `[5, 6]` | `+1` | Yes | Pure | `240,240` |
| `[[17, 7, 6]]_7` | `10` | `[5, 6]` | `+1` | Yes | Pure | `594,048` |
| `[[26, 14, 7]]_7` | `12` | `[6, 7]` | `+1` | Yes | Pure | `31,574,400` |
| `[[27, 15, 7]]_7` | `12` | `[6, 7]` | `+1` | Yes | Pure | `42,625,440` |
| `[[29, 17, 7]]_7` | `12` | `[6, 7]` | `+1` | Yes | Pure | `74,917,440` |
| `[[27, 14, 7]]_7` | `13` | `[6, 7]` | `+1` | Yes | Impure (`A_1 = 6`) | `31,574,400` |
| `[[23, 9, 7]]_7` | `14` | `[6, 8]` | `+1` | No | Pure | `213,984` |

- **Baseline:** `[[10, 2, 5]]_7` (`codetables.de` revision `2014-10-23`, pure `GF(7)`-additive, `B_5 - A_5 = 12,096`).
- **Prior-Art Scope:** Zero direct or propagation-implied overlap against all `20` pinned open-access post-May-2024 sources (`data/codetables_q7/prior_art_pin.json`: `55` conservative-envelope exclusions in `1 <= n <= 50`, recomputed fail-closed from source triples; zero overlap also holds excluding `k = 0`). Closed-access paywalled journal articles without open mirrors were not inspected.

## Verification

Requires GCC (C11 + pthreads + UBSan) and Python 3.12+ (with `pytest` for the test suite). Run:

```bash
./verify.sh
```

`./verify.sh` verifies `CHECKSUMS.sha256`, checks `docs/codetables_q7_records_note.pdf` byte-for-byte under `python -O`, compiles both strict-UBSan C11 engines (`scripts/codetables_q7_macwilliams.c` and `scripts/codetables_q7_mitm.c`), runs the full dual-engine certification check (`scripts/certify_codetables_q7.py --check --cross-check-f7 --threads 3` under `python -O`), and executes the differential fuzz, `EAGAIN` pthread, negative tamper, pin-validation, and hygiene tests.

See [docs/codetables_q7_records_note.pdf](docs/codetables_q7_records_note.pdf) for the full technical note.
