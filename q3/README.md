# Ternary Quantum Stabilizer Code Records (`[[n, k, d]]_3`) vs. `codetables.de`

Explicit generator matrices, deterministic exact dual-engine certificates, and standalone C11/Python verification code for **14** ternary (`q = 3`) quantum stabilizer codes strictly improving the live `codetables.de` qutrit table (`q = 9`, `1 <= n <= 50`, `Last change: 23.05.2024`, HTML SHA-256 `4911919d4f5507fd...`), together with a live `[[28, 8, 7]]_3` baseline reproduction.

## Post-May-2024 Attribution & Scope

Because `codetables.de` reports `Last change: 23.05.2024`, every record triple was checked against open post-May-2024 literature across arXiv (2024–2026), IEEE TIT / IJTP, Zenodo, GitHub, and QArena (full source list in [`docs/codetables_q3_records_note.pdf`](docs/codetables_q3_records_note.pdf)):

- **11 records** have no prior claim found in `codetables.de` (`23.05.2024`) or the checked open post-May-2024 sources listed in `docs/codetables_q3_records_note.pdf`.
- **3 parameter triples** beat live `codetables.de` (`23.05.2024`) and match independently published post-May-2024 sources:
  - `[[35, 13, 8]]_3`: Zhang, Li, Xing (*IJTP* 65:84, Mar 9, 2026; DOI `10.1007/s10773-026-06280-x`, Table 2) and `arXiv:2412.13613v3` (Nov 20, 2026, Code O6).
  - `[[42, 22, 7]]_3` and `[[43, 22, 7]]_3`: K. Hashimoto `v1.2.0` (Nov 28, 2026, Zenodo `10.5281/zenodo.24617669`). Note that our `[[42, 22, 7]]_3` is an inequivalent pure code with `B_7 - A_7 = 14,784` vs. `17,224` in Hashimoto `v1.2.0`.
- **Scope limit:** Paywalled parameter tables in `10.1016/j.ffa.2026.102906`, `10.1109/TIT.2026.3727257`, and `10.1109/TIT.2025.3633795` were not directly inspectable; absence of a hit in the checked open sources is not a proof that no uninspected paywalled publication exists.

## Certified Records Table

| Code `[[n,k,d]]_3` | `codetables.de` Before | Gain | Structure | Pure | `B_d - A_d` | Post-May-2024 Literature Status |
|---|---:|---:|---|---|---:|---|
| `[[21, 5, 7]]_3` | `[6, 8]` | +1 | 1-bordered 2-block dihedral group algebra F_9[D_10] | Pure | `6,320` | No prior claim in `codetables.de` or checked post-May-2024 sources |
| `[[22, 5, 7]]_3` | `[6, 8]` | +1 | GF(3)-additive lengthening of `[[21,5,7]]_3` (odd `s=17`) | Impure | `6,320` | No prior claim in `codetables.de` or checked post-May-2024 sources |
| `[[22, 6, 7]]_3` | `[6, 8]` | +1 | 1-bordered 3-block cyclic QT over F_9 (3x7+1, lam=1) | Pure | `9,128` | No prior claim in `codetables.de` or checked post-May-2024 sources |
| `[[23, 6, 7]]_3` | `[6, 8]` | +1 | GF(3)-additive lengthening of `[[22,6,7]]_3` (odd `s=17`) | Impure | `9,128` | No prior claim in `codetables.de` or checked post-May-2024 sources |
| `[[25, 5, 8]]_3` | `[7, 10]` | +1 | Multi-gen 5-block cyclic QT over F_9 (5x5, lam=1) | Pure | `5,600` | No prior claim in `codetables.de` or checked post-May-2024 sources |
| `[[28, 8, 8]]_3` | `[7, 10]` | +1 | 2-block negacyclic QT over F_9 (2x14, lam=-1) | Pure | `16,520` | No prior claim in `codetables.de` or checked post-May-2024 sources |
| `[[29, 8, 8]]_3` | `[7, 10]` | +1 | GF(3)-additive lengthening of `[[28,8,8]]_3` (odd `s=21`) | Impure | `16,520` | No prior claim in `codetables.de` or checked post-May-2024 sources |
| `[[31, 9, 8]]_3` | `[7, 11]` | +1 | 1-bordered 3-block cyclic QT over F_9 (3x10+1, lam=1) | Pure | `4,920` | No prior claim in `codetables.de` or checked post-May-2024 sources |
| `[[35, 13, 8]]_3` | `[7, 11]` | +1 | Multi-gen 5-block cyclic QT over F_9 (5x7, lam=1) | Pure | `12,208` | Beats `codetables.de`; matches Zhang, Li, Xing (*IJTP* 65:84, Mar 2026) & `arXiv:2412.13613v3` (Nov 2026, Code O6) |
| `[[35, 17, 7]]_3` | `[6, 9]` | +1 | 1-bordered 2-block cyclic QT over F_9 (2x17+1, lam=1) | Pure | `37,264` | No prior claim in `codetables.de` or checked post-May-2024 sources |
| `[[36, 14, 8]]_3` | `[7, 11]` | +1 | 3-block cyclic QT over F_9 (3x12, lam=1) | Pure | `18,816` | No prior claim in `codetables.de` or checked post-May-2024 sources |
| `[[37, 14, 8]]_3` | `[7, 11]` | +1 | GF(3)-additive lengthening of `[[36,14,8]]_3` (odd `s=23`) | Impure | `18,816` | No prior claim in `codetables.de` or checked post-May-2024 sources |
| `[[42, 22, 7]]_3` | `[6, 9]` | +1 | 3-block constacyclic QT over F_9 (3x14, lam=i) | Pure | `14,784` | Beats `codetables.de`; triple matched by Hashimoto `v1.2.0` (Nov 28, 2026, Zenodo `10.5281/zenodo.24617669`; inequivalent code: `14,784` vs `17,224`) |
| `[[43, 22, 7]]_3` | `[6, 10]` | +1 | GF(3)-additive lengthening of `[[42,22,7]]_3` (odd `s=21`) | Impure | `14,784` | Beats `codetables.de`; triple matched by Hashimoto `v1.2.0` (Nov 28, 2026, Zenodo `10.5281/zenodo.24617669`) |

### Live `codetables.de` Baseline Reproduction

| Baseline `[[n,k,d]]_3` | Source | Pure | `B_d - A_d` | Dual-Engine Agreement |
|---|---|---|---:|---|
| `[[28, 8, 7]]_3` | Live `codetables.de` stored GF(9) stabilizer matrix | Pure | `704` | `d = 7` exact match (`0` logicals `< 7`) |

## Dual-Engine Exact Verification

Every code in `data/codetables_q3/records.json` is certified by two independent exact engines compiled from source with `-std=c11 -O3 -Wall -Wextra -Werror -DNDEBUG -fsanitize=undefined -fno-sanitize-recover=all`:

1. **Engine 1 (`scripts/codetables_q3_macwilliams.c` + exact Python integer Krawtchouk transform):** Exhaustively enumerates all `3^{n-k}` stabilizer elements to compute the exact weight distribution `A_0..A_n`, then applies the exact arbitrary-precision integer quantum MacWilliams transform over `Q = 9` to obtain `B_0..B_n` and prove `B_w = A_w` for `1 <= w < d` and `B_d > A_d`.
2. **Engine 2 (`scripts/codetables_q3_mitm.c` + Python RREF/symplectic witness checker):** Independently checks full `GF(3)` rank `s = n - k` and symplectic isotropy `H J H^T = 0 (mod 3)`, runs an exact Midpoint-Pivot Syndrome Meet-in-the-Middle search directly on `H J` (without using MacWilliams) to prove zero nontrivial logical operators of weight `< d`, cross-checks `stab_counts[1..d-1] == A[1..d-1]`, and produces an explicit weight-`d` logical witness `L in S^{perp_s} \ S`.

## One-Command Reproduction

Requirements: Linux/POSIX shell, `gcc`, `nm`, `sha256sum`, `python3 >= 3.12`, and `pytest` (or `uv`).

```bash
./verify.sh
```

`./verify.sh` verifies `CHECKSUMS`, compiles both strict UBSan C11 engines from scratch, replays all 15 codes byte-for-byte against `data/codetables_q3/certificates.json`, checks deterministic rendering of `docs/codetables_q3_records_note.pdf`, and runs `pytest -v -W error tests/test_codetables_q3.py` (including negative tamper controls and fail-closed `pthread_create` `EAGAIN` testing).

## Repository Layout

- `data/codetables_q3/codetables_q3_pin.json` — Pinned `codetables.de` (`q = 9`, `1 <= n <= 50`) bounds snapshot (`23.05.2024`).
- `data/codetables_q3/records.json` — Explicit `GF(9)` / `GF(3)` generator matrices, witnesses, and literature notes for all 15 codes.
- `data/codetables_q3/certificates.json` — Deterministic dual-engine exact certificates and tamper-control records.
- `scripts/codetables_q3_macwilliams.c` — Engine 1 (bit-sliced exact stabilizer weight enumerator).
- `scripts/codetables_q3_mitm.c` — Engine 2 (exact Midpoint-Pivot Syndrome MITM distance certifier).
- `scripts/certify_codetables_q3.py` — Dual-engine compilation, exact Krawtchouk transform, witness verification, and `--check` runner.
- `scripts/render_codetables_q3_note.py` — Deterministic renderer/checker for `docs/codetables_q3_records_note.pdf`.
- `docs/codetables_q3_records_note.pdf` — Detailed technical note and full post-May-2024 literature review.
- `tests/test_codetables_q3.py` — Offline dual-engine, tamper, fail-closed pthread, renderer, and hygiene test suite.
- `verify.sh` — Single-command end-to-end verification script.
- `CHECKSUMS` — Deterministic `LC_ALL=C` SHA-256 manifest of all other tracked files.

## License

MIT License — see [`LICENSE`](LICENSE).
