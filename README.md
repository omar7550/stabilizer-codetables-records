# Stabilizer Code Records (`codetables.de`, q = 2, 3, 4, 5, 7, 8)

Consolidated collection of exact-certified quantum stabilizer codes `[[n, k, d]]_q` across all six finite-field alphabets (`q ∈ {2, 3, 4, 5, 7, 8}`) improving pinned `codetables.de` lower bounds. Each subdirectory preserves its full original Git history, `CHECKSUMS.sha256`, prior-art exclusion pins, and standalone `./verify.sh`.

**Total imported modules:** `6` · **License:** MIT · **Verification:** enter any directory and run `./verify.sh` (and `sha256sum -c --strict CHECKSUMS.sha256` where included).

| Folder | Files | `verify.sh` | Source Commit | Summary |
| :--- | ---: | :---: | :--- | :--- |
| [`q2/`](./q2) | 57 | yes | `f5dd703477` | 26 dual-engine strict-UBSan C11 certified pure binary (q=2) stabilizer code records (Phases 7–10, n <= 218, r <= 30, including exact-optimal [[60,40,6]]_2) improving codetables.de (offline verifiable) |
| [`q3/`](./q3) | 27 | yes | `5e3e970a6a` | 31 dual-engine strict-UBSan C11 certified ternary (q=3, GF(9)/GF(3)) quantum stabilizer code records (Phases 1–2, 9 exact-optimal, n <= 100) vs. codetables.de with live PG(5,9) completeness |
| [`q4/`](./q4) | 29 | yes | `4be6ea24ed` | 45 dual-engine strict-UBSan C11 certified ququart (q=4, GF(16)/GF(4)) quantum stabilizer code records (Phases 1–2, 3 exact-optimal, n <= 100) vs. codetables.de with live PG(4,4)/PG(10,4) line completeness |
| [`q5/`](./q5) | 29 | yes | `6bcc669d05` | 11 dual-engine strict-UBSan C11 certified pure quinary (q=5, GF(25)) quantum stabilizer code records (Phases 1–2, 5 exact-optimal, n <= 100, including [[65,47,7]]_5 & [[68,50,7]]_5) vs. codetables.de |
| [`q7/`](./q7) | 29 | yes | `6cc878ed6c` | 24 dual-engine strict-UBSan C11 certified septenary (q=7, GF(49)/GF(7)) quantum stabilizer code records (Phases 1–2, 23 exact-optimal, n <= 69) vs. codetables.de with live PG(4,49) completeness |
| [`q8/`](./q8) | 30 | yes | `705a72e86e` | 14 exact-optimal pure GF(64)-linear octonary (q=8) quantum stabilizer code records (Phases 1–2, n = 71..83) vs. codetables.de with dual strict-UBSan C11 certification and live PG(4,64) completeness |

## Quick Integrity Check

```bash
# Verify SHA-256 checksums across every module containing CHECKSUMS.sha256
for f in */CHECKSUMS.sha256; do (cd "$(dirname "$f")" && sha256sum -c --strict CHECKSUMS.sha256 >/dev/null && echo "OK: $(dirname "$f")") || exit 1; done
```

## License

MIT — see [`LICENSE`](./LICENSE) and each module's directory.
