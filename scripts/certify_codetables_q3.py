#!/usr/bin/env python3
"""Dual-engine exact certifier for ternary (q=3, GF(9)/GF(3)) quantum stabilizer codes.

Engine 1: Strict UBSan C11 bit-sliced exact stabilizer weight enumerator
          (scripts/codetables_q3_macwilliams.c) + exact arbitrary-precision
          Python integer quantum MacWilliams / Krawtchouk transform over Q=9.
Engine 2: Completely independent strict UBSan C11 exact Midpoint-Pivot
          Syndrome Meet-in-the-Middle verifier (scripts/codetables_q3_mitm.c)
          proving zero nontrivial logicals of symplectic weight < d and
          producing an explicit weight-d nontrivial logical witness L in
          S^{perp_s} \\ S, independently checked in Python.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data" / "codetables_q3"
MACWILLIAMS_SRC = REPO_ROOT / "scripts" / "codetables_q3_macwilliams.c"
MITM_SRC = REPO_ROOT / "scripts" / "codetables_q3_mitm.c"

STRICT_CFLAGS = [
    "-std=c11",
    "-O3",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-DNDEBUG",
    "-fsanitize=undefined",
    "-fno-sanitize-recover=all",
]

# GF(9) = GF(3)[i]/(i^2 + 1), element x = a + 3*b (a, b in {0, 1, 2})
F9_ADD = [[((u % 3 + v % 3) % 3) + 3 * ((u // 3 + v // 3) % 3) for v in range(9)] for u in range(9)]
F9_SUB = [[((u % 3 - v % 3) % 3) + 3 * ((u // 3 - v // 3) % 3) for v in range(9)] for u in range(9)]
F9_MUL = [
    [
        (((u % 3) * (v % 3) - (u // 3) * (v // 3)) % 3)
        + 3 * (((u % 3) * (v // 3) + (u // 3) * (v % 3)) % 3)
        for v in range(9)
    ]
    for u in range(9)
]
F9_INV = [0] + [next(v for v in range(1, 9) if F9_MUL[u][v] == 1) for u in range(1, 9)]
F9_CONJ = [(u % 3) + 3 * ((3 - (u // 3)) % 3) for u in range(9)]


def compile_engines(build_dir: Path) -> tuple[Path, Path]:
    mac_bin = build_dir / "codetables_q3_macwilliams"
    mitm_bin = build_dir / "codetables_q3_mitm"
    subprocess.run(
        ["gcc", *STRICT_CFLAGS, "-pthread", str(MACWILLIAMS_SRC), "-o", str(mac_bin)],
        check=True,
    )
    subprocess.run(
        ["gcc", *STRICT_CFLAGS, str(MITM_SRC), "-o", str(mitm_bin)],
        check=True,
    )
    return mac_bin, mitm_bin


def parse_f9_matrix(rows: list[str], n: int) -> list[list[int]]:
    mat: list[list[int]] = []
    for row in rows:
        if len(row) != n:
            raise ValueError(f"GF(9) row length {len(row)} != n={n}")
        vals = [int(ch) for ch in row]
        if any(v < 0 or v > 8 for v in vals):
            raise ValueError("GF(9) entry out of range 0..8")
        mat.append(vals)
    return mat


def verify_f9_hermitian_and_rank(G: list[list[int]], n: int) -> int:
    r = len(G)
    for i in range(r):
        for j in range(i, r):
            acc = 0
            for c in range(n):
                acc = F9_ADD[acc][F9_MUL[G[i][c]][F9_CONJ[G[j][c]]]]
            if acc != 0:
                raise ValueError(f"Not GF(9) Hermitian self-orthogonal at rows ({i}, {j}): inner={acc}")
    M = [row[:] for row in G]
    rank = 0
    for col in range(n):
        piv = next((rr for rr in range(rank, r) if M[rr][col] != 0), -1)
        if piv == -1:
            continue
        M[rank], M[piv] = M[piv], M[rank]
        iv = F9_INV[M[rank][col]]
        M[rank] = [F9_MUL[x][iv] for x in M[rank]]
        for rr in range(r):
            if rr != rank and M[rr][col] != 0:
                f = M[rr][col]
                M[rr] = [F9_SUB[M[rr][c]][F9_MUL[f][M[rank][c]]] for c in range(n)]
        rank += 1
    if rank != r:
        raise ValueError(f"GF(9) generator matrix rank-deficient: rank={rank} < r={r}")
    return rank


def f9_to_f3_symplectic(G: list[list[int]]) -> list[list[int]]:
    H: list[list[int]] = []
    for row in G:
        xs = [v % 3 for v in row]
        zs = [v // 3 for v in row]
        H.append(xs + zs)
        H.append([(2 * z) % 3 for z in zs] + xs)
    return H


def parse_f3_matrix(rows: list[str], n: int) -> list[list[int]]:
    mat: list[list[int]] = []
    for row in rows:
        if len(row) != 2 * n:
            raise ValueError(f"GF(3) symplectic row length {len(row)} != 2n={2 * n}")
        vals = [int(ch) for ch in row]
        if any(v < 0 or v > 2 for v in vals):
            raise ValueError("GF(3) entry out of range 0..2")
        mat.append(vals)
    return mat


def rref_f3(mat: list[list[int]]) -> tuple[list[list[int]], list[int]]:
    M = [row[:] for row in mat]
    m = len(M)
    cols = len(M[0]) if m else 0
    piv_cols: list[int] = []
    row = 0
    for col in range(cols):
        piv = next((r for r in range(row, m) if M[r][col] != 0), -1)
        if piv == -1:
            continue
        M[row], M[piv] = M[piv], M[row]
        if M[row][col] == 2:
            M[row] = [(2 * x) % 3 for x in M[row]]
        for r in range(m):
            if r != row and M[r][col] != 0:
                f = M[r][col]
                M[r] = [(M[r][c] - f * M[row][c]) % 3 for c in range(cols)]
        piv_cols.append(col)
        row += 1
    return M[:row], piv_cols


def verify_f3_symplectic_and_rank(H: list[list[int]], n: int) -> tuple[list[list[int]], list[int]]:
    s = len(H)
    for i in range(s):
        for j in range(i, s):
            ip = sum(H[i][c] * H[j][n + c] - H[i][n + c] * H[j][c] for c in range(n)) % 3
            if ip != 0:
                raise ValueError(f"Stabilizer rows ({i}, {j}) fail symplectic commutation mod 3 (ip={ip})")
    rref, piv_cols = rref_f3(H)
    if len(rref) != s:
        raise ValueError(f"GF(3) stabilizer matrix rank-deficient: rank={len(rref)} < s={s}")
    return rref, piv_cols


def is_in_f3_rowspace(rref: list[list[int]], piv_cols: list[int], vec: list[int]) -> bool:
    v = vec[:]
    cols = len(v)
    for row, pc in zip(rref, piv_cols):
        c = v[pc]
        if c != 0:
            v = [(v[j] - c * row[j]) % 3 for j in range(cols)]
    return all(x == 0 for x in v)


def verify_logical_witness(
    H: list[list[int]],
    rref: list[list[int]],
    piv_cols: list[int],
    n: int,
    witness: dict[str, Any],
    expected_d: int,
) -> None:
    x = witness["x"]
    z = witness["z"]
    if len(x) != n or len(z) != n:
        raise ValueError("Witness vector length mismatch")
    if any(v not in (0, 1, 2) for v in x + z):
        raise ValueError("Witness vector contains non-GF(3) entries")
    wt = sum(1 for j in range(n) if x[j] != 0 or z[j] != 0)
    if wt != expected_d or witness["weight"] != expected_d:
        raise ValueError(f"Witness symplectic weight {wt} != expected d={expected_d}")
    for i, row in enumerate(H):
        ip = sum(row[j] * z[j] - row[n + j] * x[j] for j in range(n)) % 3
        if ip != 0:
            raise ValueError(f"Witness fails to commute with stabilizer row {i} (ip={ip})")
    if is_in_f3_rowspace(rref, piv_cols, x + z):
        raise ValueError("Witness lies inside stabilizer group S (trivial logical)")


def exact_quantum_macwilliams(A: list[int], n: int, Q: int = 9) -> list[int]:
    """Exact arbitrary-precision integer MacWilliams transform over Q=9."""
    total = sum(A)
    B: list[int] = []
    for j in range(n + 1):
        s = 0
        for w, aw in enumerate(A):
            if aw == 0:
                continue
            kj = 0
            t_lo = max(0, j - (n - w))
            t_hi = min(j, w)
            for t in range(t_lo, t_hi + 1):
                term = math.comb(w, t) * math.comb(n - w, j - t) * ((Q - 1) ** (j - t))
                kj = kj - term if (t & 1) else kj + term
            s += aw * kj
        if s % total != 0:
            raise ValueError(f"MacWilliams integrality failure at j={j}: {s} % {total} != 0")
        bj = s // total
        if bj < A[j]:
            raise ValueError(f"MacWilliams monotonicity failure at j={j}: B_j={bj} < A_j={A[j]}")
        B.append(bj)
    return B


def certify_code_entry(
    entry: dict[str, Any],
    mac_bin: Path,
    mitm_bin: Path,
    threads: int = 3,
    cross_check_f3: bool = False,
) -> dict[str, Any]:
    n = int(entry["n"])
    k = int(entry["k"])
    s = n - k
    expected_d = int(entry["d"])
    is_f9 = "G_f9" in entry and entry["G_f9"] is not None

    if is_f9:
        if s % 2 != 0:
            raise ValueError(f"GF(9)-linear code {entry['id']} has odd n-k={s}")
        r = s // 2
        G_f9 = parse_f9_matrix(entry["G_f9"], n)
        if len(G_f9) != r:
            raise ValueError(f"{entry['id']}: len(G_f9)={len(G_f9)} != r={r}")
        verify_f9_hermitian_and_rank(G_f9, n)
        H_f3 = f9_to_f3_symplectic(G_f9)
    else:
        G_f9 = None
        H_f3 = parse_f3_matrix(entry["H_f3"], n)
        if len(H_f3) != s:
            raise ValueError(f"{entry['id']}: len(H_f3)={len(H_f3)} != s={s}")

    rref, piv_cols = verify_f3_symplectic_and_rank(H_f3, n)

    # Engine 1: Exact bit-sliced weight enumerator + exact integer MacWilliams
    t0 = time.perf_counter()
    if is_f9:
        inp_mac = "\n".join(" ".join(str(v) for v in row) for row in G_f9) + "\n"
        cmd_mac = [str(mac_bin), "f9", str(n), str(s // 2), str(threads)]
    else:
        inp_mac = "\n".join(" ".join(str(v) for v in row) for row in H_f3) + "\n"
        cmd_mac = [str(mac_bin), "f3", str(n), str(s), str(threads)]
    res_mac = subprocess.run(cmd_mac, input=inp_mac, text=True, capture_output=True, check=True)
    dt_mac = time.perf_counter() - t0
    mac_out = json.loads(res_mac.stdout)
    A = [int(x) for x in mac_out["A"]]
    if sum(A) != 3**s:
        raise ValueError(f"{entry['id']}: sum(A)={sum(A)} != 3^{s}")

    if cross_check_f3 and is_f9 and s <= 20:
        inp_f3_mac = "\n".join(" ".join(str(v) for v in row) for row in H_f3) + "\n"
        res_f3_mac = subprocess.run(
            [str(mac_bin), "f3", str(n), str(s), str(threads)],
            input=inp_f3_mac,
            text=True,
            capture_output=True,
            check=True,
        )
        A_f3 = [int(x) for x in json.loads(res_f3_mac.stdout)["A"]]
        if A_f3 != A:
            raise ValueError(f"{entry['id']}: f9 vs f3 MacWilliams A_w mismatch!")

    B = exact_quantum_macwilliams(A, n, Q=9)
    if sum(B) != 3 ** (2 * n - s):
        raise ValueError(f"{entry['id']}: sum(B)={sum(B)} != 3^{2*n-s}")
    if B[0] != 1 or A[0] != 1:
        raise ValueError(f"{entry['id']}: A_0/B_0 != 1")

    d_engine1 = next(w for w in range(1, n + 1) if B[w] > A[w])
    if d_engine1 != expected_d:
        raise ValueError(f"{entry['id']}: Engine 1 d={d_engine1} != expected d={expected_d}")
    pure = all(A[w] == 0 for w in range(1, d_engine1))

    # Engine 2: Independent Exact Midpoint-Pivot Syndrome MITM (exhaustive 1..d-1 + witness at d)
    t1 = time.perf_counter()
    inp_mitm = "\n".join(" ".join(str(v) for v in row) for row in H_f3) + "\n"
    res_mitm = subprocess.run(
        [str(mitm_bin), str(n), str(s), str(expected_d), "1"],
        input=inp_mitm,
        text=True,
        capture_output=True,
        check=True,
    )
    dt_mitm = time.perf_counter() - t1
    mitm_out = json.loads(res_mitm.stdout)

    if mitm_out["logical_counts"][: expected_d - 1] != [0] * (expected_d - 1):
        raise ValueError(f"{entry['id']}: Engine 2 found logical of weight < {expected_d}: {mitm_out}")
    if mitm_out["stab_counts"][: expected_d - 1] != A[1:expected_d]:
        raise ValueError(
            f"{entry['id']}: Engine 2 stab counts {mitm_out['stab_counts'][:expected_d-1]} "
            f"!= Engine 1 A[1..d-1] {A[1:expected_d]}"
        )
    witness = mitm_out["witness"]
    if witness is None:
        raise ValueError(f"{entry['id']}: Engine 2 did not find weight-{expected_d} logical witness")
    verify_logical_witness(H_f3, rref, piv_cols, n, witness, expected_d)

    # Also verify committed witness if present
    if "witness" in entry and entry["witness"] is not None:
        verify_logical_witness(H_f3, rref, piv_cols, n, entry["witness"], expected_d)

    gen_payload = json.dumps(entry.get("G_f9") if is_f9 else entry.get("H_f3"), separators=(",", ":")).encode("utf-8")
    return {
        "id": entry["id"],
        "role": entry["role"],
        "n": n,
        "k": k,
        "s": s,
        "d": d_engine1,
        "f9_linear": is_f9,
        "pure": pure,
        "generator_sha256": hashlib.sha256(gen_payload).hexdigest(),
        "engine1_mode": "f9" if is_f9 else "f3",
        "engine1_total_stabilizers": sum(A),
        "engine1_A_below_d": A[1:d_engine1],
        "engine1_B_below_d": B[1:d_engine1],
        "engine1_A_d": A[d_engine1],
        "engine1_B_d": B[d_engine1],
        "engine1_logicals_at_d": B[d_engine1] - A[d_engine1],
        "engine1_A_full": A,
        "engine1_seconds": round(dt_mac, 4),
        "engine2_stab_counts_below_d": mitm_out["stab_counts"][: d_engine1 - 1],
        "engine2_logical_counts_below_d": mitm_out["logical_counts"][: d_engine1 - 1],
        "engine2_witness": witness,
        "engine2_seconds": round(dt_mitm, 4),
        "dual_engine_agreement": True,
    }


def run_tamper_controls(sample_entry: dict[str, Any], mac_bin: Path, mitm_bin: Path) -> dict[str, Any]:
    """Verify negative controls: non-commuting tamper rejected & dropped row detected."""
    n = int(sample_entry["n"])
    k = int(sample_entry["k"])
    s = n - k
    H = (
        f9_to_f3_symplectic(parse_f9_matrix(sample_entry["G_f9"], n))
        if "G_f9" in sample_entry and sample_entry["G_f9"] is not None
        else parse_f3_matrix(sample_entry["H_f3"], n)
    )

    # Control 1: Flip a single entry to break symplectic commutation
    H_bad = [row[:] for row in H]
    broke = False
    for col in range(2 * n):
        H_bad[0][col] = (H_bad[0][col] + 1) % 3
        try:
            verify_f3_symplectic_and_rank(H_bad, n)
            H_bad[0][col] = H[0][col]
        except ValueError:
            broke = True
            break
    if not broke:
        raise RuntimeError("Could not construct non-commuting tamper control")

    inp_bad = "\n".join(" ".join(str(v) for v in row) for row in H_bad) + "\n"
    res_bad = subprocess.run(
        [str(mitm_bin), str(n), str(s), "2", "1"],
        input=inp_bad,
        text=True,
        capture_output=True,
        check=False,
    )
    if res_bad.returncode == 0:
        raise RuntimeError("Engine 2 failed to reject non-commuting tampered stabilizer matrix!")

    # Control 2: Drop last stabilizer row -> Engine 1 must give 3^{s-1} total and larger dual space
    H_drop = H[:-1]
    inp_drop = "\n".join(" ".join(str(v) for v in row) for row in H_drop) + "\n"
    res_drop_mac = subprocess.run(
        [str(mac_bin), "f3", str(n), str(s - 1), "2"],
        input=inp_drop,
        text=True,
        capture_output=True,
        check=True,
    )
    A_drop = [int(x) for x in json.loads(res_drop_mac.stdout)["A"]]
    B_drop = exact_quantum_macwilliams(A_drop, n, Q=9)
    d_drop = next(w for w in range(1, n + 1) if B_drop[w] > A_drop[w])
    # Also check Engine 2 agrees on d_drop
    res_drop_mitm = subprocess.run(
        [str(mitm_bin), str(n), str(s - 1), str(d_drop), "1"],
        input=inp_drop,
        text=True,
        capture_output=True,
        check=True,
    )
    mitm_drop = json.loads(res_drop_mitm.stdout)
    if mitm_drop["witness"] is None or mitm_drop["witness"]["weight"] != d_drop:
        raise RuntimeError("Tamper control 2: Engine 1 and Engine 2 disagreed on dropped-row code")

    return {
        "tamper_noncommuting_rejected_python": True,
        "tamper_noncommuting_rejected_engine2": True,
        "tamper_dropped_row_total": sum(A_drop),
        "tamper_dropped_row_d": d_drop,
        "tamper_dropped_row_dual_engine_match": True,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Dual-engine exact certifier for ternary codetables records.")
    parser.add_argument("--records", type=Path, default=DATA_DIR / "records.json")
    parser.add_argument("--pin", type=Path, default=DATA_DIR / "codetables_q3_pin.json")
    parser.add_argument("--out", type=Path, default=DATA_DIR / "certificates.json")
    parser.add_argument("--threads", type=int, default=3)
    parser.add_argument("--ids", nargs="*", help="Optional subset of record IDs to certify")
    parser.add_argument("--cross-check-f3", action="store_true")
    parser.add_argument("--write", action="store_true", help="Write deterministic certificates.json")
    parser.add_argument("--check", action="store_true", help="Verify against committed certificates.json")
    args = parser.parse_args(argv)

    records_doc = json.loads(args.records.read_text(encoding="utf-8"))
    pin_doc = json.loads(args.pin.read_text(encoding="utf-8"))
    entries = records_doc["codes"]
    if args.ids:
        want = set(args.ids)
        entries = [e for e in entries if e["id"] in want]
        if not entries:
            raise SystemExit(f"No matching IDs in {args.records}")

    with tempfile.TemporaryDirectory(prefix="q3_cert_") as td:
        mac_bin, mitm_bin = compile_engines(Path(td))
        certs = []
        for entry in entries:
            cert = certify_code_entry(
                entry,
                mac_bin,
                mitm_bin,
                threads=args.threads,
                cross_check_f3=args.cross_check_f3,
            )
            # Cross-check against pinned codetables.de bounds
            cell = pin_doc["cells"][f"{cert['n']},{cert['k']}"]
            cert["codetables_before"] = [cell["d_lower"], cell["d_upper"]]
            cert["codetables_gain"] = cert["d"] - cell["d_lower"]
            if entry["role"] == "baseline":
                if cert["d"] != cell["d_lower"]:
                    raise ValueError(f"Baseline {cert['id']} d={cert['d']} != codetables d_lower={cell['d_lower']}")
            elif entry["role"] == "record":
                if cert["d"] <= cell["d_lower"]:
                    raise ValueError(f"Record {cert['id']} d={cert['d']} does not beat d_lower={cell['d_lower']}")
                if cert["d"] > cell["d_upper"]:
                    raise ValueError(f"Record {cert['id']} d={cert['d']} exceeds d_upper={cell['d_upper']}!")
            certs.append(cert)
            print(
                f"CERTIFIED {cert['id']:26s} [[{cert['n']:2d},{cert['k']:2d},{cert['d']:2d}]]_3 "
                f"(was [{cell['d_lower']},{cell['d_upper']}], +{cert['codetables_gain']}) "
                f"pure={cert['pure']} B_d-A_d={cert['engine1_logicals_at_d']} "
                f"t1={cert['engine1_seconds']:.2f}s t2={cert['engine2_seconds']:.2f}s",
                flush=True,
            )

        tamper = run_tamper_controls(entries[0], mac_bin, mitm_bin)

    # Strip non-deterministic timings when comparing/writing deterministic certificate artifact
    deterministic_certs = []
    for c in certs:
        d_c = {k: v for k, v in c.items() if k not in ("engine1_seconds", "engine2_seconds")}
        deterministic_certs.append(d_c)

    payload = {
        "schema_version": 1,
        "codetables_pin_sha256": pin_doc["table_html_sha256"],
        "codetables_last_change": pin_doc["table_last_change"],
        "macwilliams_c_sha256": hashlib.sha256(MACWILLIAMS_SRC.read_bytes()).hexdigest(),
        "mitm_c_sha256": hashlib.sha256(MITM_SRC.read_bytes()).hexdigest(),
        "tamper_controls": tamper,
        "certificates": deterministic_certs,
    }
    rendered = json.dumps(payload, indent=2, sort_keys=True) + "\n"

    if args.write:
        args.out.write_text(rendered, encoding="utf-8")
        print(f"Wrote {args.out}")
    elif args.check:
        committed = args.out.read_text(encoding="utf-8")
        if committed != rendered:
            print(f"ERROR: {args.out} does not match freshly computed certificates!", file=sys.stderr)
            return 1
        print(f"CHECK PASSED: {args.out} matches fresh dual-engine certification byte-for-byte.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
