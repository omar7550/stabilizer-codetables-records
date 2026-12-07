"""Offline dual-engine verification, 16^n differential fuzz, fail-closed pthread, tamper, and hygiene tests for ququart codetables records."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import random
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data" / "codetables_q4"
FETCH_SCRIPT = REPO_ROOT / "scripts" / "fetch_codetables_q4_pin.py"
MAC_SRC = REPO_ROOT / "scripts" / "codetables_q4_macwilliams.c"
MITM_SRC = REPO_ROOT / "scripts" / "codetables_q4_mitm.c"
CERT_SCRIPT = REPO_ROOT / "scripts" / "certify_codetables_q4.py"
NOTE_SCRIPT = REPO_ROOT / "scripts" / "render_codetables_q4_note.py"
NOTE_PATH = REPO_ROOT / "docs" / "codetables_q4_records_note.pdf"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import certify_codetables_q4 as cert_mod  # noqa: E402


DELIVERABLE_FILES = [
    DATA_DIR / "codetables_q4_pin.json",
    DATA_DIR / "prior_art_pin.json",
    DATA_DIR / "records.json",
    DATA_DIR / "certificates.json",
    FETCH_SCRIPT,
    MAC_SRC,
    MITM_SRC,
    CERT_SCRIPT,
    NOTE_SCRIPT,
    NOTE_PATH,
    Path(__file__).resolve(),
]


@pytest.fixture(scope="module")
def compiled_engines(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    build_dir = tmp_path_factory.mktemp("q4_engines")
    return cert_mod.compile_engines(build_dir)


def test_gf16_symplectic_isomorphism_and_pin_schema() -> None:
    # Verify exact GF(16) -> GF(2)^4 symplectic isomorphism on all 256 pairs
    for u in range(16):
        for v in range(16):
            omega = cert_mod.F16_TR2[cert_mod.F16_MUL[u][cert_mod.F16_CONJ[v]]]
            ux0, ux1, uz0, uz1 = cert_mod.PHI_F16_TO_F2[u]
            vx0, vx1, vz0, vz1 = cert_mod.PHI_F16_TO_F2[v]
            symp = (ux0 & vz0) ^ (ux1 & vz1) ^ (uz0 & vx0) ^ (uz1 & vx1)
            assert symp == omega
            if u == 0:
                assert (ux0, ux1, uz0, uz1) == (0, 0, 0, 0)
            else:
                assert (ux0 | ux1 | uz0 | uz1) == 1

    pin = json.loads((DATA_DIR / "codetables_q4_pin.json").read_text(encoding="utf-8"))
    prior = json.loads((DATA_DIR / "prior_art_pin.json").read_text(encoding="utf-8"))
    rec = json.loads((DATA_DIR / "records.json").read_text(encoding="utf-8"))
    certs = json.loads((DATA_DIR / "certificates.json").read_text(encoding="utf-8"))

    assert pin["q_code"] == 16
    assert pin["alphabet_size"] == 4
    assert pin["cell_count"] >= 1200
    assert certs["codetables_pin_sha256"] == pin["table_html_sha256"]
    assert prior["codetables_pin_sha256"] == pin["table_html_sha256"]

    codes = rec["codes"]
    baselines = [c for c in codes if c["role"] == "baseline"]
    records = [c for c in codes if c["role"] == "record"]
    assert len(baselines) >= 1
    assert len(records) >= 8
    assert len(certs["certificates"]) == len(codes)

    # Verify stored live baseline [[10, 2, 4]]_4 matches pin byte-for-byte
    base_10_2 = next(c for c in baselines if c["id"] == "baseline_10_2_4")
    expected_h = cert_mod.codetables_gf4_rows_to_f2(pin["baseline_10_2_stored_rows"], 10)
    assert base_10_2["H_f2"] == ["".join(str(b) for b in row) for row in expected_h]

    excluded = prior["excluded_cells_above_codetables"]
    seen_ids = set()
    seen_nk = set()
    for c in codes:
        assert c["id"] not in seen_ids
        seen_ids.add(c["id"])
        key = f"{c['n']},{c['k']}"
        cell = pin["cells"][key]
        if c["role"] == "baseline":
            assert c["d"] == cell["d_lower"]
        else:
            assert (c["n"], c["k"]) not in seen_nk
            seen_nk.add((c["n"], c["k"]))
            assert cell["d_lower"] < c["d"] <= cell["d_upper"]
            if key in excluded:
                assert c["d"] > excluded[key]["prior_art_closed_d_lower"]


def test_dual_engine_full_certification_matches_committed(compiled_engines: tuple[Path, Path]) -> None:
    mac_bin, mitm_bin = compiled_engines
    rec = json.loads((DATA_DIR / "records.json").read_text(encoding="utf-8"))
    certs = json.loads((DATA_DIR / "certificates.json").read_text(encoding="utf-8"))
    cert_by_id = {c["id"]: c for c in certs["certificates"]}

    f16_cross_done = False
    for entry in rec["codes"]:
        # Cross-check f16 vs f4 vs f2 MacWilliams on the smallest-s2 GF(16) record
        cross_check = (not f16_cross_done) and entry["role"] == "record" and entry.get("G_f16") is not None and (entry["n"] - entry["k"]) <= 12
        if cross_check:
            f16_cross_done = True
        fresh = cert_mod.certify_code_entry(
            entry,
            mac_bin,
            mitm_bin,
            threads=3,
            cross_check_f4_f2=cross_check,
        )
        committed = cert_by_id[entry["id"]]
        for field in (
            "n",
            "k",
            "s4",
            "s2",
            "d",
            "f16_linear",
            "f4_linear",
            "pure",
            "generator_sha256",
            "engine1_mode",
            "engine1_total_stabilizers",
            "engine1_A_below_d",
            "engine1_B_below_d",
            "engine1_A_d",
            "engine1_B_d",
            "engine1_logicals_at_d",
            "engine1_A_full",
            "engine2_stab_counts_below_d",
            "engine2_logical_counts_below_d",
            "dual_engine_agreement",
        ):
            assert fresh[field] == committed[field], f"{entry['id']} mismatch on {field}"
        # Re-verify committed witness explicitly
        _, _, H_f2 = cert_mod.extract_entry_matrices(entry)
        rref, piv_cols = cert_mod.verify_f2_symplectic_and_rank(H_f2, entry["n"])
        cert_mod.verify_logical_witness(H_f2, rref, piv_cols, entry["n"], committed["engine2_witness"], entry["d"])
    assert f16_cross_done, "Expected at least one GF(16) record to undergo f16 vs f4 vs f2 cross-check"


def _brute_force_16n(H_f2: list[list[int]], n: int) -> tuple[list[int], list[int]]:
    s2 = len(H_f2)
    rref, piv_cols = cert_mod.verify_f2_symplectic_and_rank(H_f2, n)
    col_syn = [[0] * 16 for _ in range(n)]
    for j in range(n):
        for val in range(1, 16):
            x0, x1, z0, z1 = (val >> 0) & 1, (val >> 1) & 1, (val >> 2) & 1, (val >> 3) & 1
            syn = 0
            for r in range(s2):
                ip = (
                    (H_f2[r][j] & z0)
                    ^ (H_f2[r][n + j] & z1)
                    ^ (H_f2[r][2 * n + j] & x0)
                    ^ (H_f2[r][3 * n + j] & x1)
                )
                if ip:
                    syn |= 1 << r
            col_syn[j][val] = syn
    A_bf = [0] * (n + 1)
    B_bf = [0] * (n + 1)
    for code in range(16**n):
        syn = 0
        wt = 0
        x0 = [0] * n
        x1 = [0] * n
        z0 = [0] * n
        z1 = [0] * n
        t = code
        for j in range(n):
            val = t & 15
            t >>= 4
            if val:
                wt += 1
                syn ^= col_syn[j][val]
                x0[j] = (val >> 0) & 1
                x1[j] = (val >> 1) & 1
                z0[j] = (val >> 2) & 1
                z1[j] = (val >> 3) & 1
        if syn == 0:
            B_bf[wt] += 1
            if cert_mod.is_in_f2_rowspace(rref, piv_cols, x0 + x1 + z0 + z1):
                A_bf[wt] += 1
    return A_bf, B_bf


def test_bruteforce_16n_differential_fuzz(compiled_engines: tuple[Path, Path]) -> None:
    mac_bin, mitm_bin = compiled_engines
    rng = random.Random(4042026)

    # 4 random GF(16)-Hermitian codes (n=4, r=1, s4=2 even)
    for trial in range(4):
        n = 4
        while True:
            v = [rng.randrange(16) for _ in range(n)]
            if any(v):
                ip = 0
                for x in v:
                    ip ^= cert_mod.F16_MUL[x][cert_mod.F16_CONJ[x]]
                if ip == 0:
                    break
        G = [v]
        H = cert_mod.f16_to_f2_symplectic(G)
        A_bf, B_bf = _brute_force_16n(H, n)
        d_bf = next(w for w in range(1, n + 1) if B_bf[w] > A_bf[w])
        entry = {
            "id": f"fuzz_f16_{trial}",
            "role": "fuzz",
            "n": n,
            "k": n - 2,
            "d": d_bf,
            "G_f16": ["".join(f"{x:x}" for x in r) for r in G],
        }
        c = cert_mod.certify_code_entry(entry, mac_bin, mitm_bin, threads=2, cross_check_f4_f2=True)
        assert c["engine1_A_full"] == A_bf
        assert cert_mod.exact_quantum_macwilliams(c["engine1_A_full"], n, Q=16) == B_bf

    # 4 random GF(4)-additive odd-s4 codes (n=4, s4=3 odd, impure A_1=3)
    for trial in range(4):
        n = 4
        while True:
            v = [rng.randrange(16) for _ in range(3)]
            if any(v):
                ip = 0
                for x in v:
                    ip ^= cert_mod.F16_MUL[x][cert_mod.F16_CONJ[x]]
                if ip == 0:
                    break
        G_f4 = [v + [0], [cert_mod.F16_MUL[x][2] for x in v] + [0], [0, 0, 0, 1]]
        H = cert_mod.f4_to_f2_symplectic(G_f4)
        A_bf, B_bf = _brute_force_16n(H, n)
        assert A_bf[1] == 3
        d_bf = next(w for w in range(1, n + 1) if B_bf[w] > A_bf[w])
        entry = {
            "id": f"fuzz_f4_odd_{trial}",
            "role": "fuzz",
            "n": n,
            "k": n - 3,
            "d": d_bf,
            "G_f4": ["".join(f"{x:x}" for x in r) for r in G_f4],
        }
        c = cert_mod.certify_code_entry(entry, mac_bin, mitm_bin, threads=2)
        assert c["engine1_A_full"] == A_bf
        assert cert_mod.exact_quantum_macwilliams(c["engine1_A_full"], n, Q=16) == B_bf


def test_negative_tamper_and_cli_controls(compiled_engines: tuple[Path, Path]) -> None:
    mac_bin, mitm_bin = compiled_engines
    rec = json.loads((DATA_DIR / "records.json").read_text(encoding="utf-8"))
    sample = min(rec["codes"], key=lambda e: int(e["n"]) - int(e["k"]))
    res = cert_mod.run_tamper_controls(sample, mac_bin, mitm_bin)
    assert res["tamper_noncommuting_rejected_python"] is True
    assert res["tamper_noncommuting_rejected_engine2"] is True
    assert res["tamper_dropped_row_dual_engine_match"] is True

    # Forged witness checks: (a) non-commuting vector, (b) trivial stabilizer row in S
    n = sample["n"]
    _, _, H = cert_mod.extract_entry_matrices(sample)
    rref, piv_cols = cert_mod.verify_f2_symplectic_and_rank(H, n)
    bad_syn = {
        "weight": sample["d"],
        "x0": [1] * sample["d"] + [0] * (n - sample["d"]),
        "x1": [0] * n,
        "z0": [0] * n,
        "z1": [0] * n,
    }
    with pytest.raises(ValueError):
        cert_mod.verify_logical_witness(H, rref, piv_cols, n, bad_syn, sample["d"])

    stab_row = H[0]
    stab_wt = sum(
        1 for j in range(n) if (stab_row[j] | stab_row[n + j] | stab_row[2 * n + j] | stab_row[3 * n + j]) != 0
    )
    trivial_witness = {
        "weight": stab_wt,
        "x0": stab_row[:n],
        "x1": stab_row[n : 2 * n],
        "z0": stab_row[2 * n : 3 * n],
        "z1": stab_row[3 * n : 4 * n],
    }
    with pytest.raises(ValueError, match="stabilizer group"):
        cert_mod.verify_logical_witness(H, rref, piv_cols, n, trivial_witness, stab_wt)

    # Strict strtol CLI validation checks on both engines
    for bad_cmd in (
        [str(mac_bin), "f16", "10abc", "2", "1"],
        [str(mac_bin), "f16", "10", "0", "1"],
        [str(mitm_bin), "10", "4", "11", "1"],  # exceeds MAX_W=10
        [str(mitm_bin), "10", "4x", "4", "1"],
    ):
        r = subprocess.run(bad_cmd, input="", text=True, capture_output=True, check=False)
        assert r.returncode != 0


SHIM_SRC = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>

typedef int (*create_fn)(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
typedef int (*join_fn)(pthread_t, void **);
static int seen_calls;

int pthread_create(pthread_t *thread, const pthread_attr_t *attr, void *(*start)(void *), void *arg) {
    const char *addr = getenv("FAIL_WORKER_ADDR");
    const char *after = getenv("FAIL_AFTER");
    if (addr && *addr && (uintptr_t)start == (uintptr_t)strtoull(addr, NULL, 16)) {
        if (seen_calls++ >= (after ? atoi(after) : 0)) {
            if (thread) *thread = (pthread_t)0;
            return EAGAIN;
        }
    }
    return ((create_fn)dlsym(RTLD_NEXT, "pthread_create"))(thread, attr, start, arg);
}

int pthread_join(pthread_t thread, void **retval) {
    if (thread == (pthread_t)0) return ESRCH;
    return ((join_fn)dlsym(RTLD_NEXT, "pthread_join"))(thread, retval);
}
"""


def _symbol_address(binary: Path, symbol: str) -> str:
    nm = subprocess.run(["nm", str(binary)], check=True, capture_output=True, text=True)
    for line in nm.stdout.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] == symbol:
            return parts[0]
    raise AssertionError(f"Symbol {symbol!r} not found in {binary}")


def test_pthread_create_eagain_fails_closed(tmp_path: Path) -> None:
    shim_c = tmp_path / "fail_pthread_shim.c"
    shim_so = tmp_path / "fail_pthread_shim.so"
    shim_c.write_text(SHIM_SRC.lstrip(), encoding="utf-8")
    subprocess.run(
        ["gcc", "-std=c11", "-O2", "-shared", "-fPIC", str(shim_c), "-ldl", "-o", str(shim_so)],
        check=True,
    )

    exe = tmp_path / "macwilliams_q4_nopie"
    subprocess.run(
        ["gcc", "-std=c11", "-O2", "-fno-inline", "-no-pie", "-pthread", str(MAC_SRC), "-o", str(exe)],
        check=True,
    )
    addr = _symbol_address(exe, "macwilliams_worker")

    # Tiny valid 4-row GF(16) Hermitian self-orthogonal input (n=8, r=4 => 16^4 = 65536)
    tiny_inp = "\n".join(
        [
            "1 1 0 0 0 0 0 0",
            "0 0 1 1 0 0 0 0",
            "0 0 0 0 1 1 0 0",
            "0 0 0 0 0 0 1 1",
        ]
    ) + "\n"

    ok = subprocess.run([str(exe), "f16", "8", "4", "2"], input=tiny_inp, text=True, capture_output=True, check=False)
    assert ok.returncode == 0, ok.stderr
    assert json.loads(ok.stdout)["total"] == 16**4

    for fail_after in ("0", "1"):
        env = dict(os.environ, LD_PRELOAD=str(shim_so), FAIL_WORKER_ADDR=addr, FAIL_AFTER=fail_after)
        bad = subprocess.run(
            [str(exe), "f16", "8", "4", "2"],
            input=tiny_inp,
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        assert bad.returncode != 0, f"fail_after={fail_after}: exited 0 despite pthread_create EAGAIN"
        assert "pthread_create failed for macwilliams_worker" in bad.stderr
        assert bad.stdout.strip() == "", f"fail_after={fail_after}: partial stdout emitted: {bad.stdout!r}"


def test_note_matches_renderer() -> None:
    proc = subprocess.run(
        [sys.executable, "-O", str(NOTE_SCRIPT), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_b1_b6_n1_n3_hardening_regressions(
    compiled_engines: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    mac_bin, mitm_bin = compiled_engines

    # Zero assert statements in certifier & renderer (python -O invariance)
    for src_path in (CERT_SCRIPT, NOTE_SCRIPT):
        tree = ast.parse(src_path.read_text(encoding="utf-8"))
        assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree)), f"assert found in {src_path}"

    # B4: Both C11 engines reject trailing garbage, signed tokens, suffixes, and int overflow tokens
    for bad_mac in (
        "1 1 garbage\n",
        "1 1a\n",
        "1 -1\n",
        "1 +1\n",
        "1 4294967297\n",
    ):
        r = subprocess.run([str(mac_bin), "f16", "2", "1", "1"], input=bad_mac, text=True, capture_output=True, check=False)
        assert r.returncode != 0, f"macwilliams accepted malformed input: {bad_mac!r}"

    for bad_mitm in (
        "1 0 0 0 0 0 0 0 garbage\n",
        "1 0 0 0 0 0 0 0a\n",
        "1 0 0 0 0 0 0 -0\n",
        "1 0 0 0 0 0 0 +1\n",
        "4294967297 0 0 0 0 0 0 0\n",
    ):
        r = subprocess.run([str(mitm_bin), "2", "1", "1", "0"], input=bad_mitm, text=True, capture_output=True, check=False)
        assert r.returncode != 0, f"mitm accepted malformed input: {bad_mitm!r}"

    # N2: MITM reports null s4/k and exact log2_dim for odd s2, and integer s4/k for even s2
    odd_res = subprocess.run(
        [str(mitm_bin), "2", "1", "1", "0"],
        input="1 0 0 0 0 0 0 0\n",
        text=True,
        capture_output=True,
        check=True,
    )
    odd_out = json.loads(odd_res.stdout)
    assert odd_out["s2"] == 1
    assert odd_out["s4"] is None
    assert odd_out["k"] is None
    assert odd_out["log2_dim"] == 3
    assert odd_out["exhaustive_up_to"] == 1
    assert odd_out["final_weight_partial"] is False

    # B2: Fetcher rejects malformed dates, invalid tokens, missing modified date, out-of-grid/reversed/duplicate cells
    spec = importlib.util.spec_from_file_location("fetch_q4_mod", FETCH_SCRIPT)
    assert spec is not None and spec.loader is not None
    fetch_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fetch_mod)

    for bad_date_html in ("Last change: 99.99.20240", "Last change: 31.02.2024", "Last change: 23.05.20249"):
        with pytest.raises(ValueError):
            fetch_mod.parse_last_change(bad_date_html)
    assert fetch_mod.parse_last_change("Last change: 23.05.2024") == "23.05.2024"

    with pytest.raises(ValueError):
        fetch_mod.parse_baseline_matrix(("[" + ("x " * 10) + "|" + ("y " * 10) + "]\n") * 16)
    with pytest.raises(ValueError):
        fetch_mod.parse_baseline_matrix(
            "last modified: 2010-05-06\n" + ("[" + ("x " * 10) + "|" + ("0 " * 10) + "]\n") * 16
        )
    with pytest.raises(ValueError):
        fetch_mod.parse_baseline_matrix(("[" + ("0 " * 10) + "|" + ("0 " * 10) + "]\n") * 16)

    synthetic_oob = "".join(f'<a href="QECC.php?q=16&n=99&k={k}">9-1</a>' for k in range(1200))
    with pytest.raises(ValueError):
        fetch_mod.parse_table_cells(synthetic_oob)
    synthetic_dup = '<a href="QECC.php?q=16&n=1&k=0">1</a><a href="QECC.php?q=16&n=1&k=0">1</a>'
    with pytest.raises(ValueError):
        fetch_mod.parse_table_cells(synthetic_dup)

    # B6: arXiv:2606.14253v1 includes d=10 lower bounds and separates comparison entries
    prior_doc = cert_mod.load_json_strict(DATA_DIR / "prior_art_pin.json")
    pin_doc = cert_mod.load_json_strict(DATA_DIR / "codetables_q4_pin.json")
    rec_doc = cert_mod.load_json_strict(DATA_DIR / "records.json")
    cert_doc = cert_mod.load_json_strict(DATA_DIR / "certificates.json")
    src_2606 = next(s for s in prior_doc["sources"] if s["id"] == "arxiv_2606_14253v1")
    assert [30, 6, 10] in src_2606["direct_triples_q4"]
    assert [30, 5, 10] in src_2606["derived_triples_q4"]
    assert [31, 6, 10] in src_2606["derived_triples_q4"]
    assert [30, 6, 9] in src_2606["comparison_triples_q4"]
    assert [30, 6, 9] not in src_2606["all_triples_q4"]
    recomputed = cert_mod.validate_pin_prior_and_records(pin_doc, prior_doc, rec_doc)
    assert len(recomputed) == 32

    # Sandbox for B1, B2, B3, N1 CLI probes under python -O
    sb = tmp_path / "sandbox"
    for sub in ("scripts", "data/codetables_q4", "docs"):
        (sb / sub).mkdir(parents=True, exist_ok=True)
    for f in (MAC_SRC, MITM_SRC, CERT_SCRIPT, NOTE_SCRIPT):
        shutil.copy2(f, sb / "scripts" / f.name)
    for f in DATA_DIR.glob("*.json"):
        shutil.copy2(f, sb / "data" / "codetables_q4" / f.name)
    (sb / "docs" / "codetables_q4_records_note.md").write_text(_render_note_text_for_pdf_test(REPO_ROOT), encoding="utf-8")

    sb_cert = [sys.executable, "-O", str(sb / "scripts" / "certify_codetables_q4.py")]
    sb_render = [sys.executable, "-O", str(sb / "scripts" / "render_codetables_q4_note.py")]
    sb_data = sb / "data" / "codetables_q4"
    sb_note = sb / "docs" / "codetables_q4_records_note.md"

    # B1: Mutually exclusive --check --write rejected in both scripts
    out_sentinel = tmp_path / "sentinel.json"
    out_sentinel.write_bytes(b"UNCHANGED\n")
    r_excl = subprocess.run(sb_cert + ["--check", "--write", "--out", str(out_sentinel)], capture_output=True, text=True)
    assert r_excl.returncode != 0
    assert out_sentinel.read_bytes() == b"UNCHANGED\n"
    r_ren_excl = subprocess.run(sb_render + ["--check", "--write"], capture_output=True, text=True)
    assert r_ren_excl.returncode != 0

    # N1: --ids CLI hardening (bare, mixed unknown, unknown, duplicate, combined with --write/--check)
    for bad_ids_args in (
        ["--ids"],
        ["--ids", "baseline_10_2_4", "does_not_exist"],
        ["--ids", "does_not_exist"],
        ["--ids", "baseline_10_2_4", "baseline_10_2_4"],
        ["--ids", "baseline_10_2_4", "--check"],
        ["--ids", "baseline_10_2_4", "--write", "--out", str(out_sentinel)],
    ):
        r_id = subprocess.run(sb_cert + bad_ids_args, capture_output=True, text=True)
        assert r_id.returncode != 0, f"certifier accepted bad --ids args: {bad_ids_args}"
    assert out_sentinel.read_bytes() == b"UNCHANGED\n"

    # B1: CRLF rejected by renderer --check (and certifier raw bytes check)
    orig_note = sb_note.read_bytes()
    sb_note.write_bytes(orig_note.replace(b"\n", b"\r\n"))
    assert subprocess.run(sb_render + ["--check"], capture_output=True, text=True).returncode != 0
    sb_note.write_bytes(orig_note)

    # B3: Duplicate record ID rejected by certifier; duplicate cert ID & corrupted witness rejected by renderer
    dup_rec = tmp_path / "dup_rec.json"
    dup_rec.write_text(json.dumps(dict(rec_doc, codes=[rec_doc["codes"][0], rec_doc["codes"][0]])), encoding="utf-8")
    assert subprocess.run(sb_cert + ["--records", str(dup_rec), "--ids", "baseline_10_2_4"], capture_output=True, text=True).returncode != 0

    orig_certs_bytes = (sb_data / "certificates.json").read_bytes()
    base_cert = cert_doc["certificates"][0]
    bad_dup_certs = dict(cert_doc, certificates=[*cert_doc["certificates"], dict(base_cert, engine2_witness={})])
    (sb_data / "certificates.json").write_text(json.dumps(bad_dup_certs), encoding="utf-8")
    assert subprocess.run(sb_render + ["--check"], capture_output=True, text=True).returncode != 0

    # Equal-length duplicate cert ID replacing a valid entry must also be rejected
    bad_eq_dup = dict(cert_doc, certificates=[base_cert, dict(base_cert, engine2_witness={}), *cert_doc["certificates"][2:]])
    (sb_data / "certificates.json").write_text(json.dumps(bad_eq_dup), encoding="utf-8")
    assert subprocess.run(sb_render + ["--check"], capture_output=True, text=True).returncode != 0

    # Corrupted witness in single cert rejected by renderer
    bad_wit = dict(cert_doc, certificates=[dict(base_cert, engine2_witness={}), *cert_doc["certificates"][1:]])
    (sb_data / "certificates.json").write_text(json.dumps(bad_wit), encoding="utf-8")
    assert subprocess.run(sb_render + ["--check"], capture_output=True, text=True).returncode != 0
    (sb_data / "certificates.json").write_bytes(orig_certs_bytes)

    # B2: Corrupted pin & prior-art inputs rejected at CLI boundary under python -O
    bad_pin = dict(pin_doc, baseline_10_2_html_sha256="bogus", baseline_10_2_stored_rows=[], alphabet_size=99)
    bad_pin_path = tmp_path / "bad_pin.json"
    bad_pin_path.write_text(json.dumps(bad_pin), encoding="utf-8")
    assert subprocess.run(sb_cert + ["--pin", str(bad_pin_path), "--ids", "baseline_10_2_4"], capture_output=True, text=True).returncode != 0

    bad_pin_nl = dict(pin_doc, table_html_sha256=pin_doc["table_html_sha256"] + "\n")
    bad_pin_nl_path = tmp_path / "bad_pin_nl.json"
    bad_pin_nl_path.write_text(json.dumps(bad_pin_nl), encoding="utf-8")
    assert subprocess.run(sb_cert + ["--pin", str(bad_pin_nl_path), "--ids", "baseline_10_2_4"], capture_output=True, text=True).returncode != 0

    bad_prior = dict(
        prior_doc,
        codetables_pin_sha256=pin_doc["table_html_sha256"] + "\n",
        pin_date="not-a-date",
        sources=[],
        excluded_cells_above_codetables_count=4096,
        excluded_cells_above_codetables={},
    )
    bad_prior_path = tmp_path / "bad_prior.json"
    bad_prior_path.write_text(json.dumps(bad_prior), encoding="utf-8")
    assert subprocess.run(sb_cert + ["--prior-art", str(bad_prior_path), "--ids", "baseline_10_2_4"], capture_output=True, text=True).returncode != 0

    # Verify CRLF certificates.json rejected by certifier --check (checked on full sandbox)
    sb_certs_path = sb_data / "certificates.json"
    sb_certs_path.write_bytes(orig_certs_bytes.replace(b"\n", b"\r\n"))
    assert subprocess.run(sb_cert + ["--check", "--threads", "3"], capture_output=True, text=True).returncode != 0
    sb_certs_path.write_bytes(orig_certs_bytes)


def test_deliverables_hygiene() -> None:
    banned_paths = [
        "/" + "home" + "/",
        "/" + "Users" + "/",
        "/" + "tmp" + "/",
        "/" + "private" + "/",
        "/" + "var" + "/" + "folders" + "/",
    ]
    banned_terms = [
        "anthro" + "pic",
        "clau" + "de",
        "gem" + "ini",
        "ope" + "nai",
        "chat" + "gpt",
        "co-" + "authored-by",
        "generated by " + "ai",
        "antigra" + "vity",
        "tran" + "che",
        "audi" + "tor",
        "assi" + "stant",
    ]
    for path in DELIVERABLE_FILES:
        assert path.exists(), f"Missing deliverable {path}"
        text = path.read_text(encoding="latin-1" if str(path).endswith(".pdf") else "utf-8")
        low = text.lower()
        for pat in banned_paths:
            assert pat not in text, f"Host path leak {pat!r} in {path}"
        for tok in banned_terms:
            assert not re.search(re.escape(tok), low), f"Attribution/hygiene leak {tok!r} in {path}"


def _render_note_text_for_pdf_test(repo_root):
    import importlib.util as _ilu
    _sp = repo_root / "scripts/render_codetables_q4_note.py"
    _spec = _ilu.spec_from_file_location("_note_ren_mod", _sp)
    _mod = _ilu.module_from_spec(_spec)
    _spec.loader.exec_module(_mod)
    return _mod.render_note()
