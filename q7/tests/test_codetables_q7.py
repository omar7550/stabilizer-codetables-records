"""Offline dual-engine verification, 49^n differential fuzz, fail-closed pthread, tamper, and hygiene tests for septenary codetables records."""

from __future__ import annotations

import copy
import json
import os
import random
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data" / "codetables_q7"
FETCH_SCRIPT = REPO_ROOT / "scripts" / "fetch_codetables_q7_pin.py"
MAC_SRC = REPO_ROOT / "scripts" / "codetables_q7_macwilliams.c"
MITM_SRC = REPO_ROOT / "scripts" / "codetables_q7_mitm.c"
CERT_SCRIPT = REPO_ROOT / "scripts" / "certify_codetables_q7.py"
NOTE_SCRIPT = REPO_ROOT / "scripts" / "render_codetables_q7_note.py"
NOTE_PATH = REPO_ROOT / "docs" / "codetables_q7_records_note.pdf"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import certify_codetables_q7 as cert_mod  # noqa: E402


DELIVERABLE_FILES = [
    DATA_DIR / "codetables_q7_pin.json",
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
    build_dir = tmp_path_factory.mktemp("q7_engines")
    return cert_mod.compile_engines(build_dir)


def test_gf49_symplectic_isomorphism_and_pin_schema() -> None:
    # Verify exact GF(49) = GF(7)[i]/(i^2 + 1) -> GF(7)^2 symplectic isomorphism on all 49*49 = 2,401 pairs
    for u in range(49):
        ua, ub = u % 7, u // 7
        # Verify Hermitian conjugation (a + b*i)^7 == a - b*i
        p7 = 1
        for _ in range(7):
            p7 = cert_mod.F49_MUL[p7][u]
        assert p7 == cert_mod.F49_CONJ[u]
        for v in range(49):
            va, vb = v % 7, v // 7
            prod = cert_mod.F49_MUL[u][cert_mod.F49_CONJ[v]]
            im = prod // 7
            symp = (ua * vb - ub * va) % 7
            assert symp == (-im) % 7

    pin = json.loads((DATA_DIR / "codetables_q7_pin.json").read_text(encoding="utf-8"))
    prior = json.loads((DATA_DIR / "prior_art_pin.json").read_text(encoding="utf-8"))
    rec = json.loads((DATA_DIR / "records.json").read_text(encoding="utf-8"))
    certs = json.loads((DATA_DIR / "certificates.json").read_text(encoding="utf-8"))

    assert pin["q_code"] == 49
    assert pin["alphabet_size"] == 7
    assert pin["cell_count"] >= 1200
    assert certs["codetables_pin_sha256"] == pin["table_html_sha256"]
    assert prior["codetables_pin_sha256"] == pin["table_html_sha256"]

    codes = rec["codes"]
    baselines = [c for c in codes if c["role"] == "baseline"]
    records = [c for c in codes if c["role"] == "record"]
    assert len(baselines) >= 1
    assert len(records) >= 8
    assert len(certs["certificates"]) == len(codes)

    # Verify stored live baseline [[10, 2, 5]]_7 matches pin byte-for-byte
    base_10_2 = next(c for c in baselines if c["id"] == "baseline_10_2_5")
    assert base_10_2["H_f7"] == pin["baseline_10_2_stored_rows"]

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

    f49_cross_done = False
    for entry in rec["codes"]:
        # Cross-check f49 vs f7 MacWilliams mode on at least one GF(49) record
        cross_check = (
            (not f49_cross_done)
            and entry["role"] == "record"
            and entry.get("G_f49") is not None
            and (entry["n"] - entry["k"]) <= 10
        )
        if cross_check:
            f49_cross_done = True
        fresh = cert_mod.certify_code_entry(
            entry,
            mac_bin,
            mitm_bin,
            threads=3,
            cross_check_f7=cross_check,
        )
        key = f"{fresh['n']},{fresh['k']}"
        pin = json.loads((DATA_DIR / "codetables_q7_pin.json").read_text(encoding="utf-8"))
        cell = pin["cells"][key]
        fresh["codetables_before"] = [cell["d_lower"], cell["d_upper"]]
        fresh["codetables_gain"] = fresh["d"] - cell["d_lower"]
        fresh["exact_optimal_closure"] = fresh["d"] == cell["d_upper"]

        committed = cert_by_id[entry["id"]]
        fresh_det = {k: v for k, v in fresh.items() if k not in ("engine1_seconds", "engine2_seconds")}
        assert fresh_det == committed, f"Certificate mismatch for {entry['id']}"
    assert f49_cross_done, "Expected at least one GF(49) record to run f49 vs f7 cross-check"


def _brute_force_f7_counts(H: list[list[int]], n: int) -> tuple[list[int], list[int]]:
    """Exhaustive 49^n brute-force reference oracle for tiny n <= 3 codes."""
    rref, piv_cols = cert_mod.verify_f7_symplectic_and_rank(H, n)
    stab_hist = [0] * (n + 1)
    dual_hist = [0] * (n + 1)
    for mask in range(49**n):
        t = mask
        x = [0] * n
        z = [0] * n
        wt = 0
        for j in range(n):
            v = t % 49
            t //= 49
            x[j] = v % 7
            z[j] = v // 7
            if v != 0:
                wt += 1
        # Check symplectic commutation with all rows of H
        commutes = True
        for row in H:
            ip = sum(row[j] * z[j] - row[n + j] * x[j] for j in range(n)) % 7
            if ip != 0:
                commutes = False
                break
        if commutes:
            dual_hist[wt] += 1
            if cert_mod.is_in_f7_rowspace(rref, piv_cols, x + z):
                stab_hist[wt] += 1
    return stab_hist, dual_hist


def _sample_random_f7_isotropic(rng: random.Random, n: int, s: int) -> list[list[int]]:
    """Sample a random full-rank isotropic s x 2n matrix over GF(7)."""
    H: list[list[int]] = []
    for _ in range(s):
        for _att in range(200):
            cand = [rng.randrange(7) for _ in range(2 * n)]
            if not any(cand):
                continue
            # Project onto symplectic orthogonal complement of H if needed via random retry for small n
            ok = True
            for row in H:
                ip = sum(row[j] * cand[n + j] - row[n + j] * cand[j] for j in range(n)) % 7
                if ip != 0:
                    ok = False
                    break
            if not ok:
                continue
            rref, _ = cert_mod.rref_f7(H + [cand])
            if len(rref) == len(H) + 1:
                H.append(cand)
                break
        else:
            raise RuntimeError("Could not sample random GF(7) isotropic matrix")
    return H


def test_differential_fuzz_against_49n_brute_force(compiled_engines: tuple[Path, Path]) -> None:
    mac_bin, mitm_bin = compiled_engines
    rng = random.Random(20261204)

    # 1. Test random GF(7)-additive symplectic codes (both even and odd s!) on n = 3 (49^3 = 117,649)
    for s in (1, 2, 3):
        for trial in range(2):
            H = _sample_random_f7_isotropic(rng, n=3, s=s)
            stab_ref, dual_ref = _brute_force_f7_counts(H, n=3)
            inp = "\n".join(" ".join(str(v) for v in row) for row in H) + "\n"

            r_mac = subprocess.run([str(mac_bin), "f7", "3", str(s), "2"], input=inp, text=True, capture_output=True, check=True)
            A = json.loads(r_mac.stdout)["A"]
            B = cert_mod.exact_quantum_macwilliams(A, 3, Q=49)
            assert A == stab_ref
            assert B == dual_ref

            r_mitm = subprocess.run([str(mitm_bin), "3", str(s), "3", "0"], input=inp, text=True, capture_output=True, check=True)
            m_out = json.loads(r_mitm.stdout)
            assert m_out["stab_counts"] == stab_ref[1:]
            assert m_out["logical_counts"] == [dual_ref[w] - stab_ref[w] for w in range(1, 4)]
            d_ref = next((w for w in range(1, 4) if dual_ref[w] > stab_ref[w]), None)
            if d_ref is not None:
                rref, pivs = cert_mod.verify_f7_symplectic_and_rank(H, 3)
                cert_mod.verify_logical_witness(H, rref, pivs, 3, m_out["witness"], d_ref)

    # 2. Test explicit GF(49)-Hermitian self-orthogonal codes on n = 3 (r = 1 -> s = 2, even s)
    # Vector (1, 2, 3) has |1|^2 + |2|^2 + |3|^2 = 1 + 4 + 9 = 14 == 0 (mod 7)!
    # Vector (1 + i, 2 + i, 0) has 2 + 5 = 7 == 0 (mod 7)!
    for G in ([[1, 2, 3]], [[8, 9, 0]]):
        cert_mod.verify_f49_hermitian_and_rank(G, 3)
        H = cert_mod.f49_to_f7_symplectic(G)
        stab_ref, dual_ref = _brute_force_f7_counts(H, n=3)
        inp_f49 = "\n".join(" ".join(str(v) for v in row) for row in G) + "\n"
        inp_f7 = "\n".join(" ".join(str(v) for v in row) for row in H) + "\n"

        A_f49 = json.loads(
            subprocess.run([str(mac_bin), "f49", "3", "1", "2"], input=inp_f49, text=True, capture_output=True, check=True).stdout
        )["A"]
        A_f7 = json.loads(
            subprocess.run([str(mac_bin), "f7", "3", "2", "2"], input=inp_f7, text=True, capture_output=True, check=True).stdout
        )["A"]
        assert A_f49 == stab_ref
        assert A_f7 == stab_ref
        assert cert_mod.exact_quantum_macwilliams(A_f49, 3, Q=49) == dual_ref

        m_out = json.loads(
            subprocess.run([str(mitm_bin), "3", "2", "3", "0"], input=inp_f7, text=True, capture_output=True, check=True).stdout
        )
        assert m_out["stab_counts"] == stab_ref[1:]
        assert m_out["logical_counts"] == [dual_ref[w] - stab_ref[w] for w in range(1, 4)]


def test_negative_controls_forged_witness_and_strict_cli(compiled_engines: tuple[Path, Path]) -> None:
    mac_bin, mitm_bin = compiled_engines
    rec = json.loads((DATA_DIR / "records.json").read_text(encoding="utf-8"))
    sample = rec["codes"][0]
    tamper = cert_mod.run_tamper_controls(sample, mac_bin, mitm_bin)
    assert tamper["tamper_noncommuting_rejected_python"] is True
    assert tamper["tamper_noncommuting_rejected_engine2"] is True
    assert tamper["tamper_dropped_row_dual_engine_match"] is True

    # Forged witness rejection: non-commuting witness AND trivial stabilizer witness must both fail
    n = sample["n"]
    H = (
        cert_mod.f49_to_f7_symplectic(cert_mod.parse_f49_matrix(sample["G_f49"], n))
        if sample.get("G_f49") is not None
        else cert_mod.parse_f7_matrix(sample["H_f7"], n)
    )
    rref, piv_cols = cert_mod.verify_f7_symplectic_and_rank(H, n)
    d = sample["d"]

    # 1. Forged weight-d vector unlikely to commute (adjust first entry until it fails commutation)
    bad_x = [1] * d + [0] * (n - d)
    bad_z = [0] * n
    for val in range(1, 7):
        bad_x[0] = val
        if any(sum(row[j] * bad_z[j] - row[n + j] * bad_x[j] for j in range(n)) % 7 != 0 for row in H):
            break
    with pytest.raises(ValueError):
        cert_mod.verify_logical_witness(H, rref, piv_cols, n, {"weight": d, "x": bad_x, "z": bad_z}, d)

    # 2. Trivial stabilizer row used as witness must be rejected
    stab_row = H[0]
    sx, sz = stab_row[:n], stab_row[n:]
    stab_wt = sum(1 for j in range(n) if sx[j] != 0 or sz[j] != 0)
    with pytest.raises(ValueError, match="stabilizer group"):
        cert_mod.verify_logical_witness(H, rref, piv_cols, n, {"weight": stab_wt, "x": sx, "z": sz}, stab_wt)

    # Strict strtol CLI validation checks on both engines
    for bad_cmd in (
        [str(mac_bin), "f49", "10abc", "2", "1"],
        [str(mac_bin), "f49", "10", "0", "1"],
        [str(mac_bin), "f49", "10", "9", "1"],  # exceeds MAX_F49_ROWS=8
        [str(mac_bin), "f7", "10", "16", "1"],  # exceeds MAX_F7_ROWS=15
        [str(mitm_bin), "10", "8", "10", "1"],  # exceeds MAX_W=9
        [str(mitm_bin), "10", "8x", "5", "1"],
        [str(mitm_bin), "10", "22", "5", "1"],  # exceeds MAX_S=21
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

    exe = tmp_path / "macwilliams_q7_nopie"
    subprocess.run(
        ["gcc", "-std=c11", "-O2", "-fno-inline", "-no-pie", "-pthread", str(MAC_SRC), "-o", str(exe)],
        check=True,
    )
    addr = _symbol_address(exe, "macwilliams_worker")

    # Tiny valid 3-row GF(49) Hermitian self-orthogonal input (n=9, r=3 => 49^3 = 117,649)
    # Each block (1, 2, 3) has 1^2 + 2^2 + 3^2 = 14 == 0 (mod 7)
    tiny_inp = "\n".join(
        [
            "1 2 3 0 0 0 0 0 0",
            "0 0 0 1 2 3 0 0 0",
            "0 0 0 0 0 0 1 2 3",
        ]
    ) + "\n"

    ok = subprocess.run([str(exe), "f49", "9", "3", "2"], input=tiny_inp, text=True, capture_output=True, check=False)
    assert ok.returncode == 0, ok.stderr
    assert json.loads(ok.stdout)["total"] == 49**3

    for fail_after in ("0", "1"):
        env = dict(os.environ, LD_PRELOAD=str(shim_so), FAIL_WORKER_ADDR=addr, FAIL_AFTER=fail_after)
        bad = subprocess.run(
            [str(exe), "f49", "9", "3", "2"],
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


def test_b1_b4_n2_n4_n5_hardening_regressions(
    compiled_engines: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    """Verify B1-B4 and N2/N4/N5 hardening: strict parsing, pin validation, flag conflict, CRLF, and schema types."""
    mac_bin, mitm_bin = compiled_engines

    # B1: oversized decimal 4294967297, attached suffix, and trailing token rejected in all 3 modes
    for mode, args, bad_inputs in (
        ("f49", [str(mac_bin), "f49", "3", "1", "1"], ["4294967297 2 3\n", "1 2 3x\n", "1 2 3 0\n"]),
        ("f7", [str(mac_bin), "f7", "2", "1", "1"], ["4294967297 0 0 0\n", "1 0 0 0z\n", "1 0 0 0 1\n"]),
        ("mitm", [str(mitm_bin), "2", "1", "1", "0"], ["4294967297 0 0 0\n", "1 0 0 0z\n", "1 0 0 0 1\n"]),
    ):
        for payload in bad_inputs:
            r = subprocess.run(args, input=payload, text=True, capture_output=True, check=False)
            assert r.returncode != 0, f"{mode} accepted malformed input {payload!r}"
            assert r.stdout == "", f"{mode} emitted stdout on malformed input {payload!r}"

    # N4: MITM stop-on-first explicitly labels partial final weight vs exhaustive mode
    inp_n2 = "1 0 0 0\n"
    r_stop = subprocess.run([str(mitm_bin), "2", "1", "2", "1"], input=inp_n2, text=True, capture_output=True, check=True)
    d_stop = json.loads(r_stop.stdout)
    assert d_stop["checked_up_to"] == 1
    assert d_stop["exhaustive_up_to"] == 0
    assert d_stop["final_weight_partial"] is True

    r_full = subprocess.run([str(mitm_bin), "2", "1", "2", "0"], input=inp_n2, text=True, capture_output=True, check=True)
    d_full = json.loads(r_full.stdout)
    assert d_full["checked_up_to"] == 2
    assert d_full["exhaustive_up_to"] == 2
    assert d_full["final_weight_partial"] is False

    # B3: fail-closed pin validation & prior-art closure recomputation
    pin = json.loads((DATA_DIR / "codetables_q7_pin.json").read_text(encoding="utf-8"))
    prior = json.loads((DATA_DIR / "prior_art_pin.json").read_text(encoding="utf-8"))
    recs = json.loads((DATA_DIR / "records.json").read_text(encoding="utf-8"))
    ct_cells, excl = cert_mod.validate_q7_pins_and_prior_art(pin, prior, recs)
    assert len(ct_cells) == 1325
    assert len(excl) == 55

    bad_pin_alpha = copy.deepcopy(pin)
    bad_pin_alpha["alphabet_size"] = 8
    with pytest.raises(ValueError):
        cert_mod.validate_q7_pins_and_prior_art(bad_pin_alpha, prior, recs)

    bad_pin_base = copy.deepcopy(pin)
    bad_pin_base["baseline_10_2_stored_rows"][0] = "0" * 20
    with pytest.raises(ValueError):
        cert_mod.validate_q7_pins_and_prior_art(bad_pin_base, prior, recs)

    bad_pin_raw = copy.deepcopy(pin)
    bad_pin_raw["cells"]["13,3"]["raw"] = "6"
    with pytest.raises(ValueError):
        cert_mod.validate_q7_pins_and_prior_art(bad_pin_raw, prior, recs)

    bad_prior_hash = copy.deepcopy(prior)
    bad_prior_hash["codetables_pin_sha256"] = "0" * 64
    with pytest.raises(ValueError):
        cert_mod.validate_q7_pins_and_prior_art(pin, bad_prior_hash, recs)

    bad_prior_clear = copy.deepcopy(prior)
    bad_prior_clear["excluded_cells_above_codetables"] = {}
    with pytest.raises(ValueError):
        cert_mod.validate_q7_pins_and_prior_art(pin, bad_prior_clear, recs)

    no_sha_pin = copy.deepcopy(pin)
    no_sha_prior = copy.deepcopy(prior)
    del no_sha_pin["table_html_sha256"]
    del no_sha_prior["codetables_pin_sha256"]
    with pytest.raises(ValueError):
        cert_mod.validate_q7_pins_and_prior_art(no_sha_pin, no_sha_prior, recs)

    no_date_pin = copy.deepcopy(pin)
    no_date_prior = copy.deepcopy(prior)
    del no_date_pin["table_last_change"]
    del no_date_prior["codetables_last_change"]
    with pytest.raises(ValueError):
        cert_mod.validate_q7_pins_and_prior_art(no_date_pin, no_date_prior, recs)

    nl_sha_pin = copy.deepcopy(pin)
    nl_sha_prior = copy.deepcopy(prior)
    nl_sha_pin["table_html_sha256"] += "\n"
    nl_sha_prior["codetables_pin_sha256"] += "\n"
    with pytest.raises(ValueError):
        cert_mod.validate_q7_pins_and_prior_art(nl_sha_pin, nl_sha_prior, recs)

    nl_date_pin = copy.deepcopy(pin)
    nl_date_prior = copy.deepcopy(prior)
    nl_date_pin["table_last_change"] += "\n"
    nl_date_prior["codetables_last_change"] += "\n"
    with pytest.raises(ValueError):
        cert_mod.validate_q7_pins_and_prior_art(nl_date_pin, nl_date_prior, recs)

    # B4: --check --write must be rejected without modifying stale output
    stale = tmp_path / "stale_certs.json"
    stale.write_bytes(b"stale\n")
    r_both = subprocess.run(
        [sys.executable, str(CERT_SCRIPT), "--check", "--write", "--out", str(stale)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_both.returncode != 0
    assert stale.read_bytes() == b"stale\n"

    # N5: strict integer validation rejects strings, floats, and booleans
    with pytest.raises(ValueError):
        cert_mod.parse_f49_matrix([["1", 2, 3]], 3)  # type: ignore[list-item]
    with pytest.raises(ValueError):
        cert_mod.parse_f49_matrix([[1.0, 2, 3]], 3)  # type: ignore[list-item]
    with pytest.raises(ValueError):
        cert_mod.parse_f49_matrix([[True, 2, 3]], 3)

    H_tiny = [[1, 0, 0, 0]]
    rref_t, piv_t = cert_mod.verify_f7_symplectic_and_rank(H_tiny, 2)
    with pytest.raises(ValueError):
        cert_mod.verify_logical_witness(H_tiny, rref_t, piv_t, 2, {"weight": 1, "x": [0, True], "z": [0, 0]}, 1)
    with pytest.raises(ValueError):
        cert_mod.verify_logical_witness(H_tiny, rref_t, piv_t, 2, {"weight": 1, "x": [0, 1.0], "z": [0, 0]}, 1)

    # N2: byte-exact UTF-8 comparison rejects CRLF-mutated certificate copy
    crlf_cert = tmp_path / "crlf_certs.json"
    crlf_cert.write_bytes((DATA_DIR / "certificates.json").read_bytes().replace(b"\n", b"\r\n"))
    r_crlf = subprocess.run(
        [sys.executable, "-O", str(CERT_SCRIPT), "--check", "--ids", "baseline_10_2_5", "--out", str(crlf_cert)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_crlf.returncode != 0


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
