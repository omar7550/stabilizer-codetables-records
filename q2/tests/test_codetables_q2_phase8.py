"""Comprehensive offline verification, differential fuzz, fail-closed pthread, tamper, replay, and hygiene tests for binary (q=2) Phase 8 records."""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data" / "codetables_q2_phase8"
MAC_SRC = REPO_ROOT / "scripts" / "codetables_q2_phase8_macwilliams.c"
DIRECT_SRC = REPO_ROOT / "scripts" / "codetables_q2_phase8_direct.c"
FETCH_SCRIPT = REPO_ROOT / "scripts" / "fetch_codetables_q2_phase8_pin.py"
PRIOR_SCRIPT = REPO_ROOT / "scripts" / "build_prior_art_q2_phase8_pin.py"
CERT_SCRIPT = REPO_ROOT / "scripts" / "certify_codetables_q2_phase8.py"
NOTE_SCRIPT = REPO_ROOT / "scripts" / "render_codetables_q2_phase8_note.py"
NOTE_PATH = REPO_ROOT / "docs" / "codetables_q2_phase8_note.pdf"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import certify_codetables_q2_phase8 as cert_mod  # noqa: E402
import render_codetables_q2_phase8_note as note_mod  # noqa: E402

NON_TEST_PY_FILES = (
    FETCH_SCRIPT,
    PRIOR_SCRIPT,
    CERT_SCRIPT,
    NOTE_SCRIPT,
)

DELIVERABLE_FILES = (
    DATA_DIR / "codetables_q2_pin.json",
    DATA_DIR / "prior_art_pin.json",
    DATA_DIR / "quantavane_sitemap_pin.xml",
    DATA_DIR / "records.json",
    DATA_DIR / "certificates.json",
    MAC_SRC,
    DIRECT_SRC,
    FETCH_SCRIPT,
    PRIOR_SCRIPT,
    CERT_SCRIPT,
    NOTE_SCRIPT,
    NOTE_PATH,
    Path(__file__).resolve(),
)


@pytest.fixture(scope="module")
def compiled_engines(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    build_dir = tmp_path_factory.mktemp("q2_phase8_engines")
    return cert_mod.compile_engines(build_dir)


def test_zero_ast_assert_in_non_test_python() -> None:
    for path in NON_TEST_PY_FILES:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        asserts = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
        assert len(asserts) == 0, f"Found ast.Assert in {path.name}: lines {[a.lineno for a in asserts]}"


def test_pin_prior_art_and_records_schema() -> None:
    pin = cert_mod.strict_json_load(DATA_DIR / "codetables_q2_pin.json", root=REPO_ROOT)
    pa = cert_mod.strict_json_load(DATA_DIR / "prior_art_pin.json", root=REPO_ROOT)
    rec = cert_mod.strict_json_load(DATA_DIR / "records.json", root=REPO_ROOT)
    certs = cert_mod.strict_json_load(DATA_DIR / "certificates.json", root=REPO_ROOT)

    assert pin["q_code"] == 4
    assert pin["alphabet_size"] == 2
    assert pin["n_min"] == 1 and pin["n_max"] == 128
    assert pin["cell_count"] == 8384
    assert pa["codetables_pin_sha256"] == pin["table_html_sha256"]
    assert certs["codetables_pin_sha256"] == pin["table_html_sha256"]
    assert certs["compiler_flags"] == list(cert_mod.STRICT_CFLAGS)
    assert len(pa["sources"]) >= 22
    assert pa["direct_seed_count"] >= 300

    std_imp, cons_imp, seed_union = cert_mod.validate_pin_prior_and_records(pin, pa, rec)

    codes = rec["codes"]
    baselines = [c for c in codes if c["role"] == "baseline"]
    records = [c for c in codes if c["role"] == "record"]
    assert len(baselines) >= 2
    assert 5 <= len(records) <= 12
    assert len(certs["certificates"]) == len(codes)

    nonex = {(x["n"], x["k"]): x["d_upper_proven"] for x in pa["nonexistence_upper_bounds"]}
    for c in records:
        key = f"{c['n']},{c['k']}"
        cell = pin["cells"][key]
        ub = min(cell["d_upper"], nonex.get((c["n"], c["k"]), cell["d_upper"]))
        assert cell["d_lower"] < c["d"] <= ub
        assert key in pin["candidate_cell_pages"]
        assert not any(sn == c["n"] and sk == c["k"] and sd >= c["d"] for (sn, sk, sd) in seed_union)
        assert std_imp.get(key, 0) < c["d"], f"{c['id']} collides with standard prior-art closure"
        assert cons_imp.get(key, 0) < c["d"], f"{c['id']} collides with conservative prior-art closure"

    violations = cert_mod.verify_mutual_independence(records, n_max=pin["n_max"])
    assert violations == [], f"Primary records are not mutually independent: {violations}"


def test_full_dual_engine_replay_under_O() -> None:
    proc = subprocess.run(
        [sys.executable, "-O", "-W", "error", str(CERT_SCRIPT), "--replay", "--threads", "4"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + "\n" + proc.stderr
    assert "DUAL-ENGINE REPLAY PASS" in proc.stdout


def test_note_matches_renderer_under_O() -> None:
    proc = subprocess.run(
        [sys.executable, "-O", "-W", "error", str(NOTE_SCRIPT), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + "\n" + proc.stderr
    assert "CHECK PASS" in proc.stdout


def _brute_force_4n_oracle(rows: list[tuple[str, str]], n: int) -> tuple[list[int], list[int], int]:
    rref, piv_cols = cert_mod.verify_gf2_symplectic_and_rank(rows, n)
    masks = cert_mod.rows_to_int_masks(rows)
    A = [0] * (n + 1)
    B = [0] * (n + 1)
    lim = 1 << n
    for vx in range(lim):
        for vz in range(lim):
            comm = True
            for rx, rz in masks:
                if ((rx & vz) ^ (rz & vx)).bit_count() & 1:
                    comm = False
                    break
            if not comm:
                continue
            w = (vx | vz).bit_count()
            B[w] += 1
            if cert_mod.in_rowspace_gf2(vx | (vz << n), rref, piv_cols):
                A[w] += 1
    d = next(w for w in range(1, n + 1) if B[w] > A[w])
    return A, B, d


def _random_stabilizer_code(n: int, r: int, rng: random.Random) -> list[tuple[str, str]]:
    for _ in range(500):
        masks: list[tuple[int, int]] = []
        basis: dict[int, int] = {}
        ok = True
        for _ in range(r):
            found = False
            for _ in range(300):
                vx = rng.randrange(0, 1 << n)
                vz = rng.randrange(0, 1 << n)
                if vx == 0 and vz == 0:
                    continue
                if any(((vx & rz) ^ (vz & rx)).bit_count() & 1 for rx, rz in masks):
                    continue
                v = vx | (vz << n)
                tmp = v
                while tmp:
                    b = tmp.bit_length() - 1
                    if b in basis:
                        tmp ^= basis[b]
                    else:
                        basis[b] = tmp
                        masks.append((vx, vz))
                        found = True
                        break
                if found:
                    break
            if not found:
                ok = False
                break
        if ok and len(masks) == r:
            rows = []
            for vx, vz in masks:
                xs = "".join("1" if (vx >> i) & 1 else "0" for i in range(n))
                zs = "".join("1" if (vz >> i) & 1 else "0" for i in range(n))
                rows.append((xs, zs))
            return rows
    raise RuntimeError(f"Failed to generate random stabilizer code n={n}, r={r}")


def test_differential_fuzz_against_brute_force_4n_and_high_limb(compiled_engines: tuple[Path, Path]) -> None:
    mac_bin, direct_bin = compiled_engines
    rng = random.Random(20261207)
    cases = [(6, 3), (6, 4), (6, 5), (7, 4), (7, 5), (7, 6), (8, 5), (8, 6), (8, 7)]
    for idx, (n, r) in enumerate(cases):
        rows = _random_stabilizer_code(n, r, rng)
        bf_A, bf_B, bf_d = _brute_force_4n_oracle(rows, n)
        entry = {
            "id": f"fuzz_{idx}_{n}_{r}",
            "role": "fuzz",
            "n": n,
            "k": n - r,
            "d": bf_d,
            "rows": [{"x": x, "z": z} for x, z in rows],
        }
        cert, _, _ = cert_mod.certify_code_entry(entry, mac_bin, direct_bin, threads=2)
        assert cert["engine1_A_full"] == bf_A
        assert cert["engine1_B_below_d"] == bf_B[1:bf_d]
        assert cert["engine1_B_d"] == bf_B[bf_d]
        assert cert["d"] == bf_d
        assert cert["engine2_stab_counts_below_d"] == bf_A[1:bf_d]

    # High-limb boundary check (n = 70): embed [[5,1,3]]_2 straddling qubits 62..66 inside n=70
    # plus 2 disjoint [[5,1,3]]_2 blocks at 0..4 and 65..69 -> total n=70, r=12 (d=1 on unconstrained middle,
    # so test exact A_w convolution and d=1 witness across the 64-bit limb boundary!)
    five_q = [
        ("10010", "01100"),
        ("01001", "00110"),
        ("10100", "00011"),
        ("01010", "10001"),
    ]
    n_hi = 70
    hi_rows: list[tuple[str, str]] = []
    for off in (0, 62):
        for fx, fz in five_q:
            xs = ["0"] * n_hi
            zs = ["0"] * n_hi
            for j in range(5):
                xs[off + j] = fx[j]
                zs[off + j] = fz[j]
            hi_rows.append(("".join(xs), "".join(zs)))
    # Expected A for tensor product of two [[5,1,3]] codes (each has A_0=1, A_4=15)
    exp_A = [0] * (n_hi + 1)
    exp_A[0] = 1
    exp_A[4] = 30
    exp_A[8] = 225
    hi_entry = {
        "id": "fuzz_high_limb_70",
        "role": "fuzz",
        "n": n_hi,
        "k": n_hi - 8,
        "d": 1,
        "rows": [{"x": x, "z": z} for x, z in hi_rows],
    }
    hi_cert, _, _ = cert_mod.certify_code_entry(hi_entry, mac_bin, direct_bin, threads=2)
    assert hi_cert["engine1_A_full"] == exp_A
    assert hi_cert["d"] == 1


def test_negative_tamper_controls(compiled_engines: tuple[Path, Path]) -> None:
    mac_bin, direct_bin = compiled_engines
    rec = cert_mod.strict_json_load(DATA_DIR / "records.json", root=REPO_ROOT)
    sample = min(rec["codes"], key=lambda e: e["n"] - e["k"])
    res = cert_mod.run_tamper_controls(sample, mac_bin, direct_bin)
    assert res["tamper_noncommuting_rejected_python"] is True
    assert res["tamper_noncommuting_rejected_engine1"] is True
    assert res["tamper_noncommuting_rejected_engine2"] is True
    assert res["tamper_dropped_row_dual_engine_match"] is True

    n = sample["n"]
    d = sample["d"]
    rows = cert_mod.parse_entry_rows(sample)
    rref, piv_cols = cert_mod.verify_gf2_symplectic_and_rank(rows, n)

    bad_wit = {"weight": d, "x": "1" * d + "0" * (n - d), "z": "0" * n}
    with pytest.raises(ValueError):
        cert_mod.verify_logical_witness(rows, rref, piv_cols, n, bad_wit, d)

    gx, gz = rows[0]
    g_wt = sum(1 for a, b in zip(gx, gz, strict=True) if a == "1" or b == "1")
    stab_wit = {"weight": g_wt, "x": gx, "z": gz}
    with pytest.raises(ValueError):
        cert_mod.verify_logical_witness(rows, rref, piv_cols, n, stab_wit, g_wt)

    # C1 / C2 malformed CLI & trailing input rejection
    for bad_mac_args in (["2junk", "1", "1"], ["2", "1x", "1"], ["99999999999", "1", "1"], ["-2", "1", "1"], ["129", "1", "1"]):
        r = subprocess.run([str(mac_bin), *bad_mac_args], input="10 00\n", text=True, capture_output=True, check=False)
        assert r.returncode != 0
    assert subprocess.run([str(mac_bin), "2", "1", "1"], input="10 00\nextra\n", text=True, capture_output=True, check=False).returncode != 0

    for bad_dir_args in (["2junk", "1", "1", "1"], ["2", "1", "1x", "1"], ["99999999999", "1", "1", "1"], ["-2", "1", "1", "1"], ["129", "1", "1", "1"]):
        r = subprocess.run([str(direct_bin), *bad_dir_args], input="10 00\n", text=True, capture_output=True, check=False)
        assert r.returncode != 0
    assert subprocess.run([str(direct_bin), "2", "1", "1", "1"], input="10 00\nextra\n", text=True, capture_output=True, check=False).returncode != 0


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

    tiny_rows = [
        ("1100000000", "0000000000"),
        ("0011000000", "0000000000"),
        ("0000110000", "0000000000"),
        ("0000001100", "0000000000"),
        ("0000000011", "0000000000"),
        ("0000000000", "1111111111"),
    ]
    tiny_inp = "\n".join(f"{x} {z}" for x, z in tiny_rows) + "\n"

    specs = [
        (MAC_SRC, "macwilliams_nopie", "macwilliams_worker", ["10", "6", "2"]),
        (DIRECT_SRC, "direct_nopie", "direct_mitm_worker", ["10", "6", "5", "2"]),
    ]
    for src, exe_name, sym, argv in specs:
        exe = tmp_path / exe_name
        subprocess.run(
            ["gcc", "-std=c11", "-O2", "-fno-inline", "-no-pie", "-pthread", str(src), "-o", str(exe)],
            check=True,
        )
        addr = _symbol_address(exe, sym)
        ok = subprocess.run([str(exe), *argv], input=tiny_inp, text=True, capture_output=True, check=False)
        assert ok.returncode == 0, ok.stderr

        for fail_after in ("0", "1"):
            env = dict(os.environ, LD_PRELOAD=str(shim_so), FAIL_WORKER_ADDR=addr, FAIL_AFTER=fail_after)
            bad = subprocess.run(
                [str(exe), *argv],
                input=tiny_inp,
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )
            assert bad.returncode != 0, f"{sym} fail_after={fail_after}: exited 0 despite EAGAIN"
            assert f"pthread_create failed for {sym}" in bad.stderr
            assert bad.stdout.strip() == "", f"{sym} fail_after={fail_after}: partial stdout: {bad.stdout!r}"


def test_replay_completeness_and_boolean_coercion_rejections(tmp_path: Path) -> None:
    pin = cert_mod.strict_json_load(DATA_DIR / "codetables_q2_pin.json", root=REPO_ROOT)
    pa = cert_mod.strict_json_load(DATA_DIR / "prior_art_pin.json", root=REPO_ROOT)
    rec = cert_mod.strict_json_load(DATA_DIR / "records.json", root=REPO_ROOT)
    certs = cert_mod.strict_json_load(DATA_DIR / "certificates.json", root=REPO_ROOT)

    # 1. Deleting any single record or baseline MUST fail validation / replay
    for idx in range(len(rec["codes"])):
        dropped = copy.deepcopy(rec)
        dropped["codes"].pop(idx)
        with pytest.raises(ValueError):
            cert_mod.validate_pin_prior_and_records(pin, pa, dropped, enforce_expected_portfolio=True)

    # 2. Boolean-for-integer coercion (True for 1, False for 0) MUST fail _strict_type_eq & replay
    assert not cert_mod._strict_type_eq(False, 0)
    assert not cert_mod._strict_type_eq(True, 1)

    bad_pin = copy.deepcopy(pin)
    bad_pin["schema_version"] = True
    with pytest.raises(ValueError):
        cert_mod.validate_pin_prior_and_records(bad_pin, pa, rec)

    bad_certs = copy.deepcopy(certs)
    bad_certs["schema_version"] = True
    bad_certs_path = tmp_path / "bad_certs_bool.json"
    bad_certs_path.write_text(json.dumps(bad_certs, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    with pytest.raises(ValueError, match="Type-sensitive replay mismatch"):
        cert_mod.main(["--replay", "--out", str(bad_certs_path), "--threads", "4"])

    bad_certs2 = copy.deepcopy(certs)
    bad_certs2["certificates"][0]["engine2_logical_counts_below_d"][0] = False
    bad_certs2_path = tmp_path / "bad_certs_bool2.json"
    bad_certs2_path.write_text(json.dumps(bad_certs2, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    with pytest.raises(ValueError, match="Type-sensitive replay mismatch"):
        cert_mod.main(["--replay", "--out", str(bad_certs2_path), "--threads", "4"])


def test_substituted_baseline_and_malformed_certificate_rejections() -> None:
    pin = cert_mod.strict_json_load(DATA_DIR / "codetables_q2_pin.json", root=REPO_ROOT)
    pa = cert_mod.strict_json_load(DATA_DIR / "prior_art_pin.json", root=REPO_ROOT)
    rec = cert_mod.strict_json_load(DATA_DIR / "records.json", root=REPO_ROOT)
    certs = cert_mod.strict_json_load(DATA_DIR / "certificates.json", root=REPO_ROOT)

    # 1. Substituting baseline_22_9_5 (or mutating baseline_25_5_7 d) MUST fail validation
    sub_base = copy.deepcopy(rec)
    b22_idx = next(i for i, e in enumerate(sub_base["codes"]) if e["id"] == "baseline_22_9_5")
    sub_base["codes"][b22_idx]["rows"][0] = sub_base["codes"][b22_idx]["rows"][1]
    sub_base["codes"][b22_idx]["pauli_rows"][0] = sub_base["codes"][b22_idx]["pauli_rows"][1]
    with pytest.raises(ValueError, match="substituted baseline rejected"):
        cert_mod.validate_pin_prior_and_records(pin, pa, sub_base, enforce_expected_portfolio=True)

    sub_base_d = copy.deepcopy(rec)
    b25_idx = next(i for i, e in enumerate(sub_base_d["codes"]) if e["id"] == "baseline_25_5_7")
    sub_base_d["codes"][b25_idx]["d"] = 6
    with pytest.raises(ValueError, match="parameter mismatch"):
        cert_mod.validate_pin_prior_and_records(pin, pa, sub_base_d, enforce_expected_portfolio=True)

    # 2. Malformed certificate fields MUST fail render_codetables_q2_phase8_note._validate_certificates_for_render
    std_imp, cons_imp, seed_union = cert_mod.validate_pin_prior_and_records(pin, pa, rec)
    for mutator in (
        lambda d: d.__setitem__("expected_record_count", True),
        lambda d: d["tamper_controls"].__setitem__("tamper_noncommuting_rejected_engine1", False),
        lambda d: d["certificates"][0].__setitem__("symmetry_verified", False),
        lambda d: d["certificates"][0]["engine1_A_full"].__setitem__(0, 0),
        lambda d: d["certificates"][0]["engine2_witness"].__setitem__("extra", 1),
    ):
        mal = copy.deepcopy(certs)
        mutator(mal)
        with pytest.raises(ValueError):
            note_mod._validate_certificates_for_render(pin, pa, rec, mal, std_imp, cons_imp, seed_union)

    # 3. B1: Deleting symmetry or setting vacuous symmetry on rec_90_60_7 MUST fail validation and note check
    del_sym = copy.deepcopy(rec)
    r90_idx = next(i for i, e in enumerate(del_sym["codes"]) if e["id"] == "rec_90_60_7")
    del del_sym["codes"][r90_idx]["symmetry"]
    with pytest.raises(ValueError, match="missing required symmetry"):
        cert_mod.validate_pin_prior_and_records(pin, pa, del_sym, enforce_expected_portfolio=True)

    vac_sym = copy.deepcopy(rec)
    vac_sym["codes"][r90_idx]["symmetry"]["cycle_len"] = 1
    with pytest.raises(ValueError, match="invalid symmetry geometry"):
        cert_mod.validate_pin_prior_and_records(pin, pa, vac_sym, enforce_expected_portfolio=True)

    bad_lbl = copy.deepcopy(rec)
    bad_lbl["codes"][r90_idx]["symmetry_label"] = "forged label"
    with pytest.raises(ValueError, match="symmetry_label mismatch"):
        note_mod._validate_certificates_for_render(pin, pa, bad_lbl, certs, std_imp, cons_imp, seed_union)

    # 4. N4: Forged cell-page URL or altered cutoff_date MUST fail validation
    bad_url_pin = copy.deepcopy(pin)
    bad_url_pin["candidate_cell_pages"]["62,35"]["url"] = "https://example.invalid/forged"
    with pytest.raises(ValueError, match="URL mismatch"):
        cert_mod.validate_pin_prior_and_records(bad_url_pin, pa, rec)

    bad_cut_pa = copy.deepcopy(pa)
    bad_cut_pa["cutoff_date"] = "2026-01-01"
    with pytest.raises(ValueError, match="cutoff_date mismatch"):
        cert_mod.validate_pin_prior_and_records(pin, bad_cut_pa, rec)

    # 5. B2 & N2: Direct engine MUST reject out-of-capacity (n=128, r=1, d_target=12) and both engines reject CR/CRLF
    with tempfile.TemporaryDirectory(prefix="p8_b2_") as td:
        mac_bin, dir_bin = cert_mod.compile_engines(Path(td))
        r_b2 = subprocess.run(
            [str(dir_bin), "128", "1", "12", "1"],
            input=("1" + "0" * 127) + " " + ("0" * 128) + "\n",
            text=True,
            capture_output=True,
            check=False,
        )
        assert r_b2.returncode == 2 and "exceed exact uint64 counter" in r_b2.stderr
        assert "runtime error" not in r_b2.stderr

        for bin_path, args in ((mac_bin, ["2", "1", "1"]), (dir_bin, ["2", "1", "1", "1"])):
            r_cr = subprocess.run(
                [str(bin_path), *args],
                input=b"10 00\r\n",
                capture_output=True,
                check=False,
            )
            assert r_cr.returncode == 2, f"{bin_path.name} accepted CRLF input"


def test_strict_json_symlink_cr_nul_and_parser_negative_controls(tmp_path: Path) -> None:
    # 1. Duplicate JSON keys, floats, NaN/Infinity rejected
    dup = tmp_path / "dup.json"
    dup.write_text('{"a": 1, "a": 2}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate JSON key"):
        cert_mod.strict_json_load(dup)

    for payload in ('{"x": NaN}\n', '{"x": Infinity}\n'):
        p = tmp_path / "const.json"
        p.write_text(payload, encoding="utf-8")
        with pytest.raises(ValueError, match="Disallowed JSON constant"):
            cert_mod.strict_json_load(p)

    for idx, payload in enumerate(('{"x": 1.2}\n', '{"x": 1e3}\n')):
        p = tmp_path / f"flt_{idx}.json"
        p.write_text(payload, encoding="utf-8")
        with pytest.raises(ValueError, match="Floating-point JSON number rejected"):
            cert_mod.strict_json_load(p)

    # 2. Bare CR, CRLF, and NUL rejected
    for idx, raw in enumerate((b'{"a": 1}\r\n', b'{"a": 1}\r', b'{"a": 1}\x00\n')):
        p = tmp_path / f"bad_{idx}.json"
        p.write_bytes(raw)
        with pytest.raises(ValueError):
            cert_mod.strict_json_load(p)

    # 3. Leaf symlink AND leading directory symlink rejected
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    real_json = real_dir / "real.json"
    real_json.write_text('{"ok": true}\n', encoding="utf-8")

    leaf_link = tmp_path / "leaf.json"
    leaf_link.symlink_to(real_json)
    dir_link = tmp_path / "dir_link"
    dir_link.symlink_to(real_dir)

    for bad_path in (leaf_link, dir_link / "real.json"):
        with pytest.raises(ValueError, match="Symlink"):
            cert_mod.strict_json_load(bad_path)
        with pytest.raises(ValueError, match="Symlink"):
            cert_mod.sha256_file_strict(bad_path)

    # 4. Fetcher & prior-art negative parser checks
    spec = importlib.util.spec_from_file_location("fetch_q2p8_mod", FETCH_SCRIPT)
    assert spec is not None and spec.loader is not None
    fetch_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fetch_mod)

    for bad_date in ("Last change: 99.99.20245", "Last change: 31.02.2024", "Last change: 23.05.20241"):
        with pytest.raises(ValueError):
            fetch_mod.parse_last_change(bad_date)
    with pytest.raises(ValueError):
        fetch_mod.parse_baseline_binary_matrix("Construction of a [[25, 5, 1]]\nlast modified: 2005-06-24\n", 25, 5, 7)
    with pytest.raises(ValueError):
        fetch_mod.parse_table_cells('<A title="n=129, k=1">1</A>')

    # 5. Renderer rejects CRLF on note in sandbox
    sb = tmp_path / "sandbox"
    for sub in ("scripts", "data/codetables_q2_phase8", "docs"):
        (sb / sub).mkdir(parents=True, exist_ok=True)
    for f in (MAC_SRC, DIRECT_SRC, CERT_SCRIPT, NOTE_SCRIPT):
        shutil.copy2(f, sb / "scripts" / f.name)
    for f in DATA_DIR.glob("*.json"):
        shutil.copy2(f, sb / "data" / "codetables_q2_phase8" / f.name)
    sb_note = sb / "docs" / "codetables_q2_phase8_note.md"
    sb_note.write_bytes(note_mod.render_note().encode("utf-8").replace(b"\n", b"\r\n"))
    r_crlf = subprocess.run(
        [sys.executable, "-O", str(sb / "scripts" / NOTE_SCRIPT.name), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_crlf.returncode != 0

    # 6. Prior-art script refuses mismatched cutoff date and tampered sitemap
    bad_out = tmp_path / "should_not_write.json"
    r_cut = subprocess.run(
        [sys.executable, "-O", str(PRIOR_SCRIPT), "--cutoff-date", "1900-01-01", "--out", str(bad_out)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_cut.returncode != 0 and not bad_out.exists()

    qv_pin = DATA_DIR / "quantavane_sitemap_pin.xml"
    pa = cert_mod.strict_json_load(DATA_DIR / "prior_art_pin.json", root=REPO_ROOT)
    src_by_id = {s["id"]: s for s in pa["sources"]}
    qv_sha = hashlib.sha256(qv_pin.read_bytes()).hexdigest()
    assert f"sha256:{qv_sha}" in str(src_by_id["quantavane_2026"]["pinned_ref"])


def test_hygiene_no_leaks_cr_nul_or_symlinks() -> None:
    forbidden_patterns = (
        re.compile(r"Co-Authored-" + r"By"),
        re.compile(r"\btr_[0-9a-f]{12}\b"),
        re.compile(r"/tmp" + r"/"),
        re.compile(r"/Users" + r"/"),
        re.compile(r"/home" + r"/"),
    )
    for path in DELIVERABLE_FILES:
        cert_mod.reject_symlinks(path, root=REPO_ROOT)
        assert path.is_file(), f"Missing deliverable: {path.name}"
        raw = path.read_bytes()
        if path.suffix == ".pdf":
            assert raw.startswith(b"%PDF-") and len(raw) >= 1024, f"Invalid PDF deliverable: {path.name}"
            continue
        assert b"\r" not in raw, f"CR/CRLF forbidden in {path.name}"
        assert b"\x00" not in raw, f"NUL byte forbidden in {path.name}"
        text = raw.decode("utf-8")
        for pat in forbidden_patterns:
            assert pat.search(text) is None, f"Disallowed pattern {pat.pattern!r} leaked into {path.name}"
