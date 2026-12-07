"""Offline dual-engine verification, brute-force differential fuzz, fail-closed pthread, tamper, and hygiene tests for binary (q=2) Phase 7 records."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data" / "codetables_q2_phase7"
MAC_SRC = REPO_ROOT / "scripts" / "codetables_q2_phase7_macwilliams.c"
MITM_SRC = REPO_ROOT / "scripts" / "codetables_q2_phase7_mitm.c"
FETCH_SCRIPT = REPO_ROOT / "scripts" / "fetch_codetables_q2_phase7_pin.py"
PRIOR_SCRIPT = REPO_ROOT / "scripts" / "build_prior_art_q2_phase7_pin.py"
CERT_SCRIPT = REPO_ROOT / "scripts" / "certify_codetables_q2_phase7.py"
NOTE_SCRIPT = REPO_ROOT / "scripts" / "render_codetables_q2_phase7_note.py"
NOTE_PATH = REPO_ROOT / "docs" / "codetables_q2_phase7_note.pdf"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import certify_codetables_q2_phase7 as cert_mod  # noqa: E402

DELIVERABLE_FILES = [
    DATA_DIR / "codetables_q2_pin.json",
    DATA_DIR / "prior_art_pin.json",
    DATA_DIR / "quantavane_sitemap_pin.xml",
    DATA_DIR / "records.json",
    DATA_DIR / "certificates.json",
    MAC_SRC,
    MITM_SRC,
    FETCH_SCRIPT,
    PRIOR_SCRIPT,
    CERT_SCRIPT,
    NOTE_SCRIPT,
    NOTE_PATH,
    Path(__file__).resolve(),
]


@pytest.fixture(scope="module")
def compiled_engines(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    build_dir = tmp_path_factory.mktemp("q2_phase7_engines")
    return cert_mod.compile_engines(build_dir)


def test_pin_prior_art_and_records_schema() -> None:
    pin = json.loads((DATA_DIR / "codetables_q2_pin.json").read_text(encoding="utf-8"))
    pa = json.loads((DATA_DIR / "prior_art_pin.json").read_text(encoding="utf-8"))
    rec = json.loads((DATA_DIR / "records.json").read_text(encoding="utf-8"))
    certs = json.loads((DATA_DIR / "certificates.json").read_text(encoding="utf-8"))

    assert pin["q_code"] == 4
    assert pin["alphabet_size"] == 2
    assert pin["cell_count"] >= 2200
    assert pa["codetables_pin_sha256"] == pin["table_html_sha256"]
    assert certs["codetables_pin_sha256"] == pin["table_html_sha256"]
    assert len(pa["sources"]) >= 15
    assert pa["direct_seed_count"] >= 150

    codes = rec["codes"]
    baselines = [c for c in codes if c["role"] == "baseline"]
    records = [c for c in codes if c["role"] == "record"]
    assert len(baselines) >= 2
    assert 6 <= len(records) <= 12
    assert len(certs["certificates"]) == len(codes)

    std_imp = pa["standard_propagation_improved_cells"]
    cons_imp = pa["conservative_propagation_improved_cells"]
    nonex = {(x["n"], x["k"]): x["d_upper_proven"] for x in pa["nonexistence_upper_bounds"]}

    seen_ids: set[str] = set()
    for c in codes:
        assert c["id"] not in seen_ids
        seen_ids.add(c["id"])
        key = f"{c['n']},{c['k']}"
        cell = pin["cells"][key]
        ub = min(int(cell["d_upper"]), int(nonex.get((c["n"], c["k"]), cell["d_upper"])))
        if c["role"] == "baseline":
            assert c["d"] >= cell["d_lower"]
        else:
            assert cell["d_lower"] < c["d"] <= ub
            assert std_imp.get(key, 0) < c["d"], f"{c['id']} collides with standard prior-art closure"
            assert cons_imp.get(key, 0) < c["d"], f"{c['id']} collides with conservative prior-art closure"

    violations = cert_mod.verify_mutual_independence(records, n_max=int(pin["n_max"]))
    assert violations == [], f"Primary records are not mutually independent: {violations}"


def test_dual_engine_full_certification_matches_committed(compiled_engines: tuple[Path, Path]) -> None:
    mac_bin, mitm_bin = compiled_engines
    rec = json.loads((DATA_DIR / "records.json").read_text(encoding="utf-8"))
    certs = json.loads((DATA_DIR / "certificates.json").read_text(encoding="utf-8"))
    cert_by_id = {c["id"]: c for c in certs["certificates"]}

    for entry in rec["codes"]:
        fresh = cert_mod.certify_code_entry(entry, mac_bin, mitm_bin, threads=3)
        committed = cert_by_id[entry["id"]]
        for field in (
            "n",
            "k",
            "r",
            "d",
            "pure",
            "min_stab_wt",
            "generator_sha256",
            "symmetry_verified",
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


def test_differential_fuzz_against_brute_force_4n(compiled_engines: tuple[Path, Path]) -> None:
    mac_bin, mitm_bin = compiled_engines
    rng = random.Random(20261204)
    cases = [
        (6, 3),
        (6, 4),
        (6, 5),
        (7, 4),
        (7, 5),
        (7, 6),
        (8, 4),
        (8, 5),
        (8, 6),
        (8, 7),
    ]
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
        cert = cert_mod.certify_code_entry(entry, mac_bin, mitm_bin, threads=2)
        assert cert["engine1_A_full"] == bf_A
        assert cert["engine1_B_below_d"] == bf_B[1:bf_d]
        assert cert["engine1_B_d"] == bf_B[bf_d]
        assert cert["d"] == bf_d
        assert cert["engine2_stab_counts_below_d"] == bf_A[1:bf_d]


def test_negative_tamper_controls(compiled_engines: tuple[Path, Path]) -> None:
    mac_bin, mitm_bin = compiled_engines
    rec = json.loads((DATA_DIR / "records.json").read_text(encoding="utf-8"))
    sample = min(rec["codes"], key=lambda e: int(e["n"]) - int(e["k"]))
    res = cert_mod.run_tamper_controls(sample, mac_bin, mitm_bin)
    assert res["tamper_noncommuting_rejected_python"] is True
    assert res["tamper_noncommuting_rejected_engine1"] is True
    assert res["tamper_noncommuting_rejected_engine2"] is True
    assert res["tamper_dropped_row_dual_engine_match"] is True

    n = int(sample["n"])
    d = int(sample["d"])
    rows = cert_mod.parse_entry_rows(sample)
    rref, piv_cols = cert_mod.verify_gf2_symplectic_and_rank(rows, n)

    # Forged witness #1: non-commuting weight-d vector
    bad_wit = {"weight": d, "x": "1" * d + "0" * (n - d), "z": "0" * n}
    with pytest.raises(ValueError):
        cert_mod.verify_logical_witness(rows, rref, piv_cols, n, bad_wit, d)

    # Forged witness #2: stabilizer generator itself (lies in S)
    gx, gz = rows[0]
    g_wt = sum(1 for a, b in zip(gx, gz, strict=True) if a == "1" or b == "1")
    stab_wit = {"weight": g_wt, "x": gx, "z": gz}
    with pytest.raises(ValueError):
        cert_mod.verify_logical_witness(rows, rref, piv_cols, n, stab_wit, g_wt)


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

    # [[8, 3, 3]]_2-like 5-row valid code (or simple [[10, 4, 3]]_2; use 5 disjoint pairs of XX, ZZ on 10 qubits)
    # Better: 6-row valid stabilizer code on n=10 qubits (needs w=4 for mitm_worker -> d_target=5)
    tiny_rows = [
        ("1100000000", "0000000000"),
        ("0011000000", "0000000000"),
        ("0000110000", "0000000000"),
        ("0000001100", "0000000000"),
        ("0000000011", "0000000000"),
        ("0000000000", "1111111111"),
    ]
    tiny_inp = "\n".join(f"{x} {z}" for x, z in tiny_rows) + "\n"

    # Test BOTH Engine 1 (macwilliams_worker) AND Engine 2 (mitm_worker)
    specs = [
        (MAC_SRC, "macwilliams_nopie", "macwilliams_worker", ["10", "6", "2"]),
        (MITM_SRC, "mitm_nopie", "mitm_worker", ["10", "6", "5", "2"]),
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


def test_note_matches_renderer() -> None:
    proc = subprocess.run(
        [sys.executable, "-O", str(NOTE_SCRIPT), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_b2_b5_n1_n3_hardening_regressions(
    compiled_engines: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    mac_bin, mitm_bin = compiled_engines

    # Zero assert statements in certifier & renderer (python -O invariance)
    for src_path in (CERT_SCRIPT, NOTE_SCRIPT):
        tree = ast.parse(src_path.read_text(encoding="utf-8"))
        assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree)), f"assert found in {src_path}"

    # B5: Both C11 engines reject malformed CLI args (prefix junk, overflow, negative) and trailing matrix tokens
    for bad_mac_args in (["2junk", "1", "1"], ["2", "1x", "1"], ["99999999999", "1", "1"], ["-2", "1", "1"]):
        r = subprocess.run([str(mac_bin), *bad_mac_args], input="10 00\n", text=True, capture_output=True, check=False)
        assert r.returncode != 0, f"macwilliams accepted bad args {bad_mac_args}"
    r_mac_trail = subprocess.run([str(mac_bin), "2", "1", "1"], input="10 00\nextra\n", text=True, capture_output=True, check=False)
    assert r_mac_trail.returncode != 0

    for bad_mitm_args in (["2junk", "1", "1", "1"], ["2", "1", "1x", "1"], ["99999999999", "1", "1", "1"], ["-2", "1", "1", "1"]):
        r = subprocess.run([str(mitm_bin), *bad_mitm_args], input="10 00\n", text=True, capture_output=True, check=False)
        assert r.returncode != 0, f"mitm accepted bad args {bad_mitm_args}"
    r_mitm_trail = subprocess.run([str(mitm_bin), "2", "1", "1", "1"], input="10 00\nextra\n", text=True, capture_output=True, check=False)
    assert r_mitm_trail.returncode != 0

    # B2: Verify previously omitted arXiv triples are present and DOI fixed
    pa = cert_mod.load_json_strict(DATA_DIR / "prior_art_pin.json")
    pin = cert_mod.load_json_strict(DATA_DIR / "codetables_q2_pin.json")
    rec = cert_mod.load_json_strict(DATA_DIR / "records.json")
    certs = cert_mod.load_json_strict(DATA_DIR / "certificates.json")
    assert pa["direct_seed_count"] == 192
    assert pa["standard_propagation_improved_count"] == 194
    assert pa["conservative_propagation_improved_count"] == 257
    src_by_id = {s["id"]: s for s in pa["sources"]}
    assert [49, 19, 8] in src_by_id["arxiv_2410_17754"]["strictly_beating_codes"]
    for t in ([57, 9, 12], [58, 9, 12], [59, 9, 12], [61, 8, 13], [61, 12, 12], [61, 13, 12], [61, 16, 11], [62, 8, 13]):
        assert t in src_by_id["arxiv_2610_36700"]["strictly_beating_codes"]
    assert src_by_id["bartoli_dastbasteh_2012_2025"]["url"] == "https://doi.org/10.1007/s10623-024-01552-1"
    assert src_by_id["bartoli_dastbasteh_2012_2025"]["extraction_mode"] == "manually_transcribed_journal"

    # B2 v3: Cutoff binding, verified archived Quantavane sitemap, and full SHA-256 digests on CertBounds & qLDPC Challenge
    import hashlib
    import re as _re

    for sid in ("brsanch_certbounds", "unitaryfoundation_qldpc_challenge", "quantavane_2026"):
        assert _re.search(r"sha256:[0-9a-f]{64}", str(src_by_id[sid]["pinned_ref"])), sid
    qv_pin = DATA_DIR / "quantavane_sitemap_pin.xml"
    assert qv_pin.is_file()
    qv_sha = hashlib.sha256(qv_pin.read_bytes()).hexdigest()
    assert f"sha256:{qv_sha}" in str(src_by_id["quantavane_2026"]["pinned_ref"])

    bad_out = tmp_path / "should_not_write.json"
    r_cut = subprocess.run(
        [sys.executable, "-O", str(PRIOR_SCRIPT), "--cutoff-date", "1900-01-01", "--out", str(bad_out)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_cut.returncode != 0 and not bad_out.exists()

    bad_sm = tmp_path / "tampered_sitemap.xml"
    bad_sm.write_bytes(b"<urlset></urlset>\n")
    r_sm = subprocess.run(
        [sys.executable, "-O", str(PRIOR_SCRIPT), "--quantavane-sitemap", str(bad_sm), "--out", str(bad_out)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_sm.returncode != 0 and not bad_out.exists()

    # B3: Fetcher parser rejects invalid dates, missing modified date, wrong baseline heading, out-of-domain & duplicate cells
    spec = importlib.util.spec_from_file_location("fetch_q2p7_mod", FETCH_SCRIPT)
    assert spec is not None and spec.loader is not None
    fetch_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fetch_mod)

    for bad_date in ("Last change: 99.99.20245", "Last change: 31.02.2024", "Last change: 23.05.20241"):
        with pytest.raises(ValueError):
            fetch_mod.parse_last_change(bad_date)
    with pytest.raises(ValueError):
        fetch_mod.parse_baseline_binary_matrix("Construction of a [[25, 5, 1]]\nlast modified: 2005-06-24\n", 25, 5, 7)
    with pytest.raises(ValueError):
        fetch_mod.parse_baseline_binary_matrix("Construction of a [[25, 5, 7]]\nno date\n", 25, 5, 7)
    with pytest.raises(ValueError):
        fetch_mod.parse_table_cells('<A title="n=99, k=99">1</A>')
    with pytest.raises(ValueError):
        fetch_mod.parse_table_cells('<A title="n=1, k=0">1</A><A title="n=1, k=0">1</A>')

    # Sandbox for B3 & B4 CLI probes under python -O
    sb = tmp_path / "sandbox"
    for sub in ("scripts", "data/codetables_q2_phase7", "docs"):
        (sb / sub).mkdir(parents=True, exist_ok=True)
    for f in (MAC_SRC, MITM_SRC, CERT_SCRIPT, NOTE_SCRIPT):
        shutil.copy2(f, sb / "scripts" / f.name)
    for f in DATA_DIR.glob("*.json"):
        shutil.copy2(f, sb / "data" / "codetables_q2_phase7" / f.name)
    (sb / "docs" / "codetables_q2_phase7_note.md").write_text(_render_note_text_for_pdf_test(REPO_ROOT), encoding="utf-8")

    sb_cert = [sys.executable, "-O", str(sb / "scripts" / "certify_codetables_q2_phase7.py")]
    sb_render = [sys.executable, "-O", str(sb / "scripts" / "render_codetables_q2_phase7_note.py")]
    sb_data = sb / "data" / "codetables_q2_phase7"
    sb_note = sb / "docs" / "codetables_q2_phase7_note.md"

    # B4: Clean read-only offline replay passes byte-for-byte under python -O
    assert subprocess.run(sb_cert + ["--check", "--threads", "3"], capture_output=True, text=True).returncode == 0
    assert subprocess.run(sb_render + ["--check"], capture_output=True, text=True).returncode == 0

    # B4: Mutually exclusive --check/--write and --ids rejections
    sentinel = tmp_path / "sentinel.json"
    sentinel.write_bytes(b"UNCHANGED\n")
    for bad_flags in (
        ["--check", "--write", "--out", str(sentinel)],
        ["--ids"],
        ["--ids", "missing"],
        ["--ids", "baseline_25_5_7", "missing"],
        ["--ids", "baseline_25_5_7", "baseline_25_5_7"],
        ["--ids", "baseline_25_5_7", "--check"],
        ["--ids", "baseline_25_5_7", "--write", "--out", str(sentinel)],
    ):
        assert subprocess.run(sb_cert + bad_flags, capture_output=True, text=True).returncode != 0, bad_flags
    assert sentinel.read_bytes() == b"UNCHANGED\n"
    assert subprocess.run(sb_render + ["--check", "--write"], capture_output=True, text=True).returncode != 0

    # B4: CRLF rejected by both certifier --check and renderer --check under python -O
    orig_note = sb_note.read_bytes()
    sb_note.write_bytes(orig_note.replace(b"\n", b"\r\n"))
    assert subprocess.run(sb_render + ["--check"], capture_output=True, text=True).returncode != 0
    sb_note.write_bytes(orig_note)

    orig_certs = (sb_data / "certificates.json").read_bytes()
    (sb_data / "certificates.json").write_bytes(orig_certs.replace(b"\n", b"\r\n"))
    assert subprocess.run(sb_cert + ["--check", "--threads", "3"], capture_output=True, text=True).returncode != 0
    (sb_data / "certificates.json").write_bytes(orig_certs)

    # B4: Duplicate cert ID, zero witness, and rows/pauli_rows mismatch rejected by renderer
    bad_dup = dict(certs, certificates=[certs["certificates"][2], *certs["certificates"]])
    (sb_data / "certificates.json").write_text(json.dumps(bad_dup), encoding="utf-8")
    assert subprocess.run(sb_render + ["--check"], capture_output=True, text=True).returncode != 0

    c_zero = json.loads(orig_certs.decode("utf-8"))
    c_zero["certificates"][2]["engine2_witness"].update(x="0" * 41, z="0" * 41, weight=7)
    (sb_data / "certificates.json").write_text(json.dumps(c_zero), encoding="utf-8")
    assert subprocess.run(sb_render + ["--check"], capture_output=True, text=True).returncode != 0
    (sb_data / "certificates.json").write_bytes(orig_certs)

    orig_rec = (sb_data / "records.json").read_bytes()
    rec_mismatch = json.loads(orig_rec.decode("utf-8"))
    rec_mismatch["codes"][0]["pauli_rows"][0] = "I" * 25
    (sb_data / "records.json").write_text(json.dumps(rec_mismatch), encoding="utf-8")
    assert subprocess.run(sb_render + ["--check"], capture_output=True, text=True).returncode != 0
    (sb_data / "records.json").write_bytes(orig_rec)

    # B3: Tampered prior-art & duplicate record rejected under python -O
    orig_pa = (sb_data / "prior_art_pin.json").read_bytes()
    bad_pa = json.loads(orig_pa.decode("utf-8"))
    bad_pa["cutoff_date"] = "2026-99-99\n"
    bad_pa["codetables_pin_sha256"] = "bad\n"
    bad_pa["schema_version"] = 99
    bad_pa["standard_propagation_improved_cells"] = {}
    bad_pa["conservative_propagation_improved_cells"] = {}
    bad_pa["direct_seeds"].append([41, 17, 7])
    (sb_data / "prior_art_pin.json").write_text(json.dumps(bad_pa), encoding="utf-8")
    assert subprocess.run(sb_cert + ["--check", "--threads", "3"], capture_output=True, text=True).returncode != 0
    (sb_data / "prior_art_pin.json").write_bytes(orig_pa)

    dup_rec = json.loads(orig_rec.decode("utf-8"))
    dup_rec["codes"].insert(0, dup_rec["codes"][0])
    (sb_data / "records.json").write_text(json.dumps(dup_rec), encoding="utf-8")
    assert subprocess.run(sb_cert + ["--check", "--threads", "3"], capture_output=True, text=True).returncode != 0
    (sb_data / "records.json").write_bytes(orig_rec)


def test_deliverables_hygiene() -> None:
    banned_paths = [
        "/" + "home" + "/",
        "/" + "Users" + "/",
        "/" + "tmp" + "/",
    ]
    banned_ai = [
        "anthro" + "pic",
        "clau" + "de",
        "gem" + "ini",
        "ope" + "nai",
        "chat" + "gpt",
        "co-" + "authored-by",
        "generated by " + "ai",
        "antigra" + "vity",
    ]
    for path in DELIVERABLE_FILES:
        text = path.read_text(encoding="latin-1" if str(path).endswith(".pdf") else "utf-8")
        low = text.lower()
        for tok in banned_paths:
            assert tok not in text, f"Banned path {tok!r} found in {path}"
        for tok in banned_ai:
            assert tok not in low, f"Banned token {tok!r} found in {path}"


def _render_note_text_for_pdf_test(repo_root):
    import importlib.util as _ilu
    _sp = repo_root / "scripts/render_codetables_q2_phase7_note.py"
    _spec = _ilu.spec_from_file_location("_note_ren_mod", _sp)
    _mod = _ilu.module_from_spec(_spec)
    _spec.loader.exec_module(_mod)
    return _mod.render_note()
