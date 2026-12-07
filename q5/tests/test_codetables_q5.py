"""Offline dual-engine verification, differential fuzz, fail-closed pthread, tamper, and hygiene tests for quinary codetables records."""

from __future__ import annotations

import copy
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
DATA_DIR = REPO_ROOT / "data" / "codetables_q5"
MAC_SRC = REPO_ROOT / "scripts" / "codetables_q5_macwilliams.c"
MITM_SRC = REPO_ROOT / "scripts" / "codetables_q5_mitm.c"
FETCH_SCRIPT = REPO_ROOT / "scripts" / "fetch_codetables_q5_pin.py"
CERT_SCRIPT = REPO_ROOT / "scripts" / "certify_codetables_q5.py"
NOTE_SCRIPT = REPO_ROOT / "scripts" / "render_codetables_q5_note.py"
NOTE_PATH = REPO_ROOT / "docs" / "codetables_q5_records_note.pdf"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import certify_codetables_q5 as cert_mod  # noqa: E402
import fetch_codetables_q5_pin as fetch_mod  # noqa: E402


DELIVERABLE_FILES = [
    DATA_DIR / "codetables_q5_pin.json",
    DATA_DIR / "prior_art_pin.json",
    DATA_DIR / "records.json",
    DATA_DIR / "certificates.json",
    MAC_SRC,
    MITM_SRC,
    FETCH_SCRIPT,
    CERT_SCRIPT,
    NOTE_SCRIPT,
    NOTE_PATH,
    Path(__file__).resolve(),
]


@pytest.fixture(scope="module")
def compiled_engines(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    build_dir = tmp_path_factory.mktemp("q5_engines")
    return cert_mod.compile_engines(build_dir)


def test_pin_prior_art_and_records_schema() -> None:
    pin = json.loads((DATA_DIR / "codetables_q5_pin.json").read_text(encoding="utf-8"))
    prior = json.loads((DATA_DIR / "prior_art_pin.json").read_text(encoding="utf-8"))
    rec = json.loads((DATA_DIR / "records.json").read_text(encoding="utf-8"))
    certs = json.loads((DATA_DIR / "certificates.json").read_text(encoding="utf-8"))

    assert pin["q_code"] == 25
    assert pin["alphabet_size"] == 5
    assert pin["cell_count"] >= 1300
    assert certs["codetables_pin_sha256"] == pin["table_html_sha256"]
    assert prior["codetables_pin_sha256"] == pin["table_html_sha256"]

    blocked = prior["post2024_improved_cells_le_50"]
    codes = rec["codes"]
    baselines = [c for c in codes if c["role"] == "baseline"]
    records = [c for c in codes if c["role"] == "record"]
    assert len(baselines) >= 1
    assert len(records) >= 8
    assert len(certs["certificates"]) == len(codes)

    seen_ids = set()
    seen_nk = set()
    for c in codes:
        assert c["id"] not in seen_ids
        seen_ids.add(c["id"])
        key = f"{c['n']},{c['k']}"
        cell = pin["cells"][key]
        if c["role"] == "baseline":
            assert c["d"] == cell["d_lower"]
            assert c["H_f5"] == pin["baseline_H_f5"]
        else:
            assert key not in seen_nk, f"Duplicate record cell {key}"
            seen_nk.add(key)
            assert cell["d_lower"] < c["d"] <= cell["d_upper"]
            if key in blocked:
                assert c["d"] > blocked[key]["post2024_d_lower"], (
                    f"Record {c['id']} collides with post-2024 prior art: {blocked[key]}"
                )


def test_dual_engine_full_certification_matches_committed(compiled_engines: tuple[Path, Path]) -> None:
    mac_bin, mitm_bin = compiled_engines
    rec = json.loads((DATA_DIR / "records.json").read_text(encoding="utf-8"))
    certs = json.loads((DATA_DIR / "certificates.json").read_text(encoding="utf-8"))
    cert_by_id = {c["id"]: c for c in certs["certificates"]}

    f25_checked = False
    for entry in rec["codes"]:
        # Cross-check f25 vs f5 MacWilliams on at least one GF(25)-linear record with s <= 12
        cross_f5 = (not f25_checked) and (entry.get("G_f25") is not None) and (entry["n"] - entry["k"] <= 12)
        if cross_f5:
            f25_checked = True
        fresh = cert_mod.certify_code_entry(
            entry,
            mac_bin,
            mitm_bin,
            threads=3,
            cross_check_f5=cross_f5,
        )
        committed = cert_by_id[entry["id"]]
        for field in (
            "n",
            "k",
            "s",
            "d",
            "f25_linear",
            "pure",
            "generator_sha256",
            "engine1_total_stabilizers",
            "engine1_A_below_d",
            "engine1_B_below_d",
            "engine1_A_d",
            "engine1_B_d",
            "engine1_logicals_at_d",
            "engine1_A_full",
            "engine2_stab_counts_below_d",
            "engine2_logical_counts_below_d",
            "engine2_witness",
            "dual_engine_agreement",
        ):
            assert fresh[field] == committed[field], f"{entry['id']} mismatch on {field}"

        # Independently validate committed engine2_witness directly against H_f5
        n = entry["n"]
        H = (
            cert_mod.f25_to_f5_symplectic(cert_mod.parse_f25_matrix(entry["G_f25"], n))
            if entry.get("G_f25") is not None
            else cert_mod.parse_f5_matrix(entry["H_f5"], n)
        )
        rref, piv_cols = cert_mod.verify_f5_symplectic_and_rank(H, n)
        cert_mod.verify_logical_witness(H, rref, piv_cols, n, committed["engine2_witness"], entry["d"])
    assert f25_checked, "Expected at least one f25 vs f5 MacWilliams cross-check"


def test_differential_fuzz_vs_bruteforce_25n(compiled_engines: tuple[Path, Path]) -> None:
    """Differential test of Engine 1 (f5 & f25) and Engine 2 against brute-force 25^n enumeration."""
    mac_bin, mitm_bin = compiled_engines
    rng = random.Random(20261204)

    # 1. Random GF(5)-additive symplectic codes on n=4 (both even and odd s in {1, 2, 3, 4})
    n = 4
    for s in (1, 2, 3, 4):
        rows: list[list[int]] = []
        while len(rows) < s:
            cand = [rng.randrange(5) for _ in range(2 * n)]
            if all(v == 0 for v in cand):
                continue
            if any(sum(r[j] * cand[n + j] - r[n + j] * cand[j] for j in range(n)) % 5 != 0 for r in rows):
                continue
            rref, _ = cert_mod.rref_f5(rows + [cand])
            if len(rref) == len(rows) + 1:
                rows.append(cand)

        bf_A = [0] * (n + 1)
        for mask in range(5**s):
            vec = [0] * (2 * n)
            t = mask
            for i in range(s):
                c = t % 5
                t //= 5
                if c:
                    for col in range(2 * n):
                        vec[col] = (vec[col] + c * rows[i][col]) % 5
            wt = sum(1 for j in range(n) if vec[j] or vec[n + j])
            bf_A[wt] += 1

        bf_B = [0] * (n + 1)
        for mask in range(25**n):
            vec = [0] * (2 * n)
            t = mask
            for j in range(n):
                val = t % 25
                t //= 25
                vec[j] = val % 5
                vec[n + j] = val // 5
            if all(sum(r[j] * vec[n + j] - r[n + j] * vec[j] for j in range(n)) % 5 == 0 for r in rows):
                wt = sum(1 for j in range(n) if vec[j] or vec[n + j])
                bf_B[wt] += 1

        inp = "\n".join(" ".join(map(str, r)) for r in rows) + "\n"
        out_mac = json.loads(
            subprocess.run([str(mac_bin), "f5", str(n), str(s), "2"], input=inp, text=True, capture_output=True, check=True).stdout
        )
        out_mitm = json.loads(
            subprocess.run([str(mitm_bin), str(n), str(s), str(n), "0"], input=inp, text=True, capture_output=True, check=True).stdout
        )
        assert out_mac["A"] == bf_A
        assert cert_mod.exact_quantum_macwilliams(out_mac["A"], n, Q=25) == bf_B
        assert out_mitm["stab_counts"] == bf_A[1:]
        assert [out_mitm["stab_counts"][w - 1] + out_mitm["logical_counts"][w - 1] for w in range(1, n + 1)] == bf_B[1:]

    # 2. Random GF(25)-Hermitian code on n=4, r=2 (s=4): check f25 == f5 == MITM == brute-force
    G_f25: list[list[int]] = []
    while len(G_f25) < 2:
        cand = [rng.randrange(25) for _ in range(n)]
        if all(v == 0 for v in cand):
            continue
        try:
            cert_mod.verify_f25_hermitian_and_rank(G_f25 + [cand], n)
            G_f25.append(cand)
        except ValueError:
            continue
    H_f5 = cert_mod.f25_to_f5_symplectic(G_f25)
    inp_f25 = "\n".join(" ".join(map(str, r)) for r in G_f25) + "\n"
    inp_f5 = "\n".join(" ".join(map(str, r)) for r in H_f5) + "\n"
    A_f25 = json.loads(
        subprocess.run([str(mac_bin), "f25", str(n), "2", "2"], input=inp_f25, text=True, capture_output=True, check=True).stdout
    )["A"]
    A_f5 = json.loads(
        subprocess.run([str(mac_bin), "f5", str(n), "4", "2"], input=inp_f5, text=True, capture_output=True, check=True).stdout
    )["A"]
    mitm_f25 = json.loads(
        subprocess.run([str(mitm_bin), str(n), "4", str(n), "0"], input=inp_f5, text=True, capture_output=True, check=True).stdout
    )
    assert A_f25 == A_f5
    B_f25 = cert_mod.exact_quantum_macwilliams(A_f25, n, Q=25)
    assert mitm_f25["stab_counts"] == A_f25[1:]
    assert [mitm_f25["stab_counts"][w - 1] + mitm_f25["logical_counts"][w - 1] for w in range(1, n + 1)] == B_f25[1:]


def test_negative_tamper_and_strict_arg_controls(compiled_engines: tuple[Path, Path]) -> None:
    mac_bin, mitm_bin = compiled_engines
    rec = json.loads((DATA_DIR / "records.json").read_text(encoding="utf-8"))
    sample = min(rec["codes"], key=lambda e: (e["n"] - e["k"], e["n"]))
    res = cert_mod.run_tamper_controls(sample, mac_bin, mitm_bin)
    assert res["tamper_noncommuting_rejected_python"] is True
    assert res["tamper_noncommuting_rejected_engine2"] is True
    assert res["tamper_dropped_row_dual_engine_match"] is True

    # Forged witnesses rejected: (1) wrong syndrome, (2) in-stabilizer vector
    n = sample["n"]
    H = (
        cert_mod.f25_to_f5_symplectic(cert_mod.parse_f25_matrix(sample["G_f25"], n))
        if sample.get("G_f25") is not None
        else cert_mod.parse_f5_matrix(sample["H_f5"], n)
    )
    rref, piv_cols = cert_mod.verify_f5_symplectic_and_rank(H, n)
    bad_witness = {"weight": sample["d"], "x": [1] * sample["d"] + [0] * (n - sample["d"]), "z": [0] * n}
    with pytest.raises(ValueError):
        cert_mod.verify_logical_witness(H, rref, piv_cols, n, bad_witness, sample["d"])
    stab_wt = sum(1 for j in range(n) if H[0][j] or H[0][n + j])
    trivial_witness = {"weight": stab_wt, "x": H[0][:n], "z": H[0][n:]}
    with pytest.raises(ValueError):
        cert_mod.verify_logical_witness(H, rref, piv_cols, n, trivial_witness, stab_wt)

    # Strict argument parsing rejects trailing garbage and out-of-range MAX_W
    for bad_cmd in (
        [str(mac_bin), "f5", "10abc", "2", "1"],
        [str(mac_bin), "f25", "10", "2x", "1"],
        [str(mitm_bin), "10", "4", "10", "0"],
        [str(mitm_bin), "10z", "4", "3", "0"],
    ):
        proc = subprocess.run(bad_cmd, input="", text=True, capture_output=True, check=False)
        assert proc.returncode != 0, f"Expected non-zero exit for {bad_cmd}"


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

    exe = tmp_path / "macwilliams_q5_nopie"
    subprocess.run(
        ["gcc", "-std=c11", "-O2", "-fno-inline", "-no-pie", "-pthread", str(MAC_SRC), "-o", str(exe)],
        check=True,
    )
    addr = _symbol_address(exe, "macwilliams_worker")

    # Tiny valid 4-row GF(25) Hermitian self-orthogonal matrix (n=8, r=4 => 25^4 = 390,625)
    # Pair (1, 2) has Hermitian norm 1*1 + 2*2 = 5 = 0 (mod 5)
    tiny_inp = "\n".join(
        [
            "1 2 0 0 0 0 0 0",
            "0 0 1 2 0 0 0 0",
            "0 0 0 0 1 2 0 0",
            "0 0 0 0 0 0 1 2",
        ]
    ) + "\n"

    ok = subprocess.run([str(exe), "f25", "8", "4", "2"], input=tiny_inp, text=True, capture_output=True, check=False)
    assert ok.returncode == 0, ok.stderr
    assert json.loads(ok.stdout)["total"] == 25**4

    for fail_after in ("0", "1"):
        env = dict(os.environ, LD_PRELOAD=str(shim_so), FAIL_WORKER_ADDR=addr, FAIL_AFTER=fail_after)
        bad = subprocess.run(
            [str(exe), "f25", "8", "4", "2"],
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


def test_b1_b4_n1_n3_hardening_regressions(
    compiled_engines: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    """Verify B1-B4 and N1/N3 hardening: strict parsing, pin/fetcher validation, flag conflicts, CRLF, and MITM coverage."""
    mac_bin, mitm_bin = compiled_engines

    # B3: oversized integer 4294967297, attached suffix, and trailing token rejected in all 3 modes
    for mode, args, bad_inputs in (
        ("f25", [str(mac_bin), "f25", "2", "1", "1"], ["4294967297 2\n", "1 2x\n", "1 2 0\n"]),
        ("f5", [str(mac_bin), "f5", "2", "1", "1"], ["4294967297 0 0 0\n", "1 0 0 0z\n", "1 0 0 0 1\n"]),
        ("mitm", [str(mitm_bin), "2", "1", "1", "0"], ["4294967297 0 0 0\n", "1 0 0 0z\n", "1 0 0 0 1\n"]),
    ):
        for payload in bad_inputs:
            r = subprocess.run(args, input=payload, text=True, capture_output=True, check=False)
            assert r.returncode != 0, f"{mode} accepted malformed input {payload!r}"
            assert r.stdout == "", f"{mode} emitted stdout on malformed input {payload!r}"

    # N3: MITM stop-on-first labels partial final weight vs exhaustive mode
    r_stop = subprocess.run([str(mitm_bin), "2", "1", "2", "1"], input="1 0 0 0\n", text=True, capture_output=True, check=True)
    d_stop = json.loads(r_stop.stdout)
    assert d_stop["checked_up_to"] == 1
    assert d_stop["exhaustive_up_to"] == 0
    assert d_stop["final_weight_partial"] is True

    r_full = subprocess.run([str(mitm_bin), "2", "1", "2", "0"], input="1 0 0 0\n", text=True, capture_output=True, check=True)
    d_full = json.loads(r_full.stdout)
    assert d_full["checked_up_to"] == 2
    assert d_full["exhaustive_up_to"] == 2
    assert d_full["final_weight_partial"] is False

    # B1 (producer): fetch_codetables_q5_pin rejects duplicate cells, inverted bounds, and incomplete grids
    dup_html = '<A title="n=1, k=0">1</A><A title="n=1, k=0">1</A>'
    with pytest.raises(ValueError, match="Duplicate"):
        fetch_mod.parse_table_cells(dup_html)
    inv_html = '<A title="n=2, k=0">3-2</A>'
    with pytest.raises(ValueError, match="Invalid bounds"):
        fetch_mod.parse_table_cells(inv_html)
    with pytest.raises(ValueError, match="Expected exact 1325"):
        fetch_mod.build_pin(b'<A title="n=1, k=0">1</A>Last change: 23.05.2024', b"Last change: 10.06.2024")

    # B1 (consumers): pin validation recomputes 79 blocked cells and fails closed on tampering/deletions/newlines
    pin = json.loads((DATA_DIR / "codetables_q5_pin.json").read_text(encoding="utf-8"))
    prior = json.loads((DATA_DIR / "prior_art_pin.json").read_text(encoding="utf-8"))
    recs = json.loads((DATA_DIR / "records.json").read_text(encoding="utf-8"))
    ct_cells, blocked = cert_mod.validate_q5_pins_and_prior_art(pin, prior, recs)
    assert len(ct_cells) == 1325
    assert len(blocked) == 79

    bad_pin_base = copy.deepcopy(pin)
    bad_pin_base["baseline_H_f5"][0] = "0" * 40
    with pytest.raises(ValueError):
        cert_mod.validate_q5_pins_and_prior_art(bad_pin_base, prior, recs)

    bad_pin_cell = copy.deepcopy(pin)
    del bad_pin_cell["cells"]["1,0"]
    with pytest.raises(ValueError):
        cert_mod.validate_q5_pins_and_prior_art(bad_pin_cell, prior, recs)

    bad_prior_clear = copy.deepcopy(prior)
    bad_prior_clear["post2024_improved_cells_le_50"] = {}
    with pytest.raises(ValueError):
        cert_mod.validate_q5_pins_and_prior_art(pin, bad_prior_clear, recs)

    nl_sha_pin = copy.deepcopy(pin)
    nl_sha_prior = copy.deepcopy(prior)
    nl_sha_pin["table_html_sha256"] += "\n"
    nl_sha_prior["codetables_pin_sha256"] += "\n"
    with pytest.raises(ValueError):
        cert_mod.validate_q5_pins_and_prior_art(nl_sha_pin, nl_sha_prior, recs)

    # B2: --check --write rejected without modifying stale output; CRLF note copy rejected
    stale = tmp_path / "stale.json"
    stale.write_bytes(b"stale\n")
    r_both = subprocess.run(
        [sys.executable, "-O", str(CERT_SCRIPT), "--check", "--write", "--out", str(stale)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_both.returncode != 0
    assert stale.read_bytes() == b"stale\n"

    crlf_note = tmp_path / "note_crlf.md"
    crlf_note.write_bytes(_render_note_text_for_pdf_test(REPO_ROOT).encode("utf-8").replace(b"\n", b"\r\n"))
    r_crlf = subprocess.run(
        [sys.executable, "-O", str(NOTE_SCRIPT), "--check", "--out", str(crlf_note)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_crlf.returncode != 0

    # B1 (renderer): duplicate certificate ID with invalid witness must be rejected under python -O
    dup_dir = tmp_path / "dup_cert_data"
    shutil.copytree(DATA_DIR, dup_dir)
    certs_dup = json.loads((dup_dir / "certificates.json").read_text(encoding="utf-8"))
    bad_row = copy.deepcopy(certs_dup["certificates"][0])
    bad_row["engine2_witness"]["weight"] = 0
    certs_dup["certificates"].insert(0, bad_row)
    (dup_dir / "certificates.json").write_text(json.dumps(certs_dup, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    r_dup = subprocess.run(
        [sys.executable, "-O", str(NOTE_SCRIPT), "--check", "--data-dir", str(dup_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_dup.returncode != 0

    # N1: unknown ID mixed with valid ID or --ids combined with --check must fail
    r_mix = subprocess.run(
        [sys.executable, str(CERT_SCRIPT), "--ids", "baseline_20_10_5", "does_not_exist"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_mix.returncode != 0
    r_ids_chk = subprocess.run(
        [sys.executable, str(CERT_SCRIPT), "--ids", "baseline_20_10_5", "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_ids_chk.returncode != 0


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
        "tranc" + "he",
        "audi" + "tor",
        "assis" + "tant",
    ]
    for path in DELIVERABLE_FILES:
        assert path.exists(), f"Missing deliverable {path}"
        text = path.read_text(encoding="latin-1" if str(path).endswith(".pdf") else "utf-8")
        low = text.lower()
        for pat in banned_paths:
            assert pat not in text, f"Host path leak {pat!r} in {path}"
        for tok in banned_terms:
            assert not re.search(re.escape(tok), low), f"Hygiene leak {tok!r} in {path}"


def _render_note_text_for_pdf_test(repo_root):
    import importlib.util as _ilu
    _sp = repo_root / "scripts/render_codetables_q5_note.py"
    _spec = _ilu.spec_from_file_location("_note_ren_mod", _sp)
    _mod = _ilu.module_from_spec(_spec)
    _spec.loader.exec_module(_mod)
    return _mod.render_note()
