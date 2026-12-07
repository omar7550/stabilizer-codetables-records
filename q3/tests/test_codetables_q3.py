"""Offline dual-engine verification, fail-closed pthread, tamper, and hygiene tests for ternary codetables records."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data" / "codetables_q3"
MAC_SRC = REPO_ROOT / "scripts" / "codetables_q3_macwilliams.c"
MITM_SRC = REPO_ROOT / "scripts" / "codetables_q3_mitm.c"
CERT_SCRIPT = REPO_ROOT / "scripts" / "certify_codetables_q3.py"
NOTE_SCRIPT = REPO_ROOT / "scripts" / "render_codetables_q3_note.py"
NOTE_PATH = REPO_ROOT / "docs" / "codetables_q3_records_note.pdf"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import certify_codetables_q3 as cert_mod  # noqa: E402


DELIVERABLE_FILES = [
    DATA_DIR / "codetables_q3_pin.json",
    DATA_DIR / "records.json",
    DATA_DIR / "certificates.json",
    MAC_SRC,
    MITM_SRC,
    CERT_SCRIPT,
    NOTE_SCRIPT,
    NOTE_PATH,
    Path(__file__).resolve(),
]


@pytest.fixture(scope="module")
def compiled_engines(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    build_dir = tmp_path_factory.mktemp("q3_engines")
    return cert_mod.compile_engines(build_dir)


def test_pin_and_records_schema() -> None:
    pin = json.loads((DATA_DIR / "codetables_q3_pin.json").read_text(encoding="utf-8"))
    rec = json.loads((DATA_DIR / "records.json").read_text(encoding="utf-8"))
    certs = json.loads((DATA_DIR / "certificates.json").read_text(encoding="utf-8"))

    assert pin["q_code"] == 9
    assert pin["alphabet_size"] == 3
    assert pin["cell_count"] >= 1000
    assert certs["codetables_pin_sha256"] == pin["table_html_sha256"]

    codes = rec["codes"]
    baselines = [c for c in codes if c["role"] == "baseline"]
    records = [c for c in codes if c["role"] == "record"]
    assert len(baselines) >= 1
    assert len(records) >= 5
    assert len(certs["certificates"]) == len(codes)

    seen_ids = set()
    for c in codes:
        assert c["id"] not in seen_ids
        seen_ids.add(c["id"])
        cell = pin["cells"][f"{c['n']},{c['k']}"]
        if c["role"] == "baseline":
            assert c["d"] == cell["d_lower"]
        else:
            assert cell["d_lower"] < c["d"] <= cell["d_upper"]


def test_dual_engine_full_certification_matches_committed(compiled_engines: tuple[Path, Path]) -> None:
    mac_bin, mitm_bin = compiled_engines
    rec = json.loads((DATA_DIR / "records.json").read_text(encoding="utf-8"))
    certs = json.loads((DATA_DIR / "certificates.json").read_text(encoding="utf-8"))
    cert_by_id = {c["id"]: c for c in certs["certificates"]}

    for entry in rec["codes"]:
        # Cross-check f9 vs f3 MacWilliams on [[28, 8, 8]]_3 as well
        cross_f3 = entry["id"] == "record_28_8_8"
        fresh = cert_mod.certify_code_entry(
            entry,
            mac_bin,
            mitm_bin,
            threads=3,
            cross_check_f3=cross_f3,
        )
        committed = cert_by_id[entry["id"]]
        for field in (
            "n",
            "k",
            "s",
            "d",
            "f9_linear",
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
            "dual_engine_agreement",
        ):
            assert fresh[field] == committed[field], f"{entry['id']} mismatch on {field}"


def test_negative_tamper_controls(compiled_engines: tuple[Path, Path]) -> None:
    mac_bin, mitm_bin = compiled_engines
    rec = json.loads((DATA_DIR / "records.json").read_text(encoding="utf-8"))
    # Pick a small/fast code for quick tamper check
    sample = min(rec["codes"], key=lambda e: e["n"] - e["k"])
    res = cert_mod.run_tamper_controls(sample, mac_bin, mitm_bin)
    assert res["tamper_noncommuting_rejected_python"] is True
    assert res["tamper_noncommuting_rejected_engine2"] is True
    assert res["tamper_dropped_row_dual_engine_match"] is True

    # Also verify a forged witness (in S or wrong syndrome) is rejected
    n = sample["n"]
    H = (
        cert_mod.f9_to_f3_symplectic(cert_mod.parse_f9_matrix(sample["G_f9"], n))
        if sample.get("G_f9") is not None
        else cert_mod.parse_f3_matrix(sample["H_f3"], n)
    )
    rref, piv_cols = cert_mod.verify_f3_symplectic_and_rank(H, n)
    bad_witness = {"weight": sample["d"], "x": [1] * sample["d"] + [0] * (n - sample["d"]), "z": [0] * n}
    with pytest.raises(ValueError):
        cert_mod.verify_logical_witness(H, rref, piv_cols, n, bad_witness, sample["d"])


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

    exe = tmp_path / "macwilliams_nopie"
    subprocess.run(
        ["gcc", "-std=c11", "-O2", "-fno-inline", "-no-pie", "-pthread", str(MAC_SRC), "-o", str(exe)],
        check=True,
    )
    addr = _symbol_address(exe, "macwilliams_worker")

    # Tiny valid 4-row GF(9) Hermitian self-orthogonal test input (n=8, r=4 => 9^4 = 6561)
    # Use 4 disjoint pairs (1, 1+i) = (1, 4)
    tiny_inp = "\n".join(
        [
            "1 4 0 0 0 0 0 0",
            "0 0 1 4 0 0 0 0",
            "0 0 0 0 1 4 0 0",
            "0 0 0 0 0 0 1 4",
        ]
    ) + "\n"

    # Baseline succeeds cleanly with 2 threads
    ok = subprocess.run([str(exe), "f9", "8", "4", "2"], input=tiny_inp, text=True, capture_output=True, check=False)
    assert ok.returncode == 0, ok.stderr
    assert json.loads(ok.stdout)["total"] == 9**4

    # Under EAGAIN on 1st or 2nd pthread_create, binary MUST fail closed with zero JSON stdout
    for fail_after in ("0", "1"):
        env = dict(os.environ, LD_PRELOAD=str(shim_so), FAIL_WORKER_ADDR=addr, FAIL_AFTER=fail_after)
        bad = subprocess.run(
            [str(exe), "f9", "8", "4", "2"],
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
        [sys.executable, str(NOTE_SCRIPT), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_deliverables_hygiene() -> None:
    # Build banned tokens dynamically so this test itself never contains raw forbidden literals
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
        "co-" + "authored-by: " + "ai",
        "generated by " + "ai",
        "antigra" + "vity",
    ]
    for path in DELIVERABLE_FILES:
        assert path.exists(), f"Missing deliverable {path}"
        text = path.read_text(encoding="latin-1" if str(path).endswith(".pdf") else "utf-8")
        low = text.lower()
        for pat in banned_paths:
            assert pat not in text, f"Host path leak {pat!r} in {path}"
        for tok in banned_ai:
            assert not re.search(re.escape(tok), low), f"Attribution leak {tok!r} in {path}"
