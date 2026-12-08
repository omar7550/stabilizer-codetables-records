"""Comprehensive offline certification, differential fuzz, determinism, tamper, and hygiene tests for binary (q=2) Phase 10."""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data" / "codetables_q2_phase10"
SCRIPTS_DIR = REPO_ROOT / "scripts"
NOTE_PATH = REPO_ROOT / "docs" / "codetables_q2_phase10_note.md"

sys.path.insert(0, str(SCRIPTS_DIR))
import codetables_q2_phase10_certify as cert_mod  # noqa: E402
import codetables_q2_phase10_note as render_mod  # noqa: E402

RUNTIME_SCRIPTS = (
    SCRIPTS_DIR / "fetch_codetables_q2_phase10_pin.py",
    SCRIPTS_DIR / "build_prior_art_q2_phase10_pin.py",
    SCRIPTS_DIR / "codetables_q2_phase10_certify.py",
    SCRIPTS_DIR / "codetables_q2_phase10_note.py",
)


@pytest.fixture(scope="module")
def compiled_engines(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    build_dir = tmp_path_factory.mktemp("q2_p10_engines")
    return cert_mod.compile_engines(build_dir)


def test_runtime_scripts_zero_ast_assert_and_zero_floats() -> None:
    for script in RUNTIME_SCRIPTS:
        src = cert_mod.read_text_lf_strict(script, root=REPO_ROOT)
        tree = ast.parse(src, filename=str(script))
        for node in ast.walk(tree):
            assert not isinstance(node, ast.Assert), f"ast.Assert found in {script.name}:{getattr(node, 'lineno', '?')}"
            if isinstance(node, ast.Constant) and isinstance(node.value, float):
                raise AssertionError(f"Float literal {node.value!r} found in {script.name}:{getattr(node, 'lineno', '?')}")


def test_offline_certifier_verify_only_under_python_O() -> None:
    cert_path = DATA_DIR / "certificates.json"
    rec_path = DATA_DIR / "records.json"
    before_cert = cert_mod.sha256_file_strict(cert_path, root=REPO_ROOT)
    before_rec = cert_mod.sha256_file_strict(rec_path, root=REPO_ROOT)

    res = subprocess.run(
        [sys.executable, "-O", str(SCRIPTS_DIR / "codetables_q2_phase10_certify.py"), "--verify-only", "--threads", "2"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"certify --verify-only failed:\nstdout={res.stdout}\nstderr={res.stderr}"
    assert "CHECK PASS" in res.stdout
    assert cert_mod.sha256_file_strict(cert_path, root=REPO_ROOT) == before_cert
    assert cert_mod.sha256_file_strict(rec_path, root=REPO_ROOT) == before_rec


def test_note_renderer_check_and_crlf_nul_rejection(tmp_path: Path) -> None:
    target_note = NOTE_PATH if NOTE_PATH.exists() else NOTE_PATH.with_suffix(".pdf")
    assert target_note.is_file() and not target_note.is_symlink()
    before_note = cert_mod.sha256_file_strict(target_note, root=REPO_ROOT)
    if target_note.suffix == ".pdf":
        raw_pdf = target_note.read_bytes()
        assert raw_pdf.startswith(b"%PDF-") and len(raw_pdf) >= 1024
    res = subprocess.run(
        [sys.executable, "-O", str(SCRIPTS_DIR / "codetables_q2_phase10_note.py"), "--check", "--threads", "2"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"note --check failed:\nstdout={res.stdout}\nstderr={res.stderr}"
    assert "NOTE CHECK PASS" in res.stdout
    assert cert_mod.sha256_file_strict(target_note, root=REPO_ROOT) == before_note

    # CRLF and NUL rejection on note in isolated sandbox
    sb = tmp_path / "sb"
    for sub in (
        "scripts",
        "data/codetables_q2_phase10",
        "data/codetables_q2_phase7",
        "data/codetables_q2_phase8",
        "data/codetables_q2_phase9",
        "docs",
    ):
        (sb / sub).mkdir(parents=True, exist_ok=True)
    for f in (
        cert_mod.MAC_C_PATH,
        cert_mod.DIRECT_C_PATH,
        SCRIPTS_DIR / "codetables_q2_phase10_certify.py",
        SCRIPTS_DIR / "codetables_q2_phase10_note.py",
    ):
        shutil.copy2(f, sb / "scripts" / f.name)
    for f in DATA_DIR.iterdir():
        if f.is_file():
            shutil.copy2(f, sb / "data" / "codetables_q2_phase10" / f.name)
    shutil.copy2(cert_mod.PHASE7_CERTS_PATH, sb / "data" / "codetables_q2_phase7" / "certificates.json")
    shutil.copy2(cert_mod.PHASE8_CERTS_PATH, sb / "data" / "codetables_q2_phase8" / "certificates.json")
    shutil.copy2(cert_mod.PHASE9_CERTS_PATH, sb / "data" / "codetables_q2_phase9" / "certificates.json")
    sb_note = sb / "docs" / NOTE_PATH.name

    orig_bytes = NOTE_PATH.read_bytes() if NOTE_PATH.exists() else b"line1\nline2\n"
    for bad_bytes in (orig_bytes.replace(b"\n", b"\r\n"), orig_bytes + b"\x00"):
        sb_note.write_bytes(bad_bytes)
        r_bad = subprocess.run(
            [sys.executable, "-O", str(sb / "scripts" / "codetables_q2_phase10_note.py"), "--check", "--threads", "2"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert r_bad.returncode != 0


def _brute_force_gf4(
    f4: cert_mod.GF4,
    h_mat: list[list[int]],
    max_w: int,
) -> tuple[list[int], list[int], list[int]]:
    r = len(h_mat)
    n = len(h_mat[0])
    stabs: set[tuple[int, ...]] = set()
    a_dist = [0] * (n + 1)
    for mask in range(4**r):
        vec = [0] * n
        m = mask
        for i in range(r):
            c = m & 3
            m >>= 2
            if c:
                row = h_mat[i]
                for j in range(n):
                    vec[j] ^= f4.mul(c, row[j])
        tv = tuple(vec)
        stabs.add(tv)
        a_dist[sum(1 for v in vec if v != 0)] += 1

    stab_counts = [0] * max_w
    log_counts = [0] * max_w

    def dfs(start: int, rem: int, pos: list[int], vals: list[int]) -> None:
        if rem == 0:
            for row in h_mat:
                acc = 0
                for p, v in zip(pos, vals, strict=True):
                    acc ^= f4.mul(row[p], f4.conj(v))
                if acc != 0:
                    return
            vec = [0] * n
            for p, v in zip(pos, vals, strict=True):
                vec[p] = v
            if tuple(vec) in stabs:
                stab_counts[len(pos) - 1] += 1
            else:
                log_counts[len(pos) - 1] += 1
            return
        for idx in range(start, n - rem + 1):
            pos.append(idx)
            for pv in (1, 2, 3):
                vals.append(pv)
                dfs(idx + 1, rem - 1, pos, vals)
                vals.pop()
            pos.pop()

    for w in range(1, max_w + 1):
        dfs(0, w, [], [])
    return a_dist, stab_counts, log_counts


def _brute_force_gf2(
    x_mat: list[list[int]],
    z_mat: list[list[int]],
    max_w: int,
) -> tuple[list[int], list[int], list[int]]:
    s = len(x_mat)
    n = len(x_mat[0])
    stabs: set[tuple[int, int]] = set()
    a_dist = [0] * (n + 1)
    row_x = [sum(x_mat[i][j] << j for j in range(n)) for i in range(s)]
    row_z = [sum(z_mat[i][j] << j for j in range(n)) for i in range(s)]
    for mask in range(1 << s):
        xb = 0
        zb = 0
        for i in range(s):
            if (mask >> i) & 1:
                xb ^= row_x[i]
                zb ^= row_z[i]
        stabs.add((xb, zb))
        a_dist[(xb | zb).bit_count()] += 1

    stab_counts = [0] * max_w
    log_counts = [0] * max_w

    def dfs(start: int, rem: int, pos: list[int], vals: list[int]) -> None:
        if rem == 0:
            wx = 0
            wz = 0
            for p, v in zip(pos, vals, strict=True):
                if v & 1:
                    wx |= 1 << p
                if v & 2:
                    wz |= 1 << p
            for rx, rz in zip(row_x, row_z, strict=True):
                if (((rx & wz) ^ (rz & wx)).bit_count() & 1) != 0:
                    return
            if (wx, wz) in stabs:
                stab_counts[len(pos) - 1] += 1
            else:
                log_counts[len(pos) - 1] += 1
            return
        for idx in range(start, n - rem + 1):
            pos.append(idx)
            for pv in (1, 2, 3):
                vals.append(pv)
                dfs(idx + 1, rem - 1, pos, vals)
                vals.pop()
            pos.pop()

    for w in range(1, max_w + 1):
        dfs(0, w, [], [])
    return a_dist, stab_counts, log_counts


def test_brute_force_differential_fuzz_dual_engines(
    compiled_engines: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    mac_bin, direct_bin = compiled_engines
    f4 = cert_mod.GF4()

    gf4_cases = [
        ([[1, 1, 1, 1]], 3, 2),
        ([[1, 1, 0, 0, 0, 0], [0, 0, 1, 1, 1, 1]], 3, 2),
        ([[1, 1, 1, 1, 0, 0], [0, 0, 1, 1, 1, 1]], 4, 2),
    ]
    for idx, (h_mat, max_w, wit_w) in enumerate(gf4_cases):
        cert_mod.verify_gf4_hso_and_rank(f4, h_mat)
        a_bf, stab_bf, log_bf = _brute_force_gf4(f4, h_mat, max_w)
        n = len(h_mat[0])
        b_bf = cert_mod.macwilliams_q4_full(a_bf, n, 4 ** len(h_mat))

        mp = tmp_path / f"fuzz_gf4_{idx}.txt"
        cert_mod.write_gf4_matrix_file(mp, h_mat)
        e1 = cert_mod.run_engine_macwilliams(mac_bin, mp, mode="gf4", threads=2)
        e2 = cert_mod.run_engine_direct(direct_bin, mp, mode="gf4", max_w=max_w, threads=2, find_witness_w=wit_w)
        assert e1["A"] == a_bf
        assert e2["stab_counts"] == stab_bf == a_bf[1 : max_w + 1]
        assert e2["logical_counts"] == log_bf == [b_bf[w] - a_bf[w] for w in range(1, max_w + 1)]
        if e2["witness"] is not None:
            assert cert_mod.verify_witness_gf4_python(f4, h_mat, e2["witness"]["pos"], e2["witness"]["pauli"], expected_w=wit_w)

    gf2_cases = [
        (
            [[1, 0, 0, 1, 0], [0, 1, 0, 0, 1], [1, 0, 1, 0, 0], [0, 1, 0, 1, 0]],
            [[0, 1, 1, 0, 0], [0, 0, 1, 1, 0], [0, 0, 0, 1, 1], [1, 0, 0, 0, 1]],
            4,
            3,
        ),
        (
            [[1, 1, 0, 0, 0, 0], [0, 0, 1, 1, 1, 1], [0, 0, 0, 0, 0, 0]],
            [[0, 0, 0, 0, 0, 0], [0, 0, 0, 0, 0, 0], [0, 0, 1, 1, 1, 1]],
            4,
            2,
        ),
    ]
    for idx, (xm, zm, max_w, wit_w) in enumerate(gf2_cases):
        cert_mod.verify_gf2_symplectic_and_rank(xm, zm)
        a_bf, stab_bf, log_bf = _brute_force_gf2(xm, zm, max_w)
        n = len(xm[0])
        b_bf = cert_mod.macwilliams_q4_full(a_bf, n, 2 ** len(xm))

        mp = tmp_path / f"fuzz_gf2_{idx}.txt"
        cert_mod.write_gf2_matrix_file(mp, xm, zm)
        e1 = cert_mod.run_engine_macwilliams(mac_bin, mp, mode="gf2", threads=2)
        e2 = cert_mod.run_engine_direct(direct_bin, mp, mode="gf2", max_w=max_w, threads=2, find_witness_w=wit_w)
        assert e1["A"] == a_bf
        assert e2["stab_counts"] == stab_bf == a_bf[1 : max_w + 1]
        assert e2["logical_counts"] == log_bf == [b_bf[w] - a_bf[w] for w in range(1, max_w + 1)]
        if e2["witness"] is not None:
            assert cert_mod.verify_witness_gf2_python(xm, zm, e2["witness"]["pos"], e2["witness"]["pauli"], expected_w=wit_w)


def test_witness_and_counts_thread_count_determinism(
    compiled_engines: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    mac_bin, direct_bin = compiled_engines
    rec_doc = cert_mod.strict_json_load(DATA_DIR / "records.json", root=REPO_ROOT)

    for rid in ("baseline_25_5_7", "rec_60_40_6", "rec_127_101_6"):
        rec = next(e for e in rec_doc["records"] if e["id"] == rid)
        mp = tmp_path / f"det_{rid}.txt"
        if rec["mode"] == "gf4":
            cert_mod.write_gf4_matrix_file(mp, rec["H_gf4"])
        else:
            cert_mod.write_gf2_matrix_file(mp, rec["H_gf2"]["X"], rec["H_gf2"]["Z"])
        e1_t1 = cert_mod.run_engine_macwilliams(mac_bin, mp, mode=rec["mode"], threads=1)
        e1_t2 = cert_mod.run_engine_macwilliams(mac_bin, mp, mode=rec["mode"], threads=2)
        assert e1_t1["A"] == e1_t2["A"]
        e2_t1 = cert_mod.run_engine_direct(
            direct_bin, mp, mode=rec["mode"], max_w=rec["d"] - 1, threads=1, find_witness_w=rec["d"]
        )
        e2_t2 = cert_mod.run_engine_direct(
            direct_bin, mp, mode=rec["mode"], max_w=rec["d"] - 1, threads=2, find_witness_w=rec["d"]
        )
        assert e2_t1["stab_counts"] == e2_t2["stab_counts"]
        assert e2_t1["logical_counts"] == e2_t2["logical_counts"]
        assert e2_t1["witness"] == e2_t2["witness"]
        assert e2_t1["witness"] is not None


def test_negative_controls_and_tamper_rejection(compiled_engines: tuple[Path, Path]) -> None:
    f4 = cert_mod.GF4()
    pin = cert_mod.strict_json_load(DATA_DIR / "codetables_q2_phase10_pin.json", root=REPO_ROOT)
    prior = cert_mod.strict_json_load(DATA_DIR / "prior_art_pin.json", root=REPO_ROOT)
    rec_doc = cert_mod.strict_json_load(DATA_DIR / "records.json", root=REPO_ROOT)
    cert_doc = cert_mod.strict_json_load(DATA_DIR / "certificates.json", root=REPO_ROOT)

    # Sanity: clean artifacts pass (including live Engine 1 + Engine 2 + negative-control binding)
    render_mod.validate_artifacts_for_render(f4, pin, prior, rec_doc, cert_doc, threads=2, compiled_bins=compiled_engines)

    # 1) Altered construction_label rejected
    bad_rec = copy.deepcopy(rec_doc)
    bad_rec["records"][1]["construction_label"] = "Fabricated label"
    with pytest.raises(ValueError, match="construction_label"):
        render_mod.validate_artifacts_for_render(f4, pin, prior, bad_rec, cert_doc, threads=2, compiled_bins=compiled_engines)

    # 2) Altered symmetry metadata rejected
    bad_rec2 = copy.deepcopy(rec_doc)
    bad_rec2["records"][1]["symmetry"]["cycle_len"] = 1
    with pytest.raises(ValueError, match="symmetry"):
        render_mod.validate_artifacts_for_render(f4, pin, prior, bad_rec2, cert_doc, threads=2, compiled_bins=compiled_engines)

    # 2b) Boolean-for-integer substitution in records.json rejected
    bad_rec_bool = copy.deepcopy(rec_doc)
    bad_rec_bool["exact_optimal_count"] = True
    with pytest.raises(ValueError, match="summary counts"):
        render_mod.validate_artifacts_for_render(f4, pin, prior, bad_rec_bool, cert_doc, threads=2, compiled_bins=compiled_engines)

    # 3) Forged candidate cell_page_url rejected
    bad_pin = copy.deepcopy(pin)
    bad_pin["candidate_cell_pages"]["60,40"]["url"] = "https://example.invalid/forged"
    with pytest.raises(ValueError, match="forged candidate page URL"):
        cert_mod.validate_pins_and_recompute_prior_art(bad_pin, prior)

    # 4) Widened live upper bound preserving HTML SHA-256 rejected
    bad_pin_ub = copy.deepcopy(pin)
    bad_pin_ub["cells"]["60,40"] = "5-7"
    bad_pin_ub["candidate_cell_pages"]["60,40"]["d_upper"] = 7
    with pytest.raises(ValueError, match="Full 33152-cell grid digest|pinned live bounds"):
        cert_mod.validate_pins_and_recompute_prior_art(bad_pin_ub, prior)

    # 4b) Non-candidate in-range cell tampering (51,0 -> 1-50) rejected by full 33,152-cell grid digest
    bad_pin_noncand = copy.deepcopy(pin)
    bad_pin_noncand["cells"]["51,0"] = "1-50"
    with pytest.raises(ValueError, match="Full 33152-cell grid digest"):
        cert_mod.validate_pins_and_recompute_prior_art(bad_pin_noncand, prior)

    # 5) Altered cutoff_date rejected
    bad_prior = copy.deepcopy(prior)
    bad_prior["cutoff_date"] = "2024-05-24"
    with pytest.raises(ValueError, match="cutoff_date"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior)

    # 6) Dropping Phase 9 source, omitting a triple, or swapping a triple rejected
    bad_prior_drop = copy.deepcopy(prior)
    bad_prior_drop["sources"] = [s for s in bad_prior_drop["sources"] if s["id"] != "qc_lab_q2_phase9"]
    with pytest.raises(ValueError, match="sources list incomplete"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior_drop)

    bad_prior_omit = copy.deepcopy(prior)
    for src in bad_prior_omit["sources"]:
        if src["id"] == "qc_lab_q2_phase9":
            src["triples"] = src["triples"][:-1]
    with pytest.raises(ValueError, match="extracted_n_le_256_count"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior_omit)

    bad_prior_swap = copy.deepcopy(prior)
    for src in bad_prior_swap["sources"]:
        if src["id"] == "hugo_polloli_2026":
            src["triples"] = [[61, 33, 6]]
    with pytest.raises(ValueError, match="canonical triples SHA-256"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior_swap)

    # 7) Forged Phase 9 certificates_sha256 and bool date rejected
    bad_prior_sha = copy.deepcopy(prior)
    for src in bad_prior_sha["sources"]:
        if src["id"] == "qc_lab_q2_phase9":
            src["certificates_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="Upstream digest|certificates_sha256"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior_sha)

    bad_prior_date = copy.deepcopy(prior)
    for src in bad_prior_date["sources"]:
        if src["id"] == "hashimoto_2026":
            src["date"] = True
    with pytest.raises(ValueError, match=r"sources\[hashimoto_2026\]\.date"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior_date)

    # 8) Tampered excluded_cells_standard, excluded_cells_conservative, and excluded_cells_ultra_conservative rejected
    for field_base in ("excluded_cells_standard", "excluded_cells_conservative", "excluded_cells_ultra_conservative"):
        bad_prior_excl = copy.deepcopy(prior)
        first_key = next(iter(bad_prior_excl[field_base]))
        del bad_prior_excl[field_base][first_key]
        bad_prior_excl[f"{field_base}_count"] -= 1
        with pytest.raises(ValueError, match=field_base):
            cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior_excl)

    # 8b) Boolean-for-integer substitution inside prior_art_pin.json direct_beating_seeds & source counts rejected
    bad_prior_bool_seed = copy.deepcopy(prior)
    mutated_seed = False
    for row in bad_prior_bool_seed["direct_beating_seeds"]:
        if row[1] in (0, 1):
            row[1] = bool(row[1])
            mutated_seed = True
            break
    assert mutated_seed, "Expected at least one k in {0, 1} in direct_beating_seeds"
    with pytest.raises(ValueError, match="direct_beating_seeds"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior_bool_seed)

    bad_prior_bool_cnt = copy.deepcopy(prior)
    mutated_cnt = False
    for src in bad_prior_bool_cnt["sources"]:
        if src["beating_codetables_count"] in (0, 1):
            src["beating_codetables_count"] = bool(src["beating_codetables_count"])
            mutated_cnt = True
            break
    assert mutated_cnt
    with pytest.raises(ValueError, match="beating_codetables_count"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior_bool_cnt)

    # 8c) Rewritten checked_zero_hit_sources disclosure rejected
    bad_prior_zh = copy.deepcopy(prior)
    bad_prior_zh["checked_zero_hit_sources"][0]["description"] = "Fabricated source verification claim."
    with pytest.raises(ValueError, match="checked_zero_hit_sources digest mismatch"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior_zh)

    # 9) Bool-as-int schema_version, tampered witness, noncanonical rotated witness, tampered tamper_controls rejected
    bad_cert = copy.deepcopy(cert_doc)
    bad_cert["schema_version"] = True
    with pytest.raises(ValueError, match="header metadata"):
        render_mod.validate_artifacts_for_render(f4, pin, prior, rec_doc, bad_cert, threads=2, compiled_bins=compiled_engines)

    idx_60 = next(i for i, c in enumerate(cert_doc["certificates"]) if c["id"] == "rec_60_40_6")
    bad_wit = copy.deepcopy(cert_doc)
    p0 = bad_wit["certificates"][idx_60]["engine2_witness"]["pauli"][0]
    bad_wit["certificates"][idx_60]["engine2_witness"]["pauli"][0] = 2 if p0 == 1 else 1
    with pytest.raises(ValueError, match="witness"):
        render_mod.validate_artifacts_for_render(f4, pin, prior, rec_doc, bad_wit, threads=2, compiled_bins=compiled_engines)

    # 9b) Noncanonical cyclic-rotated logical witness on rec_60_40_6 ([0,1,2,3,31,36] -> [1,2,3,4,32,37]) rejected by live Engine 2 binding
    bad_rot_wit = copy.deepcopy(cert_doc)
    bad_rot_wit["certificates"][idx_60]["engine2_witness"]["pos"] = [1, 2, 3, 4, 32, 37]
    with pytest.raises(ValueError, match="canonical Engine 2 witness"):
        render_mod.validate_artifacts_for_render(f4, pin, prior, rec_doc, bad_rot_wit, threads=2, compiled_bins=compiled_engines)

    bad_tc = copy.deepcopy(cert_doc)
    bad_tc["tamper_controls"]["dropped_row_dual_engine_match"] = False
    with pytest.raises(ValueError, match="tamper_controls"):
        render_mod.validate_artifacts_for_render(f4, pin, prior, rec_doc, bad_tc, threads=2, compiled_bins=compiled_engines)

    bad_drop_d = copy.deepcopy(cert_doc)
    bad_drop_d["tamper_controls"]["dropped_row_supercode_d"] = 2
    with pytest.raises(ValueError, match="tamper_controls does not match live dual-engine negative controls"):
        render_mod.validate_artifacts_for_render(f4, pin, prior, rec_doc, bad_drop_d, threads=2, compiled_bins=compiled_engines)

    # 10) Zeroed provenance digests rejected by renderer
    for dig_key in (
        "codetables_pin_sha256",
        "prior_art_pin_sha256",
        "records_json_sha256",
        "macwilliams_c_sha256",
        "direct_c_sha256",
        "phase7_certificates_sha256",
        "phase8_certificates_sha256",
        "phase9_certificates_sha256",
        "quantavane_sitemap_sha256",
    ):
        bad_dig = copy.deepcopy(cert_doc)
        bad_dig[dig_key] = "0" * 64
        with pytest.raises(ValueError, match=dig_key):
            render_mod.validate_artifacts_for_render(f4, pin, prior, rec_doc, bad_dig, threads=2, compiled_bins=compiled_engines)

    # 11) Tampered numerical certificate fields rejected
    bad_msw = copy.deepcopy(cert_doc)
    bad_msw["certificates"][idx_60]["min_stab_wt"] = 10
    with pytest.raises(ValueError, match="min_stab_wt"):
        render_mod.validate_artifacts_for_render(f4, pin, prior, rec_doc, bad_msw, threads=2, compiled_bins=compiled_engines)

    bad_rk = copy.deepcopy(cert_doc)
    bad_rk["certificates"][idx_60]["gf2_symplectic_rank"] = 999
    with pytest.raises(ValueError, match="gf2_symplectic_rank"):
        render_mod.validate_artifacts_for_render(f4, pin, prior, rec_doc, bad_rk, threads=2, compiled_bins=compiled_engines)

    bad_log = copy.deepcopy(cert_doc)
    bad_log["certificates"][idx_60]["engine1_logicals_at_d"] = -5
    with pytest.raises(ValueError, match="enumerator/logical"):
        render_mod.validate_artifacts_for_render(f4, pin, prior, rec_doc, bad_log, threads=2, compiled_bins=compiled_engines)

    # 12) Degree-(d+1) MacWilliams-invisible A_full perturbations on rec_121_95_6 (d=6, total_stab=4^13=2^26):
    # 12a) Scale 1 fails exact integrality at degree j = 7 (2^21 % 2^26 != 0)
    idx_121 = next(i for i, c in enumerate(cert_doc["certificates"]) if c["id"] == "rec_121_95_6")
    bad_afull = copy.deepcopy(cert_doc)
    a_mut = bad_afull["certificates"][idx_121]["engine1_A_full"]
    w0 = 72
    coeffs = (1, -7, 21, -35, 35, -21, 7, -1)
    assert all(a_mut[w0 + 2 * t] >= 2000 for t in range(8))
    for t, coeff in enumerate(coeffs):
        a_mut[w0 + 2 * t] += coeff
    with pytest.raises(ValueError, match="MacWilliams divisibility failure at degree j=7"):
        render_mod.validate_artifacts_for_render(f4, pin, prior, rec_doc, bad_afull, threads=2, compiled_bins=compiled_engines)

    # 12b) Scale 32 passes full degree-0..121 MacWilliams (B_7 += 1) yet is rejected by live Engine 1 binding!
    bad_afull_int = copy.deepcopy(cert_doc)
    a_mut_int = bad_afull_int["certificates"][idx_121]["engine1_A_full"]
    for t, coeff in enumerate(coeffs):
        a_mut_int[w0 + 2 * t] += 32 * coeff
    b_int = cert_mod.macwilliams_q4_full(
        a_mut_int,
        bad_afull_int["certificates"][idx_121]["n"],
        bad_afull_int["certificates"][idx_121]["engine1_total_stabilizers"],
    )
    assert b_int[6] == bad_afull_int["certificates"][idx_121]["engine1_B_d"]
    with pytest.raises(ValueError, match="rec_121_95_6: committed engine1_A_full does not match live Engine 1"):
        render_mod.validate_artifacts_for_render(f4, pin, prior, rec_doc, bad_afull_int, threads=2, compiled_bins=compiled_engines)

    # 13) Mutual independence rejects dependent pair ([[60, 40, 6]]_2 -> Extend [[61, 40, 6]]_2)
    ct_cells, _, _, _ = cert_mod.validate_pins_and_recompute_prior_art(pin, prior)
    fake_primaries = [
        {"id": "rec_60_40_6", "n": 60, "k": 40, "d": 6},
        {"id": "rec_61_40_6", "n": 61, "k": 40, "d": 6},
    ]
    violations = cert_mod.verify_mutual_independence(fake_primaries, ct_cells=ct_cells, n_max=256)
    assert len(violations) == 1 and "rec_61_40_6" in violations[0]


def test_c11_engines_strict_parsing_cli_capacity_and_devfull(
    compiled_engines: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    mac_bin, direct_bin = compiled_engines

    bad_gf4_inputs: list[tuple[str, bytes]] = [
        ("cr.txt", b"1 4\r\n1 1 1 1\r\n"),
        ("nul.txt", b"1 4\n1 1 1 1\x00\n"),
        ("wrap32.txt", b"4294967297 4\n1 1 1 1\n"),
        ("trailing.txt", b"1 4\n1 1 1 1 extra\n"),
        ("two_r_gt_n.txt", b"3 4\n1 1 1 1\n0 0 0 0\n0 0 0 0\n"),
        ("leading_zero_oob_gf4.txt", b"1 4\n05 1 1 1\n"),
    ]
    for name, payload in bad_gf4_inputs:
        p = tmp_path / name
        p.write_bytes(payload)
        r1 = subprocess.run([str(mac_bin), "--gf4", "--threads", "1", str(p)], capture_output=True, text=True, check=False)
        r2 = subprocess.run(
            [str(direct_bin), "--gf4", "--max-w", "1", "--threads", "1", str(p)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert r1.returncode != 0, f"Engine 1 accepted malformed {name}"
        assert r2.returncode != 0, f"Engine 2 accepted malformed {name}"
        assert "runtime error:" not in r1.stderr
        assert "runtime error:" not in r2.stderr

    bad_gf2 = tmp_path / "leading_zero_oob_gf2.txt"
    bad_gf2.write_bytes(b"1 4\n05 1 1 1 0 0 0 0\n")
    for cmd in (
        [str(mac_bin), "--gf2", "--threads", "1", str(bad_gf2)],
        [str(direct_bin), "--gf2", "--max-w", "1", "--threads", "1", str(bad_gf2)],
    ):
        r = subprocess.run(cmd, capture_output=True, text=True, check=False)
        assert r.returncode != 0
        assert "runtime error:" not in r.stderr

    # CLI bounds and duplicate/conflicting flag rejection
    good_gf4 = tmp_path / "good_gf4.txt"
    good_gf4.write_bytes(b"1 4\n1 1 1 1\n")
    for bad_cmd in (
        [str(mac_bin), "--gf2", "--gf4", str(good_gf4)],
        [str(mac_bin), "--gf4", "--threads", "0", str(good_gf4)],
        [str(mac_bin), "--gf4", "--threads", "5", str(good_gf4)],
        [str(mac_bin), "--gf4", "--threads", "1", "--threads", "2", str(good_gf4)],
        [str(direct_bin), "--gf2", "--gf4", "--max-w", "1", str(good_gf4)],
        [str(direct_bin), "--gf4", "--max-w", "0", str(good_gf4)],
        [str(direct_bin), "--gf4", "--max-w", "8", str(good_gf4)],
        [str(direct_bin), "--gf4", "--max-w", "1", "--find-witness", "9", str(good_gf4)],
        [str(direct_bin), "--gf4", "--max-w", "1", "--threads", "5", str(good_gf4)],
    ):
        r = subprocess.run(bad_cmd, capture_output=True, text=True, check=False)
        assert r.returncode == 1, f"Expected rc=1 for bad CLI {bad_cmd}, got {r.returncode}"
        assert "runtime error:" not in r.stderr

    # Engine 2 wit_w > n fail-closed rejection AND k=0 clean null-witness handling on [[2, 0, 2]]_2
    tiny2_path = tmp_path / "tiny2_hso.txt"
    tiny2_path.write_bytes(b"1 2\n1 1\n")
    res_oob_w = subprocess.run(
        [str(direct_bin), "--gf4", "--max-w", "2", "--find-witness", "3", "--threads", "1", str(tiny2_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_oob_w.returncode == 1
    assert "requested weight exceeds block length" in res_oob_w.stderr
    assert "runtime error:" not in res_oob_w.stderr

    res_null = subprocess.run(
        [str(direct_bin), "--gf4", "--max-w", "2", "--find-witness", "2", "--threads", "1", str(tiny2_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_null.returncode == 0, res_null.stderr
    assert "runtime error:" not in res_null.stderr
    assert cert_mod.strict_json_loads(res_null.stdout)["witness"] is None

    # Engine 2 MAX_TRIPLE_ENTRIES capacity guard: --gf2 s=1, n=200, --max-w 6 (27*C(200,3)=35.46M > 25M => rc=2)
    big_path = tmp_path / "cap_guard.txt"
    big_path.write_text("1 200\n" + " ".join(["1"] * 200 + ["0"] * 200) + "\n", encoding="ascii")
    res_cap = subprocess.run(
        [str(direct_bin), "--gf2", "--max-w", "6", "--threads", "1", str(big_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_cap.returncode == 2
    assert "exceeds safe capacity bound" in res_cap.stderr
    assert "runtime error:" not in res_cap.stderr

    # /dev/full stdout write failure fail-closed on BOTH engines and BOTH modes (--gf4 and --gf2)
    dev_full = Path("/dev/full")
    if dev_full.exists():
        tiny_gf2 = tmp_path / "tiny_devfull_gf2.txt"
        tiny_gf2.write_bytes(b"1 4\n1 1 1 1 0 0 0 0\n")
        for cmd in (
            [str(mac_bin), "--gf4", "--threads", "1", str(good_gf4)],
            [str(mac_bin), "--gf2", "--threads", "1", str(tiny_gf2)],
            [str(direct_bin), "--gf4", "--max-w", "1", "--threads", "1", str(good_gf4)],
            [str(direct_bin), "--gf2", "--max-w", "1", "--threads", "1", str(tiny_gf2)],
        ):
            with dev_full.open("wb") as out_fh:
                res_full = subprocess.run(cmd, stdout=out_fh, stderr=subprocess.PIPE, text=True, check=False)
            assert res_full.returncode != 0, f"Engine returned 0 despite /dev/full failure: {cmd}"
            assert "stdout write failed" in res_full.stderr
            assert "runtime error:" not in res_full.stderr


def test_strict_json_symlink_and_fetcher_negative_controls(tmp_path: Path) -> None:
    for bad_json in (
        '{"a": 1, "a": 2}',
        '{"x": 1.5}',
        '{"x": NaN}',
        '{"x": Infinity}',
        '{"x": -Infinity}',
    ):
        with pytest.raises(ValueError):
            cert_mod.strict_json_loads(bad_json)

    real_dir = tmp_path / "real"
    real_dir.mkdir()
    real_file = real_dir / "data.json"
    real_file.write_text('{"ok": 1}\n', encoding="utf-8")

    sym_file = tmp_path / "sym.json"
    sym_file.symlink_to(real_file)
    with pytest.raises(ValueError, match="Symlink"):
        cert_mod.strict_json_load(sym_file, root=tmp_path)

    sym_dir = tmp_path / "symdir"
    sym_dir.symlink_to(real_dir)
    with pytest.raises(ValueError, match="Symlink"):
        cert_mod.strict_json_load(sym_dir / "data.json", root=tmp_path)

    outside = tmp_path.parent / "outside_probe.json"
    with pytest.raises(ValueError, match="escapes root"):
        cert_mod.reject_symlinks(outside, root=tmp_path)

    # Fetcher negative parser checks
    spec = importlib.util.spec_from_file_location("fetch_q2p10_mod", SCRIPTS_DIR / "fetch_codetables_q2_phase10_pin.py")
    assert spec is not None and spec.loader is not None
    fetch_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fetch_mod)

    for bad_date in ("Last change: 99.99.20245", "Last change: 31.02.2024", "Last change: 23.05.20241"):
        with pytest.raises(ValueError):
            fetch_mod.parse_last_change(bad_date)
    with pytest.raises(ValueError):
        fetch_mod.parse_baseline_binary_matrix("Construction of a [[25, 5, 1]]\nlast modified: 2005-06-24\n", 25, 5, 7)
    with pytest.raises(ValueError):
        fetch_mod.parse_table_cells('<A title="n=257, k=1">1</A>')

    # Prior-art builder refuses mismatched cutoff_date without writing output
    bad_out = tmp_path / "should_not_write.json"
    r_cut = subprocess.run(
        [
            sys.executable,
            "-O",
            str(SCRIPTS_DIR / "build_prior_art_q2_phase10_pin.py"),
            "--cutoff-date",
            "1900-01-01",
            "--out",
            str(bad_out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_cut.returncode != 0 and not bad_out.exists()

    # Quantavane sitemap on-disk SHA-256 matches prior_art_pin.json
    qv_sha = hashlib.sha256((DATA_DIR / "quantavane_sitemap_pin.xml").read_bytes()).hexdigest()
    prior = cert_mod.strict_json_load(DATA_DIR / "prior_art_pin.json", root=REPO_ROOT)
    qv_src = next(s for s in prior["sources"] if s["id"] == "quantavane_2026")
    assert qv_src["artifact_sha256"] == qv_sha


def test_r1_remediation_b1_b2_b3_n3_controls(tmp_path: Path) -> None:
    # B1: Prior-art builder strict JSON + strict_int reject floats, 1e999, NaN, dup keys, and booleans
    b_spec = importlib.util.spec_from_file_location(
        "build_prior_art_q2p10_mod", SCRIPTS_DIR / "build_prior_art_q2_phase10_pin.py"
    )
    assert b_spec is not None and b_spec.loader is not None
    build_mod = importlib.util.module_from_spec(b_spec)
    b_spec.loader.exec_module(build_mod)

    for bad_json in (
        '{"a": 1, "a": 2}',
        '{"x": 1.5}',
        '{"x": 1e999}',
        '{"x": NaN}',
        '{"x": Infinity}',
    ):
        with pytest.raises(ValueError):
            build_mod.strict_json_loads(bad_json)
    meta_parsed = build_mod.strict_json_loads('{"x": 5.9, "big": 1e999}', allow_float_metadata=True)
    assert isinstance(meta_parsed["x"], str) and isinstance(meta_parsed["big"], str)
    for bad_int in (True, False, 5.9, "5", meta_parsed["x"]):
        with pytest.raises(ValueError):
            build_mod.strict_int(bad_int, "probe")
    assert build_mod.strict_int(60, "ok") == 60

    # B1 (Hashimoto q selector): malformed q values in any of the 4 buckets must raise, never silently skip
    for bucket in (
        "parent_certificates",
        "single_operator_cells",
        "pure_only_closure_cells",
        "transitive_pure_cells",
    ):
        d_key = "d" if bucket == "parent_certificates" else "new_d"
        for bad_q_json in ("true", "false", "2.0", '"2"'):
            payload_str = (
                '{"parent_certificates": [], "single_operator_cells": [], '
                '"pure_only_closure_cells": [], "transitive_pure_cells": []}'
            )
            doc = build_mod.strict_json_loads(payload_str, allow_float_metadata=True)
            row = build_mod.strict_json_loads(
                f'{{"q": {bad_q_json}, "n": 60, "k": 40, "{d_key}": 6}}',
                allow_float_metadata=True,
            )
            doc[bucket].append(row)
            with pytest.raises(ValueError, match=f"hashimoto\\.{bucket}\\.q"):
                build_mod.extract_hashimoto_q2_codes(doc)

    # B2: Matrix-derived GF(4) CRT constituent decomposition matches exact dimensions for all 7 records
    f4 = cert_mod.GF4()
    rec_doc = cert_mod.strict_json_load(DATA_DIR / "records.json", root=REPO_ROOT)
    expected_crt = {
        "rec_56_36_6": "(x+1):4 + (x^6+wx^5+w^2x^3+wx+1):6",
        "rec_60_40_6": "(x+1):2 + (x^2+x+w):2 + (x^2+x+w^2):2 + (x^2+wx+1):4",
        "rec_78_56_6": "(x+1):4 + (x+w^2):1 + (x^2+x+w):2 + (x^2+x+w^2):2 + (x^2+wx+1):2",
        "rec_80_58_6": "(x+1):5 + (x^2+x+w):2 + (x^2+x+w^2):2 + (x^2+wx+1):2",
        "rec_121_95_6": "(x+1):2 + (x+w):1 + (x^2+x+w):4 + (x^2+x+w^2):2 + (x^2+wx+1):4",
        "rec_123_97_6": "(x+1):3 + (x+w):1 + (x+w^2):1 + (x^2+x+w):2 + (x^2+x+w^2):2 + (x^2+wx+1):4",
        "rec_127_101_6": "(x+1):3 + (x^5+x^3+1):5 + (x^5+x^4+x^3+x^2+1):5",
    }
    for entry in rec_doc["records"]:
        if entry["role"] != "record":
            continue
        decomp = cert_mod.compute_gf4_crt_decomposition(f4, entry["H_gf4"], entry["symmetry"])
        assert cert_mod.format_crt_summary(decomp) == expected_crt[entry["id"]]
        assert sum(item["dim"] for item in decomp) == entry["r"]
        assert all(item["self_conjugate"] or item["partner_dim"] == 0 for item in decomp)

    # B3: Coordinated tampering of source metadata, beating_triples, or nonexistence_upper_bounds is rejected
    pin = cert_mod.strict_json_load(DATA_DIR / "codetables_q2_phase10_pin.json", root=REPO_ROOT)
    prior_base = cert_mod.strict_json_load(DATA_DIR / "prior_art_pin.json", root=REPO_ROOT)

    for field, forged_val in (
        ("date", "2099-01-01"),
        ("reference", "Forged source credit"),
        ("url", "https://example.invalid/forged"),
        ("pinned_ref", "forged-ref"),
        ("type", "forged_type"),
    ):
        mut = copy.deepcopy(prior_base)
        mut["sources"][0][field] = forged_val
        with pytest.raises(ValueError, match="source metadata digest mismatch"):
            cert_mod.validate_pins_and_recompute_prior_art(pin, mut)

    mut_beat = copy.deepcopy(prior_base)
    mut_beat["sources"][0]["beating_triples"] = []
    with pytest.raises(ValueError, match="stored beating_triples list mismatch"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, mut_beat)

    mut_nub = copy.deepcopy(prior_base)
    mut_nub["nonexistence_upper_bounds"].append(
        {"n": 60, "k": 40, "d_upper_proven": 5, "source": "forged"}
    )
    with pytest.raises(ValueError, match="nonexistence_upper_bounds digest mismatch"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, mut_nub)

    # N3: Fetcher parse_cell_page rejects fallback without explicit upper bound and mismatched headings
    f_spec = importlib.util.spec_from_file_location("fetch_q2p10_n3_mod", SCRIPTS_DIR / "fetch_codetables_q2_phase10_pin.py")
    assert f_spec is not None and f_spec.loader is not None
    fetch_mod = importlib.util.module_from_spec(f_spec)
    f_spec.loader.exec_module(fetch_mod)

    no_ub_html = "Construction of a [[60, 40, 5]]\nLast change: 10.06.2024\n"
    with pytest.raises(ValueError, match="lacks an explicit upper bound"):
        fetch_mod.parse_cell_page(no_ub_html, no_ub_html.encode("utf-8"), "https://example.invalid", 60, 40, 5, 6)

    bad_head_html = "Construction of a [[61, 40, 5]]\nLower bound: 5\nUpper bound: 6\nLast change: 10.06.2024\n"
    with pytest.raises(ValueError, match="heading"):
        fetch_mod.parse_cell_page(bad_head_html, bad_head_html.encode("utf-8"), "https://example.invalid", 60, 40, 5, 6)
    _ = tmp_path


def test_package_hygiene_no_leaks() -> None:
    banned_host_tokens = (
        "/" + "home/",
        "/" + "Users/",
        "/" + "tmp/",
        "/" + "var" + "/" + "tmp/",
        "/" + "private/",
        "/" + "var/folders/",
    )
    banned_meta_tokens = (
        "Co-Authored" + "-By",
        "anthro" + "pic",
        "clau" + "de",
        "open" + "ai",
        "gem" + "ini",
        "anti" + "gravity",
        "chat" + "gpt",
        "LD_" + "PRELOAD",
        "dl" + "fcn",
        "dl" + "sym",
        "RTLD_" + "NEXT",
        "fsanitize=" + "address",
        "Address" + "Sanitizer",
    )

    files_to_scan = [
        *([NOTE_PATH] if NOTE_PATH.exists() else []),
        *RUNTIME_SCRIPTS,
        cert_mod.MAC_C_PATH,
        cert_mod.DIRECT_C_PATH,
        DATA_DIR / "codetables_q2_phase10_pin.json",
        DATA_DIR / "prior_art_pin.json",
        DATA_DIR / "quantavane_sitemap_pin.xml",
        DATA_DIR / "records.json",
        DATA_DIR / "certificates.json",
        REPO_ROOT / "tests" / "test_codetables_q2_phase10.py",
    ]
    for path in files_to_scan:
        text = cert_mod.read_text_lf_strict(path, root=REPO_ROOT)
        low = text.lower()
        for tok in banned_host_tokens:
            assert tok not in text, f"Host path leak {tok!r} found in {path.relative_to(REPO_ROOT)}"
        for tok in banned_meta_tokens:
            assert tok.lower() not in low, f"Meta token leak {tok!r} found in {path.relative_to(REPO_ROOT)}"
