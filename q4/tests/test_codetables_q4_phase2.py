"""Comprehensive audit and regression test suite for q = 4 (GF(16) / GF(4)-additive) codetables.de Phase 2."""

from __future__ import annotations

import ast
import copy
import os
import random
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data" / "codetables_q4_phase2"
NOTE_PATH = REPO_ROOT / "docs" / "codetables_q4_phase2_note.md"
SCRIPTS_DIR = REPO_ROOT / "scripts"

sys.path.insert(0, str(SCRIPTS_DIR))
import certify_codetables_q4_phase2 as cert_mod  # noqa: E402
import render_codetables_q4_phase2_note as render_mod  # noqa: E402

RUNTIME_SCRIPTS = (
    SCRIPTS_DIR / "fetch_codetables_q4_phase2_pin.py",
    SCRIPTS_DIR / "build_prior_art_q4_phase2_pin.py",
    SCRIPTS_DIR / "certify_codetables_q4_phase2.py",
    SCRIPTS_DIR / "render_codetables_q4_phase2_note.py",
)


@pytest.fixture(scope="module")
def compiled_engines(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    build_dir = tmp_path_factory.mktemp("q4_p2_engines")
    return cert_mod.compile_engines(build_dir)


def test_runtime_scripts_zero_ast_assert_and_zero_floats() -> None:
    for script in RUNTIME_SCRIPTS:
        src = cert_mod.read_text_lf_strict(script, root=REPO_ROOT)
        tree = ast.parse(src, filename=str(script))
        for node in ast.walk(tree):
            assert not isinstance(node, ast.Assert), f"ast.Assert forbidden in {script.name}:{node.lineno}"
            if isinstance(node, ast.Constant):
                assert not isinstance(node.value, float), f"Float literal forbidden in {script.name}:{node.lineno}"
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id != "float", f"float() call forbidden in {script.name}:{node.lineno}"

    for fname in (
        "codetables_q4_phase2_pin.json",
        "prior_art_pin.json",
        "records.json",
        "certificates.json",
    ):
        obj = cert_mod.strict_json_load(DATA_DIR / fname, root=REPO_ROOT)
        assert isinstance(obj, dict)


def test_certifier_check_under_python_dash_O() -> None:
    rec_path = DATA_DIR / "records.json"
    cert_path = DATA_DIR / "certificates.json"
    rec_before = (rec_path.stat().st_mtime_ns, rec_path.read_bytes())
    cert_before = (cert_path.stat().st_mtime_ns, cert_path.read_bytes())

    cmd = [sys.executable, "-O", str(SCRIPTS_DIR / "certify_codetables_q4_phase2.py"), "--check", "--threads", "3"]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"--check failed:\nstdout={res.stdout}\nstderr={res.stderr}"
    assert "CHECK PASS" in res.stdout

    assert (rec_path.stat().st_mtime_ns, rec_path.read_bytes()) == rec_before
    assert (cert_path.stat().st_mtime_ns, cert_path.read_bytes()) == cert_before


def test_note_renderer_check_read_only_and_crlf_rejection(tmp_path: Path) -> None:
    target_note = NOTE_PATH if NOTE_PATH.exists() else NOTE_PATH.with_suffix(".pdf")
    assert target_note.is_file() and not target_note.is_symlink()
    before_stat = target_note.stat()
    before_bytes = target_note.read_bytes()
    if target_note.suffix == ".md":
        assert b"\r" not in before_bytes and b"\x00" not in before_bytes
    else:
        assert before_bytes.startswith(b"%PDF-") and len(before_bytes) >= 1024

    cmd = [sys.executable, "-O", str(SCRIPTS_DIR / "render_codetables_q4_phase2_note.py"), "--check"]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"note --check failed:\nstdout={res.stdout}\nstderr={res.stderr}"
    assert "NOTE CHECK PASS" in res.stdout

    assert target_note.stat().st_mtime_ns == before_stat.st_mtime_ns
    assert target_note.read_bytes() == before_bytes

    for name, payload in (
        ("cr.txt", b"hello\rworld\n"),
        ("crlf.txt", b"hello\r\nworld\r\n"),
        ("nul.txt", b"hello\x00world\n"),
    ):
        p = tmp_path / name
        p.write_bytes(payload)
        with pytest.raises(ValueError):
            cert_mod.read_text_lf_strict(p, root=tmp_path)


def _brute_force_f16(
    f16: cert_mod.GF16,
    h_mat: list[list[int]],
    max_w: int,
) -> tuple[list[int], list[int], list[int]]:
    r, n = len(h_mat), len(h_mat[0])
    stab_set: set[tuple[int, ...]] = set()
    a_dist = [0] * (n + 1)
    if r == 1:
        for c0 in range(16):
            vec = tuple(f16.mul(c0, h_mat[0][j]) for j in range(n))
            stab_set.add(vec)
            a_dist[sum(1 for x in vec if x != 0)] += 1
    elif r == 2:
        for c0 in range(16):
            row0 = [f16.mul(c0, h_mat[0][j]) for j in range(n)]
            for c1 in range(16):
                vec = tuple(row0[j] ^ f16.mul(c1, h_mat[1][j]) for j in range(n))
                stab_set.add(vec)
                a_dist[sum(1 for x in vec if x != 0)] += 1
    else:
        raise ValueError("Brute-force helper supports r <= 2")

    stab_counts = [0] * max_w
    log_counts = [0] * max_w

    def dfs(start: int, left: int, pos: list[int], val: list[int]) -> None:
        if left == 0:
            for row in h_mat:
                acc = 0
                for p, v in zip(pos, val, strict=True):
                    acc ^= f16.mul(row[p], f16.conj(v))
                if acc != 0:
                    return
            vec = [0] * n
            for p, v in zip(pos, val, strict=True):
                vec[p] = v
            w = len(pos)
            if tuple(vec) in stab_set:
                stab_counts[w - 1] += 1
            else:
                log_counts[w - 1] += 1
            return
        for idx in range(start, n - left + 1):
            pos.append(idx)
            for v in range(1, 16):
                val.append(v)
                dfs(idx + 1, left - 1, pos, val)
                val.pop()
            pos.pop()

    for w in range(1, max_w + 1):
        dfs(0, w, [], [])
    return a_dist, stab_counts, log_counts


def _brute_force_gf4(
    f4: cert_mod.GF4,
    x_mat: list[list[int]],
    z_mat: list[list[int]],
    max_w: int,
) -> tuple[list[int], list[int], list[int]]:
    s4, n = len(x_mat), len(x_mat[0])
    stab_set: set[tuple[tuple[int, ...], tuple[int, ...]]] = set()
    a_dist = [0] * (n + 1)

    def enum_stab(row_i: int, cur_x: list[int], cur_z: list[int]) -> None:
        if row_i == s4:
            tx, tz = tuple(cur_x), tuple(cur_z)
            stab_set.add((tx, tz))
            wt = sum(1 for j in range(n) if tx[j] or tz[j])
            a_dist[wt] += 1
            return
        for c in range(4):
            nx = [cur_x[j] ^ f4.mul(c, x_mat[row_i][j]) for j in range(n)]
            nz = [cur_z[j] ^ f4.mul(c, z_mat[row_i][j]) for j in range(n)]
            enum_stab(row_i + 1, nx, nz)

    enum_stab(0, [0] * n, [0] * n)
    stab_counts = [0] * max_w
    log_counts = [0] * max_w

    def dfs(start: int, left: int, pos: list[int], pvals: list[int]) -> None:
        if left == 0:
            for i in range(s4):
                acc = 0
                for p, pv in zip(pos, pvals, strict=True):
                    ex, ez = pv & 3, pv >> 2
                    acc ^= f4.mul(x_mat[i][p], ez) ^ f4.mul(z_mat[i][p], ex)
                if acc != 0:
                    return
            vx = [0] * n
            vz = [0] * n
            for p, pv in zip(pos, pvals, strict=True):
                vx[p] = pv & 3
                vz[p] = pv >> 2
            w = len(pos)
            if (tuple(vx), tuple(vz)) in stab_set:
                stab_counts[w - 1] += 1
            else:
                log_counts[w - 1] += 1
            return
        for idx in range(start, n - left + 1):
            pos.append(idx)
            for pv in range(1, 16):
                pvals.append(pv)
                dfs(idx + 1, left - 1, pos, pvals)
                pvals.pop()
            pos.pop()

    for w in range(1, max_w + 1):
        dfs(0, w, [], [])
    return a_dist, stab_counts, log_counts


def test_brute_force_differential_fuzz_dual_engines(
    compiled_engines: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    mac_bin, direct_bin = compiled_engines
    f16 = cert_mod.GF16()
    f4 = cert_mod.GF4()

    # 1) GF(16) Hermitian cases (pure and impure!)
    f16_cases = [
        ([[1, 1, 1, 1]], 2),
        ([[1, 1, 1, 1, 0], [0, 1, 2, 4, 3]], 2),
        ([[1, 1, 0, 0, 0, 0], [0, 0, 1, 1, 1, 1]], 2),
    ]
    # Make sure second case is HSO: row0=[1,1,1,1,0], row1=[0,1,1,0,0] is HSO since 1*1+1*1=0, norm=0!
    f16_cases[1] = ([[1, 1, 1, 1, 0], [0, 1, 1, 0, 0]], 2)
    for idx, (h_mat, max_w) in enumerate(f16_cases):
        cert_mod.verify_hermitian_hso_and_rank(f16, h_mat)
        a_bf, stab_bf, log_bf = _brute_force_f16(f16, h_mat, max_w)
        n = len(h_mat[0])
        b_bf = cert_mod.macwilliams_q16_prefix(a_bf, n, max_w, 16 ** len(h_mat))

        mp = tmp_path / f"fuzz_f16_{idx}.txt"
        cert_mod.write_gf16_matrix_file(mp, h_mat)
        e1 = cert_mod.run_engine_macwilliams(mac_bin, mp, gf4_mode=False, threads=2)
        e2 = cert_mod.run_engine_direct(direct_bin, mp, max_w=max_w, gf4_mode=False, threads=2, find_witness=True)
        assert e1["A"] == a_bf
        assert e2["stab_counts"] == stab_bf == a_bf[1 : max_w + 1]
        assert e2["logical_counts"] == log_bf == [b_bf[w] - a_bf[w] for w in range(1, max_w + 1)]
        if e2["witness"] is not None:
            assert cert_mod.verify_witness_f16_python(f16, h_mat, e2["witness"]["pos"], e2["witness"]["val"], expected_w=max_w + 1)

    # 2) GF(4)-additive cases (pure and impure!)
    gf4_cases = [
        ([[1, 1, 0, 0], [0, 0, 1, 1]], [[0, 0, 0, 0], [0, 0, 0, 0]], 2),
        ([[1, 1, 1, 1, 0], [0, 0, 0, 0, 0], [1, 2, 3, 0, 1]], [[0, 0, 0, 0, 0], [1, 1, 1, 1, 0], [0, 0, 0, 0, 0]], 2),
    ]
    # Check symplectic on case 1: X0.Z1 = 1+1+1+1 = 0, X2.Z1 = 1+2+3+0 = 0! Both symplectic isotropic!
    for idx, (xm, zm, max_w) in enumerate(gf4_cases):
        cert_mod.verify_gf4_symplectic_and_rank(f4, xm, zm)
        a_bf, stab_bf, log_bf = _brute_force_gf4(f4, xm, zm, max_w)
        n = len(xm[0])
        b_bf = cert_mod.macwilliams_q16_prefix(a_bf, n, max_w, 4 ** len(xm))

        mp = tmp_path / f"fuzz_gf4_{idx}.txt"
        cert_mod.write_gf4_matrix_file(mp, xm, zm)
        e1 = cert_mod.run_engine_macwilliams(mac_bin, mp, gf4_mode=True, threads=2)
        e2 = cert_mod.run_engine_direct(direct_bin, mp, max_w=max_w, gf4_mode=True, threads=2, find_witness=True)
        assert e1["A"] == a_bf
        assert e2["stab_counts"] == stab_bf == a_bf[1 : max_w + 1]
        assert e2["logical_counts"] == log_bf == [b_bf[w] - a_bf[w] for w in range(1, max_w + 1)]
        if e2["witness"] is not None:
            assert cert_mod.verify_witness_gf4_python(
                f4, xm, zm, e2["witness"]["pos"], e2["witness"]["x"], e2["witness"]["z"], expected_w=max_w + 1
            )


def test_negative_controls_and_tamper_rejection() -> None:
    f4 = cert_mod.GF4()
    f16 = cert_mod.GF16()
    f64 = cert_mod.GF64()
    f257 = cert_mod.Fermat257Context(f16)
    pin = cert_mod.strict_json_load(DATA_DIR / "codetables_q4_phase2_pin.json", root=REPO_ROOT)
    prior = cert_mod.strict_json_load(DATA_DIR / "prior_art_pin.json", root=REPO_ROOT)
    rec_doc = cert_mod.strict_json_load(DATA_DIR / "records.json", root=REPO_ROOT)
    cert_doc = cert_mod.strict_json_load(DATA_DIR / "certificates.json", root=REPO_ROOT)

    # Sanity: clean artifacts pass
    render_mod.validate_artifacts_for_render(f4, f16, f64, f257, pin, prior, rec_doc, cert_doc)

    # 1) Altered construction_label rejected
    bad_rec = copy.deepcopy(rec_doc)
    bad_rec["records"][1]["construction_label"] = "Fabricated label"
    with pytest.raises(ValueError, match="construction_label"):
        render_mod.validate_artifacts_for_render(f4, f16, f64, f257, pin, prior, bad_rec, cert_doc)

    # 2) Altered construction_meta rejected (reconstruction mismatch)
    bad_rec2 = copy.deepcopy(rec_doc)
    bad_rec2["records"][3]["construction_meta"]["orbit_weights_gf4"][0] = 1 if bad_rec2["records"][3]["construction_meta"]["orbit_weights_gf4"][0] != 1 else 2
    with pytest.raises(ValueError, match="reconstruction"):
        render_mod.validate_artifacts_for_render(f4, f16, f64, f257, pin, prior, bad_rec2, cert_doc)

    # 3) Forged candidate cell_page_url rejected
    bad_pin = copy.deepcopy(pin)
    bad_pin["candidate_cell_pages"]["65,54"]["url"] = "https://example.invalid/forged"
    with pytest.raises(ValueError, match="forged candidate page URL"):
        cert_mod.validate_pins_and_recompute_prior_art(bad_pin, prior)

    # 4) Altered cutoff_date rejected
    bad_prior = copy.deepcopy(prior)
    bad_prior["cutoff_date"] = "2024-05-24"
    with pytest.raises(ValueError, match="cutoff_date"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior)

    # 5) Dropping Phase 1 Q4 excluded source or any Phase 1 triple rejected
    bad_prior2 = copy.deepcopy(prior)
    bad_prior2["sources"] = [s for s in bad_prior2["sources"] if s["id"] != cert_mod.REQUIRED_PHASE1_SOURCE_ID]
    with pytest.raises(ValueError, match="sources list incomplete"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior2)

    bad_prior2b = copy.deepcopy(prior)
    for src in bad_prior2b["sources"]:
        if src["id"] == cert_mod.REQUIRED_PHASE1_SOURCE_ID:
            src["triples"] = src["triples"][:-1]
    with pytest.raises(ValueError, match="extracted_n_le_100_count|Phase 1 Q4"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior2b)

    # 6) Tampered excluded_cells_standard rejected
    bad_prior3 = copy.deepcopy(prior)
    first_key = next(iter(bad_prior3["excluded_cells_standard"]))
    del bad_prior3["excluded_cells_standard"][first_key]
    bad_prior3["excluded_cells_standard_count"] -= 1
    with pytest.raises(ValueError, match="excluded_cells_standard"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior3)

    # 7) Bool-as-int schema_version rejected in certificates.json
    bad_cert = copy.deepcopy(cert_doc)
    bad_cert["schema_version"] = True
    with pytest.raises(ValueError, match="header metadata"):
        render_mod.validate_artifacts_for_render(f4, f16, f64, f257, pin, prior, rec_doc, bad_cert)

    # 8) Tampered witness rejected in certificates.json
    bad_cert2 = copy.deepcopy(cert_doc)
    v0 = bad_cert2["certificates"][3]["engine2_witness"]["val"][0]
    bad_cert2["certificates"][3]["engine2_witness"]["val"][0] = 1 if v0 != 1 else 2
    with pytest.raises(ValueError, match="witness"):
        render_mod.validate_artifacts_for_render(f4, f16, f64, f257, pin, prior, rec_doc, bad_cert2)

    # 9) Tampered tamper_controls flag rejected
    bad_cert3 = copy.deepcopy(cert_doc)
    bad_cert3["tamper_controls"]["dropped_row_dual_engine_match"] = False
    with pytest.raises(ValueError, match="tamper_controls"):
        render_mod.validate_artifacts_for_render(f4, f16, f64, f257, pin, prior, rec_doc, bad_cert3)

    # 10) Mutual independence rejects dependent pair ([[67, 51, 6]]_4 -> Extend [[68, 51, 6]]_4)
    ct_cells, _, _, _ = cert_mod.validate_pins_and_recompute_prior_art(pin, prior)
    fake_primaries = [
        {"id": "rec_67_51_6", "n": 67, "k": 51, "d": 6},
        {"id": "rec_68_51_6", "n": 68, "k": 51, "d": 6},
    ]
    violations = cert_mod.verify_mutual_independence(fake_primaries, ct_cells=ct_cells, n_max=100)
    assert len(violations) == 1 and "rec_68_51_6" in violations[0]

    # 11) Altered completeness flag on rec_65_54_5 rejected
    bad_rec3 = copy.deepcopy(rec_doc)
    rec65_54 = next(e for e in bad_rec3["records"] if e["id"] == "rec_65_54_5")
    rec65_54["construction_meta"]["complete_in_pg_s4_minus_1_4"] = False
    with pytest.raises(ValueError, match="completeness flag mismatch"):
        render_mod.validate_artifacts_for_render(f4, f16, f64, f257, pin, prior, bad_rec3, cert_doc)

    # 12) Widened (65,54) upper bound [4,6] (preserving HTML SHA-256) rejected
    bad_pin_widen = copy.deepcopy(pin)
    bad_pin_widen["cells"]["65,54"]["d_upper"] = 6
    bad_pin_widen["cells"]["65,54"]["raw"] = "4-6"
    bad_pin_widen["candidate_cell_pages"]["65,54"]["d_upper"] = 6
    with pytest.raises(ValueError, match="pinned live bounds"):
        cert_mod.validate_pins_and_recompute_prior_art(bad_pin_widen, prior)

    # 13) Forged Phase 1 certificates_sha256 rejected
    bad_prior_sha = copy.deepcopy(prior)
    for src in bad_prior_sha["sources"]:
        if src["id"] == cert_mod.REQUIRED_PHASE1_SOURCE_ID:
            src["certificates_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="certificates_sha256|Upstream digest"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior_sha)

    # 14) Bool date on Hashimoto source rejected
    bad_prior_date = copy.deepcopy(prior)
    for src in bad_prior_date["sources"]:
        if src["id"] == "hashimoto_qecc_codetables_2026":
            src["date"] = True
    with pytest.raises(ValueError, match=r"sources\[hashimoto_qecc_codetables_2026\]\.date"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior_date)

    # 15) Tampered exact_optimal flag rejected
    bad_cert4 = copy.deepcopy(cert_doc)
    bad_cert4["certificates"][1]["exact_optimal"] = False
    with pytest.raises(ValueError, match="exact_optimal"):
        render_mod.validate_artifacts_for_render(f4, f16, f64, f257, pin, prior, rec_doc, bad_cert4)

    # 16) Tampered pg_line_coverage rejected
    bad_cert5 = copy.deepcopy(cert_doc)
    bad_cert5["pg_line_coverage"]["pg10_4_affine_64"]["missing_lines"] = 0
    with pytest.raises(ValueError, match="pg_line_coverage"):
        render_mod.validate_artifacts_for_render(f4, f16, f64, f257, pin, prior, rec_doc, bad_cert5)

    # 17) Omitting a pinned prior-art source triple (preserving eprint_sha256) rejected
    bad_prior_omit = copy.deepcopy(prior)
    for src in bad_prior_omit["sources"]:
        if src["id"] == "arxiv_2609_22503v1":
            src["triples"] = []
    with pytest.raises(ValueError, match="extracted_n_le_100_count|triples SHA-256"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior_omit)

    # 18) Matching count but altered triple in a pinned prior-art source rejected via canonical triples SHA-256
    bad_prior_swap = copy.deepcopy(prior)
    for src in bad_prior_swap["sources"]:
        if src["id"] == "arxiv_2609_22503v1":
            src["triples"] = [[51, 33, 5], [51, 39, 3]]
    with pytest.raises(ValueError, match="canonical triples SHA-256"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior_swap)

    # 19) Renderer rejects zeroed artifact provenance digests and tampered numerical certificate fields
    for dig_key in ("codetables_pin_sha256", "prior_art_pin_sha256", "records_json_sha256"):
        bad_dig = copy.deepcopy(cert_doc)
        bad_dig[dig_key] = "0" * 64
        with pytest.raises(ValueError, match=dig_key):
            render_mod.validate_artifacts_for_render(f4, f16, f64, f257, pin, prior, rec_doc, bad_dig)

    bad_msw = copy.deepcopy(cert_doc)
    bad_msw["certificates"][0]["min_stab_wt"] = 1
    with pytest.raises(ValueError, match="min_stab_wt"):
        render_mod.validate_artifacts_for_render(f4, f16, f64, f257, pin, prior, rec_doc, bad_msw)

    bad_rank = copy.deepcopy(cert_doc)
    bad_rank["certificates"][0]["gf2_symplectic_rank"] = 999
    with pytest.raises(ValueError, match="gf2_symplectic_rank"):
        render_mod.validate_artifacts_for_render(f4, f16, f64, f257, pin, prior, rec_doc, bad_rank)

    bad_log = copy.deepcopy(cert_doc)
    bad_log["certificates"][0]["engine1_logicals_at_d"] = -5
    with pytest.raises(ValueError, match="enumerator/logical"):
        render_mod.validate_artifacts_for_render(f4, f16, f64, f257, pin, prior, rec_doc, bad_log)


def test_c11_engines_strict_parsing_capacity_and_devfull(
    compiled_engines: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    mac_bin, direct_bin = compiled_engines

    bad_inputs: list[tuple[str, bytes]] = [
        ("cr.txt", b"1 4\r\n1 1 1 1\r\n"),
        ("nul.txt", b"1 4\n1 1 1 1\x00\n"),
        ("wrap32.txt", b"4294967297 4\n1 1 1 1\n"),
        ("trailing.txt", b"1 4\n1 1 1 1 extra\n"),
        ("two_r_gt_n.txt", b"3 4\n1 1 1 1\n0 0 0 0\n0 0 0 0\n"),
    ]
    for name, payload in bad_inputs:
        p = tmp_path / name
        p.write_bytes(payload)
        r1 = subprocess.run([str(mac_bin), "--threads", "1", str(p)], capture_output=True, text=True, check=False)
        r2 = subprocess.run(
            [str(direct_bin), "--max-w", "1", "--threads", "1", str(p)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert r1.returncode != 0, f"Engine 1 accepted malformed {name}"
        assert r2.returncode != 0, f"Engine 2 accepted malformed {name}"
        assert "runtime error:" not in r1.stderr
        assert "runtime error:" not in r2.stderr

    # Engine 2 wit_w > n clean null-witness handling: r=1, n=2, row=[1, 1] (1+1=0 -> HSO), max_w=2 => wit_w=3 > n=2
    tiny2_path = tmp_path / "tiny2_hso.txt"
    tiny2_path.write_bytes(b"1 2\n1 1\n")
    res_null = subprocess.run(
        [str(direct_bin), "--max-w", "2", "--find-witness", "--threads", "1", str(tiny2_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_null.returncode == 0, res_null.stderr
    assert "runtime error:" not in res_null.stderr
    assert cert_mod.strict_json_loads(res_null.stdout)["witness"] is None

    # Engine 2 MAX_HT_CAP capacity guard: r=1, n=100, row=[1]*100 (100 even -> HSO), max_w=6 (C(50,3)*15^3 = 66M > 4M)
    big_path = tmp_path / "cap_guard.txt"
    big_path.write_text("1 100\n" + " ".join(["1"] * 100) + "\n", encoding="ascii")
    res_cap = subprocess.run(
        [str(direct_bin), "--max-w", "6", "--threads", "1", str(big_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_cap.returncode == 2
    assert "exceeds safe capacity bound" in res_cap.stderr
    assert "runtime error:" not in res_cap.stderr

    # Reject leading-zero out-of-range GF(4) entry (05 > 3) in BOTH C11 engines
    bad_gf4 = tmp_path / "leading_zero_oob_gf4.txt"
    bad_gf4.write_bytes(b"1 4\n05 1 1 1 0 0 0 0\n")
    for cmd in (
        [str(mac_bin), "--gf4", "--threads", "1", str(bad_gf4)],
        [str(direct_bin), "--gf4", "--max-w", "1", "--threads", "1", str(bad_gf4)],
    ):
        res_oob = subprocess.run(cmd, capture_output=True, text=True, check=False)
        assert res_oob.returncode != 0, f"Engine accepted out-of-range GF(4) token 05: {cmd}"
        assert "runtime error:" not in res_oob.stderr

    # PG line-completeness scanner fails closed (rc=2) when uncovered points exceed 2048 capacity
    f4 = cert_mod.GF4()
    f64 = cert_mod.GF64()
    aff32_x, aff32_z = cert_mod.build_p1_gf64_rs_subspace_gf4(f4, f64, 3, [1] * 64, include_p_inf=False)
    aff32_x = [row[:32] for row in aff32_x]
    aff32_z = [row[:32] for row in aff32_z]
    aff32_path = tmp_path / "pg10_aff32_overcap.txt"
    cert_mod.write_gf4_matrix_file(aff32_path, aff32_x, aff32_z)
    res_overcap = subprocess.run(
        [str(direct_bin), "--gf4", "--pg-line-complete", "--threads", "2", str(aff32_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_overcap.returncode == 2, f"Expected rc=2 on over-capacity PG scan, got {res_overcap.returncode}"
    assert "exceeds exact line-counting capacity" in res_overcap.stderr
    assert "runtime error:" not in res_overcap.stderr

    # Both C11 engines must fail closed (nonzero exit) on /dev/full stdout write failure (both f16 and gf4 modes!)
    dev_full = Path("/dev/full")
    if dev_full.exists():
        tiny_f16 = tmp_path / "tiny_devfull_f16.txt"
        tiny_f16.write_bytes(b"1 4\n1 1 1 1\n")
        tiny_gf4 = tmp_path / "tiny_devfull_gf4.txt"
        tiny_gf4.write_bytes(b"1 4\n1 1 1 1 0 0 0 0\n")
        for cmd in (
            [str(mac_bin), "--threads", "1", str(tiny_f16)],
            [str(mac_bin), "--gf4", "--threads", "1", str(tiny_gf4)],
            [str(direct_bin), "--max-w", "1", "--threads", "1", str(tiny_f16)],
            [str(direct_bin), "--gf4", "--max-w", "1", "--threads", "1", str(tiny_gf4)],
        ):
            with dev_full.open("wb") as out_fh:
                res_full = subprocess.run(cmd, stdout=out_fh, stderr=subprocess.PIPE, text=True, check=False)
            assert res_full.returncode != 0, f"Engine returned 0 despite /dev/full stdout write failure: {cmd}"
            assert "stdout write failed" in res_full.stderr
            assert "runtime error:" not in res_full.stderr


def test_c11_engines_pthread_eagain_fail_closed(
    compiled_engines: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    mac_bin, direct_bin = compiled_engines

    interposer_c = tmp_path / "fail_pthread.c"
    interposer_so = tmp_path / "libfail_pthread.so"
    interposer_c.write_text(
        """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>

static atomic_int call_count = 0;

int pthread_create(pthread_t *thread, const pthread_attr_t *attr,
                   void *(*start_routine)(void *), void *arg) {
    int c = atomic_fetch_add(&call_count, 1) + 1;
    if (c == 2) {
        return EAGAIN;
    }
    int (*real_create)(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *) =
        (int (*)(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *))dlsym(RTLD_NEXT, "pthread_create");
    return real_create(thread, attr, start_routine, arg);
}
""".lstrip(),
        encoding="ascii",
    )
    cc = subprocess.run(
        ["gcc", "-shared", "-fPIC", "-O2", "-o", str(interposer_so), str(interposer_c), "-ldl"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cc.returncode == 0, cc.stderr

    # Use rec_65_54_5 (s4=11, n=65): spawns 3 threads in Engine 1 (--gf4), Engine 2 (--gf4 --max-w 4), and --pg-line-complete!
    rec_doc = cert_mod.strict_json_load(DATA_DIR / "records.json", root=REPO_ROOT)
    rec65 = next(e for e in rec_doc["records"] if e["id"] == "rec_65_54_5")
    mat_gf4 = tmp_path / "rec65_gf4.txt"
    cert_mod.write_gf4_matrix_file(mat_gf4, rec65["H_gf4"]["X"], rec65["H_gf4"]["Z"])

    # Also test f16 mode with rec_67_51_6 (r=8, n=67)
    rec67 = next(e for e in rec_doc["records"] if e["id"] == "rec_67_51_6")
    mat_f16 = tmp_path / "rec67_f16.txt"
    cert_mod.write_gf16_matrix_file(mat_f16, rec67["H_gf16"])

    env = dict(os.environ)
    env["LD_PRELOAD"] = str(interposer_so)

    for label, cmd in (
        ("Engine 1 gf4", [str(mac_bin), "--gf4", "--threads", "3", str(mat_gf4)]),
        ("Engine 1 f16", [str(mac_bin), "--threads", "3", str(mat_f16)]),
        ("Engine 2 gf4", [str(direct_bin), "--gf4", "--max-w", "4", "--threads", "3", str(mat_gf4)]),
        ("Engine 2 pg10", [str(direct_bin), "--gf4", "--pg-line-complete", "--threads", "3", str(mat_gf4)]),
        ("Engine 2 f16", [str(direct_bin), "--max-w", "5", "--threads", "3", str(mat_f16)]),
    ):
        res = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=20, check=False)
        assert res.returncode == 3, f"{label} expected rc=3 on EAGAIN, got {res.returncode}: {res.stderr}"
        assert "pthread_create failed" in res.stderr
        assert "runtime error:" not in res.stderr


def test_strict_json_and_symlink_negative_controls(tmp_path: Path) -> None:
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


def test_pg_line_completeness_live(
    compiled_engines: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    _mac_bin, direct_bin = compiled_engines
    f4 = cert_mod.GF4()
    f64 = cert_mod.GF64()
    rec_doc = cert_mod.strict_json_load(DATA_DIR / "records.json", root=REPO_ROOT)

    # 64-line affine cores leave PG(2,4): 21 uncovered points and 21 uncovered lines
    for t, label, proj_pts in ((1, "pg4_4_affine_64", 341), (3, "pg10_4_affine_64", 1_398_101)):
        xm, zm = cert_mod.build_p1_gf64_rs_subspace_gf4(f4, f64, t, [1] * 64, include_p_inf=False)
        mp = tmp_path / f"{label}.txt"
        cert_mod.write_gf4_matrix_file(mp, xm, zm)
        res = cert_mod.run_engine_pg_line_complete(direct_bin, mp, threads=3)
        assert res["projective_points"] == proj_pts
        assert res["missing_points"] == 21
        assert res["missing_lines"] == 21
        assert res["complete_for_line_extension"] is False

    # 65-line closures leave 16 uncovered points and 0 uncovered lines (complete!)
    for rid, proj_pts in (("rec_65_60_3", 341), ("rec_65_54_5", 1_398_101)):
        rec = next(e for e in rec_doc["records"] if e["id"] == rid)
        mp = tmp_path / f"{rid}_pg.txt"
        cert_mod.write_gf4_matrix_file(mp, rec["H_gf4"]["X"], rec["H_gf4"]["Z"])
        res = cert_mod.run_engine_pg_line_complete(direct_bin, mp, threads=3)
        assert res["projective_points"] == proj_pts
        assert res["missing_points"] == 16
        assert res["missing_lines"] == 0
        assert res["complete_for_line_extension"] is True


def test_package_hygiene_no_leaks() -> None:
    banned_host_tokens = (
        "/" + "home/",
        "/" + "Users/",
        "/" + "tmp/",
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
    )

    files_to_scan = [
        *([NOTE_PATH] if NOTE_PATH.exists() else []),
        *RUNTIME_SCRIPTS,
        SCRIPTS_DIR / "codetables_q4_phase2_macwilliams.c",
        SCRIPTS_DIR / "codetables_q4_phase2_direct.c",
        DATA_DIR / "codetables_q4_phase2_pin.json",
        DATA_DIR / "prior_art_pin.json",
        DATA_DIR / "records.json",
        DATA_DIR / "certificates.json",
        REPO_ROOT / "tests" / "test_codetables_q4_phase2.py",
    ]
    for path in files_to_scan:
        text = cert_mod.read_text_lf_strict(path, root=REPO_ROOT)
        low = text.lower()
        for tok in banned_host_tokens:
            assert tok not in text, f"Host path leak {tok!r} found in {path.relative_to(REPO_ROOT)}"
        for tok in banned_meta_tokens:
            assert tok.lower() not in low, f"Meta token leak {tok!r} found in {path.relative_to(REPO_ROOT)}"
