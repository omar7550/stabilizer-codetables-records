"""Comprehensive audit and regression test suite for q = 5 (GF(25)) codetables.de Phase 2 (n = 51..100)."""

from __future__ import annotations

import ast
import copy
import os
import random
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data" / "codetables_q5_phase2"
NOTE_PATH = REPO_ROOT / "docs" / "codetables_q5_phase2_note.md"
SCRIPTS_DIR = REPO_ROOT / "scripts"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import certify_codetables_q5_phase2 as cert_mod  # noqa: E402
import render_codetables_q5_phase2_note as render_mod  # noqa: E402

RUNTIME_SCRIPTS = (
    SCRIPTS_DIR / "fetch_codetables_q5_phase2_pin.py",
    SCRIPTS_DIR / "build_prior_art_q5_phase2_pin.py",
    SCRIPTS_DIR / "certify_codetables_q5_phase2.py",
    SCRIPTS_DIR / "render_codetables_q5_phase2_note.py",
)


@pytest.fixture(scope="module")
def compiled_engines(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    build_dir = tmp_path_factory.mktemp("q5_p2_engines")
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
        "codetables_q5_phase2_pin.json",
        "prior_art_pin.json",
        "records.json",
        "certificates.json",
    ):
        obj = cert_mod.strict_json_load(DATA_DIR / fname, root=REPO_ROOT)
        assert isinstance(obj, dict)


def test_certifier_check_under_python_dash_O() -> None:
    cmd = [sys.executable, "-O", str(SCRIPTS_DIR / "certify_codetables_q5_phase2.py"), "--check", "--threads", "3"]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"--check failed:\nstdout={res.stdout}\nstderr={res.stderr}"
    assert "CHECK PASS" in res.stdout


def test_note_renderer_check_read_only_and_crlf_rejection(tmp_path: Path) -> None:
    target_note = NOTE_PATH if NOTE_PATH.exists() else NOTE_PATH.with_suffix(".pdf")
    assert target_note.is_file() and not target_note.is_symlink()
    before_stat = target_note.stat()
    before_bytes = target_note.read_bytes()
    if target_note.suffix == ".md":
        assert b"\r" not in before_bytes and b"\x00" not in before_bytes
    else:
        assert before_bytes.startswith(b"%PDF-") and len(before_bytes) >= 1024

    cmd = [sys.executable, "-O", str(SCRIPTS_DIR / "render_codetables_q5_phase2_note.py"), "--check"]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"note --check failed:\nstdout={res.stdout}\nstderr={res.stderr}"
    assert "NOTE CHECK PASS" in res.stdout

    after_stat = target_note.stat()
    assert after_stat.st_mtime_ns == before_stat.st_mtime_ns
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


def _sample_small_hso_f25(F: cert_mod.GF25, r: int, n: int, rng: random.Random) -> list[list[int]]:
    """Construct a small full-rank r x n Hermitian self-orthogonal GF(25) matrix."""
    if r == 1 and n == 5:
        # 5 entries of norm 1 sum to 0 mod 5
        units = [u for u in range(1, 25) if F.norm(u) == 1]
        return [[rng.choice(units) for _ in range(5)]]
    if r == 1 and n == 6:
        # Four norm-1 + one norm-2 + one norm-4 => 4 + 2 + 4 = 10 = 0 mod 5
        u1 = [u for u in range(1, 25) if F.norm(u) == 1]
        u2 = [u for u in range(1, 25) if F.norm(u) == 2]
        u4 = [u for u in range(1, 25) if F.norm(u) == 4]
        row = [rng.choice(u1) for _ in range(4)] + [rng.choice(u2), rng.choice(u4)]
        rng.shuffle(row)
        return [row]
    if r == 2 and n == 6:
        # Pair of orthogonal length-3 norm-0 blocks? Use cyclic m=6? No, build direct sum of two length-3? No, norm sum=0 mod 5:
        # Use [1, 1, 1, 1, 1, 0] and [1, 2, 3, 4, 0, 0]? Check inner product: 1+2+3+4 = 10 = 0 mod 5!
        # Norm of [1, 2, 3, 4, 0, 0] = 1+4+4+1 = 10 = 0 mod 5!
        # Wait: permute columns and scale by random norm-1 units!
        u1 = [u for u in range(1, 25) if F.norm(u) == 1]
        base = [
            [1, 1, 1, 1, 1, 0],
            [1, 2, 3, 4, 0, 0],
        ]
        # Wait: add col 5 nonzero on row 0? Keep [1,1,1,1,1,0] & [1,2,3,4,0,0]: HSO & rank 2!
        # Multiply each column by a random norm-1 unit u in GF(25)* (preserves Hermitian IP!)
        scales = [rng.choice(u1) for _ in range(6)]
        perm = list(range(6))
        rng.shuffle(perm)
        return [[F.mul(base[i][perm[j]], scales[j]) for j in range(6)] for i in range(2)]
    raise ValueError(f"Unsupported test HSO shape ({r}, {n})")


def _brute_force_enum_f25(
    F: cert_mod.GF25,
    H: list[list[int]],
    max_w: int,
) -> tuple[list[int], list[int], list[int]]:
    """Pure-Python brute-force enumerator for small r <= 2, n <= 6 GF(25) codes."""
    r, n = len(H), len(H[0])
    stab_set: set[tuple[int, ...]] = set()
    A = [0] * (n + 1)
    if r == 1:
        for c0 in range(25):
            vec = tuple(F.mul(c0, H[0][j]) for j in range(n))
            stab_set.add(vec)
            A[sum(1 for x in vec if x != 0)] += 1
    elif r == 2:
        for c0 in range(25):
            row0 = [F.mul(c0, H[0][j]) for j in range(n)]
            for c1 in range(25):
                vec = tuple(F.add(row0[j], F.mul(c1, H[1][j])) for j in range(n))
                stab_set.add(vec)
                A[sum(1 for x in vec if x != 0)] += 1
    else:
        raise ValueError("Brute-force helper supports r <= 2")

    stab_counts = [0] * max_w
    logical_counts = [0] * max_w

    def dfs(start: int, left: int, pos: list[int], val: list[int]) -> None:
        if left == 0:
            for row in H:
                acc = 0
                for p, v in zip(pos, val, strict=True):
                    acc = F.add(acc, F.mul(row[p], F.conj(v)))
                if acc != 0:
                    return
            vec = [0] * n
            for p, v in zip(pos, val, strict=True):
                vec[p] = v
            w = len(pos)
            if tuple(vec) in stab_set:
                stab_counts[w - 1] += 1
            else:
                logical_counts[w - 1] += 1
            return
        for idx in range(start, n - left + 1):
            pos.append(idx)
            for v in range(1, 25):
                val.append(v)
                dfs(idx + 1, left - 1, pos, val)
                val.pop()
            pos.pop()

    for w in range(1, max_w + 1):
        dfs(0, w, [], [])
    return A, stab_counts, logical_counts


def test_brute_force_differential_fuzz_dual_engines(
    compiled_engines: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    mac_bin, direct_bin = compiled_engines
    F = cert_mod.GF25()
    rng = random.Random(20261208)

    cases = [(1, 5, 2), (1, 6, 2), (2, 6, 2)]
    for idx, (r, n, max_w) in enumerate(cases):
        H = _sample_small_hso_f25(F, r, n, rng)
        cert_mod.verify_hermitian_hso_and_rank(F, H)
        A_bf, stab_bf, log_bf = _brute_force_enum_f25(F, H, max_w)
        B_bf = cert_mod.macwilliams_q25_prefix(A_bf, n, max_w)

        mat_path = tmp_path / f"fuzz_{idx}.txt"
        cert_mod.write_gf25_matrix_file(mat_path, H)
        e1 = cert_mod.run_engine_macwilliams(mac_bin, mat_path, threads=2, gf5_mode=False)
        e2 = cert_mod.run_engine_direct(direct_bin, mat_path, max_w=max_w, threads=2, find_witness=True, gf5_mode=False)

        assert e1["A"] == A_bf
        assert e2["stab_counts"] == stab_bf == A_bf[1 : max_w + 1]
        assert e2["logical_counts"] == log_bf == [B_bf[w] - A_bf[w] for w in range(1, max_w + 1)]
        wit = e2["witness"]
        if wit is not None:
            assert cert_mod.verify_witness_f25_python(F, H, wit["pos"], wit["val"], expected_w=max_w + 1)

    # Also differential-verify projective w=6 MITM (proj6) on a d>=4 code against Engine 1 MacWilliams!
    p1_recs = cert_mod.strict_json_load(REPO_ROOT / "data" / "codetables_q5" / "records.json", root=REPO_ROOT)
    c21 = next(c for c in p1_recs["codes"] if c.get("n") == 21 and c.get("k") == 9)
    p21 = tmp_path / "p1_21_9_6.txt"
    cert_mod.write_gf25_matrix_file(p21, c21["G_f25"])
    e1_21 = cert_mod.run_engine_macwilliams(mac_bin, p21, threads=2, gf5_mode=False)
    e2_21 = cert_mod.run_engine_direct(direct_bin, p21, max_w=6, threads=2, find_witness=False, gf5_mode=False)
    B_21 = cert_mod.macwilliams_q25_prefix(e1_21["A"], 21, 6)
    assert e2_21["stab_counts"] == e1_21["A"][1:7]
    assert e2_21["logical_counts"] == [B_21[w] - e1_21["A"][w] for w in range(1, 7)]
    assert e2_21["logical_counts"][5] > 0


def test_negative_controls_and_tamper_rejection(tmp_path: Path) -> None:
    F = cert_mod.GF25()
    pin = cert_mod.strict_json_load(DATA_DIR / "codetables_q5_phase2_pin.json", root=REPO_ROOT)
    prior = cert_mod.strict_json_load(DATA_DIR / "prior_art_pin.json", root=REPO_ROOT)
    rec_doc = cert_mod.strict_json_load(DATA_DIR / "records.json", root=REPO_ROOT)
    cert_doc = cert_mod.strict_json_load(DATA_DIR / "certificates.json", root=REPO_ROOT)

    # Sanity: clean artifacts pass
    render_mod.validate_artifacts_for_render(F, pin, prior, rec_doc, cert_doc)

    # Locate first primary record index
    rec_idx = next(i for i, e in enumerate(rec_doc["records"]) if e["role"] == "record")
    rec_entry = rec_doc["records"][rec_idx]
    rec_key = f"{rec_entry['n']},{rec_entry['k']}"

    # 1) Altered construction_label rejected
    bad_rec = copy.deepcopy(rec_doc)
    bad_rec["records"][rec_idx]["construction_label"] = "Fabricated label"
    with pytest.raises(ValueError, match="construction_label"):
        render_mod.validate_artifacts_for_render(F, pin, prior, bad_rec, cert_doc)

    # 2) Altered construction_meta parameter rejected (reconstructed H_gf25 mismatch)
    bad_rec2 = copy.deepcopy(rec_doc)
    meta2 = bad_rec2["records"][rec_idx]["construction_meta"]
    if "u_polys" in meta2:
        meta2["u_polys"][1][0] = (meta2["u_polys"][1][0] + 1) % 25
    else:
        meta2["crt_params"][1][2][0] = (meta2["crt_params"][1][2][0] + 1) % 25
    with pytest.raises(ValueError, match="reconstruction"):
        render_mod.validate_artifacts_for_render(F, pin, prior, bad_rec2, cert_doc)

    # 3) Forged candidate cell_page_url rejected
    bad_pin = copy.deepcopy(pin)
    bad_pin["candidate_cell_pages"][rec_key]["url"] = "https://example.invalid/forged"
    with pytest.raises(ValueError, match="forged candidate page URL"):
        cert_mod.validate_pins_and_recompute_prior_art(bad_pin, prior)

    # 4) Altered cutoff_date rejected
    bad_prior = copy.deepcopy(prior)
    bad_prior["cutoff_date"] = "2024-05-24"
    with pytest.raises(ValueError, match="cutoff_date"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior)

    # 5) Dropping Phase 1 Q15 excluded source or any Phase 1 triple rejected
    bad_prior2 = copy.deepcopy(prior)
    bad_prior2["sources"] = [s for s in bad_prior2["sources"] if s["id"] != cert_mod.REQUIRED_PHASE1_SOURCE_ID]
    with pytest.raises(ValueError, match="sources list incomplete"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior2)

    bad_prior2b = copy.deepcopy(prior)
    for src in bad_prior2b["sources"]:
        if src["id"] == cert_mod.REQUIRED_PHASE1_SOURCE_ID:
            src["triples"] = src["triples"][:-1]
    with pytest.raises(ValueError, match="extracted_n_le_100_count|Phase 1 Q15"):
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
        render_mod.validate_artifacts_for_render(F, pin, prior, rec_doc, bad_cert)

    # 8) Tampered witness rejected in certificates.json
    bad_cert2 = copy.deepcopy(cert_doc)
    cert_idx = next(i for i, c in enumerate(bad_cert2["certificates"]) if c["id"] == rec_entry["id"])
    old_v = bad_cert2["certificates"][cert_idx]["engine2_witness"]["val"][0]
    bad_cert2["certificates"][cert_idx]["engine2_witness"]["val"][0] = 1 if old_v != 1 else 2
    with pytest.raises(ValueError, match="witness"):
        render_mod.validate_artifacts_for_render(F, pin, prior, rec_doc, bad_cert2)

    # 9) Tampered tamper_controls flag rejected
    bad_cert3 = copy.deepcopy(cert_doc)
    bad_cert3["tamper_controls"]["dropped_row_dual_engine_match"] = False
    with pytest.raises(ValueError, match="tamper_controls"):
        render_mod.validate_artifacts_for_render(F, pin, prior, rec_doc, bad_cert3)

    # 10) Mutual independence check rejects dependent records (e.g. [[68,50,7]]_5 + Extend -> [[69,50,7]]_5)
    ct_cells, _, _, _ = cert_mod.validate_pins_and_recompute_prior_art(pin, prior)
    fake_primaries = [
        {"id": "rec_68_50_7", "n": 68, "k": 50, "d": 7},
        {"id": "rec_69_50_7", "n": 69, "k": 50, "d": 7},
    ]
    violations = cert_mod.verify_mutual_independence(fake_primaries, ct_cells=ct_cells, n_max=100)
    assert len(violations) == 1 and "rec_69_50_7" in violations[0]

    # 11) Widened candidate upper bound (preserving HTML SHA-256) rejected
    bad_pin_widen = copy.deepcopy(pin)
    bad_pin_widen["cells"][rec_key]["d_upper"] = 10
    bad_pin_widen["cells"][rec_key]["raw"] = "6-10"
    bad_pin_widen["candidate_cell_pages"][rec_key]["d_upper"] = 10
    with pytest.raises(ValueError, match="pinned live bounds"):
        cert_mod.validate_pins_and_recompute_prior_art(bad_pin_widen, prior)

    # 12) Forged Phase 1 certificates_sha256 rejected
    bad_prior_sha = copy.deepcopy(prior)
    for src in bad_prior_sha["sources"]:
        if src["id"] == cert_mod.REQUIRED_PHASE1_SOURCE_ID:
            src["certificates_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="certificates_sha256"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior_sha)

    # 13) Bool date on Hashimoto source rejected
    bad_prior_date = copy.deepcopy(prior)
    for src in bad_prior_date["sources"]:
        if src["id"] == "hashimoto_qecc_codetables_2026":
            src["date"] = True
    with pytest.raises(ValueError, match=r"sources\[hashimoto_qecc_codetables_2026\]\.date"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior_date)

    # 14) Forged exact_optimal flag rejected
    bad_cert4 = copy.deepcopy(cert_doc)
    bad_cert4["certificates"][cert_idx]["exact_optimal"] = not bad_cert4["certificates"][cert_idx]["exact_optimal"]
    with pytest.raises(ValueError, match="metadata/binding"):
        render_mod.validate_artifacts_for_render(F, pin, prior, rec_doc, bad_cert4)

    # 15) Omitting a pinned prior-art source's triples (keeping eprint_sha256 intact) rejected
    bad_prior_omit = copy.deepcopy(prior)
    for src in bad_prior_omit["sources"]:
        if src["id"] == "arxiv_2610_02392v1":
            src["triples"] = []
    with pytest.raises(ValueError, match="extracted_n_le_100_count|triples SHA-256"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior_omit)

    # 16) Substituting a triple while preserving count rejected via canonical triples SHA-256
    bad_prior_swap = copy.deepcopy(prior)
    for src in bad_prior_swap["sources"]:
        if src["id"] == "arxiv_2610_02392v1":
            src["triples"] = [[15, 15, 1], [31, 14, 6]]
    with pytest.raises(ValueError, match="canonical triples SHA-256"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, bad_prior_swap)

    # 17) Degree-8 MacWilliams-invisible perturbation of engine1_A_full rejected by renderer's full spectrum check
    bad_cert_spec = copy.deepcopy(cert_doc)
    rec65_cert = next(c for c in bad_cert_spec["certificates"] if c["id"] == "rec_65_47_7")
    import math
    for i in range(9):
        rec65_cert["engine1_A_full"][54 + i] += 24 * ((-1) ** i) * math.comb(8, i)
    with pytest.raises(ValueError, match="Non-integer MacWilliams|full MacWilliams"):
        render_mod.validate_artifacts_for_render(F, pin, prior, rec_doc, bad_cert_spec)


def test_c11_engines_strict_parsing_and_capacity_bounds(
    compiled_engines: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    mac_bin, direct_bin = compiled_engines

    # Valid tiny HSO matrix: r=1, n=5, row=[1,1,1,1,1] (5*1 = 0 mod 5)
    valid_path = tmp_path / "tiny_valid.txt"
    valid_path.write_bytes(b"1 5\n1 1 1 1 1\n")

    bad_inputs: list[tuple[str, bytes]] = [
        ("cr.txt", b"1 5\r\n1 1 1 1 1\r\n"),
        ("nul.txt", b"1 5\n1 1 1 1 1\x00\n"),
        ("wrap32.txt", b"4294967297 5\n1 1 1 1 1\n"),
        ("trailing.txt", b"1 5\n1 1 1 1 1 extra\n"),
        ("two_r_gt_n.txt", b"3 5\n1 1 1 1 1\n1 2 3 4 0\n0 1 2 3 4\n"),
    ]
    for name, payload in bad_inputs:
        p = tmp_path / name
        p.write_bytes(payload)
        r1 = subprocess.run([str(mac_bin), str(p), "--threads", "1"], capture_output=True, text=True, check=False)
        r2 = subprocess.run(
            [str(direct_bin), str(p), "--max-w", "1", "--threads", "1"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert r1.returncode != 0, f"Engine 1 accepted malformed {name}"
        assert r2.returncode != 0, f"Engine 2 accepted malformed {name}"
        assert "runtime error:" not in r1.stderr
        assert "runtime error:" not in r2.stderr

    # Engine 2 wit_w > n clean null-witness handling (n=5, max_w=5 => wit_w=6 > n)
    res_null = subprocess.run(
        [str(direct_bin), str(valid_path), "--max-w", "5", "--find-witness", "--threads", "1"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_null.returncode == 0, res_null.stderr
    assert "runtime error:" not in res_null.stderr
    data_null = cert_mod.strict_json_loads(res_null.stdout)
    assert data_null["witness"] is None

    # Engine 2 MAX_HT_CAP capacity bound guard: r=1, n=100, row=[1]*100 (100=0 mod 5 -> HSO), max_w=7 => left_w=3
    big_path = tmp_path / "cap_guard.txt"
    big_path.write_text("1 100\n" + " ".join(["1"] * 100) + "\n", encoding="ascii")
    res_cap = subprocess.run(
        [str(direct_bin), str(big_path), "--max-w", "7", "--threads", "1"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_cap.returncode == 2
    assert "exceeds safe capacity bound" in res_cap.stderr
    assert "runtime error:" not in res_cap.stderr

    # Reject unsupported GF(5) weights (>5), GF(25) witness weight (>7), and mutually exclusive CLI flags
    gf5_w6 = tmp_path / "gf5_w6.txt"
    gf5_w6.write_bytes(b"1 6\n0 0 0 0 0 0 1 1 1 1 1 1\n")
    for bad_cmd in (
        [str(direct_bin), str(gf5_w6), "--gf5", "--max-w", "6", "--threads", "1"],
        [str(direct_bin), str(gf5_w6), "--gf5", "--max-w", "5", "--find-witness", "--threads", "1"],
        [str(direct_bin), str(valid_path), "--max-w", "7", "--find-witness", "--threads", "1"],
        [str(direct_bin), str(gf5_w6), "--gf5", "--pg4-complete", "--threads", "1"],
        [str(direct_bin), str(valid_path), "--max-w", "1", "--max-w", "2", "--threads", "1"],
    ):
        r_bad = subprocess.run(bad_cmd, capture_output=True, text=True, check=False)
        assert r_bad.returncode == 1, f"Direct engine accepted invalid CLI combo: {bad_cmd}"
        assert "runtime error:" not in r_bad.stderr

    # Schedule-independent witness selection: --threads 1 and --threads 3 must produce identical witnesses
    wit_mat = tmp_path / "wit_det.txt"
    wit_mat.write_bytes(b"1 5\n1 1 1 1 1\n")
    r_t1 = subprocess.run(
        [str(direct_bin), str(wit_mat), "--max-w", "1", "--find-witness", "--threads", "1"],
        capture_output=True, text=True, check=False,
    )
    r_t3 = subprocess.run(
        [str(direct_bin), str(wit_mat), "--max-w", "1", "--find-witness", "--threads", "3"],
        capture_output=True, text=True, check=False,
    )
    assert r_t1.returncode == 0 and r_t3.returncode == 0
    assert cert_mod.strict_json_loads(r_t1.stdout)["witness"] == cert_mod.strict_json_loads(r_t3.stdout)["witness"]

    # Both C11 engines must fail closed (nonzero exit) when stdout writes fail (/dev/full)
    dev_full = Path("/dev/full")
    if dev_full.exists():
        for cmd in (
            [str(mac_bin), str(valid_path), "--threads", "1"],
            [str(direct_bin), str(valid_path), "--max-w", "1", "--threads", "1"],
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

    # 2 x 10 HSO GF(25) matrix so both engines spawn >= 2 POSIX worker threads
    mat_path = tmp_path / "hso_2x10.txt"
    mat_path.write_text("2 10\n1 1 1 1 1 0 0 0 0 0\n0 0 0 0 0 1 1 1 1 1\n", encoding="ascii")

    env = dict(os.environ)
    env["LD_PRELOAD"] = str(interposer_so)

    r1 = subprocess.run(
        [str(mac_bin), str(mat_path), "--threads", "3"],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
        check=False,
    )
    r2 = subprocess.run(
        [str(direct_bin), str(mat_path), "--max-w", "3", "--threads", "3"],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
        check=False,
    )
    assert r1.returncode == 3, f"Engine 1 expected rc=3 on EAGAIN, got {r1.returncode}: {r1.stderr}"
    assert "pthread_create failed" in r1.stderr
    assert "runtime error:" not in r1.stderr

    assert r2.returncode == 3, f"Engine 2 expected rc=3 on EAGAIN, got {r2.returncode}: {r2.stderr}"
    assert "pthread_create failed" in r2.stderr
    assert "runtime error:" not in r2.stderr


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
        SCRIPTS_DIR / "codetables_q5_phase2_macwilliams.c",
        SCRIPTS_DIR / "codetables_q5_phase2_direct.c",
        DATA_DIR / "codetables_q5_phase2_pin.json",
        DATA_DIR / "prior_art_pin.json",
        DATA_DIR / "records.json",
        DATA_DIR / "certificates.json",
        REPO_ROOT / "tests" / "test_codetables_q5_phase2.py",
    ]
    for path in files_to_scan:
        text = cert_mod.read_text_lf_strict(path, root=REPO_ROOT)
        low = text.lower()
        for tok in banned_host_tokens:
            assert tok not in text, f"Host path leak {tok!r} found in {path.relative_to(REPO_ROOT)}"
        for tok in banned_meta_tokens:
            assert tok.lower() not in low, f"Meta token leak {tok!r} found in {path.relative_to(REPO_ROOT)}"
