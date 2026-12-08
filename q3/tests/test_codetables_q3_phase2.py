"""Comprehensive hardening and regression tests for Ternary (q=3) codetables.de Phase 2."""

from __future__ import annotations

import ast
import copy
import json
import math
import os
import random
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data" / "codetables_q3_phase2"
NOTE_PATH = REPO_ROOT / "docs" / "codetables_q3_phase2_note.md"

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts import certify_codetables_q3_phase2 as cert_mod
from scripts import render_codetables_q3_phase2_note as render_mod

RUNTIME_SCRIPTS: tuple[Path, ...] = (
    REPO_ROOT / "scripts" / "fetch_codetables_q3_phase2_pin.py",
    REPO_ROOT / "scripts" / "build_prior_art_q3_phase2_pin.py",
    REPO_ROOT / "scripts" / "certify_codetables_q3_phase2.py",
    REPO_ROOT / "scripts" / "render_codetables_q3_phase2_note.py",
)

PHASE2_JSONS: tuple[Path, ...] = (
    DATA_DIR / "codetables_q3_phase2_pin.json",
    DATA_DIR / "prior_art_pin.json",
    DATA_DIR / "records.json",
    DATA_DIR / "certificates.json",
)


@pytest.fixture(scope="module")
def compiled_engines(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    build_dir = tmp_path_factory.mktemp("q3_p2_engines")
    return cert_mod.compile_engines(build_dir)


def test_runtime_scripts_zero_ast_assert_and_zero_floats() -> None:
    for script in RUNTIME_SCRIPTS:
        src = script.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(script))
        for node in ast.walk(tree):
            assert not isinstance(node, ast.Assert), f"Forbidden ast.Assert in {script}:{getattr(node, 'lineno', '?')}"
            if isinstance(node, ast.Constant) and isinstance(node.value, float):
                raise AssertionError(f"Forbidden float literal {node.value!r} in {script}:{node.lineno}")
    for jpath in PHASE2_JSONS:
        # strict_json_load rejects floats, NaN, Infinity, duplicate keys, CR/CRLF, and symlinks
        cert_mod.strict_json_load(jpath, root=REPO_ROOT)


def test_certifier_check_under_python_dash_O() -> None:
    env = dict(os.environ)
    env["TMPDIR"] = "/var/tmp"
    res = subprocess.run(
        [
            sys.executable,
            "-O",
            str(REPO_ROOT / "scripts" / "certify_codetables_q3_phase2.py"),
            "--check",
            "--threads",
            "3",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert res.returncode == 0, f"certifier --check failed under -O:\n{res.stdout}\n{res.stderr}"
    assert "[CHECK OK]" in res.stdout


def test_note_renderer_check_read_only_and_crlf_rejection(tmp_path: Path) -> None:
    target_note = NOTE_PATH if NOTE_PATH.exists() else NOTE_PATH.with_suffix(".pdf")
    assert target_note.is_file() and not target_note.is_symlink()
    before_bytes = target_note.read_bytes()
    before_mtime = target_note.stat().st_mtime_ns
    if target_note.suffix == ".pdf":
        assert before_bytes.startswith(b"%PDF-") and len(before_bytes) >= 1024
    res = subprocess.run(
        [
            sys.executable,
            "-O",
            str(REPO_ROOT / "scripts" / "render_codetables_q3_phase2_note.py"),
            "--check",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"note --check failed:\n{res.stdout}\n{res.stderr}"
    assert target_note.read_bytes() == before_bytes
    assert target_note.stat().st_mtime_ns == before_mtime

    crlf_note = tmp_path / "note_crlf.md"
    crlf_note.write_bytes(b"line1\r\nline2\r\n")
    with pytest.raises(ValueError, match="CR/CRLF"):
        cert_mod.read_text_lf_strict(crlf_note, root=tmp_path)


def _brute_force_f9(f9: cert_mod.GF9, h_mat: list[list[int]]) -> tuple[list[int], list[int]]:
    """Exact brute-force A_w and nontrivial centralizer N_w = B_w - A_w for small GF(9) codes."""
    r = len(h_mat)
    n = len(h_mat[0])
    stab_set: set[tuple[int, ...]] = set()
    a_counts = [0] * (n + 1)

    def enum_stab(row: int, cur: list[int]) -> None:
        if row == r:
            t = tuple(cur)
            stab_set.add(t)
            a_counts[sum(1 for x in t if x != 0)] += 1
            return
        for c in range(9):
            nxt = [f9.add[cur[j]][f9.mul[c][h_mat[row][j]]] for j in range(n)]
            enum_stab(row + 1, nxt)

    enum_stab(0, [0] * n)
    nontriv = [0] * (n + 1)
    # Enumerate all 9^n vectors (for small n <= 5, 9^5 = 59049)
    total = 9**n
    for mask in range(1, total):
        tmp = mask
        vec = [0] * n
        wt = 0
        for j in range(n):
            v = tmp % 9
            tmp //= 9
            vec[j] = v
            if v:
                wt += 1
        ok = True
        for i in range(r):
            acc = 0
            for j in range(n):
                if vec[j]:
                    acc = f9.add[acc][f9.mul[h_mat[i][j]][f9.conj[vec[j]]]]
            if acc != 0:
                ok = False
                break
        if ok and tuple(vec) not in stab_set:
            nontriv[wt] += 1
    return a_counts, nontriv


def _brute_force_gf3(x_mat: list[list[int]], z_mat: list[list[int]]) -> tuple[list[int], list[int]]:
    s = len(x_mat)
    n = len(x_mat[0])
    stab_set: set[tuple[int, ...]] = set()
    a_counts = [0] * (n + 1)

    def enum_stab(row: int, cur_x: list[int], cur_z: list[int]) -> None:
        if row == s:
            sym = tuple(cur_x[j] + 3 * cur_z[j] for j in range(n))
            stab_set.add(sym)
            a_counts[sum(1 for v in sym if v != 0)] += 1
            return
        for c in range(3):
            nx = [(cur_x[j] + c * x_mat[row][j]) % 3 for j in range(n)]
            nz = [(cur_z[j] + c * z_mat[row][j]) % 3 for j in range(n)]
            enum_stab(row + 1, nx, nz)

    enum_stab(0, [0] * n, [0] * n)
    nontriv = [0] * (n + 1)
    for mask in range(1, 9**n):
        tmp = mask
        vec = [0] * n
        wt = 0
        for j in range(n):
            v = tmp % 9
            tmp //= 9
            vec[j] = v
            if v:
                wt += 1
        ok = True
        for i in range(s):
            acc = sum(x_mat[i][j] * (vec[j] // 3) - z_mat[i][j] * (vec[j] % 3) for j in range(n)) % 3
            if acc != 0:
                ok = False
                break
        if ok and tuple(vec) not in stab_set:
            nontriv[wt] += 1
    return a_counts, nontriv


def test_brute_force_differential_fuzz_dual_engines(
    compiled_engines: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    mac_bin, direct_bin = compiled_engines
    f9 = cert_mod.GF9()

    # 1) GF(9) Hermitian differential cases (n=4..5, r=1..2, including degenerate/non-pure codes!)
    f9_cases: list[list[list[int]]] = [
        [[1, 1, 1, 0]],  # non-pure: weight-1 logical on coord 3
        [[1, 4, 1, 4]],  # 1 + 2 + 1 + 2 = 6 = 0 mod 3 -> HSO, d=2
        [[1, 1, 1, 0, 0], [0, 0, 1, 1, 1]],  # wait: check inner product -> row0*row1^H = 1 != 0, use disjoint!
    ]
    # Replace 3rd case with valid 2x5 HSO [[5, 1, 3]]_3 perfect code!
    # Check: row0 = [1, 1, 1, 0, 0] (norm 3=0), wait [1, 1, 2, 1, 4]: norm 1+1+1+1+2=6=0!
    # Build several exact random small HSO matrices over GF(9) (n=4, 5)
    rng = random.Random(20261208)
    valid_f9_cases: list[list[list[int]]] = [
        [[1, 1, 1, 0]],
        [[1, 4, 1, 4]],
        [[1, 1, 1, 1, 4]],  # 1+1+1+1+2 = 6 = 0 mod 3
    ]
    # Generate 4 random rank-2 HSO matrices of length 5
    while len(valid_f9_cases) < 7:
        r0 = [rng.randrange(9) for _ in range(5)]
        if sum(f9.mul[x][f9.conj[x]] % 3 for x in r0) % 3 != 0 or not any(r0):
            continue
        r1 = [rng.randrange(9) for _ in range(5)]
        if sum(f9.mul[x][f9.conj[x]] % 3 for x in r1) % 3 != 0 or not any(r1):
            continue
        ip = 0
        for j in range(5):
            ip = f9.add[ip][f9.mul[r0[j]][f9.conj[r1[j]]]]
        if ip != 0:
            continue
        try:
            cert_mod.verify_hermitian_hso_and_rank(f9, [r0, r1])
            valid_f9_cases.append([r0, r1])
        except ValueError:
            continue

    for idx, h_mat in enumerate(valid_f9_cases):
        r, n = len(h_mat), len(h_mat[0])
        p = tmp_path / f"fuzz_f9_{idx}.txt"
        cert_mod.write_f9_matrix_file(p, h_mat)
        a_bf, n_bf = _brute_force_f9(f9, h_mat)
        e1 = cert_mod.run_engine_macwilliams(mac_bin, p, mode_gf3=False, threads=2)
        assert e1["A"] == a_bf
        b_mac = cert_mod.macwilliams_q9_prefix(e1["A"], n, n, 9**r)
        assert [b_mac[w] - a_bf[w] for w in range(n + 1)] == n_bf

        for max_w in (1, 2, 3, min(4, n)):
            e2 = cert_mod.run_engine_direct(
                direct_bin, p, mode_gf3=False, max_w=max_w, find_witness=True, threads=2
            )
            assert e2["nontrivial_counts"] == n_bf[1 : max_w + 1], f"f9 case {idx} max_w={max_w}"
            if max_w + 1 <= n and n_bf[max_w + 1] > 0:
                assert e2["witness"] is not None
                cert_mod.verify_witness_f9_python(f9, h_mat, e2["witness"]["vec"], max_w + 1)
            else:
                assert e2["witness"] is None

    # 2) GF(3)-additive symplectic differential cases (n=4..5, s=2..4, odd and even s!)
    gf3_cases: list[tuple[list[list[int]], list[list[int]]]] = []
    # Include symplectic embedding of first two f9 cases + random odd-s GF(3)-additive cases
    gf3_cases.append(cert_mod.f9_to_gf3_symplectic(valid_f9_cases[0]))
    gf3_cases.append(cert_mod.f9_to_gf3_symplectic(valid_f9_cases[2]))
    while len(gf3_cases) < 6:
        n = 5
        s = 3  # odd s!
        xs: list[list[int]] = []
        zs: list[list[int]] = []
        ok = True
        for _ in range(s):
            found_row = False
            for _try in range(200):
                xr = [rng.randrange(3) for _ in range(n)]
                zr = [rng.randrange(3) for _ in range(n)]
                if not any(xr) and not any(zr):
                    continue
                if all(sum(xs[i][c] * zr[c] - zs[i][c] * xr[c] for c in range(n)) % 3 == 0 for i in range(len(xs))):
                    xs.append(xr)
                    zs.append(zr)
                    found_row = True
                    break
            if not found_row:
                ok = False
                break
        if not ok:
            continue
        try:
            cert_mod.verify_gf3_symplectic_and_rank(xs, zs)
            gf3_cases.append((xs, zs))
        except ValueError:
            continue

    for idx, (xm, zm) in enumerate(gf3_cases):
        s, n = len(xm), len(xm[0])
        p = tmp_path / f"fuzz_gf3_{idx}.txt"
        cert_mod.write_gf3_matrix_file(p, xm, zm)
        a_bf, n_bf = _brute_force_gf3(xm, zm)
        e1 = cert_mod.run_engine_macwilliams(mac_bin, p, mode_gf3=True, threads=2)
        assert e1["A"] == a_bf
        b_mac = cert_mod.macwilliams_q9_prefix(e1["A"], n, n, 3**s)
        assert [b_mac[w] - a_bf[w] for w in range(n + 1)] == n_bf

        for max_w in (1, 2, 3, min(4, n)):
            e2 = cert_mod.run_engine_direct(
                direct_bin, p, mode_gf3=True, max_w=max_w, find_witness=True, threads=2
            )
            assert e2["nontrivial_counts"] == n_bf[1 : max_w + 1], f"gf3 case {idx} max_w={max_w}"
            if max_w + 1 <= n and n_bf[max_w + 1] > 0:
                assert e2["witness"] is not None
                cert_mod.verify_witness_gf3_python(xm, zm, e2["witness"]["vec"], max_w + 1)
            else:
                assert e2["witness"] is None


def test_negative_controls_and_tamper_rejection(tmp_path: Path) -> None:
    """Verify tamper rejection under python -O semantics (zero assert reliance):
    source-triple omission, substitution, widened upper bounds, completeness flag tampering,
    forged Phase 1 digest, and tampered record matrices."""
    pin = cert_mod.strict_json_load(cert_mod.PIN_DEFAULT, root=REPO_ROOT)
    prior = cert_mod.strict_json_load(cert_mod.PRIOR_ART_DEFAULT, root=REPO_ROOT)
    rec_doc = cert_mod.strict_json_load(cert_mod.RECORDS_DEFAULT, root=REPO_ROOT)
    f9 = cert_mod.GF9()
    ct_cells, _, _ = cert_mod.validate_pins_and_recompute_prior_art(
        pin, prior, cert_mod.PHASE1_CERTS_DEFAULT, root=REPO_ROOT
    )

    # 1) Source-triple omission (drop 1 triple from arxiv_2607_12242v3)
    prior_omit = copy.deepcopy(prior)
    s_omit = next(s for s in prior_omit["sources"] if s["id"] == "arxiv_2607_12242v3")
    s_omit["triples"].pop()
    with pytest.raises(ValueError, match="count mismatch|triples_sha256"):
        cert_mod.validate_pins_and_recompute_prior_art(
            pin, prior_omit, cert_mod.PHASE1_CERTS_DEFAULT, root=REPO_ROOT
        )

    # 2) Source-triple substitution (preserving count and beating count, altering one non-beating triple)
    prior_sub = copy.deepcopy(prior)
    s_sub = next(s for s in prior_sub["sources"] if s["id"] == "arxiv_2608_21852v1")
    s_sub["triples"][0] = [10, 2, 3]  # still non-beating, same count=8, beat=0!
    with pytest.raises(ValueError, match="triples_sha256 mismatch"):
        cert_mod.validate_pins_and_recompute_prior_art(
            pin, prior_sub, cert_mod.PHASE1_CERTS_DEFAULT, root=REPO_ROOT
        )

    # 3) Widened upper bound on a candidate cell page (74,62: [4,5] -> [4,6])
    pin_wide = copy.deepcopy(pin)
    pin_wide["candidate_cell_pages"]["74,62"]["d_upper"] = 6
    with pytest.raises(ValueError, match="bounds tampered"):
        cert_mod.validate_pins_and_recompute_prior_art(
            pin_wide, prior, cert_mod.PHASE1_CERTS_DEFAULT, root=REPO_ROOT
        )

    # 4) Completeness flag tampering in records.json (pg5_complete: True -> False on rec_74_62_5)
    rec_tamper = copy.deepcopy(rec_doc)
    r74 = next(r for r in rec_tamper["records"] if r["id"] == "rec_74_62_5")
    r74["pg5_complete"] = False
    with pytest.raises(ValueError, match="does not match deterministic algebraic reconstruction"):
        cert_mod.validate_records_document(f9, rec_tamper, pin, ct_cells)

    # 5) Forged Phase 1 certificates file digest
    forged_p1 = tmp_path / "forged_phase1_certs.json"
    p1_raw = cert_mod.PHASE1_CERTS_DEFAULT.read_text(encoding="utf-8")
    forged_p1.write_text(p1_raw + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="On-disk Phase 1 certificates SHA-256 mismatch"):
        cert_mod.validate_pins_and_recompute_prior_art(pin, prior, forged_p1, root=tmp_path)

    # 5b) Non-candidate full-grid cell tampering (51,0 upper bound -> 99) rejected by full-grid digest
    pin_noncand = copy.deepcopy(pin)
    pin_noncand["cells"]["51,0"]["d_upper"] = 99
    with pytest.raises(ValueError, match="Full 5,150-cell grid digest mismatch"):
        cert_mod.validate_pins_and_recompute_prior_art(
            pin_noncand, prior, cert_mod.PHASE1_CERTS_DEFAULT, root=REPO_ROOT
        )

    # 5c) Boolean-for-integer substitution in records.json and prior_art_pin.json exclusion maps rejected
    rec_bool = copy.deepcopy(rec_doc)
    rec_bool["schema_version"] = True
    with pytest.raises(ValueError, match="does not match deterministic algebraic reconstruction"):
        cert_mod.validate_records_document(f9, rec_bool, pin, ct_cells)

    for map_field in ("excluded_cells_standard", "excluded_cells_ultra_conservative"):
        prior_bool = copy.deepcopy(prior)
        prior_bool[map_field]["11,0"]["k"] = False
        with pytest.raises(ValueError, match="exclusion map disagrees with recomputed fixpoint"):
            cert_mod.validate_pins_and_recompute_prior_art(
                pin, prior_bool, cert_mod.PHASE1_CERTS_DEFAULT, root=REPO_ROOT
            )

    prior_ct_bool = copy.deepcopy(prior)
    hashimoto_src = next(s for s in prior_ct_bool["sources"] if s["id"] == "hashimoto_qecc_codetables_2026")
    for row in hashimoto_src["claimed_transitive_triples"]:
        if row[1] == 0:
            row[1] = False
            break
    else:
        hashimoto_src["claimed_transitive_triples"][0][1] = False
    with pytest.raises(ValueError, match="Malformed claimed_transitive_triples"):
        cert_mod.validate_pins_and_recompute_prior_art(
            pin, prior_ct_bool, cert_mod.PHASE1_CERTS_DEFAULT, root=REPO_ROOT
        )

    # 5d) Boolean-for-integer substitution in certificates.json rejected by certifier --check under python -O
    pin_cp = tmp_path / "cert_pin.json"
    prior_cp = tmp_path / "cert_prior.json"
    p1_cp = tmp_path / "cert_p1.json"
    rec_cp = tmp_path / "cert_rec.json"
    cert_cp = tmp_path / "cert_bool.json"
    shutil.copyfile(cert_mod.PIN_DEFAULT, pin_cp)
    shutil.copyfile(cert_mod.PRIOR_ART_DEFAULT, prior_cp)
    shutil.copyfile(cert_mod.PHASE1_CERTS_DEFAULT, p1_cp)
    shutil.copyfile(cert_mod.RECORDS_DEFAULT, rec_cp)
    cert_bool_doc = cert_mod.strict_json_load(cert_mod.CERTS_DEFAULT, root=REPO_ROOT)
    cert_bool_doc["direct_prior_art_collisions"] = False
    cert_cp.write_text(json.dumps(cert_bool_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    probe_b2 = (
        "import sys\n"
        "from pathlib import Path\n"
        "from scripts import certify_codetables_q3_phase2 as c\n"
        f"td = Path({str(tmp_path)!r})\n"
        "try:\n"
        "  c.certify_all(pin_path=td/'cert_pin.json', prior_path=td/'cert_prior.json', "
        "phase1_certs_path=td/'cert_p1.json', records_path=td/'cert_rec.json', "
        "certs_path=td/'cert_bool.json', threads=3, check_mode=True, root=td)\n"
        "  sys.exit(99)\n"
        "except ValueError:\n"
        "  sys.exit(0)\n"
    )
    env_b2 = dict(os.environ)
    env_b2["TMPDIR"] = "/var/tmp"
    res_b2 = subprocess.run([sys.executable, "-O", "-c", probe_b2], cwd=str(REPO_ROOT), env=env_b2, check=False)
    assert res_b2.returncode == 0, "certifier --check accepted boolean False in integer certificate field!"

    # 6) Run negative controls under python -O subprocess to guarantee zero -O bypass
    probe = (
        "import copy, sys\n"
        "from scripts import certify_codetables_q3_phase2 as c\n"
        "pin = c.strict_json_load(c.PIN_DEFAULT, root=c.REPO_ROOT)\n"
        "prior = c.strict_json_load(c.PRIOR_ART_DEFAULT, root=c.REPO_ROOT)\n"
        "p2 = copy.deepcopy(prior)\n"
        "next(s for s in p2['sources'] if s['id']=='arxiv_2608_21852v1')['triples'][0] = [10, 2, 3]\n"
        "try:\n"
        "  c.validate_pins_and_recompute_prior_art(pin, p2, c.PHASE1_CERTS_DEFAULT, root=c.REPO_ROOT)\n"
        "  sys.exit(99)\n"
        "except ValueError:\n"
        "  sys.exit(0)\n"
    )
    res_o = subprocess.run([sys.executable, "-O", "-c", probe], cwd=str(REPO_ROOT), check=False)
    assert res_o.returncode == 0


def test_c11_engines_strict_parsing_capacity_and_devfull(
    compiled_engines: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    mac_bin, direct_bin = compiled_engines

    bad_inputs: list[tuple[str, bytes]] = [
        ("cr.txt", b"1 3\r\n1 1 1\r\n"),
        ("nul.txt", b"1 3\n1 1 1\x00\n"),
        ("wrap32.txt", b"4294967297 3\n1 1 1\n"),
        ("trailing.txt", b"1 3\n1 1 1 extra\n"),
        ("two_r_gt_n.txt", b"2 3\n1 1 1\n0 0 0\n"),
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

    # Engine 2 wit_w > n clean null-witness handling: r=1, n=3, [1, 1, 1], max_w=3 => wit_w=4 > n=3
    tiny3_path = tmp_path / "tiny3_hso.txt"
    tiny3_path.write_bytes(b"1 3\n1 1 1\n")
    res_null = subprocess.run(
        [str(direct_bin), "--max-w", "3", "--find-witness", "--threads", "1", str(tiny3_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_null.returncode == 0, res_null.stderr
    assert "runtime error:" not in res_null.stderr
    assert cert_mod.strict_json_loads(res_null.stdout)["witness"] is None

    # Engine 2 MAX_HT_CAP capacity guard: r=1, n=99 (99 = 0 mod 3 -> HSO!), max_w=6 (C(99,3)*64 = 10.0M > 4.19M)
    big_path = tmp_path / "cap_guard.txt"
    big_path.write_text("1 99\n" + " ".join(["1"] * 99) + "\n", encoding="ascii")
    res_cap = subprocess.run(
        [str(direct_bin), "--max-w", "6", "--threads", "1", str(big_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_cap.returncode == 2
    assert "exceeds safe capacity bound" in res_cap.stderr
    assert "runtime error:" not in res_cap.stderr

    # Reject leading-zero out-of-range tokens: 09 (> 8) in f9 and 05 (> 2) in gf3
    bad_f9 = tmp_path / "leading_zero_oob_f9.txt"
    bad_f9.write_bytes(b"1 3\n09 1 1\n")
    bad_gf3 = tmp_path / "leading_zero_oob_gf3.txt"
    bad_gf3.write_bytes(b"1 3\n05 1 1 0 0 0\n")
    for cmd in (
        [str(mac_bin), "--threads", "1", str(bad_f9)],
        [str(direct_bin), "--max-w", "1", "--threads", "1", str(bad_f9)],
        [str(mac_bin), "--gf3", "--threads", "1", str(bad_gf3)],
        [str(direct_bin), "--gf3", "--max-w", "1", "--threads", "1", str(bad_gf3)],
    ):
        res_oob = subprocess.run(cmd, capture_output=True, text=True, check=False)
        assert res_oob.returncode != 0, f"Engine accepted out-of-range token: {cmd}"
        assert "runtime error:" not in res_oob.stderr

    # PG(5, 9) scanner fails closed (rc=2) when uncovered points exceed 2048 listing capacity (use 18-col HSO r=6)
    h18 = [[0] * 18 for _ in range(6)]
    for i in range(6):
        h18[i][3 * i] = 1
        h18[i][3 * i + 1] = 1
        h18[i][3 * i + 2] = 1
    p18 = tmp_path / "pg5_overcap.txt"
    cert_mod.write_f9_matrix_file(p18, h18)
    res_over = subprocess.run(
        [str(direct_bin), "--pg5-complete", "--threads", "2", str(p18)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_over.returncode == 2
    assert "exceeds exact uncovered-point listing capacity" in res_over.stderr
    assert "runtime error:" not in res_over.stderr

    # Both C11 engines must reject duplicate flags and mutually exclusive mode combinations (rc=1)
    cli_bad_cmds: list[list[str]] = [
        [str(mac_bin), "--threads", "1", "--threads", "1", str(tiny3_path)],
        [str(mac_bin), "--gf3", "--gf3", "--threads", "1", str(tiny3_path)],
        [str(direct_bin), "--max-w", "1", "--max-w", "1", "--threads", "1", str(tiny3_path)],
        [str(direct_bin), "--max-w", "1", "--threads", "1", "--threads", "1", str(tiny3_path)],
        [str(direct_bin), "--max-w", "1", "--gf3", "--gf3", "--threads", "1", str(tiny3_path)],
        [str(direct_bin), "--max-w", "1", "--find-witness", "--find-witness", "--threads", "1", str(tiny3_path)],
        [str(direct_bin), "--pg5-complete", "--pg5-complete", "--threads", "1", str(tiny3_path)],
        [str(direct_bin), "--pg5-complete", "--gf3", "--threads", "1", str(tiny3_path)],
        [str(direct_bin), "--pg5-complete", "--max-w", "4", "--threads", "1", str(tiny3_path)],
        [str(direct_bin), "--pg5-complete", "--find-witness", "--threads", "1", str(tiny3_path)],
    ]
    for bad_cmd in cli_bad_cmds:
        res_cli = subprocess.run(bad_cmd, capture_output=True, text=True, check=False)
        assert res_cli.returncode == 1, f"Expected rc=1 for invalid CLI {bad_cmd}, got {res_cli.returncode}: {res_cli.stderr}"
        assert "runtime error:" not in res_cli.stderr

    # Both C11 engines must fail closed (nonzero exit) on /dev/full stdout write failure across ALL modes!
    dev_full = Path("/dev/full")
    if dev_full.exists():
        rec_doc = cert_mod.strict_json_load(cert_mod.RECORDS_DEFAULT, root=REPO_ROOT)
        rec74 = next(r for r in rec_doc["records"] if r["id"] == "rec_74_62_5")
        mat74 = tmp_path / "rec74_devfull.txt"
        cert_mod.write_f9_matrix_file(mat74, rec74["H_gf9"])
        tiny_gf3 = tmp_path / "tiny_devfull_gf3.txt"
        tiny_gf3.write_bytes(b"2 3\n1 1 1 0 0 0\n0 0 0 1 1 1\n")
        for cmd in (
            [str(mac_bin), "--threads", "1", str(tiny3_path)],
            [str(mac_bin), "--gf3", "--threads", "1", str(tiny_gf3)],
            [str(direct_bin), "--max-w", "1", "--threads", "1", str(tiny3_path)],
            [str(direct_bin), "--gf3", "--max-w", "1", "--threads", "1", str(tiny_gf3)],
            [str(direct_bin), "--pg5-complete", "--threads", "1", str(mat74)],
        ):
            with dev_full.open("wb") as out_fh:
                res_full = subprocess.run(cmd, stdout=out_fh, stderr=subprocess.PIPE, text=True, check=False)
            assert res_full.returncode != 0, f"Engine returned 0 despite /dev/full stdout failure: {cmd}"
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

    rec_doc = cert_mod.strict_json_load(cert_mod.RECORDS_DEFAULT, root=REPO_ROOT)
    rec81 = next(r for r in rec_doc["records"] if r["id"] == "rec_81_65_6")
    rec74 = next(r for r in rec_doc["records"] if r["id"] == "rec_74_62_5")
    base = rec_doc["baseline"]

    mat_f9 = tmp_path / "rec81_f9.txt"
    cert_mod.write_f9_matrix_file(mat_f9, rec81["H_gf9"])
    mat_pg5 = tmp_path / "rec74_pg5.txt"
    cert_mod.write_f9_matrix_file(mat_pg5, rec74["H_gf9"])
    mat_gf3 = tmp_path / "base28_gf3.txt"
    cert_mod.write_gf3_matrix_file(mat_gf3, base["H_gf3"]["X"], base["H_gf3"]["Z"])

    env = dict(os.environ)
    env["LD_PRELOAD"] = str(interposer_so)

    for label, cmd in (
        ("Engine 1 f9", [str(mac_bin), "--threads", "3", str(mat_f9)]),
        ("Engine 1 gf3", [str(mac_bin), "--gf3", "--threads", "3", str(mat_gf3)]),
        ("Engine 2 f9", [str(direct_bin), "--max-w", "5", "--threads", "3", str(mat_f9)]),
        ("Engine 2 gf3", [str(direct_bin), "--gf3", "--max-w", "6", "--threads", "3", str(mat_gf3)]),
        ("Engine 2 pg5", [str(direct_bin), "--pg5-complete", "--threads", "3", str(mat_pg5)]),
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


def test_pg5_completeness_live(
    compiled_engines: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    _, direct_bin = compiled_engines
    rec_doc = cert_mod.strict_json_load(cert_mod.RECORDS_DEFAULT, root=REPO_ROOT)

    rec74 = next(r for r in rec_doc["records"] if r["id"] == "rec_74_62_5")
    p74 = tmp_path / "live_rec74.txt"
    cert_mod.write_f9_matrix_file(p74, rec74["H_gf9"])
    res74 = cert_mod.run_engine_pg5_complete(direct_bin, p74, threads=2)
    assert res74["pg_cardinality"] == 66430
    assert res74["uncovered_points"] == 0
    assert res74["is_complete"] is True

    rec72 = next(r for r in rec_doc["records"] if r["id"] == "rec_72_60_5")
    p72 = tmp_path / "live_rec72.txt"
    cert_mod.write_f9_matrix_file(p72, rec72["H_gf9"])
    res72 = cert_mod.run_engine_pg5_complete(direct_bin, p72, threads=2)
    assert res72["pg_cardinality"] == 66430
    assert res72["uncovered_points"] == 10
    assert res72["is_complete"] is False
    assert res72["uncovered_all_collinear"] is True


def test_render_validator_negative_controls_and_python_dash_O(
    compiled_engines: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    """Verify validate_artifacts_for_render rejects zeroed SHA-256 digests, tampered numeric/bool fields,
    non-candidate grid tampering, and both non-integral and integral degree-(d+1) A_full perturbations
    under normal and python -O execution."""
    mac_bin, _ = compiled_engines
    pin_cp = tmp_path / "codetables_q3_phase2_pin.json"
    prior_cp = tmp_path / "prior_art_pin.json"
    p1_cp = tmp_path / "phase1_certificates.json"
    rec_cp = tmp_path / "records.json"
    cert_cp = tmp_path / "certificates.json"

    shutil.copyfile(cert_mod.PIN_DEFAULT, pin_cp)
    shutil.copyfile(cert_mod.PRIOR_ART_DEFAULT, prior_cp)
    shutil.copyfile(cert_mod.PHASE1_CERTS_DEFAULT, p1_cp)
    shutil.copyfile(cert_mod.RECORDS_DEFAULT, rec_cp)
    shutil.copyfile(cert_mod.CERTS_DEFAULT, cert_cp)

    # Clean baseline passes
    render_mod.validate_artifacts_for_render(
        pin_cp, prior_cp, p1_cp, rec_cp, cert_cp, root=tmp_path, threads=3, mac_bin=mac_bin
    )
    base_certs = cert_mod.strict_json_load(cert_cp, root=tmp_path)

    def _write_certs(doc: dict[str, Any]) -> None:
        cert_cp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # 1) Zeroed artifact SHA-256 digests
    for field in ("records_sha256", "macwilliams_c_sha256", "direct_c_sha256"):
        tampered = copy.deepcopy(base_certs)
        tampered[field] = "0" * 64
        _write_certs(tampered)
        with pytest.raises(ValueError, match="Artifact digest mismatch"):
            render_mod.validate_artifacts_for_render(
                pin_cp, prior_cp, p1_cp, rec_cp, cert_cp, root=tmp_path, threads=3, mac_bin=mac_bin
            )

    # 2) Tampered numerical, boolean, and witness fields
    tamper_cases: list[tuple[str, Any]] = [
        ("min_stab_weight", lambda d: d["certificates"][1].__setitem__("min_stab_weight", d["certificates"][1]["min_stab_weight"] + 1)),
        ("rank_gf9", lambda d: d["certificates"][1].__setitem__("rank_gf9", d["certificates"][1]["rank_gf9"] - 1)),
        ("hermitian_gram_rank", lambda d: d["certificates"][1].__setitem__("hermitian_gram_rank", d["certificates"][1]["hermitian_gram_rank"] + 1)),
        ("nontrivial_logicals_at_d", lambda d: d["certificates"][1].__setitem__("nontrivial_logicals_at_d", -1)),
        ("bool_as_int", lambda d: d.__setitem__("direct_prior_art_collisions", False)),
        ("tamper_controls", lambda d: d["tamper_controls"].__setitem__("full_macwilliams_degree_n_verified", False)),
        ("witness_vec", lambda d: d["certificates"][1].__setitem__("witness_vec", [0] * d["certificates"][1]["n"])),
    ]
    for label, mutator in tamper_cases:
        tampered = copy.deepcopy(base_certs)
        mutator(tampered)
        _write_certs(tampered)
        with pytest.raises(ValueError):
            render_mod.validate_artifacts_for_render(
                pin_cp, prior_cp, p1_cp, rec_cp, cert_cp, root=tmp_path, threads=3, mac_bin=mac_bin
            )

    # 3) Non-integral MacWilliams-invisible degree-(d+1) perturbation of A_full on rec_93_79_5 (scale 8)
    tampered_mw = copy.deepcopy(base_certs)
    e93 = next(e for e in tampered_mw["certificates"] if e["id"] == "rec_93_79_5")
    n93, d93, tot93 = e93["n"], e93["d"], e93["total_stabilizers"]
    a93 = e93["A_full"][:]
    w0 = max(i for i, v in enumerate(a93) if v > 10000) - (d93 + 2)
    for t in range(d93 + 2):
        a93[w0 + t] += 8 * (1 if t % 2 == 0 else -1) * math.comb(d93 + 1, t)
    assert all(x >= 0 for x in a93) and sum(a93) == tot93
    assert cert_mod.macwilliams_q9_prefix(a93, n93, d93, tot93) == e93["B_prefix"]
    e93["A_full"] = a93
    _write_certs(tampered_mw)
    with pytest.raises(ValueError, match="Non-integral MacWilliams B_6"):
        render_mod.validate_artifacts_for_render(
            pin_cp, prior_cp, p1_cp, rec_cp, cert_cp, root=tmp_path, threads=3, mac_bin=mac_bin
        )

    # 3b) Integral degree-6 MacWilliams-valid perturbation of A_full on rec_93_79_5 (scale 72 at weights 82..88)
    tampered_int = copy.deepcopy(base_certs)
    e93i = next(e for e in tampered_int["certificates"] if e["id"] == "rec_93_79_5")
    a93i = e93i["A_full"][:]
    for t in range(7):
        a93i[82 + t] += 72 * (1 if t % 2 == 0 else -1) * math.comb(6, t)
    assert all(x >= 0 and x % 8 == 0 for x in a93i[1:]) and sum(a93i) == tot93
    # Confirm this perturbation actually passes full degree-0..n MacWilliams!
    b93i = cert_mod.macwilliams_q9_full(a93i, n93, tot93)
    assert b93i[: d93 + 1] == e93i["B_prefix"]
    e93i["A_full"] = a93i
    _write_certs(tampered_int)
    with pytest.raises(ValueError, match="rec_93_79_5: committed A_full does not match live Engine 1 enumerator"):
        render_mod.validate_artifacts_for_render(
            pin_cp, prior_cp, p1_cp, rec_cp, cert_cp, root=tmp_path, threads=3, mac_bin=mac_bin
        )

    # 4) Verify python -O subprocess also rejects the integral degree-6 A_full perturbation via full CLI path
    probe = (
        "import sys\n"
        "from pathlib import Path\n"
        "from scripts import render_codetables_q3_phase2_note as r\n"
        f"td = Path({str(tmp_path)!r})\n"
        "try:\n"
        "  r.validate_artifacts_for_render("
        "td/'codetables_q3_phase2_pin.json', td/'prior_art_pin.json', "
        "td/'phase1_certificates.json', td/'records.json', td/'certificates.json', root=td, threads=3)\n"
        "  sys.exit(99)\n"
        "except ValueError:\n"
        "  sys.exit(0)\n"
    )
    env_o = dict(os.environ)
    env_o["TMPDIR"] = "/var/tmp"
    res_o = subprocess.run([sys.executable, "-O", "-c", probe], cwd=str(REPO_ROOT), env=env_o, check=False)
    assert res_o.returncode == 0

    # 5) Non-candidate grid cell tampering (51,0 -> 99) even with recomputed codetables_pin_sha256 rejected
    pin_tamper_doc = cert_mod.strict_json_load(pin_cp, root=tmp_path)
    pin_tamper_doc["cells"]["51,0"]["d_upper"] = 99
    pin_cp.write_text(json.dumps(pin_tamper_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    certs_rehash = copy.deepcopy(base_certs)
    certs_rehash["codetables_pin_sha256"] = cert_mod.sha256_file_strict(pin_cp, root=tmp_path)
    _write_certs(certs_rehash)
    with pytest.raises(ValueError, match="Full 5,150-cell grid digest mismatch"):
        render_mod.validate_artifacts_for_render(
            pin_cp, prior_cp, p1_cp, rec_cp, cert_cp, root=tmp_path, threads=3, mac_bin=mac_bin
        )


def test_direct_engine_deterministic_witness_threads_1_vs_3(
    compiled_engines: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    """Verify Engine 2 --find-witness is 100% deterministic across --threads 1 and --threads 3."""
    _, direct_bin = compiled_engines
    rec_doc = cert_mod.strict_json_load(cert_mod.RECORDS_DEFAULT, root=REPO_ROOT)

    for rec_id in ("rec_69_57_5", "rec_81_65_6", "rec_93_79_5"):
        rec = next(r for r in rec_doc["records"] if r["id"] == rec_id)
        p = tmp_path / f"det_{rec_id}.txt"
        cert_mod.write_f9_matrix_file(p, rec["H_gf9"])
        r1 = cert_mod.run_engine_direct(
            direct_bin, p, mode_gf3=False, max_w=rec["d"] - 1, find_witness=True, threads=1
        )
        r3 = cert_mod.run_engine_direct(
            direct_bin, p, mode_gf3=False, max_w=rec["d"] - 1, find_witness=True, threads=3
        )
        assert r1 == r3, f"Non-deterministic witness/counts between 1 and 3 threads on {rec_id}"
        assert r1["witness"] is not None

    base = rec_doc["baseline"]
    p_base = tmp_path / "det_baseline.txt"
    cert_mod.write_gf3_matrix_file(p_base, base["H_gf3"]["X"], base["H_gf3"]["Z"])
    b1 = cert_mod.run_engine_direct(direct_bin, p_base, mode_gf3=True, max_w=6, find_witness=True, threads=1)
    b3 = cert_mod.run_engine_direct(direct_bin, p_base, mode_gf3=True, max_w=6, find_witness=True, threads=3)
    assert b1 == b3, "Non-deterministic witness/counts between 1 and 3 threads on baseline_28_8_7"
    assert b1["witness"] is not None


def test_package_hygiene_no_leaks() -> None:
    forbidden_substrings = (
        "/" + "home/",
        "/" + "Users/",
        "/" + "var/tmp/q3_p2_scout",
        "anthro" + "pic",
        "open" + "ai",
        "gem" + "ini",
        "clau" + "de",
        "co" + "dex",
        "anti" + "gravity",
    )
    files_to_scan = [
        *RUNTIME_SCRIPTS,
        cert_mod.MACWILLIAMS_SRC,
        cert_mod.DIRECT_SRC,
        *([NOTE_PATH] if NOTE_PATH.exists() else []),
        *PHASE2_JSONS,
    ]
    for path in files_to_scan:
        txt = path.read_text(encoding="utf-8")
        low = txt.lower()
        for pat in forbidden_substrings:
            assert pat.lower() not in low, f"Forbidden leak {pat!r} found in {path}"
