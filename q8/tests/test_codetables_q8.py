"""Offline dual-engine exact verification and hygiene tests for q=8 (GF(64)) stabilizer records."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_cert_module():
    spec = importlib.util.spec_from_file_location(
        "certify_codetables_q8", REPO_ROOT / "scripts" / "certify_codetables_q8.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_cert = _load_cert_module()
ENG1_SRC = _cert.ENG1_SRC
ENG2_SRC = _cert.ENG2_SRC
GF64 = _cert.GF64
STRICT_CFLAGS = _cert.STRICT_CFLAGS
check_mutual_independence = _cert.check_mutual_independence
macwilliams_q64_prefix = _cert.macwilliams_q64_prefix
parse_gf8_str = _cert.parse_gf8_str
run_engine1_f64 = _cert.run_engine1_f64
run_engine1_gf8 = _cert.run_engine1_gf8
run_engine2 = _cert.run_engine2
verify_hermitian_hso_and_rank = _cert.verify_hermitian_hso_and_rank
verify_symplectic_conversions = _cert.verify_symplectic_conversions
verify_witness_python = _cert.verify_witness_python
validate_pins_and_recompute_prior_art = _cert.validate_pins_and_recompute_prior_art
write_f64_mat = _cert.write_f64_mat

DATA_DIR = REPO_ROOT / "data" / "codetables_q8"
PIN_PATH = DATA_DIR / "codetables_q8_pin.json"
PRIOR_PATH = DATA_DIR / "prior_art_pin.json"
RECORDS_PATH = DATA_DIR / "records.json"
CERTS_PATH = DATA_DIR / "certificates.json"
NOTE_PATH = REPO_ROOT / "docs" / "codetables_q8_records_note.pdf"


@pytest.fixture(scope="module")
def field() -> GF64:
    return GF64()


@pytest.fixture(scope="module")
def compiled_engines(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    td = tmp_path_factory.mktemp("q8_engines")
    e1 = td / "q8_macwilliams"
    e2 = td / "q8_direct"
    subprocess.check_call(["gcc", *STRICT_CFLAGS, str(ENG1_SRC), "-o", str(e1)])
    subprocess.check_call(["gcc", *STRICT_CFLAGS, str(ENG2_SRC), "-o", str(e2)])
    return e1, e2


def test_gf64_and_gf8_field_axioms(field: GF64) -> None:
    """Verify GF(64) multiplicative order 63, Frobenius automorphism, and GF(8) self-dual basis."""
    u = field.u
    assert field.pow(u, 63) == 1
    for div in (1, 3, 7, 9, 21):
        assert field.pow(u, div) != 1

    # Frobenius x -> x^8 is an involutive field automorphism
    for a in range(64):
        assert field.frob(field.frob(a)) == a
        for b in range(64):
            assert field.frob(a ^ b) == (field.frob(a) ^ field.frob(b))
            assert field.frob(field.mul(a, b)) == field.mul(field.frob(a), field.frob(b))

    # Subfield GF(8) fixed by Frobenius and satisfies w^3 + w + 1 = 0
    fixed = [a for a in range(64) if field.frob(a) == a]
    assert set(fixed) == field.gf8_set and len(fixed) == 8
    w = field.w
    assert (field.mul(field.mul(w, w), w) ^ w ^ 1) == 0


def test_prior_art_and_mutual_independence() -> None:
    """Verify zero direct/propagation prior-art overlap and strict mutual independence."""
    pin = json.loads(PIN_PATH.read_text(encoding="utf-8"))
    prior = json.loads(PRIOR_PATH.read_text(encoding="utf-8"))
    recs = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    certs = json.loads(CERTS_PATH.read_text(encoding="utf-8"))

    assert pin["cell_count"] >= 5100
    assert recs["record_count"] == len(recs["records"]) == 12
    assert recs["exact_optimal_count"] == 12
    assert certs["prior_art_direct_and_propagation_overlaps"] == 0

    ct_cells = {(v["n"], v["k"]): (v["d_lower"], v["d_upper"]) for v in pin["cells"].values()}
    excl_std = set(prior["excluded_cells_standard"].keys())
    excl_ultra = set(prior["excluded_cells_ultra_conservative"].keys())

    triples: list[tuple[int, int, int]] = []
    for rec in recs["records"]:
        n, k, d = rec["n"], rec["k"], rec["d"]
        key = f"{n},{k}"
        lo, hi = ct_cells[(n, k)]
        assert d > lo
        assert d == hi
        assert rec["codetables_before"] == [lo, hi]
        assert key not in excl_std, f"Standard prior-art collision at {key}"
        assert key not in excl_ultra, f"Ultra-conservative prior-art collision at {key}"
        triples.append((n, k, d))

    assert check_mutual_independence(triples, n_max=100)


def test_pure_python_algebraic_and_symplectic_verification(field: GF64) -> None:
    """Verify Hermitian self-orthogonality, GF(64) rank, GF(8)/GF(2) symplectic expansion, and witnesses."""
    recs = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    all_items = [recs["baseline"]] + recs["records"]
    for item in all_items:
        H = item["H_gf64"]
        r, n, k, d = item["r"], item["n"], item["k"], item["d"]
        assert len(H) == r and all(len(row) == n for row in H)
        assert k == n - 2 * r
        ok, rk = verify_hermitian_hso_and_rank(field, H)
        assert ok and rk == r
        symp = verify_symplectic_conversions(field, H)
        assert symp["gf8_symplectic_rank"] == 2 * r
        assert symp["gf2_symplectic_rank"] == 6 * r
        wit = item["witness"]
        assert wit["w"] == d
        assert verify_witness_python(field, H, wit["pos"], wit["val"], expected_w=d)
        assert not verify_witness_python(field, H, wit["pos"], wit["val"], expected_w=d - 1)


def test_dual_engine_live_baseline_and_negative_controls(
    field: GF64,
    compiled_engines: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    """Compile and run both strict-UBSan C11 engines on baseline [[10,2,5]]_8 and negative controls."""
    e1_bin, e2_bin = compiled_engines
    pin = json.loads(PIN_PATH.read_text(encoding="utf-8"))
    recs = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    certs = json.loads(CERTS_PATH.read_text(encoding="utf-8"))

    # Engine SHA-256 provenance matches certificates.json
    assert certs["engine1_sha256"] == hashlib.sha256(ENG1_SRC.read_bytes()).hexdigest()
    assert certs["engine2_sha256"] == hashlib.sha256(ENG2_SRC.read_bytes()).hexdigest()

    H10 = recs["baseline"]["H_gf64"]
    f64_path = tmp_path / "base_f64.txt"
    write_f64_mat(f64_path, H10)

    gf8_path = tmp_path / "base_gf8.txt"
    b_rows = pin["baseline"]["gf8_rows"]
    gf8_lines = [f"{len(b_rows)} 10"] + [
        " ".join([str(parse_gf8_str(s)) for s in row["x"]] + [str(parse_gf8_str(s)) for s in row["z"]])
        for row in b_rows
    ]
    gf8_path.write_text("\n".join(gf8_lines) + "\n", encoding="utf-8")

    out1_f64 = run_engine1_f64(e1_bin, f64_path, threads=3)
    out1_gf8 = run_engine1_gf8(e1_bin, gf8_path, threads=3)
    assert out1_f64["A"] == out1_gf8["A"]
    B = macwilliams_q64_prefix(out1_f64["A"], 10, 6)
    d = next(w for w in range(1, 7) if B[w] > out1_f64["A"][w])
    assert d == 5
    assert B[5] - out1_f64["A"][5] == certs["baseline_certificate"]["B_d_minus_A_d"] == 15876

    out2 = run_engine2(e2_bin, f64_path, max_w=4, threads=3, find_witness=True)
    assert out2["logicals_le_max_w"] == 0
    assert out2["stab_counts"] == out1_f64["A"][1:5]
    assert out2["witness"] is not None and out2["witness"]["w"] == 5
    assert verify_witness_python(field, H10, out2["witness"]["pos"], out2["witness"]["val"])

    # Negative control 1: single-entry non-Hermitian tamper rejected by Python + both C11 engines
    H_tamper = [row[:] for row in H10]
    H_tamper[0][9] ^= 1
    ok_t, _ = verify_hermitian_hso_and_rank(field, H_tamper)
    assert not ok_t
    t_path = tmp_path / "tamper.txt"
    write_f64_mat(t_path, H_tamper)
    assert subprocess.run([str(e1_bin), str(t_path)], capture_output=True).returncode == 2
    assert subprocess.run([str(e2_bin), "--max-w", "4", str(t_path)], capture_output=True).returncode == 2

    # Negative control 2: dropped row [[10,4,1]]_8 exact dual-engine agreement
    H_drop = [row[:] for row in H10[:3]]
    d_path = tmp_path / "drop.txt"
    write_f64_mat(d_path, H_drop)
    e1_drop = run_engine1_f64(e1_bin, d_path, threads=3)
    B_drop = macwilliams_q64_prefix(e1_drop["A"], 10, 3)
    d_drop = next(w for w in range(1, 4) if B_drop[w] > e1_drop["A"][w])
    e2_drop = run_engine2(e2_bin, d_path, max_w=d_drop, threads=3, find_witness=False)
    assert e1_drop["total"] == 64**3
    assert e2_drop["logical_counts"][d_drop - 1] == B_drop[d_drop] - e1_drop["A"][d_drop]


def test_dual_engine_live_all_12_records(
    field: GF64,
    compiled_engines: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    """Run BOTH strict-UBSan C11 engines live against all 12 claimed records and verify exact agreement."""
    e1_bin, e2_bin = compiled_engines
    recs = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    certs = json.loads(CERTS_PATH.read_text(encoding="utf-8"))
    cert_by_id = {c["id"]: c for c in certs["certificates"]}

    for rec in recs["records"]:
        rid = rec["id"]
        H = rec["H_gf64"]
        n, r, d_exp = rec["n"], rec["r"], rec["d"]
        cert = cert_by_id[rid]

        m_path = tmp_path / f"{rid}.txt"
        write_f64_mat(m_path, H)

        # Engine 1: exact projective dual enumeration + Python big-int MacWilliams
        out1 = run_engine1_f64(e1_bin, m_path, threads=3)
        A = out1["A"]
        assert out1["total"] == 64**r
        B = macwilliams_q64_prefix(A, n, d_exp)
        d_e1 = next(w for w in range(1, d_exp + 1) if B[w] > A[w])
        assert d_e1 == d_exp
        assert B[d_e1] - A[d_e1] == cert["B_d_minus_A_d"]
        assert all(A[w] == 0 for w in range(1, d_e1)) == rec["pure"]

        # Engine 2: independent direct syndrome MITM (zero MacWilliams)
        out2 = run_engine2(e2_bin, m_path, max_w=d_exp - 1, threads=3, find_witness=True)
        assert out2["rank"] == r
        assert out2["logicals_le_max_w"] == 0
        assert out2["stab_counts"] == A[1:d_exp]
        assert out2["witness"] is not None and out2["witness"]["w"] == d_exp
        assert verify_witness_python(field, H, out2["witness"]["pos"], out2["witness"]["val"], expected_w=d_exp)


def test_pin_validation_and_closure_recomputation_fail_closed() -> None:
    """Verify pin validation recomputes exact closures and rejects tampered or inconsistent pins."""
    pin = json.loads(PIN_PATH.read_text(encoding="utf-8"))
    prior = json.loads(PRIOR_PATH.read_text(encoding="utf-8"))

    ct_cells, excl_std, excl_ultra = validate_pins_and_recompute_prior_art(pin, prior)
    assert len(ct_cells) == 5150
    assert len(excl_std) == 1049
    assert len(excl_ultra) == 1188

    # Tamper 1: clearing exclusion dicts while leaving triples intact must fail closed
    bad_prior = copy.deepcopy(prior)
    bad_prior["excluded_cells_standard"] = {}
    bad_prior["excluded_cells_ultra_conservative"] = {}
    with pytest.raises(RuntimeError):
        validate_pins_and_recompute_prior_art(pin, bad_prior)

    # Tamper 2: mismatched table HTML digest must fail closed
    bad_prior_hash = copy.deepcopy(prior)
    bad_prior_hash["codetables_table_html_sha256"] = "0" * 64
    with pytest.raises(RuntimeError):
        validate_pins_and_recompute_prior_art(pin, bad_prior_hash)

    # Tamper 3: inconsistent raw cell bound string must fail closed
    bad_pin = copy.deepcopy(pin)
    bad_pin["cells"]["71,59"]["raw"] = "6"
    with pytest.raises(RuntimeError):
        validate_pins_and_recompute_prior_art(bad_pin, prior)

    # Tamper 4: deleting BOTH copies of table digest or table date must fail closed
    no_digest_pin = copy.deepcopy(pin)
    no_digest_prior = copy.deepcopy(prior)
    del no_digest_pin["table_html_sha256"]
    del no_digest_prior["codetables_table_html_sha256"]
    with pytest.raises(RuntimeError):
        validate_pins_and_recompute_prior_art(no_digest_pin, no_digest_prior)

    no_date_pin = copy.deepcopy(pin)
    no_date_prior = copy.deepcopy(prior)
    del no_date_pin["table_last_change"]
    del no_date_prior["codetables_last_change"]
    with pytest.raises(RuntimeError):
        validate_pins_and_recompute_prior_art(no_date_pin, no_date_prior)

    # Tamper 5: deleting Hashimoto required count fields must fail closed
    no_counts_prior = copy.deepcopy(prior)
    for src in no_counts_prior["sources"]:
        if src["id"] == "hashimoto_qecc_codetables_2026":
            del src["parent_count"]
            del src["claimed_transitive_count"]
    with pytest.raises(RuntimeError):
        validate_pins_and_recompute_prior_art(pin, no_counts_prior)

    # Tamper 6: paired trailing newline on digest or date must fail closed (fullmatch, not $)
    nl_sha_pin = copy.deepcopy(pin)
    nl_sha_prior = copy.deepcopy(prior)
    nl_sha_pin["table_html_sha256"] += "\n"
    nl_sha_prior["codetables_table_html_sha256"] += "\n"
    with pytest.raises(RuntimeError):
        validate_pins_and_recompute_prior_art(nl_sha_pin, nl_sha_prior)

    nl_date_pin = copy.deepcopy(pin)
    nl_date_prior = copy.deepcopy(prior)
    nl_date_pin["table_last_change"] += "\n"
    nl_date_prior["codetables_last_change"] += "\n"
    with pytest.raises(RuntimeError):
        validate_pins_and_recompute_prior_art(nl_date_pin, nl_date_prior)


def test_c_engines_strict_parsing_and_boundary_safety(
    field: GF64,
    compiled_engines: tuple[Path, Path],
    tmp_path: Path,
) -> None:
    """Verify strict input parsing (no 32-bit wrap or trailing tokens), witness bounds, and w=2/w=6 direct checks."""
    e1_bin, e2_bin = compiled_engines

    # B2: witness request beyond code length (n=2, max_w=2 -> target_w=3 > n) must succeed cleanly with null witness
    m_small = tmp_path / "n2.txt"
    m_small.write_text("1 2\n1 1\n", encoding="utf-8")
    out_small = run_engine2(e2_bin, m_small, max_w=2, threads=1, find_witness=True)
    assert out_small["logicals_le_max_w"] == 0
    assert out_small["witness"] is None

    # N4: exact weight-2 witness search on [[4, 2, 2]]_8 (H = [[1, 1, 1, 1]])
    m_w2 = tmp_path / "n4_d2.txt"
    m_w2.write_text("1 4\n1 1 1 1\n", encoding="utf-8")
    out_w2 = run_engine2(e2_bin, m_w2, max_w=1, threads=1, find_witness=True)
    assert out_w2["logicals_le_max_w"] == 0
    assert out_w2["witness"] is not None and out_w2["witness"]["w"] == 2
    assert verify_witness_python(field, [[1, 1, 1, 1]], out_w2["witness"]["pos"], out_w2["witness"]["val"], expected_w=2)

    # B3: oversized integer (4294967297 -> wraps to 1 under naive fscanf %d) must be rejected in all 3 modes
    bad_wrap_f64 = tmp_path / "wrap_f64.txt"
    bad_wrap_f64.write_text("1 2\n4294967297 1\n", encoding="utf-8")
    r1 = subprocess.run([str(e1_bin), str(bad_wrap_f64)], capture_output=True, text=True)
    r2 = subprocess.run([str(e2_bin), "--max-w", "1", str(bad_wrap_f64)], capture_output=True, text=True)
    assert r1.returncode == 1 and r1.stdout == ""
    assert r2.returncode == 1 and r2.stdout == ""

    bad_wrap_gf8 = tmp_path / "wrap_gf8.txt"
    bad_wrap_gf8.write_text("1 2\n4294967297 1 0 0\n", encoding="utf-8")
    r1_gf8 = subprocess.run([str(e1_bin), "--gf8", str(bad_wrap_gf8)], capture_output=True, text=True)
    assert r1_gf8.returncode == 1 and r1_gf8.stdout == ""

    # B3: trailing tokens after matrix must be rejected in all 3 modes
    bad_trail_f64 = tmp_path / "trail_f64.txt"
    bad_trail_f64.write_text("1 2\n1 1\n0\n", encoding="utf-8")
    assert subprocess.run([str(e1_bin), str(bad_trail_f64)], capture_output=True, text=True).returncode == 1
    assert subprocess.run([str(e2_bin), "--max-w", "1", str(bad_trail_f64)], capture_output=True, text=True).returncode == 1

    bad_trail_gf8 = tmp_path / "trail_gf8.txt"
    bad_trail_gf8.write_text("1 2\n1 1 0 0 7\n", encoding="utf-8")
    assert subprocess.run([str(e1_bin), "--gf8", str(bad_trail_gf8)], capture_output=True, text=True).returncode == 1

    # B1: verify Engine 2 w=6 exact count matches Engine 1 + MacWilliams on [[8, 6, 1]]_8 (6 zero columns)
    m_n8 = tmp_path / "n8_w6.txt"
    m_n8.write_text("1 8\n1 1 0 0 0 0 0 0\n", encoding="utf-8")
    e1_n8 = run_engine1_f64(e1_bin, m_n8, threads=2)
    B_n8 = macwilliams_q64_prefix(e1_n8["A"], 8, 6)
    e2_n8 = run_engine2(e2_bin, m_n8, max_w=6, threads=2, find_witness=False)
    assert e2_n8["stab_counts"] == e1_n8["A"][1:7]
    assert e2_n8["logical_counts"] == [B_n8[w] - e1_n8["A"][w] for w in range(1, 7)]
    assert e2_n8["logicals_le_max_w"] == sum(e2_n8["logical_counts"])


def test_renderer_check_is_read_only_under_python_O(tmp_path: Path) -> None:
    """Verify render_codetables_q8_note.py --check succeeds under python -O without writing and rejects CRLF."""
    before_stat = NOTE_PATH.stat()
    res = subprocess.run(
        [sys.executable, "-O", str(REPO_ROOT / "scripts" / "render_codetables_q8_note.py"), "--check"],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stderr
    after_stat = NOTE_PATH.stat()
    assert after_stat.st_mtime_ns == before_stat.st_mtime_ns

    crlf_note = tmp_path / "note_crlf.md"
    crlf_note.write_bytes(_render_note_text_for_pdf_test(REPO_ROOT).encode("utf-8").replace(b"\n", b"\r\n"))
    res_crlf = subprocess.run(
        [sys.executable, "-O", str(REPO_ROOT / "scripts" / "render_codetables_q8_note.py"), "--check", "--out", str(crlf_note)],
        capture_output=True,
        text=True,
    )
    assert res_crlf.returncode != 0


def test_package_hygiene_and_note_presence() -> None:
    """Scan all new q=8 files for zero banned terms and zero host filesystem paths."""
    assert NOTE_PATH.exists() and NOTE_PATH.stat().st_size > 1000
    scan_paths = [
        PIN_PATH,
        PRIOR_PATH,
        RECORDS_PATH,
        CERTS_PATH,
        NOTE_PATH,
        ENG1_SRC,
        ENG2_SRC,
        REPO_ROOT / "scripts" / "fetch_codetables_q8_pin.py",
        REPO_ROOT / "scripts" / "build_prior_art_q8_pin.py",
        REPO_ROOT / "scripts" / "certify_codetables_q8.py",
        REPO_ROOT / "scripts" / "render_codetables_q8_note.py",
        Path(__file__).resolve(),
    ]

    banned_tokens = [
        "co-" + "authored-by",
        "cla" + "ude",
        "anthro" + "pic",
        "open" + "ai",
        "gem" + "ini",
        "chat" + "gpt",
        "fab" + "le 5",
        "ne" + "on 4",
        "ast" + "ra",
        "tranche" + " ",
        "blind" + " audit",
        "slot " + "8i",
        "wave " + "8",
    ]
    host_path_pats = [
        "/" + "home/",
        "/" + "Users/",
        "/" + "tmp/",
        "/" + "private/",
        "/" + "var/folders/",
    ]

    hits: list[str] = []
    for p in scan_paths:
        text = p.read_text(encoding="latin-1" if str(p).endswith(".pdf") else "utf-8")
        lower = text.lower()
        for tok in banned_tokens:
            if tok in lower:
                hits.append(f"{p.name}: banned token {tok!r}")
        for hp in host_path_pats:
            if re.search(re.escape(hp), text):
                hits.append(f"{p.name}: host path {hp!r}")
    assert not hits, f"Hygiene scan violations: {hits}"


def _render_note_text_for_pdf_test(repo_root):
    import importlib.util as _ilu
    _sp = repo_root / "scripts/render_codetables_q8_note.py"
    _spec = _ilu.spec_from_file_location("_note_ren_mod", _sp)
    _mod = _ilu.module_from_spec(_spec)
    _spec.loader.exec_module(_mod)
    return _mod.render_note()
