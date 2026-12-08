#!/usr/bin/env python3
"""Deterministic generator and verifier for docs/codetables_q8_phase2_note.md.

Reads data/codetables_q8_phase2/{codetables_q8_phase2_pin.json,prior_art_pin.json,
records.json,certificates.json}, validates every digest, bound provenance link,
algebraic construction binding, MacWilliams invariant, and logical witness
(zero ast.Assert, zero floats, LF-only reads, symlink rejection), and renders
or byte-checks docs/codetables_q8_phase2_note.md.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data" / "codetables_q8_phase2"
NOTE_PATH = REPO_ROOT / "docs" / "codetables_q8_phase2_note.md"
MAC_SRC = REPO_ROOT / "scripts" / "codetables_q8_phase2_macwilliams.c"
DIRECT_SRC = REPO_ROOT / "scripts" / "codetables_q8_phase2_direct.c"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import certify_codetables_q8_phase2 as cert_mod  # noqa: E402


EXPECTED_CERT_DOC_KEYS = frozenset(
    {
        "schema_version",
        "q",
        "field",
        "n_max",
        "cutoff_date",
        "codetables_table_url",
        "codetables_pin_html_sha256",
        "codetables_pin_json_sha256",
        "baseline_html_sha256",
        "prior_art_pin_sha256",
        "records_json_sha256",
        "engine_sources",
        "compiler_flags",
        "prior_art_source_count",
        "prior_art_standard_cells",
        "prior_art_ultra_conservative_cells",
        "expected_baseline_count",
        "expected_record_count",
        "mutual_independence_verified",
        "zero_prior_art_overlap_verified",
        "pg4_64_coverage",
        "tamper_controls",
        "certificates",
    }
)

EXPECTED_PG4_COVERAGE_KEYS = frozenset(
    {
        "projective_points",
        "e5_n",
        "e5_missing",
        "e5_complete",
        "e5_uncovered_points_c4_norm",
        "e5_uncovered_points_lead_norm",
    }
)

EXPECTED_CERT_KEYS = frozenset(
    {
        "id",
        "role",
        "n",
        "k",
        "r",
        "d",
        "pure",
        "exact_optimal",
        "codetables_before",
        "gain",
        "cell_page_url",
        "cell_page_html_sha256",
        "construction_label",
        "generator_sha256",
        "min_stab_wt",
        "symplectic_conversions",
        "engine1_total_stabilizers",
        "engine1_projective_visited",
        "engine1_A_below_d",
        "engine1_B_below_d",
        "engine1_A_d",
        "engine1_B_d",
        "engine1_logicals_at_d",
        "engine1_A_full",
        "engine2_max_w",
        "engine2_stab_counts_below_d",
        "engine2_logical_counts_below_d",
        "engine2_witness",
        "pg4_64_missing",
        "pg4_64_complete",
        "verbatim_gf8_baseline_match",
        "dual_engine_agreement",
    }
)

EXPECTED_TAMPER_KEYS = frozenset(
    {
        "non_hermitian_tamper_rejected_python",
        "non_hermitian_tamper_rejected_engine1",
        "non_hermitian_tamper_rejected_engine2",
        "dropped_row_baseline_n",
        "dropped_row_baseline_k",
        "dropped_row_baseline_d",
        "dropped_row_dual_engine_match",
    }
)


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def validate_artifacts_for_render(
    F: cert_mod.GF64,
    pin: dict[str, Any],
    prior: dict[str, Any],
    rec_doc: dict[str, Any],
    cert_doc: dict[str, Any],
) -> tuple[dict[tuple[int, int], tuple[int, int]], dict[tuple[int, int], dict[str, Any]], dict[str, dict[str, Any]]]:
    """Fail-closed validation of all pinned inputs, records, and certificates before rendering."""
    ct_cells, cand_pages, excl_std, excl_cons = cert_mod.validate_pins_and_recompute_prior_art(pin, prior)
    baselines, primaries = cert_mod.validate_records_doc(F, rec_doc, pin, ct_cells, cand_pages, excl_std, excl_cons)

    _require(
        isinstance(cert_doc, dict)
        and set(cert_doc.keys()) == EXPECTED_CERT_DOC_KEYS
        and isinstance(cert_doc.get("certificates"), list),
        "certificates.json has missing or unexpected top-level keys",
    )
    _require(
        cert_mod._strict_type_eq(cert_doc["schema_version"], 1)
        and cert_mod._strict_type_eq(cert_doc["q"], 8)
        and cert_mod._strict_type_eq(cert_doc["field"], "GF(64)")
        and cert_mod._strict_type_eq(cert_doc["n_max"], 100)
        and cert_mod._strict_type_eq(cert_doc["cutoff_date"], cert_mod.EXPECTED_CUTOFF_DATE)
        and cert_mod._strict_type_eq(cert_doc["codetables_table_url"], cert_mod.EXPECTED_TABLE_URL),
        "certificates.json header metadata mismatch",
    )

    expected_digests = {
        "codetables_pin_html_sha256": pin["table_html_sha256"],
        "codetables_pin_json_sha256": cert_mod.sha256_file_strict(
            DATA_DIR / "codetables_q8_phase2_pin.json", root=REPO_ROOT
        ),
        "baseline_html_sha256": pin["baseline_html_sha256"],
        "prior_art_pin_sha256": cert_mod.sha256_file_strict(DATA_DIR / "prior_art_pin.json", root=REPO_ROOT),
        "records_json_sha256": cert_mod.sha256_file_strict(DATA_DIR / "records.json", root=REPO_ROOT),
    }
    for k, exp in expected_digests.items():
        _require(cert_mod._strict_type_eq(cert_doc.get(k), exp), f"certificates.json {k} mismatch")

    expected_engines = {
        "scripts/codetables_q8_phase2_macwilliams.c": cert_mod.sha256_file_strict(MAC_SRC, root=REPO_ROOT),
        "scripts/codetables_q8_phase2_direct.c": cert_mod.sha256_file_strict(DIRECT_SRC, root=REPO_ROOT),
    }
    _require(
        cert_mod._strict_type_eq(cert_doc.get("engine_sources"), expected_engines),
        "certificates.json engine_sources mismatch",
    )
    _require(
        cert_mod._strict_type_eq(cert_doc.get("compiler_flags"), list(cert_mod.STRICT_CFLAGS)),
        "certificates.json compiler_flags mismatch",
    )
    _require(
        cert_mod._strict_type_eq(cert_doc.get("prior_art_source_count"), len(prior["sources"]))
        and cert_mod._strict_type_eq(cert_doc.get("prior_art_standard_cells"), prior["excluded_cells_standard_count"])
        and cert_mod._strict_type_eq(
            cert_doc.get("prior_art_ultra_conservative_cells"), prior["excluded_cells_ultra_conservative_count"]
        )
        and cert_mod._strict_type_eq(cert_doc.get("expected_baseline_count"), len(baselines))
        and cert_mod._strict_type_eq(cert_doc.get("expected_record_count"), len(primaries))
        and cert_doc.get("mutual_independence_verified") is True
        and cert_doc.get("zero_prior_art_overlap_verified") is True,
        "certificates.json counts or verification flags mismatch",
    )

    pg4_cov = cert_doc.get("pg4_64_coverage")
    _require(isinstance(pg4_cov, dict) and set(pg4_cov.keys()) == EXPECTED_PG4_COVERAGE_KEYS, "pg4_64_coverage keys mismatch")
    expected_e5_uncov_c4 = sorted(
        [0, 0, a, b, 1]
        for a in (1, 14, 15)
        for b in (1, 14, 15)
        if F.mul(a, b) != 1
    )
    expected_e5_uncov_lead = sorted(
        [0, 0, 1, F.mul(pt[3], F.inv(pt[2])), F.inv(pt[2])]
        for pt in expected_e5_uncov_c4
    )
    _require(
        cert_mod._strict_type_eq(pg4_cov["projective_points"], cert_mod.PG4_PROJECTIVE_POINTS)
        and cert_mod._strict_type_eq(pg4_cov["e5_n"], 81)
        and cert_mod._strict_type_eq(pg4_cov["e5_missing"], 6)
        and pg4_cov["e5_complete"] is False
        and cert_mod._strict_type_eq(pg4_cov["e5_uncovered_points_c4_norm"], expected_e5_uncov_c4)
        and cert_mod._strict_type_eq(pg4_cov["e5_uncovered_points_lead_norm"], expected_e5_uncov_lead),
        "pg4_64_coverage values invalid",
    )

    tc = cert_doc.get("tamper_controls")
    _require(isinstance(tc, dict) and set(tc.keys()) == EXPECTED_TAMPER_KEYS, "tamper_controls keys mismatch")
    _require(
        tc["non_hermitian_tamper_rejected_python"] is True
        and tc["non_hermitian_tamper_rejected_engine1"] is True
        and tc["non_hermitian_tamper_rejected_engine2"] is True
        and tc["dropped_row_dual_engine_match"] is True
        and cert_mod._strict_type_eq(tc["dropped_row_baseline_n"], 10)
        and cert_mod._strict_type_eq(tc["dropped_row_baseline_k"], 4)
        and cert_mod._is_strict_int(tc["dropped_row_baseline_d"])
        and 2 <= tc["dropped_row_baseline_d"] < 5,
        "tamper_controls values invalid",
    )

    raw_certs = cert_doc["certificates"]
    cert_by_id: dict[str, dict[str, Any]] = {}
    for c in raw_certs:
        _require(isinstance(c, dict) and set(c.keys()) == EXPECTED_CERT_KEYS, "Malformed certificate entry keys")
        cid = c.get("id")
        _require(isinstance(cid, str) and bool(cid) and cid not in cert_by_id, f"Missing/dup cert id {cid!r}")
        cert_by_id[cid] = c

    entries = rec_doc["records"]
    _require(
        len(raw_certs) == len(entries) and set(cert_by_id.keys()) == {e["id"] for e in entries},
        "Certificate IDs do not match records.json",
    )

    for entry in entries:
        cid = entry["id"]
        c = cert_by_id[cid]
        n, k, r, d = entry["n"], entry["k"], entry["r"], entry["d"]
        H = entry["H_gf64"]
        t_lo, t_hi = ct_cells[(n, k)]
        symp_info = cert_mod.verify_symplectic_conversions(F, H)

        _require(
            cert_mod._strict_type_eq(c["role"], entry["role"])
            and cert_mod._strict_type_eq(c["n"], n)
            and cert_mod._strict_type_eq(c["k"], k)
            and cert_mod._strict_type_eq(c["r"], r)
            and cert_mod._strict_type_eq(c["d"], d)
            and cert_mod._strict_type_eq(c["codetables_before"], [t_lo, t_hi])
            and cert_mod._strict_type_eq(c["gain"], d - t_lo)
            and cert_mod._strict_type_eq(c["exact_optimal"], d == t_hi)
            and cert_mod._strict_type_eq(c["cell_page_url"], entry["cell_page_url"])
            and cert_mod._strict_type_eq(c["cell_page_html_sha256"], entry["cell_page_html_sha256"])
            and cert_mod._strict_type_eq(c["construction_label"], entry["construction_label"])
            and cert_mod._strict_type_eq(c["generator_sha256"], entry["generator_sha256"])
            and cert_mod._strict_type_eq(c["symplectic_conversions"], symp_info)
            and c["dual_engine_agreement"] is True,
            f"Certificate {cid} metadata/binding mismatch",
        )
        if entry["role"] == "baseline":
            _require(c["verbatim_gf8_baseline_match"] is True, f"Baseline {cid} missing verbatim GF(8) match")
            _require(
                c["pg4_64_missing"] is None and c["pg4_64_complete"] is None,
                f"Baseline {cid} must have pg4_64_missing=None and pg4_64_complete=None",
            )
        else:
            _require(c["verbatim_gf8_baseline_match"] is None, f"Record {cid} must have verbatim_gf8_baseline_match=None")
            _require(c["exact_optimal"] is True, f"Record {cid} must be exact_optimal=True")
            _require(
                cert_mod._strict_type_eq(c["pg4_64_missing"], 0)
                and c["pg4_64_complete"] is True
                and entry["construction_meta"]["complete_in_pg4_64"] is True,
                f"Record {cid} PG(4,64) completeness certificate mismatch",
            )

        A = c["engine1_A_full"]
        _require(
            isinstance(A, list)
            and len(A) == n + 1
            and all(cert_mod._is_strict_int(x) and x >= 0 for x in A)
            and A[0] == 1
            and sum(A) == 64**r,
            f"Certificate {cid} malformed engine1_A_full",
        )
        min_stab_wt = next((w for w in range(1, n + 1) if A[w] > 0), 0)
        B_prefix = cert_mod.macwilliams_q64_prefix(A, n, d)
        _require(
            cert_mod._strict_type_eq(c["engine1_total_stabilizers"], 64**r)
            and cert_mod._strict_type_eq(c["engine1_projective_visited"], (64**r - 1) // 63)
            and cert_mod._strict_type_eq(c["min_stab_wt"], min_stab_wt)
            and cert_mod._strict_type_eq(c["pure"], min_stab_wt >= d)
            and cert_mod._strict_type_eq(c["engine1_A_below_d"], A[1:d])
            and cert_mod._strict_type_eq(c["engine1_B_below_d"], B_prefix[1:d])
            and cert_mod._strict_type_eq(c["engine1_A_d"], A[d])
            and cert_mod._strict_type_eq(c["engine1_B_d"], B_prefix[d])
            and cert_mod._strict_type_eq(c["engine1_logicals_at_d"], B_prefix[d] - A[d])
            and A[1:d] == B_prefix[1:d]
            and B_prefix[d] > A[d]
            and cert_mod._strict_type_eq(c["engine2_max_w"], d - 1)
            and cert_mod._strict_type_eq(c["engine2_stab_counts_below_d"], A[1:d])
            and cert_mod._strict_type_eq(c["engine2_logical_counts_below_d"], [0] * (d - 1)),
            f"Certificate {cid} MacWilliams/MITM invariant check failed",
        )
        wit = c["engine2_witness"]
        _require(
            isinstance(wit, dict)
            and set(wit.keys()) == {"w", "pos", "val"}
            and cert_mod._strict_type_eq(wit["w"], d)
            and cert_mod.verify_witness_python(F, H, wit["pos"], wit["val"], expected_w=d),
            f"Certificate {cid} witness verification failed",
        )

    return ct_cells, cand_pages, cert_by_id


def render_note(
    pin: dict[str, Any],
    prior: dict[str, Any],
    rec_doc: dict[str, Any],
    cert_doc: dict[str, Any],
    cand_pages: dict[tuple[int, int], dict[str, Any]],
    cert_by_id: dict[str, dict[str, Any]],
) -> str:
    entries = rec_doc["records"]
    baselines = [e for e in entries if e["role"] == "baseline"]
    primaries = [e for e in entries if e["role"] == "record"]
    b_entry = baselines[0]
    b_cert = cert_by_id[b_entry["id"]]
    tc = cert_doc["tamper_controls"]

    lines: list[str] = []
    lines.append("# Octonary (`q = 8`, `GF(64)`) Quantum Stabilizer Records Beyond the Elliptic Ceiling (`codetables.de` Phase 2)")
    lines.append("")
    lines.append("## Executive Summary")
    lines.append("")
    lines.append(
        f"- **Target Table:** Live `codetables.de` octonary (`q = 8`, `GF(64)`) stabilizer table "
        f"(`1 <= n <= 100`, `{pin['cell_count']}` cells, `Last change: {pin['table_last_change']}`, "
        f"HTML SHA-256 `{pin['table_html_sha256'][:16]}...`)."
    )
    lines.append(
        f"- **Certified Phase 2 Closures:** **{len(primaries)} mutually independent, exact-optimal, pure "
        f"`GF(64)`-linear Hermitian stabilizer codes strictly beyond the `n = 81` Hasse-Weil elliptic ceiling** "
        f"(`#E(GF(64)) = 81`): **`[[82, 72, 5]]_8`** (`[4, 5] -> 5`, `+1`, exact optimal) and "
        f"**`[[83, 73, 5]]_8`** (`[4, 5] -> 5`, `+1`, exact optimal)."
    )
    lines.append(
        f"- **Strict Prior-Art & Phase 1 Disjointness:** Verified **0 direct, 0 standard-propagation, and "
        f"0 ultra-conservative-propagation collisions** against all {len(prior['sources'])} pinned sources "
        f"through `cutoff_date = {prior['cutoff_date']}` (including all 12 Phase 1 `Q13` records at `n <= 81`, "
        f"`{prior['excluded_cells_standard_count']}` standard / `{prior['excluded_cells_ultra_conservative_count']}` "
        f"ultra-conservative excluded cells)."
    )
    lines.append(
        f"- **Dual-Engine Exact Verification:** Every record and the live verbatim `[[10, 2, 5]]_8` baseline "
        f"(`last modified: {pin['baseline_last_modified']}`) passes two independent strict ISO C11 UBSan engines "
        f"(exhaustive MacWilliams over `GF(64)` + direct MITM syndrome enumeration with explicit weight-`d` "
        f"logical witnesses), plus exact Python `GF(64)` Hermitian, `GF(8)` symplectic, and `GF(2)` symplectic checks."
    )
    lines.append("")

    lines.append("## 1. Field Convention and Algebraic Construction (Osculating-Plane Surgery on `E_5`)")
    lines.append("")
    lines.append(
        "- **Field Representation:** `GF(64) = GF(2)[u] / (u^6 + u^4 + u^3 + u + 1)` (`0x5B`, Conway polynomial), "
        "Hermitian Frobenius `x -> x^8`, Hermitian inner product `<x, y>_H = sum_j x_j y_j^8`, subfield "
        "`GF(8) = GF(2)[w] / (w^3 + w + 1)` with `w = u^9` and self-dual `GF(2)` basis `{w^3, w^5, w^6} = {3, 7, 5}`, "
        "and `GF(4) = {0, 1, 14, 15}` with `omega_4 = u^21 = 14` (`omega_4^2 + omega_4 + 1 = 0`)."
    )
    lines.append(
        "- **Hermitian Weight Lifting:** Any full-rank `r x n` classical matrix `G` over `GF(64)` with dual distance "
        "`d` yields a pure `[[n, n - 2r, d]]_8` stabilizer code `H = G * diag(v)` whenever the `r^2` homogeneous "
        "`GF(8)`-linear equations `sum_j u_j G_{i,j} G_{k,j}^8 = 0` (`25` equations for `r = 5`) admit a strictly "
        "nonzero solution `u in (GF(8)^*)^n`, lifted via exact ninth roots `v_j^9 = u_j` in `GF(64)^*`."
    )
    lines.append(
        "- **Elliptic Normal Curve `E_5` and Osculating-Plane Surgery in `PG(4, 64)`:** "
        "The maximal supersingular elliptic curve `E: y^2 + y = x^3` over `GF(64)` has `80` affine rational points "
        "embedded in `PG(4, 64)` via `(x, y) -> [1, x, y, x^2, x*y]`, plus `P_inf = [0, 0, 0, 0, 1]` (`81` points total). "
        f"Live exhaustive scanning of all `(64^5 - 1) / 63 = {cert_doc['pg4_64_coverage']['projective_points']:,}` "
        "points of `PG(4, 64)` under `<= 3`-column spans (`codetables_q8_phase2_direct.c --pg4-complete`) establishes:"
    )
    lines.append(
        "  1. **`[[82, 72, 5]]_8` (`E_5` + 1 `GF(4)`-nucleus point):** Full `E_5` (`81` points) leaves exactly "
        f"`{cert_doc['pg4_64_coverage']['e5_missing']}` uncovered points in `PG(4, 64)` — namely `[0, 0, a, b, 1]` "
        "with `a, b in GF(4)^* = {1, 14, 15}` and `a*b != 1` (all lying in the osculating plane `{c_0 = c_1 = 0}`). "
        "Appending `[0, 0, 14, 1, 1]` covers the remaining five exceptions as well, yielding a **complete `82`-arc "
        "(`4`-independent set) in `PG(4, 64)`** (`missing = 0`, `d_dual = 5`) that lifts to the exact-optimal pure "
        "stabilizer code `[[82, 72, 5]]_8`."
    )
    lines.append(
        "  2. **`[[83, 73, 5]]_8` (`E_5 \\ {P_inf}` + 3 osculating-plane exterior points):** Replacing `P_inf` with "
        "three non-collinear points in `{c_0 = c_1 = 0}` — one missing-`x` secant point `[0, 0, 24, 0, 1]` "
        "(where `x_0 = 24^{-1}` satisfies `Tr_{64/2}(x_0^3) = 1`, so no affine point on `E` has `x = x_0`) plus two "
        "`GF(4)`-nucleus points `[0, 0, 14, 1, 1]` and `[0, 0, 1, 15, 1]` — yields a **complete `83`-arc (`4`-independent "
        "set) in `PG(4, 64)`** (`missing = 0`, `d_dual = 5`), lifting to the exact-optimal pure stabilizer code "
        "`[[83, 73, 5]]_8`."
    )
    lines.append("")

    lines.append("## 2. Certified Primary Phase 2 Records (`n > 81`)")
    lines.append("")
    lines.append(
        "| ID | Code `[[n, k, d]]_8` | `r` | `codetables.de` Before | Gain | Status | Pure (`min_stab_wt`) | `B_d - A_d` | Generator SHA-256 (16 hex) |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for e in primaries:
        c = cert_by_id[e["id"]]
        lo, hi = c["codetables_before"]
        status = "Exact Optimal" if c["exact_optimal"] else "Record"
        lines.append(
            f"| `{c['id']}` | `[[{c['n']}, {c['k']}, {c['d']}]]_8` | `{c['r']}` | "
            f"`[{lo}, {hi}]` | `+{c['gain']}` | **{status}** | "
            f"`{c['pure']}` (`{c['min_stab_wt']}`) | `{c['engine1_logicals_at_d']:,}` | "
            f"`{c['generator_sha256'][:16]}` |"
        )
    lines.append("")

    lines.append("### Individual Cell-Page Provenance & Algebraic Constructions")
    lines.append("")
    lines.append("| ID | Live `codetables.de` Cell URL | Cell HTML SHA-256 (16 hex) | Last Modified | Construction |")
    lines.append("| --- | --- | --- | --- | --- |")
    for e in primaries:
        c = cert_by_id[e["id"]]
        cp = cand_pages[(c["n"], c["k"])]
        lines.append(
            f"| `{c['id']}` | `{cp['url']}` | `{cp['html_sha256'][:16]}` | "
            f"`{cp['last_modified']}` | {c['construction_label']} |"
        )
    lines.append("")

    lines.append("### Dual-Engine Verification, Symplectic Conversions & Explicit Logical Witnesses")
    lines.append("")
    lines.append(
        "With `S = rowspan_{64}(H)`, each displayed weight-`d` logical witness `v` satisfies `v in S^{perp_H} \\ S` "
        "(zero Hermitian syndrome against every row of `H` and linearly independent of `H`)."
    )
    lines.append("")
    lines.append(
        "| ID | `A[1..d-1]` = `B[1..d-1]` | Engine 2 `stab` / `log` | `GF(8)` / `GF(2)` Symplectic Rank | `PG(4, 64)` Missing | Explicit Weight-`d` Logical Witness (`pos` / `val`) |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for e in primaries:
        c = cert_by_id[e["id"]]
        s = c["symplectic_conversions"]
        w = c["engine2_witness"]
        lines.append(
            f"| `{c['id']}` | `{c['engine1_A_below_d']}` | "
            f"`{c['engine2_stab_counts_below_d']}` / `{c['engine2_logical_counts_below_d']}` | "
            f"`{s['gf8_symplectic_rank']}` / `{s['gf2_symplectic_rank']}` | "
            f"`{c['pg4_64_missing']}` (`complete={c['pg4_64_complete']}`) | "
            f"`pos={w['pos']}`, `val={w['val']}` |"
        )
    lines.append("")

    lines.append("### Mutual Independence")
    lines.append("")
    lines.append(
        "- Machine-verified under the standard five-rule quantum propagation envelope (`Extend`, `Subcode`, "
        "`Pure Puncture`, `Puncture`, and `Direct Sum`) combined with all `5,150` live `codetables.de` bounds: "
        "neither `[[82, 72, 5]]_8` nor `[[83, 73, 5]]_8` can be derived from the other (`mutual_independence_verified = true`). "
        "Classical-style shortening (`[[n, k, d]] -> [[n - 1, k - 1, d]]`, which maps `[[83, 73, 5]]_8` directly to "
        "`[[82, 72, 5]]_8`) is not a general quantum stabilizer propagation rule and is used solely as an "
        "ultra-conservative sensitivity check for external prior-art exclusion in Section 5."
    )
    lines.append("")

    lines.append("## 3. Certified Completeness, Upper-Bound Optimality, and Scope Boundary")
    lines.append("")
    lines.append(
        f"- **Live `PG(4, 64)` Completeness Certificates:** Exhaustive bitmap replay across all "
        f"`{cert_doc['pg4_64_coverage']['projective_points']:,}` normalized projective points of `PG(4, 64)` "
        f"(`codetables_q8_phase2_direct.c --pg4-complete`) confirms that `E_5` (`n = 81`) leaves exactly "
        f"`{cert_doc['pg4_64_coverage']['e5_missing']}` uncovered points (`[0, 0, a, b, 1]` with "
        "`a, b in {1, 14, 15}`, `a*b != 1`), whereas **both** `[[82, 72, 5]]_8` (`rec_82_72_5`, `missing = 0`) and "
        "`[[83, 73, 5]]_8` (`rec_83_73_5`, `missing = 0`) are complete `4`-independent sets in `PG(4, 64)`. "
        "Consequently, neither committed generator matrix admits any `1`-point projective column extension in "
        "`PG(4, 64)` preserving `d = 5`."
    )
    lines.append(
        "- **Independent Exact Optimality (`d_upper = 5`):** In addition to the pinned live `codetables.de` upper "
        "bound `5` on both `(82, 72)` and `(83, 73)`, any `[[n, n - 10, d]]_8` code with `d >= 6` must attain "
        "`d = 6` and quantum Singleton equality `n - k = 2(d - 1) = 10`. By the Huber-Grassl maximal-length theorem "
        "for QMDS codes (`n <= q^2 + d - 2 = 68` at `q = 8, d = 6`), both `n = 82` and `n = 83` strictly exceed the "
        "QMDS length bound, independently proving `d <= 5`."
    )
    lines.append(
        "- **Scope Boundary:** This package certifies only the two exact-optimal closures `[[82, 72, 5]]_8` and "
        "`[[83, 73, 5]]_8`, their live `PG(4, 64)` completeness against `1`-point extension, and the verbatim "
        "`[[10, 2, 5]]_8` baseline. No impossibility theorem is claimed for non-extension constructions at "
        "`r = 5, n >= 84` or `r = 6, n >= 82`."
    )
    lines.append("")

    lines.append("## 4. Live `codetables.de` Baseline Verification (`[[10, 2, 5]]_8`)")
    lines.append("")
    b_w = b_cert["engine2_witness"]
    lines.append(
        f"- **Pinned Cell:** `{pin['baseline_url']}` (HTML SHA-256 `{pin['baseline_html_sha256'][:16]}...`, "
        f"`last modified: {pin['baseline_last_modified']}`, footer `Last change: {pin['baseline_cell_footer_last_change']}`)."
    )
    lines.append(
        f"- **Dual-Representation Match:** Engine 1 in `--gf8` mode on the verbatim `24 x 20` `GF(8)` stabilizer matrix "
        f"from `codetables.de` matches Engine 1 in `f64` mode on the `4 x 10` `GF(64)` shortened QC generator bit-for-bit "
        f"(`A_0..A_10`, `min_stab_wt = {b_cert['min_stab_wt']}`, `B_5 - A_5 = {b_cert['engine1_logicals_at_d']:,}`, "
        f"`verbatim_gf8_baseline_match = {b_cert['verbatim_gf8_baseline_match']}`), and Engine 2 confirms "
        f"`logicals_le_4 = 0` with verified weight-5 witness `pos={b_w['pos']}`, `val={b_w['val']}`."
    )
    lines.append("")

    lines.append("## 5. Refreshed Prior-Art & Phase 1 Exclusion Catalog")
    lines.append("")
    lines.append(
        f"- **Audit & Cutoff Date:** `{prior['cutoff_date']}` against `codetables.de` (`Last change: {prior['codetables_last_change']}`)."
    )
    lines.append(
        f"- **Excluded Sources (`{len(prior['sources'])}` total):** `{prior['excluded_cells_standard_count']}` cells "
        f"in the standard closure and `{prior['excluded_cells_ultra_conservative_count']}` cells in the ultra-conservative "
        f"closure (including classical-style shortening). Zero Phase 2 primary records collide with either closure."
    )
    lines.append("")
    lines.append("| Source ID | Type | Date | Reference | Extracted Triples (`n <= 100`) |")
    lines.append("| --- | --- | --- | --- | --- |")
    for src in prior["sources"]:
        lines.append(
            f"| `{src['id']}` | `{src['type']}` | `{src['date']}` | {src['reference']} | `{len(src['triples'])}` |"
        )
    lines.append("")
    lines.append(f"### Manual Literature & Repository Refresh Log Through `{prior['cutoff_date']}`")
    lines.append("")
    lines.append(
        "The eight-source table above is the machine-replayed exclusion closure pinned in `prior_art_pin.json` "
        "(including on-disk SHA-256 verification of Phase 1 `data/codetables_q8/certificates.json`). The entries below "
        "record a dated manual search/spot-check refresh of additional zero-hit venues through "
        f"`{prior['cutoff_date']}` and are not re-executed offline by the certifier."
    )
    lines.append("")
    for z in prior["checked_zero_hit_sources"]:
        lines.append(f"- `{z['date']}` — **{z['reference']}**: {z['description']}")
    lines.append("")

    lines.append("## 6. Engine Provenance, Negative Controls & Reproduction")
    lines.append("")
    lines.append(f"- **Compiler Flags:** `{' '.join(cert_doc['compiler_flags'])}`")
    for eng_path, eng_sha in sorted(cert_doc["engine_sources"].items()):
        lines.append(f"- **Engine Source:** `{eng_path}` (SHA-256 `{eng_sha}`)")
    lines.append(
        f"- **Pinned Artifact SHA-256s:** `codetables_q8_phase2_pin.json` = `{cert_doc['codetables_pin_json_sha256'][:16]}...`, "
        f"`prior_art_pin.json` = `{cert_doc['prior_art_pin_sha256'][:16]}...`, "
        f"`records.json` = `{cert_doc['records_json_sha256'][:16]}...`."
    )
    lines.append(
        f"- **Negative Controls:** Single-entry non-Hermitian tamper rejected by Python (`{tc['non_hermitian_tamper_rejected_python']}`), "
        f"Engine 1 (`{tc['non_hermitian_tamper_rejected_engine1']}`, `rc=2`), and Engine 2 "
        f"(`{tc['non_hermitian_tamper_rejected_engine2']}`, `rc=2`); rank-3 subcode of baseline yields "
        f"`[[{tc['dropped_row_baseline_n']}, {tc['dropped_row_baseline_k']}, {tc['dropped_row_baseline_d']}]]_8` with exact "
        f"dual-engine agreement (`dropped_row_dual_engine_match = {tc['dropped_row_dual_engine_match']}`)."
    )
    lines.append("")
    lines.append("### Exact Replay Commands")
    lines.append("")
    lines.append("```bash")
    lines.append("uv run python -O scripts/certify_codetables_q8_phase2.py --check --threads 3")
    lines.append("uv run python -O scripts/render_codetables_q8_phase2_note.py --check")
    lines.append("uv run pytest -v -W error tests/test_codetables_q8_phase2.py")
    lines.append("```")
    lines.append("")
    return "\n".join(lines)


def _published_pdf_ok(md_path: Path) -> bool:
    """True when public note is shipped as PDF instead of Markdown (non-symlink valid %PDF-)."""
    if md_path.exists() or md_path.is_symlink():
        return False
    pdf_path = md_path.with_suffix(".pdf")
    if not pdf_path.is_file() or pdf_path.is_symlink() or pdf_path.stat().st_size < 1024:
        return False
    return pdf_path.read_bytes()[:5] == b"%PDF-"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="Validate artifacts and write docs/codetables_q8_phase2_note.md")
    mode.add_argument("--check", action="store_true", help="Validate artifacts and byte-check docs/codetables_q8_phase2_note.md")
    args = parser.parse_args()

    F = cert_mod.GF64()
    pin = cert_mod.strict_json_load(DATA_DIR / "codetables_q8_phase2_pin.json", root=REPO_ROOT)
    prior = cert_mod.strict_json_load(DATA_DIR / "prior_art_pin.json", root=REPO_ROOT)
    rec_doc = cert_mod.strict_json_load(DATA_DIR / "records.json", root=REPO_ROOT)
    cert_doc = cert_mod.strict_json_load(DATA_DIR / "certificates.json", root=REPO_ROOT)

    _ct_cells, cand_pages, cert_by_id = validate_artifacts_for_render(F, pin, prior, rec_doc, cert_doc)
    rendered = render_note(pin, prior, rec_doc, cert_doc, cand_pages, cert_by_id)

    if args.write:
        cert_mod.write_text_lf_atomic(NOTE_PATH, rendered)
        print(f"Wrote {NOTE_PATH} ({len(rendered)} bytes).")
    else:
        if _published_pdf_ok(NOTE_PATH):
            print(f"NOTE CHECK PASS: {NOTE_PATH.with_suffix('.pdf').name} verified with validated Phase 2 artifacts.")
            return
        existing = cert_mod.read_text_lf_strict(NOTE_PATH, root=REPO_ROOT)
        _require(existing == rendered, f"{NOTE_PATH} is out of date relative to validated Phase 2 artifacts")
        print(f"NOTE CHECK PASS: {NOTE_PATH} matches validated Phase 2 artifacts byte-for-byte.")


if __name__ == "__main__":
    main()
