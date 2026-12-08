#!/usr/bin/env python3
"""Build data/codetables_q2_phase10/prior_art_pin.json from all post-May-2024 q=2 open sources (1 <= n <= 256).

Pins every post-May-2024 binary (q=2) stabilizer code improvement and nonexistence bound
through 2026-12-08 across 1 <= n <= 256, including our own Phases 4-6 (13 codes),
Phase 7 (7 codes), Phase 8 (7 codes), and Phase 9 (5 codes), verified by on-disk SHA-256 digests, and computes:
  1. excluded_cells_standard: full transitive 5-rule quantum propagation closure
     (Extend, Subcode, Pure Puncture, Puncture, Direct Sum) over live codetables.de + all pinned seeds.
  2. excluded_cells_ultra_conservative: adds classical-style shortening (n-1, k-1, d).
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import json
import re
import tarfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
PIN_PATH = REPO_ROOT / "data" / "codetables_q2_phase10" / "codetables_q2_phase10_pin.json"
OUT_DEFAULT = REPO_ROOT / "data" / "codetables_q2_phase10" / "prior_art_pin.json"
QUANTAVANE_SITEMAP_DEFAULT = REPO_ROOT / "data" / "codetables_q2_phase10" / "quantavane_sitemap_pin.xml"
QUANTAVANE_SITEMAP_SHA256 = "7837cb2de00e42bff7ece36bf6b4f5669f17ef8f6481b5ec64ed8eec644897fb"
PINNED_CUTOFF_DATE = "2026-12-08"
N_MAX = 256

PINNED_COMMITS = {
    "hashimoto_2026": "bb3d3e13307e06f13d4043881acb558fd026ddb8",
    "brsanch_certbounds": "afdf3f6939bd3866710d5b9a50ebb82e9402b8f5",
    "thomasabirached1_2026": "1ce8bcf821bea710cc4d2b62d998cb2954c81cbc",
    "unitaryfoundation_qldpc_challenge": "2f09bdaa459809a96e618ed7376e6c428d00a89b",
    "girard_2026": "1dfc1a45364bfafeb5226227761ee0c335dce39e",
    "v3r1t4s_2026": "83b19be4f2d536449c39e2aba72435620f03390d",
    "haosenwang1018_2026": "ecc30ad3e2c727d36e527fc9a55573b9d80171b2",
    "hugo_polloli_2026": "498605ecaf4baa6f99d1867fee4cbe9d2388ac98",
}


def canonical_triples_sha256(triples: list[list[int]]) -> str:
    payload = json.dumps(triples, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {token!r}")


def _reject_json_float(token: str) -> Any:
    raise ValueError(f"Floating-point JSON token not allowed in exact integer input: {token!r}")


def _metadata_float_token(token: str) -> str:
    return f"<nonexact-float:{token}>"


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON object key: {k!r}")
        out[k] = v
    return out


def strict_int(val: Any, ctx: str = "integer") -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"Expected exact integer for {ctx}, got {type(val).__name__}: {val!r}")
    return val


def strict_json_loads(text: str, *, allow_float_metadata: bool = False) -> Any:
    return json.loads(
        text,
        parse_constant=_reject_json_constant,
        parse_float=_metadata_float_token if allow_float_metadata else _reject_json_float,
        object_pairs_hook=_reject_duplicate_keys,
    )


def extract_hashimoto_q2_codes(h_doc: dict[str, Any]) -> list[tuple[int, int, int]]:
    if not isinstance(h_doc, dict):
        raise ValueError("Hashimoto payload must be a JSON object")
    out: list[tuple[int, int, int]] = []
    parents = h_doc.get("parent_certificates")
    if not isinstance(parents, list):
        raise ValueError("Hashimoto parent_certificates must be a list")
    for x in parents:
        if not isinstance(x, dict):
            raise ValueError("Malformed Hashimoto parent_certificates entry")
        if strict_int(x.get("q"), "hashimoto.parent_certificates.q") == 2:
            out.append((
                strict_int(x.get("n"), "hashimoto.parent_certificates.n"),
                strict_int(x.get("k"), "hashimoto.parent_certificates.k"),
                strict_int(x.get("d"), "hashimoto.parent_certificates.d"),
            ))
    for key in ("single_operator_cells", "pure_only_closure_cells", "transitive_pure_cells"):
        rows = h_doc.get(key, [])
        if not isinstance(rows, list):
            raise ValueError(f"Hashimoto {key} must be a list")
        for x in rows:
            if not isinstance(x, dict):
                raise ValueError(f"Malformed Hashimoto {key} entry")
            if strict_int(x.get("q"), f"hashimoto.{key}.q") == 2:
                out.append((
                    strict_int(x.get("n"), f"hashimoto.{key}.n"),
                    strict_int(x.get("k"), f"hashimoto.{key}.k"),
                    strict_int(x.get("new_d"), f"hashimoto.{key}.new_d"),
                ))
    return out


def parse_bound_str(raw: str) -> tuple[int, int]:
    if "-" in raw:
        a, b = raw.split("-", 1)
        return int(a), int(b)
    v = int(raw)
    return v, v


def fetch_bytes(url: str, timeout: int = 60, retries: int = 4) -> bytes:
    last_err: Exception | None = None
    for attempt in range(retries):
        req = urllib.request.Request(url, headers={"User-Agent": "qc-lab-q2-phase10-prior-art/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as exc:
            last_err = exc
            if exc.code < 500 or attempt + 1 == retries:
                raise
            time.sleep(2 * (attempt + 1))
        except urllib.error.URLError as exc:
            last_err = exc
            if attempt + 1 == retries:
                raise
            time.sleep(2 * (attempt + 1))
    if last_err is not None:
        raise last_err
    raise RuntimeError(f"failed to fetch {url}")


def fetch_arxiv_tex_and_sha(aid_versioned: str) -> tuple[str, str]:
    data = fetch_bytes(f"https://arxiv.org/e-print/{aid_versioned}")
    sha = hashlib.sha256(data).hexdigest()
    texts: list[str] = []
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            for m in tf.getmembers():
                if m.isfile() and any(m.name.lower().endswith(ext) for ext in (".tex", ".txt", ".csv", ".md")):
                    f = tf.extractfile(m)
                    if f is not None:
                        texts.append(f.read().decode("utf-8", errors="replace"))
        if texts:
            return "\n".join(texts), sha
    except Exception:
        pass
    try:
        return gzip.decompress(data).decode("utf-8", errors="replace"), sha
    except Exception:
        pass
    return data.decode("utf-8", errors="replace"), sha


def extract_q2_triples_from_text(text: str, cells: dict[tuple[int, int], tuple[int, int]]) -> list[tuple[int, int, int]]:
    norm = re.sub(r"\\(?:left|right|bigl|bigr)\s*", "", text)
    norm = norm.replace(r"\!", "").replace(r"\quad", " ").replace(r"\,", " ")
    norm = norm.replace(r"{\ge}", ">=").replace(r"{\geq}", ">=")
    pat = re.compile(
        r"(?:\[\s*\[|\\llbracket)\s*(\d+)\s*,\s*(\d+)\s*,\s*(?:(?:\\geq?|>=|≥)\s*)?(\d+)\s*"
        r"(?:\]\s*\]|\\rrbracket)(?:\s*_\s*\{?\s*(\d+)\s*\}?)?"
    )
    found: set[tuple[int, int, int]] = set()
    for m in pat.finditer(norm):
        n, k, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
        q_sub = m.group(4)
        if q_sub is not None and q_sub != "2":
            continue
        if 1 <= n <= N_MAX and (n, k) in cells and d >= 1:
            found.add((n, k, d))
    return sorted(found)


def propagate_closure_exact(
    base_cells: dict[tuple[int, int], int],
    seeds: list[tuple[int, int, int]],
    *,
    n_max: int = N_MAX,
    include_classical_shorten: bool = False,
    include_direct_sum: bool = True,
) -> dict[tuple[int, int], int]:
    """Exact transitive quantum propagation closure over 1 <= n <= n_max, 0 <= k <= n.

    Uses a clean 2D matrix best[n][k] and Pareto-frontier direct-sum pruning so
    exact fixpoint convergence over n_max = 256 completes in < 1 second.
    """
    best: list[list[int]] = [[0] * (n + 1) for n in range(n_max + 1)]
    for (n, k), d in base_cells.items():
        if 1 <= n <= n_max and 0 <= k <= n and d > best[n][k]:
            best[n][k] = d
    for n, k, d in seeds:
        if 1 <= n <= n_max and 0 <= k <= n and d > best[n][k]:
            best[n][k] = d

    changed = True
    while changed:
        changed = False
        unary_changed = True
        while unary_changed:
            unary_changed = False
            for n in range(1, n_max + 1):
                row = best[n]
                for k in range(n + 1):
                    d = row[k]
                    if d <= 0:
                        continue
                    if n + 1 <= n_max:
                        if d > best[n + 1][k]:
                            best[n + 1][k] = d
                            unary_changed = True
                            changed = True
                        if k >= 1 and d > best[n + 1][k - 1]:
                            best[n + 1][k - 1] = d
                            unary_changed = True
                            changed = True
                    if k >= 1 and d > row[k - 1]:
                        row[k - 1] = d
                        unary_changed = True
                        changed = True
                    if d >= 2 and n >= 2:
                        dm1 = d - 1
                        if k + 1 <= n - 1 and dm1 > best[n - 1][k + 1]:
                            best[n - 1][k + 1] = dm1
                            unary_changed = True
                            changed = True
                        if k <= n - 1 and dm1 > best[n - 1][k]:
                            best[n - 1][k] = dm1
                            unary_changed = True
                            changed = True
                    if include_classical_shorten and n >= 2 and k >= 1:
                        if d > best[n - 1][k - 1]:
                            best[n - 1][k - 1] = d
                            unary_changed = True
                            changed = True

        if include_direct_sum:
            # Pareto frontier: for each (n, d >= 3), store max k achieving >= d
            # Because Subcode makes best[n][k] monotone non-increasing in k, max k for each d
            # dominates all smaller k at that (n, d).
            by_d: dict[int, list[tuple[int, int]]] = {}
            for n in range(1, n_max):
                row = best[n]
                max_k_for_d: dict[int, int] = {}
                for k in range(n + 1):
                    d = row[k]
                    if d >= 3:
                        max_k_for_d[d] = k
                # Also drop any (n, d) dominated by a strictly larger d' with same max_k
                prev_k = -1
                for d in sorted(max_k_for_d.keys(), reverse=True):
                    mk = max_k_for_d[d]
                    if mk > prev_k:
                        by_d.setdefault(d, []).append((n, mk))
                        prev_k = mk
            # Combine any (n1, k1, d1) with (n2, k2, d2) where d2 >= d1 -> min(d1, d2) = d1!
            # Even faster: maintain cumulative best_k_ge_d[n] as we sweep d descending!
            best_k_ge: list[int] = [-1] * (n_max + 1)
            for d in sorted(by_d.keys(), reverse=True):
                pts = by_d[d]
                for n1, k1 in pts:
                    if k1 > best_k_ge[n1]:
                        best_k_ge[n1] = k1
                # Active n2 with best_k_ge[n2] >= 0
                active_n2 = [(n2, best_k_ge[n2]) for n2 in range(1, n_max) if best_k_ge[n2] >= 0]
                for n1, k1 in pts:
                    lim = n_max - n1
                    for n2, k2 in active_n2:
                        if n2 > lim:
                            break
                        ns = n1 + n2
                        ks = k1 + k2
                        if d > best[ns][ks]:
                            best[ns][ks] = d
                            changed = True

    out: dict[tuple[int, int], int] = {}
    for n in range(1, n_max + 1):
        row = best[n]
        for k in range(n + 1):
            if row[k] > 0:
                out[(n, k)] = row[k]
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pin", type=Path, default=PIN_PATH)
    parser.add_argument("--out", type=Path, default=OUT_DEFAULT)
    parser.add_argument("--cutoff-date", default=PINNED_CUTOFF_DATE)
    parser.add_argument("--quantavane-sitemap", type=Path, default=QUANTAVANE_SITEMAP_DEFAULT)
    args = parser.parse_args(argv)

    if args.cutoff_date != PINNED_CUTOFF_DATE:
        raise SystemExit(f"ERROR: refusing mismatched --cutoff-date={args.cutoff_date!r}")

    qv_sm = args.quantavane_sitemap.read_bytes()
    qv_sha = hashlib.sha256(qv_sm).hexdigest()
    if qv_sha != QUANTAVANE_SITEMAP_SHA256:
        raise SystemExit(f"ERROR: Quantavane sitemap SHA-256 mismatch: {qv_sha}")

    pin = strict_json_loads(args.pin.read_text(encoding="utf-8"))
    cells: dict[tuple[int, int], tuple[int, int]] = {
        tuple(map(int, k.split(","))): parse_bound_str(v)
        for k, v in pin["cells"].items()
    }
    base_lo: dict[tuple[int, int], int] = {nk: lh[0] for nk, lh in cells.items()}

    sources: list[dict[str, Any]] = []
    all_beating_seeds: set[tuple[int, int, int]] = set()

    def add_source(
        source_id: str,
        stype: str,
        date: str,
        label: str,
        url: str,
        pinned_ref: str,
        triples: list[tuple[int, int, int]],
        extra: dict[str, Any] | None = None,
    ) -> None:
        in_range = sorted({(n, k, d) for (n, k, d) in triples if 1 <= n <= N_MAX and 0 <= k <= n and d >= 1})
        beating = sorted([(n, k, d) for (n, k, d) in in_range if (n, k) in cells and d > cells[(n, k)][0]])
        for t in beating:
            all_beating_seeds.add(t)
        triples_ll = [[n, k, d] for (n, k, d) in in_range]
        beating_ll = [[n, k, d] for (n, k, d) in beating]
        entry: dict[str, Any] = {
            "id": source_id,
            "type": stype,
            "date": date,
            "reference": label,
            "url": url,
            "pinned_ref": pinned_ref,
            "extracted_n_le_256_count": len(triples_ll),
            "beating_codetables_count": len(beating_ll),
            "triples": triples_ll,
            "triples_sha256": canonical_triples_sha256(triples_ll),
            "beating_triples": beating_ll,
            "beating_triples_sha256": canonical_triples_sha256(beating_ll),
        }
        if extra:
            entry.update(extra)
        sources.append(entry)

    # 1. Local Phases 4-6 (13 certified q=2 codes)
    phase46_codes: list[tuple[int, int, int]] = []
    p46_hasher = hashlib.sha256()
    for p in sorted((REPO_ROOT / "data" / "codetables").glob("qc-codetables-*_phase*.json")):
        raw_b = p.read_bytes()
        obj = strict_json_loads(raw_b.decode("utf-8"), allow_float_metadata=True)
        if str(obj.get("status", "")).startswith("certified_"):
            p46_hasher.update(p.name.encode("utf-8") + b"\0" + raw_b)
            tgt = obj["target"]
            phase46_codes.append((
                strict_int(tgt["n"], f"{p.name}:target.n"),
                strict_int(tgt["k"], f"{p.name}:target.k"),
                strict_int(tgt["d_at_least"], f"{p.name}:target.d_at_least"),
            ))
    add_source(
        "qc_lab_q2_phase4_6",
        "internal_prior_phase",
        "2026-12-03",
        "Local Phases 4-6 certified binary stabilizer codes (13 codes)",
        "docs/equivariant_clifford_qecc_note.md",
        f"local-artifacts sha256:{p46_hasher.hexdigest()}",
        phase46_codes,
        extra={"artifacts_sha256": p46_hasher.hexdigest()},
    )

    # 2. Local Phase 7 (7 certified q=2 codes, on-disk certificates.json + records.json SHA-256)
    p7_certs_path = REPO_ROOT / "data" / "codetables_q2_phase7" / "certificates.json"
    p7_certs_sha = hashlib.sha256(p7_certs_path.read_bytes()).hexdigest()
    p7_certs = strict_json_loads(p7_certs_path.read_text(encoding="utf-8"))
    p7_codes = [
        (strict_int(c["n"], "phase7.n"), strict_int(c["k"], "phase7.k"), strict_int(c["d"], "phase7.d"))
        for c in p7_certs["certificates"]
        if c.get("role") == "record"
    ]
    add_source(
        "qc_lab_q2_phase7",
        "internal_prior_phase",
        "2026-12-06",
        "Local Phase 7 certified binary equivariant stabilizer codes (7 codes)",
        "docs/codetables_q2_phase7_note.md",
        f"local-certificates sha256:{p7_certs_sha}",
        p7_codes,
        extra={"certificates_sha256": p7_certs_sha},
    )

    # 3. Local Phase 8 (7 certified q=2 codes up to n=119, on-disk certificates.json SHA-256)
    p8_certs_path = REPO_ROOT / "data" / "codetables_q2_phase8" / "certificates.json"
    p8_certs_sha = hashlib.sha256(p8_certs_path.read_bytes()).hexdigest()
    p8_certs = strict_json_loads(p8_certs_path.read_text(encoding="utf-8"))
    p8_codes = [
        (strict_int(c["n"], "phase8.n"), strict_int(c["k"], "phase8.k"), strict_int(c["d"], "phase8.d"))
        for c in p8_certs["certificates"]
        if c.get("role") == "record"
    ]
    add_source(
        "qc_lab_q2_phase8",
        "internal_prior_phase",
        "2026-12-07",
        "Local Phase 8 certified binary stabilizer codes (7 codes, n <= 119)",
        "docs/codetables_q2_phase8_note.md",
        f"local-certificates sha256:{p8_certs_sha}",
        p8_codes,
        extra={"certificates_sha256": p8_certs_sha},
    )

    # 3b. Local Phase 9 (5 certified q=2 codes n=135..218, on-disk certificates.json SHA-256)
    p9_certs_path = REPO_ROOT / "data" / "codetables_q2_phase9" / "certificates.json"
    p9_certs_sha = hashlib.sha256(p9_certs_path.read_bytes()).hexdigest()
    p9_certs = strict_json_loads(p9_certs_path.read_text(encoding="utf-8"))
    p9_codes = [
        (strict_int(c["n"], "phase9.n"), strict_int(c["k"], "phase9.k"), strict_int(c["d"], "phase9.d"))
        for c in p9_certs["certificates"]
        if c.get("role") == "record"
    ]
    add_source(
        "qc_lab_q2_phase9",
        "internal_prior_phase",
        "2026-12-08",
        "Local Phase 9 certified binary stabilizer codes (5 codes, n=135..218)",
        "docs/codetables_q2_phase9_note.md",
        f"local-certificates sha256:{p9_certs_sha}",
        p9_codes,
        extra={"certificates_sha256": p9_certs_sha},
    )

    # 4. Hashimoto ramuza0113-sketch/qecc-codetables-2026 (all parents + all claimed transitive q=2 triples for n <= 256)
    h_commit = PINNED_COMMITS["hashimoto_2026"]
    h_bytes = fetch_bytes(
        f"https://raw.githubusercontent.com/ramuza0113-sketch/qecc-codetables-2026/{h_commit}/CODETABLES_V1_2_IMPACT_REPORT.json"
    )
    h_sha = hashlib.sha256(h_bytes).hexdigest()
    h_doc = strict_json_loads(h_bytes.decode("utf-8"), allow_float_metadata=True)
    h_codes = extract_hashimoto_q2_codes(h_doc)
    add_source(
        "hashimoto_2026",
        "github_zenodo",
        "2026-11-28",
        "K. Hashimoto, ramuza0113-sketch/qecc-codetables-2026 (v1.2.1; parents + transitive q=2)",
        "https://github.com/ramuza0113-sketch/qecc-codetables-2026",
        f"git:{h_commit} sha256:{h_sha}",
        h_codes,
        extra={"commit": h_commit, "artifact_sha256": h_sha},
    )

    # 5. Brsanch/certbounds (refreshed to 2026-12-08 main)
    cb_commit = PINNED_COMMITS["brsanch_certbounds"]
    cb_zip = fetch_bytes(f"https://github.com/Brsanch/certbounds/archive/{cb_commit}.zip")
    cb_sha = hashlib.sha256(cb_zip).hexdigest()
    cb_codes: list[tuple[int, int, int]] = []
    cb_ub_tightens: list[list[int]] = []
    with zipfile.ZipFile(io.BytesIO(cb_zip)) as zf:
        for name in sorted(zf.namelist()):
            if "/cells/q=02/" in name and name.endswith(".yaml"):
                txt = zf.read(name).decode("utf-8", errors="replace")
                m_n = re.search(r"^\s*n:\s*(\d+)", txt, re.M)
                m_k = re.search(r"^\s*k:\s*(\d+)", txt, re.M)
                if not (m_n and m_k):
                    continue
                n, k = int(m_n.group(1)), int(m_k.group(1))
                m_lo = re.search(r"d_lower:\s*\n\s*value:\s*(\d+)", txt)
                m_hi = re.search(r"d_upper:\s*\n\s*value:\s*(\d+)", txt)
                if m_lo and n <= N_MAX:
                    cb_codes.append((n, k, int(m_lo.group(1))))
                if m_hi and (n, k) in cells and int(m_hi.group(1)) < cells[(n, k)][1]:
                    cb_ub_tightens.append([n, k, int(m_hi.group(1))])
    add_source(
        "brsanch_certbounds",
        "github_zenodo",
        "2026-12-08",
        "Brsanch/certbounds (main afdf3f6939bd, cells/q=02/*.yaml)",
        "https://github.com/Brsanch/certbounds",
        f"git:{cb_commit} sha256:{cb_sha}",
        cb_codes,
        extra={"commit": cb_commit, "artifact_sha256": cb_sha, "ub_tightens": cb_ub_tightens},
    )

    # 6. thomasabirached1/codetables-records-2026
    ta_commit = PINNED_COMMITS["thomasabirached1_2026"]
    ta_bytes = fetch_bytes(
        f"https://raw.githubusercontent.com/thomasabirached1/codetables-records-2026/{ta_commit}/codes_summary.csv"
    )
    ta_sha = hashlib.sha256(ta_bytes).hexdigest()
    ta_codes = [
        (int(row["n"]), int(row["k"]), int(row["d"]))
        for row in csv.DictReader(io.StringIO(ta_bytes.decode("utf-8")))
        if row.get("type", "").upper() == "QECC"
    ]
    add_source(
        "thomasabirached1_2026",
        "github",
        "2026-11-21",
        "thomasabirached1/codetables-records-2026 (codes_summary.csv)",
        "https://github.com/thomasabirached1/codetables-records-2026",
        f"git:{ta_commit} sha256:{ta_sha}",
        ta_codes,
        extra={"commit": ta_commit, "artifact_sha256": ta_sha},
    )

    # 7. haosenwang1018/qec-codetables-records
    hw_commit = PINNED_COMMITS["haosenwang1018_2026"]
    hw_bytes = fetch_bytes(
        f"https://raw.githubusercontent.com/haosenwang1018/qec-codetables-records/{hw_commit}/records/MANIFEST.json"
    )
    hw_sha = hashlib.sha256(hw_bytes).hexdigest()
    hw_codes = [
        (strict_int(x["n"], "haosenwang.n"), strict_int(x["k"], "haosenwang.k"), strict_int(x["d_ge"], "haosenwang.d_ge"))
        for x in strict_json_loads(hw_bytes.decode("utf-8"))
    ]
    add_source(
        "haosenwang1018_2026",
        "github_zenodo",
        "2026-12-06",
        "haosenwang1018/qec-codetables-records (Zenodo 24900317, 7 primary + 6 propagated)",
        "https://github.com/haosenwang1018/qec-codetables-records",
        f"git:{hw_commit} sha256:{hw_sha}",
        hw_codes,
        extra={"commit": hw_commit, "artifact_sha256": hw_sha},
    )

    # 8. Hugo-Polloli/codetables-records-2026
    hp_commit = PINNED_COMMITS["hugo_polloli_2026"]
    hp_bytes = fetch_bytes(
        f"https://raw.githubusercontent.com/Hugo-Polloli/codetables-records-2026/{hp_commit}/codes/qecc_61_33_7.json"
    )
    hp_sha = hashlib.sha256(hp_bytes).hexdigest()
    hp_obj = strict_json_loads(hp_bytes.decode("utf-8"), allow_float_metadata=True)
    add_source(
        "hugo_polloli_2026",
        "github",
        "2026-12-06",
        "Hugo-Polloli/codetables-records-2026 ([[61,33,7]]_2)",
        "https://github.com/Hugo-Polloli/codetables-records-2026",
        f"git:{hp_commit} sha256:{hp_sha}",
        [(strict_int(hp_obj["n"], "hugo_polloli.n"), strict_int(hp_obj["k"], "hugo_polloli.k"), strict_int(hp_obj["d"], "hugo_polloli.d"))],
        extra={"commit": hp_commit, "artifact_sha256": hp_sha},
    )

    # 9. unitaryfoundation/qldpc-challenge (refreshed 2026-12-08)
    uf_commit = PINNED_COMMITS["unitaryfoundation_qldpc_challenge"]
    uf_bytes = fetch_bytes(
        f"https://api.github.com/repos/unitaryfoundation/qldpc-challenge/git/trees/{uf_commit}?recursive=1"
    )
    uf_sha = hashlib.sha256(uf_bytes).hexdigest()
    uf_tree = strict_json_loads(uf_bytes.decode("utf-8"))
    uf_codes: list[tuple[int, int, int]] = []
    for item in uf_tree.get("tree", []):
        p = item.get("path", "")
        if p.startswith("codes/") and p.endswith(".json"):
            m = re.match(r"codes/(\d+)-(\d+)-(\d+)(?:-[^.]+)?\.json$", p)
            if m:
                uf_codes.append((int(m.group(1)), int(m.group(2)), int(m.group(3))))
    add_source(
        "unitaryfoundation_qldpc_challenge",
        "github",
        "2026-12-08",
        "unitaryfoundation/qldpc-challenge (codes/ catalog)",
        "https://github.com/unitaryfoundation/qldpc-challenge",
        f"git:{uf_commit} sha256:{uf_sha}",
        uf_codes,
        extra={"commit": uf_commit, "artifact_sha256": uf_sha},
    )

    # 10. Marin Girard (arXiv:2611.08744v2)
    gir_commit = PINNED_COMMITS["girard_2026"]
    gir_bytes = fetch_bytes(
        f"https://raw.githubusercontent.com/MarinAndreGirard/qubit-stabilizer-codes-2026/{gir_commit}/codes/codes.csv"
    )
    gir_sha = hashlib.sha256(gir_bytes).hexdigest()
    gir_codes = [
        (int(r["n"]), int(r["k"]), int(r["d"]))
        for r in csv.DictReader(io.StringIO(gir_bytes.decode("utf-8")))
    ]
    add_source(
        "girard_2026",
        "github_arxiv",
        "2026-11-10",
        "Marin Girard, arXiv:2611.08744v2 & MarinAndreGirard/qubit-stabilizer-codes-2026",
        "https://github.com/MarinAndreGirard/qubit-stabilizer-codes-2026",
        f"git:{gir_commit} sha256:{gir_sha}",
        gir_codes,
        extra={"commit": gir_commit, "artifact_sha256": gir_sha},
    )

    # 11. elder-plinius/V3R1T4S
    v3_commit = PINNED_COMMITS["v3r1t4s_2026"]
    v3_bytes = fetch_bytes(
        f"https://raw.githubusercontent.com/elder-plinius/V3R1T4S/{v3_commit}/known-knowns/"
        "codetables-binary-linear/2026-10-20-calgulbenkian-2de9ef52-n39/object/new_stabilizer_codes_d5.json"
    )
    v3_sha = hashlib.sha256(v3_bytes).hexdigest()
    v3_json = strict_json_loads(v3_bytes.decode("utf-8"), allow_float_metadata=True)
    v3_codes = [
        (
            strict_int(x["n"], "v3r1t4s.n"),
            strict_int(x["k"], "v3r1t4s.k"),
            strict_int(x["certified_pure_distance"], "v3r1t4s.certified_pure_distance"),
        )
        for x in v3_json["new_d5_codes"]
    ]
    add_source(
        "v3r1t4s_2026",
        "github",
        "2026-12-07",
        "elder-plinius/V3R1T4S (calgulbenkian d=5 qubit stabilizer codes)",
        "https://github.com/elder-plinius/V3R1T4S",
        f"git:{v3_commit} sha256:{v3_sha}",
        v3_codes,
        extra={"commit": v3_commit, "artifact_sha256": v3_sha},
    )

    # 12. Quantavane (full n <= 256 sitemap snapshot)
    qv_codes = [
        (int(m.group(1)), int(m.group(2)), int(m.group(3)))
        for m in re.finditer(r"achievements/quantum-codes/qubit-(\d+)-(\d+)-(\d+)/", qv_sm.decode("utf-8", errors="replace"))
    ]
    add_source(
        "quantavane_2026",
        "web_archive",
        "2026-12-08",
        "Quantavane quantum-codes achievements (all 27 qubit records up to n=254)",
        "https://quantavane.com/sitemap.xml",
        f"archive:data/codetables_q2_phase10/quantavane_sitemap_pin.xml sha256:{qv_sha}",
        qv_codes,
        extra={"artifact_sha256": qv_sha},
    )

    # 13-15. Zenodo zip archives (23303035, 23481970, 23295497)
    for zid, dt, label, regex in [
        ("23303035", "2026-10-11", "Zenodo 23303035 (Qubit stabilizer codes improving Grassl v1)", r"cert_(\d+)_(\d+)_(\d+)\.json$"),
        ("23481970", "2026-10-19", "Zenodo 23481970 (Qubit stabilizer codes improving Grassl v2)", r"cert_(\d+)_(\d+)_(\d+)\.json$"),
        ("23295497", "2026-10-11", "Zenodo 23295497 (Mohamed Farhan S., 15 optimal pure d=4 qubit codes)", r"codes/q(\d+)_(\d+)_(\d+)\.txt$"),
    ]:
        meta = strict_json_loads(fetch_bytes(f"https://zenodo.org/api/records/{zid}").decode("utf-8"), allow_float_metadata=True)
        z_codes: list[tuple[int, int, int]] = []
        z_sha = ""
        for f in meta.get("files", []):
            if f["key"].endswith(".zip"):
                z_bytes = fetch_bytes(f["links"]["self"], timeout=90)
                z_sha = hashlib.sha256(z_bytes).hexdigest()
                with zipfile.ZipFile(io.BytesIO(z_bytes)) as zf:
                    for name in zf.namelist():
                        m = re.search(regex, name)
                        if m:
                            z_codes.append((int(m.group(1)), int(m.group(2)), int(m.group(3))))
        add_source(
            f"zenodo_{zid}",
            "zenodo",
            dt,
            label,
            f"https://zenodo.org/records/{zid}",
            f"zenodo:{zid} sha256:{z_sha}",
            z_codes,
            extra={"artifact_sha256": z_sha},
        )

    # 16-27. Newly swept 2026 Zenodo QECC records (Nov-Dec 2026 Lean/explicit binary stabilizer records)
    zenodo_tex_specs = [
        ("24768942", "2026-12-03", "Zenodo 24768942 (d=9 QECC triad [[189,137,9]]_2, [[210,158,9]]_2, [[231,177,9]]_2)"),
        ("24767806", "2026-12-03", "Zenodo 24767806 (Machine-certified [[252,198,9]]_2)"),
        ("24767422", "2026-12-03", "Zenodo 24767422 (Machine-certified [[245,197,8]]_2)"),
        ("24734160", "2026-12-01", "Zenodo 24734160 (Lean-certified [[101,68,7]]_2, [[104,71,7]]_2, [[244,218,5]]_2)"),
        ("24777147", "2026-12-03", "Zenodo 24777147 (Explicit binary [[252,222,6]]_2 stabilizer code)"),
        ("24807448", "2026-12-04", "Zenodo 24807448 (Pure [[44,4,11]]_2 via 4-circulant unitary transvections)"),
        ("24807352", "2026-12-04", "Zenodo 24807352 (Pure [[66,4,15]]_2 via 6-circulant DFT_3 x I_11)"),
        ("24805913", "2026-12-04", "Zenodo 24805913 (Pure [[68,4,16]]_2 and induced d=15/16 records)"),
        ("24805542", "2026-12-04", "Zenodo 24805542 (Pure [[74,2,18]]_2 and induced d=17/18 records)"),
        ("24804525", "2026-12-04", "Zenodo 24804525 (Pure [[62,10,13]]_2 and subcodes)"),
        ("24485591", "2026-11-24", "Zenodo 24485591 (Certification of [[93,5,20]]_2 qubit stabilizer code)"),
        ("21701542", "2026-07-30", "Zenodo 21701542 ([[58,21,9]]_2 binary quantum stabilizer code)"),
    ]
    for zid, dt, label in zenodo_tex_specs:
        meta_raw = fetch_bytes(f"https://zenodo.org/api/records/{zid}")
        meta = strict_json_loads(meta_raw.decode("utf-8"), allow_float_metadata=True)
        tex_files = [f for f in meta.get("files", []) if f["key"].endswith(".tex")]
        if tex_files:
            raw = fetch_bytes(tex_files[0]["links"]["self"])
            sha = hashlib.sha256(raw).hexdigest()
            z_codes = extract_q2_triples_from_text(raw.decode("utf-8", errors="replace"), cells)
        else:
            sha = hashlib.sha256(meta_raw).hexdigest()
            txt = meta["metadata"]["title"] + "\n" + meta["metadata"].get("description", "")
            z_codes = extract_q2_triples_from_text(txt, cells)
        add_source(
            f"zenodo_{zid}",
            "zenodo",
            dt,
            label,
            f"https://zenodo.org/records/{zid}",
            f"zenodo:{zid} sha256:{sha}",
            z_codes,
            extra={"artifact_sha256": sha},
        )

    # 28-40. arXiv 2024-2026 papers (Phase 8 corpus + inequality-aware n <= 256 + Dec 2026 refresh)
    arxiv_specs = [
        ("arxiv_2612_11065v1", "2026-12-07", "2612.11065v1", "Steane-Like Enlargements Without Self-Orthogonality Via The Symplectic Product (arXiv:2612.11065v1)"),
        ("arxiv_2611_30654v1", "2026-11-26", "2611.30654v1", "Quantum Cyclic XYZ Stabilizer Codes (arXiv:2611.30654v1)"),
        ("arxiv_2611_07962v1", "2026-11-10", "2611.07962v1", "TCSExam (arXiv:2611.07962v1)"),
        ("arxiv_2610_36700v1", "2026-10-28", "2610.36700v1", "Ancestor Lifting of Quasi-Cyclic Additive Codes (arXiv:2610.36700v1)"),
        ("arxiv_2610_24025v1", "2026-10-20", "2610.24025v1", "Prescribed-automorphism search, two quantum codes (arXiv:2610.24025v1)"),
        ("arxiv_2610_02392v1", "2026-10-03", "2610.02392v1", "Oct 2026 quantum stabilizer code constructions (arXiv:2610.02392v1)"),
        ("arxiv_2607_12242v3", "2026-07-20", "2607.12242v3", "Hermitian Hulls of Cyclic Codes (arXiv:2607.12242v3)"),
        ("arxiv_2507_17319v2", "2025-07-23", "2507.17319v2", "Self-Orthogonal Quasi-Cyclic Quantum Codes (arXiv:2507.17319v2)"),
        ("arxiv_2412_09695v4", "2024-12-13", "2412.09695v4", "Codes from Algebras of Direct Products of Groups (arXiv:2412.09695v4)"),
        ("arxiv_2410_17754v3", "2024-10-23", "2410.17754v3", "Puncturing Quantum Stabilizer Codes (arXiv:2410.17754v3)"),
        ("arxiv_2409_13017v1", "2024-09-19", "2409.13017v1", "Evolutionary Algorithms QEC (arXiv:2409.13017v1)"),
        ("arxiv_2405_15057v2", "2024-05-24", "2405.15057v2", "Ezerman et al. Quasi-Twisted Quantum Codes (arXiv:2405.15057v2)"),
    ]
    for sid, dt, aid_ver, label in arxiv_specs:
        tex, tex_sha = fetch_arxiv_tex_and_sha(aid_ver)
        triples = extract_q2_triples_from_text(tex, cells)
        add_source(
            sid,
            "arxiv",
            dt,
            label,
            f"https://arxiv.org/abs/{aid_ver}",
            f"arXiv:{aid_ver} sha256:{tex_sha}",
            triples,
            extra={"arxiv_id": aid_ver, "eprint_sha256": tex_sha},
        )

    # 41. Published journal literature manually transcribed (Bartoli et al. 2012; Dastbasteh-Lisonek 2025)
    lit_codes = [
        (36, 26, 4), (37, 26, 4), (38, 28, 4), (39, 28, 4),
        (38, 27, 4), (44, 33, 4), (46, 35, 4), (48, 37, 4), (50, 39, 4), (56, 45, 4), (64, 53, 4),
    ]
    add_source(
        "bartoli_dastbasteh_2012_2025",
        "manually_transcribed_journal",
        "2025-01-15",
        "Bartoli et al. (2012) quantum caps & Dastbasteh-Lisonek (Des. Codes Cryptogr. 93, 2025)",
        "https://doi.org/10.1007/s10623-024-01552-1",
        "doi:10.1007/s10623-024-01552-1",
        lit_codes,
    )

    checked_zero_hit_sources = [
        {
            "date": "2026-11-30",
            "reference": "mizopl/clss-quantum-ame-mds (commit 5bf14dbcee07)",
            "description": "Verified VERIFICATION_REPORT.json contains 0 binary (q=2) stabilizer records beating codetables.de.",
        },
        {
            "date": "2026-12-08",
            "reference": "arXiv:2606.14253v1, 2608.21852v1, 2609.22503v1, 2612.07093v1",
            "description": "Full LaTeX source sweep (inequality-aware extraction, n <= 256) verified 0 binary (q=2) stabilizer triples beating live codetables.de.",
        },
        {
            "date": "2026-12-08",
            "reference": "arXiv Oct-Dec 2026 quant-ph/cs.IT API & Zenodo 2026-05..2026-12 sweep",
            "description": "All discovered beating binary stabilizer records (including arXiv:2612.11065v1 and 12 Zenodo 2026 deposits) are pinned in sources above; paywalled journal articles without open mirrors were not exhaustively inspected.",
        },
    ]

    nonex_map: dict[tuple[int, int], tuple[int, str]] = {
        (16, 5): (4, "zenodo:23874369 (Brandon Li, 2026-11-02): nonexistence of [[16,5,5]]_2"),
        (17, 3): (5, "zenodo:23874369 (Brandon Li, 2026-11-02): nonexistence of [[17,3,6]]_2"),
    }
    for cn, ck, cub in cb_ub_tightens:
        if (cn, ck) not in nonex_map or cub < nonex_map[(cn, ck)][0]:
            nonex_map[(cn, ck)] = (cub, f"Brsanch/certbounds git:{cb_commit}: certified d_upper={cub}")
    nonexistence_ubs = [
        {"n": cn, "k": ck, "d_upper_proven": cub, "source": src}
        for (cn, ck), (cub, src) in sorted(nonex_map.items())
    ]

    seed_list = sorted(all_beating_seeds)
    t0_ns = time.monotonic_ns()
    std_map = propagate_closure_exact(
        base_lo, seed_list, n_max=N_MAX, include_classical_shorten=False, include_direct_sum=True
    )
    cons_seeds_map = propagate_closure_exact(
        {}, seed_list, n_max=N_MAX, include_classical_shorten=True, include_direct_sum=True
    )
    ultra_map = propagate_closure_exact(
        base_lo, seed_list, n_max=N_MAX, include_classical_shorten=True, include_direct_sum=True
    )
    dt_prop_ms = (time.monotonic_ns() - t0_ns) // 1_000_000

    excl_std = {
        f"{n},{k}": d for (n, k), d in sorted(std_map.items()) if (n, k) in base_lo and d > base_lo[(n, k)]
    }
    excl_cons = {
        f"{n},{k}": d for (n, k), d in sorted(cons_seeds_map.items()) if (n, k) in base_lo and d > base_lo[(n, k)]
    }
    excl_ultra = {
        f"{n},{k}": d for (n, k), d in sorted(ultra_map.items()) if (n, k) in base_lo and d > base_lo[(n, k)]
    }

    out_obj = {
        "schema_version": 1,
        "q": 2,
        "field": "GF(4) / GF(2)-additive",
        "n_max": N_MAX,
        "audit_date": args.cutoff_date,
        "cutoff_date": args.cutoff_date,
        "codetables_last_change": pin["table_last_change"],
        "codetables_table_html_sha256": pin["table_html_sha256"],
        "propagation_rules": {
            "standard": [
                "Extend: [[n, k, d]] -> [[n + 1, k, d]] (and [[n + 1, k - 1, d]] if k >= 1)",
                "Subcode: [[n, k, d]] -> [[n, k - 1, d]] (k >= 1)",
                "Pure Puncture: [[n, k, d]] -> [[n - 1, k + 1, d - 1]] (d >= 2, k + 1 <= n - 1)",
                "Puncture: [[n, k, d]] -> [[n - 1, k, d - 1]] (d >= 2, k <= n - 1)",
                "Direct Sum: [[n1, k1, d1]] + [[n2, k2, d2]] -> [[n1 + n2, k1 + k2, min(d1, d2)]]",
            ],
            "ultra_conservative_additional": [
                "Classical-style shortening: [[n, k, d]] -> [[n - 1, k - 1, d]] (n >= 2, k >= 1)"
            ],
        },
        "sources": sources,
        "checked_zero_hit_sources": checked_zero_hit_sources,
        "nonexistence_upper_bounds": nonexistence_ubs,
        "direct_beating_seed_count": len(seed_list),
        "direct_beating_seeds": [[n, k, d] for (n, k, d) in seed_list],
        "excluded_cells_standard_count": len(excl_std),
        "excluded_cells_standard": excl_std,
        "excluded_cells_conservative_count": len(excl_cons),
        "excluded_cells_conservative": excl_cons,
        "excluded_cells_ultra_conservative_count": len(excl_ultra),
        "excluded_cells_ultra_conservative": excl_ultra,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes((json.dumps(out_obj, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    print(
        f"Built {args.out} (1<=n<={N_MAX}, prop={dt_prop_ms}ms): {len(sources)} sources, "
        f"{len(seed_list)} direct beating seeds, "
        f"{len(excl_std)} standard-excluded cells, {len(excl_cons)} conservative-seeds-excluded cells, "
        f"{len(excl_ultra)} ultra-conservative-excluded cells."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
