#!/usr/bin/env python3
"""Build data/codetables_q2_phase8/prior_art_pin.json from all post-May-2024 q=2 open sources (1 <= n <= 128).

Pins every post-May-2024 binary (q=2) stabilizer code improvement and nonexistence bound
through 2026-12-07, including our own Phases 4-6 (13 codes) and Phase 7 (7 codes),
and computes both:
  1. standard_closure: full transitive quantum propagation closure (Extend, Subcode,
     Pure Puncture, Puncture, Direct Sum) over all pinned seeds (1 <= n <= 128).
  2. conservative_closure: adds (n-1, k-1, d) shortening envelope on all pinned seeds.

Every Phase 8 primary record must strictly beat BOTH live codetables.de AND both closures
(0 direct overlaps, 0 standard-envelope overlaps, and 0 conservative-envelope overlaps).
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import json
import re
import sys
import tarfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import certify_codetables_q2_phase8 as cert_mod  # noqa: E402
PIN_PATH = REPO_ROOT / "data" / "codetables_q2_phase8" / "codetables_q2_pin.json"
OUT_DEFAULT = REPO_ROOT / "data" / "codetables_q2_phase8" / "prior_art_pin.json"
QUANTAVANE_SITEMAP_DEFAULT = REPO_ROOT / "data" / "codetables_q2_phase8" / "quantavane_sitemap_pin.xml"
QUANTAVANE_SITEMAP_SHA256 = "7837cb2de00e42bff7ece36bf6b4f5669f17ef8f6481b5ec64ed8eec644897fb"
PINNED_CUTOFF_DATE = "2026-12-07"
N_MAX = 128


def fetch_bytes(url: str, timeout: int = 60, retries: int = 4) -> bytes:
    last_err: Exception | None = None
    for attempt in range(retries):
        req = urllib.request.Request(url, headers={"User-Agent": "qc-lab-q2-phase8-prior-art/1.0"})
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


def extract_q2_triples_from_tex(tex: str, cells: dict[tuple[int, int], tuple[int, int]]) -> list[list[int]]:
    norm = re.sub(r"\\(?:left|right|bigl|bigr)\s*", "", tex)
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
        if 1 <= n <= N_MAX and (n, k) in cells and d > cells[(n, k)][0]:
            found.add((n, k, d))
    return [[n, k, d] for (n, k, d) in sorted(found)]


def propagate_closure(
    seeds: list[tuple[int, int, int]],
    *,
    n_max: int = N_MAX,
    include_classical_shorten: bool = False,
    include_direct_sum: bool = True,
) -> dict[tuple[int, int], int]:
    """Compute transitive quantum propagation closure over seeds for 1 <= n <= n_max."""
    best: dict[tuple[int, int], int] = {}
    for n, k, d in seeds:
        if 1 <= n <= n_max and 0 <= k <= n and d >= 1:
            if d > best.get((n, k), 0):
                best[(n, k)] = d

    changed = True
    while changed:
        changed = False
        items = list(best.items())
        for (n, k), d in items:
            cands: list[tuple[int, int, int]] = []
            if n + 1 <= n_max:
                cands.append((n + 1, k, d))  # Extend
                if k >= 1:
                    cands.append((n + 1, k - 1, d))  # Extend + Subcode
            if k >= 1:
                cands.append((n, k - 1, d))  # Subcode
            if d >= 2 and n >= 2:
                if k + 1 <= n - 1:
                    cands.append((n - 1, k + 1, d - 1))  # Pure Puncture
                if k <= n - 1:
                    cands.append((n - 1, k, d - 1))  # Puncture
            if include_classical_shorten and n >= 2 and k >= 1:
                cands.append((n - 1, k - 1, d))  # Conservative shortening envelope
            for nc, kc, dc in cands:
                if dc > best.get((nc, kc), 0):
                    best[(nc, kc)] = dc
                    changed = True

        if include_direct_sum:
            cur = [((n, k), d) for (n, k), d in best.items() if d >= 3 and n <= n_max - 1]
            # Only combine pairs whose total length fits in n_max; prune by sorted n
            cur.sort(key=lambda x: x[0][0])
            ncur = len(cur)
            for i in range(ncur):
                (n1, k1), d1 = cur[i]
                if n1 + n1 > n_max:
                    break
                for j in range(i, ncur):
                    (n2, k2), d2 = cur[j]
                    ns = n1 + n2
                    if ns > n_max:
                        break
                    ks = k1 + k2
                    ds = d1 if d1 < d2 else d2
                    if ds > best.get((ns, ks), 0):
                        best[(ns, ks)] = ds
                        changed = True
    return best


PINNED_COMMITS = {
    "hashimoto_2026": "bb3d3e13307e06f13d4043881acb558fd026ddb8",
    "brsanch_certbounds": "3d8fe61aece17e294ca009298fd79a0423073905",
    "thomasabirached1_2026": "1ce8bcf821bea710cc4d2b62d998cb2954c81cbc",
    "unitaryfoundation_qldpc_challenge": "a74c78b6c10817602ed99161b4dfa65594c790d7",
    "girard_2026": "1dfc1a45364bfafeb5226227761ee0c335dce39e",
    "v3r1t4s_2026": "83b19be4f2d536449c39e2aba72435620f03390d",
    "haosenwang1018_2026": "ecc30ad3e2c727d36e527fc9a55573b9d80171b2",
    "hugo_polloli_2026": "498605ecaf4baa6f99d1867fee4cbe9d2388ac98",
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=OUT_DEFAULT)
    parser.add_argument("--cutoff-date", default=PINNED_CUTOFF_DATE)
    parser.add_argument("--quantavane-sitemap", type=Path, default=QUANTAVANE_SITEMAP_DEFAULT)
    parser.add_argument(
        "--fetch-quantavane-live",
        action="store_true",
        help="Fetch live quantavane.com/sitemap.xml instead of reading the archived snapshot (still verified against pinned SHA-256).",
    )
    args = parser.parse_args(argv)

    if args.cutoff_date != PINNED_CUTOFF_DATE:
        raise SystemExit(
            f"ERROR: pinned source manifest is bound to cutoff_date={PINNED_CUTOFF_DATE!r}; "
            f"refusing mismatched --cutoff-date={args.cutoff_date!r}"
        )

    if args.fetch_quantavane_live:
        qv_sm = fetch_bytes("https://quantavane.com/sitemap.xml")
    else:
        sm_root = REPO_ROOT if args.quantavane_sitemap.resolve().is_relative_to(REPO_ROOT) else None
        qv_sm = cert_mod.read_lf_bytes_strict(args.quantavane_sitemap, root=sm_root)
    qv_sha = hashlib.sha256(qv_sm).hexdigest()
    if qv_sha != QUANTAVANE_SITEMAP_SHA256:
        raise SystemExit(
            f"ERROR: Quantavane sitemap SHA-256 mismatch: got {qv_sha}, expected {QUANTAVANE_SITEMAP_SHA256}"
        )

    pin = cert_mod.strict_json_load(PIN_PATH, root=REPO_ROOT)
    cells: dict[tuple[int, int], tuple[int, int]] = {
        (int(v["n"]), int(v["k"])): (int(v["d_lower"]), int(v["d_upper"]))
        for v in pin["cells"].values()
    }

    sources: list[dict[str, Any]] = []
    all_seeds: set[tuple[int, int, int]] = set()

    def add_source(
        source_id: str,
        label: str,
        url: str,
        pinned_ref: str,
        triples: list[tuple[int, int, int]],
        extraction_mode: str,
        notes: str = "",
    ) -> None:
        in_range = sorted({(n, k, d) for (n, k, d) in triples if 1 <= n <= N_MAX and 0 <= k <= n and d >= 1})
        beating = sorted([(n, k, d) for (n, k, d) in in_range if (n, k) in cells and d > cells[(n, k)][0]])
        for t in beating:
            all_seeds.add(t)
        sources.append(
            {
                "id": source_id,
                "label": label,
                "url": url,
                "pinned_ref": pinned_ref,
                "extraction_mode": extraction_mode,
                "total_q2_n_le_128": len(in_range),
                "strictly_beating_codetables_count": len(beating),
                "strictly_beating_codes": [[n, k, d] for (n, k, d) in beating],
                "notes": notes,
            }
        )

    # 1. Local Phase 4-6 codes (13 certified q=2 codes)
    phase46_codes: list[tuple[int, int, int]] = []
    phase46_hasher = hashlib.sha256()
    for p in sorted((REPO_ROOT / "data" / "codetables").glob("qc-codetables-*_phase*.json")):
        raw_b = p.read_bytes()
        obj = json.loads(raw_b.decode("utf-8"))
        status = str(obj.get("status", ""))
        if status.startswith("certified_"):
            phase46_hasher.update(p.name.encode("utf-8") + b"\0" + raw_b)
            tgt = obj["target"]
            phase46_codes.append((int(tgt["n"]), int(tgt["k"]), int(tgt["d_at_least"])))
    add_source(
        "qc_lab_phase4_6",
        "Local Phases 4-6 certified binary cyclic stabilizer codes (13 codes)",
        "docs/equivariant_clifford_qecc_note.md",
        f"local-artifacts sha256:{phase46_hasher.hexdigest()}",
        phase46_codes,
        extraction_mode="machine_extracted_local",
        notes="All 13 certified binary stabilizer codes from Phases 4-6 in data/codetables/.",
    )

    # 2. Local Phase 7 codes (7 certified q=2 codes)
    p7_rec_path = REPO_ROOT / "data" / "codetables_q2_phase7" / "records.json"
    p7_raw = cert_mod.read_lf_bytes_strict(p7_rec_path, root=REPO_ROOT)
    p7_obj = cert_mod.strict_json_load(p7_rec_path, root=REPO_ROOT)
    p7_codes = [
        (int(c["n"]), int(c["k"]), int(c["d"]))
        for c in p7_obj["codes"]
        if c.get("role") == "record"
    ]
    add_source(
        "qc_lab_phase7",
        "Local Phase 7 certified binary equivariant stabilizer codes (7 codes)",
        "docs/codetables_q2_phase7_note.md",
        f"local-artifacts sha256:{hashlib.sha256(p7_raw).hexdigest()}",
        p7_codes,
        extraction_mode="machine_extracted_local",
        notes="All 7 mutually independent binary stabilizer records from Phase 7.",
    )

    # 3. Hashimoto ramuza0113-sketch/qecc-codetables-2026
    h_commit = PINNED_COMMITS["hashimoto_2026"]
    h_impact_bytes = fetch_bytes(
        f"https://raw.githubusercontent.com/ramuza0113-sketch/qecc-codetables-2026/{h_commit}/CODETABLES_V1_2_IMPACT_REPORT.json"
    )
    h_impact = json.loads(h_impact_bytes.decode("utf-8"))
    h_codes = [
        (int(x["n"]), int(x["k"]), int(x["d"]))
        for x in h_impact["parent_certificates"]
        if x.get("q") == 2
    ] + [
        (int(x["n"]), int(x["k"]), int(x["new_d"]))
        for x in h_impact.get("transitive_pure_cells", [])
        if x.get("q") == 2
    ]
    add_source(
        "hashimoto_2026",
        "K. Hashimoto, ramuza0113-sketch/qecc-codetables-2026 (v1.2.1; Zenodo 24617669 / 24624905)",
        "https://github.com/ramuza0113-sketch/qecc-codetables-2026",
        f"git:{h_commit} sha256:{hashlib.sha256(h_impact_bytes).hexdigest()}",
        h_codes,
        extraction_mode="machine_extracted_git",
    )

    # 4. Brsanch/certbounds (updated 2026-12-07 pinned commit)
    cb_commit = PINNED_COMMITS["brsanch_certbounds"]
    cb_zip = fetch_bytes(f"https://github.com/Brsanch/certbounds/archive/{cb_commit}.zip")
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
        "Brsanch/certbounds (pinned commit + Zenodo 24810208)",
        "https://github.com/Brsanch/certbounds",
        f"git:{cb_commit} sha256:{hashlib.sha256(cb_zip).hexdigest()}",
        cb_codes,
        extraction_mode="machine_extracted_git",
        notes=f"Parsed all cells/q=02/*.yaml at pinned commit; ub_tightens={cb_ub_tightens}.",
    )

    # 5. thomasabirached1/codetables-records-2026
    ta_commit = PINNED_COMMITS["thomasabirached1_2026"]
    ta_csv_bytes = fetch_bytes(
        f"https://raw.githubusercontent.com/thomasabirached1/codetables-records-2026/{ta_commit}/codes_summary.csv"
    )
    ta_codes: list[tuple[int, int, int]] = []
    for row in csv.DictReader(io.StringIO(ta_csv_bytes.decode("utf-8"))):
        if row.get("type", "").upper() == "QECC":
            ta_codes.append((int(row["n"]), int(row["k"]), int(row["d"])))
    add_source(
        "thomasabirached1_2026",
        "thomasabirached1/codetables-records-2026 (codes_summary.csv)",
        "https://github.com/thomasabirached1/codetables-records-2026",
        f"git:{ta_commit} sha256:{hashlib.sha256(ta_csv_bytes).hexdigest()}",
        ta_codes,
        extraction_mode="machine_extracted_git",
    )

    # 6. haosenwang1018/qec-codetables-records (Dec 6, 2026)
    hw_commit = PINNED_COMMITS["haosenwang1018_2026"]
    hw_bytes = fetch_bytes(
        f"https://raw.githubusercontent.com/haosenwang1018/qec-codetables-records/{hw_commit}/records/MANIFEST.json"
    )
    hw_manifest = json.loads(hw_bytes.decode("utf-8"))
    hw_codes = [(int(x["n"]), int(x["k"]), int(x["d_ge"])) for x in hw_manifest]
    add_source(
        "haosenwang1018_2026",
        "haosenwang1018/qec-codetables-records (2026-12-06, 7 primary + 6 propagated binary codes)",
        "https://github.com/haosenwang1018/qec-codetables-records",
        f"git:{hw_commit} sha256:{hashlib.sha256(hw_bytes).hexdigest()}",
        hw_codes,
        extraction_mode="machine_extracted_git",
    )

    # 7. Hugo-Polloli/codetables-records-2026 (Dec 6, 2026)
    hp_commit = PINNED_COMMITS["hugo_polloli_2026"]
    hp_bytes = fetch_bytes(
        f"https://raw.githubusercontent.com/Hugo-Polloli/codetables-records-2026/{hp_commit}/codes/qecc_61_33_7.json"
    )
    hp_obj = json.loads(hp_bytes.decode("utf-8"))
    hp_codes = [(int(hp_obj["n"]), int(hp_obj["k"]), int(hp_obj["d"]))]
    add_source(
        "hugo_polloli_2026",
        "Hugo-Polloli/codetables-records-2026 (2026-12-06, [[61,33,7]]_2)",
        "https://github.com/Hugo-Polloli/codetables-records-2026",
        f"git:{hp_commit} sha256:{hashlib.sha256(hp_bytes).hexdigest()}",
        hp_codes,
        extraction_mode="machine_extracted_git",
    )

    # 8-9. Zenodo 23303035 & 23481970
    for zid, label in [
        ("23303035", "Zenodo 23303035 (Qubit stabilizer codes improving Grassl v1, 2026-10-11)"),
        ("23481970", "Zenodo 23481970 (Qubit stabilizer codes improving Grassl v2, 2026-10-19)"),
    ]:
        meta = json.loads(fetch_bytes(f"https://zenodo.org/api/records/{zid}").decode("utf-8"))
        z_codes: list[tuple[int, int, int]] = []
        z_sha = ""
        for f in meta.get("files", []):
            if f["key"].endswith(".zip"):
                z_bytes = fetch_bytes(f["links"]["self"], timeout=90)
                z_sha = hashlib.sha256(z_bytes).hexdigest()
                with zipfile.ZipFile(io.BytesIO(z_bytes)) as zf:
                    for name in zf.namelist():
                        m = re.search(r"cert_(\d+)_(\d+)_(\d+)\.json$", name)
                        if m:
                            z_codes.append((int(m.group(1)), int(m.group(2)), int(m.group(3))))
        add_source(
            f"zenodo_{zid}",
            label,
            f"https://zenodo.org/records/{zid}",
            f"zenodo:{zid} sha256:{z_sha}",
            z_codes,
            extraction_mode="machine_extracted_zenodo",
        )

    # 10. Zenodo 23295497
    f_meta = json.loads(fetch_bytes("https://zenodo.org/api/records/23295497").decode("utf-8"))
    f_codes: list[tuple[int, int, int]] = []
    f_sha = ""
    for f in f_meta.get("files", []):
        if f["key"].endswith(".zip"):
            z_bytes = fetch_bytes(f["links"]["self"], timeout=60)
            f_sha = hashlib.sha256(z_bytes).hexdigest()
            with zipfile.ZipFile(io.BytesIO(z_bytes)) as zf:
                for name in zf.namelist():
                    m = re.search(r"codes/q(\d+)_(\d+)_(\d+)\.txt$", name)
                    if m:
                        f_codes.append((int(m.group(1)), int(m.group(2)), int(m.group(3))))
    add_source(
        "zenodo_23295497",
        "Zenodo 23295497 (Mohamed Farhan S., 15 optimal pure d=4 qubit codes, 2026-10-11)",
        "https://zenodo.org/records/23295497",
        f"zenodo:23295497 sha256:{f_sha}",
        f_codes,
        extraction_mode="machine_extracted_zenodo",
    )

    # 11. unitaryfoundation/qldpc-challenge (updated 2026-12-07 pinned commit)
    uf_commit = PINNED_COMMITS["unitaryfoundation_qldpc_challenge"]
    uf_tree_bytes = fetch_bytes(
        f"https://api.github.com/repos/unitaryfoundation/qldpc-challenge/git/trees/{uf_commit}?recursive=1"
    )
    uf_tree = json.loads(uf_tree_bytes.decode("utf-8"))
    uf_codes: list[tuple[int, int, int]] = []
    for item in uf_tree.get("tree", []):
        p = item.get("path", "")
        if p.startswith("codes/") and p.endswith(".json"):
            m = re.match(r"codes/(\d+)-(\d+)-(\d+)(?:-[^.]+)?\.json$", p)
            if m:
                uf_codes.append((int(m.group(1)), int(m.group(2)), int(m.group(3))))
    add_source(
        "unitaryfoundation_qldpc_challenge",
        "unitaryfoundation/qldpc-challenge (codes/ catalog)",
        "https://github.com/unitaryfoundation/qldpc-challenge",
        f"git:{uf_commit} sha256:{hashlib.sha256(uf_tree_bytes).hexdigest()}",
        uf_codes,
        extraction_mode="machine_extracted_git",
    )

    # 12. Marin Girard (arXiv:2611.08744v2 + MarinAndreGirard/qubit-stabilizer-codes-2026)
    gir_commit = PINNED_COMMITS["girard_2026"]
    gir_csv_bytes = fetch_bytes(
        f"https://raw.githubusercontent.com/MarinAndreGirard/qubit-stabilizer-codes-2026/{gir_commit}/codes/codes.csv"
    )
    gir_codes = [
        (int(r["n"]), int(r["k"]), int(r["d"]))
        for r in csv.DictReader(io.StringIO(gir_csv_bytes.decode("utf-8")))
    ]
    add_source(
        "girard_2026",
        "Marin Girard, arXiv:2611.08744v2 & MarinAndreGirard/qubit-stabilizer-codes-2026 (192 codes)",
        "https://github.com/MarinAndreGirard/qubit-stabilizer-codes-2026",
        f"git:{gir_commit} sha256:{hashlib.sha256(gir_csv_bytes).hexdigest()}",
        gir_codes,
        extraction_mode="machine_extracted_git",
    )

    # 13. elder-plinius/V3R1T4S (all 10 calgulbenkian d=5 qubit stabilizer codes n=39..91)
    v3_commit = PINNED_COMMITS["v3r1t4s_2026"]
    v3_bytes = fetch_bytes(
        f"https://raw.githubusercontent.com/elder-plinius/V3R1T4S/{v3_commit}/known-knowns/"
        "codetables-binary-linear/2026-10-20-calgulbenkian-2de9ef52-n39/object/new_stabilizer_codes_d5.json"
    )
    v3_json = json.loads(v3_bytes.decode("utf-8"))
    v3_codes = [(int(x["n"]), int(x["k"]), int(x["certified_pure_distance"])) for x in v3_json["new_d5_codes"]]
    add_source(
        "v3r1t4s_2026",
        "elder-plinius/V3R1T4S (calgulbenkian d=5 qubit stabilizer codes, n=39..91)",
        "https://github.com/elder-plinius/V3R1T4S",
        f"git:{v3_commit} sha256:{hashlib.sha256(v3_bytes).hexdigest()}",
        v3_codes,
        extraction_mode="machine_extracted_git",
    )

    # 14. Quantavane (archived verified snapshot of quantavane.com/sitemap.xml)
    qv_codes: list[tuple[int, int, int]] = []
    for m in re.finditer(r"achievements/quantum-codes/qubit-(\d+)-(\d+)-(\d+)/", qv_sm.decode("utf-8", errors="replace")):
        qv_codes.append((int(m.group(1)), int(m.group(2)), int(m.group(3))))
    add_source(
        "quantavane_2026",
        "Quantavane quantum-codes achievements (archived sitemap.xml)",
        "https://quantavane.com/sitemap.xml",
        f"archive:data/codetables_q2_phase8/quantavane_sitemap_pin.xml sha256:{qv_sha}",
        qv_codes,
        extraction_mode="machine_extracted_web_archive",
        notes="Archived Quantavane sitemap snapshot stored in data/codetables_q2_phase8/quantavane_sitemap_pin.xml and verified against pinned SHA-256.",
    )

    # 15-24. arXiv 2024-2026 papers (versioned immutable e-print locators + full SHA-256)
    arxiv_specs = [
        ("arxiv_2611_30654", "2611.30654v1", "Quantum Cyclic XYZ Stabilizer Codes (arXiv:2611.30654v1)"),
        ("arxiv_2611_07962", "2611.07962v1", "TCSExam (arXiv:2611.07962v1)"),
        ("arxiv_2610_36700", "2610.36700v1", "Ancestor Lifting of Quasi-Cyclic Additive Codes (arXiv:2610.36700v1)"),
        ("arxiv_2610_24025", "2610.24025v1", "Prescribed-automorphism search, two quantum codes (arXiv:2610.24025v1)"),
        ("arxiv_2607_12242", "2607.12242v3", "Hermitian Hulls of Cyclic Codes (arXiv:2607.12242v3)"),
        ("arxiv_2409_13017", "2409.13017v1", "Evolutionary Algorithms QEC (arXiv:2409.13017v1)"),
        ("arxiv_2405_15057", "2405.15057v2", "Ezerman et al. Quasi-Twisted Quantum Codes (arXiv:2405.15057v2)"),
        ("arxiv_2507_17319", "2507.17319v2", "Self-Orthogonal Quasi-Cyclic Quantum Codes (arXiv:2507.17319v2)"),
        ("arxiv_2412_09695", "2412.09695v4", "Codes from Algebras of Direct Products of Groups (arXiv:2412.09695v4)"),
        ("arxiv_2410_17754", "2410.17754v3", "Puncturing Quantum Stabilizer Codes (arXiv:2410.17754v3)"),
    ]
    for sid, aid_ver, label in arxiv_specs:
        tex, tex_sha = fetch_arxiv_tex_and_sha(aid_ver)
        triples = [(int(x[0]), int(x[1]), int(x[2])) for x in extract_q2_triples_from_tex(tex, cells)]
        add_source(
            sid,
            label,
            f"https://arxiv.org/abs/{aid_ver}",
            f"arXiv:{aid_ver} sha256:{tex_sha}",
            triples,
            extraction_mode="machine_extracted_arxiv_tex",
        )

    # 25. Published journal literature manually transcribed (Bartoli et al. 2012; Dastbasteh-Lisonek 2025)
    lit_codes = [
        (36, 26, 4), (37, 26, 4), (38, 28, 4), (39, 28, 4),
        (38, 27, 4), (44, 33, 4), (46, 35, 4), (48, 37, 4), (50, 39, 4), (56, 45, 4), (64, 53, 4),
    ]
    add_source(
        "bartoli_dastbasteh_2012_2025",
        "Bartoli et al. (2012) quantum caps & Dastbasteh-Lisonek (Des. Codes Cryptogr. 93, 2025) additive twisted codes",
        "https://doi.org/10.1007/s10623-024-01552-1",
        "doi:10.1007/s10623-024-01552-1",
        lit_codes,
        extraction_mode="manually_transcribed_journal",
        notes="Manually transcribed d=4 improvements from Bartoli et al. (2012) and Dastbasteh-Lisonek (Des. Codes Cryptogr., DOI 10.1007/s10623-024-01552-1); publisher full text is paywalled and not machine-parsed here.",
    )

    # Nonexistence upper bounds (Brandon Li Zenodo 23874369 + any certbounds UB tightens)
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

    seed_list = sorted(all_seeds)
    std_closure = propagate_closure(seed_list, n_max=N_MAX, include_classical_shorten=False, include_direct_sum=True)
    cons_closure = propagate_closure(seed_list, n_max=N_MAX, include_classical_shorten=True, include_direct_sum=True)

    std_improved = {
        f"{n},{k}": d for (n, k), d in sorted(std_closure.items()) if (n, k) in cells and d > cells[(n, k)][0]
    }
    cons_improved = {
        f"{n},{k}": d for (n, k), d in sorted(cons_closure.items()) if (n, k) in cells and d > cells[(n, k)][0]
    }

    out_obj = {
        "schema_version": 1,
        "q": 2,
        "n_max": N_MAX,
        "cutoff_date": args.cutoff_date,
        "codetables_pin_sha256": pin["table_html_sha256"],
        "propagation_model_scope": (
            "Screening envelope over 1 <= n <= 128 applied to all pinned seeds: standard pass iterates "
            "Extend (n+1,k,d), Subcode (n,k-1,d), Puncture (n-1,k,d-1), conservative Pure-Puncture "
            "(n-1,k+1,d-1) applied to every seed without requiring purity metadata, and Direct Sum "
            "(n1+n2,k1+k2,min(d1,d2)) for d >= 3 with intermediate lengths capped at n <= 128; "
            "conservative pass additionally applies same-distance shortening (n-1,k-1,d) as an over-exclusion envelope."
        ),
        "uninspected_paywalled_disclosure": (
            "This exclusion catalog audits the pinned codetables.de snapshot (q=4, 1<=n<=128, table_last_change 23.05.2024), "
            "20 local Phases 4-7 codes, 8 pinned GitHub repositories, 3 Zenodo archives, Quantavane's sitemap, "
            "10 versioned open arXiv 2024-2026 LaTeX sources, and manually transcribed journal entries "
            "(Bartoli et al. 2012 / Dastbasteh-Lisonek 2025, DOI 10.1007/s10623-024-01552-1). "
            "Closed-access paywalled journal articles without open arXiv/GitHub/Zenodo mirrors were not exhaustively inspected; "
            "novelty claims are strictly scoped to this audited corpus."
        ),
        "sources": sources,
        "nonexistence_upper_bounds": nonexistence_ubs,
        "direct_seed_count": len(seed_list),
        "direct_seeds": [[n, k, d] for (n, k, d) in seed_list],
        "standard_propagation_improved_count": len(std_improved),
        "standard_propagation_improved_cells": std_improved,
        "conservative_propagation_improved_count": len(cons_improved),
        "conservative_propagation_improved_cells": cons_improved,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes((json.dumps(out_obj, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    print(
        f"Built prior_art_pin.json (1<=n<={N_MAX}): {len(sources)} sources, {len(seed_list)} direct beating seeds, "
        f"{len(std_improved)} standard-propagated improved cells, {len(cons_improved)} conservative-propagated improved cells, "
        f"{len(nonexistence_ubs)} nonexistence UBs."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
