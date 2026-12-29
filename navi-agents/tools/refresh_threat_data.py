#!/usr/bin/env python3
"""Refresh the threat data the Ensemble ships with, from the official sources:

  agents/cisakev/kev_catalog.json   CISA KEV catalog (cisa.gov, else CISA's GitHub mirror)
  agents/mitre/attack_to_cve.csv    CTID ATT&CK→CVE list + CTID Mappings Explorer KEV mapping

    python3 tools/refresh_threat_data.py            # download, rewrite both, print the coverage
    python3 tools/refresh_threat_data.py --check    # coverage of what is bundled now; no network

For maintainers cutting a build; users refresh from Settings → Threat data. When CTID has published
a newer KEV mapping it stops and says what to set KEV_MAP_RELEASE / KEV_MAP_ATTACK to. Nothing is written unless every download parses and the
catalog is no older than the bundled one. Stdlib only.
"""
import argparse
import csv
import io
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_TMP = tempfile.TemporaryDirectory(prefix="threat-")
os.environ["NAVI_THREAT_DIR"] = _TMP.name          # look at the bundled files, not this machine's saved copies
from core import kev, mitre  # noqa: E402

HEADER = ["CVE ID", "Primary Impact", "Secondary Impact", "Exploitation Technique", "Uncategorized", "Phase"]


def coverage():
    with open(kev.BUNDLED, encoding="utf-8") as f:
        cat = json.load(f)
    ids = {v["cveID"].upper() for v in cat["vulnerabilities"]}
    rows, _ = mitre.fetch_mapping(allow_live=False)
    mapped = {r["cve"] for r in rows}
    return (f"KEV catalog {cat.get('catalogVersion')}: {len(ids)} entries · mapping: {len(mapped)} CVEs · "
            f"{len(ids & mapped)} KEV entries mapped to ATT&CK ({100 * len(ids & mapped) / max(1, len(ids)):.0f}%)")


def _write(path, text):
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="print the bundled data's coverage; no network")
    a = ap.parse_args(argv)
    if a.check:
        print(coverage())
        return 0
    print("before:", coverage())
    cat, src = kev.fetch_catalog(force=True)
    if src not in ("live", "mirror") or not cat["vulnerabilities"]:
        sys.exit("KEV catalog download failed; nothing written")
    with open(kev.BUNDLED, encoding="utf-8") as f:
        old = json.load(f)
    if str(cat.get("dateReleased")) < str(old.get("dateReleased")):
        sys.exit("the downloaded KEV catalog is older than the bundled one; nothing written")
    urls, info = mitre.latest_kev_release(60)
    if info["release"] != mitre.BUNDLED_INFO["release"] or info["attack"] != mitre.KEV_MAP_ATTACK:
        y, m, d = info["release"].split("-")
        sys.exit(f'CTID has a newer mapping: set KEV_MAP_RELEASE = "{m}.{d}.{y}" and KEV_MAP_ATTACK = "{info["attack"]}" '
                 "in core/mitre.py, then run this again; nothing written")
    base = mitre.parse_rows(mitre._download(mitre.CSV_URL, 60))
    new = mitre.kev_rows([mitre._download(u, 60) for u in urls])
    if len(base) < 800 or len(new) < 400:
        sys.exit("a mapping list looks truncated; nothing written")
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(HEADER)
    fresh = {r["cve"] for r in new}
    for r in mitre.merge_rows(base, sorted(new, key=lambda r: r["cve"])):
        w.writerow([r["cve"], r["primary"], r["secondary"], r["technique"], r["uncategorized"],
                    "KEV " + mitre.KEV_MAP_RELEASE if r["cve"] in fresh else "attack_to_cve"])
    _write(mitre.BUNDLED_CSV, buf.getvalue())
    _write(kev.BUNDLED, json.dumps(cat, separators=(",", ":"), ensure_ascii=False))
    print("after: ", coverage(), "· catalog from", src)
    return 0


if __name__ == "__main__":
    sys.exit(main())
