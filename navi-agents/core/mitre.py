"""MITRE ATT&CK tagging — follows the navi-enrich skill recipe.

Mapping = two Center for Threat-Informed Defense lists: the attack_to_cve CSV (CVEs through
2020, no longer maintained) and the Mappings Explorer KEV mapping (CISA KEV entries, 2007 to
2025). A CVE in both uses the KEV mapping, the newer analysis. Both together are baked into
agents/mitre/attack_to_cve.csv (tools/refresh_threat_data.py rebuilds it). An approved download
finds CTID's newest KEV release itself and is kept (core.threatdata) for every specialist.

Recipe (navi skill `tag-by-cve-external-csv`): download the mapping and tag the ASSETS whose findings cite
each mapped CVE with up to three `Mitre` values (Primary Impact, Secondary Impact,
Exploit Technique). The CVE is only the selector: navi's tag-by-CVE function
(`navi enrich tag --cve`) resolves the affected assets and the tag lands on them.
We do NOT bake navi's tagging in — writes go through core.navi_cli.tag(..., cve=...);
this module fetches the CSV and builds the plan (+ metrics and the ATT&CK view).

Default scope is the CVEs actually present in navi.db (bounded, MCP/CLI-friendly).
The full mapping is thousands of CVEs — per the skill that's a CLI bulk job.
"""
from core.errors import swallowed as _swallowed  # no silent excepts
import csv
import io
import json
import os
import re
import urllib.request

from core import db, downloads, tagscope, threatdata
from core import crown as _crown   # the one crown-jewel definition (Settings, default 8)

CSV_URL = ("https://raw.githubusercontent.com/center-for-threat-informed-defense/"
           "attack_to_cve/master/Att%26ckToCveMappings.csv")
# The KEV mapping is published per release (ATT&CK version / KEV date in the path). KEV_TREE_URL lists
# the repo, so a download takes the newest; these two name the release that is bundled.
KEV_TREE_URL = ("https://api.github.com/repos/center-for-threat-informed-defense/mappings-explorer/"
                "git/trees/main?recursive=1")
KEV_RAW = "https://raw.githubusercontent.com/center-for-threat-informed-defense/mappings-explorer/main/"
KEV_MAP_RELEASE = "07.28.2025"
KEV_MAP_ATTACK = "16.1"
KEV_MAP_URLS = tuple(
    KEV_RAW + f"mappings/kev/attack-{KEV_MAP_ATTACK}/kev-{KEV_MAP_RELEASE}/{dom}/"
    f"kev-{KEV_MAP_RELEASE}_attack-{KEV_MAP_ATTACK}-{dom}.json" for dom in ("enterprise", "mobile"))
MAPPING_URLS = (CSV_URL, KEV_TREE_URL) + KEV_MAP_URLS
TAG_VALUE_MAX = 50        # Tenable refuses a longer tag value
SOURCE_ID = "mitre"
downloads.register(SOURCE_ID, "MITRE ATT&CK→CVE mapping", list(MAPPING_URLS), agent="mitre",
                   purpose="Center for Threat-Informed Defense attack_to_cve CSV + KEV mapping — drives "
                           "MITRE ATT&CK tagging and the Insights ATT&CK tile.",
                   fallback="baked snapshot agents/mitre/attack_to_cve.csv")
# baked-in snapshot used as a fallback when the live download is unavailable
BUNDLED_CSV = os.path.normpath(os.path.join(os.path.dirname(__file__), "..",
                               "agents", "mitre", "attack_to_cve.csv"))
_CVE = re.compile(r"CVE-\d{4}-\d{3,}", re.I)
# technique ids inside a mapping field ("T1190; T1078", "T1036.", "T1190. T1005") — strict,
# so the CSV's typos still parse and garbage ("T11190") is dropped
_TID = re.compile(r"\bT\d{3,4}(?:\.\d{3})?(?!\d)")
# compact extract of MITRE ATT&CK (enterprise + ics + mobile): technique → name/tactics,
# enterprise tactic order, and revoked → replacement ids. Rebuilt from mitre/cti.
ATTACK_JSON = os.path.normpath(os.path.join(os.path.dirname(__file__), "..",
                               "agents", "mitre", "attack_techniques.json"))
_ATTACK = None
ROLES = ("Primary Impact", "Secondary Impact", "Exploit Technique", "Technique")


def attack():
    global _ATTACK
    if _ATTACK is None:
        try:
            with open(ATTACK_JSON, encoding="utf-8") as f:
                _ATTACK = json.load(f)
        except Exception:
            _ATTACK = {"tactics": [], "techniques": {}, "revoked": {}}
    return _ATTACK


def technique_ids(text: str) -> list:
    """ATT&CK ids in text. ICS-style 3-digit ids in the CSV ('T828') normalise to 'T0828'."""
    return [("T0" + t[1:]) if re.match(r"T\d{3}(?!\d)", t) else t for t in _TID.findall(text or "")]


def resolve_id(tid: str) -> str:
    """Follow ATT&CK revocations (T1066 → T1027.005) to the current id."""
    rv = attack().get("revoked", {})
    for _ in range(5):
        if tid not in rv:
            break
        tid = rv[tid]
    return tid


def technique_info(tid: str) -> dict:
    T = attack().get("techniques", {})
    cur = resolve_id(tid)
    t = T.get(cur) or T.get(cur.split(".")[0]) or {}
    parent = T.get(cur.split(".")[0]) or {}
    return {"id": cur, "name": t.get("n", ""), "parent": cur.split(".")[0],
            "parent_name": parent.get("n", ""), "tactics": t.get("t") or parent.get("t") or [],
            "domain": t.get("d", "enterprise"), "revoked_from": tid if cur != tid else None}


def parse_rows(text: str) -> list[dict]:
    """Parse ATT&CK->CVE CSV text into per-CVE rows."""
    rows = []
    rdr = csv.reader(io.StringIO(text))
    next(rdr, None)  # header
    for r in rdr:
        if not r:
            continue
        m = _CVE.search((r[0] or ""))
        if not m:
            continue
        rows.append({"cve": m.group(0).upper(),
                     "primary": (r[1] if len(r) > 1 else "").strip(),
                     "secondary": (r[2] if len(r) > 2 else "").strip(),
                     "technique": (r[3] if len(r) > 3 else "").strip(),
                     "uncategorized": (r[4] if len(r) > 4 else "").strip()})
    return rows


_KEV_FIELD = {"primary_impact": "primary", "secondary_impact": "secondary",
              "exploitation_technique": "technique", "uncategorized": "uncategorized"}


def parse_kev_mapping(text: str) -> list[dict]:
    """Mappings Explorer KEV JSON → the same per-CVE rows as parse_rows()."""
    out = {}
    for m in json.loads(text)["mapping_objects"]:
        cve = _CVE.fullmatch(str(m.get("capability_id") or "").strip())
        field = _KEV_FIELD.get(m.get("mapping_type"))
        tid = str(m.get("attack_object_id") or "").strip()
        if not (cve and field and _TID.fullmatch(tid)):
            continue
        ids = out.setdefault(cve.group(0).upper(), {}).setdefault(field, [])
        if tid not in ids:
            ids.append(tid)
    return [{"cve": c, **{f: "; ".join(v.get(f, ())) for f in _KEV_FIELD.values()}}
            for c, v in out.items()]


def merge_rows(base: list, *newer: list) -> list[dict]:
    """base + newer lists; a CVE in a newer list replaces its base rows (never a blend of the two)."""
    rows = list(base)
    for more in newer:
        have = {r["cve"] for r in more}
        rows = [r for r in rows if r["cve"] not in have] + list(more)
    return rows


def kev_rows(texts) -> list[dict]:
    """The KEV mapping's domain files as one list — a CVE in two domains keeps both sets of ids."""
    by = {}
    for t in texts:
        for r in parse_kev_mapping(t):
            cur = by.setdefault(r["cve"], {"cve": r["cve"], **dict.fromkeys(_KEV_FIELD.values(), "")})
            for f in _KEV_FIELD.values():
                ids = [x for x in (cur[f] + "; " + r[f]).split("; ") if x]
                cur[f] = "; ".join(dict.fromkeys(ids))
    return list(by.values())


def _download(url, timeout):
    req = urllib.request.Request(url, headers={"User-Agent": "navi-agents-mitre"})
    return urllib.request.urlopen(req, timeout=timeout).read().decode("utf-8", "replace")


def tag_values(label: str, val: str) -> list[str]:
    """'<label>: <ids>' as one tag value, or several when it would pass Tenable's length limit."""
    whole = f"{label}: {val}"
    if len(whole) <= TAG_VALUE_MAX:
        return [whole]
    out = []
    for part in [x.strip() for x in re.split(r"[;,]", val) if x.strip()]:
        if out and len(out[-1]) + 2 + len(part) <= TAG_VALUE_MAX:
            out[-1] += "; " + part
        else:
            out.append(f"{label}: {part}")
    return out


_KEV_PATH = re.compile(r"mappings/kev/attack-(\d+(?:\.\d+)*)/kev-(\d\d)\.(\d\d)\.(\d{4})/"
                       r"(enterprise|mobile|ics)/[\w.\-]+\.json")


def _iso_release(rel):
    m, d, y = rel.split(".")
    return f"{y}-{m}-{d}"


BUNDLED_INFO = {"release": _iso_release(KEV_MAP_RELEASE), "attack": KEV_MAP_ATTACK, "source": "bundled"}


def latest_kev_release(timeout=30):
    """(urls, {release, attack}) of CTID's newest KEV mapping; the bundled release's when the
    listing can't be read."""
    try:
        found = {}
        for t in json.loads(_download(KEV_TREE_URL, timeout)).get("tree") or []:
            m = _KEV_PATH.fullmatch(str(t.get("path") or ""))
            if m:
                key = (f"{m[4]}-{m[2]}-{m[3]}", tuple(int(x) for x in m[1].split(".")), m[1])
                found.setdefault(key, []).append((m[5], KEV_RAW + m[0]))
        if found:
            key = max(found)
            if key[0] >= BUNDLED_INFO["release"]:
                return [u for _, u in sorted(found[key])], {"release": key[0], "attack": key[2]}
    except Exception as _e:
        _swallowed(_e)
    return list(KEV_MAP_URLS), {k: BUNDLED_INFO[k] for k in ("release", "attack")}


_BMAP = {}


def best_mapping():
    """(rows, {release, attack, source}) — the newer of the saved and the bundled mapping, no network."""
    s = threatdata.load(threatdata.MAPPING)
    if s and s["version"] >= BUNDLED_INFO["release"]:
        return s["rows"], {"release": s["version"], "attack": s.get("attack") or "", "source": "saved"}
    try:
        st = os.stat(BUNDLED_CSV)
        sig = (st.st_mtime_ns, st.st_size)
        if _BMAP.get("sig") != sig:
            with open(BUNDLED_CSV, encoding="utf-8-sig") as f:
                _BMAP.update(rows=parse_rows(f.read()), sig=sig)
        return _BMAP["rows"], dict(BUNDLED_INFO)
    except Exception:
        return [], {"release": "", "attack": "", "source": "unavailable"}


def save_mapping(rows, info, via):
    """Keep a downloaded / uploaded mapping for every specialist. (saved, reason)."""
    cur, ci = best_mapping()
    return threatdata.save(threatdata.MAPPING, rows, info["release"], ci["release"], len(cur),
                           attack=info["attack"], via=via)


def mapping_from_upload(text):
    """(rows, info) from a Mappings Explorer KEV JSON file, laid over the mapping in use."""
    meta = json.loads(text).get("metadata") or {}
    m = re.fullmatch(r"(\d{1,2})/(\d{1,2})/(\d{4})", str(meta.get("mapping_framework_version") or ""))
    new = kev_rows([text])
    if meta.get("mapping_framework") != "kev" or not m or not new:
        raise ValueError("not a CTID Mappings Explorer KEV mapping (JSON)")
    return (merge_rows(best_mapping()[0], new),
            {"release": f"{m[3]}-{int(m[1]):02d}-{int(m[2]):02d}", "attack": str(meta.get("attack_version") or "")})


def fetch_mapping(url: str = CSV_URL, timeout: int = 30, csv_text: str = "",
                  allow_live: bool = True) -> tuple[list[dict], str]:
    """Return (rows, source). Priority: user upload → live download (then kept for every
    specialist) → the newer of the last download ("saved") and the baked snapshot ("bundled").
    A live download needs every list: with one missing, those are the fuller answer.
    allow_live=False (download not approved — see core.downloads) skips the network."""
    if csv_text and csv_text.strip():
        return parse_rows(csv_text), "upload"
    try:
        if not allow_live:
            raise RuntimeError("live download not approved")
        base = parse_rows(_download(url, timeout))
        urls, info = latest_kev_release(timeout)
        kev_map = kev_rows([_download(u, timeout) for u in urls])
        if not (base and kev_map):
            raise RuntimeError("a mapping list came back empty")
        rows = merge_rows(base, kev_map)
        if url == CSV_URL:
            save_mapping(rows, info, "live")
        return rows, "live"
    except Exception:
        rows, info = best_mapping()
        return rows, info["source"]


def _hx(db_path=None) -> bool:
    """hx_plugin / hx_asset (⚡ Optimize) exist and match this navi.db — read CVEs per plugin
    from hx_plugin and (plugin, asset) pairs from the covering hx_v_* indexes instead of
    scanning every 5.5 KB vulns row three times. CVEs are a plugin attribute in Tenable data;
    hx_plugin carries one representative finding's `cves` per plugin."""
    try:
        from core import hx_summary
        return hx_summary.usable(db_path)
    except Exception:
        return False


def _hx_plugin_cves(db_path=None) -> dict:
    """{plugin_id: {CVE, …}} for every plugin present in vulns that references a CVE."""
    out = {}
    for row in db.query("SELECT plugin_id, cves FROM hx_plugin WHERE TRIM(COALESCE(cves,''))<>''",
                        path=db_path):
        cs = {c.upper() for c in _CVE.findall(row.get("cves") or "")}
        if cs:
            out[str(row.get("plugin_id"))] = cs
    return out


def _hx_cve_assets(db_path=None, only=None, tag_key=None, tag_value=None) -> dict:
    """cve_assets() over hx_plugin + hx_v_plugin: only the plugins carrying a wanted CVE are
    read, one covering index range each (no table rows). A tag scope (build 489) keeps only the
    pairs whose asset carries the tag (tagscope.sql — no UUID list in Python)."""
    pc = _hx_plugin_cves(db_path)
    if only is not None:
        pc = {p: cs & only for p, cs in pc.items() if cs & only}
    out = {}
    if not pc:
        return out
    frag, fargs = tagscope.sql(tag_key, tag_value, "asset_uuid")
    for r in db.iter("SELECT DISTINCT plugin_id, asset_uuid FROM vulns" + db.indexed_by("hx_v_plugin", db_path)
                     + " WHERE plugin_id IN (SELECT value FROM json_each(?))" + frag,
                     (json.dumps(sorted(pc)),) + tuple(fargs), path=db_path, tuples=True):
        for c in pc.get(str(r[0]), ()):
            out.setdefault(c, set()).add(r[1])
    return out


def _hx_high_acr_rows(db_path=None, cset=(), tag_key=None, tag_value=None):
    """(asset_uuid, hostname, ip_address, acr, cves) for crown-jewel assets (core.crown) carrying a plugin whose
    CVEs are in the mapping — only those plugins' (plugin, asset) pairs, from the covering
    hx_v_plugin index, joined to `assets` by uuid; CVEs from hx_plugin."""
    want = {c.upper() for c in cset}
    pids = sorted(p for p, cs in _hx_plugin_cves(db_path).items() if cs & want)
    if not pids:
        return []
    frag, fargs = tagscope.sql(tag_key, tag_value, "a.uuid")
    return db.query("SELECT DISTINCT a.uuid AS asset_uuid, a.hostname, a.ip_address, a.acr, p.cves "
                    "FROM hx_plugin p CROSS JOIN vulns v" + db.indexed_by("hx_v_plugin", db_path)
                    + " ON v.plugin_id = p.plugin_id CROSS JOIN assets a ON a.uuid = v.asset_uuid "
                    "WHERE p.plugin_id IN (SELECT value FROM json_each(?)) AND " + _crown.sql("a.acr") + frag,
                    (json.dumps(pids),) + tuple(fargs), path=db_path)


def cve_assets(db_path=None, only=None, tag_key=None, tag_value=None) -> dict:
    """CVE → set(asset_uuid) from navi.db findings (vulns.cves); `only` limits the CVEs kept.
    tag_key/tag_value (build 489 tag scope): only the assets carrying that tag."""
    out = {}
    frag, fargs = tagscope.sql(tag_key, tag_value, "asset_uuid")
    if _hx(db_path):
        try:
            return _hx_cve_assets(db_path, None if only is None else set(only), tag_key, tag_value)
        except Exception as _e:
            _swallowed(_e)                                    # fall back to the row scan below
    try:
        for row in db.query("SELECT asset_uuid, cves FROM vulns WHERE TRIM(COALESCE(cves,''))<>''" + frag,
                            tuple(fargs), path=db_path):
            for c in _CVE.findall(row.get("cves") or ""):
                c = c.upper()
                if only is not None and c not in only:
                    continue
                out.setdefault(c, set()).add(row.get("asset_uuid"))
    except Exception as _e:
        _swallowed(_e)
    return out


def navi_cves(db_path=None) -> set:
    """All CVE IDs referenced by findings in navi.db (vulns.cves)."""
    out = set()
    if _hx(db_path):
        try:
            return set().union(*_hx_plugin_cves(db_path).values())
        except Exception as _e:
            _swallowed(_e)
    try:
        for row in db.query("SELECT cves FROM vulns WHERE TRIM(COALESCE(cves,''))<>''", path=db_path):
            for c in _CVE.findall(row.get("cves") or ""):
                out.add(c.upper())
    except Exception as _e:
        _swallowed(_e)
    return out


def build_plan(db_path=None, scope: str = "navidb", url: str = CSV_URL,
               csv_text: str = "", allow_live: bool = True,
               tag_key=None, tag_value=None) -> dict:
    """Build the per-CVE tag plan. Mapping source: user upload (csv_text) →
    live download (only when allow_live) → baked snapshot. scope='navidb' (default)
    keeps only CVEs present in navi.db; scope='all' is the full mapping.

    tag_key/tag_value (build 489): the plan over ONE tag's assets — "CVEs in navi.db" becomes
    the CVEs on that tag's assets, and every asset count, technique, role and the crown-jewel list
    covers only those assets. With no tag the plan is exactly the whole-estate plan."""
    scoped = bool(tag_key and tag_value)
    mapping, source = fetch_mapping(url, csv_text=csv_text, allow_live=allow_live)
    ca_scoped = cve_assets(db_path, None, tag_key, tag_value) if scoped else None
    nv = set(ca_scoped) if scoped else navi_cves(db_path)
    actions, matched = [], set()
    for r in mapping:
        if scope == "navidb" and r["cve"] not in nv:
            continue
        matched.add(r["cve"])
        labels = [("Primary Impact", r["primary"]),
                  ("Secondary Impact", r["secondary"]),
                  ("Exploit Technique", r["technique"])]
        # Phase-1 rows only populate the Uncategorized column — surface it as Technique
        if not (r["primary"] or r["secondary"] or r["technique"]) and r.get("uncategorized"):
            labels.append(("Technique", r["uncategorized"]))
        for label, val in labels:
            if val and val.lower() != "nan":
                for tv in tag_values(label, val):
                    actions.append({"cve": r["cve"], "category": "Mitre", "value": tv,
                                    "role": label, "techniques": technique_ids(tv.split(": ", 1)[1])})
    # crown jewels (core.crown — build 527) that carry ATT&CK-mapped CVEs (aligns w/ the insights tile)
    cset = {r["cve"] for r in mapping}
    high = {}
    vfrag, vargs = tagscope.sql(tag_key, tag_value, "v.asset_uuid")
    try:
        for r in (_hx_high_acr_rows(db_path, cset, tag_key, tag_value) if _hx(db_path) else
                  db.query("SELECT v.asset_uuid, a.hostname, a.ip_address, a.acr, v.cves "
                           "FROM vulns v LEFT JOIN assets a ON a.uuid=v.asset_uuid "
                           "WHERE " + _crown.sql("a.acr") + " AND TRIM(COALESCE(v.cves,''))<>''" + vfrag,
                           tuple(vargs), path=db_path)):
            ms = [c.upper() for c in _CVE.findall(r.get("cves") or "") if c.upper() in cset]
            if not ms:
                continue
            a = high.setdefault(r["asset_uuid"], {
                "asset_uuid": r["asset_uuid"],
                "host": (r.get("hostname") or "").strip() or r.get("ip_address", ""),
                "ip": r.get("ip_address"), "acr": r.get("acr"), "cves": set()})
            a["cves"].update(ms)
    except Exception as _e:
        _swallowed(_e)
    high_acr = [{**a, "cves": sorted(a["cves"])} for a in high.values()]
    high_acr.sort(key=lambda x: -(float(x["acr"]) if x["acr"] else 0))

    # ---- assets behind each CVE (the tag lands on these) + metrics + ATT&CK view ----
    ca = ({c: ca_scoped[c] for c in matched if c in ca_scoped} if scoped
          else cve_assets(db_path, only=matched))
    for a in actions:
        a["assets"] = len(ca.get(a["cve"], ()))
    assets_all = set().union(*ca.values()) if ca else set()

    roles = {}
    techs = {}
    for a in actions:
        rk = roles.setdefault(a["role"], {"role": a["role"], "tags": 0, "values": set(),
                                         "techniques": set(), "cves": set(), "assets": set()})
        rk["tags"] += 1; rk["values"].add(a["value"]); rk["cves"].add(a["cve"])
        rk["assets"].update(ca.get(a["cve"], ()))
        for raw in a["techniques"]:
            info = technique_info(raw)
            tid = info["id"]
            rk["techniques"].add(tid)
            t = techs.setdefault(tid, {**info, "roles": {}, "cves": set(), "assets": set(), "raw": set()})
            t["roles"][a["role"]] = t["roles"].get(a["role"], 0) + 1
            t["cves"].add(a["cve"]); t["assets"].update(ca.get(a["cve"], ())); t["raw"].add(raw)
    role_rows = []
    for r in ROLES:
        if r in roles:
            x = roles[r]
            role_rows.append({"role": r, "tags": x["tags"], "unique_values": len(x["values"]),
                              "unique_techniques": len(x["techniques"]), "cves": len(x["cves"]),
                              "assets": len(x["assets"])})
    tech_rows = sorted(({**{k: v for k, v in t.items() if k not in ("cves", "assets", "raw")},
                         "cves": len(t["cves"]), "assets": len(t["assets"]),
                         "raw_ids": sorted(t["raw"])} for t in techs.values()),
                       key=lambda t: (-t["assets"], -t["cves"], t["id"]))
    tactics_hit = {tc for t in tech_rows for tc in t["tactics"]}
    A = attack()
    metrics = {
        "cves_mapped": len(matched),
        "assets_affected": len(assets_all),
        "tag_pairs": len(actions),
        "unique_tag_values": len({a["value"] for a in actions}),
        "unique_techniques": len(tech_rows),
        "tactics_hit": len(tactics_hit), "tactics_total": len(A.get("tactics", [])),
        "roles": role_rows,
    }

    return {"csv_rows": len(mapping), "navi_cves": len(nv),
            "matched_cves": len(matched), "actions": actions, "scope": scope,
            "mapping_source": source, "url": CSV_URL, "urls": list(MAPPING_URLS), "high_acr": high_acr,
            "metrics": metrics, "techniques": tech_rows,
            "attack": {"tactics": A.get("tactics", []), "modified": A.get("modified")},
            **({"tag_scope": tagscope.describe(tag_key, tag_value, db_path)} if scoped else {})}
