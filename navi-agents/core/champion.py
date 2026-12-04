"""The champion fix — "🏆 One fix, N CVEs" (build 533).

A plugin is an advisory, not a fix. One kernel update clears every kernel advisory on a host;
one Chrome update clears every Chrome plugin. So the champion is the biggest group of plugins
that ONE patch clears, not the single plugin with the longest CVE list.

  group   plugins sharing a platform + product, read from the plugin name
          ("Ubuntu … : Linux kernel vulnerabilities (USN-8961-1)" -> ubuntu | linux kernel,
           "Google Chrome < 149.0 Multiple Vulnerabilities" -> chrome-less platform | google chrome,
           "KB5034441: Windows 10 Version 22H2 Security Update (…)" -> windows | windows 10 version 22h2)
  rank    CVE line-items cleared: per asset, the DISTINCT CVEs across the group's plugins on that
          asset, summed over assets — the same unit as "The reduction" funnel's top stage
  exact   per-group upper bound = sum(CVEs x findings) per plugin; groups are evaluated exactly in
          bound order (one covered pass over hx_v_plugin for that group's plugins, collapsed to
          plugin COMBINATIONS per asset in SQL) and the search stops once no bound can beat the
          best exact total. Nothing per-asset reaches Python.
  risk    the group's real highest severity and VPR — never a hard-coded "not the riskiest".

Returns the legacy keys (plugin_id, name, cve_count, assets) so every reader keeps working, plus
fix, platform, line_items, advisories, plugins[], severity, vpr, host.
"""
import json as _json
import re

from core import db, hx_summary

_CVE = re.compile(r"CVE-\d{4}-\d+", re.I)
_SEVN = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SEV_NAME = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "info"}
_MAX_EXACT = 40          # groups evaluated exactly, at most (the bound order makes ~3 the norm)

# advisory ids / noise inside a platform prefix ("Debian dla-4866", "RHEL 8 : … (RHSA-…)")
_ADV = re.compile(r"\b(dla|dsa|dla-lts|usn|rhsa|cesa|elsa|alas\d*|alsa|rlsa|suse-su|opensuse-su|fedora|glsa|"
                  r"mfsa|kb)[-:]?[\w.:-]*\d[\w.:-]*", re.I)
_TAIL = re.compile(r"\b(multiple\s+)?(security\s+)?(vulnerabilit(y|ies)|updates?|advisory|fixes|"
                   r"patch(es)?|issues?|bugs?)\b.*$", re.I)


def _norm(name):
    """(platform_key, product_key, product, platform) for one plugin name."""
    s = (name or "").strip()
    platform, rest = "", s
    m = re.match(r"^\s*(KB\d+)\s*:\s*(.+)$", s, re.I)
    if m:                                                   # Windows cumulative KBs
        platform, rest = "Windows", m.group(2)
    elif " : " in s:
        platform, rest = s.split(" : ", 1)
        platform = _ADV.sub("", platform)
        platform = re.split(r"[\s/]", platform.strip())[0] if platform.strip() else ""
    p = re.sub(r"\(.*?\)|\[.*?\]", " ", rest)               # (USN-…) (RHSA-…) (October 2026 CPU)
    p = re.sub(r"^\s*(security\s+)?updates?\s+for\s+", "", p, flags=re.I)   # "Security Updates for Microsoft Office …"
    base = re.sub(r"\s+", " ", p).strip()
    p = re.sub(r"\s-\s.*$", " ", p)                         # "firefox-esr - security update"
    p = re.sub(r"\s*(<|<=|>|>=|=)\s*\S.*$", " ", p)         # "Google Chrome < 149.0…"
    p = _ADV.sub(" ", p)
    p = _TAIL.sub(" ", p)                                   # "… vulnerabilities / security update"
    p = re.sub(r"(?<![a-z])\d+(?:\.(?:\d+|x|\*))+\w*", " ", p, flags=re.I)   # stray versions: 2.4.x, 1.x, java-1.8.0-openjdk
    p = re.sub(r"-\s*-+", "-", p)
    p = re.sub(r"[\s:;,]+", " ", p).strip(" -:")
    if not p:
        p = base or rest.strip() or s
    return platform.lower(), p.lower(), p, platform


def _sevn(v):
    """0-4, or None when navi.db doesn't say."""
    if v is None or str(v).strip() == "":
        return None
    try:
        return max(0, min(4, int(float(v))))
    except (TypeError, ValueError):
        return _SEVN.get(str(v).strip().lower())


def _f(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def _cols(table, path):
    try:
        return {r["name"] for r in db.query("SELECT name FROM pragma_table_info(?)", (table,), path=path)}
    except Exception:
        return set()


def _plugins(path, counts, scope_frag, scope_args):
    """[{pid, name, cves:set, findings, sevn, vpr}] for every present plugin that lists CVEs."""
    out = []
    # metadata (name, CVE list, severity, VPR) always comes from the plugins table, so the
    # ⚡ Optimize fast path and the plain path pick the same champion; hx_plugin only saves the
    # per-plugin finding counts (no GROUP BY over the hx_v_plugin index)
    if counts is None and not scope_frag and hx_summary.usable(path):
        counts = {r["plugin_id"]: int(r["findings"] or 0) for r in db.query(
            "SELECT plugin_id, findings FROM hx_plugin WHERE findings > 0", path=path, budget="job")}
    if counts is None:
        counts = {r["plugin_id"]: int(r["n"] or 0) for r in db.query(
            "SELECT v.plugin_id, COUNT(*) n FROM vulns v" + db.indexed_by("hx_v_plugin", path) +
            " WHERE v.plugin_id IS NOT NULL" + (scope_frag or "") + " GROUP BY v.plugin_id",
            tuple(scope_args or ()), path=path, budget="job")}
    counts = {k: v for k, v in counts.items() if k is not None and v}
    if not counts:
        return out
    pc = _cols("plugins", path)
    vpr = "vpr_score" if "vpr_score" in pc else "NULL"
    sev = "severity" if "severity" in pc else "NULL"
    rows = db.query("WITH present AS (SELECT value AS plugin_id FROM json_each(?)) "
                    "SELECT p.plugin_id, p.name, p.cves, %s sev, %s vpr FROM plugins p "
                    "JOIN present ON present.plugin_id = p.plugin_id "
                    "WHERE p.cves IS NOT NULL AND p.cves NOT IN ('','[]','None')" % (sev, vpr),
                    (_json.dumps(list(counts)),), path=path, budget="job")
    for r in rows:
        cv = set(c.upper() for c in _CVE.findall(r.get("cves") or ""))
        if cv:
            out.append({"pid": r["plugin_id"], "name": r.get("name") or "", "cves": cv,
                        "findings": counts.get(r["plugin_id"], 0), "sevn": _sevn(r.get("sev")), "vpr": _f(r.get("vpr"))})
    return out


def _exact(path, members, scope_frag, scope_args):
    """(line_items, assets) for one group: per-asset DISTINCT CVEs over the group's plugins.
    One covered pass over hx_v_plugin(plugin_id, asset_uuid); assets collapse to their plugin
    combination in SQL, so only a handful of (combo, n) rows come back."""
    by = {m["pid"]: m["cves"] for m in members}
    rows = db.query(
        "WITH g AS (SELECT value AS plugin_id FROM json_each(?)), "
        "pa AS (SELECT DISTINCT v.asset_uuid, v.plugin_id FROM vulns v" + db.indexed_by("hx_v_plugin", path) +
        " JOIN g ON g.plugin_id = v.plugin_id WHERE 1=1" + (scope_frag or "") + " ORDER BY v.asset_uuid, v.plugin_id), "
        "ac AS (SELECT asset_uuid, group_concat(plugin_id, char(31)) combo FROM pa GROUP BY asset_uuid) "
        "SELECT combo, COUNT(*) n FROM ac GROUP BY combo",
        (_json.dumps(list(by)),) + tuple(scope_args or ()), path=path, budget="job")
    combos, line_items, assets = {}, 0, 0
    for r in rows:
        key = tuple(sorted(str(r.get("combo") or "").split("\x1f")))
        combos[key] = combos.get(key, 0) + int(r.get("n") or 0)
    for key, n in combos.items():
        u = set()
        for pid in key:
            u |= by.get(pid, set())
        line_items += n * len(u)
        assets += n
    return line_items, assets


def _host(path, pid, scope_frag, scope_args):
    try:
        r = db.query("SELECT v.asset_hostname h, v.asset_ip ip FROM vulns v" + db.indexed_by("hx_v_plugin", path) +
                     " WHERE v.plugin_id = ?" + (scope_frag or "") + " LIMIT 1",
                     (pid,) + tuple(scope_args or ()), path=path)
        return ((r[0].get("h") or r[0].get("ip")) if r else None) or None
    except Exception:
        return None


def compute(path=None, counts=None, scope_frag="", scope_args=()):
    """The champion fix for navi.db, or for a tag's assets. scope_frag/args come from
    tagscope.sql(k, v, "v.asset_uuid") — every vulns read here is aliased v."""
    plugs = _plugins(path, counts, scope_frag, scope_args)
    if not plugs:
        return None
    # an informational plugin is not a fix, even when its record lists CVEs (scan-info,
    # inventory and "patch report" style plugins) — only explicit info is dropped
    plugs = [p for p in plugs if p["sevn"] != 0]
    groups = {}
    for p in plugs:
        pk, prk, prod, plat = _norm(p["name"])
        g = groups.setdefault((pk, prk), {"members": [], "bound": 0, "product": prod, "platform": plat})
        g["members"].append(p)
        g["bound"] += len(p["cves"]) * p["findings"]
    order = sorted(groups.values(), key=lambda g: -g["bound"])
    best, best_li = None, -1
    for g in order[:_MAX_EXACT]:
        if g["bound"] <= best_li:
            break                                   # nothing left can beat the best exact total
        li, n = _exact(path, g["members"], scope_frag, scope_args)
        if li > best_li:
            best, best_li = dict(g, line_items=li, assets=n), li
    if not best or best_li <= 0:
        return None
    ms = sorted(best["members"], key=lambda m: (-len(m["cves"]), str(m["pid"])))
    union = set()
    for m in ms:
        union |= m["cves"]
    top = ms[0]
    sevn = max((m["sevn"] for m in ms if m["sevn"] is not None), default=None)
    vpr = max(m["vpr"] for m in ms)
    return {
        # legacy keys — every existing reader keeps working
        "plugin_id": top["pid"], "cve_count": len(union), "assets": best["assets"],
        "name": best["product"] + (" (%s)" % best["platform"] if best["platform"] else ""),
        # build 533
        "fix": best["product"], "platform": best["platform"], "line_items": best["line_items"],
        "advisories": len(ms), "severity": SEV_NAME.get(sevn) if sevn is not None else None, "vpr": round(vpr, 1) if vpr else None,
        "host": _host(path, top["pid"], scope_frag, scope_args) if best["assets"] == 1 else None,
        "plugins": [{"plugin_id": m["pid"], "name": m["name"], "cves": len(m["cves"]),
                     "severity": SEV_NAME.get(m["sevn"]) if m["sevn"] is not None else None,
                     "vpr": m["vpr"] or None} for m in ms[:12]],
    }
