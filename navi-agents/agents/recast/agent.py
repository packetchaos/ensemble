"""Recast & Accept — the risk-decision specialist.

Reads every Recast / Accept rule navi keeps in navi.db (`recast` table, filled by
`navi config update recast`), shows what each rule covers in navi.db's open findings, and turns
plain English into rule DRAFTS. A draft is never sent by itself: the operator reviews it and the
write goes through ``core.navi_cli.recast_create`` (write gate + confirm), which runs
``navi action recast create`` and logs the change.

Determinism split (same as the rest of the Ensemble): the model only picks SELECTORS — route and
path names, plugin-name fragments, CVEs and hosts the operator wrote, a tag — and navi.db resolves
them into the exact plugin ids and asset IPs that go into the rule's filter. Without a model, a
local parser handles the common phrasings (plugin ids, CVEs, IPs, routes, "to low", "until …").
"""
from core.errors import swallowed as _swallowed  # no silent excepts
import datetime
import json
import re

from core import db, recast as rc, tagname
from core.agents.base import Agent

PLUGIN_NAME_CAP = 500        # plugins one name fragment may select
TAG_ASSET_CAP = 2000         # assets a tag scope may put into one rule (IPs)


class RecastAgent(Agent):
    id = "recast"
    name = "Recast & Accept"
    icon = "🎚️"
    description = ("Reads Recast and Accept rules from navi.db, shows their coverage, and drafts "
                   "new rules from plain English (created through navi, gated).")

    def summary(self):
        if not self.result:
            return {}
        s = self.result.get("summary") or {}
        return {"rules": s.get("total"), "active": s.get("active"), "expiring_soon": s.get("expiring_soon")}

    def _run(self, db_path=None, **kwargs):
        return load(db_path)


def load(db_path=None) -> dict:
    """The page's list: every rule (newest first), the summary, and what the local matcher
    can and can't evaluate. Cheap — the recast table is one row per rule."""
    if not rc.has_table(db_path):
        return {"ok": True, "synced": False, "rules": [], "summary": rc.summary([]),
                "note": "navi.db has no recast table yet — ↻ Sync rules (navi config update recast)."}
    rs = rc.rules(db_path)
    m = rc.matcher(db_path)
    d = rc.decisions(db_path)
    au = rc.audit_rules(db_path).info()
    mi = m.info()
    # compliance rules navi.db can't apply are listed with the vulnerability ones (build 543)
    mi = dict(mi, unevaluable=(mi.get("unevaluable") or []) + au["unevaluable"],
              unevaluable_total=int(mi.get("unevaluable_total") or 0) + au["unevaluable_total"])
    return {"ok": True, "synced": True, "rules": rs[:2000], "total": len(rs),
            "summary": rc.summary(rs), "matcher": mi, "decisions": d.info(), "audit": au,
            "governance": governance(rs)}


def governance(rs) -> dict:
    """The questions an auditor asks of accepted risk."""
    act = [r for r in rs if r["status"] == "active"]
    acc = [r for r in act if r.get("action") in ("ACCEPT", "ACCEPT_RESULT")]
    return {"accept_no_expiry": sum(1 for r in acc if not r.get("expires_at")),
            "accept_no_comment": sum(1 for r in acc if not (r.get("comment") or "").strip()),
            "recast_down": sum(1 for r in act if r.get("action") == "RECAST"
                               and (r.get("severity") or "") in ("NONE", "LOW")),
            "recast_up": sum(1 for r in act if r.get("action") == "RECAST"
                             and (r.get("severity") or "") in ("HIGH", "CRITICAL")),
            "false_positive": sum(1 for r in act if r.get("false_positive")),
            "expiring_soon": sum(1 for r in act if r.get("expiring_soon"))}


def impacts(db_path=None, ids=None, limit=200) -> dict:
    """Per-rule coverage for the active rules (≤ limit): HOST rules → open findings in `vulns`;
    HOST_AUDIT rules (Accept result / Change result, build 543) → results in `compliance`."""
    every = rc.rules(db_path)
    rs = [r for r in every if r["status"] == "active" and (r.get("resource_type") or "HOST") == "HOST"]
    aud = [r for r in every if r["status"] == "active" and rc._is_audit(r)]
    if ids:
        want = {str(i) for i in ids}
        rs = [r for r in rs if r["rule_id"] in want]
        aud = [r for r in aud if r["rule_id"] in want]
    out = {r["rule_id"]: dict(rc.audit_impact(r, db_path), source="compliance") for r in aud[:limit]}
    if rc.recorded(db_path):
        # navi recorded each finding's recast state and rule: count exactly what Tenable applied
        ib = db.indexed_by("hx_v_mod", db_path)
        got = {}
        for r in db.query("SELECT recast_rule_uuid rid, COUNT(*) n, COUNT(DISTINCT asset_uuid) a, "
                          "COUNT(DISTINCT plugin_id) p FROM vulns" + ib + " WHERE " + rc.MOD_WHERE +
                          " AND " + rc.OPEN_WHERE + " GROUP BY recast_rule_uuid", path=db_path, budget="job"):
            if r.get("rid"):
                got[str(r["rid"])] = {"ok": True, "findings": int(r["n"] or 0), "assets": int(r["a"] or 0),
                                      "plugins": int(r["p"] or 0), "source": "findings"}
        for r in rs:
            out[r["rule_id"]] = got.get(r["rule_id"]) or {"ok": True, "findings": 0, "assets": 0, "plugins": 0,
                                                         "source": "findings"}
        return {"ok": True, "impact": out, "counted": len(out), "active_host": len(rs), "active_audit": len(aud),
                "limited": len(aud) > limit, "source": "findings"}
    for r in rs[:limit]:
        out[r["rule_id"]] = rc.impact(r, db_path)
    return {"ok": True, "impact": out, "counted": len(out), "active_host": len(rs), "active_audit": len(aud),
            "limited": len(rs) > limit or len(aud) > limit, "source": "rules"}


# --------------------------------------------------------------------------- drafts → specs

def _tag_assets(key, value, db_path):
    return [r["asset_uuid"] for r in db.query(
        "SELECT DISTINCT asset_uuid FROM tags WHERE " + tagname.sql_lit("tag_key", key) +
        " AND tag_value=? AND asset_uuid IS NOT NULL LIMIT ?", (value, TAG_ASSET_CAP + 1), path=db_path)]


def _plugins_like(frag, db_path):
    frag = (frag or "").strip()
    if len(frag) < 3:
        return []
    for table, col in (("plugins", "name"), ("hx_plugin", "name")):
        try:
            rows = db.query(f"SELECT plugin_id FROM {table} WHERE {col} LIKE ? LIMIT ?",
                            ("%" + frag + "%", PLUGIN_NAME_CAP + 1), path=db_path, budget="run")
            if rows:
                return [str(r["plugin_id"]) for r in rows if r.get("plugin_id")]
        except Exception as _e:
            _swallowed(_e)
    return []


_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def resolve(draft: dict, db_path=None) -> dict:
    """A draft (from the model, the local parser, the form or Exposure Routes) → a rule spec
    with an exact filter, plus notes about what each selector resolved to. All selectors
    are AND'ed: plugins (routes ∪ paths ∪ name fragments ∪ ids) and assets (hosts ∩ tag ∩ paths)."""
    d = dict(draft or {})
    t = dict(d.get("target") or {})
    notes, problems = [], []
    rtype = (d.get("resource_type") or "HOST").upper()
    pids = set()
    asset_ip_sets = []
    for name in t.get("routes") or []:
        ids = rc.route_plugins(name, db_path)
        notes.append(f"route “{name}” → {len(ids)} plugin(s)")
        if not ids:
            problems.append(f"route “{name}” isn't in navi.db (vuln_route)")
        pids.update(ids)
    for pth in t.get("paths") or []:
        ids, ips = rc.path_targets(pth, db_path)
        notes.append(f"path {pth} → {len(ids)} plugin(s) on {len(ips)} IP(s)")
        if not ids:
            problems.append(f"path {pth} isn't in navi.db (vuln_paths)")
        pids.update(ids)
        asset_ip_sets.append(set(ips))
    for frag in t.get("plugin_name_like") or []:
        ids = _plugins_like(frag, db_path)
        if len(ids) > PLUGIN_NAME_CAP:
            problems.append(f"“{frag}” matches more than {PLUGIN_NAME_CAP} plugins — be more specific")
            continue
        notes.append(f"plugin name ~ “{frag}” → {len(ids)} plugin(s)")
        if not ids:
            problems.append(f"no plugin name in navi.db contains “{frag}”")
        pids.update(ids)
    for p in t.get("plugin_ids") or []:
        if str(p).strip().isdigit():
            pids.add(str(p).strip())
    cves = [c for c in (t.get("cves") or []) if re.match(r"^CVE-\d{4}-\d{4,}$", str(c).strip(), re.I)]
    hosts = [str(h).strip() for h in (t.get("hosts") or []) if str(h).strip()]
    names = [h for h in hosts if not _IP_RE.match(h)]
    host_ips = [h for h in hosts if _IP_RE.match(h)]
    if host_ips:
        asset_ip_sets.append(set(host_ips))
    tg = t.get("tag") or None
    if isinstance(tg, dict) and tg.get("key") and tg.get("value"):
        aus = _tag_assets(tg["key"], tg["value"], db_path)
        if len(aus) > TAG_ASSET_CAP:
            problems.append(f"tag {tg['key']} : {tg['value']} covers more than {TAG_ASSET_CAP} assets — "
                            "a rule that wide should target plugins only")
        else:
            ips = rc.asset_ips(aus, db_path)
            notes.append(f"tag {tg['key']} : {tg['value']} → {len(aus)} asset(s), {len(ips)} IP(s)")
            if not ips:
                problems.append(f"no asset in navi.db carries {tg['key']} : {tg['value']} (or none has an IP)")
            asset_ip_sets.append(set(ips))
    ips = None
    if asset_ip_sets:
        ips = set.intersection(*asset_ip_sets)
        if not ips:
            problems.append("the asset selectors (hosts / tag / paths) have no IP in common")
    extra = []
    if rtype == "HOST_AUDIT":
        if t.get("audit_file"):
            extra.append({"property": "compliance.audit_file", "operator": "eq", "value": [str(t["audit_file"])]})
        if t.get("audit_name"):
            extra.append({"property": "compliance.audit_name", "operator": "eq", "value": [str(t["audit_name"])]})
    flt = rc.build_filter(plugins=pids, cves=cves, asset_names=names, ips=sorted(ips or ()), extra=extra)
    act = (d.get("action") or "").upper()
    spec = {"rule_name": (d.get("rule_name") or "").strip()[:200] or _auto_name(act, d, t),
            "description": (d.get("description") or "").strip()[:500] or "Created by navi Ensemble",
            "resource_type": rtype, "action": act,
            "severity": (d.get("severity") or "").upper() or None,
            "original_severity": (d.get("original_severity") or "").upper() or None,
            "compliance_result": (d.get("compliance_result") or "").upper() or None,
            "comment": (d.get("comment") or "").strip()[:1000],
            "false_positive": bool(d.get("false_positive")) if d.get("false_positive") is not None else None,
            "expires_at": (d.get("expires_at") or "").strip() or None,
            "filter": flt}
    if act != "RECAST":
        spec["severity"] = None
    problems = problems + rc.validate(spec)
    return {"spec": spec, "notes": notes, "problems": problems, "conditions": rc.describe_filter(flt),
            "target": t}


def _auto_name(act, d, t):
    if t.get("audit_name") or t.get("audit_file"):          # a compliance (HOST_AUDIT) rule
        head = {"ACCEPT_RESULT": "Accept result",
                "CHANGE_RESULT": "Change result → " + (d.get("compliance_result") or "?").upper()}.get(act, act or "Rule")
        where = " on " + ", ".join(map(str, (t.get("hosts") or [])[:2])) if t.get("hosts") else ""
        return f"{head}: {t.get('audit_name') or t.get('audit_file')}{where}"[:200]
    what = (t.get("routes") or t.get("paths") or t.get("plugin_name_like") or t.get("cves")
            or [("plugin " + ", ".join(map(str, (t.get("plugin_ids") or [])[:3])))] or ["findings"])
    head = {"ACCEPT": "Accept", "RECAST": "Recast → " + (d.get("severity") or "?").upper(),
            "ACCEPT_RESULT": "Accept result", "CHANGE_RESULT": "Change result"}.get(act, act or "Rule")
    return (f"{head}: {', '.join(map(str, what[:2]))}" + (" …" if len(what) > 2 else ""))[:200]


def preview(draft, db_path=None) -> dict:
    r = resolve(draft, db_path)
    rt = r["spec"]["resource_type"]
    r["impact"] = (rc.impact(r["spec"]["filter"], db_path, budget="run") if rt == "HOST" and r["conditions"] else
                   rc.audit_impact(r["spec"]["filter"], db_path, action=r["spec"].get("action"), budget="run")
                   if rt == "HOST_AUDIT" and r["conditions"] else
                   {"ok": False, "reason": "coverage is counted for HOST and HOST_AUDIT rules"})
    return r


# --------------------------------------------------------------------------- local parser

_SEV_WORDS = {"none": "NONE", "informational": "NONE", "info": "NONE", "low": "LOW", "medium": "MEDIUM",
              "moderate": "MEDIUM", "high": "HIGH", "critical": "CRITICAL"}


def _expiry(text, today=None):
    today = today or datetime.date.today()
    m = re.search(r"\b(?:until|till|through|expir\w*(?:\s+on)?)\s+(\d{4}-\d{2}-\d{2})\b", text)
    if m:
        return m.group(1)
    m = re.search(r"\bfor\s+(\d{1,3})\s+(day|week|month|year)s?\b", text)
    if m:
        n, u = int(m.group(1)), m.group(2)
        days = n * {"day": 1, "week": 7, "month": 30, "year": 365}[u]
        return (today + datetime.timedelta(days=days)).isoformat()
    m = re.search(r"\bfor\s+(?:a|one)\s+(day|week|month|year)\b", text)
    if m:
        return (today + datetime.timedelta(days={"day": 1, "week": 7, "month": 30, "year": 365}[m.group(1)])).isoformat()
    return None


def parse_local(prompt, routes=None, paths=None) -> list:
    """No-model drafts: one per sentence that says accept / recast. Handles plugin ids,
    CVEs, IPs, "the <name> route/path" (matched like Exposure Routes does), "to low",
    "until 2027-03-31" / "for 90 days", "because …" (the justification), "false positive"."""
    from agents.exproute.agent import _targets
    out = []
    for raw in re.split(r"(?<=[.;\n])\s+", prompt or ""):
        s = raw.strip()
        low = s.lower()
        if not s:
            continue
        if re.search(r"\b(recast|downgrade|upgrade|lower|raise|re-?rate)\b", low):
            act = "RECAST"
        elif re.search(r"\b(accept|accepted|waive|waived|risk[- ]accept)\b", low):
            act = "ACCEPT"
        else:
            continue
        sev = None
        m = re.search(r"\b(?:to|as|at)\s+(none|informational|info|low|medium|moderate|high|critical)\b", low)
        if m:
            sev = _SEV_WORDS[m.group(1)]
        t = {"plugin_ids": re.findall(r"\bplugins?\s*(?:ids?\s*)?#?\s*(\d{1,7})\b", low)
             + re.findall(r"\b(?:and|,)\s*(\d{5,6})\b", low) if re.search(r"\bplugin", low) else [],
             "cves": [c.upper() for c in re.findall(r"\bcve-\d{4}-\d{4,}\b", low)],
             "hosts": re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", s)}
        kind = "path" if " path" in low else ("route" if " route" in low else None)
        if (routes or paths) and kind:
            stop = {"accept", "recast", "the", "route", "routes", "path", "paths", "to", "risk", "for",
                    "until", "because", "on", "all", "low", "medium", "high", "critical", "none", "days"}
            toks = [w for w in re.split(r"[^a-z0-9]+", low.split("because")[0]) if w and w not in stop and not w.isdigit()]
            c = _targets(toks, routes or [], paths or [], kind)
            if c:
                t["routes" if c[0]["kind"] == "route" else "paths"] = [c[0]["name"]]
        why = re.search(r"\b(?:because|since|reason:?|justification:?)\s+(.+)$", s, re.I)
        out.append({"action": act, "severity": sev, "target": t,
                    "false_positive": True if "false positive" in low else None,
                    "expires_at": _expiry(low), "comment": (why.group(1).strip().rstrip(".") if why else ""),
                    "source": "local"})
    return out


def interpret(prompt, db_path=None) -> dict:
    """NL → drafts, each resolved + previewed. Model when configured, else the local parser."""
    from core import llm
    from agents.exproute.agent import routes as _routes, paths as _paths
    rts = _routes(db_path=db_path) if _has(db_path, "vuln_route") else []
    pas = _paths(db_path=db_path) if _has(db_path, "vuln_paths") else []
    drafts, questions, model, used = [], [], None, "local"
    if llm.available():
        tags = []
        try:
            tags = [f"{r['tag_key']} : {r['tag_value']}" for r in db.query(
                "SELECT tag_key, tag_value, COUNT(*) n FROM tags GROUP BY 1,2 ORDER BY n DESC LIMIT 300", path=db_path)]
        except Exception as _e:
            _swallowed(_e)
        out = llm.recast_plan(prompt, [r["app_name"] for r in rts if r.get("app_name")],
                              [p["path"] for p in pas if p.get("path")], tags, datetime.date.today().isoformat())
        if out.get("ok"):
            drafts, questions, model, used = out["drafts"], out.get("questions") or [], out.get("model"), "model"
            for dr in drafts:
                dr.setdefault("source", "model")                       # a tag the model wrote as "Key : Value" text
                tg = (dr.get("target") or {}).get("tag")
                if isinstance(tg, str) and " : " in tg:
                    k, v = tg.split(" : ", 1)
                    dr["target"]["tag"] = {"key": k.strip(), "value": v.strip()}
    if not drafts:
        drafts = parse_local(prompt, rts, pas)
        used = "local" if used == "local" else "local (model returned nothing usable)"
    res = [preview(d, db_path) | {"draft": d} for d in drafts[:20]]
    return {"ok": True, "drafts": res, "questions": questions, "parser": used, "model": model,
            "llm_available": llm.available()}


def _has(db_path, table):
    try:
        return bool(db.query("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,), path=db_path))
    except Exception:
        return False


def as_json(o):
    return json.loads(json.dumps(o, default=list))
