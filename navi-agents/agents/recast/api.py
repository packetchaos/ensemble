"""Recast & Accept — HTTP actions.

Reads:  run (the rule list from navi.db), impact (per-rule coverage of open findings),
        interpret (plain English → resolved drafts), preview (one draft → spec + coverage).
Sync:   refresh — background `navi config update recast` (read-sync, not a tenant write).
Gated writes (NAVI_ALLOW_WRITES + confirm:true, through core.navi_cli's recast choke point):
        apply (create one rule), bulk_apply (several), rule_update (enable / disable /
        expiry / comment / severity), delete (irreversible in Tenable)."""
from core import navi_cli, recast as rc
from core.gates import confirmed
from .agent import RecastAgent, load, impacts, interpret as _interpret, preview as _preview, resolve, as_json

AGENT = RecastAgent()


def run(p):
    return {"ok": True, "agent": AGENT.meta(), "result": as_json(load()),
            "writes_enabled": navi_cli.recast_enabled(), "write_gate": navi_cli.recast_gate_reason()}, 200


def refresh(p):
    r = navi_cli.recast_sync()
    return {"ok": bool(r.get("ok")), **r,
            "message": "syncing Recast and Accept rules from Tenable VM into navi.db in the background"
            if r.get("ok") else r.get("message", "navi not found")}, 200


def impact(p):
    ids = p.get("rule_ids") if isinstance(p.get("rule_ids"), list) else None
    return as_json(impacts(ids=ids)), 200


def interpret(p):
    prompt = (p.get("prompt") or "").strip()
    if not prompt:
        return {"ok": False, "error": "describe the rule first"}, 400
    return as_json(_interpret(prompt)), 200


def preview(p):
    d = p.get("draft")
    if not isinstance(d, dict):
        return {"ok": False, "error": "draft required"}, 400
    return {"ok": True, **as_json(_preview(d))}, 200


def _target(d):
    """What the operator pointed at, for the Recast log."""
    t = (d or {}).get("target") or {}
    bits = [f"{k[:-1] if k.endswith('s') else k}: {', '.join(map(str, v[:5]))}" + (" …" if len(v) > 5 else "")
            for k, v in t.items() if isinstance(v, list) and v]
    if isinstance(t.get("tag"), dict) and t["tag"].get("key"):
        bits.append(f"tag: {t['tag']['key']} : {t['tag'].get('value', '')}")
    src = {"model": "✨ Ask (model)", "local": "✨ Ask"}.get((d or {}).get("source") or "", (d or {}).get("origin") or "form")
    return (src + " · " + "; ".join(bits))[:600]


def _create(d, agent="recast"):
    """Every create — sent, refused or blocked — goes through navi_cli.recast_create, so it is
    logged (Tagging log + Recast log) whatever happens."""
    r = resolve(d)
    cov = None
    if not r["problems"] and (r["spec"].get("resource_type") or "HOST") in ("HOST", "HOST_AUDIT"):
        try:
            from core import recast as rc
            im = (rc.impact(r["spec"]["filter"], budget="run") if (r["spec"].get("resource_type") or "HOST") == "HOST"
                  else rc.audit_impact(r["spec"]["filter"], action=r["spec"].get("action"), budget="run"))
            cov = {"findings": im.get("findings"), "assets": im.get("assets")} if im.get("ok") else None
        except Exception:
            cov = None
    res = navi_cli.recast_create(r["spec"], agent=agent, problems=r["problems"],
                                 context={"target": _target(d), "coverage": cov})
    return {**res, "spec": r["spec"], "conditions": r["conditions"]}


def apply(p):
    if not confirmed(p):
        return {"ok": False, "error": "confirm=true required to create a rule"}, 400
    d = p.get("draft")
    if not isinstance(d, dict):
        return {"ok": False, "error": "draft required"}, 400
    res = _create(d)
    return {**as_json(res), "writes_enabled": navi_cli.writes_enabled()}, 200


def bulk_apply(p):
    if not confirmed(p):
        return {"ok": False, "error": "confirm=true required to create rules"}, 400
    ds = [d for d in (p.get("drafts") or []) if isinstance(d, dict)][:20]
    if not ds:
        return {"ok": False, "error": "no drafts supplied"}, 400
    out = [as_json(_create(d)) for d in ds]
    return {"ok": all(o.get("ok") for o in out), "results": out,
            "created": sum(1 for o in out if o.get("ok")), "writes_enabled": navi_cli.writes_enabled()}, 200


def rule_update(p):
    if not confirmed(p):
        return {"ok": False, "error": "confirm=true required to change a rule"}, 400
    rid = str(p.get("rule_id") or "")
    if not rc.valid_rule_id(rid):
        return {"ok": False, "error": "rule_id required"}, 400
    ch = {k: p.get(k) for k in ("enable", "disable", "disabled_reason", "expires_at", "no_expiration",
                                "comment", "rule_name", "severity") if p.get(k) not in (None, "")}
    cur = rc.get_rule(rid)
    if ch.get("severity") and cur and cur.get("action") != "RECAST":
        return {"ok": False, "error": "severity only applies to RECAST rules"}, 400
    if ch.get("disable") and cur and cur.get("action") == "ACCEPT" and not ch.get("disabled_reason"):
        return {"ok": False, "error": "say why the accepted risk is being disabled (disabled_reason)"}, 400
    res = navi_cli.recast_update(rid, ch, agent="recast", context={"target": "Recast & Accept · rule list"})
    return {**as_json(res), "writes_enabled": navi_cli.writes_enabled()}, 200


def delete(p):
    if not confirmed(p):
        return {"ok": False, "error": "confirm=true required to delete a rule"}, 400
    rid = str(p.get("rule_id") or "")
    if not rc.valid_rule_id(rid):
        return {"ok": False, "error": "rule_id required"}, 400
    cur = rc.get_rule(rid) or {}
    res = navi_cli.recast_delete(rid, agent="recast", rule_name=cur.get("rule_name", ""),
                                 context={"target": "Recast & Accept · rule list"})
    return {**as_json(res), "writes_enabled": navi_cli.writes_enabled()}, 200


def _log_filters(p):
    return {k: p.get(k) for k in ("agent", "op", "result", "action", "decision", "rule_id", "since", "until", "q")}


def log(p):
    """Read: the Recast log (newest first), filtered, plus filter facets."""
    from core import recastlog
    r = recastlog.rows(_log_filters(p), limit=p.get("limit") or 5000)
    return {"ok": True, **r, "facets": recastlog.facets()}, 200


def log_export(p):
    """Read: the Recast log as CSV (same filters, every row; a background job past 5,000)."""
    from core import exports, recastlog
    hdr, rows, n = recastlog.export_source(_log_filters(p))
    r = exports.start("recast-log", rows=rows, header=hdr, total=n, agent="recast")
    if r.get("inline"):
        r["count"] = r.get("rows", 0)
    return r, 200


ACTIONS = {"log": log, "log_export": log_export, "run": run, "refresh": refresh, "impact": impact, "interpret": interpret, "preview": preview,
           "apply": apply, "bulk_apply": bulk_apply, "rule_update": rule_update, "delete": delete}
