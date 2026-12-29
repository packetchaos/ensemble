"""Configuration Priority — HTTP actions.

snapshot — the page's read. The whole CPR rollup cached on disk per navi.db signature (+ the
           crown-jewel line and the technique-weights source) in core/snapcache.
             {}            cached result if navi.db and the threat data are unchanged, else a background build
             {peek:true}   what's cached / building right now; never computes
             {force:true}  rebuild even if cached
             {tag_scope:{key,value}}  one tag's assets — a SECOND cache, so a tag view never
                           pushes the whole-estate snapshot out
           A build answers {building:{job_id, started}}; poll /api/jobs/<id>, then peek.
           A whole-estate build also saves every failing asset's worst CPR — Exposure Score's
           compliance factor and the tag action read that map, never recompute it.
tag      — GATED: Config Priority : <Critical|High|Medium|Low> on the assets whose WORST CPR is in
           that band ({band:"all"} tags each band). The set comes from the saved map for the
           CURRENT navi.db, narrowed to the tag's assets in a tag view — never from the browser —
           and is paged by core.navi_cli.tag_set (≤ 1,999 UUIDs per navi job, a series above).
The tag switcher is the hub's shared tag_scopes (mountTagScope); this agent adds nothing to it.
"""
import datetime

from core import config_priority as engine, crown as _crown, jobq, navi_cli, snapcache, tagscope, threatdata
from core.gates import confirmed
from .agent import ConfigPriorityAgent

AGENT = ConfigPriorityAgent()
SNAP = snapcache.Snapshots("config_priority", version=engine.VERSION)
SNAP_TAG = snapcache.Snapshots("config_priority_tag", version=engine.VERSION, keep=5)


def _extra(k=None, v=None):
    engine.technique_weights()                      # sets the weights source the key records
    from core import recast as _rc
    x = {"crown": _crown.threshold(), "w": engine._MEMO.get("w_src", "built-in"),
         "ar": _rc.audit_epoch()}                 # an expiring compliance rule re-rates (546)
    if k:
        x["scope"] = {"key": k, "value": v}
    return x


def _stale(snap):
    return str((snap or {}).get("meta", {}).get("built_at", ""))[:10] != datetime.date.today().isoformat()


def _submit(label):
    def go(fn):
        return jobq.submit(fn, {"agent": "config_priority", "action": "snapshot", "label": label})
    return go


def _estate_build():
    sig, t0 = snapcache.db_signature(), datetime.datetime.now().timestamp()
    scores = {}
    res = engine.overview(scores=scores)
    if res.get("ok"):
        engine.save_score_map(scores, sig, snapcache._iso(t0))
    return res


def _writes():
    return {"enabled": navi_cli.writes_enabled(), "navi": navi_cli.navi_available(),
            "reason": navi_cli.write_gate_reason()}


def snapshot(p):
    k, v = tagscope.parse(p)
    store, extra = (SNAP_TAG, _extra(k, v)) if k else (SNAP, _extra())
    if k and not p.get("peek") and not tagscope.count(k, v):
        return {"ok": False, "error": f"no asset in navi.db carries the tag {k} : {v} — a tag added in "
                                      "Tenable reaches navi.db after `navi config update assets`"}, 200
    st = store.state(extra=extra)
    snap, bld = st["snap"], st["building"]
    base = {"ok": True, "agent": AGENT.meta(), "writes": _writes(), "threat_now": threatdata.versions()}
    rated = ((((snap or {}).get("result") or {}).get("method") or {}).get("threat") or {})
    fresh = all(rated.get(x) == v2 for x, v2 in base["threat_now"].items())   # ▶ Run re-rates on new threat data
    if snap and (p.get("peek") or (fresh and not p.get("force"))):
        return dict(base, result=snap, cached=True, stale=_stale(snap), building=bld), 200
    if p.get("peek") or bld:
        return dict(base, result=None, building=bld), 200
    if k:
        b = store.start(_submit(f"Configuration Priority · {k} : {v}"),
                        lambda: engine.overview(scope=(k, v)), extra=extra,
                        label=f"Configuration Priority · {k} : {v}")
    else:
        b = store.start(_submit("Configuration Priority"), _estate_build, extra=extra,
                        label="Configuration Priority")
    return dict(base, result=None, building=b), 200


def load(p):
    """Synchronous whole-estate read (MCP server, Run the Ensemble). Same engine as snapshot."""
    # the same build the page runs: it saves the per-asset score map (tag by band, Exposure Score)
    # and the snapshot, so a tag write right after an MCP / Ensemble run works (build 546)
    snap = SNAP.build(_estate_build, extra=_extra())
    return {"ok": True, "agent": AGENT.meta(), "result": (snap or {}).get("result")}, 200


def tag(p):
    if not confirmed(p):
        return {"ok": False, "error": "confirm=true required to write tags"}, 400
    want = str(p.get("band") or p.get("value") or "Critical").strip().capitalize()
    bands = list(engine.BAND_NAMES) if want == "All" else [want]
    if any(b not in engine.BAND_NAMES for b in bands):
        return {"ok": False, "error": "band must be Critical, High, Medium, Low or all"}, 400
    k, v = tagscope.parse(p)
    scope = tagscope.uuids(k, v) if k else None
    if k and not scope:
        return {"ok": False, "error": f"no asset in navi.db carries the tag {k} : {v}"}, 400
    out, total = [], 0
    for b in bands:
        uu = engine.select_uuids(b, scope_uuids=scope)
        if uu is None:
            return {"ok": False, "error": "no Configuration Priority run for the current navi.db — press ▶ Run "
                                          "(whole estate) first; the tag set is read from that run"}, 400
        if not uu:
            out.append({"band": b, "count": 0, "jobs": []})
            continue
        jobs = navi_cli.tag_set(engine.TAG_CATEGORY, b, uuids=uu, agent="config_priority")
        out.append({"band": b, "count": len(uu), "job_ids": [j.get("job_id") for j in jobs if j.get("job_id") is not None],
                    "ok": bool(jobs) and all(j.get("ok") or j.get("queued") or j.get("blocked") for j in jobs)})
        total += len(uu)
    if not total:
        return {"ok": False, "error": "no asset's worst rating is in " + ("any band" if want == "All" else want)
                + (f" among the assets tagged {k} : {v}" if k else "")}, 400
    return {"ok": all(x.get("ok", True) for x in out), "category": engine.TAG_CATEGORY, "bands": out,
            "count": total, "writes_enabled": navi_cli.writes_enabled(),
            "write_gate_reason": navi_cli.write_gate_reason(),
            "message": f"queued {engine.TAG_CATEGORY} on {total:,} asset(s)",
            **({"scope": tagscope.describe(k, v)} if k else {})}, 200


ACTIONS = {"snapshot": snapshot, "load": load, "run": load, "tag": tag}
