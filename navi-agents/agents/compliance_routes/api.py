"""Compliance Routes — HTTP actions.

snapshot  — the page's read: routes, coverage, gaps, the Sankey's routes and the Ownerless Risk
            assets from one pass, cached on disk per navi.db signature (core/snapcache).
              {}            cached if navi.db is unchanged, else a background build
              {peek:true}   what's cached / building; never computes
              {force:true}  rebuild
              {tag_scope}   one tag's assets — a second cache, so a tag view never pushes the
                            whole-estate snapshot out
            A build answers {building:{job_id, started}}; poll /api/jobs/<id>, then peek.
load/run  — the same build, synchronously (MCP server, Run the Ensemble).
owners    — users & groups to assign, shared with Exposure Routes' owner cache (6 h; {refresh:true}).
interpret — plain English → [{route, owner}] drafts. Phrases like "give the RHEL9 benchmark to GRC"
            resolve without a model; anything else goes to the configured model. Nothing is written.
preview   — how many assets a route's controls run on (the confirm dialog's number), and with {owner}
            the exact value. A route is named by `label` (from the current run) or, for one control, by
            audit_file / check_id / check_name — no run needed (Configuration Priority's 🏷️ Tag owner).
tag       — GATED + confirm: Control Owner : <route code>: <owner> (≤ 50 characters) on EVERY asset the route's
            controls run on. The set is re-read from navi.db here (narrowed to the tag in a tag
            view) and paged by navi_cli.tag_set (≤ 1,999 UUIDs per navi job, a series above).
refresh   — background `navi config update assets` so new Control Owner tags reach navi.db.
"""
from core.errors import swallowed as _swallowed  # no silent excepts
from core import compliance as _c, compliance_routes as engine, jobq, navi_cli, snapcache, tagscope
from core.gates import confirmed
from .agent import ComplianceRoutesAgent

AGENT = ComplianceRoutesAgent()
SNAP = snapcache.Snapshots("compliance_routes", version=engine.VERSION)
SNAP_TAG = snapcache.Snapshots("compliance_routes_tag", version=engine.VERSION, keep=5)


def _extra(k=None, v=None):
    x = {}
    try:
        from core import recast as _rc
        x["ar"] = _rc.audit_epoch()                 # an expiring Accept result rule changes the answer
    except Exception as _e:
        _swallowed(_e)
    if k:
        x["scope"] = {"key": k, "value": v}
    return x


def _store(p):
    k, v = tagscope.parse(p or {})
    return (SNAP_TAG, _extra(k, v), (k, v)) if k else (SNAP, _extra(), None)


def _submit(label):
    def go(fn):
        return jobq.submit(fn, {"agent": "compliance_routes", "action": "snapshot", "label": label})
    return go


def _writes():
    return {"enabled": navi_cli.writes_enabled(), "navi": navi_cli.navi_available(),
            "reason": navi_cli.write_gate_reason()}


def _current(p):
    """The full (catalogue-carrying) result for the current navi.db and view, or None."""
    store, extra, _sc = _store(p)
    snap = store.state(extra=extra)["snap"]
    return (snap or {}).get("result")


def _pub(snap):
    """The page's result + the snapshot's meta. The snapshot meta (built_at, sig) is ALSO merged into
    result.meta, where Run the Ensemble looks for it to name the file a step left (release.snap_file)."""
    res, meta = engine.public(snap.get("result")), snap.get("meta") or {}
    if isinstance(res, dict):
        res = dict(res, meta=dict(res.get("meta") or {}, **{k: meta[k] for k in ("built_at", "sig") if k in meta}))
    return {"result": res, "meta": meta}


def snapshot(p):
    store, extra, sc = _store(p)
    if sc and not p.get("peek") and not tagscope.count(*sc):
        return {"ok": False, "error": f"no asset in navi.db carries the tag {sc[0]} : {sc[1]} — a tag added in "
                                      "Tenable reaches navi.db after `navi config update assets`"}, 200
    st = store.state(extra=extra)
    snap, bld = st["snap"], st["building"]
    base = {"ok": True, "agent": AGENT.meta(), "writes": _writes()}
    if snap and not p.get("force"):
        return dict(base, cached=True, building=bld, **_pub(snap),
                    **({"scope": tagscope.describe(*sc)} if sc else {})), 200
    if p.get("peek") or bld:
        return dict(base, result=None, building=bld), 200
    label = "Compliance Routes" + (f" · {sc[0]} : {sc[1]}" if sc else "")
    b = store.start(_submit(label), lambda: engine.build(scope=sc), extra=extra, label=label)
    return dict(base, result=None, building=b), 200


def load(p):
    """Synchronous whole-estate build (MCP server, Run the Ensemble) — saved as the snapshot too."""
    snap = SNAP.build(lambda: engine.build(), extra=_extra())
    return {"ok": True, "agent": AGENT.meta(), "result": engine.public((snap or {}).get("result"))}, 200


# ---- owners (the same directory and cache as Exposure Routes) ------------------------------------
def _owner_lib():
    from agents.exproute import agent as er
    return er


def _owners(refresh=False):
    try:
        ow, at = _owner_lib().owners_cached(refresh=refresh)
        return ow or [], at
    except Exception as _e:
        _swallowed(_e)
        return [], 0


def owners(p):
    import datetime
    ow, at = _owners(bool(p.get("refresh")))
    return {"ok": True, "owners": ow, "fetched_at": (datetime.datetime.fromtimestamp(at).isoformat(timespec="seconds")
                                                    if at else None)}, 200


def _canon_owner(text, ow):
    """(owner name, known, error) — the directory's name when it matches one user or group; as typed
    when it matches none (an owner outside Tenable); an ERROR when it matches several, so "Casey"
    never becomes a literal tag while two Caseys are in the directory."""
    t = " ".join(str(text or "").split()).strip(" .,'\"")
    if not t:
        return "", False, ""
    if ow:
        try:
            e, err = _owner_lib().resolve_owner(t, ow)
            if e:
                return e["name"], True, ""
            if err and "several" in err:
                return t, False, err
        except Exception as _e:
            _swallowed(_e)
    return t, False, ""


def _draft(R, owner, known, src):
    return {"kind": R["kind"], "label": R["label"], "name": R["name"], "title": R.get("title", ""),
            "owner": owner, "owner_known": known, "results": R.get("results", 0), "failed": R.get("failed", 0),
            "controls": len(R.get("controls") or []), "status": R.get("status"),
            "current": R.get("direct") or [], "value": engine.tag_value(R, owner), "via": src}


def interpret(p):
    prompt = (p.get("prompt") or "").strip()
    if not prompt:
        return {"ok": False, "error": "describe who owns which controls first"}, 400
    res = _current(p)
    if not res or not res.get("catalog"):
        return {"ok": False, "error": "press ▶ Run first — the Ask box resolves names against the current run"}, 200
    cat = res["catalog"]
    ow, _at = _owners()
    drafts, rejected, seen = [], [], set()

    def add(R, owner_text, src):
        owner, known, amb = _canon_owner(owner_text, ow)
        if not owner:
            return
        bad = amb or engine.owner_problem(owner)
        if bad:
            rejected.append(f"{R['label']} → {owner}: {bad}")
            return
        k = (R["label"].lower(), owner.lower())
        if k not in seen:
            seen.add(k)
            drafts.append(_draft(R, owner, known, src))

    for cl in engine.parse_prompt(prompt, cat):
        for t in cl["targets"]:
            if not t["routes"]:
                rejected.append(f"'{t['text']}' matches no route")
            for R in t["routes"]:
                add(R, cl["owner"], "phrase")
    from core import llm
    used_model = False
    if not drafts and llm.available():
        out = llm.control_owner_plan(prompt, _llm_routes(cat), [{"name": o.get("name"), "type": o.get("type"),
                                                                 "alt": o.get("detail", "")} for o in ow])
        if not out.get("ok"):
            return {"ok": False, "error": out.get("message") or "the model is unavailable",
                    "rejected": rejected}, 200
        used_model = True
        for m in out.get("mappings") or []:
            rs = engine.find_routes(str(m.get("match") or ""), cat)
            if not rs:
                rejected.append(f"'{m.get('match')}' matches no route")
            for R in rs:
                add(R, m.get("owner"), "model")
    elif not drafts and not llm.available():
        return {"ok": False, "error": "no route matched. Name routes the way the page shows them "
                                      "(\"give the CIS_RHEL9 benchmark and the Persistence tactic to GRC Team\", "
                                      "\"SOC owns T1078\", \"assign Framework 800-53 AC-* to IAM\") — other phrasing "
                                      "needs a configured model", "rejected": rejected, "llm_available": False}, 200
    drafts.sort(key=lambda d: (engine.KINDS.index(d["kind"]), -d["failed"], d["label"]))
    return {"ok": True, "mappings": drafts[:500], "truncated": len(drafts) > 500, "rejected": rejected[:40],
            "model": used_model, "llm_available": llm.available(),
            **({"scope": tagscope.describe(*_store(p)[2])} if _store(p)[2] else {})}, 200


def _llm_routes(cat, cap=900):
    """What the model sees: every benchmark, tactic, exposure class and technique, and as many
    framework controls as fit (most-failing first). Single controls are reachable by wildcard."""
    rs = cat.get("routes") or []
    out = [R for R in rs if R["kind"] in ("benchmark", "tactic", "exposure", "technique")]
    fw = sorted((R for R in rs if R["kind"] == "framework"), key=lambda R: -R.get("failed", 0))
    out += fw[:max(0, cap - len(out))]
    return [{"label": R["label"], "title": R.get("title", ""), "owners": R.get("direct") or []} for R in out]


# ---- the write ----------------------------------------------------------------------------------
def _route(p):
    """(route, control keys, error). By `label` from the current run's catalogue, or — for ONE control,
    with no run needed (Configuration Priority's rows) — by its audit_file / check_id / check_name."""
    lbl = (p.get("label") or "").strip()
    if lbl:
        res = _current(p)
        if not res:
            return None, None, ("no Compliance Routes run for the current navi.db — press ▶ Run first; "
                                "the route's controls are read from that run")
        cat = res.get("catalog") or {}
        R = next((x for x in cat.get("routes") or [] if engine.key(x["label"]) == engine.key(lbl)), None)
        if not R:
            return None, None, f"route {lbl!r} isn't in the current run"
        return R, [tuple(cat["controls"][ci]) for ci in R["controls"]], ""
    if p.get("check_id") or p.get("check_name"):
        R, keys = engine.control_route(p.get("audit_file"), p.get("check_id"), p.get("check_name"))
        if not keys:
            return None, None, "that control has no audit results in navi.db"
        return R, keys, ""
    return None, None, "a route label, or a control's audit_file / check_id / check_name, is required"


def _targets(keys, scope):
    frag_s, sargs = tagscope.sql(*scope) if scope else ("", ())
    uu = set()
    for i in range(0, len(keys), _c._KEY_CHUNK):
        for frag, args in _c._key_in(None, keys[i:i + _c._KEY_CHUNK]):
            uu.update(navi_cli.collect_uuids("SELECT DISTINCT asset_uuid FROM compliance WHERE " + frag + frag_s,
                                             tuple(args) + tuple(sargs)))
    return sorted(uu)


def preview(p):
    R, keys, err = _route(p)
    if R is None:
        return {"ok": False, "error": err}, 200
    sc = _store(p)[2]
    uu = _targets(keys, sc)
    owner = (p.get("owner") or "").strip()
    out = {"ok": True, "label": R["label"], "kind": R["kind"], "controls": len(keys), "assets": len(uu),
           "current": R.get("direct") or []}
    if owner:
        owner, _known, amb = _canon_owner(owner, _owners()[0])
        bad = amb or engine.owner_problem(owner)
        if bad:
            return {"ok": False, "error": bad}, 200
        out.update(owner=owner, value=engine.tag_value(R, owner))
    return out, 200


def tag(p):
    if not confirmed(p):
        return {"ok": False, "error": "confirm=true required to write tags"}, 400
    owner_in = (p.get("owner") or "").strip()
    if not owner_in:
        return {"ok": False, "error": "an owner is required"}, 400
    R, keys, err = _route(p)
    if R is None:
        return {"ok": False, "error": err}, 400
    sc = _store(p)[2]
    owner, known, amb = _canon_owner(owner_in, _owners()[0])
    bad = amb or engine.owner_problem(owner)
    if bad:
        return {"ok": False, "error": bad}, 400
    uu = _targets(keys, sc)
    value = engine.tag_value(R, owner)
    if not uu:
        return {"ok": False, "error": ("no asset tagged %s : %s runs these controls — nothing to tag" % sc) if sc
                else "no asset runs these controls — nothing to tag"}, 400
    jobs = navi_cli.tag_set(engine.TAG_CATEGORY, value, uuids=uu, col="asset_uuid", table="compliance",
                            agent="compliance_routes")
    out = navi_cli.jobs_summary(jobs)
    first = jobs[0] if jobs else {}
    return {"ok": out["ok"] or any(j.get("queued") for j in jobs), "queued": any(j.get("queued") for j in jobs),
            "category": engine.TAG_CATEGORY, "value": value, "label": R["label"], "kind": R["kind"],
            "owner": owner, "owner_known": known, "asset_count": len(uu), "controls": len(keys),
            "job_id": out["job_ids"][0] if out["job_ids"] else first.get("job_id"), "job_ids": out["job_ids"],
            "message": first.get("message"), "writes_enabled": navi_cli.writes_enabled(),
            "write_gate_reason": navi_cli.write_gate_reason(),
            **({"scope": tagscope.describe(*sc)} if sc else {})}, 200


def refresh(p):
    """Sync assets in the background so freshly-applied Control Owner tags land in navi.db.
    Not a tenant write — no gate."""
    r = navi_cli.update_async(("assets",))
    return {"ok": bool(r.get("ok")), **r}, 200


ACTIONS = {"snapshot": snapshot, "load": load, "run": load, "owners": owners, "interpret": interpret,
           "preview": preview, "tag": tag, "refresh": refresh}
