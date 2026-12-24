"""navi Ensemble MCP server (server id ``hounds``; file name kept so existing configs work).

The whole Ensemble — every specialist the console discovers — as read-only MCP tools.

Design contract (why this exists and how it stays honest):
  • NOTHING here re-implements a specialist. Every call goes through
    ``core.launcher.dispatch`` — the exact function the console's HTTP servers call for
    /api/<agent>/<action> — so an MCP answer IS the page's answer: same engines, same
    budgets, same read cache, same tag-scope checks, same secret scrubbing.
  • The tool surface is DERIVED, not hand-maintained: the roster comes from
    ``core/discovery`` (agents/*/manifest.json) and the read/write split from the launcher's
    own declarations (``write_actions()``, ``DESTRUCTIVE``, ``_WRITE_NAME``). A new specialist
    dropped into agents/ is available here on the next start — this server can't fall behind.
  • READ-ONLY. Anything that changes Tenable (tags, ACR, recast/accept rules, scans), sends
    mail, runs remote commands or edits the console's own state is refused before dispatch,
    and so is any payload carrying confirm / armed / force / send. Writes stay behind the
    console's gated pages and the navi MCP's gated tools.
  • Long runs never block the client: a call waits up to HOUNDS_MCP_WAIT_S (25 s), then
    answers {pending, job_id} and keeps running here under the 2 h run budget. Collect it
    with ``ensemble_job``. Nothing is cut short to fit a tool-call timeout.
  • Payloads stay small: every answer is capped by ``core.payload.cap`` (≤ HOUNDS_MCP_MAX_ROWS
    rows per list, ≤ HOUNDS_MCP_MAX_BYTES total) and says what it trimmed in meta.trimmed.
  • Data source is env-driven: NAVI_DB_PATH. No db path is accepted as a tool argument.

Run (local / stdio):
    pip install -r requirements-mcp.txt
    NAVI_DB_PATH=/path/to/navi.db python hounds_mcp.py

The two original Executive tools (hounds_exposure_overview, hounds_scent_board) are kept
unchanged — the persona artifacts call them by name.
"""
from core.errors import swallowed as _swallowed  # no silent excepts
import collections
import json
import os
import re
import sys
import threading
import time
from typing import Any, Dict, Optional

# make `from core import ...` work no matter where the process is launched from
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core import security                       # noqa: E402
security.harden_process()                        # umask 077: anything we create is owner-only

from core import fused_score, insights          # noqa: E402  (the engines — untouched)
from core import launcher as L                  # noqa: E402  (the console's own dispatch)
from core import discovery, jobq, pagecache, payload, version  # noqa: E402

FastMCP = None
for _imp in ("fastmcp", "mcp.server.fastmcp"):   # standalone fastmcp, or the official SDK
    try:
        FastMCP = __import__(_imp, fromlist=["FastMCP"]).FastMCP
        break
    except Exception:
        continue
if FastMCP is None:                              # pragma: no cover
    sys.stderr.write("The navi Ensemble MCP server needs FastMCP — run `pip install -r requirements-mcp.txt`\n")
    raise SystemExit(1)

INSTRUCTIONS = (
    "navi Ensemble — exposure-management specialists over Tenable navi (navi.db). Read-only. "
    "Start with ensemble_roster to see every specialist and its read actions; ensemble_describe "
    "explains one (what each action returns, its default run, tag views). Use ensemble_last_run "
    "first when a specialist already ran in the console — it costs nothing. ensemble_run computes; "
    "a long run answers {pending, job_id} — poll ensemble_job until it is done (it keeps running "
    "for up to 2 h). Lists are capped; page with the response's own page/drill tokens. Writes "
    "(tags, ACR, recast/accept, scans, email, remote commands) are not available here: hand the "
    "user to the console page or the navi MCP's gated tools.")

try:
    mcp = FastMCP("hounds", instructions=INSTRUCTIONS)
except TypeError:                                # an SDK without `instructions`
    mcp = FastMCP("hounds")

# startup sanity — the #1 "why is everything empty" cause is a missing/wrong DB path
_db = os.environ.get("NAVI_DB_PATH")
if not _db:
    sys.stderr.write("[hounds-mcp] NAVI_DB_PATH is not set — tools will report 'no assets table'. "
                     "Set it in your MCP config's env block.\n")
elif not os.path.exists(_db):
    sys.stderr.write("[hounds-mcp] NAVI_DB_PATH=%s does not exist.\n" % _db)

# read-only annotation, attached best-effort (the class lives in different places
# across SDKs; if we can't find it, the tools still register, just without the hint)
_RO = {}
for _imp in ("fastmcp.tools.tool", "mcp.types"):
    try:
        _RO = {"annotations": __import__(_imp, fromlist=["ToolAnnotations"]).ToolAnnotations(
            readOnlyHint=True, openWorldHint=False)}
        break
    except Exception:
        continue


def _env_num(name, default):
    try:
        return type(default)(os.environ.get(name) or default)
    except ValueError:
        return default


MAX_BYTES = _env_num("HOUNDS_MCP_MAX_BYTES", 200_000)     # one tool answer, JSON bytes
MAX_ROWS = _env_num("HOUNDS_MCP_MAX_ROWS", 200)            # rows per list in an answer
WAIT_S = _env_num("HOUNDS_MCP_WAIT_S", 25.0)               # foreground wait before {pending}
MAX_JOBS = _env_num("HOUNDS_MCP_MAX_JOBS", 6)              # queued + running MCP runs
KEEP_RESULTS = 50


# --------------------------------------------------------------------------- #
#  Read-only policy — derived from the launcher's own write declarations        #
# --------------------------------------------------------------------------- #
# whole specialists this server never dispatches to: the console's control plane (env,
# gates, navi syncs, page-cache writes, Run the Ensemble) and the scaffold
DENY_AGENTS = {"settings", "hub", "_template"}
# actions that change the console's OWN state without touching Tenable (so the launcher
# doesn't list them as writes): dashboards, saved SQL, page cache, release config, planned
# runs, acknowledgements, cancels
_LOCAL_STATE = re.compile(
    r"^(board_(save|new|delete|default|import)|sql_(save|approve|delete)|pc_(put|patch|del)|"
    r"release_.+|.*cancel|ack|plan_validate)$")
_DENY_PAIRS = {("contract", "load"), ("scan_confirm", "plan")}
WRITE_FLAGS = ("confirm", "armed", "force", "send")


def _write_names():
    names = set()
    for n in L.write_actions():
        names.add(n)                 # plain names apply to every agent; "agent.action" to one
    # `load` is a write only on the Automation Station (write_actions() says "contract.load");
    # everywhere else it is the synchronous whole-estate read Run the Ensemble uses
    return (names | set(L.DESTRUCTIVE) | set(L._MUTATING)) - {"load"}


_WRITES = _write_names()


def _is_write(agent, action) -> bool:
    if action in _WRITES or f"{agent}.{action}" in _WRITES:
        return True
    if L._WRITE_NAME.match(action) and action not in L._READ_OK_NAMES:
        return True
    return bool(_LOCAL_STATE.match(action)) or (agent, action) in _DENY_PAIRS


def _actions(agent):
    acts = sorted((L.DISPATCH.get(agent) or {}).keys())
    reads = [a for a in acts if not _is_write(agent, a)]
    return reads, [a for a in acts if a not in reads]


def _refusal(agent, action, params):
    """None when (agent, action, params) is a read this server may dispatch, else why not."""
    if agent in DENY_AGENTS:
        return ("'%s' is the console's control plane — not available over MCP. Use the "
                "Ensemble console." % agent)
    if agent not in L.DISPATCH:
        known = sorted(r["id"] for r in L.RECORDS if r["id"] not in DENY_AGENTS)
        err = next((r["error"] for r in L.RECORDS if r["id"] == agent and r["error"]), None)
        return ("specialist '%s' is not deployed%s. Known: %s"
                % (agent, (" (" + err + ")") if err else "", ", ".join(known)))
    if action not in L.DISPATCH[agent]:
        return "unknown action '%s' for '%s'. Read actions: %s" % (
            action, agent, ", ".join(_actions(agent)[0]))
    if _is_write(agent, action):
        return ("'%s.%s' changes state (Tenable, mail, remote hosts or the console) — this MCP server "
                "is read-only. Use the %s page in the Ensemble console, or the navi MCP's gated "
                "tools." % (agent, action, agent))
    bad = [k for k in WRITE_FLAGS if k in params]
    if bad:
        return "payloads carrying %s are writes — this MCP server is read-only" % ", ".join(bad)
    if (L.is_mutating(action, params) and action != "load") or L.is_destructive(agent, action, params):
        return "'%s.%s' with these params is a write — this MCP server is read-only" % (agent, action)
    return None


def _clean_params(params):
    """Copy, drop client-only run flags, and apply the download approval rule: a live
    download (CISA KEV, MITRE …) needs a human — Settings → Auto-approve, or
    HOUNDS_MCP_APPROVE_DOWNLOADS=1 for this server. Otherwise the bundled snapshot is used."""
    p = dict(params or {})
    for k in ("_run", "_cacheonly", "_label", "background"):
        p.pop(k, None)
    note = None
    if "approved" in p and (os.environ.get("HOUNDS_MCP_APPROVE_DOWNLOADS") or "").strip() != "1":
        p.pop("approved")
        note = ("download approval removed: an MCP call can't approve a live download (set "
                "HOUNDS_MCP_APPROVE_DOWNLOADS=1, or Settings → Auto-approve downloads); the "
                "specialist used its cached / bundled source")
    return p, note


# --------------------------------------------------------------------------- #
#  Shaping — copy (the launcher's read cache holds the original), then cap       #
# --------------------------------------------------------------------------- #
def _copy(o):
    return json.loads(json.dumps(o, default=str))


def _fit(body, limit=None):
    b = _copy(body)
    if isinstance(b, dict):
        payload.cap(b, limit=limit or MAX_BYTES, max_rows=MAX_ROWS)
    elif isinstance(b, list):
        b = payload.cap({"rows": b}, limit=limit or MAX_BYTES, max_rows=MAX_ROWS)
    return b


def _split(out):
    return out if isinstance(out, tuple) and len(out) == 2 else (out, 200)


def _hint(body):
    """What to do next, for the shapes the console's pages handle themselves."""
    if not isinstance(body, dict):
        return None
    if body.get("building") and not body.get("result"):
        return ("a snapshot is building on the server — call again with params {\"peek\": true} "
                "in a minute (or ensemble_last_run)")
    if body.get("budget"):
        return ("a query hit its budget — run ⚡ Optimize in the console's Settings (indexes), "
                "or narrow with a tag view")
    if (body.get("page") or {}).get("next"):
        return "more rows: call the same action again with the response's page.next token"
    return None


def _elapsed(j, now=None):
    if not j or not j.get("started"):
        return 0.0
    return round((j.get("finished") or now or time.time()) - j["started"], 1)


def _age(ts):
    if not ts:
        return None
    s = max(0, int(time.time() - ts))
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60)):
        if s >= n:
            return "%d%s ago" % (s // n, unit)
    return "%ds ago" % s


def _iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(ts)) if ts else None


# --------------------------------------------------------------------------- #
#  Runs — on the console's own job queue, detached after WAIT_S                  #
# --------------------------------------------------------------------------- #
_MINE: "collections.OrderedDict[int, dict]" = collections.OrderedDict()   # job id -> request + shaped result
_LOCK = threading.Lock()


def _active():
    n = 0
    for jid in list(_MINE):
        j = jobq.get(jid)
        if j and j["status"] in ("queued", "running"):
            n += 1
    return n


def _collect(jid, rec, j):
    """The answer for a job this server started: done → the shaped result, else pending."""
    if j and j["status"] in ("done", "error") and rec.get("answer") is not None:
        return dict(rec["answer"], job_id=jid, elapsed_s=_elapsed(j))
    if j and j["status"] in ("done", "error"):
        return {"ok": False, "job_id": jid, "status": j["status"],
                "error": j.get("message") or "the run ended without a result"}
    if j is None:
        return {"ok": False, "job_id": jid, "error": "the run is gone (server restarted) — run it again"}
    return {"ok": True, "pending": True, "job_id": jid, "status": j["status"],
            "agent": rec["agent"], "action": rec["action"], "elapsed_s": _elapsed(j),
            "message": "still running on the server (up to the 2 h run budget) — call ensemble_job "
                       "with this job_id to collect it; ensemble_cancel stops it"}


def _call(agent, action, params, wait_s=None):
    params, note = _clean_params(params)
    why = _refusal(agent, action, params)
    if why:
        return {"ok": False, "refused": True, "error": why}
    with _LOCK:
        if _active() >= MAX_JOBS:
            return {"ok": False, "busy": True,
                    "error": "%d MCP runs already in progress — collect or cancel one (ensemble_jobs)" % MAX_JOBS}
    rec = {"agent": agent, "action": action, "params": params, "answer": None, "note": note}
    ready = threading.Event()
    holder = {}

    def _work():
        ready.wait(5)
        t0 = time.time()
        body, status = _split(L.dispatch(agent, action, params, budget_hint="run"))
        ans = {"ok": not (isinstance(body, dict) and body.get("ok") is False),
               "agent": agent, "action": action, "http_status": status,
               "run_s": round(time.time() - t0, 2), "body": _fit(body)}
        if isinstance(body, dict) and body.get("_cached"):
            ans["cached"] = True
        h = _hint(body)
        if h:
            ans["next"] = h
        if rec["note"]:
            ans["note"] = rec["note"]
        rec["answer"] = ans
        msg = (body.get("message") or body.get("error")) if isinstance(body, dict) else None
        return {"ok": ans["ok"], "message": msg or ("done" if ans["ok"] else "failed")}

    stub = jobq.submit(_work, {"agent": agent, "action": action, "label": "MCP · %s" % action}, pool="run")
    jid = stub["id"]
    with _LOCK:
        _MINE[jid] = rec
        while len(_MINE) > KEEP_RESULTS:
            _MINE.popitem(last=False)
    holder["id"] = jid
    ready.set()
    deadline = time.time() + (WAIT_S if wait_s is None else max(0.0, min(float(wait_s), 120.0)))
    nap = 0.05
    while True:
        j = jobq.get(jid)
        if j is None or j["status"] in ("done", "error") or time.time() >= deadline:
            return _collect(jid, rec, j)
        time.sleep(nap)
        nap = min(0.5, nap * 1.5)


# --------------------------------------------------------------------------- #
#  Registry helpers                                                             #
# --------------------------------------------------------------------------- #
def _recipes():
    try:
        from core import release
        return {r["agent"]: r for r in release.recipes().get("pages", [])}
    except Exception as _e:
        _swallowed(_e)
        return {}


def _default_run(agent):
    """What ▶ Run / Run the Ensemble computes for this specialist (core/release_recipes.json)."""
    acts = L.DISPATCH.get(agent) or {}
    r = _recipes().get(agent) or {}
    cands = []
    if r.get("kind") == "snapshot":
        cands += [("load", {}), (r.get("action") or "snapshot", r.get("body") or {})]
    for q in r.get("requests") or []:
        cands.append((q["action"], q.get("body") or {}))
    cands += [("run", {}), ("overview", {}), ("load", {})]
    for a, b in cands:
        p, _ = _clean_params(b)
        if a in acts and not _refusal(agent, a, p):
            return {"action": a, "params": p}
    return None


def _cached_views(agent):
    pre = "/agents/%s/" % agent
    try:
        return [e for e in pagecache.listing() if str(e.get("key") or "").startswith(pre)]
    except Exception as _e:
        _swallowed(_e)
        return []


def _doc(fn, n=420):
    d = " ".join((getattr(fn, "__doc__", None) or "").split())
    return (d[:n] + "…") if len(d) > n else d


def _rec(agent):
    return next((r for r in L.RECORDS if r["id"] == agent), None)


# --------------------------------------------------------------------------- #
#  Plain callables — the single source of truth for both the tool and the test #
# --------------------------------------------------------------------------- #
def _exposure_overview(limit: int = 500, offset: int = 0,
                       weights: Optional[Dict[str, float]] = None) -> Dict[str, Any]:
    return fused_score.overview(limit=limit, offset=offset, weights=weights)


def _scent_board() -> Dict[str, Any]:
    return insights.scent_board()


def _budgeted(fn, *a, **kw):
    """Run one tool call under the request budget the HTTP API gives a ▶ Run (core/db
    budget_scope "run": NAVI_RUN_BUDGET_S, 2 h; HOUNDS_MCP_BUDGET=open|run|job|<seconds>
    overrides) — so an MCP client never waits on an unbounded scan of a huge navi.db. A stopped
    query answers {ok:false, budget:true, message} (db.budget_payload), not an exception."""
    from core import db
    b = (os.environ.get("HOUNDS_MCP_BUDGET") or "run").strip()
    try:
        b = float(b)
    except ValueError:
        pass
    try:
        with db.budget_scope(b):
            return fn(*a, **kw)
    except (db.QueryTimeout, db.TooManyRows) as e:
        return db.budget_payload(e)


def _roster() -> Dict[str, Any]:
    views = {}
    try:
        for e in pagecache.listing():
            k = str(e.get("key") or "")
            if k.startswith("/agents/"):
                aid = k.split("/")[2]
                views.setdefault(aid, e.get("at"))           # listing is newest first
    except Exception as _e:
        _swallowed(_e)
    specialists, services = [], []
    for r in L.RECORDS:
        aid, m = r["id"], r["meta"]
        if aid in DENY_AGENTS:
            continue
        reads, writes = _actions(aid)
        at = views.get(aid)
        row = {"id": aid, "name": m.get("name", aid), "codename": m.get("codename") or None,
               "mission": m.get("mission") or None, "category": m.get("category"),
               "summary": (m.get("summary") or "")[:240], "deployed": r["deployed"],
               "read_actions": reads, "write_actions_console_only": writes,
               "default_run": _default_run(aid) if r["deployed"] else None,
               "tag_views": bool(m.get("tag_scope")),
               "last_run": ({"at": _iso(at / 1000.0), "age": _age(at / 1000.0)} if at else None)}
        if r["error"]:
            row["error"] = r["error"]
        (services if m.get("hidden") else specialists).append(row)
    return {"ok": True, "product": "navi Ensemble", "version": version.version_string(),
            "navi_db": os.environ.get("NAVI_DB_PATH") or None,
            "count": len(specialists), "specialists": specialists, "services": services,
            "read_only": True}


def _describe(agent: str) -> Dict[str, Any]:
    r = _rec(agent)
    if r is None or agent in DENY_AGENTS:
        return {"ok": False, "error": _refusal(agent, "run", {}) or "unknown specialist"}
    m = r["meta"]
    reads, writes = _actions(agent)
    fns = L.DISPATCH.get(agent) or {}
    readme = None
    p = os.path.join(r["dir"], "README.md")
    if os.path.exists(p):
        with open(p, encoding="utf-8", errors="replace") as f:
            readme = f.read(4000)
    ts = m.get("tag_scope") or {}
    out = {"ok": True, "id": agent, "name": m.get("name"), "codename": m.get("codename"),
           "mission": m.get("mission"), "category": m.get("category"), "summary": m.get("summary"),
           "deployed": r["deployed"], "error": r["error"],
           "default_run": _default_run(agent) if r["deployed"] else None,
           "read_actions": [{"action": a, "doc": _doc(fns.get(a))} for a in reads],
           "write_actions_console_only": writes,
           "tag_views": ({"actions": ts.get("actions") or [],
                          "how": "pass params {\"tag_scope\": {\"key\": \"<tag category>\", \"value\": "
                                 "\"<tag value>\"}} to rebuild the answer over that tag's assets"}
                         if ts else None),
           "widgets": [{"id": w.get("id"), "title": w.get("title"), "viz": w.get("viz")}
                       for w in (m.get("widgets") or [])],
           "cached_views": [{"key": e.get("key"), "at": _iso((e.get("at") or 0) / 1000.0),
                             "age": _age((e.get("at") or 0) / 1000.0), "title": e.get("title")}
                            for e in _cached_views(agent)][:10],
           "readme": readme}
    return out


def _last_run(agent: str, view: Optional[str] = None) -> Dict[str, Any]:
    if agent in DENY_AGENTS:
        return {"ok": False, "error": _refusal(agent, "run", {})}
    views = _cached_views(agent)
    if not views:
        d = _default_run(agent)
        return {"ok": False, "not_cached": True, "agent": agent,
                "error": "no saved run of '%s' for this navi.db — run it in the console, or call "
                         "ensemble_run%s" % (agent, (" (default: %s)" % d["action"]) if d else "")}
    pick = None
    if view:
        pick = next((e for e in views if view in str(e.get("key"))), None)
        if pick is None:
            return {"ok": False, "error": "no saved view matching %r" % view,
                    "views": [e.get("key") for e in views]}
    else:   # the whole-estate view (no tag), else the newest
        pick = next((e for e in views if "tag=" not in str(e.get("key"))), views[0])
    entry = pagecache.get(pick["key"])
    if not entry:
        return {"ok": False, "error": "the saved run could not be read — run it again"}
    resp = entry.get("resp") or {}
    per = max(8_000, (MAX_BYTES - 4_000) // max(1, len(resp)))
    summ, _ = pagecache.summarize(entry, body_limit=per)
    summ = summ or entry
    responses = []
    for k, v in (summ.get("resp") or {}).items():
        v = v if isinstance(v, dict) else {}
        responses.append({"request": k[:300], "status": v.get("status"), "body": _fit(v.get("body"), per)})
    at = (entry.get("at") or 0) / 1000.0
    return {"ok": True, "agent": agent, "view": pick["key"], "title": entry.get("title"),
            "at": _iso(at), "age": _age(at), "released": entry.get("released"),
            "views": [e.get("key") for e in views], "responses": responses,
            "note": "the console's saved result — kept until replaced; ensemble_run computes a fresh one"}


def _job(job_id: int) -> Dict[str, Any]:
    try:
        jid = int(job_id)
    except (TypeError, ValueError):
        return {"ok": False, "error": "job_id must be a number"}
    rec = _MINE.get(jid)
    if rec is None:
        return {"ok": False, "error": "no MCP run with id %s on this server (console runs live in "
                                      "the console's own Runs log)" % job_id}
    return _collect(jid, rec, jobq.get(jid))


def _jobs() -> Dict[str, Any]:
    now = time.time()
    rows = []
    for jid, rec in reversed(list(_MINE.items())):
        j = jobq.get(jid) or {}
        rows.append({"job_id": jid, "agent": rec["agent"], "action": rec["action"],
                     "status": j.get("status", "gone"), "elapsed_s": _elapsed(j, now),
                     "message": j.get("message") or None})
    return {"ok": True, "jobs": rows, "active": sum(1 for r in rows if r["status"] in ("queued", "running"))}


def _cancel(job_id: int) -> Dict[str, Any]:
    try:
        jid = int(job_id)
    except (TypeError, ValueError):
        return {"ok": False, "error": "job_id must be a number"}
    if jid not in _MINE:
        return {"ok": False, "error": "not an MCP run of this server"}
    return {"ok": bool(jobq.cancel(jid, pool="run")), "job_id": jid}


def _health() -> Dict[str, Any]:
    h = L.health()
    h = {k: v for k, v in h.items() if k != "write_actions"}
    h["mcp"] = {"read_only": True, "wait_s": WAIT_S, "max_bytes": MAX_BYTES, "max_rows": MAX_ROWS,
                "max_jobs": MAX_JOBS, "active_jobs": _active(),
                "downloads_approvable": (os.environ.get("HOUNDS_MCP_APPROVE_DOWNLOADS") or "").strip() == "1"}
    return _fit(h)


# --------------------------------------------------------------------------- #
#  Tools — the Ensemble (generic, derived from the registry)                    #
# --------------------------------------------------------------------------- #
@mcp.tool(**_RO)
def ensemble_roster() -> Dict[str, Any]:
    """Every navi Ensemble specialist this server can read: id, name, codename, mission,
    one-line summary, its read actions, the write actions that stay in the console, the
    default run (what ▶ Run computes), whether it supports tag views, and when it last ran in
    the console (a saved result ensemble_last_run can return for free). Start here."""
    try:
        return _roster()
    except Exception as e:                       # pragma: no cover
        return {"ok": False, "error": "roster failed: %s" % e}


@mcp.tool(**_RO)
def ensemble_describe(agent: str) -> Dict[str, Any]:
    """One specialist in depth: what each read action does (from its own docstring), its
    default run, how to scope it to a tag, its dashboard widgets, its saved console views and
    the first part of its README. `agent` is an id from ensemble_roster (e.g. "cisakev",
    "attackpath", "eol", "config_priority")."""
    try:
        return _describe(agent)
    except Exception as e:                       # pragma: no cover
        return {"ok": False, "error": "describe failed: %s" % e}


@mcp.tool(**_RO)
def ensemble_run(agent: str, action: Optional[str] = None,
                 params: Optional[Dict[str, Any]] = None, fresh: bool = False,
                 wait_s: Optional[float] = None) -> Dict[str, Any]:
    """Run one read action of a specialist — the same call its console page makes, through
    the console's own dispatcher (same engine, budgets, cache and tag-scope checks).

    `action` defaults to the specialist's ▶ Run (see ensemble_roster.default_run). `params`
    is the action's JSON body: e.g. {"tag_scope": {"key": "Owner", "value": "Linux Ops"}} for
    a tag view, a page/drill token to page, a search term for an Explorer. `fresh=true`
    bypasses the 5-minute read cache. A run longer than `wait_s` (default 25 s, max 120)
    answers {pending, job_id} and keeps running here — collect it with ensemble_job.
    Lists are capped (meta.trimmed says where). Write actions are refused."""
    try:
        p = dict(params or {})
        if not action:
            d = _default_run(agent) if agent in L.DISPATCH else None
            if not d:
                return {"ok": False, "error": _refusal(agent, "run", {}) or
                        "'%s' has no default run — pass an action (ensemble_describe lists them)" % agent}
            action, p = d["action"], {**d["params"], **p}
        if fresh:
            p["refresh"] = True
        return _call(agent, action, p, wait_s)
    except Exception as e:                       # pragma: no cover
        return {"ok": False, "error": "run failed: %s" % e}


@mcp.tool(**_RO)
def ensemble_last_run(agent: str, view: Optional[str] = None) -> Dict[str, Any]:
    """The specialist's last saved run from the console's server cache — what its page shows
    on open, with when it ran and its age. Costs nothing (no query). `view` picks a saved tag
    view by a fragment of its key (default: the whole-estate view). Prefer this over
    ensemble_run when the user asks what a specialist found."""
    try:
        return _last_run(agent, view)
    except Exception as e:                       # pragma: no cover
        return {"ok": False, "error": "last_run failed: %s" % e}


@mcp.tool(**_RO)
def ensemble_job(job_id: int) -> Dict[str, Any]:
    """Collect a run ensemble_run left running: its result when done, else status and how
    long it has been running."""
    return _job(job_id)


@mcp.tool(**_RO)
def ensemble_jobs() -> Dict[str, Any]:
    """The runs this MCP server started (newest first): specialist, action, status, elapsed."""
    return _jobs()


@mcp.tool(**_RO)
def ensemble_cancel(job_id: int) -> Dict[str, Any]:
    """Stop a run this MCP server started (its SQL stops at the next statement). Changes nothing
    in Tenable or navi.db."""
    return _cancel(job_id)


@mcp.tool(**_RO)
def ensemble_health() -> Dict[str, Any]:
    """Console health for this navi.db: version, navi.db path / freshness / asset count, data
    source (real vs sample), which write gates are on, the model provider, crown-jewel ACR,
    and this MCP server's limits."""
    try:
        return _health()
    except Exception as e:                       # pragma: no cover
        return {"ok": False, "error": "health failed: %s" % e}


# --------------------------------------------------------------------------- #
#  Tools (Executive persona — kept by name for the persona artifacts)           #
# --------------------------------------------------------------------------- #
@mcp.tool(**_RO)
def hounds_exposure_overview(limit: int = 500, offset: int = 0,
                             weights: Optional[Dict[str, float]] = None) -> Dict[str, Any]:
    """Exposure Score — the fused exposure score rolled up across the whole estate.

    Returns per-asset fused scores (worst-N), estate KPIs, the factor weights, the per-factor
    estate totals, worst-from-each-specialist, and cross-specialist convergence. Pass an
    optional `weights` map (factor id -> relative weight) to re-rank to a priority; it
    re-normalises to 100 so the score stays 0–100. Read-only.
    """
    try:
        return _budgeted(_exposure_overview, limit=limit, offset=offset, weights=weights)
    except Exception as e:                       # pragma: no cover
        return {"ok": False, "error": "exposure_overview failed: %s" % e}


@mcp.tool(**_RO)
def hounds_scent_board() -> Dict[str, Any]:
    """Ensemble Report — the estate brain. One read that returns everything the Executive view
    needs: the exposure distribution bands, risk attributed to each specialist, the detection
    radar, the coverage funnel, the CVE→Plugin→App→Path reduction with its champion fix, the
    per-domain posture tiles, blind spots, and cross-specialist surprises. Read-only.
    """
    try:
        return _budgeted(_scent_board)
    except Exception as e:                       # pragma: no cover
        return {"ok": False, "error": "scent_board failed: %s" % e}


TOOL_NAMES = {"ensemble_roster", "ensemble_describe", "ensemble_run", "ensemble_last_run",
              "ensemble_job", "ensemble_jobs", "ensemble_cancel", "ensemble_health",
              "hounds_exposure_overview", "hounds_scent_board"}


if __name__ == "__main__":
    # stdio (default) works in Claude Desktop + Claude Code. For Cowork / web / mobile,
    # the persona artifacts need a REMOTE connector — run over HTTP and add it as a custom
    # connector:  HOUNDS_MCP_HTTP=1 NAVI_DB_PATH=... python hounds_mcp.py
    if os.environ.get("HOUNDS_MCP_HTTP"):
        host = os.environ.get("HOUNDS_MCP_HOST", "127.0.0.1")
        port = int(os.environ.get("HOUNDS_MCP_PORT", "8790"))
        if not security.is_loopback_bind(host):
            if (os.environ.get("HOUNDS_MCP_ALLOW_REMOTE") or "").strip() != "1":
                sys.stderr.write("[hounds-mcp] REFUSING to listen on %s: the HTTP transport has no "
                                 "authentication, so anyone who can reach the port can read your "
                                 "estate's exposure data. Use 127.0.0.1 (+ an SSH tunnel / an "
                                 "authenticating reverse proxy), or set HOUNDS_MCP_ALLOW_REMOTE=1 "
                                 "to accept the risk.\n" % host)
                raise SystemExit(2)
            sys.stderr.write("!" * 72 + "\n[hounds-mcp] WARNING: HOUNDS_MCP_ALLOW_REMOTE=1 — the "
                             "UNAUTHENTICATED MCP endpoint on %s:%s is reachable from other hosts.\n"
                             % (host, port) + "!" * 72 + "\n")
        sys.stderr.write("[hounds-mcp] HTTP transport on http://%s:%s (remote-connector mode)\n" % (host, port))
        mcp.run(transport="http", host=host, port=port)
    else:
        mcp.run()
