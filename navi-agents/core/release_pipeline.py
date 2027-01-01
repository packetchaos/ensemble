"""Release pipeline — keep the pack ready before anyone logs in (AI Contract ▸ Release the Hounds).

One pipeline, in this order, each step waiting for the one before it:

  1. (after tagging only) wait N minutes, so Tenable has applied the tags the cycle just queued
  2. the changes-only sync (tools/nightly_sync.py: findings seen or changed since the last run, everything every N days), or
     the navi updates you pick — `navi config update assets`, `… vulns`, `navi config certificates`,
     `navi config software`, compliance, fixed, WAS … (core/cli_jobs.COMMANDS; one at a time —
     two syncs at once lock navi.db)
  3. `navi config optimize`          (navi's own SQL indexes)
  4. ⚡ Optimize for the Hounds      (core/hx_optimize: the Hounds' indexes + summary tables)
     … and, on a server with a fast disk, the fast copy (core/fastcopy.py)
  5. Release the Hounds              (core/release: every selected hound, so each page is already
                                      populated — hounds whose data is missing are skipped)

Two triggers, either or both:
  · daily  — "ready by" a time (server-local clock). The start time is worked out from how long the
             last pipeline took (+25 %, at least 30 min; 3 h before there is a last run), so the pack
             is ready at that time. If the server comes up after the start time but before the
             ready-by time, it starts at once. Or "start at" a time: a fixed start, for a maintenance
             window; a start missed while the server was down is made up within 12 h.
             This is the only schedule there is, on a laptop, a server of your own or one in a cloud:
             nothing outside the console has to be set up.
  · after tagging — at the end of every AI Contract cycle that applied tags, after the wait.
Plus "Run now" from the AI Contract page.

What it writes: navi.db (the syncs, navi's optimize, ⚡ Optimize's indexes / summaries) and the
page cache. It never writes to Tenable — no tags, ACR or sends. Saving the schedule / Run now need
confirm === true and a browser on this machine (the same rule as ⚡ Optimize).

The schedule and the run history are saved to CACHE_DIR/release_pipeline.json and resumed when the
server starts (resume()), so a restart does not drop the morning release. A daily run that a restart
cut off starts again.

  python3 -m core.release_pipeline status | nightly HH:MM | compliance off|weekly|nightly
"""
from core.errors import swallowed as _swallowed  # no silent excepts
import datetime as _dt
import json
import os
import sys
import threading
import time

from core import snapcache
from core.security import private_open as _popen

# navi update kinds offered, in the order they run (assets before vulns — navi's own order)
UPDATE_ORDER = ["assets", "vulns", "certificates", "software", "compliance", "fixed", "was",
                "agents", "routes", "paths", "plugins", "epss", "sla_calc"]
UPDATE_LABELS = {
    "assets": "Assets", "vulns": "Vulnerabilities", "certificates": "Certificates",
    "software": "Software", "compliance": "Compliance", "fixed": "Fixed (remediated)",
    "was": "WAS web apps", "agents": "Agents", "routes": "Routes", "paths": "Paths",
    "plugins": "Plugins", "epss": "EPSS scores", "sla_calc": "SLA verdicts (navi config sla calculate)",
}
DEFAULT_UPDATES = ["assets", "vulns", "certificates", "software"]
SYNCED = {"assets", "vulns", "certificates", "software", "compliance", "routes", "paths"}   # the changes-only sync covers these
COMPLIANCE = ("off", "weekly", "nightly")       # weekly = with each full sync
SYNC_MAX_S = 48 * 3600            # a first full sync of millions of assets
CATCH_UP_S = 12 * 3600            # a fixed start the server slept through
DEFAULT_EST_S = 3 * 3600          # before the first run: assume 3 h
MIN_LEAD_S = 30 * 60
MARGIN = 1.25
STEP_MAX_S = 6 * 3600             # a big tenant's vulns sync can take hours
IDLE_MAX_S = 3 * 3600             # wait at most this long for another navi job to finish
HISTORY_KEEP = 20

_LOCK = threading.Lock()
_STATE = {"status": "idle"}       # the running / last pipeline
_CANCEL = threading.Event()
_SCHED = {"thread": None, "stop": threading.Event()}


# ---------------------------------------------------------------- config
def _env_days():
    try:
        return max(0, min(28, int(float(os.environ.get("NAVI_FULL_SYNC_DAYS") or 7))))
    except (ValueError, OverflowError):
        return 7


def _int(v, lo, hi, default):
    try:
        return max(lo, min(hi, int(float(v))))
    except (TypeError, ValueError, OverflowError):
        return default


def default_config() -> dict:
    comp = (os.environ.get("NAVI_SYNC_COMPLIANCE") or "").strip().lower()
    return {"enabled": False,
            "sync": "changes",                                         # changes | pick (= updates)
            "full_days": _env_days(), "compliance": comp if comp in COMPLIANCE else "off",
            "threads": _int(os.environ.get("NAVI_SYNC_THREADS"), 1, 20, 10),
            "timing": "ready", "start_at": "02:00",                    # ready (by ready_by) | start (at start_at)
            "daily": True, "ready_by": "07:00", "days": "every",       # every | weekdays
            "after_tagging": False, "wait_minutes": 30,
            "updates": list(DEFAULT_UPDATES),
            "navi_optimize": True, "hx_optimize": True,
            "release": True, "approve_downloads": False, "skip": []}    # hounds left out (else every one that can run)


def _hhmm(v, default="07:00"):
    try:
        h, m = str(v).strip().split(":")[:2]
        h, m = int(h), int(m)
        if 0 <= h <= 23 and 0 <= m <= 59:
            return "%02d:%02d" % (h, m)
    except (ValueError, AttributeError):
        pass
    return default


def _bool(v):
    return v is True or (isinstance(v, str) and v.strip().lower() in ("1", "true", "yes", "on")) or v == 1


def normalize(cfg) -> dict:
    """A clean config from whatever the page / file sent (unknown kinds dropped, numbers clamped)."""
    d = default_config()
    c = cfg if isinstance(cfg, dict) else {}
    for k in ("enabled", "daily", "after_tagging", "navi_optimize", "hx_optimize", "release",
              "approve_downloads"):
        if k in c:
            d[k] = _bool(c[k])
    if c:                               # a schedule saved before build 583 keeps the syncs it picked
        d["sync"] = "changes" if str(c.get("sync") or "").strip().lower() == "changes" else "pick"
    d["timing"] = "start" if str(c.get("timing") or "").strip().lower() == "start" else "ready"
    d["start_at"] = _hhmm(c.get("start_at", d["start_at"]), "02:00")
    d["full_days"] = _int(c.get("full_days"), 0, 28, d["full_days"])
    d["threads"] = _int(c.get("threads"), 1, 20, d["threads"])
    if str(c.get("compliance") or "").strip().lower() in COMPLIANCE:
        d["compliance"] = str(c["compliance"]).strip().lower()
    d["ready_by"] = _hhmm(c.get("ready_by", d["ready_by"]))
    d["days"] = "weekdays" if str(c.get("days") or "").strip().lower() == "weekdays" else "every"
    try:
        d["wait_minutes"] = max(0, min(720, int(float(c.get("wait_minutes", d["wait_minutes"])))))
    except (TypeError, ValueError, OverflowError):
        pass
    if isinstance(c.get("updates"), list):
        want = {str(x).strip().lower() for x in c["updates"]}
        d["updates"] = [k for k in UPDATE_ORDER if k in want]
    if isinstance(c.get("skip"), list):
        d["skip"] = sorted({str(a).strip() for a in c["skip"] if str(a).strip()})[:100]
    return d


def _path():
    return os.path.join(snapcache.CACHE_DIR, "release_pipeline.json")


def _read():
    try:
        with open(_path(), encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _write(d):
    os.makedirs(snapcache.CACHE_DIR, exist_ok=True)
    tmp = _path() + ".tmp"
    with _popen(tmp, "w", encoding="utf-8") as f:
        json.dump(d, f, indent=1, default=str)
    os.replace(tmp, _path())


def config() -> dict:
    return normalize(_read().get("config"))


def save_config(cfg) -> dict:
    """Persist the schedule and start / stop the daily scheduler to match it."""
    c = normalize(cfg)
    with _LOCK:
        d = _read()
        d["config"] = c
        if c["timing"] == "start":      # saving at 10:00 a schedule that starts at 02:00 doesn't start one now
            d["last_slot"] = _slot_key(_last_start(c, _dt.datetime.now()))
        _write(d)
    if c["enabled"] and c["daily"]:
        scheduler_start()
    else:
        scheduler_stop()
    return c


def history() -> list:
    h = _read().get("history")
    return [e for e in h if isinstance(e, dict)] if isinstance(h, list) else []


def _record(entry, slot=None):
    with _LOCK:
        d = _read()
        h = d.get("history") if isinstance(d.get("history"), list) else []
        h = [x for x in h if x.get("id") != entry.get("id")]
        h.insert(0, entry)
        d["history"] = h[:HISTORY_KEEP]
        if slot:
            d["last_slot"] = slot
        d.pop("active", None)
        _write(d)


# ---------------------------------------------------------------- timing
def sync_state() -> dict:
    """What tools/nightly_sync.py wrote beside navi.db: last_full, last_run."""
    try:
        from core import db
        with open(os.path.join(os.path.dirname(os.path.abspath(db.landing_path())), "sync_state.json"), encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError, TypeError):
        return {}


def sync_plan(state, now, want_full, full_days=7):
    """What tools/nightly_sync.py fetches: ('full', None) or ('changes', since)."""
    days = min(max(full_days, 0), 28)               # a full sync reaches back 30 days
    last, since = state.get("last_full"), state.get("since")
    if want_full or not last or not since or not (0 <= now - last < days * 86400 - 3600):
        return "full", None
    return "changes", int(since) - 3600             # the last hour again: free, and it closes any gap


def full_due(c, at=None) -> bool:
    """Will a changes-only sync that starts at `at` be a full one?"""
    return sync_plan(sync_state(), at if at is not None else time.time(), False, c["full_days"])[0] == "full"


def estimate_s(cfg=None, at=None) -> int:
    """How long the pipeline takes: the last finished run that did the updates (+25 %), at least
    30 min; 3 h before there is one. A full sync takes far longer than a changes-only one, so each is
    judged by the last run of its own kind when there is one."""
    c = cfg or config()
    try:
        if c["sync"] == "changes":
            kind = "full" if full_due(c, at) else "changes"
            for e in history():
                if e.get("status") in ("done", "error") and e.get("total_s") and e.get("synced") == kind:
                    return int(max(MIN_LEAD_S, (float(e["total_s"]) - float(e.get("wait_s") or 0)) * MARGIN))
            if kind == "full" and history() and all(e.get("synced") == "changes" for e in history()):
                return DEFAULT_EST_S                # only small runs to go by
        for e in history():
            if e.get("status") in ("done", "error") and e.get("total_s") and e.get("trigger") != "after_tagging":
                return int(max(MIN_LEAD_S, float(e["total_s"]) * MARGIN))
        for e in history():
            if e.get("status") in ("done", "error") and e.get("total_s"):
                return int(max(MIN_LEAD_S, (float(e["total_s"]) - float(e.get("wait_s") or 0)) * MARGIN))
    except (TypeError, ValueError, OverflowError):      # a hand-edited / damaged history entry
        pass
    return DEFAULT_EST_S


def _slot_key(ready_dt):
    return ready_dt.strftime("%Y-%m-%d %H:%M")


def _last_start(c, now_dt):
    """The latest fixed start that has passed."""
    h, m = (int(x) for x in c["start_at"].split(":"))
    for back in range(0, 9):
        day = (now_dt - _dt.timedelta(days=back)).date()
        at = _dt.datetime(day.year, day.month, day.day, h, m)
        if at <= now_dt and not (c["days"] == "weekdays" and day.weekday() >= 5):
            return at
    return now_dt                       # not reached: nine days hold a weekday


def next_run(cfg=None, now=None):
    """(start_epoch, ready_by_datetime) of the next daily run, or (None, None). If today's start
    time has passed but the ready-by time has not — and today's run hasn't started — start now."""
    c = cfg or config()
    if not (c["enabled"] and c["daily"]):
        return None, None
    now_dt = _dt.datetime.fromtimestamp(now if now is not None else time.time())
    done_slot = _read().get("last_slot")
    if c["timing"] == "start":
        h, m = (int(x) for x in c["start_at"].split(":"))
        last = _last_start(c, now_dt)
        if _slot_key(last) != done_slot and now_dt - last < _dt.timedelta(seconds=CATCH_UP_S):
            return now_dt.timestamp(), last
        for add in range(0, 9):
            day = (now_dt + _dt.timedelta(days=add)).date()
            at = _dt.datetime(day.year, day.month, day.day, h, m)
            if at > now_dt and not (c["days"] == "weekdays" and day.weekday() >= 5):
                return at.timestamp(), at
        return None, None
    h, m = (int(x) for x in c["ready_by"].split(":"))
    for add in range(0, 9):
        day = (now_dt + _dt.timedelta(days=add)).date()
        if c["days"] == "weekdays" and day.weekday() >= 5:
            continue
        ready = _dt.datetime(day.year, day.month, day.day, h, m)
        if ready <= now_dt or _slot_key(ready) == done_slot:
            continue
        start = ready.timestamp() - estimate_s(c, ready.timestamp())             # real seconds, so a DST change keeps the lead
        return max(start, now_dt.timestamp()), ready
    return None, None


# ---------------------------------------------------------------- the run
def state() -> dict:
    with _LOCK:
        return json.loads(json.dumps(_STATE, default=str))


def _set_step(i, **kw):
    with _LOCK:
        _STATE["steps"][i].update(kw)


def _sleep(sec):
    """Sleep in short slices; False when cancelled."""
    end = time.time() + sec
    while time.time() < end:
        if _CANCEL.wait(min(5.0, max(0.0, end - time.time()))):
            return False
    return not _CANCEL.is_set()


def _wait_idle(i):
    """Wait for any other navi / ⚡ Optimize job to finish (they share navi.db's write lock)."""
    from core import cli_jobs
    t0 = time.time()
    while time.time() - t0 < IDLE_MAX_S:
        busy = cli_jobs.running()
        if not busy:
            return True
        _set_step(i, note="waiting for %s to finish" % (busy[0].get("label") or "another navi job"))
        if not _sleep(10):
            return False
    return False


def writing() -> bool:
    """A run is at work on navi.db: everything before the last step, Run the Ensemble, which only reads."""
    with _LOCK:
        return _STATE.get("status") == "running" and any(
            s.get("status") in ("pending", "running") and s["key"] != "release" for s in _STATE.get("steps") or [])


def _follow_job(i, r, max_s=STEP_MAX_S):
    """Poll a console job to the end; (ok, note)."""
    from core import cli_jobs
    job = (r or {}).get("job") or {}
    jid = job.get("id")
    if not (r or {}).get("ok") or jid is None:
        return False, str((r or {}).get("error") or "could not start")
    _set_step(i, job=jid, log=job.get("log"), note="")
    cli_jobs.note(jid, "started by Automation Station ▸ Run the Ensemble (run %s, trigger: %s)"
                  % (_STATE.get("id"), _STATE.get("trigger")))
    t0 = time.time()
    while time.time() - t0 < max_s:
        j = (cli_jobs.poll(jid, since=10 ** 9) or {}).get("job") or {}
        if j.get("status") != "running":
            rc = j.get("returncode")
            if j.get("status") == "done":
                return True, ""
            return False, "exit %s%s" % (rc, _last_line(cli_jobs, jid))
        if _CANCEL.is_set():
            if j.get("kind") == "hx_optimize":
                cli_jobs.cancel(jid)
            return False, "cancelled (the navi command itself runs to its end)"
        time.sleep(2)
    return False, "still running after %d h — moved on" % (max_s // 3600)


def _last_line(cli_jobs, jid):
    """' — <navi's last meaningful output line>' for a failed step's note, so the schedule's
    history says WHY a sync failed (no keys, 401, no navi.db …) instead of just the exit code."""
    try:
        j = (cli_jobs.poll(jid, since=0) or {}).get("job") or {}
        for ln in reversed(j.get("lines") or []):
            t = " ".join(str(ln).split())
            if t and not t.startswith(("cwd:", "audit log:", "started by ", "== sync finished")):
                return " — " + t[:200]
    except Exception as _e:
        _swallowed(_e)
    return ""


def _exclusive(i, fn):
    """Run fn() holding cli_jobs.CHAIN_LOCK — the AI Contract's own navi update chain takes it
    too, so its syncs and ours never run at once (two syncs lock navi.db)."""
    from core import cli_jobs
    t0 = time.time()
    while not cli_jobs.CHAIN_LOCK.acquire(timeout=5):
        if _CANCEL.is_set():
            return False, "cancelled"
        if time.time() - t0 > IDLE_MAX_S:
            return False, "Automation Station's navi update is still running — skipped"
        _set_step(i, note="waiting for Automation Station's navi update to finish")
    try:
        return fn()
    finally:
        cli_jobs.CHAIN_LOCK.release()


def _blocked_hounds(pl):
    out = set()
    for ch in pl.get("preflight") or []:
        if not ch.get("ok") and ch.get("level") == "block":
            out.update(ch.get("hounds") or [])
    return out


def _do_release(i, c):
    from core import release
    st = release.state()
    mine = st.get("status") != "running"            # only cancel a release this pipeline started
    if mine:
        pl = release.plan(True if c["approve_downloads"] else None)
        runnable = [it["agent"] for it in pl["items"] if it.get("run")]
        want = [a for a in runnable if a not in c["skip"]]
        blocked = _blocked_hounds(pl)
        agents = [a for a in want if a not in blocked]
        if not agents:
            return False, "no specialist can run (navi.db is missing the data they need)"
        r = release.start(True if c["approve_downloads"] else None, agents=agents)
        if not r.get("ok"):
            return False, str(r.get("error") or "release did not start")
        note = "%d hound(s)" % len(agents) + (" · %d skipped — missing data" % len(blocked & set(want))
                                               if blocked & set(want) else "")
        _set_step(i, note=note)
    t0 = time.time()
    while time.time() - t0 < 12 * 3600:
        st = release.state()
        if st.get("status") != "running":
            items = st.get("items") or []
            done = sum(1 for x in items if x.get("status") == "done")
            errs = sum(1 for x in items if x.get("status") == "error")
            msg = "%d populated" % done + (" · %d failed" % errs if errs else "")
            return st.get("status") == "done" and not errs, msg
        if _CANCEL.is_set():
            if mine:
                release.cancel()
            return False, "cancelled"
        time.sleep(5)
    return False, "release still running after 12 h"


def _unfinished() -> bool:
    from core import db, fastcopy
    return os.path.exists(fastcopy.incomplete(db.landing_path()))


def _sync(i, c, full):
    """The changes-only sync, as a console job."""
    from core import cli_jobs
    before = int(time.time())
    ok, note = _follow_job(i, cli_jobs.start_sync(full=full, full_days=c["full_days"], compliance=c["compliance"],
                                                  threads=c["threads"]), SYNC_MAX_S)
    last = sync_state().get("last_run") or {}
    if float(last.get("started") or 0) >= before:
        with _LOCK:
            _STATE["synced"] = last.get("mode")
        note = {"full": "everything", "changes": "what changed"}.get(last.get("mode"), "") + note
    return ok, note


def _fast_copy(i):
    from core import cli_jobs, fastcopy

    def go(emit, live, cancel):
        while True:
            r = fastcopy.refresh(emit=emit, live=live, cancel=cancel)
            if not r.get("busy"):
                break
            live("waiting: " + r["error"])
            if cancel.wait(10):
                return {"cancelled": True}
        emit("Nothing changed since the last copy." if r.get("unchanged") else "Done." if r["ok"] else "Not copied: %s" % r["error"])
        return r
    return _follow_job(i, cli_jobs.start_task("Copy navi.db to the fast disk", "fast_copy", go))


def _steps(c, wait_s):
    s = []
    if wait_s:
        s.append({"key": "wait", "label": "Wait %d min for Tenable to apply the new tags" % (wait_s // 60)})
    if c["sync"] == "changes":
        s.append({"key": "sync", "label": "navi sync — what changed in Tenable"})
    for k in c["updates"]:
        if c["sync"] == "changes" and k in SYNCED:
            continue
        s.append({"key": "update:" + k, "label": "navi sync — " + UPDATE_LABELS.get(k, k)})
    if c["navi_optimize"]:
        s.append({"key": "navi_optimize", "label": "navi config optimize"})
    if c["hx_optimize"]:
        s.append({"key": "hx_optimize", "label": "⚡ Optimize for the Ensemble"})
    from core import fastcopy
    if s and s[-1]["key"] != "wait" and fastcopy.fast_dir():
        s.append({"key": "fast_copy", "label": "Copy navi.db to the fast disk"})
    if c["release"]:
        s.append({"key": "release", "label": "Run the Ensemble"})
    return s


def _run(c, trigger, wait_s, slot, full=False):
    from core import cli_jobs, navi_cli
    with _LOCK:
        steps = _STATE["steps"]
    navi_ok = navi_cli.navi_available()
    all_ok = True
    for i, st in enumerate(steps):
        if _CANCEL.is_set():
            _set_step(i, status="cancelled")
            continue
        t0 = time.time()
        _set_step(i, status="running", started=t0)
        k = st["key"]
        try:
            if k == "wait":
                ok, note = _sleep(wait_s), ""
            elif k.startswith("update:") or k in ("sync", "navi_optimize"):
                blocked = cli_jobs.sample_block_reason()
                if blocked:
                    ok, note = False, "skipped — " + blocked
                elif not navi_ok:
                    ok, note = False, "skipped — navi CLI not found"
                else:
                    def _navi_step(i=i, k=k):
                        if not _wait_idle(i):
                            return False, "another navi job is still running — skipped"
                        if k == "sync":
                            return _sync(i, c, full)
                        if k == "navi_optimize":
                            return _follow_job(i, cli_jobs.start_optimize())
                        # summaries are refreshed by the ⚡ Optimize step, not after each sync
                        return _follow_job(i, cli_jobs.start_update(k.split(":", 1)[1], refresh_summaries=False))
                    ok, note = _exclusive(i, _navi_step)
            elif k == "hx_optimize":
                from core import hx_optimize

                def _hx_step(i=i):
                    if not _wait_idle(i):
                        return False, "another navi job is still running — skipped"
                    r = hx_optimize.run()
                    return _follow_job(i, r) if r.get("ok") else (False, str(r.get("error") or "refused"))
                ok, note = _exclusive(i, _hx_step)
            elif k == "fast_copy":
                ok, note = _fast_copy(i) if _wait_idle(i) else (False, "another navi job is still running — skipped")
            elif k == "release" and c["sync"] == "changes" and _unfinished():
                # navi empties its tags before an asset sync: pages made now would lose them
                ok, note = False, "skipped — the sync didn't finish, so the pages from the last run stay"
            elif k == "release":
                ok, note = _do_release(i, c)
            else:
                ok, note = False, "unknown step"
        except Exception as e:                      # one failed step never stops the rest
            ok, note = False, "%s: %s" % (type(e).__name__, e)
        all_ok = all_ok and ok
        _set_step(i, status=("done" if ok else ("cancelled" if _CANCEL.is_set() else "error")),
                  sec=round(time.time() - t0, 1), note=note or "")
    with _LOCK:
        _STATE["finished"] = time.time()
        _STATE["total_s"] = round(_STATE["finished"] - _STATE["started"], 1)
        _STATE["status"] = "cancelled" if _CANCEL.is_set() else ("done" if all_ok else "error")
        entry = json.loads(json.dumps(_STATE, default=str))
    try:
        from core import cli_jobs
        rl = cli_jobs.write_run_log(entry)
        if rl:
            entry["log"] = rl
            with _LOCK:
                _STATE["log"] = rl
    except Exception as _e:
        _swallowed(_e)
    _record(entry, slot)


def start(trigger="manual", wait_s=0, cfg=None, slot=None, full=False) -> dict:
    """Start the pipeline on its own thread (or report the one running). full: a full sync this time."""
    c = normalize(cfg) if cfg is not None else config()
    steps = _steps(c, int(wait_s or 0))
    if not steps:
        return {"ok": False, "error": "nothing to run — pick at least one update, optimize or the release"}
    with _LOCK:
        if _STATE.get("status") == "running":
            return {"ok": True, "already_running": True, "state": json.loads(json.dumps(_STATE, default=str))}
        _CANCEL.clear()
        _STATE.clear()
        _STATE.update({"id": time.strftime("%Y%m%d-%H%M%S"), "status": "running", "trigger": trigger,
                       "started": time.time(), "finished": None, "wait_s": int(wait_s or 0),
                       "slot": slot, "steps": [dict(s, status="pending") for s in steps]})
        if trigger == "daily":          # until _record(): a restart that cuts this run off starts it again
            d = _read()
            d["active"] = {"started": _STATE["started"], "tries": int((d.get("active") or {}).get("tries") or 0) + 1}
            _write(d)
    threading.Thread(target=_run, args=(c, trigger, int(wait_s or 0), slot, bool(full)),
                     name="release-pipeline", daemon=True).start()
    return {"ok": True, "state": state()}


def cancel() -> bool:
    with _LOCK:
        if _STATE.get("status") != "running":
            return False
    _CANCEL.set()
    return True


def after_cycle(applied=True) -> dict:
    """Called at the end of an AI Contract cycle — starts the pipeline when 'after tagging' is on."""
    c = config()
    if not (c["enabled"] and c["after_tagging"]):
        return {"skipped": "after-tagging release is off"}
    if not applied:
        return {"skipped": "the cycle wrote nothing (plan only)"}
    r = start("after_tagging", wait_s=c["wait_minutes"] * 60, cfg=c)
    return {"started": bool(r.get("ok")) and not r.get("already_running"),
            "already_running": bool(r.get("already_running")), "error": r.get("error")}


# ---------------------------------------------------------------- daily scheduler
def _sched_loop(stop):
    while not stop.is_set():
        try:
            c = config()
            if not (c["enabled"] and c["daily"]):
                break
            t, ready = next_run(c)
            if t is not None and time.time() >= t and state().get("status") != "running":
                slot = _slot_key(ready)
                with _LOCK:                          # claim the slot first: one run per ready-by
                    d = _read()
                    d["last_slot"] = slot
                    _write(d)
                start("daily", cfg=c, slot=slot)
        except Exception as _e:
            _swallowed(_e)
        stop.wait(20)


def scheduler_start() -> dict:
    t = _SCHED["thread"]
    if t is not None and t.is_alive() and not _SCHED["stop"].is_set():
        return {"running": True}
    ev = threading.Event()
    _SCHED["stop"] = ev
    t = threading.Thread(target=_sched_loop, args=(ev,), name="release-pipeline-scheduler", daemon=True)
    _SCHED["thread"] = t
    t.start()
    return {"running": True}


def scheduler_stop() -> dict:
    _SCHED["stop"].set()
    return {"running": False}


def scheduler_running() -> bool:
    t = _SCHED["thread"]
    return bool(t is not None and t.is_alive() and not _SCHED["stop"].is_set())


def resume() -> dict:
    """Server start: bring the daily schedule back, and a daily run that the restart cut off."""
    c = config()
    if c["enabled"] and c["daily"]:
        a = _read().get("active") or {}
        if a and time.time() - float(a.get("started") or 0) < CATCH_UP_S and int(a.get("tries") or 0) < 3:
            start("daily", cfg=c)
        elif a:
            with _LOCK:
                d = _read()
                d.pop("active", None)
                _write(d)
        return scheduler_start()
    return {"running": False}


def status() -> dict:
    c = config()
    t, ready = next_run(c)
    h = history()
    at = ready.timestamp() if ready else time.time()
    est, ss = estimate_s(c, at), sync_state()
    return {"config": c, "state": state(), "scheduler": scheduler_running(),
            "next_start": t, "ready_by_at": ready.timestamp() if ready else None,
            "estimate_s": est, "estimate_basis": "first-run guess (3 h)" if est == DEFAULT_EST_S else "last run + 25 %",
            "next_full": full_due(c, t or time.time()), "last_full": ss.get("last_full"), "last_sync": ss.get("last_run"),
            "last": h[0] if h else None, "history": h[:10],
            "update_kinds": [{"key": k, "label": UPDATE_LABELS[k], "synced": k in SYNCED} for k in UPDATE_ORDER],
            "server_time": time.time(), "tz": time.strftime("%Z")}


def describe() -> str:
    c = config()
    if not (c["enabled"] and c["daily"]):
        return "No nightly sync is scheduled. Turn it on in Automation Station, under Run the Ensemble."
    t, _ready = next_run(c)
    what = ("what changed, everything every %d days, compliance %s" % (c["full_days"], c["compliance"])
            if c["sync"] == "changes" else ", ".join(c["updates"]) or "no sync")
    return "Nightly run: next start %s %s (%s)." % (
        time.strftime("%a %d %b %H:%M", time.localtime(t)) if t else "not set", time.strftime("%Z"), what)


def main(argv) -> int:
    """For a server's setup and its `ensemble` command. The console reads the saved schedule each time,
    but only starts one that was off when it starts itself."""
    if argv == ["status"]:
        pass
    elif len(argv) == 2 and argv[0] == "nightly" and _hhmm(argv[1], ""):
        if _read().get("config"):
            print("A schedule is already saved: change it in Automation Station.")
        else:
            save_config(dict(default_config(), enabled=True, timing="start", start_at=argv[1], release=False))
            scheduler_stop()
    elif len(argv) == 2 and argv[0] == "compliance" and argv[1] in COMPLIANCE:
        save_config(dict(config(), compliance=argv[1]))
        scheduler_stop()
    else:
        print("usage: python3 -m core.release_pipeline status | nightly HH:MM | compliance off|weekly|nightly")
        return 2
    print(describe())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
