"""Build 583 — the nightly sync is set in Automation Station and run by the console, on any server.
Run: python3 tests/test_schedule_sync_583.py"""
import datetime as dt
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
TMP = tempfile.mkdtemp(prefix="ss583-")
LAND, FAST, NAVI, LOG = (os.path.join(TMP, x) for x in ("land", "fast", "navi", "log"))
os.makedirs(LAND)
os.makedirs(FAST)
for k in [k for k in os.environ if k.startswith(("NAVI_", "HOUNDS_"))]:
    del os.environ[k]
os.environ.update(NAVI_DB_PATH=os.path.join(LAND, "navi.db"), NAVI_BIN=NAVI, NAVI_CACHE_DIR=os.path.join(TMP, "cache"),
                  HOUNDS_CONFIG=os.path.join(TMP, "cfg.json"), NAVI_JOB_LOG_DIR=os.path.join(TMP, "jobs"), LOG=LOG,
                  NAVI_SYNC_RETRY_S="0.01", NAVI_FAST_WAIT_S="0.05", NAVI_FAST_SAME_DISK="1")
# a stand-in for navi: empties `tags` before an asset sync, records finished exports in `diff`, always exits 0
with open(NAVI, "w") as f:
    f.write("#!%s\n" % sys.executable + r'''
import os, sqlite3, sys
a = sys.argv[1:]
open(os.environ["LOG"], "a").write(" ".join(a) + "\n")
c = sqlite3.connect("navi.db")
c.executescript("""CREATE TABLE IF NOT EXISTS diff(update_id integer primary key, timestamp, days, update_type, exid);
CREATE TABLE IF NOT EXISTS assets(uuid text primary key, hostname text, ip_address text);
CREATE TABLE IF NOT EXISTS vulns(finding_id text primary key, asset_uuid text, plugin_id text, state text, severity text, last_found text);""")
bad = os.path.exists(os.path.join(os.path.dirname(os.environ["LOG"]), "bad"))
if a[:2] == ["config", "update"] and a[2] in ("assets", "full"):
    c.execute("DROP TABLE IF EXISTS tags")
    if not bad:
        c.execute("CREATE TABLE tags(tag_id integer primary key, asset_uuid text, tag_key text, tag_value text)")
        c.execute("INSERT OR REPLACE INTO assets VALUES('1','h','ip')")
        c.execute("INSERT INTO diff(update_type) VALUES('Asset Update')")
if a[:2] == ["config", "update"] and a[2] in ("vulns", "full") and not bad:
    c.execute("INSERT INTO diff(update_type) VALUES('Vuln update')")
c.commit()
''')
os.chmod(NAVI, 0o755)
sqlite3.connect(os.path.join(LAND, "navi.db")).close()

from core import cli_jobs, db, fastcopy, release, release_pipeline as rp  # noqa: E402
fails = []


def check(c, m):
    print(("PASS " if c else "FAIL ") + m)
    if not c:
        fails.append(m)


def wait():
    for _ in range(1200):
        if rp.state().get("status") != "running":
            return rp.state()
        time.sleep(0.05)
    raise SystemExit("FAIL the run never ended: %s" % rp.state())


def go(cfg, **kw):
    open(LOG, "w").close()
    r = rp.start(cfg=cfg, **kw)
    assert r.get("ok"), r
    s = wait()
    with open(LOG) as f:
        return s, f.read().splitlines()


rp._sleep = lambda s: True               # don't wait 10 s for another job
asked = []
rp._do_release = lambda i, c: (asked.append(1) or True, "")

# ---- the settings
c = rp.config()
check(c["sync"] == "changes" and not c["enabled"], "nothing saved: what changed is offered, and nothing is scheduled")
old = rp.normalize({"enabled": True, "updates": ["assets", "vulns"], "ready_by": "06:00"})
check(old["sync"] == "pick" and old["timing"] == "ready" and [s["key"] for s in rp._steps(old, 0)][:2] == ["update:assets", "update:vulns"],
      "a schedule saved before this build runs exactly what it ran")
n = rp.normalize({"sync": "changes", "full_days": "99", "threads": "x", "compliance": "rm", "start_at": "25:00", "timing": "start"})
check((n["full_days"], n["threads"], n["compliance"], n["start_at"]) == (28, 10, "off", "02:00"), "odd values are brought into range")
base = dict(rp.default_config(), updates=["assets", "certificates", "fixed"], navi_optimize=False)
check([s["key"] for s in rp._steps(rp.normalize(base), 0)] == ["sync", "update:fixed", "hx_optimize", "release"],
      "what the sync already brings isn't fetched twice")

# ---- a run
s, calls = go(dict(base, threads=4, compliance="weekly", hx_optimize=False))
check(s["status"] == "done" and s["synced"] == "full" and calls[0] == "config update full --threads 4" and "config update compliance" in calls,
      "the first run syncs everything, with the page's settings %s %s" % (calls, s["steps"]))
check("config update fixed" in calls and asked, "the extra sync and the Ensemble follow")
s, calls = go(dict(base, compliance="weekly", hx_optimize=False))
check(s["synced"] == "changes" and any("--since" in x for x in calls) and "config update compliance" not in calls,
      "the next one fetches what changed, without weekly compliance")
s, calls = go(dict(base, hx_optimize=False), full=True)
check(s["synced"] == "full", "Run now with a full sync")
check(s["steps"][0]["note"].startswith("everything") and os.path.exists(os.path.join(cli_jobs.log_dir(), os.path.basename(s["steps"][0]["log"]))),
      "the step says what was fetched and keeps its log")

# ---- a failed sync leaves the last good pages
asked.clear()
open(os.path.join(TMP, "bad"), "w").close()
s, _ = go(dict(base, updates=[], hx_optimize=False))
st = {x["key"]: x for x in s["steps"]}
check(st["sync"]["status"] == "error" and "did not arrive" in st["sync"]["note"], "a failed sync says why: %s" % st["sync"]["note"][:90])
check(st["release"]["status"] == "error" and not asked, "and pages aren't rebuilt from a database without its tags")
os.remove(os.path.join(TMP, "bad"))

# ---- with a fast disk
os.environ["NAVI_FAST_DIR"] = FAST
s, _ = go(dict(base, updates=[], hx_optimize=False))
check([x["key"] for x in s["steps"]] == ["sync", "fast_copy", "release"] and s["status"] == "done" and fastcopy.is_fast(db.db_path()),
      "the fast copy is made before the pages are %s" % [(x["key"], x["note"]) for x in s["steps"]])
with rp._LOCK:
    keep = dict(rp._STATE)
    rp._STATE.update(status="running", steps=[{"key": "sync", "status": "done"}, {"key": "fast_copy", "status": "pending"}, {"key": "release", "status": "pending"}])
check(rp.writing() and fastcopy._jobs_running(), "no second copy starts between two steps")
with rp._LOCK:
    rp._STATE["steps"][1]["status"] = "done"
check(not rp.writing(), "building the pages doesn't hold up a copy")
with rp._LOCK:
    rp._STATE.clear()
    rp._STATE.update(keep)
del os.environ["NAVI_FAST_DIR"]

# ---- two syncs at once: the second waits
import fcntl  # noqa: E402
lk = open(fastcopy.sync_lock(db.landing_path()), "a")
fcntl.flock(lk, fcntl.LOCK_EX)
open(LOG, "w").close()
rp.start(cfg=dict(base, updates=[], hx_optimize=False, release=False))
time.sleep(2)
check(rp.state()["status"] == "running" and not os.path.getsize(LOG), "a sync started on the server by hand is waited for")
lk.close()
check(wait()["status"] == "done", "then it runs")


# ---- when it starts
def ts(*a):
    return dt.datetime(*a).timestamp()


rp.scheduler_start = lambda: {"running": True}
sched = dict(base, enabled=True, timing="start", start_at="02:00")
c = rp.save_config(sched)
t, _ = rp.next_run(c)
check(t > time.time() and dt.datetime.fromtimestamp(t).strftime("%H:%M") == "02:00", "saving it doesn't start a run that day")


def slot(v):
    d = rp._read()
    d["last_slot"] = v
    rp._write(d)


slot("2027-03-02 02:00")
check(rp.next_run(c, ts(2027, 3, 2, 12, 0))[0] == ts(2027, 3, 3, 2, 0), "tomorrow at 02:00")
check(rp.next_run(c, ts(2027, 3, 3, 9, 0)) == (ts(2027, 3, 3, 9, 0), dt.datetime(2027, 3, 3, 2, 0)), "down at 02:00, up at 09:00 → it runs at 09:00")
check(rp.next_run(c, ts(2027, 3, 3, 15, 0))[0] == ts(2027, 3, 4, 2, 0), "up at 15:00 → it waits for the night")
w = dict(c, days="weekdays")
slot("2027-03-05 02:00")                 # a Friday
check(rp.next_run(w, ts(2027, 3, 5, 12, 0))[0] == ts(2027, 3, 8, 2, 0), "weekdays: Friday → Monday")

# ---- ready by: a full sync is given the time a full one takes
d = rp._read()
d["history"] = [{"status": "done", "total_s": 3600, "synced": "changes", "trigger": "daily"}, {"status": "done", "total_s": 36000, "synced": "full", "trigger": "daily"}]
rp._write(d)
now, sp = time.time(), os.path.join(LAND, "sync_state.json")


def est(days_ago):
    with open(sp, "w") as f:
        json.dump({"last_full": now - days_ago * 86400, "since": now - 86400}, f)
    return rp.estimate_s(rp.normalize(base), now)


check((est(1), est(7)) == (4500, 45000), "1 h 15 for what changed, 12 h 30 on the night everything is due")

# ---- a restart in the middle of a nightly run
began = []
rp.start, real = (lambda *a, **k: began.append(a)), rp.start
d = rp._read()
d["active"] = {"started": time.time() - 600, "tries": 1}
rp._write(d)
rp.resume()
check(began == [("daily",)], "a run the restart cut off starts again")
d["active"]["tries"] = 3
rp._write(d)
rp.resume()
check(len(began) == 1 and "active" not in rp._read(), "but not for ever")
rp.start = real
go(dict(base, updates=[], hx_optimize=False, release=False), trigger="daily")
check("active" not in rp._read(), "a finished run leaves nothing to start again")


# ---- the command a server's setup uses
def cli(*a, fresh=None):
    e = dict(os.environ, **({"NAVI_CACHE_DIR": fresh} if fresh else {}))
    r = subprocess.run([sys.executable, "-m", "core.release_pipeline", *a], cwd=ROOT, env=e, capture_output=True, text=True, timeout=60)
    return r.returncode, r.stdout + r.stderr


new = os.path.join(TMP, "new")
check("No nightly sync" in cli("status", fresh=new)[1], "a server without a schedule says so")
rc, out = cli("nightly", "02:00", fresh=new)
check(rc == 0 and "next start" in out and "02:00" in out, "setup turns it on: " + out.strip())
check("already saved" in cli("nightly", "05:00", fresh=new)[1] and "02:00" in cli("status", fresh=new)[1], "and never changes one that's there")
check("compliance weekly" in cli("compliance", "weekly", fresh=new)[1] and cli("compliance", "maybe", fresh=new)[0] == 2, "compliance from the command line")
check("No nightly sync" not in cli("status", fresh=new)[1], "which leaves the schedule on")
print()
print("%d failure(s)" % len(fails) if fails else "ALL PASS")
sys.exit(1 if fails else 0)
