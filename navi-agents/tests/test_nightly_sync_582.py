"""Build 582 — the nightly sync fetches what changed, and never trusts navi's exit code.
Run: python3 tests/test_nightly_sync_582.py"""
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix="ns582-")
LAND, FAST = os.path.join(TMP, "land"), os.path.join(TMP, "fast")
os.makedirs(LAND)
os.makedirs(FAST)
DB, NAVI = os.path.join(LAND, "navi.db"), os.path.join(TMP, "navi")
fails = []


def check(c, m):
    print(("PASS " if c else "FAIL ") + m)
    if not c:
        fails.append(m)


# a stand-in with navi's real habits: it exits 0 whatever happens, empties `tags` before an asset
# export, records only finished exports in `diff`, and repeats "Error occurred" for ever
with open(NAVI, "w") as f:
    f.write("#!%s\n" % sys.executable + r'''
import json, os, sqlite3, sys
a = sys.argv[1:]
open(os.environ["LOG"], "a").write(json.dumps(a) + "\n")
todo = json.loads(os.environ.get("FAIL", "{}"))
c = sqlite3.connect("navi.db")
c.executescript("""CREATE TABLE IF NOT EXISTS diff(update_id integer primary key, timestamp, days, update_type, exid);
CREATE TABLE IF NOT EXISTS assets(uuid text primary key, hostname text, ip_address text);
CREATE TABLE IF NOT EXISTS vulns(finding_id text primary key, asset_uuid text, plugin_id text, state text, severity text, last_found text);""")
def done(k):
    c.execute("INSERT INTO diff(timestamp,update_type) VALUES(1,?)", (k,))
def once(k):
    p = os.path.join(os.path.dirname(os.environ["LOG"]), "once-" + k)
    if todo.get(k) == "once" and os.path.exists(p): return None
    if todo.get(k) == "once": open(p, "w").close()
    return todo.get(k)
def assets():
    c.execute("DROP TABLE IF EXISTS tags"); c.commit()
    if once("assets"): print("You may not be authorized or your keys are invalid"); return
    c.execute("CREATE TABLE tags(tag_id integer primary key, asset_uuid text, tag_key text, tag_value text)")
    c.executemany("INSERT OR REPLACE INTO assets VALUES(?,?,?)", ((str(i), "h", "ip") for i in range(200)))
    c.executemany("INSERT INTO tags(asset_uuid) VALUES(?)", ((str(i),) for i in range(200)))
    done("Asset Update")
def vulns():
    f = once("vulns")
    if f == "stuck":
        while True: print("Error occurred")
    if f in ("none", "once"): print("You may not be authorized or your keys are invalid"); return
    if "--since" in a:
        c.execute("INSERT OR REPLACE INTO vulns VALUES('f1','1','10','FIXED','high','2')")
        c.execute("INSERT OR REPLACE INTO vulns VALUES('new','1','10','OPEN','high','2')")
    else:
        c.executemany("INSERT OR REPLACE INTO vulns VALUES(?,?,?,?,?,?)", (("f%d" % i, str(i % 200), "10", "OPEN", "high", "1") for i in range(2000)))
    if f == "chunk": print("database is busy on Chunk 3")
    print("Chunk 1 Finished"); done("Vuln update")
if a[:2] == ["config", "update"]:
    if a[2] in ("assets", "full"): assets()
    if a[2] in ("vulns", "full"): vulns()
c.commit()
''')
os.chmod(NAVI, 0o755)
LOG, STATE = os.path.join(TMP, "log"), os.path.join(LAND, "sync_state.json")


def sync(*args, fail=None, **env):
    for n in os.listdir(TMP):
        if n == "log" or n.startswith("once-"):
            os.remove(os.path.join(TMP, n))
    e = {k: v for k, v in os.environ.items() if not k.startswith(("NAVI_", "HOUNDS_"))}
    e.update(NAVI_DB_PATH=DB, NAVI_BIN=NAVI, LOG=LOG, FAIL=json.dumps(fail or {}), NAVI_CACHE_DIR=os.path.join(TMP, "c"),
             HOUNDS_CONFIG=os.path.join(TMP, "cfg"), NAVI_SYNC_RETRY_S="0.01", **env)
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "nightly_sync.py"), *args], env=e, capture_output=True, text=True, timeout=60)
    with open(LOG) as f:
        calls = [" ".join(json.loads(x)[1:]) for x in f]
    return r.returncode, r.stdout + r.stderr, calls


def q(sql, p=DB):
    c = sqlite3.connect(p)
    try:
        return c.execute(sql).fetchone()[0]
    finally:
        c.close()


def state(**kw):
    with open(STATE) as f:
        s = json.load(f)
    if kw:
        s.update(kw)
        with open(STATE, "w") as f:
            json.dump(s, f)
    return s


sqlite3.connect(DB).close()
t0 = int(time.time())
rc, out, calls = sync()
check(rc == 0 and calls == ["update full", "certificates", "software", "update route", "update paths"], "the first run syncs everything %s" % calls)
s = state()
check(s["last_full"] == s["since"] >= t0 and oct(os.stat(STATE).st_mode)[-3:] == "600", "… and remembers when it started")
check(q("SELECT COUNT(*) FROM sqlite_master WHERE name IN ('hx_v_plugin','hx_v_asset')") == 2, "… and builds the Ensemble's indexes")

state(since=t0 - 86400, last_full=t0 - 86400)
rc, out, calls = sync()
d, v = [x for x in calls if x.startswith("update vulns")]
check(d == "update vulns --days 1", "a night after the last run: the findings seen in the last day, for fresh dates: %s" % d)
check(rc == 0 and calls[0] == "update assets" and v == "update vulns --since %d --state open --state reopened --state fixed" % (t0 - 86400 - 3600),
      "and every change of state, fixed ones too, an hour of overlap: %s" % v)
check(not any("--updated_at" in x for x in calls) and q("SELECT COUNT(*) FROM tags") == 200, "assets come in full, so every asset keeps its tags")
check(q("SELECT COUNT(*) FROM vulns WHERE finding_id='f1'") == 0 and q("SELECT COUNT(*) FROM vulns WHERE finding_id='new'") == 1
      and q("SELECT COUNT(*) FROM vulns") == 2000, "a finding that was fixed goes, a new one arrives, the rest stay")
check(state()["since"] >= t0 and state()["last_full"] == t0 - 86400, "the starting point moves, the last full sync doesn't")
got = []
for h in (1, 24.5, 48, 72, 24 * 6):      # hours since the last run that worked
    state(since=t0 - int(h * 3600), last_full=t0 - 6 * 86400)
    got.append([x for x in sync()[2] if "--days" in x][0].split()[-1])
check(got == ["1", "1", "2", "3", "6"], "--days grows when nights were missed %s" % got)

state(last_full=t0 - 8 * 86400)
check(sync()[2][0] == "update full", "a week after the last full sync → full")
check(sync()[2][0] == "update assets" and sync("--full")[2][0] == "update full", "--full asks for one now")
open(os.path.join(LAND, ".full_sync"), "w").close()
check(sync()[2][0] == "update full" and not os.path.exists(os.path.join(LAND, ".full_sync")), "so does `ensemble sync-full`, once")
state(since=t0 - 86400)
check(sync(NAVI_FULL_SYNC_DAYS="0")[2][0] == "update full", "NAVI_FULL_SYNC_DAYS=0 → always full")
check("update compliance" not in sync()[2] and "update compliance" in sync(NAVI_SYNC_COMPLIANCE="nightly")[2]
      and "update compliance" not in sync(NAVI_SYNC_COMPLIANCE="weekly")[2]
      and "update compliance" in sync("--full", NAVI_SYNC_COMPLIANCE="weekly")[2], "compliance: off, nightly, or with each full sync")

env = {"NAVI_FAST_DIR": FAST, "NAVI_FAST_SAME_DISK": "1"}
rc, out, calls = sync(**env)
FDB = os.path.join(FAST, "navi.db")
check(rc == 0 and q("SELECT COUNT(*) FROM tags", FDB) == 200, "the finished navi.db is copied to the fast disk")

for name, fail in (("rejected findings", {"vulns": "none"}), ("rejected assets", {"assets": "none"}), ("an export Tenable can't prepare", {"vulns": "stuck"})):
    state(since=12345)
    was = os.stat(FDB).st_ino
    rc, out, calls = sync(fail=fail, **env)
    check(rc == 1 and state()["since"] == 12345 and "did not arrive" in out, "%s: navi exits 0, the sync says it failed and asks again next time" % name)
    check(os.stat(FDB).st_ino == was and "certificates" not in calls and os.path.exists(os.path.join(LAND, ".sync_incomplete")),
          "%s: the fast copy stays as it was" % name)
rc, out, calls = sync(**env)
check(rc == 0 and not os.path.exists(os.path.join(LAND, ".sync_incomplete")), "the next good sync clears that")
rc, out, calls = sync(fail={"assets": "once"})
check(rc == 0 and calls.count("update assets") == 2 and q("SELECT COUNT(*) FROM tags") == 200, "a passing failure is tried once more, so tags aren't empty until tomorrow")
state(since=12345)
rc, out, calls = sync(fail={"vulns": "chunk"}, **env)
check(rc == 1 and state()["since"] == 12345 and "certificates" in calls and q("SELECT COUNT(*) FROM tags", FDB) == 200,
      "a lost chunk: what arrived is used, and the period is fetched again")
import fcntl   # noqa: E402
with open(os.path.join(LAND, ".sync.lock"), "a") as lk:
    fcntl.flock(lk, fcntl.LOCK_EX)
    open(LOG, "w").close()
    e = dict(os.environ, NAVI_DB_PATH=DB, NAVI_BIN=NAVI, LOG=LOG)
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "nightly_sync.py")], env=e, capture_output=True, text=True)
    check(r.returncode == 0 and "already running" in r.stdout and not os.path.getsize(LOG), "two syncs never run at once")
print("\n%d failure(s)" % len(fails) if fails else "\nALL PASS")
import shutil   # noqa: E402
shutil.rmtree(TMP, ignore_errors=True)
sys.exit(1 if fails else 0)
