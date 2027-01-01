"""Build 582 — a checked copy of navi.db on a fast disk, and the landing copy when it is down.
Run: python3 tests/test_fastcopy_582.py"""
import os
import sqlite3
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
TMP = tempfile.mkdtemp(prefix="fc582-")
LAND, FAST = os.path.join(TMP, "land"), os.path.join(TMP, "fast")
os.makedirs(LAND)
os.makedirs(FAST)
DB = os.path.join(LAND, "navi.db")
os.environ.update({"NAVI_DB_PATH": DB, "NAVI_CACHE_DIR": os.path.join(TMP, "cache"), "HOUNDS_CONFIG": os.path.join(TMP, "cfg.json"),
                   "NAVI_TAGLOG_DB": os.path.join(TMP, "t.db"), "NAVI_FAST_WAIT_S": "0.02", "NAVI_FAST_BUSY_S": "0.05"})
os.environ.pop("NAVI_FAST_DIR", None)
os.environ.pop("NAVI_CWD", None)
fails = []


def check(c, m):
    print(("PASS " if c else "FAIL ") + m)
    if not c:
        fails.append(m)


def write(sql, *a):
    c = sqlite3.connect(DB, timeout=10)
    with c:
        c.executemany(sql, *a) if a else c.execute(sql)
    c.close()


c = sqlite3.connect(DB)
c.execute("PRAGMA journal_mode=wal")
c.executescript("CREATE TABLE assets(uuid text primary key, hostname text); CREATE TABLE tags(tag_id integer primary key, asset_uuid text);"
                "CREATE TABLE vulns(finding_id text primary key, asset_uuid text, output text, state text);"
                "CREATE TABLE keys(access_key text, secret_key text); CREATE TABLE sla(critical,high,medium,low); INSERT INTO sla VALUES(1,2,3,4);")
c.executemany("INSERT INTO assets VALUES(?,?)", (("a%d" % i, "h%d" % i) for i in range(2000)))
c.executemany("INSERT INTO tags(asset_uuid) VALUES(?)", (("a%d" % i,) for i in range(2000)))
c.executemany("INSERT INTO vulns VALUES(?,?,?,'OPEN')", (("f%d" % i, "a%d" % (i % 2000), "x" * 3000) for i in range(20000)))
c.commit()
c.close()

from core import db, fastcopy, hx_optimize, navi_cli, snapcache   # noqa: E402


def fresh():
    fastcopy._forget()


def wait(f, s=10):
    t = time.time()
    while time.time() - t < s:
        if f():
            return True
        time.sleep(0.02)
    return False


N = "SELECT COUNT(*) FROM assets"
check(db.db_path() == DB and fastcopy.status() == {"enabled": False} and not fastcopy.request_refresh(), "off by default: one navi.db, as before")

os.environ["NAVI_FAST_DIR"] = FAST
fresh()
check(db.db_path() == DB and db.scalar(N) == 2000, "no fast copy yet → the landing copy answers")
r = fastcopy.refresh()
check(not r["ok"] and "isn't mounted" in r["error"] and os.listdir(FAST) == [], "an unmounted fast disk is never filled: %s" % r.get("error"))
os.environ["NAVI_FAST_SAME_DISK"] = "1"

# a writer changes the landing copy all through the first copy
stop, wrote = threading.Event(), [0]


def writer():
    while not stop.is_set():
        write("UPDATE vulns SET output=output||'y' WHERE finding_id IN ('f1','f9000')")
        wrote[0] += 1


real, fastcopy.STEP_PAGES = fastcopy.STEP_PAGES, 64
th = threading.Thread(target=writer)
th.start()
t0 = time.time()
r = fastcopy.refresh()
stop.set()
th.join()
fastcopy.STEP_PAGES = real
F = fastcopy.fast_path()
check(r["ok"] and wrote[0] > 1 and time.time() - t0 < 60, "the copy finishes while navi.db is being written (%d writes)" % wrote[0])
c = sqlite3.connect(F)
check(c.execute("PRAGMA integrity_check").fetchone()[0] == "ok" and c.execute("PRAGMA journal_mode").fetchone()[0] == "delete",
      "it is one sound, self-contained file")
c.close()
check(sorted(os.listdir(FAST)) == ["navi.db", "navi.db.meta.json"] and os.stat(F).st_mode & 0o777 == 0o600, "nothing left over, owner-only")
check(db.db_path() == F and db.landing_path() == DB and db.scalar(N) == 2000, "the console reads the fast copy")
check(not fastcopy.status()["current"] or wrote[0] == 0, "a write during the copy shows as: the landing copy has changed since")

# who writes where
check(hx_optimize._path() == DB and navi_cli._navi_cwd() == LAND and navi_cli._read_db_path() == DB, "Optimize and the navi CLI use the landing copy")
k_fast = snapcache.db_file()
check(k_fast == DB and db.key_path(F) == DB and db.key_path("/x/other.db") == "/x/other.db", "saved results are filed under the landing copy")

r = fastcopy.refresh()
check(r["ok"] and fastcopy.status()["current"] and os.stat(F).st_mtime_ns == os.stat(DB).st_mtime_ns, "refreshed: current, and the same age as its source")
sig = snapcache.db_signature()
check(fastcopy.refresh().get("unchanged"), "nothing changed → no copy")

# a new copy is picked up without a restart
write("INSERT INTO assets VALUES('new','new')")
from core import sla   # noqa: E402
write("UPDATE sla SET critical=9")
check(db.scalar(N) == 2000 and sla.thresholds()["critical"] == 9, "until the next copy people see the previous data, except SLA settings")
check(fastcopy.refresh()["ok"] and db.scalar(N) == 2001 and snapcache.db_signature() != sig, "the new copy is read at once, and cached answers expire")

# the disk breaks under a query
for what in ("garbage", "gone"):
    check(fastcopy.refresh(force=True)["ok"] and db.db_path() == F, "fast copy in use")
    fastcopy.request_refresh, keep = (lambda why="": True), fastcopy.request_refresh
    if what == "garbage":
        with open(F, "r+b") as f:
            f.write(b"\0" * 65536)
    else:
        os.remove(F)
    check(db.scalar(N) == 2001 and db.query("SELECT 1 x", path=F) == [{"x": 1}], "%s: the same query is answered from the landing copy" % what)
    s = fastcopy.status()
    check(s["serving"] == "landing" and db.db_path() == DB, "%s: fallback is on (%s)" % (what, s["reason"]))
    check("FALLBACK" in fastcopy.describe() and snapcache.db_file() == k_fast, "%s: it says so, and saved results are still found" % what)
    fastcopy.request_refresh = keep
check(fastcopy.resume() and wait(lambda: fastcopy.status()["serving"] == "fast"), "a new fast copy is made in the background, and used")
wait(lambda: fastcopy._WANT["thread"] is None)
try:
    db.query("SELECT nope FROM assets")
    check(False, "a wrong query still fails")
except sqlite3.OperationalError:
    check(fastcopy.status()["serving"] == "fast", "a wrong query fails as before, and isn't blamed on the disk")

# a bad sync
write("DELETE FROM tags WHERE tag_id>10")
r = fastcopy.refresh()
check(r.get("held") and "tags" in r["error"] and db.scalar("SELECT COUNT(*) FROM tags") == 2000, "a copy that lost most of its tags is held back: %s" % r["error"])
check(fastcopy.status()["held"] and fastcopy.refresh(force=True)["ok"] and db.scalar("SELECT COUNT(*) FROM tags") == 10, "--force accepts it")
open(fastcopy.incomplete(DB), "w").close()
write("INSERT INTO assets VALUES('n2','n2')")
check("didn't finish" in fastcopy.refresh()["error"] and db.scalar(N) == 2001, "half a sync is never copied")
os.remove(fastcopy.incomplete(DB))
import fcntl   # noqa: E402
with open(fastcopy.sync_lock(DB), "a") as lk:
    fcntl.flock(lk, fcntl.LOCK_EX)
    check(fastcopy.refresh().get("busy"), "no copy while the nightly sync is at work")
    fastcopy.request_refresh()
    time.sleep(0.3)
    check(db.scalar(N) == 2001, "… it waits")
check(wait(lambda: db.scalar(N) == 2002), "… and runs when the sync is done")

# too small for two copies
import shutil   # noqa: E402
import collections   # noqa: E402
U = collections.namedtuple("U", "total used free")
size, du = os.path.getsize(DB), shutil.disk_usage
write("INSERT INTO assets VALUES('n3','n3')")
shutil.disk_usage = lambda p: U(0, 0, 1000)
r = fastcopy.refresh()
check("too small" in r["error"] and db.db_path() == F, "a fast disk that is too small says so and keeps the current copy")
shutil.disk_usage = lambda p: U(0, 0, size // 2 + (17 << 20))
r = fastcopy.refresh()
check(r["ok"] and db.scalar(N) == 2003, "room for one copy only: the old one goes first")
shutil.disk_usage = du
ev = threading.Event()
ev.set()
check(fastcopy.refresh(force=True, cancel=ev).get("cancelled") and db.db_path() == F, "cancelling keeps the current copy")
# user SQL is still guarded on the fast copy
try:
    db.user_query("SELECT * FROM keys")
    check(False, "navi's keys stay unreadable")
except sqlite3.DatabaseError:
    check(fastcopy.status()["serving"] == "fast", "navi's keys stay unreadable to user SQL on the fast copy")
print("\n%d failure(s)" % len(fails) if fails else "\nALL PASS")
shutil.rmtree(TMP, ignore_errors=True)
sys.exit(1 if fails else 0)
