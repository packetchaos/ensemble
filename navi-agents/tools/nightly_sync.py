#!/usr/bin/env python3
"""The nightly sync: navi.db brought up to date, indexed, and copied to the fast disk when there is one.
The console runs it on the schedule set in Automation Station (core/release_pipeline.py), on any server.

  python3 tools/nightly_sync.py            findings seen or changed since the last run; everything
                                           when the last full sync is NAVI_FULL_SYNC_DAYS old (7)
  python3 tools/nightly_sync.py --full     everything

  --sync-only   only the download: the console's schedule does the indexes and the fast copy as its next steps
  --wait        another sync is running: wait for it instead of leaving
  --full-days N, --compliance off|weekly|nightly, --threads N    for this run; else what Automation
                Station has saved; else the environment

Why assets are always synced in full: navi empties its `tags` table before every asset sync, so an
asset sync limited to what changed would leave only those assets tagged.

Why findings take two downloads: `--days N` returns the open ones seen in the last N days, so their
"last found" is fresh every night. It can't return one that was fixed: that one was last found at the
scan before. `--since` returns every change of state, fixed ones included, however late it arrived.
N is 1 after a run last night, and grows to reach back to the last run that worked.

Environment, used until a schedule is saved: NAVI_FULL_SYNC_DAYS=7 · NAVI_SYNC_COMPLIANCE=off|weekly|nightly (weekly = with
each full sync) · NAVI_SYNC_THREADS=10. State is kept in sync_state.json beside navi.db.

navi exits 0 even when a sync fails, so success is read from navi.db: navi adds a row to its `diff`
table only when an export finished. The starting point moves forward only after that.
"""
import argparse
import json
import math
import os
import sqlite3
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
FAIL_MARKS = ("error on chunk", " on chunk ", "database is locked", "disk is full")
STUCK_MARKS = ("error occurred",)       # navi then repeats this forever


def say(s):
    print(s, flush=True)


def load(p):
    try:
        with open(p, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def save(p, d):
    tmp = p + ".tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
        json.dump(d, f, indent=1)
    os.replace(tmp, p)


def finished(dbp):
    """(vuln, asset) exports navi has recorded as finished."""
    try:
        c = sqlite3.connect("file:%s?mode=ro" % dbp, uri=True, timeout=60)
        try:
            return tuple(c.execute("SELECT COUNT(*) FROM diff WHERE lower(update_type) LIKE ?", (k,)).fetchone()[0]
                         for k in ("vuln%", "asset%"))
        finally:
            c.close()
    except sqlite3.Error:
        return (0, 0)


def navi(*args):
    """Run navi, show its output. → (finished by itself with 0, clean: no failed part)."""
    argv = [os.environ.get("NAVI_BIN") or "navi"] + [str(a) for a in args]
    say("== navi " + " ".join(argv[1:]))
    clean, stuck = True, False
    try:
        p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                             text=True, errors="replace", env=dict(os.environ, PYTHONUNBUFFERED="1"))
    except OSError as e:
        say("!! navi could not start: %s" % e)
        return False, False
    for line in p.stdout:
        line = line.rstrip()
        low = line.lower()
        if line:
            say(line)
        if any(k in low for k in STUCK_MARKS):
            stuck = True
            p.kill()
            break
        if any(k in low for k in FAIL_MARKS):
            clean = False
    p.stdout.close()
    rc = p.wait()
    ok = rc == 0 and not stuck
    if not ok:
        say("!! navi %s failed%s" % (" ".join(argv[1:]), ": Tenable could not prepare the export" if stuck else ""))
    return ok, ok and clean


def days_back(since, now):
    """--days for the findings seen since the last good run: 1 after a nightly one that started up to
    an hour late, 2 when a night was missed."""
    return min(30, max(1, math.ceil((now - since - 7200) / 86400)))      # `since` already holds an hour of overlap


def drop_fixed(dbp):
    """A changes-only sync also brings in findings that were fixed. navi.db's vulns table holds open
    ones, so once a finding's row says FIXED, the row goes."""
    c = sqlite3.connect(dbp, timeout=120, isolation_level=None)
    try:
        ids = [r[0] for r in c.execute("SELECT rowid FROM vulns WHERE state IN ('FIXED','fixed','Fixed')")]
        for i in range(0, len(ids), 5000):
            c.execute("BEGIN IMMEDIATE")
            c.executemany("DELETE FROM vulns WHERE rowid=?", ((r,) for r in ids[i:i + 5000]))
            c.execute("COMMIT")
        return len(ids)
    finally:
        c.close()


def run(o):
    from core import db, fastcopy, release_pipeline
    dbp = os.path.abspath(db.landing_path())
    folder = os.path.dirname(dbp)
    os.chdir(folder)                    # navi works on the navi.db in the folder it runs in
    statep, asked = os.path.join(folder, "sync_state.json"), os.path.join(folder, ".full_sync")
    state = load(statep)
    t0 = int(time.time())
    mode, since = release_pipeline.sync_plan(state, t0, o.full or os.path.exists(asked), o.full_days)
    threads = ("--threads", o.threads) if o.threads != 10 else ()       # 10 is navi's own number
    was = finished(dbp)
    half = fastcopy.incomplete(dbp)
    open(half, "a").close()
    say("Full sync." if mode == "full" else
        "Findings seen or changed since %s." % time.strftime("%a %d %b %H:%M", time.localtime(since)))

    def findings():
        a = navi("config", "update", "vulns", "--days", days_back(since, t0), *threads)
        b = navi("config", "update", "vulns", "--since", since, "--state", "open", "--state", "reopened",
                 "--state", "fixed", *threads)
        return a[0] and b[0], a[1] and b[1]
    need = 1 if mode == "full" else 2   # finished downloads of findings
    if mode == "full":
        ok, clean = navi("config", "update", "full", *threads)
    else:
        ok, clean = navi("config", "update", "assets", *threads)
        ok2, clean2 = findings()
        ok, clean = ok and ok2, clean and clean2
    now = finished(dbp)
    got_vulns, got_assets = now[0] - was[0] >= need, now[1] > was[1]
    if not (got_vulns and got_assets):  # a passing problem is common, and `tags` may be empty now: once more
        say("Trying the missing part again in a minute.")
        time.sleep(float(os.environ.get("NAVI_SYNC_RETRY_S") or 60))
        ok = clean = True
        if not got_assets:
            ok, clean = navi("config", "update", "assets", *threads)
        if not got_vulns:
            was = (now[0], was[1])
            ok2, clean2 = navi("config", "update", "vulns", *threads) if mode == "full" else findings()
            ok, clean = ok and ok2, clean and clean2
        now = finished(dbp)
        got_vulns, got_assets = now[0] - was[0] >= need, now[1] > was[1]
    bad = not ok
    if not (got_vulns and got_assets):
        # navi has already emptied `tags` by now: don't let that reach the fast copy
        say("!! Tenable's %s did not arrive. navi.db may be incomplete, so it isn't copied to the fast disk. The next "
            "run tries again." % " and ".join(n for n, g in (("findings", got_vulns), ("assets", got_assets)) if not g))
        return 1
    os.remove(half)
    if clean:
        state.update(since=t0, **({"last_full": t0} if mode == "full" else {}))
    else:
        bad = True
        say("!! Some parts of the download failed. The next run fetches this period again.")
    try:
        n = drop_fixed(dbp)
        if n:
            say("%s fixed findings removed." % format(n, ","))
    except sqlite3.Error as e:
        bad = True
        say("!! fixed findings could not be removed: %s" % e)
    if o.compliance == "nightly" or (o.compliance == "weekly" and mode == "full"):
        bad |= not navi("config", "update", "compliance")[1]
    for a in (("certificates",), ("software",), ("update", "route"), ("update", "paths")):
        bad |= not navi("config", *a)[0]
    if not o.sync_only:
        say("== building the indexes the Ensemble uses")
        try:
            from core import hx_optimize
            hx_optimize.optimize(emit=say)
        except Exception as e:          # the sync itself is good: keep it, and say so
            bad = True
            say("!! the indexes could not be built: %s" % e)
    state["last_run"] = {"mode": mode, "started": t0, "ended": int(time.time()), "ok": not bad}
    save(statep, state)
    if clean and mode == "full" and os.path.exists(asked):
        os.remove(asked)
    if fastcopy.fast_dir() and not o.sync_only:
        say("== copying navi.db to the fast disk")
        bad |= fastcopy.main(["refresh"], in_sync=True) != 0
    say("== sync finished" + (" with errors, see above" if bad else ""))
    return 1 if bad else 0


def main(argv):
    from core import db, fastcopy, release_pipeline
    saved = release_pipeline.config()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--full", action="store_true")
    ap.add_argument("--sync-only", action="store_true")
    ap.add_argument("--wait", action="store_true")
    ap.add_argument("--full-days", type=int, default=saved["full_days"])
    ap.add_argument("--compliance", choices=release_pipeline.COMPLIANCE, default=saved["compliance"])
    ap.add_argument("--threads", type=int, default=saved["threads"])
    o = ap.parse_args(argv)
    lock = open(fastcopy.sync_lock(db.landing_path()), "a")
    try:
        import fcntl
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except ImportError:
        pass
    except OSError:
        if not o.wait:
            say("A sync is already running.")
            return 0
        say("Another sync is running. This one starts when it ends.")
        fcntl.flock(lock, fcntl.LOCK_EX)
    return run(o)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
