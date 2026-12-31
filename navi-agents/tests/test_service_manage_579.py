"""Build 579 — upkeep from a remote admin in service mode: Optimize, rebuild, threat data, the release
schedule and the write gates (password again); and an armed contract that comes back after a restart
only when that was chosen. Run: python3 tests/test_service_manage_579.py"""
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
TMP = tempfile.mkdtemp(prefix="man579_")
for k in list(os.environ):
    if k.startswith(("NAVI_", "HOUNDS_")):
        os.environ.pop(k)
FAKE = os.path.join(TMP, "navi")
with open(FAKE, "w") as f:
    f.write("#!/bin/sh\necho ok\n")
os.chmod(FAKE, 0o755)
DB = os.path.join(TMP, "navi.db")
os.environ.update({"HOUNDS_CONFIG": os.path.join(TMP, "cfg.json"), "NAVI_DB_PATH": DB, "NAVI_CACHE_DIR": os.path.join(TMP, "c"),
                   "NAVI_TAGLOG_DB": os.path.join(TMP, "t.db"), "NAVI_CWD": TMP, "NAVI_BIN": FAKE, "CONTRACT_DIR": os.path.join(TMP, "con"),
                   "NAVI_JOB_LOG_DIR": os.path.join(TMP, "logs"), "HOUNDS_MODE": "service", "HOUNDS_BIND": "0.0.0.0"})
con = sqlite3.connect(DB)
con.executescript("CREATE TABLE assets(uuid TEXT, hostname TEXT, ip_address TEXT);"
                  "CREATE TABLE vulns(asset_uuid TEXT, plugin_id TEXT, severity TEXT, state TEXT);")
con.close()
fails = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        fails.append(msg)


from core import accounts, contract, launcher, service  # noqa: E402

PW = {}
for n, r in (("ada", "admin"), ("omar", "operator"), ("vera", "viewer")):
    PW[n] = accounts.create(n, r, "test")


def U(n):
    u = accounts.by_name(n)
    return {"id": u["id"], "username": n, "role": u["role"], "ip": "203.0.113.9", "local": False}


def call(who, agent, action, p):
    return launcher.dispatch(agent, action, p, peer="%s@203.0.113.9" % who, http=True, user=U(who))


def wait_jobs():
    from core import cli_jobs
    t = time.time()
    while cli_jobs.running() and time.time() - t < 30:
        time.sleep(0.1)


# ---- upkeep ---------------------------------------------------------------------------------------
b, c = call("ada", "settings", "hx_optimize", {"confirm": True})
check(c == 200 and b.get("ok"), "a remote admin starts Optimize (%s)" % (b.get("error") or c))
wait_jobs()
con = sqlite3.connect(DB)
check(con.execute("SELECT count(*) FROM sqlite_master WHERE name LIKE 'hx_v_%'").fetchone()[0] >= 2, "…and it built the indexes")
con.close()
b, c = call("ada", "settings", "hx_cancel", {"job_id": 999})
check(c != 403, "a remote admin can cancel it")
b, c = call("ada", "settings", "navi_rebuild", {"confirm": True, "tables": "assets", "days": 1})
check(c == 200, "a remote admin rebuilds tables (%s)" % c)
wait_jobs()
b, c = call("ada", "settings", "threat_reset", {"confirm": True})
check(c == 200, "a remote admin resets threat data")
CFG = {"enabled": True, "daily": True, "ready_by": "07:00", "updates": [], "navi_optimize": False, "hx_optimize": False, "release": False}
b, c = call("ada", "contract", "release_save", {"confirm": True, "config": CFG})
check(c == 200 and b["config"]["enabled"], "a remote admin turns the daily schedule on")
call("ada", "contract", "release_save", {"config": dict(CFG, enabled=False)})
for who in ("omar", "vera"):
    for a, x, p in (("settings", "hx_optimize", {}), ("settings", "navi_rebuild", {}), ("settings", "threat_reset", {}),
                    ("contract", "release_save", {"config": CFG}), ("contract", "release_run", {})):
        b, c = call(who, a, x, dict(p, confirm=True))
        check(c == 403, "%s: %s.%s refused" % (who, a, x))
check("only an admin" in call("omar", "contract", "release_run", {"confirm": True})[0]["error"], "…and told why")
os.environ["HOUNDS_MODE"] = "workbench"
b, c = launcher.dispatch("settings", "hx_optimize", {"confirm": True}, peer="203.0.113.9", http=True)
check(c == 403, "workbench: still only from this machine")
os.environ["HOUNDS_MODE"] = "service"


# ---- gates: the password again ----------------------------------------------------------------------
def gate(who="ada", key="NAVI_ALLOW_WRITES", val="1", **p):
    return call(who, "settings", "set_env", dict({"env": {key: val}}, **p))[0]


b = gate()
check(b["needs_confirm"] == ["NAVI_ALLOW_WRITES"] and b["needs_password"], "opening a gate asks for a password")
check("password" in gate(confirm=True)["refused"]["NAVI_ALLOW_WRITES"] and "isn't right" in gate(confirm=True, password="x")["refused"]["NAVI_ALLOW_WRITES"]
      and not os.environ.get("NAVI_ALLOW_WRITES"), "…without it, or with a wrong one, nothing opens")
check(gate(confirm=True, password=PW["ada"])["applied"] == ["NAVI_ALLOW_WRITES"], "…with it, it opens")
check(gate(val="0")["applied"] == ["NAVI_ALLOW_WRITES"], "closing one needs neither")
b = gate(key="NAVI_REMOTE_CODE_EXECUTION", confirm=True, password=PW["ada"])
check("off in service mode" in b["refused"]["NAVI_REMOTE_CODE_EXECUTION"], "remote execution stays off")
b = gate(key="NAVI_DB_PATH", val=accounts.path(), confirm=True, password=PW["ada"])
check("accounts database" in b["invalid"]["NAVI_DB_PATH"], "the console can't be pointed at the accounts database")
for _ in range(service.TRIES):
    b = gate(confirm=True, password="nope")
check("Too many" in gate(confirm=True, password=PW["ada"])["refused"]["NAVI_ALLOW_WRITES"], "guessing it is slowed down too")
check(call("omar", "settings", "set_env", {"env": {"NAVI_ALLOW_WRITES": "1"}, "confirm": True, "password": PW["omar"]})[1] == 403, "an operator can't")
_n, rows = accounts.audit_rows()
blob = json.dumps(rows)
check(PW["ada"] not in blob and "NAVI_ALLOW_WRITES" in blob and any(r["event"] == "settings.hx_optimize" for r in rows), "audited, without the password")
b, c = call("ada", "settings", "service_save", {"confirm": True, "settings": {"HOUNDS_MODE": "workbench"}})
check(c == 403, "how the console runs still can't be changed remotely (it could lock everyone out)")

# ---- an armed contract and a restart ------------------------------------------------------------------
KP = contract._keep_path()


def restart():
    contract.scheduler_stop()
    contract._KEEP.update(on=False, by="")
    contract.set_contract({})
    return contract.resume()


call("omar", "contract", "set", {"contract": {"name": "nightly", "schedule_hours": 6}})
b, c = call("omar", "contract", "arm", {"confirm": True})
check(c == 200 and not b["keep"] and not os.path.exists(KP) and not restart()["running"], "by default a restart disarms")
check(not contract.current().get("armed"), "…really")
call("omar", "contract", "set", {"contract": {"name": "nightly", "schedule_hours": 6}})
b, c = call("omar", "contract", "arm", {"confirm": True, "keep": True})
check(b["keep"] and os.stat(KP).st_mode & 0o077 == 0, "chosen: kept in a private file")
doc = dict(contract.current(), schedule_hours=8)
call("omar", "contract", "set", {"contract": doc})
r = restart()
check(r["running"] and contract.current()["armed"] and contract.current()["schedule_hours"] == 8, "armed again after a restart, with the latest edits")
check(any(x["event"] == "contract.resumed" and x["username"] == "omar" for x in accounts.audit_rows()[1]), "…and in the audit log")
call("omar", "contract", "disarm", {})
check(not os.path.exists(KP) and not restart()["running"], "disarming ends it")
os.makedirs(os.path.dirname(KP), exist_ok=True)
b, c = call("vera", "contract", "arm", {"confirm": True, "keep": True})
check(c == 403, "a viewer can't arm")

# ---- nothing new hides behind "this machine" --------------------------------------------------------
left = {}
for base in ("core", "agents"):
    for d, _s, fs in os.walk(os.path.join(ROOT, base)):
        for fn in fs:
            if fn.endswith(".py"):
                n = len(re.findall(r"client_is_loopback\(\)", open(os.path.join(d, fn), encoding="utf-8").read()))
                if n:
                    left[os.path.relpath(os.path.join(d, fn), ROOT).replace(os.sep, "/")] = n
want = {"core/gates.py": 2, "core/boards.py": 1, "core/c2log.py": 1, "core/cli_jobs.py": 1, "core/launcher.py": 1, "agents/settings/api.py": 6}
check(left == want, "loopback-only rules are the reviewed ones; for upkeep use gates.is_manager() %s" % left)
login = service.LOGIN_PAGE
check("ens-retry" in login, "a link from an email doesn't ask a signed-in person to sign in again")
contract.scheduler_stop()
shutil.rmtree(TMP, ignore_errors=True)
print()
print("%d failure(s)" % len(fails) if fails else "ALL PASS")
sys.exit(1 if fails else 0)
