"""Build 534 — the Recast log: every Recast / Accept action the Ensemble takes is recorded once,
whatever happens (applied, refused, blocked, failed, a sync started), with the rule as it was before
an update / delete, the target, the justification and the coverage; and the log is append-only.
Fake navi (no network); a temp Tagging-log db and a tiny navi.db.
Run: python3 tests/test_recast_log_534.py"""
import atexit
import json
import os
import shutil
import sqlite3
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
TMP = tempfile.mkdtemp(prefix="ens-recastlog-")
atexit.register(shutil.rmtree, TMP, ignore_errors=True)
os.environ.update({"NAVI_TAGLOG_DB": os.path.join(TMP, "taglog.db"), "NAVI_CACHE_DIR": os.path.join(TMP, "cache"),
                   "NAVI_DB_PATH": os.path.join(TMP, "navi.db")})

fails = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        fails.append(msg)


RID = "11111111-1111-1111-1111-111111111111"
NEW = "99999999-9999-9999-9999-999999999999"
c = sqlite3.connect(os.environ["NAVI_DB_PATH"])
c.executescript("""
CREATE TABLE assets (uuid TEXT, hostname TEXT, fqdn TEXT, ip_address TEXT);
CREATE TABLE vulns (asset_uuid TEXT, plugin_id TEXT, severity TEXT, state TEXT);
CREATE TABLE vuln_route (route_id INTEGER PRIMARY KEY, app_name TEXT, plugin_list TEXT, total_vulns INTEGER, vuln_type TEXT);
CREATE TABLE vuln_paths (path_id INTEGER PRIMARY KEY, plugin_id TEXT, path TEXT, asset_uuid TEXT, finding_id TEXT);
CREATE TABLE tags (asset_uuid TEXT, tag_key TEXT, tag_value TEXT);
CREATE TABLE recast (rule_id text PRIMARY KEY, rule_name text, description text, resource_type text, action text,
  severity text, original_severity text, compliance_result text, comment text, false_positive text, filter text,
  plugin_id text, cves text, expires_at text, disabled text, disabled_reason text, disabled_at text, disabled_by text,
  created_by text, created_at text, updated_by text, updated_at text, last_processed_at text, container_id text);
INSERT INTO assets VALUES ('a1','web01','web01','10.0.0.1');
INSERT INTO vulns VALUES ('a1','100','high','open');
INSERT INTO vuln_route VALUES (1,'WebApp',"['100']",1,'App');
""")
c.execute("INSERT INTO recast(rule_id, rule_name, resource_type, action, severity, comment, filter, disabled, expires_at)"
          " VALUES (?,?,?,?,?,?,?,?,?)", (RID, "Accept 100", "HOST", "ACCEPT", "", "lab only",
                                          '{"and":[{"property":"definition.id","operator":"eq","value":["100"]}]}',
                                          "False", "2099-01-01T00:00:00Z"))
c.commit()
c.close()

from core import navi_cli, recastlog  # noqa: E402
from agents.recast import api as RA  # noqa: E402
from agents.exproute import api as XA  # noqa: E402

SENT = []
navi_cli._drop_recast_cache = lambda: None


def gates(on):
    navi_cli.allow_writes = lambda: on
    navi_cli.navi_available = lambda: on
    if on:                                   # build 537: Recast / Accept is its own opt-in on top of writes
        os.environ["NAVI_RECAST"] = "1"
    else:
        os.environ.pop("NAVI_RECAST", None)


def fake_run(cmd, timeout=None):
    SENT.append(cmd)
    if cmd[3] == "create":
        return {"ok": True, "rule_id": NEW, "cmd": " ".join(cmd[:4]), "stdout": "Rule ID: " + NEW, "message": "created"}
    if cmd[2] == "delete":
        return {"ok": True, "cmd": " ".join(cmd), "stdout": "Your Recast rule was deleted.", "message": "deleted"}
    return {"ok": True, "cmd": " ".join(cmd), "stdout": "updated", "message": "updated"}


navi_cli._recast_run = fake_run
DRAFT = {"action": "ACCEPT", "comment": "isolated lab", "expires_at": "2099-06-30", "target": {"routes": ["WebApp"]},
         "source": "local"}


def last():
    return recastlog.rows({}, limit=1)["rows"][0]


# blocked: writes off → logged, not sent
gates(False)
o, code = RA.apply({"draft": DRAFT, "confirm": True})
r = last()
check(not o["ok"] and r["result"] == "blocked" and r["op"] == "create" and not SENT,
      f"blocked create is logged and never sent ({r['result']})")
check(r["decision"] == "Accepted" and "definition.id eq 100" in r["conditions"] and r["comment"] == "isolated lab"
      and r["coverage_findings"] == 1 and "route: WebApp" in r["target"],
      f"the row carries decision, filter, justification, coverage and target: {r['target']}")

# refused: a problem found before navi (route not in navi.db) still goes through the choke point
gates(True)
o, code = RA.apply({"draft": {**DRAFT, "target": {"routes": ["Nope"]}}, "confirm": True})
r = last()
check(r["result"] == "refused" and "isn't in navi.db" in r["message"] and not SENT, "refused create is logged")
o, code = XA.apply_rule({"kind": "route", "name": "Nope", "action": "ACCEPT", "comment": "x", "confirm": True})
r = last()
check(code == 400 and r["agent"] == "exproute" and r["result"] == "refused" and "Exposure Routes" in r["target"],
      "Exposure Routes' refused rule is logged under exproute")

# applied create (fake navi) — rule id from navi's reply
o, code = RA.apply({"draft": DRAFT, "confirm": True})
r = last()
check(o["ok"] and r["result"] == "applied" and r["rule_id"] == NEW and r["tag_job"], "applied create logged with its rule id + Tagging log row")
o, code = XA.apply_rule({"kind": "route", "name": "WebApp", "action": "RECAST", "severity": "NONE",
                         "comment": "noise", "expires_at": "2099-01-01", "confirm": True})
r = last()
check(o["ok"] and r["agent"] == "exproute" and r["decision"] == "Ignored" and r["severity"] == "NONE",
      "Exposure Routes' recast-to-info rule logged as Ignored")

# disable / expiry / delete keep the rule as it was before
o, code = RA.rule_update({"rule_id": RID, "disable": True, "disabled_reason": "review", "confirm": True})
r = last()
check(r["op"] == "disable" and r["result"] == "applied" and json.loads(r["before"])["rule_name"] == "Accept 100"
      and r["decision"] == "Accepted" and r["comment"] == "review", "disable logged with the rule before it")
check("--name" not in SENT[-1], "an update doesn't resend the rule name")
o, code = RA.rule_update({"rule_id": RID, "expires_at": "2099-12-31", "confirm": True})
check(last()["op"] == "expiry" and last()["expires_at"] == "2099-12-31", "expiry change logged as op expiry")
o, code = RA.rule_update({"rule_id": RID, "confirm": True})
check(last()["result"] == "refused" and "nothing to change" in last()["message"], "an empty update is refused and logged")
o, code = RA.delete({"rule_id": RID, "confirm": True})
r = last()
b = json.loads(r["before"])
check(r["op"] == "delete" and r["result"] == "applied" and b["filter"]["and"][0]["value"] == ["100"]
      and "definition.id eq 100" in r["conditions"], "delete keeps the whole rule (filter included) to re-create it")

# sync
navi_cli.update_async = lambda kinds: {"ok": True, "started": list(kinds)}
RA.refresh({})
check(last()["op"] == "sync" and last()["result"] == "started", "↻ Sync rules is logged")

# confirm gate still first: a non-true confirm writes nothing, logs nothing
n0 = recastlog.rows({})["total"]
RA.apply({"draft": DRAFT, "confirm": "true"})
check(recastlog.rows({})["total"] == n0, "an unconfirmed request logs nothing (it never reached the choke point)")

# history, facets, export, append-only
check([x["op"] for x in recastlog.for_rule(RID)] == ["disable", "expiry", "update", "delete"], "one rule's history in order")
fc = recastlog.facets()
check({x["v"] for x in fc["agent"]} == {"recast", "exproute"}, "facets list both specialists")
lg, _ = RA.log({"op": "create"})
check(lg["ok"] and all(x["op"] == "create" for x in lg["rows"]) and lg["total"] == 5, f"log filters by action ({lg['total']})")
ex = recastlog.export_csv({})
check(ex["count"] == recastlog.rows({})["total"] and ex["csv"].startswith("ts_utc,agent,op,result"), "CSV export has every row")
con = sqlite3.connect(os.environ["NAVI_TAGLOG_DB"])
for stmt in ("UPDATE recast_log SET result='x'", "DELETE FROM recast_log"):
    try:
        con.execute(stmt)
        con.commit()
        ok = False
    except sqlite3.DatabaseError as e:
        ok = "append-only" in str(e)
    check(ok, f"append-only: {stmt.split()[0]} refused")
con.close()

print("\n%d failure(s)" % len(fails))
sys.exit(1 if fails else 0)
