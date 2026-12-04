"""Build 534 — one decision vocabulary everywhere: Mitigated = recast, Accepted = accept, Ignored =
recast down to info. Read from the recast state navi records on each finding (vulns
severity_modification_type / original_severity / recast_rule_uuid), else estimated from the rules.
Checks core/recast.decisions, Exposure Routes' zipper + route statuses (recast-to-info findings are
added back as Ignored), Asset Ownership's split, the SLA exclusion set and per-rule counts.
Tiny synthetic navi.db; no navi, no network. Run: python3 tests/test_recast_decisions_534.py"""
import atexit
import os
import shutil
import sqlite3
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
TMP = tempfile.mkdtemp(prefix="hounds-recastdec-")
atexit.register(shutil.rmtree, TMP, ignore_errors=True)
os.environ["NAVI_CACHE_DIR"] = os.path.join(TMP, "cache")

fails = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        fails.append(msg)


R_ACC, R_REC, R_IGN = ("11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222",
                       "33333333-3333-3333-3333-333333333333")


def mk(name, recorded=True):
    p = os.path.join(TMP, name)
    c = sqlite3.connect(p)
    extra = (", severity_modification_type TEXT, original_severity TEXT, recast_reason TEXT, recast_rule_uuid TEXT"
             if recorded else "")
    c.executescript("""
    CREATE TABLE assets (uuid TEXT, hostname TEXT, fqdn TEXT, ip_address TEXT, acr TEXT);
    CREATE TABLE vulns (finding_id TEXT, asset_uuid TEXT, plugin_id TEXT, plugin_name TEXT, severity TEXT,
                        state TEXT, cves TEXT, score REAL, output TEXT, port TEXT%s);
    CREATE TABLE plugins (plugin_id TEXT, name TEXT, cves TEXT, severity TEXT);
    CREATE TABLE vuln_route (route_id INTEGER PRIMARY KEY, app_name TEXT, plugin_list TEXT, total_vulns INTEGER, vuln_type TEXT);
    CREATE TABLE vuln_paths (path_id INTEGER PRIMARY KEY, plugin_id TEXT, path TEXT, asset_uuid TEXT, finding_id TEXT);
    CREATE TABLE tags (tag_id INTEGER PRIMARY KEY, asset_uuid TEXT, asset_ip TEXT, tag_key TEXT, tag_uuid TEXT,
                       tag_value TEXT, tag_added_date TEXT);
    """ % extra)
    for u, ip in (("a1", "10.0.0.1"), ("a2", "10.0.0.2"), ("a3", "10.0.0.3")):
        c.execute("INSERT INTO assets VALUES (?,?,?,?,?)", (u, u, u, ip, "5"))
    # (asset, plugin, current severity, modification, original severity, rule)
    rows = [("a1", "100", "high", "ACCEPTED", "high", R_ACC),
            ("a2", "200", "low", "RECASTED", "high", R_REC),
            ("a3", "300", "info", "RECASTED", "critical", R_IGN),     # recast DOWN to info
            ("a3", "400", "medium", "NONE", "medium", ""),
            ("a1", "400", "medium", "NONE", "medium", "")]
    for i, (a, pid, sev, mod, osev, rid) in enumerate(rows):
        if recorded:
            c.execute("INSERT INTO vulns(finding_id, asset_uuid, plugin_id, severity, state, severity_modification_type,"
                      " original_severity, recast_rule_uuid) VALUES (?,?,?,?,?,?,?,?)",
                      (str(i), a, pid, sev, "open", mod, osev, rid))
        else:
            c.execute("INSERT INTO vulns(finding_id, asset_uuid, plugin_id, severity, state) VALUES (?,?,?,?,?)",
                      (str(i), a, pid, sev, "open"))
    c.execute("INSERT INTO vuln_route VALUES (1, 'WebApp', \"['100', '200', '300']\", 3, 'App')")
    c.execute("INSERT INTO vuln_route VALUES (2, 'Other', \"['400']\", 2, 'App')")
    c.execute("INSERT INTO vuln_paths(plugin_id, path, asset_uuid) VALUES ('300', '/opt/x', 'a3')")
    c.executescript("""CREATE TABLE recast (rule_id text PRIMARY KEY, rule_name text, description text, resource_type text,
        action text, severity text, original_severity text, compliance_result text, comment text, false_positive text,
        filter text, plugin_id text, cves text, expires_at text, disabled text, disabled_reason text, disabled_at text,
        disabled_by text, created_by text, created_at text, updated_by text, updated_at text, last_processed_at text,
        container_id text);""")
    for rid, act, sev, pid in ((R_ACC, "ACCEPT", "", "100"), (R_REC, "RECAST", "LOW", "200"), (R_IGN, "RECAST", "NONE", "300")):
        c.execute("INSERT INTO recast(rule_id, rule_name, resource_type, action, severity, comment, filter, disabled)"
                  " VALUES (?,?,?,?,?,?,?,?)", (rid, act + " " + pid, "HOST", act, sev, "why",
                                                 '{"and":[{"property":"definition.id","operator":"eq","value":["%s"]}]}' % pid,
                                                 "False"))
    c.commit()
    c.close()
    return p


from core import recast as rc  # noqa: E402

# ── findings source ────────────────────────────────────────────────────────────────────────────
P = mk("rec.db")
d = rc.decisions(P)
check(d.source == "findings", "recorded state → source 'findings'")
check(d.kind("100", "a1") == "Accepted" and d.kind("200", "a2") == "Mitigated" and d.kind("300", "a3") == "Ignored"
      and d.kind("400", "a1") is None, "ACCEPTED → Accepted · RECASTED → Mitigated · RECASTED to info → Ignored")
check(rc.decision_of("RECASTED", "0") == "Ignored" and rc.decision_of("NONE", "high") is None, "decision_of edge cases")
ign = list(rc.ignored_findings(P))
check(ign == [("300", "a3", "WebApp", ("/opt/x",))], f"recast-to-info finding comes back with route + path: {ign}")

from agents.exproute import agent as XA  # noqa: E402
b = XA._base(P)
z = XA.zipper(b, P)
f = z["findings"]
check(f["total"] == 5, f"the recast-to-info finding is on the surface (5 open findings): {f['total']}")
check((f["accepted"], f["mitigated"], f["ignored"], f["decided"]) == (1, 1, 1, 3),
      f"decided split 1 accepted / 1 mitigated / 1 ignored: {f}")
check(z["rules"]["source"] == "findings" and z["rules"]["decisions"] == {"Mitigated": 1, "Accepted": 1, "Ignored": 1},
      "zip carries the Tenable decision counts")
om = XA.ownership_map(P, base=b)
web = next(r for r in om["routes"] if r["name"] == "WebApp")
check(web["status"] in ("mitigated", "accepted", "ignored") and sum((web.get("decisions") or {}).values()) == 3,
      f"a route whose findings are all decided in Tenable takes a decision status: {web['status']} {web.get('decisions')}")
opt = next(p for p in om["paths"] if p["name"] == "/opt/x")
check(opt["status"] == "ignored", f"a path with only a recast-to-info finding is Ignored: {opt['status']}")

# an Owner tag still wins over a Tenable decision (an owner is an owner)
c = sqlite3.connect(P)
c.execute("INSERT INTO tags(asset_uuid, tag_key, tag_value) VALUES ('a1', 'Owner', 'WebApp: alice')")
c.commit()
c.close()
f2 = XA.zipper(XA._base(P), P)["findings"]
check(f2["owned"] == 1 and f2["accepted"] == 0 and f2["accepted_rule"] == 1,
      f"owned beats decided; the Tenable count still sees the accept: {f2}")

# Asset Ownership: the same split per asset
from core import asset_ownership as AO  # noqa: E402
tdec = {}
g = AO._finding_members(P, None, tdec)
check(tdec.get("a3", {}).get(("WebApp", ("/opt/x",))) == {"Ignored": 1}, f"asset ownership sees the Ignored finding: {tdec.get('a3')}")
own = AO._asset_ownership({"_tagmap": {}}, g["a2"], tdec.get("a2"))
check(own["mitigated"] == 1 and own["dispositioned"] == 1, f"asset ownership: recast counts as Mitigated: {own}")

# SLA: Tenable decisions join the exclusion set
ex = rc.MergedEX({}, rc.decisions(P))
check(bool(ex) and "100" in ex.get("a1") and "400" not in ex.get("a1"), "SLA exclusion includes decided findings only")

# Recast & Accept: exact per-rule counts from the findings
from agents.recast import agent as RA  # noqa: E402
im = RA.impacts(P)
check(im["source"] == "findings" and im["impact"][R_REC]["findings"] == 1 and im["impact"][R_IGN]["findings"] == 1,
      f"per-rule counts from recast_rule_uuid: {im['impact']}")

# ── rules source (older navi.db: no recast columns on findings) ───────────────────────────────
Q = mk("old.db", recorded=False)
d2 = rc.decisions(Q)
check(d2.source == "rules" and d2.kind("100", "a1") == "Accepted" and d2.kind("200", "a2") == "Mitigated"
      and d2.kind("300", "a3") == "Ignored", "no recorded state → estimated from the rules, same labels")
check(list(rc.ignored_findings(Q)) == [], "rules source adds nothing back (can't see recast-to-info findings)")
check(RA.impacts(Q)["source"] == "rules", "per-rule counts fall back to the rules")

print("\n%d failure(s)" % len(fails))
sys.exit(1 if fails else 0)
