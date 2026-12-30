"""Build 543 — compliance Accept result / Change result rules (Recast & Accept, HOST_AUDIT) applied
on every compliance surface. An independent row-by-row Python evaluation of the rules is the
reference; core.recast.audit_rules() compiles them to one SQL expression for a row's EFFECTIVE result.
Covers: active-only (expired / disabled ignored), unevaluable rules reported (port, Change result
without a result), Accept only touches failed / warning rows, Accept beats Change, the newest Change
wins, OR filters, asset name / IP / id, a check_id shared by two audits (the column fallback), NULL
audit_file; Compliance Overview, Drill-down (decided_by + scanned), Dashboard (frameworks + board),
Explorer (accepted filter + kpi), Configuration Priority (accepted not rated), Exposure Score's
fallback, board widgets (dashmetrics note), Attack Paths; coverage + preview in Recast & Accept; the
⚖ dialog on the pages; no rules → SQL unchanged; with ⚡ Optimize the rollups stay on covering indexes.
Tiny synthetic navi.db; no navi, no network.
Run: python3 tests/test_compliance_rules_543.py"""
import os, sys, sqlite3, tempfile, json, random
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T = tempfile.mkdtemp(prefix="hounds-crules-"); import atexit, shutil; atexit.register(shutil.rmtree, T, ignore_errors=True)
os.environ["NAVI_CACHE_DIR"] = T + "/cache"
p = T + "/navi.db"; c = sqlite3.connect(p)
c.executescript("""
CREATE TABLE assets (uuid TEXT, hostname TEXT, ip_address TEXT, acr TEXT, aes TEXT);
CREATE TABLE vulns (asset_uuid TEXT, plugin_id TEXT, plugin_name TEXT, severity TEXT, state TEXT, cves TEXT, xrefs TEXT, score REAL, output TEXT);
CREATE TABLE tags (asset_uuid TEXT, tag_key TEXT, tag_value TEXT);
CREATE TABLE compliance (asset_uuid TEXT, check_id TEXT, check_name TEXT, status TEXT, reference TEXT, audit_file TEXT, solution TEXT, info TEXT, see_also TEXT, actual_value TEXT, expected_value TEXT, check_info TEXT);
CREATE TABLE recast (rule_id text PRIMARY KEY, rule_name text, description text, resource_type text, action text, severity text, original_severity text, compliance_result text, comment text, false_positive text, filter text, plugin_id text, cves text, expires_at text, disabled text, disabled_reason text, disabled_at text, disabled_by text, created_by text, created_at text, updated_by text, updated_at text, last_processed_at text, container_id text);
""")
A = [("a%02d" % i, "h%d" % i, "10.0.0.%d" % i) for i in range(30)]
c.executemany("insert into assets values (?,?,?,?,?)", [(u, h, ip, str(1 + i % 10), "") for i, (u, h, ip) in enumerate(A)])
CTL = [("CIS.audit", "1.1", "SSH root login disabled", "[{'framework':'800-53','control':'AC-6'},{'framework':'PCI','control':'2.2'}]"),
       ("CIS.audit", "1.2", "Password expiry", "[{'framework':'800-53','control':'IA-5'}]"),
       ("STIG.audit", "1.1", "Same id in another audit", "[{'framework':'HIPAA','control':'164.312'}]"),
       (None, "9.9", "No audit file", "[{'framework':'PCI','control':'8.3'}]")]
random.seed(11)
rows = []
for u, h, ip in A:
    for af, cid, nm, ref in CTL:
        rows.append((u, cid, nm, random.choice(["PASSED", "FAILED", "FAILED", "WARNING"]), ref, af, "fix " + nm))
c.executemany("insert into compliance (asset_uuid,check_id,check_name,status,reference,audit_file,solution) values (?,?,?,?,?,?,?)", rows)


def rule(rid, name, act, flt, result="", expires="", disabled="False", updated="2026-12-01"):
    return (rid, name, "", "HOST_AUDIT", act, "", "", result, "why", "False", json.dumps(flt), "", "", expires, disabled,
            "", "", "", "", updated, "", updated, "", "")


def AND(*xs):
    return {"and": list(xs)}


def cond(prop, *vals):
    return {"property": prop, "operator": "eq", "value": list(vals)}


RULES = [
    rule("r1", "Accept SSH on h1-h3", "ACCEPT_RESULT", AND(cond("compliance.audit_name", "SSH root login disabled"), cond("asset.name", "h1", "h2", "h3"))),
    rule("r2", "Password expiry → pass", "CHANGE_RESULT", AND(cond("compliance.audit_file", "CIS.audit"), cond("compliance.audit_name", "Password expiry")), "PASSED"),
    rule("r3", "STIG → failed", "CHANGE_RESULT", AND(cond("compliance.audit_file", "STIG.audit")), "FAILED", updated="2026-12-02"),
    rule("r4", "Expired accept", "ACCEPT_RESULT", AND(cond("compliance.audit_name", "Password expiry")), expires="2020-01-01T00:00:00Z"),
    rule("r5", "Disabled change", "CHANGE_RESULT", AND(cond("compliance.audit_name", "No audit file")), "PASSED", disabled="True"),
    rule("r6", "Port rule", "ACCEPT_RESULT", AND(cond("port", "22"))),
    rule("r7", "SSH → warning on h7/a08", "CHANGE_RESULT",
         AND(cond("compliance.audit_name", "SSH root login disabled"), {"or": [cond("asset.ipv4_addresses", "10.0.0.7"), cond("asset.id", "a08")]}), "WARNING"),
    rule("r8", "Older change on h1-h3 SSH", "CHANGE_RESULT", AND(cond("compliance.audit_name", "SSH root login disabled"), cond("asset.name", "h1", "h2", "h3")), "PASSED", updated="2026-11-01"),
    rule("r9", "Change without a result", "CHANGE_RESULT", AND(cond("compliance.audit_name", "Password expiry"))),
    rule("r10", "NULL audit file → pass on h5", "CHANGE_RESULT", AND(cond("compliance.audit_name", "No audit file"), cond("asset.id", "a05")), "PASSED"),
]
c.executemany("insert into recast values (" + ",".join("?" * 24) + ")", RULES)
c.commit(); c.close()
os.environ["NAVI_DB_PATH"] = p

from core import recast as rc, compliance as comp
ok = 0


def check(cond_, msg):
    global ok
    assert cond_, msg
    ok += 1


# ---- the reference: rules evaluated row by row in Python ---------------------------------------
HOST = {u: (h, ip) for u, h, ip in A}


def match(flt, row):
    u, cid, nm, st, ref, af = row
    if "and" in flt:
        return all(match(x, row) for x in flt["and"])
    if "or" in flt:
        return any(match(x, row) for x in flt["or"])
    pr, vs = flt["property"], flt["value"]
    return {"compliance.audit_file": af in vs, "compliance.audit_name": nm in vs, "asset.name": HOST[u][0] in vs,
            "asset.ipv4_addresses": HOST[u][1] in vs, "asset.id": u in vs}[pr]


ACTIVE = [r for r in RULES if r[0] in ("r1", "r2", "r3", "r7", "r8", "r10")]


def eff(row):
    st = row[3]
    for r in ACTIVE:
        if r[4] == "ACCEPT_RESULT" and match(json.loads(r[10]), row) and st in ("FAILED", "WARNING"):
            return "ACCEPTED"
    for r in sorted([r for r in ACTIVE if r[4] == "CHANGE_RESULT"], key=lambda r: r[21], reverse=True):
        if match(json.loads(r[10]), row):
            return r[7]
    return st


ROWS = list(sqlite3.connect(p).execute("SELECT asset_uuid, check_id, check_name, status, reference, audit_file FROM compliance"))
EFF = [eff(r) for r in ROWS]


def tally(pred=lambda r: True):
    out = {"passed": 0, "failed": 0, "warning": 0, "accepted": 0}
    for r, e in zip(ROWS, EFF):
        if pred(r):
            out[{"PASSED": "passed", "FAILED": "failed", "WARNING": "warning", "ACCEPTED": "accepted"}[e]] += 1
    return out


# ---- compile ---------------------------------------------------------------------------------
ar = rc.audit_rules(p)
inf = ar.info()
check(inf["applied"] and inf["accept_result_rules"] == 1 and inf["change_result_rules"] == 5, f"active rules compiled {inf}")
un = {u["rule_id"] for u in inf["unevaluable"]}
check(un == {"r6", "r9"}, f"port rule and result-less Change rule reported, expired / disabled ignored ({un})")
sql = ar.status_sql()
check("audit_file IN ('STIG.audit')" in sql, "a check_id shared by two audits falls back to the audit_file column")
check("check_id IN ('1.2')" in sql and "check_name IN" not in sql.split("WHEN")[2], "an exact condition is rewritten to check_id")

# ---- every row's effective result -------------------------------------------------------------
got = [r[0] for r in sqlite3.connect(p).execute(f"SELECT {sql} FROM compliance ORDER BY rowid")]
check(got == EFF, "the SQL expression equals the row-by-row evaluation for every row")
check(any(e == "ACCEPTED" for e in EFF) and any(r[3] == "PASSED" and match(json.loads(RULES[0][10]), r) for r in ROWS),
      "…the data has accepted rows and passing rows the Accept rule covers")
for r, e in zip(ROWS, EFF):
    if r[3] == "PASSED" and match(json.loads(RULES[0][10]), r):
        check(e != "ACCEPTED", "Accept never turns a passing result into Accepted")

# ---- Compliance Overview / scope -----------------------------------------------------------------
ov = comp.overview(p)
want = tally()
check({k: ov["by_status"][k] for k in want} == want, f"Overview by status {ov['by_status']} vs {want}")
pf = want["passed"] + want["failed"]
check(ov["pass_pct"] == round(100.0 * want["passed"] / pf, 1), "pass rate leaves accepted out of both sides")
c2 = sqlite3.connect(p); c2.execute("insert into tags values ('a01','Env','Lab'),('a02','Env','Lab'),('a09','Env','Lab')"); c2.commit(); c2.close()
rc._ACACHE.clear()
os_ = comp.overview(p, scope=("Env", "Lab"))
wl = tally(lambda r: r[0] in ("a01", "a02", "a09"))
check({k: os_["by_status"][k] for k in wl} == wl, "a tag view counts the same effective results")

# ---- Drill-down ------------------------------------------------------------------------------------
d = comp.asset_detail(p, "a01")
ssh = next(x for x in d["checks"] if x["check_name"] == "SSH root login disabled")
raw = next(r for r in ROWS if r[0] == "a01" and r[2] == "SSH root login disabled")
if raw[3] in ("FAILED", "WARNING"):
    check(ssh["status"] == "accepted" and ssh["decided_by"]["rule_id"] == "r1" and ssh["scanned"] == raw[3].lower(),
          "Drill-down: accepted, which rule, what the scan said")
else:
    check(ssh["status"] == "passed" and ssh["decided_by"]["rule_id"] == "r8", "Drill-down: a passing result goes to the Change rule, not Accept")
d5 = comp.asset_detail(p, "a05")
nf = next(x for x in d5["checks"] if x["check_name"] == "No audit file")
check(nf["status"] == "passed" and nf["decided_by"]["rule_id"] == "r10", "a NULL audit_file row is decided by its rule")
check({k: d["by_status"][k] for k in ("passed", "failed", "warning", "accepted")} == tally(lambda r: r[0] == "a01"), "Drill-down counts")

# ---- Dashboard ----------------------------------------------------------------------------------------
fl = {f["framework"]: f for f in comp.frameworks_list(p)["frameworks"]}
for fw in ("800-53", "PCI", "HIPAA"):
    w = tally(lambda r: any(x["framework"] == fw for x in comp.parse_reference(r[4])))
    check({k: fl[fw][k] for k in w} == w, f"Dashboard list {fw}: {fl[fw]} vs {w}")
    v = comp.framework_view(fw, p)
    check(v["by_status"] == w, f"Dashboard board {fw}")
    per = {}
    for r, e in zip(ROWS, EFF):
        if any(x["framework"] == fw for x in comp.parse_reference(r[4])):
            a = per.setdefault(r[0], [0, 0, 0])
            a[0] += e == "FAILED"; a[1] += e == "WARNING"; a[2] += e == "PASSED"
    check({x["asset_uuid"]: [x["failed"], x["warning"], x["passed"]] for x in v["assets_rows"]} == per, f"Dashboard per-asset {fw}")

# ---- Explorer ------------------------------------------------------------------------------------------
from agents.ex_compliance import api as ex
def exs(q):
    o, st = ex.search(q)
    return o["result"], st


o, st = exs({"status": "accepted"})
check(st == 200 and o["kpi"]["results"] == want["accepted"] and all(r["status"] == "accepted" for r in o["rows"]), "Explorer: accepted filter")
check(all(r["scanned_status"] in ("failed", "warning") for r in o["rows"]), "Explorer: shows what the scan reported")
o, st = exs({})
check(o["kpi"]["accepted"] == want["accepted"] and o["kpi"]["failed"] == want["failed"], "Explorer kpis")
o, st = exs({"status": "unknown"})
check(o["kpi"]["results"] == 0, "Explorer: 'other' doesn't swallow accepted rows")

# ---- Configuration Priority ---------------------------------------------------------------------------
from core import config_priority as cp
r = cp.overview(path=p, kev_catalog=({"vulnerabilities": []}, "test"))
check(r["kpi"]["accepted"] == want["accepted"] and r["kpi"]["failed"] == want["failed"], f"CPR counts {r['kpi']}")
acc = {(u, nm) for (u, cid, nm, s, rf, af), e in zip(ROWS, EFF) if e == "ACCEPTED"}
check(not any((f["uuid"], f["check_name"]) in acc for f in r["findings"]), "an accepted failure is never rated")
check(all(f.get("ip") for f in r["findings"]), "findings carry the IP for the ⚖ dialog")

# ---- Exposure Score fallback, Attack Paths, board widgets ----------------------------------------------
from core import fused_score as fs
cf = {s["uuid"]: s["comp"] for s, _ in fs.iter_scored(p)}
wf = {}
for r, e in zip(ROWS, EFF):
    wf[r[0]] = wf.get(r[0], 0) + (e == "FAILED")
check(all(cf.get(u, 0) == n for u, n in wf.items()), "Exposure Score's failed-check count follows the rules")
from core import dashmetrics
out, disp, info = dashmetrics.expand("SELECT COUNT(*) FROM compliance c WHERE upper(c.status)='FAILED'", path=p)
check(sqlite3.connect(p).execute(out).fetchone()[0] == want["failed"] and "effective_compliance" in info["defs"] and info["notes"],
      "board widgets count effective results and say so")
check("CASE" not in disp, "…and show the plain SQL")

# ---- Recast & Accept: coverage, preview, names ---------------------------------------------------------
from agents.recast import agent as ra
imp = ra.impacts(p)
im1 = imp["impact"]["r1"]
n1 = sum(1 for r in ROWS if match(json.loads(RULES[0][10]), r) and r[3] in ("FAILED", "WARNING"))
check(im1["ok"] and im1["unit"] == "results" and im1["findings"] == n1, f"coverage of an Accept rule = its failed / warning results ({im1})")
check(imp["impact"]["r6"]["ok"] is False and "port" in imp["impact"]["r6"]["reason"], "a port rule says why it isn't counted")
pv = ra.preview({"resource_type": "HOST_AUDIT", "action": "ACCEPT_RESULT", "comment": "x",
                 "target": {"audit_file": "CIS.audit", "audit_name": "Password expiry", "hosts": ["10.0.0.4"]}}, p)
check(not pv["problems"] and pv["impact"]["ok"] and pv["impact"]["assets"] <= 1, f"preview of a one-host Accept result ({pv['impact']})")
check(pv["spec"]["rule_name"].startswith("Accept result: Password expiry on 10.0.0.4"), f"auto name ({pv['spec']['rule_name']})")
pv2 = ra.preview({"resource_type": "HOST_AUDIT", "action": "CHANGE_RESULT", "compliance_result": "PASSED", "comment": "x",
                  "target": {"audit_name": "SSH root login disabled"}}, p)
check(not pv2["problems"] and pv2["impact"]["findings"] == 30, "preview of an everywhere Change result counts every result")
ld = ra.load(p)
check(ld["audit"]["applied"] and any(u["rule_id"] == "r6" for u in ld["matcher"]["unevaluable"]), "the page lists compliance rules it can't apply")

# ---- no rules → nothing changes -----------------------------------------------------------------------
q = "SELECT upper(status) FROM compliance"
c3 = sqlite3.connect(p); c3.execute("UPDATE recast SET disabled='True'"); c3.commit(); c3.close()
rc._ACACHE.clear()
check(comp.effective(q, p) == q and comp.status_expr(p) == "upper(status)", "no active compliance rules → SQL unchanged")
c3 = sqlite3.connect(p); c3.execute("UPDATE recast SET disabled='False' WHERE rule_id NOT IN ('r5')"); c3.commit(); c3.close()
rc._ACACHE.clear()

# ---- with ⚡ Optimize: same numbers, rollups stay on covering indexes ----------------------------------
from core import hx_optimize
hx_optimize.optimize(p)
rc._ACACHE.clear(); comp._CTL_MEMO.clear()
ov2 = comp.overview(p)
check({k: ov2["by_status"][k] for k in want} == want, "indexed: same Overview counts")
plan = " ".join(r[3] for r in sqlite3.connect(p).execute("EXPLAIN QUERY PLAN " + comp.effective(comp._CTRL_AGG, p)))
check("COVERING INDEX" in plan, f"indexed: the control rollup still reads a covering index with rules applied ({plan})")
plan2 = " ".join(r[3] for r in sqlite3.connect(p).execute("EXPLAIN QUERY PLAN " + comp.effective(
    "SELECT asset_uuid, SUM(CASE WHEN upper(status) LIKE 'FAIL%' THEN 1 ELSE 0 END) FROM compliance GROUP BY asset_uuid", p)))
check("INDEX" in plan2, f"indexed: the per-asset rollup uses an index ({plan2})")

# ---- the ⚖ dialog -----------------------------------------------------------------------------------------
js = open(os.path.join(ROOT, "web", "assets", "console.js"), encoding="utf-8").read()
check("function auditRuleDialog(" in js and "function auditRuleLink(" in js and "resource_type:'HOST_AUDIT'" in js, "the shared ⚖ dialog")
check("/api/recast/preview" in js.split("function auditRuleDialog(")[1] and "/api/recast/apply" in js.split("function auditRuleDialog(")[1],
      "…previews and creates through Recast & Accept")
for page in ("agents/compliance/page.html", "agents/compliance_asset/page.html", "web/compliancedash.html", "agents/config_priority/page.html"):
    check("auditRuleLink(" in open(os.path.join(ROOT, page), encoding="utf-8").read(), f"⚖ on {page}")
print(f"ok — {ok} checks")
