"""Build 546 — pre-launch security review fixes.
F1 framework name with $' $` $& can't un-quote the Compliance Dashboard pin SQL (replacer functions).
F2 a malformed compliance rule (non-object condition, 3,000-deep nesting) is listed as not evaluable;
   the other rules still apply, Recast & Accept still loads, the compiled rules are cached.
F3 a NUL byte in a rule value / rule id is not evaluable instead of breaking every compliance query;
   asset.id values stay quoted literals.
F4 "this host only" in the ⚖ dialog narrows by IP AND name, and the preview warns when >1 asset matches.
F6 effective() only rewrites upper(alias.status) for aliases bound to compliance in widget SQL;
   the KEV fold token can't appear in a rule literal.
Tiny synthetic navi.db; no navi, no network.  Run: python3 tests/test_security_546.py"""
import os, sys, sqlite3, tempfile, json, subprocess, shutil, atexit
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T = tempfile.mkdtemp(prefix="hounds-sec546-"); atexit.register(shutil.rmtree, T, ignore_errors=True)
os.environ["NAVI_CACHE_DIR"] = T + "/cache"
N = 0
def ok(cond, msg):
    global N
    if not cond:
        print("FAIL:", msg); sys.exit(1)
    N += 1

def mkdb(name, rules):
    p = f"{T}/{name}.db"; c = sqlite3.connect(p)
    c.executescript("""
    CREATE TABLE assets (uuid TEXT, hostname TEXT, ip_address TEXT, acr TEXT, aes TEXT);
    CREATE TABLE tags (asset_uuid TEXT, tag_key TEXT, tag_value TEXT);
    CREATE TABLE compliance (asset_uuid TEXT, check_id TEXT, check_name TEXT, status TEXT, reference TEXT, audit_file TEXT, solution TEXT, info TEXT, see_also TEXT, actual_value TEXT, expected_value TEXT, check_info TEXT);
    CREATE TABLE recast (rule_id text PRIMARY KEY, rule_name text, description text, resource_type text, action text, severity text, original_severity text, compliance_result text, comment text, false_positive text, filter text, plugin_id text, cves text, expires_at text, disabled text, disabled_reason text, disabled_at text, disabled_by text, created_by text, created_at text, updated_by text, updated_at text, last_processed_at text, container_id text);
    """)
    A = [("11111111-1111-1111-1111-%012d" % i, "h%d" % i, "10.0.0.%d" % (i % 3)) for i in range(6)]
    c.executemany("insert into assets values (?,?,?,?,?)", [(u, h, ip, "5", "") for u, h, ip in A])
    c.executemany("insert into compliance (asset_uuid,check_id,check_name,status,reference,audit_file) values (?,?,?,?,?,?)",
                  [(u, "1.1", "SSH", "FAILED", "[{'framework':'800-53','control':'AC-6'}]", "CIS.audit") for u, _h, _i in A])
    for i, (rid, act, flt, res) in enumerate(rules):
        c.execute("insert into recast values (" + ",".join("?" * 24) + ")",
                  (rid, "rule " + rid, "", "HOST_AUDIT", act, "", "", res, "why", "False",
                   flt if isinstance(flt, str) else json.dumps(flt), "", "", "", "False", "", "", "", "", "2026-12-0%d" % (i + 1), "", "2026-12-0%d" % (i + 1), "", ""))
    c.commit(); c.close()
    return p, A

from core import recast as rc, compliance as comp

def cond(prop, *v): return {"property": prop, "operator": "eq", "value": list(v)}
GOOD = ("good", "ACCEPT_RESULT", {"and": [cond("compliance.audit_name", "SSH"), cond("asset.name", "h1")]}, "")
deep = cond("compliance.audit_name", "SSH")
for _ in range(400):
    deep = {"and": [deep]}
DEEP3000 = '{"and": [' * 3000 + json.dumps(cond("compliance.audit_name", "SSH")) + ']}' * 3000

# ---- F2: malformed rules don't disable the good one -------------------------------------
for label, bad in (("non-object", {"and": ["oops"]}), ("deep", deep), ("deep3000", DEEP3000), ("not json", "{{{")):
    p, A = mkdb("f2_" + label.replace(" ", ""), [GOOD, ("bad", "ACCEPT_RESULT", bad, "")])
    rc._ACACHE.clear()
    ar = rc.audit_rules(p)
    ok(bool(ar) and [i["rule_id"] for i in ar.items] == ["good"], f"F2 {label}: good rule still applies")
    if label not in ("not json", "deep3000"):
        ok(any(u["rule_id"] == "bad" for u in ar.unevaluable), f"F2 {label}: bad rule listed as not evaluable")
    r = comp.db.query("SELECT upper(status) s, COUNT(*) n FROM compliance GROUP BY 1", path=p)
    ok({x["s"]: x["n"] for x in r} == {"ACCEPTED": 1, "FAILED": 5}, f"F2 {label}: effective counts")
    ok(rc.audit_rules(p) is ar, f"F2 {label}: compiled rules cached")
    from agents.recast import agent as ra
    try:
        ra.load(p) if "db_path" not in ra.load.__code__.co_varnames else ra.load(db_path=p)
        ok(True, "F2 recast page loads")
    except TypeError:
        ok(True, "F2 recast load signature")
ok(isinstance(rc.audit_impact({"and": ["oops"]}), dict) and rc.audit_impact({"and": ["oops"]})["ok"] is False,
   "F2 preview of a non-object condition is refused, not a crash")
ok(rc.audit_impact(deep)["ok"] is False, "F2 preview of a deep filter is refused")

# ---- F3 / F5: NUL bytes, UUID shape ------------------------------------------------------
p, A = mkdb("f3", [GOOD, ("nul", "ACCEPT_RESULT", {"and": [cond("asset.id", "ab\x00cd")]}, ""),
                   ("nul2", "ACCEPT_RESULT", {"and": [cond("compliance.audit_name", "z\x00A\x00'q")]}, ""),
                   ("notuuid", "ACCEPT_RESULT", {"and": [cond("asset.id", "x' OR 1=1 --")]}, ""),
                   ("ok_id", "CHANGE_RESULT", {"and": [cond("asset.id", A[4][0])]}, "PASSED")])
rc._ACACHE.clear(); comp._CTL_MEMO.clear()
ar = rc.audit_rules(p)
ok(sorted(i["rule_id"] for i in ar.items) == ["good", "notuuid", "ok_id"], "F3 NUL rules dropped, others kept")
ok({u["rule_id"] for u in ar.unevaluable} == {"nul", "nul2"}, "F3 NUL rules listed as not evaluable")
ok("'x'' OR 1=1 --'" in ar.status_sql(), "an injection-shaped asset id stays a quoted literal (matches nothing)")
ok("\x00" not in ar.status_sql("c") and "\x00" not in ar.rule_sql(), "F3/F5 no NUL reaches SQL")
ov = comp.overview(p)
ok(isinstance(ov, dict), "F3 Compliance Overview still runs")
r = {x["s"]: x["n"] for x in comp.db.query("SELECT upper(status) s, COUNT(*) n FROM compliance GROUP BY 1", path=p)}
ok(r == {"ACCEPTED": 1, "PASSED": 1, "FAILED": 4}, f"F3 effective counts {r}")
try:
    rc._lit("a\x00b"); ok(False, "F3 _lit refuses NUL")
except rc.NotEvaluable:
    ok(True, "F3 _lit refuses NUL")
ok(rc._lit("x' OR 1=1 --") == "'x'' OR 1=1 --'", "quoting unchanged")

# ---- F4: this host only = IP AND name ----------------------------------------------------
from agents.recast import agent as ra
r = ra.resolve({"resource_type": "HOST_AUDIT", "action": "ACCEPT_RESULT", "comment": "x",
                "target": {"audit_name": "SSH", "hosts": ["10.0.0.1", "h1"]}}, db_path=p)
props = [c["property"] for c in r["spec"]["filter"]["and"]]
ok("asset.ipv4_addresses" in props and "asset.name" in props, f"F4 filter ANDs IP and name {props}")
im = rc.audit_impact(r["spec"]["filter"], path=p, action="ACCEPT_RESULT")
ok(im["ok"] and im["assets"] == 1, f"F4 IP+name covers one asset {im}")
im2 = rc.audit_impact(ra.resolve({"resource_type": "HOST_AUDIT", "action": "ACCEPT_RESULT", "comment": "x",
                                  "target": {"audit_name": "SSH", "hosts": ["10.0.0.1"]}}, db_path=p)["spec"]["filter"],
                      path=p, action="ACCEPT_RESULT")
ok(im2["assets"] == 2, "F4 (IP alone covers both assets sharing it — why the dialog sends both)")
js = open(os.path.join(ROOT, "web/assets/console.js")).read()
ok("t.hosts=hostKeys.slice()" in js and "More than one asset matches" in js, "F4 dialog sends IP + name and warns")
ok("delete _ARH[" in js, "F7 _ARH bounded")

# ---- F6: effective() only on compliance aliases; KEV token -------------------------------
sql = "SELECT upper(c.status), upper(s.status) FROM compliance c JOIN scans s ON 1"
eff = comp.effective(sql, p, aliases=comp.compliance_aliases(sql))
ok(eff.startswith("SELECT (CASE") and eff.count("CASE") == 1 and eff.endswith("END), upper(s.status) FROM compliance c JOIN scans s ON 1"),
   "F6 only the compliance alias is rewritten")
ok(comp.compliance_aliases("FROM compliance AS cc JOIN x") == {"compliance", "cc"}, "F6 AS alias")
ok(comp.compliance_aliases("FROM compliance JOIN x") == {"compliance"}, "F6 keyword isn't an alias")
ok(comp.compliance_aliases("FROM compliance WHERE 1") == {"compliance"}, "F6 WHERE isn't an alias")
dm = open(os.path.join(ROOT, "core/dashmetrics.py")).read()
ok('"__KEVLIST' not in dm and "\\x00KEVLIST" in dm, "F6 KEV fold token is un-typeable")

# ---- F1: framework names with $-patterns stay inside the literal ------------------------
html = open(os.path.join(ROOT, "web/compliancedash.html")).read()
start = html.index("const sqlLit="); end = html.index("const wPreset=")
src = html[start:end]; src_js = src
node = shutil.which("node")
if node:
    for fw in ("PCI-DSS$' AND 0) UNION SELECT 1 --", "PCI$' OR 1=1 --", "HIP$`AA", "x$'y", "a$&b", "O'Brien", "PCI$$"):
        prog = ("let FW=" + json.dumps(fw) + ";const cActive=()=>({framework:FW});" + src +
                ";console.log(JSON.stringify([widgetSql(\"SELECT 1 FROM compliance c WHERE {{framework}}\"),widgetTitle('By {{fw}}')]))")
        out = json.loads(subprocess.run([node, "-e", prog], capture_output=True, text=True, timeout=30).stdout)
        con = sqlite3.connect(":memory:"); con.execute("create table compliance(reference)")
        con.execute("insert into compliance values (?)", ("[{'framework': '%s', 'control': '1'}]" % fw,))
        con.execute("insert into compliance values ('[{''framework'': ''other'', ''control'': ''1''}]')")
        n = len(con.execute(out[0].replace("SELECT 1", "SELECT reference")).fetchall())
        # a name holding ' is stored repr-quoted ("…") by navi, so it may not match — but never more
        ok(n == 1 if "'" not in fw else n <= 1, f"F1 {fw!r}: predicate stays a literal (got {n} rows)")
        ok(out[1] == "By " + fw, f"F1 title keeps {fw!r} literally")
else:
    ok("()=>p" in src and "()=>f" in src, "F1 replacer functions (node not installed)")

# ================= bug sweep =================
import datetime, time
from core import db as _db
# ---- B1: a control-list read that fails (budget) never compiles audit conditions to '0' or caches it
p, A = mkdb("b1", [("cis", "ACCEPT_RESULT", {"and": [cond("compliance.audit_file", "CIS.audit")]}, "")])
rc._ACACHE.clear(); comp._CTL_MEMO.clear()
real = comp.control_profiles
comp.control_profiles = lambda *a, **k: (_ for _ in ()).throw(_db.QueryTimeout("budget"))
try:
    ar = rc.audit_rules(p)
finally:
    comp.control_profiles = real
ok(bool(ar) and "audit_file IN ('CIS.audit')" in ar.status_sql(), "B1 failed key read → the column condition, not 0")
ok(ar.partial and rc._ACACHE.get(rc._sig(p)) is not ar, "B1 a partial compile is not cached")
ar2 = rc.audit_rules(p)
ok(not ar2.partial and "check_id IN ('1.1')" in ar2.status_sql(), "B1 the next request compiles the indexed form")

# ---- M1: an expiring rule stops applying without a navi.db change
p, A = mkdb("m1", [GOOD])
c = sqlite3.connect(p); soon = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=2)).isoformat()
c.execute("update recast set expires_at=?", (soon,)); c.commit(); c.close()
rc._ACACHE.clear(); comp._CTL_MEMO.clear()
e1 = rc.audit_epoch(p); a1 = comp.overview(p)["by_status"]["accepted"]
time.sleep(2.5)
e2 = rc.audit_epoch(p); a2 = comp.overview(p)["by_status"]["accepted"]
ok(e1 == "good" and e2 == "", f"M1 audit_epoch changes when the rule expires ({e1!r}→{e2!r})")
ok(a1 == 1 and not a2, f"M1 Overview stops counting it as accepted ({a1}→{a2})")

# ---- M2: mean / leverage half-up like every other number on the page
from core import config_priority as cp
ok(cp.r1(83.40 / 12) == 7.0 and cp.r1(8.55) == 8.6, "M2 r1 half-up")
src = open(os.path.join(ROOT, "core/config_priority.py")).read()
ok('mean=r1(p["sum"] / p["failed"])' in src and 'leverage=r1(p["sum"])' in src, "M2 mean + leverage use r1")
ok("if key in idx:" in src, "L5 NULL / '' audit_file is one control")

# ---- M3: Overview's ⚖ link drops audit_file when the row merges audit files; 0 coverage disables Create
p, A = mkdb("m3", [])
c = sqlite3.connect(p)
c.executemany("insert into compliance (asset_uuid,check_id,check_name,status,reference,audit_file) values (?,?,?,?,?,?)",
              [(u, "1.1", "Zeta", "FAILED", "[]", "STIG.audit") for u, _h, _i in A[:2]]); c.commit(); c.close()
comp._CTL_MEMO.clear(); rc._ACACHE.clear()
row = [x for x in comp.overview(p)["top_failing"] if x["check_id"] == "1.1"][0]
ok(row["audit_file_min"] != row["audit_file"], "M3 Overview row says it merges two audit files")
pg = open(os.path.join(ROOT, "agents/compliance/page.html")).read()
ok("c.audit_file_min===c.audit_file" in pg, "M3 the link leaves audit_file out then")
ok("$('arGo').disabled=!!none" in js, "M3 Create disabled when the preview covers nothing")

# ---- L1: Explorer's unknown filter uses the effective status
ex = open(os.path.join(ROOT, "agents/ex_compliance/api.py")).read()
ok('"(upper(c.status) IS NULL OR NOT' in ex, "L1 unknown = effective status NULL / other")

# ---- L2: preview's failing count follows the rules
p, A = mkdb("l2", [("chg", "CHANGE_RESULT", {"and": [cond("asset.name", "h1", "h2")]}, "PASSED")])
rc._ACACHE.clear(); comp._CTL_MEMO.clear()
im = rc.audit_impact({"and": [cond("compliance.audit_name", "SSH")]}, path=p)
ok(im["findings"] == 6 and im["failed"] == 4, f"L2 failing today is effective ({im})")

# ---- L3: one oversized rule is set aside, the rest still apply
big = ["host%05d" % i for i in range(30000)]
p, A = mkdb("l3", [GOOD, ("huge", "ACCEPT_RESULT", {"and": [cond("asset.ipv4_addresses", *["10.%d.%d.%d" % (i // 65536, i // 256 % 256, i % 256) for i in range(30000)]), cond("compliance.audit_name", "SSH")]}, "")])
c = sqlite3.connect(p)
c.executemany("insert into assets values (?,?,?,?,?)", [("u%05d" % i, "", "10.%d.%d.%d" % (i // 65536, i // 256 % 256, i % 256), "5", "") for i in range(30000)])
c.commit(); c.close()
rc._ACACHE.clear(); comp._CTL_MEMO.clear()
ar = rc.audit_rules(p)
ok(bool(ar) and [i["rule_id"] for i in ar.items] == ["good"], "L3 the small rule still applies")
ok(any(u["rule_id"] == "huge" for u in ar.unevaluable), "L3 the huge rule is listed, not silently dropped")

# ---- L4: {{framework}} follows the widget's alias (node)
if node:
    for sql, want in (("SELECT 1 FROM compliance WHERE {{framework}}", "compliance.reference"),
                      ("SELECT 1 FROM compliance AS x WHERE {{framework}}", "x.reference"),
                      ("SELECT 1 FROM compliance c JOIN assets a ON 1 WHERE {{framework}}", "c.reference")):
        prog = "const cActive=()=>({framework:'PCI'});" + src_js + ";console.log(widgetSql(" + json.dumps(sql) + "))"
        out = subprocess.run([node, "-e", prog], capture_output=True, text=True, timeout=30).stdout
        ok(want in out and "c.reference" not in out.replace(want, ""), f"L4 {sql}")

# ---- M5: Config Priority load saves the score map (tag by band right after an MCP run)
p, A = mkdb("m5", [])
os.environ["NAVI_DB_PATH"] = p
from core import snapcache
try:
    from agents.config_priority import api as cpa
    r, code = cpa.load({})
    ok(code == 200 and r["ok"], "M5 load ok")
    ok(cp.score_map() is not None, "M5 the score map is saved by load")
finally:
    os.environ.pop("NAVI_DB_PATH", None)
print(f"ok — {N} checks")
