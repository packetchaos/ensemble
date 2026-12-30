"""Build 545 — Compliance Dashboard pinned widgets use the right columns. The presets run through the
dashboard engine (sql_preview: macros + compliance rules), compare status / severity case-insensitively,
count open findings only, give one row per asset, read KEV from the catalog match, and follow the board's
framework ({{framework}}). Each preset is run on sample_navi.db and checked against an independent query;
the old presets are mapped to the corrected ones. No navi, no network.
Run: python3 tests/test_compliance_pins_545.py"""
import os, sys, re, sqlite3, tempfile, shutil, subprocess
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T = tempfile.mkdtemp(prefix="hounds-pins-"); import atexit; atexit.register(shutil.rmtree, T, ignore_errors=True)
os.environ["NAVI_CACHE_DIR"] = T + "/cache"
DB = os.path.join(T, "navi.db"); shutil.copy(os.path.join(ROOT, "sample_navi.db"), DB)
os.environ["NAVI_DB_PATH"] = DB
from core import dashai
ok = 0


def check(c, msg):
    global ok
    assert c, msg
    ok += 1


html = open(os.path.join(ROOT, "web", "compliancedash.html"), encoding="utf-8").read()
blk = html[html.index("const PRESETS={"):html.index("/* pinned before build 545")]
P = dict(re.findall(r"'(\w+:\w+)':\s*\{title:'[^']*', viz:'bar',\s*sql:\"(.*?)\"\}", blk, re.S))
check(set(P) == {"comp:status", "comp:auditfail", "comp:kevfail", "vuln:family", "vuln:topassets", "vuln:kev"}, f"presets {sorted(P)}")
for k, sql in P.items():
    check("status='failed'" not in sql and "severity IN ('Critical'" not in sql and "severity='Critical'" not in sql,
          f"{k}: no case-sensitive status / severity")
    if k.startswith("vuln:"):
        check("$__open(v)" in sql, f"{k}: open findings only")
    if "host" in sql:
        check("GROUP BY c.asset_uuid" in sql or "GROUP BY v.asset_uuid" in sql, f"{k}: one row per asset, not per hostname")
check("tags" not in P["vuln:kev"] and "$__kev(v)" in P["vuln:kev"], "KEV from the catalog match, not a tag")
for k in ("comp:status", "comp:auditfail", "comp:kevfail"):
    check("{{framework}}" in P[k], f"{k}: follows the board's framework")


def fw(f):
    return ("(c.reference LIKE '%''framework'': ''" + f + "''%' ESCAPE '\\' OR c.reference LIKE '%''framework'': '' " + f + "''%' ESCAPE '\\')")


c = sqlite3.connect(DB)
res = {k: dashai.preview(s.replace("{{framework}}", fw("PCI-DSSv3.2.1")))["rows"] for k, s in P.items()}
want = dict(c.execute("SELECT CASE WHEN upper(status) LIKE 'FAIL%' THEN 'Failed' WHEN upper(status) LIKE 'WARN%' THEN 'Warning' "
                      "WHEN upper(status) LIKE 'PASS%' THEN 'Passed' ELSE 'Other' END, COUNT(*) FROM compliance "
                      "WHERE reference LIKE '%PCI-DSSv3.2.1%' GROUP BY 1").fetchall())
check({r["status"]: r["results"] for r in res["comp:status"]} == want, "status mix = an independent count, this framework only")
af = dict(c.execute("SELECT audit_file, COUNT(DISTINCT check_id) FROM compliance WHERE upper(status)='FAILED' "
                    "AND reference LIKE '%PCI-DSSv3.2.1%' GROUP BY 1").fetchall())
check({r["audit_file"]: r["failing_checks"] for r in res["comp:auditfail"]} == af and af, "failing checks by audit file (was empty: status='failed')")
n = c.execute("SELECT COUNT(DISTINCT v.asset_uuid) FROM vulns v WHERE lower(v.severity)='critical'").fetchone()[0]
check(len(res["vuln:topassets"]) == min(12, n) and all(r["host"] and r["host"].strip() for r in res["vuln:topassets"]),
      "top assets: one row per asset, never a blank host")
check(res["vuln:family"] and res["vuln:kev"] is not None, "vuln presets run")
check(sum(r["results"] for r in res["comp:status"]) < c.execute("SELECT COUNT(*) FROM compliance").fetchone()[0], "the framework filter narrows")
olds = re.findall(r'"(SELECT [^"]+)":\'(\w+:\w+)\'', html[html.index("const OLD_PRESETS={"):html.index("function upgradeOldWidgets")])
check(len(olds) == 5 and all(k in P for _, k in olds), "every old preset maps to a corrected one")
check("DAPI.post('sql_preview'" in html and "EAPI.post('run_sql',{sql:it.sql})" not in html, "pinned widgets run through the dashboard engine")
node = shutil.which("node")
if node:
    js = os.path.join(T, "p.js")
    open(js, "w", encoding="utf-8").write("\n".join(re.findall(r"<script>(.*?)</script>", html, re.S)))
    check(subprocess.run([node, "--check", js], capture_output=True).returncode == 0, "the page script parses")
print(f"ok — {ok} checks")
