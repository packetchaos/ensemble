"""Build 542 — Compliance Dashboard at scale. frameworks_list / framework_view are rebuilt on a
per-CONTROL map (reference belongs to the control, not the row) + SQL aggregates, and the API caches
them per navi.db and builds them on the job queue. Checks: the new numbers equal a brute-force
row-by-row reference implementation (the old algorithm) on a synthetic navi.db with awkward rows —
a NULL audit_file, the same check_id in two audits, unknown statuses, a control mapped twice to one
framework — both WITHOUT the covering indexes and WITH them (⚡ Optimize); no plain GROUP BY
asset_uuid in the per-asset reads; the API's peek / build / cache cycle; the dashboard follows a
build. Tiny synthetic navi.db; no navi, no network.
Run: python3 tests/test_compliance_dash_542.py"""
import os, sys, sqlite3, tempfile, time, random
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
T = tempfile.mkdtemp(prefix="hounds-cdash-"); import atexit, shutil; atexit.register(shutil.rmtree, T, ignore_errors=True)
os.environ["NAVI_CACHE_DIR"] = T + "/cache"
p = T + "/navi.db"; c = sqlite3.connect(p)
c.executescript("""
CREATE TABLE assets (uuid TEXT, hostname TEXT, ip_address TEXT, acr TEXT);
CREATE TABLE compliance (asset_uuid TEXT, check_id TEXT, check_name TEXT, status TEXT, reference TEXT, audit_file TEXT, solution TEXT, info TEXT, see_also TEXT, actual_value TEXT, expected_value TEXT, check_info TEXT);
""")
random.seed(5)
A = ["a%03d" % i for i in range(60)]
c.executemany("insert into assets values (?,?,?,?)", [(u, "h" + u, "10.0.0.%d" % i, "5") for i, u in enumerate(A)])
CTL = [  # (audit_file, check_id, check_name, reference)
    ("CIS.audit", "1.1", "Ensure SSH root login is disabled", "[{'framework':'800-53','control':'AC-6'},{'framework':'PCI','control':'2.2'}]"),
    ("CIS.audit", "1.2", "Ensure password expiry", "[{'framework':'800-53','control':'IA-5'},{'framework':'800-53','control':'IA-5(1)'}]"),
    ("STIG.audit", "1.1", "Same id, other audit", "[{'framework':' 800-53','control':'CM-7'},{'framework':'HIPAA','control':'164.312'}]"),
    (None, "9.9", "No audit file", "[{'framework':'PCI','control':'8.3'}]"),
    ("CIS.audit", "2.0", "Unmapped check", "[]"),
]
rows = []
for u in A:
    for af, cid, nm, ref in CTL:
        if random.random() < 0.15:
            continue
        rows.append((u, cid, nm, random.choice(["PASSED", "FAILED", "FAILED", "WARNING", "ERROR"]), ref, af, "fix " + nm))
c.executemany("insert into compliance (asset_uuid,check_id,check_name,status,reference,audit_file,solution) values (?,?,?,?,?,?,?)", rows)
c.commit(); c.close()
os.environ["NAVI_DB_PATH"] = p

from core import compliance as comp
ok = 0


def check(cond, msg):
    global ok
    assert cond, msg
    ok += 1


# ---- the reference implementation: the pre-542 algorithm, row by row ------------------------
def ref_list(path):
    fw = {}
    for u, st, ref in sqlite3.connect(path).execute("SELECT asset_uuid, status, reference FROM compliance"):
        st = comp._norm_status(st); seen = set()
        for r in comp.parse_reference(ref):
            f = r["framework"]
            if not f or f in seen:
                continue
            seen.add(f)
            e = fw.setdefault(f, {"framework": f, "results": 0, "passed": 0, "failed": 0, "warning": 0, "controls": set(), "assets": set()})
            e["results"] += 1
            if st in ("passed", "failed", "warning"):
                e[st] += 1
            if r["control"]:
                e["controls"].add(r["control"])
            e["assets"].add(u)
    # a framework's controls are every control id it maps, as before
    for u, ref in sqlite3.connect(path).execute("SELECT asset_uuid, reference FROM compliance"):
        for r in comp.parse_reference(ref):
            if r["framework"] in fw and r["control"]:
                fw[r["framework"]]["controls"].add(r["control"])
    out = []
    for f, e in fw.items():
        pf = e["passed"] + e["failed"]
        out.append({"framework": f, "results": e["results"], "passed": e["passed"], "failed": e["failed"], "warning": e["warning"],
                    "accepted": 0,     # build 543: no Accept result rules in this navi.db
                    "controls": len(e["controls"]), "assets": len(e["assets"]), "pass_pct": round(100.0 * e["passed"] / pf, 1) if pf else None})
    out.sort(key=lambda x: (-x["failed"], -x["results"], x["framework"]))
    return out


def ref_view(path, fwname):
    fwl = fwname.lower(); bs = {"passed": 0, "failed": 0, "warning": 0}; pa = {}; total = 0; ctl = {}
    for u, cid, nm, st, ref, af in sqlite3.connect(path).execute(
            "SELECT asset_uuid, check_id, check_name, status, reference, audit_file FROM compliance"):
        refs = [x for x in comp.parse_reference(ref) if x["framework"].lower() == fwl]
        if not refs:
            continue
        total += 1; st = comp._norm_status(st)
        if st in bs:
            bs[st] += 1
        a = pa.setdefault(u, {"passed": 0, "failed": 0, "warning": 0})
        if st in a:
            a[st] += 1
        k = (af or "", cid, nm)
        e = ctl.setdefault(k, {"failed": 0, "assets": set(), "fassets": set()})
        e["failed"] += st == "failed"; e["assets"].add(u)
        if st == "failed":
            e["fassets"].add(u)
    return bs, pa, total, ctl


def compare(tag):
    new = comp.frameworks_list(p)["frameworks"]
    check(new == ref_list(p), f"[{tag}] dropdown equals the row-by-row result\n{new}\n{ref_list(p)}")
    for f in [x["framework"] for x in new]:
        v = comp.framework_view(f, p)
        bs, pa, total, ctl = ref_view(p, f)
        check(v["by_status"] == dict(bs, accepted=0) and v["results"] == total, f"[{tag}] {f}: status totals")
        check(v["assets"] == len(pa), f"[{tag}] {f}: asset count")
        got = {r["asset_uuid"]: (r["passed"], r["failed"], r["warning"]) for r in v["assets_rows"]}
        want = {u: (a["passed"], a["failed"], a["warning"]) for u, a in pa.items()}
        check(got == want, f"[{tag}] {f}: per-asset counts")
        check([r["failed"] for r in v["assets_rows"]] == sorted((r["failed"] for r in v["assets_rows"]), reverse=True), f"[{tag}] {f}: worst first")
        tf = {(c2["audit_file"], c2["check_id"], c2["check_name"]): c2 for c2 in v["top_failing"]}
        check(set(tf) == set(ctl), f"[{tag}] {f}: the framework's controls")
        for k, e in ctl.items():
            check(tf[k]["failed"] == e["failed"] and tf[k]["assets"] == len(e["assets"]) and tf[k]["failed_assets"] == len(e["fassets"]),
                  f"[{tag}] {f}: control {k}")
            check(tf[k]["solution"] == "fix " + k[2], f"[{tag}] {f}: solution for {k}")
        check(v["controls"] == len(ctl) and v["failing_controls"] == sum(1 for e in ctl.values() if e["failed"]), f"[{tag}] {f}: control counts")
        check(v["assets_rows"] and v["assets_rows"][0]["hostname"].startswith("h"), f"[{tag}] {f}: hostnames for the shown rows")


compare("no index")
check(not comp.has_index("hx_comp_audit", p), "…that was without ⚡ Optimize")
from core import hx_optimize
hx_optimize.optimize(p)
check(comp.has_index("hx_comp_audit", p) and comp.has_index("hx_comp_check", p), "⚡ Optimize built the covering indexes")
comp._CTL_MEMO.clear()
compare("indexed")

# ---- the plans: per-asset reads never walk an index by asset_uuid with table lookups -------
keys = [("CIS.audit", "1.1", "Ensure SSH root login is disabled"), (None, "9.9", "No audit file")]
parts = comp._key_in(p, keys)
check(len(parts) == 2 and any("audit_file IS NULL" in f for f, _ in parts), "a NULL audit_file key gets its own IS NULL group")
cc = sqlite3.connect(p)
for frag, args in parts:
    plan = " ".join(r[3] for r in cc.execute("EXPLAIN QUERY PLAN SELECT asset_uuid, COUNT(*) FROM compliance WHERE " + frag + " GROUP BY +asset_uuid", args))
    check("hx_comp_audit" in plan and "COVERING" in plan, f"per-asset read is a covering SEARCH on hx_comp_audit ({plan})")
    n = cc.execute("SELECT COUNT(*) FROM compliance WHERE " + frag, args).fetchone()[0]
    check(n > 0, f"…and matches rows ({frag})")

# ---- profiles: one row per control, both paths ------------------------------------------------
prof = comp.control_profiles(p, {"ref": "reference"})
check(len(prof) == len(CTL) and all(x[3]["ref"] is not None for x in prof), "one profile per control, each with its reference")

# ---- the API: peek never computes, a build runs on the job queue, then it's cached -----------
from agents.compliance import api
o, st = api.frameworks({"peek": True})
check(st == 200 and o["result"] is None and not o.get("building"), "peek on a cold cache computes nothing")
o, st = api.frameworks({})
check(o["result"] is None and o["building"] and o["building"].get("job_id") is not None, "first read starts a background build")
for _ in range(100):
    o, st = api.frameworks({"peek": True})
    if o.get("result"):
        break
    time.sleep(0.1)
check(o.get("result") and o["cached"] and o["built_at"], "…and the next peek reads the cached list")
first = o["result"]["frameworks"][0]["framework"]
o2, st = api.framework({"framework": first, "peek": True})
check(o2.get("result") and o2["result"]["framework"] == first, "the build also warmed the first framework's board")
o3, st = api.framework({"framework": "PCI"})
for _ in range(100):
    if o3.get("result"):
        break
    time.sleep(0.1)
    o3, st = api.framework({"framework": "PCI", "peek": True})
check(o3.get("result") and o3["result"]["available"], "another framework builds on demand and is cached")
o4, st = api.framework({})
check(st == 400, "framework required")

# ---- the page follows a build -----------------------------------------------------------------
html = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web", "compliancedash.html"), encoding="utf-8").read()
check("async function cpost(" in html and "/api/jobs/" in html and "peek:true" in html, "the dashboard follows a background build")
check("cpost('frameworks'" in html and "cpost('framework'" in html, "…for the dropdown and the board")
check("_nocache:true" in html, "…and bypasses the launcher's short result cache")
print(f"ok — {ok} checks")
