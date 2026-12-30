"""Build 549 — Compliance Routes: controls grouped into routes (benchmark, control, framework control,
ATT&CK technique / tactic, exposure class), Control Owner tags parsed back onto routes, result /
control / route / asset coverage, the unmatched-label list, a tag view, the index path equal to the
streamed scan, the plain-English matcher, and the gated tag action (every asset the route's controls
run on, paged by navi_cli.tag_set). Tiny synthetic navi.db; no navi, no network, no model.
Run: python3 tests/test_compliance_routes_549.py"""
import os, sys, sqlite3, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
T = tempfile.mkdtemp(prefix="hounds-cr-"); import atexit, shutil; atexit.register(shutil.rmtree, T, ignore_errors=True)
os.environ["NAVI_CACHE_DIR"] = T + "/cache"
for k in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "NAVI_LLM_PROVIDER", "NAVI_TAG_TEST_RUN"):
    os.environ.pop(k, None)
p = T + "/navi.db"; c = sqlite3.connect(p)
c.executescript("""
CREATE TABLE assets (uuid TEXT, hostname TEXT, ip_address TEXT, acr TEXT, aes TEXT);
CREATE TABLE tags (asset_uuid TEXT, tag_key TEXT, tag_value TEXT);
CREATE TABLE compliance (asset_uuid TEXT, check_id TEXT, check_name TEXT, status TEXT, reference TEXT, audit_file TEXT, solution TEXT, info TEXT, see_also TEXT, actual_value TEXT, expected_value TEXT, check_info TEXT);
""")
c.executemany("insert into assets values (?,?,?,?,?)", [
    ("a1", "web01", "10.0.0.1", "8", ""), ("a2", "web02", "10.0.0.2", "", ""), ("lab", "lab01", "10.0.0.9", "", "")])
SSH = "[{'framework':'800-53','control':'AC-6'},{'framework':'CAT','control':'I'},{'framework':'ATTACK','control':'T1021'}]"
LOG = "[{'framework':'800-53','control':'AU-2'},{'framework':'PCI-DSS','control':'10.2'}]"
rows = []
for a in ("a1", "a2", "lab"):
    rows += [(a, "1.1", "Ensure SSH root login is disabled", "FAILED", SSH, "CIS_RHEL9.audit"),
             (a, "2.1", "The system must audit logon events", "FAILED" if a != "a2" else "PASSED", LOG, "CIS_RHEL9.audit"),
             (a, "3.1", "Ensure NTP is configured", "PASSED", "[]", "CIS_RHEL9.audit")]
rows.append(("lab", "WN-1", "Account lockout duration must be configured", "FAILED",
             "[{'framework':'800-53','control':'AC-7'}]", "DISA_STIG_Win.audit"))
c.executemany("insert into compliance (asset_uuid,check_id,check_name,status,reference,audit_file) values (?,?,?,?,?,?)", rows)
c.execute("insert into tags values ('lab','Env','Lab')")
c.commit(); c.close()
os.environ["NAVI_DB_PATH"] = p

from core import compliance_routes as cr
ok = 0


def check(cond, msg):
    global ok
    assert cond, msg
    ok += 1


# ---- labels and the tag value
check(cr.short_bench("/x/CIS_RHEL9.audit") == "CIS_RHEL9", "benchmark short name drops the path and .audit")
check(cr.label("framework", "HIPAA 164.312: (a)") == "Framework HIPAA 164.312 - (a)", "': ' never survives into a label")
check("," not in cr.label("framework", "PCI 8.2.1,8.2.2"), "commas never survive (Tenable refuses them)")
check(cr.parse_value("Benchmark CIS_RHEL9: GRC Team") == ("Benchmark CIS_RHEL9", "GRC Team"), "value parses")
check(cr.parse_value("no separator") == (None, None) and cr.parse_value("BM x: ") == (None, None), "values without a route and owner ignored")

# ---- a control's routes
rr, prof = cr.control_routes("CIS_RHEL9.audit", "1.1", "Ensure SSH root login is disabled", SSH, "")
labels = [x[2] for x in rr]
for want in ("Benchmark CIS_RHEL9", "Control CIS_RHEL9 1.1", "Framework 800-53 AC-6", "Technique T1021",
             "Tactic Lateral Movement", "Exposure Remote access & admin services"):
    check(want in labels, f"SSH control sits on {want} ({labels})")
check(not any(l.startswith("Framework CAT") or l.startswith("Framework ATTACK") for l in labels), "CAT / ATTACK aren't frameworks")
check(prof["rating"] is not None and prof["rating"] > 5, "SSH control carries a control rating")

# ---- no owners yet
r = cr.build()
k = r["kpi"]
check(r["ok"] and k["controls"] == 4 and k["controls_unowned"] == 4, "4 controls, none owned")
check(k["failed"] == 6 and k["failed_owned"] == 0 and k["ownerless"] == 3, "6 failing results, 3 ownerless assets")
check(k["by_kind"]["benchmark"]["routes"] == 2, "two benchmarks")
check(r["gaps"]["benchmark"][0]["label"] == "Benchmark CIS_RHEL9" and r["gaps"]["benchmark"][0]["closes"] == 5,
      "CIS closes 5 failing results")
check("catalog" in r and "catalog" not in cr.public(r), "the catalogue is server-only")

# ---- owner tags: CIS benchmark on a1 + a2 (lab not yet), STIG lockout control on lab, a typo
con = sqlite3.connect(p)
con.executemany("insert into tags values (?,?,?)", [
    ("a1", "Control Owner", "Benchmark CIS_RHEL9: GRC Team"), ("a2", "Control Owner", "benchmark  cis_rhel9: GRC Team"),
    ("lab", "Control Owner", "Control DISA_STIG_Win WN-1: Ann"), ("lab", "Control Owner", "Benchmark CIS_RHEL8: Bob")])
con.commit(); con.close()
os.utime(p, None)
r = cr.build(); k = r["kpi"]
ctl = {x["check_id"]: x for x in r["controls"]}
check(k["controls_owned"] == 1 and k["controls_partial"] == 3, "STIG control owned; the 3 CIS controls partial (lab uncovered)")
check(k["failed_owned"] == 4 and k["failed_unowned"] == 2, "a1/a2's 3 CIS failures + lab's STIG failure owned")
check(k["results_owned"] == 7 and k["results"] == 10, "every result on the tagged routes owned, passed ones too")
check(k["assets_closed"] == 2 and k["ownerless"] == 0, "a1, a2 closed; lab has one owned failure, so not ownerless")
check(ctl["1.1"]["owned_failed"] == 2 and ctl["1.1"]["owners"] == ["GRC Team"], "SSH control: 2 of 3 failures owned by GRC")
check(k["unmatched"] == 1 and r["unmatched"][0]["name"] == "Benchmark CIS_RHEL8" and "Benchmark CIS_RHEL9" in r["unmatched"][0]["suggestions"],
      "the RHEL8 typo is unmatched, with RHEL9 suggested")
fw = {x["label"]: x for x in r["routes"]["framework"]}
check(fw["Framework 800-53 AC-7"]["status"] == "owned" and fw["Framework 800-53 AC-6"]["status"] == "partial",
      "a framework control is owned through its controls' other routes")
bm = {x["label"]: x for x in r["routes"]["benchmark"]}
check(bm["Benchmark CIS_RHEL9"]["owner_fail"] == {"GRC Team": 3} and bm["Benchmark CIS_RHEL9"]["direct"] == ["GRC Team"],
      "Sankey shares: GRC carries CIS's owned failures")
ld = {x["owner"]: x for x in r["owner_load"]}
check(ld["GRC Team"]["assets"] == 2 and ld["Ann"]["routes"] == 1, "workload per owner")

# ---- the asset-index path equals the streamed scan
con = sqlite3.connect(p); con.execute("CREATE INDEX hx_comp_asset ON compliance(asset_uuid)"); con.commit(); con.close()
os.utime(p, None)
r2 = cr.build()
check(r2["meta"]["source"] == "by asset index" and r["meta"]["source"] == "one streamed scan", "both read paths ran")
check({x: r2["kpi"][x] for x in k if x != "by_kind"} == {x: k[x] for x in k if x != "by_kind"}, "index path == streamed scan")

# ---- a tag view: only the lab asset
rs = cr.build(scope=("Env", "Lab")); ks = rs["kpi"]
check(ks["assets"] == 1 and ks["failed"] == 3 and ks["failed_owned"] == 1, "Env : Lab — lab's 3 failures, 1 owned")

# ---- matcher
cat = r["catalog"]
fr = lambda q: [x["label"] for x in cr.find_routes(q, cat)]
check(fr("the RHEL9 benchmark") == ["Benchmark CIS_RHEL9"], "words → benchmark")
check(fr("T1021") and all(x.startswith("Technique T1021") for x in fr("T1021")), "ATT&CK id (+ sub-techniques)")
check(sorted(fr("Framework 800-53 AC-*")) == ["Framework 800-53 AC-6", "Framework 800-53 AC-7"], "wildcard family")
check(fr("lateral movement tactic") == ["Tactic Lateral Movement"], "tactic by words")
check(fr("logging exposure") == ["Exposure Logging & audit"], "exposure by words")
check(fr("nothing like this") == [], "no false matches")
pp = cr.parse_prompt("give the RHEL9 benchmark and the PCI-DSS 10.2 control to GRC Team; Ann owns T1021", cat)
check(pp[0]["owner"] == "GRC Team" and [x["routes"][0]["label"] for x in pp[0]["targets"]] == ["Benchmark CIS_RHEL9", "Framework PCI-DSS 10.2"]
      and pp[1]["owner"] == "Ann", "plain English without a model")

# ---- real Tenable data: check_id is a 64-char hash per check VARIANT; the control number leads the name
H = lambda ch: ch * 64
check(cr.control_id(H("6"), "5.6 Ensure ssh is not run within containers") == "5.6", "hash id → control number from the name")
check(cr.control_id("1.1", "Ensure SSH root login is disabled") == "1.1", "a readable check_id is kept")
check(cr.control_id(H("a"), "WN22-SO-000030 - Data encryption") == "WN22-SO-000030", "STIG id from the name")
check(cr.control_id(H("b"), "Ensure audit is on") == "Ensure audit is on", "no number → the name, never the hash")
check(cr.control_title("5.6", "5.6 Ensure ssh is not run within containers") == "Ensure ssh is not run within containers", "title drops the number")
q = T + "/hash.db"; c2 = sqlite3.connect(q)
c2.executescript("CREATE TABLE compliance (asset_uuid TEXT, check_id TEXT, check_name TEXT, status TEXT, reference TEXT, audit_file TEXT, solution TEXT, info TEXT, see_also TEXT, actual_value TEXT, expected_value TEXT, check_info TEXT);"
                 "CREATE TABLE tags (asset_uuid TEXT, tag_key TEXT, tag_value TEXT);")
c2.executemany("insert into compliance (asset_uuid,check_id,check_name,status,reference,audit_file) values (?,?,?,?,?,?)",
               [("h1", H(x), "2.6 Ensure TLS authentication for Docker daemon is configured", "FAILED", "[]", "CIS_Docker_v1.1.0.audit") for x in "1234"]
               + [("h1", H("9"), "5.6 Ensure ssh is not run within containers", "PASSED", "[]", "CIS_Docker_v1.1.0.audit")])
c2.commit(); c2.close()
rh = cr.build(path=q)
lab = sorted(x["label"] for x in rh["routes"]["control"])
check(lab == ["Control CIS_Docker_v1.1.0 2.6", "Control CIS_Docker_v1.1.0 5.6"], "control routes are named by number, no hash: %s" % lab)
check(not any(H(x)[:20] in str(cr.public(rh)) for x in "12349"), "no hash anywhere on the page payload")
c26 = [x for x in rh["controls"] if x["check_id"] == "2.6"][0]
check(rh["kpi"]["controls"] == 2 and c26["variants"] == 4 and c26["failed"] == 4
      and c26["check_name"] == "Ensure TLS authentication for Docker daemon is configured", "4 hash variants = 1 control")
check([x for x in rh["routes"]["control"] if x["label"].endswith("2.6")][0]["short"].startswith("2.6 Ensure TLS"), "Sankey short label")

# ---- Tenable's 50-character tag value: every route, any owner up to 34 characters, never over 50,
#      never a comma, codes unique per route, and a tag written with a code reads back onto its route
long_b = "CIS_Microsoft_Windows_Server_2022_Benchmark_v2.0.0_L1_Member_Server"
Rs = [{"kind": "control", "label": cr.label("control", f"{long_b} 18.9.47.5.{i}"), "code_name": f"18.9.47.5.{i} {long_b}"} for i in range(30)]
Rs += [{"kind": "benchmark", "label": cr.label("benchmark", long_b + v), "code_name": long_b + v} for v in ("", "_v2", "_v3")]
for ow in ("SOC", "Linux Ops", "jane.doe@example-corp.com", "o" * 34):
    vals = [cr.tag_value(R, ow) for R in Rs]
    check(all(len(v) <= 50 and "," not in v for v in vals), f"≤ 50 characters, no commas (owner {len(ow)} chars)")
    check(len(set(vals)) == len(vals), f"route codes stay unique when shortened (owner {len(ow)} chars)")
check(cr.tag_value(Rs[0], "SOC").startswith("CTL 18.9.47.5.0 "), "a shortened control code keeps its number")
check(cr.tag_value({"kind": "technique", "label": "Technique T1078", "code_name": "T1078"}, "SOC") == "T1078: SOC", "technique code is the id")
con = sqlite3.connect(p)
con.execute("insert into tags values ('lab','Control Owner',?)", (cr.tag_value({"kind": "tactic", "label": "Tactic Lateral Movement", "code_name": "Lateral Movement"}, "Ann"),))
con.commit(); con.close(); os.utime(p, None)
rc = cr.build()
check([x for x in rc["routes"]["tactic"] if x["label"] == "Tactic Lateral Movement"][0]["direct"] == ["Ann"], "a code-form tag reads back onto its route")
# ---- Ask: a route name with '&' or 'and' is one route, not two
pa = cr.parse_prompt("assign the Logging & audit exposure to SOC", rc["catalog"])
check([x["label"] for t in pa[0]["targets"] for x in t["routes"]] == ["Exposure Logging & audit"], "'&' inside a route name isn't a split")
check(cr.find_routes("Control tactic", rc["catalog"]) == [] and len(cr.find_routes("all tactics", rc["catalog"])) == len(rc["routes"]["tactic"]),
      "a bare kind word is not 'all of them'; 'all tactics' is")

# ---- the API: snapshot, preview, gated tag
from agents.compliance_routes import api
api._owners = lambda refresh=False: ([{"name": "grc", "type": "user", "detail": "GRC Team"}], 0)
sent = []
api.navi_cli.tag_set = lambda cat_, val, uuids=None, **kw: (sent.append((cat_, val, sorted(uuids), kw)) or
                                                          [{"ok": True, "queued": True, "job_id": 7}])
body, st = api.load({})
check(st == 200 and body["result"]["ok"] and "catalog" not in body["result"], "load builds + saves the snapshot")
body, _ = api.snapshot({"peek": True})
check(body.get("cached") and body["result"]["kpi"]["controls"] == 4, "peek serves the saved snapshot")
body, _ = api.preview({"label": "Benchmark CIS_RHEL9"})
check(body["ok"] and body["assets"] == 3 and body["controls"] == 3, "preview: CIS runs on 3 assets")
body, st = api.tag({"label": "Benchmark CIS_RHEL9", "owner": "GRC Team", "confirm": "true"})
check(st == 400 and not sent, "confirm must be JSON true")
body, st = api.tag({"label": "Benchmark CIS_RHEL9", "owner": "GRC Team", "confirm": True})
check(st == 200 and body["ok"] and sent[-1][0] == "Control Owner" and sent[-1][1] == "BM CIS_RHEL9: grc"
      and sent[-1][2] == ["a1", "a2", "lab"], "tag: every asset the benchmark runs on, owner canonicalised from the directory")
check(sent[-1][1] == "BM CIS_RHEL9: grc", "the tag value is the short route code")
body, st = api.tag({"label": "Benchmark CIS_RHEL9", "owner": "Risk, Audit", "confirm": True})
check(st == 400 and "comma" in body["error"], "an owner with a comma is refused")
body, st = api.tag({"label": "Benchmark CIS_RHEL9", "owner": "x" * 40, "confirm": True})
check(st == 400 and "34" in body["error"], "an owner too long for 50 characters is refused")
body, _ = api.preview({"label": "Control CIS_RHEL9 1.1", "owner": "GRC Team"})
check(body["ok"] and body["value"] == "CTL 1.1 CIS_RHEL9: grc", "preview names the exact value")
body, st = api.tag({"label": "Benchmark CIS_RHEL9", "owner": "x: y", "confirm": True})
check(st == 400, "an owner can't contain ': '")
body, st = api.tag({"label": "Benchmark nope", "owner": "Ann", "confirm": True})
check(st == 400, "unknown route refused")
body, _ = api.interpret({"prompt": "assign the logging exposure to Platform"})
check(body["ok"] and body["mappings"][0]["label"] == "Exposure Logging & audit" and body["mappings"][0]["owner"] == "Platform"
      and not body["mappings"][0]["owner_known"], "Ask: deterministic match, owner as typed")
body, _ = api.interpret({"prompt": "make it nice"})
check(not body["ok"], "Ask without a match or a model says so")
# ---- Configuration Priority's 🏷️ Tag owner: one control by audit_file / check_id / check_name — no run needed
api.SNAP._mem.clear()
import glob as _g
for f in _g.glob(os.environ["NAVI_CACHE_DIR"] + "/compliance_routes_*"):
    os.remove(f)
body, _ = api.preview({"audit_file": "CIS_RHEL9.audit", "check_id": "1.1", "check_name": "Ensure SSH root login is disabled", "owner": "Ann"})
check(body["ok"] and body["assets"] == 3 and body["value"] == "CTL 1.1 CIS_RHEL9: Ann" and body["label"] == "Control CIS_RHEL9 1.1",
      "by-control preview works with no Compliance Routes run")
body, st = api.tag({"audit_file": "CIS_RHEL9.audit", "check_id": "1.1", "check_name": "Ensure SSH root login is disabled",
                    "owner": "Ann", "confirm": True})
check(st == 200 and sent[-1][1] == "CTL 1.1 CIS_RHEL9: Ann" and sent[-1][2] == ["a1", "a2", "lab"], "by-control tag: every asset it runs on")
body, st = api.tag({"audit_file": "CIS_RHEL9.audit", "check_id": "1.1", "check_name": "Ensure SSH root login is disabled",
                    "owner": "Ann", "confirm": True, "tag_scope": {"key": "Env", "value": "Lab"}})
check(st == 200 and sent[-1][2] == ["lab"], "by-control tag in a tag view: only the tag's assets")
body, st = api.tag({"audit_file": "CIS_RHEL9.audit", "check_id": "9.9", "check_name": "Nope", "owner": "Ann", "confirm": True})
check(st == 400 and "no audit results" in body["error"], "an unknown control is refused")
R, keys = cr.control_route("CIS_Docker_v1.1.0.audit", H("2"), "2.6 Ensure TLS authentication for Docker daemon is configured", path=q)
check(len(keys) == 4 and R["label"] == "Control CIS_Docker_v1.1.0 2.6", "by-control route takes every hash variant of the control")
body, st = api.tag({"audit_file": "CIS_RHEL9.audit", "check_id": "1.1", "check_name": "x", "owner": "Ann"})
check(st == 400, "by-control tag still needs confirm")
# ---- Run the Ensemble: a recipe step after Configuration Priority, and the release finds the file it left
from core import release
order = [x["agent"] for x in release.recipes()["pages"]]
check(order.index("compliance_routes") == order.index("config_priority") + 1, "Run the Ensemble runs it after Configuration Priority")
api.load({})
body, _ = api.snapshot({"peek": True})
ref = release._snap_ref("compliance_routes", body)
check(ref and ref["file"].startswith("compliance_routes_") and body["result"]["meta"].get("source"),
      "the release names the snapshot file; the page's own meta is intact")
# ---- sweep 2: an ambiguous owner is refused (never tagged as typed); the audit's own title row isn't a control
api._owners = lambda refresh=False: ([{"name": "cmorgan", "type": "user", "detail": "Casey Morgan"},
                                      {"name": "creid", "type": "user", "detail": "Casey Reid"}], 0)
body, st = api.tag({"label": "Benchmark CIS_RHEL9", "owner": "Casey", "confirm": True})
check(st == 400 and "several" in body["error"], "an owner matching two people is refused, not written as typed")
body, st = api.tag({"label": "Benchmark CIS_RHEL9", "owner": "Casey Reid", "confirm": True})
check(st == 200 and sent[-1][1] == "BM CIS_RHEL9: creid", "an unambiguous name resolves to the directory name")
check(cr.is_title_row("CIS_Docker_Community_Edition_L1_Docker_v1.1.0.audit", H("0"), "CIS Docker Community Edition v1.1.0 L1 Docker")
      and not cr.is_title_row("CIS_RHEL9.audit", "1.1", "Ensure SSH root login is disabled"), "the audit's title row is recognised")
c3 = sqlite3.connect(q); c3.execute("insert into compliance (asset_uuid,check_id,check_name,status,reference,audit_file) values ('h1',?,?,?,?,?)",
                                    (H("t"), "CIS Docker v1.1.0", "PASSED", "[]", "CIS_Docker_v1.1.0.audit")); c3.commit(); c3.close()
check(cr.build(path=q)["kpi"]["controls"] == 2, "…and isn't counted as a control")
# ---- framework controls vs frameworks: 800-53 AC-6 / AU-2 / AC-7 and PCI-DSS 10.2 are 4 framework controls in 2 frameworks
kk = cr.build()["kpi"]
check(kk["by_kind"]["framework"]["routes"] == 4 and kk["frameworks"] == 2, "framework controls counted apart from frameworks")
print("ALL PASS (%d checks)" % ok)
