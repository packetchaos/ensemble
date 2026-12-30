"""Build 539 — Configuration Priority: the 0–10 Configuration Priority Rating for failed audit checks.
Control classing (order: logging before credentials, boot before credentials), CAT / ATTACK / LEVEL
references, revoked ATT&CK ids, the threat floor (KEV lifts, never drags), the four parts summing to
the rating, bands, the rollups (fix leverage, flat vs weighted benchmark), tag scope, the saved
per-asset map, the gated tag action, Exposure Score's compliance factor reading the map, and the
Automation Station adapter. Tiny synthetic navi.db; no navi, no network.
Run: python3 tests/test_config_priority_539.py"""
import os, sys, sqlite3, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
T = tempfile.mkdtemp(prefix="hounds-cpr-"); import atexit, shutil; atexit.register(shutil.rmtree, T, ignore_errors=True)
os.environ["NAVI_CACHE_DIR"] = T + "/cache"
p = T + "/navi.db"; c = sqlite3.connect(p)
c.executescript("""
CREATE TABLE assets (uuid TEXT, hostname TEXT, ip_address TEXT, acr TEXT, aes TEXT);
CREATE TABLE vulns (asset_uuid TEXT, plugin_id TEXT, plugin_name TEXT, severity TEXT, state TEXT, cves TEXT, xrefs TEXT, score REAL, output TEXT);
CREATE TABLE tags (asset_uuid TEXT, tag_key TEXT, tag_value TEXT);
CREATE TABLE compliance (asset_uuid TEXT, check_id TEXT, check_name TEXT, status TEXT, reference TEXT, audit_file TEXT, solution TEXT, info TEXT, see_also TEXT, actual_value TEXT, expected_value TEXT, check_info TEXT);
""")
c.executemany("insert into assets values (?,?,?,?,?)", [
    ("crown", "dc01", "10.0.0.1", "10", ""), ("lab", "lab01", "10.0.0.2", "2", ""), ("mid", "app01", "10.0.0.3", "", "")])
c.execute("insert into tags values ('crown','Attack Path','Target')")
c.execute("insert into tags values ('lab','Env','Lab')")
c.execute("insert into vulns values ('mid','1','x','critical','open','CVE-2099-0001','','9','')")
SSH = "[{'framework':'800-53','control':'AC-6'},{'framework':'CAT','control':'I'},{'framework':'ATTACK','control':'T1021'}]"
LOG = "[{'framework':'800-53','control':'AU-2'}]"
NTP = "[{'framework':'800-53','control':'AU-8'}]"
rows = []
for a in ("crown", "lab", "mid"):
    rows += [(a, "1.1", "Ensure SSH root login is disabled", "FAILED", SSH, "CIS.audit"),
             (a, "2.1", "The system must audit logon events", "FAILED", LOG, "CIS.audit"),
             (a, "3.1", "Ensure NTP is configured", "PASSED", NTP, "CIS.audit"),
             (a, "4.1", "Ensure NTP is configured again", "WARNING", NTP, "CIS.audit")]
rows.append(("lab", "3.1b", "Ensure time synchronization is in use", "FAILED", NTP, "STIG.audit"))
rows.append(("lab", "3.2b", "Ensure time synchronization is in use", "PASSED", NTP, "STIG.audit"))
c.executemany("insert into compliance (asset_uuid,check_id,check_name,status,reference,audit_file) values (?,?,?,?,?,?)", rows)
c.commit(); c.close()
os.environ["NAVI_DB_PATH"] = p

from core import config_priority as cp
ok = 0


def check(cond, msg):
    global ok
    assert cond, msg
    ok += 1


# ---- classing: first match on the name, in the documented order
for name, want in [("The system must audit logon events", "logging"), ("Ensure SSH root login is disabled", "remote"),
                   ("SMBv1 must be disabled", "legacy"), ("Ensure bootloader password is set", "boot"),
                   ("Ensure permissions on /etc/shadow are configured", "privilege"),
                   ("Account lockout duration must be configured", "credentials"),
                   ("TLS 1.0/1.1 must be disabled", "crypto"), ("Antivirus must be installed", "malware"),
                   ("Ensure time synchronization is in use", "hygiene"), ("Something nobody classes", "other")]:
    check(cp.classify(name)[0] == want, f"{name!r} -> {cp.classify(name)[0]} (want {want})")

# ---- references: CAT, ATTACK (revoked id → current), LEVEL
refs, techs, cat, level = cp.parse_refs("[{'framework':'CAT','control':'II'},{'framework':'ATTACK','control':'T1562.001'},{'framework':'LEVEL','control':'1A'}]")
check(cat == "II" and level == "1A", "CAT and LEVEL parsed")
check(techs == [cp.canon("T1562.001")] and techs[0] != "T1562.001", "a revoked ATT&CK id resolves to the current technique")
check(cp.canon("T1021") == "T1021", "a current id is unchanged")

# ---- threat model: baseline is a floor, KEV evidence lifts toward 1
model, prov = cp.threat_model(p, kev_catalog=({"vulnerabilities": []}, "test"))
w = cp.technique_weights()
check(all(model[t]["threat"] >= w.get(t, 0) - 1e-9 for t in w if t in model), "no technique falls below its baseline")
check(abs(model["T1110"]["threat"] - w["T1110"]) < 1e-6, "with no KEV evidence, threat == baseline")
kev = {"vulnerabilities": [{"cveID": c2} for c2 in sorted(cp._ctid_map().get("T1190", set()))[:5]]}
model2, _ = cp.threat_model(p, kev_catalog=(kev, "test"))
check(model2["T1190"]["kev_hits"] == 5, "KEV hits counted per technique via CTID")
check(model2["T1190"]["threat"] >= model["T1190"]["threat"], "KEV evidence never lowers threat")
check(prov["kev_source"] == "test", "provenance reports the KEV source")

# ---- the rollup
r = cp.overview(path=p, kev_catalog=({"vulnerabilities": []}, "test"))
check(r["ok"], "overview ok")
k = r["kpi"]
check(k["failed"] == 7 and k["passed"] == 4 and k["warning"] == 3, f"counts {k}")
check(k["failing_assets"] == 3, "three failing assets")
for f in r["findings"]:
    check(abs(sum(f["parts"].values()) - f["cpr"]) <= 0.06, "the four parts add up to the rating")
    check(0 <= f["cpr"] <= 10 and f["band"] == cp.band(f["cpr"]), "rating in range and banded")
by = {(f["uuid"], f["check_id"]): f for f in r["findings"]}
ssh_crown, ssh_lab = by[("crown", "1.1")], by[("lab", "1.1")]
check(ssh_crown["cpr"] > ssh_lab["cpr"], "same control rates higher on an exposed crown jewel than on a lab box")
check(ssh_crown["inherent_src"] == "CAT I", "CAT I drives inherent severity")
check(ssh_crown["exposure"] == "attack-path target" and ssh_crown["business"] == "crown jewel", "exposure + business reasons")
check(by[("mid", "1.1")]["exposure"] == "open critical finding" and by[("mid", "1.1")]["business"] == "no ACR", "critical finding / no ACR")
check(ssh_crown["band"] == "Critical", f"CAT I remote access on an attack-path-target crown jewel is Critical ({ssh_crown['cpr']})")
check(by[("lab", "3.1b")]["cpr"] < by[("lab", "2.1")]["cpr"] < by[("lab", "1.1")]["cpr"], "hygiene < logging < remote access")
ctl = {c2["check_id"]: c2 for c2 in r["controls"]}
check(r["controls"][0]["check_id"] == "1.1", "fix leverage ranks the SSH control first")
check(abs(ctl["1.1"]["leverage"] - sum(by[(a, "1.1")]["cpr"] for a in ("crown", "lab", "mid"))) < 0.2, "leverage = sum of ratings")
check(ctl["1.1"]["mapping"] == "referenced" and ctl["2.1"]["mapping"] == "inferred" and ctl["3.1b"]["mapping"] == "none", "mapping provenance")
bench = {b["audit_file"]: b for b in r["benchmarks"]}
check(bench["CIS.audit"]["flat_pct"] == 33.3, "flat pass rate = passed ÷ (passed + failed)")
check(bench["CIS.audit"]["weighted_pct"] < bench["CIS.audit"]["flat_pct"], "risky failures pull the weighted rate below the flat one")
check(bench["STIG.audit"]["weighted_pct"] == 50.0, "same-control pass/fail weights cancel")
check(r["assets"][0]["uuid"] == "crown", "worst asset first")

# ---- tag scope: same per-asset ratings, fewer assets
rs = cp.overview(path=p, scope=("Env", "Lab"), kev_catalog=({"vulnerabilities": []}, "test"))
check(rs["kpi"]["failing_assets"] == 1 and rs["scope"]["label"] == "Env : Lab", "scoped to the tag")
check({(f["uuid"], f["check_id"]): f["cpr"] for f in rs["findings"]}[("lab", "1.1")] == ssh_lab["cpr"], "scope never changes an asset's rating")

# ---- saved map, band selection, the gated tag action
from core import snapcache
sc = {}
cp.overview(path=p, scores=sc, kev_catalog=({"vulnerabilities": []}, "test"))
check(cp.score_map(p) is None, "no map before a save")
cp.save_score_map(sc, snapcache.db_signature(p), "2026-12-16T00:00:00+00:00")
check(cp.score_map(p)["assets"] == 3, "map saved for the current navi.db")
check(cp.select_uuids("Critical", p) == ["crown"], "Critical = assets whose worst rating is ≥ 9")
check(cp.select_uuids("Critical", p, scope_uuids={"lab"}) == [], "scope narrows the band set")
from agents.config_priority import api
o, st = api.tag({"band": "Critical"}); check(st == 400 and "confirm" in o["error"], "tag needs confirm")
o, st = api.tag({"confirm": True, "band": "Nope"}); check(st == 400, "unknown band refused")
from core import navi_cli
seen = []
_orig = navi_cli.tag_set
navi_cli.tag_set = lambda cat, val, uuids=None, **kw: (seen.append((cat, val, list(uuids))) or [{"ok": True, "job_id": 1}])
try:
    o, st = api.tag({"confirm": True, "band": "Critical"})
    check(st == 200 and o["ok"] and seen == [("Config Priority", "Critical", ["crown"])], f"tag set read from the map: {seen}")
    seen.clear()
    o, st = api.tag({"confirm": True, "band": "Critical", "tag_scope": {"key": "Env", "value": "Lab"}})
    check(st == 400 and not seen, "a tag view tags only that tag's assets (none are Critical)")
finally:
    navi_cli.tag_set = _orig

# ---- Exposure Score's compliance factor reads the worst rating
from core import fused_score as fs
s = {x["uuid"]: x for x, _ in fs.iter_scored(p)}
check(s["crown"]["cpr"] == sc["crown"], "fused signals carry the asset's worst CPR")
frac = fs._factor_frac(s["crown"])["comp"]
check(abs(frac - sc["crown"] / 10) < 1e-9, "comp factor = worst CPR ÷ 10")
check(fs._factor_frac(dict(s["crown"], cpr=None, comp=3))["comp"] == 1.0, "no map → the old failed-check proxy")
check(fs.cache_extra()["cpr"] == "2026-12-16T00:00:00+00:00", "a new CPR run invalidates the Exposure Score cache")

# ---- Automation Station / Run the Ensemble (build 547: runs with the Ensemble, never tags on its own)
from core import contract, release
check("config_priority" not in contract.TAGGERS and "config_priority" not in contract._ADAPTERS
      and "config_priority" in contract.AGENT_EXCLUDED, "Automation Station: no automatic tags (listed as excluded, with why)")
order = [r["agent"] for r in release.recipes()["pages"]]
rec = next(r for r in release.recipes()["pages"] if r["agent"] == "config_priority")
check(rec["kind"] == "snapshot" and rec["action"] == "snapshot", "Run the Ensemble builds its snapshot (score map saved)")
check(order.index("compliance") < order.index("config_priority") < order.index("fused_score"),
      "it runs after Compliance Overview and before Exposure Score (which reads its scores)")
check(release.snap_name_ok("config_priority", "config_priority_0123456789abcdef.json.gz")
      and not release.snap_name_ok("config_priority", "config_priority_tag_0123456789abcdef.json.gz")
      and not release.snap_name_ok("config_priority", "config_priority_scores_0123456789abcdef.json.gz"),
      "the Ensemble Report reads the whole-estate snapshot, never a tag view or the score map")

# ---- registration
from core import brand
check(brand.ROSTER["config_priority"][2] == "Compliance", "in the Compliance mission")
print(f"ok — {ok} checks")
