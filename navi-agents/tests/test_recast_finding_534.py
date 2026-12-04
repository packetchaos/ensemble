"""Build 534 — ⚖ Recast / Accept on any single finding: every page that offers 🛠 Remediate on a
finding also offers ⚖ (findingActions / recastLink → the shared recastDialog in console.js), and a
finding's draft resolves to exactly that plugin on exactly those hosts, is logged with where it came
from, and goes through the gated choke point. Static checks + a tiny navi.db; no navi, no network.
Run: python3 tests/test_recast_finding_534.py"""
import atexit
import glob
import os
import re
import shutil
import sqlite3
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
TMP = tempfile.mkdtemp(prefix="ens-rcfinding-")
atexit.register(shutil.rmtree, TMP, ignore_errors=True)
os.environ.update({"NAVI_TAGLOG_DB": os.path.join(TMP, "taglog.db"), "NAVI_CACHE_DIR": os.path.join(TMP, "cache"),
                   "NAVI_DB_PATH": os.path.join(TMP, "navi.db")})
fails = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        fails.append(msg)


def src(p):
    return open(os.path.join(ROOT, p), encoding="utf-8").read()


# ── static: the wiring ───────────────────────────────────────────────────────────────────────
cjs = src("web/assets/console.js")
check(all(f in cjs for f in ("function recastLink(", "function findingActions(", "function recastDialog(",
                              "jpost('/api/recast/apply',{draft:d,confirm:true})", "jpost('/api/recast/preview'")),
      "console.js has recastLink / findingActions / recastDialog posting to the Recast & Accept agent")
pages = glob.glob(os.path.join(ROOT, "agents", "*", "page.html")) + glob.glob(os.path.join(ROOT, "web", "*.html"))
left = [os.path.relpath(p, ROOT) for p in pages if "c2Link('remediate'," in open(p, encoding="utf-8").read()]
check(not left, "every per-finding 🛠 Remediate also offers ⚖ (no bare c2Link('remediate') left: %s)" % left)
for p in ("agents/argos/page.html", "agents/attackpath/page.html", "agents/cisakev/page.html", "agents/ex_vulns/page.html",
          "agents/ex_plugins/page.html", "agents/sla/page.html", "web/vuln.html"):
    check("findingActions(" in src(p), p + ": findingActions on its findings")
check("recastLink(" in src("agents/ex_paths/page.html"), "Path Explorer rows offer ⚖")
check("recastLink(" in src("agents/exproute/page.html"), "Exposure Routes' plugin list offers ⚖")
check("recastLink(" in src("agents/certificate/page.html"), "Certificates' issue rows offer ⚖")
om = src("web/ownermap.html")
check('id="gapRecast"' in om and "recastDialog({plugin_id:pid" in om, "Exposure Routes path detail: ⚖ Recast / Accept next to 🛠 Remediate")
check("u.get('plugin')" in src("agents/recast/page.html") and "u.get('hosts')" in src("agents/recast/page.html"),
      "'More options ↗' pre-fills Recast & Accept with the plugin + hosts")

# ── server: a single finding resolves to exactly that plugin on exactly those hosts ─────────────
c = sqlite3.connect(os.environ["NAVI_DB_PATH"])
c.executescript("""
CREATE TABLE assets (uuid TEXT, hostname TEXT, fqdn TEXT, ip_address TEXT);
CREATE TABLE vulns (asset_uuid TEXT, plugin_id TEXT, severity TEXT, state TEXT);
CREATE TABLE plugins (plugin_id TEXT, name TEXT, cves TEXT, severity TEXT);
INSERT INTO assets VALUES ('a1','web01','web01.corp','10.0.0.1'),('a2','web02','web02.corp','10.0.0.2'),('a3','db01',NULL,'');
INSERT INTO vulns VALUES ('a1','51192','medium','open'),('a2','51192','medium','open'),('a3','51192','medium','open');
""")
c.commit()
c.close()
from agents.recast import agent as RA, api as RAPI  # noqa: E402
from core import navi_cli, recastlog  # noqa: E402

one = {"action": "ACCEPT", "comment": "lab", "expires_at": "2099-01-01", "origin": "Asset Dossier · finding",
       "target": {"plugin_ids": ["51192"], "hosts": ["10.0.0.1"]}}
pv = RA.preview(one)
check(pv["conditions"] == ["definition.id eq 51192", "asset.ipv4_addresses eq 10.0.0.1"] and pv["impact"]["findings"] == 1,
      f"one finding → that plugin on that IP, covering 1 finding: {pv['conditions']} {pv['impact']}")
byname = RA.preview({**one, "target": {"plugin_ids": ["51192"], "hosts": ["db01"]}})
check(byname["conditions"] == ["definition.id eq 51192", "asset.name eq db01"] and byname["impact"]["findings"] == 1,
      "a host with no IP is matched by name")
every = RA.preview({**one, "target": {"plugin_ids": ["51192"], "hosts": []}})
check(every["conditions"] == ["definition.id eq 51192"] and every["impact"]["findings"] == 3, "'on every asset' = the plugin alone")
ign = RA.preview({**one, "action": "RECAST", "severity": "NONE"})
check(not ign["problems"] and ign["spec"]["severity"] == "NONE", "Recast to Info (Ignored) drafts cleanly")

navi_cli.allow_writes = lambda: False            # gated: refused at the choke point, still logged
o, code = RAPI.apply({"draft": one, "confirm": True})
r = recastlog.rows({}, limit=1)["rows"][0]
check(not o["ok"] and r["result"] == "blocked" and r["target"].startswith("Asset Dossier · finding")
      and r["coverage_findings"] == 1, f"the finding's rule is logged with its origin + coverage: {r['target']}")
o, code = RAPI.apply({"draft": one, "confirm": "true"})
check(code == 400, "and needs a JSON-true confirm")

print("\n%d failure(s)" % len(fails))
sys.exit(1 if fails else 0)
