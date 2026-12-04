"""Build 534 — Recast & Accept: rules read from navi.db, the local matcher (accept by plugin + asset
name / IP, recast via CVE → plugin, expired and port rules), coverage counts, draft resolution
(route + tag, plugin-name fragment, path), the no-model parser, Exposure Routes' zipper counting
accepted findings as decided, and the write gates. Tiny synthetic navi.db; no navi, no network.
Run: python3 tests/test_recast_534.py"""
import os, sys, json, sqlite3, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
T=tempfile.mkdtemp(prefix="hounds-recast-"); import atexit, shutil; atexit.register(shutil.rmtree, T, ignore_errors=True); os.environ["NAVI_CACHE_DIR"]=T+"/cache"
p=T+"/navi.db"; c=sqlite3.connect(p)
c.executescript("""
CREATE TABLE assets (uuid TEXT, hostname TEXT, fqdn TEXT, ip_address TEXT, acr TEXT);
CREATE TABLE vulns (asset_uuid TEXT, plugin_id TEXT, plugin_name TEXT, severity TEXT, state TEXT, cves TEXT, score REAL, output TEXT, port TEXT);
CREATE TABLE plugins (plugin_id TEXT, name TEXT, cves TEXT, severity TEXT);
CREATE TABLE vuln_route (route_id INTEGER PRIMARY KEY, app_name TEXT, plugin_list TEXT, total_vulns INTEGER, vuln_type TEXT);
CREATE TABLE vuln_paths (path_id INTEGER PRIMARY KEY, plugin_id TEXT, path TEXT, asset_uuid TEXT, finding_id TEXT);
CREATE TABLE tags (tag_id INTEGER PRIMARY KEY, asset_uuid TEXT, asset_ip TEXT, tag_key TEXT, tag_uuid TEXT, tag_value TEXT, tag_added_date TEXT);
""")
for u,h,ip in [("a1","web01","10.0.0.1"),("a2","web02","10.0.0.2"),("a3","db01","10.0.0.3")]:
    c.execute("insert into assets values (?,?,?,?,?)",(u,h,h+".corp",ip,"5"))
for a,pid,sev in [("a1","100","high"),("a2","100","high"),("a3","100","high"),("a1","200","medium"),("a3","300","critical"),("a2","400","info")]:
    c.execute("insert into vulns(asset_uuid,plugin_id,severity,state) values (?,?,?,?)",(a,pid,sev,"open"))
c.execute("insert into plugins values ('300','OpenSSL thing','CVE-2024-1111','critical')")
c.execute("insert into plugins values ('100','SSL Self-Signed Certificate','','high')")
c.execute("insert into vuln_route values (1,'OpenSSL',\"['300']\",1,'App')")
c.execute("insert into vuln_route values (2,'SSL Certs',\"['100','200']\",4,'App')")
c.execute("insert into vuln_paths(plugin_id,path,asset_uuid) values ('200','/opt/app','a1')")
c.execute("insert into tags(asset_uuid,tag_key,tag_value) values ('a1','Env','Lab'),('a2','Env','Lab')")
rows=[("11111111-1111-1111-1111-111111111111","acc ssl lab","","HOST","ACCEPT","","","","isolated","False",
  json.dumps({"and":[{"property":"definition.id","operator":"eq","value":["100"]},{"property":"asset.name","operator":"eq","value":["web01","10.0.0.2"]}]}),"100","","2099-01-01T00:00:00Z","False","","","","","","","","",""),
 ("22222222-2222-2222-2222-222222222222","recast cve","","HOST","RECAST","LOW","","","","False",
  json.dumps({"and":[{"property":"definition.cve","operator":"eq","value":["CVE-2024-1111"]}]}),"","CVE-2024-1111","","False","","","","","","","","",""),
 ("33333333-3333-3333-3333-333333333333","port rule","","HOST","ACCEPT","","","","x","False",
  json.dumps({"and":[{"property":"port","operator":"eq","value":443}]}),"","","","False","","","","","","","","",""),
 ("44444444-4444-4444-4444-444444444444","expired","","HOST","ACCEPT","","","","x","False",
  json.dumps({"and":[{"property":"definition.id","operator":"eq","value":["200"]}]}),"200","","2020-01-01T00:00:00Z","False","","","","","","","","","")]
c.execute("""CREATE TABLE recast (rule_id text PRIMARY KEY, rule_name text, description text, resource_type text, action text, severity text, original_severity text, compliance_result text, comment text, false_positive text, filter text, plugin_id text, cves text, expires_at text, disabled text, disabled_reason text, disabled_at text, disabled_by text, created_by text, created_at text, updated_by text, updated_at text, last_processed_at text, container_id text)""")
c.executemany("insert into recast values ("+",".join("?"*24)+")",rows)
c.commit(); c.close()
os.environ["NAVI_DB_PATH"]=p
from core import db, recast as rc
fails=[]
def check(b,m): print(("PASS " if b else "FAIL ")+m); (fails.append(m) if not b else None)
rs=rc.rules(p); s=rc.summary(rs)
check(s["total"]==4 and s["active"]==3 and s["expired"]==1, f"summary {s['active']}/{s['expired']}")
m=rc.Matcher(rs,p)
check(m.accepted("100","a1") and m.accepted("100","a2") and not m.accepted("100","a3"), "accept by name or IP")
check(not m.accepted("200","a1"), "expired rule ignored")
check(m.recast("300","a3")=="LOW" and m.recast("100","a3") is None, "recast via CVE→plugin")
check(m.info()["unevaluable_total"]==1, "port rule unevaluable")
im=rc.impact(rs[[r['rule_id'] for r in rs].index("11111111-1111-1111-1111-111111111111")],p)
check(im["ok"] and im["findings"]==2 and im["assets"]==2, f"impact {im}")
from agents.recast import agent as RA
r=RA.resolve({"action":"ACCEPT","comment":"lab","expires_at":"2099-01-01","target":{"routes":["SSL Certs"],"tag":{"key":"Env","value":"Lab"}}},p)
check(not r["problems"], f"resolve route+tag {r['problems']}")
check(r["conditions"]==["definition.id eq 100, 200","asset.ipv4_addresses eq 10.0.0.1, 10.0.0.2"], f"conds {r['conditions']}")
r2=RA.resolve({"action":"ACCEPT","target":{"plugin_ids":["100"]}},p)
check(any("justification" in x for x in r2["problems"]), "accept needs a comment")
r3=RA.resolve({"action":"RECAST","severity":"LOW","target":{"plugin_name_like":["Self-Signed"]}},p)
check(r3["conditions"]==["definition.id eq 100"] and not r3["problems"], f"name like {r3}")
pv=RA.preview({"action":"RECAST","severity":"LOW","target":{"paths":["/opt/app"]}},p)
check(pv["impact"]["ok"] and pv["impact"]["findings"]==1, f"path preview {pv['impact']}")
loc=RA.parse_local("Recast plugin 100 to low on 10.0.0.3 for 30 days because scanner noise.", [], [])
check(loc and loc[0]["action"]=="RECAST" and loc[0]["severity"]=="LOW" and loc[0]["target"]["plugin_ids"]==["100"] and loc[0]["target"]["hosts"]==["10.0.0.3"] and loc[0]["expires_at"] and loc[0]["comment"]=="scanner noise", f"local {loc}")
from agents.exproute import agent as XA
rts=XA.routes(db_path=p); pas=XA.paths(db_path=p)
rec=XA.parse_recasts("recast the openssl route to low", rts, pas)
check(rec and rec[0]["match"]=="OpenSSL" and rec[0]["rule"]["severity"]=="LOW", f"exproute recast parse {rec}")
b=XA._base(p); z=XA.zipper(b,p)
f=z["findings"]
check(f["accepted_rule"]==2 and f["recast"]==1, f"zip rule counts {f}")
check(f["decided"]>=2 and z["rules"]["synced"] and z["rules"]["accept_rules"]==1, f"decided {f['decided']} rules {z['rules'].get('accept_rules')}")
d=XA.rule_draft("route","OpenSSL","RECAST","LOW",None,"",None,scope=("Env","Lab"))
rr=RA.resolve(d,p); check(any("no IP in common" in x or "IP" in x for x in rr["problems"]) or rr["conditions"], f"draft {rr['conditions']} {rr['problems']}")
# gates
from core import navi_cli
os.environ.pop("NAVI_ALLOW_WRITES",None); navi_cli.allow_writes = lambda: False
res=navi_cli.recast_create(r["spec"],agent="test")
check(res.get("blocked") or res.get("refused"), f"create blocked without writes: {res.get('message')}")
from agents.recast import api as RAPI
o,code=RAPI.apply({"draft":{"action":"ACCEPT"},"confirm":"true"})
check(code==400, "apply needs JSON-true confirm")
print("\n%d failure(s)" % len(fails)); sys.exit(1 if fails else 0)
