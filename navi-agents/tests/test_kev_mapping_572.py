"""Build 572 — the KEV-to-ATT&CK mapping is current. Checks: the bundled snapshot holds both CTID
lists and covers CVEs after 2020 (Log4Shell included); a CVE in both lists uses the KEV mapping; the
live download merges every list and falls back to the snapshot when one is missing (never to the
2020 list alone); every technique id resolves; tag values stay within Tenable's 50 characters without
losing a technique; Configuration Priority reads it and reports the coverage. Settings →
Threat data: refresh / upload / reset, kept for every specialist, bad data refused. No navi, no network.
Run: python3 tests/test_kev_mapping_572.py"""
import io, json, os, sys, tempfile
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T = tempfile.TemporaryDirectory(prefix="hounds-kevmap-")
os.environ["NAVI_CACHE_DIR"] = T.name
os.environ["HOUNDS_CONFIG"] = os.path.join(T.name, "cfg.json")
from core import config_priority as cp, kev, mitre
ok = 0


def check(c, msg):
    global ok
    assert c, msg
    ok += 1


rows, src = mitre.fetch_mapping(allow_live=False)
by = {}
for r in rows:
    by.setdefault(r["cve"], []).append(r)
cat, _ = kev.fetch_catalog(allow_live=False)
ids = {v["cveID"] for v in cat["vulnerabilities"]}
check(src == "bundled" and len(ids & set(by)) >= 600, "the snapshot maps at least 600 KEV entries")
check(any(c > "CVE-2024" for c in by) and "CVE-2019-15243" in by, "recent CVEs and the older list are both there")
check(by["CVE-2021-44228"][0]["technique"] == "T1190", "Log4Shell maps to T1190")
known = mitre.attack()["techniques"]
kev_ids = {t for r in rows if r["cve"] in ids for f in ("primary", "secondary", "technique") for t in mitre.technique_ids(r[f])}
check(kev_ids and all(mitre.resolve_id(t) in known for t in kev_ids), "every technique on a KEV entry is a known ATT&CK id")

CSV = "CVE ID,P,S,T,U\nCVE-2019-0001,T1059,,,\nCVE-2019-0002,,,,T1203\n"


def doc(*m):
    return json.dumps({"mapping_objects": [dict(zip(("capability_id", "mapping_type", "attack_object_id"), x)) for x in m]})


BODY = {mitre.CSV_URL: CSV, mitre.KEV_TREE_URL: '{"tree": []}',
        mitre.KEV_MAP_URLS[0]: doc(("CVE-2019-0002", "exploitation_technique", "T1190"), ("CVE-2021-0003", "primary_impact", "T1068"),
                                   ("CVE-2021-0003", "primary_impact", "T1068"), ("CVE-2021-0004", "primary_impact", None)),
        mitre.KEV_MAP_URLS[1]: doc(("CVE-2021-0003", "primary_impact", "T1404"))}


def opener(missing=None):
    def f(rq, *a, **k):
        if rq.full_url == missing:
            raise OSError("offline")
        return io.BytesIO(BODY[rq.full_url].encode())
    return mock.MagicMock(side_effect=f)


with mock.patch("urllib.request.urlopen", opener()):
    live, src = mitre.fetch_mapping()
m = {r["cve"]: r for r in live}
check(src == "live" and set(m) == {"CVE-2019-0001", "CVE-2019-0002", "CVE-2021-0003"}, "live = every list merged; an unmapped entry is skipped")
check(m["CVE-2019-0002"]["technique"] == "T1190" and not m["CVE-2019-0002"]["uncategorized"], "the KEV mapping replaces the older row")
check(m["CVE-2021-0003"]["primary"] == "T1068; T1404", "enterprise and mobile ids are joined, no repeats")
for u in (mitre.CSV_URL,) + mitre.KEV_MAP_URLS:
    with mock.patch("urllib.request.urlopen", opener(u)):
        got, src = mitre.fetch_mapping()
    check(src == "bundled" and len(got) == len(rows), "one list missing → the snapshot, not a partial list")

check(mitre.tag_values("Primary Impact", "T1059; T1190") == ["Primary Impact: T1059; T1190"], "a short value is unchanged")
for r in rows:
    for lab, f in (("Primary Impact", "primary"), ("Secondary Impact", "secondary"), ("Exploit Technique", "technique"), ("Technique", "uncategorized")):
        if r[f]:
            vs = mitre.tag_values(lab, r[f])
            check(all(len(v) <= 50 and "," not in v or v == f"{lab}: {r[f]}" for v in vs), f"{r['cve']}: {vs}")
            check([t for v in vs for t in mitre.technique_ids(v)] == mitre.technique_ids(r[f]), f"{r['cve']}: no technique lost")

# ---- kept for every specialist (core/threatdata.py), refreshed from Settings
from core import gates, launcher, threatdata as td          # noqa: E402
from agents.settings import api as st                        # noqa: E402
os.environ.pop("NAVI_AUTO_APPROVE_DOWNLOADS", None)          # whatever this machine's Settings say
os.environ.pop("NAVI_THREAT_DIR", None)
P = os.path.join(ROOT, "sample_navi.db")
check(td.folder().startswith(T.name) and not os.path.exists(td.folder()), "nothing was saved by the tiny test downloads")
check(st.threat_refresh({})[1] == 400, "a refresh needs approval")
new_kev = dict(cat, catalogVersion="2030.01.02", dateReleased="2030-01-02T00:00:00Z",
               vulnerabilities=cat["vulnerabilities"] + [{"cveID": "CVE-2029-0001", "knownRansomwareCampaignUse": "Known"}])
REL = "mappings/kev/attack-19.0/kev-01.01.2030/%s/kev-01.01.2030_attack-19.0-%s.json"
ent, bad = REL % ("enterprise", "enterprise"), "mappings/kev/attack-99/kev-01.01.2031/enterprise/../../x.json"
LIVE = {kev.FEED_URLS[0]: json.dumps(new_kev), mitre.CSV_URL: open(mitre.BUNDLED_CSV, encoding="utf-8").read(),
        mitre.KEV_TREE_URL: json.dumps({"tree": [{"path": x} for x in (ent, bad, "mappings/kev/attack-16.1/kev-07.28.2025/enterprise/a.json")]}),
        mitre.KEV_RAW + ent: doc(("CVE-2029-0001", "exploitation_technique", "T1133"))}
seen = []


def net(rq, *a, **k):
    seen.append(rq.full_url)
    return io.BytesIO(LIVE[rq.full_url].encode())


h0 = cp.threat_model(P)[0]["T1133"]["kev_hits"]
with mock.patch("urllib.request.urlopen", net):
    o, code = st.threat_refresh({"approved": True})
check(code == 200 and o["changed"] and not o["notes"] and mitre.KEV_RAW + ent in seen, f"refresh finds and keeps CTID's newest release: {o}")
check(o["kev"]["version"] == "2030.01.02" and o["mapping"] == dict(o["mapping"], release="2030-01-01", attack="19.0", source="saved"), "status shows both new versions")
kev.forget()
with mock.patch("urllib.request.urlopen", side_effect=AssertionError("no network")):
    check(kev.fetch_catalog(allow_live=False)[1] == "saved" and mitre.fetch_mapping(allow_live=False)[1] == "saved", "every reader gets the saved copies, offline")
    model, prov = cp.threat_model(P)
check(model["T1133"]["kev_hits"] == h0 + 1 and prov["kev_catalog"] == "2030.01.02" and prov["mapping_release"] == "2030-01-01", "Configuration Priority rates on them without a restart")
with mock.patch("urllib.request.urlopen", side_effect=OSError("offline")):
    o, _ = st.threat_refresh({"approved": True})
check(len(o["notes"]) == 2 and not o["changed"] and o["kev"]["version"] == "2030.01.02", "an offline refresh keeps what was there and says so")


def as_client(fn, p, local=True):
    with mock.patch.object(gates, "client_is_loopback", lambda: local):
        return fn(p)


kevtxt = json.dumps(cat)
check(as_client(st.threat_upload, {"text": kevtxt, "confirm": True}, local=False)[1] == 403, "upload: this machine only")
check(as_client(st.threat_upload, {"text": kevtxt})[1] == 400, "upload: needs confirm")
o, code = as_client(st.threat_upload, {"text": kevtxt, "confirm": True})
check(code == 400 and "older" in o["error"], "an older catalog is refused")
for junk in ("", "[]", "{}", "nope", '{"vulnerabilities":[1]}', '{"vulnerabilities":[{"cveID":"<img>"}]}', '{"mapping_objects":[1]}', '{"mapping_objects":[],"metadata":{}}'):
    check(as_client(st.threat_upload, {"text": junk, "confirm": True})[1] == 400, f"refused, not a crash: {junk!r}")
short = dict(new_kev, dateReleased="2031-01-01T00:00:00Z", vulnerabilities=new_kev["vulnerabilities"][:1200])
check("incomplete" in as_client(st.threat_upload, {"text": json.dumps(short), "confirm": True})[0]["error"], "a truncated catalog is refused")
up = json.dumps({"metadata": {"mapping_framework": "kev", "mapping_framework_version": "02/03/2032", "attack_version": "20"},
                 "mapping_objects": json.loads(doc(("CVE-2029-0002", "primary_impact", "T1059")))["mapping_objects"]})
o, code = as_client(st.threat_upload, {"text": up, "confirm": True})
check(code == 200 and o["mapping"]["release"] == "2032-02-03" and {"CVE-2029-0001", "CVE-2029-0002"} <= {r["cve"] for r in mitre.best_mapping()[0]}, "an uploaded mapping is laid over the one in use")
from agents.config_priority import api as cpa                # noqa: E402
meth = {"threat": {"kev_catalog": "2030.01.02", "mapping_release": "2032-02-03"}}
snap = {"result": {"method": meth}, "meta": {"built_at": "2030-01-01"}}
started = []
with mock.patch.object(cpa.SNAP, "state", lambda **k: {"snap": snap, "building": None}), \
        mock.patch.object(cpa.SNAP, "start", lambda *a, **k: started.append(1) or {"job_id": 1}):
    check(cpa.snapshot({})[0]["result"] is snap and not started, "▶ Run on unchanged threat data → the cached run")
    meth["threat"]["kev_catalog"] = "2029.01.01"
    check(cpa.snapshot({"peek": True})[0]["result"] is snap and not started, "opening the page keeps the older run")
    check(cpa.snapshot({})[0]["building"] and started == [1], "▶ Run after a refresh re-rates")
check(as_client(st.threat_reset, {})[1] == 400, "reset: needs confirm")
o, _ = as_client(st.threat_reset, {"confirm": True})
check(len(o["removed"]) == 2 and o["kev"]["source"] == o["mapping"]["source"] == "bundled", "reset → the bundled data")
with open(os.path.join(td.folder(), "kev_catalog.json"), "w") as f:
    f.write("{broken")
check(kev.offline_catalog()[1] == "bundled", "a damaged saved file → the bundled data")
check({"threat_refresh", "threat_upload", "threat_reset"} <= set(launcher.write_actions()), "the server lists them as changes")
as_client(st.threat_reset, {"confirm": True})

model, prov = cp.threat_model(os.path.join(ROOT, "sample_navi.db"))
check(prov["kev_mapped"] == len(ids & set(by)) and prov["estate_kev_mapped"] <= prov["estate_kev_cves"], "the coverage is reported")
check("CVE-2021-44228" in cp._ctid_map()["T1190"], "Configuration Priority reads the new mapping")
check(all(0 <= t["baseline"] <= t["threat"] <= 1 for t in model.values()), "threat stays between its baseline and 1")
print(f"ok — {ok} checks")
