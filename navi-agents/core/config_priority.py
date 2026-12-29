"""Configuration Priority Rating (CPR) — a VPR-style 0–10 priority for every FAILED audit check.

Compliance tools say whether a host passes a benchmark. They don't say which failure to fix
first: a missing logging setting and SMBv1 left on both count as one failed check. CPR ranks
each failed check × asset on four parts, each shown as points so the number explains itself:

  inherent  (≤ 4.5)  how bad the setting is on its own. DISA STIG severity (CAT I / II / III)
                     when the audit carries one, else the control's class (remote access,
                     credentials, legacy protocols, …) scored in the spirit of NIST IR 7502
                     (CCSS: the CVSS-style system for configuration issues).
  threat    (≤ 2.5)  is the attack this setting enables being used? The control maps to
                     MITRE ATT&CK techniques — the audit's own ATTACK references when present,
                     else the class's techniques. Each technique starts at its baseline
                     prevalence (data/config_priority/technique_weights.json — editable: put
                     your own threat intel there) and is LIFTED toward 1 by evidence:
                       · how many CVEs mapped to it (CTID ATT&CK→CVE, agents/mitre) are in the
                         CISA KEV catalog (core.kev — live feed, mirror or bundled), and
                       · whether a KEV finding mapped to it is OPEN in this navi.db.
                     threat = baseline + (1 − baseline) × (0.6 × KEV + 0.4 × open-here).
                     The baseline is a floor, not a share: techniques misconfigurations enable
                     (valid accounts, remote services, brute force) are rarely CVE-driven, so
                     KEV can raise them but never drag them down. That's the dynamic, VPR-like
                     part. It is technique-level: no public feed scores individual
                     misconfigurations, and the page says so.
  exposure  (≤ 1.5)  this asset: attack-path target / entry (Fenrir tags), an internet /
                     external / DMZ tag, an open KEV finding, an open critical finding.
  business  (≤ 1.5)  ACR — a crown jewel (core.crown, Settings) is full marks; no ACR = half.

CPR = inherent + threat + exposure + business, 0–10, one decimal. Bands match VPR's:
Critical ≥ 9, High ≥ 7, Medium ≥ 4, Low below.

Rollups: per control (fix leverage = the sum of CPR over the assets it fails), per asset (its
worst CPR — that's what Exposure Score's compliance factor reads), per audit benchmark (an
XCCDF-style pass rate weighted by each control's asset-independent rating, next to the flat
pass rate), and per ATT&CK technique.

Scale: check profiles are one GROUP BY; asset context is one aggregate per source table;
compliance rows are STREAMED (never fetched whole) and only bounded top-N lists reach the UI,
while every KPI counts the whole estate. Memory is O(assets + checks). Read-only over navi.db.
"""
from core.errors import swallowed as _swallowed  # no silent excepts
import ast
import heapq
import json
import math
import os
import re
import threading

from core.compliance import db   # effective results: Accept / Change result rules applied (build 543)
from core import crown as _crown

VERSION = 4   # 4 (572): KEV-to-ATT&CK mapping refreshed, cached runs rebuild · 2 (543): Accept result / Change result rules applied; findings carry ip · 3 (544): controls carry the math (why / worst)
TAG_CATEGORY = "Config Priority"
BANDS = (("Critical", 9.0), ("High", 7.0), ("Medium", 4.0), ("Low", 0.0))
BAND_NAMES = tuple(b for b, _ in BANDS)
POINTS = {"inherent": 4.5, "threat": 2.5, "exposure": 1.5, "business": 1.5}   # sums to 10
THREAT_LIFT = {"kev": 0.6, "estate": 0.4}     # how far KEV evidence lifts a technique from its baseline toward 1
CAT_SCORE = {"I": 9.0, "II": 6.5, "III": 3.5}
TOP_FINDINGS = 500
TOP_ASSETS = 500
TOP_CONTROLS = 300

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
WEIGHTS_FILE = os.environ.get("NAVI_CPR_WEIGHTS",
                              os.path.join(ROOT, "data", "config_priority", "technique_weights.json"))
ATTACK_JSON = os.path.join(ROOT, "agents", "mitre", "attack_techniques.json")

# --------------------------------------------------------------------------- #
#  Control classes — first match on the check NAME wins (then the info text).   #
#  Order matters: specific before general ("audit logon events" is logging,   #
#  not credentials; "bootloader password" is physical access).                #
# --------------------------------------------------------------------------- #
# (id, label, inherent 0–10, ATT&CK techniques, regex)
CLASSES = [
    ("logging", "Logging & audit", 4.5, ["T1562.002", "T1070"],
     r"\baudit(ing|ed)?\s+(logon|log ?off|policy|events?|log|account|object|process|privilege|system)"
     r"|\bauditd\b|\bsyslog|\brsyslog|\bjournald|event log|\blog(s|ging|level)?\b|\baudit rules?\b"),
    ("malware", "Malware defence & execution control", 7.0, ["T1562.001", "T1204", "T1059"],
     r"anti-?virus|anti-?malware|\bdefender\b|\bedr\b|endpoint protection|applocker|application control"
     r"|\bwdac\b|smartscreen|exploit protection|\baslr\b|\bdep\b|\bnoexec\b|powershell (script|constrained)"
     r"|script block|execution policy"),
    ("remote", "Remote access & admin services", 8.0, ["T1021", "T1133", "T1078"],
     r"\bssh\b|\bsshd\b|\brdp\b|remote desktop|terminal services|\btelnet\b|\bwinrm\b|\bvnc\b"
     r"|permitrootlogin|root login|remote (login|access|management|assistance|registry)|\brsh\b|\brlogin\b"
     r"|\banonymous\b"),
    ("legacy", "Legacy & relayable protocols", 8.0, ["T1557", "T1021.002", "T1210"],
     r"smb ?v?1|smb signing|\bnetbios\b|\bllmnr\b|nbt-?ns|\bwpad\b|lan ?manager|\blm hash|ntlm ?v?1"
     r"|ldap (signing|channel binding)|\bsmb\b"),
    ("network", "Network exposure & services", 6.5, ["T1190", "T1210", "T1046"],
     r"firewall|iptables|nftables|open ports?|listening|ip forwarding|source rout|icmp redirect"
     r"|\bnfs\b|rpcbind|\bsnmp\b|\bftp\b|\btftp\b|\bsamba\b|\bshares?\b|\bxinetd\b|\bavahi\b|\bcups\b"
     r"|\bhttp server\b|\bdns server\b|\bservices? (are|is)? ?(not|disabled)"),
    ("privilege", "Privilege & file permissions", 7.0, ["T1548", "T1068", "T1222"],
     r"\bsudo|privilege|\buac\b|user account control|\badministrators?\b|admin(istrative)? (accounts?|rights|group)"
     r"|\bsetuid|\bsuid\b|\bsgid\b|\bsu\b|\bwheel\b|world.?writable|permissions? on|ownership|\bumask\b"
     r"|user rights|\brights\b"),
    ("boot", "Boot & physical access", 3.5, ["T1542", "T1200", "T1091"],
     r"\bboot|\bgrub|secure boot|\busb\b|removable|cd-?rom|firewire|bluetooth|wireless|autorun|autoplay"),
    ("credentials", "Authentication & credentials", 7.5, ["T1110", "T1078", "T1003", "T1552"],
     r"password|passwd|lockout|credential|\bmfa\b|multi.?factor|kerberos|\bntlm\b|wdigest|\bhash"
     r"|\bpam_|authentication|login attempts|\bshadow\b|\baccounts?\b|\bcached logons?"),
    ("crypto", "Cryptography in transit", 6.0, ["T1557", "T1040"],
     r"\btls\b|\bssl\b|cipher|\bmacs?\b|\bkex\b|sha-?1\b|\bmd5\b|\bfips\b|\bcrypto|certificate"
     r"|encrypt(ion|ed)? in transit|\bsigning\b"),
    ("patching", "Patching & supported software", 6.5, ["T1190", "T1203"],
     r"\bupdates?\b|\bpatch|\bupgrade|supported version|end of life|\beol\b"),
    ("at_rest", "Data at rest", 5.0, ["T1005", "T1025"],
     r"bitlocker|at rest|disk encryption|\bluks\b|filevault|encrypt\w* .*(drive|volume|partition|disk)"),
    ("hygiene", "System hygiene", 2.5, [],
     r"\btime\b|\bntp\b|chrony|banner|\bmotd\b|warning message|hostname|\bcron\b|core dump|\bmount"
     r"|partition|/tmp|/var|\bprelink\b|\bgdm\b|screen ?saver|idle|inactivity"),
]
OTHER = ("other", "Other configuration", 4.0, [], "")
_CLASS_RE = [(cid, lab, base, techs, re.compile(rx, re.I)) for cid, lab, base, techs, rx in CLASSES]
CLASS_LABEL = {c[0]: c[1] for c in CLASSES + [OTHER]}

# baseline technique prevalence (0–1) when the weights file is missing. Editorial: how often each
# technique shows up in public intrusion reporting. Override with your own threat intel in
# data/config_priority/technique_weights.json (or NAVI_CPR_WEIGHTS).
DEFAULT_WEIGHTS = {
    "T1190": 1.0, "T1078": 0.95, "T1021": 0.9, "T1133": 0.9, "T1003": 0.9, "T1110": 0.85,
    "T1059": 0.85, "T1562.001": 0.85, "T1068": 0.8, "T1210": 0.75, "T1548": 0.75, "T1204": 0.75,
    "T1557": 0.7, "T1552": 0.7, "T1203": 0.7, "T1021.002": 0.8, "T1562.002": 0.6, "T1070": 0.6,
    "T1046": 0.5, "T1222": 0.5, "T1005": 0.5, "T1040": 0.45, "T1542": 0.35, "T1091": 0.35,
    "T1200": 0.3, "T1025": 0.3,
}

_TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)
_ATTACK_FW = {"attack", "att&ck", "mitre", "mitre att&ck", "mitre-attack", "attack-technique", "mitre attack"}
_LOCK = threading.Lock()
_MEMO = {}


# --------------------------------------------------------------------------- #
#  Static data (memoised)                                                       #
# --------------------------------------------------------------------------- #
def technique_weights():
    """{technique: baseline 0–1} — the file if it parses, else the built-in table."""
    with _LOCK:
        if "w" in _MEMO:
            return _MEMO["w"]
    w = dict(DEFAULT_WEIGHTS)
    src = "built-in"
    try:
        with open(WEIGHTS_FILE, encoding="utf-8") as f:
            raw = json.load(f)
        tw = raw.get("techniques", raw) if isinstance(raw, dict) else {}
        got = {str(k).upper(): max(0.0, min(1.0, float(v))) for k, v in tw.items()
               if _TECH_RE.fullmatch(str(k).strip()) and isinstance(v, (int, float)) and not isinstance(v, bool)}
        if got:
            w, src = got, os.path.relpath(WEIGHTS_FILE, ROOT)
    except FileNotFoundError:
        pass
    except Exception as _e:
        _swallowed(_e)
    try:
        cw = {}
        for k2, v2 in w.items():                       # revoked ids → current; keep the higher weight
            c2 = canon(k2)
            cw[c2] = max(v2, cw.get(c2, 0.0))
        w = cw
    except Exception as _e:
        _swallowed(_e)
    with _LOCK:
        _MEMO["w"], _MEMO["w_src"] = w, src
    return w


def _attack_names():
    with _LOCK:
        if "names" in _MEMO:
            return _MEMO["names"]
    names, tactics, revoked = {}, {}, {}
    try:
        with open(ATTACK_JSON, encoding="utf-8") as f:
            d = json.load(f)
        revoked = {str(k).upper(): str(v).upper() for k, v in (d.get("revoked") or {}).items()
                   if str(k).upper().startswith("T")}
        tactics = {t.get("short"): t.get("name") for t in (d.get("tactics") or []) if isinstance(t, dict)}
        for tid, v in (d.get("techniques") or {}).items():
            if isinstance(v, dict):
                names[tid] = (v.get("n") or tid, [tactics.get(x, x) for x in (v.get("t") or [])])
    except Exception as _e:
        _swallowed(_e)
    with _LOCK:
        _MEMO["names"], _MEMO["revoked"] = names, revoked
    return names


def canon(t):
    """A technique id as the bundled ATT&CK release knows it: follows MITRE's revoked→replacement
    map (T1562.001 → T1685), so old ids in audit files, the CTID CSV and the weights file all land
    on the current technique."""
    t = str(t or "").strip().upper()
    _attack_names()
    rv = _MEMO.get("revoked") or {}
    for _ in range(4):                                  # chains are short; never loop forever
        if t not in rv:
            break
        t = rv[t]
    return t


def technique_name(t):
    n = _attack_names().get(t) or _attack_names().get(t.split(".")[0])
    return n[0] if n else t


def _ctid_map():
    """{technique (and its parent): set(CVE)} from the CTID mapping in use (core.mitre.best_mapping:
    the last approved download, else the bundled copy)."""
    from core import mitre
    rows, info = mitre.best_mapping()
    with _LOCK:
        if _MEMO.get("ctid_rows") is rows:
            return _MEMO["ctid"]
    m = {}
    try:
        for row in rows:
            for col in ("primary", "secondary", "technique", "uncategorized"):
                for t in _TECH_RE.findall(row.get(col) or ""):
                    t = canon(t)
                    m.setdefault(t, set()).add(row["cve"])
                    if "." in t:
                        m.setdefault(t.split(".")[0], set()).add(row["cve"])
    except Exception as _e:
        _swallowed(_e)
    with _LOCK:
        _MEMO["ctid"], _MEMO["ctid_rows"], _MEMO["ctid_info"] = m, rows, info
    return m


# --------------------------------------------------------------------------- #
#  Classifying one check                                                        #
# --------------------------------------------------------------------------- #
def parse_refs(reference):
    """compliance.reference → (frameworks [{framework,control}], techniques, cat, level)."""
    refs = []
    try:
        from core import compliance as _c
        refs = _c.parse_reference(reference)
    except Exception as _e:
        _swallowed(_e)
    techs, cat, level = [], None, None
    for r in refs:
        fw, ct = r["framework"].strip().lower(), r["control"].strip()
        if fw in _ATTACK_FW or fw.startswith("attack") or "att&ck" in fw:
            techs += [canon(t) for t in _TECH_RE.findall(ct)]
        elif fw in ("cat", "severity category", "stig-cat", "stig cat"):
            m = re.search(r"\b(III|II|I)\b", ct.upper().replace("CAT", " "))
            if m:
                cat = m.group(1)
        elif fw == "level":
            level = ct.upper()
    return refs, list(dict.fromkeys(techs)), cat, level


def classify(name, info=""):
    """(class id, label, inherent base, techniques) — the name first, then the info text."""
    for text in (name or "", info or ""):
        if not text.strip():
            continue
        for cid, lab, base, techs, rx in _CLASS_RE:
            if rx.search(text):
                return cid, lab, base, list(dict.fromkeys(canon(t) for t in techs))
    return OTHER[0], OTHER[1], OTHER[2], []


def profile_check(name, info, reference, threat_of):
    """Everything about a control that doesn't depend on the asset.
    threat_of(technique) -> {threat, baseline, kev, estate}."""
    refs, ref_techs, cat, level = parse_refs(reference)
    cid, lab, base, class_techs = classify(name, info)
    if cat:
        inherent, inh_src = CAT_SCORE[cat], "CAT " + cat
    else:
        inherent, inh_src = base, lab
    techs, mapping = (ref_techs, "referenced") if ref_techs else ((class_techs, "inferred") if class_techs else ([], "none"))
    threat, driver = 0.0, None
    for t in techs:
        tv = threat_of(t)["threat"]
        if tv > threat:
            threat, driver = tv, t
    static = inherent / 10 * POINTS["inherent"] + threat * POINTS["threat"]
    return {"class": cid, "class_label": lab, "inherent": round(inherent, 2), "inherent_src": inh_src,
            "cat": cat, "level": level, "techniques": techs, "mapping": mapping,
            "threat": round(threat, 3), "threat_driver": driver,
            # the control's own rating, 0–10, asset-independent (benchmark weights, control list)
            "rating": r1(static / (POINTS["inherent"] + POINTS["threat"]) * 10),
            "frameworks": sorted({r["framework"] for r in refs})[:12]}


# --------------------------------------------------------------------------- #
#  Threat model                                                                 #
# --------------------------------------------------------------------------- #
def _cols(t, path=None):
    try:
        return {r["name"] for r in db.query(f'PRAGMA table_info("{t}")', path=path)}
    except Exception:
        return set()


def _has(t, path=None):
    try:
        return bool(db.query("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,), path=path))
    except Exception:
        return False


def _open_where(vc, alias=""):
    a = alias + "." if alias else ""
    return f" AND lower(COALESCE({a}state,'open')) IN ('open','reopened')" if "state" in vc else ""


def _estate_kev_cves(path=None):
    """CVEs on OPEN findings that Tenable marks CISA-KEV in this navi.db (one GROUP BY)."""
    if not _has("vulns", path):
        return set()
    vc = _cols("vulns", path)
    if not {"cves", "xrefs"} <= vc:
        return set()
    out = set()
    for r in db.iter("SELECT cves FROM vulns WHERE xrefs LIKE '%CISA-KNOWN-EXPLOITED%' AND cves LIKE '%CVE-%'"
                     + _open_where(vc) + " GROUP BY cves", path=path):
        out |= {c.upper() for c in re.findall(r"CVE-\d{4}-\d{3,}", str(r.get("cves") or ""), re.I)}
    return out


def threat_model(path=None, kev_catalog=None):
    """{technique: {threat, baseline, kev, kev_hits, ransomware, estate}} + its provenance.
    kev_catalog: (catalog, source) — default core.kev.fetch_catalog(allow_live=False): the
    feed this session already fetched, else the bundled snapshot (never touches the network)."""
    w = technique_weights()
    ctid = _ctid_map()
    if kev_catalog is None:
        try:
            from core import kev
            kev_catalog = kev.fetch_catalog(allow_live=False)
        except Exception as _e:
            _swallowed(_e)
            kev_catalog = ({"vulnerabilities": []}, "unavailable")
    cat, src = kev_catalog
    kev_ids, ransom = set(), set()
    for v in (cat or {}).get("vulnerabilities") or []:
        cid = str(v.get("cveID") or "").upper()
        if cid:
            kev_ids.add(cid)
            if str(v.get("knownRansomwareCampaignUse") or "").lower() == "known":
                ransom.add(cid)
    estate = _estate_kev_cves(path)
    techs = set(w) | set(ctid)
    hits = {t: len(ctid.get(t, set()) & kev_ids) for t in techs}
    rhits = {t: len(ctid.get(t, set()) & ransom) for t in techs}
    top = max([h + r for h, r in zip(hits.values(), rhits.values())] or [0]) or 1
    model = {}
    for t in techs:
        base = w.get(t, w.get(t.split(".")[0], 0.3 if t in ctid else 0.0))
        kn = math.log1p(hits[t] + rhits[t]) / math.log1p(top)          # ransomware use counts twice
        est = 1.0 if (ctid.get(t, set()) & estate) else 0.0
        lift = THREAT_LIFT["kev"] * kn + THREAT_LIFT["estate"] * est
        thr = base + (1.0 - base) * lift
        model[t] = {"threat": round(min(1.0, thr), 3), "baseline": round(base, 2), "kev": round(kn, 3),
                    "kev_hits": hits[t], "ransomware": rhits[t], "estate": bool(est)}
    ctid_cves = {c for s in ctid.values() for c in s}
    prov = {"kev_source": src, "kev_count": len(kev_ids), "kev_mapped": len(kev_ids & ctid_cves),
            "kev_catalog": (cat or {}).get("catalogVersion") or (cat or {}).get("dateReleased"),
            "ctid_cves": len(ctid_cves), "estate_kev_cves": len(estate),
            "estate_kev_mapped": len(estate & ctid_cves),
            "mapping_release": _MEMO["ctid_info"]["release"], "mapping_source": _MEMO["ctid_info"]["source"],
            "weights_source": _MEMO.get("w_src", "built-in"), "lift": THREAT_LIFT}
    return model, prov


def _threat_lookup(model):
    def f(t):
        t = canon(t)
        return model.get(t) or model.get(t.split(".")[0]) or {"threat": 0.0, "baseline": 0.0, "kev": 0.0,
                                                               "kev_hits": 0, "ransomware": 0, "estate": False}
    return f


# --------------------------------------------------------------------------- #
#  Asset context                                                                #
# --------------------------------------------------------------------------- #
def asset_context(path=None, scope_sql="", scope_args=()):
    """{uuid: (host, ip, acr, crown, exposure 0–1, reason)} for assets with a FAILED check."""
    fail = ("SELECT DISTINCT asset_uuid FROM compliance WHERE upper(status) LIKE 'FAIL%'" + scope_sql)
    ctx = {}
    acols = _cols("assets", path)
    if _has("assets", path):
        host = "hostname" if "hostname" in acols else "NULL"
        ip = "ip_address" if "ip_address" in acols else "NULL"
        acr = "acr" if "acr" in acols else "NULL"
        for r in db.iter(f"SELECT uuid, {host} host, {ip} ip, {acr} acr FROM assets WHERE uuid IN ({fail})",
                         scope_args, path=path):
            ctx[r["uuid"]] = [r.get("host"), r.get("ip"), r.get("acr"), 0.0, None]
    for r in db.iter(fail, scope_args, path=path):                 # failing assets not in `assets`
        if r.get("asset_uuid") and r["asset_uuid"] not in ctx:
            ctx[r["asset_uuid"]] = [None, None, None, 0.0, None]

    def bump(u, val, why):
        c = ctx.get(u)
        if c is not None and val > c[3]:
            c[3], c[4] = val, why

    if _has("vulns", path):
        vc = _cols("vulns", path)
        if "asset_uuid" in vc:
            kev = "xrefs LIKE '%CISA-KNOWN-EXPLOITED%'" if "xrefs" in vc else "0"
            crit = "lower(CAST(severity AS TEXT)) IN ('critical','4')" if "severity" in vc else "0"
            for r in db.iter(f"SELECT asset_uuid u, MAX(CASE WHEN {kev} THEN 1 ELSE 0 END) k, "
                             f"MAX(CASE WHEN {crit} THEN 1 ELSE 0 END) c FROM vulns "
                             f"WHERE asset_uuid IN ({fail}){_open_where(vc)} GROUP BY asset_uuid",
                             scope_args, path=path):
                if r.get("k"):
                    bump(r["u"], 0.7, "open KEV finding")
                elif r.get("c"):
                    bump(r["u"], 0.4, "open critical finding")
    if _has("tags", path):
        try:
            from core import tagname
            tk = tagname.sql_base("tag_key")
        except Exception:
            tk = "tag_key"
        for r in db.iter(f"SELECT asset_uuid u, "
                         f"MAX(CASE WHEN lower({tk}) LIKE 'attack path%' AND lower(tag_key||' '||tag_value) LIKE '%target%' THEN 3 "
                         f"WHEN lower(tag_key||' '||tag_value) LIKE '%internet%' OR lower(tag_key||' '||tag_value) LIKE '%external%' "
                         f"OR lower(tag_key||' '||tag_value) LIKE '%dmz%' OR lower(tag_key||' '||tag_value) LIKE '%public-facing%' THEN 2 "
                         f"WHEN lower({tk}) LIKE 'attack path%' THEN 1 ELSE 0 END) x "
                         f"FROM tags WHERE asset_uuid IN ({fail}) GROUP BY asset_uuid", scope_args, path=path):
            x = int(r.get("x") or 0)
            if x == 3:
                bump(r["u"], 1.0, "attack-path target")
            elif x == 2:
                bump(r["u"], 1.0, "internet / external tag")
            elif x == 1:
                bump(r["u"], 0.8, "attack-path entry")
    out = {}
    for u, (h, ip, acr, ex, why) in ctx.items():
        out[u] = (h, ip, acr, _crown.is_crown(acr), ex, why)
    return out


def _business(acr, crown):
    if crown:
        return 1.0, "crown jewel"
    try:
        if acr is not None and str(acr).strip() != "":
            return max(0.0, min(1.0, float(acr) / 10)), "ACR %g" % float(acr)
    except (TypeError, ValueError):
        pass
    return 0.5, "no ACR"


def r1(x):
    """One decimal, half up (8.55 → 8.6) — so a sum a reader adds up rounds the way they expect;
    Python's round() would give 8.5 here because 8.55 is stored as 8.5499…"""
    return math.floor(float(x) * 10 + 0.5 + 1e-9) / 10


def band(score):
    for b, lo in BANDS:
        if score >= lo:
            return b
    return "Low"


def score_parts(prof, ctx):
    """{inherent, threat, exposure, business} points + the CPR for one check × asset."""
    _h, _ip, acr, crown, ex, _why = ctx
    bus, _ = _business(acr, crown)
    pts = {"inherent": prof["inherent"] / 10 * POINTS["inherent"],
           "threat": prof["threat"] * POINTS["threat"],
           "exposure": ex * POINTS["exposure"],
           "business": bus * POINTS["business"]}
    return pts, r1(min(10.0, sum(pts.values())))


# --------------------------------------------------------------------------- #
#  The rollup                                                                   #
# --------------------------------------------------------------------------- #
def _why(p, thr):
    """The math behind a control's rating (asset-independent), for the page's hover."""
    d = thr(p["threat_driver"]) if p.get("threat_driver") else None
    return {"inherent": p["inherent"], "inherent_src": p["inherent_src"], "cat": p.get("cat"),
            "class_label": p["class_label"], "mapping": p["mapping"],
            "pts_inherent": round(p["inherent"] / 10 * POINTS["inherent"], 4),
            "threat": p["threat"], "pts_threat": round(p["threat"] * POINTS["threat"], 4),
            "driver": ({"id": p["threat_driver"], "name": technique_name(p["threat_driver"]),
                        "baseline": d["baseline"], "kev": d["kev"], "kev_hits": d["kev_hits"],
                        "ransomware": d["ransomware"], "estate": d["estate"]} if d else None),
            "techniques": len(p["techniques"])}


def _worst(p, ctx, blank, host_of):
    """The asset behind a control's Max, with its four parts and their reasons."""
    w = p.get("worst")
    if not w:
        return None
    u, pts, cpr = w
    c = ctx.get(u, blank)
    bus, bwhy = _business(c[2], c[3])
    return {"uuid": u, "host": host_of(u), "cpr": cpr, "parts": {k: round(v, 4) for k, v in pts.items()},
            "exposure": round(c[4], 2), "exposure_why": c[5] or "nothing found",
            "business": round(bus, 2), "business_why": bwhy}


def overview(path=None, scope=None, scores=None, kev_catalog=None) -> dict:
    """The whole CPR rollup. ``scope``: (tag_key, tag_value) — every number covers that tag's
    assets only (each asset's CPR is the estate's: it never depends on other assets).
    ``scores``: a dict filled with {uuid: worst CPR} for every failing asset (whole estate)."""
    if not _has("compliance", path):
        return {"ok": False, "error": "no compliance table in navi.db — sync audit results with "
                                      "`navi config update compliance` (needs scans with an audit policy)"}
    cc = _cols("compliance", path)
    if not {"asset_uuid", "check_name", "status"} <= cc:
        return {"ok": False, "error": "navi.db's compliance table is missing asset_uuid / check_name / status"}
    from core import tagscope
    k, v = scope if scope else (None, None)
    ssql, sargs = tagscope.sql(k, v, col="asset_uuid")
    model, prov = threat_model(path, kev_catalog)
    thr = _threat_lookup(model)
    cid = "check_id" if "check_id" in cc else "''"
    af = "audit_file" if "audit_file" in cc else "''"

    # 1) one profile per control (audit file + check id + name) — core.compliance.control_profiles:
    #    the distinct controls from the covering index and one row each for the reference / info
    #    text when hx_comp_audit exists (⚡ Optimize), else one grouped scan (never a per-control
    #    lookup without the index — that scans from the top of the table for every control).
    from core import compliance as _comp
    checks, idx = [], {}
    extra = {}
    if "reference" in cc:
        extra["ref"] = "reference"
    if "info" in cc:
        extra["inf"] = "substr(info,1,400)"
    for a0, c0, n0, r in _comp.control_profiles(path, extra, ssql, sargs):
        key = (a0 or "", c0 or "", n0 or "")
        if key in idx:                      # NULL and '' are one control here (rows match by `or ""`) — 546
            continue
        p = profile_check(key[2], r.get("inf") or "", r.get("ref") or "", thr)
        p.update({"audit_file": key[0], "check_id": key[1], "check_name": key[2],
                  "passed": 0, "failed": 0, "warning": 0, "sum": 0.0, "max": 0.0,
                  "bands": dict.fromkeys(BAND_NAMES, 0)})
        idx[key] = len(checks)
        checks.append(p)

    # 2) asset context for the failing assets
    ctx = asset_context(path, ssql, sargs)
    blank = (None, None, None, False, 0.0, None)

    # 3) stream every result
    kpi = {"results": 0, "passed": 0, "failed": 0, "warning": 0, "accepted": 0, "other": 0}
    fb = dict.fromkeys(BAND_NAMES, 0)                       # findings by band
    assets = {}                                             # uuid -> [max, nfail, worst check idx, sum]
    bench = {}                                              # audit file -> counts + weights
    tech_use = {}                                           # technique -> [controls set, findings]
    heap, seq = [], 0
    total_cpr = 0.0
    for r in db.iter(f"SELECT asset_uuid u, {af} af, {cid} cid, check_name nm, upper(status) st FROM compliance "
                     f"WHERE 1=1{ssql}", sargs, path=path, tuples=True):
        u, a, c, n, st = r
        st = str(st or "").upper()
        i = idx.get((a or "", c or "", n or ""))
        if i is None:
            continue
        p = checks[i]
        b = bench.setdefault(a or "", {"passed": 0, "failed": 0, "warning": 0, "wp": 0.0, "wt": 0.0})
        w = max(0.1, p["rating"])
        kpi["results"] += 1
        if st.startswith("PASS"):
            kpi["passed"] += 1
            p["passed"] += 1
            b["passed"] += 1
            b["wp"] += w
            b["wt"] += w
            continue
        if st.startswith("WARN"):
            kpi["warning"] += 1
            p["warning"] += 1
            b["warning"] += 1
            continue
        if st.startswith("ACCEPT"):              # decided by an Accept result rule — not rated
            kpi["accepted"] += 1
            continue
        if not st.startswith("FAIL"):
            kpi["other"] += 1
            continue
        kpi["failed"] += 1
        p["failed"] += 1
        b["failed"] += 1
        b["wt"] += w
        pts, cpr = score_parts(p, ctx.get(u, blank))
        bd = band(cpr)
        fb[bd] += 1
        p["bands"][bd] += 1
        p["sum"] += cpr
        if cpr > p["max"] or "worst" not in p:       # keep the worst asset's parts — the math behind Max
            p["max"], p["worst"] = max(p["max"], cpr), (u, pts, cpr)
        total_cpr += cpr
        s = assets.get(u)
        if s is None:
            assets[u] = [cpr, 1, i, cpr]
        else:
            s[1] += 1
            s[3] += cpr
            if cpr > s[0]:
                s[0], s[2] = cpr, i
        for t in p["techniques"]:
            tu = tech_use.setdefault(t, [set(), 0])
            tu[0].add(i)
            tu[1] += 1
        seq += 1
        item = (cpr, -seq, u, i, pts)
        if len(heap) < TOP_FINDINGS:
            heapq.heappush(heap, item)
        elif item > heap[0]:
            heapq.heapreplace(heap, item)

    if scores is not None:
        for u, s in assets.items():
            scores[u] = s[0]

    # 4) shape the response
    def host_of(u):
        c = ctx.get(u, blank)
        return (str(c[0] or "").strip() or str(c[1] or "").strip() or u)

    def ctl(i):
        p = checks[i]
        return {"key": i, "check_id": p["check_id"], "check_name": p["check_name"], "audit_file": p["audit_file"]}

    ab = dict.fromkeys(BAND_NAMES, 0)
    for s in assets.values():
        ab[band(s[0])] += 1
    findings = []
    for cpr, _s, u, i, pts in sorted(heap, reverse=True):
        p, c = checks[i], ctx.get(u, blank)
        findings.append(dict(ctl(i), uuid=u, host=host_of(u), ip=c[1], cpr=cpr, band=band(cpr),
                             parts={k2: round(v2, 4) for k2, v2 in pts.items()},
                             inherent_src=p["inherent_src"], technique=p["threat_driver"],
                             exposure=c[5], business=_business(c[2], c[3])[1]))
    worst = heapq.nlargest(TOP_ASSETS, assets.items(), key=lambda kv: (kv[1][0], kv[1][3]))
    arows = []
    for u, (mx, nf, wi, sm) in worst:
        c = ctx.get(u, blank)
        arows.append({"uuid": u, "host": host_of(u), "ip": c[1], "acr": c[2], "crown": c[3],
                      "exposure": c[5], "cpr": mx, "band": band(mx), "failed": nf,
                      "sum": round(sm, 1), "worst": ctl(wi)})
    failing = [i for i, p in enumerate(checks) if p["failed"]]
    failing.sort(key=lambda i: (checks[i]["sum"], checks[i]["max"]), reverse=True)
    names = _attack_names()
    controls = []
    for i in failing[:TOP_CONTROLS]:
        p = checks[i]
        controls.append(dict(ctl(i), class_label=p["class_label"], inherent=p["inherent"],
                             inherent_src=p["inherent_src"], level=p["level"], mapping=p["mapping"],
                             techniques=[{"id": t, "name": technique_name(t)} for t in p["techniques"]],
                             threat=p["threat"], rating=p["rating"], failed=p["failed"], passed=p["passed"],
                             max=p["max"], mean=r1(p["sum"] / p["failed"]), leverage=r1(p["sum"]),
                             sum=round(p["sum"], 3), bands=p["bands"], frameworks=p["frameworks"],
                             why=_why(p, thr), worst=_worst(p, ctx, blank, host_of)))
    benches = []
    for a, b in sorted(bench.items(), key=lambda kv: -(kv[1]["failed"])):
        flat_den = b["passed"] + b["failed"]
        benches.append({"audit_file": a, "passed": b["passed"], "failed": b["failed"], "warning": b["warning"],
                        "flat_pct": round(100 * b["passed"] / flat_den, 1) if flat_den else None,
                        "weighted_pct": round(100 * b["wp"] / b["wt"], 1) if b["wt"] else None})
    techs = []
    for t, (cs, nf) in sorted(tech_use.items(), key=lambda kv: -kv[1][1]):
        m = thr(t)
        nm = names.get(t) or names.get(t.split(".")[0]) or (t, [])
        techs.append({"id": t, "name": nm[0], "tactics": nm[1], "threat": m["threat"], "baseline": m["baseline"],
                      "kev_hits": m["kev_hits"], "ransomware": m["ransomware"], "estate": m["estate"],
                      "controls": len(cs), "findings": nf})
    maps = {"referenced": 0, "inferred": 0, "none": 0}
    for i in failing:
        maps[checks[i]["mapping"]] += 1
    tw = sum(b["wt"] for b in bench.values())
    flat_den = kpi["passed"] + kpi["failed"]
    kpi.update({"failing_assets": len(assets), "controls": len(checks), "failing_controls": len(failing),
                "findings_by_band": fb, "assets_by_band": ab,
                "mean_cpr": round(total_cpr / kpi["failed"], 1) if kpi["failed"] else None,
                "flat_pct": round(100 * kpi["passed"] / flat_den, 1) if flat_den else None,
                "weighted_pct": round(100 * sum(b["wp"] for b in bench.values()) / tw, 1) if tw else None,
                "crown_critical": sum(1 for u, s in assets.items() if s[0] >= 9 and ctx.get(u, blank)[3])})
    return {"ok": True, "kpi": kpi, "findings": findings, "assets": arows, "controls": controls,
            "benchmarks": benches, "techniques": techs,
            "method": {"points": POINTS, "bands": [{"band": b, "min": lo} for b, lo in BANDS],
                       "cat": CAT_SCORE, "mapping": maps, "threat": prov,
                       "classes": [{"id": c[0], "label": c[1], "inherent": c[2],
                                    "techniques": list(dict.fromkeys(canon(t) for t in c[3]))}
                                   for c in CLASSES + [OTHER]],
                       "crown": _crown.label()},
            "scope": tagscope.describe(k, v, path) if k else None,
            "note": ("Threat is technique-level: no public feed scores individual misconfigurations. Each control "
                     "maps to ATT&CK techniques (the audit's ATTACK references when present, else its class); each "
                     "technique starts at its baseline prevalence and is lifted toward 1 by CISA KEV CVEs mapped to "
                     "it (CTID) and open KEV findings in this navi.db.")}


# --------------------------------------------------------------------------- #
#  Saved per-asset map (Exposure Score + tagging read it; never computed there) #
# --------------------------------------------------------------------------- #
_STORE = None


def _store():
    global _STORE
    if _STORE is None:
        from core import snapcache
        _STORE = snapcache.Snapshots("config_priority_scores", version=VERSION, keep=2)
    return _STORE


def _crown_extra():
    try:
        return {"crown": _crown.threshold(), "w": _MEMO.get("w_src", "built-in")}
    except Exception:
        return {}


def _map_extra(db_path=None):
    from core import recast as _rc
    return {"ar": _rc.audit_epoch(db_path)}


def save_score_map(scores, sig, built_at, db_path=None):
    st = _store()
    st.save(st.key(db_path, _map_extra(db_path)), {"result": scores, "meta": {"sig": sig, "built_at": built_at,
                                                          "assets": len(scores), "extra": _crown_extra()}})


def score_map(db_path=None):
    """{scores: {uuid: worst CPR}, built_at, assets} for the CURRENT navi.db, else None."""
    from core import snapcache
    st = _store()
    s = st.load(st.key(db_path, _map_extra(db_path)), snapcache.db_signature(db_path))
    if not s:
        return None
    return {"scores": s["result"], "built_at": s["meta"].get("built_at"), "assets": s["meta"].get("assets")}


def select_uuids(band_name, db_path=None, scope_uuids=None):
    """Assets whose WORST CPR is in `band_name` (exactly that band) from the saved map, or None
    when there's no map for the current navi.db (run the page first)."""
    m = score_map(db_path)
    if m is None:
        return None
    lo = dict(BANDS)[band_name]
    hi = {"Critical": 99, "High": 9.0, "Medium": 7.0, "Low": 4.0}[band_name]
    out = [u for u, s in m["scores"].items() if lo <= float(s) < hi]
    if scope_uuids is not None:
        out = [u for u in out if u in scope_uuids]
    return sorted(out)
