"""Compliance Routes — every audit control gets an owner, assigned by route.

Exposure Routes assigns vulnerabilities through routes (vuln_route) and paths (vuln_paths): own a
route and every finding on it is owned. Compliance Routes does the same for audit controls. A
*compliance route* is a way of grouping controls, and owning a route owns every control in it:

    benchmark   the audit file              Benchmark CIS_RHEL9
    control     one check in a benchmark    Control CIS_RHEL9 1.4.1
    framework   a framework control         Framework 800-53 IA-5
    technique   an ATT&CK technique         Technique T1078
    tactic      an ATT&CK tactic            Tactic Persistence
    exposure    the control's class         Exposure Authentication & credentials

A control sits on several routes at once (one benchmark, one control route, every framework
control it references, its techniques, their tactics and its class), the way a finding sits on
a route and several paths. Techniques come from the audit's ATTACK references, else from the
control's class (core.config_priority, the same mapping Configuration Priority rates with).

Ownership is a tag on the asset, like Exposure Routes' Owner tag:

    Control Owner : <route code>: <owner>         e.g.  Control Owner : BM CIS_RHEL9: GRC Team

(the code, not the page's label: Tenable caps a tag value at 50 characters — see route_code())

Tagging a route tags EVERY asset its controls are evaluated on (passed, failed or warning), not
only the failing ones: the owner owns the control, so a result that starts failing tomorrow is
already owned. A result (one control on one asset) is OWNED when its asset carries a Control
Owner tag for any route the control sits on. A control is OWNED when every one of its results is
owned, PARTIAL when some are. Accept result rules (Recast & Accept) still apply: an accepted
failure is decided, not failing (core.compliance.db reads effective results).

Scale: per-control counts are one grouped pass (covering indexes from ⚡ Optimize); only the
assets that carry a Control Owner tag are read row by row (by asset index when it exists and they
are a small share of the estate, else one streamed scan). The page gets the top routes per kind,
the top controls and the worst ownerless assets; the full route catalogue stays on the server for
tagging and the Ask box.
"""
from core.errors import swallowed as _swallowed  # no silent excepts
import fnmatch
import hashlib
import re
import time

from core import compliance as _c, tagname, tagscope

VERSION = 3   # 2 (550): controls named by number, hash variants merged · 3 (554): ≤50-char route codes in the tag value
TAG_CATEGORY = "Control Owner"
KINDS = ("benchmark", "framework", "technique", "tactic", "exposure", "control")
KIND_WORD = {"benchmark": "Benchmark", "framework": "Framework", "technique": "Technique",
             "tactic": "Tactic", "exposure": "Exposure", "control": "Control"}
_WORD_KIND = {v.lower(): k for k, v in KIND_WORD.items()}
VALUE_MAX = 50               # Tenable: a tag value is at most 50 characters, no commas
OWNER_MAX = 34               # so a route code always keeps ≥ 14 characters
LABEL_MAX = 160              # page labels (display + keys); the tag value uses route_code()
CODE_PREFIX = {"benchmark": "BM", "control": "CTL", "framework": "FW", "technique": "", "tactic": "TA",
               "exposure": "EXP"}
TOP_ROUTES = 300             # per kind, to the page (Sankey / route lists)
TOP_GAPS = 60                # per kind, "Close the gap"
TOP_CONTROLS = 500
TOP_ASSETS = 200
_ASSET_CHUNK = 900
_PSEUDO_FW = {"attack", "att&ck", "mitre", "mitre att&ck", "mitre-attack", "attack-technique", "mitre attack",
              "cat", "severity category", "stig-cat", "stig cat", "level"}
_NO_BENCH = "(no audit file)"


# --------------------------------------------------------------------------- #
#  Labels and the tag value                                                     #
# --------------------------------------------------------------------------- #
def _clean(s):
    """A route name that survives the tag value: no quotes, no ': ' (the label/owner separator)."""
    s = re.sub(r"[\"'`]", "", str(s or ""))
    s = re.sub(r":\s", " - ", s)
    s = s.replace(",", " ")                       # Tenable refuses commas in tag values
    return " ".join(s.split())


def short_bench(audit_file):
    s = str(audit_file or "").replace("\\", "/").rsplit("/", 1)[-1].strip()
    if s.lower().endswith(".audit"):
        s = s[:-6]
    return _clean(s) or _NO_BENCH


def label(kind, name):
    return (KIND_WORD[kind] + " " + _clean(name))[:LABEL_MAX].rstrip()


def key(lbl):
    """Route-name key: case- and whitespace-insensitive (the tag may be typed by hand)."""
    return " ".join(str(lbl or "").strip().lower().split())


def route_code(R, budget):
    """The route's part of the tag value: a short, stable, readable code — 'BM CIS_RHEL9', 'TA Persistence',
    'T1078', 'FW 800-53 IA-5', 'EXP Logging & audit', 'CTL 5.6 CIS_Docker…' (the control number first).
    Longer than `budget` → its readable start + '~' + 5 hex of the full label's hash, so two routes never
    share a code. Tenable caps a tag value at 50 characters, so the budget is what the owner leaves."""
    pre = CODE_PREFIX.get(R.get("kind"), "")
    body = ((pre + " ") if pre else "") + _clean(R.get("code_name") or R.get("name") or "")
    budget = max(8, int(budget))
    if len(body) <= budget:
        return body
    h = hashlib.sha1(str(R.get("label") or body).encode("utf-8")).hexdigest()[:5]
    return body[:budget - 6].rstrip(" -~") + "~" + h


def owner_problem(owner):
    """'' when an owner can go in a tag value, else why not."""
    o = str(owner or "")
    if not o.strip():
        return "an owner is required"
    if "," in o:
        return "Tenable doesn't allow commas in a tag value — drop the comma from the owner"
    if ": " in o:
        return "an owner can't contain ': '"
    if len(o) > OWNER_MAX:
        return f"the owner is {len(o)} characters — at most {OWNER_MAX} fit in a Tenable tag value (50 with the route)"
    return ""


def tag_value(R, owner):
    """'<route code>: <owner>' — at most 50 characters (Tenable's limit), no commas."""
    return f"{route_code(R, VALUE_MAX - 2 - len(owner))}: {owner}"


def parse_value(v):
    """'BM CIS_RHEL9: GRC Team' -> ('BM CIS_RHEL9', 'GRC Team'); (None, None) without ': '.
    Route codes and labels never contain ': ', so the first one splits."""
    v = str(v or "").strip()
    i = v.find(": ")
    if i <= 0:
        return None, None
    code, owner = v[:i].strip(), v[i + 2:].strip()
    return (code, owner) if owner else (None, None)


def kind_of(lbl):
    return _WORD_KIND.get(str(lbl or "").split(" ", 1)[0].lower())


# --------------------------------------------------------------------------- #
#  A control's routes                                                           #
# --------------------------------------------------------------------------- #
def _cp():
    from core import config_priority
    return config_priority


def _tactics(tech):
    """ATT&CK tactic names for a technique (its parent's when the sub-technique isn't listed)."""
    try:
        names = _cp()._attack_names()
        n = names.get(tech) or names.get(tech.split(".")[0])
        return list(n[1]) if n else []
    except Exception as _e:
        _swallowed(_e)
        return []


def _tech_name(tech):
    try:
        return _cp().technique_name(tech)
    except Exception:
        return tech


_HASH = re.compile(r"^(?:[0-9a-f]{24,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$", re.I)
_NUM = re.compile(r"^\s*((?:\d+\.)*\d+[a-z]?)(?=[\s:)\-]|\.\s|$)")
_STIG = re.compile(r"^\s*([A-Z][A-Z0-9]*(?:-[A-Z0-9]+){1,4})(?=[\s:)]|$)")


def control_id(check_id, check_name):
    """What a person calls the control. Tenable's check_id is often a 64-character hash (one per
    check variant), so it is used only when it reads like a control id; otherwise the control
    number that leads the check name ('5.6 Ensure ssh …' → '5.6', 'WN22-SO-000030 …'), else the
    name itself. Hash variants of one control share it, so they are one control here."""
    cid = str(check_id or "").strip()
    nm = " ".join(str(check_name or "").split())
    if cid and len(cid) <= 40 and not _HASH.match(cid):
        return cid
    m = _NUM.match(nm) or _STIG.match(nm)
    if m:
        return m.group(1)
    return nm[:50] or cid[:12]


def control_title(cid, check_name):
    """The check name without the control id it starts with."""
    nm = " ".join(str(check_name or "").split())
    if cid and nm.lower().startswith(str(cid).lower()):
        nm = nm[len(cid):].lstrip(" -:.)")
    return nm


def is_title_row(audit_file, check_id, check_name):
    """Tenable reports the audit file's own title as a result ('CIS Docker Community Edition v1.1.0 L1
    Docker' in CIS_Docker_Community_Edition_L1_Docker_v1.1.0.audit). It has no control number and its
    words are the benchmark's — it isn't a control, so it gets no routes and isn't counted."""
    nm = " ".join(str(check_name or "").split())
    if not nm or _NUM.match(nm) or _STIG.match(nm):
        return False
    words = {w for w in _toks(nm) if w not in ("cis", "benchmark", "audit", "disa", "stig")}
    bench = set(_toks(short_bench(audit_file).replace("_", " ")))
    return bool(words) and words <= bench and len(words) >= 2


def control_routes(audit_file, check_id, check_name, reference, info):
    """[(kind, name)] — every route one control sits on — plus its profile
    {rating, class_label, techniques, mapping}. The rating is Configuration Priority's control
    rating (inherent + baseline ATT&CK threat, 0–10, asset-independent)."""
    cp = _cp()
    bench = short_bench(audit_file)
    cid = control_id(check_id, check_name)
    out = [("benchmark", bench), ("control", f"{bench} {cid}")]
    refs, fws = [], []
    try:
        refs = _c.parse_reference(reference)
    except Exception as _e:
        _swallowed(_e)
    for r in refs:
        fw, ct = r.get("framework", "").strip(), r.get("control", "").strip()
        fl = fw.lower()
        if not fw or not ct or fl in _PSEUDO_FW or fl.startswith("attack") or "att&ck" in fl:
            continue
        out.append(("framework", f"{fw} {ct}"))
        fws.append(fw)
    try:
        w = cp.technique_weights()
        prof = cp.profile_check(check_name or "", info or "", reference,
                                lambda t: {"threat": w.get(t, w.get(t.split(".")[0], 0.0))})
    except Exception as _e:
        _swallowed(_e)
        prof = {"rating": None, "class_label": "Other configuration", "techniques": [], "mapping": "none"}
    for t in prof.get("techniques") or []:
        out.append(("technique", t))
        for tac in _tactics(t):
            out.append(("tactic", tac))
    out.append(("exposure", prof.get("class_label") or "Other configuration"))
    seen, uniq = set(), []
    for k, n in out:
        lb = label(k, n)
        if key(lb) not in seen:
            seen.add(key(lb))
            uniq.append((k, n, lb))
    return uniq, {"rating": prof.get("rating"), "class_label": prof.get("class_label"),
                  "control_id": cid, "control_title": control_title(cid, check_name),
                  "frameworks": sorted(set(fws)),
                  "techniques": prof.get("techniques") or [], "mapping": prof.get("mapping")}


# --------------------------------------------------------------------------- #
#  The snapshot                                                                 #
# --------------------------------------------------------------------------- #
def _table(name, path):
    return _c._table_exists(name, path)


def _status_of(st):
    s = str(st or "").upper()
    return "F" if s.startswith("FAIL") else ("A" if s.startswith("ACCEPT") else "")


def build(path=None, scope=None) -> dict:
    """Everything the page shows, from one pass. scope=(tag_key, tag_value): only that tag's assets."""
    t0 = time.time()
    if not _table("compliance", path):
        return {"ok": False, "error": "no compliance table in navi.db — sync audit results first "
                                      "(navi config update compliance)"}
    frag, sargs = tagscope.sql(*scope) if scope else ("", ())
    af, cidc, cc = _c._key_cols(path)
    db = _c.db                                      # effective results (Accept / Change result rules)

    # 1 — per-control counts: one grouped pass
    ctl, index = [], {}
    for r in db.iter(
            f"SELECT {af} af, {cidc} cid, check_name nm, COUNT(*) n, "
            "SUM(CASE WHEN upper(status) LIKE 'FAIL%' THEN 1 ELSE 0 END) f, "
            "SUM(CASE WHEN upper(status) LIKE 'PASS%' THEN 1 ELSE 0 END) p, "
            "SUM(CASE WHEN upper(status) LIKE 'WARN%' THEN 1 ELSE 0 END) w, "
            "SUM(CASE WHEN upper(status) LIKE 'ACCEPT%' THEN 1 ELSE 0 END) ac, "
            f"COUNT(DISTINCT asset_uuid) a FROM compliance WHERE 1=1{frag} GROUP BY {af}, {cidc}, check_name",
            sargs, path=path, budget="job", tuples=True):
        k = (r[0], r[1], r[2])
        if is_title_row(*k):
            continue
        index[k] = len(ctl)
        ctl.append({"key": k, "n": int(r[3] or 0), "f": int(r[4] or 0), "p": int(r[5] or 0), "w": int(r[6] or 0),
                    "ac": int(r[7] or 0), "a": int(r[8] or 0), "own": 0, "own_f": 0, "by_owner": {}})
    if not ctl:
        return {"ok": False, "error": ("no audit results on the assets tagged %s : %s" % scope) if scope
                else "the compliance table is empty — sync audit results (navi config update compliance)"}

    # 2 — each control's routes (reference + info read once per control)
    extra = {"ref": "reference" if "reference" in cc else "''", "info": "info" if "info" in cc else "''"}
    prof = {}
    for a, c, n, x in _c.control_profiles(path, extra, frag, sargs):
        prof[(a, c, n)] = x
    routes, rindex, frameworks = [], {}, set()
    for ci, C in enumerate(ctl):
        x = prof.get(C["key"]) or {}
        rr, p = control_routes(C["key"][0], C["key"][1], C["key"][2], x.get("ref"), x.get("info"))
        C.update(rating=p["rating"], class_label=p["class_label"], techniques=p["techniques"], mapping=p["mapping"])
        frameworks.update(p.get("frameworks") or [])
        mine = []
        for kind, name, lb in rr:
            ri = rindex.get(key(lb))
            if ri is None:
                ri = rindex[key(lb)] = len(routes)
                routes.append({"kind": kind, "name": name, "label": lb, "controls": [], "code_name": name,
                               "direct": {}, "assets_tagged": set()})
                if kind == "technique":
                    routes[ri]["title"] = _tech_name(name)
                elif kind == "control":
                    routes[ri].update(title=p["control_title"], short=f"{p['control_id']} {p['control_title']}".strip(),
                                      bench=short_bench(C["key"][0]), cid=p["control_id"],
                                      code_name=f"{p['control_id']} {short_bench(C['key'][0])}")
            routes[ri]["controls"].append(ci)
            mine.append(ri)
        C["routes"] = frozenset(mine)

    # 3 — Control Owner tags
    asset_tags, unmatched, owner_assets = {}, {}, {}
    if _table("tags", path):
        codes = {}

        def by_code(code, owner):
            b = VALUE_MAX - 2 - len(owner)
            m = codes.get(b)
            if m is None:
                m = codes[b] = {key(route_code(R, b)): i for i, R in enumerate(routes)}
            return m.get(key(code))

        cin, cargs = tagname.sql_in("tag_key", TAG_CATEGORY)
        for u, v in _c.db.iter("SELECT asset_uuid, tag_value FROM tags WHERE " + cin + frag,
                               cargs + tuple(sargs), path=path, budget="job", tuples=True):
            if not u:
                continue
            lb, owner = parse_value(v)
            ri = (rindex.get(key(lb)) if rindex.get(key(lb)) is not None else by_code(lb, owner)) if lb else None
            if ri is None:
                e = unmatched.setdefault(key(lb or v), {"name": lb or str(v or ""), "owners": set(), "assets": set()})
                if owner:
                    e["owners"].add(owner)
                e["assets"].add(u)
                continue
            asset_tags.setdefault(u, {}).setdefault(ri, set()).add(owner)
            R = routes[ri]
            R["direct"][owner] = R["direct"].get(owner, 0) + 1
            R["assets_tagged"].add(u)
            owner_assets.setdefault(owner, set()).add(u)

    # 4 — asset totals
    row = db.query("SELECT COUNT(DISTINCT asset_uuid) a, COUNT(DISTINCT CASE WHEN upper(status) LIKE 'FAIL%' "
                   f"THEN asset_uuid END) fa FROM compliance WHERE 1=1{frag}", sargs, path=path, budget="job")
    assets_total = int((row[0].get("a") if row else 0) or 0)
    assets_failing = int((row[0].get("fa") if row else 0) or 0)

    # 5 — the results of tagged assets, row by row
    asset_fail, asset_own_f = {}, {}
    source = "no Control Owner tags yet"
    if asset_tags:
        tagged = sorted(asset_tags)
        by_index = _c.has_index("hx_comp_asset", path) and len(tagged) <= max(2000, assets_total // 20)
        source = "by asset index" if by_index else "one streamed scan"

        def rows():
            sel = f"SELECT asset_uuid, {af}, {cidc}, check_name, upper(status) FROM compliance "
            if by_index:
                for i in range(0, len(tagged), _ASSET_CHUNK):
                    part = tagged[i:i + _ASSET_CHUNK]
                    yield from db.iter(sel + "WHERE asset_uuid IN (" + ",".join("?" * len(part)) + ")" + frag,
                                       tuple(part) + tuple(sargs), path=path, budget="job", tuples=True)
            else:
                yield from db.iter(sel + "WHERE 1=1" + frag, sargs, path=path, budget="job", tuples=True)

        for u, a, c, n, st in rows():
            at = asset_tags.get(u)
            if at is None:
                continue
            ci = index.get((a, c, n))
            if ci is None:
                continue
            C = ctl[ci]
            failed = _status_of(st) == "F"
            if failed:
                asset_fail[u] = asset_fail.get(u, 0) + 1
            own = [ri for ri in at if ri in C["routes"]]
            if not own:
                continue
            C["own"] += 1
            if failed:
                C["own_f"] += 1
                asset_own_f[u] = asset_own_f.get(u, 0) + 1
            owners = at[own[0]] if len(own) == 1 else set().union(*(at[ri] for ri in own))
            bo = C["by_owner"]
            for o in owners:
                e = bo.get(o)
                if e is None:
                    bo[o] = [1, 1 if failed else 0]
                else:
                    e[0] += 1
                    if failed:
                        e[1] += 1

    # 6 — control status
    def cstatus(C):
        if C["own"] >= C["n"]:
            return "owned"
        return "partial" if C["own"] else "unowned"

    for C in ctl:
        C["own"] = min(C["own"], C["n"])
        C["own_f"] = min(C["own_f"], C["f"])
        C["status"] = cstatus(C)

    # 7 — route rollups
    for R in routes:
        cs = [ctl[ci] for ci in R["controls"]]
        R["results"] = sum(C["n"] for C in cs)
        R["failed"] = sum(C["f"] for C in cs)
        R["accepted"] = sum(C["ac"] for C in cs)
        R["owned"] = sum(C["own"] for C in cs)
        R["owned_failed"] = sum(C["own_f"] for C in cs)
        R["closes"] = R["failed"] - R["owned_failed"]
        R["controls_owned"] = sum(1 for C in cs if C["status"] == "owned")
        R["n_controls"] = len(cs)
        rt = [C["rating"] for C in cs if C.get("rating") is not None]
        R["rating"] = max(rt) if rt else None
        of, oa = {}, {}
        for C in cs:
            for o, (na, nf) in C["by_owner"].items():
                oa[o] = oa.get(o, 0) + na
                if nf:
                    of[o] = of.get(o, 0) + nf
        R["owner_all"], R["owner_fail"] = oa, of
        R["status"] = ("owned" if R["controls_owned"] == len(cs) else
                       "partial" if R["owned"] else "unowned")

    # 7b — one CONTROL per control route: Tenable's hash variants of a control are one control
    lctl = []
    for R in routes:
        if R["kind"] != "control":
            continue
        cs = [ctl[ci] for ci in R["controls"]]
        bo = {}
        for C in cs:
            for o, (na, nf) in C["by_owner"].items():
                e = bo.setdefault(o, [0, 0])
                e[0] += na
                e[1] += nf
        rt = [C["rating"] for C in cs if C.get("rating") is not None]
        techs = list(dict.fromkeys(t for C in cs for t in (C.get("techniques") or [])))
        lctl.append({"R": R, "bench": R.get("bench", ""), "cid": R.get("cid", ""), "title": R.get("title", ""),
                     "n": R["results"], "f": R["failed"], "ac": R["accepted"], "own": R["owned"], "own_f": R["owned_failed"],
                     "a": max(C["a"] for C in cs), "rating": max(rt) if rt else None, "status": R["status"],
                     "class_label": cs[0].get("class_label"), "techniques": techs, "by_owner": bo, "variants": len(cs),
                     "routes": len(frozenset().union(*(C["routes"] for C in cs)))})

    # 8 — KPIs
    def cnt(it, st):
        return sum(1 for x in it if x["status"] == st)

    f_total = sum(C["f"] for C in ctl)
    f_owned = sum(C["own_f"] for C in ctl)
    res_total = sum(C["n"] for C in ctl)
    res_owned = sum(C["own"] for C in ctl)
    failing_ctl = [C for C in lctl if C["f"]]
    risky = [C for C in lctl if C["status"] != "owned" and (C.get("rating") or 0) >= 7]
    crit = [C for C in risky if (C.get("rating") or 0) >= 9]
    closed = sum(1 for u, f in asset_fail.items() if f and asset_own_f.get(u, 0) >= f)
    with_owned = sum(1 for u in asset_own_f if asset_own_f[u] > 0)
    by_kind = {}
    for k in KINDS:
        rs = [R for R in routes if R["kind"] == k]
        by_kind[k] = {"routes": len(rs), "owned": cnt(rs, "owned"), "partial": cnt(rs, "partial"),
                      "unowned": cnt(rs, "unowned"), "assigned": sum(1 for R in rs if R["direct"])}
    load = []
    direct_by_owner = {}
    for R in routes:
        for o in R["direct"]:
            d = direct_by_owner.setdefault(o, {"routes": 0, "kinds": {}})
            d["routes"] += 1
            d["kinds"][R["kind"]] = d["kinds"].get(R["kind"], 0) + 1
    owned_f_by_owner = {}
    for C in ctl:
        for o, (_na, nf) in C["by_owner"].items():
            owned_f_by_owner[o] = owned_f_by_owner.get(o, 0) + nf
    for o, us in owner_assets.items():
        d = direct_by_owner.get(o, {})
        load.append({"owner": o, "assets": len(us), "routes": d.get("routes", 0), "kinds": d.get("kinds", {}),
                     "failed_owned": owned_f_by_owner.get(o, 0)})
    load.sort(key=lambda x: (-x["assets"], x["owner"].lower()))
    top_ctl = max(lctl, key=lambda C: C["f"] - C["own_f"]) if lctl else None
    worst = max(crit or risky or [None], key=lambda C: ((C or {}).get("rating") or 0, (C or {}).get("f", 0))) if (crit or risky) else None
    kpi = {
        "controls": len(lctl), "controls_owned": cnt(lctl, "owned"), "controls_partial": cnt(lctl, "partial"),
        "controls_unowned": cnt(lctl, "unowned"),
        "controls_failing": len(failing_ctl),
        "controls_failing_unowned": sum(1 for C in failing_ctl if C["own_f"] < C["f"]),
        "controls_clean_unowned": sum(1 for C in lctl if not C["f"] and C["status"] != "owned"),
        "results": res_total, "results_owned": res_owned,
        "failed": f_total, "failed_owned": f_owned, "failed_unowned": f_total - f_owned,
        "accepted": sum(C["ac"] for C in ctl), "passed": sum(C["p"] for C in ctl), "warning": sum(C["w"] for C in ctl),
        "assets": assets_total, "assets_failing": assets_failing, "assets_closed": closed,
        "ownerless": max(0, assets_failing - with_owned), "assets_tagged": len(asset_tags),
        "risky_controls": len(risky), "risky_failed": sum(C["f"] - C["own_f"] for C in risky),
        "critical_controls": len(crit),
        "worst": ({"name": _ctl_name(worst), "rating": worst.get("rating")} if worst else None),
        "top_gap": ({"name": _ctl_name(top_ctl), "unowned": top_ctl["f"] - top_ctl["own_f"]}
                    if top_ctl and top_ctl["f"] > top_ctl["own_f"] else None),
        "routes": len(routes), "by_kind": by_kind, "frameworks": len(frameworks),
        "owners": len(owner_assets), "unmatched": len(unmatched),
    }

    # 9 — the page's lists
    def rpub(R):
        out = {k: R[k] for k in ("kind", "name", "label", "results", "failed", "accepted", "owned", "owned_failed",
                                 "closes", "controls_owned", "n_controls", "rating", "status", "owner_all", "owner_fail")}
        out["direct"] = sorted(R["direct"])
        out["assigned"] = bool(R["direct"])
        out["assets_tagged"] = len(R["assets_tagged"])
        if R.get("title"):
            out["title"] = R["title"]
        if R.get("short"):
            out["short"] = R["short"]
        if R["kind"] == "control":
            out["bench"], out["cid"] = R.get("bench", ""), R.get("cid", "")
        return out

    page_routes, gaps = {}, {}
    for k in KINDS:
        rs = [R for R in routes if R["kind"] == k]
        rs.sort(key=lambda R: (-R["failed"], -R["results"], R["label"]))
        page_routes[k] = [rpub(R) for R in rs[:TOP_ROUTES]]
        gs = [R for R in rs if R["closes"] > 0]
        gs.sort(key=lambda R: (-R["closes"], -(R["rating"] or 0), R["label"]))
        gaps[k] = [rpub(R) for R in gs[:TOP_GAPS]]

    def cpub(C):
        ow = sorted(C["by_owner"].items(), key=lambda kv: -kv[1][0])
        return {"benchmark": C["bench"], "check_id": C["cid"], "check_name": C["title"], "label": C["R"]["label"],
                "variants": C["variants"],
                "results": C["n"], "failed": C["f"], "accepted": C["ac"], "owned": C["own"], "owned_failed": C["own_f"],
                "assets": C["a"], "rating": C.get("rating"), "status": C["status"], "class_label": C.get("class_label"),
                "techniques": C.get("techniques") or [], "routes": C["routes"],
                "owners": [o for o, _ in ow[:5]], "more_owners": max(0, len(ow) - 5)}

    todo = [C for C in lctl if C["status"] != "owned"]
    todo.sort(key=lambda C: (-(C["f"] - C["own_f"]), -(C.get("rating") or 0), -(C["n"] - C["own"])))
    controls_out = [cpub(C) for C in todo[:TOP_CONTROLS]]

    ownerless = []
    try:
        cand = db.query("SELECT asset_uuid, COUNT(*) f FROM compliance WHERE upper(status) LIKE 'FAIL%'" + frag
                        + " GROUP BY asset_uuid ORDER BY f DESC LIMIT ?", tuple(sargs) + (TOP_ASSETS * 10,),
                        path=path, budget="job")
        picks = [r for r in cand if not asset_own_f.get(r["asset_uuid"])][:TOP_ASSETS]
        host = {}
        if picks and _table("assets", path):
            uu = [r["asset_uuid"] for r in picks]
            for i in range(0, len(uu), _ASSET_CHUNK):
                part = uu[i:i + _ASSET_CHUNK]
                for h in _c.db.query("SELECT uuid, hostname, ip_address FROM assets WHERE uuid IN ("
                                     + ",".join("?" * len(part)) + ")", tuple(part), path=path):
                    host[h["uuid"]] = h
        for r in picks:
            h = host.get(r["asset_uuid"]) or {}
            ownerless.append({"asset_uuid": r["asset_uuid"], "failed": int(r["f"] or 0),
                              "hostname": (h.get("hostname") or "").strip(), "ip": (h.get("ip_address") or "").strip(),
                              "tagged": r["asset_uuid"] in asset_tags})
    except Exception as _e:
        _swallowed(_e)

    um = sorted(({"name": e["name"], "owners": sorted(e["owners"]), "assets": len(e["assets"]),
                  "suggestions": _suggest(e["name"], routes)} for e in unmatched.values()),
                key=lambda x: -x["assets"])[:100]

    return {"ok": True, "kpi": kpi, "routes": page_routes, "gaps": gaps, "controls": controls_out,
            "controls_todo": len(todo), "ownerless_assets": ownerless, "owner_load": load[:200],
            "unmatched": um, "category": TAG_CATEGORY,
            "meta": {"source": source, "build_sec": round(time.time() - t0, 2),
                     "kinds": list(KINDS)},
            # server-only (api.py strips it before the page): tagging + the Ask box resolve against it
            "catalog": {"controls": [list(C["key"]) for C in ctl],
                        "routes": [{"kind": R["kind"], "name": R["name"], "label": R["label"], "code_name": R["code_name"],
                                    "title": R.get("title", ""), "controls": R["controls"],
                                    "results": R["results"], "failed": R["failed"], "status": R["status"],
                                    "direct": sorted(R["direct"])} for R in routes]}}


def _ctl_name(C):
    if not C:
        return ""
    return f"{C['bench']} {C['cid']} {C['title']}".strip()


def _suggest(name, routes, n=3):
    """Closest route labels to an Owner tag label that matches none (so a typo can be re-tagged)."""
    toks = set(_toks(name))
    if not toks:
        return []
    scored = []
    for R in routes:
        rt = set(_toks(R["label"]))
        j = len(toks & rt) / max(1, len(toks | rt))
        if j >= 0.34:
            scored.append((j, R["label"]))
    scored.sort(key=lambda x: (-x[0], x[1]))
    return [s for _, s in scored[:n]]


def control_route(audit_file, check_id, check_name, path=None):
    """One control's route, straight from navi.db — no Compliance Routes run needed (Configuration
    Priority tags owners per row with it). (route, keys): every check variant in the benchmark whose
    control id matches — Tenable's hash variants of one control — as (audit_file, check_id, check_name)."""
    bench = short_bench(audit_file)
    cid = control_id(check_id, check_name)
    R = {"kind": "control", "name": f"{bench} {cid}", "label": label("control", f"{bench} {cid}"),
         "code_name": f"{cid} {bench}", "title": control_title(cid, check_name), "bench": bench, "cid": cid}
    af, cidc, _cc = _c._key_cols(path)
    keys = []
    for c2, n2 in _c.db.iter(f"SELECT {cidc}, check_name FROM compliance WHERE {af} IS ? GROUP BY {cidc}, check_name",
                             (audit_file if af != "''" else "",), path=path, tuples=True):
        if control_id(c2, n2) == cid:
            keys.append((audit_file if af != "''" else "", c2, n2))
    return R, keys


def public(result):
    """The snapshot as the page gets it — without the server-only catalogue."""
    if not isinstance(result, dict):
        return result
    return {k: v for k, v in result.items() if k != "catalog"}


# --------------------------------------------------------------------------- #
#  Finding routes by name (tagging, the Ask box)                                #
# --------------------------------------------------------------------------- #
_STOP = {"the", "all", "every", "route", "routes", "of", "for", "a", "an", "my", "our", "its", "their", "in", "on",
         "controls", "checks", "family", "families", "group", "set"}
_KIND_HINT = {"benchmark": "benchmark", "benchmarks": "benchmark", "audit": "benchmark", "audits": "benchmark",
              "framework": "framework", "frameworks": "framework", "technique": "technique",
              "techniques": "technique", "tactic": "tactic", "tactics": "tactic", "exposure": "exposure",
              "exposures": "exposure", "class": "exposure", "classes": "exposure", "control": "control"}
_PRIORITY = ("benchmark", "tactic", "exposure", "technique", "framework", "control")
_TECH = re.compile(r"^t\d{4}(?:\.\d{3})?$", re.I)


def _toks(s):
    return re.findall(r"[a-z0-9&]+", str(s or "").lower())


def find_routes(text, catalog, kinds=None, cap=300):
    """Route entries of the catalogue that `text` names: an exact label, a wildcard pattern
    ('Framework 800-53 AC-*'), an ATT&CK id (T1021 also takes its sub-techniques), or words
    ('the RHEL9 benchmark', 'persistence tactic', '800-53 AC', 'credentials'). Words that fit
    several kinds resolve to the broadest kind that matches (benchmark before its controls)."""
    out = _find(text, catalog, kinds, cap, soft_control=False)
    if not out and not kinds and "control" in _toks(text):
        # "the PCI-DSS 10.2 control" names a FRAMEWORK control as often as a single check
        out = _find(text, catalog, kinds, cap, soft_control=True)
    return out


def _find(text, catalog, kinds, cap, soft_control):
    """find_routes' worker (soft_control: the word 'control' doesn't restrict the kind)."""
    rs = (catalog or {}).get("routes") or []
    t = " ".join(str(text or "").split()).strip(" .,;")
    if not t or not rs:
        return []
    by_key = {key(R["label"]): R for R in rs}
    hit = by_key.get(key(t))
    if hit:
        return [hit]
    want = set(kinds or [])
    words = _toks(t)
    for w in words:
        if w in _KIND_HINT and not (soft_control and w == "control"):
            want.add(_KIND_HINT[w])
    pool = [R for R in rs if not want or R["kind"] in want]
    if any(ch in t for ch in "*?"):
        pat = t.lower()
        out = [R for R in pool if fnmatch.fnmatch(R["label"].lower(), pat)
               or fnmatch.fnmatch(R["name"].lower(), pat)]
        return out[:cap]
    ids = [w.upper() for w in t.replace(",", " ").split() if _TECH.match(w)]
    if ids:
        out = [R for R in rs if R["kind"] == "technique"
               and any(R["name"] == i or R["name"].startswith(i + ".") for i in ids)]
        if out:
            return out[:cap]
    q = [w for w in words if w not in _STOP and w not in _KIND_HINT]
    if not q:
        # "all tactics" / "every benchmark" — only when the words say all
        return list(pool)[:cap] if len(want) == 1 and set(words) & {"all", "every", "each"} else []
    out = []
    for R in pool:
        rt = set(_toks(R["label"] + " " + R.get("title", "")))
        if all(w in rt or any(x.startswith(w) for x in rt if len(w) >= 4) for w in q):
            out.append(R)
    if not want and out:
        for k in _PRIORITY:
            ks = [R for R in out if R["kind"] == k]
            if ks:
                return ks[:cap]
    return out[:cap]


_CLAUSE = re.compile(
    r"^\s*(?:please\s+)?(?:give|assign|map|route|put|hand|send)\s+(.+?)\s+(?:to|under|over to|->|→)\s+(.+?)\s*$", re.I)
_OWNS = re.compile(r"^\s*(.+?)\s+(?:owns|will own|should own|takes)\s+(.+?)\s*$", re.I)
_OWNED = re.compile(r"^\s*(.+?)\s+(?:is|are)\s+owned\s+by\s+(.+?)\s*$", re.I)


def parse_prompt(prompt, catalog):
    """Plain English → [{targets text, owner text, routes}] without a model:
    'give the RHEL9 benchmark and the persistence tactic to GRC Team; SOC owns T1078'."""
    out = []
    for clause in re.split(r"[;\n]|\.\s+|\bthen\b", str(prompt or ""), flags=re.I):
        cl = clause.strip(" .")
        if not cl:
            continue
        m = _CLAUSE.match(cl)
        if m:
            what, who = m.group(1), m.group(2)
        else:
            m = _OWNED.match(cl)
            if m:
                what, who = m.group(1), m.group(2)
            else:
                m = _OWNS.match(cl)
                if not m:
                    continue
                who, what = m.group(1), m.group(2)
        who = who.strip(" .,'\"")
        found = []
        whole = find_routes(what, catalog)
        if whole and len(whole) <= 3:              # 'Command and Control', 'Logging & audit' — one route
            out.append({"owner": who, "targets": [{"text": what.strip(), "routes": whole}]})
            continue
        for part in re.split(r",|\s+and\s+|\s+plus\s+", what):
            part = part.strip()
            if not part:
                continue
            rs = find_routes(part, catalog)
            found.append({"text": part, "routes": rs})
        out.append({"owner": who, "targets": found})
    return out
