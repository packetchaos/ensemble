"""Recast & Accept rules — read, evaluate and draft them for navi Ensemble.

Tenable VM recast rules either ACCEPT the risk of the findings they match or RECAST their
severity (host audits use ACCEPT_RESULT / CHANGE_RESULT). navi keeps a copy of every rule in
navi.db's ``recast`` table (``navi config update recast`` — one row per rule, its raw filter
json in ``filter``). Everything here reads that table; nothing here writes to Tenable — the
gated writes live in ``core.navi_cli.recast_create / recast_update / recast_delete``.

Local evaluation
----------------
Pages need to know which findings a rule covers without asking Tenable. A rule's filter is a
tree of ``{"and"|"or": [conditions…]}``; we compile it into *clauses* — ``(plugin ids | None,
asset uuids | None)`` pairs, None meaning "any" — and answer ``match(plugin_id, asset_uuid)`` in
O(1) for the zipper loop in Exposure Routes (hundreds of millions of findings at the top end).

Properties we can resolve from navi.db:
    definition.id          plugin ids (as written)
    definition.cve         plugin ids whose ``plugins.cves`` lists the CVE
    asset.name             assets whose hostname / fqdn / ip_address equals the value
    asset.ipv4_addresses   assets whose ip_address equals the value
    asset.id / asset.uuid  asset uuids (as written)
Anything else (port, compliance.*, a non-``eq`` operator) can't be checked per plugin × asset,
so the rule is listed as *not evaluable here* with the reason — never silently counted.
"""
from core.errors import swallowed as _swallowed  # no silent excepts
import datetime
import json
import re
import threading
import uuid as _uuid

from core import db

RESOURCE_TYPES = ("HOST", "HOST_AUDIT", "WEBAPP")
VULN_ACTIONS = ("RECAST", "ACCEPT")
AUDIT_ACTIONS = ("CHANGE_RESULT", "ACCEPT_RESULT")
ACTIONS = VULN_ACTIONS + AUDIT_ACTIONS
SEVERITIES = ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL")
ORIGINAL_SEVERITIES = SEVERITIES + ("MIXED",)
COMPLIANCE_RESULTS = ("PASSED", "FAILED", "WARNING")

# filter properties navi's named options build (and that we can resolve locally)
PROP_PLUGIN, PROP_CVE = "definition.id", "definition.cve"
PROP_NAME, PROP_IP = "asset.name", "asset.ipv4_addresses"
PROP_ASSET_IDS = ("asset.id", "asset.uuid")
VULN_ONLY = {PROP_PLUGIN, PROP_CVE, "port"}
AUDIT_ONLY = {"compliance.audit_file", "compliance.audit_name"}

MAX_CLAUSES = 64           # an and-of-ors explodes combinatorially; past this we give up honestly
EXPIRING_DAYS = 30         # "expiring soon" on the page
RULE_VALUE_CAP = 2000      # values in one generated filter condition (plugins / IPs)
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)


# --------------------------------------------------------------------------- reading

def has_table(path=None) -> bool:
    try:
        return bool(db.query("SELECT name FROM sqlite_master WHERE type='table' AND name='recast'", path=path))
    except Exception:
        return False


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def parse_time(v):
    """navi stores ISO-8601 strings (or " " / None). → aware datetime or None."""
    s = str(v or "").strip()
    if not s or s.lower() in ("none", "null"):
        return None
    try:
        d = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        try:
            d = datetime.datetime.strptime(s[:10], "%Y-%m-%d")
        except ValueError:
            return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=datetime.timezone.utc)
    return d


def _truthy(v) -> bool:
    return str(v or "").strip().lower() in ("true", "1", "yes")


def _clean(v):
    s = "" if v is None else str(v).strip()
    # str(None) / "null" are empty — but NOT "NONE", Tenable's severity for "recast to info"
    return "" if s in ("None", "none", "null", "NULL") else s


def _load_filter(raw):
    try:
        f = json.loads(raw) if isinstance(raw, str) else (raw or {})
        return f if isinstance(f, dict) else {}
    except (TypeError, ValueError, RecursionError):   # unreadable / absurdly nested → no filter
        return {}


def row_to_rule(r: dict, now=None) -> dict:
    """One recast-table row → the rule dict every caller uses (status worked out once)."""
    now = now or _now()
    exp = parse_time(r.get("expires_at"))
    disabled = _truthy(r.get("disabled"))
    expired = bool(exp and exp <= now)
    status = "disabled" if disabled else "expired" if expired else "active"
    flt = _load_filter(r.get("filter"))
    rule = {k: _clean(r.get(k)) for k in (
        "rule_id", "rule_name", "description", "resource_type", "action", "severity", "original_severity",
        "compliance_result", "comment", "disabled_reason", "created_by", "created_at", "updated_by",
        "updated_at", "last_processed_at", "expires_at")}
    rule.update(filter=flt, false_positive=_truthy(r.get("false_positive")), disabled=disabled,
                expired=expired, status=status,
                plugin_ids=[p for p in (_clean(r.get("plugin_id")) or "").split(",") if p.strip()],
                cves=[c for c in (_clean(r.get("cves")) or "").split(",") if c.strip()],
                expires_in_days=(None if not exp else round((exp - now).total_seconds() / 86400.0, 1)),
                conditions=describe_filter(flt))
    rule["expiring_soon"] = bool(status == "active" and rule["expires_in_days"] is not None
                                 and rule["expires_in_days"] <= EXPIRING_DAYS)
    return rule


def rules(path=None) -> list[dict]:
    """Every rule in navi.db (newest first). [] when the recast table hasn't been synced."""
    if not has_table(path):
        return []
    now = _now()
    out = [row_to_rule(r, now) for r in db.query("SELECT * FROM recast", path=path)]
    out.sort(key=lambda x: x.get("updated_at") or x.get("created_at") or "", reverse=True)
    return out


def summary(rs: list[dict]) -> dict:
    s = {"total": len(rs), "active": 0, "disabled": 0, "expired": 0, "expiring_soon": 0,
         "false_positive": 0, "never_expires": 0, "by_action": {}, "by_type": {}, "recast_to": {}}
    for r in rs:
        s[r["status"]] += 1
        s["expiring_soon"] += r["expiring_soon"]
        s["false_positive"] += r["false_positive"]
        s["never_expires"] += (r["status"] == "active" and not r.get("expires_at"))
        a = r.get("action") or "?"
        s["by_action"][a] = s["by_action"].get(a, 0) + 1
        t = r.get("resource_type") or "?"
        s["by_type"][t] = s["by_type"].get(t, 0) + 1
        if a == "RECAST" and r["status"] == "active":
            sv = r.get("severity") or "?"
            s["recast_to"][sv] = s["recast_to"].get(sv, 0) + 1
    return s


# --------------------------------------------------------------------------- filters

def _values(cond):
    v = cond.get("value")
    if isinstance(v, list):
        return [str(x).strip() for x in v if str(x).strip()]
    return [str(v).strip()] if v is not None and str(v).strip() else []


def describe_filter(flt, depth=0) -> list[str]:
    """Readable one-liners for a filter ('definition.id eq 19506, 21643')."""
    out = []
    for key in ("and", "or"):
        conds = flt.get(key) if isinstance(flt, dict) else None
        if not isinstance(conds, list):
            continue
        if depth or key == "or":
            out.append(("  " * depth) + key.upper() + ":")
        for c in conds:
            if isinstance(c, dict) and ("and" in c or "or" in c):
                out.extend(describe_filter(c, depth + 1))
            elif isinstance(c, dict):
                vals = _values(c)
                shown = ", ".join(vals[:8]) + (f" … +{len(vals) - 8} more" if len(vals) > 8 else "")
                out.append(("  " * (depth + (key == "or"))) + f"{c.get('property')} {c.get('operator')} {shown}")
    return out


def filter_properties(flt) -> list[str]:
    out = []
    for key in ("and", "or"):
        for c in (flt.get(key) or []) if isinstance(flt, dict) else []:
            if isinstance(c, dict) and ("and" in c or "or" in c):
                out.extend(filter_properties(c))
            elif isinstance(c, dict) and c.get("property"):
                out.append(c["property"])
    return out


class _Resolver:
    """navi.db lookups the compiler needs, memoised for one compile pass."""

    def __init__(self, path=None):
        self.path = path
        self._cve = {}
        self._assets = None

    def _asset_index(self):
        if self._assets is None:
            by_name, by_ip = {}, {}
            try:
                cols = {r["name"] for r in db.query("SELECT name FROM pragma_table_info('assets')", path=self.path)}
                sel = ", ".join(c for c in ("uuid", "hostname", "fqdn", "ip_address") if c in cols)
                if "uuid" in cols:
                    for r in db.iter(f"SELECT {sel} FROM assets", path=self.path, budget="job"):
                        au = r.get("uuid")
                        if not au:
                            continue
                        for c in ("hostname", "fqdn"):
                            v = (r.get(c) or "").strip().lower()
                            if v:
                                by_name.setdefault(v, set()).add(au)
                        for ip in re.split(r"[,\s]+", (r.get("ip_address") or "").strip()):
                            if ip:
                                by_ip.setdefault(ip, set()).add(au)
                                by_name.setdefault(ip.lower(), set()).add(au)
            except db.QueryTimeout:
                raise
            except Exception as _e:
                _swallowed(_e)
            self._assets = (by_name, by_ip)
        return self._assets

    def names(self, vals):
        by_name = self._asset_index()[0]
        return set().union(*[by_name.get(v.lower(), set()) for v in vals]) if vals else set()

    def ips(self, vals):
        by_ip = self._asset_index()[1]
        return set().union(*[by_ip.get(v, set()) for v in vals]) if vals else set()

    def cve_plugins(self, cves):
        out = set()
        for cve in cves:
            cve = cve.upper()
            if cve not in self._cve:
                pids = set()
                try:
                    for r in db.query("SELECT plugin_id FROM plugins WHERE cves LIKE ?",
                                      ("%" + cve + "%",), path=self.path, budget="run"):
                        if r.get("plugin_id"):
                            pids.add(str(r["plugin_id"]))
                except db.QueryTimeout:
                    raise
                except Exception:
                    pids = None                       # no plugins table — can't resolve
                self._cve[cve] = pids
            if self._cve[cve] is None:
                return None
            out |= self._cve[cve]
        return out


class NotEvaluable(Exception):
    pass


def _cond_clause(c, res):
    """One condition → one clause (pids | None, aus | None)."""
    prop, op = c.get("property"), str(c.get("operator") or "").lower()
    vals = _values(c)
    if op != "eq":
        raise NotEvaluable(f"{prop} {op or '?'} — only 'eq' conditions can be checked from navi.db")
    if prop == PROP_PLUGIN:
        return (frozenset(vals), None)
    if prop == PROP_CVE:
        p = res.cve_plugins(vals)
        if p is None:
            raise NotEvaluable("definition.cve — navi.db has no plugins table to map CVEs to plugins")
        return (frozenset(p), None)
    if prop == PROP_NAME:
        return (None, frozenset(res.names(vals)))
    if prop == PROP_IP:
        return (None, frozenset(res.ips(vals)))
    if prop in PROP_ASSET_IDS:
        return (None, frozenset(vals))
    if prop == "port":
        raise NotEvaluable("port — navi.db's finding index is per plugin × asset, so a port can't be matched")
    raise NotEvaluable(f"{prop} — not a property navi.db can resolve")


def _and(a, b):
    """Intersect two clauses; None = any. Returns None when the result is empty."""
    p = a[0] if b[0] is None else b[0] if a[0] is None else a[0] & b[0]
    u = a[1] if b[1] is None else b[1] if a[1] is None else a[1] & b[1]
    if (p is not None and not p) or (u is not None and not u):
        return None
    return (p, u)


def compile_filter(flt, res) -> list:
    """A filter → list of clauses (OR'ed). Raises NotEvaluable."""
    if not isinstance(flt, dict) or not flt:
        raise NotEvaluable("empty filter")
    if "or" in flt:
        out = []
        for c in flt.get("or") or []:
            out.extend(compile_filter(c, res) if ("and" in c or "or" in c) else [_cond_clause(c, res)])
            if len(out) > MAX_CLAUSES:
                raise NotEvaluable("filter too complex to evaluate locally")
        return out
    acc = [(None, None)]
    for c in flt.get("and") or []:
        sub = compile_filter(c, res) if isinstance(c, dict) and ("and" in c or "or" in c) else [_cond_clause(c, res)]
        nxt = []
        for a in acc:
            for b in sub:
                x = _and(a, b)
                if x is not None:
                    nxt.append(x)
        acc = nxt
        if len(acc) > MAX_CLAUSES:
            raise NotEvaluable("filter too complex to evaluate locally")
    return acc


class _Index:
    """O(1) membership for a set of clauses."""

    __slots__ = ("everything", "any_plugin_assets", "plugin_all", "plugin_assets", "rules")

    def __init__(self):
        self.everything = False
        self.any_plugin_assets = set()
        self.plugin_all = set()
        self.plugin_assets = {}
        self.rules = 0

    def add(self, clauses):
        self.rules += 1
        for pids, aus in clauses:
            if pids is None and aus is None:
                self.everything = True
            elif pids is None:
                self.any_plugin_assets |= aus
            elif aus is None:
                self.plugin_all |= pids
            else:
                for p in pids:
                    self.plugin_assets.setdefault(p, set()).update(aus)

    def match(self, pid, au) -> bool:
        if self.everything or au in self.any_plugin_assets or pid in self.plugin_all:
            return True
        s = self.plugin_assets.get(pid)
        return bool(s and au in s)

    def __bool__(self):
        return self.rules > 0


class Matcher:
    """Active HOST rules compiled for the Exposure Routes zipper.

    accepted(pid, au) → True when an active ACCEPT rule covers the finding.
    recast(pid, au)   → the new severity of the first active RECAST rule that covers it, or None.
    """

    def __init__(self, rs, path=None):
        res = _Resolver(path)
        self.accept = _Index()
        self.recast_by = {}                      # severity -> _Index
        self.unevaluable = []
        self.counted = []
        for r in rs:
            if r["status"] != "active" or (r.get("resource_type") or "HOST") != "HOST" \
                    or r.get("action") not in VULN_ACTIONS:
                continue
            try:
                cl = compile_filter(r.get("filter") or {}, res)
            except NotEvaluable as e:
                self.unevaluable.append({"rule_id": r["rule_id"], "rule_name": r["rule_name"],
                                         "action": r["action"], "reason": str(e)})
                continue
            if r["action"] == "ACCEPT":
                self.accept.add(cl)
            else:
                self.recast_by.setdefault((r.get("severity") or "?").upper(), _Index()).add(cl)
            self.counted.append(r["rule_id"])

    def accepted(self, pid, au) -> bool:
        return bool(self.accept) and self.accept.match(str(pid), au)

    def recast(self, pid, au):
        for sev, ix in self.recast_by.items():
            if ix.match(str(pid), au):
                return sev
        return None

    def __bool__(self):
        return bool(self.accept) or any(self.recast_by.values())

    def info(self) -> dict:
        return {"accept_rules": self.accept.rules,
                "recast_rules": sum(i.rules for i in self.recast_by.values()),
                "unevaluable": self.unevaluable[:50], "unevaluable_total": len(self.unevaluable)}


_MLOCK = threading.Lock()
_MCACHE = {}                                     # navi.db signature -> Matcher


def _sig(path=None):
    import os
    try:
        p = path or db.db_path()
        parts = []
        for fp in (p, p + "-wal"):
            try:
                st = os.stat(fp)
                parts.append(f"{st.st_size}:{st.st_mtime_ns}")
            except OSError:
                parts.append("-")
        return f"{p}|{'|'.join(parts)}"
    except Exception:
        return None


def matcher(path=None) -> Matcher:
    """The compiled matcher for navi.db as it is now (cached until navi.db changes)."""
    sig = _sig(path)
    with _MLOCK:
        m = _MCACHE.get(sig) if sig else None
    if m is not None:
        return m
    m = Matcher(rules(path), path)
    if sig:
        with _MLOCK:
            _MCACHE.clear()
            _MCACHE[sig] = m
    return m


# --------------------------------------------------------------------------- impact

def _finding_where(path=None):
    from core import hx_rpp
    try:
        vcols = {r["name"] for r in db.query("SELECT name FROM pragma_table_info('vulns')", path=path)}
    except Exception:
        vcols = set()
    if not {"plugin_id", "asset_uuid"} <= vcols:
        return None
    return hx_rpp.finding_where(vcols)


def impact(rule_or_filter, path=None, budget="job") -> dict:
    """Open, non-info findings and assets in navi.db a rule (or a draft filter) covers.
    {ok, findings, assets, plugins} — or {ok:False, reason} when it can't be evaluated here."""
    flt = rule_or_filter.get("filter") if "filter" in (rule_or_filter or {}) else rule_or_filter
    try:
        clauses = compile_filter(flt or {}, _Resolver(path))
    except NotEvaluable as e:
        return {"ok": False, "reason": str(e)}
    where = _finding_where(path)
    if where is None:
        return {"ok": False, "reason": "navi.db has no vulns table"}
    if not clauses:
        return {"ok": True, "findings": 0, "assets": 0, "plugins": 0}
    ors, args = [], []
    for pids, aus in clauses:
        bits = []
        if pids is not None:
            bits.append("plugin_id IN (SELECT value FROM json_each(?))")
            args.append(json.dumps(sorted(pids)))
        if aus is not None:
            bits.append("asset_uuid IN (SELECT value FROM json_each(?))")
            args.append(json.dumps(sorted(aus)))
        ors.append("(" + (" AND ".join(bits) or "1=1") + ")")
    ib = db.indexed_by("hx_v_plugin", path) if all(p is not None for p, _ in clauses) else ""
    sql = ("SELECT COUNT(*) n, COUNT(DISTINCT asset_uuid) a, COUNT(DISTINCT plugin_id) p FROM "
           "(SELECT DISTINCT plugin_id, asset_uuid FROM vulns" + ib + " WHERE " + where +
           " AND (" + " OR ".join(ors) + "))")
    try:
        r = (db.query(sql, tuple(args), path=path, budget=budget) or [{}])[0]
    except db.QueryTimeout:
        return {"ok": False, "reason": "timed out counting findings — run ⚡ Optimize, then try again"}
    return {"ok": True, "findings": int(r.get("n") or 0), "assets": int(r.get("a") or 0),
            "plugins": int(r.get("p") or 0)}


# --------------------------------------------------------------------------- drafting

def norm_expires(v):
    """'2026-12-31' / ISO date-time → navi's accepted text, or ('', error)."""
    s = str(v or "").strip()
    if not s:
        return "", ""
    d = parse_time(s)
    if d is None:
        return "", "expires_at must be a date like 2027-03-31"
    if d <= _now():
        return "", f"expires_at {s} is in the past"
    return (s if len(s) == 10 else d.strftime("%Y-%m-%dT%H:%M:%SZ")), ""


def _cond(prop, vals):
    return {"property": prop, "operator": "eq", "value": vals}


def build_filter(plugins=(), cves=(), asset_names=(), ips=(), extra=None) -> dict:
    conds = []
    pl = sorted({str(p).strip() for p in plugins or () if str(p).strip().isdigit()}, key=int)
    if pl:
        conds.append(_cond(PROP_PLUGIN, pl))
    cv = sorted({str(c).strip().upper() for c in cves or () if _CVE_RE.match(str(c).strip())})
    if cv:
        conds.append(_cond(PROP_CVE, cv))
    nm = sorted({str(n).strip() for n in asset_names or () if str(n).strip()})
    if nm:
        conds.append(_cond(PROP_NAME, nm))
    ip = sorted({str(i).strip() for i in ips or () if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", str(i).strip())})
    if ip:
        conds.append(_cond(PROP_IP, ip))
    for c in extra or ():
        conds.append(c)
    return {"and": conds}


def validate(spec: dict) -> list[str]:
    """Mirror navi's own checks (recast_rules.validate_recast_rule) so a bad draft is
    refused here with a clear reason instead of a navi error. [] = valid."""
    p = []
    rt = (spec.get("resource_type") or "HOST").upper()
    a = (spec.get("action") or "").upper()
    sev = (spec.get("severity") or "").upper()
    if rt not in RESOURCE_TYPES:
        p.append(f"resource_type must be one of {', '.join(RESOURCE_TYPES)}")
    if a not in ACTIONS:
        p.append(f"action must be one of {', '.join(ACTIONS)}")
    if rt == "HOST_AUDIT" and a in VULN_ACTIONS:
        p.append("HOST_AUDIT rules use CHANGE_RESULT or ACCEPT_RESULT")
    if rt != "HOST_AUDIT" and a in AUDIT_ACTIONS:
        p.append(f"{a} only works on HOST_AUDIT rules")
    if a == "RECAST" and sev not in SEVERITIES:
        p.append("RECAST rules need a new severity: NONE, LOW, MEDIUM, HIGH or CRITICAL")
    if a != "RECAST" and sev and sev != "NONE":
        p.append("severity only applies to RECAST rules")
    if a == "CHANGE_RESULT" and (spec.get("compliance_result") or "").upper() not in COMPLIANCE_RESULTS:
        p.append("CHANGE_RESULT rules need a compliance result: PASSED, FAILED or WARNING")
    osev = (spec.get("original_severity") or "").upper()
    if osev and osev not in ORIGINAL_SEVERITIES:
        p.append("original_severity must be NONE, LOW, MEDIUM, HIGH, CRITICAL or MIXED")
    props = filter_properties(spec.get("filter") or {})
    if not props:
        p.append("the rule needs a filter (plugins, CVEs, assets or IPs)")
    for pr in props:
        if rt == "HOST_AUDIT" and pr in VULN_ONLY:
            p.append(f"{pr} can't be used on HOST_AUDIT rules")
        if rt != "HOST_AUDIT" and pr in AUDIT_ONLY:
            p.append(f"{pr} only works on HOST_AUDIT rules")
    for c in _walk(spec.get("filter") or {}):
        if len(_values(c)) > RULE_VALUE_CAP:
            p.append(f"{c.get('property')} lists {len(_values(c))} values — keep one rule under {RULE_VALUE_CAP}")
    if a == "ACCEPT" and not (spec.get("comment") or "").strip():
        p.append("an Accept rule needs a justification (comment) — say why the risk is accepted")
    _, err = norm_expires(spec.get("expires_at"))
    if err:
        p.append(err)
    return p


def _walk(flt):
    for key in ("and", "or"):
        for c in (flt.get(key) or []) if isinstance(flt, dict) else []:
            if isinstance(c, dict) and ("and" in c or "or" in c):
                yield from _walk(c)
            elif isinstance(c, dict):
                yield c


def valid_rule_id(rid) -> bool:
    try:
        _uuid.UUID(str(rid))
        return True
    except (ValueError, TypeError):
        return False


def get_rule(rule_id, path=None):
    if not has_table(path) or not valid_rule_id(rule_id):
        return None
    rows = db.query("SELECT * FROM recast WHERE rule_id=?", (str(rule_id),), path=path)
    return row_to_rule(rows[0]) if rows else None


def route_plugins(name, path=None) -> list[str]:
    """Every plugin id on a route (all vuln_route rows sharing the app name)."""
    from agents.exproute.agent import _plugin_ids
    ids = set()
    for r in db.query("SELECT plugin_list FROM vuln_route WHERE app_name=? COLLATE NOCASE", (name,), path=path):
        ids.update(_plugin_ids(r.get("plugin_list")))
    return sorted(ids, key=lambda x: int(x) if x.isdigit() else 0)


def path_targets(pathname, path=None, scope_frag="", scope_args=()):
    """(plugin ids, asset IPs) for findings at one filesystem path."""
    pids, aus = set(), set()
    for r in db.query("SELECT plugin_id, asset_uuid FROM vuln_paths WHERE path=?" + scope_frag,
                      (pathname,) + tuple(scope_args), path=path, budget="run"):
        if r.get("plugin_id"):
            pids.add(str(r["plugin_id"]))
        if r.get("asset_uuid"):
            aus.add(r["asset_uuid"])
    return sorted(pids), asset_ips(aus, path)


def asset_ips(aus, path=None) -> list[str]:
    if not aus:
        return []
    ips = set()
    for r in db.query("SELECT ip_address FROM assets WHERE uuid IN (SELECT value FROM json_each(?))",
                      (json.dumps(sorted(aus)),), path=path, budget="run"):
        for ip in re.split(r"[,\s]+", (r.get("ip_address") or "").strip()):
            if ip:
                ips.add(ip)
    return sorted(ips)


# --------------------------------------------------------------------------- decisions
#
# One vocabulary for every widget: a finding's DECISION is
#     Accepted   an Accept rule covers it                        (Tenable: ACCEPTED)
#     Mitigated  a Recast rule changed its severity              (Tenable: RECASTED, new severity > info)
#     Ignored    a Recast rule took it down to info              (Tenable: RECASTED, new severity info)
# — the same three labels as the Owner-tag dispositions ('<route|path>: Accepted' …), so a decision
# made in Tenable and one made with a tag land in the same bucket on every page.
#
# Two sources, best first:
#   findings  navi.db's vulns rows carry severity_modification_type / original_severity (navi
#             records them from the vulnerability export) — exactly what Tenable applied.
#   rules     an older navi.db without those columns: the active rules in the recast table,
#             evaluated per plugin × asset (Matcher) — an estimate, and recast-to-info findings
#             are invisible there (navi stored their new, info severity).

DECISIONS = ("Mitigated", "Accepted", "Ignored")
_INFO = {"info", "informational", "0", "none", ""}
MOD_WHERE = "severity_modification_type IN ('RECASTED','ACCEPTED')"
OPEN_WHERE = "lower(COALESCE(state,'open')) IN ('open','reopened')"


def decision_of(mod, severity):
    """Tenable's modification type + the finding's current severity → a decision label."""
    m = str(mod or "").strip().upper()
    if m == "ACCEPTED":
        return "Accepted"
    if m == "RECASTED":
        return "Ignored" if str(severity or "").strip().lower() in _INFO else "Mitigated"
    return None


def rule_decision(rule):
    a = (rule or {}).get("action")
    if a == "ACCEPT":
        return "Accepted"
    if a == "RECAST":
        return "Ignored" if (rule.get("severity") or "").upper() == "NONE" else "Mitigated"
    return None


def _vcols(path=None):
    try:
        return {r["name"] for r in db.query("SELECT name FROM pragma_table_info('vulns')", path=path)}
    except Exception:
        return set()


def recorded(path=None) -> bool:
    """navi records the recast state on findings (columns present AND the newest row has it —
    one O(1) look, so a navi.db migrated but not re-synced yet still uses the rules)."""
    if "severity_modification_type" not in _vcols(path):
        return False
    try:
        v = db.scalar("SELECT severity_modification_type FROM vulns ORDER BY rowid DESC LIMIT 1",
                      path=path, budget="open")
    except Exception:
        return False
    return bool(str(v or "").strip())


class Decisions:
    """kind(plugin_id, asset_uuid) → 'Mitigated' | 'Accepted' | 'Ignored' | None, O(1).
    get(asset_uuid) → a set-like of that asset's decided plugin ids (core/sla's EX shape)."""

    def __init__(self, path=None):
        self.source, self._pairs, self._m = "", {}, None
        self.counts = {d: 0 for d in DECISIONS}
        if recorded(path):
            self.source = "findings"
            ib = db.indexed_by("hx_v_mod", path)
            for pid, au, mod, sev in db.iter(
                    "SELECT plugin_id, asset_uuid, severity_modification_type, severity FROM vulns" + ib +
                    " WHERE " + MOD_WHERE + " AND " + OPEN_WHERE, path=path, budget="job", tuples=True):
                k = decision_of(mod, sev)
                if k and pid is not None and au:
                    self._pairs[(str(pid), au)] = k
            for k in self._pairs.values():
                self.counts[k] += 1
        elif has_table(path):
            m = matcher(path)
            if m:
                self.source, self._m = "rules", m

    def kind(self, pid, au):
        if self.source == "findings":
            return self._pairs.get((str(pid), au))
        if self._m is not None:
            if self._m.accepted(pid, au):
                return "Accepted"
            sv = self._m.recast(pid, au)
            if sv:
                return "Ignored" if sv == "NONE" else "Mitigated"
        return None

    def ignored_pairs(self):
        """(plugin_id, asset_uuid) of open findings recast to info — dropped by every 'non-info'
        filter, so the zipper adds them back as Ignored. Findings source only."""
        return [k for k, v in self._pairs.items() if v == "Ignored"]

    def get(self, au):
        return _AssetView(self, au)

    def __bool__(self):
        return bool(self.source)

    def info(self):
        return {"source": self.source, "counts": dict(self.counts) if self.source == "findings" else None}


class _AssetView:
    __slots__ = ("d", "au")

    def __init__(self, d, au):
        self.d, self.au = d, au

    def __contains__(self, pid):
        return self.d.kind(pid, self.au) is not None

    def __bool__(self):
        return bool(self.d)


_DLOCK = threading.Lock()
_DCACHE = {}


def decisions(path=None) -> Decisions:
    """The Decisions for navi.db as it is now (cached until navi.db changes)."""
    sig = _sig(path)
    with _DLOCK:
        d = _DCACHE.get(sig) if sig else None
    if d is not None:
        return d
    d = Decisions(path)
    if sig:
        with _DLOCK:
            _DCACHE.clear()
            _DCACHE[sig] = d
    return d


class MergedEX:
    """core/sla's EX ({asset: {plugin ids}} from Owner-tag dispositions) plus Tenable decisions:
    a finding is excluded when either says it was decided."""

    def __init__(self, tag_ex, dec):
        self.t, self.d = tag_ex or {}, dec

    def get(self, au):
        return _Either(self.t.get(au), self.d, au)

    def __bool__(self):
        return bool(self.t) or bool(self.d)


class _Either:
    __slots__ = ("s", "d", "au")

    def __init__(self, s, d, au):
        self.s, self.d, self.au = s, d, au

    def __contains__(self, pid):
        return bool(self.s and pid in self.s) or (bool(self.d) and self.d.kind(pid, self.au) is not None)

    def __bool__(self):
        return bool(self.s) or bool(self.d)


def ignored_findings(path=None, scope_frag="", scope_args=()):
    """Yield (plugin_id, asset_uuid, route app or None, (paths…)) for open findings Tenable recast
    down to info — the shape of core/hx_rpp.iter_findings, so a page can add them back as Ignored
    (every 'non-info' filter drops them: navi stores their new, info severity). Findings source only.
    scope_frag/scope_args: an `AND asset_uuid …` filter (a tag view)."""
    import contextlib
    from core import hx_rpp
    dec = decisions(path)
    pairs = dec.ignored_pairs() if dec.source == "findings" else []
    if not pairs:
        return
    if scope_frag:
        keep = {r["asset_uuid"] for r in db.query("SELECT DISTINCT asset_uuid FROM tags WHERE 1=1" + scope_frag,
                                                  tuple(scope_args), path=path, budget="job")}
        pairs = [x for x in pairs if x[1] in keep]
        if not pairs:
            return
    try:
        with contextlib.closing(db.connect(path)) as c:
            rmap = hx_rpp.route_map(c)
    except Exception as _e:
        _swallowed(_e)
        rmap = {}
    paths = {}
    try:
        for r in db.query("SELECT plugin_id, asset_uuid, path FROM vuln_paths WHERE plugin_id IN "
                          "(SELECT value FROM json_each(?)) AND path IS NOT NULL",
                          (json.dumps(sorted({p for p, _a in pairs})),), path=path, budget="job"):
            pth = (r.get("path") or "").strip()
            if pth:
                lst = paths.setdefault((str(r.get("plugin_id")), r.get("asset_uuid")), [])
                if pth not in lst:
                    lst.append(pth)
    except db.QueryTimeout:
        raise
    except Exception as _e:
        _swallowed(_e)
    for pid, au in pairs:
        r = rmap.get(pid) or rmap.get(str(pid))
        yield pid, au, (r[1] if r else None), tuple(paths.get((pid, au), ()))


# --------------------------------------------------------------------------- compliance (HOST_AUDIT)
# Build 543. Accept result / Change result rules apply to host-audit results — navi.db's
# `compliance` table — and every condition they use resolves from navi.db:
#     compliance.audit_file   → compliance.audit_file
#     compliance.audit_name   → compliance.check_name (the audit item's name)
#     asset.name / asset.ipv4_addresses / asset.id / asset.uuid → compliance.asset_uuid
# Rather than a per-row Python matcher, the active rules compile to ONE SQL expression for a row's
# EFFECTIVE result, used in place of upper(status) by every compliance page:
#     CASE WHEN <accept rule> AND <failed/warning> THEN 'ACCEPTED'
#          WHEN <change rule> THEN '<PASSED|FAILED|WARNING>' … ELSE upper(status) END
# 'ACCEPTED' matches none of LIKE 'PASS%' / 'FAIL%' / 'WARN%', so an accepted failure drops out of
# every pass / fail / warning count and pass rate on its own (decided, not failing), and pages that
# want it count it separately. With no active audit rules the expression IS upper(status) — the SQL
# every page ran before, so nothing changes and nothing costs more.
# Precedence: Accept before Change; among Change rules the most recently updated wins (rules()
# is newest first).
# Index-friendly: a condition on audit_file / check_name is rewritten to the exact set of check_ids
# it covers whenever that is provably the same rows (no check_id shared with a control outside the
# condition, no NULL ids), so the expression reads only check_id + asset_uuid + status — columns all
# three covering compliance indexes carry (⚡ Optimize). Otherwise it uses the column itself.
AUDIT_COLS = {"compliance.audit_file": "audit_file", "compliance.audit_name": "check_name"}
_A = "\x00A\x00"                                  # alias placeholder in compiled predicates
MAX_EXPR_BYTES = 200_000                          # a rule set past this is reported, not inlined
MAX_FILTER_DEPTH = 8                              # nested and/or levels a compliance rule may use


def _lit(v):
    s = str(v)
    if "\x00" in s:                               # SQLite refuses NUL in SQL text (and _A uses it)
        raise NotEvaluable("a value contains a NUL character")
    return "'" + s.replace("'", "''") + "'"


def _in(col, vals):
    vals = sorted({str(v) for v in vals})
    if not vals:
        return "0"
    return f"{_A}{col} IN ({','.join(_lit(v) for v in vals)})"


class _AuditKeys:
    """The (audit_file, check_id, check_name) controls in navi.db — to turn a condition on
    audit_file / check_name into an exact check_id set."""

    def __init__(self, path=None):
        self.path, self._keys, self.failed = path, None, False

    def keys(self):
        if self._keys is None:
            try:
                from core import compliance as _c
                self._keys = [(a, c, n) for a, c, n, _x in _c.control_profiles(self.path)]
            except Exception as _e:       # budget hit / odd schema: use the columns, don't cache (build 546)
                _swallowed(_e)
                self._keys, self.failed = [], True
        return self._keys

    def as_ids(self, col, vals):
        """check_id IN (…) equivalent to `col IN vals`, or None when it wouldn't be exact — or when
        the control list couldn't be read (then the condition tests the column itself, never '0')."""
        keys = self.keys()
        if self.failed:
            return None
        pos = 0 if col == "audit_file" else 2
        want = set(vals)
        inside, outside = set(), set()
        for k in keys:
            if k[1] is None:
                return None
            (inside if k[pos] in want else outside).add(k[1])
        if inside & outside:
            return None
        return inside


def _audit_cond_sql(c, res, keys):
    prop, op = c.get("property"), str(c.get("operator") or "").lower()
    vals = _values(c)
    if any("\x00" in v for v in vals):
        raise NotEvaluable(f"{prop} — a value contains a NUL character")
    if op != "eq":
        raise NotEvaluable(f"{prop} {op or '?'} — only 'eq' conditions can be checked from navi.db")
    if prop in AUDIT_COLS:
        col = AUDIT_COLS[prop]
        ids = keys.as_ids(col, vals) if keys is not None else None
        return _in("check_id", ids) if ids is not None else _in(col, vals)
    if prop == PROP_NAME:
        return _in("asset_uuid", res.names(vals))
    if prop == PROP_IP:
        return _in("asset_uuid", res.ips(vals))
    if prop in PROP_ASSET_IDS:
        return _in("asset_uuid", vals)
    raise NotEvaluable(f"{prop} — not a property navi.db's compliance table can resolve")


def audit_filter_sql(flt, res, keys=None, _depth=0) -> str:
    """A HOST_AUDIT filter → a SQL predicate over compliance rows (alias placeholder _A).
    Anything malformed (a condition that isn't an object, nesting deeper than MAX_FILTER_DEPTH)
    raises NotEvaluable, so one bad rule is listed as not evaluable instead of breaking the rest."""
    if not isinstance(flt, dict) or not flt:
        raise NotEvaluable("empty filter")
    if _depth >= MAX_FILTER_DEPTH:
        raise NotEvaluable(f"filter nested more than {MAX_FILTER_DEPTH} levels deep")
    for key, joiner in (("and", " AND "), ("or", " OR ")):
        conds = flt.get(key)
        if isinstance(conds, list) and conds:
            if not all(isinstance(c, dict) for c in conds):
                raise NotEvaluable("a condition in the filter isn't an object")
            parts = [audit_filter_sql(c, res, keys, _depth + 1) if ("and" in c or "or" in c)
                     else _audit_cond_sql(c, res, keys) for c in conds]
            return "(" + joiner.join(parts) + ")"
    raise NotEvaluable("empty filter")


def _is_audit(r):
    return ((r.get("resource_type") or "").upper() == "HOST_AUDIT"
            and (r.get("action") or "").upper() in AUDIT_ACTIONS)


class AuditRules:
    """The active Accept result / Change result rules, compiled for navi.db as it is now."""

    def __init__(self, rs, path=None):
        res, keys = _Resolver(path), _AuditKeys(path)
        self.items = []              # [{rule_id, rule_name, action, result, pred}]
        self.unevaluable = []
        self.expires_next, self.partial = None, False
        for r in rs:
            try:
                self._add(r, res, keys)
            except db.QueryTimeout:         # budget / cancel: compile again on the next request
                raise
            except Exception as e:          # one malformed rule never disables the others
                if not isinstance(e, NotEvaluable):
                    _swallowed(e)
                self.unevaluable.append({"rule_id": str(r.get("rule_id") or "")[:80],
                                         "rule_name": str(r.get("rule_name") or "")[:200],
                                         "action": str(r.get("action") or "").upper()[:40],
                                         "reason": str(e)[:200] if isinstance(e, NotEvaluable)
                                         else "the rule's filter couldn't be read"})
        # Accept before Change; Change rules newest first (rules() order)
        self.items.sort(key=lambda x: 0 if x["action"] == "ACCEPT_RESULT" else 1)
        # past MAX_EXPR_BYTES, set aside the LARGEST rules (each reported) until the rest fit —
        # one huge rule no longer switches every other rule off (build 546)
        total = sum(len(it["pred"]) + 120 for it in self.items)
        if total > MAX_EXPR_BYTES:
            for it in sorted(self.items, key=lambda x: -len(x["pred"])):
                if total <= MAX_EXPR_BYTES:
                    break
                total -= len(it["pred"]) + 120
                it["_drop"] = True
                self.unevaluable.append({"rule_id": it["rule_id"], "rule_name": it["rule_name"], "action": it["action"],
                                         "reason": "names too many assets to apply locally (the rules together "
                                                   "pass %d KB of SQL)" % (MAX_EXPR_BYTES // 1000)})
            self.items = [it for it in self.items if not it.get("_drop")]
        self.too_big = False
        self.partial = keys.failed           # compiled without the control list → don't cache

    def _add(self, r, res, keys):
        if r.get("status") != "active" or not _is_audit(r):
            return
        act = r["action"].upper()
        result = (r.get("compliance_result") or "").upper()
        if act == "CHANGE_RESULT" and result not in COMPLIANCE_RESULTS:
            self.unevaluable.append({"rule_id": r["rule_id"], "rule_name": r["rule_name"], "action": act,
                                     "reason": "Change result rule without a PASSED / FAILED / WARNING result"})
            return
        try:
            pred = audit_filter_sql(r.get("filter") or {}, res, keys)
        except NotEvaluable as e:
            self.unevaluable.append({"rule_id": r["rule_id"], "rule_name": r["rule_name"],
                                     "action": act, "reason": str(e)})
            return
        _lit(r["rule_id"]), _lit(r["rule_name"])       # NUL check (they go into the SQL / UI)
        self.items.append({"rule_id": r["rule_id"], "rule_name": r["rule_name"], "action": act,
                           "result": result if act == "CHANGE_RESULT" else "ACCEPTED", "pred": pred})

    def _whens(self, then):
        out = []
        for it in self.items:
            cond = it["pred"]
            if it["action"] == "ACCEPT_RESULT":       # accepting only changes a failed / warning result
                cond = f"({cond} AND (upper({_A}status) LIKE 'FAIL%' OR upper({_A}status) LIKE 'WARN%'))"
            out.append(f" WHEN {cond} THEN {then(it)}")
        return "".join(out)

    def __bool__(self):
        return bool(self.items) and not self.too_big

    def status_sql(self, alias=""):
        """The effective result of a row: 'PASSED' / 'FAILED' / 'WARNING' / 'ACCEPTED' / …"""
        a = (alias + ".") if alias else ""
        if not self:
            return f"upper({a}status)"
        return ("(CASE" + self._whens(lambda it: _lit(it["result"])) + f" ELSE upper({_A}status) END)").replace(_A, a)

    def rule_sql(self, alias=""):
        """The rule_id that decided a row, or NULL — for showing which rule applied."""
        a = (alias + ".") if alias else ""
        if not self:
            return "NULL"
        return ("(CASE" + self._whens(lambda it: _lit(it["rule_id"])) + " ELSE NULL END)").replace(_A, a)

    def pred_sql(self, rule_id, alias=""):
        a = (alias + ".") if alias else ""
        for it in self.items:
            if it["rule_id"] == rule_id:
                return it["pred"].replace(_A, a)
        return None

    def names(self):
        return {it["rule_id"]: it["rule_name"] for it in self.items}

    def info(self) -> dict:
        return {"accept_result_rules": sum(1 for i in self.items if i["action"] == "ACCEPT_RESULT"),
                "change_result_rules": sum(1 for i in self.items if i["action"] == "CHANGE_RESULT"),
                "unevaluable": self.unevaluable[:50], "unevaluable_total": len(self.unevaluable),
                "applied": bool(self)}


_ALOCK = threading.Lock()
_ACACHE = {}                                     # navi.db signature -> AuditRules


def audit_rules(path=None) -> AuditRules:
    """The compiled compliance rules for navi.db as it is now (cached until navi.db changes).
    No recast table / no audit rules → an empty AuditRules (status_sql() == upper(status))."""
    sig = _sig(path)
    with _ALOCK:
        a = _ACACHE.get(sig) if sig else None
    if a is not None and not (a.expires_next and _now() >= a.expires_next):
        return a
    rs = [r for r in rules(path) if _is_audit(r)] if has_table(path) else []
    a = AuditRules(rs, path)
    # an active rule expiring is a change even though navi.db isn't: recompile then (build 546)
    nxt = [parse_time(r.get("expires_at")) for r in rs if r.get("status") == "active"]
    a.expires_next = min([t for t in nxt if t], default=None)
    if sig and not a.partial:
        with _ALOCK:
            _ACACHE.clear()
            _ACACHE[sig] = a
    return a


def audit_epoch(path=None) -> str:
    """A cache-key part for anything built on the compliance rules: changes when navi.db changes
    AND when an active compliance rule expires (snapshots keyed by navi.db alone would keep
    applying it). '' when there are no compliance rules."""
    try:
        a = audit_rules(path)
    except Exception as _e:
        _swallowed(_e)
        return ""
    if not a.items:
        return ""
    return ",".join(sorted(it["rule_id"] for it in a.items))[:2000]


def audit_impact(rule_or_filter, path=None, action=None, budget="job") -> dict:
    """Compliance results and assets a HOST_AUDIT rule (or a draft filter) covers in navi.db:
    {ok, findings (results), assets, controls, failed} — or {ok:False, reason}. An Accept result
    rule counts only failed / warning results (accepting a pass changes nothing)."""
    if isinstance(rule_or_filter, dict) and "filter" in rule_or_filter:
        flt, action = rule_or_filter.get("filter"), (action or rule_or_filter.get("action"))
    else:
        flt = rule_or_filter
    try:
        has = bool(db.query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='compliance'", path=path))
    except Exception:
        has = False
    if not has:
        return {"ok": False, "reason": "navi.db has no compliance table — navi config update compliance"}
    try:
        pred = audit_filter_sql(flt or {}, _Resolver(path), _AuditKeys(path)).replace(_A, "")
    except NotEvaluable as e:
        return {"ok": False, "reason": str(e)}
    if (action or "").upper() == "ACCEPT_RESULT":
        pred = f"({pred} AND (upper(status) LIKE 'FAIL%' OR upper(status) LIKE 'WARN%'))"
    try:
        try:                                  # "failing today" = after the active rules, like the pages (546)
            from core import compliance as _comp
            fexpr = _comp.status_expr(path)
        except Exception as _e:
            _swallowed(_e)
            fexpr = "upper(status)"
        r = (db.query("SELECT COUNT(*) n, COUNT(DISTINCT asset_uuid) a, COUNT(DISTINCT check_id) c, "
                      f"SUM(CASE WHEN {fexpr} LIKE 'FAIL%' THEN 1 ELSE 0 END) f FROM compliance WHERE " + pred,
                      path=path, budget=budget) or [{}])[0]
    except db.QueryTimeout:
        return {"ok": False, "reason": "timed out counting results — run ⚡ Optimize, then try again"}
    return {"ok": True, "findings": int(r.get("n") or 0), "assets": int(r.get("a") or 0),
            "controls": int(r.get("c") or 0), "failed": int(r.get("f") or 0), "unit": "results"}
