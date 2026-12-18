"""Compliance engine — the shared brain behind Minos (the Compliance Overview) and
Tiresias (the Compliance Asset deep-dive).

Read-only over navi.db (core.db). Works the `compliance` table (one row per audit
check result per asset) and joins to `vulns` for the audit↔vuln correlation.

navi schema quirks this module hides from the pages:
  • compliance.reference is a STRINGIFIED PYTHON LIST of {framework,control} dicts —
    "[{'framework':'800-53','control':'CM-7'}, …]" — parsed here with ast.literal_eval.
  • the audit CHECK identity is (check_id, check_name), NOT plugin_id (every compliance
    row shares one plugin_id). check_name starts with its control number ("2.6 …").
  • status ∈ {PASSED, FAILED, WARNING, UNKNOWN}. Compliance carries NO CVEs, so the
    audit↔vuln link is INFERRED by topic (keyword) overlap on the same asset.
"""
from core.errors import swallowed as _swallowed  # no silent excepts
import ast
import heapq
import re
import threading

from core import db as _rawdb


# --------------------------------------------------------------------------- #
#  Effective results (build 543). Tenable's Accept result / Change result rules (Recast &
#  Accept, HOST_AUDIT) decide host-audit results; core.recast.audit_rules() compiles the active
#  ones into one SQL expression for a row's EFFECTIVE result. Every query in this module classifies
#  results with upper(status), so the module's `db` below rewrites upper(status) / upper(x.status)
#  into that expression on the way to SQLite: an accepted failure reads 'ACCEPTED' (out of every
#  pass / fail / warning count, counted on its own), a changed result reads its new value. With no
#  active compliance rules the SQL is untouched. Other modules call effective(sql) on their own SQL.
#  Never put status_expr() into SQL that goes through `db` here (it would be rewritten twice).
# --------------------------------------------------------------------------- #
_UP_STATUS = re.compile(r"upper\(\s*(?:(\w+)\.)?status\s*\)", re.I)


def _audit_rules(path=None):
    try:
        from core import recast
        return recast.audit_rules(path)
    except Exception as _e:
        _swallowed(_e)
        return None


def effective(sql, path=None, aliases=None):
    """`sql` with every upper(status) / upper(alias.status) replaced by the row's effective result
    under the active compliance rules; unchanged when there are none. `aliases` (a set of lower-case
    names): only rewrite upper(alias.status) for those aliases — SQL that joins another table with
    a status column (dashboard widgets) passes the aliases bound to compliance (build 546)."""
    if not sql or "status" not in sql:
        return sql
    ar = _audit_rules(path)
    if not ar:
        return sql

    def rep(m):
        a = m.group(1) or ""
        if aliases is not None and a and a.lower() not in aliases:
            return m.group(0)
        return ar.status_sql(a)
    return _UP_STATUS.sub(rep, sql)


_SQL_KW = {"where", "join", "left", "right", "inner", "outer", "cross", "on", "group", "order", "limit",
           "union", "using", "natural", "having", "window", "as", "set", "full"}


def compliance_aliases(sql):
    """The names SQL refers to the compliance table by: 'compliance' itself plus every alias
    (`compliance c`, `compliance AS c`, `FROM compliance, …`)."""
    out = {"compliance"}
    for m in re.finditer(r"\bcompliance\b(?:\s+(?:as\s+)?([A-Za-z_]\w*))?", sql or "", re.I):
        if m.group(1) and m.group(1).lower() not in _SQL_KW:
            out.add(m.group(1).lower())
    return out


def status_expr(path=None, alias=""):
    """The effective-result SQL expression itself (for SQL that is NOT run through effective())."""
    ar = _audit_rules(path)
    a = (alias + ".") if alias else ""
    return ar.status_sql(alias) if ar else f"upper({a}status)"


def decided_by_expr(path=None, alias=""):
    """SQL for the rule_id that decided a row (NULL when none)."""
    ar = _audit_rules(path)
    return ar.rule_sql(alias) if ar else "NULL"


class _EffectiveDB:
    """core.db, with effective() applied to the SQL of query / iter / iter_chunks / scalar."""

    def __getattr__(self, name):
        return getattr(_rawdb, name)

    @staticmethod
    def _path(args, kw):
        return kw.get("path") if "path" in kw else (args[0] if args else None)

    def query(self, sql, *args, **kw):
        return _rawdb.query(effective(sql, self._path(args[1:], kw)), *args, **kw)

    def iter(self, sql, *args, **kw):
        return _rawdb.iter(effective(sql, self._path(args[1:], kw)), *args, **kw)

    def iter_chunks(self, sql, *args, **kw):
        return _rawdb.iter_chunks(effective(sql, self._path(args[1:], kw)), *args, **kw)

    def scalar(self, sql, *args, **kw):
        return _rawdb.scalar(effective(sql, self._path(args[1:], kw)), *args, **kw)


db = _EffectiveDB()

STATUSES = ("passed", "failed", "warning", "accepted", "unknown")
TAG_OWNER_CATEGORY = "Audit Owner"
TAG_LINK_CATEGORY = "Audit-Vuln Link"

# tag every asset carrying an audit result on the compliance table's asset_uuid — the
# same Tenable asset id VM/WAS use.
_SEV_ORDER = ("critical", "high", "medium", "low", "info")
_SEV_NUM = {"4": "critical", "3": "high", "2": "medium", "1": "low", "0": "info"}


def _norm_status(s):
    s = (s or "").strip().lower()
    if s.startswith("pass"):
        return "passed"
    if s.startswith("fail"):
        return "failed"
    if s.startswith("warn"):
        return "warning"
    if s.startswith("accept"):
        return "accepted"
    return "unknown"


def _norm_sev(v):
    if v is None:
        return "info"
    s = str(v).strip().lower()
    if s in _SEV_ORDER:
        return s
    if s in _SEV_NUM:
        return _SEV_NUM[s]
    return {"informational": "info"}.get(s, "info")


def _sev_rank(v):
    n = _norm_sev(v)
    return _SEV_ORDER.index(n) if n in _SEV_ORDER else 9


def _table_exists(name, path=None):
    try:
        return bool(db.scalar("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                              (name,), path=path, budget=0))
    except Exception:
        return False


def _cols(table, path=None):
    try:
        return {r["name"] for r in db.query('PRAGMA table_info("%s");' % table, path=path)}
    except Exception:
        return set()


def parse_reference(s):
    """'[{'framework':'800-53','control':'CM-7'}, …]' -> [{framework,control}] (trimmed).
    navi stores leading spaces on some frameworks (' 800-53') — normalise them."""
    if not s or not str(s).strip() or len(str(s)) > 200_000:
        return []
    try:
        v = ast.literal_eval(str(s))
    except (ValueError, SyntaxError, TypeError, MemoryError, RecursionError):
        return []
    out = []
    if isinstance(v, (list, tuple)):
        for d in v:
            if isinstance(d, dict):
                fw = str(d.get("framework", "")).strip()
                ct = str(d.get("control", "")).strip()
                if fw:
                    out.append({"framework": fw, "control": ct})
    return out


def status(path=None):
    exists = _table_exists("compliance", path)
    rows = assets = checks = 0
    if exists:
        try:
            rows = int(db.scalar("SELECT count(*) FROM compliance", path=path, budget=0) or 0)
        except Exception:
            rows = 0
        try:
            assets = int(db.scalar("SELECT count(DISTINCT asset_uuid) FROM compliance",
                                   path=path, budget=0) or 0)
        except Exception:
            assets = 0
        try:
            checks = int(db.scalar("SELECT count(DISTINCT check_id) FROM compliance",
                                   path=path, budget=0) or 0)
        except Exception:
            checks = 0
    return {"exists": exists, "rows": rows, "assets": assets, "checks": checks,
            "ready": bool(exists and rows > 0)}


def _identities(path=None, uuids=None):
    """asset_uuid -> {hostname, ip} for the given uuids, from `assets` then `vulns`."""
    us = [u for u in (uuids or []) if u]
    if not us:
        return {}
    ph = ",".join("?" * len(us))
    ids = {}
    if _table_exists("assets", path):
        ac = _cols("assets", path)
        if "uuid" in ac:
            sel = ["uuid"] + [c for c in ("hostname", "ip_address") if c in ac]
            try:
                for r in db.query("SELECT %s FROM assets WHERE uuid IN (%s)" % (",".join(sel), ph),
                                  tuple(us), path=path):
                    ids[r["uuid"]] = {"hostname": r.get("hostname") or "", "ip": r.get("ip_address") or ""}
            except Exception as _e:
                _swallowed(_e)
    miss = [u for u in us if u not in ids or not ids[u].get("hostname")]
    if miss and _table_exists("vulns", path):
        vc = _cols("vulns", path)
        if "asset_uuid" in vc:
            hv = "asset_hostname" if "asset_hostname" in vc else None
            iv = "asset_ip" if "asset_ip" in vc else None
            sel = ["asset_uuid"] + [c for c in (hv, iv) if c]
            mph = ",".join("?" * len(miss))
            try:
                for r in db.query("SELECT DISTINCT %s FROM vulns WHERE asset_uuid IN (%s)"
                                  % (",".join(sel), mph), tuple(miss), path=path):
                    u = r["asset_uuid"]
                    cur = ids.get(u, {"hostname": "", "ip": ""})
                    if not cur.get("hostname") and hv:
                        cur["hostname"] = r.get(hv) or ""
                    if not cur.get("ip") and iv:
                        cur["ip"] = r.get(iv) or ""
                    ids[u] = cur
            except Exception as _e:
                _swallowed(_e)
    return ids


# --------------------------------------------------------------------------- #
#  Dashboard 1 — Minos: consolidated compliance overview
# --------------------------------------------------------------------------- #
_CTRL_AGG = (
    "SELECT check_id, MAX(check_name) AS check_name, MAX(audit_file) AS audit_file, "
    " MIN(audit_file) AS audit_file_min, MIN(check_name) AS check_name_min, "   # ⚖ link: one control? (546)
    " COUNT(*) AS total, "
    " SUM(CASE WHEN upper(status) LIKE 'FAIL%' THEN 1 ELSE 0 END) AS failed, "
    " SUM(CASE WHEN upper(status) LIKE 'PASS%' THEN 1 ELSE 0 END) AS passed, "
    " SUM(CASE WHEN upper(status) LIKE 'WARN%' THEN 1 ELSE 0 END) AS warning, "
    " COUNT(DISTINCT asset_uuid) AS assets, "
    " COUNT(DISTINCT CASE WHEN upper(status) LIKE 'FAIL%' THEN asset_uuid END) AS failed_assets "
    "FROM compliance GROUP BY check_id")


def _scope_sql(scope):
    """(fragment, params) narrowing compliance.asset_uuid to one tag's assets (build 489).
    scope = (tag_key, tag_value) or None; ('', ()) for the whole estate."""
    from core import tagscope
    k, v = scope if (isinstance(scope, (tuple, list)) and len(scope) == 2) else (None, None)
    return tagscope.sql(k, v, "asset_uuid")


def overview(path=None, scope=None):
    """The Minos dashboard. scope=(tag_key, tag_value) (build 489) rebuilds every number over
    the compliance rows of that tag's assets only — per-asset rows are unchanged, the
    population shrinks. scope=None runs exactly the whole-estate SQL it always did."""
    st = status(path)
    if not st["ready"]:
        return {"available": False,
                "reason": "no compliance data in navi.db — run navi config update compliance"}
    frag, sargs = _scope_sql(scope)
    if frag:
        return _overview_scoped(path, frag, sargs)
    srows = db.query("SELECT upper(status) AS status, COUNT(*) AS n FROM compliance GROUP BY 1", path=path)
    by_status = {s: 0 for s in STATUSES}
    for r in srows:
        by_status[_norm_status(r["status"])] += int(r["n"] or 0)
    total = sum(by_status.values())
    passed, failed, warning = by_status["passed"], by_status["failed"], by_status["warning"]

    controls = [dict(c) for c in db.query(_CTRL_AGG + " ORDER BY failed DESC, warning DESC, passed DESC",
                                          path=path)]
    top_failing = [c for c in controls if int(c["failed"] or 0) > 0][:30]
    failed_controls = sum(1 for c in controls if int(c["failed"] or 0) > 0)

    # framework rollup — failed control-instances per framework, from the per-control map
    frameworks = _fw_failed(path)

    audit_files = [dict(r) for r in db.query(
        "SELECT audit_file, COUNT(DISTINCT check_id) AS checks, COUNT(DISTINCT asset_uuid) AS assets, "
        " SUM(CASE WHEN upper(status) LIKE 'FAIL%' THEN 1 ELSE 0 END) AS failed, "
        " SUM(CASE WHEN upper(status) LIKE 'PASS%' THEN 1 ELSE 0 END) AS passed "
        "FROM compliance GROUP BY audit_file ORDER BY failed DESC", path=path)]

    arows = [dict(r) for r in db.query(
        "SELECT asset_uuid, COUNT(*) AS total, "
        " SUM(CASE WHEN upper(status) LIKE 'FAIL%' THEN 1 ELSE 0 END) AS failed, "
        " SUM(CASE WHEN upper(status) LIKE 'PASS%' THEN 1 ELSE 0 END) AS passed, "
        " SUM(CASE WHEN upper(status) LIKE 'WARN%' THEN 1 ELSE 0 END) AS warning "
        "FROM compliance WHERE asset_uuid IS NOT NULL AND asset_uuid<>'' "
        "GROUP BY asset_uuid ORDER BY failed DESC, warning DESC", path=path)]
    counts, arows_total, arows = _asset_rollup(arows, path)

    return {"available": True, "assets": st["assets"], "checks": st["checks"], "results": total,
            "by_status": by_status, "passed": passed, "failed": failed, "warning": warning,
            "pass_pct": round(100.0 * passed / (passed + failed), 1) if (passed + failed) else None,
            "failed_controls": failed_controls, "top_failing": top_failing,
            "frameworks": frameworks, "audit_files": audit_files, "assets_rows": arows,
            "asset_counts": counts, "assets_rows_total": arows_total}


OVERVIEW_ROWS = 500       # the overview's asset table shows the worst 500; the Drill-down pages the rest


def _asset_rollup(arows, path=None):
    """(counts over EVERY asset, how many there are, the worst OVERVIEW_ROWS of them with names).
    The glance numbers come from `counts`, so trimming the table never changes a number; names are
    looked up for the rows shown only (no IN over every uuid)."""
    c = {"failed": 0, "warning": 0, "clean": 0, "lt50": 0}
    for a in arows:
        p, f, w = int(a.get("passed") or 0), int(a.get("failed") or 0), int(a.get("warning") or 0)
        c["failed"] += 1 if f > 0 else 0
        c["warning"] += 1 if w > 0 else 0
        c["clean"] += 1 if (f == 0 and w == 0) else 0
        c["lt50"] += 1 if (p + f > 0 and p / (p + f) < 0.5) else 0
    n = len(arows)
    shown = arows[:OVERVIEW_ROWS]
    idents = _identities(path, [a["asset_uuid"] for a in shown])
    for a in shown:
        idn = idents.get(a["asset_uuid"], {})
        a["hostname"], a["ip"] = idn.get("hostname") or "", idn.get("ip") or ""
        p, f = int(a["passed"] or 0), int(a["failed"] or 0)
        a["pass_pct"] = round(100.0 * p / (p + f), 1) if (p + f) else None
    return c, n, shown


def _overview_scoped(path, frag, sargs):
    """overview() over one tag's assets: the same queries, each with the tag fragment."""
    w = " WHERE 1=1" + frag                       # for queries that had no WHERE
    assets = int(db.scalar("SELECT count(DISTINCT asset_uuid) FROM compliance" + w, sargs, path=path) or 0)
    if not assets:
        return {"available": False, "scoped_empty": True,
                "reason": "none of the assets carrying this tag have compliance results in navi.db"}
    checks = int(db.scalar("SELECT count(DISTINCT check_id) FROM compliance" + w, sargs, path=path) or 0)
    srows = db.query("SELECT upper(status) AS status, COUNT(*) AS n FROM compliance" + w + " GROUP BY 1", sargs, path=path)
    by_status = {s: 0 for s in STATUSES}
    for r in srows:
        by_status[_norm_status(r["status"])] += int(r["n"] or 0)
    total = sum(by_status.values())
    passed, failed, warning = by_status["passed"], by_status["failed"], by_status["warning"]

    ctrl = _CTRL_AGG.replace("FROM compliance GROUP BY check_id", "FROM compliance" + w + " GROUP BY check_id")
    controls = [dict(c) for c in db.query(ctrl + " ORDER BY failed DESC, warning DESC, passed DESC",
                                          sargs, path=path)]
    top_failing = [c for c in controls if int(c["failed"] or 0) > 0][:30]
    failed_controls = sum(1 for c in controls if int(c["failed"] or 0) > 0)

    frameworks = _fw_failed(path, frag, sargs)

    audit_files = [dict(r) for r in db.query(
        "SELECT audit_file, COUNT(DISTINCT check_id) AS checks, COUNT(DISTINCT asset_uuid) AS assets, "
        " SUM(CASE WHEN upper(status) LIKE 'FAIL%' THEN 1 ELSE 0 END) AS failed, "
        " SUM(CASE WHEN upper(status) LIKE 'PASS%' THEN 1 ELSE 0 END) AS passed "
        "FROM compliance" + w + " GROUP BY audit_file ORDER BY failed DESC", sargs, path=path)]

    arows = [dict(r) for r in db.query(
        "SELECT asset_uuid, COUNT(*) AS total, "
        " SUM(CASE WHEN upper(status) LIKE 'FAIL%' THEN 1 ELSE 0 END) AS failed, "
        " SUM(CASE WHEN upper(status) LIKE 'PASS%' THEN 1 ELSE 0 END) AS passed, "
        " SUM(CASE WHEN upper(status) LIKE 'WARN%' THEN 1 ELSE 0 END) AS warning "
        "FROM compliance WHERE asset_uuid IS NOT NULL AND asset_uuid<>''" + frag
        + " GROUP BY asset_uuid ORDER BY failed DESC, warning DESC", sargs, path=path)]
    counts, arows_total, arows = _asset_rollup(arows, path)

    return {"available": True, "assets": assets, "checks": checks, "results": total,
            "by_status": by_status, "passed": passed, "failed": failed, "warning": warning,
            "pass_pct": round(100.0 * passed / (passed + failed), 1) if (passed + failed) else None,
            "failed_controls": failed_controls, "top_failing": top_failing,
            "frameworks": frameworks, "audit_files": audit_files, "assets_rows": arows,
            "asset_counts": counts, "assets_rows_total": arows_total}


def assets_list(path=None, only=None):
    """Compliance assets, worst-first, for the deep-dive selector. `only` = a set of
    asset_uuids (a cohort) to keep."""
    st = status(path)
    if not st["ready"]:
        return []
    rows = db.query(
        "SELECT asset_uuid, COUNT(*) AS total, "
        " SUM(CASE WHEN upper(status) LIKE 'FAIL%' THEN 1 ELSE 0 END) AS failed, "
        " SUM(CASE WHEN upper(status) LIKE 'WARN%' THEN 1 ELSE 0 END) AS warning "
        "FROM compliance WHERE asset_uuid IS NOT NULL AND asset_uuid<>'' "
        "GROUP BY asset_uuid ORDER BY failed DESC, warning DESC", path=path)
    if only is not None:
        rows = [r for r in rows if r["asset_uuid"] in only]
    idents = _identities(path, [r["asset_uuid"] for r in rows])
    out = []
    for r in rows:
        idn = idents.get(r["asset_uuid"], {})
        out.append({"asset_uuid": r["asset_uuid"], "hostname": idn.get("hostname") or "",
                    "ip": idn.get("ip") or "", "failed": int(r["failed"] or 0),
                    "warning": int(r["warning"] or 0), "total": int(r["total"] or 0)})
    return out


# --------------------------------------------------------------------------- #
#  Cohorts — Minos links each widget to Tiresias with ?f=<cohort>; Tiresias narrows
#  its asset list to it. "kind:key":
#    st:failed | st:warning | st:clean   assets with ≥1 failed / warning check; or neither
#    pct:lt50                            assets passing under half their checks
#    check:<check_id>                    assets FAILING that control
#    fw:<framework>                      assets failing a control mapped to that framework
#    audit:<audit_file>                  assets failing a check in that audit file
# --------------------------------------------------------------------------- #
_FAILED = "upper(status) LIKE 'FAIL%'"


def cohort(f, path=None):
    """Resolve a cohort string → {f, kind, key, label, uuids:set} (None if unknown/empty)."""
    f = str(f or "")
    kind, _, key = f.partition(":")
    kind = kind.strip()                       # the key is kept verbatim: navi ids/files may carry spaces
    if not _table_exists("compliance", path):
        return None

    def _set(sql, args=()):
        try:
            return {r["asset_uuid"] for r in db.query(sql, args, path=path) if r.get("asset_uuid")}
        except Exception:
            return set()
    per = ("SELECT asset_uuid, SUM(CASE WHEN upper(status) LIKE 'FAIL%' THEN 1 ELSE 0 END) f, "
           "SUM(CASE WHEN upper(status) LIKE 'WARN%' THEN 1 ELSE 0 END) w, "
           "SUM(CASE WHEN upper(status) LIKE 'PASS%' THEN 1 ELSE 0 END) p FROM compliance GROUP BY asset_uuid")
    if kind == "st" and key in ("failed", "warning", "clean"):
        cond = {"failed": "f > 0", "warning": "w > 0", "clean": "f = 0 AND w = 0"}[key]
        label = {"failed": "Assets failing a check", "warning": "Assets with warnings",
                 "clean": "Assets with no failures or warnings"}[key]
        uu = _set("SELECT asset_uuid FROM (" + per + ") WHERE " + cond)
    elif kind == "pct" and key == "lt50":
        label = "Assets passing under 50% of their checks"
        uu = _set("SELECT asset_uuid FROM (" + per + ") WHERE p + f > 0 AND 100.0 * p / (p + f) < 50")
    elif kind == "check" and key:
        name = db.scalar("SELECT check_name FROM compliance WHERE check_id=? LIMIT 1", (key,), path=path) or key
        label = "Failing: " + re.sub(r"\s+", " ", str(name)).strip()
        uu = _set("SELECT DISTINCT asset_uuid FROM compliance WHERE check_id=? AND " + _FAILED, (key,))
    elif kind == "fw" and key:
        label = "Framework · " + key
        uu = set()
        try:
            for r in db.query("SELECT asset_uuid, reference FROM compliance WHERE " + _FAILED +
                              " AND reference LIKE ?", ("%" + key + "%",), path=path):
                if r.get("asset_uuid") and any(x["framework"] == key for x in parse_reference(r.get("reference"))):
                    uu.add(r["asset_uuid"])
        except Exception as _e:
            _swallowed(_e)
    elif kind == "audit":
        label = "Failing in " + (key or "(no audit file)")
        uu = _set("SELECT DISTINCT asset_uuid FROM compliance WHERE COALESCE(audit_file,'')=? AND " + _FAILED, (key,))
    else:
        return None
    return {"f": f, "kind": kind, "key": key, "label": label, "uuids": uu}


# --------------------------------------------------------------------------- #
#  the cohort as ONE streamed query (the drill-down's paged asset list + its CSV)
#  The old path built the cohort's uuid set, aggregated EVERY asset, then looked their names up
#  with an IN (…) of every uuid and shipped the whole list to the page (44,000+ rows → the page
#  never finished). Now one SELECT aggregates per asset, joins the asset's name, filters to the
#  cohort and sorts worst-first; it streams into the result store (≤ 500 rows a page call) and the
#  same SQL is what `navi export query` runs for the full CSV.
# --------------------------------------------------------------------------- #
_FAIL_CASE = "SUM(CASE WHEN upper(status) LIKE 'FAIL%' THEN 1 ELSE 0 END)"
_WARN_CASE = "SUM(CASE WHEN upper(status) LIKE 'WARN%' THEN 1 ELSE 0 END)"
_PASS_CASE = "SUM(CASE WHEN upper(status) LIKE 'PASS%' THEN 1 ELSE 0 END)"


def ready(path=None):
    """compliance has rows — one LIMIT 1 probe (status() counts the whole table three times)."""
    if not _table_exists("compliance", path):
        return False
    try:
        return bool(db.scalar("SELECT 1 FROM compliance LIMIT 1", path=path, budget=0))
    except Exception:
        return False


def cohort_meta(f, path=None):
    """{f, kind, key, label} for a cohort string WITHOUT resolving its assets; None if unknown.
    f empty → every audited asset."""
    f = str(f or "")
    if not f:
        return {"f": "", "kind": "", "key": "", "label": "Every audited asset"}
    kind, _, key = f.partition(":")
    kind = kind.strip()
    if kind == "st" and key in ("failed", "warning", "clean"):
        label = {"failed": "Assets failing a check", "warning": "Assets with warnings",
                 "clean": "Assets with no failures or warnings"}[key]
    elif kind == "pct" and key == "lt50":
        label = "Assets passing under 50% of their checks"
    elif kind == "check" and key:
        try:
            name = db.scalar("SELECT check_name FROM compliance WHERE check_id=? LIMIT 1", (key,), path=path) or key
        except Exception:
            name = key
        label = "Failing: " + re.sub(r"\s+", " ", str(name)).strip()
    elif kind == "fw" and key:
        label = "Framework · " + key
    elif kind == "audit":
        label = "Failing in " + (key or "(no audit file)")
    else:
        return None
    return {"f": f, "kind": kind, "key": key, "label": label}


def cohort_sql(f, path=None, asset_uuid=None):
    """(sql, args) — one row per asset of the cohort: asset_uuid, hostname, ip, failed, warning,
    passed, total — worst first. For fw:<name> the SQL is a superset (failing rows whose reference
    mentions the name); cohort_rows() keeps exactly the assets with that framework.
    asset_uuid: only that asset (is it in the cohort?)."""
    m = cohort_meta(f, path)
    if m is None:
        return None, None
    kind, key = m["kind"], m["key"]
    where, args = ["asset_uuid IS NOT NULL", "asset_uuid<>''"], []
    if asset_uuid:
        where.append("asset_uuid=?")
        args.append(asset_uuid)
    one = " AND asset_uuid=?" if asset_uuid else ""      # one asset: the member probe uses hx_comp_asset too
    if kind == "check":
        where.append("asset_uuid IN (SELECT asset_uuid FROM compliance WHERE check_id=? AND " + _FAILED + one + ")")
        args += [key] + ([asset_uuid] if one else [])
    elif kind == "audit":
        where.append("asset_uuid IN (SELECT asset_uuid FROM compliance WHERE COALESCE(audit_file,'')=? AND "
                     + _FAILED + one + ")")
        args += [key] + ([asset_uuid] if one else [])
    elif kind == "fw":
        where.append("asset_uuid IN (SELECT asset_uuid FROM compliance WHERE " + _FAILED + " AND reference LIKE ?" + one + ")")
        args += ["%" + key + "%"] + ([asset_uuid] if one else [])
    having = {"st": {"failed": "failed > 0", "warning": "warning > 0", "clean": "failed = 0 AND warning = 0"}.get(key),
              "pct": "passed + failed > 0 AND 100.0 * passed / (passed + failed) < 50"}.get(kind)
    ac = _cols("assets", path) if _table_exists("assets", path) else set()
    if "uuid" in ac:
        hn = "MAX(hostname)" if "hostname" in ac else "''"
        ip = "MAX(ip_address)" if "ip_address" in ac else "''"
        join = (" LEFT JOIN (SELECT uuid, %s AS hostname, %s AS ip FROM assets GROUP BY uuid) a ON a.uuid = c.asset_uuid"
                % (hn, ip))
        names = "COALESCE(a.hostname,'') AS hostname, COALESCE(a.ip,'') AS ip"
    else:
        join, names = "", "'' AS hostname, '' AS ip"
    sql = ("SELECT c.asset_uuid AS asset_uuid, " + names + ", c.failed AS failed, c.warning AS warning, "
           "c.passed AS passed, c.total AS total, CASE WHEN c.passed + c.failed > 0 THEN "
           "ROUND(100.0 * c.passed / (c.passed + c.failed), 1) END AS pass_pct FROM (SELECT asset_uuid, COUNT(*) AS total, "
           + _FAIL_CASE + " AS failed, " + _WARN_CASE + " AS warning, " + _PASS_CASE + " AS passed "
           "FROM compliance WHERE " + " AND ".join(where) + " GROUP BY asset_uuid"
           + (" HAVING " + having if having else "") + ") c" + join
           + " ORDER BY c.failed DESC, c.warning DESC, c.asset_uuid")
    return sql, tuple(args)


def _fw_uuids(key, path=None):
    out = set()
    try:
        for r in db.iter("SELECT asset_uuid, reference FROM compliance WHERE " + _FAILED + " AND reference LIKE ?",
                         ("%" + key + "%",), path=path):
            if r.get("asset_uuid") and any(x["framework"] == key for x in parse_reference(r.get("reference"))):
                out.add(r["asset_uuid"])
    except Exception as _e:
        _swallowed(_e)
    return out


def cohort_rows(f, path=None):
    """Stream the cohort's per-asset rows (dicts, worst first) — the drill-down list and its CSV.
    Hostnames missing from `assets` are filled from vulns in batches of 500 (never one giant IN)."""
    sql, args = cohort_sql(f, path)
    if sql is None:
        return
    m = cohort_meta(f, path)
    keep = _fw_uuids(m["key"], path) if m["kind"] == "fw" else None
    batch = []

    def flush(b):
        miss = [r["asset_uuid"] for r in b if not r["hostname"]]
        if miss:
            ids = _identities(path, miss)
            for r in b:
                if not r["hostname"]:
                    idn = ids.get(r["asset_uuid"]) or {}
                    r["hostname"] = idn.get("hostname") or ""
                    r["ip"] = r["ip"] or idn.get("ip") or ""
        return b
    for r in db.iter(sql, args, path=path):
        if keep is not None and r["asset_uuid"] not in keep:
            continue
        p, fl = int(r.get("passed") or 0), int(r.get("failed") or 0)
        batch.append({"asset_uuid": r["asset_uuid"], "hostname": r.get("hostname") or "", "ip": r.get("ip") or "",
                      "failed": fl, "warning": int(r.get("warning") or 0), "passed": p,
                      "total": int(r.get("total") or 0),
                      "pass_pct": round(100.0 * p / (p + fl), 1) if (p + fl) else None})
        if len(batch) >= 500:
            yield from flush(batch)
            batch = []
    if batch:
        yield from flush(batch)


def in_cohort(f, asset_uuid, path=None):
    """Is this one asset in the cohort? (one asset's aggregate — never the whole table)."""
    if not f or not asset_uuid:
        return bool(asset_uuid)
    m = cohort_meta(f, path)
    if m is None:
        return False
    sql, args = cohort_sql(f, path, asset_uuid=asset_uuid)
    try:
        rows = db.query(sql, args, path=path)
    except Exception:
        return False
    if not rows:
        return False
    if m["kind"] == "fw":
        try:
            for r in db.query("SELECT reference FROM compliance WHERE asset_uuid=? AND " + _FAILED, (asset_uuid,), path=path):
                if any(x["framework"] == m["key"] for x in parse_reference(r.get("reference"))):
                    return True
        except Exception as _e:
            _swallowed(_e)
        return False
    return True


# --------------------------------------------------------------------------- #
#  Dashboard 2 — Tiresias: per-asset deep-dive + audit↔vuln correlation
# --------------------------------------------------------------------------- #
# Topic map for the inference: (label, icon, check-side keywords, vuln-side keywords).
# A failed/warning check and a vuln on the SAME asset that both hit a topic are linked.
_TOPICS = [
    ("TLS / SSL", "🔐", ["tls", "ssl", "cipher", "https"], ["ssl", "tls", "cipher"]),
    ("Certificates", "📜", ["certificate", "tlscacert", "tlscert", "tlskey", "ca cert", "x509", "x.509"],
     ["certificate", "ssl cert", "x.509", "x509"]),
    ("Docker / Containers", "🐳", ["docker", "container", "registry", "daemon", "containerd"],
     ["docker", "container"]),
    ("SSH", "🔑", ["ssh"], ["ssh", "openssh"]),
    ("Authentication / Passwords", "👤",
     ["password", "pam", "login", "credential", " auth "],
     ["password", "default account", "default credential", "credential", "authentication bypass"]),
    ("Firewall / Network", "🧱", ["firewall", "iptables", "netfilter", "ufw", "port"], ["firewall"]),
    ("Logging / Audit", "📝", ["audit", "logging", "syslog", "rsyslog", "auditd"], ["logging", "syslog"]),
    ("Filesystem / Permissions", "📁",
     ["permission", "ownership", "read only", "read-only", "mount", "world-writable", "umask", "sticky"],
     ["permission", "world-writable", "writable"]),
    ("Kernel / Sysctl", "⚙️", ["kernel", "sysctl", "aslr", "randomize"], ["kernel"]),
    ("Time / NTP", "⏱️", ["ntp", "chrony", "time synchron"], ["ntp", "time"]),
]


def _hit(text, kws):
    t = (text or "").lower()
    return any(k in t for k in kws)


def _asset_vulns(path, asset_uuid, cap=2000):
    if not _table_exists("vulns", path):
        return []
    vc = _cols("vulns", path)
    if "asset_uuid" not in vc or "plugin_name" not in vc:
        return []
    want = [c for c in ("plugin_id", "plugin_name", "plugin_family", "severity", "cves",
                        "synopsis", "state", "score") if c in vc]
    try:
        rows = db.query("SELECT %s FROM vulns WHERE asset_uuid=? LIMIT %d" % (",".join(want), cap),
                        (asset_uuid,), path=path)
    except Exception:
        return []
    return [dict(r) for r in rows]


def _correlate(checks, vulns):
    """Infer audit↔vuln links on one asset by topic overlap. A topic surfaces only when
    BOTH a failed/warning check AND a vuln on the asset match it — that's the connection."""
    out = []
    open_checks = [c for c in checks if c["status"] in ("failed", "warning")]
    for label, icon, ckw, vkw in _TOPICS:
        tchecks = [c for c in open_checks
                   if _hit(c["check_name"], ckw) or _hit(c.get("solution"), ckw)]
        if not tchecks:
            continue
        seen, tvulns = set(), []
        for v in vulns:
            if _hit(v.get("plugin_name"), vkw) or _hit(v.get("plugin_family"), vkw) or _hit(v.get("synopsis"), vkw):
                pid = str(v.get("plugin_id") or v.get("plugin_name") or "")
                if pid not in seen:
                    seen.add(pid)
                    tvulns.append(v)
        if not tvulns:
            continue
        tvulns.sort(key=lambda v: _sev_rank(v.get("severity")))
        out.append({
            "topic": label, "icon": icon,
            "key": label.lower().replace(" / ", "-").replace(" ", "-").replace("/", ""),
            "check_count": len(tchecks), "vuln_count": len(tvulns),
            "checks": [{"check_name": c["check_name"], "status": c["status"]} for c in tchecks[:12]],
            "vulns": [{"plugin_id": v.get("plugin_id"), "plugin_name": v.get("plugin_name"),
                       "severity": _norm_sev(v.get("severity")), "family": v.get("plugin_family")}
                      for v in tvulns[:15]],
        })
    out.sort(key=lambda x: (-x["vuln_count"], -x["check_count"]))
    return out


def asset_detail(path=None, asset_uuid=None, focus_check=None):
    if not ready(path):         # a LIMIT 1 probe — status() counted the whole table 3× per click
        return {"available": False, "reason": "no compliance data in navi.db"}
    asset_uuid = (asset_uuid or "").strip()
    if not asset_uuid:
        al = assets_list(path)
        if not al:
            return {"available": False, "reason": "no compliance assets"}
        asset_uuid = al[0]["asset_uuid"]
    idn = _identities(path, [asset_uuid]).get(asset_uuid, {})
    # Select only columns this compliance table actually has (schema varies by navi
    # version / export) so a missing see_also / actual_value never crashes the query.
    cc = _cols("compliance", path)

    def _pick(*names):
        for n in names:
            if n in cc:
                return n
        return None

    fmap = {"check_id": _pick("check_id"), "check_name": _pick("check_name"),
            "audit_file": _pick("audit_file"), "status": _pick("status"),
            "reference": _pick("reference"), "see_also": _pick("see_also"),
            "solution": _pick("solution"), "actual": _pick("actual_value", "actual"),
            "expected": _pick("expected_value", "expected"), "info": _pick("check_info", "info")}
    # the EFFECTIVE result (Accept result / Change result rules applied) + the scanned result + the
    # rule that decided it. Built explicitly and run on the raw db (no second rewrite).
    eff = status_expr(path) if fmap["status"] else "NULL"
    fmap["status"] = None
    sel = ", ".join(["%s AS %s" % (v, k) for k, v in fmap.items() if v] +
                    [eff + " AS status", ("upper(status)" if "status" in cc else "NULL") + " AS status_scanned",
                     decided_by_expr(path) + " AS decided_by"])
    order = (" ORDER BY CASE WHEN status LIKE 'FAIL%' THEN 0 WHEN status LIKE 'WARN%' THEN 1"
             " WHEN status LIKE 'ACCEPT%' THEN 2 WHEN status LIKE 'PASS%' THEN 3 ELSE 4 END")
    rows = _rawdb.query("SELECT * FROM (SELECT " + sel + " FROM compliance WHERE asset_uuid=?)" + order,
                        (asset_uuid,), path=path)
    names = (_audit_rules(path).names() if _audit_rules(path) else {})
    checks, by_status = [], {s: 0 for s in STATUSES}
    for r in rows:
        s = _norm_status(r.get("status"))
        by_status[s] = by_status.get(s, 0) + 1
        rid = r.get("decided_by")
        checks.append({"check_id": r.get("check_id"), "check_name": r.get("check_name") or "",
                       "audit_file": r.get("audit_file") or "", "status": s,
                       "scanned": _norm_status(r.get("status_scanned")),
                       "decided_by": ({"rule_id": rid, "rule_name": names.get(rid, rid)} if rid else None),
                       "frameworks": parse_reference(r.get("reference")),
                       "see_also": r.get("see_also") or "", "solution": (r.get("solution") or "").strip(),
                       "actual": (r.get("actual") or "").strip(),
                       "expected": (r.get("expected") or "").strip(),
                       "info": (r.get("info") or "").strip()})
    vulns = _asset_vulns(path, asset_uuid)
    sev = {s: 0 for s in _SEV_ORDER}
    for v in vulns:
        sev[_norm_sev(v.get("severity"))] += 1
    corr = _correlate(checks, vulns)
    p, f = by_status["passed"], by_status["failed"]
    return {"available": True,
            "asset": {"uuid": asset_uuid, "hostname": idn.get("hostname") or "", "ip": idn.get("ip") or ""},
            "by_status": by_status, "total": len(checks),
            "pass_pct": round(100.0 * p / (p + f), 1) if (p + f) else None,
            # the control a Minos link came from sorts first, so the 600-row cap never drops it
            "checks": (sorted(checks, key=lambda c: c["check_id"] != focus_check) if focus_check else checks)[:600],
            "checks_count": len(checks),
            "vulns_total": len(vulns), "vuln_severity": sev, "correlations": corr}


# --------------------------------------------------------------------------- #
#  Tagging support (cohorts only; the gated write is core.navi_cli from the api)
# --------------------------------------------------------------------------- #
def control_query(check_id, failed_only=True):
    """The navi --query that DEFINES a control's (failing) asset set — control_targets' own
    predicate, so navi re-evaluates it over every asset (constant size at any scale)."""
    cid = check_id or ""
    if not cid.strip():
        return ""
    q = "SELECT DISTINCT asset_uuid FROM compliance WHERE check_id='" + cid.replace("'", "''") + "'"
    return q + (" AND upper(status) LIKE 'FAIL%'" if failed_only else "")


def control_targets(path=None, check_id=None, failed_only=True, scope=None):
    """asset_uuids that FAIL (default) a given control — the assets an Audit Owner owns.
    scope=(tag_key, tag_value) (build 489): only those of that tag's assets, read from navi.db."""
    cid = check_id or ""                      # verbatim: a check_id may carry spaces
    if not cid.strip():
        return None
    cond = "check_id=?"
    if failed_only:
        cond += " AND upper(status) LIKE 'FAIL%'"
    frag, sargs = _scope_sql(scope)
    rows = db.query("SELECT DISTINCT asset_uuid FROM compliance WHERE " + cond + frag, (cid,) + tuple(sargs), path=path)
    uuids = [r["asset_uuid"] for r in rows if r.get("asset_uuid")]
    name = db.scalar("SELECT check_name FROM compliance WHERE check_id=? LIMIT 1", (cid,), path=path) or ""
    return {"check_id": cid, "check_name": name, "uuids": uuids,
            "query": "" if frag else control_query(cid, failed_only)}   # a scoped set has no estate-wide query


def correlation_targets(path=None, asset_uuid=None):
    """The single asset behind a deep-dive correlation tag (Audit-Vuln Link)."""
    au = (asset_uuid or "").strip()
    if not au:
        return None
    row = db.query("SELECT DISTINCT asset_uuid FROM compliance WHERE asset_uuid=?", (au,), path=path)
    return {"uuids": [r["asset_uuid"] for r in row if r.get("asset_uuid")]}


# --------------------------------------------------------------------------- #
#  Framework-scoped adherence — the Compliance Dashboard drives these         #
# --------------------------------------------------------------------------- #
# --------------------------------------------------------------------------- #
#  Per-CONTROL building blocks (build 542). `reference` (the framework mapping) belongs to the
#  control, not the asset: every asset that runs check 5.2.10 carries the same text. So the
#  "framework index" is a small control → [framework, control] map — a few hundred to a few
#  thousand entries — and every count is a SQL aggregate over the covering compliance indexes
#  (hx_comp_audit / hx_comp_check, ⚡ Optimize). The old path read EVERY row into Python and
#  parsed its reference (800k rows: 32 s / 776 MB for the dropdown; tens of millions: never).
# --------------------------------------------------------------------------- #
_CTL_MEMO = {}
_CTL_LOCK = threading.Lock()


def has_index(name, path=None):
    try:
        return bool(db.query("SELECT 1 FROM sqlite_master WHERE type='index' AND name=?", (name,), path=path))
    except Exception:
        return False


def _key_cols(path=None):
    cc = _cols("compliance", path)
    return ("audit_file" if "audit_file" in cc else "''", "check_id" if "check_id" in cc else "''", cc)


def control_profiles(path=None, extra=None, scope_sql="", scope_args=()):
    """[(audit_file, check_id, check_name, {alias: value})] — one entry per control.
    extra: {alias: SQL expression over one row} (e.g. {"ref": "reference"}), read from ONE row per
    control. With hx_comp_audit (⚡ Optimize): the distinct controls come from the covering index and
    each control's text is one indexed lookup. Without it: one grouped scan (never a per-control
    lookup — that would scan from the top of the table for every control)."""
    af, cid, cc = _key_cols(path)
    ex = {a: e for a, e in (extra or {}).items()}
    sel_x = "".join(f", {e} AS {a}" for a, e in ex.items())
    if has_index("hx_comp_audit", path) and af != "''" and cid != "''":
        keys = [(r[0], r[1], r[2]) for r in db.iter(
            f"SELECT {af}, {cid}, check_name FROM compliance WHERE 1=1{scope_sql} "
            f"GROUP BY {af}, {cid}, check_name", scope_args, path=path, tuples=True)]
        if not ex:
            return [(k[0], k[1], k[2], {}) for k in keys]
        one = (f"SELECT 1{sel_x} FROM compliance WHERE {af} IS ? AND {cid} IS ? AND check_name IS ? LIMIT 1")
        out = []
        for k in keys:
            rr = db.query(one, k, path=path)
            out.append((k[0], k[1], k[2], {a: (rr[0].get(a) if rr else None) for a in ex}))
        return out
    sel_m = "".join(f", MAX({e}) AS {a}" for a, e in ex.items())
    return [(r.get("af"), r.get("cid"), r.get("nm"), {a: r.get(a) for a in ex}) for r in db.iter(
        f"SELECT {af} af, {cid} cid, check_name nm{sel_m} FROM compliance WHERE 1=1{scope_sql} "
        f"GROUP BY {af}, {cid}, check_name", scope_args, path=path)]


def _ar_epoch(path=None):
    try:
        from core import recast
        return recast.audit_epoch(path)
    except Exception as _e:
        from core.errors import swallowed
        swallowed(_e)
        return ""


def _controls(path=None):
    """Every control with its counts and parsed framework refs, memoised per navi.db signature:
    {key: {audit_file, check_id, check_name, refs, passed, failed, warning, total, assets,
    failed_assets}}. One grouped pass over the covering index + one control-profile read."""
    from core import snapcache
    sig = (snapcache.db_file(path), snapcache.db_signature(path), _ar_epoch(path))   # + rule expiry (546)
    with _CTL_LOCK:
        hit = _CTL_MEMO.get(sig)
    if hit is not None:
        return hit
    af, cid, _cc = _key_cols(path)
    ctl = {}
    for r in db.iter(
            f"SELECT {af} af, {cid} cid, check_name nm, "
            f"SUM(CASE WHEN {_FAILED} THEN 1 ELSE 0 END) f, SUM(CASE WHEN upper(status) LIKE 'PASS%' THEN 1 ELSE 0 END) p, "
            f"SUM(CASE WHEN upper(status) LIKE 'WARN%' THEN 1 ELSE 0 END) w, COUNT(*) n, "
            f"SUM(CASE WHEN upper(status) LIKE 'ACCEPT%' THEN 1 ELSE 0 END) ac, "
            f"COUNT(DISTINCT asset_uuid) a, COUNT(DISTINCT CASE WHEN {_FAILED} THEN asset_uuid END) fa "
            f"FROM compliance GROUP BY {af}, {cid}, check_name", path=path):
        k = (r.get("af"), r.get("cid"), r.get("nm"))
        ctl[k] = {"audit_file": k[0] or "", "check_id": k[1], "check_name": k[2] or k[1], "refs": [],
                  "passed": int(r.get("p") or 0), "failed": int(r.get("f") or 0), "warning": int(r.get("w") or 0),
                  "accepted": int(r.get("ac") or 0),
                  "total": int(r.get("n") or 0), "assets": int(r.get("a") or 0), "failed_assets": int(r.get("fa") or 0)}
    if "reference" in _cc:
        for a, c, n, x in control_profiles(path, {"ref": "reference"}):
            e = ctl.get((a, c, n))
            if e is not None:
                e["refs"] = parse_reference(x.get("ref"))
    with _CTL_LOCK:
        _CTL_MEMO.clear()                      # one navi.db at a time is plenty
        _CTL_MEMO[sig] = ctl
    return ctl


def _fw_controls(ctl, framework):
    """{key: [control ids]} for the controls mapped to `framework` (case-insensitive)."""
    fwl = str(framework).strip().lower()
    out = {}
    for k, e in ctl.items():
        cs = [x.get("control") for x in e["refs"] if x.get("framework", "").strip().lower() == fwl]
        if cs:
            out[k] = [c for c in cs if c]
    return out


_KEY_CHUNK = 3000            # 3 parameters per control: stays under SQLite's 32,766 variable limit


def _key_in(path, keys):
    """[(SQL fragment, args)] matching exactly the rows of `keys` (audit_file, check_id, check_name),
    over the columns this navi.db has. Non-NULL parts are a row-value IN — `(audit_file, check_id,
    check_name) IN (VALUES …)`: one indexed SEARCH per control with hx_comp_audit, ONE sequential
    scan with a bloom filter without it (a JOIN on the key list scans once per control). IN compares
    with `=`, which never matches NULL, so keys are grouped by which parts are NULL and those parts
    become `col IS NULL` — still an index equality. Rows match exactly one key, so callers can add up
    the fragments' results."""
    af, cid, _cc = _key_cols(path)
    names = [c for c in (af, cid, "check_name")]
    groups = {}
    for k in keys:
        mask = tuple(i for i, c in enumerate(names) if c != "''" and k[i] is None)
        groups.setdefault(mask, []).append(k)
    out = []
    for mask, ks in groups.items():
        live = [i for i, c in enumerate(names) if c != "''" and i not in mask]
        conds = [f"{names[i]} IS NULL" for i in mask]
        args = ()
        if live:
            row = "(" + ",".join("?" * len(live)) + ")"
            cols = ", ".join(names[i] for i in live)
            conds.append(f"({cols}) IN (VALUES " + ",".join(row for _ in ks) + ")")
            args = tuple(k[i] for k in ks for i in live)
        out.append(("(" + " AND ".join(conds) + ")" if conds else "1=1", args))
    return out


def _assets_for(path, keys, per_asset=False):
    """Over the rows of `keys` (controls): {asset_uuid: [failed, warning, passed]} when per_asset,
    else the set of asset uuids. GROUP BY +asset_uuid on purpose: a plain GROUP BY lets SQLite walk
    hx_comp_asset in order with one random table read per row (the 'unordered' trap) when the
    covering indexes aren't built yet."""
    keys = list(keys)
    acc = {} if per_asset else set()
    parts = [fa for i in range(0, len(keys), _KEY_CHUNK) for fa in _key_in(path, keys[i:i + _KEY_CHUNK])]
    for frag, args in parts:
        if per_asset:
            for u, f, w, p in db.iter(
                    "SELECT asset_uuid, SUM(CASE WHEN upper(status) LIKE 'FAIL%' THEN 1 ELSE 0 END), "
                    "SUM(CASE WHEN upper(status) LIKE 'WARN%' THEN 1 ELSE 0 END), "
                    "SUM(CASE WHEN upper(status) LIKE 'PASS%' THEN 1 ELSE 0 END) "
                    "FROM compliance WHERE " + frag + " GROUP BY +asset_uuid", args, path=path, tuples=True):
                a = acc.get(u)
                if a is None:
                    acc[u] = [int(f or 0), int(w or 0), int(p or 0)]
                else:
                    a[0] += int(f or 0); a[1] += int(w or 0); a[2] += int(p or 0)
        else:
            for (u,) in db.iter("SELECT asset_uuid FROM compliance WHERE " + frag + " GROUP BY +asset_uuid",
                                args, path=path, tuples=True):
                acc.add(u)
    return acc


def _fw_failed(path=None, frag="", sargs=()):
    """Compliance Overview's framework rollup: failed control-instances per framework — each FAILED
    result counts once per reference it carries to that framework (build 546; same numbers as the
    old row-by-row parse). `reference` belongs to the control, so it's read once per control from the
    control map and multiplied by the control's failed count, instead of reading and parsing the
    reference text of every failed row (tens of millions on a large estate). frag / sargs: a tag view's
    ' AND asset_uuid IN (…)' — its failed counts come from one grouped query over that tag's rows."""
    ctl = _controls(path)
    if frag:
        af, cid, _cc = _key_cols(path)
        counts = {(r[0], r[1], r[2]): int(r[3] or 0) for r in db.iter(
            f"SELECT {af}, {cid}, check_name, COUNT(*) FROM compliance WHERE upper(status) LIKE 'FAIL%'{frag} "
            f"GROUP BY {af}, {cid}, check_name", sargs, path=path, tuples=True)}
    else:
        counts = {k: e["failed"] for k, e in ctl.items()}
    fw = {}
    for k, n in counts.items():
        if not n:
            continue
        for ref in (ctl.get(k) or {}).get("refs") or []:
            fw[ref["framework"]] = fw.get(ref["framework"], 0) + n
    return sorted(({"framework": k, "failed": v} for k, v in fw.items()),
                  key=lambda x: (-x["failed"], x["framework"]))[:20]


def frameworks_list(path=None):
    """Distinct frameworks across all findings (parsed from `reference`), each with
    pass/fail/warning + control/asset counts — populates the dashboard dropdown.
    Built from the per-control map: one grouped index pass + one asset count per framework."""
    if not _table_exists("compliance", path):
        return {"available": False, "reason": "no compliance data in navi.db — run navi config update compliance"}
    ctl = _controls(path)
    fw = {}
    for k, e in ctl.items():
        seen = set()
        for ref in e["refs"]:
            f = ref.get("framework", "").strip()
            if not f:
                continue
            x = fw.setdefault(f, {"framework": f, "results": 0, "passed": 0, "failed": 0, "warning": 0,
                                  "accepted": 0, "controls": set(), "keys": set()})
            if ref.get("control"):
                x["controls"].add(ref["control"])
            if f in seen:                       # a row counts once per framework, as before
                continue
            seen.add(f)
            x["keys"].add(k)
            x["results"] += e["total"]
            x["passed"] += e["passed"]
            x["failed"] += e["failed"]
            x["warning"] += e["warning"]
            x["accepted"] += e["accepted"]
    out = []
    for f, x in fw.items():
        pf = x["passed"] + x["failed"]
        out.append({"framework": f, "results": x["results"], "passed": x["passed"],
                    "failed": x["failed"], "warning": x["warning"], "accepted": x["accepted"], "controls": len(x["controls"]),
                    "assets": len(_assets_for(path, x["keys"])),
                    "pass_pct": round(100.0 * x["passed"] / pf, 1) if pf else None})
    out.sort(key=lambda x: (-x["failed"], -x["results"], x["framework"]))
    return {"available": True, "frameworks": out}


def framework_view(framework, path=None):
    """Adherence for ONE framework: control (check) pass/fail/warn, per-asset pass %,
    coverage and the top failing controls — using every finding whose `reference`
    maps to that framework. Per-control numbers come from the control map; per-asset numbers
    from one indexed aggregate over that framework's controls; only the 300 asset rows and 40
    controls the page shows are dressed (names, solutions)."""
    if not framework or not str(framework).strip():
        return {"available": False, "reason": "framework required"}
    if not _table_exists("compliance", path):
        return {"available": False, "reason": "no compliance data in navi.db"}
    ctl = _controls(path)
    mine = _fw_controls(ctl, framework)
    by_status = {"passed": 0, "failed": 0, "warning": 0, "accepted": 0}
    audit = {}
    clist = []
    for k, cs in mine.items():
        e = ctl[k]
        for s in by_status:
            by_status[s] += e[s]
        aa = audit.setdefault(e["audit_file"], {"audit_file": e["audit_file"], "passed": 0, "failed": 0, "warning": 0})
        for s in ("passed", "failed", "warning"):
            aa[s] += e[s]
        pf = e["passed"] + e["failed"]
        clist.append({"key": k, "check_id": e["check_id"], "check_name": e["check_name"], "controls": sorted(set(cs))[:8],
                      "passed": e["passed"], "failed": e["failed"], "warning": e["warning"], "accepted": e["accepted"],
                      "assets": e["assets"], "failed_assets": e["failed_assets"],
                      "audit_file": e["audit_file"], "solution": "",
                      "pass_pct": round(100.0 * e["passed"] / pf, 1) if pf else None})
    clist.sort(key=lambda c: (-(c["failed"]), -(c["warning"]), c["check_name"] or ""))
    top = clist[:40]
    if top and "solution" in _cols("compliance", path):    # one row per shown control, not per finding
        af, cid, _cc = _key_cols(path)
        one = f"SELECT solution FROM compliance WHERE {af} IS ? AND {cid} IS ? AND check_name IS ? LIMIT 1"
        if has_index("hx_comp_audit", path) and af != "''":
            for c in top:
                rr = db.query(one, c["key"], path=path)
                c["solution"] = (rr[0].get("solution") if rr else "") or ""
        else:                                   # no index: ONE scan for all 40, not one per control
            want = {c["key"]: c for c in top}
            for frag, args in _key_in(path, list(want)):
                for r in db.iter(f"SELECT {af} af, {cid} cid, check_name nm, MAX(solution) s FROM compliance "
                                 f"WHERE {frag} GROUP BY +{af}, +{cid}, +check_name", args, path=path):
                    c = want.get((r.get("af"), r.get("cid"), r.get("nm")))
                    if c:
                        c["solution"] = r.get("s") or ""
    for c in clist:
        c.pop("key", None)
    per_asset = _assets_for(path, mine.keys(), per_asset=True) if mine else {}
    worst = heapq.nsmallest(300, per_asset.items(), key=lambda kv: (-kv[1][0], -kv[1][1], kv[0] or ""))
    idents = _identities(path, [u for u, _ in worst])
    assets = []
    for u, (f, w, p) in worst:
        pf = p + f
        idn = idents.get(u, {})
        assets.append({"asset_uuid": u, "hostname": idn.get("hostname") or "", "ip": idn.get("ip") or "",
                       "passed": p, "failed": f, "warning": w,
                       "pass_pct": round(100.0 * p / pf, 1) if pf else None})
    total = sum(e["total"] for e in (ctl[k] for k in mine))
    pf = by_status["passed"] + by_status["failed"]
    return {"available": True, "framework": framework, "results": total, "by_status": by_status,
            "passed": by_status["passed"], "failed": by_status["failed"], "warning": by_status["warning"],
            "accepted": by_status["accepted"],
            "pass_pct": round(100.0 * by_status["passed"] / pf, 1) if pf else None,
            "controls": len(clist), "failing_controls": sum(1 for c in clist if c["failed"] > 0),
            "assets": len(per_asset), "top_failing": clist[:40], "assets_rows": assets,
            "audit_files": sorted(audit.values(), key=lambda x: -x["failed"])}


# --------------------------------------------------------------------------- #
#  Tiresias — the AUDIT-FILE lens: the same estate through the audit file, not
#  the asset. Aggregate leaderboard + estate-wide audit↔vuln correlation, and a
#  per-file deep-dive (checks rollup, assets rollup, file-scoped correlation).
# --------------------------------------------------------------------------- #
_FAIL = "SUM(CASE WHEN upper(status) LIKE 'FAIL%' THEN 1 ELSE 0 END)"
_PASS = "SUM(CASE WHEN upper(status) LIKE 'PASS%' THEN 1 ELSE 0 END)"
_WARN = "SUM(CASE WHEN upper(status) LIKE 'WARN%' THEN 1 ELSE 0 END)"


def _pp(passed, failed):
    pf = (passed or 0) + (failed or 0)
    return round(100.0 * (passed or 0) / pf, 1) if pf else None


def _vulns_for_assets(path, uuids, cap=20000):
    """Vulns for a set of assets (chunked IN to dodge SQLite's ~999 param limit)."""
    if not uuids or not _table_exists("vulns", path):
        return []
    vc = _cols("vulns", path)
    if "asset_uuid" not in vc:
        return []
    want = [c for c in ("asset_uuid", "plugin_id", "plugin_name", "plugin_family",
                        "severity", "synopsis", "score", "cves") if c in vc]
    out, uu = [], list(uuids)
    for i in range(0, len(uu), 900):
        chunk = uu[i:i + 900]
        ph = ",".join("?" * len(chunk))
        try:
            rows = db.query("SELECT %s FROM vulns WHERE asset_uuid IN (%s) LIMIT %d"
                            % (",".join(want), ph, cap), tuple(chunk), path=path)
        except Exception:
            rows = []
        out.extend(dict(r) for r in rows)
        if len(out) >= cap:
            break
    return out


def _correlate_aggregate(path=None, audit_file=None):
    """Audit↔vuln correlation rolled up across assets (estate-wide, or scoped to one
    audit file). A topic surfaces where a FAILED/warning check and a matching vuln land
    on the SAME asset — the asset is the relationship. Returns topics with distinct
    checks, distinct vulns, and the count/sample of assets where they co-occur."""
    where = "(upper(status) LIKE 'FAIL%' OR upper(status) LIKE 'WARN%')"
    params = []
    if audit_file:
        where += " AND audit_file=?"
        params.append(audit_file)
    try:
        checks = db.query("SELECT asset_uuid, check_name, upper(status) AS status, solution FROM compliance WHERE "
                          + where, tuple(params), path=path)
    except Exception:
        checks = []
    check_assets = {c["asset_uuid"] for c in checks if c.get("asset_uuid")}
    if not check_assets:
        return []
    vulns = _vulns_for_assets(path, check_assets)
    vby = {}
    for v in vulns:
        vby.setdefault(v.get("asset_uuid"), []).append(v)
    out = []
    for label, icon, ckw, vkw in _TOPICS:
        tchecks = [c for c in checks if _hit(c.get("check_name"), ckw) or _hit(c.get("solution"), ckw)]
        if not tchecks:
            continue
        tassets = {c["asset_uuid"] for c in tchecks if c.get("asset_uuid")}
        linked, tvulns = set(), {}
        for au in tassets:
            for v in vby.get(au, []):
                if _hit(v.get("plugin_name"), vkw) or _hit(v.get("plugin_family"), vkw) or _hit(v.get("synopsis"), vkw):
                    linked.add(au)
                    pid = str(v.get("plugin_id") or v.get("plugin_name") or "")
                    tvulns.setdefault(pid, v)
        if not linked:
            continue
        dchecks = {}
        for c in tchecks:
            dchecks.setdefault(c.get("check_name") or "", c)
        vlist = sorted(tvulns.values(), key=lambda v: _sev_rank(v.get("severity")))
        idents = _identities(path, list(linked)[:12])
        out.append({
            "topic": label, "icon": icon,
            "key": label.lower().replace(" / ", "-").replace(" ", "-").replace("/", ""),
            "check_count": len(dchecks), "vuln_count": len(tvulns), "asset_count": len(linked),
            "checks": [{"check_name": k, "status": v["status"]} for k, v in list(dchecks.items())[:10]],
            "vulns": [{"plugin_id": v.get("plugin_id"), "plugin_name": v.get("plugin_name"),
                       "severity": _norm_sev(v.get("severity")), "family": v.get("plugin_family")}
                      for v in vlist[:15]],
            "assets": [{"asset_uuid": u, "hostname": idents.get(u, {}).get("hostname") or "",
                        "ip": idents.get(u, {}).get("ip") or ""} for u in list(linked)[:10]],
        })
    out.sort(key=lambda x: (-x["asset_count"], -x["vuln_count"], -x["check_count"]))
    return out


def audit_files_list(path=None):
    """Worst-first list of audit files, for the lens picker + leaderboard."""
    if not _table_exists("compliance", path):
        return []
    rows = db.query(
        "SELECT audit_file, COUNT(DISTINCT check_id) AS checks, COUNT(DISTINCT asset_uuid) AS assets, "
        " COUNT(*) AS results, %s AS failed, %s AS passed, %s AS warning "
        "FROM compliance GROUP BY audit_file ORDER BY failed DESC, warning DESC" % (_FAIL, _PASS, _WARN),
        path=path)
    # per-file framework rollup from failing rows
    fw = {}
    for r in db.query("SELECT audit_file, reference FROM compliance WHERE upper(status) LIKE 'FAIL%'", path=path):
        af = r.get("audit_file") or ""
        for ref in parse_reference(r.get("reference")):
            fw.setdefault(af, {}).setdefault(ref["framework"], 0)
            fw[af][ref["framework"]] += 1
    out = []
    for r in rows:
        af = r.get("audit_file") or ""
        frs = sorted(fw.get(af, {}).items(), key=lambda x: -x[1])
        out.append({"audit_file": af, "checks": int(r["checks"] or 0), "assets": int(r["assets"] or 0),
                    "results": int(r["results"] or 0), "failed": int(r["failed"] or 0),
                    "passed": int(r["passed"] or 0), "warning": int(r["warning"] or 0),
                    "pass_pct": _pp(r["passed"], r["failed"]),
                    "frameworks": [f for f, _ in frs[:6]]})
    return out


def audit_overview(path=None):
    """The audit-file lens aggregate: leaderboard of files + estate-wide correlation."""
    st = status(path)
    if not st["ready"]:
        return {"available": False, "reason": "no compliance data in navi.db — run navi config update compliance"}
    files = audit_files_list(path)
    corr = _correlate_aggregate(path, None)
    return {"available": True, "files": files, "correlations": corr,
            "totals": {"files": len(files), "assets": st.get("assets"), "checks": st.get("checks"),
                       "topics": len(corr)}}


def audit_detail(audit_file, path=None):
    """One audit file, all its assets: adherence, checks rollup, assets rollup, and the
    file-scoped audit↔vuln correlation."""
    if not _table_exists("compliance", path):
        return {"available": False, "reason": "no compliance data in navi.db"}
    af = (audit_file or "").strip()
    if not af:
        fl = audit_files_list(path)
        if not fl:
            return {"available": False, "reason": "no audit files"}
        af = fl[0]["audit_file"]
    # aggregate status
    srow = db.query("SELECT %s AS failed, %s AS passed, %s AS warning, COUNT(*) AS results, "
                    "COUNT(DISTINCT check_id) AS checks, COUNT(DISTINCT asset_uuid) AS assets "
                    "FROM compliance WHERE audit_file=?" % (_FAIL, _PASS, _WARN), (af,), path=path)
    agg = dict(srow[0]) if srow else {}
    # checks rollup (per check_id)
    crows = db.query(
        "SELECT check_id, MAX(check_name) AS check_name, MAX(reference) AS reference, MAX(solution) AS solution, "
        " %s AS failed, %s AS passed, %s AS warning, COUNT(DISTINCT asset_uuid) AS assets "
        "FROM compliance WHERE audit_file=? GROUP BY check_id ORDER BY failed DESC, warning DESC" % (_FAIL, _PASS, _WARN),
        (af,), path=path)
    checks = []
    for r in crows:
        checks.append({"check_id": r["check_id"], "check_name": r.get("check_name") or r["check_id"],
                       "frameworks": parse_reference(r.get("reference")),
                       "solution": (r.get("solution") or "").strip(),
                       "passed": int(r["passed"] or 0), "failed": int(r["failed"] or 0),
                       "warning": int(r["warning"] or 0), "assets": int(r["assets"] or 0),
                       "pass_pct": _pp(r["passed"], r["failed"])})
    # assets rollup (assets that ran this file)
    arows = db.query(
        "SELECT asset_uuid, %s AS failed, %s AS passed, %s AS warning, COUNT(*) AS total "
        "FROM compliance WHERE audit_file=? GROUP BY asset_uuid ORDER BY failed DESC, warning DESC" % (_FAIL, _PASS, _WARN),
        (af,), path=path)
    idents = _identities(path, [r["asset_uuid"] for r in arows])
    assets = []
    for r in arows:
        idn = idents.get(r["asset_uuid"], {})
        assets.append({"asset_uuid": r["asset_uuid"], "hostname": idn.get("hostname") or "",
                       "ip": idn.get("ip") or "", "passed": int(r["passed"] or 0),
                       "failed": int(r["failed"] or 0), "warning": int(r["warning"] or 0),
                       "total": int(r["total"] or 0), "pass_pct": _pp(r["passed"], r["failed"])})
    # framework rollup for the file header
    fw = {}
    for r in db.query("SELECT reference FROM compliance WHERE audit_file=? AND upper(status) LIKE 'FAIL%'",
                      (af,), path=path):
        for ref in parse_reference(r.get("reference")):
            fw[ref["framework"]] = fw.get(ref["framework"], 0) + 1
    corr = _correlate_aggregate(path, af)
    return {"available": True, "audit_file": af,
            "failed": int(agg.get("failed") or 0), "passed": int(agg.get("passed") or 0),
            "warning": int(agg.get("warning") or 0), "results": int(agg.get("results") or 0),
            "checks_count": int(agg.get("checks") or 0), "assets_count": int(agg.get("assets") or 0),
            "pass_pct": _pp(agg.get("passed"), agg.get("failed")),
            "frameworks": sorted(({"framework": k, "failed": v} for k, v in fw.items()),
                                 key=lambda x: -x["failed"])[:10],
            "checks": checks[:400], "assets": assets[:300], "correlations": corr}
