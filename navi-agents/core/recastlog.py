"""Recast log — a durable, append-only registry of every Recast / Accept rule action the
Ensemble takes: create, enable, disable, expiry change, update, delete, and rule syncs.

Lives in the Tagging log's SQLite sidecar (``tag_jobs.db`` / ``NAVI_TAGLOG_DB``, core/tagq.py) as
the ``recast_log`` table, like core/acrlog.py and core/c2log.py (own connection, WAL, best-effort:
a log hiccup never breaks a rule write). Rows are append-only (UPDATE / DELETE triggers abort).

One row per action:
  ts, agent        when, and which specialist asked (recast · exproute · mcp …)
  op               create | enable | disable | expiry | update | delete | sync
  rule_id/name     the rule (a create's id comes from navi's reply)
  action/severity  ACCEPT · RECAST → <severity> · ACCEPT_RESULT · CHANGE_RESULT
  decision         what it means on every page: Accepted · Mitigated · Ignored (core/recast)
  target           what the operator pointed at (a route, a path, a draft from ✨ Ask, the form)
  conditions       the exact filter, readable — and filter (the raw json)
  expires_at, comment (the justification), false_positive
  coverage         open findings / assets it covered in navi.db when it was previewed (if known)
  before           the rule as navi.db had it BEFORE an update / delete (json) — so a deleted
                   rule can be re-created from the log
  result           applied · refused (never sent: validation) · blocked (writes gated) · failed
                   · started (a background sync)
  message, cmd     navi's answer and the command (the filter travels as a temp file, so the cmd
                   holds no filter values), tag_job (its Tagging log row)

Written ONLY from core.navi_cli (recast_create / recast_update / recast_delete / recast_sync —
the single rule choke point). Everything else here is a read.
"""
import csv
import io
import json
import sqlite3
import threading
import time

from . import tagq

RESULTS = ("applied", "refused", "blocked", "failed", "started")
OPS = ("create", "enable", "disable", "expiry", "update", "delete", "sync")
_LOCK = threading.Lock()
_READY = None
_COLS = ("ts", "agent", "op", "rule_id", "rule_name", "resource_type", "action", "severity", "decision",
         "target", "conditions", "filter", "expires_at", "comment", "false_positive", "coverage_findings",
         "coverage_assets", "before", "result", "message", "cmd", "tag_job")


def _con():
    con = sqlite3.connect(tagq._DBPATH, timeout=5.0)
    con.execute("PRAGMA busy_timeout=5000")
    return con


def _ensure():
    global _READY
    if _READY:
        return True
    try:
        con = _con()
        try:
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("CREATE TABLE IF NOT EXISTS recast_log(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, "
                        "agent TEXT, op TEXT, rule_id TEXT, rule_name TEXT, resource_type TEXT, action TEXT, "
                        "severity TEXT, decision TEXT, target TEXT, conditions TEXT, filter TEXT, expires_at TEXT, "
                        "comment TEXT, false_positive TEXT, coverage_findings INTEGER, coverage_assets INTEGER, "
                        "before TEXT, result TEXT, message TEXT, cmd TEXT, tag_job INTEGER)")
            con.execute("CREATE INDEX IF NOT EXISTS recast_log_ts ON recast_log(ts)")
            con.execute("CREATE INDEX IF NOT EXISTS recast_log_rule ON recast_log(rule_id)")
            con.execute("CREATE TRIGGER IF NOT EXISTS recast_log_no_update BEFORE UPDATE ON recast_log "
                        "BEGIN SELECT RAISE(ABORT, 'recast_log is append-only'); END")
            con.execute("CREATE TRIGGER IF NOT EXISTS recast_log_no_delete BEFORE DELETE ON recast_log "
                        "BEGIN SELECT RAISE(ABORT, 'recast_log is append-only'); END")
            con.commit()
        finally:
            con.close()
        _READY = True
    except Exception:
        _READY = False
    return _READY


def result_of(res) -> str:
    res = res or {}
    if res.get("started"):
        return "started"
    if res.get("ok"):
        return "applied"
    if res.get("blocked"):
        return "blocked"
    if res.get("refused"):
        return "refused"
    return "failed"


def _decision(action, severity):
    a = (action or "").upper()
    if a in ("ACCEPT", "ACCEPT_RESULT"):
        return "Accepted"
    if a == "RECAST":
        return "Ignored" if (severity or "").upper() == "NONE" else "Mitigated"
    if a == "CHANGE_RESULT":
        return "Mitigated"
    return ""


def _s(v, cap=4000):
    if v is None:
        return ""
    return (v if isinstance(v, str) else str(v))[:cap]


def record(op, agent, spec=None, res=None, rule_id=None, before=None, context=None, tag_job=None) -> int:
    """Append one row. spec: the rule as sent (or the change); before: the rule as navi.db had it;
    context: {target, coverage:{findings, assets}} from the page. Returns the row id (0 on failure)."""
    if not _ensure():
        return 0
    spec, res, ctx, before = dict(spec or {}), dict(res or {}), dict(context or {}), before or None
    b = dict(before or {})
    action = (spec.get("action") if spec.get("action") in ("ACCEPT", "RECAST", "ACCEPT_RESULT", "CHANGE_RESULT")
              else b.get("action")) or ""
    severity = spec.get("severity") or (b.get("severity") if action == "RECAST" else "") or ""
    flt = spec.get("filter") or b.get("filter") or {}
    try:
        from . import recast as rc
        conds = "\n".join(rc.describe_filter(flt)) if flt else ""
    except Exception:
        conds = ""
    cov = ctx.get("coverage") or {}
    fp = spec.get("false_positive")
    row = (time.time(), _s(agent or "recast", 40), _s(op, 20), _s(rule_id or res.get("rule_id") or b.get("rule_id"), 64),
           _s(spec.get("rule_name") or b.get("rule_name"), 300), _s(spec.get("resource_type") or b.get("resource_type"), 20),
           _s(action, 20), _s(severity, 20), _decision(action, severity), _s(ctx.get("target"), 600), _s(conds, 4000),
           _s(json.dumps(flt) if flt else "", 20000), _s(spec.get("expires_at") or ("never" if spec.get("no_expiration") else "")
                                                       or (b.get("expires_at") if op not in ("expiry",) else ""), 40),
           _s(spec.get("comment") or spec.get("disabled_reason") or "", 1500), "" if fp is None else ("true" if fp else "false"),
           cov.get("findings"), cov.get("assets"),
           _s(json.dumps(before, default=str) if before else "", 20000), result_of(res),
           _s(res.get("message") or res.get("error") or "", 1500), _s(res.get("cmd"), 2000), tag_job)
    try:
        with _LOCK:
            con = _con()
            try:
                cur = con.execute("INSERT INTO recast_log(%s) VALUES (%s)" % (", ".join(_COLS), ",".join("?" * len(_COLS))), row)
                con.commit()
                return int(cur.lastrowid or 0)
            finally:
                con.close()
    except Exception:
        return 0


def _q(sql, params=()):
    if not _ensure():
        return []
    try:
        con = _con()
        try:
            con.row_factory = sqlite3.Row
            return [dict(r) for r in con.execute(sql, params).fetchall()]
        finally:
            con.close()
    except Exception:
        return []


def _where(f):
    f = f or {}
    w, p = [], []
    for k in ("agent", "op", "result", "action", "decision", "rule_id"):
        v = f.get(k)
        if v == "__none":
            w.append("(%s IS NULL OR %s = '')" % (k, k))
        elif v not in (None, ""):
            w.append("%s = ?" % k)
            p.append(str(v))
    for k, op in (("since", ">="), ("until", "<=")):
        if f.get(k) not in (None, ""):
            try:
                p.append(float(f[k]))
                w.append("ts %s ?" % op)
            except (TypeError, ValueError):
                pass
    q = str(f.get("q") or "").strip()
    if q:
        w.append("(rule_name LIKE ? OR rule_id LIKE ? OR target LIKE ? OR conditions LIKE ? OR comment LIKE ?)")
        p += ["%" + q + "%"] * 5
    return ((" WHERE " + " AND ".join(w)) if w else ""), tuple(p)


def rows(filters=None, limit=5000) -> dict:
    w, p = _where(filters)
    lim = max(1, min(100000, int(limit or 5000)))
    data = _q("SELECT * FROM recast_log" + w + " ORDER BY id DESC LIMIT ?", p + (lim,))
    tot = _q("SELECT COUNT(*) n FROM recast_log" + w, p)
    return {"rows": data, "total": (tot[0]["n"] if tot else 0), "limit": lim}


def facets() -> dict:
    def g(col):
        return [{"v": r["v"], "n": r["n"]} for r in
                _q("SELECT %s v, COUNT(*) n FROM recast_log GROUP BY %s ORDER BY n DESC" % (col, col))]
    return {k: g(k) for k in ("agent", "op", "result", "decision")}


def for_rule(rule_id) -> list:
    """Every action on one rule, oldest first (the rule's history)."""
    return _q("SELECT * FROM recast_log WHERE rule_id=? ORDER BY id ASC", (str(rule_id or ""),))


_CSV_FORMULA = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(v):
    if isinstance(v, str) and v.startswith(_CSV_FORMULA):
        return "'" + v
    return v


_EXPORT_HDR = ["ts_utc", "agent", "op", "result", "rule_id", "rule_name", "resource_type", "action", "severity",
               "decision", "target", "conditions", "expires_at", "justification", "false_positive",
               "coverage_findings", "coverage_assets", "message", "before", "filter"]


def _export_row(r):
    return [time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(r.get("ts") or 0)), r.get("agent"), r.get("op"),
            r.get("result"), r.get("rule_id"), r.get("rule_name"), r.get("resource_type"), r.get("action"),
            r.get("severity"), r.get("decision"), r.get("target"), r.get("conditions"), r.get("expires_at"),
            r.get("comment"), r.get("false_positive"), r.get("coverage_findings"), r.get("coverage_assets"),
            r.get("message"), r.get("before"), r.get("filter")]


def export_source(filters=None):
    """(header, rows(), count) for core.exports — every matching row, no cap."""
    w, p = _where(filters)
    n = _q("SELECT COUNT(*) AS n FROM recast_log" + w, p)
    count = int((n[0] if n else {}).get("n") or 0)

    def gen():
        for r in _q("SELECT * FROM recast_log" + w + " ORDER BY id ASC", p):
            yield [csv_safe(x) for x in _export_row(r)]
    return list(_EXPORT_HDR), gen, count


def export_csv(filters=None) -> dict:
    hdr, gen, _n = export_source(filters)
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(hdr)
    k = 0
    for r in gen():
        wr.writerow(r)
        k += 1
    return {"count": k, "csv": buf.getvalue(), "filename": "recast-log.csv"}


def result_counts() -> dict:
    return {r["result"]: r["n"] for r in _q("SELECT result, COUNT(*) n FROM recast_log GROUP BY result")}
