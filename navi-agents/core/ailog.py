"""AI prompt log — a durable, append-only record of every model call a specialist makes: which
specialist (and action) asked, from where (the console, the MCP server, a background run), which
provider + model answered, what was asked (system + user prompt), what came back, tokens, time and
whether it worked.

Lives in the Tagging log's SQLite sidecar (``tag_jobs.db`` / ``NAVI_TAGLOG_DB``, core/tagq.py) as the
``ai_log`` table, like core/acrlog.py / core/recastlog.py (own connection, WAL, best-effort: a log
hiccup never breaks a model call). Rows are append-only (UPDATE / DELETE triggers abort).

Written ONLY from core.llm._messages — the single choke point every provider call goes through.

Settings (environment):
  NAVI_AI_LOG=0            turn the log off entirely
  NAVI_AI_LOG_TEXT=0       keep metadata only (who / model / tokens / time / result) — no prompt or
                           response text, for estates where prompts carry data that mustn't persist
  NAVI_AI_LOG_MAX_CHARS    cap per stored text field (default 20000; longer text is cut and flagged)

The file is owner-only (umask 077, like every Ensemble log). Prompts can hold asset names, IPs and
plugin output — treat tag_jobs.db as sensitive.
"""
import csv
import io
import os
import sqlite3
import sys
import threading
import time

from . import tagq

RESULTS = ("ok", "error")
_LOCK = threading.Lock()
_READY = None
_TL = threading.local()            # .via — who drove this thread's call (mcp / console / release …)
_COLS = ("ts", "agent", "action", "via", "caller", "provider", "model", "max_tokens", "system", "prompt",
         "response", "input_tokens", "output_tokens", "ms", "result", "error", "truncated")


def enabled() -> bool:
    return (os.environ.get("NAVI_AI_LOG") or "1").strip().lower() not in ("0", "false", "no", "off")


def _keep_text() -> bool:
    return (os.environ.get("NAVI_AI_LOG_TEXT") or "1").strip().lower() not in ("0", "false", "no", "off")


def _max_chars() -> int:
    try:
        return max(200, int(os.environ.get("NAVI_AI_LOG_MAX_CHARS") or 20000))
    except ValueError:
        return 20000


def set_via(via):
    """Mark the current thread's model calls as driven by `via` (e.g. "mcp"); returns the old value."""
    old = getattr(_TL, "via", None)
    _TL.via = via
    return old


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
            con.execute("CREATE TABLE IF NOT EXISTS ai_log(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, "
                        "agent TEXT, action TEXT, via TEXT, caller TEXT, provider TEXT, model TEXT, "
                        "max_tokens INTEGER, system TEXT, prompt TEXT, response TEXT, input_tokens INTEGER, "
                        "output_tokens INTEGER, ms REAL, result TEXT, error TEXT, truncated INTEGER)")
            con.execute("CREATE INDEX IF NOT EXISTS ai_log_ts ON ai_log(ts)")
            con.execute("CREATE INDEX IF NOT EXISTS ai_log_agent ON ai_log(agent, ts)")
            con.execute("CREATE TRIGGER IF NOT EXISTS ai_log_no_update BEFORE UPDATE ON ai_log "
                        "BEGIN SELECT RAISE(ABORT, 'ai_log is append-only'); END")
            con.execute("CREATE TRIGGER IF NOT EXISTS ai_log_no_delete BEFORE DELETE ON ai_log "
                        "BEGIN SELECT RAISE(ABORT, 'ai_log is append-only'); END")
            con.commit()
        finally:
            con.close()
        _READY = True
    except Exception as _e:
        from .errors import swallowed
        swallowed(_e)
        _READY = False
    return _READY


def _caller():
    """Which llm helper asked (e.g. "dashboard", "identity_plan") and the first frame outside
    core/llm.py (e.g. "agents/cisakev/api.py:source") — so a row says WHAT the call was for."""
    try:
        f = sys._getframe(2)               # skip _caller + record
        helper, outside = "", ""
        while f is not None:
            fn = f.f_code.co_filename.replace("\\", "/")
            name = f.f_code.co_name
            if fn.endswith("core/llm.py"):
                if name != "_messages" and not helper:
                    helper = name
            elif not fn.endswith("core/ailog.py"):
                parts = fn.split("/")
                tail = "/".join(parts[-3:]) if "agents" in parts else "/".join(parts[-2:])
                outside = "%s:%s" % (tail, name)
                break
            f = f.f_back
        return (helper + (" ← " if helper and outside else "") + outside)[:200]
    except Exception:
        return ""


def _ctx():
    try:
        from . import qprofile
        c = qprofile._CTX
        return getattr(c, "agent", "") or "", getattr(c, "action", "") or ""
    except Exception:
        return "", ""


def record(provider, model, max_tokens, system, user, response=None, inp=None, out=None, ms=None,
           error=None) -> int:
    """Append one row for one model call. Never raises; returns the row id (0 when off / failed)."""
    if not enabled() or not _ensure():
        return 0
    try:
        agent, action = _ctx()
        keep, cap = _keep_text(), _max_chars()
        cut = False

        def t(v):
            nonlocal cut
            if not keep or v is None:
                return ""
            s = v if isinstance(v, str) else str(v)
            if len(s) > cap:
                cut = True
                return s[:cap]
            return s
        row = (time.time(), agent[:40], action[:60], (getattr(_TL, "via", None) or "console")[:20],
               _caller(), str(provider or "")[:20], str(model or "")[:120], int(max_tokens or 0),
               t(system), t(user), t(response),
               int(inp) if inp is not None else None, int(out) if out is not None else None,
               round(float(ms or 0), 1), "error" if error else "ok", str(error or "")[:1500], 0)
        row = row[:-1] + (1 if cut else 0,)
        with _LOCK:
            con = _con()
            try:
                cur = con.execute("INSERT INTO ai_log(%s) VALUES (%s)" % (", ".join(_COLS),
                                                                          ",".join("?" * len(_COLS))), row)
                con.commit()
                return int(cur.lastrowid or 0)
            finally:
                con.close()
    except Exception as _e:
        from .errors import swallowed
        swallowed(_e)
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
    except Exception as _e:
        from .errors import swallowed
        swallowed(_e)
        return []


def _where(f):
    f = f or {}
    w, p = [], []
    for k in ("agent", "action", "via", "provider", "model", "result"):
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
        w.append("(prompt LIKE ? OR response LIKE ? OR system LIKE ? OR caller LIKE ? OR error LIKE ?)")
        p += ["%" + q + "%"] * 5
    return ((" WHERE " + " AND ".join(w)) if w else ""), tuple(p)


def rows(filters=None, limit=500, text_chars=None) -> dict:
    """Newest first. text_chars cuts prompt / response / system for a list view (None = as stored)."""
    w, p = _where(filters)
    lim = max(1, min(5000, int(limit or 500)))
    data = _q("SELECT * FROM ai_log" + w + " ORDER BY id DESC LIMIT ?", p + (lim,))
    if text_chars:
        n = int(text_chars)
        for r in data:
            for k in ("system", "prompt", "response"):
                v = r.get(k) or ""
                if len(v) > n:
                    r[k] = v[:n]
                    r[k + "_cut"] = len(v)
    tot = _q("SELECT COUNT(*) n FROM ai_log" + w, p)
    return {"rows": data, "total": (tot[0]["n"] if tot else 0), "limit": lim}


def get(row_id):
    r = _q("SELECT * FROM ai_log WHERE id=?", (int(row_id),))
    return r[0] if r else None


def facets() -> dict:
    def g(col):
        return [{"v": r["v"], "n": r["n"]} for r in
                _q("SELECT %s v, COUNT(*) n FROM ai_log GROUP BY %s ORDER BY n DESC" % (col, col))]
    return {k: g(k) for k in ("agent", "via", "provider", "model", "result")}


def summary(filters=None) -> dict:
    """Totals + per-specialist rollup (calls, tokens, time, errors) — where the model spend goes."""
    w, p = _where(filters)
    tot = _q("SELECT COUNT(*) calls, SUM(COALESCE(input_tokens,0)) inp, SUM(COALESCE(output_tokens,0)) outp, "
             "SUM(ms) ms, SUM(result='error') errors, MIN(ts) first, MAX(ts) last FROM ai_log" + w, p)
    by = _q("SELECT agent, COUNT(*) calls, SUM(COALESCE(input_tokens,0)) inp, SUM(COALESCE(output_tokens,0)) outp, "
            "ROUND(AVG(ms),0) avg_ms, MAX(ms) max_ms, SUM(result='error') errors, MAX(ts) last FROM ai_log" + w +
            " GROUP BY agent ORDER BY calls DESC", p)
    return {"totals": (tot[0] if tot else {}), "by_agent": by}


_CSV_FORMULA = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(v):
    if isinstance(v, str) and v.startswith(_CSV_FORMULA):
        return "'" + v
    return v


_EXPORT_HDR = ["ts_utc", "agent", "action", "via", "caller", "provider", "model", "max_tokens", "input_tokens",
               "output_tokens", "ms", "result", "error", "truncated", "system", "prompt", "response"]


def _export_row(r):
    return [time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(r.get("ts") or 0))] + \
           [r.get(k) for k in _EXPORT_HDR[1:]]


def export_source(filters=None):
    """(header, rows(), count) for core.exports — every matching row, no cap."""
    w, p = _where(filters)
    n = _q("SELECT COUNT(*) AS n FROM ai_log" + w, p)
    count = int((n[0] if n else {}).get("n") or 0)

    def gen():
        for r in _q("SELECT * FROM ai_log" + w + " ORDER BY id ASC", p):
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
    return {"count": k, "csv": buf.getvalue(), "filename": "ai-log.csv"}
