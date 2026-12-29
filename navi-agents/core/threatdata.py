"""Threat data the user keeps current — the CISA KEV catalog and the CTID KEV-to-ATT&CK mapping.

Both ship with a build, and both change between builds. An approved download (the CISA KEV and
MITRE pages, Run the Ensemble, Settings → Threat data) or an uploaded file is SAVED here, and every
specialist reads the newer of the saved and the bundled copy — so ratings follow the threat data,
not the release cycle, and an upgrade that ships newer data than the saved copy wins by itself.

Files (git-ignored): kev_catalog.json, attack_mapping.json in NAVI_THREAT_DIR, else
NAVI_CACHE_DIR/threat, else data/threat. Reads never touch the network. A save is refused when the
data is older than what is in use or looks truncated, so a bad download can't lower a rating.
"""
from core.errors import swallowed as _swallowed  # no silent excepts
import datetime
import json
import os
import threading

from core.security import private_open as _popen

KEV, MAPPING = "kev_catalog", "attack_mapping"
MIN_ROWS = {KEV: 1000, MAPPING: 1000}
_LOCK = threading.Lock()
_MEMO = {}


def folder():
    d = os.environ.get("NAVI_THREAT_DIR")
    if d:
        return d
    c = os.environ.get("NAVI_CACHE_DIR")
    return os.path.join(c, "threat") if c else os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "threat")


def _path(kind):
    return os.path.join(folder(), kind + ".json")


def load(kind):
    """The saved document or None. Parsed once per file version, so another process's save is seen."""
    p = _path(kind)
    try:
        st = os.stat(p)
    except OSError:
        return None
    sig = (p, st.st_mtime_ns, st.st_size)
    with _LOCK:
        hit = _MEMO.get(kind)
    if hit and hit[0] == sig:
        return hit[1]
    try:
        with open(p, encoding="utf-8") as f:
            doc = json.load(f)
        if not isinstance(doc, dict) or not isinstance(doc.get("rows"), list):
            raise ValueError("not a threat-data file")
    except Exception as _e:
        _swallowed(_e)
        doc = None
    with _LOCK:
        _MEMO[kind] = (sig, doc)
    return doc


def save(kind, rows, version, current_version="", current_rows=0, **info):
    """(saved, reason). version / current_version: ISO dates (a longer timestamp is fine)."""
    n = len(rows or ())
    if n < MIN_ROWS[kind] or n < 0.9 * current_rows:
        return False, f"only {n} entries — it looks incomplete"
    if not version or str(version)[:10] < "2000" or str(version) < str(current_version or ""):
        return False, f"it is older than the one in use ({str(current_version)[:10]})"
    doc = {"version": str(version), "saved_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
           **info, "rows": rows}
    try:
        os.makedirs(folder(), mode=0o700, exist_ok=True)
        tmp = _path(kind) + ".tmp.%d.%d" % (os.getpid(), threading.get_ident())
        with _popen(tmp, "w", encoding="utf-8") as f:
            json.dump(doc, f, separators=(",", ":"), ensure_ascii=False)
        os.replace(tmp, _path(kind))
    except OSError as e:
        _swallowed(e)
        return False, "could not write to " + folder()
    return True, ""


def reset():
    """Drop the saved copies: back to what this build ships with."""
    gone = []
    for kind in (KEV, MAPPING):
        try:
            os.remove(_path(kind))
            gone.append(kind)
        except FileNotFoundError:
            pass
    return gone


def status():
    """What every specialist is reading now, for Settings. No network."""
    from core import kev, mitre
    cat, ksrc = kev.fetch_catalog(allow_live=False)
    rows, mi = mitre.best_mapping()
    ids = {str(v.get("cveID") or "").upper() for v in cat.get("vulnerabilities") or []}
    mapped = {r["cve"] for r in rows}
    sk, sm = load(KEV) or {}, load(MAPPING) or {}
    rel = str(cat.get("dateReleased") or "")[:10]
    try:
        age = (datetime.date.today() - datetime.date.fromisoformat(rel)).days
    except ValueError:
        age = None
    return {"kev": {"version": cat.get("catalogVersion"), "released": rel, "count": len(ids), "source": ksrc,
                    "age_days": age, "saved_at": sk.get("saved_at")},
            "mapping": {"release": mi["release"], "attack": mi["attack"], "cves": len(mapped), "source": mi["source"],
                        "saved_at": sm.get("saved_at")},
            "mapped": len(ids & mapped), "mapped_pct": round(100 * len(ids & mapped) / len(ids)) if ids else 0}


def versions():
    """The pair a rating was built on — compared to tell the user a cached run predates the data."""
    from core import kev, mitre
    cat, _ = kev.fetch_catalog(allow_live=False)
    return {"kev_catalog": cat.get("catalogVersion"), "mapping_release": mitre.best_mapping()[1]["release"]}
