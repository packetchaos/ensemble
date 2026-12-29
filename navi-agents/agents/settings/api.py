"""Settings — repo-only control panel (hidden agent; mounts at /api/settings/*).

Four jobs:
  • status / set_env — read & live-set the environment variables the app uses,
                       persisted via core.config_store (file) or kept in memory (ephemeral).
  • config_mode      — switch the store between 'file' and 'ephemeral'.
  • db_checks        — is each navi.db table populated? (routes/paths/epss/…).
  • navi_start/poll  — run long `navi config update <kind>` in a live CLI window.
  • token usage      — Anthropic input/output tokens since server start (via core.llm).
  • threat_*         — the KEV catalog and KEV-to-ATT&CK mapping in use: status, refresh, upload, reset
                       (core.threatdata).
  • downloads        — Auto-approve downloads switch + the registered external sources
                       (core.downloads); cheap, read by every page that downloads.
"""
from core.errors import swallowed as _swallowed  # no silent excepts
import json
import os
import re
import urllib.parse

from core import cli_jobs, config_store, crown, slaclock, db, downloads, gates, threatdata, hx_optimize, llm, navi_cli, security, tagname

# Environment variables surfaced on the page. secret=True → value is masked and never
# echoed back; an empty submit for a secret means "leave unchanged" (don't wipe it).
_ENV_FIELDS = [
    # ---- reasoning layer: BRING YOUR OWN MODEL (see BYO_MODEL.md) ----
    {"key": "NAVI_LLM_PROVIDER", "group": "ai", "label": "Model provider", "choices": list(llm.PROVIDERS),
     "help": "Where the Ensemble's reasoning runs. anthropic = Claude API · openai = ANY "
             "/chat/completions endpoint (OpenAI, OpenRouter, vLLM, LM Studio, Groq…) · "
             "ollama = fully local, no key, nothing leaves the machine · bedrock = AWS "
             "Bedrock Converse (needs boto3). Blank = auto-detect from whichever key is set."},
    {"key": "NAVI_LLM_MODEL", "group": "ai", "label": "Model",
     "help": "Model id for the chosen provider — e.g. claude-haiku-4-5-20251001, gpt-4o-mini, "
             "llama3.1, qwen2.5:14b, anthropic.claude-3-5-haiku-20241022-v1:0. "
             "Blank = that provider's default."},
    {"key": "NAVI_LLM_BASE_URL", "group": "ai", "label": "Endpoint (base URL)", "guarded": True,   # prompts carry navi.db data
     "help": "Override the endpoint. openai → include the version path "
             "(e.g. http://localhost:1234/v1). ollama → http://127.0.0.1:11434. "
             "Blank = the provider's default."},
    {"key": "NAVI_LLM_API_KEY", "group": "ai", "label": "Model API key", "secret": True,
     "help": "Key for the chosen provider (ANTHROPIC_API_KEY / OPENAI_API_KEY still work). "
             "Ollama needs none; Bedrock uses your AWS credentials."},
    {"key": "NAVI_LLM_MAX_TOKENS", "group": "ai", "label": "Max output tokens", "num": True,
     "help": "Ceiling on reasoning output tokens for EVERY agent (default 8000). "
             "Lower it for small local models."},
    {"key": "AWS_REGION", "group": "ai", "label": "AWS region (Bedrock)",
     "help": "Region for the Bedrock Converse API, e.g. us-east-1. Credentials come from the "
             "normal AWS chain (env, profile, SSO, instance/task role)."},
    {"key": "ANTHROPIC_API_KEY", "group": "ai", "label": "Anthropic API key (legacy)", "secret": True,
     "help": "Still honoured when the provider is anthropic. Create at "
             "platform.claude.com/settings/keys (starts sk-ant-)."},
    {"key": "ANTHROPIC_MODEL", "group": "ai", "label": "Anthropic model (legacy)",
     "help": "Back-compat alias for the model when provider=anthropic. NAVI_LLM_MODEL wins."},
    {"key": "NAVI_ALLOW_WRITES", "label": "Allow tag writes", "bool": True, "guarded": True,
     "help": "1 = Execute-tags / ACR writes actually run; 0 = gated (planned only)."},
    {"key": "NAVI_EMAIL", "label": "Allow email (Notify & Report)", "bool": True, "guarded": True,
     "help": "1 = Notify & Report can send mail — a SEPARATE opt-in on top of writes. SMTP is set out-of-band via `navi config smtp`."},
    {"key": "NAVI_REMOTE_CODE_EXECUTION", "label": "Allow remote execution (Remote Remediation)", "bool": True,
     "guarded": True,
     "help": "1 = Remote Remediation can run `navi action push` — remote code execution over SSH to a Linux host. "
             "The Ensemble's HIGHEST-risk capability, a SEPARATE opt-in stacked ON TOP of writes; keep 0 "
             "unless actively remediating. SSH creds come from `navi config ssh` (see the SSH chip above)."},
    {"key": "NAVI_SCAN_LAUNCH", "label": "Allow scan launch (Scan Confirmation)", "bool": True, "guarded": True,
     "help": "1 = Scan Confirmation can launch Tenable scans (`navi scan create`) to prove fixes — a SEPARATE "
             "opt-in stacked ON TOP of writes. Scans spend scanner capacity on real networks; each launch is "
             "still confirmed in the page."},
    {"key": "NAVI_RECAST", "label": "Allow Recast / Accept rules", "bool": True, "guarded": True,
     "help": "1 = the console can create, change and delete Recast and Accept rules in Tenable VM "
             "(`navi action recast`, `navi action delete recast`) — from Recast & Accept, the ⚖ button on any "
             "finding, Exposure Routes and the AI drafts. A SEPARATE opt-in stacked ON TOP of writes: a rule lowers "
             "or hides findings container-wide for every user. Each rule is still confirmed in the page and "
             "recorded in the Recast log. Reading rules and previewing drafts never need it."},
    {"key": "NAVI_ALERT_EMAIL", "label": "Default alert email",
     "help": "Where Alerts sends alert digests when something fires. Per-alert overrides win over this default."},
    {"key": "NAVI_BIN", "label": "navi binary path", "env_only": True,
     "help": "Absolute path to the navi CLI if it isn't on PATH. Read-only here: set it in the "
             "server's environment / .env / hounds.config.json and restart (a browser-settable "
             "binary path would be remote code execution)."},
    {"key": downloads.ENV, "label": "Auto-approve downloads", "bool": True, "section": "downloads",
     "help": "1 = specialists that fetch an external, read-only data source (see External downloads) "
             "skip the human-approval card and download straight away, showing the source URL; "
             "0 = ask every time (default). Offline they still fall back to the bundled snapshot."},
    {"key": tagname.ENV_ON, "label": "Test run — prefix every tag the Ensemble create", "bool": True,
     "section": "testrun",
     "help": "1 = every tag CATEGORY a specialist writes gets the prefix phrase + '-' "
             "(Lifecycle : EOL → Hounds-Lifecycle : EOL) so a trial run is easy to spot and to "
             "clean up in Tag Removal; 0 = normal names (default). Removals and ACR on a "
             "category you type are always exact."},
    {"key": tagname.ENV_PHRASE, "label": "Prefix phrase", "section": "testrun",
     "help": "Default Hounds. 1–24 letters, digits, spaces or _; the '-' separator is added "
             "for you. Reads recognise both the plain and the prefixed name."},
    {"key": crown.ENV, "label": "Crown-jewel ACR", "num": True, "section": "crown",
     "help": "An asset with an ACR at or above this is a crown jewel — on EVERY page (default %d). "
             "Whole numbers 1–10. Changing it rebuilds every cached result." % crown.DEFAULT},
    {"key": slaclock.ENV_CLOCK, "label": "SLA clock starts at", "section": "sla_clock",
     "help": "When a finding's SLA clock starts: first_seen (default), seen_and_patch (later of first seen and "
             "patch published — recommended), patch_published, vuln_published. Changing it rebuilds SLA Tracker."},
    {"key": slaclock.ENV_FIX, "label": "SLA fix date", "section": "sla_clock",
     "help": "What counts as the fix date for closed findings: fixed (fixed.last_fixed, default) or last_seen."},
    {"key": "NAVI_DB_PATH", "group": "data", "label": "navi.db path", "guarded": True,
     "help": "Absolute path to navi's database (must be an existing SQLite file). Blank = the "
             "bundled sample. Changing it needs a local (loopback) browser and a confirmation."},
    {"key": "NAVI_CWD", "group": "data", "label": "navi working dir", "env_only": True,
     "help": "Directory navi runs in (holds navi.db). Blank = auto-detected next to the db. "
             "Read-only here: set it in the environment / hounds.config.json and restart."},
]

# navi.db tables the user can verify + refresh. `update` is the canonical key in
# core.cli_jobs.COMMANDS (which knows the exact navi verb — not all are `config update`).
_DB_TABLES = [
    {"name": "Assets", "table": "assets", "update": "assets",
     "help": "Core asset inventory. navi config update assets"},
    {"name": "Tags", "table": "tags", "update": "tags",
     "help": "Asset tags. Refreshed by the assets sync — navi config update assets."},
    {"name": "Vulns", "table": "vulns", "update": "vulns",
     "help": "Findings — the core table most specialists read. navi config update vulns"},
    {"name": "Plugins", "table": "plugins", "update": "plugins",
     "help": "Plugin metadata. navi config update plugins --size 10000"},
    {"name": "Agents", "table": "agents", "update": "agents",
     "help": "Nessus agent inventory. navi config update agents"},
    {"name": "Certificates", "table": "certs", "update": "certificates",
     "help": "Cert inventory (Certania/Heimdall). Built via navi config certificates."},
    {"name": "Software", "table": "software", "update": "software",
     "help": "Software inventory (Software Inventory). Built via navi config software (credentialed scans)."},
    {"name": "Compliance", "table": "compliance", "update": "compliance",
     "help": "Compliance / audit results. navi config update compliance"},
    {"name": "Fixed (SLA)", "table": "fixed", "update": "fixed",
     "help": "Remediation history + SLA clock (SLA Tracker). navi config update fixed, then Recalculate SLA below."},
    {"name": "EPSS", "table": "epss", "update": "epss",
     "help": "EPSS exploit-probability scores. Built via navi config epss."},
    {"name": "Routes", "table": "vuln_route", "update": "routes",
     "help": "Exposure routes (used by Exposure Routes and Custom App Discovery). Not part of a normal full sync. navi config update route"},
    {"name": "Paths", "table": "vuln_paths", "update": "paths",
     "help": "Filesystem paths (used by Exposure Routes and Custom App Discovery). Not part of a normal full sync. navi config update paths"},
    {"name": "Web Apps", "table": "apps", "update": "was",
     "help": "Tenable WAS web-app configs (needs a WAS license). navi config update was"},
]


def _mask(v):
    # never echo any part of a secret — not even a prefix/suffix hint
    return "set" if v else ""


# Keys that are sent to the model endpoint — cleared when the endpoint/provider changes
# over HTTP unless a new key arrives in the same request (else a changed base URL would
# ship the stored key to whoever runs that URL).
_LLM_KEYS = ("NAVI_LLM_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY")
_LLM_ENDPOINT = ("NAVI_LLM_BASE_URL", "NAVI_LLM_PROVIDER")
_ENABLE_VALUES = ("1", "true", "yes", "on")   # kept for callers; the gate test is navi_cli._truthy (below)
_OFF_VALUES = ("", "0", "false", "no", "off", "n", "f", "disabled")


def _display(key, raw):
    """What the page may see for a non-secret field (no credentials embedded in URLs)."""
    if key == "NAVI_LLM_BASE_URL":
        return llm.display_url(raw)
    return raw


def _sqlite_ok(path):
    """(ok, reason): an existing, readable SQLite database file."""
    if not os.path.isabs(path):
        return False, "must be an absolute path"
    if not os.path.isfile(path):
        return False, "no such file"
    try:
        with open(path, "rb") as fh:
            head = fh.read(16)
    except OSError as e:
        return False, f"not readable ({e.strerror or e})"
    if head != b"SQLite format 3\x00":
        return False, "not a SQLite database"
    return True, ""


def _env_view():
    out = []
    for f in _ENV_FIELDS:
        raw = _display(f["key"], os.environ.get(f["key"], ""))
        out.append({**f, "set": bool(raw), "source": config_store.source(f["key"]),
                    "value": ("" if f.get("secret") else raw),
                    "masked": (_mask(raw) if f.get("secret") else raw)})
    return out


def status(p):
    return {"ok": True,
            "env": _env_view(),
            "writes_enabled": navi_cli.writes_enabled(),
            "email_enabled": navi_cli.email_enabled(),
            "email_gate_reason": navi_cli.email_gate_reason(),
            "rce_enabled": navi_cli.rce_enabled(),
            "rce_gate_reason": navi_cli.rce_gate_reason(),
            "scan_launch_enabled": navi_cli.scan_launch_enabled(),
            "scan_launch_gate_reason": navi_cli.scan_launch_gate_reason(),
            "recast_enabled": navi_cli.recast_enabled(),
            "recast_gate_reason": navi_cli.recast_gate_reason(),
            "other_users": _other_users(), "token_required": security.token_required(),
            "ssh": db.ssh_status(),
            "navi_available": navi_cli.navi_available(),
            "navi_path": (navi_cli._resolve_navi() or ""),
            "navi_cwd": (cli_jobs._run_cwd() or ""),
            "write_gate_reason": navi_cli.write_gate_reason(),
            "db_path": db.db_path(),
            "llm": dict(llm.config(), why=("" if llm.available() else llm.why_unavailable())),
            "usage": llm.usage(),
            "downloads": downloads.status(),
            "tag_prefix": tagname.status(),
            "crown": crown.definition(),
            "sla_clock": slaclock.definition(),
            "config": config_store.info()}, 200


def config_mode(p):
    ok, msg = config_store.set_mode((p.get("mode") or "").strip().lower())
    body, _ = status(p)
    body["ok"], body["message"] = ok, msg
    if not ok:
        body["error"] = msg
    return body, 200


_WHO = {"t": 0.0, "v": []}


def _other_users():
    """Other OS accounts logged in to this machine (`who`, cached 60 s). On a shared host any of them
    can reach a loopback console unless HOUNDS_REQUIRE_TOKEN=1 — Settings warns. Names are shown only
    to a browser on this machine. [] when `who` isn't there."""
    import getpass
    import subprocess
    import time as _t
    if not gates.client_is_loopback():
        return []
    if _t.time() - _WHO["t"] < 60:
        return _WHO["v"]
    _WHO["t"] = _t.time()
    try:
        out = subprocess.run(["who"], capture_output=True, text=True, timeout=3, stdin=subprocess.DEVNULL).stdout
    except Exception:
        _WHO["v"] = []
        return []
    try:
        me = getpass.getuser()
    except Exception:
        me = ""
    _WHO["v"] = sorted({ln.split()[0] for ln in out.splitlines() if ln.split() and ln.split()[0] != me})[:20]
    return _WHO["v"]


def set_env(p):
    """Apply Settings-page values. Security rules (core.gates / SECURITY in README):
      • env_only fields (NAVI_BIN, NAVI_CWD) are never accepted over HTTP — a browser-set
        binary path / working dir is code execution;
      • guarded fields (the write / email / remote-exec gates, NAVI_DB_PATH) may be ENABLED or
        changed only by a loopback caller with confirm === true (turning a gate OFF is always
        allowed); NAVI_DB_PATH must name an existing SQLite file;
      • changing the model endpoint or provider clears every stored model key that wasn't
        re-entered in the same request; the base URL must be http(s)."""
    changes = p.get("env") or {}
    if not isinstance(changes, dict):
        return {"ok": False, "error": "env must be an object"}, 400
    keys = {f["key"]: f for f in _ENV_FIELDS}
    applied, rejected, invalid, refused = [], [], {}, {}
    local = gates.client_is_loopback()
    ok_confirm = gates.confirmed(p)
    for k, v in changes.items():
        f = keys.get(k)
        if not f:
            continue
        v = "" if v is None else str(v).strip()
        cur_raw = os.environ.get(k) or ""
        if not f.get("secret") and v == _display(k, cur_raw) and v != cur_raw:
            continue                       # the page echoed the sanitised display value back — unchanged
        if f.get("env_only"):
            if v != cur_raw:
                refused[k] = (f"{k} can't be changed from the browser — set {k} in the server's "
                              "environment / .env / hounds.config.json and restart.")
            continue
        if f.get("bool"):
            # One truth table with navi_cli._truthy (what every gate reads): anything it calls ON is
            # stored as exactly "1" and must pass the guard below; only plain OFF values lower a gate.
            if navi_cli._truthy(v):
                v = "1"
            elif v.lower() not in _OFF_VALUES:
                invalid[k] = f"{k} must be on (1) or off (0)."
                continue
            if v == cur_raw or (navi_cli._truthy(v) and navi_cli._truthy(cur_raw)):
                continue
        if f.get("guarded") and v != cur_raw:
            lowering = bool(f.get("bool")) and not navi_cli._truthy(v)
            if not lowering:
                if not local:
                    refused[k] = (f"{k} can only be changed from this machine (a loopback browser) — "
                                  "or set it in the environment / hounds.config.json and restart.")
                    continue
                if not ok_confirm:
                    refused[k] = f"{k} needs an explicit confirmation (confirm: true) to change."
                    continue
                if k == "NAVI_DB_PATH" and v:
                    good, why = _sqlite_ok(v)
                    if not good:
                        invalid[k] = f"NAVI_DB_PATH {why}: {v}"
                        continue
        if k == crown.ENV:
            good, n, err = crown.valid(v)
            if not good:
                invalid[k] = err
                continue
            v = "" if n in (None, crown.DEFAULT) else str(n)      # the default = unset
        if k in (slaclock.ENV_CLOCK, slaclock.ENV_FIX):
            good, n, err = (slaclock.valid_clock if k == slaclock.ENV_CLOCK else slaclock.valid_fix)(v)
            if not good:
                invalid[k] = err
                continue
            dflt = slaclock.DEFAULT_CLOCK if k == slaclock.ENV_CLOCK else slaclock.DEFAULT_FIX
            v = "" if n in (None, dflt) else n                     # the default = unset
        if k == "NAVI_ALERT_EMAIL" and v:
            norm, err = navi_cli.clean_recipients(v)
            if err:
                invalid[k] = f"Alert email: {err}."
                continue
            v = norm
        if k == "NAVI_LLM_BASE_URL" and v:
            u = urllib.parse.urlparse(v)
            if u.scheme not in ("http", "https") or not u.netloc:
                invalid[k] = "Endpoint must be an http:// or https:// URL."
                continue
        if k == tagname.ENV_PHRASE and v:
            ok_, ph, err = tagname.normalize_phrase(v)   # strips a typed trailing '-'
            if not ok_:
                invalid[k] = err
                continue
            v = "" if ph == tagname.DEFAULT_PHRASE else ph   # default = unset
        if f.get("secret") and v == "":
            continue                       # empty secret = leave unchanged
        if not f.get("secret") and v and llm.looks_like_secret(v):
            rejected.append(k)             # an API key pasted into a model/path field — never store it there
            continue
        cur = os.environ.get(k) or ""
        if v == cur or (f.get("bool") and not cur and v in ("0", "false", "no")):
            continue                       # unchanged (an unset gate already means 0) — don't persist it
        if v == "":
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
        # keep the import-bound llm constants live (they're read at module import)
        if k == "NAVI_LLM_PROVIDER":
            llm.set_provider(v)
        elif k in ("NAVI_LLM_MODEL", "ANTHROPIC_MODEL"):
            llm.set_model(None)            # re-resolve from env (handles set, cleared and back-compat alias)
        elif k in ("NAVI_LLM_MAX_TOKENS", "ANTHROPIC_MAX_TOKENS"):
            llm.set_max_tokens(v)
        applied.append(k)
    # A changed endpoint/provider must not inherit a key typed for the old one.
    cleared = []
    if any(k in applied for k in _LLM_ENDPOINT):
        supplied = {k for k in _LLM_KEYS if str(changes.get(k) or "").strip()}
        for k in _LLM_KEYS:
            if k not in supplied and os.environ.get(k):
                os.environ.pop(k, None)
                cleared.append(k)
        applied.extend(cleared)
    # provider/model/endpoint interact — re-resolve once after the whole batch so the
    # order fields arrive in can't leave the layer half-switched.
    if any(k.startswith("NAVI_LLM_") or k in ("ANTHROPIC_MODEL", "AWS_REGION") for k in applied):
        llm.set_provider(os.environ.get("NAVI_LLM_PROVIDER") or "")
    store_err = None
    if applied:
        try:
            config_store.note_set(applied)      # file mode → written to hounds.config.json
        except Exception as e:
            store_err = f"applied live, but could not write the config file: {e}"
    if applied:
        # /api/health is cached (30s) — drop it so the header chips reflect the change
        # immediately instead of lagging behind the Settings page.
        try:
            from core import health as _health
            _health.invalidate()
        except Exception as _e:
            _swallowed(_e)
    body, _ = status(p)
    body["applied"] = applied
    if rejected:
        body["rejected"] = rejected
        body["warning"] = ("Not saved: " + ", ".join(rejected) + " — that value looks like an API key. "
                           "Put keys in the API key field; the model box takes a model id (e.g. claude-haiku-4-5-20251001).")
    if invalid:
        body["invalid"] = invalid
        body["warning"] = ((body.get("warning") + " ") if body.get("warning") else "") + \
            "Not saved: " + " ".join(invalid.values())
    if refused:
        body["refused"] = refused
        body["needs_confirm"] = [k for k, why in refused.items() if "confirm" in why]
        body["warning"] = ((body.get("warning") + " ") if body.get("warning") else "") + \
            "Not saved: " + " ".join(refused.values())
    if cleared:
        body["cleared_keys"] = cleared
        body["warning"] = ((body.get("warning") + " ") if body.get("warning") else "") + \
            ("The model endpoint/provider changed, so the stored model key(s) were cleared ("
             + ", ".join(cleared) + ") — re-enter the key for the new endpoint.")
    body["persisted"] = bool(applied) and config_store.mode() == "file" and not store_err
    if store_err:
        body["store_error"] = store_err
    return body, 200


def db_checks(p):
    rows = []
    for t in _DB_TABLES:
        exists, n = False, 0
        try:
            exists = bool(db.scalar(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                (t["table"],), budget=0))
            if exists:
                n = int(db.scalar('SELECT count(*) FROM "%s"' % t["table"], budget=0) or 0)
        except Exception as _e:
            _swallowed(_e)
        rows.append({**t, "exists": exists, "rows": n, "populated": bool(exists and n > 0)})
    return {"ok": True, "tables": rows, "db_path": db.db_path()}, 200


def navi_start(p):
    r = cli_jobs.start_optimize() if p.get("optimize") else cli_jobs.start_update(p.get("kind"))
    return (r, 200) if r.get("ok") else (r, 400)


def navi_rebuild(p):
    """🧹 Rebuild navi.db: DROP + re-create assets and/or vulns, then pull N days fresh
    (`navi config update full|assets|vulns -rebuild --days N`). Wipes local navi.db rows
    only — nothing in Tenable changes — but it's destructive locally and every hound reads
    those tables, so it needs confirm === true AND a browser on this machine (loopback)."""
    if not gates.confirmed(p):
        return {"ok": False, "needs_confirm": True,
                "error": "Rebuilding drops navi.db's assets/vulns tables — send confirm: true"}, 400
    if not gates.client_is_loopback():
        return {"ok": False, "error": "A navi.db rebuild can only be started from this machine "
                "(a loopback browser)."}, 403
    r = cli_jobs.start_rebuild(p.get("tables", "both"), p.get("days", 90), bool(p.get("derived", True)),
                               hx=gates.flag(p, "hx_optimize"))
    return (r, 200) if r.get("ok") else (r, 400)


def hx_status(p):
    """⚡ Optimize for the Hounds — which hx_ indexes exist, stats / 'unordered' state, the
    estimate for the missing ones, free disk, navi jobs running. Read-only and cheap
    (catalog + sqlite_stat1 + MAX(rowid)); this is all the page does on open."""
    r = hx_optimize.status()
    return r, 200


def hx_optimize_run(p):
    """Build the Hounds' indexes on navi.db + ANALYZE + 'unordered' (a separate write
    connection). Takes navi.db's write lock for up to ~1–1.7 h at 420M vulns, so: confirm ===
    true AND a browser on this machine; refused while a navi job runs or on low disk."""
    if not gates.confirmed(p):
        return {"ok": False, "needs_confirm": True,
                "error": "Optimize writes indexes into navi.db and holds its write lock — send confirm: true"}, 400
    if not gates.client_is_loopback():
        return {"ok": False, "error": "Optimize can only be started from this machine (a loopback browser)."}, 403
    r = hx_optimize.run()
    return (r, 200) if r.get("ok") else (r, 409)


def hx_cancel(p):
    """Stop ⚡ Optimize: the index being built is rolled back, the ones before it are kept,
    and 'unordered' is still applied to any finished vulns index."""
    if not gates.client_is_loopback():
        return {"ok": False, "error": "Only a loopback browser can cancel Optimize."}, 403
    r = cli_jobs.cancel(p.get("job_id"))
    return (r, 200) if r.get("ok") else (r, 400)


def asset_delta(p):
    """navi.db assets vs Tenable's licensed count + stale assets (read-only)."""
    from core import asset_delta as ad
    return ad.delta(days=p.get("days", ad.DEFAULT_DAYS), live=p.get("live", True) is not False), 200


def navi_poll(p):
    return cli_jobs.poll(p.get("job_id"), p.get("since", 0)), 200


def navi_jobs(p):
    return {"ok": True, "jobs": cli_jobs.recent()}, 200


def reset_usage(p):
    llm.reset_usage()
    return {"ok": True, "usage": llm.usage()}, 200


def sla_get(p):
    """Current per-severity SLA day-thresholds + fixed-table readiness (drives Sköll)."""
    from core import sla as _sla
    return {"ok": True, "thresholds": _sla.thresholds(), "fixed": _sla.fixed_status(),
            "db_path": db.db_path()}, 200


def sla_set(p):
    """Overwrite the SLA thresholds via navi's own `config sla reset` (non-interactive
    flags). Not tenant-write-gated — it's a local navi.db config write."""
    from core import sla as _sla
    r = dict(navi_cli.set_sla(p.get("critical"), p.get("high"), p.get("medium"), p.get("low")))
    r["thresholds"] = _sla.thresholds()          # echo back what navi.db now holds
    r["fixed"] = _sla.fixed_status()
    if not r.get("ok") and not r.get("error"):
        r["error"] = "navi config sla reset did not complete — check the navi binary / cwd"
    return r, 200


def downloads_status(p):
    """Cheap, live: is Settings → Auto-approve downloads ON, and the registered sources.
    Pass id to also get that one source (what downloadsAutoApproved('<id>') reads)."""
    return downloads.status((p or {}).get("id") or None), 200


def _threat(extra=None, code=200):
    return {"ok": True, **threatdata.status(), **(extra or {})}, code


def threat_status(p):
    """The KEV catalog and KEV-to-ATT&CK mapping every specialist reads now. No network."""
    return _threat()


def threat_refresh(p):
    """Download both from CISA and MITRE's center and keep them. Needs the user's approval
    (approved:true from the button, or Auto-approve downloads); one failing leaves the other."""
    from core import kev, mitre
    if not downloads.allowed(p)[0]:
        return {"ok": False, "error": "approve the download first (approved: true)"}, 400
    before, notes = threatdata.versions(), []
    cat, src = kev.fetch_catalog(force=True)
    if src not in ("live", "mirror"):
        notes.append("the CISA KEV catalog could not be downloaded")
    elif kev.offline_catalog()[0].get("dateReleased") != cat.get("dateReleased"):
        notes.append("the KEV catalog was not kept: " + (kev.save_catalog(cat, src)[1] or "unknown reason"))
    rows, src = mitre.fetch_mapping()
    if src != "live":
        notes.append("the KEV-to-ATT&CK mapping could not be downloaded")
    elif mitre.best_mapping()[1]["source"] != "saved":
        notes.append("the mapping was not kept: it is not newer than the bundled one, or the folder is read-only")
    return _threat({"changed": threatdata.versions() != before, "notes": notes})


def _threat_edit(p, what):
    if not gates.client_is_loopback():
        return {"ok": False, "error": f"{what} can only be done from this machine (a loopback browser)."}, 403
    if not gates.confirmed(p):
        return {"ok": False, "needs_confirm": True, "error": f"{what} changes every specialist's threat data — send confirm: true"}, 400
    return None


def threat_upload(p):
    """Offline refresh: CISA's KEV JSON or a Mappings Explorer KEV JSON, told apart by content."""
    from core import kev, mitre
    bad = _threat_edit(p, "Uploading threat data")
    if bad:
        return bad
    text = str(p.get("text") or "")
    try:
        doc = json.loads(text)
        if isinstance(doc, dict) and isinstance(doc.get("vulnerabilities"), list):
            what = "KEV catalog"
            cat = kev._slim(doc)
            if not all(re.fullmatch(r"CVE-\d{4}-\d{3,}", str(v.get("cveID") or "")) for v in cat["vulnerabilities"]):
                raise ValueError("not CISA's KEV catalog")
            ok, why = kev.save_catalog(cat, "upload")
        elif isinstance(doc, dict) and isinstance(doc.get("mapping_objects"), list):
            what = "KEV-to-ATT&CK mapping"
            ok, why = mitre.save_mapping(*mitre.mapping_from_upload(text), "upload")
        else:
            raise ValueError("neither CISA's KEV catalog nor a Mappings Explorer KEV mapping")
    except (ValueError, TypeError, AttributeError, KeyError) as e:
        return {"ok": False, "error": f"not usable: {str(e)[:200]}"}, 400
    if not ok:
        return {"ok": False, "error": f"{what} not used: {why}"}, 400
    kev.forget()
    return _threat({"uploaded": what})


def threat_reset(p):
    """Back to the data this build ships with."""
    from core import kev
    bad = _threat_edit(p, "Resetting threat data")
    if bad:
        return bad
    gone = threatdata.reset()
    kev.forget()
    return _threat({"removed": gone})


def sbom(p):
    """Software bill of materials (read). installed=true → the versions present in THIS Python
    (navi-pro, the web framework, CPython…); otherwise the declared ranges committed in sbom/.
    format: cyclonedx (default) | spdx."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("_ens_sbom", os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "tools", "sbom.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    installed = (p or {}).get("installed") is True
    cdx = mod.cyclonedx(installed=installed)
    fmt = "spdx" if (p or {}).get("format") == "spdx" else "cyclonedx"
    doc = mod.spdx(cdx) if fmt == "spdx" else cdx
    ver = cdx["metadata"]["component"]["version"]
    name = "navi-ensemble-%s%s.%s.json" % (ver, "-installed" if installed else "", "spdx" if fmt == "spdx" else "cdx")
    return {"ok": True, "filename": name, "json": mod.dumps(doc), "version": ver,
            "components": len(cdx["components"]), "services": len(cdx["services"])}, 200


ACTIONS = {"threat_status": threat_status, "threat_refresh": threat_refresh, "threat_upload": threat_upload,
           "threat_reset": threat_reset, "status": status, "downloads": downloads_status, "sbom": sbom, "set_env": set_env, "config_mode": config_mode, "db_checks": db_checks,
           "navi_start": navi_start, "navi_poll": navi_poll, "navi_jobs": navi_jobs,
           "navi_rebuild": navi_rebuild, "asset_delta": asset_delta,
           "hx_status": hx_status, "hx_optimize": hx_optimize_run, "hx_cancel": hx_cancel,
           "reset_usage": reset_usage, "sla_get": sla_get, "sla_set": sla_set}
