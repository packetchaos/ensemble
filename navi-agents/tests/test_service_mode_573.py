"""Builds 573–577 — Workbench / Service: accounts, HTTPS, fixed port, roles. Starts real servers on loopback (needs the openssl CLI for a throwaway
certificate). Run: python3 tests/test_service_mode_573.py"""
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
TMP = tempfile.mkdtemp(prefix="svc573_")
for k in list(os.environ):
    if k.startswith(("NAVI_", "HOUNDS_", "ANTHROPIC_", "OPENAI_")) or k == "PORT":
        os.environ.pop(k)
os.environ.update({"HOUNDS_CONFIG": os.path.join(TMP, "cfg.json"), "NAVI_DB_PATH": os.path.join(TMP, "navi.db"),
                   "NAVI_CACHE_DIR": os.path.join(TMP, "c"), "NAVI_TAGLOG_DB": os.path.join(TMP, "t.db"),
                   "NAVI_CWD": TMP, "NAVI_JOB_LOG_DIR": os.path.join(TMP, "logs")})
import sqlite3  # noqa: E402
con = sqlite3.connect(os.environ["NAVI_DB_PATH"])
con.execute("CREATE TABLE assets(uuid TEXT, hostname TEXT)")
con.commit()
con.close()
BASE_ENV = dict(os.environ)
fails = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        fails.append(msg)


from core import accounts, launcher, navi_cli, security, service  # noqa: E402
from agents.settings import api as settings  # noqa: E402

CERT, KEY = os.path.join(TMP, "cert.pem"), os.path.join(TMP, "key.pem")
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", KEY, "-out", CERT, "-days", "2",
                "-subj", "/CN=localhost"], check=True, capture_output=True)
os.chmod(KEY, 0o600)


def H(**kw):
    d = {k.replace("_", "-").lower(): v for k, v in kw.items()}
    d.setdefault("host", "localhost:8000")
    return lambda k, default=None: d.get(k.lower(), default)


# ---- workbench: a proxied request is never the local operator -------------------------------------
J = {"Content_Type": "application/json"}
check(security.check("POST", "/api/a/b", H(**J), "127.0.0.1") is None, "workbench: a local browser needs no sign-in")
r = security.check("GET", "/api/health", H(X_Forwarded_For="10.9.9.9"), "127.0.0.1")
check(r and r[0] == 403, "workbench: a request with proxy headers is refused")
os.environ["HOUNDS_ALLOWED_HOSTS"] = "ensemble.corp"
r = security.check("POST", "/api/settings/set_env", H(host="ensemble.corp", **J), "127.0.0.1")
check(r and r[0] == 401, "the hole: a same-host proxy + allowed name, no token → 401 (was accepted)")
check(security.check("POST", "/api/a/b", H(**J), "127.0.0.1")[0] == 401, "…a forged Host: localhost doesn't get around it")
check("?token=" in security.startup_url(1), "…and the startup URL carries the token the local browser now needs")
for h in (H(host="ensemble.corp"), H(X_Forwarded_For="10.9.9.9")):
    check(not security.is_loopback_peer(security.client_peer("127.0.0.1", h)), "proxied → not this machine for the gates")
check(security.client_peer("127.0.0.1", H()) == "127.0.0.1", "a direct local browser still is")
os.environ.pop("HOUNDS_ALLOWED_HOSTS")

# ---- preflight ------------------------------------------------------------------------------------
S = {"HOUNDS_MODE": "service", "HOUNDS_TLS_CERT": CERT, "HOUNDS_TLS_KEY": KEY}


def errs(**kw):
    return " ".join(service.preflight(dict(S, **kw))[0])


check(not errs(), "certificate + key: good to start")
check(not errs(HOUNDS_TLS_CERT="", HOUNDS_TLS_KEY=""), "neither certificate nor proxy → self-signed (575)")
_which, service.shutil.which = service.shutil.which, lambda n: None
check("openssl" in errs(HOUNDS_TLS_CERT="", HOUNDS_TLS_KEY=""), "…refused when openssl isn't there to make it")
service.shutil.which = _which
check(not errs(HOUNDS_TLS_CERT="", HOUNDS_TLS_KEY="", HOUNDS_TRUSTED_PROXY="127.0.0.1"), "a named proxy counts as HTTPS")
check("both" in errs(HOUNDS_TLS_KEY=""), "certificate without key → refused")
check("can't be used" in errs(HOUNDS_TLS_KEY=CERT), "wrong key file → refused")
check("Trusted proxy" in errs(HOUNDS_TRUSTED_PROXY="0.0.0.0/0"), "trusting every address → refused")
check("Trusted proxy" in errs(HOUNDS_TRUSTED_PROXY="nope"), "bad proxy address → refused")
check("Port" in errs(PORT="99999") and "Listen address" in errs(HOUNDS_BIND="my-host"), "bad port / address → refused")
check("HOUNDS_MODE" in " ".join(service.preflight({"HOUNDS_MODE": "servise"})[0]), "a misspelt mode stops the start")

# ---- Settings -------------------------------------------------------------------------------------
def act(action, p, peer="127.0.0.1"):
    return launcher.dispatch("settings", action, p, peer=peer, http=True)


b, c = act("service_save", {"settings": S})
check(c == 400 and b.get("needs_confirm"), "saving needs a confirmation")
b, c = act("service_save", {"settings": S, "confirm": True}, peer="10.1.1.1")
check(c == 403, "…and this machine")
b, c = act("service_save", {"settings": dict(S, HOUNDS_TLS_KEY=""), "confirm": True})
check(c == 400 and not os.path.exists(service.path()), "a service that wouldn't start isn't saved")
with socket.socket() as s_:
    s_.bind(("127.0.0.1", 0))
    PORT = s_.getsockname()[1]
b, c = act("service_save", {"settings": dict(S, PORT=str(PORT)), "confirm": True})
check(c == 200 and b["new_account"]["username"] == "admin" and b["service"]["restart_needed"], "saved; the first admin's password is shown")
TEMP, ADMIN_PW, PW = b["new_account"]["password"], "correct horse battery 9", "a viewer password 1"
raw = open(service.path()).read() + open(accounts.path(), "rb").read().decode("latin-1")
check(TEMP not in raw, "no file holds the password")
check(all(stat.S_IMODE(os.stat(x).st_mode) == 0o600 for x in (service.path(), accounts.path())), "both files are 0600")
USERS = {}
for n_, r_ in (("vera", "viewer"), ("omar", "operator")):         # a workbench's local user can add people beforehand
    b2, c2 = act("account_save", {"username": n_, "role": r_})
    USERS[n_] = b2["password"]
check(act("account_save", {"username": "x", "role": "viewer"}, peer="10.1.1.1")[1] == 403, "a remote workbench user can't")
check(not service.enabled(), "a save doesn't change the running server")
b, c = act("service_save", {"settings": dict(S, PORT=str(PORT)), "confirm": True})
check(c == 200 and b["new_account"] is None and accounts.count() == 3, "saving again makes no second admin")

# ---- a real service over HTTPS --------------------------------------------------------------------
CTX = ssl.create_default_context(cafile=CERT)


def start(env=None, wait=True, args=("run.py",)):
    p = subprocess.Popen([sys.executable, "-u", *args], cwd=ROOT, env=dict(BASE_ENV, **(env or {})),
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
    t = time.time()
    while wait and time.time() - t < 30 and p.poll() is None:
        try:
            socket.create_connection(("127.0.0.1", PORT), 0.3).close()
            break
        except OSError:
            time.sleep(0.1)
    return p


def stop(p):
    import signal
    try:
        os.killpg(p.pid, signal.SIGTERM)
    except OSError:
        pass
    return p.communicate(timeout=10)[0]


def cookie(r):
    return (r.getheader("Set-Cookie") or "").split(";")[0]


def signin(name, pw, headers=None, tls=True):
    """Sign in, replacing a temporary password; returns the cookie."""
    st, js, r = req("POST", "/auth/login", {"username": name, "password": pw}, headers=headers, tls=tls)
    assert st == 200, (name, st, js)
    if js["must_change"]:
        new = ADMIN_PW if name == "admin" else PW
        st, js, r = req("POST", "/auth/password", {"current": pw, "new": new}, cookie(r), headers, tls)
        assert st == 200, (name, st, js)
    return cookie(r)


def req(method, path, body=None, tok=None, headers=None, tls=True):
    c = (http.client.HTTPSConnection("localhost", PORT, context=CTX, timeout=20) if tls
         else http.client.HTTPConnection("127.0.0.1", PORT, timeout=20))
    h = dict(headers or {})
    if tok:
        h["Cookie"] = tok
    if body is not None:
        h["Content-Type"] = "application/json"
    c.request(method, path, json.dumps(body) if body is not None else None, h)
    r = c.getresponse()
    data = r.read().decode("utf-8", "replace")
    c.close()
    try:
        js = json.loads(data)
    except ValueError:
        js = data
    return r.status, js, r


FWD = {"X-Forwarded-For": "10.9.9.9", "X-Forwarded-Proto": "https"}
srv = start()
try:
    st, body, _ = req("GET", "/")
    check(st == 401 and "Username" in body and 'data-step="in"' in body, "a page without a sign-in shows the sign-in page")
    check(req("GET", "/api/health")[0] == 401 and req("GET", "/static/console.js")[0] == 401, "everything needs a sign-in, from this machine too")
    check(req("GET", "/api/health", headers={"X-Hounds-Token": TEMP})[0] == 401, "shared tokens are gone")
    for bad in ({}, {"username": "admin"}, {"username": ["a"], "password": {"x": 1}}, [], "x", {"username": "admin' OR 1=1--", "password": "x"}):
        check(req("POST", "/auth/login", bad, headers={"X-Forwarded-For": "1.1.1.1"})[0] in (401, 429), "bad sign-in %r refused" % (bad,))
    stop(srv); srv = start()                     # clears the wrong-password counters
    check(req("POST", "/auth/login", {"username": "admin", "password": TEMP}, headers={"Origin": "https://evil.example"})[0] == 403, "cross-site sign-in refused")
    st, js, r = req("POST", "/auth/login", {"username": "Admin ", "password": TEMP})
    raw = r.getheader("Set-Cookie") or ""
    check(st == 200 and js["must_change"] and all(x in raw for x in ("HttpOnly", "SameSite=Strict", "Secure")), "first sign-in: Secure HttpOnly cookie, must change")
    ck = cookie(r)
    check(req("GET", "/api/health", tok=ck)[0] == 401 and req("POST", "/api/settings/account_list", {}, ck)[0] == 401
          and 'data-step="new"' in req("GET", "/", tok=ck)[1], "a temporary password opens nothing but the change form")
    for new, why in (("short", "too short"), ("a" * 20, "repeats"), ("my-admin-password", "has the username"), (TEMP, "the same")):
        check(req("POST", "/auth/password", {"current": TEMP, "new": new}, ck)[0] == 400, "new password refused: %s" % why)
    check(req("POST", "/auth/password", {"current": "wrong", "new": ADMIN_PW}, ck)[0] == 400, "…and with a wrong current one")
    ADMIN = signin("admin", TEMP)
    check(req("GET", "/", tok=ADMIN)[0] == 302 and req("GET", "/run", tok=ADMIN)[0] == 200 and req("GET", "/api/health", tok=ADMIN)[1]["user"] == {"username": "admin", "role": "admin"}, "then the console opens")
    check(req("GET", "/api/health", tok=ck)[0] == 401, "changing the password ended the other session")
    check(req("POST", "/auth/login", {"username": "admin", "password": TEMP})[0] == 401, "the temporary password is dead")
    VIEW, OPER = signin("vera", USERS["vera"]), signin("omar", USERS["omar"])
    ck2 = signin("vera", PW)
    req("POST", "/auth/logout", {}, ck2)
    check(req("GET", "/api/health", tok=ck2)[0] == 401 and req("GET", "/api/health", tok=VIEW)[0] == 200, "signing out ends that session on the server")
    check("Python" not in (req("GET", "/")[2].getheader("Server") or ""), "no Python version in the Server header")

    # admin anywhere; "this machine" = admin on a direct connection
    check(req("POST", "/api/settings/service_status", {}, ADMIN)[1].get("can_change") is True, "admin on this machine can change how it runs")
    check(req("POST", "/api/settings/service_status", {}, ADMIN, FWD)[1].get("can_change") is False
          and req("POST", "/api/settings/service_save", {"settings": S, "confirm": True}, ADMIN, FWD)[0] == 403, "…an admin through a proxy can't")
    check(req("POST", "/api/settings/account_list", {}, ADMIN, FWD)[0] == 200, "…but does manage accounts")
    check(req("POST", "/api/settings/service_status", {}, OPER)[1].get("can_change") is False, "an operator at this machine isn't the admin")

    # operators change things, not settings or accounts
    for path in ("settings/set_env", "settings/account_list", "settings/account_save", "settings/config_mode", "settings/account_audit", "settings/threat_reset"):
        check(req("POST", "/api/" + path, {"confirm": True}, OPER)[0] == 403, "operator: %s refused" % path)
    for path, p in (("dashboard/board_new", {"name": "t"}), ("explore/tag_retry", {"confirm": True}), ("cisakev/tag_due", {"confirm": True}), ("jobs/clear", {})):
        st, js, _ = req("POST", "/api/" + path, p, OPER, FWD)
        check(not (st in (401, 403) or (js or {}).get("remote_refused")), "operator, remote: %s reaches its own gates (%s)" % (path, st))

    # viewers read, and nothing else
    for path, p in (("settings/set_env", {"env": {"NAVI_CROWN_ACR": "9"}}), ("settings/account_list", {}), ("settings/account_ssh", {"username": "x"}), ("settings/account_save", {"username": "evil", "role": "admin"}),
                    ("settings/navi_start", {"kind": "assets"}), ("settings/sla_set", {"critical": 1}), ("settings/config_mode", {"mode": "ephemeral"}),
                    ("hub/release_start", {}), ("hub/pc_put", {"key": "x", "entry": {}}), ("hub/trust", {"confirm": True}),
                    ("dashboard/board_save", {}), ("alert/save", {}), ("contract/load", {}), ("cisakev/run", {"confirm": True}),
                    ("explore/sql_save", {}), ("c2/command", {}), ("explore/tag_retry", {}), ("jobs/clear", {}), ("jobs/cancel", {"job_id": 1}),
                    ("profile/clear", {})):
        check(req("POST", "/api/" + path, p, VIEW)[0] == 403, "viewer: %s refused" % path)
    for path in ("settings/status", "settings/db_checks", "hub/roster", "hub/pc_list", "explore/tag_jobs", "contract/list"):
        st, body, _ = req("POST", "/api/" + path, {}, VIEW)
        check(st == 200, "viewer: %s works (%s)" % (path, st))
    st, body, _ = req("POST", "/api/settings/set_env", {"env": {"NAVI_CROWN_ACR": "9"}}, ADMIN)
    check(st == 200 and body.get("applied") == ["NAVI_CROWN_ACR"], "admin: settings can be changed")
    st, body, _ = req("POST", "/api/settings/set_env", {"env": {"NAVI_REMOTE_CODE_EXECUTION": "1"}, "confirm": True}, ADMIN)
    check("NAVI_REMOTE_CODE_EXECUTION" in body.get("refused", {}), "remote execution can't be turned on, even by the admin")

    # one silent client must not block the others (the TLS handshake is off the accept loop)
    idle = socket.create_connection(("127.0.0.1", PORT))
    t = time.time()
    check(req("GET", "/api/health", tok=VIEW)[0] == 200 and time.time() - t < 5, "a client that never speaks TLS doesn't block others")
    idle.close()
    flood = [socket.create_connection(("127.0.0.1", PORT), 5) for _ in range(service.MAX_PER_CLIENT + 30)]
    time.sleep(1)
    dead = 0
    for s_ in flood:
        s_.settimeout(0.05)
        try:
            dead += s_.recv(1) == b""
        except OSError:
            pass
        s_.close()
    check(dead >= 30, "576: one address can't hold unlimited connections (%d refused)" % dead)
    time.sleep(1)
    check(req("GET", "/api/health", tok=VIEW)[0] == 200, "576: …and the slots come back")

    # changes to an account apply to its next request
    ids = {u["username"]: u["id"] for u in req("POST", "/api/settings/account_list", {}, ADMIN)[1]["users"]}
    A = lambda act_, **p: req("POST", "/api/settings/" + act_, p, ADMIN)
    check(A("account_save", id=ids["omar"], role="viewer")[0] == 200 and req("GET", "/api/health", tok=OPER)[0] == 401, "a role change ends the sessions")
    OPER = signin("omar", PW)
    check(req("POST", "/api/dashboard/board_new", {"name": "t"}, OPER)[0] == 403, "…and the new role applies")
    A("account_save", id=ids["omar"], disabled=True)
    check(req("GET", "/api/health", tok=OPER)[0] == 401 and req("POST", "/auth/login", {"username": "omar", "password": PW})[0] == 401, "a disabled account is out at once")
    for p in ({"role": "viewer"}, {"disabled": True}):
        check(A("account_save", id=ids["admin"], **p)[0] == 400, "an admin can't lock themself out: %s" % p)
    check(A("account_delete", id=ids["admin"], confirm=True)[0] == 400, "…or delete themself")
    st, js, _ = A("account_reset", id=ids["vera"], confirm=True)
    check(st == 200 and req("GET", "/api/health", tok=VIEW)[0] == 401, "a reset signs the person out")
    PW = "another viewer pass 2"
    VIEW = signin("vera", js["password"])
    st, js, _ = A("account_audit")
    ev = [(x["username"], x["event"], x["ok"]) for x in js["rows"]]
    for want in (("vera", "sign-in", 1), ("omar", "cisakev.tag_due", 0), ("omar", "settings.set_env", 0), ("admin", "account.change", 1),
                 ("admin", "settings.set_env", 1), ("vera", "settings.account_save", 0), ("workbench", "account.create", 1), ("omar", "sign-in", 0)):
        check(want in ev, "audit log has %s" % (want,))
    blob = json.dumps(js)
    check(not any(x in blob for x in (PW, ADMIN_PW, TEMP)), "…and no password")
    check(A("account_audit", csv=True)[1]["csv"].count("\n") == js["total"] + 1, "the CSV has every row")

    p2 = start(wait=False)
    out = p2.communicate(timeout=30)[0]
    check(p2.returncode and "keeps its port" in out, "a busy port stops the start instead of moving")
finally:
    out = stop(srv)
check("running as a service" in out and not any(x in out for x in (PW, ADMIN_PW, VIEW.split("=")[1])), "nothing secret in the server's output")
check("vera signed in from 127.0.0.1" in out and "sign-in refused for omar from 127.0.0.1" in out, "576: sign-ins and refusals are logged")
srv = start()
try:
    check(req("GET", "/api/health", tok=VIEW)[0] == 401 and signin("vera", PW), "a restart ends sessions; the accounts stay")
    # guessing is slowed down
    codes = [req("POST", "/auth/login", {"username": "vera", "password": "guess"})[0] for _ in range(service.TRIES + 1)]
    check(codes == [401] * service.TRIES + [429], "five wrong passwords, then a wait %s" % codes)
    check(req("POST", "/auth/login", {"username": "vera", "password": PW})[0] == 429, "…even with the right one")
    check(req("POST", "/auth/login", {"username": "admin", "password": ADMIN_PW})[0] == 200, "…without locking out anyone else")
finally:
    stop(srv)

# ---- behind a proxy, plain HTTP on loopback -------------------------------------------------------
PX = {"HOUNDS_MODE": "service", "HOUNDS_BIND": "127.0.0.1", "PORT": str(PORT), "HOUNDS_TLS_CERT": "", "HOUNDS_TLS_KEY": "",
      "HOUNDS_TRUSTED_PROXY": "127.0.0.1", "HOUNDS_ALLOWED_HOSTS": "ensemble.corp"}
srv = start(PX)
try:
    h = dict(FWD, Host="ensemble.corp")
    check(req("GET", "/api/health", headers=h, tls=False)[0] == 401, "proxy: no token → 401")
    VIEW, ADMIN = signin("vera", PW, h, False), signin("admin", ADMIN_PW, h, False)
    check(req("GET", "/api/health", tok=VIEW, headers=h, tls=False)[0] == 200, "proxy: signed in → 200")
    check(req("GET", "/api/health", tok=VIEW, headers=dict(h, **{"X-Forwarded-Proto": "http"}), tls=False)[0] == 403, "proxy: plain HTTP outside → 403")
    check(req("POST", "/api/settings/service_save", {"settings": S, "confirm": True}, ADMIN, h, tls=False)[0] == 403, "proxy: an admin isn't this machine")
    check("Secure" in req("POST", "/auth/login", {"username": "vera", "password": PW}, headers=h, tls=False)[2].getheader("Set-Cookie"), "proxy: Secure cookie")
    nohdr = {"Host": "ensemble.corp"}        # nginx with no proxy_set_header for X-Forwarded-*
    check(req("POST", "/api/settings/set_env", {"env": {}}, VIEW, nohdr, tls=False)[0] == 403, "a proxy that hides itself can't make a viewer the admin")
    ips = {x["ip"] for x in req("POST", "/api/settings/account_audit", {"q": "sign-in"}, ADMIN, h, tls=False)[1]["rows"]}
    check("10.9.9.9" in ips, "the audit log has the person's address, not the proxy's")
    spoof = dict(h, **{"X-Forwarded-For": "6.6.6.6, 10.9.9.8"})
    req("POST", "/auth/login", {"username": "zed", "password": "x"}, headers=spoof, tls=False)
    rows = req("POST", "/api/settings/account_audit", {"q": "zed"}, ADMIN, h, tls=False)[1]["rows"]
    check(rows and rows[0]["ip"] == "10.9.9.8", "a made-up X-Forwarded-For entry isn't believed")
finally:
    stop(srv)
os.environ.update(PX)
vera = accounts.by_name("vera")
big = H(Cookie="ensemble_session=" + service._new_session(vera["id"], vera["auth_ver"]), X_Forwarded_Proto="https", Content_Length=str(service.VIEWER_MAX_BODY + 1), **J)
check((service.check("POST", "/api/explore/run_sql", big, "127.0.0.1") or (0,))[0] == 413, "576: viewer bodies are capped")
check(service.check("GET", "/api/health", H(), "10.0.0.7")[0] == 403, "proxy mode: a direct connection from elsewhere → 403")

# ---- in-process rules -----------------------------------------------------------------------------
os.environ.update({"NAVI_ALLOW_WRITES": "1", "NAVI_REMOTE_CODE_EXECUTION": "1", "HOUNDS_REMOTE_WRITES": "1"})
check(not navi_cli.rce_enabled() and "service mode" in navi_cli.rce_gate_reason(), "remote execution is off in service mode")
b, c = launcher.dispatch("acr", "apply", {"confirm": True}, peer="?@10.0.0.7", http=True)
check(c == 403 and b.get("read_only"), "no account → treated as a viewer, whatever HOUNDS_REMOTE_WRITES says")
os.environ["HOUNDS_MODE"] = "workbench"
check(navi_cli.rce_enabled(), "a workbench keeps its own gates")
for k in ("NAVI_ALLOW_WRITES", "NAVI_REMOTE_CODE_EXECUTION", "HOUNDS_REMOTE_WRITES"):
    os.environ.pop(k)

# every deployed action: what the MCP calls a write, a viewer can't do (except the listed reads)
os.environ["HOUNDS_MODE"] = "service"
leaks = [(a, x) for a, acts in launcher.DISPATCH.items() for x in acts
         if (x in launcher.DESTRUCTIVE or x in launcher._MUTATING) and not (x == "load")
         and launcher.viewer_refusal(a, x, {}) is None and (a, x) not in launcher._VIEWER_READS]
check(not leaks, "no declared write is open to viewers %s" % leaks)

# ---- starting without what it needs ---------------------------------------------------------------
E2 = {"HOUNDS_CONFIG": os.path.join(TMP, "two", "cfg.json"), "HOUNDS_MODE": "service", "PORT": str(PORT)}
os.makedirs(os.path.join(TMP, "two"))
p = start(E2, wait=False)
out = p.communicate(timeout=30)[0]
check(p.returncode and "run.py users" in out and "Temporary" not in out, "no accounts and no terminal: refuses rather than logging a password")


def cli(*a):
    p_ = subprocess.run([sys.executable, "run.py", "users", *a], cwd=ROOT, env=dict(BASE_ENV, **E2), capture_output=True, text=True)
    return p_.returncode, p_.stdout


rc, out = cli()
check(rc == 0 and re.search(r"Account  admin\n  Temporary password  \S{20,}", out), "`run.py users` makes the first admin")
check("Temporary password  " not in cli()[1], "…once")
check(cli("add", "zoe", "operator")[0] == 0 and cli("add", "zoe", "operator")[0] == 1 and cli("add", "a b", "admin")[0] == 1, "`users add`")
check("Temporary password  " in cli("reset", "admin")[1] and cli("nope")[0] == 2, "`users reset` is the way back in")

# ---- 575: the console's own certificate --------------------------------------------------------------
E2["HOUNDS_ALLOWED_HOSTS"] = "ensemble.corp, bad name\nx"
OWN = os.path.join(TMP, "two", "hounds.tls")


def fp_served():
    with socket.create_connection(("127.0.0.1", PORT), 10) as raw_:
        with ssl._create_unverified_context().wrap_socket(raw_) as t_:
            import hashlib
            return hashlib.sha256(t_.getpeercert(True)).hexdigest().upper()


srv = start(E2)
try:
    f1 = fp_served()
    CTX = ssl.create_default_context(cafile=os.path.join(OWN, "cert.pem"))
    check(req("GET", "/api/health")[0] == 401, "self-signed: serves HTTPS, valid for localhost")
finally:
    out = stop(srv)
check(f1 in out.replace(":", ""), "startup prints the served certificate's fingerprint")
check(stat.S_IMODE(os.stat(os.path.join(OWN, "key.pem")).st_mode) == 0o600, "its key is 0600")
names = json.load(open(os.path.join(OWN, "about.json")))["names"]
check("DNS:ensemble.corp" in names and not any("bad" in n for n in names), "it covers the allowed names; junk is left out")
srv = start(E2)
try:
    check(fp_served() == f1, "kept across restarts")
finally:
    stop(srv)
E2["HOUNDS_ALLOWED_HOSTS"] = "ensemble.corp,other.corp"
srv = start(E2)
try:
    check(fp_served() != f1, "remade when a name is added")
finally:
    stop(srv)
tracked = subprocess.run(["git", "ls-files", "*.pem", "*.key"], cwd=ROOT, capture_output=True, text=True).stdout
check(not tracked.strip(), "no certificate or key is shipped in the repo")

# ---- 576: security sweep ----------------------------------------------------------------------------
os.environ["HOUNDS_MODE"] = "workbench"
os.environ["HOUNDS_BIND"] = "0.0.0.0"
for bad in ("api/settings/status", "", None):
    check((security.check("POST", bad, H(**J), "10.0.0.7") or (0,))[0] == 400, "LAN workbench: path %r can't skip the token" % (bad,))
os.environ["HOUNDS_MODE"] = "service"
E3 = {"HOUNDS_CONFIG": os.path.join(TMP, "three", "cfg.json"), "PORT": str(PORT)}
os.makedirs(os.path.join(TMP, "three"))
f3 = os.path.join(TMP, "three", "hounds.service.json")
for text, mode, what in (("{bad", 0o600, "damaged"), ('{"settings": {"HOUNDS_MODE": "service"}}', 0o666, "writable by others")):
    with open(f3, "w") as f_:
        f_.write(text)
    os.chmod(f3, mode)
    p = start(E3, wait=False)
    try:
        out = p.communicate(timeout=30)[0]
    except subprocess.TimeoutExpired:
        out = stop(p)
    check(p.returncode == 1 and "did not start" in out, "service file %s: no fallback to a console without sign-in" % what)
srv = start(dict(E3, HOUNDS_MODE="workbench"))
check(srv.poll() is None, "…HOUNDS_MODE=workbench in the shell overrides it")
stop(srv)
for t_, v_ in (("-h", ""), ("10.0.0.1", "--output /tmp/x"), ("10.0.0.1", "-software --x"), ("a b", "")):
    check("listed views" in navi_cli.explore_uuid(t_, v_).get("message", ""), "navi flags from the browser refused: %r %r" % (t_, v_))
check("listed views" not in navi_cli.explore_uuid("10.0.0.1", "--plugin 19506").get("message", ""), "the page's own views still run")
with open(os.path.join(ROOT, "tests", "fixtures", "viewer_actions.json"), encoding="utf-8") as f_:
    reviewed = {tuple(x.split(".", 1)) for x in json.load(f_)}
opened = {(a, x) for a, acts in launcher.DISPATCH.items() for x in acts if launcher.viewer_refusal(a, x, {}) is None}
check(opened == reviewed, "every action open to viewers was reviewed. New: %s Gone: %s — a read? then add it to "
      "tests/fixtures/viewer_actions.json; else to launcher._VIEWER_DENY" % (sorted(opened - reviewed), sorted(reviewed - opened)))

# ---- page -----------------------------------------------------------------------------------------
page = open(os.path.join(ROOT, "web", "settings.html"), encoding="utf-8").read()
check('id="secServer" data-g="safety"' in page and "service_save" in page, "Settings has the card")
check(page.index('id="svFlash"') < page.index('id="svModes"') and "Not saved" in page, "574: a refused save is reported beside the Save button")
shutil.rmtree(TMP, ignore_errors=True)
print()
print("%d failure(s)" % len(fails) if fails else "ALL PASS")
sys.exit(1 if fails else 0)
