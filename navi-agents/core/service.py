"""Workbench or Service — how this console runs (build 573).

  workbench  (default) one person, this machine: 127.0.0.1, no sign-in, next free port.
  service    a shared console on the network. Everyone signs in with their own account
             (core/accounts.py: viewer / operator / admin), always over HTTPS (your certificate, a
             reverse proxy you name, or — with neither set — a self-signed certificate this console
             makes for itself, never one shipped in the repo). The port is fixed and remote
             execution is off.

A sign-in is a random session id in an HttpOnly cookie, kept in memory: signing out, 12 idle hours,
7 days, a changed password or role, disabling the account, or a restart ends it.

"This machine" (gates.client_is_loopback — opening a write gate, changing how the console runs …) is
an ADMIN on a direct loopback connection without proxy headers. The peer address alone proves nothing:
behind a same-host reverse proxy EVERY user's is 127.0.0.1.

Settings come from the environment, .env or that file (Settings → Where the console runs). The
shell wins over the file; the file wins over .env. They are read at start: a save never changes a
running server. `preflight()` refuses to start a service that isn't safe, instead of degrading.
"""
from core.errors import swallowed as _swallowed  # no silent excepts
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer

FIELDS = ("HOUNDS_MODE", "HOUNDS_BIND", "PORT", "HOUNDS_ALLOWED_HOSTS",
          "HOUNDS_TLS_CERT", "HOUNDS_TLS_KEY", "HOUNDS_TRUSTED_PROXY")
MODES = ("workbench", "service")
COOKIE = "ensemble_session"
COOKIE_DAYS = 7
IDLE_S = 12 * 3600
TRIES, BLOCK_S, BLOCK_MAX_S = 5, 60, 900          # wrong passwords before a wait, doubling up to 15 min
MAX_SESSIONS = 5000
MAX_CONNECTIONS = 400                            # all clients
MAX_PER_CLIENT = 100                             # one address (a proxy is many people: not counted)
SIGNED_OUT_TIMEOUT = 15.0                        # an unauthenticated client may stall this long
VIEWER_MAX_BODY = 2 * 1024 * 1024                # viewers don't save page-cache entries
HANDSHAKE_TIMEOUT = 10.0
_LOCK = threading.Lock()
_SESSIONS = {}                                   # sha256(session id) → {uid, ver, exp, seen}
_FAILS = {}                                      # (username | None, ip) → [count, blocked until, last]
_LOG = {"minute": 0, "n": 0}
_BOOT = {"done": False, "error": None, "shell": set()}


# --------------------------------------------------------------------------- #
#  the file
# --------------------------------------------------------------------------- #
def path() -> str:
    p = (os.environ.get("HOUNDS_SERVICE_FILE") or "").strip()
    if p:
        return os.path.abspath(os.path.expanduser(p))
    from core import config_store
    return os.path.join(os.path.dirname(config_store.path()), "hounds.service.json")


def _read() -> dict:
    try:
        with open(path(), encoding="utf-8") as f:
            doc = json.load(f)
    except FileNotFoundError:
        return {}
    if not isinstance(doc, dict):
        raise ValueError("not a JSON object")
    return doc


def _write(doc):
    from core import security
    p = path()
    tmp = p + ".tmp"
    with security.private_open(tmp, encoding="utf-8") as f:
        json.dump(doc, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp, p)


def file_problem(p) -> str:
    """A file that decides who may sign in must be this server's own: someone else could turn
    sign-in off, or plant an account."""
    try:
        st = os.lstat(p)
    except OSError:
        return ""
    if hasattr(os, "geteuid"):
        if st.st_uid != os.geteuid():
            return "%s is owned by another user" % p
        if st.st_mode & 0o022:
            return "%s can be written by other users — chmod 600 it" % p
    return ""


def bootstrap():
    """Apply the saved mode to os.environ. Runs once, on the first `core` import."""
    if _BOOT["done"]:
        return
    _BOOT["done"] = True
    from core import config_store
    soft = {k for v in ("HOUNDS_DOTENV_KEYS", "HOUNDS_DEFAULT_KEYS")
            for k in (os.environ.get(v) or "").split(",") if k}
    _BOOT["shell"] = {k for k in FIELDS if k in os.environ and k not in soft}
    if config_store.disabled():                  # HOUNDS_CONFIG=off: settings from env / .env only
        return
    try:
        bad = file_problem(path())                    # someone else could turn sign-in off in it
        if bad:
            raise ValueError(bad)
        saved = _read().get("settings") or {}
        if not isinstance(saved, dict):
            raise ValueError("settings is not an object")
    except Exception as e:
        _BOOT["error"] = "could not read %s: %s" % (path(), e)
        return
    if saved.get("HOUNDS_MODE") and "HOUNDS_MODE" not in _BOOT["shell"]:
        os.environ["HOUNDS_MODE"] = str(saved["HOUNDS_MODE"])
    if enabled():                                # a saved address never opens a workbench
        for k in FIELDS[1:]:
            if k not in _BOOT["shell"] and saved.get(k):
                os.environ[k] = str(saved[k])


# --------------------------------------------------------------------------- #
#  what is configured
# --------------------------------------------------------------------------- #
def _mode_raw(env=None) -> str:
    return str((os.environ if env is None else env).get("HOUNDS_MODE") or "").strip().lower()


def enabled() -> bool:
    return _mode_raw() == "service"


def _proxies(env=None):
    """HOUNDS_TRUSTED_PROXY → networks. Raises ValueError on a bad entry."""
    raw = str((os.environ if env is None else env).get("HOUNDS_TRUSTED_PROXY") or "")
    out = []
    for part in raw.split(","):
        part = part.strip()
        if part:
            n = ipaddress.ip_network(part, strict=False)
            if n.prefixlen == 0:
                raise ValueError("%s trusts every address" % part)
            out.append(n)
    return out


def _tls_paths(env=None):
    env = os.environ if env is None else env
    return (str(env.get("HOUNDS_TLS_CERT") or "").strip(), str(env.get("HOUNDS_TLS_KEY") or "").strip())


def start_problem() -> str:
    """A saved mode we can't read may have been "service": never fall back to a console without
    sign-in. HOUNDS_MODE in the shell decides instead."""
    if _BOOT["error"] and "HOUNDS_MODE" not in _BOOT["shell"]:
        return ("%s. Fix or remove that file, or choose for this start with HOUNDS_MODE=workbench." % _BOOT["error"])
    return ""


def self_signed(env=None) -> bool:
    """Neither a certificate nor a proxy is configured: use this console's own certificate."""
    env = os.environ if env is None else env
    return not any(_tls_paths(env)) and not str(env.get("HOUNDS_TRUSTED_PROXY") or "").strip()


def tls_on() -> bool:
    return enabled() and (self_signed() or all(_tls_paths()))


# --------------------------------------------------------------------------- #
#  the self-signed certificate
# --------------------------------------------------------------------------- #
CERT_DAYS = 825                                  # the longest macOS / iOS accept
RENEW_DAYS = 30
_NAME = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")


def _own_files():
    d = os.path.join(os.path.dirname(path()), "hounds.tls")
    return os.path.join(d, "cert.pem"), os.path.join(d, "key.pem"), os.path.join(d, "about.json")


def _cert_names(env):
    """What the certificate is for: localhost, this machine's name, the bound address and
    HOUNDS_ALLOWED_HOSTS."""
    raw = ["localhost", "127.0.0.1", "::1", socket.gethostname(), str(env.get("HOUNDS_BIND") or "")]
    raw += str(env.get("HOUNDS_ALLOWED_HOSTS") or "").split(",")
    out = set()
    for n in raw:
        n = n.strip().strip("[]").lower().rstrip(".")
        try:
            ip = ipaddress.ip_address(n)
            if not ip.is_unspecified:
                out.add("IP:%s" % ip)
        except ValueError:
            if _NAME.match(n):
                out.add("DNS:%s" % n)
    return sorted(out)


def _own_cert_ok(env) -> bool:
    cert, key, about = _own_files()
    try:
        with open(about, encoding="utf-8") as f:
            a = json.load(f)
        _context(cert, key)
        return a["expires"] > time.time() + RENEW_DAYS * 86400 and set(_cert_names(env)) <= set(a["names"])
    except (OSError, ValueError, KeyError, TypeError):
        return False


def ensure_cert(env=None):
    """Make this console's certificate when there's none, it's about to expire, or it lacks a name
    people now use. Kept otherwise, so a browser that accepted it isn't asked again. Raises OSError."""
    env = os.environ if env is None else env
    if not self_signed(env) or _own_cert_ok(env):
        return
    exe = shutil.which("openssl")
    if not exe:
        raise OSError(NO_OPENSSL)
    names = _cert_names(env)
    cert, key, about = _own_files()
    os.makedirs(os.path.dirname(cert), mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ens-tls-") as tmp:      # 0700
        cfg, c, k = (os.path.join(tmp, n) for n in ("cfg", "c.pem", "k.pem"))
        with open(cfg, "w", encoding="ascii") as f:   # a config file: older LibreSSL (macOS) has no -addext
            f.write("[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=navi Ensemble\n[v3]\n"
                    "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                    "extendedKeyUsage=serverAuth\nsubjectAltName=%s\n" % ",".join(names))
        try:
            r = subprocess.run([exe, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", str(CERT_DAYS),
                                "-config", cfg, "-keyout", k, "-out", c],
                               capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise OSError("openssl took too long to make the certificate") from None
        if r.returncode:
            raise OSError("openssl could not make the certificate: %s" % (r.stderr or "").strip()[-300:])
        _context(c, k)
        from core import security
        info = json.dumps({"names": names, "expires": time.time() + CERT_DAYS * 86400})
        for src, dst in ((k, key), (c, cert)):
            with open(src, encoding="ascii") as f, security.private_open(dst + ".tmp") as o:
                o.write(f.read())
        with security.private_open(about + ".tmp") as o:
            o.write(info)
        for dst in (key, cert, about):
            os.replace(dst + ".tmp", dst)


NO_OPENSSL = ("The self-signed certificate is made with openssl, which isn't on this machine. Install it, or give "
              "a certificate and key.")


def fingerprint() -> str:
    """SHA-256 of the self-signed certificate, as browsers show it. '' when there's none."""
    try:
        with open(_own_files()[0], encoding="ascii") as f:
            h = hashlib.sha256(ssl.PEM_cert_to_DER_cert(f.read())).hexdigest().upper()
        return ":".join(h[i:i + 2] for i in range(0, 64, 2))
    except (OSError, ValueError):
        return ""


def _context(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.options |= getattr(ssl, "OP_NO_RENEGOTIATION", 0)
    ctx.load_cert_chain(cert, key, password=lambda: "")      # never prompt on the terminal
    return ctx


def preflight(env=None):
    """(errors, warnings) for running as a service with these settings. Errors stop the start."""
    from core import security
    env = os.environ if env is None else env
    err, warn = [], []
    mode = _mode_raw(env)
    if mode not in ("",) + MODES:
        err.append("HOUNDS_MODE must be workbench or service (it is %r)." % mode)
    if mode != "service":
        return err, warn
    if _BOOT["error"]:
        err.append(_BOOT["error"])
    from core import accounts
    bad = accounts.problem()
    if bad:
        err.append(bad + ".")
    bad = file_problem(path())
    if bad:
        err.append(bad + ".")
    bind = str(env.get("HOUNDS_BIND") or "").strip() or security.DEFAULT_BIND
    if bind != "localhost":
        try:
            ipaddress.ip_address(bind)
        except ValueError:
            err.append("Listen address must be an IP address on this machine, or 0.0.0.0 for all of them.")
    port = str(env.get("PORT") or "8000").strip()
    if not (port.isascii() and port.isdigit() and 1 <= int(port) <= 65535):
        err.append("Port must be a number from 1 to 65535.")
    proxies = []
    try:
        proxies = _proxies(env)
    except ValueError as e:
        err.append("Trusted proxy must be IP addresses or networks: %s." % e)
    if any(n.num_addresses > 256 for n in proxies):
        warn.append("HOUNDS_TRUSTED_PROXY covers a large network. Every machine in it can claim to be the HTTPS "
                    "proxy — name the proxy's own address.")
    cert, key = _tls_paths(env)
    if bool(cert) != bool(key):
        err.append("HTTPS needs both the certificate and its private key.")
    elif cert:
        try:
            _context(cert, key)
        except (OSError, ValueError) as e:       # ssl.SSLError is an OSError
            err.append("The certificate or key can't be used: %s." % (getattr(e, "strerror", None) or e))
        else:
            try:
                if os.name == "posix" and os.stat(key).st_mode & 0o044:
                    warn.append("The private key can be read by other users on this machine (chmod 600 it).")
            except OSError as e:
                _swallowed(e)
    elif self_signed(env) and not shutil.which("openssl") and not _own_cert_ok(env):
        err.append(NO_OPENSSL)
    if proxies and not str(env.get("HOUNDS_ALLOWED_HOSTS") or "").strip():
        warn.append("Add the name people type to HOUNDS_ALLOWED_HOSTS, or requests through the proxy get a 403.")
    if not proxies and security._is_loopback_ip(bind):
        warn.append("Listening on %s: only this machine can connect. Set a network address to share it." % bind)
    if str(env.get("HOUNDS_REMOTE_WRITES") or "").strip().lower() in ("1", "true", "yes", "on"):
        warn.append("HOUNDS_REMOTE_WRITES is ignored in service mode: each account's role decides.")
    return err, warn


def save_settings(values):
    with _LOCK:
        doc = _read()
        doc.pop("tokens", None)                  # builds 573–576 signed in with shared tokens
        doc.update(version=1, settings={k: str(values[k]) for k in FIELDS if values.get(k)})
        _write(doc)


def _hash(tok) -> str:
    return hashlib.sha256(str(tok).encode("utf-8", "replace")).hexdigest()


# --------------------------------------------------------------------------- #
#  who is asking
# --------------------------------------------------------------------------- #
def direct_local(peer, get_header) -> bool:
    """This machine, not through a proxy."""
    from core import security
    if not peer or security.forwarded(get_header):
        return False
    # bound to one address, a local browser's own peer address is that address
    return security.is_loopback_peer(peer) or peer == security.bind_host()


def _session_id(get_header):
    from core import security
    return security.parse_cookies(get_header("Cookie")).get(COOKIE) or ""


def identity(get_header, peer):
    """Who is signed in on this request: {id, username, role, must_change, local, ip}, or None.
    The account is read every time, so a change to it applies to the very next request."""
    from core import accounts
    sid = _session_id(get_header)
    k = _hash(sid) if sid else None
    s, now = _SESSIONS.get(k) if k else None, time.time()
    if not s:
        return None
    u = accounts.by_id(s["uid"])
    if not u or u["disabled"] or u["auth_ver"] != s["ver"] or s["exp"] < now or s["seen"] + IDLE_S < now:
        _SESSIONS.pop(k, None)
        return None
    s["seen"] = now
    return {"id": u["id"], "username": u["username"], "display_name": u["display_name"], "role": u["role"],
            "must_change": bool(u["must_change"]), "ip": client_ip(peer, get_header),
            "local": u["role"] == "admin" and direct_local(peer, get_header)}


def _new_session(uid, ver) -> str:
    sid, now = secrets.token_urlsafe(32), time.time()
    with _LOCK:
        if len(_SESSIONS) >= MAX_SESSIONS:       # drop the ones used longest ago
            for k, _v in sorted(list(_SESSIONS.items()), key=lambda kv: kv[1]["seen"])[:max(1, MAX_SESSIONS // 10)]:
                _SESSIONS.pop(k, None)
        _SESSIONS[_hash(sid)] = {"uid": uid, "ver": ver, "exp": now + COOKIE_DAYS * 86400, "seen": now}
    return sid


def client_ip(peer, get_header) -> str:
    """The address to log and to count wrong passwords against. X-Forwarded-For only counts from
    the proxy we were told about, and only its last entry (the one that proxy wrote)."""
    if _via_proxy(peer):
        last = (get_header("X-Forwarded-For") or "").split(",")[-1].strip()
        try:
            return str(ipaddress.ip_address(last))
        except ValueError:
            pass
    return str(peer or "?")


# wrong passwords: counted per (account, address) and per address, so guessing is slowed down
# without letting a stranger lock someone else out from everywhere
def _wait_s(name, ip) -> int:
    now = time.time()
    return int(max(0, *(_FAILS.get(k, (0, 0, 0))[1] - now for k in ((name, ip), (None, ip))))) if _FAILS else 0


def _failed(name, ip):
    now = time.time()
    with _LOCK:
        if len(_FAILS) > 10000:
            for k in [k for k, v in _FAILS.items() if v[2] + BLOCK_MAX_S < now] or list(_FAILS)[:1000]:
                _FAILS.pop(k, None)
        for k, tries in (((name, ip), TRIES), ((None, ip), TRIES * 6)):     # an office shares one address
            f = _FAILS.get(k)
            if not f or f[2] + 2 * BLOCK_MAX_S < now:
                f = _FAILS[k] = [0, 0, now]
            f[0] += 1
            f[2] = now
            if f[0] >= tries:
                f[1] = now + min(BLOCK_MAX_S, BLOCK_S * 2 ** min(10, f[0] - tries))


def _note(what, ip):
    """One line per sign-in in the server's output (at most 60 a minute; never a password)."""
    m = int(time.time() // 60)
    if _LOG["minute"] != m:
        _LOG.update(minute=m, n=0)
    _LOG["n"] += 1
    if _LOG["n"] > 60:
        return
    print("%s  %s from %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), what, ip), flush=True)


def _via_proxy(peer) -> bool:
    try:
        ip = ipaddress.ip_address(str(peer or "").split("%")[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        return any(ip in n for n in _proxies())
    except ValueError:
        return False


def _proto(get_header) -> str:
    return (get_header("X-Forwarded-Proto") or "").split(",")[-1].strip().lower()


def transport_problem(get_header, peer):
    """None when the request came over HTTPS (or never left this machine)."""
    if tls_on():
        return None
    if direct_local(peer, get_header):
        return None
    if not _via_proxy(peer):
        return "this console only accepts connections through its HTTPS proxy"
    if _proto(get_header) != "https":
        return "HTTPS required — the proxy must send X-Forwarded-Proto: https"
    return None


def check(method, path_, get_header, peer):
    """The service half of security.check (the Host header is already checked)."""
    from core import security
    bad = transport_problem(get_header, peer)
    if bad:
        return 403, bad
    post = (method or "").upper() == "POST"
    if post:
        bad = security.post_guard(get_header)
        if bad:
            return 403, bad
        if path_ in AUTH_PATHS:
            return None
    who = identity(get_header, peer)
    if who is None:
        return 401, "sign in required"
    if who["must_change"]:
        return 401, "choose a new password first"
    if post and who["role"] == "viewer":
        if (path_ or "").startswith(("/api/jobs/", "/api/profile/")):
            return 403, READ_ONLY
        try:
            n = int(get_header("Content-Length") or 0)
        except ValueError:
            n = 0                                # the server answers a malformed length itself
        if n > VIEWER_MAX_BODY:
            return 413, "request body too large"
    return None


AUTH_PATHS = ("/auth/login", "/auth/logout", "/auth/password")
READ_ONLY = ("your account is read-only: this changes the console or Tenable. An admin can give you the "
             "operator role")


def auth(path_, body, peer, get_header):
    """(status, body, headers) for the POSTs in AUTH_PATHS."""
    from core import accounts
    body = body if isinstance(body, dict) else {}
    if path_ == "/auth/logout":
        who = identity(get_header, peer)
        if _SESSIONS.pop(_hash(_session_id(get_header)), None) and who:
            accounts.audit("sign-out", who["username"], who["role"], who["ip"])
        return 200, {"ok": True}, {"Set-Cookie": _cookie("", 0, get_header)}
    ip = client_ip(peer, get_header)
    try:
        if path_ == "/auth/password":
            return _change_password(body, ip, peer, get_header)
        return _login(body, ip, get_header)
    except accounts.AccountError as e:
        return 400, {"ok": False, "error": str(e)}, {}


def _blocked(wait):
    return 429, {"ok": False, "error": "Too many wrong passwords. Try again in %s."
                 % ("%d minutes" % (wait // 60 + 1) if wait >= 60 else "a minute")}, {"Retry-After": str(wait + 1)}


def _login(body, ip, get_header):
    from core import accounts
    name = str(body.get("username") or "").strip().lower()[:64]
    wait = _wait_s(name, ip)
    if wait:
        return _blocked(wait)
    u = accounts.verify(name, body.get("password"))
    shown = re.sub(r"[^a-z0-9._@+-]", "?", name) or "?"        # it goes into logs
    if not u:
        _failed(name, ip)
        _note("sign-in refused for %s" % shown, ip)
        accounts.audit("sign-in", shown, "", ip, ok=False)
        return 401, {"ok": False, "error": "The username or password isn't right."}, {}
    _FAILS.pop((name, ip), None)
    accounts.note_login(u["id"], ip)
    accounts.audit("sign-in", name, u["role"], ip)
    _note("%s signed in" % name, ip)
    return (200, {"ok": True, "role": u["role"], "must_change": bool(u["must_change"])},
            {"Set-Cookie": _cookie(_new_session(u["id"], u["auth_ver"]), COOKIE_DAYS * 86400, get_header)})


def _change_password(body, ip, peer, get_header):
    from core import accounts
    who = identity(get_header, peer)
    if not who:
        return 401, {"ok": False, "error": "sign in required"}, {}
    key = who["username"]
    wait = _wait_s(key, ip)
    if wait:
        return _blocked(wait)
    try:
        ver = accounts.change_password(who["id"], body.get("current"), body.get("new"))
    except accounts.AccountError as e:
        if "current password" in str(e):
            _failed(key, ip)
            accounts.audit("password.change", key, who["role"], ip, ok=False)
        raise
    accounts.audit("password.change", key, who["role"], ip)
    return (200, {"ok": True}, {"Set-Cookie": _cookie(_new_session(who["id"], ver), COOKIE_DAYS * 86400, get_header)})


def reauth(user, password):
    """The signed-in person types their password again before a sensitive change. None = right."""
    from core import accounts
    name, ip = user["username"], user["ip"]
    if _wait_s(name, ip):
        return "Too many wrong passwords. Wait a few minutes, then try again."
    try:
        u = accounts.verify(name, password)
    except accounts.AccountError as e:
        return str(e)
    if u and u["id"] == user["id"]:
        _FAILS.pop((name, ip), None)
        return None
    _failed(name, ip)
    accounts.audit("password.check", name, user["role"], ip, ok=False)
    return "That password isn't right."


def _cookie(value, age, get_header):
    secure = "; Secure" if tls_on() or _proto(get_header) == "https" else ""
    return "%s=%s; Max-Age=%d; HttpOnly; SameSite=Strict; Path=/%s" % (COOKIE, value, age, secure)


def login_page(get_header, peer) -> str:
    who = identity(get_header, peer)
    return LOGIN_PAGE.replace("__STEP__", "new" if who and who["must_change"] else "in")


LOGIN_PAGE = """<!doctype html><html lang="en" data-step="__STEP__"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in · navi Ensemble</title><style>
:root{color-scheme:light dark}
body{margin:0;min-height:100vh;display:grid;place-items:center;font:15px/1.5 system-ui,sans-serif;background:Canvas;color:CanvasText}
main{width:min(360px,calc(100vw - 48px))}h1{font-size:22px;margin:0 0 4px}p{margin:0 0 18px;opacity:.75}
label{display:block;font-weight:600;margin:14px 0 6px}
input,button{box-sizing:border-box;width:100%;font:inherit;padding:10px 12px;border-radius:8px;border:1px solid #8887}
button{margin-top:18px;background:#5b3fd6;color:#fff;border:0;font-weight:600;cursor:pointer}
button:disabled{opacity:.6;cursor:default}
#e{color:light-dark(#b3261e,#ff8a80);margin-top:12px;min-height:1.5em}
[data-step=in] #new,[data-step=new] #in{display:none}</style></head><body><main><h1>navi Ensemble</h1>
<form id="in"><p>Sign in to continue.</p>
<label for="u">Username</label><input id="u" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus>
<label for="p">Password</label><input id="p" type="password" autocomplete="current-password" required>
<button>Sign in</button></form>
<form id="new"><p>Choose your own password to finish signing in.</p>
<label for="c">Temporary password</label><input id="c" type="password" autocomplete="current-password" required>
<label for="n">New password</label><input id="n" type="password" autocomplete="new-password" minlength="12" maxlength="256" aria-describedby="h" required>
<label for="r">New password again</label><input id="r" type="password" autocomplete="new-password" required>
<p id="h" style="margin:8px 0 0">At least 12 characters.</p>
<button>Save and continue</button></form><div id="e" role="alert"></div></main><script>
var $=function(i){return document.getElementById(i)};
async function send(f,url,body,ok){var b=f.querySelector('button');b.disabled=true;$('e').textContent='';
try{var r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});var o=await r.json();
if(o.ok)ok(o);else $('e').textContent=o.error||'That did not work. Try again.';}
catch(x){$('e').textContent='The console did not answer. Try again.';}b.disabled=false;}
// SameSite=Strict: a link from an email or chat arrives here without the cookie, even when signed in
if(document.documentElement.dataset.step==='in'&&!sessionStorage.getItem('ens-retry'))fetch('/api/health').then(function(r){
if(r.ok){sessionStorage.setItem('ens-retry','1');location.reload();}}).catch(function(){});
$('in').onsubmit=function(ev){ev.preventDefault();send(this,'/auth/login',{username:$('u').value,password:$('p').value},function(o){
if(!o.must_change){location.reload();return;}document.documentElement.dataset.step='new';$('c').value=$('p').value;$('n').focus();});};
$('new').onsubmit=function(ev){ev.preventDefault();if($('n').value!==$('r').value){$('e').textContent='The two new passwords are different.';return;}
send(this,'/auth/password',{current:$('c').value,new:$('n').value},function(){location.reload();});};</script></body></html>"""


# --------------------------------------------------------------------------- #
#  the server
# --------------------------------------------------------------------------- #
def make_server(host, port, handler):
    """The console's HTTP server: IPv6 when the address is, HTTPS when a certificate is set.
    The handshake runs on the request's own thread, so a silent client can't block the others."""
    ctx = _context(*(_own_files()[:2] if self_signed() else _tls_paths())) if tls_on() else None

    class _Server(ThreadingHTTPServer):
        address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        request_queue_size = 128
        _open, _guard = {}, threading.Lock()

        def process_request(self, request, client_address):
            """Bound the threads anyone can hold open before signing in."""
            ip = client_address[0]
            with self._guard:
                mine = self._open.get(ip, 0)
                full = sum(self._open.values()) >= MAX_CONNECTIONS or (mine >= MAX_PER_CLIENT and not _via_proxy(ip))
                if not full:
                    self._open[ip] = mine + 1
            if full:
                return self.shutdown_request(request)
            try:
                return super().process_request(request, client_address)
            except Exception:
                self._release(ip)
                raise

        def _release(self, ip):
            with self._guard:
                n = self._open.get(ip, 1) - 1
                if n > 0:
                    self._open[ip] = n
                else:
                    self._open.pop(ip, None)

        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                self._release(client_address[0])

        def finish_request(self, request, client_address):
            if ctx is None:
                return super().finish_request(request, client_address)
            request.settimeout(HANDSHAKE_TIMEOUT)
            try:
                tls = ctx.wrap_socket(request, server_side=True)
            except (OSError, ValueError):        # not TLS, a refused certificate, a port scan
                return None
            try:
                self.RequestHandlerClass(tls, client_address, self)
            finally:
                self.shutdown_request(tls)

    return _Server((host, port), handler)


def base_url(port=None) -> str:
    """The address to give people."""
    from core import security
    names = [h.strip() for h in (os.environ.get("HOUNDS_ALLOWED_HOSTS") or "").split(",") if h.strip()]
    b = security.bind_host()
    host = names[0] if names else (socket.gethostname() if b in ("0.0.0.0", "::") else b)
    if ":" in host:
        host = "[%s]" % host.strip("[]")
    port = port or os.environ.get("PORT") or "8000"
    return "https://%s%s/" % (host, ":%s" % port if tls_on() and str(port) != "443" else "")


def status() -> dict:
    """For Settings: what runs now, and what the next start will use."""
    try:
        saved, err = _read().get("settings") or {}, None
    except Exception as e:
        saved, err = {}, str(e)
    run = {k: os.environ.get(k) or "" for k in FIELDS}
    run["HOUNDS_MODE"] = "service" if enabled() else "workbench"
    nxt = {k: str(saved.get(k) or "") for k in FIELDS}
    nxt["HOUNDS_MODE"] = nxt["HOUNDS_MODE"] or "workbench"
    for k in _BOOT["shell"]:
        nxt[k] = run[k]
    keys = FIELDS if nxt["HOUNDS_MODE"] == "service" else FIELDS[:1]
    return {"mode": run["HOUNDS_MODE"], "running": run, "saved": nxt, "file": path(), "error": err or _BOOT["error"],
            "restart_needed": bool(saved) and any(nxt[k] != run[k] for k in keys),
            "shell_keys": sorted(_BOOT["shell"]),
            "fingerprint": fingerprint() if nxt["HOUNDS_MODE"] == "service" and self_signed(nxt) else "",
            "url": base_url() if enabled() else None}
