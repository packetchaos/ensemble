"""Zero-dependency launcher — uses only the Python standard library.

Serves the hub, /api/health, /api/registry, the generic POST /api/<id>/<action>
dispatch, and static files (web assets, agent pages, READMEs). No FastAPI/Flask
required, so `python3 app_stdlib.py` (or `python3 run.py`) works on a stock
Python install. Build 529: this is THE reference server and `run.py`'s default — client
disconnects cancel running SQL, chunked bodies are refused, a busy port walks to the next.
app_fastapi.py / app_flask.py remain opt-in alternatives behind the same core.security gate.
"""
from core.errors import swallowed as _swallowed  # no silent excepts
import json
import os
import select
import socket
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ssl

from core import security, service
security.harden_process()                 # umask 077 before anything creates a file

from core import accounts, launcher, db  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
WEB = os.path.join(HERE, "web")
ASSETS = os.path.join(WEB, "assets")
AGENTS = os.path.join(HERE, "agents")

MIME = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
        ".js": "application/javascript; charset=utf-8", ".json": "application/json; charset=utf-8",
        ".svg": "image/svg+xml", ".md": "text/plain; charset=utf-8", ".png": "image/png",
        ".ico": "image/x-icon", ".woff2": "font/woff2", ".pdf": "application/pdf"}


def _safe_join(base, rel):
    """Resolve a URL path under `base`, refusing traversal. Windows-safe: paths are
    compared case-insensitively via normcase (Windows drive/case can differ between
    calls, which broke the old case-sensitive startswith check → 404 on /static/*)."""
    base = os.path.abspath(base)
    rel = urllib.parse.unquote(rel).replace("\\", "/").lstrip("/")
    p = os.path.abspath(os.path.join(base, *[s for s in rel.split("/") if s not in ("", ".", "..")]))
    b, pp = os.path.normcase(base), os.path.normcase(p)
    return p if (pp == b or pp.startswith(b + os.sep)) else None


class _DisconnectWatch:
    """Trip `token` (a db.Cancel) when the client closes the connection while its request is
    still running — the browser aborted the fetch, the tab navigated away or was closed.
    The server speaks HTTP/1.0 (one request per connection), so after the body is read the
    client sends nothing more: a readable socket whose MSG_PEEK returns b'' (FIN) or an
    error (RST) means it's gone. Polled every 0.2 s on a small daemon thread; the running
    SQL then stops within ~10k VM steps (db progress handler) and the action returns."""

    def __init__(self, sock, token, interval=0.2):
        self.sock, self.token, self.interval = sock, token, interval
        self.done = threading.Event()
        self.t = None

    def _loop(self):
        while not self.done.wait(self.interval):
            try:
                r, _, x = select.select([self.sock], [], [self.sock], 0)
                if x:
                    raise OSError("socket exception")
                if r:
                    # TLS: peek under the encryption (SSLSocket.recv refuses flags). The client has
                    # nothing left to say, so any record now is its close_notify.
                    tls = isinstance(self.sock, ssl.SSLSocket)
                    if tls or not self.sock.recv(1, socket.MSG_PEEK):
                        self.token.cancel()
                        return
            except (OSError, ValueError):
                self.token.cancel()
                return

    def __enter__(self):
        if self.sock is not None:
            self.t = threading.Thread(target=self._loop, name="hounds-disconnect-watch", daemon=True)
            self.t.start()
        return self

    def __exit__(self, *exc):
        self.done.set()
        return False


class Handler(BaseHTTPRequestHandler):
    timeout = security.SOCKET_TIMEOUT       # a stalled client can't pin a worker thread forever

    def setup(self):
        super().setup()
        if service.enabled():               # shorter until it has signed in (_gate lifts it)
            self.connection.settimeout(service.SIGNED_OUT_TIMEOUT)

    def version_string(self):
        return "navi-ensemble"              # not the Python version

    def _peer(self):
        try:
            return self.client_address[0]
        except Exception:
            return None

    def _gate(self, method):
        """Host allowlist + token + POST guard; True when the request was refused."""
        u = urllib.parse.urlparse(self.path)
        if method == "GET" and security.host_ok(self.headers.get("Host")):
            ex = security.token_exchange(u.path, u.query)
            if ex:
                code, hdrs = ex
                if code == 403:
                    self._send(403, {"ok": False, "error": "invalid access token"})
                else:
                    self._send(code, b"", "text/plain; charset=utf-8", extra=hdrs)
                return True
        bad = security.check(method, u.path, self.headers.get, self._peer())
        if bad and bad[0] == 401 and service.enabled() and method == "GET" and not u.path.startswith("/api/"):
            self._send(401, service.login_page(self.headers.get, self._peer()), MIME[".html"])
            return True
        if bad:
            self._send(bad[0], {"ok": False, "error": bad[1]})
            return True
        if service.enabled() and not u.path.startswith("/auth/"):
            self.connection.settimeout(self.timeout)
        return False

    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        # always revalidate — an updated console.js / page must never be shadowed by a stale copy
        self.send_header("Cache-Control", "no-cache")
        for k, v in security.SECURITY_HEADERS.items():
            self.send_header(k, v)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _file(self, path):
        if not path or not os.path.isfile(path):
            return self._send(404, {"error": "not found"})
        ctype = MIME.get(os.path.splitext(path)[1].lower(), "application/octet-stream")
        with open(path, "rb") as f:
            self._send(200, f.read(), ctype)

    def _static(self, base, rel):
        if not security.static_allowed(rel):
            return self._send(404, {"error": "not found"})
        return self._file(_safe_join(base, rel))

    def do_GET(self):
        if self._gate("GET"):
            return
        u = urllib.parse.urlparse(self.path).path
        if u == "/":                             # the landing page is the Ensemble Report
            return self._send(302, b"", "text/plain; charset=utf-8",
                              extra={"Location": launcher.home(urllib.parse.urlparse(self.path).query)})
        if u in ("/run", "/index.html"):         # Run the Ensemble: every specialist
            return self._file(os.path.join(WEB, "index.html"))
        if u == "/api/health":
            h = launcher.health()
            if service.enabled() and isinstance(h, dict):
                who = service.identity(self.headers.get, self._peer()) or {}
                h = dict(h, user={k: who.get(k) for k in ("username", "role")})
            return self._send(200, h)
        if u == "/api/registry":
            return self._send(200, launcher.registry())
        if u == "/api/jobs":
            return self._send(200, launcher.jobs_list())
        if u.startswith("/api/jobs/"):
            return self._send(200, launcher.jobs_get(u[len("/api/jobs/"):]))
        if u == "/api/profile":
            return self._send(200, launcher.profile())
        if u.startswith("/static/"):
            return self._static(ASSETS, u[len("/static/"):])
        if u.startswith("/web/"):
            return self._static(WEB, u[len("/web/"):])
        if u.startswith("/agents/"):
            return self._static(AGENTS, u[len("/agents/"):])
        self._send(404, {"error": "not found"})

    def _auth(self, u, n):
        """Service mode: sign in, sign out, change a password (core.service.auth)."""
        if n > 4096:
            self.close_connection = True
            return self._send(413, {"ok": False, "error": "request too large"})
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            body = None
        code, out, hdrs = service.auth(u, body, self._peer(), self.headers.get)
        return self._send(code, out, extra=hdrs)

    def do_POST(self):
        u = urllib.parse.urlparse(self.path).path
        if self._gate("POST"):
            return
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if n < 0 or n > security.MAX_BODY:
            self.close_connection = True
            return self._send(413, {"ok": False, "error": "request body too large (limit %d MB)"
                                    % (security.MAX_BODY // (1024 * 1024))})
        if (self.headers.get("Transfer-Encoding") or "").lower() == "chunked":
            self.close_connection = True
            return self._send(411, {"ok": False, "error": "Content-Length required"})
        if service.enabled() and u in service.AUTH_PATHS:
            return self._auth(u, n)
        if u == "/api/jobs/clear":
            return self._send(200, launcher.jobs_clear())
        if u == "/api/jobs/cancel":
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                body = {}
            return self._send(200, launcher.jobs_cancel((body or {}).get("job_id") if isinstance(body, dict) else None))
        if u == "/api/profile/clear":
            return self._send(200, launcher.profile_clear())
        parts = u.strip("/").split("/")
        if len(parts) == 3 and parts[0] == "api":
            try:
                payload = json.loads(self.rfile.read(n) or b"{}")
            except Exception:
                payload = {}
            # request budget + cancel: X-Hounds-Budget (open|run) is the page's hint, X-Hounds-Tab
            # lets a newer identical request from the same tab supersede this one, and a client
            # disconnect cancels the running SQL (core/launcher.dispatch, core/db.budget_scope)
            hint = (self.headers.get("X-Hounds-Budget") or "").strip().lower() or None
            tab = (self.headers.get("X-Hounds-Tab") or "").strip()[:64] or None
            token = db.Cancel()
            with _DisconnectWatch(self.connection, token):
                body, status = launcher.dispatch(parts[1], parts[2], payload,
                                                 peer=security.client_peer(self._peer(), self.headers.get),
                                                 http=True, budget_hint=hint, cancel=token, tab=tab,
                                                 user=service.identity(self.headers.get, self._peer())
                                                 if service.enabled() else None)
            try:
                if isinstance(body, (dict, list)):
                    body = json.dumps(body).encode()
                    launcher.note_response(parts[1], parts[2], len(body))   # > 2 MB → logged
                return self._send(status, body)
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True      # the client left — nothing to answer
                return None
        self._send(404, {"error": "not found"})

    def log_message(self, *a):
        pass


def _print_write_status():
    try:
        from core import navi_cli, db
        p = db.db_path()
        src = "sample fixture" if p.endswith("sample_navi.db") else "navi.db"
        print(f"navi.db: {p}   ({src} — reads + tag-writes both use this)")
        s = navi_cli.write_status()
        if s["writes_enabled"] and s["navi_resolved"]:
            print(f"WRITES: ENABLED  ·  navi -> {s['navi_resolved']}")
        elif s["writes_enabled"]:
            print("WRITES: enabled, but navi CLI NOT FOUND — set NAVI_BIN=/path/to/navi")
        else:
            print("WRITES: DISABLED — set NAVI_ALLOW_WRITES=1 (this shell) "
                  "or `touch ALLOW_WRITES` in the repo root, then restart. "
                  "Run `python3 check_writes.py` to diagnose.")
        for w in navi_cli.enable_file_warnings():     # say when a FILE is flipping a gate
            print("WARNING: " + w)
    except Exception as _e:
        _swallowed(_e)


def _resume_schedules():
    """Bring back the AI Contract ▸ Release the Hounds daily schedule after a restart."""
    try:
        from core import release_pipeline
        if release_pipeline.resume().get("running"):
            t, _r = release_pipeline.next_run()
            print("  Run the Ensemble is scheduled — next start %s (Automation Station)" % (
                time.strftime("%a %H:%M", time.localtime(t)) if t else "—"))
        else:
            from core import service
            if service.enabled():
                print("  " + release_pipeline.describe())
    except Exception as e:                              # never block the server from starting
        print("  (release schedule not resumed: %s)" % e)
    try:
        from core import contract
        r = contract.resume()
        if r.get("running"):
            print("  Automation Station: contract '%s' is armed again after the restart" % r.get("name"))
    except Exception as e:
        print("  WARNING: the armed contract was not resumed: %s" % e)


def _serve(srv):
    _print_write_status()
    from core import fastcopy
    if fastcopy.fast_dir():
        print(fastcopy.describe())
        fastcopy.resume()                # a stop erased the fast disk: make the copy again, in the background
    _resume_schedules()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped.")


def _run_service():
    """HOUNDS_MODE=service: start only when it's safe, on exactly the configured port."""
    errors, warnings = service.preflight()
    if errors:
        raise SystemExit("\nnavi Ensemble did not start as a service:\n" + "".join("  • %s\n" % e for e in errors)
                         + "Fix this, or start a workbench once with HOUNDS_MODE=workbench python3 run.py")
    if not accounts.count() and not sys.stdout.isatty():
        raise SystemExit("navi Ensemble has no accounts yet, and won't print a password into a log. Run "
                         "`python3 run.py users` in a terminal, then start it again.")
    port = int(os.environ.get("PORT") or "8000")
    try:
        service.ensure_cert()
    except (OSError, ValueError) as e:
        raise SystemExit("navi Ensemble did not start as a service: %s" % e)
    try:
        srv = service.make_server(security.bind_host(), port, Handler)
    except OSError as e:
        raise SystemExit("navi Ensemble can't listen on %s port %d: %s. A service keeps its port, so it doesn't "
                         "try another." % (security.bind_host(), port, e.strerror or e))
    first = accounts.ensure_admin()
    print("\n" + "=" * 60)
    print("  navi Ensemble is running as a service.")
    print("      →  %s" % service.base_url(port))
    print("  On this machine: %s://localhost:%d/" % ("https" if service.tls_on() else "http", port))
    if service.self_signed():
        print("  HTTPS: self-signed certificate, so browsers warn on the first visit. SHA-256 fingerprint:")
        print("    " + service.fingerprint())
    print("=" * 60)
    if first:
        accounts.audit("account.create", "first start", detail={"account": first[0], "role": "admin"})
        accounts.show_new(*first)
    for w in warnings:
        print("WARNING: " + w)
    _serve(srv)


def main():
    try:
        sys.stdout.reconfigure(line_buffering=True)      # a service's log shows the banner right away
    except (AttributeError, ValueError) as _e:
        _swallowed(_e)
    bad = service.start_problem()
    if bad:
        raise SystemExit("navi Ensemble did not start: " + bad)
    if service.enabled() or service.preflight()[0]:       # an unknown HOUNDS_MODE stops here too
        return _run_service()
    want = int(os.environ.get("PORT", "8000"))
    # Bind the requested port; if it's taken, walk up to the next free one so a busy
    # 8000 never leaves the user staring at a dead/blank tab. All frontend links are
    # origin-relative, so any port works — you just open the URL we print below.
    srv = None
    host = security.bind_host()
    srv_cls = ThreadingHTTPServer
    if ":" in host:                                  # IPv6 bind (e.g. HOUNDS_BIND=::1)
        import socket as _s

        class _V6(ThreadingHTTPServer):
            address_family = _s.AF_INET6
        srv_cls = _V6
    for port in range(want, want + 25):
        try:
            srv = srv_cls((host, port), Handler)
            break
        except OSError:
            if port == want:
                print(f"port {want} is busy — trying the next free port…")
            continue
    if srv is None:
        raise SystemExit(f"no free port between {want} and {want + 24}. "
                         f"Set PORT to a free one, e.g. PORT=8080 python3 run.py")
    port = srv.server_address[1]
    warn = security.startup_warning()
    if warn:
        print("\n" + warn)
    print("\n" + "=" * 60)
    print(f"  navi Ensemble is running.  Open this in your browser:")
    print(f"      →  {security.startup_url(port)}")
    if security.token_required(None):
        print("  (the URL carries this launch's access token — it is printed only here)")
    print(f"  (open the URL — do NOT double-click web/index.html)")
    print("=" * 60 + "\n")
    _serve(srv)


if __name__ == "__main__":
    main()
