"""Build 580 — the landing page is the Ensemble Report; Run the Ensemble lives at /run. The built-in
server, and FastAPI / Flask when installed. Run: python3 tests/test_landing_580.py"""
import http.client
import os
import re
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
TMP = tempfile.mkdtemp(prefix="land580_")
for k in list(os.environ):
    if k.startswith("HOUNDS_"):
        os.environ.pop(k)
os.environ.update({"HOUNDS_CONFIG": os.path.join(TMP, "cfg.json"), "NAVI_DB_PATH": os.path.join(TMP, "navi.db"),
                   "NAVI_CACHE_DIR": os.path.join(TMP, "c"), "NAVI_TAGLOG_DB": os.path.join(TMP, "t.db"), "NAVI_CWD": TMP})
fails = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        fails.append(msg)


import app_stdlib  # noqa: E402

REPORT, RUN = "/agents/insights/page.html", "Run the Ensemble — navi Ensemble"
srv = app_stdlib.ThreadingHTTPServer(("127.0.0.1", 0), app_stdlib.Handler)
threading.Thread(target=srv.serve_forever, daemon=True).start()


def std(path):
    c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=20)
    c.request("GET", path)
    r = c.getresponse()
    return r.status, r.getheader("Location") or "", r.read().decode("utf-8", "replace")


servers = {"built-in": std}
try:
    from fastapi.testclient import TestClient
    import app_fastapi
    _fa = TestClient(app_fastapi.app, base_url="http://localhost", client=("127.0.0.1", 1), follow_redirects=False)

    def fa(path):
        r = _fa.get(path)
        return r.status_code, r.headers.get("location", ""), r.text
    servers["FastAPI"] = fa
except Exception as e:
    print("SKIP FastAPI: %s" % type(e).__name__)
try:
    import app_flask
    _fl = app_flask.app.test_client()

    def fl(path):
        r = _fl.get(path, headers={"Host": "localhost"})
        return r.status_code, r.headers.get("Location", ""), r.get_data(as_text=True)
    servers["Flask"] = fl
except Exception as e:
    print("SKIP Flask: %s" % type(e).__name__)
for name, get in servers.items():
    st, loc, _ = get("/")
    check(st == 302 and loc.endswith(REPORT), "%s: / opens the Ensemble Report" % name)
    check(get("/?release=1")[1].endswith("/run?release=1"), "%s: the old Run the Ensemble link still works" % name)
    check(not get("/?x=//evil.example")[1].startswith("//"), "%s: nothing in the query decides where / goes" % name)
    check(all(get(p)[0] == 200 and RUN in get(p)[2] for p in ("/run", "/index.html")), "%s: /run is Run the Ensemble" % name)
    st, _l, body = get(REPORT)
    check(st == 200 and "/run?release=1" in body, "%s: the report links to it" % name)
srv.shutdown()

# no page still sends "Run the Ensemble" / "All agents" to the landing page
bad = []
for base in ("web", "agents"):
    for d, _s, fs in os.walk(os.path.join(ROOT, base)):
        for fn in fs:
            if fn.endswith((".html", ".js")):
                s = open(os.path.join(d, fn), encoding="utf-8").read()
                bad += [fn + ": " + m for m in re.findall(r'href="/(?:\?[^"]*)?">[^<]{0,40}', s)]
                bad += [fn + ": " + m for m in re.findall(r"Run the Ensemble', ?'/'", s)]
check('<a href="/" class="logo"' in open(os.path.join(ROOT, "web", "index.html"), encoding="utf-8").read(), "the logo on Run the Ensemble goes home")
check(not bad, "links to Run the Ensemble use /run %s" % bad)
print()
print("%d failure(s)" % len(fails) if fails else "ALL PASS")
sys.exit(1 if fails else 0)
