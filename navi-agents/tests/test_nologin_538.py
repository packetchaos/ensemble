"""Build 538 — accounts nobody can log in to are not identity exposure and never an attack-path
pivot. CentOS / RHEL ship halt (/sbin/halt), shutdown (/sbin/shutdown) and sync (/bin/sync):
their start script runs one command and exits, and they have no password. They used to be
flagged "account reuse ×N" (only nologin / false shells were excluded) and became shared-
credential edges in Attack Paths. Now one check — identity.cannot_login — decides for both.
Run: python3 tests/test_nologin_538.py"""
import atexit
import os
import shutil
import sqlite3
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
TMP = tempfile.mkdtemp(prefix="ens-538-")
atexit.register(shutil.rmtree, TMP, ignore_errors=True)
DB = os.path.join(TMP, "navi.db")
os.environ.update({"NAVI_DB_PATH": DB, "NAVI_CACHE_DIR": os.path.join(TMP, "cache"),
                   "HOUNDS_CONFIG": os.path.join(TMP, "cfg.json"), "NAVI_TAGLOG_DB": os.path.join(TMP, "t.db")})
fails = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        fails.append(msg)


def blk(u, home, sh, grp):
    return f"User         : {u}\nHome folder  : {home}\nStart script : {sh}\nGroups       : {grp}\n\n"


# Plugin 95928 as Tenable writes it on CentOS 7
OUT = ("\n-----------[ User Accounts ]-----------\n\n" + blk("bob", "/home/bob", "/bin/bash", "bob")
       + "----------[ System Accounts ]----------\n\n" + blk("root", "/root", "/bin/bash", "root")
       + blk("sync", "/sbin", "/bin/sync", "root") + blk("shutdown", "/sbin", "/sbin/shutdown", "root")
       + blk("halt", "/sbin", "/sbin/halt", "root") + blk("appsvc", "/opt/app", "/sbin/nologin", "appsvc")
       + "\n----------[ Domain Accounts ]----------\n\n")
H = ["22222222-0000-0000-0000-00000000000%d" % i for i in range(1, 7)]
c = sqlite3.connect(DB)
c.execute("CREATE TABLE assets (uuid text, hostname text, ip_address text, url text, acr text, last_found text)")
c.execute("CREATE TABLE vulns (asset_uuid text, plugin_id text, plugin_name text, output text, severity text, "
          "xrefs text, last_found text, state text)")
for i, u in enumerate(H):
    c.execute("INSERT INTO assets VALUES (?,?,?,?,?,?)", (u, "centos%d" % i, "10.1.0.%d" % i, "", "5", "2026-11-01"))
    c.execute("INSERT INTO vulns VALUES (?,?,?,?,'info','','2026-11-01','OPEN')",
              (u, "95928", "Linux User List Enumeration", OUT))
c.execute("INSERT INTO vulns VALUES (?,?,?,?,'critical','CISA-KNOWN-EXPLOITED:2024/01/01','2026-11-01','OPEN')",
          (H[0], "200001", "Some KEV bug", ""))
c.commit()
c.close()

from core import identity, attackpath  # noqa: E402

# ---- the one check
for sh in ("/sbin/halt", "/sbin/shutdown", "/bin/sync", "/sbin/nologin", "/usr/sbin/nologin", "/bin/false",
           "/usr/bin/false", "/bin/true", "/dev/null"):
    check(identity.cannot_login(sh), "cannot_login(%s)" % sh)
for sh in ("/bin/bash", "/bin/sh", "/usr/bin/zsh"):
    check(not identity.cannot_login(sh), "%s can log in" % sh)
check(identity.cannot_login("", "halt") and not identity.cannot_login("", "bob"),
      "no shell in the evidence: the halt / shutdown / sync built-ins still count, others don't")

# ---- Identity
res = identity.scan(DB)
A = {a["user"]: a for a in res["accounts"]}
for u in ("halt", "shutdown", "sync", "appsvc"):
    fl = (A.get(u) or {}).get("flags") or []
    check(u in A and "no login" in fl, "%s is listed and marked 'no login'" % u)
    check(not any(f.startswith("account reuse") for f in fl) and not (A.get(u) or {}).get("reuse_uuids"),
          "%s on 6 hosts is NOT account reuse" % u)
    check("on KEV host" not in fl and "on critical host" not in fl, "%s isn't flagged by the KEV / critical host" % u)
    check(not [f for f in fl if f not in identity.INFO_FLAGS], "%s doesn't count as a risky identity" % u)
fb = A["bob"]["flags"]
check(any(f.startswith("account reuse ×6") for f in fb) and "on KEV host" in fb and "no login" not in fb,
      "bob (/bin/bash) on 6 hosts is still account reuse and still on the KEV host")
reused = {a["user"] for a in res["accounts"] if any(f.startswith("account reuse") for f in a["flags"])}
check(reused == {"bob", "root"}, "only accounts with a real shell (bob, root) count as reused (%s)" % sorted(reused))

# ---- Attack Paths: shared-credential candidates
assets = {u: {"accounts": set(), "controls": set(), "win": False} for u in H}
shared = attackpath._accounts(assets, DB)
check("bob" in shared and len(shared["bob"]["uuids"]) == 6, "Attack Paths: bob is a possible shared credential")
check(not ({"halt", "shutdown", "sync", "appsvc"} & set(shared)), "Attack Paths: halt / shutdown / sync / nologin are never a pivot")
check(not ({"halt", "shutdown", "sync"} & assets[H[0]]["accounts"]), "…and aren't listed as usable accounts on the host")
check({"halt", "shutdown", "sync"} <= attackpath.BUILTIN, "the built-ins are in Attack Paths' BUILTIN list too")


def test_nologin():
    assert not fails, "\n".join(fails)


if __name__ == "__main__":
    print(f"\n{len(fails)} failure(s)")
    sys.exit(1 if fails else 0)
