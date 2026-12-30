"""Build 577 — core/accounts.py: password storage, the last admin, SSH identities (encrypted, write-only)
and damaged databases. Run: python3 tests/test_accounts_577.py"""
import json
import os
import shutil
import sqlite3
import stat
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
TMP = tempfile.mkdtemp(prefix="acc577_")
os.environ.update({"HOUNDS_CONFIG": os.path.join(TMP, "cfg.json"), "NAVI_DB_PATH": os.path.join(TMP, "navi.db"),
                   "NAVI_CACHE_DIR": os.path.join(TMP, "c"), "NAVI_TAGLOG_DB": os.path.join(TMP, "t.db"), "NAVI_CWD": TMP})
for k in ("HOUNDS_USERS_DB", "HOUNDS_MODE", "HOUNDS_SERVICE_FILE"):
    os.environ.pop(k, None)
fails = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        fails.append(msg)


from core import accounts as a, launcher  # noqa: E402


def err(fn, *x, **k):
    try:
        fn(*x, **k)
        return ""
    except a.AccountError as e:
        return str(e)


check(a.count() == 0 and a.by_name("admin") is None and a.problem() == "" and not os.path.exists(a.path()), "reading makes no database")
name, temp = a.ensure_admin()
check(a.ensure_admin() is None, "the first admin is made once")
adm = a.by_name("ADMIN")
check(adm["must_change"] and adm["pw_hash"].startswith("pbkdf2_sha256$600000$") and temp not in adm["pw_hash"], "PBKDF2, 600,000 rounds, must change")
check(a.verify("admin", temp) and not a.verify("admin", temp + "x") and not a.verify("nobody", temp) and not a.verify("admin", None), "verify")
t = [0, 0]
for i, who in enumerate(("admin", "nobody")):
    for _ in range(3):
        t0 = time.perf_counter()
        a.verify(who, "wrong")
        t[i] += time.perf_counter() - t0
check(0.5 < t[0] / t[1] < 2, "an unknown name takes as long as a wrong password (%.2f / %.2f s)" % tuple(t))
check(a.create("sam", "admin", "t") != a.create("sue", "viewer", "t"), "temporary passwords differ")
sam, sue = a.by_name("sam")["id"], a.by_name("sue")["id"]
check("already" in err(a.create, "SAM", "viewer", "t") and err(a.create, "x", "root", "t") and err(a.create, "../x", "viewer", "t")
      and err(a.create, "", "viewer", "t"), "duplicate / bad role / bad names refused")
a.update(adm["id"], disabled=True)
check("only working admin" in err(a.update, sam, role="viewer") and err(a.update, sam, disabled=True) and err(a.delete, sam), "the last working admin stays")
a.update(adm["id"], disabled=False)
check(not err(a.update, sam, role="operator"), "…not when there's another")
v = a.by_id(sam)["auth_ver"]
a.update(sam, display_name="Sam")
check(a.by_id(sam)["auth_ver"] == v, "a new display name doesn't sign anyone out")

# ---- SSH identities --------------------------------------------------------------------------------
KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "b3BlbnNzaC1rZXktdjEAAAAA\n" * 5 + "-----END OPENSSH PRIVATE KEY-----"
real = a.crypto_ready
a.crypto_ready = lambda: False
check("pip install cryptography" in err(a.set_ssh, sam, secrets_={"password": "pw"}) and not err(a.set_ssh, sam, username="svc_nav"),
      "without the cryptography package: a username is fine, a secret is refused, never stored in the clear")
a.crypto_ready = real
check(err(a.set_ssh, sam, username="-oProxyCommand=x") and err(a.set_ssh, sam, username="a b"), "an SSH username can't be an option")
check("public key" in err(a.set_ssh, sam, secrets_={"private_key": "ssh-ed25519 AAAA x"}), "a public key is recognised")
if a.crypto_ready():
    a.set_ssh(sam, username="svc_nav", secrets_={"password": "hunter2-ssh", "private_key": KEY.replace("\n", "\r\n"), "passphrase": "pass phrase"})
    c = a.ssh_credentials(sam)
    check(c == {"username": "svc_nav", "password": "hunter2-ssh", "private_key": KEY + "\n", "passphrase": "pass phrase"}, "stored and read back, server-side")
    raw = open(a.path(), "rb").read()
    check(not any(x in raw for x in (b"hunter2-ssh", b"b3BlbnNzaC1rZXk", b"pass phrase")), "encrypted in the database")
    check(stat.S_IMODE(os.stat(a.key_path()).st_mode) == 0o600, "the encryption key is a separate 0600 file")
    check(a.ssh_status(sam) == {"username": "svc_nav", "updated_at": a.ssh_status(sam)["updated_at"], "password": True, "private_key": True,
                                "passphrase": True}, "status says what's stored, not the values")
    check("hunter2" not in json.dumps(a.listing()), "…nor does the account list")
    a.set_ssh(sam, secrets_={"password": "new-ssh-pw"})
    c = a.ssh_credentials(sam)
    check(c["password"] == "new-ssh-pw" and c["passphrase"] == "pass phrase", "a field left blank keeps its value")
    a.set_ssh(sue, username="sue")
    con = sqlite3.connect(a.path())
    con.execute("UPDATE ssh_credentials SET password_enc=(SELECT password_enc FROM ssh_credentials WHERE user_id=?) WHERE user_id=?", (sam, sue))
    con.commit()
    con.close()
    check("can't be decrypted" in err(a.ssh_credentials, sue), "a secret copied to another account doesn't open")
    os.rename(a.key_path(), a.key_path() + ".x")
    check("missing" in err(a.ssh_credentials, sam), "without the key file nothing opens")
    os.rename(a.key_path() + ".x", a.key_path())
    users = [f for f in os.popen("grep -rln ssh_credentials --include=*.py '%s/core' '%s/agents' '%s/hounds_mcp.py'" % (ROOT, ROOT, ROOT)).read().split("\n") if f]
    check([os.path.basename(f) for f in users] == ["accounts.py"], "nothing reads the secrets yet %s" % users)
else:
    print("SKIP encryption checks: the cryptography package isn't installed")
a.delete(sam)
con = sqlite3.connect(a.path())
check(not con.execute("SELECT 1 FROM ssh_credentials WHERE user_id=?", (sam,)).fetchone(), "deleting an account deletes its SSH identity")
con.close()

# ---- audit -------------------------------------------------------------------------------------------
d = launcher._audit_detail({"category": "Owner", "value": "Ops", "uuids": ["a"] * 9, "password": "s3cret", "sql": "select 1", "env": {"NAVI_LLM_API_KEY": "k123"}})
check(d == {"category": "Owner", "value": "Ops", "uuids": 9, "env": "NAVI_LLM_API_KEY"}, "the audit keeps telling values, never secrets")
check(launcher.audited("acr", "apply", {"confirm": True}) and not launcher.audited("acr", "apply", {"confirm": False})
      and not launcher.audited("argos", "lookup", {}) and not launcher.audited("hub", "pc_put", {}), "changes are audited, previews and reads aren't")
a.audit("x%y", "sue")
check(a.audit_rows("x%y")[0] == 1 and a.audit_rows("x_y")[0] == 0, "the filter takes % and _ literally")

# ---- files that can't be trusted ---------------------------------------------------------------------
os.chmod(a.path(), 0o666)
check("written by other users" in a.problem(), "a database others can write stops the service")
os.chmod(a.path(), 0o600)
with open(a.path(), "wb") as f:
    f.write(b"not a database" * 100)
check("can't read" in a.problem(), "a damaged database stops the service, instead of making a new admin")
shutil.rmtree(TMP, ignore_errors=True)
print()
print("%d failure(s)" % len(fails) if fails else "ALL PASS")
sys.exit(1 if fails else 0)
