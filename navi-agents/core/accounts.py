"""Accounts for service mode (build 577): who may sign in, what they may do, and what they did.

SQLite, stdlib only, in ``hounds.users.db`` (0600, git-ignored) next to hounds.service.json, or at
HOUNDS_USERS_DB. It is a separate file from navi.db and tag_jobs.db: no SQL a person or a model
writes in the console can reach it.

  users             username, role, password hash (PBKDF2-HMAC-SHA256), disabled, must_change, auth_ver
  ssh_credentials   one SSH identity per user, for Remote Remediation LATER. Nothing uses it yet.
                    Its secrets are AES-256-GCM encrypted and are never sent back to a browser.
  audit             append-only: sign-ins, account changes, and every action that changes something

Roles:  viewer   read-only.
        operator viewer + the actions that change things (tags, ACR, scans, mail, syncs, dashboards).
        admin    operator + accounts and settings.
The write gates (NAVI_ALLOW_WRITES …) and per-action confirmations apply to every role.

There is no default password: the first start creates ``admin`` with a random one, shown once, that
must be changed at the first sign-in. Temporary passwords from an admin work the same way.
"""
import base64
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time

ROLES = ("viewer", "operator", "admin")
DEFAULT_ADMIN = "admin"
ITERATIONS = 600_000                             # OWASP's figure for PBKDF2-HMAC-SHA256
MIN_PASSWORD, MAX_PASSWORD = 12, 256
AUDIT_KEEP = 200_000
_USERNAME = re.compile(r"^[a-z0-9][a-z0-9._@+-]{0,63}$")
_SSH_USER = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,63}\$?$")
_HASHERS = threading.BoundedSemaphore(4)         # a sign-in costs ~0.3 s of CPU: never more than 4 at once
_LOCK = threading.Lock()
SSH_SECRETS = ("password", "private_key", "passphrase")


class AccountError(ValueError):
    """A message for the person who asked."""


# --------------------------------------------------------------------------- #
#  the database
# --------------------------------------------------------------------------- #
def path() -> str:
    p = (os.environ.get("HOUNDS_USERS_DB") or "").strip()
    if p:
        return os.path.abspath(os.path.expanduser(p))
    from core import service
    return os.path.join(os.path.dirname(service.path()), "hounds.users.db")


_SCHEMA = """
CREATE TABLE users(
  id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL CHECK(role IN ('viewer','operator','admin')), pw_hash TEXT NOT NULL,
  must_change INTEGER NOT NULL DEFAULT 1, disabled INTEGER NOT NULL DEFAULT 0, auth_ver INTEGER NOT NULL DEFAULT 1,
  created_at REAL NOT NULL, created_by TEXT NOT NULL, last_login_at REAL, last_login_ip TEXT);
CREATE TABLE ssh_credentials(
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, username TEXT NOT NULL DEFAULT '',
  password_enc TEXT, private_key_enc TEXT, passphrase_enc TEXT, updated_at REAL NOT NULL);
CREATE TABLE audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, username TEXT NOT NULL, role TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '', event TEXT NOT NULL, ok INTEGER NOT NULL, detail TEXT NOT NULL DEFAULT '');
CREATE INDEX audit_user ON audit(username, id);
PRAGMA user_version=1;
"""


@contextlib.contextmanager
def _db(create=True):
    """One short transaction. create=False: raises FileNotFoundError when there's no database yet."""
    from core import security, service
    p = path()
    if not os.path.exists(p):
        if not create:
            raise FileNotFoundError(p)
        security.private_open(p, "a").close()    # 0600 before SQLite opens it
    bad = service.file_problem(p)
    if bad:
        raise AccountError(bad)
    con = sqlite3.connect(p, timeout=10, isolation_level=None)
    try:
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys=ON")
        con.execute("PRAGMA secure_delete=ON")   # a replaced secret doesn't stay in free pages
        with _LOCK:
            v = con.execute("PRAGMA user_version").fetchone()[0]
            if v == 0:
                con.executescript("BEGIN IMMEDIATE;" + _SCHEMA + "COMMIT;")
            elif v > 1:
                raise AccountError("%s was made by a newer version of navi Ensemble" % p)
        con.execute("BEGIN IMMEDIATE" if create else "BEGIN")
        try:
            yield con
        except BaseException:
            con.execute("ROLLBACK")
            raise
        con.execute("COMMIT")
    finally:
        con.close()


def problem() -> str:
    """Why accounts can't be used, or ''. No database yet is fine."""
    try:
        with _db(create=False) as con:
            con.execute("SELECT count(*) FROM users").fetchone()
            if con.execute("PRAGMA quick_check(1)").fetchone()[0] != "ok":
                return "%s is damaged" % path()
        return ""
    except FileNotFoundError:
        return ""
    except (AccountError, sqlite3.Error, OSError) as e:
        return "can't read the accounts in %s: %s" % (path(), e)


# --------------------------------------------------------------------------- #
#  passwords
# --------------------------------------------------------------------------- #
def _derive(pw, salt, n):
    if not _HASHERS.acquire(timeout=15):
        raise AccountError("too many sign-ins at once — try again in a moment")
    try:
        return hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8", "surrogatepass"), salt, n)
    finally:
        _HASHERS.release()


def _hash_pw(pw) -> str:
    salt = secrets.token_bytes(16)
    return "pbkdf2_sha256$%d$%s$%s" % (ITERATIONS, salt.hex(), _derive(pw, salt, ITERATIONS).hex())


_DUMMY = "pbkdf2_sha256$%d$%s$%s" % (ITERATIONS, "00" * 16, "00" * 32)


def _check_pw(pw, stored) -> bool:
    try:
        algo, n, salt, want = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        return hmac.compare_digest(_derive(pw, bytes.fromhex(salt), int(n)), bytes.fromhex(want))
    except AccountError:
        raise
    except ValueError:
        return False


def _policy(pw, username):
    if not isinstance(pw, str) or not MIN_PASSWORD <= len(pw) <= MAX_PASSWORD:
        raise AccountError("Use %d to %d characters." % (MIN_PASSWORD, MAX_PASSWORD))
    if len(set(pw)) < 5 or (len(username) > 3 and username.lower() in pw.lower()):
        raise AccountError("That password is too easy to guess. Don't repeat characters or include the username.")


def _temp_password() -> str:
    a = "abcdefghjkmnpqrstuvwxyz23456789"        # no look-alikes: people type this once (~99 bits)
    return "-".join("".join(secrets.choice(a) for _ in range(5)) for _ in range(4))


def verify(username, pw):
    """The user row (dict) when the password is right and the account is enabled, else None. An
    unknown name costs the same time as a wrong password."""
    name = str(username or "").strip().lower()[:64]
    pw = pw if isinstance(pw, str) else ""
    u = by_name(name)
    ok = _check_pw(pw[:MAX_PASSWORD + 1], u["pw_hash"] if u else _DUMMY)
    return u if (u and ok and not u["disabled"]) else None


# --------------------------------------------------------------------------- #
#  users
# --------------------------------------------------------------------------- #
def _get(where, arg):
    try:
        with _db(create=False) as con:
            r = con.execute("SELECT * FROM users WHERE %s=?" % where, (arg,)).fetchone()
            return dict(r) if r else None
    except FileNotFoundError:
        return None


def by_name(name):
    return _get("username", str(name or "").strip().lower())


def by_id(uid):
    return _get("id", uid)


def count() -> int:
    try:
        with _db(create=False) as con:
            return con.execute("SELECT count(*) FROM users").fetchone()[0]
    except FileNotFoundError:
        return 0


def listing() -> list:
    """For the accounts page: never a hash or a secret."""
    try:
        with _db(create=False) as con:
            return [dict(r) for r in con.execute(
                "SELECT u.id, u.username, u.display_name, u.role, u.must_change, u.disabled, u.created_at, u.created_by, "
                "u.last_login_at, u.last_login_ip, s.user_id IS NOT NULL AS has_ssh FROM users u "
                "LEFT JOIN ssh_credentials s ON s.user_id=u.id ORDER BY u.username")]
    except FileNotFoundError:
        return []


def _role(r):
    if r not in ROLES:
        raise AccountError("Role must be viewer, operator or admin.")
    return r


def _display(d):
    d = " ".join(str(d or "").split())[:80]
    if any(ord(c) < 32 for c in d):
        raise AccountError("The name has characters that can't be used.")
    return d


def create(username, role, by, display_name="") -> str:
    """Returns the temporary password — the only time it can be seen."""
    name = str(username or "").strip().lower()
    if not _USERNAME.match(name):
        raise AccountError("Username: letters, digits and . _ @ + - (up to 64), starting with a letter or digit.")
    pw = _temp_password()
    row = (name, _display(display_name), _role(role), _hash_pw(pw), time.time(), by)
    try:
        with _db() as con:
            con.execute("INSERT INTO users(username,display_name,role,pw_hash,created_at,created_by) VALUES(?,?,?,?,?,?)", row)
    except sqlite3.IntegrityError:
        raise AccountError("There is already an account named %s." % name) from None
    return pw


def ensure_admin():
    """(username, temporary password) when there were no accounts and the first was made, else None."""
    if count():
        return None
    return DEFAULT_ADMIN, create(DEFAULT_ADMIN, "admin", "first start")


def _keep_an_admin(con, uid):
    if not con.execute("SELECT 1 FROM users WHERE role='admin' AND NOT disabled AND id<>?", (uid,)).fetchone():
        raise AccountError("This is the only working admin account. Make another admin first.")


def update(uid, role=None, disabled=None, display_name=None):
    """Change an account. A new role or disabling it ends its sessions."""
    with _db() as con:
        u = con.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if not u:
            raise AccountError("No such account.")
        role = u["role"] if role is None else _role(role)
        off = bool(u["disabled"]) if disabled is None else bool(disabled)
        if u["role"] == "admin" and not u["disabled"] and (role != "admin" or off):
            _keep_an_admin(con, uid)
        bump = 1 if (role != u["role"] or off != bool(u["disabled"])) else 0
        con.execute("UPDATE users SET role=?, disabled=?, display_name=?, auth_ver=auth_ver+? WHERE id=?",
                    (role, int(off), u["display_name"] if display_name is None else _display(display_name), bump, uid))
        return u["username"]


def delete(uid):
    with _db() as con:
        u = con.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if not u:
            raise AccountError("No such account.")
        if u["role"] == "admin" and not u["disabled"]:
            _keep_an_admin(con, uid)
        con.execute("DELETE FROM users WHERE id=?", (uid,))
        return u["username"]


def _set_pw(uid, pw, must_change) -> int:
    h = _hash_pw(pw)
    with _db() as con:
        con.execute("UPDATE users SET pw_hash=?, must_change=?, auth_ver=auth_ver+1 WHERE id=?", (h, int(must_change), uid))
        r = con.execute("SELECT auth_ver FROM users WHERE id=?", (uid,)).fetchone()
        if not r:
            raise AccountError("No such account.")
        return r[0]


def reset_password(uid) -> str:
    """A new temporary password; every session of the account ends."""
    pw = _temp_password()
    _set_pw(uid, pw, True)
    return pw


def change_password(uid, current, new) -> int:
    """By the person themself. Returns the new auth_ver: every OTHER session ends."""
    u = by_id(uid)
    if not u or not _check_pw(current if isinstance(current, str) else "", u["pw_hash"]):
        raise AccountError("The current password isn't right.")
    _policy(new, u["username"])
    if new == current:
        raise AccountError("Choose a password that's different from the current one.")
    return _set_pw(uid, new, False)


def note_login(uid, ip):
    with _db() as con:
        con.execute("UPDATE users SET last_login_at=?, last_login_ip=? WHERE id=?", (time.time(), ip, uid))


# --------------------------------------------------------------------------- #
#  SSH identity per user — stored for Remote Remediation, used by nothing yet
# --------------------------------------------------------------------------- #
NO_CRYPTO = ("SSH passwords and keys are stored encrypted, which needs the cryptography package on the console's "
             "machine: python3 -m pip install cryptography")


def crypto_ready() -> bool:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
        return True
    except Exception:                            # absent, or its native library doesn't load
        return False


def key_path() -> str:
    return path() + ".key"


def _master(create) -> bytes:
    """32 random bytes in their own file (0600), so a copy or backup of the database alone gives
    nothing away. Someone who can read both files can decrypt: that's this server's own account."""
    from core import service
    p = key_path()
    if not os.path.exists(p):
        if not create:
            raise AccountError("The key that encrypts SSH secrets is missing. Enter them again.")
        tmp = "%s.%s" % (p, secrets.token_hex(4))
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(base64.b64encode(secrets.token_bytes(32)).decode())
        os.replace(tmp, p)
    bad = service.file_problem(p)
    if bad:
        raise AccountError(bad)
    with open(p, encoding="ascii") as f:
        k = base64.b64decode(f.read().strip(), validate=True)
    if len(k) != 32:
        raise AccountError("The key that encrypts SSH secrets is damaged.")
    return k


def _seal(uid, field, text, key) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = secrets.token_bytes(12)
    aad = ("ensemble-ssh|%d|%s" % (uid, field)).encode()          # a value can't be moved to another user or field
    return "v1:" + base64.b64encode(nonce + AESGCM(key).encrypt(nonce, text.encode(), aad)).decode()


def _open(uid, field, blob, key) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if not str(blob).startswith("v1:"):
        raise AccountError("unknown secret format")
    raw = base64.b64decode(blob[3:], validate=True)
    return AESGCM(key).decrypt(raw[:12], raw[12:], ("ensemble-ssh|%d|%s" % (uid, field)).encode()).decode()


def ssh_status(uid) -> dict:
    """What is stored, never the values."""
    try:
        with _db(create=False) as con:
            r = con.execute("SELECT * FROM ssh_credentials WHERE user_id=?", (uid,)).fetchone()
    except FileNotFoundError:
        r = None
    out = {"username": r["username"] if r else "", "updated_at": r["updated_at"] if r else None}
    out.update({f: bool(r and r[f + "_enc"]) for f in SSH_SECRETS})
    return out


def set_ssh(uid, username=None, secrets_=None, clear=()):
    """Set the given fields of one user's SSH identity; a field not given stays as it is."""
    vals = {k: v for k, v in (secrets_ or {}).items() if k in SSH_SECRETS and v}
    if username is not None:
        username = str(username).strip()
        if username and not _SSH_USER.match(username):
            raise AccountError("That isn't a valid SSH username.")
    for k, v in vals.items():
        if not isinstance(v, str) or len(v) > (16384 if k == "private_key" else 1024) or "\0" in v:
            raise AccountError("The SSH %s can't be used." % k.replace("_", " "))
    if "private_key" in vals:
        pk = vals["private_key"].replace("\r\n", "\n").strip() + "\n"
        if not re.match(r"^-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY-----\n.+\n-----END ([A-Z0-9]+ )*PRIVATE KEY-----\n$", pk, re.S):
            raise AccountError("Paste the whole private key, from -----BEGIN to END-----. This isn't one"
                               + (" — it looks like the public key." if pk.startswith(("ssh-", "ecdsa-")) else "."))
        vals["private_key"] = pk
    if vals and not crypto_ready():
        raise AccountError(NO_CRYPTO)
    sealed = {}
    if vals:
        key = _master(True)
        sealed = {k: _seal(uid, k, v, key) for k, v in vals.items()}
    with _db() as con:
        if not con.execute("SELECT 1 FROM users WHERE id=?", (uid,)).fetchone():
            raise AccountError("No such account.")
        con.execute("INSERT OR IGNORE INTO ssh_credentials(user_id,updated_at) VALUES(?,?)", (uid, time.time()))
        if username is not None:
            con.execute("UPDATE ssh_credentials SET username=? WHERE user_id=?", (username, uid))
        for f in SSH_SECRETS:                    # f is one of three constants, never input
            if f in sealed or f in clear:
                con.execute("UPDATE ssh_credentials SET %s_enc=? WHERE user_id=?" % f, (sealed.get(f), uid))
        con.execute("UPDATE ssh_credentials SET updated_at=? WHERE user_id=?", (time.time(), uid))


def clear_ssh(uid):
    with _db() as con:
        con.execute("DELETE FROM ssh_credentials WHERE user_id=?", (uid,))


def ssh_credentials(uid) -> dict:
    """SERVER-SIDE ONLY, for Remote Remediation when it lands: {username, password, private_key,
    passphrase} in the clear. Never return this from an action."""
    with _db(create=False) as con:
        r = con.execute("SELECT * FROM ssh_credentials WHERE user_id=?", (uid,)).fetchone()
    if not r:
        return {}
    out, key = {"username": r["username"]}, None
    for f in SSH_SECRETS:
        if r[f + "_enc"]:
            key = key or _master(False)
            try:
                out[f] = _open(uid, f, r[f + "_enc"], key)
            except AccountError:
                raise
            except Exception:
                raise AccountError("The stored SSH %s can't be decrypted. Enter it again." % f.replace("_", " ")) from None
    return out


# --------------------------------------------------------------------------- #
#  audit
# --------------------------------------------------------------------------- #
def audit(event, username, role="", ip="", ok=True, detail=None):
    """Never raises: a full disk must not turn a finished write into an error. It does get reported."""
    try:
        d = detail if isinstance(detail, str) else json.dumps(detail, sort_keys=True, default=str) if detail else ""
        with _db() as con:
            cur = con.execute("INSERT INTO audit(at,username,role,ip,event,ok,detail) VALUES(?,?,?,?,?,?,?)",
                              (time.time(), str(username or "?")[:64], role or "", str(ip or "")[:64], str(event)[:120],
                               int(bool(ok)), d[:1000]))
            if cur.lastrowid % 1000 == 0:
                con.execute("DELETE FROM audit WHERE id<=?", (cur.lastrowid - AUDIT_KEEP,))
    except Exception as e:
        print("WARNING: could not write the audit log: %s" % e, flush=True)


def audit_rows(q="", limit=500):
    """Newest first. limit=None: every row (the CSV export)."""
    q = str(q or "").strip()
    like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    where = " WHERE username LIKE ? ESCAPE '\\' OR event LIKE ? ESCAPE '\\' OR detail LIKE ? ESCAPE '\\'" if q else ""
    args = (like,) * 3 if q else ()
    try:
        with _db(create=False) as con:
            n = con.execute("SELECT count(*) FROM audit" + where, args).fetchone()[0]
            rows = con.execute("SELECT * FROM audit" + where + " ORDER BY id DESC LIMIT ?",
                               args + (-1 if limit is None else int(limit),)).fetchall()
            return n, [dict(r) for r in rows]
    except FileNotFoundError:
        return 0, []


# --------------------------------------------------------------------------- #
#  python3 run.py users …   (also the way back in when every admin is locked out)
# --------------------------------------------------------------------------- #
USAGE = """usage: python3 run.py users                          list the accounts (makes the first admin if there are none)
       python3 run.py users add NAME viewer|operator|admin
       python3 run.py users reset NAME                 new temporary password, and enable the account"""


def show_new(name, pw):
    print("\n  Account  %s\n  Temporary password  %s\n  Shown only this once. It must be changed at the first sign-in.\n" % (name, pw))


def cli(args) -> int:
    try:
        if not args:
            first = ensure_admin()
            if first:
                audit("account.create", "command line", detail={"account": first[0], "role": "admin"})
                show_new(*first)
            for u in listing():
                print("  %-24s %-9s %s" % (u["username"], u["role"], "disabled" if u["disabled"] else
                                          "temporary password" if u["must_change"] else ""))
            return 0
        if args[0] == "add" and len(args) == 3:
            pw = create(args[1], args[2], "command line")
            audit("account.create", "command line", detail={"account": args[1].lower(), "role": args[2]})
            show_new(args[1].lower(), pw)
            return 0
        if args[0] == "reset" and len(args) == 2:
            u = by_name(args[1])
            if not u:
                raise AccountError("No such account.")
            update(u["id"], disabled=False)
            pw = reset_password(u["id"])
            audit("account.reset", "command line", detail={"account": u["username"]})
            show_new(u["username"], pw)
            return 0
    except (AccountError, sqlite3.Error, OSError) as e:
        print("ERROR: %s" % e)
        return 1
    print(USAGE)
    return 2
