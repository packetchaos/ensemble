"""Build 537 — the Recast / Accept gate: creating, changing or deleting a Recast or Accept rule
needs writes AND NAVI_RECAST (or an ALLOW_RECAST file), checked at the one choke point in
core.navi_cli, so every path (Recast & Accept, the ⚖ dialog, Exposure Routes, AI drafts) is
covered. Blocked attempts never reach navi, are still logged, and say exactly what to turn on.
Fake navi (no network); a temp Tagging-log db. Run: python3 tests/test_recast_gate_537.py"""
import atexit
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
TMP = tempfile.mkdtemp(prefix="ens-recastgate-")
atexit.register(shutil.rmtree, TMP, ignore_errors=True)
os.environ.update({"NAVI_TAGLOG_DB": os.path.join(TMP, "taglog.db"), "NAVI_CACHE_DIR": os.path.join(TMP, "cache"),
                   "NAVI_DB_PATH": os.path.join(TMP, "navi.db")})
os.environ.pop("NAVI_RECAST", None)

fails = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        fails.append(msg)


from core import navi_cli  # noqa: E402
os.environ.pop("NAVI_RECAST", None)   # importing core loads hounds.config.json (Settings) — a saved
                                     # "Allow Recast / Accept" must not decide the gate under test

SENT = []
navi_cli._drop_recast_cache = lambda: None
navi_cli._recast_enable_file = lambda: ""          # ignore a real ALLOW_RECAST file in the repo
navi_cli._recast_run = lambda cmd, timeout=None: (SENT.append(cmd) or
                                                   {"ok": True, "rule_id": "9" * 8 + "-9999-9999-9999-" + "9" * 12,
                                                    "message": "ok", "cmd": " ".join(cmd[:4])})
navi_cli.navi_available = lambda: True
SPEC = {"rule_name": "Accept 100 on lab", "resource_type": "HOST", "action": "ACCEPT", "comment": "lab only",
        "expires_at": "2099-01-01", "filter": {"and": [{"property": "definition.id", "operator": "eq", "value": ["100"]}]}}
RID = "11111111-1111-1111-1111-111111111111"

# 1) writes off → blocked, names writes first
navi_cli.allow_writes = lambda: False
r = navi_cli.recast_create(dict(SPEC), agent="test")
check(r.get("blocked") and not SENT and "NAVI_ALLOW_WRITES" in r["message"], "writes off: blocked, nothing sent, says writes first")

# 2) writes on, NAVI_RECAST off → still blocked, names NAVI_RECAST — for create, update and delete
navi_cli.allow_writes = lambda: True
check(not navi_cli.recast_enabled() and "NAVI_RECAST" in navi_cli.recast_gate_reason(),
      "writes alone do not enable Recast / Accept")
r = navi_cli.recast_create(dict(SPEC), agent="test")
check(r.get("blocked") and not SENT and "NAVI_RECAST" in r["message"], "create blocked without NAVI_RECAST")
r = navi_cli.recast_update(RID, {"disabled": True, "disabled_reason": "x"}, agent="test")
check(r.get("blocked") and not SENT, "update blocked without NAVI_RECAST (%s)" % r.get("message", "")[:60])
r = navi_cli.recast_delete(RID, agent="test")
check(r.get("blocked") and not SENT, "delete blocked without NAVI_RECAST")
check(r.get("recast_log") is not None, "a blocked attempt is still written to the Recast log")

# 3) a bad rule is refused before the gate matters
r = navi_cli.recast_create({"rule_name": "x"}, agent="test")
check(r.get("refused") and not SENT, "an invalid rule is refused, not sent")

# 4) both on → the rule goes to navi
os.environ["NAVI_RECAST"] = "1"
check(navi_cli.recast_enabled() and navi_cli.recast_gate_reason() == "", "writes + NAVI_RECAST enables Recast / Accept")
r = navi_cli.recast_create(dict(SPEC), agent="test")
check(r.get("ok") and len(SENT) == 1 and SENT[0][1:4] == ["action", "recast", "create"], "create runs navi action recast create")
os.environ["NAVI_RECAST"] = "0"
check(not navi_cli.recast_enabled(), "NAVI_RECAST=0 is off")
os.environ.pop("NAVI_RECAST", None)

# 5) the gate is visible: health, Settings ▸ Environment (guarded + persisted), the agent status
from core import health, config_store  # noqa: E402
from agents.settings import api as SA  # noqa: E402
h = health.health()
check("recast_enabled" in h and "recast_gate_reason" in h, "/api/health reports the Recast / Accept gate")
f = next((x for x in SA._ENV_FIELDS if x["key"] == "NAVI_RECAST"), None)
check(f and f.get("bool") and f.get("guarded"), "Settings has a guarded NAVI_RECAST toggle")
check("NAVI_RECAST" in config_store.MANAGED, "NAVI_RECAST persists through the config store")
from agents.recast import api as RA  # noqa: E402
o, _ = RA.run({})
check(o["writes_enabled"] is False and "NAVI_RECAST" in o["write_gate"], "Recast & Accept shows the recast gate, not just writes")
src = open(os.path.join(ROOT, "web", "assets", "console.js"), encoding="utf-8").read()
check("h.recast_enabled" in src, "the ⚖ dialog warns from the recast gate")
src = open(os.path.join(ROOT, "agents", "exproute", "page.html"), encoding="utf-8").read()
check("RC_GATE_NOTE()" in src, "Exposure Routes' rule dialog warns from the recast gate")


def test_recast_gate():
    assert not fails, "\n".join(fails)


if __name__ == "__main__":
    print(f"\n{len(fails)} failure(s)")
    sys.exit(1 if fails else 0)
