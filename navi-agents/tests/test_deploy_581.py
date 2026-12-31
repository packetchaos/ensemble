"""Build 581 — the AWS and Google Cloud test servers are set up the same way, and neither is open to everyone.
Run: python3 tests/test_deploy_581.py"""
import os
import re
import shutil
import subprocess
import sys
import textwrap

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEPLOY = os.path.join(ROOT, "deploy")
fails = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        fails.append(msg)


def read(*p):
    with open(os.path.join(DEPLOY, *p), encoding="utf-8") as f:
        return f.read()


if not os.path.isdir(DEPLOY):
    print("SKIP: no deploy folder beside navi-agents")
    sys.exit(0)

START, END = "STEP='waiting for the network'", "systemctl daemon-reload"


def shared(s):
    return s[s.index(START):s.rindex(END)]


aws = read("aws", "ensemble.yaml")
aws = textwrap.dedent(aws[aws.index("Fn::Base64: !Sub |\n") + 19:aws.index('  # the stack is "complete"')])
gcp = read("gcp", "startup.sh")
check(shared(aws.replace("${!", "${")) == shared(gcp), "both clouds install and run the Ensemble with the same script")
check(gcp.index("[ ! -e /etc/ensemble.installed ] || exit 0") < gcp.index(START), "a reboot doesn't set the server up again")

tf = read("gcp", "main.tf")
check("0.0.0.0/0" not in tf and "::/0" not in tf, "nothing in main.tf opens the server to everyone")
check(re.findall(r"source_ranges\s*=\s*(.+)", tf) == ["var.allowed_ips", '["35.235.240.0/20"]'],
      "HTTPS from the listed addresses, SSH only through Google's proxy")
check(not re.search(r"^\s*service_account\s*\{", tf, re.M), "the server has no Google Cloud identity")
check("ignore_changes = [boot_disk[0].initialize_params, metadata]" in tf, "a new image never replaces a server with data")

if shutil.which("bash"):
    for f in ("startup.sh", "gcp.sh"):
        r = subprocess.run(["bash", "-n", os.path.join(DEPLOY, "gcp", f)], capture_output=True)
        check(r.returncode == 0, "%s is valid bash" % f)
sh, doc = read("gcp", "gcp.sh"), read("gcp", "README.md")
cmds = set(re.findall(r"bash gcp\.sh ([a-z]+)", doc))
check(cmds and all(re.search(r"^  %s\)" % c, sh, re.M) for c in cmds), "every gcp.sh command in the guide exists %s" % sorted(cmds))
helper = set(re.findall(r"^\s+([a-z-]+)\)", gcp[gcp.index("/usr/local/bin/ensemble <<"):], re.M))
used = set(re.findall(r"bash gcp\.sh run ([a-z-]+)", doc))
check(used and used <= helper, "every server command in the guide exists %s" % sorted(used - helper))
print()
print("%d failure(s)" % len(fails) if fails else "ALL PASS")
sys.exit(1 if fails else 0)
