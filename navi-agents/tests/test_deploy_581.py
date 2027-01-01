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
check("ignore_changes = [boot_disk[0].initialize_params, metadata, scratch_disk]" in tf, "a new image never replaces a server with data")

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

# build 582: sizes, the fast disk, and a nightly sync that lives in the repo (so `update` updates it)
disk = read("server", "ensemble-fast-disk")
check("tools/nightly_sync.py" in gcp and os.path.isfile(os.path.join(ROOT, "navi-agents", "tools", "nightly_sync.py")), "the nightly sync runs the repo's script")
check("core.release_pipeline nightly 02:00" in gcp and ".timer" not in gcp, "setup turns on the console's schedule, and no second one exists beside it")
check(len(aws.encode()) < 16384, "the AWS setup script fits in user data (%d of 16384 bytes)" % len(aws.encode()))
check("-/mnt/ensemble-fast" in gcp and "ensemble-fast-disk.service" in gcp.split("[Service]")[0], "the console may write the fast copy, and waits for the disk")
check('-m 0000 "$MNT"' in disk and disk.index("mkfs") > disk.index("left alone"), "an unmounted fast disk can't be written, a disk with data isn't formatted")
yaml = read("aws", "ensemble.yaml")
check(all(re.search(r"^    %s: +\{Type:" % z, yaml, re.M) for z in ("small", "standard", "large"))
      and all("  %s)" % z in sh for z in ("small", "standard", "large")), "the same three sizes on both clouds")
check("--discard-local-ssd=true" in sh, "Google is told the fast disk may be emptied when the server stops")
ad = read("aws", "README.md")
used = set(re.findall(r"sudo ensemble ([a-z-]+)", ad))
check(used and used <= helper, "every server command in the AWS guide exists %s" % sorted(used - helper))
if shutil.which("bash"):
    r = subprocess.run(["bash", "-n", os.path.join(DEPLOY, "server", "ensemble-fast-disk")], capture_output=True)
    check(r.returncode == 0, "ensemble-fast-disk is valid bash")
# build 584: your own server. The same units and the same `ensemble` command as the clouds
own = read("server", "install.sh")


def part(s, name):
    i = s.index("cat > %s <<'EOF'" % name)
    return s[i:s.index("\nEOF\n", i)]


for n in ("/etc/systemd/system/ensemble.service", "/etc/systemd/system/ensemble-sync.service", "/usr/local/bin/ensemble"):
    check(part(own, n) == part(gcp, n), "%s is the same on your own server" % n.rsplit("/", 1)[1])
env = set(re.findall(r"^([A-Z_]+)=", gcp[gcp.index("cat > /etc/ensemble.env"):gcp.index("chmod 0640 /etc/ensemble.env")], re.M)) - {"TZ", "HOUNDS_ALLOWED_HOSTS"}
check(env == set(re.findall(r"^default ([A-Z_]+) ", own, re.M)), "and so are the settings, apart from the clock and the names")
check(own.rstrip().endswith('main "$@" </dev/null'), "a download that breaks off halfway runs nothing")
check("mkfs" not in own and "firewall-cmd --permanent" in own and not re.search(r"^\s*(ufw allow|firewall-cmd --perm)", own, re.M),
      "the installer formats no disk and opens no firewall")
od = read("server", "README.md")
opts = set(re.findall(r"`(--[a-z-]+)", od))
check(opts == set(re.findall(r"^    (--[a-z-]+)\)", own, re.M)), "every option is in the guide %s" % sorted(opts))
used = set(re.findall(r"sudo ensemble ([a-z-]+)", od))
check(used and used <= helper, "every server command in the guide exists %s" % sorted(used - helper))
if shutil.which("bash"):
    r = subprocess.run(["bash", "-n", os.path.join(DEPLOY, "server", "install.sh")], capture_output=True)
    check(r.returncode == 0, "install.sh is valid bash")
print()
print("%d failure(s)" % len(fails) if fails else "ALL PASS")
sys.exit(1 if fails else 0)
