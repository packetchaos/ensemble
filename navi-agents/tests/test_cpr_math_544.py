"""Build 544 — Configuration Priority shows its math. Every control carries `why` (inherent + threat
points, the driving technique with its baseline / KEV / open-here) and `worst` (the asset behind Max,
its four parts and their reasons); the page's hover re-adds them. Checks: every Rating, Max, Mean,
Leverage and finding CPR is reproduced from the shown parts (half-up rounding, so 8.55 → 8.6); the
threat formula reproduces each technique's threat; the page wires the hover on all four columns and on
the findings' CPR, and its script parses. Uses sample_navi.db read-only; no navi, no network.
Run: python3 tests/test_cpr_math_544.py"""
import os, sys, re, shutil, subprocess, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T = tempfile.mkdtemp(prefix="hounds-cprmath-"); import atexit; atexit.register(shutil.rmtree, T, ignore_errors=True)
os.environ["NAVI_CACHE_DIR"] = T + "/cache"
from core import config_priority as cp
ok = 0


def check(c, msg):
    global ok
    assert c, msg
    ok += 1


check(cp.r1(8.55) == 8.6 and cp.r1(8.549) == 8.5 and cp.r1(8.5475) == 8.5 and cp.r1(0.05) == 0.1, "half-up rounding")
r = cp.overview(path=os.path.join(ROOT, "sample_navi.db"), kev_catalog=({"vulnerabilities": []}, "test"))
check(r["ok"] and r["controls"], "a run with controls")
for c in r["controls"]:
    w, W = c["why"], c["worst"]
    check(abs(w["pts_inherent"] - w["inherent"] / 10 * 4.5) < 1e-3 and abs(w["pts_threat"] - w["threat"] * 2.5) < 1e-3, f"{c['check_name']}: points")
    check(cp.r1((w["pts_inherent"] + w["pts_threat"]) / 7 * 10) == c["rating"], f"{c['check_name']}: Rating from its parts")
    check(W and cp.r1(sum(W["parts"].values())) == c["max"], f"{c['check_name']}: Max from the worst asset's parts")
    check(abs(W["parts"]["exposure"] - W["exposure"] * 1.5) < 1e-3 and abs(W["parts"]["business"] - W["business"] * 1.5) < 1e-3,
          f"{c['check_name']}: exposure / business points from their values")
    check(W["exposure_why"] and W["business_why"], f"{c['check_name']}: reasons for exposure and business")
    check(cp.r1(c["sum"] / c["failed"]) == c["mean"] and cp.r1(c["sum"]) == c["leverage"], f"{c['check_name']}: Mean and Leverage")
    d = w["driver"]
    if d:
        t = d["baseline"] + (1 - d["baseline"]) * (0.6 * d["kev"] + 0.4 * (1 if d["estate"] else 0))
        check(abs(t - w["threat"]) < 0.002, f"{c['check_name']}: threat formula ({t} vs {w['threat']})")
    else:
        check(w["threat"] == 0, f"{c['check_name']}: no technique → no threat")
for f in r["findings"]:
    check(cp.r1(sum(f["parts"].values())) == f["cpr"], f"finding {f['host']} · {f['check_name']}: CPR from its parts")
page = open(os.path.join(ROOT, "agents", "config_priority", "page.html"), encoding="utf-8").read()
for col in ("rating", "max", "mean", "leverage"):
    check(f"':{col}'" in page, f"hover on {col}")
check("mathCell('fnd:'" in page and "function mathHtml(" in page and "id='mathTip'" in page, "hover on findings + the floating panel")
node = shutil.which("node")
if node:
    js = os.path.join(T, "p.js")
    open(js, "w", encoding="utf-8").write("\n".join(re.findall(r"<script>(.*?)</script>", page, re.S)))
    check(subprocess.run([node, "--check", js], capture_output=True).returncode == 0, "the page script parses")
print(f"ok — {ok} checks")
