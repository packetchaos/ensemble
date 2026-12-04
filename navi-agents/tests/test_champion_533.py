"""Regression tests — build 533: the champion fix ("🏆 One fix …", Exposure Routes).

  · A fix groups every advisory one patch clears (all kernel advisories on a host are ONE
    kernel update), so three kernel advisories on one host beat a single bigger advisory.
  · Ranked by CVE line-items: per asset, DISTINCT CVEs across the group's plugins — a CVE
    listed by two advisories on the same asset counts once.
  · A fix on many assets beats a longer CVE list on one asset when it clears more line-items.
  · Informational plugins are never a fix, even when their record lists CVEs.
  · Severity / VPR are the group's real highest values (no hard-coded "not the riskiest").
  · A tag scope only counts the tag's assets.
Run: python3 tests/test_champion_533.py"""
import os
import sqlite3
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
TMP = tempfile.mkdtemp(prefix="hounds-533-champion-")
DB = os.path.join(TMP, "navi.db")
os.environ.update({"NAVI_DB_PATH": DB, "NAVI_CACHE_DIR": os.path.join(TMP, "cache"), "HOUNDS_NO_SUMMARY": "1"})

from core import champion, tagscope  # noqa: E402

FAIL = []


def check(ok, msg):
    print(("PASS " if ok else "FAIL ") + msg)
    if not ok:
        FAIL.append(msg)


def cves(prefix, n, start=0):
    return "[" + ", ".join("'CVE-2026-%s%04d'" % (prefix, i) for i in range(start, start + n)) + "]"


def build(rows_plugins, rows_vulns, tags=()):
    if os.path.exists(DB):
        os.remove(DB)
    c = sqlite3.connect(DB)
    c.execute("CREATE TABLE plugins (plugin_id TEXT, name TEXT, cves TEXT, severity TEXT, vpr_score TEXT)")
    c.execute("CREATE TABLE vulns (asset_uuid TEXT, asset_hostname TEXT, asset_ip TEXT, plugin_id TEXT, state TEXT)")
    c.execute("CREATE TABLE tags (asset_uuid TEXT, tag_key TEXT, tag_value TEXT)")
    c.executemany("INSERT INTO plugins VALUES (?,?,?,?,?)", rows_plugins)
    c.executemany("INSERT INTO vulns VALUES (?,?,?,?,'OPEN')", rows_vulns)
    c.executemany("INSERT INTO tags VALUES (?,?,?)", tags)
    c.commit()
    c.close()


# --- 1. three kernel advisories on one host vs one bigger single advisory on another host
build([("1", "Ubuntu 22.04 LTS : Linux kernel vulnerabilities (USN-1-1)", cves("1", 100), "high", "8.0"),
       ("2", "Ubuntu 22.04 LTS : Linux kernel vulnerabilities (USN-2-1)", cves("2", 90), "high", "9.0"),
       ("3", "Ubuntu 22.04 LTS / Pro Realtime 22.04 LTS : Linux kernel vulnerabilities (USN-3-1)", cves("1", 10, 95), "medium", "9.2"),
       ("9", "Oracle Java SE Multiple Vulnerabilities (October 2026 CPU)", cves("9", 150), "critical", "7.0")],
      [("a", "ubuntutwo", "10.0.0.2", "1"), ("a", "ubuntutwo", "10.0.0.2", "2"), ("a", "ubuntutwo", "10.0.0.2", "3"),
       ("b", "javabox", "10.0.0.3", "9")])
r = champion.compute(DB)
# plugin 3 lists CVE-…10095..10104: 5 overlap plugin 1 (10095..10099), 5 are new
check(r and r["fix"].lower() == "linux kernel" and r["platform"] == "Ubuntu",
      "kernel advisories group into one fix (%s / %s)" % (r and r["fix"], r and r["platform"]))
check(r["advisories"] == 3, "all three kernel advisories are in the fix (%s)" % r["advisories"])
check(r["cve_count"] == 195, "distinct CVEs: 100 + 90 + 5 new = 195 (%s)" % r["cve_count"])
check(r["line_items"] == 195 and r["assets"] == 1, "one asset → line-items = distinct CVEs (%s on %s)" % (r["line_items"], r["assets"]))
check(r["host"] == "ubuntutwo", "single-asset fix names the host (%s)" % r["host"])
check(r["severity"] == "high" and r["vpr"] == 9.2, "severity / VPR are the group's highest (%s, %s)" % (r["severity"], r["vpr"]))

# --- 2. a fix on many assets beats a longer list on one asset; info plugins are never a fix
build([("10", "CentOS 7 : kernel (RHSA-2020:1)", cves("3", 20), "high", "7.0"),
       ("11", "CentOS 7 : kernel (RHSA-2020:2)", cves("4", 10), "critical", "9.5"),
       ("12", "Google Chrome < 149.0.7827.53 Multiple Vulnerabilities", cves("5", 100), "high", "8.0"),
       ("19506", "Nessus Scan Information", cves("6", 500), "info", None)],
      [(u, "h" + u, None, "10") for u in "abcdefgh"] + [(u, "h" + u, None, "11") for u in "abcd"]
      + [("z", "chromebox", None, "12")] + [(u, "h" + u, None, "19506") for u in "abcdefghz"],
      tags=[(u, "Env", "Prod") for u in "ab"])
r = champion.compute(DB)
check(r["fix"].lower() == "kernel" and r["assets"] == 8, "8-host kernel fix wins (%s on %s)" % (r["fix"], r["assets"]))
check(r["line_items"] == 8 * 20 + 4 * 10, "line-items = 8x20 + 4x10 = 200 (%s)" % r["line_items"])
check(r["line_items"] > 100, "…more than Chrome's 100 CVEs on one host")
check(r["severity"] == "critical" and r["vpr"] == 9.5, "critical / VPR 9.5 from RHSA-2020:2 (%s, %s)" % (r["severity"], r["vpr"]))
check("19506" not in {p["plugin_id"] for p in r["plugins"]}, "Nessus Scan Information (info) is never a fix")

# --- 3. a tag scope counts only the tag's assets
frag, args = tagscope.sql("Env", "Prod", "v.asset_uuid")
r = champion.compute(DB, scope_frag=frag, scope_args=args)
check(r["assets"] == 2 and r["line_items"] == 2 * 30, "tag Env:Prod → 2 assets, 2 x (20+10) = 60 (%s on %s)" % (r["line_items"], r["assets"]))

# --- 4. names → (platform, product)
for name, want in [("KB5034441: Windows 10 Version 22H2 Security Update (January 2024)", ("windows", "windows 10 version 22h2")),
                   ("Debian dla-4866 : firefox-esr - security update", ("debian", "firefox-esr")),
                   ("CentOS 7 : java-1.8.0-openjdk (RHSA-2023:1904)", ("centos", "java-openjdk")),
                   ("Apache 2.4.x < 2.4.58 Multiple Vulnerabilities", ("", "apache")),
                   ("Security Updates for Microsoft Office Products (March 2024)", ("", "microsoft office products"))]:
    got = champion._norm(name)[:2]
    check(got == want, "%s → %s" % (name, got))

print("\n%d failure(s)" % len(FAIL))
sys.exit(1 if FAIL else 0)
