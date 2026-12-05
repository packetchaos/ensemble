"""SLA clock — when does a finding's SLA clock start, and what counts as its fix date?

One setting for SLA Tracker (and everything that reads its numbers: Exposure Score's overdue factor
is separate and keeps first seen). Set in Settings → SLA policy; stored like the crown-jewel line:

  NAVI_SLA_CLOCK     first_seen      (default) the day a scan first found it on the asset
                     seen_and_patch  the LATER of first seen and the vendor's patch publication date
                     patch_published the vendor's patch publication date
                     vuln_published  the vulnerability's publication date (navi 8.8.4+ records it)
  NAVI_SLA_FIX_DATE  fixed           (default) fixed.last_fixed — the scan that confirmed it gone
                     last_seen       the last scan that still saw it (earlier; the fallback anyway
                                     when the Fixed table isn't built)

A finding whose plugin has no date for the chosen basis keeps first seen, and is counted, so the
page can say how many fell back. navi's own Pass/Fail verdict (`navi config sla calculate`) is
navi's rule and doesn't change with this setting.
"""
import os

ENV_CLOCK = "NAVI_SLA_CLOCK"
ENV_FIX = "NAVI_SLA_FIX_DATE"
DEFAULT_CLOCK = "first_seen"
DEFAULT_FIX = "fixed"

CLOCKS = {
    "first_seen": {
        "label": "First seen",
        "short": "first seen",
        "column": None,
        "help": "The clock starts the day a scan first found the vulnerability on the asset. "
                "Simple and always available — but days when no fix existed yet count against the team.",
    },
    "seen_and_patch": {
        "label": "Fixable and seen — later of first seen and patch published",
        "short": "later of first seen and patch published",
        "column": "patch_publication_date",
        "recommended": True,
        "help": "The clock starts only when you can both see the finding and fix it: patch published "
                "before first seen → first seen; patch published after first seen → patch published; "
                "no patch date → first seen.",
        "why": "An SLA should measure how fast the team responds, not how old the vulnerability is. "
               "Starting at the patch date alone makes old vulnerabilities overdue the moment they are "
               "found — a 2019 OpenSSL patch found today on a newly scanned server is already years past "
               "a 30-day SLA, through no fault of the team, and those findings bury the real misses. "
               "Starting at first seen alone counts days when there was nothing to apply — a zero-day "
               "found before the vendor ships a fix. Taking whichever comes later starts the clock on the "
               "earliest day the team can reasonably be held to, so what shows as overdue is what you "
               "actually controlled.",
    },
    "patch_published": {
        "label": "Patch published",
        "short": "patch published",
        "column": "patch_publication_date",
        "help": "The clock starts the day the vendor published a fix, whenever the finding was found. "
                "Measures exposure since a fix existed; an old vulnerability on a newly scanned asset "
                "can be overdue on the day it is found. No patch date → first seen.",
    },
    "vuln_published": {
        "label": "Vulnerability published",
        "short": "vulnerability published",
        "column": "vuln_publication_date",
        "help": "The clock starts the day the vulnerability was publicly disclosed (Tenable's "
                "Vulnerability Published date) — Tenable VM's own alternative to first seen. Needs "
                "navi 8.8.4+ and a vulns sync to record the date. No date → first seen.",
    },
}

FIX_DATES = {
    "fixed": {"label": "Fixed date (last fixed)", "short": "fixed date",
              "help": "The scan that confirmed the finding gone (fixed.last_fixed). Needs the Fixed table; "
                      "without it the last seen date is used."},
    "last_seen": {"label": "Last seen", "short": "last seen",
                  "help": "The last scan that still saw the finding — earlier than the real fix date by up to "
                          "one scan interval, so days to fix read a little shorter."},
}


def clock() -> str:
    v = (os.environ.get(ENV_CLOCK) or "").strip().lower()
    return v if v in CLOCKS else DEFAULT_CLOCK


def fix_date() -> str:
    v = (os.environ.get(ENV_FIX) or "").strip().lower()
    return v if v in FIX_DATES else DEFAULT_FIX


def valid_clock(v):
    s = str(v if v is not None else "").strip().lower()
    if s == "":
        return True, None, ""
    if s in CLOCKS:
        return True, s, ""
    return False, None, "SLA clock must be one of: " + ", ".join(CLOCKS)


def valid_fix(v):
    s = str(v if v is not None else "").strip().lower()
    if s == "":
        return True, None, ""
    if s in FIX_DATES:
        return True, s, ""
    return False, None, "SLA fix date must be one of: " + ", ".join(FIX_DATES)


def definition() -> dict:
    c, f = clock(), fix_date()
    return {"clock": c, "fix_date": f, "label": CLOCKS[c]["label"], "short": CLOCKS[c]["short"],
            "fix_label": FIX_DATES[f]["label"], "column": CLOCKS[c]["column"],
            "clocks": [{"key": k, **{x: v.get(x) for x in ("label", "help", "why", "recommended")}}
                       for k, v in CLOCKS.items()],
            "fix_dates": [{"key": k, **v} for k, v in FIX_DATES.items()],
            "default_clock": DEFAULT_CLOCK, "default_fix": DEFAULT_FIX}


def sig() -> str:
    """Part of SLA Tracker's cache signature: a new clock rebuilds its cached results."""
    return "clock=%s;fix=%s" % (clock(), fix_date())
