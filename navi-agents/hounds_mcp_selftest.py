"""Guardrail for the navi Ensemble MCP server (hounds_mcp.py).

Run against whatever NAVI_DB_PATH points at (default: bundled sample):
  1. PARITY   — the Executive tools return EXACTLY what their core engines return, and
                ensemble_run returns exactly what the console's dispatcher returns.
  2. SHAPE    — the Executive payloads still carry the keys the persona artifact renders.
  3. COVERAGE — the roster is every deployed specialist discovery finds (minus the control
                plane): a new agents/<id>/ shows up here with no MCP change, or this fails.
  4. READ-ONLY — every write action of every specialist, and any payload carrying
                confirm / armed / force / send, is refused before dispatch.
  5. LIMITS   — answers stay under HOUNDS_MCP_MAX_BYTES; a run past wait_s detaches and is
                collected with ensemble_job.

Usage:  NAVI_DB_PATH=./sample_navi.db python hounds_mcp_selftest.py
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("NAVI_DB_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_navi.db"))
# the self-test's own calls never land in the real usage / AI logs
import tempfile                                                    # noqa: E402
_TMP = tempfile.mkdtemp(prefix="hounds-mcp-selftest-")
os.environ["HOUNDS_MCP_USAGE_LOG"] = os.path.join(_TMP, "mcp_usage.jsonl")
os.environ["NAVI_TAGLOG_DB"] = os.path.join(_TMP, "tag_jobs.db")
from core import fused_score, insights, launcher as L, discovery
import hounds_mcp as H

# keys the Executive artifact depends on — the contract it renders against
EXPOSURE_KEYS = {"ok", "kpi", "factors", "assets", "total", "worst", "convergence"}
KPI_KEYS = {"assets", "critical", "high", "estate", "avg", "factor_totals"}
SCENT_KEYS = {"ok", "nemesis", "bands", "risk_by_hound", "radar", "funnel",
              "reduction", "champion", "posture", "blind", "convergence"}


def _check(name, ok, detail=""):
    print(("  ok  " if ok else " FAIL ") + name + ((" — " + detail) if detail else ""))
    return bool(ok)



def main():
    print("navi Ensemble MCP self-test · NAVI_DB_PATH=%s\n" % os.environ.get("NAVI_DB_PATH"))
    passed = True

    # ---- 1/2. Executive tools: parity + shape --------------------------------------------
    ov_tool, ov_core = H._exposure_overview(), fused_score.overview()
    passed &= _check("exposure_overview parity (tool == core)", ov_tool == ov_core)
    missing = EXPOSURE_KEYS - set(ov_tool)
    passed &= _check("exposure_overview shape", not missing, "missing " + ", ".join(sorted(missing)) if missing else "")
    kmiss = KPI_KEYS - set(ov_tool.get("kpi", {}))
    passed &= _check("exposure_overview kpi shape", not kmiss, "missing " + ", ".join(sorted(kmiss)) if kmiss else "")
    wsum = sum(f["max"] for f in ov_tool.get("factors", []))
    passed &= _check("exposure_overview factor weights sum to 100", wsum == 100, "sum=%s" % wsum)

    sb_tool, sb_core = H._scent_board(), insights.scent_board()
    passed &= _check("scent_board parity (tool == core)", sb_tool == sb_core)
    smiss = SCENT_KEYS - set(sb_tool)
    passed &= _check("scent_board shape", not smiss, "missing " + ", ".join(sorted(smiss)) if smiss else "")
    passed &= _check("scent_board radar has axes", bool(sb_tool.get("radar")))
    passed &= _check("scent_board risk_by_hound non-empty", bool(sb_tool.get("risk_by_hound")))

    # ---- 3. coverage: the roster IS discovery ---------------------------------------------
    want = {r["id"] for r in discovery.discover()
            if not r["meta"].get("hidden") and r["id"] not in H.DENY_AGENTS}
    ro = H._roster()
    got = {s["id"] for s in ro["specialists"]}
    passed &= _check("roster == discovered specialists (%d)" % len(want), got == want,
                     "missing %s / extra %s" % (sorted(want - got), sorted(got - want)) if got != want else "")
    undeployed = [s["id"] for s in ro["specialists"] if not s["deployed"]]
    passed &= _check("every specialist deployed", not undeployed, ", ".join(undeployed))
    passed &= _check("no control-plane agent exposed",
                     not ({s["id"] for s in ro["specialists"] + ro["services"]} & H.DENY_AGENTS))
    passed &= _check("roster fits one answer", len(json.dumps(ro)) <= H.MAX_BYTES, "%d bytes" % len(json.dumps(ro)))

    # ---- 4. read-only ---------------------------------------------------------------------
    leaked = []
    for aid, acts in L.DISPATCH.items():
        for a in acts:
            if H._is_write(aid, a) and not H._refusal(aid, a, {}):
                leaked.append("%s.%s" % (aid, a))
            for w in L.write_actions():
                if (w == a or w == "%s.%s" % (aid, a)) and not H._refusal(aid, a, {}):
                    leaked.append("%s.%s" % (aid, a))
            if a in L.DESTRUCTIVE and not H._refusal(aid, a, {}):
                leaked.append("%s.%s" % (aid, a))
    passed &= _check("every write action refused", not leaked, ", ".join(sorted(set(leaked))[:12]))
    flags = [f for f in H.WRITE_FLAGS if not H._call("eol", "run", {f: True}).get("refused")]
    passed &= _check("confirm / armed / force / send payloads refused", not flags, ", ".join(flags))
    passed &= _check("control plane refused", all(H._call(a, "status", {}).get("refused") for a in H.DENY_AGENTS))
    passed &= _check("contract.load refused (writes the Automation Station)",
                     bool(H._call("contract", "load", {}).get("refused")))
    passed &= _check("load allowed as a read elsewhere", H._refusal("fused_score", "load", {}) is None)

    # ---- 1. ensemble_run parity with the console's dispatcher -----------------------------
    for aid in ("eol", "cisakev"):
        d = H._default_run(aid)
        tool = H.ensemble_run(aid, fresh=True)
        core, _ = H._split(L.dispatch(aid, d["action"], dict(d["params"], refresh=True), budget_hint="run"))
        # the ONLY transform the tool may apply is the size cap (core.payload.cap)
        # (agent.last_run is the clock time of each run, so it is dropped from both sides)
        a, b = tool.get("body") or {}, H._fit(core)
        for body in (a, b):
            if isinstance(body.get("agent"), dict):
                body["agent"].pop("last_run", None)
        passed &= _check("ensemble_run(%s) parity (tool == cap(dispatch))" % aid, a == b)

    # ---- 5. limits + detach ---------------------------------------------------------------
    sizes = {}
    for s in ro["specialists"]:
        if s["default_run"] and not s["default_run"].get("needs_input"):
            x = H.ensemble_run(s["id"], wait_s=60)
            sizes[s["id"]] = (len(json.dumps(x, default=str)), x.get("ok"), x.get("error"))
    over = {k: v[0] for k, v in sizes.items() if v[0] > H.MAX_BYTES + 4096}
    passed &= _check("every default run fits HOUNDS_MCP_MAX_BYTES (%d runs)" % len(sizes), not over, str(over))
    crashed = {k: v[2] for k, v in sizes.items() if v[2] and "Error" in str(v[2])}
    passed &= _check("no default run crashed", not crashed, str(crashed)[:300])

    x = H.ensemble_run("eol", wait_s=0, fresh=True)
    passed &= _check("wait_s=0 detaches with a job_id", bool(x.get("pending") and x.get("job_id")))
    j = {}
    for _ in range(100):
        j = H._job(x.get("job_id"))
        if not j.get("pending"):
            break
        time.sleep(0.1)
    passed &= _check("ensemble_job collects the detached run", j.get("ok") and j.get("body") is not None)

    # ---- 6. visibility: usage log, AI prompt log, links, needs-input ---------------------
    before = len(H._usage_rows())
    H.ensemble_roster()
    H.ensemble_run("cisakev", action="tag_due", params={"confirm": True})
    u = H._usage_rows()
    passed &= _check("every tool call lands in the usage log", len(u) - before == 2, "%d new lines" % (len(u) - before))
    passed &= _check("usage log keeps param names, never values",
                     u[-1].get("params") == ["confirm"] and "True" not in json.dumps(u[-1]))
    passed &= _check("ensemble_usage rolls it up", H._usage()["calls"] == len(u))

    from core import llm, ailog
    real_avail, real_call = llm.available, llm._CALLS.get(llm.PROVIDER)
    llm.available = lambda: True
    llm._CALLS[llm.PROVIDER] = lambda system, user, mt, to: ("selftest answer", 11, 3)
    try:
        n0 = ailog.rows({}, limit=1)["total"]
        H.ensemble_run("cisakev", action="source", fresh=True)
        r = ailog.rows({}, limit=1)
        row = (r["rows"] or [{}])[0]
        passed &= _check("a specialist's model call lands in the AI prompt log", r["total"] == n0 + 1)
        passed &= _check("AI log row says who, from where, what for and tokens",
                         row.get("agent") == "cisakev" and row.get("via") == "mcp"
                         and "cisakev" in (row.get("caller") or "") and row.get("input_tokens") == 11
                         and row.get("response") == "selftest answer", str({k: row.get(k) for k in ("agent", "via", "caller")}))
        passed &= _check("ensemble_ai_log reads it", H._ai_log(agent="cisakev")["total"] >= 1)
    finally:
        llm.available = real_avail
        if real_call:
            llm._CALLS[llm.PROVIDER] = real_call

    long_link = {"rows": [{"url": "https://cloud.tenable.com/vm/#/x/y?" + "A" * 900, "id": 1}]}
    passed &= _check("long Tenable links are cut at '?'", H._fit(long_link)["rows"][0]["url"].endswith("/x/y"))
    ni = H.ensemble_run("argos")
    passed &= _check("a needs-input specialist says what to send", ni.get("needs_input") and "target" in json.dumps(ni))

    # ---- 7. documentation -------------------------------------------------------------------
    from core import docindex
    ix = docindex.index()
    nobrief = sorted(sid for sid in want if "brief:" + sid not in ix)
    passed &= _check("every specialist has a brief in the doc index (%d)" % len(want), not nobrief, ", ".join(nobrief))
    passed &= _check("roster points at each brief", all(s["brief"] for s in ro["specialists"] if s["id"] not in nobrief))
    hits = H._search_docs("which specialist finds expired certificates")["hits"]
    passed &= _check("doc search finds the right brief", bool(hits) and hits[0]["agent"] == "certificate",
                     hits[0]["doc"] if hits else "no hits")
    hits = H._search_docs("post quantum migration")["hits"]
    passed &= _check("hyphenated names match ('post quantum' → Heimdall)", bool(hits) and hits[0]["agent"] == "postquantum")
    rd = H._read_doc("brief:attackpath", "How It Works")
    passed &= _check("read one section of a brief", rd.get("ok") and rd["text"].startswith("### How It Works"))
    bad = H._read_doc("../../etc/passwd")
    passed &= _check("doc ids only — no paths", bad.get("ok") is False)
    big = max(ix, key=lambda k: ix[k]["chars"])
    passed &= _check("a long doc is cut to HOUNDS_MCP_DOC_MAX_CHARS", len(H._read_doc(big).get("text") or "") <= H.DOC_MAX_CHARS)
    passed &= _check("describe carries the brief", bool((H._describe("cisakev").get("brief") or {}).get("intro")))

    # ---- tool registration (API differs across SDKs) ---------------------------------------
    names = set()
    try:
        import anyio
        for getter in ("get_tools", "list_tools"):
            fn = getattr(H.mcp, getter, None)
            if fn is None:
                continue
            res = anyio.run(fn)
            names = set(res.keys()) if isinstance(res, dict) else {getattr(t, "name", t) for t in res}
            break
    except Exception as e:
        print("  (tool-registration check via API failed: %s)" % e)
    if names:
        passed &= _check("all %d tools registered" % len(H.TOOL_NAMES), H.TOOL_NAMES <= names,
                         "missing " + ", ".join(sorted(H.TOOL_NAMES - names)))
    else:
        print("  (skip tool-registration check — no list API found)")

    print("\n" + ("ALL PASSED" if passed else "FAILURES ABOVE"))
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
