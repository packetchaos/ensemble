# Compliance Routes — control owners by route

Exposure Routes gives every finding an owner through its **route** and **paths**. Compliance Routes
does the same for audit controls: every control needs an owner, and you assign them by **route** —
a way of grouping controls — instead of one control at a time.

| Route kind | Groups | Label (the tag's first part) |
|---|---|---|
| Benchmark | every check in one audit file | `Benchmark CIS_RHEL9` |
| Framework control | every check that references it | `Framework 800-53 IA-5` |
| ATT&CK technique | checks whose failure enables it | `Technique T1078` |
| ATT&CK tactic | the techniques' tactics | `Tactic Persistence` |
| Exposure | the control's class (remote access, credentials, logging …) | `Exposure Authentication & credentials` |
| Control | one check in one benchmark | `Control CIS_RHEL9 1.4.1` |

A control sits on several routes at once — one benchmark, one control route, every framework
control it references, its techniques, their tactics and its class — the way a finding sits on a
route and several paths. Techniques come from the audit's `ATTACK` references, else from the
control's class; the class and the 0–10 control rating are Configuration Priority's
(`core.config_priority`: inherent severity + the baseline ATT&CK threat, no asset factors).

## The tag

```
Control Owner : <route code>: <owner>         Control Owner : BM CIS_RHEL9: Linux Ops
```

Tenable caps a tag value at **50 characters** and refuses commas, so the value carries a short,
stable route code, not the page's full label: `BM <benchmark>`, `CTL <control no.> <benchmark>`,
`FW <framework> <control>`, `T1078`, `TA <tactic>`, `EXP <class>`. A code longer than the room the
owner leaves keeps its readable start (a control's number first) plus `~` and 5 hex of the route's
hash — `CTL 18.9.47.5.1 CIS_Microsoft_W~3f2a1: SOC` — so two routes never share a code. Reading
tags back recomputes the code for every route (a hand-made tag that spells out the full label
still matches). Owners: at most 34 characters, no commas, no `": "`.

Tagging a route puts the tag on **every asset its controls run on** — passed, failed or warning —
not only the failing ones. The owner owns the control, so a result that starts failing tomorrow is
already owned. The set is computed from navi.db on the server (narrowed to the tag in a tag view)
and paged by `navi_cli.tag_set` (≤ 1,999 UUIDs per navi job, a tag series above). Gated
(`NAVI_ALLOW_WRITES=1`) and confirmed; add-only. An owner found in the directory (navi `explore info` users, user groups and
agent groups — the same cache as Exposure Routes) is written by its directory name; anyone else is
written as typed.

`Control Owner` is separate from Compliance Overview's `Audit Owner` (which names an owner on the
assets failing one control, without the control in the value) and from Exposure Routes' `Owner`.

## Ownership rules

- A **result** is one control on one asset. It is **owned** when its asset carries a Control Owner
  tag for any route the control sits on. Labels compare case- and whitespace-insensitively.
- A **control** is **owned** when every one of its results is owned, **partial** when some are. A new
  asset that starts running a control makes it partial again — tag the same route again to extend it.
- A **route** is owned when every control on it is owned; **assigned directly** when it carries a
  tag of its own. Own `Benchmark CIS_RHEL9` and every control in it is owned; hand
  `Control CIS_RHEL9 5.2.10` to someone else and it stays owned (now by both).
- **Accept result** rules (Recast & Accept) apply first: an accepted failure is decided, not failing
  (`core.compliance.db` reads effective results).
- **Ownerless Risk** = failing assets where not one failure is owned.
- A Control Owner tag whose label matches no route is listed under the Sankey with the closest routes.

## The page

At a glance (controls owned, failing results owned, routes by kind, high-rated controls without an
owner, people) → ✨ Ask → 🎯 Close the gap (routes that would close the most unowned failing results,
per kind, and the controls not fully owned) → 🍩 Ownership coverage (the Exposure Routes donuts and the
workload reduction) → 🔀 Ownership Sankey (one kind at a time; failing or all results) → 🧵 Ownership
graph (the Ownership Map's threads: routes ↔ control owners; solid = tagged directly, dashed = covered
through another route) → ⛔ Ownerless
Risk assets → 👥 Owners and workload.

**✨ Ask** resolves phrases that name routes the way the page shows them without a model —
*"give the CIS_RHEL9 benchmark and the Persistence tactic to GRC Team; SOC owns T1078; assign
Framework 800-53 AC-\* to IAM"* (wildcards, ATT&CK ids, and words like *"the logging exposure"*). Anything
looser goes to the configured model (`llm.control_owner_plan`). Nothing is written until 🏷️ Tag.

## One run, cached

`snapshot` builds everything from one pass and caches it per navi.db signature (+ the Accept result
rule epoch) in `data/cache/compliance_routes_*.json.gz`; a tag view has its own cache. Opening the
page only peeks. Builds run on the job queue; you can leave the page. **Run the Ensemble** (and its
Automation Station schedule) builds it right after Configuration Priority; it never tags on its own —
owners are a human's pick (it's listed as excluded from the Automation Station's automatic tags).

The audit file's own title row (Tenable reports `CIS Docker Community Edition v1.1.0 L1 Docker` as a
result) isn't a control: no number, and its words are the benchmark's — it gets no routes. An owner
name that matches several users or groups ("Casey" with two Caseys) is refused with the candidates;
one that matches none is written as typed.

Scale: per-control counts are one grouped pass over the compliance table; each control's reference
and info text are read once (the covering index from ⚡ Optimize makes both cheap). Only the assets
carrying a Control Owner tag are read row by row — by `hx_comp_asset` when it exists and they are at
most 5 % of the estate, else in one streamed scan. The page gets the top 300 routes and 60 gaps per
kind, the 500 controls with the most unowned failures and the 200 worst ownerless assets; every
number counts the whole estate. The full route catalogue stays on the server for tagging and Ask.

## Actions

`snapshot` (`peek` / `force` / `tag_scope`), `load` / `run` (synchronous), `owners` (`refresh`),
`interpret` (`prompt`), `preview` (`label` → assets and controls), `tag` (gated: `label`, `owner`,
`confirm`), `refresh` (background `navi config update assets`).
