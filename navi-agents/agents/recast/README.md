# Recast & Accept

Tenable VM **Recast** rules change the severity of the findings they match; **Accept** rules accept
their risk (host audits: Change result / Accept result). This specialist:

- **Reads** every rule from navi.db's `recast` table (`navi config update recast` — **↻ Sync rules**
  runs it in the background). The list loads on open (live list, no page cache), with filters for
  active / expiring / never expire / no justification / accept / recast / disabled / expired.
- **▶ Run coverage** counts the open, non-info findings and assets each active HOST rule covers in
  navi.db (background job; newest 200 rules). Rules with a condition navi.db can't match per
  plugin × asset (`port`, a non-`eq` operator, an unknown property) are listed under
  *Rules navi.db can't evaluate* — never guessed.
- **✨ Ask** turns plain English into rule drafts. With a model configured, the model only picks
  *selectors* — route / path names, plugin-name fragments, CVEs and hosts the operator wrote, a tag;
  `agents/recast/agent.py:resolve()` turns them into the exact `definition.id` /
  `definition.cve` / `asset.name` / `asset.ipv4_addresses` conditions from navi.db. Without a model a
  local parser handles plugin ids, CVEs, IPs, "the X route", "to low", "until 2027-03-31" /
  "for 90 days" and "because …".
- **🛠 Build a rule** is the same draft as a form, with ▶ Preview.
- **Writes** (all gated: `NAVI_ALLOW_WRITES` + `confirm:true`, one choke point in
  `core/navi_cli.py` → `recast_create / recast_update / recast_delete`, each in the Tagging log as
  op `recast`): create (`apply`, `bulk_apply`), enable / disable with a reason / expiry
  (`rule_update`), delete. The filter always travels to navi as a 0600 json file
  (`--filter_json`), so a route with hundreds of plugins never hits argv limits. navi writes the
  created / changed rule back into navi.db.

Validation mirrors navi's own (`core/recast.py:validate`) plus two Ensemble rules: an Accept rule
needs a justification, and one condition holds at most 2,000 values.

Exposure Routes reads the same rules: a finding an active Accept rule covers counts as decided, and
its ⚖ Rule button creates a rule for a route or path. See `agents/exproute/README.md`.

## Decisions on every page

Every page that counts decisions uses `core/recast.decisions()`: **Mitigated** = recast,
**Accepted** = accept, **Ignored** = recast down to info. The source is shown on the page — *exact*
when navi recorded each finding's recast state (navi 8.8.4+: `vulns.severity_modification_type`,
`original_severity`, `recast_reason`, `recast_rule_uuid`), else *estimate* from the rules. In the exact
mode, ▶ Run coverage counts each rule's findings by `recast_rule_uuid` (no rule evaluation).
A `--since` sync only returns state changes, and a rule change doesn't change a finding's state:
after creating or changing rules, sync vulns with `--days` so navi.db picks the new state up.

## Recast log

Every rule action ends at one choke point in `core/navi_cli.py` (`recast_create`, `recast_update`,
`recast_delete`, `recast_sync`) and is written twice: a Tagging log row (op `recast`) and a row in the
**Recast log** (`core/recastlog.py`, table `recast_log` in `tag_jobs.db`, append-only — UPDATE and
DELETE are refused by triggers). A row is written whatever happens — applied, refused (validation,
or a problem the page found such as a route not in navi.db), blocked (writes gated), failed, or a
sync started — with the specialist (`recast` / `exproute`), the action (create · enable · disable ·
expiry · update · delete · sync), the decision it means (Accepted / Mitigated / Ignored), the target
the operator pointed at, the exact filter, expiry, justification, the open findings / assets it
covered at preview time, and — for update and delete — the rule as navi.db had it before, so a
deleted rule can be re-created. Page: `web/recast-log.html` (Tools and Logs), filters, CSV export,
`?rule_id=` for one rule's history (🕘 History on each rule).

## ⚖ On any single finding

`web/assets/console.js` has the shared pieces: `recastLink(payload, label)` renders a ⚖ link,
`findingActions(payload, c2label)` renders 🛠 Remediate + ⚖ together (same payload as `c2Link`:
`{plugin_id | cve, targets:[{ip, uuid, hostname}], plugin_name, path, source}`), and
`recastDialog(payload)` opens the dialog on the current page: Accept (→ Accepted), Recast (→
Mitigated) or Recast to Info (→ Ignored); this finding's host(s) only or the plugin on every asset;
expiry (90 days by default); justification; ▶ Preview (`/api/recast/preview` — the exact filter and
the open findings it covers) and ⚖ Create rule (`/api/recast/apply`, gated + confirm). Hosts go into
the rule by IP, or by name when a host has no IP — never a mix. The Recast log records it with its
origin (`<page> · finding`). *More options ↗* opens this page with `?plugin=…&hosts=…` (or `?cve=`).

Wired on: Asset Dossier findings, Attack Paths fixes, CISA KEV, SLA Tracker, the Vulns / Plugins /
Paths explorers, the plugin detail page, Exposure Routes (path detail next to 🛠 Remediate, and the
plugin list) and Certificates' issue list. A new page adds it with `findingActions(...)` in place of
`c2Link('remediate', ...)`; `tests/test_recast_finding_534.py` fails if a bare one is left.
