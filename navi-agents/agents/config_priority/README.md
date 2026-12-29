# Configuration Priority

A VPR-style priority for compliance. Compliance Overview tells you which checks fail;
Configuration Priority tells you which failure to fix first.

Every **FAILED** audit check × asset gets a **Configuration Priority Rating (CPR)** from 0 to 10.
It is the sum of four parts, and each part is shown on every finding:

| Part | Max | Where it comes from |
|---|---|---|
| Inherent | 4.5 | DISA STIG severity when the audit carries a `CAT` reference (I 9 · II 6.5 · III 3.5). Otherwise the control's class (remote access, credentials, legacy protocols, logging …), in the spirit of NIST IR 7502 (CCSS). |
| Threat | 2.5 | The MITRE ATT&CK techniques the failure enables. These come from the audit's own `ATTACK` references when present, else from the class. Each technique starts at its baseline prevalence and is lifted toward 1 by evidence: `baseline + (1 − baseline) × (0.6 × KEV + 0.4 × open here)`. KEV = CISA KEV CVEs mapped to it (CTID ATT&CK→CVE, ransomware use counts twice); open here = a KEV finding mapped to it is open in this navi.db. The baseline is a floor: techniques misconfigurations enable are rarely CVE-driven, so KEV can raise them but never drag them down. |
| Exposure | 1.5 | Attack-path target or an internet / external / DMZ tag (full), attack-path entry (0.8), an open KEV finding (0.7), an open critical finding (0.4). |
| Business | 1.5 | Crown jewel (Settings, default ACR ≥ 8) gets full marks; otherwise ACR ÷ 10. No ACR counts as half. |

Bands match VPR: **Critical ≥ 9 · High ≥ 7 · Medium ≥ 4 · Low** below.

## What the page shows

- **Fix leverage**: controls ranked by the sum of CPR over every asset they fail, so one fix moves the most risk.
- **Highest-rated findings**: the worst 500 check × asset results, with the four parts as a bar.
- **Assets by worst rating**: the worst 500 assets. An asset's worst CPR is what Exposure Score's compliance factor and the tag use.
- **Benchmarks**: the flat pass rate next to an XCCDF-style risk-weighted pass rate, where each check is weighted by its control rating. When the weighted rate is lower, the dangerous checks are the ones failing.
- **ATT&CK techniques**: threat, baseline, KEV CVEs, ransomware use and "open KEV here" for each technique the failures enable.
- **🏷️ Tag owner** on every Fix leverage control and top finding: `Control Owner : CTL <control> <benchmark>: <owner>` on every asset the control runs on (passed, failed or warning), through Compliance Routes' `preview` / `tag` actions — the same tag Compliance Routes reads, so the control shows as owned there. Resolved straight from navi.db (all of Tenable's check variants of the control), no Compliance Routes run needed; gated, confirmed (the dialog names the exact value and asset count), paged at 1,999 per navi job; a tag view tags only its assets.
- **Tag by band**: `Config Priority : Critical | High | Medium | Low` on each asset by its worst rating (gated; add-only; 1,999 UUIDs per navi job).

## Actions

- `snapshot`: the cached rollup per navi.db (whole estate, or one tag's assets in a second cache). `{peek:true}` never computes; `{force:true}` rebuilds. Builds run on the job queue. A whole-estate build saves `{uuid: worst CPR}` for Exposure Score and tagging.
- `load` / `run`: the same rollup, synchronously (MCP server); saves the score map.
- **Run the Ensemble** (and its Automation Station schedule) builds the snapshot after Compliance Overview and before Exposure Score, and the Ensemble Report shows the Critical / High count. It never tags on its own: the Automation Station lists it as excluded from automatic tags; tag by band from this page.
- `tag`: gated. `{band, confirm:true}` reads the asset set from the saved map for the current navi.db, narrowed to the tag in a tag view. It is never read from the browser.

## Tuning the threat model

`data/config_priority/technique_weights.json` holds the baseline prevalence per technique (0–1).
It's the floor of the threat score, so put your own threat intel there, or point
`NAVI_CPR_WEIGHTS` at another file. Revoked ATT&CK ids (e.g. T1562.001) are resolved to the
current technique (T1685) automatically.

## Limits

- Threat is technique-level. No public feed scores individual misconfigurations, so two controls that enable the same technique share its threat. The page says so.
- WARNING results (manual review) are counted but not rated.
- The KEV-to-ATT&CK mapping is partial: CTID has mapped about a third of the KEV catalog, through its July 2025 release. An unmapped KEV entry adds nothing to threat (it still counts in the exposure part). The page shows how many are mapped.
- The KEV catalog and the mapping are the newest this console has: the last approved download (Settings → **Threat data**, the CISA KEV and MITRE pages, or Run the Ensemble with downloads approved), else the bundled copies. This agent never downloads them. When they change, a cached run stays on the page with a note to press ▶ Run.
