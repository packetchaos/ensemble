# navi Ensemble MCP + Persona Artifacts

This is the **Claude-native distribution** of navi Ensemble: an MCP server that
exposes **every specialist** as read-only tools, and a set of thin,
**persona-focused artifacts** that render them. The full app (`run.py`, the
specialist pages) stays the canonical product — this layer lets Claude, Cowork and
other MCP clients feed off the *same* engines without re-implementing anything.
(The file is still `hounds_mcp.py` and the server id is still `hounds`, so existing
configs and artifacts keep working.)

```
  ┌─────────────┐ ┌─────────────┐ ┌──────────────┐ ┌───────────────┐   thin artifacts / Claude
  │ Executive   │ │ VM Analyst  │ │ Compliance   │ │ Remediation   │   (render only)
  └──────┬──────┘ └──────┬──────┘ └──────┬───────┘ └───────┬───────┘
         └───────────────┴───────callMcpTool()──────────────┘
                                 │
                    ┌────────────▼─────────────┐
                    │  Ensemble MCP (hounds_mcp.py)  roster · describe · run · last_run · job
                    └────────────┬─────────────┘
                                 │  core.launcher.dispatch — the console's own dispatcher
                    ┌────────────▼─────────────┐
                    │  agents/*/api.py + core/  │   every specialist, discovered from its manifest
                    └────────────┬─────────────┘
                                 │
                    ┌────────────▼─────────────┐
                    │  navi.db + navi CLI       │   reads here; gated writes stay in the console
                    └──────────────────────────┘
```

**Why it's built this way.** `ensemble_run` doesn't call engines itself — it calls
`core.launcher.dispatch`, the same function the console's HTTP servers call for
`/api/<agent>/<action>`. So an MCP answer *is* the page's answer: same engine, same
query budgets, same 5-minute read cache, same tag-scope checks, same secret scrubbing.
The only transform is the size cap (`core.payload.cap`). The tool surface is **derived**:
the roster comes from `agents/*/manifest.json` (core/discovery) and the read/write split
from the launcher's own write declarations — drop a new specialist into `agents/` and
it's on the MCP at the next start. `hounds_mcp_selftest.py` fails if the roster and
discovery ever disagree.

---

## What's here

| File | Purpose |
| --- | --- |
| `hounds_mcp.py` | The MCP server. Read-only tools over every specialist (via the console's dispatcher). |
| `hounds_mcp_selftest.py` | Guardrail: parity (tool == core / dispatcher), artifact shape, roster == discovery, every write refused, size caps, detach + collect. |
| `requirements-mcp.txt` | One optional dependency (`fastmcp`). The base app doesn't need it. |
| `artifacts/hounds-exec-brief.html` | The Executive persona artifact (read-only estate brief) — reads the `hounds` tools above. |
| `artifacts/hounds-platform.html` | The shared artifact shell (Platform / Operations) — reads the **navi** MCP (`mcp__navi__*`), not this server; writes go through navi's gated `navi_enrich_tag` / `navi_enrich_acr` behind a confirm. |
| `artifacts/hounds-enrich.html` | The Data Enrichment artifact on the same shell — navi MCP reads, gated tag / ACR writes. |

### Tools

| Tool | What it does |
| --- | --- |
| `ensemble_roster` | Every specialist: id, name, codename, mission, summary, its **read actions**, the write actions that stay in the console, its default run (what ▶ Run computes), tag-view support, and when it last ran in the console. Start here. |
| `ensemble_describe(agent)` | One specialist in depth: each read action's own docstring, default run, how to scope to a tag, widgets, saved console views, README excerpt. |
| `ensemble_run(agent, action?, params?, fresh?, wait_s?)` | Run one read action through the console's dispatcher. `action` defaults to the ▶ Run; `params` is the action's JSON body (`tag_scope`, page / drill tokens, search terms). Past `wait_s` (25 s) it answers `{pending, job_id}` and keeps running — up to the 2 h run budget. |
| `ensemble_last_run(agent, view?)` | The specialist's last saved run from the console's server page cache — what its page shows on open, with its age. No query. |
| `ensemble_job(job_id)` / `ensemble_jobs` / `ensemble_cancel(job_id)` | Collect, list or stop runs this server started. |
| `ensemble_health` | Version, navi.db path / freshness / assets, real vs sample data, write gates, model provider, crown-jewel ACR, this server's limits. |
| `ensemble_search_docs(query, agent?, kind?)` | Search the documentation — every specialist's brief, README, the deployment / data / security guides and the repo docs — and return the best sections with snippets. |
| `ensemble_read_doc(doc, section?)` | Read one document (`brief:cisakev`, `readme:argos`, `guide:security-brief`, `doc:INSTALL`) or one section by number or heading. |
| `ensemble_docs(agent?, kind?)` | List the documents with their section headings. |
| `ensemble_usage(days?)` | How this server has been used — calls per tool / specialist / action, p50 / p95 / max time, answer size, refused / detached / trimmed counts, the heaviest and slowest calls (from `logs/mcp_usage.jsonl`). |
| `ensemble_ai_log(agent?, via?, q?, days?, limit?, row_id?)` | The AI prompt log — every model call a specialist made: who asked, from where (console / mcp), what for, which provider + model, prompt, answer, tokens, time, result; a per-specialist rollup; `row_id` for one call in full. |
| `hounds_exposure_overview` | Kept for the Executive artifact: `core.fused_score.overview` (Exposure Score) verbatim. |
| `hounds_scent_board` | Kept for the Executive artifact: `core.insights.scent_board` (Ensemble Report) verbatim. |

**Read-only, enforced before dispatch.** Refused: every action the launcher declares a
write (`write_actions()`, `DESTRUCTIVE`, the write-name pattern — tags, ACR, recast /
accept rules, scans, email, remote commands), console-state edits (dashboards, saved
SQL, page cache, release config, planned runs), any payload carrying `confirm`,
`armed`, `force` or `send`, and the control plane (`settings`, `hub`). A live download
approval (`approved`, e.g. the CISA KEV catalog) is dropped unless Settings →
Auto-approve is on or the server runs with `HOUNDS_MCP_APPROVE_DOWNLOADS=1`; the
specialist then uses its cached / bundled source and the answer says so.

**Sized for big estates.** Every answer is capped at `HOUNDS_MCP_MAX_BYTES` (200 KB) and
`HOUNDS_MCP_MAX_ROWS` (50 rows per list — page for more); `meta.trimmed` names what was cut — page with
the response's own tokens. Runs go on the console's job queue (`HOUNDS_MCP_MAX_JOBS`,
default 6, at once), so a 2-hour build on a 150 GB navi.db never holds a tool call open.
Snapshot specialists (SLA) answer `building` — call again with `{"peek": true}`.

| Variable | Default | |
| --- | --- | --- |
| `HOUNDS_MCP_WAIT_S` | `25` | Foreground wait before a run detaches |
| `HOUNDS_MCP_MAX_BYTES` / `HOUNDS_MCP_MAX_ROWS` | `200000` / `50` | Answer size cap |
| `HOUNDS_MCP_MAX_JOBS` | `6` | Concurrent MCP runs |
| `HOUNDS_MCP_APPROVE_DOWNLOADS` | `0` | Let MCP runs approve live source downloads |
| `HOUNDS_MCP_BUDGET` | `run` | Budget for the two Executive tools |
| `HOUNDS_MCP_URL_MAX` | `120` | Tenable deep links longer than this are cut at `?` (the path still opens the asset / finding); `0` keeps them whole |
| `HOUNDS_MCP_USAGE` / `HOUNDS_MCP_USAGE_LOG` | `1` / `logs/mcp_usage.jsonl` | The usage log (one JSON line per tool call — param **names** only, never values; rotates to `.1` past 20 MB) |

**A conversation with the documentation.** `core/docindex.py` indexes every brief
(`web/hounds/<id>.html`), every specialist README, the guides in `docs/` and the repo's markdown docs
— split into sections at their headings, rebuilt when a file changes. Ask "how does Fenrir rank
paths?", "what does Laelaps tag?", "what leaves my network when I use a model?", "how do I connect
this to Cowork?" and Claude searches, reads the section, and answers citing the doc id. Doc ids only —
no tool takes a path. `HOUNDS_MCP_DOC_MAX_CHARS` (40,000) caps one read; longer docs are read by section.

**Visibility.** Two logs record what happens through this server:
- **Usage log** (`logs/mcp_usage.jsonl`, `ensemble_usage`) — which tools and specialists get used, how
  long they take, how big the answers are. This is how we find where heavy use lands.
- **AI prompt log** (`ai_log` in `tag_jobs.db`, `ensemble_ai_log`, console **Tools → 🤖 AI prompt log**,
  `/web/ai-log.html`) — every model call any specialist makes, from the console or the MCP
  (`via`). Written only by `core/llm._messages`, so no call is missed. `NAVI_AI_LOG=0` turns it off;
  `NAVI_AI_LOG_TEXT=0` keeps metadata only (no prompt / answer text); `NAVI_AI_LOG_MAX_CHARS` caps each
  stored text (default 20,000). Prompts can carry asset names, IPs and plugin output — the file is owner-only.

**Specialists that need an input** (Asset Dossier `lookup {target}`, Web App Dossier `info {app_uuid}`,
Compliance Drill-down `detail {asset_uuid}`) show `default_run.needs_input` in the roster; calling them
with no params answers what to send instead of a readiness stub.

Writes (tag / ACR / push / recast) are **not** exposed here — they stay behind the
console's gated pages and the navi MCP's own gates. This server cannot modify `navi.db`
or your tenant.

---

## Install & run

```bash
# from the repo root (the folder with hounds_mcp.py):
pip install -r requirements-mcp.txt

# run it, pointed at a real navi.db — or the bundled sample to try it out:
NAVI_DB_PATH=/absolute/path/to/navi.db python hounds_mcp.py
```

Verify it works before connecting anything:

```bash
NAVI_DB_PATH=./sample_navi.db python hounds_mcp_selftest.py
# → ALL PASSED   (40 checks)
```

> **Tip:** use a virtual environment so `fastmcp` lands on the same interpreter
> you point Claude at:
> ```bash
> python3 -m venv .venv && source .venv/bin/activate
> pip install -r requirements-mcp.txt
> ```
> Then use `.venv/bin/python` as the `command` below.

---

## Connect it

The server name **must be `hounds`** — the artifacts call `mcp__hounds__<tool>`.

> **Which surface are you on?** This matters.
> - **Claude Desktop / Claude Code** → use the **local (stdio)** setup below
>   (Options A/B). Local MCP servers are *only* available on these surfaces.
> - **Cowork / web / mobile** (where the persona artifacts run) → a local server
>   is **not reachable**; you'll get a `400` and the artifact stays on demo data.
>   You need the **remote (HTTP) connector** in Option C.
>
> Anthropic's docs: local/desktop MCP servers are "only available in Claude
> Desktop and Claude Code — not on web or mobile"; remote connectors work
> everywhere including Cowork.

### Option A — manual config (fastest)

Edit (or create) your Claude Desktop config file:

| OS | Path |
| --- | --- |
| macOS | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Windows | `%APPDATA%\Claude\claude_desktop_config.json` |
| Linux | `~/.config/Claude/claude_desktop_config.json` |

Add the `hounds` block (merge alongside any existing `mcpServers`):

```json
{
  "mcpServers": {
    "hounds": {
      "command": "python3",
      "args": ["/absolute/path/to/ensemble/navi-agents/hounds_mcp.py"],
      "env": {
        "NAVI_DB_PATH": "/absolute/path/to/navi.db"
      }
    }
  }
}
```

- Point `command` at the Python that has `fastmcp` (e.g. `.venv/bin/python`).
- Point `NAVI_DB_PATH` at a real `navi.db`, or the repo's `sample_navi.db` to demo.
- **Fully quit and restart** Claude Desktop — the config only loads on launch.
- Verify: click **+** in the chat box → **Connectors** to see `hounds` and its
  tools, or check **Settings → Developer** for status and logs.

### Option B — desktop extension (`.mcpb`, for sharing)

Package the server as a one-click extension so `NAVI_DB_PATH` becomes a settings
field: add a `manifest.json`, run `mcpb pack`, then **Settings → Extensions →
Advanced → Install Extension…** and select the `.mcpb`. See the
[MCPB docs](https://github.com/anthropics/mcpb).

### Option C — remote (HTTP) connector, **required for Cowork / web / mobile**

The persona artifacts run in Cowork, so the server has to be reachable as a
**remote connector** — a local stdio server returns `400` there. Run it over HTTP:

```bash
# on the machine that holds your navi.db:
HOUNDS_MCP_HTTP=1 NAVI_DB_PATH=/path/to/navi.db python hounds_mcp.py
# → serves http://127.0.0.1:8790/mcp   (override with HOUNDS_MCP_HOST / HOUNDS_MCP_PORT)
```

Then make that URL reachable by Claude's cloud and add it under
**Settings → Connectors → Add custom connector** (server id **`hounds`**).

- **Quick test:** front it with a tunnel, e.g. `cloudflared tunnel --url
  http://127.0.0.1:8790`, and register the tunnel's HTTPS URL.
- **Real use:** host it inside your network/VPC **behind authentication** — it
  reads your `navi.db`, so never expose it publicly unprotected.
- The HTTP transport has no authentication of its own, so `hounds_mcp.py` **refuses** a
  non-loopback `HOUNDS_MCP_HOST` unless you also set `HOUNDS_MCP_ALLOW_REMOTE=1` (and then
  prints a warning). Keep it on `127.0.0.1` behind the tunnel / an authenticating proxy.

> Rule of thumb: **stdio for Desktop/Code, HTTP for Cowork/web.** Same server, same
> tools — only the transport and how it's registered differ.

---

## The persona artifacts

Each artifact is a self-contained HTML page that calls the Ensemble MCP via
`window.cowork.callMcpTool` and renders the result. Every artifact ships with an
**embedded sample fallback**, so it always renders (a chip shows *live* vs *demo*)
and flips to live data the moment the `hounds` server is connected.

| Persona | Ships | Reads |
| --- | --- | --- |
| **Executive / CISO** | ✅ PoC | `hounds_scent_board`, `hounds_exposure_overview` |
| VM Analyst | planned (tools ready: `ensemble_run`) | KEV, attack paths, software, EOL, certs, Asset Dossier |
| Compliance Officer | planned (tools ready) | compliance, Configuration Priority, Compliance Routes, drill-down |
| Remediation / Ops | planned (tools ready) | SLA, ownership, ACR, Recast & Accept, tag removal, Remote Remediation status |

The persona split is by **job**, and every one of the pack's hounds lands in
exactly one persona (a few drill-downs, like Argos, appear in two). The mapping is
locked before each persona's tools are built, so coverage is guaranteed.

---

## Keeping it in sync

Because the artifacts consume the tools' JSON, **most engine changes propagate
automatically** — you only touch an artifact when a *new field needs new
rendering*. Before each release:

1. `python hounds_mcp_selftest.py` — proves tool output still equals core / dispatcher
   output, every field the artifacts render is present, every specialist is on the
   roster and every write is refused.
2. Re-capture the embedded sample payloads if the shape changed.

Log what you learn using it — prompts asked, specialists used, slow or oversized answers — in
[MCP_IMPROVEMENT_LOG.md](MCP_IMPROVEMENT_LOG.md); its usage tally shows where to optimise.

The repo pages remain the reference renderer; when an artifact and its repo page
disagree, the repo wins and the artifact is fixed.

---

## Security notes

- **Read-only.** No tool here writes to `navi.db` or your tenant; write actions and confirm-carrying payloads are refused before dispatch.
- **Local.** By default the server is a local stdio process reading *your* `navi.db`
  from *your* machine; the HTTP mode binds `127.0.0.1` unless you opt in with
  `HOUNDS_MCP_ALLOW_REMOTE=1`.
- **Gated writes stay gated.** Tagging, ACR, and remediation still go through the
  navi MCP's own double-gates and per-action confirms — this shim never bypasses
  them.
