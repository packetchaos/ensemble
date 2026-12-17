# navi Ensemble icon tiles (build 493)

One 96×96 PNG per specialist id, cut from the navi Ensemble icon-system sheets (dark rounded tile,
purple line glyph). `core/brand.ICON_IMG` lists which ids have a tile; `brand.js` carries the path as
`BRAND.roster[id].img`, and `brandIconHtml(id)` in `console.js` renders it (sidebar, home grid, intro
panel, Meet). Page headers reference `/static/icons/<id>.png` directly, and the one-pagers embed it.

`recast.png` (Recast & Accept, build 534) was drawn to match the sheet: three mixer faders (severity
moved) with the yellow check badge (risk accepted), in the same tile, border, glow and lavender → purple
gradient.

`config_priority.png` (Configuration Priority, build 540) was drawn to match the sheet: a ranked fix-first list (check boxes, bars of falling length, the top one checked) with Recast's yellow badge carrying an up arrow (priority), on the Compliance tile.

Specialists without a tile (the Explorer tabs, Tools and Logs, MCP Routing Reference) keep their emoji.
"Run the Ensemble" keeps the navi Ensemble mark (`/static/brand-mark.png`).

To add one: drop `<id>.png` here, add the id to `ICON_IMG`, run `python3 tools/brand_js.py` and
`python3 tools/hound_pages.py`, and replace the emoji in that page's `<h2>`.

Header tiles (build 512): `dashboard.png` (also the Dashboards specialist), `search.png` and `settings.png`
are the three icons at the right of every page header (Dashboards · Explorer · Settings, built in
`console.js` → `mountSettingsGear`). `search.png` / `settings.png` were drawn to match the sheet; a
replacement only needs the same file name and a 96×96 tile.
