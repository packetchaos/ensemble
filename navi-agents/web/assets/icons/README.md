# navi Ensemble icon tiles (build 493)

One 96×96 PNG per specialist id, cut from the navi Ensemble icon-system sheets (dark rounded tile,
purple line glyph). `core/brand.ICON_IMG` lists which ids have a tile; `brand.js` carries the path as
`BRAND.roster[id].img`, and `brandIconHtml(id)` in `console.js` renders it (sidebar, home grid, intro
panel, Meet). Page headers reference `/static/icons/<id>.png` directly, and the one-pagers embed it.

`recast.png` (Recast & Accept, build 534) was drawn to match the sheet: three mixer faders (severity
moved) with the yellow check badge (risk accepted), in the same tile, border, glow and lavender → purple
gradient.

`config_priority.png` (Configuration Priority, build 540) was drawn to match the sheet: a ranked fix-first list (check boxes, bars of falling length, the top one checked) with Recast's yellow badge carrying an up arrow (priority), on the Compliance tile.

`compliance_routes.png` (Compliance Routes, build 555) and `compliancedash.png` (the Compliance Dashboard
page — sidebar and page title; not a specialist, so it isn't in `ICON_IMG`) were drawn to match the sheet
in all purple — no yellow badge: Compliance Routes is a checklist threaded to its owner (one thread dashed,
like a route covered through another) with a purple check badge; the Dashboard is a frame with an
adherence gauge and framework bars, with a purple scales badge. Both are vector-drawn (cairo,
`tools/draw_compliance_tiles.py`) so they can be redrawn at any size.

Specialists without a tile (the Explorer tabs, Tools and Logs, MCP Routing Reference) keep their emoji.
"Run the Ensemble" keeps the navi Ensemble mark (`/static/brand-mark.png`).

To add one: drop `<id>.png` here, add the id to `ICON_IMG`, run `python3 tools/brand_js.py` and
`python3 tools/hound_pages.py`, and replace the emoji in that page's `<h2>`.

Header tiles (build 512): `dashboard.png` (also the Dashboards specialist), `search.png` and `settings.png`
are the three icons at the right of every page header (Dashboards · Explorer · Settings, built in
`console.js` → `mountSettingsGear`). `search.png` / `settings.png` were drawn to match the sheet; a
replacement only needs the same file name and a 96×96 tile.
