"""Run: python3 tools/draw_compliance_tiles.py web/assets/icons   (needs: pip install cairocffi)

Draw the navi Ensemble tiles for Compliance Routes and the Compliance Dashboard — all purple,
matching the sheet: dark navy rounded tile, lavender border ring + soft top glow, lavender → purple
line glyph. 96×96 RGBA."""
import math
import sys
import cairocffi as cairo

S = 96
BG = (28 / 255, 28 / 255, 44 / 255)
RING = (76 / 255, 69 / 255, 115 / 255)
LAV = (190 / 255, 178 / 255, 245 / 255)
PUR = (139 / 255, 116 / 255, 236 / 255)
DEEP = (124 / 255, 92 / 255, 246 / 255)


def rrect(cr, x, y, w, h, r):
    cr.new_sub_path()
    cr.arc(x + w - r, y + r, r, -math.pi / 2, 0)
    cr.arc(x + w - r, y + h - r, r, 0, math.pi / 2)
    cr.arc(x + r, y + h - r, r, math.pi / 2, math.pi)
    cr.arc(x + r, y + r, r, math.pi, 1.5 * math.pi)
    cr.close_path()


def tile(cr):
    rrect(cr, 0.5, 0.5, S - 1, S - 1, 19)
    cr.set_source_rgb(*BG)
    cr.fill_preserve()
    cr.set_source_rgb(*RING)
    cr.set_line_width(1.6)
    cr.stroke()
    g = cairo.RadialGradient(48, 14, 2, 48, 14, 46)           # the sheet's faint top glow
    g.add_color_stop_rgba(0, 0.55, 0.5, 0.85, 0.08)
    g.add_color_stop_rgba(1, 0.55, 0.5, 0.85, 0.0)
    rrect(cr, 2, 2, S - 4, S - 4, 17)
    cr.set_source(g)
    cr.fill()


def grad(y0=18, y1=80):
    g = cairo.LinearGradient(0, y0, 0, y1)
    g.add_color_stop_rgb(0, *LAV)
    g.add_color_stop_rgb(1, *PUR)
    return g


def check(cr, x, y, s, w=2.2):
    cr.move_to(x - s * 0.45, y)
    cr.line_to(x - s * 0.1, y + s * 0.35)
    cr.line_to(x + s * 0.5, y - s * 0.4)
    cr.set_line_width(w)
    cr.stroke()


def compliance_routes(cr):
    """Controls (a checklist) threaded to their owner — the Exposure Routes idea for audit controls."""
    tile(cr)
    cr.set_line_cap(cairo.LINE_CAP_ROUND)
    cr.set_line_join(cairo.LINE_JOIN_ROUND)
    rows = (30, 48, 66)
    px, py = 68, 46                                   # owner: head + shoulders
    # threads first (under the nodes)
    for i, y in enumerate(rows):
        cr.move_to(31, y)
        cr.curve_to(46, y, 46, py + 6, px - 13, py + 6)
        cr.set_source_rgba(*(PUR if i != 1 else LAV), 0.95)
        cr.set_line_width(2.2)
        if i == 2:
            cr.set_dash([3.2, 3.2])
        cr.stroke()
        cr.set_dash([])
    # check boxes
    for i, y in enumerate(rows):
        rrect(cr, 14, y - 7.5, 15, 15, 3.6)
        cr.set_source(grad())
        cr.set_line_width(2.2)
        cr.stroke()
        if i < 2:
            cr.set_source_rgb(*LAV)
            check(cr, 21.5, y, 8.5, 2.1)
    # owner
    cr.set_source(grad(30, 72))
    cr.arc(px, py - 6, 8.2, 0, 2 * math.pi)
    cr.fill()
    cr.move_to(px - 15, py + 20)
    cr.curve_to(px - 15, py + 7, px - 9, py + 4, px, py + 4)
    cr.curve_to(px + 9, py + 4, px + 15, py + 7, px + 15, py + 20)
    cr.close_path()
    cr.fill()
    # purple badge: a route node ring under the owner
    cr.arc(80, 74, 9, 0, 2 * math.pi)
    cr.set_source_rgb(*BG)
    cr.fill_preserve()
    cr.set_source_rgb(*DEEP)
    cr.set_line_width(2.4)
    cr.stroke()
    cr.set_source_rgb(*LAV)
    check(cr, 80.5, 74.5, 9, 2.2)


def compliance_dashboard(cr):
    """A dashboard frame: an adherence gauge and framework bars — the Compliance Dashboard."""
    tile(cr)
    cr.set_line_cap(cairo.LINE_CAP_ROUND)
    cr.set_line_join(cairo.LINE_JOIN_ROUND)
    rrect(cr, 16, 20, 64, 54, 6)
    cr.set_source(grad(20, 74))
    cr.set_line_width(2.4)
    cr.stroke()
    # header pills
    for x, w in ((24, 7), (35, 14)):
        rrect(cr, x, 27, w, 4.5, 2.2)
        cr.set_source_rgb(*LAV)
        cr.fill()
    # gauge (adherence): track + 72 % arc + check
    cx, cy, r = 36, 54, 10.5
    cr.set_line_width(4.2)
    cr.set_source_rgba(*PUR, 0.28)
    cr.arc(cx, cy, r, 0, 2 * math.pi)
    cr.stroke()
    cr.set_source(grad(40, 66))
    cr.arc(cx, cy, r, -math.pi / 2, -math.pi / 2 + 2 * math.pi * 0.72)
    cr.stroke()
    cr.set_source_rgb(*LAV)
    check(cr, cx + 0.4, cy + 0.6, 8, 2.0)
    # framework bars
    for i, h in enumerate((14, 21, 27)):
        x = 54 + i * 7.5
        rrect(cr, x, 66 - h, 5, h, 1.6)
        cr.set_source(grad(39, 66))
        cr.fill()
    # purple badge: scale of justice ring (compliance) at the corner
    cr.arc(80, 74, 9, 0, 2 * math.pi)
    cr.set_source_rgb(*BG)
    cr.fill_preserve()
    cr.set_source_rgb(*DEEP)
    cr.set_line_width(2.4)
    cr.stroke()
    cr.set_source_rgb(*LAV)
    cr.set_line_width(1.6)
    cr.move_to(80, 69.5); cr.line_to(80, 78.5); cr.stroke()
    cr.move_to(75.5, 71.5); cr.line_to(84.5, 71.5); cr.stroke()
    for sx in (75.5, 84.5):
        cr.move_to(sx - 2.4, 75.5); cr.line_to(sx + 2.4, 75.5)
        cr.arc_negative(sx, 75.5, 2.4, 0, math.pi)
        cr.fill()
    cr.move_to(77.2, 78.8); cr.line_to(82.8, 78.8); cr.stroke()


for name, fn in (("compliance_routes", compliance_routes), ("compliancedash", compliance_dashboard)):
    surf = cairo.ImageSurface(cairo.FORMAT_ARGB32, S, S)
    cr = cairo.Context(surf)
    fn(cr)
    surf.write_to_png(f"{sys.argv[1]}/{name}.png")
print("ok")
