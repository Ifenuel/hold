"""Shared letterhead, fonts and print styles for Hold PDF documents."""
from __future__ import annotations

from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas

FONT_DIR = Path(__file__).resolve().parent / "fonts"

INK = colors.HexColor("#0B0F14")
INK_SOFT = colors.HexColor("#1D2939")
MUTED = colors.HexColor("#5C6776")
DIM = colors.HexColor("#8B98AB")
LINE = colors.HexColor("#D8DEE7")
LINE_SOFT = colors.HexColor("#E9EDF2")
PANEL = colors.HexColor("#F5F7F9")
PANEL_WARM = colors.HexColor("#FFF8EA")
WHITE = colors.white

AMBER = colors.HexColor("#FFB224")
AMBER_DARK = colors.HexColor("#A85F00")
HOLD = colors.HexColor("#B42318")
HOLD_TINT = colors.HexColor("#FDECEA")
CHECK = colors.HexColor("#B54708")
CHECK_TINT = colors.HexColor("#FFF4E5")
OK = colors.HexColor("#067647")
OK_TINT = colors.HexColor("#E8F7EE")

VERDICT_COLOR = {"HOLD": HOLD, "CHECK": CHECK, "OK": OK, "AT RISK": HOLD}
VERDICT_TINT = {"HOLD": HOLD_TINT, "CHECK": CHECK_TINT, "OK": OK_TINT, "AT RISK": HOLD_TINT}
SEVERITY_COLOR = {"high": HOLD, "medium": CHECK, "low": MUTED, "info": MUTED}

SANS = "Plex"
SANS_SEMI = "Plex-SemiBold"
SANS_BOLD = "Plex-Bold"
MONO = "PlexMono"
MONO_SEMI = "PlexMono-SemiBold"

_registered = False


def register_fonts() -> None:
    global _registered
    if _registered:
        return
    fonts = {
        SANS: "IBMPlexSans-Regular.ttf",
        SANS_SEMI: "IBMPlexSans-SemiBold.ttf",
        SANS_BOLD: "IBMPlexSans-Bold.ttf",
        MONO: "IBMPlexMono-Regular.ttf",
        MONO_SEMI: "IBMPlexMono-SemiBold.ttf",
    }
    for name, filename in fonts.items():
        path = FONT_DIR / filename
        if path.exists():
            pdfmetrics.registerFont(TTFont(name, str(path)))
    if SANS not in pdfmetrics.getRegisteredFontNames():
        for name, fallback in ((SANS, "Helvetica"), (SANS_SEMI, "Helvetica-Bold"), (SANS_BOLD, "Helvetica-Bold"),
                               (MONO, "Courier"), (MONO_SEMI, "Courier-Bold")):
            pdfmetrics.registerFont(pdfmetrics.Font(name, fallback, "WinAnsiEncoding"))
    from reportlab.pdfbase.pdfmetrics import registerFontFamily

    registerFontFamily(SANS, normal=SANS, bold=SANS_SEMI, italic=SANS, boldItalic=SANS_SEMI)
    registerFontFamily(MONO, normal=MONO, bold=MONO_SEMI, italic=MONO, boldItalic=MONO_SEMI)
    _registered = True


def esc(value) -> str:
    return (str(value) if value is not None else "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def style(name: str, **kw) -> ParagraphStyle:
    register_fonts()
    base = dict(fontName=SANS, fontSize=8.8, leading=12.6, textColor=INK_SOFT, spaceAfter=0, spaceBefore=0)
    base.update(kw)
    return ParagraphStyle(name, **base)


def styles() -> dict[str, ParagraphStyle]:
    register_fonts()
    return {
        "body": style("body"),
        "body_small": style("body_small", fontSize=8.1, leading=11.4),
        "small": style("small", fontSize=7.4, leading=10.2, textColor=MUTED),
        "tiny": style("tiny", fontSize=6.7, leading=9, textColor=MUTED),
        "label": style("label", fontName=MONO, fontSize=6.5, leading=8.6, textColor=MUTED),
        "mono": style("mono", fontName=MONO, fontSize=7.1, leading=10, splitLongWords=1),
        "mono_small": style("mono_small", fontName=MONO, fontSize=6.4, leading=8.8, splitLongWords=1),
        "section": style("section", fontName=SANS_SEMI, fontSize=11.2, leading=15, textColor=INK),
        "title": style("title", fontName=SANS_SEMI, fontSize=17, leading=21, textColor=INK),
        "headline": style("headline", fontName=SANS_SEMI, fontSize=12.4, leading=16.2, textColor=INK),
        "th": style("th", fontName=MONO_SEMI, fontSize=6.3, leading=8.2, textColor=WHITE),
        "td": style("td", fontSize=7.3, leading=9.7, textColor=INK_SOFT),
        "td_small": style("td_small", fontSize=6.9, leading=9.1, textColor=INK_SOFT),
        "td_muted": style("td_muted", fontSize=7.1, leading=9.4, textColor=MUTED),
        "td_bold": style("td_bold", fontName=SANS_SEMI, fontSize=7.5, leading=9.9, textColor=INK),
        "kv_label": style("kv_label", fontName=MONO, fontSize=6.6, leading=8.6, textColor=MUTED),
        "kv_value": style("kv_value", fontName=SANS, fontSize=8.2, leading=11, textColor=INK),
        "kv_value_bold": style("kv_value_bold", fontName=SANS_SEMI, fontSize=8.2, leading=11, textColor=INK),
        "right": style("right", alignment=TA_RIGHT),
        "big_verdict": style("big_verdict", fontName=SANS_BOLD, fontSize=20, leading=23, textColor=INK),
        "href": style("href", fontSize=7.2, leading=10, textColor=MUTED),
    }


def _tracked(c: canvas.Canvas, x: float, y: float, text: str, font: str, size: float, color, tracking: float = 0, align: str = "left") -> None:
    width = pdfmetrics.stringWidth(text, font, size) + tracking * max(len(text) - 1, 0)
    if align == "right":
        x -= width
    elif align == "center":
        x -= width / 2
    t = c.beginText()
    t.setTextOrigin(x, y)
    t.setFont(font, size)
    t.setFillColor(color)
    t.setCharSpace(tracking)
    t.textOut(text)
    c.drawText(t)


def draw_header(c: canvas.Canvas, doc, doc_type: str = "EVIDENCE PACK", ref: str = "",
                subtitle: str = "EMAIL FRAUD EVIDENCE") -> None:
    register_fonts()
    w, h = A4
    band = 30 * mm
    c.saveState()
    c.setFillColor(INK)
    c.rect(0, h - band, w, band, fill=1, stroke=0)
    c.setFillColor(AMBER)
    c.rect(0, h - 1.6 * mm, w, 1.6 * mm, fill=1, stroke=0)

    mark = 10.6 * mm
    mx, my = 18 * mm, h - band + (band - mark) / 2
    c.setFillColor(AMBER)
    c.roundRect(mx, my, mark, mark, 1.4 * mm, fill=1, stroke=0)
    c.setFillColor(INK)
    c.setFont(SANS_BOLD, 16)
    c.drawCentredString(mx + mark / 2, my + mark / 2 - 5.7, "H")

    tx = mx + mark + 4.2 * mm
    _tracked(c, tx, h - 15.3 * mm, "HOLD", SANS_BOLD, 15.5, WHITE, 2.6)
    _tracked(c, tx + 0.4, h - 20.8 * mm, subtitle, MONO, 5.9, colors.HexColor("#AEB8C6"), 1.0)

    rx = w - 18 * mm
    _tracked(c, rx, h - 14.4 * mm, doc_type.upper(), SANS_SEMI, 8.0, WHITE, 1.1, align="right")
    if ref:
        _tracked(c, rx, h - 20.4 * mm, ref.upper(), MONO, 6.8, AMBER, 0.6, align="right")

    c.setStrokeColor(LINE)
    c.setLineWidth(0.5)
    c.line(18 * mm, h - band - 6.5 * mm, w - 18 * mm, h - band - 6.5 * mm)
    c.restoreState()


def _draw_footer(c: canvas.Canvas, page: int, total: int, ref: str = "", label: str = "") -> None:
    register_fonts()
    w, _h = A4
    y = 12.5 * mm
    c.saveState()
    c.setStrokeColor(LINE)
    c.setLineWidth(0.5)
    c.line(18 * mm, y + 4.2 * mm, w - 18 * mm, y + 4.2 * mm)
    c.setFillColor(MUTED)
    c.setFont(SANS, 6.9)
    c.drawString(18 * mm, y, "Hold  ·  hold-woad.vercel.app" + ("  ·  " + label if label else ""))
    if ref:
        _tracked(c, w / 2, y, ref.upper(), MONO, 6.2, DIM, 0.4, align="center")
    c.setFillColor(MUTED)
    c.setFont(MONO, 6.7)
    c.drawRightString(w - 18 * mm, y, "Page %d of %d" % (page, total))
    c.restoreState()


class NumberedCanvas(canvas.Canvas):
    """Canvas that numbers pages and draws the footer once the total is known."""

    def __init__(self, *args, footer_ref: str = "", footer_label: str = "", **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_states = []
        self._footer_ref = footer_ref
        self._footer_label = footer_label

    def showPage(self):
        self._saved_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved_states)
        for state in self._saved_states:
            self.__dict__.update(state)
            _draw_footer(self, self._pageNumber, total, self._footer_ref, self._footer_label)
            canvas.Canvas.showPage(self)
        canvas.Canvas.save(self)


def canvas_maker(ref: str = "", label: str = ""):
    def make(*args, **kwargs):
        return NumberedCanvas(*args, footer_ref=ref, footer_label=label, **kwargs)

    return make


def section_head(num: str, title: str) -> list:
    from reportlab.platypus import HRFlowable, Paragraph

    s = styles()
    p = Paragraph(
        '<font name="%s" size="8" color="#%s">%s</font>&nbsp;&nbsp;%s'
        % (MONO, AMBER_DARK.hexval().replace("0x", ""), esc(num), esc(title)),
        s["section"],
    )
    rule = HRFlowable(width="100%", thickness=0.6, color=LINE, spaceBefore=2, spaceAfter=7)
    return [p, rule]


def panel(content_flowables: list, background=PANEL, accent=None, padding: float = 8, width: float | None = None):
    from reportlab.platypus import Table, TableStyle

    width = width or (A4[0] - 36 * mm)
    t = Table([[content_flowables]], colWidths=[width])
    cmds = [
        ("BACKGROUND", (0, 0), (-1, -1), background),
        ("BOX", (0, 0), (-1, -1), 0.5, LINE),
        ("LEFTPADDING", (0, 0), (-1, -1), padding),
        ("RIGHTPADDING", (0, 0), (-1, -1), padding),
        ("TOPPADDING", (0, 0), (-1, -1), padding),
        ("BOTTOMPADDING", (0, 0), (-1, -1), padding),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]
    if accent is not None:
        cmds.append(("LINEBEFORE", (0, 0), (0, -1), 2.6, accent))
    t.setStyle(TableStyle(cmds))
    return t


def clean_table(rows: list, col_widths: list[float], header: bool = True):
    from reportlab.platypus import Table, TableStyle

    t = Table(rows, colWidths=col_widths, repeatRows=1 if header else 0)
    cmds = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE_SOFT),
        ("BOX", (0, 0), (-1, -1), 0.5, LINE),
    ]
    if header:
        cmds += [
            ("BACKGROUND", (0, 0), (-1, 0), INK),
            ("TOPPADDING", (0, 0), (-1, 0), 6),
            ("BOTTOMPADDING", (0, 0), (-1, 0), 6),
            ("LINEBELOW", (0, 0), (-1, 0), 0.5, INK),
        ]
        start = 1
    else:
        start = 0
    for i in range(start, len(rows)):
        if (i - start) % 2 == 1:
            cmds.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#F8FAFC")))
    t.setStyle(TableStyle(cmds))
    return t
