"""Patient record extract PDF for the encrypted Hold vault."""
from __future__ import annotations

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .brand import (AMBER, AMBER_DARK, INK, LINE, LINE_SOFT, MUTED, PANEL, PANEL_WARM, VERDICT_COLOR,
                    canvas_maker, clean_table, draw_header, esc, panel, section_head, styles)

CONTENT_WIDTH = A4[0] - 36 * mm
FIELD_LABELS = {
    "full_name": "FULL NAME", "sex": "SEX", "dob": "DATE OF BIRTH", "phone": "PHONE", "address": "ADDRESS",
    "next_of_kin": "NEXT OF KIN", "blood_group": "BLOOD GROUP", "allergies": "ALLERGIES",
    "conditions": "CONDITIONS", "medications": "MEDICATIONS", "notes": "NOTES",
}


def _summary_table(chart: dict) -> Table:
    s = styles()
    keys = ["full_name", "sex", "dob", "phone", "address", "next_of_kin",
            "blood_group", "allergies", "conditions", "medications", "notes"]
    cells = []
    for key in keys:
        val = chart.get(key)
        if isinstance(val, list):
            val = ", ".join(str(x) for x in val)
        cells.append((FIELD_LABELS.get(key, key.upper()), esc(val if val not in (None, "") else "-")))
    while len(cells) % 2:
        cells.append(("", ""))
    rows = []
    for i in range(0, len(cells), 2):
        (l1, v1), (l2, v2) = cells[i], cells[i + 1]
        rows.append([Paragraph(l1, s["kv_label"]), Paragraph(v1, s["td_small"]),
                     Paragraph(l2, s["kv_label"]), Paragraph(v2, s["td_small"])])
    widths = [26 * mm, 59 * mm, 26 * mm, 63 * mm]
    t = Table(rows, colWidths=widths)
    cmds = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 7), ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("BOX", (0, 0), (-1, -1), 0.5, LINE), ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE_SOFT),
    ]
    for i in range(len(rows)):
        if i % 2 == 1:
            cmds.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#F8FAFC")))
    t.setStyle(TableStyle(cmds))
    return t


def _empty(message: str):
    s = styles()
    return panel([Paragraph(esc(message), s["small"])], background=PANEL, padding=8)


def build_export_pdf(data: dict, path) -> str:
    s = styles()
    versions = data.get("versions") or []
    latest = (versions[-1] if versions else {}) or {}
    chart = latest.get("chart", {}) or {}
    code = data.get("patient_code", "") or "-"
    doc = SimpleDocTemplate(
        path, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=44 * mm, bottomMargin=23 * mm,
        title="Hold patient record extract %s" % code, author="Hold",
        subject="Encrypted patient record extract", creator="Hold",
    )
    story = []

    story.append(Paragraph("Patient record extract", s["title"]))
    story.append(Spacer(1, 3))
    story.append(Paragraph("Patient <b>%s</b>&nbsp;&nbsp;·&nbsp;&nbsp;exported %s by %s" % (
        esc(code), esc(data.get("exported_at", "-")), esc(data.get("exported_by", "-"))), s["body_small"]))
    story.append(Spacer(1, 10))

    story += section_head("01", "Patient summary")
    story.append(_summary_table(chart))
    story.append(Spacer(1, 13))

    story += section_head("02", "Clinical entries")
    visits = chart.get("visits") or []
    results = chart.get("results") or []
    appointments = chart.get("appointments") or []

    if visits:
        story.append(Paragraph("Doctor visit notes (%d)" % len(visits), s["td_bold"]))
        story.append(Spacer(1, 4))
        rows = [[Paragraph(h, s["th"]) for h in ("DATE", "DOCTOR", "COMPLAINT", "DIAGNOSIS", "PLAN")]]
        for e in visits:
            rows.append([Paragraph(esc(e.get("date", "-")), s["td_small"]),
                         Paragraph(esc(e.get("doctor", "-")), s["td_small"]),
                         Paragraph(esc(e.get("complaint", "-")), s["td_small"]),
                         Paragraph(esc(e.get("diagnosis", "-")), s["td_small"]),
                         Paragraph(esc(e.get("plan", "-")), s["td_small"])])
        story.append(clean_table(rows, [23 * mm, 27 * mm, 40 * mm, 40 * mm, 44 * mm]))
        story.append(Spacer(1, 9))

    if results:
        story.append(Paragraph("Lab results (%d)" % len(results), s["td_bold"]))
        story.append(Spacer(1, 4))
        rows = [[Paragraph(h, s["th"]) for h in ("DATE", "TEST", "RESULT", "UNIT", "LAB")]]
        for e in results:
            rows.append([Paragraph(esc(e.get("date", "-")), s["td_small"]),
                         Paragraph(esc(e.get("test", "-")), s["td_small"]),
                         Paragraph(esc(e.get("result", "-")), s["td_bold"]),
                         Paragraph(esc(e.get("unit", "-")), s["td_small"]),
                         Paragraph(esc(e.get("lab", "-")), s["td_small"])])
        story.append(clean_table(rows, [25 * mm, 42 * mm, 28 * mm, 24 * mm, 55 * mm]))
        story.append(Spacer(1, 9))

    if appointments:
        story.append(Paragraph("Appointments (%d)" % len(appointments), s["td_bold"]))
        story.append(Spacer(1, 4))
        rows = [[Paragraph(h, s["th"]) for h in ("DATE", "TIME", "REASON", "STATUS")]]
        for e in appointments:
            rows.append([Paragraph(esc(e.get("date", "-")), s["td_small"]),
                         Paragraph(esc(e.get("time", "-")), s["td_small"]),
                         Paragraph(esc(e.get("reason", "-")), s["td_small"]),
                         Paragraph(esc(e.get("status", "-")), s["td_bold"])])
        story.append(clean_table(rows, [28 * mm, 24 * mm, 82 * mm, 40 * mm]))
        story.append(Spacer(1, 9))

    if not (visits or results or appointments):
        story.append(_empty("No visit notes, lab results or appointments are saved in this record yet."))
    story.append(Spacer(1, 5))

    story += section_head("03", "Version history")
    rows = [[Paragraph(h, s["th"]) for h in ("VERSION", "CREATED", "AUTHOR", "NOTE", "SHA-256")]]
    for v in versions:
        h = str(v.get("sha256", "") or "")
        rows.append([Paragraph("v%s" % esc(v.get("version", "-")), s["td_bold"]),
                     Paragraph(esc(v.get("created_at", "-")), s["mono_small"]),
                     Paragraph(esc(v.get("author", "-")), s["td_small"]),
                     Paragraph(esc(v.get("note") or "-"), s["td_small"]),
                     Paragraph(esc(h[:20] + ("..." if len(h) > 20 else "")), s["mono_small"])])
    story.append(clean_table(rows, [18 * mm, 38 * mm, 43 * mm, 37 * mm, 38 * mm]))
    story.append(Spacer(1, 13))

    story += section_head("04", "Audit trail")
    chain = data.get("audit_chain", {}) or {}
    status = "Valid" if chain.get("ok") else "BROKEN"
    status_color = VERDICT_COLOR["OK"] if chain.get("ok") else VERDICT_COLOR["HOLD"]
    integrity = [
        Paragraph("AUDIT CHAIN STATUS", s["label"]),
        Spacer(1, 2),
        Paragraph('<font color="%s"><b>%s</b></font>&nbsp;&nbsp;·&nbsp;&nbsp;%s entries' % (
            status_color.hexval().replace("0x", "#"), status, esc(chain.get("entries", "-"))), s["body"]),
    ]
    story.append(panel(integrity, background=PANEL, accent=status_color, padding=8))
    story.append(Spacer(1, 8))
    audits = data.get("audit") or []
    if audits:
        rows = [[Paragraph(h, s["th"]) for h in ("TIME", "ACTOR", "ACTION", "SUBJECT", "DETAIL")]]
        for a in audits:
            rows.append([Paragraph(esc(a.get("ts", "-")), s["mono_small"]),
                         Paragraph(esc(a.get("actor", "-")), s["td_small"]),
                         Paragraph(esc(a.get("action", "-")), s["td_bold"]),
                         Paragraph(esc(a.get("subject", "-")), s["td_small"]),
                         Paragraph(esc(a.get("detail", "-")), s["td_small"])])
        story.append(clean_table(rows, [34 * mm, 43 * mm, 29 * mm, 22 * mm, 46 * mm]))
    else:
        story.append(_empty("No audit entries are stored for this record."))
    story.append(Spacer(1, 10))
    story.append(panel([
        Paragraph("<b>Confidential patient record</b>", s["body_small"]),
        Spacer(1, 2),
        Paragraph("This extract comes from the encrypted Hold vault. Share it only with people who are allowed to see "
                  "this patient's record. The JSON export carries the same versions and audit trail.", s["small"]),
    ], background=PANEL_WARM, accent=AMBER, padding=9))

    def _header(canv, d):
        draw_header(canv, d, "Patient record extract", "Patient %s" % code)

    doc.build(story, onFirstPage=_header, onLaterPages=_header,
              canvasmaker=canvas_maker("Patient %s" % code, "Confidential patient record"))
    return path
