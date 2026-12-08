"""Monthly PDF report written for a non-technical owner."""
from __future__ import annotations

from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle)

from .. import scoring
from ..models import SEVERITY_ORDER

SEV_COLOR = {"Critical": "#B71C1C", "High": "#E65100", "Medium": "#F9A825", "Low": "#1565C0", "Info": "#757575"}
SEV_TEXT = {"Critical": "white", "High": "white", "Medium": "black", "Low": "white", "Info": "white"}
SEV_MEANING = {
    "Critical": "Fix immediately (today). Criminals can likely exploit this now.",
    "High": "Fix this week. A serious weakness that criminals commonly abuse.",
    "Medium": "Fix this month. A real weakness, but needs other things to go wrong.",
    "Low": "Fix when convenient. Good practice that reduces risk over time.",
}
NAVY = colors.HexColor("#12263F")


def _styles():
    ss = getSampleStyleSheet()
    base = ParagraphStyle("base", parent=ss["Normal"], fontName="Helvetica", fontSize=10, leading=14)
    return {
        "base": base,
        "title": ParagraphStyle("title", parent=base, fontName="Helvetica-Bold", fontSize=22, leading=26, textColor=NAVY),
        "h1": ParagraphStyle("h1", parent=base, fontName="Helvetica-Bold", fontSize=14, leading=18, textColor=NAVY, spaceBefore=10, spaceAfter=6),
        "h2": ParagraphStyle("h2", parent=base, fontName="Helvetica-Bold", fontSize=11, leading=14, spaceBefore=6),
        "small": ParagraphStyle("small", parent=base, fontSize=8.5, leading=11, textColor=colors.HexColor("#555555")),
        "tech": ParagraphStyle("tech", parent=base, fontName="Courier", fontSize=8, leading=10, textColor=colors.HexColor("#444444")),
        "center": ParagraphStyle("center", parent=base, alignment=TA_CENTER),
        "box": ParagraphStyle("box", parent=base, leading=32),
        "boxsmall": ParagraphStyle("boxsmall", parent=base, leading=13),
    }


def _p(text, style):
    return Paragraph(escape(str(text)), style)


def _pill(sev, st):
    t = Table([[Paragraph(f'<font color="{SEV_TEXT[sev]}"><b>{sev.upper()}</b></font>', st["center"])]],
              colWidths=[24 * mm], rowHeights=[6 * mm])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(SEV_COLOR[sev])),
                           ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                           ("TOPPADDING", (0, 0), (-1, -1), 1), ("BOTTOMPADDING", (0, 0), (-1, -1), 1)]))
    return t


def _executive_summary(r, counts, delta):
    name = r.client or r.domain
    n = sum(counts[s] for s in ("Critical", "High", "Medium", "Low"))
    if n == 0:
        txt = (f"We checked the public-facing security of {r.domain} and found no weaknesses that need action. "
               "That is a good result, and monthly re-checks help you keep it that way.")
        return txt
    parts = []
    for s in ("Critical", "High", "Medium", "Low"):
        if counts[s]:
            parts.append(f"{counts[s]} {s.lower()}")
    txt = (f"We checked the public-facing security of {r.domain} for {name}. Overall risk is {r.rating.upper()}. "
           f"We found {n} issue{'s' if n != 1 else ''} ({', '.join(parts)}). ")
    if counts["Critical"]:
        txt += "The critical items should be fixed today: they are the kind of weakness criminals look for first. "
    elif counts["High"]:
        txt += "The high items should be fixed this week. "
    else:
        txt += "None of the issues is an emergency, but they are worth fixing. "
    if delta:
        txt += f"Since the last check we have {len(delta['resolved'])} fixed and {len(delta['new'])} new item(s)."
    return txt


def build_report(result, path, delta=None, consultant="Your Security Company", contact="your@email.com | +256 7XX XXX XXX"):
    st = _styles()
    score, rating, counts = scoring.compute(result.findings)
    findings = [f for f in result.findings if f.severity != "Info"]
    infos = [f for f in result.findings if f.severity == "Info"]
    date_str = datetime.now().strftime("%d %B %Y")

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#777777"))
        canvas.drawString(18 * mm, 10 * mm, f"{consultant} | Confidential security check-up for {result.client or result.domain}")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(path, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=16 * mm, bottomMargin=18 * mm,
                            title=f"Security check-up - {result.domain}", author=consultant)
    S = []

    # ---- Page 1: headline
    S += [_p("Website and Email Security Check-up", st["title"]), Spacer(1, 3),
          _p(f"{result.client or result.domain}  |  {result.domain}  |  {date_str}", st["base"]), Spacer(1, 10)]
    box = Table([[Paragraph(f'<font size="9" color="#555555">OVERALL RISK</font><br/><font size="26" color="{SEV_COLOR[rating]}"><b>{rating.upper()}</b></font>', st["box"]),
                  Paragraph(f'<font size="9" color="#555555">SECURITY SCORE</font><br/><font size="26" color="#12263F"><b>{score}</b></font><font size="12" color="#555555"> / 100</font>', st["box"]),
                  Paragraph('<font size="9" color="#555555">HOW TO READ THIS</font><br/><font size="9">100 means no weaknesses found. '
                            'Overall risk equals the most serious issue found.</font>', st["boxsmall"])]],
                colWidths=[52 * mm, 52 * mm, 70 * mm])
    box.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.8, colors.HexColor("#CCCCCC")),
                             ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F6F8FA")),
                             ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                             ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8)]))
    S += [box, Spacer(1, 10), _p("Summary in plain English", st["h1"]), _p(_executive_summary(result, counts, delta), st["base"]), Spacer(1, 8)]

    rows = [[Paragraph("<b>Level</b>", st["base"]), Paragraph("<b>Found</b>", st["base"]), Paragraph("<b>What it means</b>", st["base"])]]
    for sev in ("Critical", "High", "Medium", "Low"):
        rows.append([_pill(sev, st), Paragraph(str(counts[sev]), st["base"]), Paragraph(SEV_MEANING[sev], st["base"])])
    t = Table(rows, colWidths=[28 * mm, 18 * mm, 128 * mm])
    t.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.4, colors.HexColor("#DDDDDD")),
                           ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
    S.append(t)

    top = findings[:3]
    if top:
        S += [_p("Fix these first", st["h1"])]
        for i, f in enumerate(top, 1):
            S.append(Paragraph(f"<b>{i}.</b> {escape(f.title)} <font color='#777777'>({f.severity}, {escape(f.effort)})</font>", st["base"]))
            S.append(Spacer(1, 2))

    if result.passed:
        S += [_p("What is already good", st["h1"])]
        for line in result.passed[:8]:
            S.append(Paragraph("&bull; " + escape(line), st["base"]))

    if delta:
        S += [_p("Changes since the last check", st["h1"])]
        S.append(Paragraph(f"Last check score: <b>{delta['previous_score']}</b> &rarr; now <b>{score}</b>.", st["base"]))
        for f in delta["resolved"]:
            S.append(Paragraph("&bull; <font color='#2E7D32'><b>Fixed:</b></font> " + escape(f.title), st["base"]))
        for f in delta["new"]:
            S.append(Paragraph("&bull; <font color='#B71C1C'><b>New:</b></font> " + escape(f.title), st["base"]))
        if delta["persisting"]:
            S.append(Paragraph(f"&bull; {len(delta['persisting'])} issue(s) from last time are still open.", st["base"]))

    # ---- Detailed findings
    if findings:
        S.append(PageBreak())
        S.append(_p("What we found and how to fix it", st["h1"]))
        S.append(_p("Hand this section to whoever looks after your website, email or hosting. Each item says what is wrong, why it matters and exactly what to ask for.", st["small"]))
        S.append(Spacer(1, 6))
    for n, f in enumerate(findings, 1):
        head = Table([[_pill(f.severity, st), Paragraph(f"<b>{n}. {escape(f.title)}</b>", st["h2"])]],
                     colWidths=[28 * mm, 146 * mm])
        head.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 0)]))
        block = [head, Spacer(1, 3),
                 Paragraph("<b>What this means:</b> " + escape(f.explanation), st["base"]), Spacer(1, 3),
                 Paragraph("<b>Why it matters to you:</b> " + escape(f.impact), st["base"]), Spacer(1, 3),
                 Paragraph("<b>How to fix it:</b>", st["base"])]
        for i, step in enumerate(f.fix_steps, 1):
            block.append(Paragraph(f"{i}. {escape(step)}", ParagraphStyle("step", parent=st["base"], leftIndent=12, firstLineIndent=-8)))
        block.append(Spacer(1, 2))
        block.append(Paragraph(f"<b>Effort:</b> {escape(f.effort)} &nbsp;&nbsp; <b>Confidence:</b> {escape(f.confidence)}", st["small"]))
        if f.evidence:
            block.append(Paragraph("Technical detail: " + escape(f.evidence[:300]), st["tech"]))
        block.append(Spacer(1, 6))
        block.append(Table([[""]], colWidths=[174 * mm], rowHeights=[1],
                           style=TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.4, colors.HexColor("#DDDDDD"))])))
        block.append(Spacer(1, 6))
        S.append(KeepTogether(block))

    if infos:
        S.append(_p("Things we could not confirm", st["h2"]))
        for f in infos:
            S.append(Paragraph("&bull; " + escape(f.title) + " - " + escape(f.fix_steps[0] if f.fix_steps else ""), st["small"]))

    # ---- What we checked + limits
    S += [Spacer(1, 8), _p("What we checked", st["h1"])]
    for c in result.checks:
        mark = {"done": "Done", "skipped": "Not run", "error": "Could not complete"}[c["status"]]
        extra = f" - {c['note']}" if c["note"] else ""
        S.append(Paragraph(f"&bull; <b>{escape(c['name'])}:</b> {mark}{escape(extra)}", st["small"]))
    if result.tech:
        S += [Spacer(1, 4), Paragraph("<b>Technology we detected:</b> " + escape("; ".join(f"{k}: {v}" for k, v in result.tech.items())), st["small"])]

    S += [_p("Important limits of this check", st["h1"]),
          _p("This is an automated, outside-in check of what the public internet can see, done with the owner's permission. "
             "It does not look inside email accounts, computers, phones, or the website's code, and it cannot prove that you are secure. "
             "Findings based on software version numbers may need confirmation because some hosts apply fixes without changing version numbers. "
             "Security is ongoing: we recommend a re-check every month and after any website or email change.", st["small"]),
          Spacer(1, 6), _p(f"Prepared by {consultant}  |  {contact}", st["small"])]
    doc.build(S, onFirstPage=footer, onLaterPages=footer)
    return path   # `path` may also be an io.BytesIO (used by the serverless API)
