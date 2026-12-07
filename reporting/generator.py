"""Professional PDF, HTML, and JSON forensic investigation report generator."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable
from xml.sax.saxutils import escape as xml_escape
import html
import json

import pandas as pd

from forensic_engine.models import Finding
from forensic_engine.timeline import generate_case_summary


def _default_interpretation(findings: list[Finding]) -> str:
    if not findings:
        return (
            "No deterministic heuristic indicators were triggered in the analysed dataset. "
            "This does not guarantee the absence of malicious activity; it reflects only that configured "
            "thresholds and log keywords were not matched within the captured scope."
        )
    high_crit = sum(1 for f in findings if f.severity.lower() in {"high", "critical"})
    return (
        f"Analysis identified {len(findings)} heuristic indicator(s) ({high_crit} high/critical). "
        "These findings represent investigative leads based on observable packet metadata and log entries. "
        "They do not independently prove successful eavesdropping or radio-layer interception and must be "
        "corroborated with lab configuration, baseline traffic, and core network logs."
    )


def export_json(
    path: str | Path,
    findings: Iterable[Finding],
    traffic_count: int,
    event_count: int,
    case_name: str = "5G Forensics Case",
    case_id: str = "CASE-001",
    analysis_scope: str = "Controlled 5G-oriented lab PCAP metadata and event logs",
    evidence_inventory: list[dict[str, Any]] | None = None,
    protocol_summary: dict[str, Any] | None = None,
    correlated_incidents: list[dict[str, Any]] | None = None,
    timeline: pd.DataFrame | None = None,
    analyst_notes: str = "",
) -> Path:
    """Export a structured JSON investigation report."""
    findings_list = list(findings)
    summary = generate_case_summary(findings_list, traffic_count, event_count)
    tl_records = timeline.head(500).to_dict(orient="records") if timeline is not None and not timeline.empty else []

    payload = {
        "case_id": case_id,
        "case_name": case_name,
        "analysis_scope": analysis_scope,
        "summary": summary,
        "evidence_inventory": evidence_inventory or [],
        "protocol_summary": protocol_summary or {},
        "findings": [f.to_dict() for f in findings_list],
        "correlated_incidents": correlated_incidents or [],
        "timeline_preview": tl_records,
        "analyst_interpretation": analyst_notes or _default_interpretation(findings_list),
        "limitations": [
            "Heuristic indicators flag suspicious patterns; they do not prove eavesdropping occurred.",
            "Encrypted 5G user-plane and NAS control-plane payloads are not decrypted.",
            "Results depend on capture point visibility, clock synchronisation, and configured thresholds.",
            "SHA-256 hashing supports integrity verification, not full legal chain of custody.",
        ],
    }
    out = Path(path)
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return out


def export_html(
    path: str | Path,
    findings: Iterable[Finding],
    timeline: pd.DataFrame | None,
    traffic_count: int,
    event_count: int,
    case_name: str = "5G Forensics Case",
    case_id: str = "CASE-001",
    analysis_scope: str = "Controlled 5G-oriented lab PCAP metadata and event logs",
    evidence_inventory: list[dict[str, Any]] | None = None,
    protocol_summary: dict[str, Any] | None = None,
    correlated_incidents: list[dict[str, Any]] | None = None,
    analyst_notes: str = "",
) -> Path:
    """Export a self-contained HTML forensic investigation report."""
    findings_list = list(findings)
    summary = generate_case_summary(findings_list, traffic_count, event_count)
    interp = analyst_notes or _default_interpretation(findings_list)

    ev_rows = []
    for ev in evidence_inventory or []:
        ev_rows.append(
            "<tr>"
            + "".join(
                f"<td>{html.escape(str(ev.get(k, '')))}</td>"
                for k in ["evidence_id", "original_filename", "file_type", "file_size", "sha256", "integrity_status"]
            )
            + "</tr>"
        )

    f_rows = []
    for f in findings_list:
        f_rows.append(
            "<tr>"
            + "".join(
                f"<td>{html.escape(str(v))}</td>"
                for v in [
                    f.timestamp,
                    f.severity.upper(),
                    f.confidence.upper(),
                    f.rule_id,
                    f.title,
                    f.description,
                    f.matched_refs or f.evidence,
                    f.false_positive_notes,
                ]
            )
            + "</tr>"
        )

    corr_rows = []
    for c in correlated_incidents or []:
        corr_rows.append(
            "<tr>"
            + "".join(
                f"<td>{html.escape(str(c.get(k, '')))}</td>"
                for k in ["incident_id", "window_start", "severity", "rule_ids", "supporting_events", "summary"]
            )
            + "</tr>"
        )

    tl_rows = []
    if timeline is not None and not timeline.empty:
        for _, r in timeline.tail(300).iterrows():
            tl_rows.append(
                "<tr>"
                + "".join(
                    f"<td>{html.escape(str(r.get(col, '')))}</td>"
                    for col in ["timestamp", "kind", "severity", "summary", "evidence"]
                )
                + "</tr>"
            )

    proto_html = ""
    if protocol_summary:
        items = "".join(f"<li><b>{html.escape(str(k))}:</b> {html.escape(str(v))}</li>" for k, v in protocol_summary.items())
        proto_html = f"<h2>5G Protocol &amp; Traffic Classification</h2><ul>{items}</ul>"

    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{html.escape(case_name)} ({html.escape(case_id)})</title>
<style>
body{{font:14px/1.5 "Segoe UI",Arial,sans-serif;margin:32px;color:#1b2432;background:#f8fafc}}
h1,h2{{color:#0f2942}}table{{border-collapse:collapse;width:100%;margin:10px 0 24px;background:#fff}}
th,td{{border:1px solid #cbd5e1;padding:7px 9px;text-align:left;vertical-align:top;font-size:13px}}
th{{background:#e2e8f0;color:#0f172a}}.note{{padding:12px 14px;background:#fef3c7;border-left:4px solid #d97706;margin:14px 0}}
.meta{{background:#fff;border:1px solid #cbd5e1;padding:12px 16px;border-radius:6px}}
</style></head><body>
<h1>{html.escape(case_name)}</h1>
<div class="meta">
  <b>Case ID:</b> {html.escape(case_id)} &nbsp;|&nbsp;
  <b>Generated UTC:</b> {html.escape(summary['generated_at_utc'])}<br>
  <b>Analysis Scope:</b> {html.escape(analysis_scope)}
</div>
<h2>Executive Summary</h2>
<ul>
  <li>Packets / records analysed: {traffic_count}</li>
  <li>Log events analysed: {event_count}</li>
  <li>Total heuristic findings: {len(findings_list)} (Critical: {summary['severity_counts']['critical']}, High: {summary['severity_counts']['high']}, Medium: {summary['severity_counts']['medium']}, Low: {summary['severity_counts']['low']})</li>
</ul>
<div class="note"><b>Analytical Limitation:</b> {html.escape(summary['scope_note'])}</div>
{proto_html}
<h2>Evidence Inventory &amp; Integrity</h2>
<table><tr><th>ID</th><th>Filename</th><th>Type</th><th>Bytes</th><th>SHA-256</th><th>Integrity</th></tr>
{''.join(ev_rows) or '<tr><td colspan="6">No preserved evidence files recorded for this session (sample or in-memory data).</td></tr>'}
</table>
<h2>Detection Findings</h2>
<table><tr><th>Timestamp</th><th>Severity</th><th>Confidence</th><th>Rule</th><th>Title</th><th>Description</th><th>Matched Refs</th><th>False-Positive Notes</th></tr>
{''.join(f_rows) or '<tr><td colspan="8">No findings generated.</td></tr>'}
</table>
<h2>Correlated Incidents</h2>
<table><tr><th>ID</th><th>Window Start</th><th>Severity</th><th>Rules</th><th>Events</th><th>Summary</th></tr>
{''.join(corr_rows) or '<tr><td colspan="6">No multi-event correlated incidents identified.</td></tr>'}
</table>
<h2>Event Timeline (latest 300 entries)</h2>
<table><tr><th>Timestamp</th><th>Kind</th><th>Severity</th><th>Summary</th><th>Evidence</th></tr>
{''.join(tl_rows) or '<tr><td colspan="5">No timeline entries.</td></tr>'}
</table>
<h2>Analyst Interpretation &amp; Final Summary</h2>
<p>{html.escape(interp)}</p>
<h2>Method &amp; Limitations</h2>
<ul>
  <li>Deterministic rule-based inspection of PCAP metadata, 5G protocol headers (GTP-U, SCTP, NGAP, NAS-5GS), and system logs.</li>
  <li>Encrypted 5G user-plane and NAS control-plane payloads are never decrypted or fabricated.</li>
  <li>Findings are investigative leads requiring baseline comparison and architectural context.</li>
  <li>SHA-256 digests verify file integrity post-acquisition; they do not replace full legal chain of custody.</li>
</ul>
</body></html>"""
    out = Path(path)
    out.write_text(doc, encoding="utf-8")
    return out


def export_pdf(
    path: str | Path,
    findings: Iterable[Finding],
    timeline: pd.DataFrame | None,
    traffic_count: int,
    event_count: int,
    case_name: str = "5G Forensics Case",
    case_id: str = "CASE-001",
    analysis_scope: str = "Controlled 5G-oriented lab PCAP metadata and event logs",
    evidence_inventory: list[dict[str, Any]] | None = None,
    protocol_summary: dict[str, Any] | None = None,
    correlated_incidents: list[dict[str, Any]] | None = None,
    analyst_notes: str = "",
) -> Path:
    """Export a landscape A4 PDF investigation report with safe XML escaping."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    except ImportError as exc:
        raise RuntimeError("Install reportlab to generate PDF reports.") from exc

    findings_list = list(findings)
    summary = generate_case_summary(findings_list, traffic_count, event_count)
    interp = analyst_notes or _default_interpretation(findings_list)

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="SmallCell", parent=styles["BodyText"], fontSize=7, leading=9))

    story: list[Any] = [
        Paragraph(xml_escape(case_name), styles["Title"]),
        Spacer(1, 3 * mm),
        Paragraph(
            f"<b>Case ID:</b> {xml_escape(case_id)} | <b>Generated UTC:</b> {xml_escape(summary['generated_at_utc'])}",
            styles["Normal"],
        ),
        Paragraph(f"<b>Scope:</b> {xml_escape(analysis_scope)}", styles["Normal"]),
        Spacer(1, 4 * mm),
        Paragraph("Executive Summary", styles["Heading2"]),
        Paragraph(
            f"Packets analysed: {traffic_count} | Log events analysed: {event_count} | Findings: {len(findings_list)} "
            f"(Critical: {summary['severity_counts']['critical']}, High: {summary['severity_counts']['high']}, "
            f"Medium: {summary['severity_counts']['medium']}, Low: {summary['severity_counts']['low']})",
            styles["Normal"],
        ),
        Spacer(1, 2 * mm),
        Paragraph(f"<b>Limitation:</b> {xml_escape(summary['scope_note'])}", styles["BodyText"]),
        Spacer(1, 4 * mm),
    ]

    if protocol_summary:
        story.append(Paragraph("5G Protocol & Traffic Summary", styles["Heading2"]))
        proto_text = " | ".join(f"{xml_escape(str(k))}: {xml_escape(str(v))}" for k, v in protocol_summary.items())
        story.append(Paragraph(proto_text, styles["BodyText"]))
        story.append(Spacer(1, 4 * mm))

    story.append(Paragraph("Evidence Inventory & SHA-256 Hashes", styles["Heading2"]))
    ev_data = [[Paragraph(x, styles["SmallCell"]) for x in ["ID", "Filename", "Type", "Size (B)", "SHA-256", "Integrity"]]]
    if evidence_inventory:
        for ev in evidence_inventory:
            ev_data.append(
                [
                    Paragraph(xml_escape(str(ev.get(k, ""))), styles["SmallCell"])
                    for k in ["evidence_id", "original_filename", "file_type", "file_size", "sha256", "integrity_status"]
                ]
            )
    else:
        ev_data.append([Paragraph("No preserved evidence files in session.", styles["SmallCell"])] + ["", "", "", "", ""])
    ev_table = Table(ev_data, repeatRows=1, colWidths=[35 * mm, 45 * mm, 18 * mm, 20 * mm, 115 * mm, 28 * mm])
    ev_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dce6f1")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.extend([ev_table, Spacer(1, 4 * mm), Paragraph("Detection Findings", styles["Heading2"])])

    f_data = [[Paragraph(x, styles["SmallCell"]) for x in ["Time", "Sev/Conf", "Rule", "Title", "Description & Rationale", "Refs / Evidence"]]]
    if findings_list:
        for f in findings_list:
            f_data.append(
                [
                    Paragraph(xml_escape(str(f.timestamp)), styles["SmallCell"]),
                    Paragraph(xml_escape(f"{f.severity.upper()} / {f.confidence.upper()}"), styles["SmallCell"]),
                    Paragraph(xml_escape(str(f.rule_id)), styles["SmallCell"]),
                    Paragraph(xml_escape(str(f.title)), styles["SmallCell"]),
                    Paragraph(xml_escape(f"{f.description} {f.false_positive_notes}"[:400]), styles["SmallCell"]),
                    Paragraph(xml_escape(str(f.matched_refs or f.evidence)[:200]), styles["SmallCell"]),
                ]
            )
    else:
        f_data.append([Paragraph("No findings generated.", styles["SmallCell"])] + ["", "", "", "", ""])

    f_table = Table(f_data, repeatRows=1, colWidths=[34 * mm, 24 * mm, 18 * mm, 40 * mm, 100 * mm, 45 * mm])
    f_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dce6f1")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.extend([f_table, Spacer(1, 4 * mm), Paragraph("Timeline (first 150 entries)", styles["Heading2"])])

    t_data = [[Paragraph(x, styles["SmallCell"]) for x in ["Time", "Kind", "Severity", "Summary", "Evidence"]]]
    if timeline is not None and not timeline.empty:
        for _, r in timeline.head(150).iterrows():
            t_data.append(
                [
                    Paragraph(xml_escape(str(r.get(c, ""))[:400]), styles["SmallCell"])
                    for c in ["timestamp", "kind", "severity", "summary", "evidence"]
                ]
            )
    else:
        t_data.append([Paragraph("No timeline entries.", styles["SmallCell"])] + ["", "", "", ""])
    t_table = Table(t_data, repeatRows=1, colWidths=[36 * mm, 28 * mm, 20 * mm, 132 * mm, 45 * mm])
    t_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dce6f1")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.extend(
        [
            t_table,
            Spacer(1, 4 * mm),
            Paragraph("Analyst Interpretation & Limitations", styles["Heading2"]),
            Paragraph(xml_escape(interp), styles["BodyText"]),
            Spacer(1, 2 * mm),
            Paragraph(
                "Limitations: Metadata-based heuristic checks cannot prove radio-layer interception or decrypt protected 5G traffic. "
                "SHA-256 hashing supports integrity verification, not full chain of custody.",
                styles["BodyText"],
            ),
        ]
    )

    out = Path(path)
    SimpleDocTemplate(
        str(out),
        pagesize=landscape(A4),
        rightMargin=12 * mm,
        leftMargin=12 * mm,
        topMargin=12 * mm,
        bottomMargin=12 * mm,
    ).build(story)
    return out
