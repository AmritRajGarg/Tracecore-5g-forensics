import json
from pathlib import Path
import pandas as pd

from forensic_engine import Finding
from reporting import export_html, export_json, export_pdf


def test_export_all_report_formats_with_special_chars(tmp_path: Path):
    findings = [
        Finding(
            timestamp="2026-10-14T09:00:00Z",
            severity="high",
            rule_id="NET-001",
            title="Test <XML> & HTML Escaping",
            description="Observed <script>alert(1)</script> & special chars",
            source="10.20.0.88",
            evidence="lab.pcap",
            confidence="medium",
            matched_refs="packets [1, 2]",
            false_positive_notes="Benign scanner & healthcheck",
        )
    ]
    timeline = pd.DataFrame(
        [
            {
                "timestamp": "2026-10-14T09:00:00Z",
                "kind": "finding",
                "severity": "high",
                "summary": "Summary with <tag> & ampersand",
                "evidence": "lab.pcap",
            }
        ]
    )
    ev_inv = [
        {
            "evidence_id": "EV-001",
            "original_filename": "lab.pcap",
            "file_type": "PCAP",
            "file_size": 1024,
            "sha256": "abc123" * 10,
            "integrity_status": "VERIFIED",
        }
    ]

    jpath = export_json(tmp_path / "r.json", findings, 10, 2, case_id="CASE-99", evidence_inventory=ev_inv, timeline=timeline)
    hpath = export_html(tmp_path / "r.html", findings, timeline, 10, 2, case_id="CASE-99", evidence_inventory=ev_inv)
    ppath = export_pdf(tmp_path / "r.pdf", findings, timeline, 10, 2, case_id="CASE-99", evidence_inventory=ev_inv)

    data = json.loads(jpath.read_text(encoding="utf-8"))
    assert data["case_id"] == "CASE-99"
    assert data["summary"]["findings_total"] == 1

    html_text = hpath.read_text(encoding="utf-8")
    assert "&lt;script&gt;" in html_text
    assert "CASE-99" in html_text

    assert ppath.exists()
    assert ppath.read_bytes().startswith(b"%PDF")
