from pathlib import Path
import pandas as pd

from forensic_engine import EvidenceManager, Finding, build_timeline, correlate_events, sha256_file


def test_evidence_acquisition_and_integrity(tmp_path: Path):
    src = tmp_path / "sample.log"
    src.write_text("original forensic evidence\n", encoding="utf-8")

    mgr = EvidenceManager(tmp_path / "evidence", tmp_path / "reports")
    rec = mgr.acquire_file(src, source_description="Unit test")
    assert rec.sha256 == sha256_file(src)
    assert rec.integrity_status == "VERIFIED"

    # Unchanged file remains VERIFIED
    verified = mgr.verify_evidence(rec.evidence_id)
    assert verified["integrity_status"] == "VERIFIED"

    # Tamper with preserved copy -> MODIFIED_MISMATCH
    Path(rec.preserved_path).write_text("tampered evidence\n", encoding="utf-8")
    tampered = mgr.verify_evidence(rec.evidence_id)
    assert tampered["integrity_status"] == "MODIFIED_MISMATCH"

    # Delete preserved copy -> MISSING_FILE
    Path(rec.preserved_path).unlink()
    missing = mgr.verify_evidence(rec.evidence_id)
    assert missing["integrity_status"] == "MISSING_FILE"


def test_timeline_utc_ordering():
    traffic = pd.DataFrame(
        [
            {
                "timestamp": "2026-10-14T09:00:05+00:00",
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "protocol": "TCP",
                "src_port": 1000,
                "dst_port": 443,
                "packet_length": 60,
                "flags": "A",
            }
        ]
    )
    events = pd.DataFrame(
        [
            {
                "timestamp": "2026-10-14T09:00:01+00:00",
                "source": "amf",
                "event_type": "auth",
                "severity": "high",
                "description": "Auth failure",
                "evidence_file": "amf.log",
            }
        ]
    )
    findings = [
        Finding(
            timestamp="2026-10-14T09:00:03+00:00",
            severity="high",
            rule_id="NET-001",
            title="SYN burst",
            description="desc",
            source="10.0.0.1",
            evidence="test.pcap",
        )
    ]
    tl = build_timeline(traffic, events, findings)
    assert list(tl["kind"]) == ["system_log", "finding", "network_packet"]


def test_timeline_mixed_fractional_seconds_ordering():
    traffic = pd.DataFrame(
        [
            {"timestamp": "2026-10-14T09:00:00.200000+00:00", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "protocol": "SCTP", "src_port": 38412, "dst_port": 38412, "packet_length": 60, "flags": ""},
            {"timestamp": "2026-10-14T09:00:05+00:00", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "protocol": "TCP", "src_port": 1000, "dst_port": 443, "packet_length": 60, "flags": "A"},
            {"timestamp": "2026-10-14T09:00:00+00:00", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "protocol": "SCTP", "src_port": 38412, "dst_port": 38412, "packet_length": 60, "flags": ""},
        ]
    )
    tl = build_timeline(traffic, pd.DataFrame(), [])
    assert list(tl["timestamp"]) == [
        "2026-10-14T09:00:00+00:00",
        "2026-10-14T09:00:00.200000+00:00",
        "2026-10-14T09:00:05+00:00",
    ]


def test_correlation_clusters_within_window():
    findings = [
        Finding(
            timestamp="2026-10-14T09:00:02Z",
            severity="high",
            rule_id="NET-001",
            title="SYN burst",
            description="desc",
            source="10.20.0.88",
            evidence="lab.pcap",
        )
    ]
    events = pd.DataFrame(
        [
            {
                "timestamp": "2026-10-14T09:00:10Z",
                "source": "open5gs-amf",
                "event_type": "error",
                "severity": "high",
                "description": "Authentication failure",
                "evidence_file": "amf.log",
            }
        ]
    )
    incidents = correlate_events(findings, events, window_seconds=30)
    assert len(incidents) == 1
    assert incidents[0].incident_id == "CORR-001"
    assert "NET-001" in incidents[0].rule_ids
