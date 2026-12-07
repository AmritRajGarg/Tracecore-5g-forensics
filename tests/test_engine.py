from pathlib import Path
import pandas as pd
import pytest

from forensic_engine import (
    DetectionConfig,
    analyse_traffic,
    build_timeline,
    load_events_csv,
    load_open5gs_log,
    load_traffic_csv,
    parse_pcap,
)


def test_syn_burst_rule():
    rows = []
    for i in range(8):
        rows.append(
            {
                "timestamp": f"2026-10-14T09:00:{i:02d}Z",
                "src_ip": "192.0.2.10",
                "dst_ip": "192.0.2.1",
                "protocol": "TCP",
                "src_port": 40000 + i,
                "dst_port": 22,
                "packet_length": 64,
                "flags": "S",
            }
        )
    findings = analyse_traffic(pd.DataFrame(rows))
    assert any(f.rule_id == "NET-001" for f in findings)


def test_no_findings_for_empty():
    assert analyse_traffic(pd.DataFrame()) == []


def test_timeline_has_findings():
    traffic = pd.DataFrame(
        [
            {
                "timestamp": "2026-10-14T09:00:00Z",
                "src_ip": "a",
                "dst_ip": "b",
                "protocol": "TCP",
                "src_port": 1,
                "dst_port": 80,
                "packet_length": 50,
                "flags": "PA",
            }
        ]
    )
    timeline = build_timeline(traffic, pd.DataFrame(), [])
    assert len(timeline) == 1
    assert "a:1" in timeline.iloc[0]["summary"]


def test_syn_burst_benign_below_threshold():
    rows = [
        {
            "timestamp": f"2026-10-14T09:00:{i:02d}Z",
            "src_ip": "192.0.2.10",
            "dst_ip": "192.0.2.1",
            "protocol": "TCP",
            "src_port": 40000 + i,
            "dst_port": 443,
            "packet_length": 64,
            "flags": "S",
        }
        for i in range(4)
    ]
    assert analyse_traffic(pd.DataFrame(rows)) == []


def test_net_002_watched_port_and_benign():
    traffic_http = pd.DataFrame(
        [
            {
                "timestamp": "2026-10-14T09:00:00Z",
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "protocol": "TCP",
                "src_port": 50000,
                "dst_port": 80,
                "packet_length": 120,
                "flags": "PA",
            }
        ]
    )
    assert any(f.rule_id == "NET-002" for f in analyse_traffic(traffic_http))

    traffic_https = traffic_http.copy()
    traffic_https["dst_port"] = 443
    assert analyse_traffic(traffic_https) == []


def test_net_003_per_source_fix():
    # 5 large packets from A + 5 large packets from B should NOT trigger per-source threshold=10
    rows = []
    for src in ("10.0.0.1", "10.0.0.2"):
        for i in range(5):
            rows.append(
                {
                    "timestamp": f"2026-10-14T09:00:{i:02d}Z",
                    "src_ip": src,
                    "dst_ip": "10.0.0.9",
                    "protocol": "TCP",
                    "src_port": 50000 + i,
                    "dst_port": 443,
                    "packet_length": 1450,
                    "flags": "PA",
                }
            )
    assert not any(f.rule_id == "NET-003" for f in analyse_traffic(pd.DataFrame(rows)))

    # 10 large packets from a single source MUST trigger NET-003
    rows_single = [dict(r, src_ip="10.0.0.1") for r in rows]
    findings = analyse_traffic(pd.DataFrame(rows_single))
    assert any(f.rule_id == "NET-003" and f.source == "10.0.0.1" for f in findings)


def test_log_001_runs_without_traffic():
    events = pd.DataFrame(
        [
            {
                "timestamp": "2026-10-14T09:00:00Z",
                "source": "open5gs-amf",
                "event_type": "auth",
                "severity": "high",
                "description": "Authentication failure observed",
                "evidence_file": "amf.log",
            }
        ]
    )
    findings = analyse_traffic(pd.DataFrame(), events)
    assert len(findings) == 1
    assert findings[0].rule_id == "LOG-001"
    assert findings[0].matched_refs != ""


def test_custom_threshold_config():
    cfg = DetectionConfig(net_001_syn_threshold=3)
    rows = [
        {
            "timestamp": f"2026-10-14T09:00:{i:02d}Z",
            "src_ip": "10.0.0.5",
            "dst_ip": "10.0.0.1",
            "protocol": "TCP",
            "src_port": 3000 + i,
            "dst_port": 22,
            "packet_length": 64,
            "flags": "S",
        }
        for i in range(3)
    ]
    assert any(f.rule_id == "NET-001" for f in analyse_traffic(pd.DataFrame(rows), config=cfg))


def test_empty_and_invalid_inputs(tmp_path: Path):
    empty_pcap = tmp_path / "empty.pcap"
    empty_pcap.write_bytes(b"")
    assert parse_pcap(empty_pcap).empty

    bad_pcap = tmp_path / "bad.pcap"
    bad_pcap.write_bytes(b"not-a-pcap-file")
    with pytest.raises(ValueError):
        parse_pcap(bad_pcap)

    with pytest.raises(FileNotFoundError):
        parse_pcap(tmp_path / "missing.pcap")

    empty_csv = tmp_path / "empty.csv"
    empty_csv.write_text("", encoding="utf-8")
    assert load_traffic_csv(empty_csv).empty
    assert load_events_csv(empty_csv).empty


def test_open5gs_log_parser():
    log_df = load_open5gs_log(Path("data/sample_open5gs_amf.log"))
    assert len(log_df) == 5
    assert any("open5gs-amf" in s for s in log_df["source"])
    findings = analyse_traffic(pd.DataFrame(), log_df)
    assert any(f.rule_id == "LOG-001" for f in findings)
