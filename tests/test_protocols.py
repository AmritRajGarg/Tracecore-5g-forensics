from pathlib import Path
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcapng

from forensic_engine import analyse_traffic, parse_pcap_bundle
from protocols.gtp import parse_gtpu_bytes, summarize_gtpu
from protocols.ngap import extract_ngap_records, find_tshark


def test_parse_gtpu_bytes_valid_and_malformed():
    # Valid GTP-U G-PDU (0x30, 0xFF, len=20, TEID=0x00000001) + dummy 20-byte IPv4 header
    inner_ip = bytes(IP(src="10.45.0.2", dst="8.8.8.8"))
    raw = b"\x30\xff\x00\x14\x00\x00\x00\x01" + inner_ip
    parsed = parse_gtpu_bytes(raw)
    assert parsed["gtp_version"] == 1
    assert parsed["message_type"] == 255
    assert parsed["teid"] == "0x00000001"
    assert parsed["inner_src_ip"] == "10.45.0.2"
    assert parsed["inner_dst_ip"] == "8.8.8.8"
    assert not parsed["is_malformed"]

    # Truncated GTP-U (< 8 bytes)
    bad = parse_gtpu_bytes(b"\x30\xff\x00")
    assert bad["is_malformed"]


def test_5g_lab_pcap_bundle_and_rules():
    bundle = parse_pcap_bundle(Path("data/sample_5g_lab.pcap"))
    assert not bundle.traffic.empty
    assert "IPv6" in set(bundle.traffic["traffic_category"].index.astype(str)) or any(
        ":" in str(ip) for ip in bundle.traffic["src_ip"]
    )
    assert not bundle.gtpu.empty
    assert not bundle.sctp.empty

    gtpu_sum = summarize_gtpu(bundle.gtpu)
    assert gtpu_sum["zero_teid_gpdu"] >= 1
    assert gtpu_sum["malformed_count"] >= 1
    assert gtpu_sum["unique_teids"] >= 5

    findings = analyse_traffic(bundle.traffic, bundle=bundle, evidence_name="sample_5g_lab.pcap")
    rule_ids = {f.rule_id for f in findings}
    assert {"NET-001", "NET-002", "NET-003", "5G-001", "5G-002", "5G-003"}.issubset(rule_ids)
    if find_tshark():
        assert "5G-004" in rule_ids
        assert "5G-006" in rule_ids


def test_5g_benign_pcap_no_false_positives():
    bundle = parse_pcap_bundle(Path("data/sample_5g_benign.pcap"))
    findings = analyse_traffic(bundle.traffic, bundle=bundle, evidence_name="sample_5g_benign.pcap")
    assert findings == []


def test_ngap_fallback_when_tshark_unavailable():
    bundle = parse_pcap_bundle(Path("data/sample_5g_lab.pcap"))
    # Force fallback path by passing a non-existent tshark path
    ngap_fb = extract_ngap_records(Path("data/sample_5g_lab.pcap"), sctp_df=bundle.sctp, tshark_path="nonexistent_tshark_bin")
    # Note: if find_tshark() isn't bypassed, tshark_path="nonexistent_tshark_bin" will fail subprocess and fall back
    assert not ngap_fb.empty
    assert "sctp_ppid_fallback" in set(ngap_fb["dissector"])


def test_pcapng_parsing(tmp_path: Path):
    pkt = Ether() / IP(src="10.20.0.10", dst="10.20.0.7") / UDP(sport=2152, dport=2152) / Raw(b"\x30\xff\x00\x00\x00\x00\x00\x05")
    pcapng_path = tmp_path / "test_capture.pcapng"
    wrpcapng(str(pcapng_path), [pkt])
    bundle = parse_pcap_bundle(pcapng_path)
    assert len(bundle.traffic) == 1
    assert len(bundle.gtpu) == 1
    assert bundle.gtpu.iloc[0]["teid"] == "0x00000005"
