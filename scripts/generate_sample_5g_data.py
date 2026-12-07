"""Generate controlled synthetic 5G PCAPs and Open5GS-format logs for testing and demonstration."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import struct

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.layers.sctp import SCTP, SCTPChunkAbort, SCTPChunkData, SCTPChunkInit, SCTPChunkInitAck
from scapy.packet import Raw
from scapy.utils import wrpcap


def _gtpu_packet(src_ip: str, dst_ip: str, teid: int, msg_type: int = 255, inner_ip: bytes = b"") -> bytes:
    payload = inner_ip
    header = struct.pack("!BBHI", 0x30, msg_type, len(payload), teid)
    return header + payload


def _ngap_error_indication_bytes() -> bytes:
    # Minimal APER-encoded NGAP initiatingMessage, procedureCode=9 (ErrorIndication)
    return bytes.fromhex("00094008000001000f400100")


def _ngap_initial_ue_with_plain_nas_identity() -> bytes:
    # Minimal APER-encoded NGAP InitialUEMessage (proc=15) carrying plain NAS-5GS Identity Request (0x7e 0x00 0x5b 0x01)
    nas_plain_identity = bytes.fromhex("7e005b01")
    # Wrap inside NGAP InitialUEMessage IE 0x26 (NAS-PDU)
    return bytes.fromhex("000f40120000020055000200010026000504") + nas_plain_identity


def generate_all(data_dir: str | Path = "data") -> tuple[Path, Path, Path]:
    out = Path(data_dir)
    out.mkdir(parents=True, exist_ok=True)
    base_ts = datetime(2026, 10, 14, 9, 0, 0, tzinfo=timezone.utc).timestamp()

    # 1. Lab anomaly PCAP (sample_5g_lab.pcap)
    lab_pkts = []
    t = base_ts

    # SCTP INIT + INIT_ACK + NGAP InitialUEMessage + 2x NGAP ErrorIndication
    p1 = IP(src="10.20.0.10", dst="10.20.0.5") / SCTP(sport=38412, dport=38412, tag=0) / SCTPChunkInit()
    p1.time = t
    lab_pkts.append(p1)
    t += 0.2

    p2 = IP(src="10.20.0.5", dst="10.20.0.10") / SCTP(sport=38412, dport=38412, tag=0x11223344) / SCTPChunkInitAck()
    p2.time = t
    lab_pkts.append(p2)
    t += 0.2

    p3 = (
        IP(src="10.20.0.10", dst="10.20.0.5")
        / SCTP(sport=38412, dport=38412, tag=0x11223344)
        / SCTPChunkData(beginning=1, ending=1, tsn=1, proto_id=60, data=_ngap_initial_ue_with_plain_nas_identity())
    )
    p3.time = t
    lab_pkts.append(p3)
    t += 0.5

    for idx in range(2):
        pe = (
            IP(src="10.20.0.5", dst="10.20.0.10")
            / SCTP(sport=38412, dport=38412, tag=0x11223344)
            / SCTPChunkData(beginning=1, ending=1, tsn=2 + idx, proto_id=60, data=_ngap_error_indication_bytes())
        )
        pe.time = t
        lab_pkts.append(pe)
        t += 0.3

    # 3x SCTP ABORTs (triggers 5G-003)
    for _ in range(3):
        pa = IP(src="10.20.0.99", dst="10.20.0.5") / SCTP(sport=49000, dport=38412, tag=0xDEADBEEF) / SCTPChunkAbort()
        pa.time = t
        lab_pkts.append(pa)
        t += 0.4

    # GTP-U packets: 5 unique TEIDs from 10.20.0.10 (triggers 5G-002), 1 zero-TEID G-PDU (5G-001), 1 malformed short GTP-U
    inner = bytes(IP(src="10.45.0.2", dst="93.184.216.34") / TCP(sport=51000, dport=443, flags="PA") / Raw(b"X" * 64))
    for teid in range(1, 6):
        pg = IP(src="10.20.0.10", dst="10.20.0.7") / UDP(sport=2152, dport=2152) / Raw(_gtpu_packet("10.20.0.10", "10.20.0.7", teid, 255, inner))
        pg.time = t
        lab_pkts.append(pg)
        t += 0.2

    pz = IP(src="10.20.0.99", dst="10.20.0.7") / UDP(sport=2152, dport=2152) / Raw(_gtpu_packet("10.20.0.99", "10.20.0.7", 0, 255, inner))
    pz.time = t
    lab_pkts.append(pz)
    t += 0.2

    pm = IP(src="10.20.0.99", dst="10.20.0.7") / UDP(sport=2152, dport=2152) / Raw(b"\x30\xff\x00")
    pm.time = t
    lab_pkts.append(pm)
    t += 0.5

    # TCP SYN burst (10 packets from 10.20.0.88 -> triggers NET-001)
    for i in range(10):
        ps = IP(src="10.20.0.88", dst="10.20.0.5") / TCP(sport=41000 + i, dport=22 + i, flags="S")
        ps.time = t
        lab_pkts.append(ps)
        t += 0.1

    # Cleartext HTTP (port 80 -> triggers NET-002)
    ph = IP(src="10.45.0.2", dst="10.20.0.50") / TCP(sport=52000, dport=80, flags="PA") / Raw(b"GET / HTTP/1.1\r\n\r\n")
    ph.time = t
    lab_pkts.append(ph)
    t += 0.2

    # 10 near-MTU packets from 10.20.0.77 (>= 1400 B -> triggers NET-003)
    for i in range(10):
        pl = IP(src="10.20.0.77", dst="10.20.0.7") / TCP(sport=55000 + i, dport=443, flags="PA") / Raw(b"A" * 1380)
        pl.time = t
        lab_pkts.append(pl)
        t += 0.1

    # 1 IPv6 packet to verify IPv6 parsing
    p6 = IPv6(src="fd00:5::1", dst="fd00:5::2") / TCP(sport=50000, dport=443, flags="A")
    p6.time = t
    lab_pkts.append(p6)

    lab_pcap = out / "sample_5g_lab.pcap"
    wrapped_lab = [Ether() / p for p in lab_pkts]
    for orig, w in zip(lab_pkts, wrapped_lab):
        w.time = orig.time
    wrpcap(str(lab_pcap), wrapped_lab)

    # 2. Benign baseline PCAP (sample_5g_benign.pcap)
    benign_pkts = []
    tb = base_ts
    for i in range(4):
        bp = IP(src="10.20.0.10", dst="10.20.0.7") / UDP(sport=2152, dport=2152) / Raw(_gtpu_packet("10.20.0.10", "10.20.0.7", 1, 255, inner))
        bp.time = tb
        benign_pkts.append(bp)
        tb += 0.5
    b_https = IP(src="10.45.0.2", dst="10.20.0.50") / TCP(sport=52100, dport=443, flags="PA") / Raw(b"TLS_DATA")
    b_https.time = tb
    benign_pkts.append(b_https)

    benign_pcap = out / "sample_5g_benign.pcap"
    wrapped_benign = [Ether() / p for p in benign_pkts]
    for orig, w in zip(benign_pkts, wrapped_benign):
        w.time = orig.time
    wrpcap(str(benign_pcap), wrapped_benign)

    # 3. Open5GS AMF/SMF/UPF log (sample_open5gs_amf.log)
    log_lines = [
        "10/14 09:00:00.100: [amf] INFO: gNB-N2 accepted[10.20.0.10]:38412 in ngap_state_operational",
        "10/14 09:00:01.250: [amf] INFO: [suci-0-999-70-0-0-0-0000000001] Registration request received",
        "10/14 09:00:02.400: [amf] WARNING: Authentication failure for UE context during controlled test",
        "10/14 09:00:04.100: [smf] INFO: PDU Session Establishment complete (TEID 0x00000001)",
        "10/14 09:00:05.800: [amf] ERROR: Unexpected gNB association attempt from 10.20.0.99",
    ]
    log_path = out / "sample_open5gs_amf.log"
    log_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")

    return lab_pcap, benign_pcap, log_path


if __name__ == "__main__":
    p1, p2, p3 = generate_all()
    print(f"Generated: {p1}, {p2}, {p3}")
