"""GTP-U (GPRS Tunneling Protocol - User Plane, UDP port 2152) metadata parser."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import struct

import pandas as pd

GTPU_PORT = 2152

GTPU_MESSAGE_TYPES: dict[int, str] = {
    1: "Echo Request",
    2: "Echo Response",
    26: "Error Indication",
    31: "Supported Extension Headers Notification",
    254: "End Marker",
    255: "G-PDU",
}

GTPU_COLUMNS = [
    "packet_index",
    "timestamp",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "gtp_version",
    "message_type",
    "message_type_name",
    "teid",
    "teid_int",
    "inner_src_ip",
    "inner_dst_ip",
    "inner_protocol",
    "packet_length",
    "is_malformed",
    "anomaly_note",
]


def _extract_inner_ip(payload: bytes) -> tuple[str, str, str]:
    """Best-effort inspection of inner IPv4/IPv6 header inside G-PDU payload."""
    if not payload or len(payload) < 20:
        return "", "", ""
    version = (payload[0] >> 4) & 0x0F
    if version == 4 and len(payload) >= 20:
        proto_num = payload[9]
        proto_map = {1: "ICMP", 6: "TCP", 17: "UDP", 132: "SCTP"}
        src = ".".join(str(b) for b in payload[12:16])
        dst = ".".join(str(b) for b in payload[16:20])
        return src, dst, proto_map.get(proto_num, f"IP-{proto_num}")
    if version == 6 and len(payload) >= 40:
        try:
            import ipaddress

            src = str(ipaddress.IPv6Address(payload[8:24]))
            dst = str(ipaddress.IPv6Address(payload[24:40]))
            next_hdr = payload[6]
            return src, dst, f"IPv6-NH-{next_hdr}"
        except Exception:
            return "", "", "IPv6"
    return "", "", ""


def parse_gtpu_bytes(raw_udp_payload: bytes) -> dict[str, Any]:
    """Parse an 8+ byte GTP-U header per 3GPP TS 29.281."""
    if len(raw_udp_payload) < 8:
        return {
            "gtp_version": -1,
            "message_type": -1,
            "message_type_name": "Malformed (truncated < 8 bytes)",
            "teid": "",
            "teid_int": -1,
            "inner_src_ip": "",
            "inner_dst_ip": "",
            "inner_protocol": "",
            "is_malformed": True,
            "anomaly_note": "GTP-U payload shorter than minimum 8-byte header",
        }

    flags, msg_type, length, teid_int = struct.unpack("!BBHI", raw_udp_payload[:8])
    version = (flags >> 5) & 0x07
    pt = (flags >> 4) & 0x01
    e_flag = (flags >> 2) & 0x01
    s_flag = (flags >> 1) & 0x01
    pn_flag = flags & 0x01

    header_len = 8
    if e_flag or s_flag or pn_flag:
        header_len = 12
        # Walk extension headers if present and space permits.
        if e_flag and len(raw_udp_payload) >= 12:
            next_ext = raw_udp_payload[11]
            offset = 12
            while next_ext != 0 and offset + 2 <= len(raw_udp_payload):
                ext_len_units = raw_udp_payload[offset]
                if ext_len_units == 0:
                    break
                ext_bytes = ext_len_units * 4
                if offset + ext_bytes > len(raw_udp_payload):
                    break
                next_ext = raw_udp_payload[offset + ext_bytes - 1]
                offset += ext_bytes
            header_len = offset

    anomalies = []
    is_malformed = False
    if version != 1 or pt != 1:
        is_malformed = True
        anomalies.append(f"Unexpected GTP-U version={version} PT={pt}")
    if len(raw_udp_payload) < header_len:
        is_malformed = True
        anomalies.append("Truncated GTP-U optional/extension header")
    if msg_type == 255 and teid_int == 0:
        anomalies.append("G-PDU with zero TEID (0x00000000)")

    inner_src = inner_dst = inner_proto = ""
    if msg_type == 255 and len(raw_udp_payload) > header_len:
        inner_src, inner_dst, inner_proto = _extract_inner_ip(raw_udp_payload[header_len:])

    return {
        "gtp_version": version,
        "message_type": msg_type,
        "message_type_name": GTPU_MESSAGE_TYPES.get(msg_type, f"Type-{msg_type}"),
        "teid": f"0x{teid_int:08x}",
        "teid_int": teid_int,
        "inner_src_ip": inner_src,
        "inner_dst_ip": inner_dst,
        "inner_protocol": inner_proto,
        "is_malformed": is_malformed,
        "anomaly_note": "; ".join(anomalies),
    }


def extract_gtpu_records(path: str | Path) -> pd.DataFrame:
    """Extract GTP-U metadata records from a PCAP/PCAPNG file."""
    from scapy.utils import PcapReader
    from scapy.layers.inet import IP, UDP
    from scapy.layers.inet6 import IPv6

    rows: list[dict[str, Any]] = []
    with PcapReader(str(path)) as reader:
        for idx, pkt in enumerate(reader, start=1):
            if UDP not in pkt:
                continue
            sport = int(pkt[UDP].sport)
            dport = int(pkt[UDP].dport)
            if sport != GTPU_PORT and dport != GTPU_PORT:
                continue

            ts = datetime.fromtimestamp(float(pkt.time), tz=timezone.utc).isoformat()
            src_ip = dst_ip = ""
            if IP in pkt:
                src_ip, dst_ip = pkt[IP].src, pkt[IP].dst
            elif IPv6 in pkt:
                src_ip, dst_ip = pkt[IPv6].src, pkt[IPv6].dst

            raw_gtp = bytes(pkt[UDP].payload)
            parsed = parse_gtpu_bytes(raw_gtp)
            rows.append(
                {
                    "packet_index": idx,
                    "timestamp": ts,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": sport,
                    "dst_port": dport,
                    "packet_length": len(pkt),
                    **parsed,
                }
            )
    return pd.DataFrame(rows, columns=GTPU_COLUMNS)


def summarize_gtpu(gtpu_df: pd.DataFrame) -> dict[str, Any]:
    """Return summary statistics for extracted GTP-U records."""
    if gtpu_df is None or gtpu_df.empty:
        return {
            "total_packets": 0,
            "unique_teids": 0,
            "zero_teid_gpdu": 0,
            "malformed_count": 0,
            "message_types": {},
            "tunnel_endpoints": [],
        }

    msg_counts = gtpu_df["message_type_name"].value_counts().to_dict()
    zero_teid = int(((gtpu_df["message_type"] == 255) & (gtpu_df["teid_int"] == 0)).sum())
    malformed = int(gtpu_df["is_malformed"].astype(bool).sum())
    endpoints = (
        gtpu_df.groupby(["src_ip", "dst_ip", "teid"])
        .size()
        .reset_index(name="packet_count")
        .to_dict(orient="records")
    )
    return {
        "total_packets": int(len(gtpu_df)),
        "unique_teids": int(gtpu_df["teid"].nunique()),
        "zero_teid_gpdu": zero_teid,
        "malformed_count": malformed,
        "message_types": {str(k): int(v) for k, v in msg_counts.items()},
        "tunnel_endpoints": endpoints,
    }
