"""SCTP (Stream Control Transmission Protocol) metadata parser for 5G N2/NGAP transport."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd

NGAP_PORT = 38412
NGAP_PPID = 60

SCTP_COLUMNS = [
    "packet_index",
    "timestamp",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "verification_tag",
    "chunk_types",
    "ppid",
    "has_ngap_ppid",
    "is_abort",
    "is_init",
    "packet_length",
]

CHUNK_NAMES = {
    0: "DATA",
    1: "INIT",
    2: "INIT_ACK",
    3: "SACK",
    4: "HEARTBEAT",
    5: "HEARTBEAT_ACK",
    6: "ABORT",
    7: "SHUTDOWN",
    8: "SHUTDOWN_ACK",
    9: "ERROR",
    10: "COOKIE_ECHO",
    11: "COOKIE_ACK",
    14: "SHUTDOWN_COMPLETE",
}


def extract_sctp_records(path: str | Path) -> pd.DataFrame:
    """Extract SCTP association and chunk metadata from a PCAP/PCAPNG file."""
    from scapy.utils import PcapReader
    from scapy.layers.inet import IP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.sctp import SCTP

    rows: list[dict[str, Any]] = []
    with PcapReader(str(path)) as reader:
        for idx, pkt in enumerate(reader, start=1):
            if SCTP not in pkt:
                continue
            ts = datetime.fromtimestamp(float(pkt.time), tz=timezone.utc).isoformat()
            src_ip = dst_ip = ""
            if IP in pkt:
                src_ip, dst_ip = pkt[IP].src, pkt[IP].dst
            elif IPv6 in pkt:
                src_ip, dst_ip = pkt[IPv6].src, pkt[IPv6].dst

            sctp_layer = pkt[SCTP]
            sport = int(sctp_layer.sport)
            dport = int(sctp_layer.dport)
            vtag = f"0x{int(getattr(sctp_layer, 'tag', 0)):08x}"

            chunks: list[str] = []
            ppid: int | None = None
            is_abort = False
            is_init = False

            cur = sctp_layer.payload
            while cur and cur.__class__.__name__ != "NoPayload":
                ctype = getattr(cur, "type", None)
                cname = CHUNK_NAMES.get(ctype, cur.__class__.__name__.replace("SCTPChunk", "").upper())
                if cname:
                    chunks.append(cname)
                if ctype == 6 or "ABORT" in cname:
                    is_abort = True
                if ctype in (1, 2) or cname in ("INIT", "INIT_ACK"):
                    is_init = True
                if hasattr(cur, "proto_id"):
                    try:
                        ppid = int(cur.proto_id)
                    except Exception:
                        pass
                cur = cur.payload

            has_ngap_ppid = (ppid == NGAP_PPID) or (sport == NGAP_PORT or dport == NGAP_PORT)
            rows.append(
                {
                    "packet_index": idx,
                    "timestamp": ts,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": sport,
                    "dst_port": dport,
                    "verification_tag": vtag,
                    "chunk_types": ",".join(chunks) if chunks else "SCTP",
                    "ppid": ppid if ppid is not None else -1,
                    "has_ngap_ppid": bool(has_ngap_ppid),
                    "is_abort": is_abort,
                    "is_init": is_init,
                    "packet_length": len(pkt),
                }
            )
    return pd.DataFrame(rows, columns=SCTP_COLUMNS)


def summarize_sctp(sctp_df: pd.DataFrame) -> dict[str, Any]:
    """Return summary metrics for SCTP traffic."""
    if sctp_df is None or sctp_df.empty:
        return {
            "total_packets": 0,
            "ngap_related_packets": 0,
            "abort_count": 0,
            "init_count": 0,
            "associations": [],
        }

    associations = (
        sctp_df.groupby(["src_ip", "dst_ip", "src_port", "dst_port"])
        .size()
        .reset_index(name="packet_count")
        .to_dict(orient="records")
    )
    return {
        "total_packets": int(len(sctp_df)),
        "ngap_related_packets": int(sctp_df["has_ngap_ppid"].astype(bool).sum()),
        "abort_count": int(sctp_df["is_abort"].astype(bool).sum()),
        "init_count": int(sctp_df["is_init"].astype(bool).sum()),
        "associations": associations,
    }
