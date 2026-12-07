"""PCAP/PCAPNG, CSV, and Open5GS/UERANSIM log parsers."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import re

import pandas as pd

from forensic_engine.models import PcapAnalysisBundle
from protocols.gtp import GTPU_PORT, extract_gtpu_records
from protocols.sctp import NGAP_PORT, extract_sctp_records
from protocols.ngap import extract_ngap_records, find_tshark
from protocols.nas import extract_nas_records

EVENT_COLUMNS = ["timestamp", "source", "event_type", "severity", "description", "evidence_file"]
TRAFFIC_COLUMNS = ["timestamp", "src_ip", "dst_ip", "protocol", "src_port", "dst_port", "packet_length", "flags"]
EXTENDED_TRAFFIC_COLUMNS = TRAFFIC_COLUMNS + ["packet_index", "traffic_category"]

# Open5GS log pattern: 10/14 09:00:00.123: [amf] INFO: ...
_OPEN5GS_RE = re.compile(
    r"^(?P<ts>\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?|\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s*:?\s*"
    r"\[(?P<comp>[^\]]+)\]\s*(?P<level>FATAL|ERROR|WARNING|WARN|INFO|DEBUG|TRACE)\s*:?\s*(?P<msg>.+)$",
    re.IGNORECASE,
)


def normalise_time(value: Any) -> str:
    """Normalise a timestamp value into UTC ISO-8601 format."""
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return ""
    s = str(value).strip()
    if not s or s.lower() == "nan":
        return ""
    try:
        dt = pd.to_datetime(s, utc=True)
        if pd.isna(dt):
            return s
        return dt.isoformat()
    except Exception:
        return s


def load_events_csv(file_or_path: Any) -> pd.DataFrame:
    """Load and normalise an event log CSV into EVENT_COLUMNS."""
    try:
        df = pd.read_csv(file_or_path)
    except pd.errors.EmptyDataError:
        return pd.DataFrame(columns=EVENT_COLUMNS)
    for col in EVENT_COLUMNS:
        if col not in df.columns:
            df[col] = ""
    df["timestamp"] = df["timestamp"].map(normalise_time)
    return df[EVENT_COLUMNS].fillna("")


def load_open5gs_log(path: str | Path, default_year: int | None = None) -> pd.DataFrame:
    """Parse Open5GS or UERANSIM text logs into EVENT_COLUMNS."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Log file not found: {p}")
    year = default_year or datetime.now(timezone.utc).year
    level_map = {
        "FATAL": "critical",
        "ERROR": "high",
        "WARNING": "medium",
        "WARN": "medium",
        "INFO": "low",
        "DEBUG": "low",
        "TRACE": "low",
    }
    rows: list[dict[str, str]] = []
    for line_no, raw_line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        m = _OPEN5GS_RE.match(line)
        if m:
            ts_raw = m.group("ts")
            if re.match(r"^\d{2}/\d{2}\s+", ts_raw):
                ts_raw = f"{year}/{ts_raw}"
            ts = normalise_time(ts_raw)
            comp = m.group("comp").strip()
            lvl = m.group("level").upper()
            msg = m.group("msg").strip()
            rows.append(
                {
                    "timestamp": ts,
                    "source": f"open5gs-{comp}",
                    "event_type": f"log:{comp}:{lvl.lower()}",
                    "severity": level_map.get(lvl, "low"),
                    "description": f"[line {line_no}] {msg}",
                    "evidence_file": p.name,
                }
            )
        else:
            rows.append(
                {
                    "timestamp": "",
                    "source": p.stem,
                    "event_type": "log:raw",
                    "severity": "low",
                    "description": f"[line {line_no}] {line}",
                    "evidence_file": p.name,
                }
            )
    return pd.DataFrame(rows, columns=EVENT_COLUMNS)


def load_traffic_csv(file_or_path: Any) -> pd.DataFrame:
    """Load and normalise a traffic metadata CSV into TRAFFIC_COLUMNS."""
    try:
        df = pd.read_csv(file_or_path)
    except pd.errors.EmptyDataError:
        return pd.DataFrame(columns=TRAFFIC_COLUMNS)
    for col in TRAFFIC_COLUMNS:
        if col not in df.columns:
            df[col] = ""
    df["timestamp"] = df["timestamp"].map(normalise_time)
    for col in ["src_port", "dst_port", "packet_length"]:
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0).astype(int)
    return df[TRAFFIC_COLUMNS].fillna("")


def parse_pcap(path: str | Path) -> pd.DataFrame:
    """Parse a PCAP/PCAPNG into packet metadata (IPv4/IPv6/TCP/UDP/SCTP/GTP-U). Payloads are not extracted."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"PCAP file not found: {p}")
    if p.stat().st_size == 0:
        return pd.DataFrame(columns=TRAFFIC_COLUMNS)

    try:
        from scapy.utils import PcapReader
        from scapy.layers.inet import IP, TCP, UDP
        from scapy.layers.inet6 import IPv6
        from scapy.layers.sctp import SCTP
    except ImportError as exc:
        raise RuntimeError("Scapy is required for PCAP parsing. Install requirements.txt.") from exc

    rows: list[dict[str, Any]] = []
    try:
        with PcapReader(str(p)) as reader:
            for idx, packet in enumerate(reader, start=1):
                ts = datetime.fromtimestamp(float(packet.time), tz=timezone.utc).isoformat()
                src_ip = dst_ip = protocol = flags = ""
                src_port = dst_port = 0
                category = "Unclassified"

                if IP in packet:
                    src_ip, dst_ip = packet[IP].src, packet[IP].dst
                    category = "Generic-IP"
                elif IPv6 in packet:
                    src_ip, dst_ip = packet[IPv6].src, packet[IPv6].dst
                    category = "Generic-IP"

                if TCP in packet:
                    protocol = "TCP"
                    src_port, dst_port = int(packet[TCP].sport), int(packet[TCP].dport)
                    flags = str(packet[TCP].flags)
                elif UDP in packet:
                    src_port, dst_port = int(packet[UDP].sport), int(packet[UDP].dport)
                    if src_port == GTPU_PORT or dst_port == GTPU_PORT:
                        protocol = "GTP-U"
                        category = "5G-GTP-U"
                    else:
                        protocol = "UDP"
                elif SCTP in packet:
                    protocol = "SCTP"
                    src_port, dst_port = int(packet[SCTP].sport), int(packet[SCTP].dport)
                    category = "5G-SCTP/NGAP" if (src_port == NGAP_PORT or dst_port == NGAP_PORT) else "5G-SCTP"
                else:
                    protocol = getattr(packet, "name", "OTHER").upper()

                rows.append(
                    {
                        "timestamp": ts,
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "protocol": protocol,
                        "src_port": src_port,
                        "dst_port": dst_port,
                        "packet_length": len(packet),
                        "flags": flags,
                        "packet_index": idx,
                        "traffic_category": category,
                    }
                )
    except EOFError:
        pass
    except Exception as exc:
        raise ValueError(f"Failed to parse PCAP '{p.name}': {exc}") from exc

    if not rows:
        return pd.DataFrame(columns=EXTENDED_TRAFFIC_COLUMNS)
    return pd.DataFrame(rows, columns=EXTENDED_TRAFFIC_COLUMNS)


def parse_pcap_bundle(path: str | Path, tshark_path: str | None = None) -> PcapAnalysisBundle:
    """Parse a PCAP/PCAPNG with full 5G protocol awareness (GTP-U, SCTP, NGAP, NAS-5GS)."""
    p = Path(path)
    traffic = parse_pcap(p)
    if traffic.empty:
        empty_gtp = pd.DataFrame()
        empty_sctp = pd.DataFrame()
        empty_ngap = pd.DataFrame()
        empty_nas = pd.DataFrame()
        return PcapAnalysisBundle(
            traffic=traffic,
            gtpu=empty_gtp,
            sctp=empty_sctp,
            ngap=empty_ngap,
            nas=empty_nas,
            classification_summary={
                "total_packets": 0,
                "generic_ip_packets": 0,
                "fiveg_related_packets": 0,
                "parsed_5g_messages": 0,
                "encrypted_nas_messages": 0,
                "unclassified_packets": 0,
            },
            tshark_used=False,
        )

    gtpu_df = extract_gtpu_records(p)
    sctp_df = extract_sctp_records(p)
    resolved_tshark = tshark_path or find_tshark()
    ngap_df = extract_ngap_records(p, sctp_df=sctp_df, tshark_path=resolved_tshark)
    nas_df = extract_nas_records(p, tshark_path=resolved_tshark)

    fiveg_count = int(traffic["traffic_category"].astype(str).str.startswith("5G-").sum())
    generic_count = int((traffic["traffic_category"] == "Generic-IP").sum())
    unclassified_count = int((traffic["traffic_category"] == "Unclassified").sum())
    parsed_5g = int(len(gtpu_df) + len(ngap_df) + len(nas_df))
    encrypted_nas = int(nas_df["is_encrypted"].astype(bool).sum()) if not nas_df.empty else 0

    warnings: list[str] = []
    if not resolved_tshark and not sctp_df.empty:
        warnings.append("TShark not found; NGAP/NAS deep dissection fell back to SCTP PPID=60 metadata.")

    return PcapAnalysisBundle(
        traffic=traffic,
        gtpu=gtpu_df,
        sctp=sctp_df,
        ngap=ngap_df,
        nas=nas_df,
        classification_summary={
            "total_packets": int(len(traffic)),
            "generic_ip_packets": generic_count,
            "fiveg_related_packets": fiveg_count,
            "parsed_5g_messages": parsed_5g,
            "encrypted_nas_messages": encrypted_nas,
            "unclassified_packets": unclassified_count,
        },
        tshark_used=bool(resolved_tshark),
        warnings=warnings,
    )
