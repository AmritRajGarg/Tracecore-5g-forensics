"""NAS-5GS observable signalling metadata extractor (never claims to decrypt ciphered NAS)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd

from protocols.ngap import find_tshark, _run_tshark_fields

NAS_COLUMNS = [
    "packet_index",
    "timestamp",
    "src_ip",
    "dst_ip",
    "message_type",
    "message_name",
    "security_header_type",
    "is_encrypted",
    "is_cleartext_initial",
    "dissector",
]

NAS_5GS_MESSAGES: dict[int, str] = {
    65: "Registration request",
    66: "Registration accept",
    67: "Registration complete",
    68: "Registration reject",
    69: "Deregistration request (UE originating)",
    70: "Deregistration accept (UE originating)",
    86: "Authentication request",
    87: "Authentication response",
    88: "Authentication reject",
    89: "Authentication failure",
    91: "Identity request",
    92: "Identity response",
    93: "Security mode command",
    94: "Security mode complete",
    95: "Security mode reject",
    193: "PDU session establishment request",
    194: "PDU session establishment accept",
    195: "PDU session establishment reject",
}

SEC_HDR_NAMES: dict[int, str] = {
    0: "Plain NAS (not security protected)",
    1: "Integrity protected",
    2: "Integrity protected and ciphered",
    3: "Integrity protected with new 5G NAS security context",
    4: "Integrity protected and ciphered with new 5G NAS security context",
}


def extract_nas_records(path: str | Path, tshark_path: str | None = None) -> pd.DataFrame:
    """Extract observable NAS-5GS metadata from a PCAP via TShark.

    Encrypted NAS messages are explicitly marked as ``is_encrypted=True`` without
    attempting or claiming decryption.
    """
    pcap_path = Path(path)
    tshark_exe = tshark_path or find_tshark()
    if not tshark_exe or not pcap_path.exists():
        return pd.DataFrame(columns=NAS_COLUMNS)

    fields = [
        "frame.number",
        "frame.time_epoch",
        "ip.src",
        "ip.dst",
        "ipv6.src",
        "ipv6.dst",
        "nas-5gs.mm.message_type",
        "nas-5gs.sm.message_type",
        "nas-5gs.security_header_type",
    ]
    raw_rows = _run_tshark_fields(tshark_exe, pcap_path, "nas-5gs", fields)
    rows: list[dict[str, Any]] = []
    for parts in raw_rows:
        parts += [""] * (len(fields) - len(parts))
        frame_no, epoch_s, ip4_s, ip4_d, ip6_s, ip6_d, mm_type, sm_type, sec_hdr = parts[:9]
        try:
            ts = datetime.fromtimestamp(float(epoch_s), tz=timezone.utc).isoformat()
        except Exception:
            ts = ""

        sec_int = _parse_int_or_hex(sec_hdr)
        msg_int = _parse_int_or_hex(mm_type or sm_type)
        is_encrypted = sec_int in (2, 4)
        msg_name = (
            "Encrypted NAS-5GS payload (unavailable)"
            if is_encrypted and msg_int < 0
            else NAS_5GS_MESSAGES.get(msg_int, f"NAS-Type-{msg_int}" if msg_int >= 0 else "NAS-5GS")
        )
        rows.append(
            {
                "packet_index": int(frame_no) if frame_no.isdigit() else 0,
                "timestamp": ts,
                "src_ip": ip4_s or ip6_s,
                "dst_ip": ip4_d or ip6_d,
                "message_type": msg_int,
                "message_name": msg_name,
                "security_header_type": SEC_HDR_NAMES.get(sec_int, f"Header-{sec_int}" if sec_int >= 0 else "Unknown"),
                "is_encrypted": is_encrypted,
                "is_cleartext_initial": sec_int == 0,
                "dissector": "tshark",
            }
        )
    return pd.DataFrame(rows, columns=NAS_COLUMNS)


def _parse_int_or_hex(val: str) -> int:
    val = (val or "").strip()
    if not val:
        return -1
    try:
        return int(val, 16) if val.startswith("0x") else int(val)
    except ValueError:
        return -1


def summarize_nas(nas_df: pd.DataFrame) -> dict[str, Any]:
    """Return summary statistics for NAS-5GS metadata."""
    if nas_df is None or nas_df.empty:
        return {"total_messages": 0, "encrypted_count": 0, "cleartext_count": 0, "message_types": {}}
    return {
        "total_messages": int(len(nas_df)),
        "encrypted_count": int(nas_df["is_encrypted"].astype(bool).sum()),
        "cleartext_count": int(nas_df["is_cleartext_initial"].astype(bool).sum()),
        "message_types": {str(k): int(v) for k, v in nas_df["message_name"].value_counts().to_dict().items()},
    }
