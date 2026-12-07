"""NGAP (5G N2 Control-Plane) metadata dissector using TShark with SCTP PPID=60 fallback."""

from __future__ import annotations

from pathlib import Path
from typing import Any
import json
import shutil
import subprocess

import pandas as pd

NGAP_COLUMNS = [
    "packet_index",
    "timestamp",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "procedure_code",
    "procedure_name",
    "pdu_type",
    "ran_ue_ngap_id",
    "amf_ue_ngap_id",
    "nas_pdu_present",
    "dissector",
]

NGAP_PROCEDURES: dict[int, str] = {
    0: "AMFConfigurationUpdate",
    4: "DownlinkNASTransport",
    9: "ErrorIndication",
    14: "InitialContextSetup",
    15: "InitialUEMessage",
    20: "NGReset",
    21: "NGSetup",
    29: "PDUSessionResourceSetup",
    35: "RerouteNASRequest",
    41: "UEContextRelease",
    42: "UEContextReleaseRequest",
    46: "UplinkNASTransport",
}


def find_tshark(extra_paths: list[str] | None = None) -> str | None:
    """Locate a working TShark executable on Windows, Linux, or macOS."""
    candidates = list(extra_paths or []) + [
        "tshark",
        r"C:\Program Files\Wireshark\tshark.exe",
        r"C:\Program Files (x86)\Wireshark\tshark.exe",
        "/usr/bin/tshark",
        "/usr/local/bin/tshark",
    ]
    for cand in candidates:
        resolved = shutil.which(cand) if not Path(cand).is_absolute() else (cand if Path(cand).exists() else None)
        if resolved:
            return resolved
    return None


def _run_tshark_fields(tshark_exe: str, pcap_path: Path, display_filter: str, fields: list[str]) -> list[list[str]]:
    cmd = [
        tshark_exe,
        "-r",
        str(pcap_path),
        "-Y",
        display_filter,
        "-T",
        "fields",
        "-E",
        "separator=\t",
        "-E",
        "occurrence=f",
    ]
    for f in fields:
        cmd.extend(["-e", f])
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
        if proc.returncode != 0 or not proc.stdout.strip():
            return []
        return [line.split("\t") for line in proc.stdout.strip().splitlines()]
    except Exception:
        return []


def extract_ngap_records(path: str | Path, sctp_df: pd.DataFrame | None = None, tshark_path: str | None = None) -> pd.DataFrame:
    """Extract observable NGAP signalling metadata via TShark, falling back to SCTP PPID=60."""
    pcap_path = Path(path)
    tshark_exe = tshark_path or find_tshark()
    rows: list[dict[str, Any]] = []

    if tshark_exe and pcap_path.exists():
        fields = [
            "frame.number",
            "frame.time_epoch",
            "ip.src",
            "ip.dst",
            "ipv6.src",
            "ipv6.dst",
            "sctp.srcport",
            "sctp.dstport",
            "ngap.procedureCode",
            "ngap.NGAP_PDU",
            "ngap.RAN_UE_NGAP_ID",
            "ngap.AMF_UE_NGAP_ID",
            "ngap.NAS_PDU",
        ]
        raw_rows = _run_tshark_fields(tshark_exe, pcap_path, "ngap", fields)
        pdu_map = {"0": "initiatingMessage", "1": "successfulOutcome", "2": "unsuccessfulOutcome"}
        for parts in raw_rows:
            parts += [""] * (len(fields) - len(parts))
            frame_no, epoch_s, ip4_s, ip4_d, ip6_s, ip6_d, sp, dp, proc_s, pdu_s, ran_id, amf_id, nas_pdu = parts[:13]
            try:
                from datetime import datetime, timezone

                ts = datetime.fromtimestamp(float(epoch_s), tz=timezone.utc).isoformat()
            except Exception:
                ts = ""
            try:
                proc_code = int(proc_s) if proc_s else -1
            except ValueError:
                proc_code = -1
            rows.append(
                {
                    "packet_index": int(frame_no) if frame_no.isdigit() else 0,
                    "timestamp": ts,
                    "src_ip": ip4_s or ip6_s,
                    "dst_ip": ip4_d or ip6_d,
                    "src_port": int(sp) if sp.isdigit() else 0,
                    "dst_port": int(dp) if dp.isdigit() else 0,
                    "procedure_code": proc_code,
                    "procedure_name": NGAP_PROCEDURES.get(proc_code, f"Procedure-{proc_code}" if proc_code >= 0 else "NGAP"),
                    "pdu_type": pdu_map.get(pdu_s, pdu_s or "unknown"),
                    "ran_ue_ngap_id": ran_id,
                    "amf_ue_ngap_id": amf_id,
                    "nas_pdu_present": bool(nas_pdu),
                    "dissector": "tshark",
                }
            )
        if rows:
            return pd.DataFrame(rows, columns=NGAP_COLUMNS)

    # Fallback: identify NGAP transport via SCTP PPID=60 or port 38412 if TShark couldn't dissect.
    if sctp_df is not None and not sctp_df.empty:
        ngap_sctp = sctp_df[sctp_df["has_ngap_ppid"].astype(bool)]
        for _, r in ngap_sctp.iterrows():
            if "DATA" not in str(r.get("chunk_types", "")):
                continue
            rows.append(
                {
                    "packet_index": int(r.get("packet_index", 0)),
                    "timestamp": str(r.get("timestamp", "")),
                    "src_ip": str(r.get("src_ip", "")),
                    "dst_ip": str(r.get("dst_ip", "")),
                    "src_port": int(r.get("src_port", 0)),
                    "dst_port": int(r.get("dst_port", 0)),
                    "procedure_code": -1,
                    "procedure_name": "NGAP-over-SCTP (PPID 60)",
                    "pdu_type": "opaque_payload",
                    "ran_ue_ngap_id": "",
                    "amf_ue_ngap_id": "",
                    "nas_pdu_present": False,
                    "dissector": "sctp_ppid_fallback",
                }
            )
    return pd.DataFrame(rows, columns=NGAP_COLUMNS)


def summarize_ngap(ngap_df: pd.DataFrame) -> dict[str, Any]:
    """Return summary statistics for NGAP signalling."""
    if ngap_df is None or ngap_df.empty:
        return {"total_messages": 0, "procedures": {}, "error_indications": 0, "dissectors": []}
    procs = ngap_df["procedure_name"].value_counts().to_dict()
    err_count = int((ngap_df["procedure_code"] == 9).sum())
    return {
        "total_messages": int(len(ngap_df)),
        "procedures": {str(k): int(v) for k, v in procs.items()},
        "error_indications": err_count,
        "dissectors": sorted(set(ngap_df["dissector"].astype(str).tolist())),
    }
