"""UTC-normalised chronological timeline reconstruction."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable

import pandas as pd

from forensic_engine.models import Finding, PcapAnalysisBundle

TIMELINE_COLUMNS = ["timestamp", "kind", "severity", "summary", "evidence"]


def build_timeline(
    traffic: pd.DataFrame | None,
    events: pd.DataFrame | None,
    findings: Iterable[Finding],
    bundle: PcapAnalysisBundle | None = None,
) -> pd.DataFrame:
    """Reconstruct a UTC-ordered timeline separating observed facts from heuristic findings."""
    rows: list[dict[str, str]] = []
    if traffic is not None and not traffic.empty:
        for _, r in traffic.iterrows():
            rows.append(
                {
                    "timestamp": str(r.get("timestamp", "")),
                    "kind": "network_packet",
                    "severity": "info",
                    "summary": (
                        f"{r.get('protocol', '')} {r.get('src_ip', '')}:{r.get('src_port', '')} "
                        f"→ {r.get('dst_ip', '')}:{r.get('dst_port', '')} ({r.get('packet_length', '')} B)"
                    ),
                    "evidence": "PCAP metadata",
                }
            )

    if bundle is not None:
        if bundle.ngap is not None and not bundle.ngap.empty:
            for _, r in bundle.ngap.iterrows():
                rows.append(
                    {
                        "timestamp": str(r.get("timestamp", "")),
                        "kind": "ngap_signalling",
                        "severity": "info",
                        "summary": f"NGAP {r.get('procedure_name', '')} ({r.get('pdu_type', '')}) {r.get('src_ip', '')} → {r.get('dst_ip', '')}",
                        "evidence": f"NGAP dissector ({r.get('dissector', '')})",
                    }
                )
        if bundle.nas is not None and not bundle.nas.empty:
            for _, r in bundle.nas.iterrows():
                enc = " [ENCRYPTED]" if r.get("is_encrypted") else ""
                rows.append(
                    {
                        "timestamp": str(r.get("timestamp", "")),
                        "kind": "nas_signalling",
                        "severity": "info",
                        "summary": f"NAS-5GS {r.get('message_name', '')}{enc}",
                        "evidence": "NAS-5GS dissector",
                    }
                )

    if events is not None and not events.empty:
        for _, r in events.iterrows():
            rows.append(
                {
                    "timestamp": str(r.get("timestamp", "")),
                    "kind": "system_log",
                    "severity": str(r.get("severity", "info")),
                    "summary": f"{r.get('event_type', '')}: {r.get('description', '')}",
                    "evidence": str(r.get("evidence_file", "imported log")),
                }
            )

    for f in findings:
        rows.append(
            {
                "timestamp": f.timestamp,
                "kind": "finding",
                "severity": f.severity,
                "summary": f"[{f.rule_id}] {f.title}: {f.description}",
                "evidence": f.evidence,
            }
        )

    timeline = pd.DataFrame(rows, columns=TIMELINE_COLUMNS)
    if not timeline.empty:
        timeline["_sort"] = pd.to_datetime(timeline["timestamp"], format="ISO8601", errors="coerce", utc=True)
        still_nat = timeline["_sort"].isna()
        if still_nat.any():
            timeline.loc[still_nat, "_sort"] = pd.to_datetime(
                timeline.loc[still_nat, "timestamp"], format="mixed", errors="coerce", utc=True
            )
        timeline = timeline.sort_values("_sort", na_position="last").drop(columns=["_sort"]).reset_index(drop=True)
    return timeline


def generate_case_summary(findings: Iterable[Finding], traffic_count: int, event_count: int) -> dict:
    """Summarize analysis counts and severity distribution."""
    findings_list = list(findings)
    counts = {
        level: sum(1 for f in findings_list if f.severity.lower() == level)
        for level in ["critical", "high", "medium", "low"]
    }
    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "packets_analysed": int(traffic_count),
        "events_analysed": int(event_count),
        "findings_total": len(findings_list),
        "severity_counts": counts,
        "scope_note": "Heuristic indicators only. This report does not by itself prove that eavesdropping occurred.",
    }
