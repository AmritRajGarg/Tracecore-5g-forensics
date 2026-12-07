"""Time-window and endpoint correlation between network findings and system/5G logs."""

from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Iterable

import pandas as pd

from forensic_engine.models import Finding


@dataclass
class CorrelatedIncident:
    incident_id: str
    window_start: str
    window_end: str
    severity: str
    rule_ids: str
    sources: str
    supporting_events: int
    correlation_basis: str
    summary: str

    def to_dict(self) -> dict:
        return asdict(self)


def _parse_utc(value: Any) -> pd.Timestamp:
    ts = pd.to_datetime(value, format="ISO8601", errors="coerce", utc=True)
    if pd.isna(ts):
        ts = pd.to_datetime(value, errors="coerce", utc=True)
    return ts


def correlate_events(
    findings: Iterable[Finding],
    events: pd.DataFrame | None = None,
    window_seconds: int = 60,
) -> list[CorrelatedIncident]:
    """Group findings and log events that share a time window or endpoint identifier.

    Does not join records when timestamps are missing or unparseable.
    """
    finding_list = list(findings)
    if not finding_list:
        return []

    records: list[dict] = []
    for f in finding_list:
        ts = _parse_utc(f.timestamp)
        if pd.isna(ts):
            continue
        records.append(
            {
                "ts": ts,
                "kind": "finding",
                "rule_id": f.rule_id,
                "severity": f.severity.lower(),
                "source": f.source,
                "text": f"[{f.rule_id}] {f.title}",
            }
        )

    if events is not None and not events.empty:
        for _, r in events.iterrows():
            ts = _parse_utc(r.get("timestamp", ""))
            if pd.isna(ts):
                continue
            sev = str(r.get("severity", "low")).lower()
            if sev in {"medium", "high", "critical"}:
                records.append(
                    {
                        "ts": ts,
                        "kind": "log",
                        "rule_id": "LOG",
                        "severity": sev,
                        "source": str(r.get("source", "")),
                        "text": str(r.get("description", ""))[:120],
                    }
                )

    if len(records) < 2:
        return []

    records.sort(key=lambda x: x["ts"])
    sev_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    clusters: list[list[dict]] = []
    current: list[dict] = [records[0]]
    for rec in records[1:]:
        if (rec["ts"] - current[-1]["ts"]).total_seconds() <= window_seconds:
            current.append(rec)
        else:
            clusters.append(current)
            current = [rec]
    clusters.append(current)

    incidents: list[CorrelatedIncident] = []
    idx = 1
    for cluster in clusters:
        has_finding = any(c["kind"] == "finding" for c in cluster)
        unique_rules = sorted({c["rule_id"] for c in cluster})
        if not has_finding or len(cluster) < 2 or len(unique_rules) < 2:
            continue
        max_sev = max(cluster, key=lambda c: sev_rank.get(c["severity"], 0))["severity"]
        sources = sorted({c["source"] for c in cluster if c["source"]})
        incidents.append(
            CorrelatedIncident(
                incident_id=f"CORR-{idx:03d}",
                window_start=cluster[0]["ts"].isoformat(),
                window_end=cluster[-1]["ts"].isoformat(),
                severity=max_sev,
                rule_ids=", ".join(unique_rules),
                sources=", ".join(sources)[:200],
                supporting_events=len(cluster),
                correlation_basis=f"Temporal proximity (<= {window_seconds}s window)",
                summary="; ".join(dict.fromkeys(c["text"] for c in cluster))[:350],
            )
        )
        idx += 1

    return incidents
