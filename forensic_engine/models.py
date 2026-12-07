"""Core data models and configuration for the 5G network forensics engine."""

from __future__ import annotations

from dataclasses import dataclass, asdict, field
from pathlib import Path
from typing import Any
import json

import pandas as pd


@dataclass
class Finding:
    """Explainable heuristic finding. Never represents proof of eavesdropping."""

    timestamp: str
    severity: str
    rule_id: str
    title: str
    description: str
    source: str
    evidence: str
    confidence: str = "medium"
    first_seen: str = ""
    last_seen: str = ""
    trigger_condition: str = ""
    threshold: str = ""
    observed_value: str = ""
    matched_refs: str = ""
    investigation_rationale: str = ""
    false_positive_notes: str = ""
    limitations: str = ""

    def __post_init__(self) -> None:
        if not self.first_seen:
            self.first_seen = self.timestamp
        if not self.last_seen:
            self.last_seen = self.timestamp

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DetectionConfig:
    """Configurable thresholds and parameters for deterministic detection rules."""

    net_001_syn_threshold: int = 8
    net_002_watched_ports: dict[int, str] = field(
        default_factory=lambda: {21: "FTP", 23: "Telnet", 80: "HTTP", 8080: "HTTP-alt", 3389: "RDP"}
    )
    net_003_min_large_packets: int = 10
    net_003_mtu_threshold: int = 1400
    net_003_per_source: bool = True
    log_001_keywords: tuple[str, ...] = (
        "rogue",
        "imsi catcher",
        "downgrade",
        "unauthorised",
        "unauthorized",
        "authentication failure",
        "integrity failure",
        "unexpected gnb",
        "suci",
        "null cipher",
        "nea0",
        "nia0",
    )
    fiveg_001_gtpu_zero_teid_alert: bool = True
    fiveg_002_gtpu_unique_teid_threshold: int = 5
    fiveg_003_sctp_abort_threshold: int = 3
    fiveg_004_ngap_error_threshold: int = 2
    fiveg_005_nas_auth_failure_threshold: int = 2
    fiveg_006_cleartext_identity_alert: bool = True
    correlation_window_seconds: int = 60

    @classmethod
    def from_file(cls, path: str | Path) -> "DetectionConfig":
        p = Path(path)
        if not p.exists():
            return cls()
        raw = json.loads(p.read_text(encoding="utf-8"))
        det = raw.get("detection", raw)
        ports_raw = det.get("net_002_watched_ports", {})
        ports = {int(k): str(v) for k, v in ports_raw.items()} if ports_raw else cls().net_002_watched_ports
        kw = tuple(det.get("log_001_keywords", cls().log_001_keywords))
        return cls(
            net_001_syn_threshold=int(det.get("net_001_syn_threshold", 8)),
            net_002_watched_ports=ports,
            net_003_min_large_packets=int(det.get("net_003_min_large_packets", 10)),
            net_003_mtu_threshold=int(det.get("net_003_mtu_threshold", 1400)),
            net_003_per_source=bool(det.get("net_003_per_source", True)),
            log_001_keywords=kw,
            fiveg_001_gtpu_zero_teid_alert=bool(det.get("fiveg_001_gtpu_zero_teid_alert", True)),
            fiveg_002_gtpu_unique_teid_threshold=int(det.get("fiveg_002_gtpu_unique_teid_threshold", 5)),
            fiveg_003_sctp_abort_threshold=int(det.get("fiveg_003_sctp_abort_threshold", 3)),
            fiveg_004_ngap_error_threshold=int(det.get("fiveg_004_ngap_error_threshold", 2)),
            fiveg_005_nas_auth_failure_threshold=int(det.get("fiveg_005_nas_auth_failure_threshold", 2)),
            fiveg_006_cleartext_identity_alert=bool(det.get("fiveg_006_cleartext_identity_alert", True)),
            correlation_window_seconds=int(det.get("correlation_window_seconds", 60)),
        )

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["net_002_watched_ports"] = {str(k): v for k, v in self.net_002_watched_ports.items()}
        d["log_001_keywords"] = list(self.log_001_keywords)
        return d


@dataclass
class PcapAnalysisBundle:
    """Structured result of parsing a PCAP/PCAPNG with 5G protocol awareness."""

    traffic: pd.DataFrame
    gtpu: pd.DataFrame
    sctp: pd.DataFrame
    ngap: pd.DataFrame
    nas: pd.DataFrame
    classification_summary: dict[str, int]
    tshark_used: bool = False
    warnings: list[str] = field(default_factory=list)
