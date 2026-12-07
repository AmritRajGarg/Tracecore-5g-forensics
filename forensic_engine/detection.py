"""Deterministic, explainable rule-based detection engine for 5G network forensics."""

from __future__ import annotations

from typing import Iterable

import pandas as pd

from forensic_engine.models import DetectionConfig, Finding, PcapAnalysisBundle
from forensic_engine.parser import EVENT_COLUMNS, TRAFFIC_COLUMNS


def _refs_summary(df: pd.DataFrame, max_items: int = 8) -> str:
    if "packet_index" in df.columns:
        vals = [str(int(x)) for x in df["packet_index"].dropna().head(max_items)]
        suffix = f" (+{len(df) - len(vals)} more)" if len(df) > len(vals) else ""
        return f"packets [{', '.join(vals)}]{suffix}"
    return f"{len(df)} record(s)"


def analyse_traffic(
    traffic: pd.DataFrame | None,
    events: pd.DataFrame | None = None,
    config: DetectionConfig | None = None,
    bundle: PcapAnalysisBundle | None = None,
    evidence_name: str = "PCAP packet metadata",
) -> list[Finding]:
    """Run deterministic heuristic rules. Findings are investigative leads, never proof of eavesdropping."""
    cfg = config or DetectionConfig()
    findings: list[Finding] = []

    # --- Network rules (NET-001, NET-002, NET-003) ---
    if traffic is not None and not traffic.empty:
        df = traffic.copy()
        for c in TRAFFIC_COLUMNS:
            if c not in df.columns:
                df[c] = ""
        df["src_port"] = pd.to_numeric(df["src_port"], errors="coerce").fillna(0).astype(int)
        df["dst_port"] = pd.to_numeric(df["dst_port"], errors="coerce").fillna(0).astype(int)
        df["packet_length"] = pd.to_numeric(df["packet_length"], errors="coerce").fillna(0).astype(int)
        df["timestamp"] = df["timestamp"].astype(str)

        # NET-001: Repeated TCP SYN-only packets from one source
        tcp = df[df["protocol"].astype(str).str.upper().eq("TCP")]
        syn = tcp[
            tcp["flags"].astype(str).str.contains("S", na=False)
            & ~tcp["flags"].astype(str).str.contains("A", na=False)
        ]
        if not syn.empty:
            counts = syn.groupby("src_ip").size()
            for src, count in counts[counts >= cfg.net_001_syn_threshold].items():
                subset = syn[syn["src_ip"] == src]
                findings.append(
                    Finding(
                        timestamp=str(subset["timestamp"].min()),
                        first_seen=str(subset["timestamp"].min()),
                        last_seen=str(subset["timestamp"].max()),
                        severity="high",
                        rule_id="NET-001",
                        title="TCP SYN burst",
                        description=(
                            f"{int(count)} TCP SYN-only packets observed from {src} "
                            f"(threshold >= {cfg.net_001_syn_threshold})."
                        ),
                        source=str(src),
                        evidence=evidence_name,
                        confidence="medium",
                        trigger_condition="TCP packets with SYN flag set and ACK flag unset grouped by src_ip",
                        threshold=f">= {cfg.net_001_syn_threshold} SYN-only packets per source",
                        observed_value=f"{int(count)} packets across {subset['dst_port'].nunique()} dst port(s)",
                        matched_refs=_refs_summary(subset),
                        investigation_rationale="A burst of connection-initiation attempts can indicate port scanning or service probing.",
                        false_positive_notes="Health checks, monitoring tools, or legitimate client retries can also produce SYN bursts.",
                        limitations="SYN counts alone cannot prove reconnaissance intent or successful interception.",
                    )
                )

        # NET-002: Traffic involving cleartext or administrative ports
        for port, service in cfg.net_002_watched_ports.items():
            subset = df[(df["dst_port"] == port) | (df["src_port"] == port)]
            if not subset.empty:
                srcs = sorted(set(subset["src_ip"].astype(str)))
                findings.append(
                    Finding(
                        timestamp=str(subset["timestamp"].min()),
                        first_seen=str(subset["timestamp"].min()),
                        last_seen=str(subset["timestamp"].max()),
                        severity="medium",
                        rule_id="NET-002",
                        title=f"Traffic involving {service} port {port}",
                        description=(
                            f"{len(subset)} packet(s) involve port {port} ({service}). "
                            "Verify whether cleartext or administrative traffic is expected."
                        ),
                        source=", ".join(srcs)[:200],
                        evidence=evidence_name,
                        confidence="low",
                        trigger_condition=f"src_port == {port} or dst_port == {port}",
                        threshold=">= 1 packet on watched port",
                        observed_value=f"{len(subset)} packet" if len(subset) == 1 else f"{len(subset)} packets",
                        matched_refs=_refs_summary(subset),
                        investigation_rationale="Cleartext protocols (FTP, Telnet, HTTP) expose metadata and payloads to passive observers.",
                        false_positive_notes="Port numbers do not guarantee the actual application protocol; lab health endpoints often use 80/8080.",
                        limitations="Does not inspect payload encryption state beyond port convention.",
                    )
                )

        # NET-003: Repeated near-MTU packets (per-source by default to match documented rule)
        large = df[df["packet_length"] >= cfg.net_003_mtu_threshold]
        if not large.empty:
            if cfg.net_003_per_source:
                counts = large.groupby("src_ip").size()
                for src, count in counts[counts >= cfg.net_003_min_large_packets].items():
                    subset = large[large["src_ip"] == src]
                    findings.append(
                        Finding(
                            timestamp=str(subset["timestamp"].min()),
                            first_seen=str(subset["timestamp"].min()),
                            last_seen=str(subset["timestamp"].max()),
                            severity="low",
                            rule_id="NET-003",
                            title="Repeated near-MTU packets",
                            description=(
                                f"{int(count)} packets >= {cfg.net_003_mtu_threshold} bytes observed from {src} "
                                f"(threshold >= {cfg.net_003_min_large_packets})."
                            ),
                            source=str(src),
                            evidence=evidence_name,
                            confidence="low",
                            trigger_condition=f"packet_length >= {cfg.net_003_mtu_threshold} grouped by src_ip",
                            threshold=f">= {cfg.net_003_min_large_packets} large packets per source",
                            observed_value=f"{int(count)} packets (max {int(subset['packet_length'].max())} B)",
                            matched_refs=_refs_summary(subset),
                            investigation_rationale="Sustained near-MTU bursts may reflect bulk data exfiltration or tunneled transfers.",
                            false_positive_notes="Normal file transfers, video streaming, and encapsulated GTP-U user-plane traffic routinely use near-MTU sizes.",
                            limitations="Weak standalone indicator; must be compared against lab baseline.",
                        )
                    )
            elif len(large) >= cfg.net_003_min_large_packets:
                findings.append(
                    Finding(
                        timestamp=str(large["timestamp"].min()),
                        first_seen=str(large["timestamp"].min()),
                        last_seen=str(large["timestamp"].max()),
                        severity="low",
                        rule_id="NET-003",
                        title="Repeated near-MTU packets",
                        description=f"{len(large)} packets are >= {cfg.net_003_mtu_threshold} bytes across capture.",
                        source="multiple endpoints",
                        evidence=evidence_name,
                        confidence="low",
                        trigger_condition=f"packet_length >= {cfg.net_003_mtu_threshold} (global)",
                        threshold=f">= {cfg.net_003_min_large_packets} packets",
                        observed_value=f"{len(large)} packets",
                        matched_refs=_refs_summary(large),
                        investigation_rationale="Sustained near-MTU bursts may reflect bulk transfers.",
                        false_positive_notes="Common in normal user-plane traffic.",
                        limitations="Weak standalone indicator.",
                    )
                )

    # --- Log rules (LOG-001) — runs independently even if traffic is empty ---
    if events is not None and not events.empty:
        ev = events.copy()
        for col in EVENT_COLUMNS:
            if col not in ev.columns:
                ev[col] = ""
        terms = tuple(t.lower() for t in cfg.log_001_keywords)
        for idx, row in ev.iterrows():
            text = f"{row.get('event_type', '')} {row.get('description', '')}".lower()
            matched = [term for term in terms if term in text]
            if matched:
                sev = str(row.get("severity", "medium")).lower()
                if sev not in {"low", "medium", "high", "critical"}:
                    sev = "medium"
                ev_file = str(row.get("evidence_file", "") or "imported event log")
                findings.append(
                    Finding(
                        timestamp=str(row.get("timestamp", "")),
                        severity=sev,
                        rule_id="LOG-001",
                        title="Security-related log indicator",
                        description=f"Log entry matched indicator(s): {', '.join(matched)}.",
                        source=str(row.get("source", "imported log")),
                        evidence=ev_file,
                        confidence="medium",
                        trigger_condition="Case-insensitive keyword match in event_type/description",
                        threshold=">= 1 security keyword match",
                        observed_value=", ".join(matched),
                        matched_refs=f"log row {idx + 1}: {str(row.get('description', ''))[:120]}",
                        investigation_rationale="Service/core logs containing authentication failures, downgrade, or rogue gNB terms require analyst triage.",
                        false_positive_notes="Keyword matching can trigger on benign test notes or documentation strings.",
                        limitations="Misses differently worded events; relies on log verbosity and clock sync.",
                    )
                )

    # --- 5G Protocol-Aware Rules (5G-001 .. 5G-006) ---
    if bundle is not None:
        findings.extend(_analyse_5g_bundle(bundle, cfg, evidence_name))

    return findings


def _analyse_5g_bundle(bundle: PcapAnalysisBundle, cfg: DetectionConfig, evidence_name: str) -> list[Finding]:
    findings: list[Finding] = []

    # 5G-001: GTP-U zero TEID on G-PDU or malformed GTP-U header
    gtp = bundle.gtpu
    if gtp is not None and not gtp.empty and cfg.fiveg_001_gtpu_zero_teid_alert:
        anom = gtp[((gtp["message_type"] == 255) & (gtp["teid_int"] == 0)) | (gtp["is_malformed"].astype(bool))]
        if not anom.empty:
            findings.append(
                Finding(
                    timestamp=str(anom["timestamp"].min()),
                    first_seen=str(anom["timestamp"].min()),
                    last_seen=str(anom["timestamp"].max()),
                    severity="high",
                    rule_id="5G-001",
                    title="Anomalous or zero-TEID GTP-U tunnel packet",
                    description=(
                        f"{len(anom)} GTP-U packet(s) had TEID 0x00000000 on G-PDU or a malformed GTP-U header."
                    ),
                    source=", ".join(sorted(set(anom["src_ip"].astype(str))))[:200],
                    evidence=evidence_name,
                    confidence="medium",
                    trigger_condition="GTP-U G-PDU (0xFF) with TEID == 0 or malformed GTP-U header",
                    threshold=">= 1 anomalous GTP-U packet",
                    observed_value=f"{len(anom)} packet" if len(anom) == 1 else f"{len(anom)} packets",
                    matched_refs=_refs_summary(anom),
                    investigation_rationale="User-plane G-PDU packets should carry an allocated non-zero TEID; zero TEID or malformed headers may indicate tunnel injection or misconfiguration.",
                    false_positive_notes="Echo/End-Marker packets legitimately use TEID 0; this rule restricts zero-TEID checks to G-PDU (0xFF).",
                    limitations="Does not verify TEID allocation state against SMF/UPF PFCP session tables unless logs are correlated.",
                )
            )

    # 5G-002: Unusual GTP-U TEID proliferation from a single source
    if gtp is not None and not gtp.empty:
        teids_per_src = gtp.groupby("src_ip")["teid"].nunique()
        for src, uniq in teids_per_src[teids_per_src >= cfg.fiveg_002_gtpu_unique_teid_threshold].items():
            subset = gtp[gtp["src_ip"] == src]
            findings.append(
                Finding(
                    timestamp=str(subset["timestamp"].min()),
                    first_seen=str(subset["timestamp"].min()),
                    last_seen=str(subset["timestamp"].max()),
                    severity="medium",
                    rule_id="5G-002",
                    title="High unique GTP-U TEID count from source",
                    description=(
                        f"Source {src} used {int(uniq)} distinct GTP-U TEIDs "
                        f"(threshold >= {cfg.fiveg_002_gtpu_unique_teid_threshold})."
                    ),
                    source=str(src),
                    evidence=evidence_name,
                    confidence="low",
                    trigger_condition="Count of distinct GTP-U TEIDs per src_ip",
                    threshold=f">= {cfg.fiveg_002_gtpu_unique_teid_threshold} unique TEIDs",
                    observed_value=f"{int(uniq)} distinct TEIDs",
                    matched_refs=_refs_summary(subset),
                    investigation_rationale="Rapidly varying or numerous TEIDs from one endpoint can indicate TEID scanning/enumeration.",
                    false_positive_notes="A busy gNodeB serving many concurrent UE PDU sessions will legitimately use many TEIDs.",
                    limitations="Requires comparison with expected active UE count in the lab.",
                )
            )

    # 5G-003: Repeated SCTP ABORT chunks on N2/SCTP
    sctp = bundle.sctp
    if sctp is not None and not sctp.empty:
        aborts = sctp[sctp["is_abort"].astype(bool)]
        if len(aborts) >= cfg.fiveg_003_sctp_abort_threshold:
            findings.append(
                Finding(
                    timestamp=str(aborts["timestamp"].min()),
                    first_seen=str(aborts["timestamp"].min()),
                    last_seen=str(aborts["timestamp"].max()),
                    severity="medium",
                    rule_id="5G-003",
                    title="Repeated SCTP ABORT chunks",
                    description=f"{len(aborts)} SCTP ABORT packets observed (threshold >= {cfg.fiveg_003_sctp_abort_threshold}).",
                    source=", ".join(sorted(set(aborts["src_ip"].astype(str))))[:200],
                    evidence=evidence_name,
                    confidence="medium",
                    trigger_condition="SCTP chunk type == ABORT",
                    threshold=f">= {cfg.fiveg_003_sctp_abort_threshold} ABORT packets",
                    observed_value=f"{len(aborts)} ABORT packets",
                    matched_refs=_refs_summary(aborts),
                    investigation_rationale="Repeated SCTP aborts on N2 can indicate gNB/AMF association disruption or rogue connection attempts.",
                    false_positive_notes="Lab restarts of Open5GS AMF or UERANSIM gNB also generate SCTP ABORTs.",
                    limitations="Cannot distinguish intentional service restart from external disruption without host logs.",
                )
            )

    # 5G-004: NGAP ErrorIndication messages
    ngap = bundle.ngap
    if ngap is not None and not ngap.empty:
        errs = ngap[ngap["procedure_code"] == 9]
        if len(errs) >= cfg.fiveg_004_ngap_error_threshold:
            findings.append(
                Finding(
                    timestamp=str(errs["timestamp"].min()),
                    first_seen=str(errs["timestamp"].min()),
                    last_seen=str(errs["timestamp"].max()),
                    severity="medium",
                    rule_id="5G-004",
                    title="Repeated NGAP ErrorIndication signalling",
                    description=f"{len(errs)} NGAP ErrorIndication messages observed on N2.",
                    source=", ".join(sorted(set(errs["src_ip"].astype(str))))[:200],
                    evidence=evidence_name,
                    confidence="medium",
                    trigger_condition="NGAP procedureCode == 9 (ErrorIndication)",
                    threshold=f">= {cfg.fiveg_004_ngap_error_threshold} messages",
                    observed_value=f"{len(errs)} ErrorIndication(s)",
                    matched_refs=_refs_summary(errs),
                    investigation_rationale="Repeated NGAP ErrorIndications may reflect malformed signalling, mismatched UE NGAP IDs, or injection attempts.",
                    false_positive_notes="Transient RAN/core state desynchronisation during lab tests can emit ErrorIndication.",
                    limitations="Visible only when TShark NGAP dissector is available and N2 traffic is captured.",
                )
            )

    # 5G-005: Repeated NAS-5GS Authentication Failure / Reject
    nas = bundle.nas
    if nas is not None and not nas.empty:
        auth_fail = nas[nas["message_type"].isin([68, 88, 89, 95])]
        if len(auth_fail) >= cfg.fiveg_005_nas_auth_failure_threshold:
            findings.append(
                Finding(
                    timestamp=str(auth_fail["timestamp"].min()),
                    first_seen=str(auth_fail["timestamp"].min()),
                    last_seen=str(auth_fail["timestamp"].max()),
                    severity="high",
                    rule_id="5G-005",
                    title="Repeated NAS-5GS authentication or security reject/failure",
                    description=f"{len(auth_fail)} NAS-5GS reject/failure messages observed.",
                    source=", ".join(sorted(set(auth_fail["src_ip"].astype(str))))[:200],
                    evidence=evidence_name,
                    confidence="medium",
                    trigger_condition="NAS-5GS message_type in {68 Registration reject, 88 Auth reject, 89 Auth failure, 95 Security mode reject}",
                    threshold=f">= {cfg.fiveg_005_nas_auth_failure_threshold} messages",
                    observed_value=f"{len(auth_fail)} message" if len(auth_fail) == 1 else f"{len(auth_fail)} messages",
                    matched_refs=_refs_summary(auth_fail),
                    investigation_rationale="Repeated NAS authentication or security-mode failures can indicate rogue base station / downgrade probing or USIM mismatch.",
                    false_positive_notes="Misconfigured subscriber keys (K/OPc) in Open5GS/UERANSIM also produce authentication failures.",
                    limitations="Does not inspect encrypted NAS payloads; only cleartext/unprotected or observable headers are parsed.",
                )
            )

        # 5G-006: Cleartext NAS Identity Request/Response
        if cfg.fiveg_006_cleartext_identity_alert:
            ident = nas[(nas["is_cleartext_initial"].astype(bool)) & (nas["message_type"].isin([91, 92]))]
            if not ident.empty:
                findings.append(
                    Finding(
                        timestamp=str(ident["timestamp"].min()),
                        first_seen=str(ident["timestamp"].min()),
                        last_seen=str(ident["timestamp"].max()),
                        severity="medium",
                        rule_id="5G-006",
                        title="Unprotected NAS-5GS Identity Request/Response observed",
                        description=f"{len(ident)} plain (non-security-protected) NAS Identity message(s) observed.",
                        source=", ".join(sorted(set(ident["src_ip"].astype(str))))[:200],
                        evidence=evidence_name,
                        confidence="low",
                        trigger_condition="Plain NAS header (security_header_type == 0) with Identity Request/Response (91/92)",
                        threshold=">= 1 unprotected identity message",
                        observed_value=f"{len(ident)} message" if len(ident) == 1 else f"{len(ident)} messages",
                        matched_refs=_refs_summary(ident),
                        investigation_rationale="Unprotected identity requests before security context establishment are a known pre-authentication visibility point.",
                        false_positive_notes="5G uses SUCI concealment for initial identity; legitimate initial registration may still use Identity Request/Response.",
                        limitations="Cannot determine whether SUPI was exposed in cleartext without inspecting NAS IE contents.",
                    )
                )

    return findings
