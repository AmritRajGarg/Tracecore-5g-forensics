"""Enterprise 5-workspace, 12-section analytical views for TraceCore 5G."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import html
import json

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

from dashboard.assets import render_5g_topology_infographic, render_empty_state_svg
from dashboard.charts import (
    build_endpoint_sankey_chart,
    build_forensic_swimlane_chart,
    build_gtpu_tunnel_chart,
    build_packet_size_histogram,
    build_protocol_source_heatmap,
    build_rule_impact_chart,
    build_severity_donut_chart,
    build_traffic_timeline_chart,
)
from dashboard.theme import ThemeTokens
from forensic_engine import (
    DetectionConfig,
    EvidenceManager,
    Finding,
    PcapAnalysisBundle,
    correlate_events,
    generate_case_summary,
)
from protocols import find_tshark, summarize_gtpu, summarize_nas, summarize_ngap, summarize_sctp
from reporting import export_html, export_json, export_pdf

SECTIONS = [
    "1. Security Overview",
    "2. Imported-Capture & Historical Analysis",
    "3. 5G Network Overview",
    "4. Traffic Analysis",
    "5. GTP-U Analysis",
    "6. Signalling Analysis",
    "7. Detection Findings",
    "8. Forensic Timeline",
    "9. Evidence Management",
    "10. Integrity Verification",
    "11. Investigation Reports",
    "12. System Configuration",
]

WORKSPACES: dict[str, list[str]] = {
    "Command Center": [SECTIONS[0], SECTIONS[1], SECTIONS[2]],
    "Protocol Telemetry": [SECTIONS[3], SECTIONS[4], SECTIONS[5]],
    "Threat Forensics": [SECTIONS[6], SECTIONS[7]],
    "Evidence Vault": [SECTIONS[8], SECTIONS[9], SECTIONS[10]],
    "System & Rules": [SECTIONS[11]],
}

SECTION_SHORT_LABELS = {
    SECTIONS[0]: "Security Overview",
    SECTIONS[1]: "Capture & History",
    SECTIONS[2]: "5G Topology",
    SECTIONS[3]: "Traffic Matrix",
    SECTIONS[4]: "GTP-U Tunnels",
    SECTIONS[5]: "N2 / NAS Signalling",
    SECTIONS[6]: "Detection Findings",
    SECTIONS[7]: "Timeline & Correlation",
    SECTIONS[8]: "Evidence Manifest",
    SECTIONS[9]: "Integrity Audit",
    SECTIONS[10]: "Reports & Export",
    SECTIONS[11]: "Thresholds & Diagnostics",
}


def compute_dashboard_metrics(
    traffic: pd.DataFrame,
    events: pd.DataFrame,
    findings: list[Finding],
    manifest: list[dict],
) -> dict[str, Any]:
    """Compute real summary metrics for the dashboard without placeholder values."""
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    rule_counts: dict[str, int] = {}
    for f in findings:
        s = f.severity.lower()
        if s in sev_counts:
            sev_counts[s] += 1
        rule_counts[f.rule_id] = rule_counts.get(f.rule_id, 0) + 1

    proto_counts: dict[str, int] = {}
    unique_endpoints = 0
    fiveg_ratio = 0.0
    if traffic is not None and not traffic.empty:
        if "protocol" in traffic.columns:
            proto_counts = {str(k): int(v) for k, v in traffic["protocol"].value_counts().to_dict().items()}
        src_set = set(traffic["src_ip"].astype(str)) if "src_ip" in traffic.columns else set()
        dst_set = set(traffic["dst_ip"].astype(str)) if "dst_ip" in traffic.columns else set()
        unique_endpoints = len({x for x in (src_set | dst_set) if x})
        if "traffic_category" in traffic.columns:
            fiveg_pkts = int(traffic["traffic_category"].astype(str).str.startswith("5G-").sum())
            fiveg_ratio = round((fiveg_pkts / max(len(traffic), 1)) * 100.0, 1)

    verified_count = sum(1 for m in manifest if m.get("integrity_status") == "VERIFIED")
    return {
        "total_packets": int(len(traffic)) if traffic is not None else 0,
        "total_events": int(len(events)) if events is not None else 0,
        "total_findings": len(findings),
        "high_critical": sev_counts["high"] + sev_counts["critical"],
        "evidence_files": len(manifest),
        "verified_evidence": verified_count,
        "unique_endpoints": unique_endpoints,
        "fiveg_ratio_pct": fiveg_ratio,
        "severity_counts": sev_counts,
        "rule_counts": rule_counts,
        "protocol_counts": proto_counts,
    }


def search_across_artifacts(
    query: str,
    traffic: pd.DataFrame,
    events: pd.DataFrame,
    findings: list[Finding],
    bundle: PcapAnalysisBundle | None,
) -> dict[str, pd.DataFrame]:
    """Filter packets, findings, logs, and GTP-U records for the global command search bar."""
    q = query.strip().lower()
    if not q:
        return {}

    results: dict[str, pd.DataFrame] = {}
    if findings:
        fdf = pd.DataFrame([f.to_dict() for f in findings])
        mask = fdf.astype(str).apply(lambda col: col.str.lower().str.contains(q, regex=False)).any(axis=1)
        if mask.any():
            results["Findings"] = fdf[mask][["rule_id", "severity", "title", "source", "observed_value", "timestamp"]]

    if traffic is not None and not traffic.empty:
        mask = traffic.astype(str).apply(lambda col: col.str.lower().str.contains(q, regex=False)).any(axis=1)
        if mask.any():
            results["Packets"] = traffic[mask].head(100)

    if events is not None and not events.empty:
        mask = events.astype(str).apply(lambda col: col.str.lower().str.contains(q, regex=False)).any(axis=1)
        if mask.any():
            results["Log Events"] = events[mask].head(100)

    if bundle is not None and bundle.gtpu is not None and not bundle.gtpu.empty:
        mask = bundle.gtpu.astype(str).apply(lambda col: col.str.lower().str.contains(q, regex=False)).any(axis=1)
        if mask.any():
            results["GTP-U Tunnels"] = bundle.gtpu[mask].head(100)

    return results


@st.dialog("Finding Investigation Inspector", width="large")
def _open_finding_modal(finding: Finding, t: ThemeTokens) -> None:
    sev = finding.severity.lower()
    badge_cls = f"tc-badge tc-badge-{sev}" if sev in {"critical", "high", "medium", "low"} else "tc-badge tc-badge-low"
    st.html(
        f"""
        <div style="display:flex;align-items:center;gap:10px;margin-bottom:10px;">
          <span class="{badge_cls}">{html.escape(finding.severity)}</span>
          <span class="tc-pill">{html.escape(finding.rule_id)}</span>
          <span class="tc-pill">CONFIDENCE: {html.escape(finding.confidence.upper())}</span>
        </div>
        <h3 style="margin:0 0 8px 0;color:{t.text_primary};">{html.escape(finding.title)}</h3>
        <p style="color:{t.text_secondary};margin:0 0 12px 0;">{html.escape(finding.description)}</p>
        """
    )
    c1, c2 = st.columns(2)
    c1.markdown(f"**Trigger Condition**\n\n`{finding.trigger_condition or 'Heuristic check'}`")
    c2.markdown(f"**Threshold vs. Observed**\n\n`{finding.threshold or '-'}` → `{finding.observed_value or '-'}`")
    c3, c4 = st.columns(2)
    c3.markdown(f"**First / Last Seen (UTC)**\n\n`{finding.first_seen}` → `{finding.last_seen}`")
    c4.markdown(f"**Evidence & Matched Refs**\n\n`{finding.evidence}` · `{finding.matched_refs or '-'}`")
    st.divider()
    st.markdown(f"**Investigative Rationale:** {finding.investigation_rationale or 'Requires analyst correlation.'}")
    st.markdown(f"**False-Positive Considerations:** {finding.false_positive_notes or 'Validate against lab baseline.'}")
    st.warning(f"**Analytical Limitation:** {finding.limitations or 'Indicator only; not proof of interception.'}")


@st.dialog("Confirm Rule Threshold Update")
def _confirm_save_config_dialog(
    config_path: Path,
    old_cfg: DetectionConfig,
    new_vals: dict[str, Any],
) -> None:
    st.write("Review threshold changes before persisting to `config/default_config.json`:")
    diffs = []
    mapping = {
        "net_001_syn_threshold": old_cfg.net_001_syn_threshold,
        "net_003_mtu_threshold": old_cfg.net_003_mtu_threshold,
        "net_003_min_large_packets": old_cfg.net_003_min_large_packets,
        "net_003_per_source": old_cfg.net_003_per_source,
        "fiveg_002_gtpu_unique_teid_threshold": old_cfg.fiveg_002_gtpu_unique_teid_threshold,
        "fiveg_003_sctp_abort_threshold": old_cfg.fiveg_003_sctp_abort_threshold,
        "fiveg_004_ngap_error_threshold": old_cfg.fiveg_004_ngap_error_threshold,
        "correlation_window_seconds": old_cfg.correlation_window_seconds,
    }
    for k, old_v in mapping.items():
        if new_vals[k] != old_v:
            diffs.append({"Parameter": k, "Current": str(old_v), "New": str(new_vals[k])})
    if diffs:
        st.dataframe(pd.DataFrame(diffs), use_container_width=True, hide_index=True)
    else:
        st.info("No parameter values changed.")

    c1, c2 = st.columns(2)
    if c1.button("Apply & Save", type="primary", use_container_width=True):
        raw = json.loads(config_path.read_text(encoding="utf-8")) if config_path.exists() else {}
        det = raw.setdefault("detection", {})
        det.update(new_vals)
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text(json.dumps(raw, indent=2), encoding="utf-8")
        st.toast("Detection thresholds saved.", icon="✅")
        st.rerun()
    if c2.button("Cancel", use_container_width=True):
        st.rerun()


def render_kpi_strip(metrics: dict[str, Any], t: ThemeTokens) -> None:
    """Render 5 bespoke bento KPI cards with live semantic status dots."""
    alert_dot = (
        f'<span class="tc-dot tc-dot-pulse" style="background:{t.critical};"></span>'
        if metrics["high_critical"] > 0
        else f'<span class="tc-dot" style="background:{t.verified};"></span>'
    )
    st.html(
        f"""
        <div class="tc-kpi-grid">
          <div class="tc-kpi">
            <div class="tc-kpi-label">Packets Analysed <span class="tc-dot" style="background:{t.accent};"></span></div>
            <div class="tc-kpi-val">{metrics['total_packets']:,}</div>
            <div class="tc-kpi-sub">{metrics['unique_endpoints']} unique IP endpoints</div>
          </div>
          <div class="tc-kpi">
            <div class="tc-kpi-label">5G Protocol Share <span class="tc-dot" style="background:{t.accent_secondary};"></span></div>
            <div class="tc-kpi-val">{metrics['fiveg_ratio_pct']}%</div>
            <div class="tc-kpi-sub">GTP-U / SCTP / NGAP share</div>
          </div>
          <div class="tc-kpi">
            <div class="tc-kpi-label">Log Events <span class="tc-dot" style="background:{t.low};"></span></div>
            <div class="tc-kpi-val">{metrics['total_events']:,}</div>
            <div class="tc-kpi-sub">Open5GS / CSV normalised</div>
          </div>
          <div class="tc-kpi">
            <div class="tc-kpi-label">Heuristic Findings {alert_dot}</div>
            <div class="tc-kpi-val">{metrics['total_findings']}</div>
            <div class="tc-kpi-sub">{metrics['high_critical']} High / Critical leads</div>
          </div>
          <div class="tc-kpi">
            <div class="tc-kpi-label">Evidence Vault <span class="tc-dot" style="background:{t.verified};"></span></div>
            <div class="tc-kpi-val">{metrics['verified_evidence']}/{metrics['evidence_files']}</div>
            <div class="tc-kpi-sub">SHA-256 verified files</div>
          </div>
        </div>
        """
    )


def render_section(
    section: str,
    *,
    case_id: str,
    case_name: str,
    analysis_scope: str,
    traffic: pd.DataFrame,
    events: pd.DataFrame,
    findings: list[Finding],
    timeline: pd.DataFrame,
    bundle: PcapAnalysisBundle | None,
    evidence_mgr: EvidenceManager,
    config: DetectionConfig,
    config_path: Path,
    session_evidence_ids: list[str],
    theme: ThemeTokens | None = None,
) -> None:
    from dashboard.theme import DARK_THEME

    t = theme or DARK_THEME
    manifest = evidence_mgr.load_manifest()
    metrics = compute_dashboard_metrics(traffic, events, findings, manifest)
    incidents = correlate_events(findings, events, window_seconds=config.correlation_window_seconds)

    if section == SECTIONS[0]:
        _render_security_overview(metrics, findings, traffic, incidents, bundle, t)
    elif section == SECTIONS[1]:
        _render_imported_historical(traffic, events, findings, evidence_mgr, t)
    elif section == SECTIONS[2]:
        _render_5g_overview(bundle, traffic, findings, t)
    elif section == SECTIONS[3]:
        _render_traffic_analysis(traffic, events, config, t)
    elif section == SECTIONS[4]:
        _render_gtpu_analysis(bundle, t)
    elif section == SECTIONS[5]:
        _render_signalling_analysis(bundle, t)
    elif section == SECTIONS[6]:
        _render_detection_findings(findings, t)
    elif section == SECTIONS[7]:
        _render_forensic_timeline(timeline, incidents, t)
    elif section == SECTIONS[8]:
        _render_evidence_management(evidence_mgr, manifest, t)
    elif section == SECTIONS[9]:
        _render_integrity_verification(evidence_mgr, manifest, t)
    elif section == SECTIONS[10]:
        _render_reports(
            case_id=case_id,
            case_name=case_name,
            analysis_scope=analysis_scope,
            findings=findings,
            timeline=timeline,
            traffic=traffic,
            events=events,
            bundle=bundle,
            incidents=incidents,
            evidence_mgr=evidence_mgr,
            session_evidence_ids=session_evidence_ids,
            t=t,
        )
    elif section == SECTIONS[11]:
        _render_system_config(config, config_path, t)


def _render_security_overview(
    metrics: dict,
    findings: list[Finding],
    traffic: pd.DataFrame,
    incidents: list,
    bundle: PcapAnalysisBundle | None,
    t: ThemeTokens,
) -> None:
    render_kpi_strip(metrics, t)

    # Row 1: Time-Series Traffic & Alert Spike Chart + Severity Ring
    c_left, c_right = st.columns([2.2, 1.0])
    with c_left:
        fig_ts = build_traffic_timeline_chart(traffic, findings, t)
        if fig_ts is not None:
            st.plotly_chart(fig_ts, use_container_width=True, theme=None, config={"displayModeBar": False})
        else:
            st.html(render_empty_state_svg("No Time-Series Traffic", "Load a PCAP or traffic CSV to plot packet rate and alert triggers.", t))
    with c_right:
        st.plotly_chart(build_severity_donut_chart(metrics, t), use_container_width=True, theme=None, config={"displayModeBar": False})

    # Row 2: Endpoint Sankey Flow + Triggered Rules
    c_sankey, c_rules = st.columns([1.6, 1.0])
    with c_sankey:
        fig_sk = build_endpoint_sankey_chart(traffic, t)
        if fig_sk is not None:
            st.plotly_chart(fig_sk, use_container_width=True, theme=None, config={"displayModeBar": False})
        else:
            st.html(render_empty_state_svg("No Flow Topology", "Endpoint IP flows appear here once traffic is loaded.", t))
    with c_rules:
        fig_rules = build_rule_impact_chart(findings, t)
        if fig_rules is not None:
            st.plotly_chart(fig_rules, use_container_width=True, theme=None, config={"displayModeBar": False})
        else:
            st.html(render_empty_state_svg("Clean Baseline", "Zero heuristic rules were triggered in this capture.", t))

    if incidents:
        st.markdown("#### Correlated Multi-Event Incidents")
        st.dataframe(
            pd.DataFrame([i.to_dict() for i in incidents]),
            use_container_width=True,
            hide_index=True,
            column_config={
                "rule_ids": st.column_config.TextColumn("Rule IDs", width="large"),
                "summary": st.column_config.TextColumn("Summary", width="large"),
            },
        )

    st.caption(
        "Analytical Guardrail: Indicators highlight patterns requiring analyst review. Metadata heuristics do not prove radio-layer interception or decrypt protected 5G payloads."
    )


def _render_imported_historical(
    traffic: pd.DataFrame,
    events: pd.DataFrame,
    findings: list[Finding],
    evidence_mgr: EvidenceManager,
    t: ThemeTokens,
) -> None:
    st.html(
        f"""
        <div class="tc-panel">
          <div class="tc-panel-title">Imported-Capture &amp; Historical Investigation Ledger</div>
          <div style="font-size:0.82rem;color:{t.text_secondary};">
            Live NIC sniffing is disabled in standalone mode. This panel shows time-series packet telemetry for the active capture alongside historical analysis runs persisted in <code>reports/history.json</code>.
          </div>
        </div>
        """
    )
    fig_ts = build_traffic_timeline_chart(traffic, findings, t)
    if fig_ts is not None:
        st.plotly_chart(fig_ts, use_container_width=True, theme=None, config={"displayModeBar": False})
    else:
        st.html(render_empty_state_svg("No Parseable Timestamps", "Load a PCAP or timestamped CSV to inspect historical activity.", t))

    st.markdown("#### Persisted Analysis Run History")
    history = evidence_mgr.load_analysis_history()
    if history:
        st.dataframe(pd.DataFrame(history), use_container_width=True, hide_index=True)
    else:
        st.html(render_empty_state_svg("No Recorded Runs Yet", "Generate an investigation report in Evidence Vault → Reports & Export to log a reproducible run.", t))


def _render_5g_overview(
    bundle: PcapAnalysisBundle | None,
    traffic: pd.DataFrame,
    findings: list[Finding],
    t: ThemeTokens,
) -> None:
    gtpu_s = summarize_gtpu(bundle.gtpu if bundle else pd.DataFrame())
    sctp_s = summarize_sctp(bundle.sctp if bundle else pd.DataFrame())
    ngap_s = summarize_ngap(bundle.ngap if bundle else pd.DataFrame())
    nas_s = summarize_nas(bundle.nas if bundle else pd.DataFrame())

    n2_alerts = sum(1 for f in findings if f.rule_id in {"5G-003", "5G-004", "5G-005", "5G-006"})
    n3_alerts = sum(1 for f in findings if f.rule_id in {"5G-001", "5G-002"})

    components.html(
        render_5g_topology_infographic(
            t=t,
            total_packets=len(traffic) if traffic is not None else 0,
            sctp_packets=sctp_s["total_packets"],
            ngap_msgs=ngap_s["total_messages"],
            nas_msgs=nas_s["total_messages"],
            encrypted_nas=nas_s["encrypted_count"],
            gtpu_packets=gtpu_s["total_packets"],
            unique_teids=gtpu_s["unique_teids"],
            zero_teids=gtpu_s["zero_teid_gpdu"],
            n2_alerts=n2_alerts,
            n3_alerts=n3_alerts,
            tshark_active=bool(find_tshark()),
        ),
        height=332,
        scrolling=False,
    )

    if bundle is not None:
        cs = bundle.classification_summary
        st.html(
            f"""
            <div class="tc-kpi-grid">
              <div class="tc-kpi"><div class="tc-kpi-label">Generic IP</div><div class="tc-kpi-val">{cs.get('generic_ip_packets', 0)}</div><div class="tc-kpi-sub">Standard TCP/UDP/IPv6</div></div>
              <div class="tc-kpi"><div class="tc-kpi-label">5G Transport</div><div class="tc-kpi-val">{cs.get('fiveg_related_packets', 0)}</div><div class="tc-kpi-sub">GTP-U + SCTP frames</div></div>
              <div class="tc-kpi"><div class="tc-kpi-label">Parsed 5G Msgs</div><div class="tc-kpi-val">{cs.get('parsed_5g_messages', 0)}</div><div class="tc-kpi-sub">Dissected headers</div></div>
              <div class="tc-kpi"><div class="tc-kpi-label">Encrypted NAS</div><div class="tc-kpi-val">{cs.get('encrypted_nas_messages', 0)}</div><div class="tc-kpi-sub">Ciphered (not decrypted)</div></div>
              <div class="tc-kpi"><div class="tc-kpi-label">Unclassified</div><div class="tc-kpi-val">{cs.get('unclassified_packets', 0)}</div><div class="tc-kpi-sub">Non-IP / other frames</div></div>
            </div>
            """
        )
        for w in bundle.warnings:
            st.warning(w)
    else:
        st.info("Switch dataset source to a PCAP/PCAPNG file to inspect live 5G classification boundaries.")

    with st.expander("Open5GS & UERANSIM Lab Integration Status", expanded=False):
        st.markdown(
            """
            - **Open5GS & UERANSIM Lab Configs:** Included under `integrations/open5gs/`, `integrations/ueransim/`, and `integrations/capture/`.
            - **Current Host Status:** Standalone forensic mode (WSL2 / Docker are not installed on this Windows host; run the Ubuntu scripts on Linux/WSL2 to capture live lab PCAPs).
            """
        )


def _render_traffic_analysis(
    traffic: pd.DataFrame,
    events: pd.DataFrame,
    config: DetectionConfig,
    t: ThemeTokens,
) -> None:
    if traffic.empty:
        st.html(render_empty_state_svg("No Packet Records", "Upload a PCAP/PCAPNG or select a sample dataset to analyse network traffic.", t))
    else:
        c1, c2 = st.columns(2)
        with c1:
            fig_hm = build_protocol_source_heatmap(traffic, t)
            if fig_hm:
                st.plotly_chart(fig_hm, use_container_width=True, theme=None, config={"displayModeBar": False})
        with c2:
            fig_sz = build_packet_size_histogram(traffic, config.net_003_mtu_threshold, t)
            if fig_sz:
                st.plotly_chart(fig_sz, use_container_width=True, theme=None, config={"displayModeBar": False})

        f1, f2, f3 = st.columns([1.2, 1.4, 1.0])
        with f1:
            proto_opts = ["ALL"] + sorted(traffic["protocol"].astype(str).unique().tolist())
            sel_proto = st.selectbox("Protocol filter", proto_opts)
        with f2:
            ip_filter = st.text_input("Filter by IP / Port", placeholder="e.g. 10.20.0.88 or 2152")
        with f3:
            min_len = st.number_input("Min bytes", min_value=0, max_value=65535, value=0)

        view = traffic.copy()
        if sel_proto != "ALL":
            view = view[view["protocol"].astype(str) == sel_proto]
        if ip_filter.strip():
            q = ip_filter.strip().lower()
            mask = (
                view["src_ip"].astype(str).str.lower().str.contains(q, regex=False)
                | view["dst_ip"].astype(str).str.lower().str.contains(q, regex=False)
                | view["src_port"].astype(str).str.contains(q, regex=False)
                | view["dst_port"].astype(str).str.contains(q, regex=False)
            )
            view = view[mask]
        if min_len > 0:
            view = view[view["packet_length"] >= int(min_len)]

        st.dataframe(
            view,
            use_container_width=True,
            height=340,
            hide_index=True,
            column_config={
                "packet_length": st.column_config.ProgressColumn("Bytes", min_value=0, max_value=1600, format="%d B"),
                "src_port": st.column_config.NumberColumn("Src Port", format="%d"),
                "dst_port": st.column_config.NumberColumn("Dst Port", format="%d"),
            },
        )
        st.download_button(
            "Export Filtered Traffic CSV",
            view.to_csv(index=False).encode("utf-8"),
            "filtered_traffic.csv",
            "text/csv",
        )

    st.markdown("#### Normalised System & Core Log Events")
    if events.empty:
        st.info("No log event records loaded.")
    else:
        st.dataframe(events, use_container_width=True, height=210, hide_index=True)


def _render_gtpu_analysis(bundle: PcapAnalysisBundle | None, t: ThemeTokens) -> None:
    if bundle is None or bundle.gtpu is None or bundle.gtpu.empty:
        st.html(
            render_empty_state_svg(
                "No GTP-U User-Plane Tunnels Detected",
                "UDP port 2152 traffic was not found in the active dataset. Load `Sample 5G Lab PCAP + Open5GS Log` or upload a 5G N3 capture.",
                t,
            )
        )
        return

    s = summarize_gtpu(bundle.gtpu)
    st.html(
        f"""
        <div class="tc-kpi-grid" style="grid-template-columns:repeat(4,minmax(0,1fr));">
          <div class="tc-kpi"><div class="tc-kpi-label">GTP-U Packets</div><div class="tc-kpi-val">{s['total_packets']}</div><div class="tc-kpi-sub">UDP port 2152</div></div>
          <div class="tc-kpi"><div class="tc-kpi-label">Unique TEIDs</div><div class="tc-kpi-val">{s['unique_teids']}</div><div class="tc-kpi-sub">Tunnel Endpoint IDs</div></div>
          <div class="tc-kpi"><div class="tc-kpi-label">Zero-TEID G-PDUs</div><div class="tc-kpi-val" style="color:{t.critical if s['zero_teid_gpdu'] else t.verified};">{s['zero_teid_gpdu']}</div><div class="tc-kpi-sub">Rule 5G-001 indicator</div></div>
          <div class="tc-kpi"><div class="tc-kpi-label">Malformed Headers</div><div class="tc-kpi-val" style="color:{t.high if s['malformed_count'] else t.verified};">{s['malformed_count']}</div><div class="tc-kpi-sub">&lt;8B or invalid version</div></div>
        </div>
        """
    )
    fig_gtp = build_gtpu_tunnel_chart(bundle.gtpu, t)
    if fig_gtp:
        st.plotly_chart(fig_gtp, use_container_width=True, theme=None, config={"displayModeBar": False})

    c1, c2 = st.columns([1.0, 1.6])
    with c1:
        st.markdown("#### Tunnel Endpoints")
        if s["tunnel_endpoints"]:
            st.dataframe(
                pd.DataFrame(s["tunnel_endpoints"]),
                use_container_width=True,
                hide_index=True,
                column_config={"packet_count": st.column_config.NumberColumn("Packets", format="%d")},
            )
    with c2:
        st.markdown("#### GTP-U Header & Inner-IP Telemetry")
        st.dataframe(bundle.gtpu, use_container_width=True, height=300, hide_index=True)


def _render_signalling_analysis(bundle: PcapAnalysisBundle | None, t: ThemeTokens) -> None:
    if bundle is None:
        st.html(render_empty_state_svg("No PCAP Loaded for Signalling Dissection", "Select a 5G PCAP capture to inspect SCTP, NGAP, and NAS-5GS signalling.", t))
        return

    sctp_s = summarize_sctp(bundle.sctp)
    ngap_s = summarize_ngap(bundle.ngap)
    nas_s = summarize_nas(bundle.nas)

    st.html(
        f"""
        <div class="tc-kpi-grid" style="grid-template-columns:repeat(4,minmax(0,1fr));">
          <div class="tc-kpi"><div class="tc-kpi-label">SCTP Frames</div><div class="tc-kpi-val">{sctp_s['total_packets']}</div><div class="tc-kpi-sub">{sctp_s['ngap_related_packets']} NGAP-tagged</div></div>
          <div class="tc-kpi"><div class="tc-kpi-label">SCTP ABORTs</div><div class="tc-kpi-val" style="color:{t.high if sctp_s['abort_count'] else t.verified};">{sctp_s['abort_count']}</div><div class="tc-kpi-sub">Rule 5G-003 monitor</div></div>
          <div class="tc-kpi"><div class="tc-kpi-label">NGAP Messages</div><div class="tc-kpi-val">{ngap_s['total_messages']}</div><div class="tc-kpi-sub">{ngap_s['error_indications']} ErrorIndication(s)</div></div>
          <div class="tc-kpi"><div class="tc-kpi-label">NAS-5GS Messages</div><div class="tc-kpi-val">{nas_s['total_messages']}</div><div class="tc-kpi-sub">{nas_s['encrypted_count']} ciphered / unavailable</div></div>
        </div>
        """
    )

    tab_sctp, tab_ngap, tab_nas = st.tabs(["SCTP Associations", "NGAP Procedures (N2)", "NAS-5GS Signalling"])
    with tab_sctp:
        if bundle.sctp is not None and not bundle.sctp.empty:
            st.dataframe(bundle.sctp, use_container_width=True, hide_index=True)
        else:
            st.info("No SCTP packets in capture.")
    with tab_ngap:
        if bundle.ngap is not None and not bundle.ngap.empty:
            st.dataframe(bundle.ngap, use_container_width=True, hide_index=True)
        else:
            st.info("No NGAP messages dissected in capture.")
    with tab_nas:
        st.caption("Security boundary: encrypted NAS payloads are flagged as ciphered/unavailable and are never decrypted.")
        if bundle.nas is not None and not bundle.nas.empty:
            st.dataframe(bundle.nas, use_container_width=True, hide_index=True)
        else:
            st.info("No NAS-5GS messages dissected in capture.")


def _render_detection_findings(findings: list[Finding], t: ThemeTokens) -> None:
    if not findings:
        st.html(render_empty_state_svg("No Detection Findings", "All deterministic rules evaluated cleanly with zero alerts.", t))
        return

    fdf = pd.DataFrame([f.to_dict() for f in findings])
    c1, c2 = st.columns([1.1, 1.4])
    with c1:
        avail_sevs = sorted(fdf["severity"].str.lower().unique().tolist())
        sel_sevs = st.pills("Severity filter", avail_sevs, selection_mode="multi", default=avail_sevs)
    with c2:
        query = st.text_input("Search findings", placeholder="Filter by keyword, rule, or source IP...")
    avail_rules = sorted(fdf["rule_id"].unique().tolist())
    sel_rules = st.pills("Rule ID filter", avail_rules, selection_mode="multi", default=avail_rules)

    view_mask = fdf["severity"].str.lower().isin(sel_sevs or avail_sevs) & fdf["rule_id"].isin(sel_rules or avail_rules)
    if query.strip():
        q = query.strip().lower()
        view_mask &= fdf.astype(str).apply(lambda col: col.str.lower().str.contains(q, regex=False)).any(axis=1)
    view = fdf[view_mask]

    st.dataframe(
        view[["rule_id", "severity", "confidence", "title", "source", "observed_value", "timestamp", "evidence"]],
        use_container_width=True,
        height=280,
        hide_index=True,
        column_config={
            "title": st.column_config.TextColumn("Title", width="medium"),
            "observed_value": st.column_config.TextColumn("Observed Value", width="large"),
            "source": st.column_config.TextColumn("Source", width="medium"),
        },
    )

    if not view.empty:
        st.markdown("#### Deep-Dive Investigation Inspector")
        labels = [f"[{r['rule_id']}] {r['title']} ({r['severity'].upper()} · {r['source']})" for _, r in view.iterrows()]
        chosen_idx = st.selectbox("Select finding to inspect", range(len(labels)), format_func=lambda i: labels[i])
        chosen_row = view.iloc[chosen_idx]
        matched_obj = next(
            (f for f in findings if f.rule_id == chosen_row["rule_id"] and f.timestamp == chosen_row["timestamp"] and f.source == chosen_row["source"]),
            findings[0],
        )

        col_btn, col_meta = st.columns([1.2, 2.8])
        with col_btn:
            if st.button("Inspect Finding Details", type="primary", use_container_width=True):
                _open_finding_modal(matched_obj, t)
        with col_meta:
            st.caption(f"Trigger: `{matched_obj.trigger_condition}` | Refs: `{matched_obj.matched_refs}`")


def _render_forensic_timeline(timeline: pd.DataFrame, incidents: list, t: ThemeTokens) -> None:
    if timeline.empty:
        st.html(render_empty_state_svg("Empty Forensic Timeline", "Load packets or logs to reconstruct a UTC-ordered event timeline.", t))
        return

    fig_sw = build_forensic_swimlane_chart(timeline, t)
    if fig_sw is not None:
        st.plotly_chart(fig_sw, use_container_width=True, theme=None, config={"displayModeBar": False})

    kinds = sorted(timeline["kind"].unique().tolist())
    sel_kinds = st.pills("Event Stream Filter", kinds, selection_mode="multi", default=kinds)
    view = timeline[timeline["kind"].isin(sel_kinds or kinds)]
    st.dataframe(view, use_container_width=True, height=340, hide_index=True)

    st.download_button(
        "Export Timeline CSV",
        view.to_csv(index=False).encode("utf-8"),
        "forensic_timeline.csv",
        "text/csv",
    )

    if incidents:
        st.markdown("#### Temporal Correlation Clusters")
        st.dataframe(pd.DataFrame([i.to_dict() for i in incidents]), use_container_width=True, hide_index=True)


def _render_evidence_management(evidence_mgr: EvidenceManager, manifest: list[dict], t: ThemeTokens) -> None:
    st.html(
        f"""
        <div class="tc-panel">
          <div class="tc-panel-title">Immutable Evidence Preservation Vault</div>
          <div style="font-size:0.82rem;color:{t.text_secondary};">
            Uploaded evidence files are copied into <code>evidence/preserved/</code> without overwriting originals and indexed in <code>evidence/manifest.json</code> with SHA-256 digests. Hashing supports post-acquisition integrity verification; it does not replace legal chain of custody.
          </div>
        </div>
        """
    )
    if manifest:
        st.dataframe(
            pd.DataFrame(manifest),
            use_container_width=True,
            hide_index=True,
            column_config={"file_size": st.column_config.NumberColumn("Bytes", format="%d")},
        )
    else:
        st.html(render_empty_state_svg("Evidence Vault Empty", "Switch to 'Upload Custom Evidence' in the sidebar to ingest and preserve files.", t))


def _render_integrity_verification(evidence_mgr: EvidenceManager, manifest: list[dict], t: ThemeTokens) -> None:
    if not manifest:
        st.html(render_empty_state_svg("No Preserved Files to Verify", "Preserve at least one uploaded evidence file first to verify SHA-256 integrity.", t))
        return

    c1, c2 = st.columns([1, 2.5])
    with c1:
        if st.button("Verify All SHA-256 Digests", type="primary", use_container_width=True):
            with st.status("Recomputing SHA-256 digests across preserved files...", expanded=False) as status:
                results = evidence_mgr.verify_all()
                st.session_state["last_verify_results"] = results
                mismatches = sum(1 for r in results if r.get("integrity_status") != "VERIFIED")
                status.update(
                    label=f"Verification complete ({len(results) - mismatches}/{len(results)} VERIFIED)",
                    state="complete" if mismatches == 0 else "error",
                )
            st.toast("Integrity audit completed.", icon="🛡️")

    results = st.session_state.get("last_verify_results", manifest)
    df = pd.DataFrame(results)
    cols = [c for c in ["evidence_id", "original_filename", "sha256", "integrity_status", "last_verified_at"] if c in df.columns]
    st.dataframe(df[cols], use_container_width=True, hide_index=True)


def _render_reports(
    *,
    case_id: str,
    case_name: str,
    analysis_scope: str,
    findings: list[Finding],
    timeline: pd.DataFrame,
    traffic: pd.DataFrame,
    events: pd.DataFrame,
    bundle: PcapAnalysisBundle | None,
    incidents: list,
    evidence_mgr: EvidenceManager,
    session_evidence_ids: list[str],
    t: ThemeTokens,
) -> None:
    analyst_notes = st.text_area(
        "Analyst Interpretation & Executive Notes",
        placeholder="Summarize lab conditions, corroborating logs, or false-positive exclusions...",
        height=110,
    )

    manifest = evidence_mgr.load_manifest()
    ev_inv = [m for m in manifest if m.get("evidence_id") in session_evidence_ids] if session_evidence_ids else manifest[-5:]
    proto_sum = bundle.classification_summary if bundle is not None else {}
    corr_dicts = [i.to_dict() for i in incidents]

    if st.button("Compile & Export Reports (PDF · HTML · JSON)", type="primary"):
        with st.status("Compiling multi-format forensic dossier...", expanded=False) as status:
            ts_slug = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            out_dir = evidence_mgr.reports_dir
            pdf_path = export_pdf(
                out_dir / f"{case_id}_{ts_slug}.pdf",
                findings,
                timeline,
                len(traffic),
                len(events),
                case_name=case_name,
                case_id=case_id,
                analysis_scope=analysis_scope,
                evidence_inventory=ev_inv,
                protocol_summary=proto_sum,
                correlated_incidents=corr_dicts,
                analyst_notes=analyst_notes,
            )
            html_path = export_html(
                out_dir / f"{case_id}_{ts_slug}.html",
                findings,
                timeline,
                len(traffic),
                len(events),
                case_name=case_name,
                case_id=case_id,
                analysis_scope=analysis_scope,
                evidence_inventory=ev_inv,
                protocol_summary=proto_sum,
                correlated_incidents=corr_dicts,
                analyst_notes=analyst_notes,
            )
            json_path = export_json(
                out_dir / f"{case_id}_{ts_slug}.json",
                findings,
                len(traffic),
                len(events),
                case_name=case_name,
                case_id=case_id,
                analysis_scope=analysis_scope,
                evidence_inventory=ev_inv,
                protocol_summary=proto_sum,
                correlated_incidents=corr_dicts,
                timeline=timeline,
                analyst_notes=analyst_notes,
            )
            summary = generate_case_summary(findings, len(traffic), len(events))
            evidence_mgr.record_analysis_run(case_id, case_name, summary, session_evidence_ids)
            st.session_state["generated_reports"] = {
                "pdf": (pdf_path.name, pdf_path.read_bytes()),
                "html": (html_path.name, html_path.read_bytes()),
                "json": (json_path.name, json_path.read_bytes()),
            }
            status.update(label="Reports compiled & analysis run logged.", state="complete")
        st.toast("PDF, HTML, and JSON reports ready for download.", icon="📄")

    gen = st.session_state.get("generated_reports")
    if gen:
        c1, c2, c3 = st.columns(3)
        c1.download_button("Download PDF Report", gen["pdf"][1], gen["pdf"][0], "application/pdf", use_container_width=True)
        c2.download_button("Download HTML Dossier", gen["html"][1], gen["html"][0], "text/html", use_container_width=True)
        c3.download_button("Download JSON Bundle", gen["json"][1], gen["json"][0], "application/json", use_container_width=True)


def _render_system_config(config: DetectionConfig, config_path: Path, t: ThemeTokens) -> None:
    tshark_bin = find_tshark() or "Not found (Scapy fallback active)"
    st.html(
        f"""
        <div class="tc-panel">
          <div class="tc-panel-title">Deterministic Engine Diagnostics</div>
          <div style="display:flex;flex-wrap:wrap;gap:10px;margin-top:6px;">
            <span class="tc-pill">Config: {html.escape(config_path.name)}</span>
            <span class="tc-pill tc-pill-ok">TShark: {html.escape(tshark_bin)}</span>
            <span class="tc-pill">Rules Active: 10 (NET-001..003, LOG-001, 5G-001..006)</span>
          </div>
        </div>
        """
    )

    c1, c2 = st.columns(2)
    with c1:
        syn_thr = st.number_input("NET-001 · TCP SYN burst threshold", min_value=2, max_value=1000, value=config.net_001_syn_threshold)
        mtu_thr = st.number_input("NET-003 · Near-MTU byte threshold", min_value=500, max_value=9000, value=config.net_003_mtu_threshold)
        large_cnt = st.number_input("NET-003 · Minimum large packet count", min_value=2, max_value=1000, value=config.net_003_min_large_packets)
        per_src = st.checkbox("NET-003 · Evaluate per source IP", value=config.net_003_per_source)
    with c2:
        teid_thr = st.number_input("5G-002 · Unique GTP-U TEID threshold", min_value=2, max_value=500, value=config.fiveg_002_gtpu_unique_teid_threshold)
        abort_thr = st.number_input("5G-003 · SCTP ABORT chunk threshold", min_value=1, max_value=100, value=config.fiveg_003_sctp_abort_threshold)
        ngap_thr = st.number_input("5G-004 · NGAP ErrorIndication threshold", min_value=1, max_value=100, value=config.fiveg_004_ngap_error_threshold)
        corr_win = st.number_input("Correlation · Time window (seconds)", min_value=5, max_value=3600, value=config.correlation_window_seconds)

    if st.button("Review & Save Thresholds", type="primary"):
        _confirm_save_config_dialog(
            config_path,
            config,
            {
                "net_001_syn_threshold": int(syn_thr),
                "net_003_mtu_threshold": int(mtu_thr),
                "net_003_min_large_packets": int(large_cnt),
                "net_003_per_source": bool(per_src),
                "fiveg_002_gtpu_unique_teid_threshold": int(teid_thr),
                "fiveg_003_sctp_abort_threshold": int(abort_thr),
                "fiveg_004_ngap_error_threshold": int(ngap_thr),
                "correlation_window_seconds": int(corr_win),
            },
        )
