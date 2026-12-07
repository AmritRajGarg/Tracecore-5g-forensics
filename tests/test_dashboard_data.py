from pathlib import Path

from dashboard import (
    DARK_THEME,
    LIGHT_THEME,
    SECTIONS,
    WORKSPACES,
    compute_dashboard_metrics,
    get_theme,
    render_brand_logo_svg,
    search_across_artifacts,
)
from dashboard.assets import render_5g_topology_infographic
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
from forensic_engine import analyse_traffic, build_timeline, load_open5gs_log, parse_pcap_bundle


def test_dashboard_metrics_and_workspaces():
    assert len(SECTIONS) == 12
    flattened = [sec for secs in WORKSPACES.values() for sec in secs]
    assert flattened == SECTIONS

    bundle = parse_pcap_bundle(Path("data/sample_5g_lab.pcap"))
    events = load_open5gs_log(Path("data/sample_open5gs_amf.log"))
    findings = analyse_traffic(bundle.traffic, events, bundle=bundle, evidence_name="sample_5g_lab.pcap")

    metrics = compute_dashboard_metrics(bundle.traffic, events, findings, [])
    assert metrics["total_packets"] == len(bundle.traffic)
    assert metrics["total_events"] == len(events)
    assert metrics["total_findings"] == len(findings)
    assert metrics["total_findings"] > 0
    assert metrics["unique_endpoints"] > 0
    assert metrics["fiveg_ratio_pct"] > 0
    assert "GTP-U" in metrics["protocol_counts"]
    assert "SCTP" in metrics["protocol_counts"]


def test_theme_svg_and_charts():
    assert get_theme("Dark") == DARK_THEME
    assert get_theme("Light") == LIGHT_THEME
    assert "svg" in render_brand_logo_svg(DARK_THEME).lower()
    topo_svg = render_5g_topology_infographic(
        t=DARK_THEME,
        total_packets=38,
        sctp_packets=8,
        ngap_msgs=3,
        nas_msgs=1,
        encrypted_nas=0,
        gtpu_packets=7,
        unique_teids=6,
        zero_teids=1,
        n2_alerts=3,
        n3_alerts=2,
        tshark_active=True,
    )
    assert "N2 · SCTP/38412" in topo_svg
    assert "N3 · GTP-U/2152" in topo_svg

    bundle = parse_pcap_bundle(Path("data/sample_5g_lab.pcap"))
    events = load_open5gs_log(Path("data/sample_open5gs_amf.log"))
    findings = analyse_traffic(bundle.traffic, events, bundle=bundle, evidence_name="sample_5g_lab.pcap")
    timeline = build_timeline(bundle.traffic, events, findings, bundle=bundle)
    metrics = compute_dashboard_metrics(bundle.traffic, events, findings, [])

    assert build_traffic_timeline_chart(bundle.traffic, findings, DARK_THEME) is not None
    assert build_severity_donut_chart(metrics, LIGHT_THEME) is not None
    assert build_rule_impact_chart(findings, DARK_THEME) is not None
    assert build_endpoint_sankey_chart(bundle.traffic, DARK_THEME) is not None
    assert build_protocol_source_heatmap(bundle.traffic, LIGHT_THEME) is not None
    assert build_packet_size_histogram(bundle.traffic, 1400, DARK_THEME) is not None
    assert build_gtpu_tunnel_chart(bundle.gtpu, DARK_THEME) is not None
    assert build_forensic_swimlane_chart(timeline, DARK_THEME) is not None


def test_global_cross_artifact_search():
    bundle = parse_pcap_bundle(Path("data/sample_5g_lab.pcap"))
    events = load_open5gs_log(Path("data/sample_open5gs_amf.log"))
    findings = analyse_traffic(bundle.traffic, events, bundle=bundle, evidence_name="sample_5g_lab.pcap")

    hits = search_across_artifacts("10.20.0.99", bundle.traffic, events, findings, bundle)
    assert "Findings" in hits
    assert "Packets" in hits
    assert "Log Events" in hits
    assert "GTP-U Tunnels" in hits
