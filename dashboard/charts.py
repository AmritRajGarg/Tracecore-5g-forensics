"""Interactive Plotly analytical visualizations for TraceCore 5G."""

from __future__ import annotations

from typing import Any

import pandas as pd
import plotly.graph_objects as go

from dashboard.theme import ThemeTokens
from forensic_engine.models import Finding


def _base_layout(t: ThemeTokens, title: str = "", height: int = 310) -> dict[str, Any]:
    return {
        "title": {
            "text": title,
            "font": {"size": 13, "color": t.text_primary, "family": "Inter, sans-serif"},
            "x": 0.01,
            "y": 0.96,
        },
        "height": height,
        "margin": {"l": 46, "r": 20, "t": 48 if title else 18, "b": 56},
        "paper_bgcolor": "rgba(0,0,0,0)",
        "plot_bgcolor": "rgba(0,0,0,0)",
        "font": {"color": t.text_secondary, "family": "Inter, sans-serif", "size": 11},
        "hoverlabel": {
            "bgcolor": t.bg_elevated,
            "bordercolor": t.border_hover,
            "font": {"color": t.text_primary, "family": "JetBrains Mono, monospace", "size": 11},
        },
        "xaxis": {
            "gridcolor": t.grid_color,
            "zeroline": False,
            "linecolor": t.border,
            "tickfont": {"color": t.text_secondary, "size": 10},
        },
        "yaxis": {
            "gridcolor": t.grid_color,
            "zeroline": False,
            "linecolor": t.border,
            "tickfont": {"color": t.text_secondary, "size": 10},
        },
        "legend": {
            "orientation": "h",
            "yanchor": "top",
            "y": -0.22,
            "xanchor": "left",
            "x": 0.0,
            "font": {"color": t.text_secondary, "size": 11},
        },
    }


def build_traffic_timeline_chart(
    traffic: pd.DataFrame, findings: list[Finding], t: ThemeTokens
) -> go.Figure | None:
    if traffic is None or traffic.empty:
        return None
    df = traffic.copy()
    df["_ts"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
    df = df.dropna(subset=["_ts"])
    if df.empty:
        return None

    df["bucket"] = df["_ts"].dt.floor("s")
    grouped = df.groupby(["bucket", "protocol"]).size().reset_index(name="packets")

    palette = {
        "TCP": t.accent,
        "UDP": t.verified,
        "GTP-U": t.accent_secondary,
        "SCTP": t.high,
    }
    fig = go.Figure()
    for proto, sub in grouped.groupby("protocol"):
        fig.add_trace(
            go.Bar(
                x=sub["bucket"],
                y=sub["packets"],
                name=str(proto),
                marker_color=palette.get(str(proto), t.text_muted),
                hovertemplate="<b>%{x}</b><br>" + f"{proto}: " + "%{y} pkts<extra></extra>",
            )
        )

    # Overlay finding markers at their timestamps
    if findings:
        f_pts = []
        max_y = max(int(grouped.groupby("bucket")["packets"].sum().max()), 1)
        for f in findings:
            fts = pd.to_datetime(f.timestamp, errors="coerce", utc=True)
            if pd.notna(fts):
                f_pts.append({"ts": fts.floor("s"), "rule": f.rule_id, "title": f.title, "sev": f.severity})
        if f_pts:
            fdf = pd.DataFrame(f_pts)
            fig.add_trace(
                go.Scatter(
                    x=fdf["ts"],
                    y=[max_y * 1.08] * len(fdf),
                    mode="markers",
                    name="Alert Trigger",
                    marker={"symbol": "diamond", "size": 9, "color": t.critical, "line": {"width": 1, "color": t.bg_surface}},
                    text=fdf.apply(lambda r: f"[{r['rule']}] {r['title']} ({r['sev']})", axis=1),
                    hovertemplate="%{text}<br>%{x}<extra></extra>",
                )
            )

    layout = _base_layout(t, "Packet Telemetry & Alert Triggers Over Time", height=300)
    layout["barmode"] = "stack"
    fig.update_layout(**layout)
    return fig


def build_severity_donut_chart(metrics: dict[str, Any], t: ThemeTokens) -> go.Figure:
    sev_counts = metrics.get("severity_counts", {})
    labels = [k.upper() for k, v in sev_counts.items() if v > 0]
    values = [v for v in sev_counts.values() if v > 0]
    color_map = {"CRITICAL": t.critical, "HIGH": t.high, "MEDIUM": t.medium, "LOW": t.low}

    if not values:
        labels, values = ["CLEAN"], [1]
        colors = [t.verified]
        center_text = "0<br>ALERTS"
    else:
        colors = [color_map.get(lbl, t.accent) for lbl in labels]
        center_text = f"{sum(values)}<br>ALERTS"

    fig = go.Figure(
        data=[
            go.Pie(
                labels=labels,
                values=values,
                hole=0.64,
                marker={"colors": colors, "line": {"color": t.bg_surface, "width": 2}},
                textinfo="value" if values != [1] or labels != ["CLEAN"] else "none",
                textposition="inside",
                insidetextfont={"color": "#FFFFFF", "family": "JetBrains Mono, monospace", "size": 11},
                hovertemplate="<b>%{label}</b>: %{value} finding(s) (%{percent})<extra></extra>",
            )
        ]
    )
    layout = _base_layout(t, "Severity Distribution", height=310)
    layout["margin"] = {"l": 20, "r": 20, "t": 46, "b": 52}
    layout["showlegend"] = values != [1] or labels != ["CLEAN"]
    layout["legend"] = {
        "orientation": "h",
        "yanchor": "top",
        "y": -0.06,
        "xanchor": "center",
        "x": 0.5,
        "font": {"color": t.text_secondary, "size": 11},
    }
    layout["annotations"] = [
        {"text": center_text, "x": 0.5, "y": 0.5, "font": {"size": 14, "color": t.text_primary, "family": "JetBrains Mono, monospace"}, "showarrow": False}
    ]
    fig.update_layout(**layout)
    return fig


def build_rule_impact_chart(findings: list[Finding], t: ThemeTokens) -> go.Figure | None:
    if not findings:
        return None
    sev_color = {"critical": t.critical, "high": t.high, "medium": t.medium, "low": t.low}
    rows = [{"rule": f.rule_id, "sev": f.severity.lower()} for f in findings]
    df = pd.DataFrame(rows)
    grouped = df.groupby("rule").agg(count=("sev", "size"), top_sev=("sev", "first")).reset_index().sort_values("count")

    fig = go.Figure(
        go.Bar(
            x=grouped["count"],
            y=grouped["rule"],
            orientation="h",
            marker_color=[sev_color.get(s, t.accent) for s in grouped["top_sev"]],
            hovertemplate="<b>%{y}</b>: %{x} hit(s)<extra></extra>",
        )
    )
    layout = _base_layout(t, "Triggered Detection Rules", height=280)
    layout["margin"]["l"] = 72
    fig.update_layout(**layout)
    return fig


def build_endpoint_sankey_chart(traffic: pd.DataFrame, t: ThemeTokens) -> go.Figure | None:
    if traffic is None or traffic.empty:
        return None
    df = traffic.copy()
    df = df[(df["src_ip"].astype(str) != "") & (df["dst_ip"].astype(str) != "")]
    if df.empty:
        return None

    top_flows = df.groupby(["src_ip", "protocol", "dst_ip"]).size().reset_index(name="count").nlargest(20, "count")
    src_nodes = [f"SRC: {x}" for x in sorted(top_flows["src_ip"].unique())]
    proto_nodes = [f"PROTO: {x}" for x in sorted(top_flows["protocol"].unique())]
    dst_nodes = [f"DST: {x}" for x in sorted(top_flows["dst_ip"].unique())]
    all_nodes = src_nodes + proto_nodes + dst_nodes
    idx_map = {name: i for i, name in enumerate(all_nodes)}

    sources, targets, values = [], [], []
    for (s, p), grp in top_flows.groupby(["src_ip", "protocol"]):
        sources.append(idx_map[f"SRC: {s}"])
        targets.append(idx_map[f"PROTO: {p}"])
        values.append(int(grp["count"].sum()))
    for (p, d), grp in top_flows.groupby(["protocol", "dst_ip"]):
        sources.append(idx_map[f"PROTO: {p}"])
        targets.append(idx_map[f"DST: {d}"])
        values.append(int(grp["count"].sum()))

    node_colors = (
        [t.accent] * len(src_nodes)
        + [t.accent_secondary] * len(proto_nodes)
        + [t.verified] * len(dst_nodes)
    )
    fig = go.Figure(
        go.Sankey(
            node={"pad": 14, "thickness": 14, "line": {"color": t.border, "width": 1}, "label": all_nodes, "color": node_colors},
            link={"source": sources, "target": targets, "value": values, "color": "rgba(56, 189, 248, 0.22)"},
        )
    )
    fig.update_layout(**_base_layout(t, "Endpoint → Protocol → Destination Flow Topology (Top 20 Flows)", height=340))
    return fig


def build_protocol_source_heatmap(traffic: pd.DataFrame, t: ThemeTokens) -> go.Figure | None:
    if traffic is None or traffic.empty:
        return None
    df = traffic[traffic["src_ip"].astype(str) != ""].copy()
    if df.empty:
        return None
    top_srcs = df["src_ip"].value_counts().head(10).index
    df = df[df["src_ip"].isin(top_srcs)]
    piv = pd.crosstab(df["src_ip"], df["protocol"])

    fig = go.Figure(
        data=go.Heatmap(
            z=piv.values,
            x=[str(c) for c in piv.columns],
            y=[str(i) for i in piv.index],
            colorscale=[[0, t.bg_elevated], [0.5, t.accent], [1.0, t.critical]],
            hovertemplate="Src: <b>%{y}</b><br>Proto: <b>%{x}</b><br>Packets: %{z}<extra></extra>",
        )
    )
    layout = _base_layout(t, "Source Endpoint × Protocol Matrix", height=300)
    layout["margin"]["l"] = 105
    fig.update_layout(**layout)
    return fig


def build_packet_size_histogram(traffic: pd.DataFrame, mtu_threshold: int, t: ThemeTokens) -> go.Figure | None:
    if traffic is None or traffic.empty or "packet_length" not in traffic.columns:
        return None
    fig = go.Figure(
        go.Histogram(
            x=traffic["packet_length"],
            nbinsx=24,
            marker_color=t.accent,
            opacity=0.88,
            hovertemplate="Size ~%{x} B<br>Count: %{y}<extra></extra>",
        )
    )
    fig.add_vline(
        x=mtu_threshold,
        line_dash="dash",
        line_color=t.high,
        annotation_text=f"NET-003 ({mtu_threshold} B)",
        annotation_position="top right",
        annotation_font_color=t.high,
    )
    fig.update_layout(**_base_layout(t, "Packet Size Distribution & Near-MTU Threshold", height=300))
    return fig


def build_gtpu_tunnel_chart(gtpu_df: pd.DataFrame, t: ThemeTokens) -> go.Figure | None:
    if gtpu_df is None or gtpu_df.empty:
        return None
    grp = (
        gtpu_df.groupby(["teid", "message_type_name"])
        .agg(packets=("packet_index", "count"), malformed=("is_malformed", "sum"))
        .reset_index()
    )
    colors = [
        t.critical if (r["teid"] == "0x00000000" or r["malformed"] > 0) else t.accent_secondary
        for _, r in grp.iterrows()
    ]
    fig = go.Figure(
        go.Bar(
            x=grp["teid"],
            y=grp["packets"],
            marker_color=colors,
            text=grp["message_type_name"],
            hovertemplate="<b>TEID %{x}</b><br>Type: %{text}<br>Packets: %{y}<extra></extra>",
        )
    )
    layout = _base_layout(t, "GTP-U TEID Activity & Anomalies (UDP 2152)", height=295)
    layout["xaxis"]["type"] = "category"
    fig.update_layout(**layout)
    return fig


def build_forensic_swimlane_chart(timeline: pd.DataFrame, t: ThemeTokens) -> go.Figure | None:
    if timeline is None or timeline.empty:
        return None
    df = timeline.copy()
    df["_ts"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
    df = df.dropna(subset=["_ts"])
    if df.empty:
        return None

    sev_color = {
        "critical": t.critical,
        "high": t.high,
        "medium": t.medium,
        "low": t.low,
        "info": t.text_muted,
    }
    fig = go.Figure()
    for sev, sub in df.groupby(df["severity"].astype(str).str.lower()):
        fig.add_trace(
            go.Scatter(
                x=sub["_ts"],
                y=sub["kind"],
                mode="markers",
                name=sev.upper(),
                marker={
                    "size": 11 if sev in {"critical", "high"} else 8,
                    "color": sev_color.get(sev, t.accent),
                    "symbol": "diamond" if sev in {"critical", "high"} else "circle",
                    "line": {"width": 1, "color": t.bg_surface},
                },
                text=sub["summary"].astype(str).str.slice(0, 110),
                hovertemplate="<b>%{y}</b><br>%{x}<br>%{text}<extra></extra>",
            )
        )
    layout = _base_layout(t, "UTC Chronological Swimlane (Observed Telemetry vs. Findings)", height=310)
    layout["margin"]["l"] = 125
    fig.update_layout(**layout)
    return fig
