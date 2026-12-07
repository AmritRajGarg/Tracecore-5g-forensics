"""Custom SVG brand identity, empty states, and live 5G topology infographic."""

from __future__ import annotations

import base64
import html

from dashboard.theme import ThemeTokens


def _svg_data_uri(svg_markup: str) -> str:
    b64 = base64.b64encode(svg_markup.encode("utf-8")).decode("ascii")
    return f"data:image/svg+xml;base64,{b64}"


def render_brand_logo_svg(t: ThemeTokens) -> str:
    """Return crisp geometric hexagonal signal-shield SVG emblem via data URI (DOMPurify-safe)."""
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="34" height="34" viewBox="0 0 36 36" fill="none">'
        f'<path d="M18 2.5L31.5 10.25V25.75L18 33.5L4.5 25.75V10.25L18 2.5Z" '
        f'stroke="{t.accent}" stroke-width="2" fill="{t.bg_elevated}"/>'
        f'<path d="M10.5 19.5H14L16.3 13.5L19.6 22.5L21.8 17H25.5" '
        f'stroke="{t.text_primary}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>'
        f'<circle cx="18" cy="7.5" r="1.8" fill="{t.accent}"/>'
        f'<circle cx="18" cy="28.5" r="1.8" fill="{t.accent_secondary}"/>'
        f"</svg>"
    )
    src = _svg_data_uri(svg)
    return f"""
    <div style="display:flex;align-items:center;gap:10px;padding:4px 0 8px 0;">
      <img src="{src}" width="34" height="34" alt="TraceCore 5G Logo" style="display:block;flex-shrink:0;" />
      <div>
        <div style="font-size:0.96rem;font-weight:700;letter-spacing:-0.02em;color:{t.text_primary};line-height:1.1;">
          TRACECORE <span style="color:{t.accent};">5G</span>
        </div>
        <div style="font-family:'JetBrains Mono',monospace;font-size:0.65rem;color:{t.text_muted};letter-spacing:0.06em;">
          DFIR ENGINE v2.4
        </div>
      </div>
    </div>
    """


def render_empty_state_svg(title: str, subtitle: str, t: ThemeTokens) -> str:
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="44" height="44" viewBox="0 0 48 48" fill="none">'
        f'<rect x="6" y="10" width="36" height="28" rx="4" stroke="{t.border_hover}" stroke-width="2" stroke-dasharray="4 3"/>'
        f'<path d="M15 24H20L22.5 19L25.5 29L28 24H33" stroke="{t.accent}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>'
        f"</svg>"
    )
    src = _svg_data_uri(svg)
    return f"""
    <div class="tc-empty">
      <img src="{src}" width="44" height="44" alt="" style="display:inline-block;margin-bottom:8px;" />
      <div style="font-size:0.95rem;font-weight:600;color:{t.text_primary};margin-bottom:4px;">{html.escape(title)}</div>
      <div style="font-size:0.82rem;color:{t.text_secondary};max-width:520px;margin:0 auto;">{html.escape(subtitle)}</div>
    </div>
    """


def render_5g_topology_infographic(
    *,
    t: ThemeTokens,
    total_packets: int,
    sctp_packets: int,
    ngap_msgs: int,
    nas_msgs: int,
    encrypted_nas: int,
    gtpu_packets: int,
    unique_teids: int,
    zero_teids: int,
    n2_alerts: int,
    n3_alerts: int,
    tshark_active: bool,
) -> str:
    """Self-contained interactive HTML+SVG 5G architecture & interface telemetry diagram (for st.components.v1.html)."""
    n2_color = t.high if n2_alerts > 0 else t.accent
    n3_color = t.critical if n3_alerts > 0 else t.verified
    dissector_label = "TShark 4.4 Dissector Active" if tshark_active else "Scapy PPID Fallback"

    return f"""<!doctype html>
<html>
<head>
<meta charset="utf-8">
<style>
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 0;
    background: transparent;
    font-family: Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    color: {t.text_primary};
  }}
  .card {{
    background: {t.bg_surface};
    border: 1px solid {t.border};
    border-radius: 10px;
    padding: 16px 18px;
  }}
  .hdr {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 10px;
  }}
  .title {{ font-size: 14px; font-weight: 650; color: {t.text_primary}; }}
  .sub {{ font-size: 12px; color: {t.text_secondary}; margin-top: 2px; }}
  .pill {{
    padding: 4px 10px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 600;
    font-family: ui-monospace, Consolas, monospace;
    background: {t.bg_elevated};
    color: {t.accent};
    border: 1px solid {t.border};
  }}
  .node {{ transition: filter 160ms ease; cursor: default; }}
  .node:hover {{ filter: brightness(1.08); }}
  .flow-anim {{
    stroke-dasharray: 6 6;
    animation: flowMove 1.4s linear infinite;
  }}
  @keyframes flowMove {{
    from {{ stroke-dashoffset: 24; }}
    to {{ stroke-dashoffset: 0; }}
  }}
</style>
</head>
<body>
<div class="card">
  <div class="hdr">
    <div>
      <div class="title">5G Control &amp; User-Plane Forensic Topology</div>
      <div class="sub">Live capture telemetry mapped onto 3GPP N2 (SCTP/NGAP/NAS) and N3 (GTP-U) interfaces</div>
    </div>
    <span class="pill">{html.escape(dissector_label)}</span>
  </div>
  <svg viewBox="0 0 960 236" width="100%" height="236" xmlns="http://www.w3.org/2000/svg" style="display:block;">
    <defs>
      <marker id="arrowAccent" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
        <path d="M0,1 L7,4 L0,7 Z" fill="{n2_color}" />
      </marker>
      <marker id="arrowUser" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
        <path d="M0,1 L7,4 L0,7 Z" fill="{n3_color}" />
      </marker>
      <marker id="arrowCore" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
        <path d="M0,1 L7,4 L0,7 Z" fill="{t.border_hover}" />
      </marker>
    </defs>

    <!-- Node 1: UE / RAN -->
    <g class="node">
      <rect x="14" y="64" width="172" height="106" rx="8" fill="{t.bg_elevated}" stroke="{t.border_hover}" stroke-width="1.3"/>
      <text x="28" y="87" fill="{t.text_muted}" font-size="10" font-family="Consolas,monospace">ACCESS / RAN</text>
      <text x="28" y="108" fill="{t.text_primary}" font-size="14" font-weight="700">UE &amp; gNodeB</text>
      <text x="28" y="130" fill="{t.text_secondary}" font-size="11" font-family="Consolas,monospace">Packets: {total_packets}</text>
      <text x="28" y="149" fill="{t.text_muted}" font-size="10.5">UERANSIM / Lab Capture</text>
    </g>

    <!-- Link N2 -->
    <path d="M186 92 C 250 92, 265 46, 336 46" stroke="{n2_color}" stroke-width="2" fill="none" class="flow-anim" marker-end="url(#arrowAccent)"/>
    <rect x="206" y="32" width="122" height="38" rx="6" fill="{t.bg_canvas}" stroke="{n2_color}" stroke-width="1.1"/>
    <text x="267" y="48" text-anchor="middle" fill="{n2_color}" font-size="10" font-weight="700" font-family="Consolas,monospace">N2 · SCTP/38412</text>
    <text x="267" y="63" text-anchor="middle" fill="{t.text_secondary}" font-size="10" font-family="Consolas,monospace">{sctp_packets} pkts · {ngap_msgs} NGAP</text>

    <!-- Link N3 -->
    <path d="M186 142 C 250 142, 265 186, 336 186" stroke="{n3_color}" stroke-width="2" fill="none" class="flow-anim" marker-end="url(#arrowUser)"/>
    <rect x="206" y="160" width="122" height="38" rx="6" fill="{t.bg_canvas}" stroke="{n3_color}" stroke-width="1.1"/>
    <text x="267" y="176" text-anchor="middle" fill="{n3_color}" font-size="10" font-weight="700" font-family="Consolas,monospace">N3 · GTP-U/2152</text>
    <text x="267" y="191" text-anchor="middle" fill="{t.text_secondary}" font-size="10" font-family="Consolas,monospace">{gtpu_packets} pkts · {unique_teids} TEIDs</text>

    <!-- Node 2: AMF / NAS -->
    <g class="node">
      <rect x="342" y="12" width="248" height="94" rx="8" fill="{t.bg_elevated}" stroke="{n2_color}" stroke-width="1.5"/>
      <text x="358" y="34" fill="{n2_color}" font-size="10" font-weight="600" font-family="Consolas,monospace">CONTROL PLANE (N2 / N1)</text>
      <text x="358" y="55" fill="{t.text_primary}" font-size="14" font-weight="700">AMF &amp; NAS-5GS Engine</text>
      <text x="358" y="75" fill="{t.text_secondary}" font-size="11" font-family="Consolas,monospace">NAS: {nas_msgs} ({encrypted_nas} ciphered)</text>
      <text x="358" y="93" fill="{t.high if n2_alerts > 0 else t.verified}" font-size="10.5" font-weight="700" font-family="Consolas,monospace">N2/NAS Alerts: {n2_alerts}</text>
    </g>

    <!-- Node 3: UPF -->
    <g class="node">
      <rect x="342" y="128" width="248" height="94" rx="8" fill="{t.bg_elevated}" stroke="{n3_color}" stroke-width="1.5"/>
      <text x="358" y="150" fill="{n3_color}" font-size="10" font-weight="600" font-family="Consolas,monospace">USER PLANE (N3 / N6)</text>
      <text x="358" y="171" fill="{t.text_primary}" font-size="14" font-weight="700">UPF &amp; GTP-U Tunnels</text>
      <text x="358" y="191" fill="{t.text_secondary}" font-size="11" font-family="Consolas,monospace">TEIDs: {unique_teids} | Zero-TEID: {zero_teids}</text>
      <text x="358" y="209" fill="{t.critical if n3_alerts > 0 else t.verified}" font-size="10.5" font-weight="700" font-family="Consolas,monospace">Tunnel Alerts: {n3_alerts}</text>
    </g>

    <!-- N4 / Core SBI vertical connector -->
    <line x1="466" y1="106" x2="466" y2="128" stroke="{t.border_hover}" stroke-width="1.6" stroke-dasharray="3 3"/>

    <!-- Links to Forensic Pipeline -->
    <path d="M590 58 C 645 58, 650 110, 706 110" stroke="{t.border_hover}" stroke-width="1.6" fill="none" marker-end="url(#arrowCore)"/>
    <path d="M590 175 C 645 175, 650 124, 706 124" stroke="{t.border_hover}" stroke-width="1.6" fill="none" marker-end="url(#arrowCore)"/>

    <!-- Node 4: TraceCore Pipeline -->
    <g class="node">
      <rect x="712" y="52" width="234" height="130" rx="8" fill="{t.bg_elevated}" stroke="{t.accent}" stroke-width="1.5"/>
      <text x="728" y="75" fill="{t.accent}" font-size="10" font-weight="700" font-family="Consolas,monospace">FORENSIC PIPELINE</text>
      <text x="728" y="96" fill="{t.text_primary}" font-size="14" font-weight="700">TraceCore Rules &amp; Vault</text>
      <text x="728" y="118" fill="{t.text_secondary}" font-size="11" font-family="Consolas,monospace">• SHA-256 Manifest</text>
      <text x="728" y="136" fill="{t.text_secondary}" font-size="11" font-family="Consolas,monospace">• 10 Deterministic Rules</text>
      <text x="728" y="154" fill="{t.text_secondary}" font-size="11" font-family="Consolas,monospace">• UTC Correlation Engine</text>
      <text x="728" y="171" fill="{t.text_muted}" font-size="10">No payload decryption</text>
    </g>
  </svg>
</div>
</body>
</html>"""
