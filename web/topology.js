/* TraceCore 5G — Interactive 5G Network Topology & Real-Data Packet Spectrum */
window.TraceCoreTopo = (function () {
  let selectedNode = "all";

  function esc(v) {
    return String(v ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function buildNodeInfo(state, nodeId) {
    const cls = state.classification || {};
    const sums = state.summaries || {};
    const gtpu = sums.gtpu || {};
    const sctp = sums.sctp || {};
    const ngap = sums.ngap || {};
    const nas = sums.nas || {};
    const findings = state.findings || [];

    const byNode = {
      all: {
        tag: "FULL PIPELINE",
        title: "End-to-End Capture Summary",
        lines: [
          `<b>Total Packets:</b> <span class="mono">${cls.total_packets || 0}</span> · <b>5G Frames:</b> <span class="mono">${cls.fiveg_related_packets || 0}</span>`,
          `<b>Dissected 5G Msgs:</b> <span class="mono">${cls.parsed_5g_messages || 0}</span> · <b>Encrypted NAS:</b> <span class="mono">${cls.encrypted_nas_messages || 0}</span>`,
          `<b>Triggered Findings:</b> <span class="mono">${findings.length}</span> across <span class="mono">${(state.incidents || []).length}</span> correlation cluster(s).`,
        ],
      },
      ran: {
        tag: "UE / gNodeB",
        title: "Simulated Access & RAN Edge",
        lines: [
          `<b>Observed Endpoints:</b> <span class="mono">${state.metrics?.unique_endpoints || 0}</span> unique IP addresses.`,
          `<b>Generic IP Frames:</b> <span class="mono">${cls.generic_ip_packets || 0}</span> · <b>Unclassified:</b> <span class="mono">${cls.unclassified_packets || 0}</span>`,
          `<b>Note:</b> UERANSIM simulates IP/SCTP/GTP-U transport; physical RF air-interface waveforms are outside packet capture scope.`,
        ],
      },
      n2: {
        tag: "N2 · SCTP/NGAP",
        title: "N2 Control-Plane Conduit (Port 38412 / PPID 60)",
        lines: [
          `<b>SCTP Frames:</b> <span class="mono">${sctp.total_packets || 0}</span> · <b>NGAP-Tagged:</b> <span class="mono">${sctp.ngap_related_packets || 0}</span>`,
          `<b>SCTP ABORT Chunks:</b> <span class="mono" style="color:${(sctp.abort_count || 0) > 0 ? "var(--amber)" : "var(--emerald)"}">${sctp.abort_count || 0}</span>`,
          `<b>NGAP ErrorIndications:</b> <span class="mono">${ngap.error_indications || 0}</span>`,
        ],
      },
      amf: {
        tag: "AMF / NAS-5GS",
        title: "5G Core Control & Authentication Plane",
        lines: [
          `<b>NAS-5GS Messages:</b> <span class="mono">${nas.total_messages || 0}</span> (<span class="mono">${nas.encrypted_count || 0}</span> ciphered/unavailable)`,
          `<b>Cleartext Initial NAS:</b> <span class="mono">${nas.cleartext_count || 0}</span>`,
          `<b>Core Log Events:</b> <span class="mono">${(state.events || []).length}</span> (Open5GS / CSV)`,
        ],
      },
      n3: {
        tag: "N3 · GTP-U/2152",
        title: "N3 User-Plane Tunnel Interface (UDP 2152)",
        lines: [
          `<b>GTP-U Packets:</b> <span class="mono">${gtpu.total_packets || 0}</span> · <b>Unique TEIDs:</b> <span class="mono">${gtpu.unique_teids || 0}</span>`,
          `<b>Zero-TEID G-PDUs:</b> <span class="mono" style="color:${(gtpu.zero_teid_gpdu || 0) > 0 ? "var(--crimson)" : "var(--emerald)"}">${gtpu.zero_teid_gpdu || 0}</span>`,
          `<b>Malformed Headers:</b> <span class="mono">${gtpu.malformed_count || 0}</span>`,
        ],
      },
      upf: {
        tag: "UPF / N6 DATA",
        title: "User Plane Function & External Routing",
        lines: [
          `<b>GTP-U Tunnel Endpoints:</b> <span class="mono">${(gtpu.tunnel_endpoints || []).length}</span> active tuple(s)`,
          `<b>Cleartext / Admin Port Hits:</b> <span class="mono">${findings.filter(f => f.rule_id === "NET-002").length}</span>`,
          `<b>Near-MTU Source Bursts:</b> <span class="mono">${findings.filter(f => f.rule_id === "NET-003").length}</span>`,
        ],
      },
      vault: {
        tag: "TRACECORE DFIR",
        title: "Forensic Rules, Correlation & Vault",
        lines: [
          `<b>Active Rules:</b> <span class="mono">10</span> deterministic heuristics (zero ML)`,
          `<b>Preserved Evidence:</b> <span class="mono">${state.metrics?.verified_evidence || 0}/${state.metrics?.evidence_files || 0}</span> SHA-256 verified`,
          `<b>Analysis Runs Logged:</b> <span class="mono">${(state.analysis_history || []).length}</span>`,
        ],
      },
    };
    return byNode[nodeId] || byNode.all;
  }

  function renderInspector(state) {
    const info = buildNodeInfo(state, selectedNode);
    const tagEl = document.getElementById("insp-node-tag");
    const lblEl = document.getElementById("topo-active-node-label");
    const bodyEl = document.getElementById("topo-inspector-body");
    if (tagEl) tagEl.textContent = info.tag;
    if (lblEl) lblEl.textContent = `Selected: ${info.tag}`;
    if (bodyEl) {
      bodyEl.innerHTML = `<div style="font-weight:600;color:var(--text-frost);margin-bottom:6px;">${esc(info.title)}</div>` +
        info.lines.map((l) => `<div style="margin-bottom:4px;">${l}</div>`).join("");
    }
  }

  function renderTopology(state) {
    const el = document.getElementById("topology-container");
    if (!el) return;
    const sums = state.summaries || {};
    const gtpu = sums.gtpu || {};
    const sctp = sums.sctp || {};
    const ngap = sums.ngap || {};
    const nas = sums.nas || {};
    const cls = state.classification || {};
    const findings = state.findings || [];

    const n2Alerts = findings.filter((f) => ["5G-003", "5G-004", "5G-005", "5G-006"].includes(f.rule_id)).length;
    const n3Alerts = findings.filter((f) => ["5G-001", "5G-002"].includes(f.rule_id)).length;
    const n2Stroke = n2Alerts > 0 ? "#F59E0B" : "#22D3EE";
    const n3Stroke = n3Alerts > 0 ? "#F43F5E" : "#10B981";
    const selBorder = (id) => (selectedNode === id ? "#C8FF32" : "rgba(255,255,255,0.22)");

    el.innerHTML = `
      <svg viewBox="0 0 920 265" width="100%" style="min-width:640px;max-height:275px;display:block;" xmlns="http://www.w3.org/2000/svg">
        <defs>
          <marker id="arrN2" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
            <path d="M0,1 L7,4 L0,7 Z" fill="${n2Stroke}" />
          </marker>
          <marker id="arrN3" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
            <path d="M0,1 L7,4 L0,7 Z" fill="${n3Stroke}" />
          </marker>
          <marker id="arrCore" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
            <path d="M0,1 L7,4 L0,7 Z" fill="#B794F4" />
          </marker>
        </defs>

        <!-- Background architectural zones -->
        <rect x="6" y="8" width="194" height="248" rx="8" fill="rgba(255,255,255,0.02)" stroke="rgba(255,255,255,0.08)" stroke-dasharray="4 4"/>
        <text x="18" y="25" fill="#64748B" font-size="9.5" font-family="JetBrains Mono,monospace">01 // RAN EDGE</text>

        <rect x="336" y="8" width="292" height="248" rx="8" fill="rgba(34,211,238,0.02)" stroke="rgba(255,255,255,0.08)" stroke-dasharray="4 4"/>
        <text x="348" y="25" fill="#64748B" font-size="9.5" font-family="JetBrains Mono,monospace">02 // 5G CORE FUNCTIONS</text>

        <rect x="668" y="8" width="246" height="248" rx="8" fill="rgba(200,255,50,0.02)" stroke="rgba(255,255,255,0.08)" stroke-dasharray="4 4"/>
        <text x="680" y="25" fill="#64748B" font-size="9.5" font-family="JetBrains Mono,monospace">03 // DFIR ENGINE</text>

        <!-- Animated Conduits -->
        <path id="path-n2" d="M 186 105 C 245 105, 260 66, 348 66" stroke="${n2Stroke}" stroke-width="2.2" fill="none" class="topo-flow" marker-end="url(#arrN2)" />
        <path id="path-n3" d="M 186 164 C 245 164, 260 198, 348 198" stroke="${n3Stroke}" stroke-width="2.2" fill="none" class="topo-flow" marker-end="url(#arrN3)" />
        <path d="M 612 72 C 645 72, 650 118, 682 118" stroke="#B794F4" stroke-width="1.8" fill="none" class="topo-flow" marker-end="url(#arrCore)" />
        <path d="M 612 198 C 645 198, 650 144, 682 144" stroke="#B794F4" stroke-width="1.8" fill="none" class="topo-flow" marker-end="url(#arrCore)" />

        <!-- Node: UE & gNodeB -->
        <g class="topo-node" data-node="ran">
          <rect x="18" y="74" width="168" height="122" rx="7" fill="rgba(16,22,35,0.9)" stroke="${selBorder("ran")}" stroke-width="1.8"/>
          <text x="31" y="96" fill="#22D3EE" font-size="9.5" font-weight="700" font-family="JetBrains Mono,monospace">UE + gNodeB</text>
          <text x="31" y="117" fill="#F3F6FC" font-size="14" font-weight="700" font-family="Space Grotesk,sans-serif">RAN Access</text>
          <text x="31" y="140" fill="#9AA7BD" font-size="11" font-family="JetBrains Mono,monospace">Total Pkts: ${cls.total_packets || 0}</text>
          <text x="31" y="158" fill="#9AA7BD" font-size="11" font-family="JetBrains Mono,monospace">Generic IP: ${cls.generic_ip_packets || 0}</text>
          <text x="31" y="180" fill="#64748B" font-size="9.5" font-family="JetBrains Mono,monospace">Click to inspect</text>
        </g>

        <!-- Conduit Badge N2 (Clickable) -->
        <g class="topo-node" data-node="n2">
          <rect x="206" y="42" width="124" height="44" rx="5" fill="#090D16" stroke="${selectedNode === "n2" ? "#C8FF32" : n2Stroke}" stroke-width="1.4"/>
          <text x="268" y="59" text-anchor="middle" fill="${n2Stroke}" font-size="10" font-weight="700" font-family="JetBrains Mono,monospace">N2 · SCTP/38412</text>
          <text x="268" y="75" text-anchor="middle" fill="#F3F6FC" font-size="10" font-family="JetBrains Mono,monospace">${sctp.total_packets || 0} SCTP · ${ngap.total_messages || 0} NGAP</text>
        </g>

        <!-- Conduit Badge N3 (Clickable) -->
        <g class="topo-node" data-node="n3">
          <rect x="206" y="176" width="124" height="44" rx="5" fill="#090D16" stroke="${selectedNode === "n3" ? "#C8FF32" : n3Stroke}" stroke-width="1.4"/>
          <text x="268" y="193" text-anchor="middle" fill="${n3Stroke}" font-size="10" font-weight="700" font-family="JetBrains Mono,monospace">N3 · GTP-U/2152</text>
          <text x="268" y="209" text-anchor="middle" fill="#F3F6FC" font-size="10" font-family="JetBrains Mono,monospace">${gtpu.total_packets || 0} pkts · ${gtpu.unique_teids || 0} TEIDs</text>
        </g>

        <!-- Node: AMF + NAS -->
        <g class="topo-node" data-node="amf">
          <rect x="352" y="38" width="260" height="94" rx="7" fill="rgba(16,22,35,0.9)" stroke="${selectedNode === "amf" ? "#C8FF32" : n2Stroke}" stroke-width="1.7"/>
          <text x="366" y="58" fill="${n2Stroke}" font-size="9.5" font-weight="700" font-family="JetBrains Mono,monospace">CONTROL PLANE // N1 + N2</text>
          <text x="366" y="78" fill="#F3F6FC" font-size="14" font-weight="700" font-family="Space Grotesk,sans-serif">AMF · AUSF · UDM · NAS-5GS</text>
          <text x="366" y="99" fill="#9AA7BD" font-size="11" font-family="JetBrains Mono,monospace">NAS: ${nas.total_messages || 0} (${nas.encrypted_count || 0} ciphered)</text>
          <text x="366" y="117" fill="${n2Alerts > 0 ? "#F59E0B" : "#10B981"}" font-size="10.5" font-weight="700" font-family="JetBrains Mono,monospace">N2/NAS Indicators: ${n2Alerts}</text>
        </g>

        <!-- N4/SBI connector -->
        <line x1="482" y1="132" x2="482" y2="152" stroke="#64748B" stroke-width="1.5" stroke-dasharray="3 3"/>

        <!-- Node: UPF -->
        <g class="topo-node" data-node="upf">
          <rect x="352" y="152" width="260" height="94" rx="7" fill="rgba(16,22,35,0.9)" stroke="${selectedNode === "upf" ? "#C8FF32" : n3Stroke}" stroke-width="1.7"/>
          <text x="366" y="172" fill="${n3Stroke}" font-size="9.5" font-weight="700" font-family="JetBrains Mono,monospace">USER PLANE // N3 + N6</text>
          <text x="366" y="192" fill="#F3F6FC" font-size="14" font-weight="700" font-family="Space Grotesk,sans-serif">UPF &amp; Tunnel Switch</text>
          <text x="366" y="213" fill="#9AA7BD" font-size="11" font-family="JetBrains Mono,monospace">Zero-TEID: ${gtpu.zero_teid_gpdu || 0} · Malformed: ${gtpu.malformed_count || 0}</text>
          <text x="366" y="231" fill="${n3Alerts > 0 ? "#F43F5E" : "#10B981"}" font-size="10.5" font-weight="700" font-family="JetBrains Mono,monospace">Tunnel Indicators: ${n3Alerts}</text>
        </g>

        <!-- Node: TraceCore DFIR Engine -->
        <g class="topo-node" data-node="vault">
          <rect x="684" y="52" width="216" height="162" rx="7" fill="rgba(20,27,42,0.95)" stroke="${selectedNode === "vault" ? "#C8FF32" : "#B794F4"}" stroke-width="1.8"/>
          <text x="699" y="74" fill="#C8FF32" font-size="9.5" font-weight="700" font-family="JetBrains Mono,monospace">TRACECORE ENGINE</text>
          <text x="699" y="95" fill="#F3F6FC" font-size="14" font-weight="700" font-family="Space Grotesk,sans-serif">DFIR Rule &amp; Vault</text>
          <text x="699" y="120" fill="#9AA7BD" font-size="11" font-family="JetBrains Mono,monospace">• Findings: ${findings.length}</text>
          <text x="699" y="139" fill="#9AA7BD" font-size="11" font-family="JetBrains Mono,monospace">• Incidents: ${(state.incidents || []).length}</text>
          <text x="699" y="158" fill="#9AA7BD" font-size="11" font-family="JetBrains Mono,monospace">• Vault: ${state.metrics?.verified_evidence || 0}/${state.metrics?.evidence_files || 0} SHA-256</text>
          <text x="699" y="180" fill="#22D3EE" font-size="10" font-family="JetBrains Mono,monospace">TShark: ${state.diagnostics?.tshark_active ? "ACTIVE" : "FALLBACK"}</text>
          <text x="699" y="198" fill="#64748B" font-size="9.5" font-family="JetBrains Mono,monospace">Zero payload decryption</text>
        </g>
      </svg>
    `;

    el.querySelectorAll(".topo-node").forEach((g) => {
      g.addEventListener("click", () => {
        const nid = g.getAttribute("data-node") || "all";
        selectedNode = selectedNode === nid ? "all" : nid;
        renderTopology(state);
        renderInspector(state);
      });
    });

    renderInspector(state);
  }

  function renderWaveform(state) {
    const el = document.getElementById("waveform-container");
    if (!el) return;
    const traffic = state.traffic || [];
    if (!traffic.length) {
      el.innerHTML = `<div class="mono" style="font-size:0.75rem;color:var(--text-muted);padding:10px 0;">No packet records available to plot byte-length spectrum.</div>`;
      return;
    }

    const slice = traffic.slice(0, 64);
    const maxLen = Math.max(...slice.map((r) => Number(r.packet_length) || 64), 1500);
    const w = 900;
    const h = 68;
    const barW = Math.max(4, Math.floor((w - 16) / slice.length) - 2);

    const bars = slice
      .map((pkt, i) => {
        const len = Number(pkt.packet_length) || 0;
        const bh = Math.max(4, Math.round((len / maxLen) * (h - 14)));
        const x = 8 + i * ((w - 16) / slice.length);
        const y = h - 4 - bh;
        const proto = String(pkt.protocol || "").toUpperCase();
        let color = "#22D3EE";
        if (proto === "GTP-U") color = "#B794F4";
        else if (proto === "SCTP") color = "#F59E0B";
        else if (len >= 1400) color = "#C8FF32";
        const tip = `#${i + 1} ${proto} ${pkt.src_ip}->${pkt.dst_ip} (${len} B)`;
        return `<rect x="${x.toFixed(1)}" y="${y}" width="${barW}" height="${bh}" rx="1.5" fill="${color}" fill-opacity="0.88"><title>${esc(tip)}</title></rect>`;
      })
      .join("");

    el.innerHTML = `
      <svg viewBox="0 0 ${w} ${h}" width="100%" height="68" style="display:block;background:rgba(7,9,15,0.55);border:1px solid rgba(255,255,255,0.08);border-radius:4px;">
        <line x1="0" y1="${h - 4}" x2="${w}" y2="${h - 4}" stroke="rgba(255,255,255,0.12)" stroke-width="1"/>
        ${bars}
      </svg>
    `;
  }

  return {
    render(state) {
      renderTopology(state);
      renderWaveform(state);
    },
  };
})();
