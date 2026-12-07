/* TraceCore 5G — Spatial Brutalist Signal Intelligence SPA Controller */
(function () {
  let STATE = null;
  let activeView = "overview";
  let activeTelTab = "matrix";
  let pendingConfig = null;

  function esc(v) {
    return String(v ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function toast(msg) {
    const stack = document.getElementById("tc-toasts");
    if (!stack) return;
    const node = document.createElement("div");
    node.className = "tc-toast";
    node.textContent = msg;
    stack.appendChild(node);
    setTimeout(() => node.remove(), 3600);
  }

  function sevBadge(sev) {
    const s = String(sev || "low").toLowerCase();
    const cls = ["critical", "high", "medium", "low"].includes(s) ? `sev-${s}` : "sev-low";
    return `<span class="sev-badge ${cls}">${esc(s)}</span>`;
  }

  function renderTable(containerId, columns, rows, emptyMsg, rowClickFn) {
    const el = document.getElementById(containerId);
    if (!el) return;
    if (!rows || !rows.length) {
      el.innerHTML = `<div class="mono" style="padding:18px;font-size:0.77rem;color:var(--text-muted);text-align:center;">${esc(emptyMsg)}</div>`;
      return;
    }
    const thead = columns.map((c) => `<th>${esc(c.label)}</th>`).join("");
    const tbody = rows
      .map((r, idx) => {
        const tds = columns
          .map((c) => {
            const val = c.render ? c.render(r) : esc(r[c.key] ?? "");
            const cls = c.mono ? ' class="mono"' : "";
            return `<td${cls}>${val}</td>`;
          })
          .join("");
        const clickable = rowClickFn ? ' class="is-clickable"' : "";
        return `<tr data-row-idx="${idx}"${clickable}>${tds}</tr>`;
      })
      .join("");
    el.innerHTML = `<table class="tc-table"><thead><tr>${thead}</tr></thead><tbody>${tbody}</tbody></table>`;

    if (rowClickFn) {
      el.querySelectorAll("tbody tr").forEach((tr) => {
        tr.addEventListener("click", () => {
          const i = Number(tr.getAttribute("data-row-idx"));
          rowClickFn(rows[i]);
        });
      });
    }
  }

  // ==================== NAVIGATION & DRAWER ====================
  function setView(viewName) {
    activeView = viewName;
    document.querySelectorAll(".tc-view").forEach((v) => v.classList.add("hidden"));
    const target = document.getElementById(`view-${viewName}`);
    if (target) target.classList.remove("hidden");

    document.querySelectorAll(".tc-rail-item, .tc-drawer-btn").forEach((btn) => {
      btn.classList.toggle("is-active", btn.getAttribute("data-view") === viewName);
    });

    if (STATE) {
      requestAnimationFrame(() => {
        window.TraceCoreCharts.renderAll(STATE);
        window.TraceCoreCharts.resizeAll();
      });
    }
  }

  function setTelTab(tabName) {
    activeTelTab = tabName;
    document.querySelectorAll(".tc-tab-btn").forEach((b) => {
      b.classList.toggle("is-active", b.getAttribute("data-tel-tab") === tabName);
    });
    document.querySelectorAll(".tel-pane").forEach((p) => p.classList.add("hidden"));
    const pane = document.getElementById(`tel-pane-${tabName}`);
    if (pane) pane.classList.remove("hidden");
    requestAnimationFrame(() => window.TraceCoreCharts.resizeAll());
  }

  function toggleDrawer(force) {
    const drawer = document.getElementById("tc-drawer");
    const btn = document.getElementById("tc-drawer-toggle");
    if (!drawer || !btn) return;
    const isOpen = typeof force === "boolean" ? force : !drawer.classList.contains("is-open");
    drawer.classList.toggle("is-open", isOpen);
    document.body.classList.toggle("drawer-open", isOpen);
    btn.setAttribute("aria-expanded", String(isOpen));
    setTimeout(() => window.TraceCoreCharts.resizeAll(), 275);
  }

  // ==================== RENDER ENTIRE STATE ====================
  function renderAll(state) {
    STATE = state;
    const c = state.case || {};
    const m = state.metrics || {};
    const d = state.diagnostics || {};
    const sums = state.summaries || {};

    // Header status indicators
    const tText = document.getElementById("hdr-tshark-text");
    const tPill = document.getElementById("hdr-tshark-pill");
    if (tText) tText.textContent = d.tshark_active ? "TSHARK 4.4 ACTIVE" : "SCAPY FALLBACK";
    if (tPill) tPill.classList.toggle("is-live", !!d.tshark_active);

    const prov = document.getElementById("hdr-provenance-pill");
    const ovProv = document.getElementById("ov-provenance-badge");
    if (prov) prov.textContent = c.provenance || "SYNTHETIC LAB";
    if (ovProv) ovProv.textContent = c.provenance || "SYNTHETIC LAB";

    const casePill = document.getElementById("hdr-case-pill");
    if (casePill) casePill.textContent = c.case_id || "CASE-5G-001";

    // Sidebar / Drawer inputs & badges
    const dsSel = document.getElementById("sel-dataset");
    if (dsSel && c.dataset_mode) dsSel.value = c.dataset_mode;
    const idInp = document.getElementById("inp-case-id");
    const nameInp = document.getElementById("inp-case-name");
    const scopeInp = document.getElementById("inp-case-scope");
    if (idInp) idInp.value = c.case_id || "";
    if (nameInp) nameInp.value = c.case_name || "";
    if (scopeInp) scopeInp.value = c.analysis_scope || "";

    const badgeFindings = document.getElementById("rail-badge-findings");
    if (badgeFindings) {
      badgeFindings.textContent = m.total_findings || 0;
      badgeFindings.classList.toggle("is-zero", (m.total_findings || 0) === 0);
    }
    const badgeVault = document.getElementById("rail-badge-vault");
    if (badgeVault) {
      badgeVault.textContent = m.evidence_files || 0;
      badgeVault.classList.toggle("is-zero", (m.evidence_files || 0) === 0);
    }

    document.getElementById("drw-cnt-pkts").textContent = m.total_packets || 0;
    document.getElementById("drw-cnt-5g").textContent = state.classification?.fiveg_related_packets || 0;
    document.getElementById("drw-cnt-alerts").textContent = m.total_findings || 0;
    document.getElementById("drw-cnt-tl").textContent = (state.timeline || []).length;
    document.getElementById("drw-cnt-ev").textContent = m.evidence_files || 0;

    // Overview KPIs & Topology
    document.getElementById("ov-subtitle").textContent = `${c.case_name || "Investigation"} — ${c.analysis_scope || ""}`;
    document.getElementById("kpi-findings").textContent = m.total_findings || 0;
    document.getElementById("kpi-high-crit-badge").textContent = `${m.high_critical || 0} HIGH/CRIT`;
    document.getElementById("kpi-packets").textContent = m.total_packets || 0;
    document.getElementById("kpi-endpoints").textContent = `${m.unique_endpoints || 0} unique endpoints`;
    document.getElementById("kpi-5g-share").textContent = `${m.fiveg_ratio_pct || 0}%`;
    document.getElementById("kpi-5g-msgs").textContent = `${state.classification?.parsed_5g_messages || 0} dissected 5G msgs`;
    document.getElementById("kpi-events").textContent = m.total_events || 0;
    document.getElementById("kpi-vault").textContent = `${m.verified_evidence || 0}/${m.evidence_files || 0}`;

    window.TraceCoreTopo.render(state);

    // Correlated Incidents on Overview
    const inc = state.incidents || [];
    document.getElementById("ov-corr-count").textContent = `${inc.length} CLUSTERS`;
    renderTable(
      "ov-incidents-container",
      [
        { key: "incident_id", label: "ID", mono: true },
        { key: "severity", label: "Severity", render: (r) => sevBadge(r.severity) },
        { key: "rule_ids", label: "Correlated Rules", mono: true },
        { key: "supporting_events", label: "Events", mono: true },
        { key: "summary", label: "Summary" },
      ],
      inc,
      "No multi-event temporal correlation clusters identified."
    );

    // Telemetry sub-views
    populateTelemetryFilters(state);
    renderFilteredTrafficTable();
    renderGtpuPane(state, sums.gtpu || {});
    renderSignallingPane(state, sums);
    renderLabPane(state);

    // Threat Forensics Findings table
    renderFilteredFindingsTable();

    // Timeline table
    renderFilteredTimelineTable();

    // Vault Manifest & History
    renderTable(
      "vault-manifest-table",
      [
        { key: "evidence_id", label: "Evidence ID", mono: true },
        { key: "original_filename", label: "Filename" },
        { key: "file_type", label: "Type", mono: true },
        { key: "file_size", label: "Bytes", mono: true },
        { key: "sha256", label: "SHA-256 Digest", mono: true },
        {
          key: "integrity_status",
          label: "Integrity",
          render: (r) =>
            r.integrity_status === "VERIFIED"
              ? `<span class="sev-badge sev-ok">VERIFIED</span>`
              : `<span class="sev-badge sev-critical">${esc(r.integrity_status)}</span>`,
        },
        { key: "last_verified_at", label: "Verified UTC", mono: true },
      ],
      state.evidence_manifest || [],
      "No preserved evidence files yet. Use the upload panel above to acquire and preserve evidence."
    );

    renderTable(
      "vault-history-table",
      [
        { key: "run_id", label: "Run ID", mono: true },
        { key: "case_id", label: "Case", mono: true },
        { key: "case_name", label: "Title" },
        { key: "packets_analysed", label: "Packets", mono: true },
        { key: "findings_total", label: "Findings", mono: true },
        { key: "timestamp_utc", label: "Compiled UTC", mono: true },
      ],
      state.analysis_history || [],
      "No analysis runs recorded yet. Compile a dossier above to persist a reproducible record."
    );

    // Render report download buttons if any
    const dlBox = document.getElementById("report-download-links");
    if (dlBox) {
      dlBox.innerHTML = (state.last_reports || [])
        .map(
          (r) =>
            `<a class="tc-btn tc-btn-cyan tc-btn-sm" href="${esc(r.url)}" download="${esc(r.filename)}">Download ${esc(r.format)}</a>`
        )
        .join("");
    }

    // Config values & diagnostics
    populateConfigPane(state);

    // Render ECharts
    requestAnimationFrame(() => window.TraceCoreCharts.renderAll(state));
  }

  function populateTelemetryFilters(state) {
    const sel = document.getElementById("flt-tel-proto");
    if (!sel) return;
    const prev = sel.value || "ALL";
    const protos = Array.from(new Set((state.traffic || []).map((p) => p.protocol).filter(Boolean))).sort();
    sel.innerHTML = `<option value="ALL">All Protocols</option>` + protos.map((p) => `<option value="${esc(p)}">${esc(p)}</option>`).join("");
    sel.value = protos.includes(prev) ? prev : "ALL";
  }

  function renderFilteredTrafficTable() {
    if (!STATE) return;
    const proto = document.getElementById("flt-tel-proto")?.value || "ALL";
    const q = (document.getElementById("flt-tel-ip")?.value || "").trim().toLowerCase();
    const rows = (STATE.traffic || []).filter((p) => {
      if (proto !== "ALL" && p.protocol !== proto) return false;
      if (q) {
        const hay = `${p.src_ip} ${p.dst_ip} ${p.src_port} ${p.dst_port} ${p.protocol}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    renderTable(
      "tel-traffic-table",
      [
        { key: "timestamp", label: "Timestamp (UTC)", mono: true },
        { key: "protocol", label: "Proto", render: (r) => `<span class="panel-tag">${esc(r.protocol)}</span>` },
        { key: "src_ip", label: "Source IP", mono: true },
        { key: "src_port", label: "SPort", mono: true },
        { key: "dst_ip", label: "Destination IP", mono: true },
        { key: "dst_port", label: "DPort", mono: true },
        { key: "packet_length", label: "Length (B)", mono: true },
        { key: "flags", label: "Flags", mono: true },
      ],
      rows,
      "No matching packet records."
    );
  }

  function renderGtpuPane(state, gtpuSum) {
    const kpiBox = document.getElementById("gtpu-kpis");
    if (kpiBox) {
      kpiBox.innerHTML = `
        <div class="kpi-chip"><div class="kpi-label">GTP-U PACKETS</div><div class="kpi-val">${gtpuSum.total_packets || 0}</div><div class="kpi-sub">UDP 2152</div></div>
        <div class="kpi-chip"><div class="kpi-label">UNIQUE TEIDS</div><div class="kpi-val" style="color:var(--lavender);">${gtpuSum.unique_teids || 0}</div><div class="kpi-sub">Tunnel IDs</div></div>
        <div class="kpi-chip"><div class="kpi-label">ZERO-TEID G-PDUS</div><div class="kpi-val" style="color:${(gtpuSum.zero_teid_gpdu || 0) > 0 ? "var(--crimson)" : "var(--emerald)"};">${gtpuSum.zero_teid_gpdu || 0}</div><div class="kpi-sub">Rule 5G-001</div></div>
        <div class="kpi-chip"><div class="kpi-label">MALFORMED HEADERS</div><div class="kpi-val" style="color:${(gtpuSum.malformed_count || 0) > 0 ? "var(--amber)" : "var(--emerald)"};">${gtpuSum.malformed_count || 0}</div><div class="kpi-sub">&lt;8B / bad version</div></div>
      `;
    }
    renderTable(
      "gtpu-endpoints-table",
      [
        { key: "src_ip", label: "Src IP", mono: true },
        { key: "dst_ip", label: "Dst IP", mono: true },
        { key: "teid", label: "TEID", mono: true },
        { key: "packet_count", label: "Packets", mono: true },
      ],
      gtpuSum.tunnel_endpoints || [],
      "No GTP-U tunnel endpoints observed."
    );
    renderTable(
      "gtpu-packets-table",
      [
        { key: "packet_index", label: "#", mono: true },
        { key: "timestamp", label: "UTC Time", mono: true },
        { key: "src_ip", label: "Outer Src", mono: true },
        { key: "dst_ip", label: "Outer Dst", mono: true },
        { key: "teid", label: "TEID", mono: true },
        { key: "message_type_name", label: "Message Type" },
        { key: "inner_src_ip", label: "Inner Src", mono: true },
        { key: "inner_dst_ip", label: "Inner Dst", mono: true },
        { key: "anomaly_note", label: "Anomaly Notes" },
      ],
      state.gtpu || [],
      "No GTP-U packets in active capture."
    );
  }

  function renderSignallingPane(state, sums) {
    const sctp = sums.sctp || {};
    const ngap = sums.ngap || {};
    const nas = sums.nas || {};
    const kpiBox = document.getElementById("sig-kpis");
    if (kpiBox) {
      kpiBox.innerHTML = `
        <div class="kpi-chip"><div class="kpi-label">SCTP FRAMES</div><div class="kpi-val">${sctp.total_packets || 0}</div><div class="kpi-sub">${sctp.ngap_related_packets || 0} NGAP PPID=60</div></div>
        <div class="kpi-chip"><div class="kpi-label">SCTP ABORTS</div><div class="kpi-val" style="color:${(sctp.abort_count || 0) > 0 ? "var(--amber)" : "var(--emerald)"};">${sctp.abort_count || 0}</div><div class="kpi-sub">Rule 5G-003</div></div>
        <div class="kpi-chip"><div class="kpi-label">NGAP PROCEDURES</div><div class="kpi-val" style="color:var(--cyan);">${ngap.total_messages || 0}</div><div class="kpi-sub">${ngap.error_indications || 0} ErrorIndication(s)</div></div>
        <div class="kpi-chip"><div class="kpi-label">NAS-5GS MESSAGES</div><div class="kpi-val" style="color:var(--lavender);">${nas.total_messages || 0}</div><div class="kpi-sub">${nas.encrypted_count || 0} ciphered / unavailable</div></div>
      `;
    }
    renderTable(
      "sig-ngap-table",
      [
        { key: "packet_index", label: "#", mono: true },
        { key: "timestamp", label: "UTC Time", mono: true },
        { key: "src_ip", label: "Src IP", mono: true },
        { key: "dst_ip", label: "Dst IP", mono: true },
        { key: "procedure_name", label: "NGAP Procedure", mono: true },
        { key: "pdu_type", label: "PDU Type" },
        { key: "dissector", label: "Dissector", mono: true },
      ],
      state.ngap || [],
      "No NGAP signalling messages dissected."
    );
    renderTable(
      "sig-sctp-table",
      [
        { key: "packet_index", label: "#", mono: true },
        { key: "src_ip", label: "Src IP", mono: true },
        { key: "dst_ip", label: "Dst IP", mono: true },
        { key: "chunk_types", label: "Chunks", mono: true },
        { key: "ppid", label: "PPID", mono: true },
      ],
      state.sctp || [],
      "No SCTP frames observed."
    );
    renderTable(
      "sig-nas-table",
      [
        { key: "packet_index", label: "#", mono: true },
        { key: "message_name", label: "NAS Message" },
        { key: "security_header_type", label: "Security Header" },
        { key: "is_encrypted", label: "Encrypted", mono: true },
      ],
      state.nas || [],
      "No NAS-5GS messages dissected."
    );
  }

  function renderLabPane(state) {
    const d = state.diagnostics || {};
    const statusEl = document.getElementById("lab-status-copy");
    if (statusEl) {
      statusEl.innerHTML = `WSL2 available: <span class="mono">${d.wsl_available ? "YES" : "NO"}</span> · Docker available: <span class="mono">${d.docker_available ? "YES" : "NO"}</span> · Status: <span class="mono">${esc(d.open5gs_status)}</span>`;
    }
    const grid = document.getElementById("lab-configs-grid");
    if (grid) {
      const cfgs = state.lab_configs || {};
      grid.innerHTML = Object.entries(cfgs)
        .map(
          ([path, content]) => `
          <div class="glass-panel">
            <div class="panel-head">
              <div class="panel-title mono" style="font-size:0.80rem;">${esc(path)}</div>
              <span class="panel-tag">YAML</span>
            </div>
            <pre class="mono" style="margin:0;padding:10px;background:rgba(7,9,15,0.75);border:1px solid var(--border-brutal);border-radius:4px;font-size:0.72rem;overflow-x:auto;max-height:240px;color:var(--text-secondary);">${esc(content)}</pre>
          </div>`
        )
        .join("");
    }
  }

  function renderFilteredFindingsTable() {
    if (!STATE) return;
    const sev = document.getElementById("flt-for-sev")?.value || "ALL";
    const q = (document.getElementById("flt-for-q")?.value || "").trim().toLowerCase();
    const rows = (STATE.findings || []).filter((f) => {
      if (sev !== "ALL" && String(f.severity || "").toLowerCase() !== sev) return false;
      if (q) {
        const hay = `${f.rule_id} ${f.title} ${f.description} ${f.source} ${f.observed_value}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    renderTable(
      "findings-table-wrap",
      [
        { key: "rule_id", label: "Rule", mono: true },
        { key: "severity", label: "Severity", render: (r) => sevBadge(r.severity) },
        { key: "confidence", label: "Conf", mono: true },
        { key: "title", label: "Indicator" },
        { key: "source", label: "Source", mono: true },
        { key: "observed_value", label: "Observed", mono: true },
        { key: "timestamp", label: "First Seen UTC", mono: true },
      ],
      rows,
      "No findings match the current filter criteria.",
      openFindingModal
    );
  }

  function renderFilteredTimelineTable() {
    if (!STATE) return;
    const kind = document.getElementById("flt-tl-kind")?.value || "ALL";
    const rows = (STATE.timeline || []).filter((r) => kind === "ALL" || r.kind === kind);
    renderTable(
      "timeline-table-wrap",
      [
        { key: "timestamp", label: "UTC Timestamp", mono: true },
        { key: "kind", label: "Stream", render: (r) => `<span class="panel-tag">${esc(r.kind)}</span>` },
        { key: "severity", label: "Severity", render: (r) => sevBadge(r.severity) },
        { key: "summary", label: "Event Summary" },
        { key: "evidence", label: "Evidence Source", mono: true },
      ],
      rows,
      "No timeline events for selected filter."
    );
  }

  function populateConfigPane(state) {
    const cfg = state.config || {};
    document.getElementById("cfg-syn").value = cfg.net_001_syn_threshold ?? 8;
    document.getElementById("cfg-mtu").value = cfg.net_003_mtu_threshold ?? 1400;
    document.getElementById("cfg-large").value = cfg.net_003_min_large_packets ?? 10;
    document.getElementById("cfg-teid").value = cfg.fiveg_002_gtpu_unique_teid_threshold ?? 5;
    document.getElementById("cfg-abort").value = cfg.fiveg_003_sctp_abort_threshold ?? 3;
    document.getElementById("cfg-ngap").value = cfg.fiveg_004_ngap_error_threshold ?? 2;
    document.getElementById("cfg-nas").value = cfg.fiveg_005_nas_auth_failure_threshold ?? 2;
    document.getElementById("cfg-corr").value = cfg.correlation_window_seconds ?? 60;
    document.getElementById("cfg-persrc").checked = !!cfg.net_003_per_source;

    const d = state.diagnostics || {};
    const diagEl = document.getElementById("cfg-diagnostics-body");
    if (diagEl) {
      diagEl.innerHTML = `
        <div class="kpi-chip"><div class="kpi-label">TSHARK DISSECTOR</div><div class="mono" style="margin-top:4px;color:${d.tshark_active ? "var(--emerald)" : "var(--amber)"};">${esc(d.tshark_path)}</div></div>
        <div class="kpi-chip"><div class="kpi-label">OPEN5GS / UERANSIM LAB</div><div class="mono" style="margin-top:4px;color:var(--text-secondary);">${esc(d.open5gs_status)}</div></div>
        <div class="kpi-chip"><div class="kpi-label">ACTIVE DETECTION RULES</div><div class="mono" style="margin-top:4px;color:var(--cyan);">${d.rules_active || 10} Deterministic Rules (NET-001..003, LOG-001, 5G-001..006)</div></div>
      `;
    }
  }

  // ==================== MODALS ====================
  function openFindingModal(f) {
    document.getElementById("mf-sev").className = `sev-badge sev-${String(f.severity || "low").toLowerCase()}`;
    document.getElementById("mf-sev").textContent = String(f.severity || "low").toUpperCase();
    document.getElementById("mf-rule").textContent = f.rule_id || "";
    document.getElementById("mf-conf").textContent = `CONFIDENCE: ${String(f.confidence || "medium").toUpperCase()}`;
    document.getElementById("mf-title").textContent = f.title || "";
    document.getElementById("mf-desc").textContent = f.description || "";
    document.getElementById("mf-meta-grid").innerHTML = `
      <div class="kpi-chip"><div class="kpi-label">TRIGGER CONDITION</div><div class="mono" style="font-size:0.75rem;margin-top:4px;">${esc(f.trigger_condition || "-")}</div></div>
      <div class="kpi-chip"><div class="kpi-label">THRESHOLD → OBSERVED</div><div class="mono" style="font-size:0.75rem;margin-top:4px;">${esc(f.threshold || "-")} → ${esc(f.observed_value || "-")}</div></div>
      <div class="kpi-chip"><div class="kpi-label">FIRST / LAST SEEN (UTC)</div><div class="mono" style="font-size:0.75rem;margin-top:4px;">${esc(f.first_seen || f.timestamp)} → ${esc(f.last_seen || f.timestamp)}</div></div>
      <div class="kpi-chip"><div class="kpi-label">EVIDENCE &amp; REFS</div><div class="mono" style="font-size:0.75rem;margin-top:4px;">${esc(f.evidence)} · ${esc(f.matched_refs || "-")}</div></div>
    `;
    document.getElementById("mf-rationale").textContent = f.investigation_rationale || "Requires analyst validation.";
    document.getElementById("mf-fp").textContent = f.false_positive_notes || "Compare against baseline.";
    document.getElementById("mf-limits").innerHTML = `<strong>Analytical Limitation:</strong> ${esc(f.limitations || "Indicator only; does not prove eavesdropping.")}`;
    document.getElementById("modal-finding").classList.add("is-open");
  }

  function runCrossArtifactSearch(query) {
    const out = document.getElementById("ms-results");
    if (!out || !STATE) return;
    const q = query.trim().toLowerCase();
    if (!q) {
      out.innerHTML = `<div class="mono" style="font-size:0.76rem;color:var(--text-muted);">Start typing to search across all Findings, Packets, Log Events, and GTP-U TEIDs...</div>`;
      return;
    }
    const fHits = (STATE.findings || []).filter((f) => JSON.stringify(f).toLowerCase().includes(q));
    const pHits = (STATE.traffic || []).filter((p) => JSON.stringify(p).toLowerCase().includes(q)).slice(0, 25);
    const eHits = (STATE.events || []).filter((e) => JSON.stringify(e).toLowerCase().includes(q)).slice(0, 25);
    const gHits = (STATE.gtpu || []).filter((g) => JSON.stringify(g).toLowerCase().includes(q)).slice(0, 25);

    out.innerHTML = `
      <div class="mono" style="font-size:0.75rem;color:var(--lime);margin-bottom:8px;">
        MATCHES: ${fHits.length} Findings · ${pHits.length} Packets · ${eHits.length} Logs · ${gHits.length} GTP-U
      </div>
      ${fHits.map((f, idx) => `<div class="kpi-chip" style="margin-bottom:6px;cursor:pointer;" data-search-fidx="${idx}">${sevBadge(f.severity)} <b class="mono">${esc(f.rule_id)}</b> ${esc(f.title)} <span class="mono" style="color:var(--cyan);">[${esc(f.source)}]</span></div>`).join("")}
      ${pHits.map((p) => `<div class="mono" style="font-size:0.73rem;padding:5px 8px;border-bottom:1px solid rgba(255,255,255,0.06);">${esc(p.protocol)} ${esc(p.src_ip)}:${esc(p.src_port)} → ${esc(p.dst_ip)}:${esc(p.dst_port)} (${esc(p.packet_length)} B)</div>`).join("")}
      ${gHits.map((g) => `<div class="mono" style="font-size:0.73rem;padding:5px 8px;border-bottom:1px solid rgba(255,255,255,0.06);color:var(--lavender);">GTP-U TEID ${esc(g.teid)} · ${esc(g.src_ip)} → ${esc(g.dst_ip)} (${esc(g.message_type_name)})</div>`).join("")}
      ${eHits.map((e) => `<div class="mono" style="font-size:0.73rem;padding:5px 8px;border-bottom:1px solid rgba(255,255,255,0.06);color:var(--amber);">LOG [${esc(e.source)}] ${esc(e.description)}</div>`).join("")}
    `;
    out.querySelectorAll("[data-search-fidx]").forEach((el) => {
      el.addEventListener("click", () => {
        const f = fHits[Number(el.getAttribute("data-search-fidx"))];
        if (f) {
          document.getElementById("modal-search").classList.remove("is-open");
          openFindingModal(f);
        }
      });
    });
  }

  // ==================== API ACTIONS ====================
  async function fetchState() {
    const res = await fetch("/api/state");
    const data = await res.json();
    renderAll(data);
  }

  async function updateDatasetOrCase(payload) {
    const res = await fetch("/api/dataset", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) return toast(`Error: ${data.error}`);
    renderAll(data);
    toast("Workspace updated.");
  }

  async function uploadEvidence() {
    const fd = new FormData();
    const fPcap = document.getElementById("up-pcap")?.files[0];
    const fTcsv = document.getElementById("up-tcsv")?.files[0];
    const fEcsv = document.getElementById("up-ecsv")?.files[0];
    const fLog = document.getElementById("up-log")?.files[0];
    if (!fPcap && !fTcsv && !fEcsv && !fLog) {
      return toast("Select at least one evidence file to ingest.");
    }
    if (fPcap) fd.append("pcap", fPcap);
    if (fTcsv) fd.append("traffic_csv", fTcsv);
    if (fEcsv) fd.append("event_csv", fEcsv);
    if (fLog) fd.append("log_file", fLog);
    fd.append("preserve", document.getElementById("up-preserve")?.checked ? "true" : "false");

    const res = await fetch("/api/upload", { method: "POST", body: fd });
    const data = await res.json();
    if (!res.ok) return toast(`Ingestion failed: ${data.error}`);
    renderAll(data);
    toast(`Ingested & preserved (${(data.preserved_files || []).length} file(s)).`);
  }

  async function verifyAllEvidence() {
    const res = await fetch("/api/evidence/verify", { method: "POST" });
    const data = await res.json();
    renderAll(data);
    const total = (data.evidence_manifest || []).length;
    const ok = (data.evidence_manifest || []).filter((x) => x.integrity_status === "VERIFIED").length;
    toast(`SHA-256 verification complete: ${ok}/${total} VERIFIED.`);
  }

  async function compileReports() {
    const notes = document.getElementById("inp-analyst-notes")?.value || "";
    const res = await fetch("/api/reports/export", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ analyst_notes: notes }),
    });
    const data = await res.json();
    if (data.state) renderAll(data.state);
    toast("Compiled PDF, HTML & JSON investigation dossier.");
  }

  function reviewConfig() {
    const oldCfg = STATE?.config || {};
    pendingConfig = {
      net_001_syn_threshold: Number(document.getElementById("cfg-syn").value),
      net_003_mtu_threshold: Number(document.getElementById("cfg-mtu").value),
      net_003_min_large_packets: Number(document.getElementById("cfg-large").value),
      fiveg_002_gtpu_unique_teid_threshold: Number(document.getElementById("cfg-teid").value),
      fiveg_003_sctp_abort_threshold: Number(document.getElementById("cfg-abort").value),
      fiveg_004_ngap_error_threshold: Number(document.getElementById("cfg-ngap").value),
      fiveg_005_nas_auth_failure_threshold: Number(document.getElementById("cfg-nas").value),
      correlation_window_seconds: Number(document.getElementById("cfg-corr").value),
      net_003_per_source: document.getElementById("cfg-persrc").checked,
    };
    const diffs = Object.entries(pendingConfig)
      .filter(([k, v]) => oldCfg[k] !== v)
      .map(([k, v]) => `<div class="mono" style="margin-bottom:4px;">${esc(k)}: <span style="color:var(--text-muted);">${esc(oldCfg[k])}</span> → <span style="color:var(--lime);">${esc(v)}</span></div>`);
    document.getElementById("mc-diff").innerHTML = diffs.length
      ? diffs.join("")
      : `<div style="color:var(--text-secondary);">No threshold values changed. Save anyway to re-evaluate?</div>`;
    document.getElementById("modal-confirm-cfg").classList.add("is-open");
  }

  async function applyConfig() {
    if (!pendingConfig) return;
    const res = await fetch("/api/config", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(pendingConfig),
    });
    const data = await res.json();
    document.getElementById("modal-confirm-cfg").classList.remove("is-open");
    renderAll(data);
    toast("Detection thresholds saved & re-evaluated.");
  }

  // ==================== EVENT LISTENERS ====================
  function bindEvents() {
    document.getElementById("tc-drawer-toggle")?.addEventListener("click", () => toggleDrawer());

    document.querySelectorAll(".tc-rail-item, .tc-drawer-btn").forEach((btn) => {
      btn.addEventListener("click", () => setView(btn.getAttribute("data-view")));
    });

    document.querySelectorAll(".tc-tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => setTelTab(btn.getAttribute("data-tel-tab")));
    });

    document.getElementById("sel-dataset")?.addEventListener("change", (e) => {
      updateDatasetOrCase({ dataset_mode: e.target.value });
    });

    document.getElementById("btn-apply-case")?.addEventListener("click", () => {
      updateDatasetOrCase({
        case_id: document.getElementById("inp-case-id").value,
        case_name: document.getElementById("inp-case-name").value,
        analysis_scope: document.getElementById("inp-case-scope").value,
      });
    });

    document.getElementById("btn-quick-ingest")?.addEventListener("click", () => setView("vault"));
    document.getElementById("btn-open-evidence-jump")?.addEventListener("click", () => setView("vault"));
    document.getElementById("btn-quick-export")?.addEventListener("click", () => {
      setView("vault");
      compileReports();
    });

    document.getElementById("flt-tel-proto")?.addEventListener("change", renderFilteredTrafficTable);
    document.getElementById("flt-tel-ip")?.addEventListener("input", renderFilteredTrafficTable);
    document.getElementById("flt-for-sev")?.addEventListener("change", renderFilteredFindingsTable);
    document.getElementById("flt-for-q")?.addEventListener("input", renderFilteredFindingsTable);
    document.getElementById("flt-tl-kind")?.addEventListener("change", renderFilteredTimelineTable);

    document.getElementById("btn-upload-submit")?.addEventListener("click", uploadEvidence);
    document.getElementById("btn-verify-all")?.addEventListener("click", verifyAllEvidence);
    document.getElementById("btn-compile-reports")?.addEventListener("click", compileReports);
    document.getElementById("btn-cfg-review")?.addEventListener("click", reviewConfig);
    document.getElementById("mc-apply")?.addEventListener("click", applyConfig);

    // Modals close (including backdrop click)
    document.querySelectorAll(".tc-modal-backdrop").forEach((bd) => {
      bd.addEventListener("click", (e) => {
        if (e.target === bd) bd.classList.remove("is-open");
      });
    });
    document.getElementById("mf-close")?.addEventListener("click", () => document.getElementById("modal-finding").classList.remove("is-open"));
    document.getElementById("ms-close")?.addEventListener("click", () => document.getElementById("modal-search").classList.remove("is-open"));
    document.getElementById("mc-close")?.addEventListener("click", () => document.getElementById("modal-confirm-cfg").classList.remove("is-open"));
    document.getElementById("mc-cancel")?.addEventListener("click", () => document.getElementById("modal-confirm-cfg").classList.remove("is-open"));

    // Drag & drop visual state on evidence dropzone
    const dz = document.getElementById("dropzone");
    if (dz) {
      dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("is-dragover"); });
      dz.addEventListener("dragleave", () => dz.classList.remove("is-dragover"));
      dz.addEventListener("drop", (e) => {
        e.preventDefault();
        dz.classList.remove("is-dragover");
        const files = e.dataTransfer?.files;
        if (files && files.length) {
          const f = files[0];
          const dt = new DataTransfer();
          dt.items.add(f);
          if (f.name.endsWith(".pcap") || f.name.endsWith(".pcapng")) {
            document.getElementById("up-pcap").files = dt.files;
          } else if (f.name.endsWith(".log") || f.name.endsWith(".txt")) {
            document.getElementById("up-log").files = dt.files;
          } else if (f.name.endsWith(".csv")) {
            document.getElementById("up-tcsv").files = dt.files;
          }
          toast(`Queued ${f.name} — click Ingest & Analyse Evidence.`);
        }
      });
    }

    // Search palette
    const openSearch = () => {
      document.getElementById("modal-search").classList.add("is-open");
      const inp = document.getElementById("ms-input");
      inp.focus();
      runCrossArtifactSearch(inp.value);
    };
    document.getElementById("btn-open-search")?.addEventListener("click", openSearch);
    document.getElementById("ms-input")?.addEventListener("input", (e) => runCrossArtifactSearch(e.target.value));

    window.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        document.querySelectorAll(".tc-modal-backdrop").forEach((m) => m.classList.remove("is-open"));
      } else if (e.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName)) {
        e.preventDefault();
        openSearch();
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    fetchState();
  });
})();
