/* TraceCore 5G — ECharts Interactive Intelligence Visualizations */
window.TraceCoreCharts = (function () {
  const instances = {};

  function getChart(domId) {
    const el = document.getElementById(domId);
    if (!el || typeof echarts === "undefined") return null;
    if (!instances[domId]) {
      instances[domId] = echarts.init(el, null, { renderer: "canvas" });
    }
    return instances[domId];
  }

  function showEmpty(domId, message) {
    const ch = getChart(domId);
    if (!ch) return;
    ch.clear();
    ch.setOption({
      graphic: {
        type: "text",
        left: "center",
        top: "middle",
        style: {
          text: message,
          fill: "#64748B",
          font: "12px JetBrains Mono, monospace",
        },
      },
    });
  }

  function resizeAll() {
    Object.values(instances).forEach((inst) => {
      try {
        inst.resize();
      } catch (_) {}
    });
  }
  window.addEventListener("resize", resizeAll);

  const PALETTE = {
    TCP: "#22D3EE",
    UDP: "#10B981",
    "GTP-U": "#B794F4",
    SCTP: "#F59E0B",
    OTHER: "#9AA7BD",
    critical: "#F43F5E",
    high: "#F59E0B",
    medium: "#B794F4",
    low: "#22D3EE",
    info: "#64748B",
  };

  function renderTimelineChart(domId, state) {
    const traffic = state.traffic || [];
    const findings = state.findings || [];
    if (!traffic.length) {
      return showEmpty(domId, "NO PACKET TIMESTAMPS AVAILABLE");
    }
    const buckets = {};
    const protosSet = new Set();
    traffic.forEach((p) => {
      const ts = String(p.timestamp || "").slice(0, 19);
      if (!ts) return;
      const proto = String(p.protocol || "OTHER");
      protosSet.add(proto);
      buckets[ts] = buckets[ts] || {};
      buckets[ts][proto] = (buckets[ts][proto] || 0) + 1;
    });
    const xKeys = Object.keys(buckets).sort();
    if (!xKeys.length) return showEmpty(domId, "NO PARSEABLE UTC TIMESTAMPS");

    const series = Array.from(protosSet).map((proto) => ({
      name: proto,
      type: "bar",
      stack: "pkts",
      itemStyle: { color: PALETTE[proto] || "#64748B" },
      data: xKeys.map((k) => buckets[k][proto] || 0),
    }));

    // Alert marker scatter series aligned 1:1 by category index
    const alertPts = [];
    xKeys.forEach((k, idx) => {
      const hitList = findings.filter((f) => String(f.timestamp || "").slice(0, 19) === k);
      if (hitList.length) {
        const tot = Object.values(buckets[k]).reduce((a, b) => a + b, 0);
        alertPts.push({
          value: [idx, tot + 0.75],
          name: hitList.map((h) => `[${h.rule_id}] ${h.title}`).join(", "),
        });
      }
    });

    if (alertPts.length) {
      series.push({
        name: "Alert Trigger",
        type: "scatter",
        symbol: "diamond",
        symbolSize: 12,
        z: 10,
        animation: false,
        itemStyle: { color: "#C8FF32", borderColor: "#07090F", borderWidth: 1.5 },
        data: alertPts,
      });
    }

    const ch = getChart(domId);
    if (!ch) return;
    ch.clear();
    ch.setOption({
      backgroundColor: "transparent",
      tooltip: { trigger: "axis", backgroundColor: "#0F1420", borderColor: "#22D3EE", textStyle: { color: "#F3F6FC", fontFamily: "JetBrains Mono", fontSize: 11 } },
      legend: { bottom: 0, textStyle: { color: "#9AA7BD", fontSize: 11 } },
      grid: { left: 42, right: 16, top: 18, bottom: 50 },
      xAxis: { type: "category", data: xKeys.map((k) => k.replace("T", " ")), axisLabel: { color: "#9AA7BD", fontSize: 10 }, axisLine: { lineStyle: { color: "rgba(255,255,255,0.14)" } } },
      yAxis: { type: "value", splitLine: { lineStyle: { color: "rgba(255,255,255,0.06)" } }, axisLabel: { color: "#9AA7BD", fontSize: 10 } },
      series,
    });
  }

  function renderSeverityChart(domId, state) {
    const sev = state.metrics?.severity_counts || {};
    const data = ["critical", "high", "medium", "low"]
      .filter((k) => (sev[k] || 0) > 0)
      .map((k) => ({ name: k.toUpperCase(), value: sev[k], itemStyle: { color: PALETTE[k] } }));

    const ch = getChart(domId);
    if (!ch) return;
    ch.clear();
    if (!data.length) {
      data.push({ name: "CLEAN BASELINE", value: 1, itemStyle: { color: "#10B981" } });
    }
    ch.setOption({
      backgroundColor: "transparent",
      tooltip: { trigger: "item", backgroundColor: "#0F1420", borderColor: "#22D3EE", textStyle: { color: "#F3F6FC", fontFamily: "JetBrains Mono", fontSize: 11 } },
      legend: { bottom: 0, textStyle: { color: "#9AA7BD", fontSize: 11 } },
      series: [
        {
          type: "pie",
          radius: ["50%", "74%"],
          center: ["50%", "44%"],
          label: { color: "#F3F6FC", fontFamily: "JetBrains Mono", fontSize: 11, formatter: "{b}: {c}" },
          itemStyle: { borderColor: "#090C12", borderWidth: 2 },
          data,
        },
      ],
    });
  }

  function renderSankeyChart(domId, state) {
    const traffic = state.traffic || [];
    if (!traffic.length) return showEmpty(domId, "NO TRAFFIC FLOWS TO MAP");
    const flowCounts = {};
    traffic.forEach((p) => {
      if (!p.src_ip || !p.dst_ip) return;
      const k1 = `SRC:${p.src_ip}|PROTO:${p.protocol}`;
      const k2 = `PROTO:${p.protocol}|DST:${p.dst_ip}`;
      flowCounts[k1] = (flowCounts[k1] || 0) + 1;
      flowCounts[k2] = (flowCounts[k2] || 0) + 1;
    });

    const nodeNames = new Set();
    const links = Object.entries(flowCounts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 28)
      .map(([k, val]) => {
        const [source, target] = k.split("|");
        nodeNames.add(source);
        nodeNames.add(target);
        return { source, target, value: val };
      });
    if (!links.length) return showEmpty(domId, "NO IP FLOWS AVAILABLE");

    const nodes = Array.from(nodeNames).map((name) => ({
      name,
      itemStyle: {
        color: name.startsWith("SRC:") ? "#22D3EE" : name.startsWith("PROTO:") ? "#B794F4" : "#C8FF32",
      },
    }));

    const ch = getChart(domId);
    if (!ch) return;
    ch.clear();
    ch.setOption({
      backgroundColor: "transparent",
      tooltip: { trigger: "item", backgroundColor: "#0F1420", borderColor: "#22D3EE", textStyle: { color: "#F3F6FC", fontFamily: "JetBrains Mono", fontSize: 11 } },
      series: [
        {
          type: "sankey",
          left: 10,
          right: 115,
          top: 12,
          bottom: 14,
          nodeGap: 10,
          data: nodes,
          links,
          label: { color: "#F3F6FC", fontFamily: "JetBrains Mono", fontSize: 10 },
          lineStyle: { color: "gradient", curveness: 0.48, opacity: 0.36 },
        },
      ],
    });
  }

  function renderHeatmap(domId, state) {
    const traffic = state.traffic || [];
    if (!traffic.length) return showEmpty(domId, "NO TRAFFIC RECORDS");
    const srcs = Array.from(new Set(traffic.map((p) => p.src_ip).filter(Boolean))).slice(0, 10);
    const protos = Array.from(new Set(traffic.map((p) => p.protocol).filter(Boolean)));
    const matrix = [];
    let maxV = 1;
    srcs.forEach((s, yi) => {
      protos.forEach((pr, xi) => {
        const c = traffic.filter((p) => p.src_ip === s && p.protocol === pr).length;
        if (c > maxV) maxV = c;
        if (c > 0) matrix.push([xi, yi, c]);
      });
    });

    const ch = getChart(domId);
    if (!ch) return;
    ch.clear();
    ch.setOption({
      backgroundColor: "transparent",
      tooltip: { position: "top", backgroundColor: "#0F1420", borderColor: "#22D3EE", textStyle: { color: "#F3F6FC", fontFamily: "JetBrains Mono", fontSize: 11 } },
      grid: { left: 110, right: 20, top: 18, bottom: 42 },
      xAxis: { type: "category", data: protos, axisLabel: { color: "#9AA7BD", fontSize: 10 } },
      yAxis: { type: "category", data: srcs, axisLabel: { color: "#F3F6FC", fontFamily: "JetBrains Mono", fontSize: 10 } },
      visualMap: { min: 0, max: maxV, show: false, inRange: { color: ["#132238", "#22D3EE", "#C8FF32", "#F43F5E"] } },
      series: [{ type: "heatmap", data: matrix, label: { show: true, color: "#07090F", fontFamily: "JetBrains Mono", fontWeight: 700, fontSize: 10 } }],
    });
  }

  function renderSizeHistogram(domId, state) {
    const traffic = state.traffic || [];
    if (!traffic.length) return showEmpty(domId, "NO PACKET LENGTHS");
    const mtu = state.config?.net_003_mtu_threshold || 1400;
    const bins = ["0-199", "200-599", "600-999", "1000-1399", `>=${mtu}`];
    const counts = [0, 0, 0, 0, 0];
    traffic.forEach((p) => {
      const l = Number(p.packet_length) || 0;
      if (l < 200) counts[0]++;
      else if (l < 600) counts[1]++;
      else if (l < 1000) counts[2]++;
      else if (l < mtu) counts[3]++;
      else counts[4]++;
    });

    const ch = getChart(domId);
    if (!ch) return;
    ch.clear();
    ch.setOption({
      backgroundColor: "transparent",
      tooltip: { trigger: "axis", backgroundColor: "#0F1420", borderColor: "#22D3EE", textStyle: { color: "#F3F6FC", fontFamily: "JetBrains Mono", fontSize: 11 } },
      grid: { left: 42, right: 16, top: 20, bottom: 38 },
      xAxis: { type: "category", data: bins, axisLabel: { color: "#9AA7BD", fontFamily: "JetBrains Mono", fontSize: 10 } },
      yAxis: { type: "value", splitLine: { lineStyle: { color: "rgba(255,255,255,0.06)" } }, axisLabel: { color: "#9AA7BD", fontSize: 10 } },
      series: [
        {
          type: "bar",
          data: counts.map((v, idx) => ({
            value: v,
            itemStyle: { color: idx === 4 ? "#C8FF32" : "#22D3EE" },
          })),
        },
      ],
    });
  }

  function renderGtpuTeidChart(domId, state) {
    const gtpu = state.gtpu || [];
    if (!gtpu.length) return showEmpty(domId, "NO GTP-U PACKETS IN ACTIVE CAPTURE");
    const map = {};
    gtpu.forEach((r) => {
      const t = String(r.teid || "MALFORMED");
      if (!map[t]) map[t] = { count: 0, anom: false };
      map[t].count++;
      if (t === "0x00000000" || r.is_malformed) map[t].anom = true;
    });
    const keys = Object.keys(map);
    const ch = getChart(domId);
    if (!ch) return;
    ch.clear();
    ch.setOption({
      backgroundColor: "transparent",
      tooltip: { trigger: "axis", backgroundColor: "#0F1420", borderColor: "#22D3EE", textStyle: { color: "#F3F6FC", fontFamily: "JetBrains Mono", fontSize: 11 } },
      grid: { left: 42, right: 16, top: 20, bottom: 52 },
      xAxis: { type: "category", data: keys, axisLabel: { color: "#F3F6FC", fontFamily: "JetBrains Mono", fontSize: 10, rotate: 18 } },
      yAxis: { type: "value", splitLine: { lineStyle: { color: "rgba(255,255,255,0.06)" } }, axisLabel: { color: "#9AA7BD", fontSize: 10 } },
      series: [
        {
          type: "bar",
          data: keys.map((k) => ({
            value: map[k].count,
            itemStyle: { color: map[k].anom ? "#F43F5E" : "#B794F4" },
          })),
        },
      ],
    });
  }

  function renderRuleImpactChart(domId, state) {
    const findings = state.findings || [];
    if (!findings.length) return showEmpty(domId, "ZERO HEURISTIC RULES TRIGGERED");
    const counts = {};
    const topSev = {};
    findings.forEach((f) => {
      counts[f.rule_id] = (counts[f.rule_id] || 0) + 1;
      topSev[f.rule_id] = f.severity.toLowerCase();
    });
    const keys = Object.keys(counts).sort((a, b) => counts[a] - counts[b]);
    const ch = getChart(domId);
    if (!ch) return;
    ch.clear();
    ch.setOption({
      backgroundColor: "transparent",
      tooltip: { trigger: "axis", backgroundColor: "#0F1420", borderColor: "#22D3EE", textStyle: { color: "#F3F6FC", fontFamily: "JetBrains Mono", fontSize: 11 } },
      grid: { left: 74, right: 20, top: 16, bottom: 28 },
      xAxis: { type: "value", splitLine: { lineStyle: { color: "rgba(255,255,255,0.06)" } }, axisLabel: { color: "#9AA7BD", fontSize: 10 } },
      yAxis: { type: "category", data: keys, axisLabel: { color: "#F3F6FC", fontFamily: "JetBrains Mono", fontSize: 10 } },
      series: [
        {
          type: "bar",
          data: keys.map((k) => ({
            value: counts[k],
            itemStyle: { color: PALETTE[topSev[k]] || "#22D3EE" },
          })),
        },
      ],
    });
  }

  function renderClassificationChart(domId, state) {
    const cls = state.classification || {};
    const data = [
      { name: "Generic IP", value: cls.generic_ip_packets || 0, itemStyle: { color: "#22D3EE" } },
      { name: "5G Transport", value: cls.fiveg_related_packets || 0, itemStyle: { color: "#B794F4" } },
      { name: "Parsed 5G Msgs", value: cls.parsed_5g_messages || 0, itemStyle: { color: "#C8FF32" } },
      { name: "Encrypted NAS", value: cls.encrypted_nas_messages || 0, itemStyle: { color: "#F59E0B" } },
      { name: "Unclassified", value: cls.unclassified_packets || 0, itemStyle: { color: "#64748B" } },
    ];
    const ch = getChart(domId);
    if (!ch) return;
    ch.clear();
    ch.setOption({
      backgroundColor: "transparent",
      tooltip: { trigger: "axis", backgroundColor: "#0F1420", borderColor: "#22D3EE", textStyle: { color: "#F3F6FC", fontFamily: "JetBrains Mono", fontSize: 11 } },
      grid: { left: 115, right: 22, top: 16, bottom: 28 },
      xAxis: { type: "value", splitLine: { lineStyle: { color: "rgba(255,255,255,0.06)" } }, axisLabel: { color: "#9AA7BD", fontSize: 10 } },
      yAxis: { type: "category", data: data.map((d) => d.name), axisLabel: { color: "#F3F6FC", fontFamily: "JetBrains Mono", fontSize: 10 } },
      series: [{ type: "bar", data }],
    });
  }

  function renderRelationshipGraph(domId, state) {
    const findings = state.findings || [];
    const incidents = state.incidents || [];
    const rawEv = state.case?.evidence_name || "Active Capture";
    const evShort = rawEv.length > 26 ? rawEv.slice(0, 23) + "..." : rawEv;

    const srcList = Array.from(new Set(findings.map((f) => f.source || "unknown"))).slice(0, 8);
    const ruleList = Array.from(new Set(findings.map((f) => f.rule_id))).slice(0, 10);
    const incList = incidents.map((i) => i.incident_id).slice(0, 6);

    const nodes = [];
    const links = [];
    const colX = [80, 310, 540, 760];
    const placeCol = (items, x, yStart, yStep, size, colorFn, labelFn) => {
      const totalH = (items.length - 1) * yStep;
      const top = Math.max(35, 175 - totalH / 2);
      items.forEach((item, i) => {
        const y = items.length === 1 ? 175 : top + i * yStep;
        nodes.push({
          name: item.id,
          x,
          y,
          symbolSize: size,
          itemStyle: { color: colorFn(item) },
          fullText: item.full || item.id,
          label: { show: true, position: "bottom", color: "#F3F6FC", fontFamily: "JetBrains Mono", fontSize: 10, formatter: () => labelFn(item) },
        });
      });
    };

    placeCol([{ id: evShort, full: rawEv }], colX[0], 175, 40, 30, () => "#22D3EE", (d) => d.id);
    placeCol(srcList.map((s) => ({ id: `SRC:${s}`, full: s })), colX[1], 50, 46, 22, () => "#B794F4", (d) => d.full);
    placeCol(
      ruleList.map((r) => {
        const match = findings.find((f) => f.rule_id === r);
        return { id: r, full: `${r} (${match?.title || ""})`, sev: (match?.severity || "low").toLowerCase() };
      }),
      colX[2],
      40,
      36,
      24,
      (d) => PALETTE[d.sev] || "#F59E0B",
      (d) => d.id
    );
    placeCol(
      incList.map((id) => ({ id, full: id })),
      colX[3],
      175,
      54,
      28,
      () => "#C8FF32",
      (d) => d.id
    );

    const seenLinks = new Set();
    const pushLink = (s, t) => {
      const k = `${s}->${t}`;
      if (!seenLinks.has(k)) {
        seenLinks.add(k);
        links.push({ source: s, target: t });
      }
    };
    findings.forEach((f) => {
      const sNode = `SRC:${f.source || "unknown"}`;
      if (srcList.includes(f.source || "unknown") && ruleList.includes(f.rule_id)) {
        pushLink(evShort, sNode);
        pushLink(sNode, f.rule_id);
      }
    });
    incidents.forEach((inc) => {
      if (!incList.includes(inc.incident_id)) return;
      String(inc.rule_ids || "")
        .split(",")
        .map((x) => x.trim())
        .filter((r) => ruleList.includes(r))
        .forEach((r) => pushLink(r, inc.incident_id));
    });

    const ch = getChart(domId);
    if (!ch) return;
    ch.clear();
    ch.setOption({
      backgroundColor: "transparent",
      tooltip: {
        backgroundColor: "#0F1420",
        borderColor: "#22D3EE",
        textStyle: { color: "#F3F6FC", fontFamily: "JetBrains Mono", fontSize: 11 },
        formatter: (p) => (p.dataType === "node" ? (p.data.fullText || p.name) : `${p.data.source} → ${p.data.target}`),
      },
      series: [
        {
          type: "graph",
          layout: "none",
          roam: true,
          left: "4%",
          right: "4%",
          top: "8%",
          bottom: "10%",
          edgeSymbol: ["none", "arrow"],
          edgeSymbolSize: [4, 8],
          lineStyle: { color: "rgba(154,167,189,0.42)", width: 1.5, curveness: 0.12 },
          data: nodes,
          links,
        },
      ],
    });
  }

  function renderSwimlane(domId, state) {
    const tl = state.timeline || [];
    if (!tl.length) return showEmpty(domId, "EMPTY TIMELINE");
    const kinds = ["network_packet", "ngap_signalling", "nas_signalling", "system_log", "finding"];
    const pts = tl
      .filter((r) => r.timestamp)
      .map((r) => {
        const ms = Date.parse(r.timestamp);
        if (Number.isNaN(ms)) return null;
        const sev = String(r.severity || "info").toLowerCase();
        return {
          value: [ms, r.kind],
          itemStyle: { color: PALETTE[sev] || "#64748B" },
          symbolSize: sev === "high" || sev === "critical" ? 12 : 8,
          summary: String(r.summary || "").slice(0, 120),
        };
      })
      .filter(Boolean);

    if (!pts.length) return showEmpty(domId, "NO PARSEABLE UTC TIMESTAMPS");
    const ch = getChart(domId);
    if (!ch) return;
    ch.clear();
    ch.setOption({
      backgroundColor: "transparent",
      tooltip: {
        backgroundColor: "#0F1420",
        borderColor: "#22D3EE",
        textStyle: { color: "#F3F6FC", fontFamily: "JetBrains Mono", fontSize: 11 },
        formatter: (p) => `${new Date(p.value[0]).toISOString()}<br/><b>${p.value[1]}</b><br/>${p.data.summary}`,
      },
      grid: { left: 122, right: 20, top: 20, bottom: 42 },
      xAxis: {
        type: "time",
        axisLabel: {
          color: "#9AA7BD",
          fontSize: 10,
          formatter: (val) => new Date(val).toISOString().slice(11, 19) + "Z",
        },
        splitLine: { lineStyle: { color: "rgba(255,255,255,0.05)" } },
      },
      yAxis: { type: "category", data: kinds, axisLabel: { color: "#F3F6FC", fontFamily: "JetBrains Mono", fontSize: 10 } },
      series: [{ type: "scatter", data: pts }],
    });
  }

  return {
    resizeAll,
    renderAll(state) {
      renderTimelineChart("chart-ov-timeline", state);
      renderSeverityChart("chart-ov-severity", state);
      renderSankeyChart("chart-ov-sankey", state);
      renderHeatmap("chart-tel-heatmap", state);
      renderSizeHistogram("chart-tel-sizes", state);
      renderGtpuTeidChart("chart-gtpu-teids", state);
      renderRuleImpactChart("chart-for-rules", state);
      renderClassificationChart("chart-for-class", state);
      renderRelationshipGraph("chart-tl-graph", state);
      renderSwimlane("chart-tl-swimlane", state);
    },
  };
})();
