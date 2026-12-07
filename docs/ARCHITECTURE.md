# System Architecture — 5G Eavesdropping Detection Using Network Forensics

## Overview

This platform is a deterministic, explainable network-forensics and suspicious-activity investigation workbench designed for controlled 5G-oriented lab environments. It does **not** use AI/ML, does **not** claim to decrypt protected 5G traffic, and does **not** treat metadata heuristics as proof of successful eavesdropping.

## Architecture Diagram

```mermaid
flowchart TD
    subgraph Lab ["Optional 5G Simulation Lab (Linux / WSL2)"]
        UE["UERANSIM UE"] -->|NAS / Radio Sim| GNB["UERANSIM gNodeB"]
        GNB -->|"N2: SCTP/NGAP (38412)"| AMF["Open5GS AMF"]
        GNB -->|"N3: GTP-U (UDP 2152)"| UPF["Open5GS UPF"]
        AMF --> Core["AUSF / UDM / UDR / SMF / NRF"]
        CAP["capture_5g_lab.sh (tshark)"] --> PCAP["PCAP / PCAPNG + Open5GS Logs"]
    end

    subgraph Workbench ["Standalone Forensic Workbench (Windows / Linux)"]
        PCAP --> EV["forensic_engine/evidence.py (SHA-256 + Immutable Copy)"]
        PCAP --> PARSE["forensic_engine/parser.py"]
        PARSE --> PROTO["protocols/ (gtp.py, sctp.py, ngap.py, nas.py)"]
        PROTO --> DET["forensic_engine/detection.py (NET-001..003, LOG-001, 5G-001..006)"]
        DET --> CORR["forensic_engine/correlation.py"]
        DET --> TL["forensic_engine/timeline.py (UTC Normalised)"]
        CORR --> API["server.py (Starlette + Uvicorn ASGI)"]
        TL --> API
        EV --> API
        API --> UI["web/ (Spatial Brutalist Signal Intelligence SPA + ECharts + SVG Topology)"]
        API --> REP["reporting/generator.py (PDF / HTML / JSON)"]
    end
```

## Module Responsibilities

- `protocols/`: Dedicated 5G protocol dissectors for GTP-U (`gtp.py`), SCTP (`sctp.py`), NGAP (`ngap.py` using TShark with SCTP PPID=60 fallback), and NAS-5GS (`nas.py` using TShark, explicitly marking encrypted NAS as unavailable).
- `forensic_engine/`: Evidence preservation & SHA-256 manifest (`evidence.py`), PCAP/CSV/Open5GS-log ingestion (`parser.py`), deterministic rule engine (`detection.py`), time-window correlation (`correlation.py`), and UTC timeline reconstruction (`timeline.py`).
- `server.py` & `web/`: Starlette ASGI backend and bespoke **Spatial Brutalist Signal Intelligence** frontend (`index.html`, `styles.css`, `app.js`, `topology.js`, `charts.js`, offline `echarts.min.js`) with permanent top header, permanent 48px left vertical navigation rail with three-dot expansion drawer, interactive 5G SVG topology, packet-length spectrum, and 6 forensic workspaces.
- `reporting/`: Self-contained PDF, HTML, and JSON investigation report exporters with XML/HTML escaping.
- `integrations/`: Repeatable Ubuntu/WSL2 installation scripts, YAML configs, and capture scripts for Open5GS and UERANSIM.
