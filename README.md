<div align="center">

# TRACECORE 5G

### **5G Signal Intelligence & Digital Forensics Workbench**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Starlette ASGI](https://img.shields.io/badge/Backend-Starlette%20%2B%20Uvicorn-22D3EE?style=for-the-badge)](https://www.starlette.io/)
[![5G Protocols](https://img.shields.io/badge/5G%20Protocols-GTP--U%20%7C%20SCTP%20%7C%20NGAP%20%7C%20NAS--5GS-B794F4?style=for-the-badge)](#5g-protocol-dissection)
[![Tests](https://img.shields.io/badge/Pytest-27%20Passed-10B981?style=for-the-badge&logo=pytest&logoColor=white)](tests/)
[![License: MIT](https://img.shields.io/badge/License-MIT-C8FF32?style=for-the-badge)](#license--open-source-status)

**A deterministic, explainable network-forensics and suspicious-activity detection platform for 5G-oriented lab environments — built without AI/ML black boxes.**

[Live UI Preview](#interface-preview) · [System Architecture](#system-architecture) · [Detection Rules](#detection-rules-10-deterministic-heuristics) · [Quick Start](#quick-start) · [Open5GS / UERANSIM Lab](#open5gs--ueransim-lab-integration)

</div>

---

## Interface Preview

![TraceCore 5G Operational Forensic Overview (1920x1080)](docs/screenshots/01_overview_1920x1080.png)

> **Design Language — Spatial Brutalist Signal Intelligence:** Combines frosted-glass spatial panels, neo-brutalist typography & asymmetric grids, a permanent `48px` left navigation rail with a three-dot (`•••`) expandable drawer, an interactive 5G RAN/Core/DFIR SVG topology, and offline Apache ECharts visualizations.

---

## Why TraceCore 5G?

Modern 5G networks rely on interconnected control-plane (`N2` SCTP/NGAP/NAS-5GS) and user-plane (`N3` GTP-U) protocols. Standard packet viewers show raw frames without preserving forensic integrity, while generic log viewers lack network-level correlation.

**TraceCore 5G** bridges this gap on a standard laptop by combining:
- **5G-Aware Protocol Dissection:** Parses IPv4, IPv6, TCP, UDP, SCTP, GTP-U (UDP 2152), NGAP (TShark + SCTP PPID=60 fallback), and observable NAS-5GS headers.
- **100% Explainable Rule Engine:** 10 configurable, deterministic rules (`NET-001..003`, `LOG-001`, `5G-001..006`) with trigger logic, thresholds, matched packet/log references, false-positive guidance, and explicit analytical limitations.
- **Digital Forensics Vault:** Immutable working-copy preservation (`evidence/preserved/`), SHA-256 manifest (`evidence/manifest.json`), live integrity verification, UTC-normalised timeline reconstruction, and time-window correlation.
- **Multi-Format Dossier Export:** One-click **PDF**, **HTML**, and **JSON** investigation reports with embedded SHA-256 inventories.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Lab ["Optional 5G Lab (Linux / WSL2)"]
        UE["UERANSIM UE"] -->|NAS| GNB["UERANSIM gNodeB"]
        GNB -->|"N2: SCTP 38412 / NGAP"| AMF["Open5GS AMF"]
        GNB -->|"N3: UDP 2152 / GTP-U"| UPF["Open5GS UPF"]
        CAP["tshark Capture"] --> PCAP["PCAP / PCAPNG + AMF Logs"]
    end

    subgraph Engine ["TraceCore 5G Forensic Engine"]
        PCAP --> EV["Evidence Vault (SHA-256)"]
        PCAP --> PARSE["Scapy + TShark Dissectors"]
        PARSE --> DET["10 Deterministic Rules"]
        DET --> CORR["UTC Timeline & Correlation"]
    end

    subgraph UI ["Spatial Brutalist Web Platform"]
        CORR --> API["Starlette + Uvicorn (:8501)"]
        EV --> API
        API --> SPA["Interactive 5G Topology + ECharts"]
        API --> REP["PDF / HTML / JSON Reports"]
    end
```

### Forensic Investigation Pipeline

```mermaid
sequenceDiagram
    participant Analyst
    participant Vault as Evidence Vault
    participant Dissector as Scapy + TShark 4.4
    participant Rules as Detection Engine
    participant Timeline as UTC Timeline & Correlation

    Analyst->>Vault: Upload PCAP/PCAPNG + Open5GS Logs
    Vault->>Vault: Compute SHA-256 & Preserve Immutable Copy
    Vault->>Dissector: Parse IP, TCP, UDP, SCTP, GTP-U, NGAP, NAS-5GS
    Dissector->>Rules: Evaluate NET-001..003, LOG-001, 5G-001..006
    Rules->>Timeline: Normalise to UTC & Cluster Within 60s Window
    Timeline-->>Analyst: Interactive Topology, Findings Modal & PDF/HTML/JSON Dossier
```

---

## 5G Protocol Dissection

| Protocol / Layer | Capture Scope | Extracted Metadata | Analytical Boundary |
|---|---|---|---|
| **GTP-U** (`UDP 2152`) | N3 User Plane | Version, Message Type (`G-PDU`, `Echo`, `Error`), TEID hex, Inner IPv4/IPv6 | Detects zero-TEID G-PDUs & malformed headers; does not decrypt inner TLS |
| **SCTP** (`Port 38412`) | N2 Transport | Verification Tag, Chunk types (`INIT`, `DATA`, `ABORT`), PPID (`60`) | Tracks association drops & ABORT bursts |
| **NGAP** (`N2`) | RAN–AMF Control | Procedure Code/Name (`InitialUEMessage`, `ErrorIndication`), UE NGAP IDs | Uses TShark 4.4 dissector with automatic SCTP PPID=60 fallback |
| **NAS-5GS** (`N1`) | UE–AMF Signalling | Message Type, Security Header Type (`Plain` vs. `Ciphered`) | **Never claims to decrypt** ciphered NAS payloads |

---

## Detection Rules (10 Deterministic Heuristics)

<details>
<summary><b>Click to expand full rule catalog (NET-001..003, LOG-001, 5G-001..006)</b></summary>

| Rule ID | Name | Default Threshold | Severity | Confidence |
|---|---|---|---|---|
| `NET-001` | TCP SYN burst | `>= 8` SYN-only packets per `src_ip` | High | Medium |
| `NET-002` | Cleartext / admin port traffic | `>= 1` packet on ports `21, 23, 80, 8080, 3389` | Medium | Low |
| `NET-003` | Repeated near-MTU packets | `>= 10` packets `>= 1400 B` per `src_ip` | Low | Low |
| `LOG-001` | Security-related log indicator | `>= 1` keyword match (`rogue`, `downgrade`, `authentication failure`, `suci`, `nea0`, `nia0`) | Varies | Medium |
| `5G-001` | Anomalous / zero-TEID GTP-U packet | `>= 1` G-PDU (`0xFF`) with TEID `0x00000000` or malformed header | High | Medium |
| `5G-002` | High unique GTP-U TEID count | `>= 5` distinct TEIDs from one `src_ip` | Medium | Low |
| `5G-003` | Repeated SCTP ABORT chunks | `>= 3` SCTP `ABORT` packets | Medium | Medium |
| `5G-004` | NGAP ErrorIndication signalling | `>= 2` NGAP `ErrorIndication` (`procedureCode == 9`) | Medium | Medium |
| `5G-005` | NAS-5GS auth/security failure | `>= 2` NAS reject/failure messages (`68, 88, 89, 95`) | High | Medium |
| `5G-006` | Unprotected NAS Identity exchange | `>= 1` plain NAS (`security_header_type == 0`) Identity Request/Response | Medium | Low |

</details>

```mermaid
pie title Sample 5G Lab Capture — Findings by Severity (12 Total)
    "High" : 3
    "Medium" : 7
    "Low" : 2
```

---

## Quick Start

### Windows (PowerShell)
```powershell
git clone https://github.com/AmritRajGarg/Tracecore-5g-forensics.git
cd Tracecore-5g-forensics
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
.\scripts\run_dashboard.ps1
```
Open **http://127.0.0.1:8501** in your browser.

### Linux / WSL2 / macOS
```bash
git clone https://github.com/AmritRajGarg/Tracecore-5g-forensics.git
cd Tracecore-5g-forensics
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
bash scripts/run_dashboard.sh
```

### Automated Test Suite
```bash
pytest -v
```
> **Verified:** `27 passed` covering PCAP/PCAPNG parsing, GTP-U/SCTP/NGAP/NAS dissection, all 10 detection rules, SHA-256 evidence integrity, UTC timeline ordering, PDF/HTML/JSON reporting, and Starlette REST/upload APIs.

---

## Open5GS & UERANSIM Lab Integration

Open5GS and UERANSIM configuration templates, Ubuntu/WSL2 installation scripts, and `tshark` capture scripts are included under `integrations/`:
- [Open5GS & UERANSIM Setup Guide](docs/OPEN5GS_UERANSIM_GUIDE.md)
- [System Architecture](docs/ARCHITECTURE.md)
- [Design System](docs/DESIGN_SYSTEM.md)
- [Validation Report](docs/VALIDATION_REPORT.md)

---

## Important Research & Ethical Limitations

- **Indicators, Not Proof:** Heuristic metadata rules flag suspicious patterns for analyst review; they do **not** independently prove radio-layer eavesdropping or decrypt protected 5G traffic.
- **SHA-256 Integrity:** Hashing verifies post-acquisition file integrity; it does not replace a full legal chain of custody.
- **Responsible Use:** Designed strictly for isolated, authorized laboratory testing and academic digital forensics.

---

## License & Open-Source Status

This project is released as **Open-Source Software** under the **MIT License** — free to use, inspect, and extend for academic research, defensive cybersecurity, and portfolio demonstration.
