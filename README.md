# TraceCore 5G — 5G Eavesdropping Detection & Digital Forensics

**5G Signal Intelligence & Digital Forensics Workbench** built with a **Spatial Brutalist Signal Intelligence** UI (`Starlette` + `Uvicorn` + bespoke HTML5/CSS3/SVG + `Apache ECharts`) backed by deterministic Python forensic & 5G protocol analysis (`Scapy`, `TShark`, `Pandas`, `ReportLab`).

## Key Capabilities

- **Spatial Brutalist Signal Intelligence UI (`web/`, `server.py`):**
  - **Permanent Top Header:** Custom geometric TraceCore 5G SVG emblem, live data provenance pill, TShark dissector indicator, Global Cross-Artifact Search (`/`), and quick dossier triggers — always visible whether the navigation drawer is open or collapsed.
  - **Permanent 48px Left Navigation Rail & Expandable Drawer:** Features a prominent three-dot (`•••`) menu indicator that smoothly expands the `278px` workspace drawer (`01 Signal Overview` through `06 Engine Configuration`), dataset switcher, and case context editor.
  - **Interactive 5G Topology & Packet Spectrum:** Clickable RAN/N2/AMF/N3/UPF/DFIR SVG architecture with animated packet flows, interface telemetry inspector, and real-data packet-length spectrum strip.
  - **Interactive Visualizations:** Stacked UTC traffic+alert timeline, Endpoint Sankey flow, Source×Protocol heatmap, Byte-length histogram vs. `NET-003`, GTP-U TEID anomaly chart, Evidence Relationship Graph, and UTC Swimlane.
- **5G Protocol-Aware Analysis (`protocols/`):**
  - **GTP-U (UDP 2152):** Header parsing, TEID extraction, message types, inner IPv4/IPv6 metadata, zero-TEID G-PDU (`5G-001`), TEID proliferation (`5G-002`), and malformed headers.
  - **SCTP & NGAP (Port 38412 / PPID 60):** SCTP chunk/ABORT tracking (`5G-003`) and NGAP dissection via TShark with automatic SCTP PPID=60 fallback (`5G-004`).
  - **NAS-5GS:** Observable NAS message metadata via TShark (`5G-005`, `5G-006`); encrypted NAS payloads are explicitly marked unavailable without claiming decryption.
- **Digital Forensics & Reporting (`forensic_engine/`, `reporting/`):**
  - Immutable file preservation (`evidence/preserved/`), SHA-256 manifest (`evidence/manifest.json`), live hash verification, time-window correlation, UTC timelines, and PDF/HTML/JSON investigation dossier generation.
- **Open5GS & UERANSIM Lab Integration (`integrations/`):**
  - Complete Ubuntu/WSL2 setup scripts, AMF/UPF/gNB/UE YAML configs, and `tshark` capture scripts.

## Important Research Limitation

TraceCore 5G is a defensive forensic investigation workbench, **not** an impossible universal eavesdropping detector. Packet metadata and log indicators cannot independently prove radio-layer interception or decrypt protected 5G traffic. SHA-256 hashing supports integrity verification, not full legal chain of custody.

## Quick Start (Windows)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
.\scripts\run_dashboard.ps1
```

Then open **http://127.0.0.1:8501** in your browser.

*(You can also run `.venv\Scripts\python.exe server.py` or `.venv\Scripts\python.exe app.py`.)*

## Quick Start (Linux / WSL2 / macOS)

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
bash scripts/run_dashboard.sh
```

## Automated Tests

```bash
pytest -v
```

## Documentation

- [Design System](docs/DESIGN_SYSTEM.md)
- [System Architecture](docs/ARCHITECTURE.md)
- [Detection Rules Reference](docs/DETECTION_RULES.md)
- [Open5GS & UERANSIM Integration Guide](docs/OPEN5GS_UERANSIM_GUIDE.md)
- [Validation Report](docs/VALIDATION_REPORT.md)
