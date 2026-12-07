# Testing & Validation Report

**Date:** 2026-12-07  
**Environment:** Windows 11, Python 3.13.14, Wireshark/TShark 4.4.2 (`C:\Program Files\Wireshark\tshark.exe`), 16 GB RAM, 16 logical CPUs.  
**Virtualization/Linux status:** WSL2 and Docker were **not installed** on the test host.

## Automated Test Results (`pytest -v`)

All **27/27** automated tests passed after final edits:

- `tests/test_engine.py` (10 tests): `NET-001` positive & benign below-threshold, `NET-002` watched ports & benign HTTPS, `NET-003` per-source fix, `LOG-001` independent execution without traffic, custom `DetectionConfig` thresholds, empty/invalid/missing PCAP & CSV handling, Open5GS log parsing.
- `tests/test_protocols.py` (5 tests): GTP-U valid & malformed header parsing, full `sample_5g_lab.pcap` 5G bundle dissection (GTP-U, SCTP, NGAP, NAS-5GS via TShark 4.4.2), `sample_5g_benign.pcap` zero-false-positive control, NGAP SCTP PPID=60 fallback, PCAPNG parsing.
- `tests/test_forensics.py` (4 tests): `EvidenceManager` acquisition, SHA-256 verification (`VERIFIED`, `MODIFIED_MISMATCH`, `MISSING_FILE`), UTC timeline ordering (including mixed fractional/whole-second ISO timestamps), time-window correlation.
- `tests/test_reporting.py` (1 test): PDF, HTML, and JSON export with XML/HTML special-character escaping.
- `tests/test_dashboard_data.py` (3 tests): Workspace metrics, theme tokens, SVG assets, and cross-artifact helpers.
- `tests/test_server_api.py` (4 tests): Starlette SPA serving, `/api/state`, `/api/dataset`, `/api/upload`, `/api/evidence/verify`, `/api/reports/export`, `/api/reports/download` (including path-traversal rejection), `/api/export/csv/*`, and `/api/config`.

## Runtime & Multi-Resolution Browser Verification

- **Spatial Brutalist Signal Intelligence Web UI (`server.py` + `web/`):** Verified live at `http://127.0.0.1:8521` across **`1920x1080`**, **`1366x768`**, and **`390x844` (mobile)** viewports with **0 console errors** and **0 failed HTTP requests**:
  - Permanent top header (`TRACECORE 5G`, SVG logo, descriptor, status pills) remains visible whether the drawer is open or collapsed.
  - Permanent `48px` left vertical navigation rail with prominent three-dot (`•••`) menu indicator smoothly expands/collapses the `278px` navigation drawer.
  - Interactive 5G topology SVG node clicks update the Interface Telemetry Inspector; ECharts visualizations, Finding Investigation Modal, Global Search (`/`), 4-column Evidence Relationship Graph, UTC Chronological Swimlane, Evidence Vault upload/verify, PDF/HTML/JSON compilation, and threshold confirmation modal all verified working.
- **TShark 4.4.2 Dissection:** Verified `tshark.exe -r data\sample_5g_lab.pcap -Y "ngap or gtp or sctp"` dissects SCTP, NGAP (`InitialUEMessage`, `ErrorIndication`), NAS-5GS (`Identity request`), and GTP-U (`G-PDU`).

## Final Acceptance Criteria

| Requirement | Status | Notes |
|---|---|---|
| Existing application | **PASS** | Audited, refactored, and runs without errors |
| PCAP / PCAPNG analysis | **PASS** | IPv4, IPv6, TCP, UDP, SCTP, GTP-U parsed and tested |
| 5G protocol analysis | **PASS** | GTP-U, SCTP, NGAP, NAS-5GS metadata extracted via Scapy + TShark 4.4.2 |
| Open5GS integration | **BLOCKED** | Configs & Ubuntu/WSL2 scripts delivered; live execution blocked because WSL2/Docker is not installed on host |
| UERANSIM integration | **BLOCKED** | Configs & build scripts delivered; live execution blocked because WSL2/Docker is not installed on host |
| Detection engine | **PASS** | 10 deterministic rules (`NET-001..003`, `LOG-001`, `5G-001..006`) tested with positive & benign cases |
| Digital forensics | **PASS** | Immutable preservation, manifest, SHA-256 verification, and analysis history tested |
| Timeline & correlation | **PASS** | UTC-normalised timeline and time-window correlation tested |
| Dashboard | **PASS** | Spatial Brutalist UI verified across 1920x1080, 1366x768, and 390x844 (0 errors) |
| Reporting | **PASS** | PDF, HTML, and JSON exports tested with escaping & live downloads |
| Automated testing | **PASS** | 27/27 pytest cases pass |
| Documentation & packaging | **PASS** | Architecture, rules, Open5GS/UERANSIM guide, validation report, and clean ZIP delivered |
