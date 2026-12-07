# Detection Rules Reference

All rules are deterministic, configurable in `config/default_config.json`, and produce investigative leads rather than conclusive proof of eavesdropping.

| Rule ID | Name | Default Threshold | Severity | Confidence | Key False-Positive Considerations |
|---|---|---|---|---|---|
| `NET-001` | TCP SYN burst | >= 8 SYN-only packets per `src_ip` | High | Medium | Legitimate scanners, health checks, or client retries |
| `NET-002` | Cleartext / admin port traffic | >= 1 packet on ports `21, 23, 80, 8080, 3389` | Medium | Low | Port number alone does not prove protocol or lack of TLS |
| `NET-003` | Repeated near-MTU packets | >= 10 packets >= 1400 B per `src_ip` | Low | Low | Normal bulk transfers, video, or encapsulated user-plane traffic |
| `LOG-001` | Security-related log indicator | >= 1 keyword match (`rogue`, `downgrade`, `authentication failure`, `suci`, `nea0`, `nia0`, etc.) | Varies | Medium | Benign test notes or documentation strings containing keywords |
| `5G-001` | Anomalous / zero-TEID GTP-U packet | >= 1 G-PDU (`0xFF`) with TEID `0x00000000` or malformed header | High | Medium | Lab misconfiguration; Echo/End-Marker packets legitimately use TEID 0 and are excluded |
| `5G-002` | High unique GTP-U TEID count | >= 5 distinct TEIDs from one `src_ip` | Medium | Low | A busy gNodeB serving many concurrent UE sessions uses many TEIDs |
| `5G-003` | Repeated SCTP ABORT chunks | >= 3 SCTP `ABORT` packets | Medium | Medium | Service restarts of Open5GS AMF or UERANSIM gNodeB |
| `5G-004` | NGAP ErrorIndication signalling | >= 2 NGAP `ErrorIndication` (`procedureCode == 9`) | Medium | Medium | Transient RAN/core state desynchronisation during lab tests |
| `5G-005` | NAS-5GS auth/security failure | >= 2 NAS reject/failure messages (`68, 88, 89, 95`) | High | Medium | Misconfigured USIM keys (`K`/`OPc`) in UERANSIM/Open5GS |
| `5G-006` | Unprotected NAS Identity exchange | >= 1 plain NAS (`security_header_type == 0`) Identity Request/Response (`91, 92`) | Medium | Low | Normal pre-authentication initial registration procedures |
