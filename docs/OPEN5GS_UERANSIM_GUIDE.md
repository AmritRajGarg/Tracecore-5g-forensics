# Open5GS & UERANSIM Integration Guide

## Scope & Environment Note

Open5GS and UERANSIM are Linux-native 5G core and RAN/UE simulators. On a Windows laptop, they require **WSL2 (Ubuntu 22.04/24.04)** or a Linux VM.

> **Honest verification status:** On the development host where this project was built, WSL2 and Docker were not installed, so **live Open5GS/UERANSIM runtime execution is `BLOCKED`** by that external OS prerequisite. All configuration files, setup scripts, and capture scripts are provided and ready to run on any Ubuntu/WSL2 host, and the forensic workbench is fully validated using synthetic 5G PCAPs (`data/sample_5g_lab.pcap`, `data/sample_5g_benign.pcap`) and Open5GS-format logs (`data/sample_open5gs_amf.log`).

## Step-by-Step Setup (Ubuntu / WSL2)

1. **Install Open5GS & provision subscriber (`999700000000001`):**
   ```bash
   bash integrations/open5gs/setup_open5gs_ubuntu.sh
   ```
   Simulated PLMN: `MCC=999`, `MNC=70`, `TAC=1`. Core NFs (`amfd`, `smfd`, `upfd`, `ausfd`, `udmd`, `udrd`, `nrfd`, `nssfd`, `bsfd`, `pcfd`) run as systemd services on loopback (`127.0.0.x`).

2. **Build UERANSIM (gNodeB + UE):**
   ```bash
   bash integrations/ueransim/setup_ueransim_ubuntu.sh
   ```

3. **Run gNodeB and UE in separate terminals:**
   ```bash
   sudo ~/UERANSIM/build/nr-gnb -c integrations/ueransim/gnb.yaml
   sudo ~/UERANSIM/build/nr-ue -c integrations/ueransim/ue.yaml
   ```

4. **Capture controlled 5G traffic & logs:**
   ```bash
   bash integrations/capture/capture_5g_lab.sh ./lab_capture 60
   ```
   This captures N2 (`SCTP 38412`), N3 (`GTP-U UDP 2152`), N4 (`PFCP UDP 8805`), and archives `/var/log/open5gs/amf.log` with SHA-256 checksums.

5. **Import into the Forensic Workbench:**
   Upload `5g_lab_capture.pcapng` and `open5gs-amf.log` in the Streamlit dashboard (`Upload Custom Evidence`).

## Limitations of UERANSIM

- UERANSIM simulates NGAP/NAS and GTP-U over IP/SCTP/UDP; it does **not** emulate physical RF/NR air-interface waveforms, IMSI catchers at the RF layer, or hardware base-station attacks.
- A successful UE registration demonstrates baseline connectivity only; it does **not** prove eavesdropping detection works.
