#!/usr/bin/env bash
# Capture controlled 5G lab traffic (N2 NGAP/SCTP, N3 GTP-U, N4 PFCP) and archive Open5GS logs.
set -euo pipefail

OUT_DIR="${1:-./lab_capture_$(date -u +%Y%m%d_%H%M%S)}"
DURATION="${2:-60}"
mkdir -p "$OUT_DIR"

echo "Capturing loopback 5G lab interfaces (SCTP 38412, GTP-U 2152, PFCP 8805) for ${DURATION}s..."
sudo tshark -i lo -a duration:"$DURATION" \
  -f "sctp port 38412 or udp port 2152 or udp port 8805 or tcp" \
  -w "$OUT_DIR/5g_lab_capture.pcapng"

sha256sum "$OUT_DIR/5g_lab_capture.pcapng" > "$OUT_DIR/evidence_hashes.sha256"
if [ -f /var/log/open5gs/amf.log ]; then
  cp /var/log/open5gs/amf.log "$OUT_DIR/open5gs-amf.log"
  sha256sum "$OUT_DIR/open5gs-amf.log" >> "$OUT_DIR/evidence_hashes.sha256"
fi
echo "Capture saved to $OUT_DIR. Import 5g_lab_capture.pcapng and open5gs-amf.log into the Streamlit workbench."
