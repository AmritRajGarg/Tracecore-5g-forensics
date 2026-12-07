#!/usr/bin/env bash
# Open5GS Lab Installation & Subscriber Provisioning Script (Ubuntu 22.04/24.04 or WSL2)
set -euo pipefail

echo "[1/4] Installing MongoDB & Open5GS PPA..."
sudo apt-get update
sudo apt-get install -y gnupg curl software-properties-common
curl -fsSL https://pgp.mongodb.com/server-7.0.asc | sudo gpg --dearmor -o /usr/share/keyrings/mongodb-server-7.0.gpg
echo "deb [ arch=amd64,arm64 signed-by=/usr/share/keyrings/mongodb-server-7.0.gpg ] https://repo.mongodb.org/apt/ubuntu $(lsb_release -cs)/mongodb-org/7.0 multiverse" | sudo tee /etc/apt/sources.list.d/mongodb-org-7.0.list
sudo add-apt-repository -y ppa:open5gs/latest
sudo apt-get update
sudo apt-get install -y mongodb-org open5gs

echo "[2/4] Enabling MongoDB..."
sudo systemctl enable --now mongod

echo "[3/4] Configuring ogstun interface & NAT..."
sudo ip tuntap add name ogstun mode tun 2>/dev/null || true
sudo ip addr add 10.45.0.1/16 dev ogstun 2>/dev/null || true
sudo ip link set ogstun up
sudo sysctl -w net.ipv4.ip_forward=1

echo "[4/4] Provisioning test subscriber (IMSI 999700000000001)..."
wget -qO /tmp/open5gs-dbctl https://raw.githubusercontent.com/open5gs/open5gs/main/misc/db/open5gs-dbctl
chmod +x /tmp/open5gs-dbctl
/tmp/open5gs-dbctl add 999700000000001 465B5CE8B199B49FAA5F0A2EE238A6BC E8ED289DEBA952E4283B54E88E6183CA || true

echo "Open5GS setup complete. Verify services with: systemctl status open5gs-amfd open5gs-smfd open5gs-upfd"
