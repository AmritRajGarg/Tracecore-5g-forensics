#!/usr/bin/env bash
# UERANSIM Build & Setup Script (Ubuntu 22.04/24.04 or WSL2)
set -euo pipefail

sudo apt-get update
sudo apt-get install -y make gcc g++ libsctp-dev lksctp-tools iproute2 cmake git

if [ ! -d "$HOME/UERANSIM" ]; then
  git clone https://github.com/aligungr/UERANSIM "$HOME/UERANSIM"
fi
cd "$HOME/UERANSIM"
make -j"$(nproc)"
echo "UERANSIM built in $HOME/UERANSIM/build. Run gNB with: ./build/nr-gnb -c gnb.yaml"
