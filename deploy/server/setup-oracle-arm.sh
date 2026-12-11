#!/usr/bin/env bash
# One-time setup of an Oracle Cloud Always Free Ampere (Arm) VM running Ubuntu 24.04.
# Run as the default "ubuntu" user after `git clone` of the repository:  bash deploy/server/setup-oracle-arm.sh
# Idempotent: safe to run again. It does not create any cloud resource or account.
set -euo pipefail
cd "$(dirname "$0")/../.."

echo "== Docker Engine"
if ! command -v docker >/dev/null; then
  curl -fsSL https://get.docker.com | sudo sh
  sudo usermod -aG docker "$USER"
fi

echo "== Firewall: open 80/443 in the VM (the cloud security list must allow them too, see DEPLOY.md)"
if command -v iptables >/dev/null; then
  for p in 80 443; do
    sudo iptables -C INPUT -p tcp --dport $p -j ACCEPT 2>/dev/null || sudo iptables -I INPUT 6 -p tcp --dport $p -j ACCEPT
  done
  command -v netfilter-persistent >/dev/null && sudo netfilter-persistent save || true
fi

echo "== Work folder (same path inside and outside the API container)"
sudo mkdir -p /var/lib/smartaudit/work
sudo chmod 1777 /var/lib/smartaudit/work

echo "== Optional: emulation for old solc versions (no native linux-arm64 builds before 0.8.31)"
if [ "${ENABLE_AMD64_EMULATION:-1}" = "1" ]; then
  sudo apt-get update && sudo apt-get install -y qemu-user-static binfmt-support
fi

echo "== Tool images (solc versions from config/tools.json; this takes a while the first time)"
VERSIONS=$(python3 -c 'import json;print(" ".join(json.load(open("config/tools.json"))["solc_versions"]))')
sudo ./tools/build.sh $VERSIONS

echo "== Check the tools run on this machine"
sudo docker run --rm --network none smartaudit/slither:0.11.4 slither --version
sudo docker run --rm --network none smartaudit/mythril:0.24.8 myth version
sudo docker run --rm --network none smartaudit/echidna:2.3.1 echidna --version

if [ ! -f deploy/server/.env ]; then
  cp deploy/server/env.example deploy/server/.env
  echo "Fill in deploy/server/.env, then run:  sudo docker compose -f deploy/server/compose.yml --env-file deploy/server/.env up -d --build"
  exit 0
fi
sudo docker compose -f deploy/server/compose.yml --env-file deploy/server/.env up -d --build
sudo docker compose -f deploy/server/compose.yml ps
