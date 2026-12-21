#!/usr/bin/env bash
# Hold Edge setup on a Linux host the company owns.
#
# What it does:
#   1. Checks host size (4 vCPU, 8 GB RAM, 50 GB disk for 1 to 25 agents, 90 days).
#   2. Installs the Wazuh central components with Wazuh's official installation assistant.
#   3. Writes the Hold Edge .env and starts the Hold Bridge with Docker Compose.
#
# Run as root on Ubuntu/Debian or the RHEL family:
#   sudo bash setup-edge.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this script as root: sudo bash setup-edge.sh" >&2
  exit 1
fi

cores="$(nproc)"
mem_mb="$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)"
disk_gb="$(df -BG --output=avail / | tail -1 | tr -dc '0-9')"
echo "Host check: ${cores} CPU cores, ${mem_mb} MB RAM, ${disk_gb} GB free disk."
if [ "$cores" -lt 4 ] || [ "$mem_mb" -lt 7300 ]; then
  echo "Hold Edge needs at least 4 CPU cores and 8 GB RAM for up to 25 agents." >&2
  echo "Resize the host first, then run this script again." >&2
  exit 1
fi
if [ "$disk_gb" -lt 45 ]; then
  echo "Hold Edge needs at least 50 GB disk for 90 days of alerts." >&2
  exit 1
fi

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  echo "Docker with the compose plugin is needed for the Hold Bridge." >&2
  echo "Install Docker Engine and the docker compose plugin, then run this script again." >&2
  exit 1
fi

# 1. Wazuh central components (official installation assistant).
if [ ! -d /var/ossec ] && [ ! -d /var/wazuh-manager ]; then
  echo "Installing the Wazuh central components. This can take about 10 minutes."
  cd /root
  curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
  bash ./wazuh-install.sh -a
  echo "Wazuh installed. Passwords are in /root/wazuh-install-files.tar (file wazuh-passwords.txt)."
  # Stop accidental upgrades that could break the stack, as Wazuh recommends.
  for repo in /etc/yum.repos.d/wazuh.repo /etc/apt/sources.list.d/wazuh.list; do
    [ -f "$repo" ] && sed -i 's/^enabled=1/enabled=0/' "$repo" || true
  done
else
  echo "Wazuh central components already present. Skipping install."
fi

# 2. Hold Bridge environment.
cd "$HERE"
if [ ! -f .env ]; then
  cp .env.example .env
  chmod 600 .env
fi

if grep -q '^HOLD_ORG_KEY=hld_replace' .env; then
  read -rsp "Paste the workspace API key from Hold (API keys page): " org_key; echo
  sed -i "s|^HOLD_ORG_KEY=.*|HOLD_ORG_KEY=${org_key}|" .env
  unset org_key
fi

if grep -q '^WAZUH_PASSWORD=replace' .env; then
  wazuh_pw=""
  if [ -f /root/wazuh-install-files.tar ]; then
    wazuh_pw="$(tar -O -xvf /root/wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt 2>/dev/null \
      | awk -v u=admin '$0 ~ "^"u":" {f=1} f && /password:/ {gsub(/[\x27 ]/,"",$2); print $2; exit}' || true)"
  fi
  if [ -z "$wazuh_pw" ]; then
    read -rsp "Paste the Wazuh indexer admin password: " wazuh_pw; echo
  fi
  sed -i "s|^WAZUH_PASSWORD=.*|WAZUH_PASSWORD=${wazuh_pw}|" .env
  unset wazuh_pw
fi

host_name="$(hostname -s 2>/dev/null || hostname)"
sed -i "s|^HOLD_EDGE_HOST=.*|HOLD_EDGE_HOST=${host_name}|" .env
sed -i "s|^HOLD_EDGE_AGENT_ID=.*|HOLD_EDGE_AGENT_ID=edge-${host_name}|" .env

mkdir -p data
echo "Starting the Hold Bridge."
docker compose up -d --build
echo "Hold Edge is up. Open Hold, go to Cases, and check Edge sensors."
echo "Actions start in dry run. After you test the host, set HOLD_EDGE_DRY_RUN=0 in .env and run: docker compose up -d"
