#!/usr/bin/env bash
# Install the Wazuh agent on one Linux server and point it at Hold Edge.
#
# Usage:
#   sudo bash install-agent.sh <edge-manager-ip-or-host> <agent-name>
#
# Example:
#   sudo bash install-agent.sh 10.0.0.10 web1
set -euo pipefail

MANAGER="${1:-}"
AGENT_NAME="${2:-$(hostname -s 2>/dev/null || hostname)}"
if [ -z "$MANAGER" ]; then
  echo "Usage: sudo bash install-agent.sh <edge-manager-ip-or-host> [agent-name]" >&2
  exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
  echo "Run this script as root." >&2
  exit 1
fi

if command -v apt-get >/dev/null 2>&1; then
  apt-get update -qq
  apt-get install -y -qq curl gnupg
  curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
  chmod 644 /usr/share/keyrings/wazuh.gpg
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
  apt-get update -qq
  WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_NAME="$AGENT_NAME" apt-get install -y wazuh-agent
elif command -v yum >/dev/null 2>&1 || command -v dnf >/dev/null 2>&1; then
  cat > /etc/yum.repos.d/wazuh.repo <<'EOF'
[wazuh]
gpgcheck=1
gpgkey=https://packages.wazuh.com/key/GPG-KEY-WAZUH
enabled=1
name=EL-$releasever - Wazuh
baseurl=https://packages.wazuh.com/4.x/yum/
protect=1
EOF
  WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_NAME="$AGENT_NAME" yum install -y wazuh-agent
else
  echo "This script supports apt and yum/dnf systems. Install the Wazuh agent package by hand." >&2
  exit 1
fi

systemctl daemon-reload
systemctl enable --now wazuh-agent
echo "Wazuh agent '${AGENT_NAME}' is installed and points to ${MANAGER}."
echo "In Hold, open Cases. The server appears under Edge sensors after the first alert or heartbeat."
