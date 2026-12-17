#!/bin/sh
# Install Hold on a Linux server (Debian/Ubuntu) with web, mail gateway,
# mailbox watcher and daily server guard. Run as root from the hold folder.
set -e
APP=${HOLD_HOME:-/opt/hold}
if [ "$(id -u)" -ne 0 ]; then echo "Run with sudo"; exit 1; fi
apt-get update
apt-get install -y python3 python3-venv python3-pip
mkdir -p "$APP" /etc/hold/tls
cp -r . "$APP" 2>/dev/null || true
cd "$APP"
python3 -m venv .venv
.venv/bin/pip install -q -r requirements.txt
if [ ! -f .env ]; then cp .env.example .env; echo "Edit $APP/.env before starting"; fi
for unit in hold-web hold-gateway hold-guard hold-guard.timer hold-watch hold-watch.timer; do
  cp "deploy/$unit.service" "$APP/" 2>/dev/null || true
  cp "deploy/$unit.timer" "$APP/" 2>/dev/null || true
done
cp deploy/hold-web.service deploy/hold-gateway.service deploy/hold-guard.service deploy/hold-guard.timer deploy/hold-watch.service deploy/hold-watch.timer /etc/systemd/system/
sed -i "s#/opt/hold#$APP#g" /etc/systemd/system/hold-*.service /etc/systemd/system/hold-*.timer
systemctl daemon-reload
systemctl enable --now hold-web.service
systemctl enable --now hold-guard.timer
systemctl enable --now hold-watch.timer
echo "Hold is installed. Start the gateway when your mail server is ready:"
echo "  systemctl enable --now hold-gateway.service"
echo "Put your TLS certificate at /etc/hold/tls/fullchain.pem and key at /etc/hold/tls/privkey.pem before starting the gateway."
echo "Then point your mail server or Gmail routing to this server on port 2525."
