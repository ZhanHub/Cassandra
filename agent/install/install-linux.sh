#!/usr/bin/env bash
set -euo pipefail

: "${PHANTOM_SERVER:?укажите PHANTOM_SERVER, например https://siem.example.kz}"
: "${PHANTOM_AGENT_TOKEN:?укажите PHANTOM_AGENT_TOKEN из раздела «Агенты»}"
ENFORCE="${PHANTOM_ENFORCE_BLOCKS:-0}"

if [ "$(id -u)" -ne 0 ]; then
    echo "запустите от root: sudo -E $0" >&2
    exit 1
fi

SRC="$(cd "$(dirname "$0")/../.." && pwd)"
DEST=/opt/cassandra-agent

install -d -m 0755 "$DEST" /etc/cassandra-agent /var/lib/cassandra-agent
if [ -x "$SRC/dist/cassandra-agent" ]; then
    install -m 0755 "$SRC/dist/cassandra-agent" "$DEST/cassandra-agent"
    EXEC="$DEST/cassandra-agent"
else
    rm -rf "$DEST/agent" && cp -r "$SRC/agent" "$DEST/agent"
    python3 -m venv "$DEST/venv"
    "$DEST/venv/bin/pip" install -q requests psutil
    EXEC="$DEST/venv/bin/python -m agent"
fi

umask 077
cat > /etc/cassandra-agent/agent.env <<ENV
PHANTOM_SERVER=$PHANTOM_SERVER
PHANTOM_AGENT_TOKEN=$PHANTOM_AGENT_TOKEN
PHANTOM_AGENT_STATE=/var/lib/cassandra-agent
ENV

EXTRA=""
[ "$ENFORCE" = "1" ] && EXTRA="--enforce-blocks"

cat > /etc/systemd/system/cassandra-agent.service <<UNIT
[Unit]
Description=Cassandra SIEM agent
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/cassandra-agent/agent.env
WorkingDirectory=$DEST
ExecStart=$EXEC --follow $EXTRA
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now cassandra-agent
systemctl --no-pager status cassandra-agent | head -5
