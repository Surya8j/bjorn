#!/bin/bash
set -e

EXT_UUID="bjorn@security.local"
SYSTEM_EXT_DIR="/usr/share/gnome-shell/extensions/$EXT_UUID"
CONFIG_DIR="/etc/bjorn"
LOG_FILE="/var/log/bjorn.log"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

if [ "$EUID" -ne 0 ]; then
    echo "ERROR: This script must be run as root (sudo)."
    exit 1
fi

GO_BIN="$(command -v go || true)"
if [ -z "$GO_BIN" ] && [ -x "/usr/local/go/bin/go" ]; then
    GO_BIN="/usr/local/go/bin/go"
fi

if [ -z "$GO_BIN" ] && [ -n "${SUDO_USER:-}" ] && [ -x "/home/$SUDO_USER/.local/go/bin/go" ]; then
    GO_BIN="/home/$SUDO_USER/.local/go/bin/go"
fi

if [ -n "$GO_BIN" ]; then
    echo "==> Building and installing universal static bjorn-agent..."
    mkdir -p "$SCRIPT_DIR/bin"
    (cd "$SCRIPT_DIR" && CGO_ENABLED=0 "$GO_BIN" build -ldflags="-s -w" -o "$SCRIPT_DIR/bin/bjorn-agent" ./cmd/bjorn-agent)
    install -m 755 "$SCRIPT_DIR/bin/bjorn-agent" /usr/local/bin/bjorn-agent
elif [ -x "$SCRIPT_DIR/bin/bjorn-agent" ]; then
    echo "==> Installing pre-built static bjorn-agent..."
    install -m 755 "$SCRIPT_DIR/bin/bjorn-agent" /usr/local/bin/bjorn-agent
else
    echo "ERROR: Neither Go toolchain nor pre-built ./bin/bjorn-agent found."
    exit 1
fi

# Install universal systemd user unit (runs on GNOME, KDE, XFCE, Wayland & X11)
mkdir -p /etc/systemd/user
cat > /etc/systemd/user/bjorn-agent.service << 'EOF'
[Unit]
Description=Bjorn Universal Endpoint Security Agent
After=graphical-session.target

[Service]
Type=simple
ExecStart=/usr/local/bin/bjorn-agent
Restart=always
RestartSec=1

[Install]
WantedBy=default.target
EOF
systemctl --global enable bjorn-agent.service 2>/dev/null || true

if command -v gnome-shell >/dev/null 2>&1; then
    bash "$SCRIPT_DIR/build.sh"
    mkdir -p "$SYSTEM_EXT_DIR"
    cp "$SCRIPT_DIR/metadata.json" "$SYSTEM_EXT_DIR/"
    cp "$SCRIPT_DIR/extension.js" "$SYSTEM_EXT_DIR/"
fi

# Install config
mkdir -p "$CONFIG_DIR"
if [ ! -f "$CONFIG_DIR/config.json" ]; then
    cp "$SCRIPT_DIR/config.json.example" "$CONFIG_DIR/config.json"
    python3 -c "
import json
with open('$CONFIG_DIR/config.json', 'r') as f:
    cfg = json.load(f)
cfg['log_path'] = '$LOG_FILE'
with open('$CONFIG_DIR/config.json', 'w') as f:
    json.dump(cfg, f, indent=2)
    f.write('\n')
"
    echo "    Created config: $CONFIG_DIR/config.json"
else
    echo "    Config already exists: $CONFIG_DIR/config.json (not overwritten)"
fi

chmod 644 "$CONFIG_DIR/config.json"
chown root:root "$CONFIG_DIR/config.json"

touch "$LOG_FILE"
chmod 662 "$LOG_FILE"
chown root:adm "$LOG_FILE" 2>/dev/null || chown root:root "$LOG_FILE"
chattr +a "$LOG_FILE" 2>/dev/null || true

echo ""
echo "==> Deployment complete!"
echo "  Agent binary: /usr/local/bin/bjorn-agent"
echo "  Config:       $CONFIG_DIR/config.json"
echo "  Log:          $LOG_FILE"
