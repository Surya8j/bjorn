#!/bin/bash
set -e

EXT_UUID="bjorn@security.local"
EXT_DIR="$HOME/.local/share/gnome-shell/extensions/$EXT_UUID"
BIN_DIR="$HOME/.local/bin"
CONFIG_DIR="$HOME/.config/bjorn"
SYSTEMD_USER_DIR="$HOME/.config/systemd/user"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

GO_BIN="$(command -v go || true)"
if [ -z "$GO_BIN" ] && [ -x "$HOME/.local/go/bin/go" ]; then
    GO_BIN="$HOME/.local/go/bin/go"
fi
if [ -z "$GO_BIN" ] && [ -x "/usr/local/go/bin/go" ]; then
    GO_BIN="/usr/local/go/bin/go"
fi

if [ -n "$GO_BIN" ]; then
    echo "==> Building universal static bjorn-agent (Go)..."
    mkdir -p "$BIN_DIR" "$SCRIPT_DIR/bin"
    (cd "$SCRIPT_DIR" && CGO_ENABLED=0 "$GO_BIN" build -ldflags="-s -w" -o "$SCRIPT_DIR/bin/bjorn-agent" ./cmd/bjorn-agent)
    install -m 755 "$SCRIPT_DIR/bin/bjorn-agent" "$BIN_DIR/bjorn-agent"
elif [ -x "$SCRIPT_DIR/bin/bjorn-agent" ]; then
    echo "==> Installing pre-built static bjorn-agent..."
    mkdir -p "$BIN_DIR"
    install -m 755 "$SCRIPT_DIR/bin/bjorn-agent" "$BIN_DIR/bjorn-agent"
else
    echo "ERROR: Neither Go toolchain nor pre-built ./bin/bjorn-agent found."
    exit 1
fi

if command -v gnome-shell >/dev/null 2>&1; then
    echo "==> Building GNOME Shell thin bridge..."
    bash "$SCRIPT_DIR/build.sh"

    echo "==> Installing bjorn GNOME bridge locally..."
    mkdir -p "$EXT_DIR"
    cp "$SCRIPT_DIR/metadata.json" "$EXT_DIR/"
    cp "$SCRIPT_DIR/extension.js" "$EXT_DIR/"
fi

# Install systemd --user service (works universally on GNOME, KDE, XFCE, i3, Wayland & X11)
mkdir -p "$SYSTEMD_USER_DIR"
cat > "$SYSTEMD_USER_DIR/bjorn-agent.service" << EOF
[Unit]
Description=Bjorn Universal Endpoint Security Agent
After=graphical-session.target

[Service]
Type=simple
ExecStart=$BIN_DIR/bjorn-agent
Restart=always
RestartSec=2

[Install]
WantedBy=default.target
EOF

# Set up user config (do not overwrite existing local config)
mkdir -p "$CONFIG_DIR"
if [ ! -f "$CONFIG_DIR/config.json" ]; then
    cp "$SCRIPT_DIR/config.json.example" "$CONFIG_DIR/config.json"
    echo "    Created config: $CONFIG_DIR/config.json"
else
    echo "    Keeping existing local config: $CONFIG_DIR/config.json"
fi

mkdir -p "$HOME/.local/share/bjorn"

# Tune local Firefox/Zen/LibreWolf sessionstore write interval from 15s -> 2.5s (matches Chrome)
for ff_dir in "$HOME/.mozilla/firefox" "$HOME/snap/firefox/common/.mozilla/firefox" "$HOME/.var/app/org.mozilla.firefox/.mozilla/firefox" "$HOME/.zen" "$HOME/.librewolf"; do
    [ -d "$ff_dir" ] || continue
    for prof in "$ff_dir"/*; do
        [ -f "$prof/places.sqlite" ] || continue
        user_js="$prof/user.js"
        if ! grep -q 'browser.sessionstore.interval' "$user_js" 2>/dev/null; then
            echo 'user_pref("browser.sessionstore.interval", 2500);' >> "$user_js"
            echo "    Set Firefox sessionstore interval (2500ms) in $user_js"
        fi
    done
done

if command -v systemctl >/dev/null 2>&1; then
    systemctl --user daemon-reload
    systemctl --user enable bjorn-agent.service
    systemctl --user restart bjorn-agent.service
    echo "==> Started/restarted systemd user service: bjorn-agent.service"
fi

echo ""
echo "==> Universal installation complete!"
echo "  Agent binary: $BIN_DIR/bjorn-agent"
echo "  Config:       $CONFIG_DIR/config.json"
echo "  Log:          ~/.local/share/bjorn/events.log"
