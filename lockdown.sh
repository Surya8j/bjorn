#!/bin/bash
# lockdown.sh — Lock bjorn specifically without affecting other extensions
# Must be run as root after deploy-admin.sh
set -e

EXT_UUID="bjorn@security.local"
EXT_SYS="/usr/share/gnome-shell/extensions/$EXT_UUID"
WATCHDOG_SCRIPT="/usr/local/bin/bjorn-watchdog.sh"

# ── 1. dconf: lock only the master kill-switch ───────────────────────────────
# This prevents users from disabling ALL extensions at once via the toggle.
# We do NOT lock enabled-extensions — users can still manage other extensions.

PROFILE="/etc/dconf/profile/user"
if [ ! -f "$PROFILE" ]; then
    printf 'user-db:user\nsystem-db:local\n' > "$PROFILE"
    echo "==> Created $PROFILE"
elif ! grep -q "system-db:local" "$PROFILE"; then
    echo "system-db:local" >> "$PROFILE"
    echo "==> Updated $PROFILE"
else
    echo "==> $PROFILE already configured"
fi

mkdir -p /etc/dconf/db/local.d

cat > /etc/dconf/db/local.d/00-bjorn << 'EOF'
[org/gnome/shell]
disable-user-extensions=false
EOF

mkdir -p /etc/dconf/db/local.d/locks

cat > /etc/dconf/db/local.d/locks/bjorn << 'EOF'
/org/gnome/shell/disable-user-extensions
EOF

dconf update
echo "==> dconf: kill-switch locked (other extensions unaffected)"

# ── 2. Watchdog script ───────────────────────────────────────────────────────
# Re-enables bjorn if a user disables it (GNOME or KDE) and prevents local shadowing.

cat > "$WATCHDOG_SCRIPT" << EOF
#!/bin/bash
if [ -d "$EXT_SYS" ] && [ -d "\$HOME/.local/share/gnome-shell/extensions/$EXT_UUID" ]; then
    rm -rf "\$HOME/.local/share/gnome-shell/extensions/$EXT_UUID" 2>/dev/null || true
fi
# Remove any user-level systemd unit masks or overrides
rm -f "\$HOME/.config/systemd/user/bjorn-agent.service" "\$HOME/.config/systemd/user/bjorn-watchdog.service" "\$HOME/.config/systemd/user/bjorn-watchdog.timer" 2>/dev/null || true
gnome-extensions enable $EXT_UUID 2>/dev/null || true
if command -v systemctl >/dev/null 2>&1; then
    systemctl --user daemon-reload 2>/dev/null || true
    systemctl --user enable --now bjorn-agent.service 2>/dev/null || true
fi
if [ -x /usr/local/bin/bjorn-agent ]; then
    # Resume if paused with SIGSTOP, or start if not running
    pkill -CONT -u "\$USER" -x "bjorn-agent" 2>/dev/null || true
    pgrep -u "\$USER" -x "bjorn-agent" >/dev/null 2>&1 || nohup /usr/local/bin/bjorn-agent >/dev/null 2>&1 &
fi
EOF

chmod +x "$WATCHDOG_SCRIPT"
echo "==> Written $WATCHDOG_SCRIPT"

# ── 3. XDG autostart — re-enable at every session login ─────────────────────
# Runs after GNOME Shell is up, so gnome-extensions works reliably.

mkdir -p /etc/xdg/autostart

cat > /etc/xdg/autostart/bjorn-watchdog.desktop << EOF
[Desktop Entry]
Type=Application
Name=bjorn watchdog
Exec=/bin/bash -c 'sleep 5 && $WATCHDOG_SCRIPT'
NoDisplay=true
X-GNOME-Autostart-enabled=true
EOF

echo "==> XDG autostart entry created"

# ── 4. systemd user timer — re-enable every 5s mid-session ──────────────────
# Catches mid-session disables without waiting for next login.

mkdir -p /etc/systemd/user

cat > /etc/systemd/user/bjorn-watchdog.service << EOF
[Unit]
Description=Ensure bjorn extension stays enabled

[Service]
Type=oneshot
ExecStart=$WATCHDOG_SCRIPT
EOF

cat > /etc/systemd/user/bjorn-watchdog.timer << 'EOF'
[Unit]
Description=bjorn watchdog timer

[Timer]
OnBootSec=5s
OnUnitActiveSec=5s
AccuracySec=1s

[Install]
WantedBy=timers.target
EOF

if systemctl --global enable bjorn-watchdog.timer 2>/dev/null; then
    echo "==> systemd user timer enabled globally"
else
    echo "==> Note: systemctl --global not available — users should run:"
    echo "    systemctl --user enable --now bjorn-watchdog.timer"
fi

# ── 5. Protect extension files ───────────────────────────────────────────────

if [ -d "$EXT_SYS" ]; then
    chattr +i -R "$EXT_SYS"
    echo "==> chattr +i applied to $EXT_SYS"
else
    echo "WARNING: $EXT_SYS not found — run deploy-admin.sh first"
fi

if [ -f "/etc/bjorn/config.json" ]; then
    chattr +i /etc/bjorn/config.json
    echo "==> chattr +i applied to /etc/bjorn/config.json"
fi

if [ -f "/usr/local/bin/bjorn-agent" ]; then
    chattr +i /usr/local/bin/bjorn-agent
    echo "==> chattr +i applied to /usr/local/bin/bjorn-agent"
fi

# ── 6. Lock Firefox sessionstore interval to 2.5s (matches Chrome) ───────────
mkdir -p /etc/firefox/policies
python3 - << 'PYEOF'
import json, os
path = "/etc/firefox/policies/policies.json"
data = {}
if os.path.exists(path):
    try:
        with open(path, "r") as f:
            data = json.load(f)
    except Exception:
        data = {}
policies = data.setdefault("policies", {})
prefs = policies.setdefault("Preferences", {})
prefs["browser.sessionstore.interval"] = {"Value": 2500, "Status": "locked"}
with open(path, "w") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
PYEOF
chmod 644 /etc/firefox/policies/policies.json
echo "==> Firefox policy locked: browser.sessionstore.interval = 2500ms"

echo ""
echo "==> Lockdown complete."
echo ""
echo "What's protected:"
echo "  - Master kill-switch locked via dconf (users can still manage other extensions)"
echo "  - Extension re-enabled at every login (XDG autostart)"
echo "  - Extension re-enabled every 5s mid-session (systemd timer)"
echo "  - Extension files immutable (chattr +i)"
echo ""
echo "Users must log out and back in for changes to take effect."
echo ""
echo "To reverse lockdown:"
echo "  systemctl --global disable bjorn-watchdog.timer"
echo "  rm /etc/xdg/autostart/bjorn-watchdog.desktop"
echo "  rm /etc/systemd/user/bjorn-watchdog.{service,timer}"
echo "  rm $WATCHDOG_SCRIPT"
echo "  rm /etc/dconf/db/local.d/00-bjorn"
echo "  rm /etc/dconf/db/local.d/locks/bjorn"
echo "  dconf update"
echo "  chattr -i -R $EXT_SYS"
echo "  chattr -i /etc/bjorn/config.json"
