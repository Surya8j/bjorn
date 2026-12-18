# bjorn Installation and Configuration Manual

---

## 1. Overview

**bjorn** is a universal Linux endpoint security and DLP monitor consisting of:
- **`bjorn-agent` (Go Core Daemon)**: Handles all browser session parsing (`SNSS` & `mozLz4`), Google Suite account/Gaia ID resolution, dynamic `/proc` browser profile discovery, screenshot/print process & file monitoring, config hot-reload, and SIEM JSON logging.
- **Desktop Compositor Bridge**:
  - **GNOME (X11 & Wayland)**: Thin GNOME Shell extension (`bjorn@security.local`) that streams window/capture events over `$XDG_RUNTIME_DIR/bjorn.sock` and renders native multi-monitor fullscreen overlays.
  - **KDE Plasma / XFCE / X11**: Built directly into `bjorn-agent` (`xprop` + `xrandr` multi-monitor overlay fallback).

| Detection | What It Does |
|---|---|
| **Screenshot / Capture on Sensitive Site** | Detects `PrintScreen`, XDG portal, screencasts, clipboard image copies, `Ctrl+P` print dialogs, and capture tools (`flameshot`, `spectacle`, `obs`, `grim`, etc.) while sensitive sites/URLs are visible. |
| **Personal Email & Cloud Account** | Detects personal webmail and unauthorized personal Google Suite accounts (`Drive`, `Docs`, `Sheets`, `Gmail`, `Takeout`) via `/u/N` `gaia_cookie` protobufs and Firefox `IndexedDB` Gaia IDs. |
| **Multi-Monitor Blocked Site Overlay** | Covers **every connected monitor** with an `"Access Blocked"` screen (`Press Ctrl + W to close the blocked tab.`) when blocked social media, personal mail, file-upload, or pastebin sites are open. |

---

## 2. Admin Installation (`sudo`)

```bash
cd /path/to/bjorn
sudo chmod +x deploy-admin.sh lockdown.sh build.sh
sudo ./deploy-admin.sh
sudo ./lockdown.sh
```

What this sets up:
1. `/usr/local/bin/bjorn-agent` (immutable via `chattr +i`)
2. `/etc/systemd/user/bjorn-agent.service` + `/etc/systemd/user/bjorn-watchdog.timer`
3. `/usr/share/gnome-shell/extensions/bjorn@security.local/` (immutable via `chattr +i`)
4. `/etc/bjorn/config.json` (root-owned, immutable via `chattr +i`)
5. `/var/log/bjorn.log` (append-only via `chattr +a`)
6. `/etc/firefox/policies/policies.json` (`browser.sessionstore.interval` locked to `2500ms`)

To edit `/etc/bjorn/config.json` after lockdown:
```bash
sudo chattr -i /etc/bjorn/config.json
sudo nano /etc/bjorn/config.json
sudo chattr +i /etc/bjorn/config.json
```
*(Changes hot-reload automatically within 1.5 seconds without restarting the service or desktop.)*

---

## 3. Local Installation (Testing / Dev)

```bash
chmod +x install-local.sh build.sh
./install-local.sh
```

- Binary: `~/.local/bin/bjorn-agent`
- Service: `systemctl --user status bjorn-agent.service`
- Config: `~/.config/bjorn/config.json`
- Log: `~/.local/share/bjorn/events.log`

---

## 4. Configuration Reference

| Key | Type | Description |
|---|---|---|
| `show_icon` | `bool` | Show `:)` / `:(` in the GNOME topbar (`false` runs silently). |
| `warning_duration` | `int` | Seconds to show red `:(` after a warning trigger. |
| `screenshot.enabled` | `bool` | Enable screenshot/screencast/clipboard/print detection on sensitive sites. |
| `screenshot.sensitive_patterns` | `string[]` | Substrings matched against window titles and resolved tab URLs. |
| `screenshot.ignore_patterns` | `string[]` | Search engine / whitelisted patterns to skip. |
| `email.enabled` | `bool` | Enable personal email & Google Suite Gaia ID detection. |
| `email.personal_patterns` | `string[]` | Personal email suffixes (e.g., `@gmail.com`, `@yahoo.com`, `@proton.me`). |
| `email.work_patterns` | `string[]` | Organization domains (e.g., `@example-corp.com`, `example-corp.com`). |
| `blocked_sites.enabled` | `bool` | Enable multi-monitor fullscreen block overlay. |
| `blocked_sites.patterns` | `string[]` | Domains (matched on strict hostname boundaries) or title heuristics to block. |
| `blocked_sites.message` | `string` | Custom message shown above `Press Ctrl + W to close the blocked tab.` |
| `blocked_sites.ignore_patterns` | `string[]` | Whitelisted work domains (`example-corp.com`, etc.). |
| `log_retention_days` | `int` | Days to retain local log entries (`180` default). |
| `log_path` | `string` | Custom log path (empty defaults to `~/.local/share/bjorn/events.log`). |

---

## 5. Reversing Lockdown & Uninstalling

### Admin Uninstall (`sudo`)
```bash
sudo systemctl --global disable bjorn-watchdog.timer bjorn-agent.service
sudo chattr -i -R /usr/share/gnome-shell/extensions/bjorn@security.local 2>/dev/null || true
sudo chattr -i /etc/bjorn/config.json /usr/local/bin/bjorn-agent 2>/dev/null || true
sudo chattr -a /var/log/bjorn.log 2>/dev/null || true
sudo rm -rf /usr/share/gnome-shell/extensions/bjorn@security.local /etc/bjorn
sudo rm -f /usr/local/bin/bjorn-agent /usr/local/bin/bjorn-watchdog.sh /var/log/bjorn.log
sudo rm -f /etc/xdg/autostart/bjorn-watchdog.desktop /etc/systemd/user/bjorn-agent.service /etc/systemd/user/bjorn-watchdog.{service,timer}
sudo rm -f /etc/dconf/db/local.d/00-bjorn /etc/dconf/db/local.d/locks/bjorn
sudo dconf update
```

### Local Uninstall
```bash
systemctl --user disable --now bjorn-agent.service
gnome-extensions disable bjorn@security.local 2>/dev/null || true
rm -rf ~/.local/share/gnome-shell/extensions/bjorn@security.local ~/.config/bjorn ~/.local/share/bjorn
rm -f ~/.local/bin/bjorn-agent ~/.config/systemd/user/bjorn-agent.service
```
