<p align="center">
  <img src="./logo.svg" width="180" alt="bjorn logo" />
</p>

# bjorn

A lightweight Linux security agent for monitoring browser activity and data leaks on work machines. Works on GNOME, KDE, XFCE, and other Linux desktops.

## What it does

- **Screenshot & recording alerts**: Detects screenshots, screen recordings, clipboard image copies, and print-to-PDF when sensitive company pages are open on screen.
- **Personal account detection**: Flags personal email and unauthorized Google accounts (Gmail, Drive, Docs, Sheets) in Chrome and Firefox.
- **Site blocking**: Blocks access to social media, personal webmail, file sharing sites, and pastebins across all connected monitors.
- **Upload tracking**: Logs file uploads from browsers and CLI tools (like `curl`, `rclone`, `wormhole`) along with the file name and size, while ignoring whitelisted work domains.

## How it works

`bjorn` runs as a background binary (`bjorn-agent`) that reads active browser sessions directly from disk and `/proc` without needing a browser extension. On GNOME, a small shell extension (`bjorn@security.local`) sends window focus updates over a local Unix socket (`$XDG_RUNTIME_DIR/bjorn.sock`). On other desktops like KDE or XFCE, the agent handles window detection and screen overlays on its own.

## Configuration

Config is read from:
1. `/etc/bjorn/config.json` (used for admin deployments, takes priority)
2. `~/.config/bjorn/config.json` (used for local installs)

Check [`config.json.example`](./config.json.example) for the default list of sensitive domains, blocked sites, and upload whitelists. Any changes to `config.json` are picked up automatically without restarting the service.

## Setup

### Local install

```bash
chmod +x install-local.sh build.sh
./install-local.sh
```

This installs `~/.local/bin/bjorn-agent`, starts the `bjorn-agent.service` user service, and sets up the GNOME extension if you are on GNOME.

### Admin install (system-wide)

```bash
sudo ./deploy-admin.sh
sudo ./lockdown.sh
```

This installs the binary to `/usr/local/bin/bjorn-agent`, locks `/etc/bjorn/config.json` and `/var/log/bjorn.log` against tampering, sets Firefox's session flush interval via policy, and enables a watchdog timer.

## Logs & SIEM

Events are written as JSON lines to `/var/log/bjorn.log` (or `~/.local/share/bjorn/events.log` for local installs). Wazuh/OSSEC rules are included in [`siem-rules/bjorn.xml`](./siem-rules/bjorn.xml).
