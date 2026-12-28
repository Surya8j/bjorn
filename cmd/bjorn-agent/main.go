package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

type BridgeRequest struct {
	Type     string       `json:"type"`
	Source   string       `json:"source,omitempty"`
	Tool     string       `json:"tool,omitempty"`
	FilePath string       `json:"file_path,omitempty"`
	Windows  []WindowInfo `json:"windows,omitempty"`
}

var (
	xpropIDRe    = regexp.MustCompile(`0x[0-9a-fA-F]+`)
	wmClassRe    = regexp.MustCompile(`WM_CLASS\([^)]+\)\s*=\s*"([^"]*)",\s*"([^"]*)"`)
	netWmNameRe  = regexp.MustCompile(`_NET_WM_NAME\([^)]+\)\s*=\s*"(.*)"`)
	wmNameRe     = regexp.MustCompile(`WM_NAME\([^)]+\)\s*=\s*"(.*)"`)
)

func getSocketPath() string {
	rt := os.Getenv("XDG_RUNTIME_DIR")
	if rt == "" {
		rt = fmt.Sprintf("/run/user/%d", os.Getuid())
		if _, err := os.Stat(rt); err != nil {
			rt = os.TempDir()
		}
	}
	return filepath.Join(rt, "bjorn.sock")
}

func isAuthorizedBridgePeer(conn net.Conn) bool {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	var cred *syscall.Ucred
	var credErr error
	err = raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err != nil || credErr != nil || cred == nil {
		return false
	}
	if cred.Uid != uint32(os.Getuid()) {
		return false
	}
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", cred.Pid))
	if err == nil {
		exe = strings.TrimSuffix(exe, " (deleted)")
		if strings.HasPrefix(exe, "/usr/bin/") || strings.HasPrefix(exe, "/bin/") || strings.HasPrefix(exe, "/usr/libexec/") || strings.HasPrefix(exe, "/usr/lib/") {
			base := strings.ToLower(filepath.Base(exe))
			if base == "gnome-shell" || base == "kwin_wayland" || base == "kwin_x11" {
				return true
			}
		}
	}
	return false
}

func getX11VisibleWindows() []WindowInfo {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "xprop", "-root", "_NET_CLIENT_LIST").Output()
	if err != nil {
		return nil
	}
	ids := xpropIDRe.FindAllString(string(out), -1)
	var windows []WindowInfo
	for _, wid := range ids {
		wctx, wcancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
		infoBytes, err := exec.CommandContext(wctx, "xprop", "-id", wid, "WM_CLASS", "_NET_WM_NAME", "WM_NAME", "_NET_WM_STATE").Output()
		wcancel()
		if err != nil {
			continue
		}
		info := string(infoBytes)
		if strings.Contains(info, "_NET_WM_STATE_HIDDEN") {
			continue
		}
		wmClass := ""
		if m := wmClassRe.FindStringSubmatch(info); len(m) > 2 {
			wmClass = m[2]
		}
		title := ""
		if m := netWmNameRe.FindStringSubmatch(info); len(m) > 1 {
			title = m[1]
		} else if m := wmNameRe.FindStringSubmatch(info); len(m) > 1 {
			title = m[1]
		}
		if wmClass != "" || title != "" {
			focused := strings.Contains(info, "_NET_WM_STATE_FOCUSED")
			windows = append(windows, WindowInfo{ID: wid, WMClass: wmClass, Title: title, Focused: focused})
		}
	}
	return windows
}

func hasRunningBrowserProcess() bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, ent := range entries {
		if !ent.IsDir() || ent.Name()[0] < '0' || ent.Name()[0] > '9' {
			continue
		}
		rawCmd, err := os.ReadFile(filepath.Join("/proc", ent.Name(), "cmdline"))
		if err != nil || len(rawCmd) == 0 {
			continue
		}
		parts := strings.Split(string(rawCmd), "\x00")
		exe := strings.ToLower(filepath.Base(parts[0]))
		if strings.Contains(exe, "chrome") || strings.Contains(exe, "chromium") ||
			strings.Contains(exe, "firefox") || strings.Contains(exe, "brave") ||
			strings.Contains(exe, "msedge") || strings.Contains(exe, "vivaldi") ||
			strings.Contains(exe, "librewolf") || strings.Contains(exe, "zen") {
			if !strings.Contains(strings.ToLower(string(rawCmd)), "--headless") {
				return true
			}
		}
	}
	return false
}

func getStandaloneVisibleWindows(scanner *SessionScanner, cfg Config) []WindowInfo {
	wins := getX11VisibleWindows()
	hasBrowserWin := false
	for _, w := range wins {
		if isBrowserWindow(w) {
			hasBrowserWin = true
			break
		}
	}
	// On Wayland desktops without a GNOME bridge (e.g. Fedora KDE Wayland), native Wayland browsers
	// do not appear in X11 xprop. Synthesize active browser windows directly from active session tabs.
	if !hasBrowserWin && (os.Getenv("XDG_SESSION_TYPE") == "wayland" || os.Getenv("WAYLAND_DISPLAY") != "") && hasRunningBrowserProcess() {
		tabs := scanner.GetOpenSessionTabs(cfg)
		for i, t := range tabs {
			if !t.Active {
				continue
			}
			title := t.Title
			if title == "" {
				title = t.URL
			}
			wmc := "google-chrome"
			if t.Browser == "firefox" {
				wmc = "firefox"
			}
			wins = append(wins, WindowInfo{
				ID:      fmt.Sprintf("wayland-%s-%d", t.Browser, i),
				WMClass: wmc,
				Title:   title,
				Focused: true,
			})
		}
	}
	return wins
}

type OverlayController struct {
	mu      sync.Mutex
	cmd     *exec.Cmd
	running bool
}

func (oc *OverlayController) Show(msg string) {
	oc.mu.Lock()
	defer oc.mu.Unlock()
	if oc.running && oc.cmd != nil && oc.cmd.Process != nil {
		return
	}
	pyCode := fmt.Sprintf(`import re, subprocess, sys

msg = %q
hint = "Press Ctrl + W to close the blocked tab."

def forward_ctrl_w(_event=None):
    subprocess.Popen(["xdotool", "key", "ctrl+w"], stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    sys.exit(0)

try:
    import tkinter as tk
    monitors = []
    try:
        out = subprocess.check_output(["xrandr", "--listmonitors"], stderr=subprocess.DEVNULL, text=True, timeout=1.5)
        for m in re.finditer(r"(\d+)/\d+x(\d+)/\d+\+(-?\d+)\+(-?\d+)", out):
            monitors.append((int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))))
    except Exception:
        pass
    root = tk.Tk()
    root.withdraw()
    if not monitors:
        monitors = [(root.winfo_screenwidth(), root.winfo_screenheight(), 0, 0)]
    for w, h, x, y in monitors:
        win = tk.Toplevel(root)
        win.overrideredirect(True)
        win.attributes("-topmost", True)
        try:
            win.attributes("-type", "splash")
        except Exception:
            pass
        win.geometry(f"{w}x{h}+{x}+{y}")
        win.configure(bg="#0f0f14")
        win.bind("<Control-w>", forward_ctrl_w)
        win.bind("<Control-W>", forward_ctrl_w)
        frame = tk.Frame(win, bg="#0f0f14")
        frame.place(relx=0.5, rely=0.5, anchor="center")
        tk.Label(frame, text="Access Blocked", fg="#ff4444", bg="#0f0f14", font=("Sans", 32, "bold")).pack(pady=(0, 12))
        tk.Label(frame, text=msg, fg="#cccccc", bg="#0f0f14", font=("Sans", 18)).pack(pady=(0, 20))
        tk.Label(frame, text=hint, fg="#999999", bg="#0f0f14", font=("Sans", 14)).pack()
        win.lift()
    root.mainloop()
    sys.exit(0)
except Exception:
    pass

for qt_mod in ("PyQt6", "PyQt5", "PySide6"):
    try:
        QtWidgets = __import__(qt_mod + ".QtWidgets", fromlist=["QApplication", "QWidget", "QVBoxLayout", "QLabel"])
        QtCore = __import__(qt_mod + ".QtCore", fromlist=["Qt"])
        app = QtWidgets.QApplication(sys.argv)
        wins = []
        for screen in app.screens():
            geom = screen.geometry()
            w = QtWidgets.QWidget()
            try:
                w.setAttribute(QtCore.Qt.WidgetAttribute.WA_ShowWithoutActivating, True)
                w.setWindowFlags(QtCore.Qt.WindowType.WindowStaysOnTopHint | QtCore.Qt.WindowType.FramelessWindowHint | QtCore.Qt.WindowType.WindowDoesNotAcceptFocus)
            except Exception:
                pass
            w.setStyleSheet("background-color: #0f0f14;")
            w.setGeometry(geom)
            layout = QtWidgets.QVBoxLayout(w)
            layout.addStretch()
            l1 = QtWidgets.QLabel("Access Blocked")
            l1.setStyleSheet("color: #ff4444; font-size: 32px; font-weight: bold;")
            l2 = QtWidgets.QLabel(msg)
            l2.setStyleSheet("color: #cccccc; font-size: 18px;")
            l3 = QtWidgets.QLabel(hint)
            l3.setStyleSheet("color: #999999; font-size: 14px;")
            for lbl in (l1, l2, l3):
                layout.addWidget(lbl)
            layout.addStretch()
            w.showFullScreen()
            wins.append(w)
        app.exec()
        sys.exit(0)
    except Exception:
        pass
`, msg)
	cmd := exec.Command("python3", "-c", pyCode)
	if err := cmd.Start(); err == nil {
		oc.cmd = cmd
		oc.running = true
		go func(c *exec.Cmd) {
			_ = c.Wait()
			oc.mu.Lock()
			if oc.cmd == c {
				oc.running = false
				oc.cmd = nil
			}
			oc.mu.Unlock()
		}(cmd)
	}
}

func (oc *OverlayController) Dismiss() {
	oc.mu.Lock()
	defer oc.mu.Unlock()
	if oc.cmd != nil && oc.cmd.Process != nil {
		_ = oc.cmd.Process.Kill()
		oc.cmd = nil
		oc.running = false
	}
}

func main() {
	cfgMgr := NewConfigManager()
	scanner := NewSessionScanner()
	engine := NewEngine(cfgMgr, scanner)
	sysMon := NewSystemMonitor(engine)
	overlay := &OverlayController{}

	sockPath := getSocketPath()
	lockPath := sockPath + ".lock"
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err == nil {
		if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			// Another bjorn-agent instance is already running for this user
			os.Exit(0)
		}
		defer lockFile.Close()
	}

	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[bjorn-agent] Failed to listen on %s: %v\n", sockPath, err)
		os.Exit(1)
	}
	_ = os.Chmod(sockPath, 0o600)

	var bridgeMu sync.Mutex
	var lastBridgeActivity time.Time
	var pendingWarn bool
	bridgeActive := func() bool {
		bridgeMu.Lock()
		defer bridgeMu.Unlock()
		return !lastBridgeActivity.IsZero() && time.Since(lastBridgeActivity) < 5*time.Second
	}
	touchBridge := func() {
		bridgeMu.Lock()
		lastBridgeActivity = time.Now()
		bridgeMu.Unlock()
	}
	setPendingWarn := func() {
		bridgeMu.Lock()
		pendingWarn = true
		bridgeMu.Unlock()
	}
	consumePendingWarn := func() bool {
		bridgeMu.Lock()
		defer bridgeMu.Unlock()
		w := pendingWarn
		pendingWarn = false
		return w
	}

	// Accept compositor bridge connections (GNOME Shell extension, KWin bridge, etc.)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if !isAuthorizedBridgePeer(c) {
					return
				}
				sc := bufio.NewScanner(c)
				sc.Buffer(make([]byte, 256*1024), 1024*1024)
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				for sc.Scan() {
					_ = c.SetDeadline(time.Now().Add(2 * time.Second))
					touchBridge()
					var req BridgeRequest
					if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
						continue
					}
					var resp any
					switch req.Type {
					case "windows":
						overlay.Dismiss()
						eval := engine.EvaluateWindows(req.Windows)
						if consumePendingWarn() {
							eval.Warn = true
						}
						resp = eval
					case "screenshot":
						warn := engine.OnScreenshotDetected(req.Source, req.Tool, req.Windows)
						resp = map[string]bool{"warn": warn}
					case "upload":
						warn := engine.OnFileUploadDetected(req.Source, req.FilePath, req.Tool, req.Windows)
						resp = map[string]bool{"warn": warn}
					case "dnd_drop":
						warn := false
						var files []string
						if req.FilePath != "" {
							files = parseURIListToFiles(req.FilePath)
						}
						if len(files) == 0 {
							files = readDroppedFileURIs()
						}
						for _, fp := range files {
							if engine.OnFileUploadDetected("drag_and_drop", fp, req.Tool, req.Windows) {
								warn = true
							}
						}
						resp = map[string]bool{"warn": warn}
					case "ping":
						resp = map[string]bool{"ok": true}
					default:
						resp = map[string]bool{"ok": true}
					}
					b, _ := json.Marshal(resp)
					_, _ = c.Write(append(b, '\n'))
				}
			}(conn)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-sigCh:
			overlay.Dismiss()
			_ = ln.Close()
			_ = os.Remove(sockPath)
			return
		case <-ticker.C:
			if cfgMgr.Reload(false) {
				engine.ResolveLogPath()
			}
			sysMon.PollProcAndFiles(func() {
				setPendingWarn()
			})

			// Standalone / KDE / Wayland / X11 fallback whenever no compositor bridge is attached
			if !bridgeActive() {
				wins := getStandaloneVisibleWindows(scanner, cfgMgr.Get())
				if len(wins) > 0 {
					res := engine.EvaluateWindows(wins)
					if res.Block {
						overlay.Show(res.Message)
					} else {
						overlay.Dismiss()
					}
				} else {
					overlay.Dismiss()
				}
			}
		}
	}
}
