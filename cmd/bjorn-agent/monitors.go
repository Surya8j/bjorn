package main

import (
	"bytes"
	"context"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var ScreenshotTools = []string{
	"flameshot", "spectacle", "gnome-screenshot",
	"xfce4-screenshooter", "mate-screenshot",
	"ksnip", "shutter", "peek", "kazam", "obs",
	"simplescreenrecorder", "scrot", "maim", "wf-recorder", "kooha", "grim", "slurp",
	"grimshot", "import", "xwd", "ffmpeg", "gst-launch-1.0",
}

var UploadCapableProcs = []string{
	"chrome", "chromium", "brave", "msedge", "vivaldi",
	"firefox", "librewolf", "zen",
	"slack", "discord", "telegram-desktop", "whatsapp", "signal-desktop",
	"thunderbird", "postman", "insomnia", "zoom", "teams",
}

var (
	xbelBookmarkRe = regexp.MustCompile(`(?s)<bookmark\s+href="file://([^"]+)"[^>]*>(.*?)</bookmark>`)
	xbelAppRe      = regexp.MustCompile(`<bookmark:application\s+name="([^"]+)"[^>]*modified="([^"]+)"`)
)

type SystemMonitor struct {
	engine          *Engine
	homeDir         string
	xbelPath        string
	lastXbelMtime   int64
	lastXbelSize    int64
	knownXbelKeys   map[string]bool
	knownUploadFds  map[string]bool
	knownPrintPids  map[int]bool
	knownToolPids   map[int]bool
	knownFiles      map[string]int64
	watchDirs       []string
	dndMu           sync.Mutex
	cachedDndFiles  []string
	cachedDndTime   time.Time
	lastInotifyFile string
	lastInotifyTime time.Time
}

func NewSystemMonitor(engine *Engine) *SystemMonitor {
	home, _ := os.UserHomeDir()
	dirSet := map[string]bool{
		filepath.Join(home, "Pictures"):                true,
		filepath.Join(home, "Pictures", "Screenshots"): true,
		filepath.Join(home, "Pictures", "Screencasts"): true,
		filepath.Join(home, "Videos"):                  true,
		filepath.Join(home, "Videos", "Screencasts"):   true,
		filepath.Join(home, "Desktop"):                 true,
		filepath.Join(home, "Downloads"):               true,
	}

	if raw, err := os.ReadFile(filepath.Join(home, ".config", "user-dirs.dirs")); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "XDG_PICTURES_DIR=") || strings.HasPrefix(line, "XDG_VIDEOS_DIR=") || strings.HasPrefix(line, "XDG_DOWNLOAD_DIR=") {
				parts := strings.SplitN(line, "=", 2)
				if len(parts) == 2 {
					val := strings.Trim(parts[1], `"`)
					val = strings.ReplaceAll(val, "$HOME", home)
					if val != "" {
						dirSet[val] = true
						dirSet[filepath.Join(val, "Screenshots")] = true
						dirSet[filepath.Join(val, "Screencasts")] = true
					}
				}
			}
		}
	}

	if raw, err := os.ReadFile(filepath.Join(home, ".config", "flameshot", "flameshot.ini")); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "savePath=") {
				val := strings.TrimSpace(strings.TrimPrefix(line, "savePath="))
				if val != "" {
					dirSet[val] = true
				}
			}
		}
	}

	dirs := make([]string, 0, len(dirSet))
	for d := range dirSet {
		dirs = append(dirs, d)
	}
	sm := &SystemMonitor{
		engine:         engine,
		homeDir:        home,
		xbelPath:       filepath.Join(home, ".local", "share", "recently-used.xbel"),
		knownXbelKeys:  make(map[string]bool),
		knownUploadFds: make(map[string]bool),
		knownPrintPids: make(map[int]bool),
		knownToolPids:  make(map[int]bool),
		knownFiles:     make(map[string]int64),
		watchDirs:      dirs,
	}
	sm.seedFiles()
	sm.scanProc(nil, true)
	sm.scanXbelUploads(nil, true)
	go sm.runInotifyUploadWatcher()
	return sm
}

func (sm *SystemMonitor) runInotifyUploadWatcher() {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil || fd < 0 {
		return
	}
	defer syscall.Close(fd)

	wdToDir := make(map[int32]string)
	addWatchDir := func(d string) {
		st, err := os.Stat(d)
		if err != nil || !st.IsDir() {
			return
		}
		wd, err := syscall.InotifyAddWatch(fd, d, syscall.IN_OPEN|syscall.IN_ACCESS)
		if err == nil && wd >= 0 {
			wdToDir[int32(wd)] = d
		}
		// Also watch 1 level of subdirectories
		if ents, err := os.ReadDir(d); err == nil {
			for _, e := range ents {
				if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
					sub := filepath.Join(d, e.Name())
					if swd, err := syscall.InotifyAddWatch(fd, sub, syscall.IN_OPEN|syscall.IN_ACCESS); err == nil && swd >= 0 {
						wdToDir[int32(swd)] = sub
					}
				}
			}
		}
	}

	for _, base := range []string{"Downloads", "Documents", "Desktop", "Pictures", "Videos"} {
		addWatchDir(filepath.Join(sm.homeDir, base))
	}

	buf := make([]byte, 16*1024)
	for {
		n, err := syscall.Read(fd, buf)
		if err != nil || n < syscall.SizeofInotifyEvent {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		offset := 0
		for offset+syscall.SizeofInotifyEvent <= n {
			ev := (*syscall.InotifyEvent)(unsafe.Pointer(&buf[offset]))
			nameLen := int(ev.Len)
			nameStart := offset + syscall.SizeofInotifyEvent
			offset = nameStart + nameLen
			if nameLen <= 0 || offset > n {
				continue
			}
			if ev.Mask&syscall.IN_ISDIR != 0 {
				continue
			}
			nameBytes := bytes.TrimRight(buf[nameStart:nameStart+nameLen], "\x00")
			if len(nameBytes) == 0 || nameBytes[0] == '.' {
				continue
			}
			dir, ok := wdToDir[ev.Wd]
			if !ok {
				continue
			}
			fullPath := filepath.Join(dir, string(nameBytes))
			if sm.isUserUploadableFile(fullPath) {
				sm.dndMu.Lock()
				sm.lastInotifyFile = fullPath
				sm.lastInotifyTime = time.Now()
				sm.dndMu.Unlock()
			}
		}
	}
}

func (sm *SystemMonitor) OnDndStart() {
	sm.dndMu.Lock()
	sm.lastInotifyFile = ""
	sm.dndMu.Unlock()
	go func() {
		// Poll briefly while the drag is active and XdndSelection is owned by the source app
		for attempt := 0; attempt < 6; attempt++ {
			files := readDroppedFileURIs()
			if len(files) > 0 {
				sm.dndMu.Lock()
				sm.cachedDndFiles = files
				sm.cachedDndTime = time.Now()
				sm.dndMu.Unlock()
				return
			}
			time.Sleep(80 * time.Millisecond)
		}
	}()
}

func (sm *SystemMonitor) ConsumeDndFiles(explicitURIList string) []string {
	if explicitURIList != "" {
		if files := parseURIListToFiles(explicitURIList); len(files) > 0 {
			return files
		}
	}
	sm.dndMu.Lock()
	if len(sm.cachedDndFiles) > 0 && time.Since(sm.cachedDndTime) < 30*time.Second {
		out := sm.cachedDndFiles
		sm.cachedDndFiles = nil
		sm.dndMu.Unlock()
		return out
	}
	inotifyFile := sm.lastInotifyFile
	inotifyTime := sm.lastInotifyTime
	sm.dndMu.Unlock()

	if files := readDroppedFileURIs(); len(files) > 0 {
		return files
	}
	if inotifyFile != "" && time.Since(inotifyTime) < 4*time.Second {
		return []string{inotifyFile}
	}
	return nil
}

func (sm *SystemMonitor) seedFiles() {
	for _, d := range sm.watchDirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if !ent.IsDir() {
				if info, err := ent.Info(); err == nil {
					sm.knownFiles[filepath.Join(d, ent.Name())] = info.ModTime().UnixNano()
				}
			}
		}
	}
}

func (sm *SystemMonitor) PollProcAndFiles(onWarn func()) {
	sm.scanProc(onWarn, false)
	sm.scanFiles(onWarn)
	sm.scanXbelUploads(onWarn, false)
}

func (sm *SystemMonitor) scanXbelUploads(onWarn func(), seedOnly bool) {
	st, err := os.Stat(sm.xbelPath)
	if err != nil {
		return
	}
	mtime := st.ModTime().UnixNano()
	size := st.Size()
	if !seedOnly && mtime == sm.lastXbelMtime && size == sm.lastXbelSize {
		return
	}
	sm.lastXbelMtime = mtime
	sm.lastXbelSize = size

	f, err := os.Open(sm.xbelPath)
	if err != nil {
		return
	}
	defer f.Close()

	// Read tail (up to 128 KB) where recent bookmarks live
	readSize := size
	var offset int64
	if readSize > 128*1024 {
		offset = size - 128*1024
		readSize = 128 * 1024
	}
	buf := make([]byte, readSize)
	n, err := f.ReadAt(buf, offset)
	if err != nil && n == 0 {
		return
	}
	content := string(buf[:n])

	matches := xbelBookmarkRe.FindAllStringSubmatch(content, -1)
	for _, m := range matches {
		rawURIPath := m[1]
		body := m[2]
		decodedPath, err := url.PathUnescape(rawURIPath)
		if err != nil || decodedPath == "" {
			decodedPath = rawURIPath
		}
		appMatches := xbelAppRe.FindAllStringSubmatch(body, -1)
		for _, am := range appMatches {
			appName := am[1]
			modStr := am[2]
			key := decodedPath + "|" + appName + "|" + modStr
			if sm.knownXbelKeys[key] {
				continue
			}
			if len(sm.knownXbelKeys) > 1000 {
				sm.knownXbelKeys = make(map[string]bool)
			}
			sm.knownXbelKeys[key] = true
			if seedOnly {
				continue
			}
			if sm.engine.OnFileUploadDetected("file_picker", decodedPath, appName, nil) && onWarn != nil {
				onWarn()
			}
		}
	}
}

func matchScreenshotExecutable(rawCmd []byte) string {
	parts := strings.Split(string(rawCmd), "\x00")
	var args []string
	for _, p := range parts {
		if p != "" {
			args = append(args, p)
		}
	}
	if len(args) == 0 {
		return ""
	}
	exe := strings.ToLower(filepath.Base(args[0]))
	if (exe == "python" || exe == "python3" || exe == "sh" || exe == "bash") && len(args) > 1 {
		exe = strings.ToLower(filepath.Base(args[1]))
	}
	for _, tool := range ScreenshotTools {
		if exe == tool {
			if tool == "flameshot" && len(args) == 1 {
				return ""
			}
			if tool == "ffmpeg" {
				joined := strings.ToLower(strings.Join(args, " "))
				if !strings.Contains(joined, "x11grab") && !strings.Contains(joined, "pipewire") && !strings.Contains(joined, "kmsgrab") {
					return ""
				}
			}
			if tool == "gst-launch-1.0" {
				joined := strings.ToLower(strings.Join(args, " "))
				if !strings.Contains(joined, "ximagesrc") && !strings.Contains(joined, "pipewiresrc") {
					return ""
				}
			}
			return tool
		}
	}
	return ""
}

func matchUploadCapableExecutable(rawCmd []byte) string {
	parts := strings.Split(string(rawCmd), "\x00")
	if len(parts) == 0 || parts[0] == "" {
		return ""
	}
	// Skip headless browser automation processes
	fullLower := strings.ToLower(string(rawCmd))
	if strings.Contains(fullLower, "--headless") || strings.Contains(fullLower, "chrome-headless-shell") {
		return ""
	}
	exe := strings.ToLower(filepath.Base(parts[0]))
	for _, u := range UploadCapableProcs {
		if strings.Contains(exe, u) {
			return u
		}
	}
	return ""
}

func parseURIListToFiles(raw string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "file://") {
			u, err := url.Parse(line)
			if err == nil && u.Path != "" {
				p := u.Path
				if decoded, err := url.PathUnescape(u.Path); err == nil && decoded != "" {
					p = decoded
				}
				if !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
		}
	}
	return out
}

func readDroppedFileURIs() []string {
	if os.Getenv("WAYLAND_DISPLAY") != "" || os.Getenv("XDG_SESSION_TYPE") == "wayland" {
		wctx, wcancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		if out, err := exec.CommandContext(wctx, "wl-paste", "--no-newline", "--type", "text/uri-list").Output(); err == nil && len(out) > 0 {
			wcancel()
			if files := parseURIListToFiles(string(out)); len(files) > 0 {
				return files
			}
		}
		wcancel()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "xclip", "-o", "-selection", "XdndSelection", "-t", "text/uri-list").Output(); err == nil && len(out) > 0 {
		if files := parseURIListToFiles(string(out)); len(files) > 0 {
			return files
		}
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel2()
	pyCmd := `import sys
try:
    import gi
    gi.require_version("Gtk", "3.0")
    from gi.repository import Gtk, Gdk
    for sel_name in ("XdndSelection", "CLIPBOARD", "PRIMARY"):
        cb = Gtk.Clipboard.get(Gdk.Atom.intern(sel_name, False))
        if not cb:
            continue
        for target_name in ("text/uri-list", "x-special/gnome-copied-files"):
            sd = cb.wait_for_contents(Gdk.Atom.intern(target_name, False))
            if sd:
                raw = sd.get_data()
                if raw:
                    txt = raw.decode("utf-8", "ignore")
                    if "file://" in txt:
                        print(txt)
                        sys.exit(0)
except Exception:
    pass
try:
    import tkinter as tk
    r = tk.Tk()
    r.withdraw()
    print(r.tk.call("selection", "get", "-selection", "XdndSelection", "-type", "text/uri-list"))
except Exception:
    pass`
	if out, err := exec.CommandContext(ctx2, "python3", "-c", pyCmd).Output(); err == nil && len(out) > 0 {
		if files := parseURIListToFiles(string(out)); len(files) > 0 {
			return files
		}
	}
	return nil
}

func isWhitelistedDestinationArg(dstArg string, whitelistDomains []string) bool {
	dst := strings.ToLower(strings.TrimSpace(dstArg))
	if dst == "" {
		return false
	}
	if strings.Contains(dst, "://") {
		if matchesDomainInURL(dst, "localhost") || matchesDomainInURL(dst, "127.0.0.1") {
			return true
		}
		for _, wd := range whitelistDomains {
			wd = strings.ToLower(strings.TrimSpace(wd))
			if wd != "" && matchesDomainInURL(dst, wd) {
				return true
			}
		}
		return false
	}
	// Remote host:path syntax (e.g. user@host:/path or host:path)
	hostPart := dst
	if colonIdx := strings.IndexByte(hostPart, ':'); colonIdx != -1 {
		hostPart = hostPart[:colonIdx]
	}
	if atIdx := strings.LastIndexByte(hostPart, '@'); atIdx != -1 {
		hostPart = hostPart[atIdx+1:]
	}
	if hostPart == "localhost" || hostPart == "127.0.0.1" {
		return true
	}
	for _, wd := range whitelistDomains {
		wd = strings.ToLower(strings.TrimSpace(wd))
		if wd != "" && (hostPart == wd || strings.HasSuffix(hostPart, "."+wd)) {
			return true
		}
	}
	return false
}

func extractNonFlagArgs(args []string, flagsWithVal map[string]bool) []string {
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			if flagsWithVal[a] && i+1 < len(args) {
				i++
			}
			continue
		}
		pos = append(pos, a)
	}
	return pos
}

func isRemoteSpec(arg string) bool {
	if strings.HasPrefix(arg, "/") || strings.HasPrefix(arg, "./") || strings.HasPrefix(arg, "../") || strings.HasPrefix(arg, "~/") {
		return false
	}
	return strings.Contains(arg, ":")
}

func hasWhitelistedURLArg(args []string, whitelistDomains []string) bool {
	for _, a := range args {
		if strings.Contains(a, "://") && isWhitelistedDestinationArg(a, whitelistDomains) {
			return true
		}
	}
	return false
}

func matchCLIUploadCommand(rawCmd []byte, whitelistDomains ...string) (string, string) {
	parts := strings.Split(string(rawCmd), "\x00")
	var args []string
	for _, p := range parts {
		if p != "" {
			args = append(args, p)
		}
	}
	if len(args) < 2 {
		return "", ""
	}
	exe := strings.ToLower(filepath.Base(args[0]))
	switch exe {
	case "curl":
		if hasWhitelistedURLArg(args[1:], whitelistDomains) {
			return "", ""
		}
		for i := 1; i < len(args); i++ {
			a := args[i]
			if (a == "-T" || a == "--upload-file") && i+1 < len(args) {
				return "curl", args[i+1]
			}
			if (a == "-F" || a == "--form" || a == "-d" || a == "--data" || a == "--data-binary" || a == "--data-raw" || a == "--data-urlencode") && i+1 < len(args) && strings.Contains(args[i+1], "@") {
				idx := strings.Index(args[i+1], "@")
				return "curl", args[i+1][idx+1:]
			}
			if (strings.HasPrefix(a, "-F") || strings.HasPrefix(a, "-d") || strings.HasPrefix(a, "--data")) && strings.Contains(a, "@") {
				idx := strings.Index(a, "@")
				return "curl", a[idx+1:]
			}
		}
	case "wget":
		if hasWhitelistedURLArg(args[1:], whitelistDomains) {
			return "", ""
		}
		for i := 1; i < len(args); i++ {
			a := args[i]
			if a == "--post-file" && i+1 < len(args) {
				return "wget", args[i+1]
			}
			if strings.HasPrefix(a, "--post-file=") {
				return "wget", strings.TrimPrefix(a, "--post-file=")
			}
		}
	case "xh", "http", "https":
		if hasWhitelistedURLArg(args[1:], whitelistDomains) {
			return "", ""
		}
		for i := 1; i < len(args); i++ {
			a := args[i]
			if !strings.HasPrefix(a, "-") && strings.Contains(a, "@") && !strings.Contains(a, "://") {
				idx := strings.Index(a, "@")
				if idx+1 < len(a) {
					return exe, a[idx+1:]
				}
			}
		}
	case "wormhole", "magic-wormhole", "croc", "ffsend":
		for i := 1; i < len(args); i++ {
			if (args[i] == "send" || args[i] == "upload") && i+1 < len(args) {
				return exe, args[i+1]
			}
		}
	case "rclone":
		for i := 1; i < len(args); i++ {
			if (args[i] == "copy" || args[i] == "sync" || args[i] == "move") && i+2 < len(args) {
				src := args[i+1]
				dst := args[i+2]
				if !isRemoteSpec(src) && isRemoteSpec(dst) && !isWhitelistedDestinationArg(dst, whitelistDomains) {
					return "rclone", src
				}
			}
		}
	case "scp":
		pos := extractNonFlagArgs(args[1:], map[string]bool{
			"-P": true, "-i": true, "-F": true, "-J": true, "-l": true, "-o": true, "-c": true, "-S": true,
		})
		if len(pos) >= 2 {
			src := pos[0]
			dst := pos[len(pos)-1]
			if !isRemoteSpec(src) && isRemoteSpec(dst) && !isWhitelistedDestinationArg(dst, whitelistDomains) {
				return "scp", src
			}
		}
	case "rsync":
		pos := extractNonFlagArgs(args[1:], map[string]bool{
			"-e": true, "--rsh": true, "--exclude": true, "--include": true, "--port": true, "--files-from": true,
		})
		if len(pos) >= 2 {
			src := pos[0]
			dst := pos[len(pos)-1]
			if !isRemoteSpec(src) && isRemoteSpec(dst) && !isWhitelistedDestinationArg(dst, whitelistDomains) {
				return "rsync", src
			}
		}
	case "sftp", "ftp":
		pos := extractNonFlagArgs(args[1:], map[string]bool{"-P": true, "-i": true, "-F": true, "-J": true, "-o": true, "-b": true})
		if len(pos) > 0 && isWhitelistedDestinationArg(pos[len(pos)-1], whitelistDomains) {
			return "", ""
		}
		for i := 1; i < len(args); i++ {
			if args[i] == "-b" && i+1 < len(args) {
				return exe, args[i+1]
			}
		}
	case "aws":
		for i := 1; i < len(args); i++ {
			if args[i] == "s3" && i+3 < len(args) && (args[i+1] == "cp" || args[i+1] == "sync" || args[i+1] == "mv") {
				src := args[i+2]
				dst := args[i+3]
				if !strings.HasPrefix(src, "s3://") && strings.HasPrefix(dst, "s3://") && !isWhitelistedDestinationArg(dst, whitelistDomains) {
					return "aws-s3", src
				}
			}
		}
	case "gsutil":
		for i := 1; i < len(args); i++ {
			if (args[i] == "cp" || args[i] == "rsync" || args[i] == "mv") && i+2 < len(args) {
				src := args[i+1]
				dst := args[i+2]
				if !strings.HasPrefix(src, "gs://") && strings.HasPrefix(dst, "gs://") && !isWhitelistedDestinationArg(dst, whitelistDomains) {
					return "gsutil", src
				}
			}
		}
	case "az":
		joined := strings.ToLower(strings.Join(args[1:], " "))
		if strings.Contains(joined, "storage blob upload") {
			for i := 1; i < len(args); i++ {
				if (args[i] == "-f" || args[i] == "--file") && i+1 < len(args) {
					return "az-storage", args[i+1]
				}
			}
		}
	case "mega-put":
		pos := extractNonFlagArgs(args[1:], nil)
		if len(pos) >= 1 {
			return "mega-put", pos[0]
		}
	case "gdrive":
		for i := 1; i < len(args); i++ {
			if args[i] == "upload" && i+1 < len(args) {
				return "gdrive", args[i+1]
			}
		}
	case "gh":
		if len(args) >= 4 && args[1] == "gist" && args[2] == "create" {
			pos := extractNonFlagArgs(args[3:], map[string]bool{"-d": true, "--desc": true, "-f": true, "--filename": true})
			if len(pos) >= 1 {
				return "gh-gist", pos[0]
			}
		}
	}
	return "", ""
}

func isRdOnlyFd(pidStr, fdName string) bool {
	raw, err := os.ReadFile(filepath.Join("/proc", pidStr, "fdinfo", fdName))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "flags:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				val, err := strconv.ParseUint(fields[1], 8, 64)
				if err == nil {
					// Lowest 2 bits: 0 = O_RDONLY, 1 = O_WRONLY, 2 = O_RDWR
					return (val & 0x3) == 0
				}
			}
		}
	}
	return false
}

func (sm *SystemMonitor) isUserUploadableFile(target string) bool {
	if !strings.HasPrefix(target, sm.homeDir+"/") {
		return false
	}
	// Ignore hidden dot-directories (.config, .local, .cache, .mozilla, .git, etc.)
	rel := strings.TrimPrefix(target, sm.homeDir+"/")
	if strings.HasPrefix(rel, ".") || strings.Contains(rel, "/.") {
		return false
	}
	if strings.HasSuffix(target, ".crdownload") || strings.HasSuffix(target, ".part") || strings.HasSuffix(target, ".tmp") || strings.HasSuffix(target, ".swp") || strings.HasSuffix(target, ".lock") {
		return false
	}
	if st, err := os.Stat(target); err == nil && !st.IsDir() {
		return true
	}
	return false
}

func (sm *SystemMonitor) scanProc(onWarn func(), seedOnly bool) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	alive := make(map[int]bool)
	activeUploadFds := make(map[string]bool)

	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(ent.Name())
		if err != nil {
			continue
		}
		alive[pid] = true

		rawCmd, err := os.ReadFile(filepath.Join("/proc", ent.Name(), "cmdline"))
		if err != nil || len(rawCmd) == 0 {
			continue
		}
		cmd := strings.ToLower(strings.ReplaceAll(string(rawCmd), "\x00", " "))

		if !sm.knownPrintPids[pid] && (strings.Contains(cmd, "--type=print") || strings.Contains(cmd, "print-preview") || strings.Contains(cmd, "cups-pdf")) {
			sm.knownPrintPids[pid] = true
			if !seedOnly && sm.engine.OnScreenshotDetected("print_monitor", "browser-print", nil) && onWarn != nil {
				onWarn()
			}
		}

		if tool := matchScreenshotExecutable(rawCmd); tool != "" && !sm.knownToolPids[pid] {
			sm.knownToolPids[pid] = true
			if !seedOnly && sm.engine.OnScreenshotDetected("process_monitor", tool, nil) && onWarn != nil {
				onWarn()
			}
		}

		whitelistDomains := sm.engine.cfgMgr.Get().Uploads.WhitelistDomains
		if cliTool, cliFile := matchCLIUploadCommand(rawCmd, whitelistDomains...); cliTool != "" && !sm.knownToolPids[pid] {
			sm.knownToolPids[pid] = true
			if !seedOnly && sm.engine.OnFileUploadDetected("cli_upload", cliFile, cliTool, nil) && onWarn != nil {
				onWarn()
			}
		}

		// Check open read-only user file descriptors for browser/app uploads (e.g. Drag-and-Drop)
		if uploadApp := matchUploadCapableExecutable(rawCmd); uploadApp != "" {
			fdDir := filepath.Join("/proc", ent.Name(), "fd")
			if fds, err := os.ReadDir(fdDir); err == nil {
				for _, fd := range fds {
					target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
					if err != nil || !sm.isUserUploadableFile(target) {
						continue
					}
					if !isRdOnlyFd(ent.Name(), fd.Name()) {
						continue
					}
					fdKey := uploadApp + ":" + target
					activeUploadFds[fdKey] = true
					if !sm.knownUploadFds[fdKey] {
						sm.knownUploadFds[fdKey] = true
						if !seedOnly && sm.engine.OnFileUploadDetected("file_read_fd", target, uploadApp, nil) && onWarn != nil {
							onWarn()
						}
					}
				}
			}
		}
	}

	for pid := range sm.knownPrintPids {
		if !alive[pid] {
			delete(sm.knownPrintPids, pid)
		}
	}
	for pid := range sm.knownToolPids {
		if !alive[pid] {
			delete(sm.knownToolPids, pid)
		}
	}
	for k := range sm.knownUploadFds {
		if !activeUploadFds[k] {
			delete(sm.knownUploadFds, k)
		}
	}
}

func (sm *SystemMonitor) scanFiles(onWarn func()) {
	now := time.Now()
	if len(sm.knownFiles) > 2000 {
		sm.knownFiles = make(map[string]int64)
		sm.seedFiles()
	}
	for _, d := range sm.watchDirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			info, err := ent.Info()
			if err != nil {
				continue
			}
			mtime := info.ModTime().UnixNano()
			fpath := filepath.Join(d, ent.Name())
			if prevMtime, seen := sm.knownFiles[fpath]; seen && prevMtime == mtime {
				continue
			}
			sm.knownFiles[fpath] = mtime
			if now.Sub(info.ModTime()) > 10*time.Second {
				continue
			}
			lower := strings.ToLower(ent.Name())
			baseDir := filepath.Base(d)
			isDedicatedCaptureDir := baseDir == "Screenshots" || baseDir == "Screencasts"
			if !isDedicatedCaptureDir {
				// Outside dedicated Screenshots/Screencasts folders, require explicit capture naming
				if strings.Contains(lower, "screenshot") || strings.Contains(lower, "flameshot") ||
					strings.Contains(lower, "spectacle") || strings.Contains(lower, "ksnip") ||
					strings.Contains(lower, "scrot") || strings.Contains(lower, "maim") || strings.Contains(lower, "grim") {
					tool := "screenshot-file"
					if baseDir == "Downloads" {
						tool = "devtools-screenshot"
					}
					if sm.engine.OnScreenshotDetected("file_monitor", tool, nil) && onWarn != nil {
						onWarn()
					}
				} else if strings.Contains(lower, "screencast") || strings.Contains(lower, "kazam") || strings.Contains(lower, "kooha") {
					if sm.engine.OnScreenshotDetected("file_monitor", "screencast-file", nil) && onWarn != nil {
						onWarn()
					}
				}
				continue
			}
			if strings.Contains(lower, "screenshot") || hasAnyExt(lower, ".png", ".jpg", ".jpeg", ".bmp", ".webp") {
				if sm.engine.OnScreenshotDetected("file_monitor", "screenshot-file", nil) && onWarn != nil {
					onWarn()
				}
			} else if strings.Contains(lower, "screencast") || hasAnyExt(lower, ".webm", ".mp4", ".mkv", ".gif") {
				if sm.engine.OnScreenshotDetected("file_monitor", "screencast-file", nil) && onWarn != nil {
					onWarn()
				}
			}
		}
	}
}

func hasAnyExt(name string, exts ...string) bool {
	for _, e := range exts {
		if strings.HasSuffix(name, e) {
			return true
		}
	}
	return false
}
