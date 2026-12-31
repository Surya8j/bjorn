package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

type WindowInfo struct {
	ID      string `json:"id"`
	WMClass string `json:"wm_class"`
	Title   string `json:"title"`
	Focused bool   `json:"focused,omitempty"`
}

var BrowserWMClasses = []string{
	"google-chrome", "chromium", "firefox", "brave-browser",
	"microsoft-edge", "vivaldi", "opera", "zen", "librewolf",
}

var LocalNonUploadApps = []string{
	"libreoffice", "soffice", "nautilus", "dolphin", "thunar", "pcmanfm", "nemo", "files",
	"evince", "okular", "zathura", "document viewer",
	"eog", "gwenview", "feh", "loupe", "image viewer", "shotwell", "gthumb", "ristretto",
	"flameshot", "spectacle", "gnome-screenshot", "ksnip", "shutter",
	"gedit", "kate", "kwrite", "mousepad", "text editor", "code", "vscodium", "cursor", "subl",
	"vim", "nvim", "emacs", "ghostty", "gnome-terminal", "konsole", "alacritty", "kitty", "wezterm", "xterm",
	"ark", "file-roller", "archive manager", "totem", "vlc", "mpv", "celluloid", "videos",
	"gimp", "inkscape", "krita", "blender",
}

var PipWMClasses = []string{
	"toolkit", "picture-in-picture",
}

var IncognitoCloudTabNames = []string{
	"google drive", "google docs", "google sheets", "google slides",
	"google forms", "gmail", "google keep", "google photos",
	"google takeout", "google account", "onedrive", "dropbox",
	"icloud", "proton mail", "proton drive", "yahoo mail", "outlook",
}

func isIncognitoWindow(w WindowInfo) bool {
	tl := strings.ToLower(w.Title)
	return strings.Contains(tl, "(incognito)") ||
		strings.Contains(tl, "private browsing") ||
		strings.Contains(tl, "inprivate") ||
		strings.Contains(tl, "private window")
}

var unreadCountRe = regexp.MustCompile(`\(\d+\)\s*`)

type Engine struct {
	mu               sync.Mutex
	cfgMgr           *ConfigManager
	scanner          *SessionScanner
	logPath          string
	hostname         string
	username         string
	lastTriggerTime  time.Time
	seenEmailTitles  map[string]struct{}
	seenBlockedTitle map[string]struct{}
	seenUploads      map[string]time.Time
	latestWindows    []WindowInfo
}

func NewEngine(cfgMgr *ConfigManager, scanner *SessionScanner) *Engine {
	host, _ := os.Hostname()
	uname := os.Getenv("USER")
	if uname == "" {
		if u, err := user.Current(); err == nil {
			uname = u.Username
		}
	}
	e := &Engine{
		cfgMgr:           cfgMgr,
		scanner:          scanner,
		hostname:         host,
		username:         uname,
		seenEmailTitles:  make(map[string]struct{}),
		seenBlockedTitle: make(map[string]struct{}),
		seenUploads:      make(map[string]time.Time),
	}
	e.ResolveLogPath()
	e.CleanupLog()
	return e
}

func (e *Engine) ResolveLogPath() {
	cfg := e.cfgMgr.Get()
	if cfg.LogPath != "" {
		e.logPath = cfg.LogPath
		return
	}
	home, _ := os.UserHomeDir()
	dataDir := filepath.Join(home, ".local", "share", "bjorn")
	_ = os.MkdirAll(dataDir, 0o755)
	e.logPath = filepath.Join(dataDir, "events.log")
}

func (e *Engine) LogEvent(ev map[string]any) {
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	f, err := os.OpenFile(e.logPath, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		if os.IsNotExist(err) {
			f, err = os.OpenFile(e.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		}
		if err != nil {
			return
		}
	}
	defer f.Close()
	_, _ = f.Write(append(line, '\n'))
}

func (e *Engine) CleanupLog() {
	cfg := e.cfgMgr.Get()
	days := cfg.LogRetentionDays
	if days <= 0 || strings.HasPrefix(e.logPath, "/var/log/") {
		return
	}
	raw, err := os.ReadFile(e.logPath)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	lines := strings.Split(string(raw), "\n")
	var kept []string
	nonEmptyCount := 0
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		nonEmptyCount++
		var obj struct {
			Timestamp string `json:"timestamp"`
		}
		if err := json.Unmarshal([]byte(l), &obj); err == nil {
			if dt, err := time.Parse(time.RFC3339Nano, obj.Timestamp); err == nil && !dt.Before(cutoff) {
				kept = append(kept, l)
			}
		}
	}
	if len(kept) != nonEmptyCount {
		out := ""
		if len(kept) > 0 {
			out = strings.Join(kept, "\n") + "\n"
		}
		_ = os.WriteFile(e.logPath, []byte(out), 0o644)
	}
}

func isBrowserWindow(w WindowInfo) bool {
	wmc := strings.ToLower(w.WMClass)
	title := strings.ToLower(w.Title)
	for _, b := range BrowserWMClasses {
		if strings.Contains(wmc, b) {
			return true
		}
	}
	for _, p := range PipWMClasses {
		if strings.Contains(wmc, p) && strings.Contains(title, "picture-in-picture") {
			return true
		}
	}
	return false
}

func matchWindowWithSessionTabs(w WindowInfo, sessionTabs []SessionTab) ([]SessionTab, bool) {
	if isIncognitoWindow(w) {
		return nil, false
	}
	titleLower := strings.ToLower(w.Title)
	wmc := strings.ToLower(w.WMClass)
	isPip := containsAny(wmc, PipWMClasses) || titleLower == "picture-in-picture"
	if isPip {
		var out []SessionTab
		for _, t := range sessionTabs {
			if t.URL != "" && t.Active {
				out = append(out, t)
			}
		}
		return out, false
	}

	isFF := strings.Contains(wmc, "firefox") || strings.Contains(wmc, "librewolf") || strings.Contains(wmc, "zen")
	var browserTabs []SessionTab
	for _, t := range sessionTabs {
		if t.URL == "" {
			continue
		}
		if (isFF && t.Browser == "firefox") || (!isFF && t.Browser == "chrome") {
			browserTabs = append(browserTabs, t)
		}
	}

	var titleMatches []SessionTab
	for _, t := range browserTabs {
		tt := strings.ToLower(t.Title)
		if len(tt) >= 3 && strings.Contains(titleLower, tt) {
			titleMatches = append(titleMatches, t)
		}
	}
	if len(titleMatches) > 0 {
		var active []SessionTab
		for _, t := range titleMatches {
			if t.Active {
				active = append(active, t)
			}
		}
		if len(active) > 0 {
			return active, true
		}
		return titleMatches, true
	}

	var active []SessionTab
	for _, t := range browserTabs {
		if t.Active {
			active = append(active, t)
		}
	}
	return active, false
}

var googleSearchURLRe = regexp.MustCompile(`^https?://(?:www\.)?google\.[a-z.]+/(?:search|webhp|\?q=|#q=)`)

func isSearchEngineURL(u string) bool {
	ul := strings.ToLower(u)
	if googleSearchURLRe.MatchString(ul) {
		return true
	}
	return containsAny(ul, SearchEngineURLPatterns)
}

func isSearchEngineTitle(titleLower string) bool {
	return containsAny(titleLower, SearchEngineTitlePatterns)
}

func matchesDomainInURL(urlLower, domainPat string) bool {
	urlLower = strings.TrimSpace(strings.ToLower(urlLower))
	domainPat = strings.TrimSpace(strings.ToLower(domainPat))
	if urlLower == "" || domainPat == "" {
		return false
	}
	rawURL := urlLower
	if !strings.Contains(rawURL, "://") {
		rawURL = "https://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return false
	}
	domainHost := domainPat
	domainPath := ""
	if slashIdx := strings.IndexByte(domainPat, '/'); slashIdx != -1 {
		domainHost = domainPat[:slashIdx]
		domainPath = domainPat[slashIdx:]
	}
	if host != domainHost && !strings.HasSuffix(host, "."+domainHost) {
		return false
	}
	if domainPath != "" {
		uPath := strings.ToLower(u.Path)
		if !strings.HasPrefix(uPath, domainPath) {
			return false
		}
	}
	return true
}

func matchesSitePattern(textLower, pat string, isURL bool) bool {
	if textLower == "" || pat == "" {
		return false
	}
	isDomainLike := !strings.Contains(pat, " ") && strings.Contains(pat, ".") && !strings.HasPrefix(pat, "@")
	if isDomainLike {
		if isURL {
			return matchesDomainInURL(textLower, pat)
		}
		re := regexp.MustCompile(`(?:^|[^a-z0-9@.-])` + regexp.QuoteMeta(pat) + `(?:$|[^a-z0-9.-])`)
		return re.MatchString(textLower)
	}
	return strings.Contains(textLower, pat)
}

func isTitleIgnored(titleLower string, matchedTabs []SessionTab, titleMatched bool, ignorePatterns []string) bool {
	if len(matchedTabs) > 0 && titleMatched {
		allTabsIgnored := true
		for _, t := range matchedTabs {
			if isSearchEngineURL(t.URL) {
				continue
			}
			uLower := strings.ToLower(t.URL)
			ignoredByURL := false
			for _, ig := range ignorePatterns {
				if !strings.Contains(ig, " ") && strings.Contains(ig, ".") && matchesDomainInURL(uLower, ig) {
					ignoredByURL = true
					break
				}
			}
			if !ignoredByURL {
				allTabsIgnored = false
			}
		}
		if allTabsIgnored {
			return true
		}
		return false
	}
	if isSearchEngineTitle(titleLower) {
		return true
	}
	return len(ignorePatterns) > 0 && containsAny(titleLower, ignorePatterns)
}

type EvalResult struct {
	Block           bool   `json:"block"`
	Message         string `json:"message,omitempty"`
	Warn            bool   `json:"warn"`
	ShowIcon        bool   `json:"show_icon"`
	WarningDuration int    `json:"warning_duration"`
}

func (e *Engine) SetLatestWindows(windows []WindowInfo) {
	e.mu.Lock()
	e.latestWindows = windows
	e.mu.Unlock()
}

func (e *Engine) GetLatestWindows() []WindowInfo {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]WindowInfo, len(e.latestWindows))
	copy(out, e.latestWindows)
	return out
}

func (e *Engine) EvaluateWindows(windows []WindowInfo) EvalResult {
	e.SetLatestWindows(windows)
	cfg := e.cfgMgr.Get()
	sessionTabs := e.scanner.GetOpenSessionTabs(cfg)
	res := EvalResult{
		ShowIcon:        cfg.ShowIcon,
		WarningDuration: cfg.WarningDuration,
	}

	if cfg.BlockedSites.Enabled {
		if e.checkBlockedSites(cfg, windows, sessionTabs) {
			res.Block = true
			res.Message = cfg.BlockedSites.Message
		}
	}
	if cfg.Email.Enabled {
		if e.checkPersonalEmail(cfg, windows, sessionTabs) {
			res.Warn = true
		}
	}
	return res
}

func (e *Engine) checkBlockedSites(cfg Config, windows []WindowInfo, sessionTabs []SessionTab) bool {
	patterns := toLowerSlice(cfg.BlockedSites.Patterns)
	ignorePatterns := toLowerSlice(cfg.BlockedSites.IgnorePatterns)
	personalPatterns := toLowerSlice(cfg.Email.PersonalPatterns)
	workPatterns := toLowerSlice(cfg.Email.WorkPatterns)
	if len(patterns) == 0 && (!cfg.Email.Enabled || len(personalPatterns) == 0) {
		return false
	}

	blocked := false
	for _, win := range windows {
		if !isBrowserWindow(win) || win.Title == "" {
			continue
		}
		title := strings.ToLower(win.Title)
		matchedTabs, titleMatched := matchWindowWithSessionTabs(win, sessionTabs)
		if isTitleIgnored(title, matchedTabs, titleMatched, ignorePatterns) {
			continue
		}
		isWorkContext := len(workPatterns) > 0 && containsAny(title, workPatterns)
		for _, t := range matchedTabs {
			if len(workPatterns) > 0 && containsAny(strings.ToLower(t.AccountEmail), workPatterns) {
				isWorkContext = true
				break
			}
		}

		matchedPattern := ""
		matchedURL := ""
		if len(matchedTabs) > 0 {
			matchedURL = matchedTabs[0].URL
		}

		// 1. Primary: URL-first & resolved account evaluation from active Chrome/Firefox session tab
		for _, tab := range matchedTabs {
			if isSearchEngineURL(tab.URL) {
				continue
			}
			urlLower := strings.ToLower(tab.URL)
			tabTitleLower := strings.ToLower(tab.Title)
			accountEmail := strings.ToLower(tab.AccountEmail)

			for _, pat := range patterns {
				if matchesSitePattern(urlLower, pat, true) ||
					(strings.Contains(pat, " ") && matchesSitePattern(tabTitleLower, pat, false)) {
					matchedPattern = pat
					matchedURL = tab.URL
					break
				}
			}
			if matchedPattern != "" {
				break
			}
			if cfg.Email.Enabled {
				for _, pat := range personalPatterns {
					if strings.Contains(urlLower, pat) || (accountEmail != "" && strings.Contains(accountEmail, pat)) {
						if accountEmail != "" {
							matchedPattern = fmt.Sprintf("%s (%s)", accountEmail, pat)
						} else {
							matchedPattern = pat
						}
						matchedURL = tab.URL
						break
					}
				}
				if matchedPattern != "" {
					break
				}
				if len(tab.GaiaIDs) > 0 && e.scanner.HasWorkGaias() {
					for _, gid := range tab.GaiaIDs {
						email, isWork := e.scanner.LookupGaia(gid)
						if !isWork {
							if email != "" {
								matchedPattern = fmt.Sprintf("%s (gaia:%s)", email, gid)
							} else {
								matchedPattern = "unauthorized_gaia:" + gid
							}
							matchedURL = tab.URL
							break
						}
					}
				}
				if matchedPattern != "" {
					break
				}
			}
		}

		// 2. Fallback: window title when no session tab matched the window title (e.g. Incognito or <2.5s before flush)
		if matchedPattern == "" {
			for _, pat := range patterns {
				isDomainLike := !strings.Contains(pat, " ") && strings.Contains(pat, ".") && !strings.HasPrefix(pat, "@")
				if isDomainLike && titleMatched {
					continue
				}
				if matchesSitePattern(title, pat, false) {
					matchedPattern = pat
					break
				}
			}
		}
		if matchedPattern == "" && cfg.Email.Enabled && !isWorkContext {
			for _, pat := range personalPatterns {
				if strings.Contains(title, pat) {
					matchedPattern = pat
					break
				}
			}
		}
		if matchedPattern == "" && isIncognitoWindow(win) {
			for _, cname := range IncognitoCloudTabNames {
				if strings.Contains(title, cname) {
					matchedPattern = "incognito:" + cname
					break
				}
			}
		}

		if matchedPattern != "" {
			blocked = true
			normTitle := unreadCountRe.ReplaceAllString(title, "")
			dedupeKey := fmt.Sprintf("%s:%s:%s", win.ID, matchedPattern, normTitle)
			e.mu.Lock()
			_, seen := e.seenBlockedTitle[dedupeKey]
			if !seen {
				if len(e.seenBlockedTitle) > 500 {
					e.seenBlockedTitle = make(map[string]struct{})
				}
				e.seenBlockedTitle[dedupeKey] = struct{}{}
			}
			e.mu.Unlock()
			if !seen {
				e.LogEvent(map[string]any{
					"timestamp":        time.Now().UTC().Format(time.RFC3339Nano),
					"event_type":       "blocked_site_visit",
					"hostname":         e.hostname,
					"user":             e.username,
					"detection_source": "blocked_site_monitor",
					"window_title":     win.Title,
					"url":              matchedURL,
					"browser":          win.WMClass,
					"matched_pattern":  matchedPattern,
				})
			}
		}
	}
	return blocked
}

func (e *Engine) checkPersonalEmail(cfg Config, windows []WindowInfo, sessionTabs []SessionTab) bool {
	personalPatterns := toLowerSlice(cfg.Email.PersonalPatterns)
	workPatterns := toLowerSlice(cfg.Email.WorkPatterns)
	ignorePatterns := toLowerSlice(cfg.Email.IgnorePatterns)
	if len(personalPatterns) == 0 {
		return false
	}

	warned := false
	for _, win := range windows {
		if !isBrowserWindow(win) || win.Title == "" {
			continue
		}
		title := strings.ToLower(win.Title)
		matchedTabs, titleMatched := matchWindowWithSessionTabs(win, sessionTabs)
		if isTitleIgnored(title, matchedTabs, titleMatched, ignorePatterns) {
			continue
		}
		isWorkContext := len(workPatterns) > 0 && containsAny(title, workPatterns)
		for _, t := range matchedTabs {
			if len(workPatterns) > 0 && containsAny(strings.ToLower(t.AccountEmail), workPatterns) {
				isWorkContext = true
				break
			}
		}

		detectedPattern := ""
		detectedURL := ""
		if len(matchedTabs) > 0 {
			detectedURL = matchedTabs[0].URL
		}

		// 1. Primary: URL-first & resolved account evaluation from active Chrome/Firefox session tab
		for _, tab := range matchedTabs {
			if isSearchEngineURL(tab.URL) {
				continue
			}
			urlLower := strings.ToLower(tab.URL)
			accountEmail := strings.ToLower(tab.AccountEmail)

			for _, pat := range personalPatterns {
				if strings.Contains(urlLower, pat) || (accountEmail != "" && strings.Contains(accountEmail, pat)) {
					if accountEmail != "" {
						detectedPattern = fmt.Sprintf("%s (%s)", accountEmail, pat)
					} else {
						detectedPattern = pat
					}
					detectedURL = tab.URL
					break
				}
			}
			if detectedPattern != "" {
				break
			}

			if len(tab.GaiaIDs) > 0 && e.scanner.HasWorkGaias() {
				for _, gid := range tab.GaiaIDs {
					email, isWork := e.scanner.LookupGaia(gid)
					if !isWork {
						if email != "" {
							detectedPattern = fmt.Sprintf("%s (gaia:%s)", email, gid)
						} else {
							detectedPattern = "unauthorized_gaia:" + gid
						}
						detectedURL = tab.URL
						break
					}
				}
			}
			if detectedPattern != "" {
				break
			}
		}

		// 2. Fallback: window title when URL doesn't contain the address (only if not in a verified work mailbox)
		if detectedPattern == "" && !isWorkContext {
			for _, pat := range personalPatterns {
				if strings.Contains(title, pat) {
					detectedPattern = pat
					break
				}
			}
		}
		if detectedPattern == "" && isIncognitoWindow(win) {
			for _, cname := range IncognitoCloudTabNames {
				if strings.Contains(title, cname) {
					detectedPattern = "incognito:" + cname
					break
				}
			}
		}

		if detectedPattern != "" {
			normTitle := unreadCountRe.ReplaceAllString(title, "")
			dedupeKey := fmt.Sprintf("%s:%s:%s", win.ID, detectedPattern, normTitle)
			e.mu.Lock()
			_, seen := e.seenEmailTitles[dedupeKey]
			if !seen {
				if len(e.seenEmailTitles) > 500 {
					e.seenEmailTitles = make(map[string]struct{})
				}
				e.seenEmailTitles[dedupeKey] = struct{}{}
			}
			e.mu.Unlock()
			if !seen {
				warned = true
				e.LogEvent(map[string]any{
					"timestamp":        time.Now().UTC().Format(time.RFC3339Nano),
					"event_type":       "personal_email_detected",
					"hostname":         e.hostname,
					"user":             e.username,
					"detection_source": "email_monitor",
					"window_title":     win.Title,
					"url":              detectedURL,
					"browser":          win.WMClass,
					"matched_pattern":  detectedPattern,
				})
			}
		}
	}
	return warned
}

func (e *Engine) OnScreenshotDetected(source, tool string, windows []WindowInfo) bool {
	cfg := e.cfgMgr.Get()
	if !cfg.Screenshot.Enabled {
		return false
	}
	patterns := toLowerSlice(cfg.Screenshot.SensitivePatterns)
	ignorePatterns := toLowerSlice(cfg.Screenshot.IgnorePatterns)
	if len(patterns) == 0 {
		return false
	}

	e.mu.Lock()
	if !e.lastTriggerTime.IsZero() && time.Since(e.lastTriggerTime) < 3*time.Second {
		e.mu.Unlock()
		return false
	}
	e.mu.Unlock()

	if len(windows) == 0 {
		windows = e.GetLatestWindows()
	}
	sessionTabs := e.scanner.GetOpenSessionTabs(cfg)
	var sensitive []map[string]string

	for _, win := range windows {
		if !isBrowserWindow(win) || win.Title == "" {
			continue
		}
		title := strings.ToLower(win.Title)
		matchedTabs, titleMatched := matchWindowWithSessionTabs(win, sessionTabs)
		if isTitleIgnored(title, matchedTabs, titleMatched, ignorePatterns) {
			continue
		}

		matched := false
		// 1. Primary: decide based on active tab URL (and resolved work account for Google Suite docs/sheets/drive)
		if len(matchedTabs) > 0 {
			for _, tab := range matchedTabs {
				if isSearchEngineURL(tab.URL) {
					continue
				}
				ul := strings.ToLower(tab.URL)
				acct := strings.ToLower(tab.AccountEmail)
				for _, pat := range patterns {
					if strings.Contains(ul, pat) || (acct != "" && strings.Contains(acct, pat)) {
						sensitive = append(sensitive, map[string]string{
							"title":       win.Title,
							"url":         tab.URL,
							"browser":     win.WMClass,
							"match_type":  "session_url",
							"match_value": pat,
						})
						matched = true
						break
					}
				}
				if matched {
					break
				}
			}
			if matched || titleMatched {
				continue
			}
		}

		// 2. Fallback: use window title when no session URL matched the window title (e.g. Incognito or <2.5s before flush)
		for _, pat := range patterns {
			if strings.Contains(title, pat) {
				sensitive = append(sensitive, map[string]string{
					"title":       win.Title,
					"url":         "",
					"browser":     win.WMClass,
					"match_type":  "window_title",
					"match_value": pat,
				})
				break
			}
		}
	}

	if len(sensitive) == 0 {
		return false
	}

	e.mu.Lock()
	e.lastTriggerTime = time.Now()
	e.mu.Unlock()

	e.LogEvent(map[string]any{
		"timestamp":         time.Now().UTC().Format(time.RFC3339Nano),
		"event_type":        "screenshot_on_sensitive_site",
		"hostname":          e.hostname,
		"user":              e.username,
		"detection_source":  source,
		"detection_tool":    tool,
		"sensitive_windows": sensitive,
	})
	return true
}

func formatBytes(b int64) string {
	if b < 1024 {
		return fmt.Sprintf("%d B", b)
	}
	units := []string{"KB", "MB", "GB", "TB"}
	val := float64(b)
	for _, u := range units {
		val /= 1024.0
		if val < 1024.0 || u == "TB" {
			return fmt.Sprintf("%.2f %s", val, u)
		}
	}
	return fmt.Sprintf("%d B", b)
}

func isBrowserHint(appHint string) bool {
	al := strings.ToLower(appHint)
	for _, b := range BrowserWMClasses {
		if strings.Contains(al, b) {
			return true
		}
	}
	return strings.Contains(al, "chrome") || strings.Contains(al, "brave") || strings.Contains(al, "msedge")
}

func (e *Engine) OnFileUploadDetected(method, filePath, appHint string, windows []WindowInfo) bool {
	cfg := e.cfgMgr.Get()
	if !cfg.Uploads.Enabled {
		return false
	}

	var fileSize int64
	fileName := ""
	if filePath != "" {
		fileName = filepath.Base(filePath)
		if st, err := os.Stat(filePath); err == nil {
			if st.IsDir() {
				return false
			}
			fileSize = st.Size()
		}
	}

	if len(windows) == 0 {
		windows = e.GetLatestWindows()
	}

	now := time.Now()
	e.mu.Lock()
	if len(e.seenUploads) > 200 {
		for k, ts := range e.seenUploads {
			if now.Sub(ts) > 60*time.Second {
				delete(e.seenUploads, k)
			}
		}
	}
	e.mu.Unlock()

	whitelistDomains := toLowerSlice(cfg.Uploads.WhitelistDomains)
	whitelistApps := toLowerSlice(cfg.Uploads.WhitelistApps)

	// 1. CLI Upload (curl, scp, rsync, rclone, wormhole, aws-s3, etc.): always log appHint directly
	if method == "cli_upload" {
		if containsAny(strings.ToLower(appHint), whitelistApps) {
			return false
		}
		dedupeKey := fmt.Sprintf("cli:%s:%s", filePath, appHint)
		e.mu.Lock()
		if prev, ok := e.seenUploads[dedupeKey]; ok && now.Sub(prev) < 10*time.Second {
			e.mu.Unlock()
			return false
		}
		e.seenUploads[dedupeKey] = now
		e.mu.Unlock()

		var focusedTitle string
		for _, w := range windows {
			if w.Focused {
				focusedTitle = w.Title
				break
			}
		}
		e.LogEvent(map[string]any{
			"timestamp":        now.UTC().Format(time.RFC3339Nano),
			"event_type":       "file_upload_detected",
			"hostname":         e.hostname,
			"user":             e.username,
			"detection_source": "upload_monitor",
			"upload_method":    method,
			"file_name":        fileName,
			"file_path":        filePath,
			"file_size_bytes":  fileSize,
			"file_size_human":  formatBytes(fileSize),
			"app":              appHint,
			"window_title":     focusedTitle,
		})
		return true
	}

	// Determine target window (when appHint is a browser, only match browser windows)
	var targetWin WindowInfo
	hintIsBrowser := isBrowserHint(appHint)
	if hintIsBrowser {
		for _, w := range windows {
			if w.Focused && isBrowserWindow(w) {
				targetWin = w
				break
			}
		}
		if targetWin.ID == "" {
			for _, w := range windows {
				if isBrowserWindow(w) {
					targetWin = w
					break
				}
			}
		}
	} else {
		for _, w := range windows {
			if w.Focused {
				targetWin = w
				break
			}
		}
	}

	isBrowserTarget := hintIsBrowser || isBrowserWindow(targetWin)

	if isBrowserTarget {
		sessionTabs := e.scanner.GetOpenSessionTabs(cfg)
		var matchedTabs []SessionTab
		if targetWin.ID != "" {
			matchedTabs, _ = matchWindowWithSessionTabs(targetWin, sessionTabs)
		} else {
			for _, t := range sessionTabs {
				if t.Active {
					matchedTabs = append(matchedTabs, t)
				}
			}
		}

		targetURL := ""
		accountEmail := ""
		var gaiaIDs []string
		if len(matchedTabs) > 0 {
			targetURL = matchedTabs[0].URL
			accountEmail = matchedTabs[0].AccountEmail
			gaiaIDs = matchedTabs[0].GaiaIDs
		}

		urlLower := strings.ToLower(targetURL)
		acctLower := strings.ToLower(accountEmail)

		// Check if destination domain or Google Suite work account is in whitelist_domains
		if urlLower != "" {
			for _, wd := range whitelistDomains {
				if wd == "" {
					continue
				}
				if matchesDomainInURL(urlLower, wd) {
					return false
				}
				if isGoogleSuiteURL(urlLower) {
					if acctLower != "" && strings.Contains(acctLower, wd) {
						return false
					}
					for _, gid := range gaiaIDs {
						if email, isWork := e.scanner.LookupGaia(gid); isWork || (email != "" && strings.Contains(strings.ToLower(email), wd)) {
							return false
						}
					}
				}
			}
		}

		dedupeKey := fmt.Sprintf("browser:%s:%s", filePath, targetURL)
		e.mu.Lock()
		if prev, ok := e.seenUploads[dedupeKey]; ok && time.Since(prev) < 10*time.Second {
			e.mu.Unlock()
			return false
		}
		e.seenUploads[dedupeKey] = time.Now()
		e.mu.Unlock()

		browserName := targetWin.WMClass
		if browserName == "" {
			browserName = appHint
		}
		e.LogEvent(map[string]any{
			"timestamp":        time.Now().UTC().Format(time.RFC3339Nano),
			"event_type":       "file_upload_detected",
			"hostname":         e.hostname,
			"user":             e.username,
			"detection_source": "upload_monitor",
			"upload_method":    method,
			"file_name":        fileName,
			"file_path":        filePath,
			"file_size_bytes":  fileSize,
			"file_size_human":  formatBytes(fileSize),
			"url":              targetURL,
			"account":          accountEmail,
			"browser":          browserName,
			"window_title":     targetWin.Title,
		})
		return true
	}

	// Desktop application target
	appName := targetWin.WMClass
	if appName == "" {
		appName = appHint
	}
	appLower := strings.ToLower(appName + " " + appHint)
	if strings.TrimSpace(appLower) == "" {
		return false
	}

	// Skip local offline editors/viewers/file managers
	if containsAny(appLower, LocalNonUploadApps) {
		return false
	}
	// Skip whitelisted desktop apps
	if containsAny(appLower, whitelistApps) {
		return false
	}

	dedupeKey := fmt.Sprintf("app:%s:%s", filePath, appName)
	e.mu.Lock()
	if prev, ok := e.seenUploads[dedupeKey]; ok && time.Since(prev) < 10*time.Second {
		e.mu.Unlock()
		return false
	}
	e.seenUploads[dedupeKey] = time.Now()
	e.mu.Unlock()

	e.LogEvent(map[string]any{
		"timestamp":        time.Now().UTC().Format(time.RFC3339Nano),
		"event_type":       "file_upload_detected",
		"hostname":         e.hostname,
		"user":             e.username,
		"detection_source": "upload_monitor",
		"upload_method":    method,
		"file_name":        fileName,
		"file_path":        filePath,
		"file_size_bytes":  fileSize,
		"file_size_human":  formatBytes(fileSize),
		"app":              appName,
		"window_title":     targetWin.Title,
	})
	return true
}
