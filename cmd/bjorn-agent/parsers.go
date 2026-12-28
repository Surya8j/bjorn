package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

type SessionTab struct {
	Browser      string
	TabID        int32
	URL          string
	Title        string
	Active       bool
	AuthUser     int
	HasAuthUser  bool
	AccountEmail string
	GaiaIDs      []string
}

type GaiaAccount struct {
	UIndex   int
	Email    string
	Gaia     string
	SignedIn bool
}

type fileCacheEntry struct {
	mtime int64
	size  int64
	value any
}

var gaiaIDRegex = regexp.MustCompile(`(?:^|[^0-9])(1\d{20})(?:$|[^0-9])`)
var emailExtractRegex = regexp.MustCompile(`[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`)
var uIndexRegex = regexp.MustCompile(`/(?:u|b)/(\d+)`)
var authUserRegex = regexp.MustCompile(`(?i)(?:[?&]|%26|%3f)authuser(?:=|%3d)(\d+)`)
var googleDocIDRegex = regexp.MustCompile(`/d/([a-zA-Z0-9_-]{15,})`)

func extractGoogleAuthUser(u string) (int, bool) {
	if m := authUserRegex.FindStringSubmatch(u); len(m) > 1 {
		return atoiSimple(m[1]), true
	}
	if m := uIndexRegex.FindStringSubmatch(u); len(m) > 1 {
		return atoiSimple(m[1]), true
	}
	return 0, false
}

func extractGoogleDocID(u string) string {
	if m := googleDocIDRegex.FindStringSubmatch(u); len(m) > 1 {
		return m[1]
	}
	return ""
}

func decompressMozLz4(data []byte) []byte {
	if len(data) < 12 || string(data[:8]) != "mozLz40\x00" {
		return nil
	}
	uncompressedSize := int(binary.LittleEndian.Uint32(data[8:12]))
	if uncompressedSize <= 0 || uncompressedSize > 50*1024*1024 {
		return nil
	}
	src := data[12:]
	out := make([]byte, 0, uncompressedSize)
	i := 0
	n := len(src)

	for i < n && len(out) < uncompressedSize {
		token := src[i]
		i++
		litLen := int(token >> 4)
		if litLen == 15 {
			for i < n {
				b := src[i]
				i++
				litLen += int(b)
				if b != 255 {
					break
				}
			}
		}
		if i+litLen > n {
			litLen = n - i
		}
		if len(out)+litLen > uncompressedSize {
			litLen = uncompressedSize - len(out)
		}
		out = append(out, src[i:i+litLen]...)
		i += litLen
		if i >= n || len(out) >= uncompressedSize {
			break
		}
		if i+2 > n {
			break
		}
		offset := int(src[i]) | (int(src[i+1]) << 8)
		i += 2
		if offset == 0 || offset > len(out) {
			break
		}
		matchLen := int(token&0x0F) + 4
		if (token & 0x0F) == 15 {
			for i < n {
				b := src[i]
				i++
				matchLen += int(b)
				if b != 255 {
					break
				}
			}
		}
		start := len(out) - offset
		for j := 0; j < matchLen && len(out) < uncompressedSize; j++ {
			out = append(out, out[start+j])
		}
	}
	return out
}

func decodeUTF16LE(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	return string(utf16.Decode(u16))
}

func parseSnssTabs(data []byte) []SessionTab {
	if len(data) < 8 || string(data[:4]) != "SNSS" {
		return nil
	}
	pos := 8
	n := len(data)
	type navEntry struct {
		url   string
		title string
	}
	tabs := make(map[int32]map[int32]navEntry)
	tabWin := make(map[int32]int32)
	tabIdx := make(map[int32]int32)
	tabSelNav := make(map[int32]int32)
	winSel := make(map[int32]int32)
	closedTabs := make(map[int32]bool)
	tabAuthUser := make(map[int32]int)
	docAuthUser := make(map[string]int)

	for pos+3 <= n {
		size := int(binary.LittleEndian.Uint16(data[pos : pos+2]))
		pos += 2
		if size == 0 || pos+size > n {
			break
		}
		cmdID := data[pos]
		payload := data[pos+1 : pos+size]
		pos += size

		switch {
		case cmdID == 0 && len(payload) >= 8:
			wid := int32(binary.LittleEndian.Uint32(payload[0:4]))
			tid := int32(binary.LittleEndian.Uint32(payload[4:8]))
			tabWin[tid] = wid
		case cmdID == 2 && len(payload) >= 8:
			tid := int32(binary.LittleEndian.Uint32(payload[0:4]))
			idx := int32(binary.LittleEndian.Uint32(payload[4:8]))
			tabIdx[tid] = idx
		case cmdID == 7 && len(payload) >= 8:
			tid := int32(binary.LittleEndian.Uint32(payload[0:4]))
			selNav := int32(binary.LittleEndian.Uint32(payload[4:8]))
			tabSelNav[tid] = selNav
		case cmdID == 8 && len(payload) >= 8:
			wid := int32(binary.LittleEndian.Uint32(payload[0:4]))
			idx := int32(binary.LittleEndian.Uint32(payload[4:8]))
			winSel[wid] = idx
		case (cmdID == 1 || cmdID == 6) && len(payload) >= 16:
			pOff := 4
			tabID := int32(binary.LittleEndian.Uint32(payload[pOff : pOff+4]))
			navIndex := int32(binary.LittleEndian.Uint32(payload[pOff+4 : pOff+8]))
			urlLen := int(int32(binary.LittleEndian.Uint32(payload[pOff+8 : pOff+12])))
			pOff += 12
			if urlLen > 0 && pOff+urlLen <= len(payload) {
				u := string(payload[pOff : pOff+urlLen])
				pOff += (urlLen + 3) &^ 3
				title := ""
				if pOff+4 <= len(payload) {
					titleLen := int(int32(binary.LittleEndian.Uint32(payload[pOff : pOff+4])))
					pOff += 4
					if titleLen >= 0 && pOff+titleLen*2 <= len(payload) {
						title = decodeUTF16LE(payload[pOff : pOff+titleLen*2])
					}
				}
				if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") ||
					strings.HasPrefix(u, "chrome://") || strings.HasPrefix(u, "file://") || strings.HasPrefix(u, "about:") {
					if tabs[tabID] == nil {
						tabs[tabID] = make(map[int32]navEntry)
					}
					tabs[tabID][navIndex] = navEntry{url: u, title: title}
					delete(closedTabs, tabID)
					if uIdx, ok := extractGoogleAuthUser(u); ok {
						tabAuthUser[tabID] = uIdx
						if docID := extractGoogleDocID(u); docID != "" {
							docAuthUser[docID] = uIdx
						}
					}
				}
			}
		case (cmdID == 3 || cmdID == 16) && len(payload) >= 4:
			tabID := int32(binary.LittleEndian.Uint32(payload[0:4]))
			closedTabs[tabID] = true
		}
	}

	out := make([]SessionTab, 0, len(tabs))
	for tabID, navs := range tabs {
		if closedTabs[tabID] || len(navs) == 0 {
			continue
		}
		var maxIdx int32 = -1
		var best navEntry
		first := true
		for idx, val := range navs {
			if first || idx >= maxIdx {
				maxIdx = idx
				best = val
				first = false
			}
		}
		if selNav, ok := tabSelNav[tabID]; ok {
			if chosen, exists := navs[selNav]; exists {
				best = chosen
			}
		}
		wid, hasW := tabWin[tabID]
		idx, hasI := tabIdx[tabID]
		sel, hasSel := winSel[wid]
		isSelected := hasW && hasI && hasSel && sel == idx

		authU := 0
		hasAuthU := false
		if uIdx, ok := extractGoogleAuthUser(best.url); ok {
			authU, hasAuthU = uIdx, true
		} else if docID := extractGoogleDocID(best.url); docID != "" {
			if uIdx, ok := docAuthUser[docID]; ok {
				authU, hasAuthU = uIdx, true
			}
		}
		if !hasAuthU {
			if uIdx, ok := tabAuthUser[tabID]; ok {
				authU, hasAuthU = uIdx, true
			}
		}

		out = append(out, SessionTab{
			Browser:     "chrome",
			TabID:       tabID,
			URL:         best.url,
			Title:       best.title,
			Active:      isSelected,
			AuthUser:    authU,
			HasAuthUser: hasAuthU,
		})
	}
	return out
}

func readPbVarint(buf []byte, pos int) (uint64, int) {
	var val uint64
	var shift uint
	for pos < len(buf) {
		b := buf[pos]
		pos++
		val |= uint64(b&0x7F) << shift
		if (b & 0x80) == 0 {
			break
		}
		shift += 7
	}
	return val, pos
}

func parsePbFields(buf []byte) map[uint64][][]byte {
	fields := make(map[uint64][][]byte)
	pos := 0
	for pos < len(buf) {
		tag, nextPos := readPbVarint(buf, pos)
		pos = nextPos
		if tag == 0 {
			break
		}
		fieldNum := tag >> 3
		wireType := tag & 7
		if wireType == 0 {
			v, np := readPbVarint(buf, pos)
			pos = np
			var b [8]byte
			binary.LittleEndian.PutUint64(b[:], v)
			fields[fieldNum] = append(fields[fieldNum], b[:])
		} else if wireType == 2 {
			l, np := readPbVarint(buf, pos)
			pos = np
			if int(l) < 0 || pos+int(l) > len(buf) {
				break
			}
			fields[fieldNum] = append(fields[fieldNum], buf[pos:pos+int(l)])
			pos += int(l)
		} else if wireType == 1 {
			if pos+8 > len(buf) {
				break
			}
			fields[fieldNum] = append(fields[fieldNum], buf[pos:pos+8])
			pos += 8
		} else if wireType == 5 {
			if pos+4 > len(buf) {
				break
			}
			fields[fieldNum] = append(fields[fieldNum], buf[pos:pos+4])
			pos += 4
		} else {
			break
		}
	}
	return fields
}

func decodeGaiaCookieProtobuf(b64Str string) []GaiaAccount {
	if b64Str == "" {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(b64Str)
	if err != nil || len(raw) == 0 {
		return nil
	}
	top := parsePbFields(raw)
	var out []GaiaAccount
	for _, accBytes := range top[1] {
		f := parsePbFields(accBytes)
		email := ""
		if len(f[3]) > 0 {
			email = strings.ToLower(string(f[3][0]))
		}
		gaia := ""
		if len(f[10]) > 0 {
			gaia = string(f[10][0])
		}
		uIndex := 0
		if len(f[7]) > 0 && len(f[7][0]) == 8 {
			uIndex = int(binary.LittleEndian.Uint64(f[7][0]))
		}
		valid := false
		if len(f[9]) > 0 && len(f[9][0]) == 8 {
			valid = binary.LittleEndian.Uint64(f[9][0]) == 1
		}
		signedOut := false
		if len(f[14]) > 0 && len(f[14][0]) == 8 {
			signedOut = binary.LittleEndian.Uint64(f[14][0]) != 0
		}
		if email != "" || gaia != "" {
			out = append(out, GaiaAccount{
				UIndex:   uIndex,
				Email:    email,
				Gaia:     gaia,
				SignedIn: valid && !signedOut,
			})
		}
	}
	return out
}

type SessionScanner struct {
	mu                sync.Mutex
	fileCache         map[string]fileCacheEntry
	cachedTabs        []SessionTab
	lastScan          time.Time
	lastProcDiscovery time.Time
	cachedChProfs     []string
	cachedFfRecFiles  []string
	chromeRunning     bool
	firefoxRunning    bool
	gaiaToEmail       map[string]string
	workGaias         map[string]bool
}

func NewSessionScanner() *SessionScanner {
	return &SessionScanner{
		fileCache:   make(map[string]fileCacheEntry),
		gaiaToEmail: make(map[string]string),
		workGaias:   make(map[string]bool),
	}
}

func (s *SessionScanner) readCached(fpath string, parser func([]byte) any) any {
	st, err := os.Stat(fpath)
	if err != nil {
		return nil
	}
	mtime := st.ModTime().UnixNano()
	size := st.Size()

	s.mu.Lock()
	cached, ok := s.fileCache[fpath]
	s.mu.Unlock()
	if ok && cached.mtime == mtime && cached.size == size {
		return cached.value
	}

	data, err := os.ReadFile(fpath)
	if err != nil {
		return nil
	}
	val := parser(data)
	s.mu.Lock()
	if len(s.fileCache) > 500 {
		s.fileCache = make(map[string]fileCacheEntry)
	}
	s.fileCache[fpath] = fileCacheEntry{mtime: mtime, size: size, value: val}
	s.mu.Unlock()
	return val
}

type chromePrefData struct {
	gaiaCookie []GaiaAccount
	accInfo    []struct {
		Email     string `json:"email"`
		Gaia      string `json:"gaia"`
		AccountID string `json:"account_id"`
		HD        string `json:"hd"`
	}
}

func (s *SessionScanner) readChromiumProfileAccounts(profDir string, cfg Config) []GaiaAccount {
	prefPath := filepath.Join(profDir, "Preferences")
	res := s.readCached(prefPath, func(raw []byte) any {
		var parsed struct {
			AccountInfo []struct {
				Email     string `json:"email"`
				Gaia      string `json:"gaia"`
				AccountID string `json:"account_id"`
				HD        string `json:"hd"`
			} `json:"account_info"`
			GaiaCookie struct {
				Data string `json:"last_list_accounts_binary_data"`
			} `json:"gaia_cookie"`
		}
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return chromePrefData{}
		}
		return chromePrefData{
			gaiaCookie: decodeGaiaCookieProtobuf(parsed.GaiaCookie.Data),
			accInfo:    parsed.AccountInfo,
		}
	})
	if res == nil {
		return nil
	}
	pref := res.(chromePrefData)

	workPats := toLowerSlice(cfg.Email.WorkPatterns)

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range pref.accInfo {
		email := strings.ToLower(a.Email)
		gaia := a.Gaia
		if gaia == "" {
			gaia = a.AccountID
		}
		hd := strings.ToLower(a.HD)
		if gaia == "" || email == "" {
			continue
		}
		s.gaiaToEmail[gaia] = email
		isWork := len(workPats) > 0 && (containsAny(email, workPats) || (hd != "" && containsAny(hd, workPats)))
		if isWork {
			s.workGaias[gaia] = true
		}
	}
	for _, g := range pref.gaiaCookie {
		if g.Gaia != "" && g.Email != "" {
			if _, exists := s.gaiaToEmail[g.Gaia]; !exists {
				s.gaiaToEmail[g.Gaia] = g.Email
			}
			if len(workPats) > 0 && containsAny(g.Email, workPats) {
				s.workGaias[g.Gaia] = true
			}
		}
	}
	return pref.gaiaCookie
}

type ffAccountData struct {
	gaias  []string
	emails []string
}

func (s *SessionScanner) readFirefoxDriveGaiaIDs(profDir string, cfg Config) ([]string, string) {
	workPats := toLowerSlice(cfg.Email.WorkPatterns)
	personalPats := toLowerSlice(cfg.Email.PersonalPatterns)
	gaiaSet := make(map[string]bool)
	emailSet := make(map[string]bool)

	originDirs, _ := filepath.Glob(filepath.Join(profDir, "storage", "default", "https+++*.google.com"))
	for _, originDir := range originDirs {
		base := filepath.Base(originDir)
		if base == "https+++www.google.com" || strings.Contains(base, "googletagmanager.com") {
			continue
		}
		lsFile := filepath.Join(originDir, "ls", "data.sqlite")
		if _, err := os.Stat(lsFile); err != nil {
			continue
		}
		res := s.readCached(lsFile, func(raw []byte) any {
			var d ffAccountData
			uniqG := make(map[string]bool)
			for _, m := range gaiaIDRegex.FindAllSubmatch(raw, -1) {
				if len(m) > 1 {
					gs := string(m[1])
					if !uniqG[gs] {
						uniqG[gs] = true
						d.gaias = append(d.gaias, gs)
					}
				}
			}
			uniqE := make(map[string]bool)
			for _, em := range emailExtractRegex.FindAll(raw, -1) {
				es := strings.ToLower(string(em))
				if !uniqE[es] {
					uniqE[es] = true
					d.emails = append(d.emails, es)
				}
			}
			return d
		})
		if res != nil {
			d := res.(ffAccountData)
			for _, gid := range d.gaias {
				gaiaSet[gid] = true
			}
			for _, em := range d.emails {
				if containsAny(em, workPats) || containsAny(em, personalPats) {
					emailSet[em] = true
				}
			}
		}
	}
	out := make([]string, 0, len(gaiaSet))
	for g := range gaiaSet {
		out = append(out, g)
	}
	resolvedEmail := ""
	for em := range emailSet {
		if containsAny(em, personalPats) {
			resolvedEmail = em
			break
		}
		if resolvedEmail == "" {
			resolvedEmail = em
		}
	}
	return out, resolvedEmail
}

func (s *SessionScanner) discoverBrowserLocations() ([]string, []string) {
	s.mu.Lock()
	if !s.lastProcDiscovery.IsZero() && time.Since(s.lastProcDiscovery) < 10*time.Second {
		ch := s.cachedChProfs
		ff := s.cachedFfRecFiles
		s.mu.Unlock()
		return ch, ff
	}
	s.mu.Unlock()

	home, _ := os.UserHomeDir()
	xdgConfig := os.Getenv("XDG_CONFIG_HOME")
	if xdgConfig == "" {
		xdgConfig = filepath.Join(home, ".config")
	}

	chRootSet := make(map[string]bool)
	chProfSet := make(map[string]bool)
	ffFileSet := make(map[string]bool)

	addChromeRoot := func(dir string) {
		if dir == "" {
			return
		}
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			chRootSet[dir] = true
		}
	}

	// Standard + XDG + Snap + Flatpak Chrome/Chromium-based roots
	for _, r := range []string{
		filepath.Join(xdgConfig, "google-chrome"),
		filepath.Join(xdgConfig, "google-chrome-beta"),
		filepath.Join(xdgConfig, "google-chrome-unstable"),
		filepath.Join(xdgConfig, "chromium"),
		filepath.Join(xdgConfig, "BraveSoftware", "Brave-Browser"),
		filepath.Join(xdgConfig, "microsoft-edge"),
		filepath.Join(xdgConfig, "vivaldi"),
		filepath.Join(home, "snap", "chromium", "common", "chromium"),
		filepath.Join(home, "snap", "brave", "current", ".config", "BraveSoftware", "Brave-Browser"),
	} {
		addChromeRoot(r)
	}
	flatpakChromeGlobs := []string{
		filepath.Join(home, ".var", "app", "*", "config", "google-chrome"),
		filepath.Join(home, ".var", "app", "*", "config", "chromium"),
		filepath.Join(home, ".var", "app", "*", "config", "BraveSoftware", "Brave-Browser"),
		filepath.Join(home, ".var", "app", "*", "config", "microsoft-edge"),
	}
	for _, pat := range flatpakChromeGlobs {
		if matches, err := filepath.Glob(pat); err == nil {
			for _, m := range matches {
				addChromeRoot(m)
			}
		}
	}

	// Standard + Snap + Flatpak Firefox/Zen/LibreWolf recovery files
	ffPatterns := []string{
		filepath.Join(home, ".mozilla", "firefox", "*", "sessionstore-backups", "recovery.jsonlz4"),
		filepath.Join(home, "snap", "firefox", "common", ".mozilla", "firefox", "*", "sessionstore-backups", "recovery.jsonlz4"),
		filepath.Join(home, ".var", "app", "*", ".mozilla", "firefox", "*", "sessionstore-backups", "recovery.jsonlz4"),
		filepath.Join(home, ".zen", "*", "sessionstore-backups", "recovery.jsonlz4"),
		filepath.Join(home, ".librewolf", "*", "sessionstore-backups", "recovery.jsonlz4"),
	}
	for _, pat := range ffPatterns {
		if files, err := filepath.Glob(pat); err == nil {
			for _, f := range files {
				ffFileSet[f] = true
			}
		}
	}

	// Dynamic /proc discovery: catches custom --user-data-dir, portable profiles, or non-standard paths
	chRunning := false
	ffRunning := false
	if procEntries, err := os.ReadDir("/proc"); err == nil {
		for _, ent := range procEntries {
			if !ent.IsDir() || ent.Name()[0] < '0' || ent.Name()[0] > '9' {
				continue
			}
			rawCmd, err := os.ReadFile(filepath.Join("/proc", ent.Name(), "cmdline"))
			if err != nil || len(rawCmd) == 0 {
				continue
			}
			cmdLower := strings.ToLower(string(rawCmd))
			if strings.Contains(cmdLower, "--headless") || strings.Contains(cmdLower, "chrome-headless-shell") {
				continue
			}
			isCh := strings.Contains(cmdLower, "chrome") || strings.Contains(cmdLower, "chromium") ||
				strings.Contains(cmdLower, "brave") || strings.Contains(cmdLower, "msedge") ||
				strings.Contains(cmdLower, "vivaldi")
			isFf := strings.Contains(cmdLower, "firefox") || strings.Contains(cmdLower, "librewolf") ||
				strings.Contains(cmdLower, "zen")
			if isCh {
				chRunning = true
			}
			if isFf {
				ffRunning = true
			}
			if !isCh && !isFf {
				continue
			}

			args := strings.Split(string(rawCmd), "\x00")
			for idx, arg := range args {
				if strings.HasPrefix(arg, "--user-data-dir=") {
					addChromeRoot(strings.TrimPrefix(arg, "--user-data-dir="))
				} else if arg == "--user-data-dir" && idx+1 < len(args) {
					addChromeRoot(args[idx+1])
				} else if (arg == "-profile" || arg == "--profile") && idx+1 < len(args) {
					rec := filepath.Join(args[idx+1], "sessionstore-backups", "recovery.jsonlz4")
					if _, err := os.Stat(rec); err == nil {
						ffFileSet[rec] = true
					}
				}
			}

			fdDir := filepath.Join("/proc", ent.Name(), "fd")
			if fds, err := os.ReadDir(fdDir); err == nil {
				for _, fd := range fds {
					target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
					if err != nil || !strings.HasPrefix(target, "/") {
						continue
					}
					base := filepath.Base(target)
					if strings.HasPrefix(base, "Session_") && filepath.Base(filepath.Dir(target)) == "Sessions" {
						chProfSet[filepath.Dir(filepath.Dir(target))] = true
					} else if base == "Preferences" || base == "History" || base == "Cookies" {
						profDir := filepath.Dir(target)
						if _, err := os.Stat(filepath.Join(profDir, "Sessions")); err == nil {
							chProfSet[profDir] = true
						}
					} else if strings.HasSuffix(target, "recovery.jsonlz4") {
						ffFileSet[target] = true
					}
				}
			}
		}
	}

	// Expand all discovered Chromium roots into any profile directory containing Sessions/
	for root := range chRootSet {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if !ent.IsDir() {
				continue
			}
			profDir := filepath.Join(root, ent.Name())
			if st, err := os.Stat(filepath.Join(profDir, "Sessions")); err == nil && st.IsDir() {
				chProfSet[profDir] = true
			}
		}
	}

	chProfs := make([]string, 0, len(chProfSet))
	for p := range chProfSet {
		chProfs = append(chProfs, p)
	}
	ffFiles := make([]string, 0, len(ffFileSet))
	for f := range ffFileSet {
		ffFiles = append(ffFiles, f)
	}

	s.mu.Lock()
	s.cachedChProfs = chProfs
	s.cachedFfRecFiles = ffFiles
	s.chromeRunning = chRunning
	s.firefoxRunning = ffRunning
	s.lastProcDiscovery = time.Now()
	s.mu.Unlock()
	return chProfs, ffFiles
}

func (s *SessionScanner) GetOpenSessionTabs(cfg Config) []SessionTab {
	s.mu.Lock()
	if !s.lastScan.IsZero() && time.Since(s.lastScan) < 250*time.Millisecond {
		tabs := s.cachedTabs
		s.mu.Unlock()
		return tabs
	}
	s.lastScan = time.Now()
	s.workGaias = make(map[string]bool)
	s.mu.Unlock()

	var tabs []SessionTab
	chProfs, ffFiles := s.discoverBrowserLocations()
	s.mu.Lock()
	chActive := s.chromeRunning || (!s.chromeRunning && !s.firefoxRunning)
	ffActive := s.firefoxRunning || (!s.chromeRunning && !s.firefoxRunning)
	s.mu.Unlock()

	// 1. Chrome / Chromium / Brave / Edge / Vivaldi
	for _, profDir := range chProfs {
		gaiaCookie := s.readChromiumProfileAccounts(profDir, cfg)
		if !chActive {
			continue
		}
		sFiles, _ := filepath.Glob(filepath.Join(profDir, "Sessions", "Session_*"))
		if len(sFiles) == 0 {
			continue
		}
		newest := sFiles[0]
		var newestTime time.Time
		for _, sf := range sFiles {
			if st, err := os.Stat(sf); err == nil && st.ModTime().After(newestTime) {
				newestTime = st.ModTime()
				newest = sf
			}
		}
		res := s.readCached(newest, func(raw []byte) any {
			return parseSnssTabs(raw)
		})
		if res == nil {
			continue
		}
		for _, t := range res.([]SessionTab) {
			if isGoogleSuiteURL(t.URL) {
				uIdx := 0
				if t.HasAuthUser {
					uIdx = t.AuthUser
				} else if idx, ok := extractGoogleAuthUser(t.URL); ok {
					uIdx = idx
				}
				for _, g := range gaiaCookie {
					if g.UIndex == uIdx && g.SignedIn {
						t.AccountEmail = g.Email
						if g.Gaia != "" {
							t.GaiaIDs = []string{g.Gaia}
						}
						break
					}
				}
			}
			tabs = append(tabs, t)
		}
	}

	// 2. Firefox / Zen / LibreWolf
	if ffActive {
		for _, fpath := range ffFiles {
			profDir := filepath.Dir(filepath.Dir(fpath))
			driveGaias, ffEmail := s.readFirefoxDriveGaiaIDs(profDir, cfg)
			res := s.readCached(fpath, func(raw []byte) any {
				dec := decompressMozLz4(raw)
				if len(dec) == 0 {
					return []SessionTab(nil)
				}
				dec = bytes.TrimSpace(dec)
				var doc struct {
					Windows []struct {
						Selected int `json:"selected"`
						Tabs     []struct {
							Index   int `json:"index"`
							Entries []struct {
								URL   string `json:"url"`
								Title string `json:"title"`
							} `json:"entries"`
						} `json:"tabs"`
					} `json:"windows"`
				}
				if err := json.Unmarshal(dec, &doc); err != nil {
					return []SessionTab(nil)
				}
				var out []SessionTab
				for _, win := range doc.Windows {
					sel := win.Selected
					if sel <= 0 {
						sel = 1
					}
					for idx, tab := range win.Tabs {
						if len(tab.Entries) == 0 {
							continue
						}
						eIdx := tab.Index - 1
						if tab.Index <= 0 {
							eIdx = len(tab.Entries) - 1
						}
						if eIdx >= 0 && eIdx < len(tab.Entries) {
							ent := tab.Entries[eIdx]
							out = append(out, SessionTab{
								Browser: "firefox",
								URL:     ent.URL,
								Title:   ent.Title,
								Active:  (idx + 1) == sel,
							})
						}
					}
				}
				return out
			})
			if res == nil {
				continue
			}
			for _, t := range res.([]SessionTab) {
				if isGoogleSuiteURL(t.URL) {
					t.GaiaIDs = driveGaias
					if ffEmail != "" {
						t.AccountEmail = ffEmail
					} else {
						s.mu.Lock()
						for _, gid := range driveGaias {
							if email, ok := s.gaiaToEmail[gid]; ok && email != "" {
								t.AccountEmail = email
								break
							}
						}
						s.mu.Unlock()
					}
				}
				tabs = append(tabs, t)
			}
		}
	}

	s.mu.Lock()
	s.cachedTabs = tabs
	s.mu.Unlock()
	return tabs
}

func (s *SessionScanner) LookupGaia(gid string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gaiaToEmail[gid], s.workGaias[gid]
}

func (s *SessionScanner) HasWorkGaias() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.workGaias) > 0
}

func isGoogleSuiteURL(u string) bool {
	ul := strings.ToLower(u)
	if isSearchEngineURL(ul) {
		return false
	}
	return matchesDomainInURL(ul, "google.com") && !matchesDomainInURL(ul, "www.google.com")
}

func atoiSimple(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			n = n*10 + int(s[i]-'0')
		}
	}
	return n
}

func toLowerSlice(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToLower(s)
	}
	return out
}

func containsAny(s string, patterns []string) bool {
	for _, p := range patterns {
		if p != "" && strings.Contains(s, p) {
			return true
		}
	}
	return false
}
