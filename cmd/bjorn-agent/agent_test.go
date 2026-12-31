package main

import (
	"testing"
)

func TestDomainBoundaryMatching(t *testing.T) {
	if matchesDomainInURL("https://linux.com/docs", "x.com") {
		t.Fatal("x.com falsely matched linux.com")
	}
	if matchesDomainInURL("https://sandbox.com/app", "box.com") {
		t.Fatal("box.com falsely matched sandbox.com")
	}
	if !matchesDomainInURL("https://wormhole.app/upload", "wormhole.app") {
		t.Fatal("wormhole.app failed to match")
	}
	if !matchesDomainInURL("https://sub.x.com/home", "x.com") {
		t.Fatal("x.com failed to match sub.x.com")
	}
	if !matchesDomainInURL("https://myx.com.x.com/home", "x.com") {
		t.Fatal("x.com failed to match myx.com.x.com")
	}
	if !matchesDomainInURL("https://user@facebook.com/login", "facebook.com") {
		t.Fatal("facebook.com failed to match URL with userinfo")
	}
	if matchesDomainInURL("https://github.com/org/repo/blob/main/deploy.temp.sh", "temp.sh") {
		t.Fatal("temp.sh falsely matched file extension in URL path")
	}
	if !matchesDomainInURL("https://www.icloud.com/mail/inbox", "icloud.com/mail") {
		t.Fatal("icloud.com/mail failed to match path prefix")
	}
}

func TestEvaluateWindowsBlockingAndAllowing(t *testing.T) {
	cfgMgr := &ConfigManager{cfg: defaultConfig()}
	cfgMgr.cfg.BlockedSites.Patterns = []string{"wormhole.app", "private file sharing"}
	cfgMgr.cfg.BlockedSites.IgnorePatterns = []string{"example-corp.com"}
	scanner := NewSessionScanner()
	engine := NewEngine(cfgMgr, scanner)

	// Should block wormhole.app title
	res := engine.EvaluateWindows([]WindowInfo{
		{ID: "1", WMClass: "Google-chrome", Title: "Wormhole - Simple, private file sharing - Google Chrome"},
	})
	if !res.Block {
		t.Fatal("expected wormhole.app private file sharing title to be blocked")
	}

	// Should allow whitelisted work window
	res2 := engine.EvaluateWindows([]WindowInfo{
		{ID: "2", WMClass: "Google-chrome", Title: "Dashboard - example-corp.com - Google Chrome"},
	})
	if res2.Block {
		t.Fatal("expected whitelisted work window not to be blocked")
	}

	// Official work mail whose subject line mentions an external @gmail.com sender must NOT flag or block
	cfgMgr.cfg.Email.PersonalPatterns = []string{"@gmail.com"}
	cfgMgr.cfg.Email.WorkPatterns = []string{"@example-corp.com", "example-corp.com"}
	res3 := engine.EvaluateWindows([]WindowInfo{
		{ID: "3", WMClass: "Google-chrome", Title: "Alert: Gmail potential employee spoofing from User <external@gmail.com> - staff@example-corp.com - Example Mail - Google Chrome"},
	})
	if res3.Block || res3.Warn {
		t.Fatalf("expected official work email with @gmail.com in subject not to flag, got Block=%v Warn=%v", res3.Block, res3.Warn)
	}
}

func TestExtractGoogleAuthUserPrecedence(t *testing.T) {
	u := "https://docs.google.com/spreadsheets/u/0/d/1Z5tPF9IghSOP_Ie7zRARb3V8yAswDeDstVswcVo9dLQ/edit?usp=dot_new&pli=1&authuser=1"
	idx, ok := extractGoogleAuthUser(u)
	if !ok || idx != 1 {
		t.Fatalf("expected authuser=1 to override /u/0, got idx=%d ok=%v", idx, ok)
	}
}

func TestScreenshotExecutableMatching(t *testing.T) {
	// Headless chromium with CDPScreenshotNewSurface must NOT match
	if tool := matchScreenshotExecutable([]byte("/home/user/chrome-headless-shell\x00--enable-features=CDPScreenshotNewSurface\x00")); tool != "" {
		t.Fatalf("expected empty tool for chrome-headless-shell, got %q", tool)
	}
	// Idle flameshot tray daemon (no subcommand) must NOT match
	if tool := matchScreenshotExecutable([]byte("/usr/bin/flameshot\x00")); tool != "" {
		t.Fatalf("expected empty tool for idle flameshot daemon, got %q", tool)
	}
	// Active flameshot gui MUST match
	if tool := matchScreenshotExecutable([]byte("/usr/bin/flameshot\x00gui\x00")); tool != "flameshot" {
		t.Fatalf("expected flameshot for flameshot gui, got %q", tool)
	}
}

func TestFileUploadWhitelistAndDetection(t *testing.T) {
	cfgMgr := &ConfigManager{cfg: defaultConfig()}
	cfgMgr.cfg.Uploads.WhitelistApps = []string{"slack"}
	scanner := NewSessionScanner()
	engine := NewEngine(cfgMgr, scanner)

	// 1. Whitelisted desktop app (slack) should be excluded (return false)
	flagged := engine.OnFileUploadDetected("file_picker", "/etc/hosts", "slack", []WindowInfo{
		{ID: "10", WMClass: "slack", Title: "General - Slack", Focused: true},
	})
	if flagged {
		t.Fatal("expected whitelisted Slack app upload to be excluded")
	}

	// 2. Local non-upload app (LibreOffice) should be excluded (return false)
	flagged2 := engine.OnFileUploadDetected("file_picker", "/etc/hosts", "LibreOffice 7.3", []WindowInfo{
		{ID: "11", WMClass: "libreoffice-calc", Title: "Sheet.xlsx - LibreOffice Calc", Focused: true},
	})
	if flagged2 {
		t.Fatal("expected local LibreOffice file open to be excluded")
	}

	// 3. Non-whitelisted desktop app (telegram-desktop) should be flagged (return true)
	flagged3 := engine.OnFileUploadDetected("file_picker", "/etc/hosts", "telegram-desktop", []WindowInfo{
		{ID: "12", WMClass: "telegram-desktop", Title: "Telegram", Focused: true},
	})
	if !flagged3 {
		t.Fatal("expected non-whitelisted Telegram upload to be flagged")
	}

	// 4. CLI upload (curl) while a terminal (ghostty) or IDE (code) is focused MUST be flagged (Fix 1.1)
	flagged4 := engine.OnFileUploadDetected("cli_upload", "/etc/hosts", "curl", []WindowInfo{
		{ID: "13", WMClass: "ghostty", Title: "zsh - ghostty", Focused: true},
	})
	if !flagged4 {
		t.Fatal("expected CLI upload via curl to be flagged even when ghostty terminal is focused")
	}

	// 5. Browser upload (appHint: Google Chrome) while Nautilus is focused MUST be treated as browser upload and flagged (Fix 1.2)
	flagged5 := engine.OnFileUploadDetected("file_picker", "/etc/hosts", "Google Chrome", []WindowInfo{
		{ID: "14", WMClass: "org.gnome.Nautilus", Title: "Files", Focused: true},
		{ID: "15", WMClass: "Google-chrome", Title: "Upload - Google Chrome", Focused: false},
	})
	if !flagged5 {
		t.Fatal("expected browser upload to be flagged even when Nautilus window is focused")
	}
}

func TestIncognitoTabNameBlockingAndFFmpeg(t *testing.T) {
	cfgMgr := &ConfigManager{cfg: defaultConfig()}
	cfgMgr.cfg.BlockedSites.Patterns = []string{"wormhole.app"}
	scanner := NewSessionScanner()
	engine := NewEngine(cfgMgr, scanner)

	// B2: Incognito Google Drive / Google Sheets must be blocked by tab name
	res := engine.EvaluateWindows([]WindowInfo{
		{ID: "20", WMClass: "Google-chrome", Title: "Home - Google Drive - Google Chrome (Incognito)"},
	})
	if !res.Block {
		t.Fatal("expected Incognito Google Drive tab to be blocked")
	}

	// B3: ffmpeg without x11grab/pipewire must NOT trigger, with x11grab MUST trigger
	if tool := matchScreenshotExecutable([]byte("/usr/bin/ffmpeg\x00-i\x00input.mp4\x00out.mp3\x00")); tool != "" {
		t.Fatalf("expected normal ffmpeg transcode not to match, got %q", tool)
	}
	if tool := matchScreenshotExecutable([]byte("/usr/bin/ffmpeg\x00-f\x00x11grab\x00-i\x00:0.0\x00out.mp4\x00")); tool != "ffmpeg" {
		t.Fatalf("expected ffmpeg x11grab to match, got %q", tool)
	}

	// CLI upload command matching
	cliTool, cliFile := matchCLIUploadCommand([]byte("/usr/bin/curl\x00-F\x00file=@/tmp/secret.xlsx\x00https://0x0.st\x00"))
	if cliTool != "curl" || cliFile != "/tmp/secret.xlsx" {
		t.Fatalf("expected curl /tmp/secret.xlsx, got tool=%q file=%q", cliTool, cliFile)
	}

	// scp to external server should match
	scpTool, scpFile := matchCLIUploadCommand([]byte("/usr/bin/scp\x00-P\x002222\x00/tmp/report.pdf\x00user@external.org:/tmp/\x00"), "example-corp.com")
	if scpTool != "scp" || scpFile != "/tmp/report.pdf" {
		t.Fatalf("expected scp /tmp/report.pdf, got tool=%q file=%q", scpTool, scpFile)
	}

	// scp to whitelisted work domain must NOT match
	if tool, _ := matchCLIUploadCommand([]byte("/usr/bin/scp\x00/tmp/report.pdf\x00user@srv.example-corp.com:/tmp/\x00"), "example-corp.com"); tool != "" {
		t.Fatalf("expected whitelisted scp not to match, got %q", tool)
	}

	// scp of local file containing whitelisted domain name to external host MUST match (Fix 2.3)
	if tool, f := matchCLIUploadCommand([]byte("/usr/bin/scp\x00/tmp/example-corp.com-backup.zip\x00user@evil.org:/tmp/\x00"), "example-corp.com"); tool != "scp" || f != "/tmp/example-corp.com-backup.zip" {
		t.Fatalf("expected scp of local file named example-corp.com-backup.zip to external host to match, got tool=%q file=%q", tool, f)
	}

	// local-to-local rsync must NOT match
	if tool, _ := matchCLIUploadCommand([]byte("/usr/bin/rsync\x00-av\x00/tmp/dirA/\x00/tmp/dirB/\x00")); tool != "" {
		t.Fatalf("expected local-to-local rsync not to match, got %q", tool)
	}

	// aws s3 upload should match, aws s3 download must NOT match
	if tool, f := matchCLIUploadCommand([]byte("/usr/bin/aws\x00s3\x00cp\x00/tmp/data.csv\x00s3://ext-bucket/data.csv\x00")); tool != "aws-s3" || f != "/tmp/data.csv" {
		t.Fatalf("expected aws-s3 /tmp/data.csv, got tool=%q file=%q", tool, f)
	}
	if tool, _ := matchCLIUploadCommand([]byte("/usr/bin/aws\x00s3\x00cp\x00s3://ext-bucket/data.csv\x00/tmp/data.csv\x00")); tool != "" {
		t.Fatalf("expected aws s3 download not to match, got %q", tool)
	}

	// XdndSelection text/uri-list parsing for small drag-and-drop files
	uris := parseURIListToFiles("file:///home/user/small%20file.txt\r\n# comment\r\n")
	if len(uris) != 1 || uris[0] != "/home/user/small file.txt" {
		t.Fatalf("unexpected parsed URI list: %v", uris)
	}
}

func TestSearchEngineQueriesWhitelisted(t *testing.T) {
	cfgMgr := &ConfigManager{cfg: defaultConfig()}
	cfgMgr.cfg.BlockedSites.Patterns = []string{"wormhole.app", "wetransfer.com", "facebook.com", "private file sharing"}
	cfgMgr.cfg.Email.PersonalPatterns = []string{"@gmail.com"}
	scanner := NewSessionScanner()
	engine := NewEngine(cfgMgr, scanner)

	searchWindows := []WindowInfo{
		{ID: "30", WMClass: "Google-chrome", Title: "wormhole.app private file sharing - Google Search - Google Chrome"},
		{ID: "31", WMClass: "firefox", Title: "wetransfer.com at DuckDuckGo - Mozilla Firefox"},
		{ID: "32", WMClass: "Brave-browser", Title: "user@gmail.com - Brave Search - Brave"},
		{ID: "33", WMClass: "Google-chrome", Title: "Google Drive login - Bing - Google Chrome (Incognito)"},
		{ID: "34", WMClass: "firefox", Title: "facebook.com - Startpage Search - Private Browsing"},
	}

	res := engine.EvaluateWindows(searchWindows)
	if res.Block {
		t.Fatal("expected search engine queries not to be blocked")
	}
	if res.Warn {
		t.Fatal("expected search engine queries not to trigger personal email warning")
	}

	if !isSearchEngineURL("https://www.google.co.in/search?q=wormhole.app") {
		t.Fatal("expected google.co.in/search to be recognized as search engine URL")
	}
	if !isSearchEngineURL("https://duckduckgo.com/?t=ffab&q=wetransfer.com") {
		t.Fatal("expected duckduckgo.com/?t=ffab&q= to be recognized as search engine URL")
	}
}





