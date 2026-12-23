package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type ScreenshotConfig struct {
	Enabled           bool     `json:"enabled"`
	SensitivePatterns []string `json:"sensitive_patterns"`
	IgnorePatterns    []string `json:"ignore_patterns"`
}

type EmailConfig struct {
	Enabled          bool     `json:"enabled"`
	PersonalPatterns []string `json:"personal_patterns"`
	WorkPatterns     []string `json:"work_patterns"`
	IgnorePatterns   []string `json:"ignore_patterns"`
}

type BlockedSitesConfig struct {
	Enabled        bool     `json:"enabled"`
	Patterns       []string `json:"patterns"`
	Message        string   `json:"message"`
	IgnorePatterns []string `json:"ignore_patterns"`
}

type UploadsConfig struct {
	Enabled          bool     `json:"enabled"`
	WhitelistDomains []string `json:"whitelist_domains"`
	WhitelistApps    []string `json:"whitelist_apps"`
}

type Config struct {
	ShowIcon         bool               `json:"show_icon"`
	WarningDuration  int                `json:"warning_duration"`
	Screenshot       ScreenshotConfig   `json:"screenshot"`
	Email            EmailConfig        `json:"email"`
	BlockedSites     BlockedSitesConfig `json:"blocked_sites"`
	Uploads          UploadsConfig      `json:"uploads"`
	LogRetentionDays int                `json:"log_retention_days"`
	LogPath          string             `json:"log_path"`
}

var PersonalWebmailURLs = []string{
	"mail.yahoo.com",
	"outlook.live.com",
	"mail.proton.me",
	"mail.protonmail.com",
	"icloud.com/mail",
	"mail.aol.com",
	"mail.yandex.",
	"mail.com",
}

var GoogleSuiteDomains = []string{
	"drive.google.com",
	"docs.google.com",
	"mail.google.com",
	"calendar.google.com",
	"meet.google.com",
	"chat.google.com",
	"keep.google.com",
	"photos.google.com",
	"contacts.google.com",
	"sites.google.com",
	"takeout.google.com",
	"myaccount.google.com",
	"gemini.google.com",
	"notebooklm.google.com",
	"colab.research.google.com",
	"console.cloud.google.com",
}

var SearchEngineURLPatterns = []string{
	"google.com/search",
	"google.co.in/search",
	"google.co.uk/search",
	"bing.com/search",
	"bing.com/?q=",
	"duckduckgo.com/",
	"html.duckduckgo.com",
	"lite.duckduckgo.com",
	"search.yahoo.com",
	"search.brave.com",
	"startpage.com/sp/search",
	"startpage.com/do/search",
	"startpage.com/rvd/search",
	"ecosia.org/search",
	"kagi.com/search",
	"qwant.com/?q=",
	"qwant.com/?l=",
	"yandex.com/search",
	"yandex.ru/search",
	"baidu.com/s",
	"mojeek.com/search",
	"swisscows.com/en/web",
	"swisscows.com/web",
	"metager.org/meta",
	"you.com/search",
	"perplexity.ai/search",
	"phind.com/search",
}

var SearchEngineTitlePatterns = []string{
	"google search",
	"- google -",
	"at duckduckgo",
	"- duckduckgo",
	"- bing",
	"| bing",
	"- brave search",
	"yahoo search",
	"startpage search",
	"- startpage.com",
	"- ecosia",
	"- kagi search",
	"| kagi",
	"- qwant",
	"yandex: found",
	"- yandex search",
	"- mojeek",
	"- swisscows",
	"- perplexity",
	"- phind",
}

func defaultConfig() Config {
	return Config{
		ShowIcon:        true,
		WarningDuration: 5,
		Screenshot: ScreenshotConfig{
			Enabled: true,
			SensitivePatterns: []string{
				"intranet", "confidential", "internal", "admin",
			},
			IgnorePatterns: append([]string{}, SearchEngineTitlePatterns...),
		},
		Email: EmailConfig{
			Enabled: true,
			PersonalPatterns: []string{
				"@gmail.com", "@googlemail.com", "@yahoo.com", "@yahoo.co.in", "@ymail.com", "@rocketmail.com",
				"@outlook.com", "@hotmail.com", "@live.com", "@msn.com", "@protonmail.com", "@proton.me", "@pm.me",
				"@tutanota.com", "@tuta.com", "@icloud.com", "@me.com", "@mac.com", "@zohomail.com", "@zoho.com",
				"@zoho.in", "@aol.com", "@yandex.com", "@yandex.ru", "@mail.ru", "@gmx.com", "@gmx.net", "@web.de",
				"@mail.com", "@fastmail.com", "@rediffmail.com", "@hushmail.com", "@hey.com",
			},
			WorkPatterns:   []string{},
			IgnorePatterns: append([]string{}, SearchEngineTitlePatterns...),
		},
		BlockedSites: BlockedSitesConfig{
			Enabled: true,
			Patterns: []string{
				"facebook.com", "fb.com", "messenger.com", "instagram.com", "threads.net",
				"twitter.com", "x.com", "tiktok.com", "snapchat.com", "pinterest.com",
				"reddit.com", "tumblr.com", "quora.com", "twitch.tv", "vk.com", "weibo.com",
				"bsky.app", "mastodon.social", "discord.com", "discordapp.com", "discord.gg",
				"web.whatsapp.com", "web.telegram.org", "telegram.org", "t.me",
				"translate.goog", "web.archive.org", "archive.is", "archive.ph",
				"mail.yahoo.com", "login.yahoo.com", "outlook.live.com", "hotmail.com",
				"mail.proton.me", "proton.me", "mail.protonmail.com", "account.proton.me", "tuta.com", "mail.tutanota.com",
				"icloud.com/mail", "mail.zoho.com", "mail.zoho.in", "mail.aol.com",
				"mail.yandex.com", "mail.yandex.ru", "mail.ru", "gmx.com", "gmx.net", "web.de",
				"mail.com", "fastmail.com", "rediffmail.com", "hushmail.com", "hey.com",
				"temp-mail.org", "tempmail.com", "tempmailo.com", "10minutemail.com",
				"guerrillamail.com", "sharklasers.com", "yopmail.com", "mailinator.com",
				"maildrop.cc", "mohmal.com", "trashmail.com", "getnada.com", "burnermail.io",
				"wormhole.app", "wetransfer.com", "we.tl", "mega.nz", "mega.co.nz", "mega.io", "mediafire.com",
				"send-anywhere.com", "sendanywhere.com", "localsend.org", "web.localsend.org", "landrop.app",
				"airmore.com", "web.airmore.com", "airdroid.com", "web.airdroid.com", "feem.io",
				"ushareit.com", "xender.com", "web.xender.com", "zapya.net", "justbeamit.com",
				"send.vis.ee", "send.bitwarden.com", "send.tresorit.com", "send.internxt.com", "internxt.com",
				"masv.io", "massive.io", "mysmash.co", "transferxl.com", "transfernow.net",
				"transferbigfiles.com", "mailbigfile.com", "pigeonfiles.com", "filetransfer.io",
				"filesend.jp", "gigafile.nu", "firestorage.jp", "ydray.com", "uschovna.cz", "sprend.com",
				"myairbridge.com", "sendthisfile.com", "dropsend.com", "fileshark.pl",
				"zippyshare.com", "zippysha.re", "anonfile.com", "uloz.to", "ulozto.net",
				"2shared.com", "depositfiles.com", "dfiles.eu", "filefactory.com", "uploaded.net",
				"keep2share.cc", "k2s.cc", "hitfile.net", "wayupload.com", "alfafile.net", "filer.net",
				"bunkr.si", "bunkr.ru", "bunkr.la", "cyberdrop.me", "saint2.su",
				"oshi.at", "bashupload.com", "x0.at", "ttm.sh", "envs.sh", "kappa.lol",
				"pomf.lain.la", "qu.ax", "fileditch.com", "volafile.org", "volafile.io",
				"ufile.io", "uploadfiles.io", "easyupload.io", "anonsharing.com", "files.fm",
				"file.al", "filecad.com", "filechan.org", "letsupload.io", "mirrorace.org",
				"multiup.io", "mirrored.to", "jheberg.net", "reevown.com",
				"koofr.eu", "koofr.net", "filen.io", "jottacloud.com", "degoo.com",
				"terabox.com", "1024terabox.com", "dubox.com", "pan.baidu.com", "weiyun.com",
				"115.com", "lanzoux.com", "lanzoui.com", "ctfile.com", "alipan.com", "aliyundrive.com",
				"mypikpak.com", "blomp.com", "adrive.com", "opendrive.com", "idrive.com",
				"put.io", "seedr.cc", "offcloud.com", "real-debrid.com", "alldebrid.com", "premiumize.me",
				"dropbox.com", "onedrive.live.com", "1drv.ms", "box.com", "pcloud.com", "sync.com",
				"icedrive.net", "tresorit.com", "icloud.com/iclouddrive", "gofile.io", "pixeldrain.com",
				"catbox.moe", "litterbox.catbox.moe", "sendgb.com", "toffeeshare.com", "pairdrop.net",
				"snapdrop.net", "sharedrop.io", "filepizza.com", "file.pizza", "blip.net", "file.io", "0x0.st",
				"transfer.sh", "temp.sh", "tmpfiles.org", "uguu.se", "filebin.net", "1fichier.com",
				"sendspace.com", "4shared.com", "rapidgator.net", "turbobit.net", "nitroflare.com",
				"ddownload.com", "katfile.com", "anonfiles.com", "bayfiles.com", "buzzheavier.com",
				"krakenfiles.com", "workupload.com", "dropmefiles.com", "swisstransfer.com",
				"fromsmash.com", "limewire.com", "filemail.com", "hightail.com", "jumpshare.com",
				"droplr.com", "streamable.com", "imgur.com", "imgbb.com", "postimages.org", "prnt.sc",
				"gyazo.com", "lightshot.com", "pasteboard.co", "snipboard.io", "freeimage.host",
				"imagebam.com", "imagevenue.com", "imgbox.com", "pixhost.to", "lensdump.com",
				"vocaroo.com", "voca.ro", "whyp.it", "clyp.it", "sndup.net",
				"pastebin.com", "paste.ee", "dpaste.org", "dpaste.com", "hastebin.com", "rentry.co",
				"rentry.org", "justpaste.it", "justpaste.me", "ghostbin.com", "controlc.com", "privatebin.net",
				"paste2.org", "ideone.com", "ctxt.io", "termbin.com", "sprunge.us", "0bin.net",
				"privnote.com", "cryptobin.co", "zerobin.net", "pastes.io", "pastelink.net",
				"textup.fr", "write.as", "telegra.ph", "graph.org", "heypasteit.com",
				"file transfer", "share large files", "unlimited file transfer",
				"send files online", "share files online", "upload and share files",
				"private file sharing", "send large files", "free file transfer", "free file sharing",
				"peer-to-peer file", "p2p file transfer", "share files privately", "anonymous file upload",
				"temporary file host", "disposable temporary email",
			},
			Message:        "This site is blocked by your organization's security policy.",
			IgnorePatterns: append([]string{}, SearchEngineTitlePatterns...),
		},
		Uploads: UploadsConfig{
			Enabled:          true,
			WhitelistDomains: []string{},
			WhitelistApps:    []string{},
		},
		LogRetentionDays: 180,
		LogPath:          "",
	}
}

func mergeUnique(defaults, custom []string) []string {
	if len(custom) == 0 {
		return defaults
	}
	seen := make(map[string]struct{}, len(defaults)+len(custom))
	out := make([]string, 0, len(defaults)+len(custom))
	for _, s := range defaults {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, s := range custom {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

type ConfigManager struct {
	mu          sync.RWMutex
	cfg         Config
	configPaths []string
	lastMod     map[string]time.Time
}

func NewConfigManager() *ConfigManager {
	home, _ := os.UserHomeDir()
	cm := &ConfigManager{
		cfg: defaultConfig(),
		configPaths: []string{
			"/etc/bjorn/config.json",
			filepath.Join(home, ".config", "bjorn", "config.json"),
		},
		lastMod: make(map[string]time.Time),
	}
	cm.Reload(true)
	return cm
}

func (cm *ConfigManager) Get() Config {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return cm.cfg
}

func (cm *ConfigManager) Reload(force bool) bool {
	_, err := os.Stat(cm.configPaths[0])
	adminExists := err == nil

	for i, path := range cm.configPaths {
		if i > 0 && adminExists {
			break
		}
		st, err := os.Stat(path)
		if err != nil {
			continue
		}
		if !force {
			cm.mu.RLock()
			prev, ok := cm.lastMod[path]
			cm.mu.RUnlock()
			if ok && prev.Equal(st.ModTime()) {
				return false
			}
		}

		data, err := os.ReadFile(path)
		if err != nil || len(data) == 0 {
			continue
		}

		// Parse into raw partial struct using pointers for booleans/ints
		var raw struct {
			ShowIcon        *bool `json:"show_icon"`
			WarningDuration *int  `json:"warning_duration"`
			Screenshot      *struct {
				Enabled           *bool    `json:"enabled"`
				SensitivePatterns []string `json:"sensitive_patterns"`
				IgnorePatterns    []string `json:"ignore_patterns"`
			} `json:"screenshot"`
			Email *struct {
				Enabled          *bool    `json:"enabled"`
				PersonalPatterns []string `json:"personal_patterns"`
				WorkPatterns     []string `json:"work_patterns"`
				IgnorePatterns   []string `json:"ignore_patterns"`
			} `json:"email"`
			BlockedSites *struct {
				Enabled        *bool    `json:"enabled"`
				Patterns       []string `json:"patterns"`
				Message        *string  `json:"message"`
				IgnorePatterns []string `json:"ignore_patterns"`
			} `json:"blocked_sites"`
			Uploads *struct {
				Enabled          *bool    `json:"enabled"`
				WhitelistDomains []string `json:"whitelist_domains"`
				WhitelistApps    []string `json:"whitelist_apps"`
			} `json:"uploads"`
			LogRetentionDays *int    `json:"log_retention_days"`
			LogPath          *string `json:"log_path"`
		}
		if err := json.Unmarshal(data, &raw); err != nil {
			continue
		}

		next := defaultConfig()
		if raw.ShowIcon != nil {
			next.ShowIcon = *raw.ShowIcon
		}
		if raw.WarningDuration != nil && *raw.WarningDuration > 0 {
			next.WarningDuration = *raw.WarningDuration
		}
		if raw.LogRetentionDays != nil {
			next.LogRetentionDays = *raw.LogRetentionDays
		}
		if raw.LogPath != nil {
			next.LogPath = *raw.LogPath
		}
		if raw.Screenshot != nil {
			if raw.Screenshot.Enabled != nil {
				next.Screenshot.Enabled = *raw.Screenshot.Enabled
			}
			if raw.Screenshot.SensitivePatterns != nil {
				next.Screenshot.SensitivePatterns = raw.Screenshot.SensitivePatterns
			}
			if raw.Screenshot.IgnorePatterns != nil {
				next.Screenshot.IgnorePatterns = mergeUnique(SearchEngineTitlePatterns, raw.Screenshot.IgnorePatterns)
			}
		}
		if raw.Email != nil {
			if raw.Email.Enabled != nil {
				next.Email.Enabled = *raw.Email.Enabled
			}
			if raw.Email.PersonalPatterns != nil {
				next.Email.PersonalPatterns = raw.Email.PersonalPatterns
			}
			if raw.Email.WorkPatterns != nil {
				next.Email.WorkPatterns = raw.Email.WorkPatterns
			}
			if raw.Email.IgnorePatterns != nil {
				next.Email.IgnorePatterns = mergeUnique(SearchEngineTitlePatterns, raw.Email.IgnorePatterns)
			}
		}
		if raw.BlockedSites != nil {
			if raw.BlockedSites.Enabled != nil {
				next.BlockedSites.Enabled = *raw.BlockedSites.Enabled
			}
			if raw.BlockedSites.Patterns != nil {
				next.BlockedSites.Patterns = raw.BlockedSites.Patterns
			}
			if raw.BlockedSites.Message != nil {
				next.BlockedSites.Message = *raw.BlockedSites.Message
			}
			if raw.BlockedSites.IgnorePatterns != nil {
				next.BlockedSites.IgnorePatterns = mergeUnique(SearchEngineTitlePatterns, raw.BlockedSites.IgnorePatterns)
			}
		}
		if raw.Uploads != nil {
			if raw.Uploads.Enabled != nil {
				next.Uploads.Enabled = *raw.Uploads.Enabled
			}
			if raw.Uploads.WhitelistDomains != nil {
				next.Uploads.WhitelistDomains = raw.Uploads.WhitelistDomains
			}
			if raw.Uploads.WhitelistApps != nil {
				next.Uploads.WhitelistApps = raw.Uploads.WhitelistApps
			}
		}

		cm.mu.Lock()
		cm.cfg = next
		cm.lastMod[path] = st.ModTime()
		cm.mu.Unlock()
		return true
	}
	return false
}
