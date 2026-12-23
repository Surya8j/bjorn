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
			Enabled:           true,
			SensitivePatterns: []string{},
			IgnorePatterns:    []string{},
		},
		Email: EmailConfig{
			Enabled:          true,
			PersonalPatterns: []string{},
			WorkPatterns:     []string{},
			IgnorePatterns:   []string{},
		},
		BlockedSites: BlockedSitesConfig{
			Enabled:        true,
			Patterns:       []string{},
			Message:        "This site is blocked by your organization's security policy.",
			IgnorePatterns: []string{},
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
				next.Screenshot.IgnorePatterns = raw.Screenshot.IgnorePatterns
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
				next.Email.IgnorePatterns = raw.Email.IgnorePatterns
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
				next.BlockedSites.IgnorePatterns = raw.BlockedSites.IgnorePatterns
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
