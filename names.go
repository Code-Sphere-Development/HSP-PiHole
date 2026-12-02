package main

import "strings"

// defaultLocale is used when the core sends no or an unknown language.
const defaultLocale = "de"

// normalizeLocale reduces the system language sent by the core ("de", "en",
// perhaps "de-DE") to a supported one; anything else becomes "de".
func normalizeLocale(locale string) string {
	l := strings.ToLower(strings.TrimSpace(locale))
	if i := strings.IndexAny(l, "-_"); i > 0 {
		l = l[:i]
	}
	if l == "de" || l == "en" {
		return l
	}
	return defaultLocale
}

var textDE = map[string]string{
	"blocking": "Werbeblocker", "pause_5": "Für 5 Minuten pausieren", "pause_30": "Für 30 Minuten pausieren",
	"pause_ends": "Pause endet", "queries": "DNS-Anfragen (24 h)", "blocked": "Blockiert (24 h)",
	"percent_blocked": "Anteil blockiert", "gravity": "Domains auf Blocklisten", "clients": "Aktive Clients",
	"unique_domains": "Eindeutige Domains", "forwarded": "Weitergeleitet", "cached": "Aus dem Cache",
	"reachable":   "Erreichbar",
	"update_core": "Update verfügbar (Core)", "update_web": "Update verfügbar (Web)", "update_ftl": "Update verfügbar (FTL)",
	"version_core": "Version Core", "version_web": "Version Web", "version_ftl": "Version FTL",
}

var textEN = map[string]string{
	"blocking": "Ad blocking", "pause_5": "Pause for 5 minutes", "pause_30": "Pause for 30 minutes",
	"pause_ends": "Pause ends", "queries": "DNS queries (24 h)", "blocked": "Blocked (24 h)",
	"percent_blocked": "Share blocked", "gravity": "Domains on blocklists", "clients": "Active clients",
	"unique_domains": "Unique domains", "forwarded": "Forwarded", "cached": "Served from cache",
	"reachable":   "Reachable",
	"update_core": "Update available (Core)", "update_web": "Update available (Web)", "update_ftl": "Update available (FTL)",
	"version_core": "Core version", "version_web": "Web version", "version_ftl": "FTL version",
}

// text returns the name with the given key in the locale (normalized here).
func text(locale, key string) string {
	if normalizeLocale(locale) == "en" {
		return textEN[key]
	}
	return textDE[key]
}
