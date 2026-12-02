package main

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"
)

// config is the plugin configuration (plugin/schema.json), with defaults
// applied.
type config struct {
	BaseURL     string // without trailing slash and without /admin
	Password    string // v6: password or app password; v5: API token; may be empty
	PollSeconds int
	VerifyTLS   bool
}

const (
	defaultPollSeconds = 30
	minPollSeconds     = 10
	maxPollSeconds     = 3600
)

// normalizeURL trims blanks, trailing slashes and a trailing "/admin" (the
// address of the web interface), so both the address of the interface and of
// the host work.
func normalizeURL(s string) string {
	s = strings.TrimSpace(s)
	for {
		t := strings.TrimRight(s, "/")
		if len(t) >= len("/admin") && strings.EqualFold(t[len(t)-len("/admin"):], "/admin") {
			t = t[:len(t)-len("/admin")]
		}
		if t == s {
			return s
		}
		s = t
	}
}

// parseConfig validates the configuration. The errors never contain the
// password.
func parseConfig(raw json.RawMessage) (config, error) {
	var in struct {
		URL         string `json:"url"`
		Password    string `json:"password"`
		PollSeconds *int   `json:"poll_seconds"`
		VerifyTLS   *bool  `json:"verify_tls"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &in); err != nil {
			return config{}, errors.New("configuration is not a JSON object of the expected shape")
		}
	}
	c := config{BaseURL: normalizeURL(in.URL), Password: strings.Trim(in.Password, "\r\n"),
		PollSeconds: defaultPollSeconds, VerifyTLS: true}
	if c.BaseURL == "" {
		return config{}, errors.New("configuration: url is required")
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return config{}, errors.New("configuration: url must be an http or https URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return config{}, errors.New("configuration: url must not contain credentials, a query or a fragment")
	}
	if p := in.PollSeconds; p != nil {
		if *p < minPollSeconds || *p > maxPollSeconds {
			return config{}, errors.New("configuration: poll_seconds must be between 10 and 3600")
		}
		c.PollSeconds = *p
	}
	if in.VerifyTLS != nil {
		c.VerifyTLS = *in.VerifyTLS
	}
	return c, nil
}

func (c config) pollEvery() time.Duration { return time.Duration(c.PollSeconds) * time.Second }
