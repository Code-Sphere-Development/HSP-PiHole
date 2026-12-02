package main

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
)

// Component keys of the versions.
var components = []string{"core", "web", "ftl"}

// component is the version of one Pi-hole part. Update is only meaningful if
// UpdateKnown.
type component struct {
	Local, Remote string
	Update        bool
	UpdateKnown   bool
}

// snapshot is what one poll reads, the same for v5 and v6.
type snapshot struct {
	API      int
	Stats    map[string]float64 // by statKeys; only what the answer contained
	Blocking string             // "enabled", "disabled", or another word of the API
	Timer    *float64           // remaining seconds of a temporary state (v6 only)
	Versions map[string]component
}

// statKeys are the statistics, in the order they are shown.
var statKeys = []string{"queries", "blocked", "percent_blocked", "gravity", "clients", "unique_domains", "forwarded", "cached"}

// snapshot reads the summary and the blocking state, and with versions the
// versions (a failure there is not an error: Versions stays nil).
func (c *client) snapshot(ctx context.Context, versions bool) (snapshot, error) {
	api, err := c.version(ctx)
	if err != nil {
		return snapshot{}, err
	}
	var s snapshot
	if api == apiV6 {
		s, err = c.snapshotV6(ctx)
	} else {
		s, err = c.snapshotV5(ctx)
	}
	if err != nil {
		c.forget(err)
		return snapshot{}, err
	}
	s.API = api
	if versions {
		if v, err := c.versions(ctx, api); err == nil {
			s.Versions = v
		}
	}
	return s, nil
}

func (c *client) snapshotV6(ctx context.Context) (snapshot, error) {
	var sum struct {
		Queries *struct {
			Total          *float64 `json:"total"`
			Blocked        *float64 `json:"blocked"`
			PercentBlocked *float64 `json:"percent_blocked"`
			UniqueDomains  *float64 `json:"unique_domains"`
			Forwarded      *float64 `json:"forwarded"`
			Cached         *float64 `json:"cached"`
		} `json:"queries"`
		Clients struct {
			Active *float64 `json:"active"`
		} `json:"clients"`
		Gravity struct {
			Domains *float64 `json:"domains_being_blocked"`
		} `json:"gravity"`
	}
	if err := c.v6(ctx, http.MethodGet, "stats/summary", nil, &sum); err != nil {
		return snapshot{}, err
	}
	if sum.Queries == nil {
		return snapshot{}, errInvalidReply
	}
	s := snapshot{Stats: map[string]float64{}}
	for k, v := range map[string]*float64{
		"queries": sum.Queries.Total, "blocked": sum.Queries.Blocked, "percent_blocked": sum.Queries.PercentBlocked,
		"unique_domains": sum.Queries.UniqueDomains, "forwarded": sum.Queries.Forwarded, "cached": sum.Queries.Cached,
		"clients": sum.Clients.Active, "gravity": sum.Gravity.Domains,
	} {
		if v != nil && !math.IsNaN(*v) && !math.IsInf(*v, 0) {
			s.Stats[k] = *v
		}
	}
	b, err := c.blockingV6(ctx)
	if err != nil {
		return snapshot{}, err
	}
	s.Blocking, s.Timer = b.Blocking, b.Timer
	return s, nil
}

// blockingV6 is the answer of GET and POST dns/blocking.
type blockingV6 struct {
	Blocking string   `json:"blocking"`
	Timer    *float64 `json:"timer"`
}

func (c *client) blockingV6(ctx context.Context) (blockingV6, error) {
	var b blockingV6
	if err := c.v6(ctx, http.MethodGet, "dns/blocking", nil, &b); err != nil {
		return b, err
	}
	if b.Blocking == "" {
		return b, errInvalidReply
	}
	return b, nil
}

func (c *client) snapshotV5(ctx context.Context) (snapshot, error) {
	var raw map[string]any
	if err := c.v5(ctx, "summaryRaw", &raw); err != nil {
		return snapshot{}, err
	}
	if t, _ := raw["FTLnotrunning"].(bool); t {
		return snapshot{}, errFTLDown
	}
	status, _ := raw["status"].(string)
	if status == "" {
		return snapshot{}, errInvalidReply
	}
	s := snapshot{Blocking: status, Stats: map[string]float64{}}
	for k, field := range map[string]string{
		"queries": "dns_queries_today", "blocked": "ads_blocked_today", "percent_blocked": "ads_percentage_today",
		"gravity": "domains_being_blocked", "clients": "unique_clients", "unique_domains": "unique_domains",
		"forwarded": "queries_forwarded", "cached": "queries_cached",
	} {
		if f, ok := raw[field].(float64); ok && !math.IsNaN(f) && !math.IsInf(f, 0) {
			s.Stats[k] = f
		}
	}
	if _, ok := s.Stats["queries"]; !ok {
		return snapshot{}, errInvalidReply
	}
	return s, nil
}

// --- versions --------------------------------------------------------------

// versions reads the installed and latest versions and derives whether an
// update is available.
func (c *client) versions(ctx context.Context, api int) (map[string]component, error) {
	if api == apiV6 {
		var r struct {
			Version map[string]struct {
				Local struct {
					Version *string `json:"version"`
				} `json:"local"`
				Remote struct {
					Version *string `json:"version"`
				} `json:"remote"`
			} `json:"version"`
		}
		if err := c.v6(ctx, http.MethodGet, "info/version", nil, &r); err != nil {
			return nil, err
		}
		if r.Version == nil {
			return nil, errInvalidReply
		}
		out := map[string]component{}
		for _, k := range components {
			v := r.Version[k]
			cp := component{}
			if v.Local.Version != nil {
				cp.Local = *v.Local.Version
			}
			if v.Remote.Version != nil {
				cp.Remote = *v.Remote.Version
			}
			cp.Update, cp.UpdateKnown = newerVersion(cp.Local, cp.Remote)
			out[k] = cp
		}
		return out, nil
	}
	var raw map[string]any
	if err := c.v5(ctx, "versions", &raw); err != nil {
		return nil, err
	}
	out := map[string]component{}
	for _, k := range components {
		name := k
		if k == "ftl" {
			name = "FTL"
		}
		cp := component{}
		cp.Local, _ = raw[name+"_current"].(string)
		cp.Remote, _ = raw[name+"_latest"].(string)
		cp.Update, cp.UpdateKnown = raw[name+"_update"].(bool)
		out[k] = cp
	}
	return out, nil
}

// newerVersion says whether remote is newer than local ("v6.1.2" style). ok
// is false if either is missing (a custom branch has no remote version).
// Versions that are not dotted numbers count as newer when they differ.
func newerVersion(local, remote string) (newer, ok bool) {
	local, remote = strings.TrimSpace(local), strings.TrimSpace(remote)
	if local == "" || remote == "" {
		return false, false
	}
	l, lok := parseVersion(local)
	r, rok := parseVersion(remote)
	if !lok || !rok {
		return local != remote, true
	}
	for i := 0; i < len(l) || i < len(r); i++ {
		var a, b int
		if i < len(l) {
			a = l[i]
		}
		if i < len(r) {
			b = r[i]
		}
		if a != b {
			return b > a, true
		}
	}
	return false, true
}

func parseVersion(s string) ([]int, bool) {
	s = strings.TrimPrefix(strings.ToLower(s), "v")
	var out []int
	for _, p := range strings.Split(s, ".") {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, false
		}
		out = append(out, n)
	}
	return out, len(out) > 0
}

// --- blocking --------------------------------------------------------------

// setBlocking turns blocking on or off. For off, seconds > 0 makes it
// temporary: Pi-hole turns it on again by itself. It returns the state the
// Pi-hole reports afterwards (for v5 the one it confirmed, without timer).
func (c *client) setBlocking(ctx context.Context, enabled bool, seconds int) (blocking string, timer *float64, err error) {
	api, err := c.version(ctx)
	if err != nil {
		return "", nil, err
	}
	if api == apiV6 {
		// timer null makes the new state permanent, also ends a running timer.
		var t any
		if !enabled && seconds > 0 {
			t = seconds
		}
		var b blockingV6
		if err := c.v6(ctx, http.MethodPost, "dns/blocking", map[string]any{"blocking": enabled, "timer": t}, &b); err != nil {
			c.forget(err)
			return "", nil, err
		}
		if b.Blocking == "" {
			return "", nil, errInvalidReply
		}
		return b.Blocking, b.Timer, nil
	}
	want, q := "enabled", "enable="
	if !enabled {
		want, q = "disabled", "disable="+strconv.Itoa(max(seconds, 0))
	}
	var r struct {
		Status string `json:"status"`
	}
	if err := c.v5(ctx, q, &r); err != nil {
		return "", nil, err
	}
	if r.Status != want {
		return "", nil, fmt.Errorf("Pi-hole did not confirm the change (answered %q): check the API token", truncate(r.Status, 20))
	}
	return r.Status, nil, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// currentBlocking reads the blocking state only.
func (c *client) currentBlocking(ctx context.Context) (string, error) {
	api, err := c.version(ctx)
	if err != nil {
		return "", err
	}
	if api == apiV6 {
		b, err := c.blockingV6(ctx)
		return b.Blocking, err
	}
	s, err := c.snapshotV5(ctx)
	return s.Blocking, err
}
