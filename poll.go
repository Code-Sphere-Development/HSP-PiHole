package main

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/Code-Sphere-Development/HomeSphere/sdk/go/pluginsdk"
)

// roundTimeout bounds one poll (up to three requests, plus a login).
const roundTimeout = 60 * time.Second

// health is what the status action tells.
type health struct {
	mu       sync.Mutex
	lastErr  string
	lastOK   time.Time
	api      int
	connects bool
}

func (h *health) reset() {
	h.mu.Lock()
	h.lastErr, h.lastOK, h.api, h.connects = "", time.Time{}, 0, false
	h.mu.Unlock()
}

func (h *health) ok(now time.Time, api int) {
	h.mu.Lock()
	h.lastErr, h.lastOK, h.api, h.connects = "", now, api, true
	h.mu.Unlock()
}

func (h *health) fail(err error) {
	h.mu.Lock()
	h.lastErr, h.connects = err.Error(), false
	h.mu.Unlock()
}

// report records the outcome of a round in the status.
func (h *handler) report(err error, api int, now time.Time) {
	if err != nil {
		h.health.fail(err)
		return
	}
	h.health.ok(now, api)
}

// run polls until ctx ends, every `every` or when asked.
func (h *handler) run(ctx context.Context, s *session, refresh <-chan struct{}, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		rctx, cancel := context.WithTimeout(ctx, roundTimeout)
		_ = s.round(rctx)
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-refresh:
		}
	}
}

// requestRefresh asks the polling loop to poll now; false if not configured.
func (h *handler) requestRefresh() bool {
	h.mu.Lock()
	ch, configured := h.refresh, h.configured
	h.mu.Unlock()
	if !configured {
		return false
	}
	select {
	case ch <- struct{}{}:
	default: // a poll is already requested
	}
	return true
}

func (h *handler) Action(_ context.Context, action string, _ json.RawMessage) (json.RawMessage, error) {
	switch action {
	case "status":
		return json.Marshal(h.status())
	case "refresh":
		return json.Marshal(map[string]any{"requested": h.requestRefresh()})
	}
	return nil, pluginsdk.Errorf("unknown_action", "unknown action %q", action)
}

// status is {configured, connected, api, last_error, last_success}. api is
// "v6", "v5" or "". last_error is the plain-text message of the last failure,
// never a response body.
func (h *handler) status() map[string]any {
	h.mu.Lock()
	configured := h.configured
	h.mu.Unlock()
	h.health.mu.Lock()
	lastErr, lastOK, api, connected := h.health.lastErr, h.health.lastOK, h.health.api, h.health.connects
	h.health.mu.Unlock()
	st := map[string]any{"configured": configured, "connected": connected, "api": "", "last_error": lastErr, "last_success": ""}
	if api != 0 {
		st["api"] = "v" + string(rune('0'+api))
	}
	if !lastOK.IsZero() {
		st["last_success"] = lastOK.UTC().Format(time.RFC3339)
	}
	return st
}
