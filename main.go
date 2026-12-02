// Command plugin-pihole brings a Pi-hole into HomeSphere: a switch for ad
// blocking (also for a limited time), the statistics, the versions and the
// reachability as one device (see plugin/plugin.yaml). It speaks the API of
// Pi-hole v6 and, as a fallback, the one of v5.
package main

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/Code-Sphere-Development/HomeSphere/sdk/go/pluginsdk"
)

// sink is what the handler reports to (the SDK client).
type sink interface {
	UpsertDevice(pluginsdk.Device) error
	RemoveDevice(extID string) error
	StateWithReason(extCapID string, avail pluginsdk.Availability, reason string, reported any) error
	Logf(level, format string, args ...any)
}

type handler struct {
	mu         sync.Mutex
	out        sink
	ctx        context.Context
	cfg        config
	configured bool
	sess       *session
	stop       context.CancelFunc // of the polling loop
	refresh    chan struct{}      // asks the loop to poll now
	locale     string             // system language from Welcome ("" means German)
	health     health

	// Seams (zero values select the real ones).
	pollEvery time.Duration // instead of poll_seconds
	manual    bool          // no polling loop: tests call round themselves
	now       func() time.Time
}

func main() {
	h := &handler{}
	pluginsdk.Run("pihole", h)
	// Run returns after the core's shutdown: free the Pi-hole's session slot.
	h.shutdown()
}

func (h *handler) clock() time.Time {
	if h.now != nil {
		return h.now()
	}
	return time.Now()
}

func (h *handler) Start(ctx context.Context, c *pluginsdk.Client, raw json.RawMessage) error {
	h.mu.Lock()
	h.locale = c.Locale()
	h.mu.Unlock()
	return h.start(ctx, c, raw)
}

// start returns at once: the first poll happens in the background, so the
// plugin is Ready even while the Pi-hole is unreachable. Without a valid
// configuration nothing is called.
func (h *handler) start(ctx context.Context, out sink, raw json.RawMessage) error {
	h.mu.Lock()
	h.out, h.ctx = out, ctx
	h.mu.Unlock()
	cfg, err := parseConfig(raw)
	if err != nil {
		out.Logf("warn", "Pi-hole plugin not configured: %v", err)
		return nil
	}
	h.begin(cfg)
	return nil
}

// begin (re)starts polling with a new client. The session of a previous
// client is closed and its device removed if the new address has another ID.
func (h *handler) begin(cfg config) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stop != nil {
		h.stop()
	}
	old := h.sess
	h.cfg, h.configured = cfg, true
	h.health.reset()
	s := newSession(newClient(cfg), h.out, h.locale, deviceIDFor(cfg.BaseURL))
	s.now = h.clock
	s.report = h.report
	s.requestRefresh = h.requestRefresh
	h.sess = s
	if old != nil {
		go old.release(old.deviceID != s.deviceID)
	}
	if err := h.out.UpsertDevice(s.device()); err != nil {
		h.out.Logf("warn", "reporting the device failed: %v", err)
	}
	h.refresh = make(chan struct{}, 1)
	if h.manual {
		return
	}
	rctx, cancel := context.WithCancel(h.ctx)
	h.stop = cancel
	every := h.pollEvery
	if every == 0 {
		every = cfg.pollEvery()
	}
	go h.run(rctx, s, h.refresh, every)
}

// unconfigure stops polling; the values become unavailable.
func (h *handler) unconfigure() {
	h.mu.Lock()
	if h.stop != nil {
		h.stop()
		h.stop = nil
	}
	s := h.sess
	h.sess, h.configured = nil, false
	h.health.reset()
	h.mu.Unlock()
	if s != nil {
		s.markUnavailable("not_configured")
		go s.release(false)
	}
}

// shutdown stops polling and ends the session at the Pi-hole (v6 has only a
// few). It waits a few seconds at most.
func (h *handler) shutdown() {
	h.mu.Lock()
	if h.stop != nil {
		h.stop()
		h.stop = nil
	}
	s := h.sess
	h.sess, h.configured = nil, false
	h.mu.Unlock()
	if s != nil {
		s.release(false)
	}
}

// ConfigChanged applies a new configuration: polling restarts with a new
// client (and so a new session).
func (h *handler) ConfigChanged(_ context.Context, raw json.RawMessage) error {
	cfg, err := parseConfig(raw)
	if err != nil {
		h.unconfigure()
		return err
	}
	h.mu.Lock()
	same := h.configured && h.cfg == cfg
	h.mu.Unlock()
	if !same {
		h.begin(cfg)
	}
	return nil
}

func (h *handler) Command(ctx context.Context, extCapID, name string, args map[string]any) error {
	h.mu.Lock()
	s := h.sess
	h.mu.Unlock()
	if s == nil {
		return pluginsdk.Errorf("unavailable", "the Pi-hole plugin is not configured")
	}
	return s.command(ctx, extCapID, name, args)
}

func (h *handler) Snapshot(context.Context, string) ([]byte, string, error) {
	return nil, "", pluginsdk.Errorf("unsupported", "the Pi-hole plugin has no snapshots")
}
