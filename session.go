package main

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Code-Sphere-Development/HomeSphere/sdk/go/pluginsdk"
)

const (
	// failuresBeforeUnavailable: a failed poll keeps the last values until
	// this many in a row have failed (an authentication error counts at once).
	failuresBeforeUnavailable = 3
	// versionEvery: the versions change rarely and the Pi-hole asks GitHub
	// for them, so they are read this often (after a failure: versionRetry).
	versionEvery = 30 * time.Minute
	versionRetry = 5 * time.Minute
	// pauseJitter: the end of a pause is computed from the remaining seconds
	// at each poll; shifts smaller than this are no change.
	pauseJitter = 15 * time.Second
	// logoutTimeout bounds ending the session at shutdown.
	logoutTimeout = 3 * time.Second
)

// deviceIDFor derives the stable device ID from the host of the address.
func deviceIDFor(base string) string {
	host := "unknown"
	if u, err := url.Parse(base); err == nil && u.Host != "" {
		host = strings.ToLower(u.Host)
	}
	return "pihole-" + strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
			return r
		}
		return '-'
	}, host)
}

// capDef describes one capability of the device.
type capDef struct {
	key, typ, hint string
	diag           bool
	confirms       bool
	attrs          map[string]any
}

var capDefs = func() []capDef {
	defs := []capDef{
		{key: "blocking", typ: pluginsdk.TypeSwitch, confirms: true},
		{key: "pause_5", typ: pluginsdk.TypeButton},
		{key: "pause_30", typ: pluginsdk.TypeButton},
		{key: "pause_ends", typ: pluginsdk.TypeSensor, hint: "timestamp"},
	}
	for _, k := range statKeys {
		d := capDef{key: k, typ: pluginsdk.TypeSensor}
		if k == "percent_blocked" {
			d.attrs = map[string]any{"unit": "%"}
		}
		defs = append(defs, d)
	}
	defs = append(defs, capDef{key: "reachable", typ: pluginsdk.TypeBinarySensor})
	for _, c := range components {
		defs = append(defs, capDef{key: "update_" + c, typ: pluginsdk.TypeBinarySensor, diag: true})
	}
	for _, c := range components {
		defs = append(defs, capDef{key: "version_" + c, typ: pluginsdk.TypeSensor, diag: true})
	}
	return defs
}()

// session is the state of one client (one configuration): what the core was
// told, and the bookkeeping of the polls. Only the polling loop (or a test)
// calls round; commands and unconfigure run on other goroutines, so mu
// covers everything below it.
type session struct {
	cl       *client
	out      sink
	locale   string
	deviceID string
	now      func() time.Time
	// report tells the status of a round; requestRefresh asks the loop to
	// poll now.
	report         func(err error, api int, now time.Time)
	requestRefresh func() bool

	mu         sync.Mutex
	sent       map[string]string // last report by external capability ID
	fails      int
	lastLogged string // last logged error, so a lasting failure is logged once
	down       bool
	api        int    // API generation of the last successful poll
	model      string // as reported with the device
	versions   map[string]component
	versionTry time.Time // last attempt to read the versions
	versionOK  bool
	pauseEnd   time.Time // v5: end of the pause this plugin started
	shownEnd   time.Time // reported end of the pause
	cmds       int       // commands applied; a poll that started before one must not overwrite its state
}

func newSession(cl *client, out sink, locale, deviceID string) *session {
	return &session{cl: cl, out: out, locale: locale, deviceID: deviceID, now: time.Now, sent: map[string]string{},
		report: func(error, int, time.Time) {}, requestRefresh: func() bool { return false }}
}

func (s *session) extID(key string) string { return s.deviceID + "-" + key }

// device is the device "Pi-hole" with all its capabilities.
func (s *session) device() pluginsdk.Device {
	d := pluginsdk.Device{ExternalID: s.deviceID, Name: "Pi-hole", Manufacturer: "Pi-hole", Model: s.model}
	d.Identifiers = []pluginsdk.Identifier{{Kind: "name", Value: s.deviceID}}
	if u, err := url.Parse(s.cl.base); err == nil {
		if ip := net.ParseIP(u.Hostname()); ip != nil {
			d.Identifiers = append(d.Identifiers, pluginsdk.Identifier{Kind: "ip", Value: ip.String()})
		}
	}
	for _, c := range capDefs {
		d.Capabilities = append(d.Capabilities, pluginsdk.Capability{ExternalID: s.extID(c.key), Key: c.key,
			Name: text(s.locale, c.key), Type: c.typ, DisplayHint: c.hint, Diagnostic: c.diag,
			ConfirmsState: c.confirms, Attributes: c.attrs})
	}
	return d
}

// put reports a state unless it is the one reported last. The caller holds mu.
func (s *session) put(key string, avail pluginsdk.Availability, reason string, value map[string]any) {
	id := s.extID(key)
	b, _ := json.Marshal(value)
	sig := string(avail) + "|" + reason + "|" + string(b)
	if s.sent[id] == sig {
		return
	}
	if value == nil {
		value = map[string]any{}
	}
	var rep any = value
	if avail == pluginsdk.Unavailable {
		rep = nil
	}
	if err := s.out.StateWithReason(id, avail, reason, rep); err != nil {
		s.out.Logf("warn", "reporting %s failed: %v", key, err)
		return
	}
	s.sent[id] = sig
}

func (s *session) ok(key string, value map[string]any) {
	s.put(key, pluginsdk.Available, "", value)
}

// round polls once and reports the result. It never panics out and returns
// the error of the poll (nil on success).
func (s *session) round(ctx context.Context) error {
	s.mu.Lock()
	cmds := s.cmds
	now := s.now()
	withVersions := s.versions == nil && now.Sub(s.versionTry) >= versionRetry ||
		s.versions != nil && now.Sub(s.versionTry) >= versionEvery
	if withVersions {
		s.versionTry = now
	}
	s.mu.Unlock()

	snap, err := s.cl.snapshot(ctx, withVersions)
	if err != nil {
		if ctx.Err() == nil {
			s.fail(err)
		}
		s.report(err, 0, s.now())
		return err
	}
	s.apply(snap, cmds)
	s.report(nil, snap.API, s.now())
	return nil
}

// unreachable says whether err means the Pi-hole did not answer (as a
// Pi-hole): a failed login is no such case, the host is there.
func unreachable(err error) bool {
	var te *transportError
	var se *statusError
	switch {
	case errors.As(err, &te), errors.Is(err, errNotPihole), errors.Is(err, errFTLDown), errors.Is(err, errTooLarge):
		return true
	case errors.As(err, &se):
		return se.code >= 500
	}
	return false
}

func authProblem(err error) bool {
	return errors.Is(err, errAuth) || errors.Is(err, errPasswordRequired) || errors.Is(err, errSessions) || errors.Is(err, errForbidden)
}

// fail handles a failed poll: "Reachable" says so at once, the values stay
// until the third failure in a row (or an authentication problem).
func (s *session) fail(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fails++
	if msg := err.Error(); msg != s.lastLogged {
		s.lastLogged = msg
		s.out.Logf("warn", "polling the Pi-hole failed: %v", err)
	}
	s.ok("reachable", map[string]any{"on": !unreachable(err)})
	if authProblem(err) || s.fails >= failuresBeforeUnavailable {
		reason := pluginsdk.ReasonNoResponse
		if authProblem(err) {
			reason = "auth_failed"
		}
		s.unavailableLocked(reason)
	}
}

// unavailableLocked marks everything except "Reachable" unavailable.
func (s *session) unavailableLocked(reason string) {
	for _, c := range capDefs {
		if c.key != "reachable" {
			s.put(c.key, pluginsdk.Unavailable, reason, nil)
		}
	}
}

// markUnavailable marks all capabilities unavailable (not configured).
func (s *session) markUnavailable(reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unavailableLocked(reason)
	s.put("reachable", pluginsdk.Unavailable, reason, nil)
}

// apply reports what a poll found. cmds is the command counter from before
// the poll: if a command was applied since, its newer blocking state wins.
func (s *session) apply(snap snapshot, cmds int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fails, s.lastLogged = 0, ""
	s.ok("reachable", map[string]any{"on": true})
	if snap.API != s.api {
		s.api = snap.API
		s.model = "v" + string(rune('0'+snap.API))
		if err := s.out.UpsertDevice(s.device()); err != nil {
			s.out.Logf("warn", "reporting the device failed: %v", err)
		}
	}
	if cmds == s.cmds {
		s.applyBlockingLocked(snap.Blocking, snap.Timer)
	}
	for _, k := range statKeys {
		if v, ok := snap.Stats[k]; ok {
			if k == "percent_blocked" {
				v = math.Round(v*10) / 10
			}
			s.ok(k, map[string]any{"value": v})
		}
	}
	if snap.Versions != nil {
		s.versions = snap.Versions
	}
	for _, c := range components {
		v, ok := s.versions[c]
		if !ok {
			continue
		}
		if v.UpdateKnown {
			s.ok("update_"+c, map[string]any{"on": v.Update})
		}
		if v.Local != "" {
			s.ok("version_"+c, map[string]any{"value": v.Local})
		}
	}
}

// applyBlockingLocked reports the switch, the buttons and the end of a
// pause. timer is the remaining time of a temporary state, if the API tells.
func (s *session) applyBlockingLocked(blocking string, timer *float64) {
	now := s.now()
	switch blocking {
	case "enabled":
		s.ok("blocking", map[string]any{"on": true})
	case "disabled":
		s.ok("blocking", map[string]any{"on": false})
	default:
		reason := "blocking_state_unknown"
		if blocking == "failed" {
			reason = "blocking_failed"
		}
		s.put("blocking", pluginsdk.Unavailable, reason, nil)
	}
	s.ok("pause_5", nil)
	s.ok("pause_30", nil)

	var end time.Time
	if blocking == "disabled" {
		switch {
		case timer != nil && *timer > 0:
			end = now.Add(time.Duration(*timer * float64(time.Second)))
		case timer == nil && s.pauseEnd.After(now):
			end = s.pauseEnd // v5 does not tell the remaining time
		}
	}
	if end.IsZero() {
		s.pauseEnd, s.shownEnd = time.Time{}, time.Time{}
		s.ok("pause_ends", map[string]any{})
		return
	}
	if d := end.Sub(s.shownEnd); s.shownEnd.IsZero() || d > pauseJitter || d < -pauseJitter {
		s.shownEnd = end.Truncate(time.Second)
	}
	s.ok("pause_ends", map[string]any{"value": s.shownEnd.UTC().Format(time.RFC3339)})
}

// release ends the session at the Pi-hole and, if removeDevice, removes the
// device from the core (the address changed to another Pi-hole).
func (s *session) release(removeDevice bool) {
	ctx, cancel := context.WithTimeout(context.Background(), logoutTimeout)
	defer cancel()
	s.cl.logout(ctx)
	s.cl.close()
	if removeDevice {
		if err := s.out.RemoveDevice(s.deviceID); err != nil {
			s.out.Logf("warn", "removing the device failed: %v", err)
		}
	}
}

// --- commands --------------------------------------------------------------

// pauseSeconds are the pause buttons.
var pauseSeconds = map[string]int{"pause_5": 5 * 60, "pause_30": 30 * 60}

func (s *session) command(ctx context.Context, extCapID, name string, _ map[string]any) error {
	key := strings.TrimPrefix(extCapID, s.deviceID+"-")
	var (
		enabled bool
		seconds int
		err     error
	)
	switch {
	case key == "blocking" && name == "turn_on":
		enabled = true
	case key == "blocking" && name == "turn_off":
	case key == "blocking" && name == "toggle":
		var cur string
		if cur, err = s.cl.currentBlocking(ctx); err == nil {
			switch cur {
			case "enabled":
			case "disabled":
				enabled = true
			default:
				err = errors.New("the blocking state of the Pi-hole is unknown")
			}
		}
	case pauseSeconds[key] > 0 && name == "press":
		seconds = pauseSeconds[key]
	default:
		return pluginsdk.Errorf("invalid_args", "capability %q takes no command %q", extCapID, name)
	}
	if err != nil {
		return commandError(err)
	}
	blocking, timer, err := s.cl.setBlocking(ctx, enabled, seconds)
	if err != nil {
		return commandError(err)
	}
	s.mu.Lock()
	s.cmds++
	if timer == nil && blocking == "disabled" && seconds > 0 {
		s.pauseEnd = s.now().Add(time.Duration(seconds) * time.Second)
	} else if blocking != "disabled" {
		s.pauseEnd = time.Time{}
	}
	s.applyBlockingLocked(blocking, timer)
	s.mu.Unlock()
	s.requestRefresh()
	return nil
}

// commandError gives the core an error code and a message without secrets.
func commandError(err error) error {
	var te *transportError
	if errors.As(err, &te) {
		return pluginsdk.Errorf("unavailable", "%s", err.Error())
	}
	return err
}
