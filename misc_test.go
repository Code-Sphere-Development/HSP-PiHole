package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Code-Sphere-Development/HomeSphere/sdk/go/pluginsdk"
)

func TestParseConfig(t *testing.T) {
	cases := []struct {
		in   string
		want config
		err  string
	}{
		{`{"url":"http://pi.hole"}`, config{"http://pi.hole", "", 30, true}, ""},
		{`{"url":" http://pi.hole/ "}`, config{"http://pi.hole", "", 30, true}, ""},
		{`{"url":"http://pi.hole/admin"}`, config{"http://pi.hole", "", 30, true}, ""},
		{`{"url":"http://pi.hole/admin/"}`, config{"http://pi.hole", "", 30, true}, ""},
		{`{"url":"http://pi.hole/Admin//"}`, config{"http://pi.hole", "", 30, true}, ""},
		{`{"url":"https://10.0.0.2:8443/admin/","password":"pw\n","poll_seconds":10,"verify_tls":false}`,
			config{"https://10.0.0.2:8443", "pw", 10, false}, ""},
		{`{"url":"http://host/pihole/admin"}`, config{"http://host/pihole", "", 30, true}, ""},
		{`{"url":"http://host","password":" a b "}`, config{"http://host", " a b ", 30, true}, ""},
		{`{"url":"http://host","poll_seconds":3600}`, config{"http://host", "", 3600, true}, ""},
		{``, config{}, "url is required"},
		{`{}`, config{}, "url is required"},
		{`{"url":"/admin"}`, config{}, "url is required"},
		{`{"url":"pi.hole"}`, config{}, "http or https"},
		{`{"url":"ftp://pi.hole"}`, config{}, "http or https"},
		{`{"url":"http://"}`, config{}, "http or https"},
		{`{"url":"http://u:p@pi.hole"}`, config{}, "credentials"},
		{`{"url":"http://pi.hole?x=1"}`, config{}, "query"},
		{`{"url":"http://pi.hole","poll_seconds":9}`, config{}, "between 10 and 3600"},
		{`{"url":"http://pi.hole","poll_seconds":3601}`, config{}, "between 10 and 3600"},
		{`{"url":5}`, config{}, "JSON object"},
	}
	for _, c := range cases {
		got, err := parseConfig(json.RawMessage(c.in))
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: err = %v, want %q", c.in, err, c.err)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%s: got %+v, %v; want %+v", c.in, got, err, c.want)
		}
	}
}

func TestNames(t *testing.T) {
	for _, c := range capDefs {
		de, en := text("de", c.key), text("en", c.key)
		if de == "" || en == "" {
			t.Errorf("%s: missing name (de %q, en %q)", c.key, de, en)
		}
	}
	if len(textDE) != len(textEN) || len(textDE) != len(capDefs) {
		t.Errorf("name tables out of step: de %d, en %d, capabilities %d", len(textDE), len(textEN), len(capDefs))
	}
	for loc, want := range map[string]string{"de": "Werbeblocker", "de-DE": "Werbeblocker", "en": "Ad blocking", "EN_us": "Ad blocking", "": "Werbeblocker", "fr": "Werbeblocker"} {
		if got := text(loc, "blocking"); got != want {
			t.Errorf("text(%q) = %q, want %q", loc, got, want)
		}
	}
	if text("de", "pause_ends") != "Pause endet" || text("en", "pause_ends") != "Pause ends" ||
		text("de", "pause_30") != "Für 30 Minuten pausieren" || text("en", "pause_5") != "Pause for 5 minutes" ||
		text("de", "reachable") != "Erreichbar" || text("en", "reachable") != "Reachable" {
		t.Error("a fixed name differs from the brief")
	}
}

func TestDeviceNamesFollowLocale(t *testing.T) {
	out := &fakeSink{}
	for loc, want := range map[string]string{"de": "Werbeblocker", "en": "Ad blocking"} {
		s := newSession(newClient(config{BaseURL: "http://pi.hole", VerifyTLS: true}), out, loc, "pihole-pi.hole")
		var got string
		for _, c := range s.device().Capabilities {
			if c.Key == "blocking" {
				got = c.Name
			}
		}
		if got != want {
			t.Errorf("%s: name = %q, want %q", loc, got, want)
		}
	}
}

func TestDeviceDefinition(t *testing.T) {
	s := newSession(newClient(config{BaseURL: "http://192.168.1.2:8080", VerifyTLS: true}), &fakeSink{}, "en", deviceIDFor("http://192.168.1.2:8080"))
	d := s.device()
	if d.ExternalID != "pihole-192.168.1.2-8080" || d.Name != "Pi-hole" {
		t.Errorf("device = %q / %q", d.ExternalID, d.Name)
	}
	var hasIP bool
	for _, id := range d.Identifiers {
		hasIP = hasIP || (id.Kind == "ip" && id.Value == "192.168.1.2")
	}
	if !hasIP {
		t.Errorf("identifiers = %+v, want the IP", d.Identifiers)
	}
	types := map[string]string{}
	seen := map[string]bool{}
	for _, c := range d.Capabilities {
		if seen[c.ExternalID] || !strings.HasPrefix(c.ExternalID, d.ExternalID+"-") {
			t.Errorf("bad or duplicate external ID %q", c.ExternalID)
		}
		seen[c.ExternalID] = true
		types[c.Key] = c.Type
		if c.DisplayHint != "" && !(c.DisplayHint == "timestamp" && c.Type == pluginsdk.TypeSensor) {
			t.Errorf("%s: display hint %q for %s", c.Key, c.DisplayHint, c.Type)
		}
		switch c.Type {
		case pluginsdk.TypeSwitch, pluginsdk.TypeButton, pluginsdk.TypeSensor, pluginsdk.TypeBinarySensor:
		default:
			t.Errorf("%s: unexpected type %s", c.Key, c.Type)
		}
		wantDiag := strings.HasPrefix(c.Key, "update_") || strings.HasPrefix(c.Key, "version_")
		if c.Diagnostic != wantDiag {
			t.Errorf("%s: diagnostic = %v, want %v", c.Key, c.Diagnostic, wantDiag)
		}
		if c.Key == "percent_blocked" && c.Attributes["unit"] != "%" {
			t.Errorf("percent_blocked attributes = %v", c.Attributes)
		}
	}
	for k, want := range map[string]string{"blocking": "switch", "pause_5": "button", "pause_30": "button", "pause_ends": "sensor",
		"reachable": "binary_sensor", "update_core": "binary_sensor", "update_web": "binary_sensor", "update_ftl": "binary_sensor",
		"version_core": "sensor", "queries": "sensor", "gravity": "sensor"} {
		if types[k] != want {
			t.Errorf("%s: type %q, want %q", k, types[k], want)
		}
	}
	if _, err := json.Marshal(d.Capabilities); err != nil {
		t.Errorf("capabilities not serializable: %v", err)
	}
}

func TestDeviceIDFor(t *testing.T) {
	for in, want := range map[string]string{
		"http://pi.hole":           "pihole-pi.hole",
		"https://Pi.Hole/pihole":   "pihole-pi.hole",
		"http://10.0.0.2:8080":     "pihole-10.0.0.2-8080",
		"http://[fd00::1]:80":      "pihole--fd00--1--80",
		"http://pi.hole/other/dir": "pihole-pi.hole",
	} {
		if got := deviceIDFor(in); got != want {
			t.Errorf("deviceIDFor(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNewerVersion(t *testing.T) {
	cases := []struct {
		local, remote string
		newer, ok     bool
	}{
		{"v6.1", "v6.2", true, true},
		{"v6.1", "v6.1", false, true},
		{"v6.1.2", "v6.1", false, true},
		{"v6.1", "v6.1.1", true, true},
		{"v6.10", "v6.9", false, true},
		{"v5.25", "v6.0", true, true},
		{"6.1", "v6.2", true, true},
		{"v6.1", "", false, false},
		{"", "v6.1", false, false},
		{"vDev-abc", "v6.1", true, true},
		{"vDev-abc", "vDev-abc", false, true},
	}
	for _, c := range cases {
		n, ok := newerVersion(c.local, c.remote)
		if n != c.newer || ok != c.ok {
			t.Errorf("newerVersion(%q, %q) = %v, %v; want %v, %v", c.local, c.remote, n, ok, c.newer, c.ok)
		}
	}
}

// --- handler ---------------------------------------------------------------

func startHandler(t *testing.T, raw string) (*handler, *fakeSink) {
	t.Helper()
	out := &fakeSink{}
	h := &handler{manual: true}
	if err := h.start(context.Background(), out, json.RawMessage(raw)); err != nil {
		t.Fatal(err)
	}
	return h, out
}

func TestHandlerNotConfigured(t *testing.T) {
	h, out := startHandler(t, `{}`)
	if len(out.devices) != 0 {
		t.Error("a device was reported without configuration")
	}
	if len(out.logs) != 1 || !strings.Contains(out.logs[0], "not configured") {
		t.Errorf("logs = %v", out.logs)
	}
	err := h.Command(context.Background(), "x", "turn_on", nil)
	if err == nil {
		t.Error("command accepted without configuration")
	}
	if r, _ := h.Action(context.Background(), "refresh", nil); string(r) != `{"requested":false}` {
		t.Errorf("refresh = %s", r)
	}
	if _, err := h.Action(context.Background(), "nope", nil); err == nil {
		t.Error("unknown action accepted")
	}
	if _, _, err := h.Snapshot(context.Background(), "x"); err == nil {
		t.Error("snapshot accepted")
	}
}

func TestHandlerConfigChanged(t *testing.T) {
	f1 := newFakeV6(t, testPassword)
	f2 := newFakeV6(t, "")
	h, out := startHandler(t, `{"url":"`+f1.srv.URL+`","password":"`+testPassword+`"}`)
	h.mu.Lock()
	first := h.sess
	h.mu.Unlock()
	if err := first.round(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !f1.hasSession() {
		t.Fatal("no session at the first Pi-hole")
	}

	// Same configuration: nothing happens.
	if err := h.ConfigChanged(context.Background(), json.RawMessage(`{"url":"`+f1.srv.URL+`/admin/","password":"`+testPassword+`"}`)); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	same := h.sess == first
	h.mu.Unlock()
	if !same {
		t.Error("an unchanged configuration restarted the session")
	}

	// Another Pi-hole: new device, old session ended, old device removed.
	if err := h.ConfigChanged(context.Background(), json.RawMessage(`{"url":"`+f2.srv.URL+`"}`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return !f1.hasSession() }, "the old session to be deleted")
	waitFor(t, func() bool {
		out.mu.Lock()
		defer out.mu.Unlock()
		return len(out.removed) == 1 && out.removed[0] == first.deviceID
	}, "the old device to be removed")
	newID := out.devices[len(out.devices)-1].ExternalID
	if newID == first.deviceID {
		t.Errorf("the new Pi-hole kept the device ID %q", newID)
	}

	// Invalid configuration: everything unavailable, error to the core.
	if err := h.ConfigChanged(context.Background(), json.RawMessage(`{"url":"nope"}`)); err == nil {
		t.Error("invalid configuration accepted")
	}
	unavailableID(t, out, newID, "queries", "not_configured")
	unavailableID(t, out, newID, "reachable", "not_configured")
	if st := h.status(); st["configured"] != false {
		t.Errorf("status = %v", st)
	}
}

func unavailableID(t *testing.T, out *fakeSink, dev, key, reason string) {
	t.Helper()
	r, ok := out.last(dev, key)
	if !ok || r.avail != pluginsdk.Unavailable || r.reason != reason {
		t.Fatalf("%s: %+v (%v), want unavailable/%s", key, r, ok, reason)
	}
}

func waitFor(t *testing.T, cond func() bool, what string) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestHandlerShutdownDeletesSession(t *testing.T) {
	f := newFakeV6(t, testPassword)
	h, _ := startHandler(t, `{"url":"`+f.srv.URL+`","password":"`+testPassword+`"}`)
	h.mu.Lock()
	s := h.sess
	h.mu.Unlock()
	if err := s.round(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.shutdown()
	if _, deletes, _, _ := f.snapshot(); deletes != 1 || f.hasSession() {
		t.Fatalf("deletes = %d, session left = %v", deletes, f.hasSession())
	}
	h.shutdown() // twice is harmless
}

func TestHandlerCommandAndRefresh(t *testing.T) {
	f := newFakeV6(t, "")
	h, out := startHandler(t, `{"url":"`+f.srv.URL+`"}`)
	h.mu.Lock()
	s := h.sess
	id := s.deviceID
	h.mu.Unlock()
	if err := h.Command(context.Background(), id+"-pause_30", "press", nil); err != nil {
		t.Fatal(err)
	}
	// The command asked the loop to poll right away.
	select {
	case <-h.refresh:
	default:
		t.Error("no refresh requested after the command")
	}
	if r, ok := out.last(id, "blocking"); !ok || r.value.(map[string]any)["on"] != false {
		t.Errorf("blocking state after the command = %+v", r)
	}
}

func TestPollLoopRuns(t *testing.T) {
	f := newFakeV6(t, "")
	out := &fakeSink{}
	h := &handler{pollEvery: 20 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := h.start(ctx, out, json.RawMessage(`{"url":"`+f.srv.URL+`"}`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return h.status()["connected"] == true }, "the first poll")
	f.setState("disabled", nil)
	h.requestRefresh()
	waitFor(t, func() bool {
		r, ok := out.last(h.sess.deviceID, "blocking")
		return ok && r.value.(map[string]any)["on"] == false
	}, "the refreshed state")
	cancel()
	h.shutdown()
}
