package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestV5Detection(t *testing.T) {
	f := newFakeV5(t, "tok")
	s, out, _ := testSession(t, f.srv.URL, "tok", true)
	if err := s.round(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	probes := f.apiAuth
	f.mu.Unlock()
	if probes != 1 {
		t.Errorf("/api/auth probed %d times, want once", probes)
	}
	if d := out.devices[len(out.devices)-1]; d.Model != "v5" {
		t.Errorf("model = %q, want v5", d.Model)
	}
	// Detected once, not at every poll.
	if err := s.round(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.apiAuth != 1 {
		t.Errorf("/api/auth probed %d times after two polls, want once", f.apiAuth)
	}
}

func TestV5SummaryMapping(t *testing.T) {
	f := newFakeV5(t, "tok")
	s, out, _ := testSession(t, f.srv.URL, "tok", true)
	if err := s.round(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"queries": 1234.0, "blocked": 321.0, "percent_blocked": 26.0, "gravity": 104756.0, "clients": 7.0,
		"unique_domains": 456.0, "forwarded": 600.0, "cached": 313.0, "blocking": true, "reachable": true,
		"update_core": true, "update_web": false, "update_ftl": false,
		"version_core": "v5.18", "version_web": "v5.21", "version_ftl": "v5.25",
	}
	for k, w := range want {
		if got := value(t, out, k); got != w {
			t.Errorf("%s = %v, want %v", k, got, w)
		}
	}
	f.setStatus("disabled")
	if err := s.round(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := value(t, out, "blocking"); got != false {
		t.Errorf("blocking = %v, want false", got)
	}
}

func TestV5Commands(t *testing.T) {
	f := newFakeV5(t, "tok&en=1") // a token with characters that need escaping
	s, out, clk := testSession(t, f.srv.URL, "tok&en=1", true)
	ctx := context.Background()
	if err := s.round(ctx); err != nil {
		t.Fatal(err)
	}
	id := testDevice + "-"
	if err := s.command(ctx, id+"blocking", "turn_off", nil); err != nil {
		t.Fatal(err)
	}
	if got := value(t, out, "blocking"); got != false {
		t.Errorf("blocking = %v", got)
	}
	if err := s.command(ctx, id+"blocking", "turn_on", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.command(ctx, id+"pause_5", "press", nil); err != nil {
		t.Fatal(err)
	}
	// v5 tells no remaining time: the plugin remembers the end it set.
	if got, want := value(t, out, "pause_ends"), clk.now().Add(5*time.Minute).Format(time.RFC3339); got != want {
		t.Errorf("pause_ends = %v, want %v", got, want)
	}
	clk.advance(time.Minute)
	if err := s.round(ctx); err != nil {
		t.Fatal(err)
	}
	if got, want := value(t, out, "pause_ends"), time.Date(2026, 12, 2, 12, 5, 0, 0, time.UTC).Format(time.RFC3339); got != want {
		t.Errorf("pause_ends after poll = %v, want %v", got, want)
	}
	// The pause is over (the Pi-hole enabled blocking again).
	f.setStatus("enabled")
	clk.advance(10 * time.Minute)
	if err := s.round(ctx); err != nil {
		t.Fatal(err)
	}
	if got := value(t, out, "pause_ends"); got != nil {
		t.Errorf("pause_ends = %v, want unset", got)
	}
	var wantQ []string
	for _, q := range f.seenQueries() {
		if strings.Contains(q, "enable") || strings.Contains(q, "disable") {
			wantQ = append(wantQ, q)
		}
	}
	exp := []string{"disable=0&auth=tok%26en%3D1", "enable=&auth=tok%26en%3D1", "disable=300&auth=tok%26en%3D1"}
	if strings.Join(wantQ, "|") != strings.Join(exp, "|") {
		t.Errorf("control requests = %v, want %v", wantQ, exp)
	}
}

func TestV5WrongToken(t *testing.T) {
	f := newFakeV5(t, "tok")
	s, out, _ := testSession(t, f.srv.URL, "wrong", true)
	err := s.round(context.Background())
	if err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("err = %v, want an authentication error", err)
	}
	unavailable(t, out, "queries", "auth_failed")
	err = s.command(context.Background(), testDevice+"-blocking", "turn_off", nil)
	if err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("command err = %v, want an authentication error", err)
	}
}

func TestV5NoToken(t *testing.T) {
	f := newFakeV5(t, "")
	s, out, _ := testSession(t, f.srv.URL, "", true)
	if err := s.round(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := value(t, out, "queries"); got != 1234.0 {
		t.Errorf("queries = %v", got)
	}
	for _, q := range f.seenQueries() {
		if strings.Contains(q, "auth") {
			t.Errorf("query %q carries an auth parameter without a token", q)
		}
	}
}

func TestV5FTLNotRunning(t *testing.T) {
	f := newFakeV5(t, "")
	f.ftlDown = true
	s, out, _ := testSession(t, f.srv.URL, "", true)
	err := s.round(context.Background())
	if err == nil || !strings.Contains(err.Error(), "FTL") {
		t.Fatalf("err = %v, want the hint that FTL is not running", err)
	}
	if got := value(t, out, "reachable"); got != false {
		t.Errorf("reachable = %v, want false", got)
	}
}

func TestNotAPihole(t *testing.T) {
	srv := newPlain(t, 404, "nope")
	s, _, _ := testSession(t, srv, "", true)
	err := s.round(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no Pi-hole API") {
		t.Fatalf("err = %v, want 'no Pi-hole API found'", err)
	}
}

func TestV5MovedToV6IsRedetected(t *testing.T) {
	// A Pi-hole upgraded in place: the cached v5 detection is dropped when
	// the old API stops working.
	f6 := newFakeV6(t, "")
	f5 := newFakeV5(t, "")
	s, out, _ := testSession(t, f5.srv.URL, "", true)
	if err := s.round(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.cl.base = f6.srv.URL
	_ = s.round(context.Background()) // fails once: /admin/api.php is gone
	if err := s.round(context.Background()); err != nil {
		t.Fatalf("not redetected: %v", err)
	}
	if d := out.devices[len(out.devices)-1]; d.Model != "v6" {
		t.Errorf("model = %q, want v6", d.Model)
	}
}
