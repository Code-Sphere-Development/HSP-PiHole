package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRedirectsAreNotFollowed(t *testing.T) {
	var hits atomic.Int32
	var sawSecret atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("X-FTL-SID") != "" || strings.Contains(r.URL.String(), testPassword) {
			sawSecret.Store(true)
		}
		w.WriteHeader(200)
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.RequestURI(), http.StatusFound)
	}))
	defer redirector.Close()

	s, out, _ := testSession(t, redirector.URL, testPassword, true)
	err := s.round(context.Background())
	if err == nil {
		t.Fatal("a redirecting server was accepted")
	}
	if hits.Load() != 0 || sawSecret.Load() {
		t.Fatalf("the redirect was followed (%d requests at the target)", hits.Load())
	}
	if strings.Contains(err.Error()+out.everything(), testPassword) {
		t.Error("the password leaked")
	}
}

func TestRedirectOfAuthenticatedRequestNotFollowed(t *testing.T) {
	// A Pi-hole that redirects an authenticated API call: the session ID must
	// not travel on.
	var sid atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-FTL-SID") != "" {
			sid.Store(true)
		}
	}))
	defer target.Close()
	f := newFakeV6(t, testPassword)
	inner := f.srv.Config.Handler
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/stats/summary" {
			http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
			return
		}
		inner.ServeHTTP(w, r)
	})
	s, _, _ := testSession(t, f.srv.URL, testPassword, true)
	err := s.round(context.Background())
	if err == nil || !strings.Contains(err.Error(), "HTTP 307") {
		t.Fatalf("err = %v, want HTTP 307", err)
	}
	if sid.Load() {
		t.Fatal("the session ID was sent to the redirect target")
	}
}

func TestOversizedResponseRejected(t *testing.T) {
	f := newFakeV6(t, "")
	f.bigSummary = true
	s, _, _ := testSession(t, f.srv.URL, "", true)
	err := s.round(context.Background())
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("err = %v, want the size error", err)
	}
}

func TestTLSVerification(t *testing.T) {
	f := newFakeV6(t, testPassword)
	tlsSrv := httptest.NewTLSServer(f.srv.Config.Handler)
	defer tlsSrv.Close()

	// Self-signed certificate, verification on (the default): refused.
	s, out, _ := testSession(t, tlsSrv.URL, testPassword, true)
	err := s.round(context.Background())
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("err = %v, want a certificate error", err)
	}
	if got := value(t, out, "reachable"); got != false {
		t.Errorf("reachable = %v, want false", got)
	}
	if logins, _, _, _ := f.snapshot(); logins != 0 {
		t.Errorf("logged in over an unverified connection")
	}

	// verify_tls off: works.
	s, out, _ = testSession(t, tlsSrv.URL, testPassword, false)
	if err := s.round(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := value(t, out, "queries"); got != 1234.0 {
		t.Errorf("queries = %v", got)
	}

	// ... and still no redirects.
	redir := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, tlsSrv.URL, http.StatusFound)
	}))
	defer redir.Close()
	before, _, _, _ := f.snapshot()
	s, _, _ = testSession(t, redir.URL, testPassword, false)
	if err := s.round(context.Background()); err == nil {
		t.Fatal("a redirect was followed with verify_tls off")
	}
	if after, _, _, _ := f.snapshot(); after != before {
		t.Error("the redirect target was logged in to")
	}
}

// TestNoSecretAnywhere runs failing and succeeding scenarios with a
// recognizable password and token and looks for them in every error, log
// line, device and state that reached the core.
func TestNoSecretAnywhere(t *testing.T) {
	check := func(name string, errs []error, out *fakeSink) {
		t.Helper()
		all := out.everything()
		for _, e := range errs {
			if e != nil {
				all += e.Error()
			}
		}
		for _, secret := range []string{testPassword, "sid1", "sid2", "sid3"} {
			if strings.Contains(all, secret) {
				t.Errorf("%s: %q appears in what the core or the user sees", name, secret)
			}
		}
	}
	ctx := context.Background()

	// v6, success and commands.
	f := newFakeV6(t, testPassword)
	s, out, _ := testSession(t, f.srv.URL, testPassword, true)
	e1 := s.round(ctx)
	e2 := s.command(ctx, testDevice+"-pause_5", "press", nil)
	f.expireAll()
	e3 := s.round(ctx)
	check("v6 ok", []error{e1, e2, e3}, out)

	// v6, server errors that echo the password in the body.
	f.mu.Lock()
	f.status = 500
	f.mu.Unlock()
	var errs []error
	for i := 0; i < 4; i++ {
		errs = append(errs, s.round(ctx))
	}
	errs = append(errs, s.command(ctx, testDevice+"-blocking", "turn_off", nil))
	check("v6 500", errs, out)

	// v6, wrong password and 429.
	s2, out2, _ := testSession(t, f.srv.URL, testPassword+"x", true)
	check("v6 wrong", []error{s2.round(ctx), s2.command(ctx, testDevice+"-blocking", "turn_on", nil)}, out2)

	// v5: the token is part of the URL; a transport error must not show it.
	f5 := newFakeV5(t, testPassword)
	s5, out5, _ := testSession(t, f5.srv.URL, testPassword, true)
	e1, e2 = s5.round(ctx), s5.command(ctx, testDevice+"-blocking", "turn_off", nil)
	base := f5.srv.URL
	f5.srv.Close()
	e3 = s5.round(ctx)
	if e3 == nil {
		t.Fatal("no error for a closed v5 server")
	}
	check("v5", []error{e1, e2, e3}, out5)

	// A v5 that is unreachable from the start.
	s6, out6, _ := testSession(t, base, testPassword, true)
	check("v5 down", []error{s6.round(ctx), s6.command(ctx, testDevice+"-blocking", "turn_off", nil)}, out6)

	// Config errors.
	_, err := parseConfig(json.RawMessage(`{"url":"ftp://x","password":"` + testPassword + `"}`))
	check("config", []error{err}, &fakeSink{})
	_, err = parseConfig(json.RawMessage(`{"url":"http://u:` + testPassword + `@host"}`))
	check("config userinfo", []error{err}, &fakeSink{})
	_, err = parseConfig(json.RawMessage(`{"url":"http://h","password":"` + testPassword + `","poll_seconds":1}`))
	check("config poll", []error{err}, &fakeSink{})
	_, err = parseConfig(json.RawMessage(`{"url":"http://h","password":5`))
	check("config json", []error{err}, &fakeSink{})
}

func TestStatusActionHasNoSecret(t *testing.T) {
	f := newFakeV6(t, testPassword)
	out := &fakeSink{}
	h := &handler{manual: true}
	raw := json.RawMessage(`{"url":"` + f.srv.URL + `","password":"` + testPassword + `"}`)
	if err := h.start(context.Background(), out, raw); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	s := h.sess
	h.mu.Unlock()
	_ = s.round(context.Background())
	b, err := h.Action(context.Background(), "status", nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), testPassword) {
		t.Error("the password is in the status")
	}
	var st map[string]any
	_ = json.Unmarshal(b, &st)
	if st["configured"] != true || st["connected"] != true || st["api"] != "v6" {
		t.Errorf("status = %s", b)
	}
}
