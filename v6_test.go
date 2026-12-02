package main

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Code-Sphere-Development/HomeSphere/sdk/go/pluginsdk"
)

func TestV6SummaryMapping(t *testing.T) {
	f := newFakeV6(t, testPassword)
	s, out, _ := testSession(t, f.srv.URL, testPassword, true)
	if err := s.round(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"queries": 1234.0, "blocked": 321.0, "percent_blocked": 26.0, "gravity": 104756.0, "clients": 7.0,
		"unique_domains": 456.0, "forwarded": 600.0, "cached": 313.0,
		"blocking": true, "reachable": true,
		"update_core": true, "update_web": false,
		"version_core": "v6.1", "version_web": "v6.1", "version_ftl": "v6.1.2",
	}
	for k, w := range want {
		if got := value(t, out, k); got != w {
			t.Errorf("%s = %v, want %v", k, got, w)
		}
	}
	// FTL has no remote version (custom branch): no statement about an update.
	if _, ok := out.last(testDevice, "update_ftl"); ok {
		t.Error("update_ftl reported without a remote version")
	}
	if got := value(t, out, "pause_ends"); got != nil {
		t.Errorf("pause_ends = %v, want unset", got)
	}
	// The model of the device follows the detected API.
	if d := out.devices[len(out.devices)-1]; d.Model != "v6" {
		t.Errorf("model = %q, want v6", d.Model)
	}
}

func TestV6BlockingStates(t *testing.T) {
	f := newFakeV6(t, "")
	s, out, _ := testSession(t, f.srv.URL, "", true)
	f.setState("disabled", nil)
	if err := s.round(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := value(t, out, "blocking"); got != false {
		t.Errorf("blocking = %v, want false", got)
	}
	f.setState("failed", nil)
	if err := s.round(context.Background()); err != nil {
		t.Fatal(err)
	}
	unavailable(t, out, "blocking", "blocking_failed")
}

func TestV6SessionReusedAndClosed(t *testing.T) {
	f := newFakeV6(t, testPassword)
	s, _, _ := testSession(t, f.srv.URL, testPassword, true)
	for i := 0; i < 4; i++ {
		if err := s.round(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	logins, deletes, _, _ := f.snapshot()
	if logins != 1 || deletes != 0 {
		t.Fatalf("logins = %d, deletes = %d after 4 polls, want 1 and 0", logins, deletes)
	}
	s.release(false)
	if _, deletes, _, _ = f.snapshot(); deletes != 1 || f.hasSession() {
		t.Fatalf("deletes = %d, session left = %v, want the session deleted", deletes, f.hasSession())
	}
}

func TestV6ReauthOnceOn401(t *testing.T) {
	f := newFakeV6(t, testPassword)
	s, out, _ := testSession(t, f.srv.URL, testPassword, true)
	if err := s.round(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.expireAll()
	if err := s.round(context.Background()); err != nil {
		t.Fatalf("poll after expiry: %v", err)
	}
	if logins, _, _, _ := f.snapshot(); logins != 2 {
		t.Fatalf("logins = %d, want 2 (one re-login)", logins)
	}
	if got := value(t, out, "reachable"); got != true {
		t.Errorf("reachable = %v", got)
	}
}

func TestV6ReauthOnlyOnce(t *testing.T) {
	// The Pi-hole accepts the login but keeps rejecting the session: one
	// retry with a new login, then an error, not a loop.
	f := newFakeV6(t, testPassword)
	f.rejectSessions = true
	s, _, _ := testSession(t, f.srv.URL, testPassword, true)
	err := s.round(context.Background())
	if err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("err = %v, want an authentication error", err)
	}
	if logins, _, _, _ := f.snapshot(); logins != 2 {
		t.Fatalf("logins = %d, want 2", logins)
	}
}

func TestV6ExpiredSessionRenewedBeforeUse(t *testing.T) {
	// Polls further apart than the validity: log in again beforehand instead
	// of provoking a 401.
	f := newFakeV6(t, testPassword)
	s, _, clk := testSession(t, f.srv.URL, testPassword, true)
	if err := s.round(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.expireAll()
	clk.advance(10 * time.Minute)
	if err := s.round(context.Background()); err != nil {
		t.Fatal(err)
	}
	if logins, _, _, _ := f.snapshot(); logins != 2 {
		t.Fatalf("logins = %d, want 2", logins)
	}
}

func TestV6ConcurrentStaleSessionLogsInOnce(t *testing.T) {
	f := newFakeV6(t, testPassword)
	s, _, _ := testSession(t, f.srv.URL, testPassword, true)
	if err := s.round(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.expireAll()
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.cl.currentBlocking(context.Background()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if logins, _, _, _ := f.snapshot(); logins != 2 {
		t.Fatalf("logins = %d, want 2 (the first and one shared re-login)", logins)
	}
}

func TestV6WithoutPassword(t *testing.T) {
	f := newFakeV6(t, "")
	s, out, _ := testSession(t, f.srv.URL, "", true)
	for i := 0; i < 2; i++ {
		if err := s.round(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if got := value(t, out, "queries"); got != 1234.0 {
		t.Errorf("queries = %v", got)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sidsSeen) != 0 || f.logins != 0 {
		t.Errorf("sid header sent %d times, logins %d, want none", len(f.sidsSeen), f.logins)
	}
}

func TestV6PasswordConfiguredButNoneNeeded(t *testing.T) {
	f := newFakeV6(t, "")
	s, out, _ := testSession(t, f.srv.URL, "anything", true)
	if err := s.round(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := value(t, out, "queries"); got != 1234.0 {
		t.Errorf("queries = %v", got)
	}
}

func TestV6PasswordRequiredButMissing(t *testing.T) {
	f := newFakeV6(t, testPassword)
	s, out, _ := testSession(t, f.srv.URL, "", true)
	err := s.round(context.Background())
	if err == nil || !strings.Contains(err.Error(), "password protected") {
		t.Fatalf("err = %v, want the hint that a password is needed", err)
	}
	unavailable(t, out, "queries", "auth_failed")
	// The host answers: it is reachable.
	if got := value(t, out, "reachable"); got != true {
		t.Errorf("reachable = %v, want true", got)
	}
}

func TestV6WrongPassword(t *testing.T) {
	f := newFakeV6(t, testPassword)
	s, out, _ := testSession(t, f.srv.URL, "wrong-"+testPassword, true)
	err := s.round(context.Background())
	if err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("err = %v, want a clear authentication error", err)
	}
	unavailable(t, out, "blocking", "auth_failed")
	if logins, _, _, _ := f.snapshot(); logins != 0 {
		t.Errorf("logins = %d", logins)
	}
}

func TestV6NoFreeSession(t *testing.T) {
	f := newFakeV6(t, testPassword)
	f.max = 0
	f.mu.Lock()
	f.max = 1
	f.sessions["other"] = true
	f.mu.Unlock()
	s, _, _ := testSession(t, f.srv.URL, testPassword, true)
	err := s.round(context.Background())
	if err == nil || !strings.Contains(err.Error(), "too many sessions") {
		t.Fatalf("err = %v, want the session-limit hint", err)
	}
}

func TestV6VersionsReadRarely(t *testing.T) {
	f := newFakeV6(t, "")
	s, _, clk := testSession(t, f.srv.URL, "", true)
	count := func() int {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.requests
	}
	if err := s.round(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := count() // summary, blocking, version
	if first != 3 {
		t.Fatalf("requests of the first poll = %d, want 3", first)
	}
	clk.advance(time.Minute)
	if err := s.round(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := count() - first; got != 2 {
		t.Fatalf("requests of the second poll = %d, want 2 (no versions)", got)
	}
	clk.advance(time.Hour)
	before := count()
	if err := s.round(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := count() - before; got != 3 {
		t.Fatalf("requests of a late poll = %d, want 3", got)
	}
}

func TestV6VersionsFailureIsNoPollFailure(t *testing.T) {
	f := newFakeV6(t, "")
	f.noVersion = true
	s, out, _ := testSession(t, f.srv.URL, "", true)
	if err := s.round(context.Background()); err != nil {
		t.Fatalf("a failing version call failed the poll: %v", err)
	}
	if got := value(t, out, "queries"); got != 1234.0 {
		t.Errorf("queries = %v", got)
	}
	if _, ok := out.last(testDevice, "version_core"); ok {
		t.Error("version reported though the call failed")
	}
}

func TestV6OnlyChangesAreReported(t *testing.T) {
	f := newFakeV6(t, "")
	s, out, _ := testSession(t, f.srv.URL, "", true)
	for i := 0; i < 3; i++ {
		if err := s.round(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if n := out.count(testDevice, "queries"); n != 1 {
		t.Errorf("queries reported %d times, want once", n)
	}
}

func TestPercentRounded(t *testing.T) {
	f := newFakeV6(t, "")
	f.summary = strings.Replace(summaryJSON, "26.0145", "26.0749", 1)
	s, out, _ := testSession(t, f.srv.URL, "", true)
	if err := s.round(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := value(t, out, "percent_blocked"); got != 26.1 {
		t.Errorf("percent_blocked = %v, want 26.1", got)
	}
}

func TestInvalidSummaryRejected(t *testing.T) {
	f := newFakeV6(t, "")
	f.summary = `{"hello":"world"}`
	s, _, _ := testSession(t, f.srv.URL, "", true)
	if err := s.round(context.Background()); err == nil {
		t.Fatal("a reply without statistics was accepted")
	}
}

// --- commands --------------------------------------------------------------

func TestV6Commands(t *testing.T) {
	f := newFakeV6(t, testPassword)
	s, out, clk := testSession(t, f.srv.URL, testPassword, true)
	var refreshes int
	s.requestRefresh = func() bool { refreshes++; return true }
	ctx := context.Background()
	if err := s.round(ctx); err != nil {
		t.Fatal(err)
	}
	id := testDevice + "-"

	if err := s.command(ctx, id+"blocking", "turn_off", nil); err != nil {
		t.Fatal(err)
	}
	if got := value(t, out, "blocking"); got != false {
		t.Errorf("blocking after turn_off = %v", got)
	}
	if err := s.command(ctx, id+"blocking", "turn_on", nil); err != nil {
		t.Fatal(err)
	}
	if got := value(t, out, "blocking"); got != true {
		t.Errorf("blocking after turn_on = %v", got)
	}
	if err := s.command(ctx, id+"blocking", "toggle", nil); err != nil { // enabled -> disabled
		t.Fatal(err)
	}
	if got := value(t, out, "blocking"); got != false {
		t.Errorf("blocking after toggle = %v", got)
	}
	if err := s.command(ctx, id+"pause_5", "press", nil); err != nil {
		t.Fatal(err)
	}
	if got, want := value(t, out, "pause_ends"), clk.now().Add(5*time.Minute).Format(time.RFC3339); got != want {
		t.Errorf("pause_ends = %v, want %v", got, want)
	}
	if err := s.command(ctx, id+"pause_30", "press", nil); err != nil {
		t.Fatal(err)
	}
	if got, want := value(t, out, "pause_ends"), clk.now().Add(30*time.Minute).Format(time.RFC3339); got != want {
		t.Errorf("pause_ends = %v, want %v", got, want)
	}

	_, _, _, posts := f.snapshot()
	want := []string{`{"blocking":false,"timer":null}`, `{"blocking":true,"timer":null}`, `{"blocking":false,"timer":null}`,
		`{"blocking":false,"timer":300}`, `{"blocking":false,"timer":1800}`}
	if strings.Join(posts, "\n") != strings.Join(want, "\n") {
		t.Errorf("POSTs:\n%s\nwant:\n%s", strings.Join(posts, "\n"), strings.Join(want, "\n"))
	}
	if refreshes != 5 {
		t.Errorf("refreshes = %d, want one per command", refreshes)
	}
	if logins, _, _, _ := f.snapshot(); logins != 1 {
		t.Errorf("logins = %d: commands must reuse the session", logins)
	}

	// Switching blocking on ends the pause display.
	if err := s.command(ctx, id+"blocking", "turn_on", nil); err != nil {
		t.Fatal(err)
	}
	if got := value(t, out, "pause_ends"); got != nil {
		t.Errorf("pause_ends after turn_on = %v, want unset", got)
	}
}

func TestV6PauseEndsFollowsTimerWithoutJitter(t *testing.T) {
	f := newFakeV6(t, "")
	s, out, clk := testSession(t, f.srv.URL, "", true)
	ctx := context.Background()
	timer := 300.0
	f.setState("disabled", &timer)
	if err := s.round(ctx); err != nil {
		t.Fatal(err)
	}
	first := value(t, out, "pause_ends")
	if first != clk.now().Add(5*time.Minute).Format(time.RFC3339) {
		t.Fatalf("pause_ends = %v", first)
	}
	// 31 s later the Pi-hole says 270 s remain: the same end, not reported again.
	clk.advance(31 * time.Second)
	timer = 269.0
	if err := s.round(ctx); err != nil {
		t.Fatal(err)
	}
	if n := out.count(testDevice, "pause_ends"); n != 1 {
		t.Errorf("pause_ends reported %d times, want once", n)
	}
	// A real extension of the pause is a change.
	timer = 1800
	if err := s.round(ctx); err != nil {
		t.Fatal(err)
	}
	if got := value(t, out, "pause_ends"); got != clk.now().Add(30*time.Minute).Format(time.RFC3339) {
		t.Errorf("pause_ends = %v after extension", got)
	}
	// Timer over, blocking on again: unset.
	f.setState("enabled", nil)
	if err := s.round(ctx); err != nil {
		t.Fatal(err)
	}
	if got := value(t, out, "pause_ends"); got != nil {
		t.Errorf("pause_ends = %v, want unset", got)
	}
}

func TestPollStartedBeforeCommandDoesNotOverwriteIt(t *testing.T) {
	f := newFakeV6(t, "")
	s, out, _ := testSession(t, f.srv.URL, "", true)
	ctx := context.Background()
	if err := s.round(ctx); err != nil {
		t.Fatal(err)
	}
	// A poll read "enabled", then a command turned blocking off: the poll's
	// view is older.
	s.mu.Lock()
	cmdsBefore := s.cmds
	s.mu.Unlock()
	if err := s.command(ctx, testDevice+"-blocking", "turn_off", nil); err != nil {
		t.Fatal(err)
	}
	s.apply(snapshot{API: 6, Blocking: "enabled", Stats: map[string]float64{}}, cmdsBefore)
	if got := value(t, out, "blocking"); got != false {
		t.Errorf("blocking = %v: an older poll overwrote the command", got)
	}
}

func TestCommandErrors(t *testing.T) {
	f := newFakeV6(t, testPassword)
	s, _, _ := testSession(t, f.srv.URL, testPassword, true)
	ctx := context.Background()
	if err := s.command(ctx, testDevice+"-blocking", "explode", nil); err == nil {
		t.Error("unknown command accepted")
	}
	if err := s.command(ctx, testDevice+"-queries", "turn_on", nil); err == nil {
		t.Error("command for a sensor accepted")
	}
	if err := s.command(ctx, testDevice+"-pause_5", "turn_on", nil); err == nil {
		t.Error("turn_on for a button accepted")
	}
	// Pi-hole answers 500.
	f.mu.Lock()
	f.status = 500
	f.mu.Unlock()
	err := s.command(ctx, testDevice+"-blocking", "turn_off", nil)
	if err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("err = %v, want a clear HTTP 500 error", err)
	}
	if strings.Contains(err.Error(), "boom") || strings.Contains(err.Error(), testPassword) {
		t.Errorf("the reply body leaked into the error: %v", err)
	}
	// Wrong password.
	s2, _, _ := testSession(t, f.srv.URL, "nope", true)
	if err := s2.command(ctx, testDevice+"-blocking", "turn_off", nil); err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Errorf("err = %v, want an authentication error", err)
	}
	// Not reachable: code "unavailable".
	f.srv.Close()
	err = s.command(ctx, testDevice+"-pause_5", "press", nil)
	var pe *pluginsdk.Error
	if !asPluginError(err, &pe) || pe.Code != "unavailable" {
		t.Fatalf("err = %v, want code unavailable", err)
	}
}

func TestFailureThresholdAndRecovery(t *testing.T) {
	f := newFakeV6(t, "")
	s, out, _ := testSession(t, f.srv.URL, "", true)
	ctx := context.Background()
	if err := s.round(ctx); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.status = 503
	f.mu.Unlock()
	if err := s.round(ctx); err == nil {
		t.Fatal("poll against a failing Pi-hole succeeded")
	}
	if got := value(t, out, "reachable"); got != false {
		t.Errorf("reachable after the first failure = %v, want false", got)
	}
	if got := value(t, out, "queries"); got != 1234.0 {
		t.Errorf("queries dropped after one failure: %v", got)
	}
	_ = s.round(ctx)
	_ = s.round(ctx)
	unavailable(t, out, "queries", pluginsdk.ReasonNoResponse)
	unavailable(t, out, "blocking", pluginsdk.ReasonNoResponse)
	// One log line for the lasting failure, not one per poll.
	n := 0
	for _, l := range out.logs {
		if strings.Contains(l, "polling the Pi-hole failed") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d log lines for one lasting failure, want 1", n)
	}
	f.mu.Lock()
	f.status = 0
	f.mu.Unlock()
	if err := s.round(ctx); err != nil {
		t.Fatal(err)
	}
	if got := value(t, out, "queries"); got != 1234.0 {
		t.Errorf("queries after recovery = %v", got)
	}
	if got := value(t, out, "blocking"); got != true {
		t.Errorf("blocking after recovery = %v", got)
	}
	if got := value(t, out, "reachable"); got != true {
		t.Errorf("reachable after recovery = %v", got)
	}
	if got := value(t, out, "version_core"); got != "v6.1" {
		t.Errorf("version after recovery = %v", got)
	}
}

func TestUnreachableHost(t *testing.T) {
	f := newFakeV6(t, "")
	base := f.srv.URL
	f.srv.Close()
	s, out, _ := testSession(t, base, "", true)
	if err := s.round(context.Background()); err == nil {
		t.Fatal("no error for a closed server")
	}
	if got := value(t, out, "reachable"); got != false {
		t.Errorf("reachable = %v, want false", got)
	}
}
