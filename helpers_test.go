package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Code-Sphere-Development/HomeSphere/sdk/go/pluginsdk"
)

const testPassword = "s3cr3t-PW-xyz"

// --- fake sink -------------------------------------------------------------

type stateRec struct {
	id     string
	avail  pluginsdk.Availability
	reason string
	value  any
}

type fakeSink struct {
	mu       sync.Mutex
	devices  []pluginsdk.Device
	removed  []string
	states   []stateRec
	logs     []string
	failSend bool
}

func (f *fakeSink) UpsertDevice(d pluginsdk.Device) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.devices = append(f.devices, d)
	return nil
}

func (f *fakeSink) RemoveDevice(id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removed = append(f.removed, id)
	return nil
}

func (f *fakeSink) StateWithReason(id string, a pluginsdk.Availability, reason string, v any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.states = append(f.states, stateRec{id, a, reason, v})
	return nil
}

func (f *fakeSink) Logf(level, format string, args ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logs = append(f.logs, level+": "+fmt.Sprintf(format, args...))
}

// last is the latest report of the capability with the given key.
func (f *fakeSink) last(dev, key string) (stateRec, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.states) - 1; i >= 0; i-- {
		if f.states[i].id == dev+"-"+key {
			return f.states[i], true
		}
	}
	return stateRec{}, false
}

func (f *fakeSink) count(dev, key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, s := range f.states {
		if s.id == dev+"-"+key {
			n++
		}
	}
	return n
}

// everything is all that reached the core, as one text: devices, states, logs.
func (f *fakeSink) everything() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, _ := json.Marshal(struct {
		D []pluginsdk.Device
		S []stateRec2
		L []string
	}{f.devices, recs(f.states), f.logs})
	return string(b)
}

type stateRec2 struct {
	ID, Avail, Reason string
	Value             any
}

func recs(in []stateRec) []stateRec2 {
	out := make([]stateRec2, len(in))
	for i, s := range in {
		out[i] = stateRec2{s.id, string(s.avail), s.reason, s.value}
	}
	return out
}

// --- fake clock ------------------------------------------------------------

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)} }

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// --- fake Pi-hole v6 -------------------------------------------------------

type fakeV6 struct {
	t        *testing.T
	mu       sync.Mutex
	password string // "" : no protection
	sessions map[string]bool
	max      int // 0: unlimited
	n        int

	logins, deletes, requests int
	authGets                  int
	sidsSeen                  []string
	blocking                  string
	timer                     *float64
	posts                     []string
	status                    int // if set, answers every API request with it (after auth)
	bigSummary                bool
	noVersion                 bool
	rejectSessions            bool
	summary                   string
	version                   string
	srv                       *httptest.Server
}

const summaryJSON = `{"queries":{"total":1234,"blocked":321,"percent_blocked":26.0145,"unique_domains":456,"forwarded":600,"cached":313,
"frequency":0.2,"types":{"A":10},"status":{"GRAVITY":321},"replies":{"IP":1}},"clients":{"active":7,"total":9},
"gravity":{"domains_being_blocked":104756,"last_update":1725194639},"took":0.01}`

const versionJSON = `{"version":{"core":{"local":{"branch":"master","version":"v6.1","hash":"aa"},"remote":{"version":"v6.2","hash":"bb"}},
"web":{"local":{"branch":"master","version":"v6.1","hash":"aa"},"remote":{"version":"v6.1","hash":"aa"}},
"ftl":{"local":{"branch":"master","version":"v6.1.2","hash":"aa"},"remote":{"version":null,"hash":null}},
"docker":{"local":{"version":null,"hash":null},"remote":{"version":null,"hash":null}}},"took":0.01}`

func newFakeV6(t *testing.T, password string) *fakeV6 {
	f := &fakeV6{t: t, password: password, sessions: map[string]bool{}, blocking: "enabled",
		summary: summaryJSON, version: versionJSON}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeV6) expireAll() {
	f.mu.Lock()
	f.sessions = map[string]bool{}
	f.mu.Unlock()
}

func (f *fakeV6) setState(blocking string, timer *float64) {
	f.mu.Lock()
	f.blocking, f.timer = blocking, timer
	f.mu.Unlock()
}

func (f *fakeV6) snapshot() (logins, deletes, requests int, posts []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.logins, f.deletes, f.requests, append([]string(nil), f.posts...)
}

func (f *fakeV6) hasSession() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sessions) > 0
}

func writeJSON(w http.ResponseWriter, code int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, body)
}

const sessionInvalid = `{"session":{"valid":false,"totp":false,"sid":null,"csrf":null,"validity":-1,"message":"password incorrect"},"took":0.001}`

func (f *fakeV6) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sid := r.Header.Get("X-FTL-SID")
	if sid != "" {
		f.sidsSeen = append(f.sidsSeen, sid)
	}
	authed := f.password == "" || f.sessions[sid]
	switch {
	case r.URL.Path == "/api/auth" && r.Method == http.MethodGet:
		f.authGets++
		if authed {
			writeJSON(w, 200, `{"session":{"valid":true,"totp":false,"sid":null,"csrf":null,"validity":-1,"message":"no auth for local user"},"took":0.001}`)
		} else {
			writeJSON(w, 401, sessionInvalid)
		}
	case r.URL.Path == "/api/auth" && r.Method == http.MethodPost:
		var in struct {
			Password string `json:"password"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		switch {
		case f.password == "":
			writeJSON(w, 200, `{"session":{"valid":true,"totp":false,"sid":null,"csrf":null,"validity":-1,"message":"no auth for local user"}}`)
		case in.Password != f.password:
			writeJSON(w, 401, sessionInvalid)
		case f.max > 0 && len(f.sessions) >= f.max:
			writeJSON(w, 429, `{"error":{"key":"rate_limiting","message":"too many requests","hint":"no seats"}}`)
		default:
			f.logins++
			f.n++
			id := "sid" + strconv.Itoa(f.n)
			f.sessions[id] = true
			writeJSON(w, 200, `{"session":{"valid":true,"totp":false,"sid":"`+id+`","csrf":"c","validity":300,"message":"correct password"}}`)
		}
	case r.URL.Path == "/api/auth" && r.Method == http.MethodDelete:
		if f.sessions[sid] {
			f.deletes++
			delete(f.sessions, sid)
			w.WriteHeader(204)
		} else {
			writeJSON(w, 401, sessionInvalid)
		}
	case !authed || f.rejectSessions:
		writeJSON(w, 401, `{"error":{"key":"unauthorized","message":"Unauthorized","hint":null}}`)
	case f.status != 0:
		f.requests++
		writeJSON(w, f.status, `{"error":{"key":"x","message":"boom `+f.password+`"}}`)
	case r.URL.Path == "/api/stats/summary":
		f.requests++
		if f.bigSummary {
			writeJSON(w, 200, `{"queries":{"total":1},"pad":"`+strings.Repeat("x", 2<<20)+`"}`)
			return
		}
		writeJSON(w, 200, f.summary)
	case r.URL.Path == "/api/dns/blocking" && r.Method == http.MethodGet:
		f.requests++
		writeJSON(w, 200, f.blockingJSON())
	case r.URL.Path == "/api/dns/blocking" && r.Method == http.MethodPost:
		f.requests++
		b, _ := io.ReadAll(r.Body)
		f.posts = append(f.posts, string(b))
		var in struct {
			Blocking bool     `json:"blocking"`
			Timer    *float64 `json:"timer"`
		}
		if json.Unmarshal(b, &in) != nil {
			writeJSON(w, 400, `{"error":{"key":"bad_request"}}`)
			return
		}
		f.blocking, f.timer = "disabled", in.Timer
		if in.Blocking {
			f.blocking = "enabled"
		}
		writeJSON(w, 200, f.blockingJSON())
	case r.URL.Path == "/api/info/version":
		f.requests++
		if f.noVersion {
			writeJSON(w, 500, `{}`)
			return
		}
		writeJSON(w, 200, f.version)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeV6) blockingJSON() string {
	t := "null"
	if f.timer != nil {
		t = strconv.FormatFloat(*f.timer, 'f', -1, 64)
	}
	return `{"blocking":"` + f.blocking + `","timer":` + t + `,"took":0.001}`
}

// --- fake Pi-hole v5 -------------------------------------------------------

type fakeV5 struct {
	mu        sync.Mutex
	token     string
	status    string
	queries   []string // raw queries received
	apiAuth   int      // requests to /api/auth
	summary   string
	versions  string
	srv       *httptest.Server
	ftlDown   bool
	noVersion bool
}

const summaryV5 = `{"domains_being_blocked":104756,"dns_queries_today":1234,"ads_blocked_today":321,"ads_percentage_today":26.01,
"unique_domains":456,"queries_forwarded":600,"queries_cached":313,"clients_ever_seen":9,"unique_clients":7,"status":"%s"}`

const versionsV5 = `{"core_update":true,"web_update":false,"FTL_update":false,"core_current":"v5.18","web_current":"v5.21","FTL_current":"v5.25",
"core_latest":"v5.19","web_latest":"v5.21","FTL_latest":"v5.25","core_branch":"master","web_branch":"master","FTL_branch":"master"}`

func newFakeV5(t *testing.T, token string) *fakeV5 {
	f := &fakeV5{token: token, status: "enabled", versions: versionsV5}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeV5) setStatus(s string) {
	f.mu.Lock()
	f.status = s
	f.mu.Unlock()
}

func (f *fakeV5) seenQueries() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.queries...)
}

func (f *fakeV5) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.HasPrefix(r.URL.Path, "/api/") {
		f.apiAuth++
		http.NotFound(w, r)
		return
	}
	if r.URL.Path != "/admin/api.php" {
		http.NotFound(w, r)
		return
	}
	f.queries = append(f.queries, r.URL.RawQuery)
	q := r.URL.Query()
	authed := f.token == "" || q.Get("auth") == f.token
	switch {
	case q.Has("versions"):
		if f.noVersion {
			writeJSON(w, 200, `{}`)
			return
		}
		writeJSON(w, 200, f.versions)
	case !authed && (q.Has("enable") || q.Has("disable")):
		_, _ = io.WriteString(w, "Not authorized!")
	case !authed:
		writeJSON(w, 200, `[]`)
	case f.ftlDown && q.Has("summaryRaw"):
		writeJSON(w, 200, `{"FTLnotrunning":true}`)
	case q.Has("summaryRaw"):
		writeJSON(w, 200, fmt.Sprintf(summaryV5, f.status))
	case q.Has("enable"):
		f.status = "enabled"
		writeJSON(w, 200, `{"status":"enabled"}`)
	case q.Has("disable"):
		f.status = "disabled"
		writeJSON(w, 200, `{"status":"disabled"}`)
	default:
		writeJSON(w, 200, `[]`)
	}
}

// --- builders --------------------------------------------------------------

const testDevice = "pihole-test"

func testSession(t *testing.T, base, password string, verifyTLS bool) (*session, *fakeSink, *clock) {
	t.Helper()
	out, clk := &fakeSink{}, newClock()
	cfg := config{BaseURL: base, Password: password, PollSeconds: 30, VerifyTLS: verifyTLS}
	cl := newClient(cfg)
	cl.now = clk.now
	t.Cleanup(cl.close)
	s := newSession(cl, out, "de", testDevice)
	s.now = clk.now
	return s, out, clk
}

func value(t *testing.T, out *fakeSink, key string) any {
	t.Helper()
	r, ok := out.last(testDevice, key)
	if !ok {
		t.Fatalf("%s: nothing reported", key)
	}
	if r.avail != pluginsdk.Available {
		t.Fatalf("%s: %s (%s), want available", key, r.avail, r.reason)
	}
	m, _ := r.value.(map[string]any)
	if m == nil {
		return nil
	}
	if v, ok := m["value"]; ok {
		return v
	}
	if v, ok := m["on"]; ok {
		return v
	}
	return nil
}

func unavailable(t *testing.T, out *fakeSink, key, reason string) {
	t.Helper()
	r, ok := out.last(testDevice, key)
	if !ok || r.avail != pluginsdk.Unavailable || r.reason != reason {
		t.Fatalf("%s: %+v (reported %v), want unavailable/%s", key, r, ok, reason)
	}
}

func asPluginError(err error, target **pluginsdk.Error) bool {
	return errors.As(err, target)
}

// newPlain serves the same status and text to every request.
func newPlain(t *testing.T, code int, body string) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}
