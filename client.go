package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

const (
	// requestTimeout bounds every call, on top of the deadline of its context.
	requestTimeout = 15 * time.Second
	// maxResponse caps what is read of an answer (the largest real one, the
	// summary, has a few KiB).
	maxResponse = 1 << 20
)

var (
	// errAuth: the credentials were rejected (HTTP 401 or an invalid session).
	errAuth = errors.New("authentication failed: Pi-hole rejected the password (v6) or API token (v5); " +
		"with two-factor authentication create an app password in Pi-hole")
	// errPasswordRequired: no password is configured but the Pi-hole wants one.
	errPasswordRequired = errors.New("this Pi-hole is password protected: enter its password or an app password in the plugin settings")
	// errSessions: login answered 429, no free session or too many attempts.
	errSessions = errors.New("Pi-hole refused the login (too many sessions or attempts): wait a moment, " +
		"delete old sessions in Pi-hole or use an app password")
	errForbidden    = errors.New("Pi-hole refused the request (forbidden)")
	errInvalidReply = errors.New("invalid reply from Pi-hole")
	errTooLarge     = errors.New("reply from Pi-hole is larger than 1 MiB")
	errNotPihole    = errors.New("no Pi-hole API found at this address (neither v6 nor v5)")
	errFTLDown      = errors.New("the Pi-hole DNS service (FTL) is not running")
)

// statusError is an unexpected HTTP status. It carries the number only: a
// response body can hold anything and is never kept.
type statusError struct{ code int }

func (e *statusError) Error() string { return "Pi-hole answered with HTTP " + strconv.Itoa(e.code) }

// transportError: no answer came (connection, TLS, timeout). It repeats no
// URL: with v5 the URL carries the token.
type transportError struct{ err error }

func (e *transportError) Error() string { return "request to Pi-hole failed: " + e.err.Error() }
func (e *transportError) Unwrap() error { return e.err }

// API generations.
const (
	apiUnknown = 0
	apiV5      = 5
	apiV6      = 6
)

// client talks to one Pi-hole. With v6 it keeps one session (the number of
// concurrent sessions is limited) and logs in again only when the server
// rejects it; with v5 the token travels as the auth query parameter. The
// password, token and session ID appear only in the request, never in an
// error or a log line.
type client struct {
	base     string // without trailing slash
	password string
	http     *http.Client
	now      func() time.Time

	mu       sync.Mutex // guards the fields below; held while detecting or logging in
	api      int
	authed   bool // a login happened (sid may be empty on a Pi-hole without password)
	sid      string
	sessGen  int // counts logins
	validity time.Duration
	expires  time.Time // zero: the session does not expire
}

func newClient(cfg config) *client {
	tr := &http.Transport{
		// Pi-hole is a device of the local network: never through a proxy
		// from the environment, which would see the password.
		Proxy:                 nil,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: !cfg.VerifyTLS}, //nolint:gosec // the user's choice (self-signed certificates)
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: requestTimeout,
		MaxIdleConns:          2,
		IdleConnTimeout:       90 * time.Second,
	}
	return &client{base: cfg.BaseURL, password: cfg.Password, now: time.Now, http: &http.Client{
		Timeout:   requestTimeout,
		Transport: tr,
		// A redirect would send the password, token or session ID on to
		// wherever it points.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// send performs one request and returns the status and the (size-limited)
// body. err is set only if no answer came or it was too large.
func (c *client) send(ctx context.Context, method, rawURL, sid string, body any) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rd)
	if err != nil {
		return 0, nil, errors.New("invalid request URL")
	}
	req.Header.Set("Accept", "application/json")
	if sid != "" {
		req.Header.Set("X-FTL-SID", sid)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// The *url.Error repeats the URL (v5: with the token in the query);
		// the cause is enough.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, nil, &transportError{err}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return 0, nil, fmt.Errorf("reading the reply from Pi-hole failed: %w", err)
	}
	if len(data) > maxResponse {
		return 0, nil, errTooLarge
	}
	return resp.StatusCode, bytes.TrimSpace(data), nil
}

func decode(data []byte, out any) error {
	if len(data) == 0 || string(data) == "null" || json.Unmarshal(data, out) != nil {
		return errInvalidReply
	}
	return nil
}

// close drops idle connections.
func (c *client) close() { c.http.CloseIdleConnections() }

// --- API generation --------------------------------------------------------

// version returns the API generation, detecting it on first use. v6 answers
// GET /api/auth (200, or 401 with a session object); a Pi-hole without that
// endpoint is tried as v5 (admin/api.php?summaryRaw).
func (c *client) version(ctx context.Context) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.api != apiUnknown {
		return c.api, nil
	}
	status, data, err := c.send(ctx, http.MethodGet, c.base+"/api/auth", "", nil)
	if err != nil {
		return 0, err
	}
	var s struct {
		Session *json.RawMessage `json:"session"`
	}
	if (status == http.StatusOK || status == http.StatusUnauthorized || status == http.StatusTooManyRequests) &&
		json.Unmarshal(data, &s) == nil && s.Session != nil {
		c.api = apiV6
		return c.api, nil
	}
	// Not v6. Anything that answers like v5 (even "not authorized") is v5.
	status, data, err = c.send(ctx, http.MethodGet, c.base+"/admin/api.php?summaryRaw", "", nil)
	if err != nil {
		return 0, err
	}
	var probe any
	if status == http.StatusOK && (json.Unmarshal(data, &probe) == nil || string(data) == "Not authorized!") {
		c.api = apiV5
		return c.api, nil
	}
	return 0, errNotPihole
}

// forget makes the next call detect the API generation again (after an
// upgrade of the Pi-hole from v5 to v6, say).
func (c *client) forget(err error) {
	var se *statusError
	if errors.Is(err, errInvalidReply) || errors.Is(err, errNotPihole) || (errors.As(err, &se) && se.code == http.StatusNotFound) {
		c.mu.Lock()
		c.api, c.authed, c.sid = apiUnknown, false, ""
		c.mu.Unlock()
	}
}

// --- v6 session ------------------------------------------------------------

// session returns the session ID (empty on a Pi-hole without password) and
// the number of the login it belongs to. It logs in if there is no session,
// the session has expired, or it is the one the caller found stale (gen >=
// stale): of several callers that find the same session stale only the first
// logs in again.
func (c *client) session(ctx context.Context, stale int) (string, int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.authed && c.sessGen > stale && (c.expires.IsZero() || c.now().Before(c.expires)) {
		return c.sid, c.sessGen, nil
	}
	c.authed, c.sid = false, ""
	sid, validity, err := c.login(ctx)
	if err != nil {
		return "", 0, err
	}
	c.authed, c.sid, c.validity = true, sid, validity
	c.sessGen++
	c.touchLocked()
	return c.sid, c.sessGen, nil
}

// touch notes that the session was used: Pi-hole extends it with every
// authenticated request.
func (c *client) touch() {
	c.mu.Lock()
	c.touchLocked()
	c.mu.Unlock()
}

func (c *client) touchLocked() {
	if c.validity > 0 {
		c.expires = c.now().Add(c.validity)
	} else {
		c.expires = time.Time{}
	}
}

// login opens a session. Without password GET /api/auth tells whether the
// Pi-hole needs none (a valid session without SID).
func (c *client) login(ctx context.Context) (sid string, validity time.Duration, err error) {
	var (
		status int
		data   []byte
	)
	if c.password == "" {
		status, data, err = c.send(ctx, http.MethodGet, c.base+"/api/auth", "", nil)
	} else {
		status, data, err = c.send(ctx, http.MethodPost, c.base+"/api/auth", "", map[string]any{"password": c.password})
	}
	if err != nil {
		return "", 0, err
	}
	switch status {
	case http.StatusOK:
		var r struct {
			Session struct {
				Valid    bool   `json:"valid"`
				SID      string `json:"sid"`
				Validity int    `json:"validity"`
			} `json:"session"`
		}
		if err := decode(data, &r); err != nil {
			return "", 0, err
		}
		if !r.Session.Valid {
			if c.password == "" {
				return "", 0, errPasswordRequired
			}
			return "", 0, errAuth
		}
		return r.Session.SID, time.Duration(r.Session.Validity) * time.Second, nil
	case http.StatusUnauthorized:
		if c.password == "" {
			return "", 0, errPasswordRequired
		}
		return "", 0, errAuth
	case http.StatusTooManyRequests:
		return "", 0, errSessions
	case http.StatusBadRequest:
		return "", 0, errors.New("Pi-hole rejected the login (HTTP 400): with two-factor authentication use an app password")
	}
	return "", 0, &statusError{status}
}

// logout ends the session, so it does not occupy one of the limited slots.
// It is best effort.
func (c *client) logout(ctx context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.api == apiV6 && c.authed && c.sid != "" {
		_, _, _ = c.send(ctx, http.MethodDelete, c.base+"/api/auth", c.sid, nil)
	}
	c.authed, c.sid = false, ""
}

// v6 sends an authenticated request to /api/<path> and decodes the answer
// into out (nil: ignore it). A 401 makes it log in once more and try again.
func (c *client) v6(ctx context.Context, method, path string, body, out any) error {
	stale := -1
	for attempt := 0; ; attempt++ {
		sid, gen, err := c.session(ctx, stale)
		if err != nil {
			return err
		}
		status, data, err := c.send(ctx, method, c.base+"/api/"+path, sid, body)
		if err != nil {
			return err
		}
		switch {
		case status == http.StatusUnauthorized && attempt == 0:
			stale = gen
			continue
		case status == http.StatusUnauthorized:
			if c.password == "" {
				return errPasswordRequired
			}
			return errAuth
		case status == http.StatusForbidden:
			return errForbidden
		case status < 200 || status >= 300:
			return &statusError{status}
		}
		c.touch()
		if out == nil {
			return nil
		}
		return decode(data, out)
	}
}

// --- v5 --------------------------------------------------------------------

// v5 calls admin/api.php with the query (the token is added) and decodes the
// answer into out. A Pi-hole that does not accept the token answers with
// "Not authorized!" or an empty list.
func (c *client) v5(ctx context.Context, rawQuery string, out any) error {
	u := c.base + "/admin/api.php?" + rawQuery
	if c.password != "" {
		u += "&auth=" + url.QueryEscape(c.password)
	}
	status, data, err := c.send(ctx, http.MethodGet, u, "", nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return &statusError{status}
	}
	if s := string(data); s == "Not authorized!" || s == "[]" {
		return errAuth
	}
	return decode(data, out)
}
