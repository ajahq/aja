package server_test

import (
	"bytes"
	"encoding/json"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"github.com/ajahq/aja/internal/server"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// Send notifications to personal ntfy channels, and the test-send
// endpoint (POST /api/me/notifications/test).

// pushPolicyText is the policy of the tests: gracie is in group "ops"
// (approver of web-access and a policy approver); sam is in group "solo" (a
// person known to the policy who is not an approver for the test requests).
func pushPolicyText() string {
	return `group "ops" {
  members = ["gracie"]
}

group "solo" {
  members = ["sam"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy", "readonly"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`
}

// pushEnv builds a server for the tests. ntfyURL is the ntfy endpoint
// URL; its host is in allowed_hosts (so personal channels can use it). There
// is no shared channel: only personal channels, set with pushSetPref, are
// notified. Returns the env and gracie's session cookie.
func pushEnv(t *testing.T, ntfyURL string) (*testEnv, string) {
	t.Helper()
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.aja")
	if err := os.MkdirAll(filepath.Join(dir, "policy-history"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policyPath, []byte(pushPolicyText()), 0600); err != nil {
		t.Fatal(err)
	}
	host := ntfyHostOf(t, ntfyURL)
	ntfy := map[string]any{
		"allowed_hosts": []string{host},
	}
	env := setupServerInDir(t, dir, func(cfg map[string]any) {
		cfg["ntfy"] = ntfy
		cfg["policy_file"] = policyPath
		cfg["policy_history_dir"] = filepath.Join(dir, "policy-history")
	})
	reg := registerSoftPasskey(t, env, env.srv.Routes(), "ntf2-gracie-")
	cookie := signinSoftPasskey(t, env, env.srv.Routes(), reg)
	return env, cookie
}

// pushSetPref stores person's personal ntfy channel directly (the pref API
// only accepts https:// servers, which an in-process httptest ntfy endpoint
// cannot be).
func pushSetPref(t *testing.T, env *testEnv, person, server, topic, token string) {
	t.Helper()
	env.srv.SetNotifyPrefForTest(person, server, topic, token)
}

// pushAddPerson registers a new person (via gracie's invite) and signs them
// in, returning their session cookie.
func pushAddPerson(t *testing.T, env *testEnv, gracieCookie, person, credID string) string {
	t.Helper()
	code, out := notifyReq(t, env, "POST", "/api/invites", gracieCookie, map[string]any{"person": person})
	if code != 200 {
		t.Fatalf("invite %s: status %d body %v", person, code, out)
	}
	inviteURL, _ := out["url"].(string)
	token := strings.TrimPrefix(inviteURL, testOrigin+"/invite?token=")
	token = strings.TrimPrefix(token, "/invite?token=")
	if token == "" {
		t.Fatalf("invite %s: no token in url %q", person, inviteURL)
	}
	spki, priv, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	code, out = notifyReq(t, env, "POST", "/api/invites/redeem", "", withAtt(map[string]any{
		"token": token,
		"name":  person + "-phone",
	}, attest(t, env.srv.Routes(), "invite", token, priv, credID)))
	if code != 200 {
		t.Fatalf("redeem %s: status %d body %v", person, code, out)
	}
	reg := &softPasskey{spki: spki, credID: credID, priv: priv}
	return signinSoftPasskey(t, env, env.srv.Routes(), reg)
}

// ntfyServer is a configurable ntfy endpoint. The server is closed explicitly
// by the test (not via t.Cleanup) so that in-flight async ntfy POST goroutines
// (spawned by the request-creation tests) do not hit a closed listener and log
// a failure from a non-test goroutine (which Go would attribute to the next
// running test).
type ntfyServer struct {
	srv *httptest.Server
}

func newNTFYServer(statusFn func(r *http.Request) int) *ntfyServer {
	s := &ntfyServer{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(statusFn(r))
	}))
	return s
}

func (s *ntfyServer) url() string { return s.srv.URL }
func (s *ntfyServer) close()      { s.srv.Close() }

// ntfyCapture records every POST the ntfy endpoint receives and answers 200.
type ntfyCapture struct {
	ntfyServer

	mu     sync.Mutex
	urls   []string
	auths  []string
	bodies []string
	done   chan struct{}
	// answerFn, when non-nil, decides the status code of each POST (the
	// test-send subtests flip it to 500 partway through); the capture
	// answers 200 by default.
	answerFn func(r *http.Request) int
}

func newNTFYCapture() *ntfyCapture {
	c := &ntfyCapture{done: make(chan struct{}, 100)}
	c.ntfyServer = *newNTFYServer(func(r *http.Request) int {
		c.mu.Lock()
		fn := c.answerFn
		c.mu.Unlock()
		if fn != nil {
			return fn(r)
		}
		body, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.urls = append(c.urls, r.URL.Path)
		c.auths = append(c.auths, r.Header.Get("Authorization"))
		c.bodies = append(c.bodies, string(body))
		c.mu.Unlock()
		c.done <- struct{}{}
		return 200
	})
	return c
}

// setAnswer replaces the status-code function (the test-send subtests flip
// the answer to 500).
func (c *ntfyCapture) setAnswer(fn func(r *http.Request) int) {
	c.mu.Lock()
	c.answerFn = fn
	c.mu.Unlock()
}

// assertCount polls until exactly n POSTs have been received (or fails the
// test after d) and returns the captured URLs and Authorization headers.
func (c *ntfyCapture) assertCount(t *testing.T, n int, d time.Duration) (urls, auths []string) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		c.mu.Lock()
		if len(c.urls) == n {
			urls = append([]string(nil), c.urls...)
			auths = append([]string(nil), c.auths...)
			c.mu.Unlock()
			return urls, auths
		}
		c.mu.Unlock()
		if time.Now().After(deadline) {
			c.mu.Lock()
			urls = append([]string(nil), c.urls...)
			c.mu.Unlock()
			t.Fatalf("ntfy: got %d POSTs, want %d (urls %v)", len(urls), n, urls)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// assertNone fails the test if more than 0 POSTs have been received after d.
func (c *ntfyCapture) assertNone(t *testing.T, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		c.mu.Lock()
		got := len(c.urls)
		urls := append([]string(nil), c.urls...)
		c.mu.Unlock()
		if got > 0 {
			t.Fatalf("ntfy: got %d POSTs, want 0 (urls %v)", got, urls)
		}
		if time.Now().After(deadline) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestNtfyRequestTargets: a new request notifies the eligible approver's
// personal channel, and not the personal channel of a person who is not an
// approver for it. There is no shared channel.
func TestNtfyRequestTargets(t *testing.T) {
	ntfy := newNTFYCapture()
	defer ntfy.close()
	env, gracieCookie := pushEnv(t, ntfy.url())
	_ = pushAddPerson(t, env, gracieCookie, "sam", "ntf2-sam")

	pushSetPref(t, env, "gracie", ntfy.url(), "gracie-ssh", "tok-gracie")
	pushSetPref(t, env, "sam", ntfy.url(), "sam-ssh", "tok-sam")

	code, out := createRequest(t, env, env.srv.Routes(), nil)
	if code != 201 {
		t.Fatalf("create: status %d body %v", code, out)
	}

	urls, auths := ntfy.assertCount(t, 1, 3*time.Second)
	if urls[0] != "/gracie-ssh" {
		t.Fatalf("POST to %v, want only /gracie-ssh (eligible approver)", urls)
	}
	if auths[0] != "Bearer tok-gracie" {
		t.Errorf("gracie POST: Authorization = %q, want Bearer tok-gracie", auths[0])
	}
	// No second POST arrives (not sam, not a shared channel).
	time.Sleep(300 * time.Millisecond)
	ntfy.assertCount(t, 1, time.Second)
}

// TestNtfyNoSharedChannel: with no personal channel set anywhere, nothing is
// posted at all: there is no shared channel to fall back to.
func TestNtfyNoSharedChannel(t *testing.T) {
	ntfy := newNTFYCapture()
	defer ntfy.close()
	env, _ := pushEnv(t, ntfy.url())

	code, out := createRequest(t, env, env.srv.Routes(), nil)
	if code != 201 {
		t.Fatalf("create: status %d body %v", code, out)
	}
	ntfy.assertNone(t, 500*time.Millisecond)
}

// TestNtfyNoGlobalNobody: with no eligible person with a channel, no POST is
// sent at all.
func TestNtfyNoGlobalNobody(t *testing.T) {
	ntfy := newNTFYCapture()
	defer ntfy.close()
	env, gracieCookie := pushEnv(t, ntfy.url())
	_ = pushAddPerson(t, env, gracieCookie, "sam", "ntf2-sam")

	pushSetPref(t, env, "sam", ntfy.url(), "sam-ssh", "tok-sam")

	code, out := createRequest(t, env, env.srv.Routes(), nil)
	if code != 201 {
		t.Fatalf("create: status %d body %v", code, out)
	}

	ntfy.assertNone(t, 500*time.Millisecond)
}

// TestNtfyTokenHeaderOnlyWithToken: the Authorization header is sent only to
// a target that has a token.
func TestNtfyTokenHeaderOnlyWithToken(t *testing.T) {
	ntfy := newNTFYCapture()
	defer ntfy.close()
	env, _ := pushEnv(t, ntfy.url())

	pushSetPref(t, env, "gracie", ntfy.url(), "gracie-ssh", "tok-gracie")
	code, out := createRequest(t, env, env.srv.Routes(), nil)
	if code != 201 {
		t.Fatalf("create: status %d body %v", code, out)
	}
	_, auths := ntfy.assertCount(t, 1, 3*time.Second)
	if auths[0] != "Bearer tok-gracie" {
		t.Errorf("with a token: Authorization = %q, want Bearer tok-gracie", auths[0])
	}

	pushSetPref(t, env, "gracie", ntfy.url(), "gracie-ssh", "")
	code, out = createRequest(t, env, env.srv.Routes(), nil)
	if code != 201 {
		t.Fatalf("create2: status %d body %v", code, out)
	}
	_, auths = ntfy.assertCount(t, 2, 3*time.Second)
	if auths[1] != "" {
		t.Errorf("without a token: Authorization = %q, want empty", auths[1])
	}
}

// TestNtfyHostNotAllowed: a personal channel whose host was removed from
// allowed_hosts gets nothing.
func TestNtfyHostNotAllowed(t *testing.T) {
	ntfy := newNTFYCapture()
	defer ntfy.close()
	env, _ := pushEnv(t, ntfy.url())

	pushSetPref(t, env, "gracie", ntfy.url(), "gracie-ssh", "tok-gracie")

	code, out := createRequest(t, env, env.srv.Routes(), nil)
	if code != 201 {
		t.Fatalf("create: status %d body %v", code, out)
	}
	ntfy.assertCount(t, 1, 3*time.Second)

	// The personal channel's host is no longer allowed: no POST at all.
	env.srv.SetNTFYAllowedHostsForTest([]string{"not-allowed.example.com"})
	code, out = createRequest(t, env, env.srv.Routes(), nil)
	if code != 201 {
		t.Fatalf("create2: status %d body %v", code, out)
	}
	time.Sleep(500 * time.Millisecond)
	ntfy.assertCount(t, 1, time.Second)
}

// TestNtfyTestSend: the test-send endpoint: 409 no_channel, 200 with one
// POST, 429 on an immediate second call, and 502 when ntfy answers 500.
func TestNtfyTestSend(t *testing.T) {
	// One ntfy endpoint for all subtests: the test-send endpoint runs its
	// POSTs synchronously (the response comes back before the POST can
	// still be in flight), so a single capture cannot pick up another
	// subtest's POSTs.
	ntfy := newNTFYCapture()
	defer ntfy.close()
	status := 200
	record := true
	ntfy.setAnswer(func(r *http.Request) int {
		if record {
			body, _ := io.ReadAll(r.Body)
			ntfy.mu.Lock()
			ntfy.urls = append(ntfy.urls, r.URL.Path)
			ntfy.auths = append(ntfy.auths, r.Header.Get("Authorization"))
			ntfy.bodies = append(ntfy.bodies, string(body))
			ntfy.mu.Unlock()
		} else {
			io.Copy(io.Discard, r.Body)
		}
		return status
	})

	env, gracieCookie := pushEnv(t, ntfy.url())
	pushSetPref(t, env, "gracie", ntfy.url(), "gracie-ssh", "tok-gracie")

	// No pref: 409 no_channel (gracie's pref is removed for this check).
	env.srv.ClearNotifyPrefForTest("gracie")
	code, out := notifyReq(t, env, "POST", "/api/me/notifications/test", gracieCookie, nil)
	if code != 409 {
		t.Fatalf("test without pref: status = %d, want 409 (%v)", code, out)
	}
	if out["error"] != "no_channel" {
		t.Fatalf("test without pref: error = %v, want no_channel", out["error"])
	}
	env.srv.SetNotifyPrefForTest("gracie", ntfy.url(), "gracie-ssh", "tok-gracie")

	// Success: 200, exactly one POST to gracie's personal channel with his
	// token.
	code, out = notifyReq(t, env, "POST", "/api/me/notifications/test", gracieCookie, nil)
	if code != 200 {
		t.Fatalf("test: status = %d, want 200 (%v)", code, out)
	}
	if out["sent"] != true {
		t.Fatalf("test: sent = %v, want true", out["sent"])
	}
	urls, auths := ntfy.assertCount(t, 1, 2*time.Second)
	if urls[0] != "/gracie-ssh" {
		t.Fatalf("POST to %v, want /gracie-ssh (personal channel only)", urls[0])
	}
	if auths[0] != "Bearer tok-gracie" {
		t.Fatalf("Authorization = %q, want Bearer tok-gracie", auths[0])
	}

	// Immediate second call: 429, no further POST.
	code, out = notifyReq(t, env, "POST", "/api/me/notifications/test", gracieCookie, nil)
	if code != 429 {
		t.Fatalf("second test: status = %d, want 429 (%v)", code, out)
	}
	if out["error"] != "too_many_requests" {
		t.Fatalf("second test: error = %v, want too_many_requests", out["error"])
	}

	// ntfy answers 500: 502 ntfy_failed with the ntfy status code (the fake
	// ntfy's 500 status is passed through as a JSON number). The 500-case
	// POST is deliberately not recorded (the POST happened synchronously
	// before the response; nothing is left to poll for).
	env.srv.ClearTestSentForTest("gracie")
	status = 500
	record = false
	code, out = notifyReq(t, env, "POST", "/api/me/notifications/test", gracieCookie, nil)
	if code != 502 {
		t.Fatalf("test (ntfy 500): status = %d, want 502 (%v)", code, out)
	}
	if out["error"] != "ntfy_failed" {
		t.Fatalf("test (ntfy 500): error = %v, want ntfy_failed", out["error"])
	}
	if got, isNum := out["status"].(float64); !isNum || int(got) != 500 {
		t.Fatalf("test (ntfy 500): status = %v (%T), want 500", out["status"], out["status"])
	}
}

// TestNTFYRequestShape: the ntfy notification is a POST with the required
// body and headers, and never includes the reason in the Title.
func TestNTFYRequestShape(t *testing.T) {
	dir := t.TempDir()
	done := make(chan struct{})
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost {
			t.Errorf("ntfy method = %q, want POST", r.Method)
		}
		if got := r.Header.Get("Title"); got != "aja: approval needed" {
			t.Errorf("ntfy Title = %q", got)
		}
		click := r.Header.Get("Click")
		if !regexp.MustCompile(`^https://aja\.example\.com/r/req_[a-z0-9]+$`).MatchString(click) {
			t.Errorf("ntfy Click = %q", click)
		}
		if got := r.Header.Get("Priority"); got != "high" {
			t.Errorf("ntfy Priority = %q", got)
		}
		if got := r.Header.Get("Tags"); got != "key" {
			t.Errorf("ntfy Tags = %q", got)
		}
		if got := r.Header.Get("Authorization"); got != "" {
			t.Errorf("ntfy Authorization = %q, want empty (no token on the channel)", got)
		}
		if want := "assistant wants to run a command on web1 as deploy for 10 min: \"echo hello\"\nReason: a reason with injection"; string(body) != want {
			t.Errorf("ntfy body = %q, want %q", string(body), want)
		}
		if strings.Contains(r.Header.Get("Title"), "injection") {
			t.Error("ntfy Title contains the reason")
		}
		close(done)
		w.WriteHeader(200)
	}))
	defer ntfy.Close()

	h := ntfyTestServer(t, dir, ntfy.URL, "ntfy", map[string]any{
		"url": ntfy.URL,
	}, "ntfy-agent-token", newAgentPubLine(t), newHostKeyLine(t))

	createNTFYRequest(t, h.Routes(), "ntfy-agent-token", newAgentPubLine(t))

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("no ntfy notification received")
	}
}

// TestNTFYTokenFile: when token_file is set, the ntfy request carries
// Authorization: Bearer <token>.
func TestNTFYTokenFile(t *testing.T) {
	dir := t.TempDir()
	gotAuth := make(chan string, 1)
	done := make(chan struct{})
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth <- r.Header.Get("Authorization")
		close(done)
		w.WriteHeader(200)
	}))
	defer ntfy.Close()

	tokenFile := filepath.Join(dir, "ntfy-token")
	if err := os.WriteFile(tokenFile, []byte("secret-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeOpenSSHKeyToDir(t, dir); err != nil {
		t.Fatal(err)
	}
	hostKeyLine := newHostKeyLine(t)
	agentPubLine := newAgentPubLine(t)
	token := "ntfy-agent-token"

	h := ntfyTestServer(t, dir, ntfy.URL, "ntfy-tokenfile", map[string]any{
		"url":        ntfy.URL,
		"token_file": tokenFile,
	}, token, agentPubLine, hostKeyLine)

	createNTFYRequest(t, h.Routes(), token, agentPubLine)

	select {
	case auth := <-gotAuth:
		if auth != "Bearer secret-token" {
			t.Errorf("Authorization = %q, want \"Bearer secret-token\"", auth)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no ntfy notification received")
	}
	<-done
}

// createNTFYRequest creates a standard request against the ntfy test server
// and fails if it does not return 201.
func createNTFYRequest(t *testing.T, h http.Handler, token, agentPubLine string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"host":        "web1",
		"login":       "deploy",
		"public_key":  agentPubLine,
		"ttl_seconds": 600,
		"command":     "echo hello",
		"reason":      "a reason with injection",
	})
	req := httptest.NewRequest("POST", "/api/requests", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
}

// TestNTFYAbsent: without ntfy in the config nothing is sent.
func TestNTFYAbsent(t *testing.T) {
	dir := t.TempDir()
	if err := writeOpenSSHKeyToDir(t, dir); err != nil {
		t.Fatal(err)
	}
	hostKeyLine := newHostKeyLine(t)
	agentPubLine := newAgentPubLine(t)
	token := "ntfy-agent-token"

	// The ntfy URL points at a server that would fail the test if called.
	boom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("ntfy server called despite absent ntfy config")
		w.WriteHeader(200)
	}))
	defer boom.Close()

	h := ntfyTestServer(t, dir, boom.URL, "ntfy-absent", nil, token, agentPubLine, hostKeyLine)

	createNTFYRequest(t, h.Routes(), token, agentPubLine)

	// Give a stray notification a moment to appear, then check it did not.
	time.Sleep(100 * time.Millisecond)
}

// TestNTFYFailureLoggedAndIgnored: a failing ntfy endpoint does not change
// the response of the request creation.
func TestNTFYFailureLoggedAndIgnored(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := writeOpenSSHKeyToDir(t, dir); err != nil {
		t.Fatal(err)
	}
	hostKeyLine := newHostKeyLine(t)
	agentPubLine := newAgentPubLine(t)
	token := "ntfy-agent-token"

	h := ntfyTestServer(t, dir, "http://127.0.0.1:1", "ntfy-fail", map[string]any{
		"url": "http://127.0.0.1:1",
	}, token, agentPubLine, hostKeyLine)

	code, out := createNTFYRequestOut(t, h.Routes(), token, agentPubLine)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("state = %v, want pending", out["state"])
	}
	if !strings.HasPrefix(out["id"].(string), "req_") {
		t.Fatalf("id = %v", out["id"])
	}
}

// TestNTFYFailureLogged: a failing ntfy endpoint logs the failure (via the
// configured logger) without changing the response.
func TestNTFYFailureLogged(t *testing.T) {
	dir := t.TempDir()
	if err := writeOpenSSHKeyToDir(t, dir); err != nil {
		t.Fatal(err)
	}
	hostKeyLine := newHostKeyLine(t)
	agentPubLine := newAgentPubLine(t)
	token := "ntfy-agent-token"

	logged := make(chan string, 1)
	h := ntfyTestServer(t, dir, "http://127.0.0.1:1", "ntfy-log", map[string]any{
		"url": "http://127.0.0.1:1",
	}, token, agentPubLine, hostKeyLine)

	h.SetLogger(slog.New(slog.NewJSONHandler(chanWriter(logged), nil)))

	createNTFYRequest(t, h.Routes(), token, agentPubLine)

	select {
	case msg := <-logged:
		if !strings.Contains(msg, "ntfy") {
			t.Errorf("logged message %q does not mention ntfy", msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ntfy failure was not logged")
	}
}

// createNTFYRequestOut is createNTFYRequest but returns the decoded response.
func createNTFYRequestOut(t *testing.T, h http.Handler, token, agentPubLine string) (int, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"host":        "web1",
		"login":       "deploy",
		"public_key":  agentPubLine,
		"ttl_seconds": 600,
		"command":     "echo hello",
		"reason":      "a reason",
	})
	req := httptest.NewRequest("POST", "/api/requests", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// TestNTFYTimeout: the ntfy POST is abandoned after a 5 s timeout, and the
// failure is logged (never propagated).
func TestNTFYTimeout(t *testing.T) {
	dir := t.TempDir()
	if err := writeOpenSSHKeyToDir(t, dir); err != nil {
		t.Fatal(err)
	}
	hostKeyLine := newHostKeyLine(t)
	agentPubLine := newAgentPubLine(t)
	token := "ntfy-agent-token"

	// The ntfy server holds the connection open until the test ends.
	keepOpen := make(chan struct{})
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-keepOpen
		w.WriteHeader(200)
	}))
	defer func() {
		close(keepOpen)
		ntfy.Close()
	}()

	h := ntfyTestServer(t, dir, ntfy.URL, "ntfy-timeout", map[string]any{
		"url": ntfy.URL,
	}, token, agentPubLine, hostKeyLine)

	// The production timeout is 5 s; the test shortens it (the ntfy handler
	// below never answers either way).
	const ntfyTimeout = 300 * time.Millisecond
	h.SetNTFYTimeout(ntfyTimeout)
	logged := make(chan string, 1)
	h.SetLogger(slog.New(slog.NewJSONHandler(chanWriter(logged), nil)))

	start := time.Now()
	createNTFYRequest(t, h.Routes(), token, agentPubLine)

	select {
	case msg := <-logged:
		if !strings.Contains(msg, "ntfy") {
			t.Errorf("logged message %q does not mention ntfy", msg)
		}
		if el := time.Since(start); el < ntfyTimeout {
			t.Errorf("ntfy call failed after %v, before its %v timeout", el, ntfyTimeout)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("ntfy call did not hit its timeout")
	}
	// The client gave up at the timeout; the ntfy handler is still running because
	// it is blocked on keepOpen, proving the timeout was applied client-side.
}

// ntfyTestServer builds a server with the given ntfy config (or nil for no
// ntfy key at all) and returns its handler.
func ntfyTestServer(t *testing.T, dir, url, tag string, ntfy map[string]any, agentToken, agentPubLine, hostKeyLine string) *server.Server {
	t.Helper()
	if err := writeOpenSSHKeyToDir(t, dir); err != nil {
		t.Fatal(err)
	}
	token := agentToken
	cfg := map[string]any{
		"listen":        "127.0.0.1:0",
		"public_url":    testOrigin,
		"rp_id":         testRPID,
		"ca_key_file":   filepath.Join(dir, "ca_ed25519"),
		"passkeys_file": filepath.Join(dir, "passkeys.json"),
		"audit_file":    filepath.Join(dir, "audit.jsonl"),
		"state_file":    filepath.Join(dir, "state.json"),
		"agents": map[string]any{
			"assistant": map[string]any{"token_sha256": sha256Hex(token)},
		},
		"hosts": map[string]any{
			"web1": map[string]any{
				"address":   "192.0.2.10:22",
				"host_keys": []string{hostKeyLine},
				"logins":    []string{"deploy", "readonly"},
			},
		},
		"policy": map[string]any{
			"max_ttl_seconds":                   3600,
			"max_open_requests_per_agent":       0,
			"max_requests_per_minute_per_agent": 0,
			"approval_window_seconds":           600,
			"k8s_max_ttl_seconds":               3600,
		},
	}
	addPolicyConfig(t, cfg, dir, "", "", "readonly")
	// The "ntfy" map names the endpoint ("url") and, optionally, a token
	// file ("token_file"): they become the personal channel of gracie (the
	// bootstrap person and an approver), on an allowed host.
	var prefServer, prefToken string
	if ntfy != nil {
		prefServer, _ = ntfy["url"].(string)
		if tf, _ := ntfy["token_file"].(string); tf != "" {
			raw, err := os.ReadFile(tf)
			if err != nil {
				t.Fatal(err)
			}
			prefToken = strings.TrimSpace(string(raw))
		}
		cfg["ntfy"] = map[string]any{"allowed_hosts": []string{ntfyHostOf(t, prefServer)}}
	}
	cfgRaw, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(dir, "poc-"+tag+".json")
	if err := os.WriteFile(cfgPath, cfgRaw, 0600); err != nil {
		t.Fatal(err)
	}
	s := mustServer(t, cfgPath)
	if prefServer != "" {
		s.SetNotifyPrefForTest("gracie", prefServer, "gracie-topic", prefToken)
	}
	return s
}

// TestNTFYSentences: the ntfy notification bodies use the one-sentence
// forms: the SSH sentence (one command, full shell) and the
// pre-approved FYI ("was allowed to", the existing (rule X) suffix, no
// reason line — the empty-reason case). The K8s sentence cases are covered
// by TestK8sSentence in ntf4_test.go.
func TestNTFYSentences(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := writeOpenSSHKeyToDir(t, dir); err != nil {
		t.Fatal(err)
	}
	hostKeyLine := newHostKeyLine(t)
	token := "ntf-sentences-token"

	policyPath := filepath.Join(dir, "policy.aja")
	if err := os.MkdirAll(filepath.Join(dir, "policy-history"), 0700); err != nil {
		t.Fatal(err)
	}
	policyText := `group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-status" {
  decision = "allow"
  agents   = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl = "30m"
}

rule "web-shell" {
  agents = ["*"]
  ssh {
    hosts      = ["web1"]
    logins     = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`
	if err := os.WriteFile(policyPath, []byte(policyText), 0600); err != nil {
		t.Fatal(err)
	}

	bodies := make(chan string, 16)
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies <- string(body)
		w.WriteHeader(200)
	}))
	defer ntfy.Close()

	cfg := map[string]any{
		"listen":        "127.0.0.1:0",
		"public_url":    testOrigin,
		"rp_id":         testRPID,
		"ca_key_file":   filepath.Join(dir, "ca_ed25519"),
		"passkeys_file": filepath.Join(dir, "passkeys.json"),
		"audit_file":    filepath.Join(dir, "audit.jsonl"),
		"state_file":    filepath.Join(dir, "state.json"),
		"agents": map[string]any{
			"assistant": map[string]any{"token_sha256": sha256Hex(token)},
		},
		"hosts": map[string]any{
			"web1": map[string]any{
				"address":   "192.0.2.10:22",
				"host_keys": []string{hostKeyLine},
				"logins":    []string{"deploy", "readonly"},
			},
		},
		"policy": map[string]any{
			"max_ttl_seconds":                   3600,
			"max_open_requests_per_agent":       0,
			"max_requests_per_minute_per_agent": 0,
			"approval_window_seconds":           600,
			"k8s_max_ttl_seconds":               3600,
		},
		"policy_file":        policyPath,
		"policy_history_dir": filepath.Join(dir, "policy-history"),
		"bootstrap_person":   "gracie",
		"ntfy": map[string]any{
			"allowed_hosts": []string{ntfyHostOf(t, ntfy.URL)},
		},
	}
	cfgRaw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "poc-sentences.json")
	if err := os.WriteFile(cfgPath, cfgRaw, 0600); err != nil {
		t.Fatal(err)
	}
	s := mustServer(t, cfgPath)
	// gracie is an approver of both rules: the notices go to his channel.
	s.SetNotifyPrefForTest("gracie", ntfy.URL, "gracie-topic", "")
	h := s.Routes()

	waitBody := func(t *testing.T, what string) string {
		t.Helper()
		select {
		case b := <-bodies:
			return b
		case <-time.After(3 * time.Second):
			t.Fatalf("no ntfy notification received for %s", what)
			return ""
		}
	}

	// SSH, one command (not covered by an allow rule, so it is an approval
	// request, not a pre-approved FYI).
	sshPost(t, h, token, "uptime && df -h", 600, "check load")
	if b := waitBody(t, "ssh command"); b != "assistant wants to run a command on web1 as deploy for 10 min: \"uptime && df -h\"\nReason: check load" {
		t.Errorf("ssh command body = %q", b)
	}

	// SSH, full shell.
	sshPost(t, h, token, "", 600, "debug")
	if b := waitBody(t, "ssh full shell"); b != "assistant wants a full shell on web1 as deploy for 10 min\nReason: debug" {
		t.Errorf("ssh full shell body = %q", b)
	}

	// SSH pre-approved FYI: the sentence uses "was allowed to" in place of
	// "wants to", keeps the existing (rule X) suffix, and carries no reason
	// (empty reason → no Reason line).
	sshPost(t, h, token, "uptime", 600, "check load")
	if b := waitBody(t, "pre-approved FYI"); b != "assistant was allowed to run a command on web1 as deploy for 10 min: \"uptime\" (rule web-status)" {
		t.Errorf("pre-approved FYI body = %q", b)
	}
}

// ntfyHostOf returns the host part of an ntfy endpoint URL.
func ntfyHostOf(t *testing.T, u string) string {
	t.Helper()
	parsed, err := url.Parse(u)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Host
}

// sshPost posts an SSH request body and fails if it does not return 201.
func sshPost(t *testing.T, h http.Handler, token, command string, ttlSeconds int, reason string) {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{
		"host":        "web1",
		"login":       "deploy",
		"public_key":  newAgentPubLine(t),
		"ttl_seconds": ttlSeconds,
		"command":     command,
		"reason":      reason,
	})
	req := httptest.NewRequest("POST", "/api/requests", strings.NewReader(string(raw)))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 201 {
		t.Fatalf("ssh create: %d %s", rec.Code, rec.Body.String())
	}
}

// chanWriter sends each log write to a channel; a write that finds the
// channel full is dropped, so the logger never blocks the server.
type chanWriter chan string

func (c chanWriter) Write(p []byte) (int, error) {
	select {
	case c <- string(p):
	default:
	}
	return len(p), nil
}
