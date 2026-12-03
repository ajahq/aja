package server_test

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/grant"
)

// opsGet makes an unauthenticated GET and returns the recorder.
func opsGet(h http.Handler, path, remote, bearer string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", path, nil)
	if remote != "" {
		req.RemoteAddr = remote
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// metricValue returns the value of one sample line ("name{labels}") in a
// metrics body, or "" when it is absent.
func metricValue(body, sample string) string {
	for _, line := range strings.Split(body, "\n") {
		if v, ok := strings.CutPrefix(line, sample+" "); ok {
			return v
		}
	}
	return ""
}

func TestHealthzAndReadyzWhenReady(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	for _, path := range []string{"/healthz", "/readyz"} {
		rec := opsGet(h, path, "", "")
		if rec.Code != 200 {
			t.Fatalf("%s: status %d body %s", path, rec.Code, rec.Body)
		}
		if rec.Header().Get("Location") != "" {
			t.Errorf("%s redirects to %s", path, rec.Header().Get("Location"))
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Content-Security-Policy") == "" {
			t.Errorf("%s: the security headers are missing: %v", path, rec.Header())
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["status"] != "ok" || len(body) != 1 {
			t.Errorf("%s: body = %s", path, rec.Body)
		}
	}
	// Not rate limited: many calls from one address all answer.
	for i := 0; i < 300; i++ {
		if rec := opsGet(h, "/readyz", "192.0.2.77:1000", ""); rec.Code != 200 {
			t.Fatalf("call %d: status %d", i, rec.Code)
		}
	}
}

func TestReadyzNotReadyWhenStateDirOrAuditLogBroken(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.Mkdir(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	env := setupServerInDir(t, dir, func(cfg map[string]any) {
		cfg["state_file"] = filepath.Join(stateDir, "state.json")
	})
	h := env.srv.Routes()
	// The filesystem checks are cached for five seconds, so the clock moves
	// past that between the changes.
	now := time.Now()
	env.srv.SetNow(func() time.Time { return now })
	if rec := opsGet(h, "/readyz", "", ""); rec.Code != 200 {
		t.Fatalf("ready server: %d %s", rec.Code, rec.Body)
	}
	now = now.Add(10 * time.Second)

	// The state directory goes away: not ready, but still alive.
	if err := os.RemoveAll(stateDir); err != nil {
		t.Fatal(err)
	}
	rec := opsGet(h, "/readyz", "", "")
	if rec.Code != 503 {
		t.Fatalf("no state dir: status %d body %s", rec.Code, rec.Body)
	}
	var body struct {
		Status  string   `json:"status"`
		Reasons []string `json:"reasons"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Status != "not_ready" || len(body.Reasons) != 1 || body.Reasons[0] != "state_dir_not_writable" {
		t.Errorf("body = %s", rec.Body)
	}
	if strings.Contains(rec.Body.String(), dir) {
		t.Errorf("the body names a path: %s", rec.Body)
	}
	if rec := opsGet(h, "/healthz", "", ""); rec.Code != 200 {
		t.Errorf("healthz while not ready: %d", rec.Code)
	}

	// The state directory is back, the audit log is a directory.
	if err := os.Mkdir(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(env.auditFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(env.auditFile, 0700); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Second)
	rec = opsGet(h, "/readyz", "", "")
	if rec.Code != 503 || !strings.Contains(rec.Body.String(), "audit_log_not_writable") {
		t.Errorf("audit log broken: %d %s", rec.Code, rec.Body)
	}
	// Restore the audit path so the cleanup can stop the server.
	_ = os.Remove(env.auditFile)
}

func TestMetricsDisabledIs404(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	if rec := opsGet(h, "/metrics", "", ""); rec.Code != 404 {
		t.Fatalf("status %d, want 404", rec.Code)
	}
}

func TestMetricsAccessControl(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "metrics_token")
	if err := os.WriteFile(tokenFile, []byte("scrape-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	env := setupServerInDir(t, dir, func(cfg map[string]any) {
		cfg["metrics"] = map[string]any{
			"enabled":    true,
			"allow_from": []string{"192.0.2.0/24"},
			"token_file": tokenFile,
		}
	})
	h := env.srv.Routes()

	if rec := opsGet(h, "/metrics", "198.51.100.5:1", "scrape-secret"); rec.Code != 403 {
		t.Errorf("wrong source: %d, want 403", rec.Code)
	}
	if rec := opsGet(h, "/metrics", "192.0.2.9:1", ""); rec.Code != 403 {
		t.Errorf("no token: %d, want 403", rec.Code)
	}
	if rec := opsGet(h, "/metrics", "192.0.2.9:1", "wrong"); rec.Code != 403 {
		t.Errorf("wrong token: %d, want 403", rec.Code)
	}
	rec := opsGet(h, "/metrics", "192.0.2.9:1", "scrape-secret")
	if rec.Code != 200 {
		t.Fatalf("right source and token: %d %s", rec.Code, rec.Body)
	}
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
		t.Errorf("content type %q", rec.Header().Get("Content-Type"))
	}
	body := rec.Body.String()
	for _, want := range []string{"# TYPE aja_requests_created_total counter", "aja_build_info{version=", "aja_process_start_time_seconds ", "aja_pools_open 0"} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %q:\n%s", want, body)
		}
	}
	// A token file that others can read is refused at the scrape too.
	if err := os.Chmod(tokenFile, 0644); err != nil {
		t.Fatal(err)
	}
	if rec := opsGet(h, "/metrics", "192.0.2.9:1", "scrape-secret"); rec.Code != 403 {
		t.Errorf("open token file: %d, want 403", rec.Code)
	}
}

func TestMetricsCountersMove(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, func(cfg map[string]any) {
		cfg["metrics"] = map[string]any{"enabled": true, "allow_from": []string{"192.0.2.0/24"}}
	})
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-metrics")
	scrape := func() string {
		rec := opsGet(h, "/metrics", "192.0.2.9:1", "")
		if rec.Code != 200 {
			t.Fatalf("scrape: %d %s", rec.Code, rec.Body)
		}
		return rec.Body.String()
	}

	before := scrape()
	if v := metricValue(before, `aja_agents{state="active"}`); v != "2" {
		t.Errorf("active agents = %q, want 2", v)
	}

	// One request, approved.
	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	mid := scrape()
	if v := metricValue(mid, `aja_requests_created_total{kind="ssh"}`); v != "1" {
		t.Errorf("created = %q, want 1", v)
	}
	if v := metricValue(mid, `aja_requests_open{kind="ssh",state="pending"}`); v != "1" {
		t.Errorf("open pending = %q, want 1", v)
	}
	grantBytes, _ := getGrant(t, env, h, id)
	if code, out := postAssertion(t, env, h, id, "/approve", buildAssertion(t, reg, "cred-metrics", grantBytes)); code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}

	// One request, denied.
	code, out = createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create 2: %d %v", code, out)
	}
	id2, _ := out["id"].(string)
	g2, _ := getGrant(t, env, h, id2)
	d := sha256.Sum256(g2)
	if code, out := postAssertion(t, env, h, id2, "/deny", buildAssertionChallenge(t, reg, "cred-metrics", grant.DenyChallenge(d[:]))); code != 200 {
		t.Fatalf("deny: %d %v", code, out)
	}

	after := scrape()
	checks := map[string]string{
		`aja_requests_created_total{kind="ssh"}`:              "2",
		`aja_decisions_total{kind="ssh",decision="approved"}`: "1",
		`aja_decisions_total{kind="ssh",decision="denied"}`:   "1",
		`aja_access_issued_total{kind="ssh"}`:                 "1",
		`aja_requests_open{kind="ssh",state="pending"}`:       "0",
	}
	for sample, want := range checks {
		if v := metricValue(after, sample); v != want {
			t.Errorf("%s = %q, want %q\n%s", sample, v, want, after)
		}
	}
	if v := metricValue(after, `aja_http_requests_total{code_class="2xx"}`); v == "" || v == "0" {
		t.Errorf("no 2xx requests counted:\n%s", after)
	}
	// No agent name, host or address is ever a label.
	for _, secret := range []string{"assistant", "worker", "web1", "192.0.2"} {
		if strings.Contains(after, secret) {
			t.Errorf("metrics contain %q:\n%s", secret, after)
		}
	}
}

// opsGetXFF is opsGet with an X-Forwarded-For header.
func opsGetXFF(h http.Handler, path, remote, xff string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", path, nil)
	req.RemoteAddr = remote
	req.Header.Set("X-Forwarded-For", xff)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// allow_from is matched against the TCP peer only: a peer that is a trusted
// proxy cannot get in with a forged X-Forwarded-For.
func TestMetricsAllowFromIgnoresForwardedFor(t *testing.T) {
	t.Parallel()
	env := setupServerInDir(t, t.TempDir(), func(cfg map[string]any) {
		cfg["trusted_proxies"] = []string{"10.42.0.0/16"}
		cfg["metrics"] = map[string]any{"enabled": true, "allow_from": []string{"192.0.2.9"}}
	})
	h := env.srv.Routes()
	// A pod in trusted_proxies claims to be the allowed scraper.
	if rec := opsGetXFF(h, "/metrics", "10.42.1.5:4000", "192.0.2.9"); rec.Code != 403 {
		t.Errorf("forged XFF from a trusted proxy: %d, want 403", rec.Code)
	}
	// A direct, allowed peer passes, with or without a header.
	if rec := opsGetXFF(h, "/metrics", "192.0.2.9:4000", "203.0.113.1"); rec.Code != 200 {
		t.Errorf("direct allowed peer: %d, want 200", rec.Code)
	}
}

func TestReadyzFilesystemChecksAreCachedForTenSeconds(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.Mkdir(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	env := setupServerInDir(t, dir, func(cfg map[string]any) {
		cfg["state_file"] = filepath.Join(stateDir, "state.json")
	})
	h := env.srv.Routes()
	now := time.Now()
	env.srv.SetNow(func() time.Time { return now })
	if rec := opsGet(h, "/readyz", "", ""); rec.Code != 200 {
		t.Fatalf("ready: %d", rec.Code)
	}
	if err := os.RemoveAll(stateDir); err != nil {
		t.Fatal(err)
	}
	// Within ten seconds the earlier answer is reused.
	now = now.Add(9 * time.Second)
	if rec := opsGet(h, "/readyz", "", ""); rec.Code != 200 {
		t.Errorf("inside the cache window: %d, want 200 (cached)", rec.Code)
	}
	// After ten seconds the failure shows.
	now = now.Add(2 * time.Second)
	if rec := opsGet(h, "/readyz", "", ""); rec.Code != 503 {
		t.Errorf("after the cache window: %d, want 503", rec.Code)
	}
}
