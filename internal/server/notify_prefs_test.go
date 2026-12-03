// Per-person ntfy channel — storage and API tests.

package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"github.com/ajahq/aja/internal/server"
)

const (
	notifyAllowedHost = "ntfy.example.com"
	notifyToken       = "s3cret-tok3n"
)

// notifyEnv builds a server with NTFY.allowed_hosts set and signs in with a
// fresh passkey (the passkey file is on disk, so the same passkey can sign
// in again after a restart from the same dir).
func notifyEnv(t *testing.T) (*testEnv, string, *softPasskey) {
	t.Helper()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, func(cfg map[string]any) {
		cfg["ntfy"] = map[string]any{
			"allowed_hosts": []string{notifyAllowedHost, "OTHER.example.com"},
		}
	})
	reg := registerSoftPasskey(t, env, env.srv.Routes(), "ntfy-cred-_-")
	cookie := signinSoftPasskey(t, env, env.srv.Routes(), reg)
	return env, cookie, reg
}

// notifyReq runs one request against the notifications API with the session
// cookie ("" for no session) and returns the status and decoded body.
func notifyReq(t *testing.T, env *testEnv, method, path, cookie string, body any) (int, map[string]any) {
	t.Helper()
	var reader *strings.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = strings.NewReader(string(raw))
	}
	if reader == nil {
		reader = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, reader)
	if cookie != "" {
		req.Header.Set("Cookie", "aja_session="+cookie)
	}
	if method != http.MethodGet {
		req.Header.Set("X-Aja", "1")
	}
	rec := httptest.NewRecorder()
	env.srv.Routes().ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

func notifyNTFY(t *testing.T, out map[string]any) map[string]any {
	t.Helper()
	ntfy, ok := out["ntfy"].(map[string]any)
	if !ok && out["ntfy"] != nil {
		t.Fatalf("ntfy: not an object: %v", out["ntfy"])
	}
	return ntfy
}

// TestNotifyGetWithoutSession: GET without a session is 401.
func TestNotifyGetWithoutSession(t *testing.T) {
	env, _, _ := notifyEnv(t)
	code, out := notifyReq(t, env, "GET", "/api/me/notifications", "", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("GET without session: status = %d, want 401 (%v)", code, out)
	}
}

// TestNotifyGetNoPref: GET with a session and no pref returns ntfy null and
// the allowed hosts (lower-cased).
func TestNotifyGetNoPref(t *testing.T) {
	env, cookie, _ := notifyEnv(t)
	code, out := notifyReq(t, env, "GET", "/api/me/notifications", cookie, nil)
	if code != http.StatusOK {
		t.Fatalf("GET: status = %d, want 200 (%v)", code, out)
	}
	if out["ntfy"] != nil {
		t.Fatalf("GET: ntfy = %v, want null", out["ntfy"])
	}
	hosts, ok := out["allowed_hosts"].([]any)
	if !ok {
		t.Fatalf("GET: allowed_hosts = %v, want a list", out["allowed_hosts"])
	}
	if len(hosts) != 2 || hosts[0] != "ntfy.example.com" || hosts[1] != "other.example.com" {
		t.Fatalf("GET: allowed_hosts = %v, want lower-cased allowed hosts", hosts)
	}
}

// TestNotifyPutThenGet: the happy path stores server/topic/token; the GET
// shows server/topic/has_token:true and no token string anywhere.
func TestNotifyPutThenGet(t *testing.T) {
	env, cookie, _ := notifyEnv(t)
	code, out := notifyReq(t, env, "PUT", "/api/me/notifications", cookie, map[string]any{
		"server": "https://Ntfy.Example.com",
		"topic":  "gracie-ssh",
		"token":  notifyToken,
	})
	if code != http.StatusOK {
		t.Fatalf("PUT: status = %d, want 200 (%v)", code, out)
	}
	ntfy := notifyNTFY(t, out)
	if ntfy["server"] != "https://ntfy.example.com" {
		t.Fatalf("PUT: server = %v, want https://ntfy.example.com", ntfy["server"])
	}
	if ntfy["topic"] != "gracie-ssh" {
		t.Fatalf("PUT: topic = %v, want gracie-ssh", ntfy["topic"])
	}
	if ntfy["has_token"] != true {
		t.Fatalf("PUT: has_token = %v, want true", ntfy["has_token"])
	}

	code, out = notifyReq(t, env, "GET", "/api/me/notifications", cookie, nil)
	if code != http.StatusOK {
		t.Fatalf("GET: status = %d, want 200 (%v)", code, out)
	}
	ntfy = notifyNTFY(t, out)
	if ntfy["server"] != "https://ntfy.example.com" || ntfy["topic"] != "gracie-ssh" || ntfy["has_token"] != true {
		t.Fatalf("GET: ntfy = %v, want stored pref with has_token", ntfy)
	}
	body := recBody(t, env, "GET", "/api/me/notifications", cookie)
	if strings.Contains(body, notifyToken) {
		t.Fatalf("GET response contains the token: %s", body)
	}
}

func recBody(t *testing.T, env *testEnv, method, path, cookie string) string {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if cookie != "" {
		req.Header.Set("Cookie", "aja_session="+cookie)
	}
	rec := httptest.NewRecorder()
	env.srv.Routes().ServeHTTP(rec, req)
	return rec.Body.String()
}

// TestNotifyPutStaleSession: a session signed in more than the reauth window
// ago is refused with 403 reauth_required.
func TestNotifyPutStaleSession(t *testing.T) {
	env, cookie, _ := notifyEnv(t)

	now := time.Now()
	env.srv.SetNow(func() time.Time { return now.Add(6 * time.Minute) })

	code, out := notifyReq(t, env, "PUT", "/api/me/notifications", cookie, map[string]any{
		"server": "https://" + notifyAllowedHost,
		"topic":  "gracie-ssh",
	})
	if code != http.StatusForbidden {
		t.Fatalf("PUT stale: status = %d, want 403 (%v)", code, out)
	}
	if out["error"] != "reauth_required" {
		t.Fatalf("PUT stale: error = %v, want reauth_required", out["error"])
	}
}

// TestNotifyPutValidation: each invalid server/topic/token is refused with
// its specific error code, first failure wins.
func TestNotifyPutValidation(t *testing.T) {
	env, cookie, _ := notifyEnv(t)
	cases := []struct {
		name string
		body map[string]any
		want string
	}{
		{"http scheme", map[string]any{"server": "http://ntfy.example.com", "topic": "t"}, "invalid_server"},
		{"userinfo", map[string]any{"server": "https://u:p@ntfy.example.com", "topic": "t"}, "invalid_server"},
		{"path", map[string]any{"server": "https://ntfy.example.com/path", "topic": "t"}, "invalid_server"},
		{"query", map[string]any{"server": "https://ntfy.example.com?x=1", "topic": "t"}, "invalid_server"},
		{"fragment", map[string]any{"server": "https://ntfy.example.com#f", "topic": "t"}, "invalid_server"},
		{"no host", map[string]any{"server": "https://", "topic": "t"}, "invalid_server"},
		{"host not allowed", map[string]any{"server": "https://evil.example.com", "topic": "t"}, "server_not_allowed"},
		{"topic slash", map[string]any{"server": "https://" + notifyAllowedHost, "topic": "a/b"}, "invalid_topic"},
		{"topic 65 chars", map[string]any{"server": "https://" + notifyAllowedHost, "topic": strings.Repeat("a", 65)}, "invalid_topic"},
		{"token with space", map[string]any{"server": "https://" + notifyAllowedHost, "topic": "t", "token": "a b"}, "invalid_token"},
		{"token too long", map[string]any{"server": "https://" + notifyAllowedHost, "topic": "t", "token": strings.Repeat("a", 257)}, "invalid_token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, out := notifyReq(t, env, "PUT", "/api/me/notifications", cookie, tc.body)
			if code != http.StatusBadRequest {
				t.Fatalf("PUT %s: status = %d, want 400 (%v)", tc.name, code, out)
			}
			if out["error"] != tc.want {
				t.Fatalf("PUT %s: error = %v, want %s", tc.name, out["error"], tc.want)
			}
		})
	}

	// No pref was stored by any of the failures.
	code, out := notifyReq(t, env, "GET", "/api/me/notifications", cookie, nil)
	if code != http.StatusOK || out["ntfy"] != nil {
		t.Fatalf("after failures: GET = %d %v, want 200 with ntfy null", code, out)
	}
}

// TestNotifyUnknownField: an unknown field in the PUT body is 400
// bad_request.
func TestNotifyUnknownField(t *testing.T) {
	env, cookie, _ := notifyEnv(t)
	code, out := notifyReq(t, env, "PUT", "/api/me/notifications", cookie, map[string]any{
		"server":  "https://" + notifyAllowedHost,
		"topic":   "t",
		"subject": "x",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("PUT unknown field: status = %d, want 400 (%v)", code, out)
	}
	if out["error"] != "bad_request" {
		t.Fatalf("PUT unknown field: error = %v, want bad_request", out["error"])
	}
}

// TestNotifyKeepToken: keep_token keeps the existing token; an empty token
// without keep_token clears it.
func TestNotifyKeepToken(t *testing.T) {
	env, cookie, _ := notifyEnv(t)

	code, _ := notifyReq(t, env, "PUT", "/api/me/notifications", cookie, map[string]any{
		"server": "https://" + notifyAllowedHost,
		"topic":  "t1",
		"token":  notifyToken,
	})
	if code != http.StatusOK {
		t.Fatalf("PUT with token: %d", code)
	}

	// Empty token + keep_token: the token is kept.
	code, out := notifyReq(t, env, "PUT", "/api/me/notifications", cookie, map[string]any{
		"server":     "https://" + notifyAllowedHost,
		"topic":      "t2",
		"keep_token": true,
	})
	if code != http.StatusOK {
		t.Fatalf("PUT keep_token: %d", code)
	}
	ntfy := notifyNTFY(t, out)
	if ntfy["has_token"] != true {
		t.Fatalf("keep_token: has_token = %v, want true", ntfy["has_token"])
	}

	// Empty token without keep_token: the token is gone.
	code, out = notifyReq(t, env, "PUT", "/api/me/notifications", cookie, map[string]any{
		"server": "https://" + notifyAllowedHost,
		"topic":  "t3",
	})
	if code != http.StatusOK {
		t.Fatalf("PUT clear token: %d", code)
	}
	ntfy = notifyNTFY(t, out)
	if ntfy["has_token"] != false {
		t.Fatalf("clear token: has_token = %v, want false", ntfy["has_token"])
	}
}

// TestNotifyPrefSurvivesRestart: the pref is persisted in the state file and
// reloaded when the server restarts from the same state dir.
func TestNotifyPrefSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	env := setupServerInDir(t, dir, func(cfg map[string]any) {
		cfg["ntfy"] = map[string]any{
			"allowed_hosts": []string{notifyAllowedHost},
		}
	})
	reg := registerSoftPasskey(t, env, env.srv.Routes(), "ntfy-cred-r-_-_-")
	cookie := signinSoftPasskey(t, env, env.srv.Routes(), reg)

	code, _ := notifyReq(t, env, "PUT", "/api/me/notifications", cookie, map[string]any{
		"server": "https://" + notifyAllowedHost,
		"topic":  "gracie-ssh",
		"token":  notifyToken,
	})
	if code != http.StatusOK {
		t.Fatalf("PUT: %d", code)
	}

	// Restart from the same config/state dir.
	c, err := config.Load(filepath.Join(dir, "poc.json"))
	if err != nil {
		t.Fatal(err)
	}
	s2, err := server.New(c)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	h := s2.Routes()
	// Sessions are in-memory: sign in again with the same (disk-stored)
	// passkey.
	cookie2 := signinSoftPasskey(t, env, h, reg)

	req := httptest.NewRequest("GET", "/api/me/notifications", nil)
	req.Header.Set("Cookie", "aja_session="+cookie2)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET after restart: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	ntfy, ok := out["ntfy"].(map[string]any)
	if !ok {
		t.Fatalf("GET after restart: ntfy = %v, want the stored pref", out["ntfy"])
	}
	if ntfy["server"] != "https://"+notifyAllowedHost || ntfy["topic"] != "gracie-ssh" || ntfy["has_token"] != true {
		t.Fatalf("GET after restart: ntfy = %v, want stored pref", ntfy)
	}
}

// TestNotifyDeleteAndAudit: DELETE removes the pref; the audit log has
// notify_set and notify_cleared and never the token (nor the topic or host).
func TestNotifyDeleteAndAudit(t *testing.T) {
	env, cookie, _ := notifyEnv(t)

	code, out := notifyReq(t, env, "PUT", "/api/me/notifications", cookie, map[string]any{
		"server": "https://" + notifyAllowedHost,
		"topic":  "gracie-ssh",
		"token":  notifyToken,
	})
	if code != http.StatusOK {
		t.Fatalf("PUT: %d", code)
	}
	notifyNTFY(t, out)

	code, out = notifyReq(t, env, "DELETE", "/api/me/notifications", cookie, nil)
	if code != http.StatusOK {
		t.Fatalf("DELETE: status = %d, want 200 (%v)", code, out)
	}
	if out["ntfy"] != nil {
		t.Fatalf("DELETE: ntfy = %v, want null", out["ntfy"])
	}
	code, out = notifyReq(t, env, "GET", "/api/me/notifications", cookie, nil)
	if code != http.StatusOK || out["ntfy"] != nil {
		t.Fatalf("GET after DELETE: %d %v, want 200 with ntfy null", code, out)
	}

	raw, err := os.ReadFile(auditPath(t, env))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, `"event":"notify_set"`) {
		t.Fatalf("audit: missing notify_set: %s", text)
	}
	if !strings.Contains(text, `"event":"notify_cleared"`) {
		t.Fatalf("audit: missing notify_cleared: %s", text)
	}
	for _, s := range []string{notifyToken, "gracie-ssh", notifyAllowedHost} {
		if strings.Contains(text, s) {
			t.Fatalf("audit contains %q (must not be audited): %s", s, text)
		}
	}
}

func auditPath(t *testing.T, env *testEnv) string {
	t.Helper()
	// The audit file is at <state dir>/audit.jsonl (same dir as the state
	// file in the test config).
	return filepath.Join(filepath.Dir(env.srv.StateFile()), "audit.jsonl")
}

// TestNotifyPersonsIndependent: person A's PUT does not change person B's
// pref (and B's DELETE does not touch A's).
func TestNotifyPersonsIndependent(t *testing.T) {
	dir := t.TempDir()
	env := setupServerInDir(t, dir, func(cfg map[string]any) {
		cfg["ntfy"] = map[string]any{
			"allowed_hosts": []string{notifyAllowedHost},
		}
	})
	h := env.srv.Routes()

	// Person A: a freshly registered passkey (bootstrap person).
	regA := registerSoftPasskey(t, env, h, "ntfy-cred-a-_-_-")
	cookieA := signinSoftPasskey(t, env, h, regA)

	// Person B ("alice"): create an invite (the bootstrap person is a policy
	// approver) and redeem it with a fresh credential.
	code, out := notifyReq(t, env, "POST", "/api/invites", cookieA, map[string]any{"person": "alice"})
	if code != http.StatusOK {
		t.Fatalf("invite: %d %v", code, out)
	}
	inviteURL, _ := out["url"].(string)
	token := strings.TrimPrefix(inviteURL, testOrigin+"/invite?token=")
	token = strings.TrimPrefix(token, "/invite?token=")

	spki, priv, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	code, out = notifyReq(t, env, "POST", "/api/invites/redeem", "", withAtt(map[string]any{
		"token": token,
		"name":  "alice-phone",
	}, attest(t, env.srv.Routes(), "invite", token, priv, "ntfy-cred-b-_-_-")))
	if code != http.StatusOK {
		t.Fatalf("redeem: %d %v", code, out)
	}
	regB := &softPasskey{spki: spki, credID: "ntfy-cred-b-_-_-", priv: priv}
	cookieB := signinSoftPasskey(t, env, h, regB)

	// A sets a pref; B has none.
	code, _ = notifyReq(t, env, "PUT", "/api/me/notifications", cookieA, map[string]any{
		"server": "https://" + notifyAllowedHost,
		"topic":  "a-topic",
		"token":  notifyToken,
	})
	if code != http.StatusOK {
		t.Fatalf("PUT A: %d", code)
	}
	code, out = notifyReq(t, env, "GET", "/api/me/notifications", cookieB, nil)
	if code != http.StatusOK || out["ntfy"] != nil {
		t.Fatalf("GET B after A's PUT: %d %v, want 200 ntfy null", code, out)
	}

	// B sets a different pref; A's is unchanged.
	code, _ = notifyReq(t, env, "PUT", "/api/me/notifications", cookieB, map[string]any{
		"server": "https://" + notifyAllowedHost,
		"topic":  "b-topic",
	})
	if code != http.StatusOK {
		t.Fatalf("PUT B: %d", code)
	}
	code, out = notifyReq(t, env, "GET", "/api/me/notifications", cookieA, nil)
	ntfyA, ok := out["ntfy"].(map[string]any)
	if code != http.StatusOK || !ok || ntfyA["topic"] != "a-topic" || ntfyA["has_token"] != true {
		t.Fatalf("GET A after B's PUT: %d %v, want A's own pref", code, out)
	}
	code, out = notifyReq(t, env, "GET", "/api/me/notifications", cookieB, nil)
	ntfyB, okB := out["ntfy"].(map[string]any)
	if code != http.StatusOK || !okB || ntfyB["topic"] != "b-topic" || ntfyB["has_token"] != false {
		t.Fatalf("GET B: %d %v, want B's own pref", code, out)
	}

	// B deletes; A's pref survives.
	code, _ = notifyReq(t, env, "DELETE", "/api/me/notifications", cookieB, nil)
	if code != http.StatusOK {
		t.Fatalf("DELETE B: %d", code)
	}
	code, out = notifyReq(t, env, "GET", "/api/me/notifications", cookieA, nil)
	if code != http.StatusOK {
		t.Fatalf("GET A after B's DELETE: %d", code)
	}
	ntfyA, _ = out["ntfy"].(map[string]any)
	if ntfyA["topic"] != "a-topic" || ntfyA["has_token"] != true {
		t.Fatalf("GET A after B's DELETE: %v, want A's own pref", out["ntfy"])
	}
}

// TestNotifyPutNoAjaHeader: PUT without the X-Aja header is 403 csrf (same
// check as POST /api/passkeys).
func TestNotifyPutNoAjaHeader(t *testing.T) {
	env, cookie, _ := notifyEnv(t)

	body, err := json.Marshal(map[string]any{
		"server": "https://" + notifyAllowedHost,
		"topic":  "t",
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("PUT", "/api/me/notifications", strings.NewReader(string(body)))
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	env.srv.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("PUT without X-Aja: status = %d, want 403 (%s)", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["error"] != "csrf" {
		t.Fatalf("PUT without X-Aja: error = %v, want csrf", out["error"])
	}
}

// makeStateDirReadonly chmods the state file's directory to 0500 so that
// writeState (which creates a temp file in that dir) fails, and restores the
// mode after the test.
func makeStateDirReadonly(t *testing.T, env *testEnv) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("running as root; read-only dirs are not enforced")
	}
	dir := filepath.Dir(env.srv.StateFile())
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
}

// TestNotifyDeleteNoAjaHeader: DELETE without the X-Aja header is 403 csrf
// and the pref is still there.
func TestNotifyDeleteNoAjaHeader(t *testing.T) {
	env, cookie, _ := notifyEnv(t)

	code, _ := notifyReq(t, env, "PUT", "/api/me/notifications", cookie, map[string]any{
		"server": "https://" + notifyAllowedHost,
		"topic":  "t",
	})
	if code != http.StatusOK {
		t.Fatalf("PUT: %d", code)
	}

	req := httptest.NewRequest("DELETE", "/api/me/notifications", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	env.srv.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("DELETE without X-Aja: status = %d, want 403 (%s)", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["error"] != "csrf" {
		t.Fatalf("DELETE without X-Aja: error = %v, want csrf", out["error"])
	}

	// The pref is still there.
	code, out = notifyReq(t, env, "GET", "/api/me/notifications", cookie, nil)
	ntfy := notifyNTFY(t, out)
	if code != http.StatusOK || ntfy["topic"] != "t" {
		t.Fatalf("GET after refused DELETE: %d %v, want the stored pref", code, out)
	}
}

// TestNotifyPutWriteFails: with an unwritable state dir a failed PUT returns
// 500 and the in-memory pref is left exactly as it was (overwriting an
// existing pref, and first-time set).
func TestNotifyPutWriteFails(t *testing.T) {
	env, cookie, _ := notifyEnv(t)

	code, _ := notifyReq(t, env, "PUT", "/api/me/notifications", cookie, map[string]any{
		"server": "https://" + notifyAllowedHost,
		"topic":  "orig-topic",
		"token":  notifyToken,
	})
	if code != http.StatusOK {
		t.Fatalf("PUT: %d", code)
	}

	makeStateDirReadonly(t, env)

	code, out := notifyReq(t, env, "PUT", "/api/me/notifications", cookie, map[string]any{
		"server": "https://" + notifyAllowedHost,
		"topic":  "new-topic",
	})
	if code != http.StatusInternalServerError {
		t.Fatalf("PUT (write fails): status = %d, want 500 (%v)", code, out)
	}
	if out["error"] != "internal_error" {
		t.Fatalf("PUT (write fails): error = %v, want internal_error", out["error"])
	}
	code, out = notifyReq(t, env, "GET", "/api/me/notifications", cookie, nil)
	ntfy := notifyNTFY(t, out)
	if code != http.StatusOK || ntfy["server"] != "https://"+notifyAllowedHost || ntfy["topic"] != "orig-topic" || ntfy["has_token"] != true {
		t.Fatalf("GET after failed PUT: %d %v, want the original pref", code, out)
	}
}

// TestNotifyDeleteWriteFails: with an unwritable state dir a failed DELETE
// returns 500 and the in-memory pref is left exactly as it was.
func TestNotifyDeleteWriteFails(t *testing.T) {
	env, cookie, _ := notifyEnv(t)

	code, _ := notifyReq(t, env, "PUT", "/api/me/notifications", cookie, map[string]any{
		"server": "https://" + notifyAllowedHost,
		"topic":  "orig-topic",
		"token":  notifyToken,
	})
	if code != http.StatusOK {
		t.Fatalf("PUT: %d", code)
	}

	makeStateDirReadonly(t, env)

	code, out := notifyReq(t, env, "DELETE", "/api/me/notifications", cookie, nil)
	if code != http.StatusInternalServerError {
		t.Fatalf("DELETE (write fails): status = %d, want 500 (%v)", code, out)
	}
	if out["error"] != "internal_error" {
		t.Fatalf("DELETE (write fails): error = %v, want internal_error", out["error"])
	}
	code, out = notifyReq(t, env, "GET", "/api/me/notifications", cookie, nil)
	ntfy := notifyNTFY(t, out)
	if code != http.StatusOK || ntfy["server"] != "https://"+notifyAllowedHost || ntfy["topic"] != "orig-topic" || ntfy["has_token"] != true {
		t.Fatalf("GET after failed DELETE: %d %v, want the original pref", code, out)
	}
}

// TestNotifyNoNtfyConfig: with no NTFY config at all, allowed_hosts is empty
// and PUT is refused with 400 server_not_allowed.
func TestNotifyNoNtfyConfig(t *testing.T) {
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	reg := registerSoftPasskey(t, env, env.srv.Routes(), "ntfy-cred-none_-")
	cookie := signinSoftPasskey(t, env, env.srv.Routes(), reg)

	code, out := notifyReq(t, env, "GET", "/api/me/notifications", cookie, nil)
	if code != http.StatusOK {
		t.Fatalf("GET: %d %v", code, out)
	}
	if hosts, ok := out["allowed_hosts"].([]any); !ok || len(hosts) != 0 {
		t.Fatalf("GET: allowed_hosts = %v, want empty", out["allowed_hosts"])
	}

	code, out = notifyReq(t, env, "PUT", "/api/me/notifications", cookie, map[string]any{
		"server": "https://ntfy.example.com",
		"topic":  "t",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("PUT: status = %d, want 400 (%v)", code, out)
	}
	if out["error"] != "server_not_allowed" {
		t.Fatalf("PUT: error = %v, want server_not_allowed", out["error"])
	}
}

// keepTokenNotifyPut PUTs /api/me/notifications with the given body.
func keepTokenNotifyPut(t *testing.T, h http.Handler, cookie string, body map[string]any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("PUT", "/api/me/notifications", strings.NewReader(string(raw)))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// keepTokenNTFY extracts the ntfy object from a notifications response.
func keepTokenNTFY(t *testing.T, out map[string]any) map[string]any {
	t.Helper()
	ntf, ok := out["ntfy"].(map[string]any)
	if !ok {
		t.Fatalf("ntfy: not an object: %v", out["ntfy"])
	}
	return ntf
}

// TestNotifyKeepTokenNotCarriedToNewServer reproduces a security issue:
// a personal channel with a stored token on host A is re-pointed at allowed
// host B with keep_token and no token. The old code copied the stored token
// to the new host (which would then receive it as "Authorization: Bearer
// TOKEN"); the fixed code stores the new pref without a token, so the new
// host is configured without any credential.
func TestNotifyKeepTokenNotCarriedToNewServer(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, func(cfg map[string]any) {
		cfg["ntfy"] = map[string]any{
			"allowed_hosts": []string{"a.example.com", "b.example.com"},
		}
	})
	reg := registerSoftPasskey(t, env, env.srv.Routes(), "fix5-cred-_-")
	cookie := signinSoftPasskey(t, env, env.srv.Routes(), reg)
	h := env.srv.Routes()

	// Pref on host A with a token.
	code, out := keepTokenNotifyPut(t, h, cookie, map[string]any{
		"server": "https://a.example.com",
		"topic":  "ops-a",
		"token":  keepTokenValue,
	})
	if code != 200 {
		t.Fatalf("put A: %d %v", code, out)
	}
	ntf := keepTokenNTFY(t, out)
	if ntf["server"] != "https://a.example.com" || ntf["has_token"] != true {
		t.Fatalf("after put A: %+v, want server https://a.example.com has_token true", ntf)
	}

	// Re-point at host B, keeping the token field empty.
	code, out = keepTokenNotifyPut(t, h, cookie, map[string]any{
		"server":     "https://b.example.com",
		"topic":      "ops-a",
		"keep_token": true,
	})
	if code != 200 {
		t.Fatalf("put B: %d %v", code, out)
	}
	ntf = keepTokenNTFY(t, out)
	if ntf["server"] != "https://b.example.com" {
		t.Fatalf("server = %v, want https://b.example.com", ntf["server"])
	}
	if ntf["has_token"] != false {
		t.Fatalf("B has_token = %v, want false (the token belongs to host A and must not follow)", ntf["has_token"])
	}
}

const keepTokenValue = "TOKEN-FIX5-A"
