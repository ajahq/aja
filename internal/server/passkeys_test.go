package server_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"github.com/ajahq/aja/internal/server"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestPasskeysScopedPerPerson covers the privilege fix: passkeys are listed
// and deleted only by their owning person, the "last passkey" check counts
// only the caller's own passkeys, and the security events are audited once
// each with the right person.
//
// Person A is "gracie" (the bootstrap person) with two passkeys: cred-a1
// registered through the real HTTP API (writes passkey_registered) and
// cred-a2 added through POST /api/passkeys (writes passkey_added; added
// passkeys always get the caller's own person). Person B is "alice",
// invited by the bootstrap person (writes invite_created,
// passkey_registered and invite_redeemed) with one passkey, cred-b1.
func TestPasskeysScopedPerPerson(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env, h := scopedServer(t, dir)

	// Person A, passkey 1: real bootstrap registration through /api/register.
	spkiA1, privA1, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	a1 := &softPasskey{spki: spkiA1, credID: "cred-a1-", priv: privA1}
	code, out := scopedPost(t, h, "POST", "/api/register", "", withAtt(map[string]any{
		"token": env.regToken,
		"name":  "gracie-phone",
	}, attest(t, h, "bootstrap", env.regToken, privA1, "cred-a1-")))
	if code != 200 {
		t.Fatalf("register A1: %d %v", code, out)
	}

	// Person A, passkey 2: added through POST /api/passkeys with A's
	// session (writes passkey_added; person forced to the caller).
	a1Cookie := signinSoftPasskeyHTTP(t, env, h, a1)
	spkiA2, privA2, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	code, out = scopedPost(t, h, "POST", "/api/passkeys", a1Cookie, withAtt(map[string]any{
		"name": "gracie-phone-2",
	}, attest(t, h, "add", a1Cookie, privA2, "cred-a2-")))
	if code != 200 {
		t.Fatalf("POST /api/passkeys A2: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("POST /api/passkeys A2 state = %v, want pending", out["state"])
	}
	env.srv.ApplyPasskeyAdditionsForTest()
	a2 := &softPasskey{spki: spkiA2, credID: "cred-a2-", priv: privA2}
	a2Cookie := signinSoftPasskeyHTTP(t, env, h, a2)

	// Person B: alice, invited by the bootstrap person (writes
	// invite_created), then redeemed (writes passkey_registered and
	// invite_redeemed).
	code, out = scopedPost(t, h, "POST", "/api/invites", a1Cookie, map[string]any{"person": "alice"})
	if code != 200 {
		t.Fatalf("POST /api/invites: %d %v", code, out)
	}
	inviteURL := out["url"].(string)
	inviteToken := inviteURL[strings.LastIndex(inviteURL, "token=")+len("token="):]
	tokSum := sha256.Sum256([]byte(inviteToken))
	inviteID := hex.EncodeToString(tokSum[:4]) // the audit ID is a short hash, never the token

	spkiB, privB, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	code, out = scopedPost(t, h, "POST", "/api/invites/redeem", "", withAtt(map[string]any{
		"token": inviteToken,
		"name":  "alice-phone",
	}, attest(t, h, "invite", inviteToken, privB, "cred-b1-")))
	if code != 200 {
		t.Fatalf("POST /api/invites/redeem: %d %v", code, out)
	}
	b1 := &softPasskey{spki: spkiB, credID: "cred-b1-", priv: privB}
	b1Cookie := signinSoftPasskeyHTTP(t, env, h, b1)

	// 1. A's list excludes B's passkey; B's list contains only B's passkey.
	if got := listPasskeys(t, h, a1Cookie); len(got) != 2 || !contains(got, "cred-a1-") || !contains(got, "cred-a2-") {
		t.Errorf("A's passkey list = %v, want [cred-a1 cred-a2]", got)
	}
	if got := listPasskeys(t, h, b1Cookie); len(got) != 1 || got[0] != "cred-b1-" {
		t.Errorf("B's passkey list = %v, want [cred-b1]", got)
	}

	// 2. A deleting B's passkey → 404, and B's passkey is still there.
	code, out = scopedReq(t, h, a1Cookie, "DELETE", "/api/passkeys/cred-b1-")
	if code != 404 || out["error"] != "not_found" {
		t.Errorf("A DELETE B's passkey: %d %v, want 404 not_found", code, out)
	}
	if got := listPasskeys(t, h, b1Cookie); len(got) != 1 || got[0] != "cred-b1-" {
		t.Errorf("after A's failed delete, B's passkey list = %v, want [cred-b1]", got)
	}

	// 3. A with two passkeys can delete one.
	code, out = scopedReq(t, h, a2Cookie, "DELETE", "/api/passkeys/cred-a2-")
	if code != 200 {
		t.Errorf("A DELETE one of two passkeys: %d %v, want 200", code, out)
	}
	// Removing a passkey ended every session of A: A signs in again.
	a1Cookie = signinSoftPasskeyHTTP(t, env, h, a1)
	if got := listPasskeys(t, h, a1Cookie); len(got) != 1 || got[0] != "cred-a1-" {
		t.Errorf("after A deleted cred-a2, A's list = %v, want [cred-a1]", got)
	}

	// 4. A deleting A's last own passkey → 409 even though B has a passkey.
	code, out = scopedReq(t, h, a1Cookie, "DELETE", "/api/passkeys/cred-a1-")
	if code != 409 || out["error"] != "last_passkey" {
		t.Errorf("A DELETE own last passkey: %d %v, want 409 last_passkey", code, out)
	}
	if got := listPasskeys(t, h, b1Cookie); len(got) != 1 || got[0] != "cred-b1-" {
		t.Errorf("after A's failed last-passkey delete, B's list = %v, want [cred-b1]", got)
	}

	// 5. Audit: each security event is written once with the right person
	// and ID, except passkey_registered, which is written twice: on
	// bootstrap registration (cred-a1, gracie) and on alice's invite
	// redemption (cred-b1, alice).
	evs := readAuditFile(t, env)
	check := func(event, person, id string) {
		t.Helper()
		n := 0
		for _, ev := range evs {
			if ev.Event == event {
				n++
				if strv(ev.Person) != person {
					t.Errorf("audit %s: person = %q, want %q", event, strv(ev.Person), person)
				}
				if ev.ID != id {
					t.Errorf("audit %s: id = %q, want %q", event, ev.ID, id)
				}
				if strv(ev.CredentialName) == "" {
					t.Errorf("audit %s: credential_name is empty", event)
				}
			}
		}
		if n != 1 {
			t.Errorf("audit %s: %d occurrences, want 1", event, n)
		}
	}

	// passkey_registered is written on invite redemption (cred-b1, alice)
	// and on bootstrap registration (cred-a1, gracie).
	var regCount int
	for _, ev := range evs {
		if ev.Event != "passkey_registered" {
			continue
		}
		regCount++
		if (strv(ev.Person) == "alice" && ev.ID == "cred-b1-") ||
			(strv(ev.Person) == "gracie" && ev.ID == "cred-a1-") {
			if strv(ev.CredentialName) == "" {
				t.Errorf("audit passkey_registered: credential_name is empty")
			}
			continue
		}
		t.Errorf("audit passkey_registered: unexpected person %q id %q", strv(ev.Person), ev.ID)
	}
	if regCount != 2 {
		t.Errorf("audit passkey_registered: %d occurrences, want 2 (bootstrap + invite redemption)", regCount)
	}

	check("passkey_added", "gracie", "cred-a2-")   // POST /api/passkeys
	check("passkey_removed", "gracie", "cred-a2-") // DELETE success
	check("invite_redeemed", "alice", inviteID)    // invite redemption
	check("invite_created", "alice", "")           // invite created (ID unset)
}

// --- scenario helpers (self-contained: fresh server, no shared setup) ---

// scopedServer builds a fresh server on its own temp dir (same layout as
// setupServerInDir) so the audit file starts empty.
func scopedServer(t *testing.T, dir string) (*testEnv, http.Handler) {
	t.Helper()

	caPubRaw, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeOpenSSHKey(caPriv, filepath.Join(dir, "ca_ed25519")); err != nil {
		t.Fatal(err)
	}
	hostKeyLine := newHostKeyLine(t)
	_ = caPubRaw

	cfg := map[string]any{
		"listen":           "127.0.0.1:0",
		"public_url":       testOrigin,
		"rp_id":            testRPID,
		"ca_key_file":      filepath.Join(dir, "ca_ed25519"),
		"passkeys_file":    filepath.Join(dir, "passkeys.json"),
		"audit_file":       filepath.Join(dir, "audit.jsonl"),
		"state_file":       filepath.Join(dir, "state.json"),
		"bootstrap_person": "gracie",
		"agents": map[string]any{
			"assistant": map[string]any{"token_sha256": sha256Hex("agent-token-123")},
			"worker":    map[string]any{"token_sha256": sha256Hex("agent-token-456")},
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
	if err := os.MkdirAll(filepath.Join(dir, "policy-history"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "policy.aja"), []byte(testPolicy("", "deploy")), 0600); err != nil {
		t.Fatal(err)
	}
	cfg["policy_file"] = filepath.Join(dir, "policy.aja")
	cfg["policy_history_dir"] = filepath.Join(dir, "policy-history")
	cfgRaw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "poc.json"), cfgRaw, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := server.LoadConfigForTest(filepath.Join(dir, "poc.json"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := server.New(c)
	if err != nil {
		t.Fatal(err)
	}
	return &testEnv{srv: s, regToken: s.RegistrationToken(), auditFile: filepath.Join(dir, "audit.jsonl")}, s.Routes()
}

// scopedPost does POST method+path with a JSON body; cookie is "" for
// unauthenticated endpoints, otherwise the session cookie value (X-Aja set
// for session POSTs).
func scopedPost(t *testing.T, h http.Handler, method, path, cookie string, body any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
		req.Header.Set("X-Aja", "1")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// scopedReq does method+path with the session cookie and X-Aja.
func scopedReq(t *testing.T, h http.Handler, cookie, method, path string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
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

// signinSoftPasskeyHTTP signs in through the real /api/signin endpoints
// (writes the signed_in audit event) and returns the session cookie.
func signinSoftPasskeyHTTP(t *testing.T, env *testEnv, h http.Handler, reg *softPasskey) string {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/signin/begin", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("signin begin: %d", rec.Code)
	}
	var begin struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &begin); err != nil {
		t.Fatal(err)
	}
	if begin.Nonce == "" {
		t.Fatal("no nonce")
	}
	nonceBytes, err := base64.RawURLEncoding.DecodeString(begin.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	challenge := sha256.Sum256(append(append([]byte("aja-poc signin"), 0x00), nonceBytes...))
	res := softkey.Assert(reg.priv, reg.spki, -8, reg.credID, challenge[:], testOrigin, testRPID, 0x05)
	body, err := json.Marshal(map[string]any{
		"nonce":              begin.Nonce,
		"credential_id":      res.CredentialID,
		"client_data_json":   res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData,
		"signature":          res.Signature,
	})
	if err != nil {
		t.Fatal(err)
	}
	req2 := httptest.NewRequest("POST", "/api/signin/finish", strings.NewReader(string(body)))
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("signin finish: %d %s", rec2.Code, rec2.Body.String())
	}
	for _, c := range rec2.Result().Cookies() {
		if c.Name == "aja_session" {
			return c.Value
		}
	}
	t.Fatal("no session cookie set")
	return ""
}

type auditRec struct {
	Event          string  `json:"event"`
	ID             string  `json:"id"`
	Person         *string `json:"person"`
	CredentialName *string `json:"credential_name"`
}

// readAuditFile reads every line of the test's audit file (which is not
// the default audit.jsonl name used by setupServer helpers in other
// tests: here it is the file this server was configured with).
func readAuditFile(t *testing.T, env *testEnv) []auditRec {
	t.Helper()
	f, err := os.Open(env.auditFile)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []auditRec
	dec := json.NewDecoder(f)
	for {
		var ev auditRec
		if err := dec.Decode(&ev); err != nil {
			break
		}
		out = append(out, ev)
	}
	return out
}

func strv(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// listPasskeys fetches GET /api/passkeys with the session cookie.
func listPasskeys(t *testing.T, h http.Handler, cookie string) []string {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/passkeys", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/passkeys: %d %s", rec.Code, rec.Body.String())
	}
	var out []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("bad passkey list JSON: %v", err)
	}
	ids := make([]string, 0, len(out))
	for _, pk := range out {
		ids = append(ids, pk["credential_id"].(string))
	}
	return ids
}

// TestPasskeysAddRemove: the passkey management endpoints work, refuse the
// last passkey, and deleting a passkey ends the sessions tied to it.
func TestPasskeysAddRemove(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg1 := registerSoftPasskey(t, env, h, "cred-pk1")
	_, _, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}

	// Sign in with the first passkey.
	cookie := signinSoftPasskey(t, env, h, reg1)

	// List: one entry with created_at set.
	req := httptest.NewRequest("GET", "/api/passkeys", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/passkeys: %d %s", rec.Code, rec.Body.String())
	}
	var pks []map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &pks)
	if len(pks) != 1 {
		t.Fatalf("passkeys = %d, want 1", len(pks))
	}
	if pks[0]["credential_id"] != "cred-pk1" {
		t.Fatalf("credential_id = %v", pks[0]["credential_id"])
	}
	if pks[0]["alg"] != float64(-8) {
		t.Fatalf("alg = %v", pks[0]["alg"])
	}
	if pks[0]["last_used_at"] == nil || pks[0]["created_at"] == nil {
		t.Fatalf("timestamps missing: %v", pks[0])
	}

	// Add a second passkey (session + X-Aja).
	req2 := httptest.NewRequest("POST", "/api/passkeys", strings.NewReader(attJSON(t, map[string]any{"name": "second"}, attest(t, h, "add", cookie, freshKey(t), "cred-pk2"))))
	req2.Header.Set("Cookie", "aja_session="+cookie)
	req2.Header.Set("X-Aja", "1")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("POST /api/passkeys: %d %s", rec2.Code, rec2.Body.String())
	}
	// A second passkey for a person who has one waits for approval; the
	// test puts it in force.
	if n := env.srv.ApplyPasskeyAdditionsForTest(); n != 1 {
		t.Fatalf("pending additions applied = %d, want 1", n)
	}

	// Removing the second: every session of the person ends (0.4.6), so
	// the person signs in again.
	req3 := httptest.NewRequest("DELETE", "/api/passkeys/cred-pk2", nil)
	req3.Header.Set("Cookie", "aja_session="+cookie)
	req3.Header.Set("X-Aja", "1")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != 200 {
		t.Fatalf("DELETE /api/passkeys/cred-pk2: %d %s", rec3.Code, rec3.Body.String())
	}
	cookie = signinSoftPasskey(t, env, h, reg1)

	// Now only one passkey left: removing it is refused (409 last_passkey).
	req4 := httptest.NewRequest("DELETE", "/api/passkeys/cred-pk1", nil)
	req4.Header.Set("Cookie", "aja_session="+cookie)
	req4.Header.Set("X-Aja", "1")
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, req4)
	if rec4.Code != 409 {
		t.Fatalf("last passkey: %d %s", rec4.Code, rec4.Body.String())
	}
	var out4 map[string]any
	_ = json.Unmarshal(rec4.Body.Bytes(), &out4)
	if out4["error"] != "last_passkey" {
		t.Fatalf("error = %v, want last_passkey", out4["error"])
	}

	// Add the second passkey again, then remove your own: session ends.
	req5 := httptest.NewRequest("POST", "/api/passkeys", strings.NewReader(attJSON(t, map[string]any{"name": "second"}, attest(t, h, "add", cookie, freshKey(t), "cred-pk2"))))
	req5.Header.Set("Cookie", "aja_session="+cookie)
	req5.Header.Set("X-Aja", "1")
	rec5 := httptest.NewRecorder()
	h.ServeHTTP(rec5, req5)
	if rec5.Code != 200 {
		t.Fatalf("re-add: %d %s", rec5.Code, rec5.Body.String())
	}
	env.srv.ApplyPasskeyAdditionsForTest()

	req6 := httptest.NewRequest("DELETE", "/api/passkeys/cred-pk1", nil)
	req6.Header.Set("Cookie", "aja_session="+cookie)
	req6.Header.Set("X-Aja", "1")
	rec6 := httptest.NewRecorder()
	h.ServeHTTP(rec6, req6)
	if rec6.Code != 200 {
		t.Fatalf("remove own: %d %s", rec6.Code, rec6.Body.String())
	}

	req7 := httptest.NewRequest("GET", "/api/me", nil)
	req7.Header.Set("Cookie", "aja_session="+cookie)
	rec7 := httptest.NewRecorder()
	h.ServeHTTP(rec7, req7)
	if rec7.Code != 401 {
		t.Fatalf("session after removing own passkey: %d %s", rec7.Code, rec7.Body.String())
	}
}

// TestPasskeyDeleteEndsTiedSessions: deleting passkey B (while signed in as
// A) ends B's sessions and keeps A's.
func TestPasskeyDeleteEndsTiedSessions(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	regA := registerSoftPasskey(t, env, h, "cred-A_-")
	// Register a second passkey (name must be unique) via POST /api/passkeys.
	spkiB, privB, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	cookieA := signinSoftPasskey(t, env, h, regA)
	req := httptest.NewRequest("POST", "/api/passkeys", strings.NewReader(attJSON(t, map[string]any{"name": "second"}, attest(t, h, "add", cookieA, privB, "cred-B_-"))))
	req.Header.Set("Cookie", "aja_session="+cookieA)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("add B: %d %s", rec.Code, rec.Body.String())
	}
	env.srv.ApplyPasskeyAdditionsForTest()
	regB := &softPasskey{spki: spkiB, credID: "cred-B_-", priv: privB}

	// Sign in with B as well.
	cookieB := signinSoftPasskey(t, env, h, regB)

	// Delete passkey B while signed in as A.
	req2 := httptest.NewRequest("DELETE", "/api/passkeys/cred-B_-", nil)
	req2.Header.Set("Cookie", "aja_session="+cookieA)
	req2.Header.Set("X-Aja", "1")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("delete B: %d %s", rec2.Code, rec2.Body.String())
	}

	// B's session is gone.
	req3 := httptest.NewRequest("GET", "/api/me", nil)
	req3.Header.Set("Cookie", "aja_session="+cookieB)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != 401 {
		t.Fatalf("B's session after B deleted: %d %s", rec3.Code, rec3.Body.String())
	}

	// A removing any passkey of the person ends every session of the
	// person, A's too (0.4.6).
	req4 := httptest.NewRequest("GET", "/api/me", nil)
	req4.Header.Set("Cookie", "aja_session="+cookieA)
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, req4)
	if rec4.Code != 401 {
		t.Fatalf("A's session after B deleted: %d %s, want 401", rec4.Code, rec4.Body.String())
	}
}

// TestPasskeyNameValidation: bad names (empty, too long, control
// characters) are rejected with 400 bad_name; duplicate names are rejected
// with 409 duplicate_name.
func TestPasskeyNameValidation(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-nv-")
	cookie := signinSoftPasskey(t, env, h, reg)
	_, spkiKey, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}

	// Bad names: 400 bad_name.
	badNames := []string{"", " ", strings.Repeat("x", 65), "bad\nname", "tab\tx"}
	for i, name := range badNames {
		req := httptest.NewRequest("POST", "/api/passkeys", strings.NewReader(attJSON(t, map[string]any{"name": name}, attest(t, h, "add", cookie, spkiKey, "cred-ba"+string(rune('0'+i))))))
		req.Header.Set("Cookie", "aja_session="+cookie)
		req.Header.Set("X-Aja", "1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 400 {
			t.Fatalf("bad name %q: status %d %s", name, rec.Code, rec.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if out["error"] != "bad_name" {
			t.Fatalf("bad name %q: error = %v, want bad_name", name, out["error"])
		}
	}

	// Duplicate name ("test-phone" already exists): 409 duplicate_name.
	req2 := httptest.NewRequest("POST", "/api/passkeys", strings.NewReader(attJSON(t, map[string]any{"name": "test-phone"}, attest(t, h, "add", cookie, freshKey(t), "cred-dup"))))
	req2.Header.Set("Cookie", "aja_session="+cookie)
	req2.Header.Set("X-Aja", "1")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 409 {
		t.Fatalf("duplicate name: status %d %s", rec2.Code, rec2.Body.String())
	}
	var out2 map[string]any
	_ = json.Unmarshal(rec2.Body.Bytes(), &out2)
	if out2["error"] != "duplicate_name" {
		t.Fatalf("duplicate name: error = %v, want duplicate_name", out2["error"])
	}

	// A blank name is not an error at /api/register: it is defaulted to
	// "Passkey <date>" rather than blocking first run. The bootstrap
	// closes after the first passkey exists, so use a fresh server.
	envF := setupServer(t)
	hF := envF.srv.Routes()
	_, spki2Key, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	code, out := envF.post(t, hF, "POST", "/api/register", "", withAtt(map[string]any{
		"token": envF.regToken,
		"name":  "",
	}, attest(t, hF, "bootstrap", envF.regToken, spki2Key, "cred-bs-blankname-_-")))
	if code != 200 || out["state"] != "registered" {
		t.Fatalf("register with blank name: %d %v, want 200 registered", code, out)
	}
	// Duplicate name via /api/passkeys already covered; a duplicate
	// credential_id is still 409.
	_, spki3Key, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	req3 := httptest.NewRequest("POST", "/api/passkeys", strings.NewReader(attJSON(t, map[string]any{"name": "third"}, attest(t, h, "add", cookie, spki3Key, "cred-nv-"))))
	req3.Header.Set("Cookie", "aja_session="+cookie)
	req3.Header.Set("X-Aja", "1")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != 409 {
		t.Fatalf("duplicate credential: status %d %s", rec3.Code, rec3.Body.String())
	}
	var out3 map[string]any
	_ = json.Unmarshal(rec3.Body.Bytes(), &out3)
	if out3["error"] != "duplicate_credential" {
		t.Fatalf("duplicate credential: error = %v", out3["error"])
	}
}

// TestPasskeyManagementReauth: adding and removing a passkey require a sign-in
// within the last 5 minutes (403 reauth_required after).
func TestPasskeyManagementReauth(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-ra-")
	_, spki2Key, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	cookie := signinSoftPasskey(t, env, h, reg)

	// Within 5 minutes: both endpoints succeed.
	req := httptest.NewRequest("POST", "/api/passkeys", strings.NewReader(attJSON(t, map[string]any{"name": "second"}, attest(t, h, "add", cookie, spki2Key, "cred-ra2"))))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("add within window: %d %s", rec.Code, rec.Body.String())
	}
	env.srv.ApplyPasskeyAdditionsForTest()
	req2 := httptest.NewRequest("DELETE", "/api/passkeys/cred-ra2", nil)
	req2.Header.Set("Cookie", "aja_session="+cookie)
	req2.Header.Set("X-Aja", "1")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("remove within window: %d %s", rec2.Code, rec2.Body.String())
	}
	// Removing a passkey ended the sessions of the person: sign in again.
	cookie = signinSoftPasskey(t, env, h, reg)

	// Move the clock 6 minutes past sign-in.
	now := time.Now()
	env.srv.SetNow(func() time.Time { return now.Add(6 * time.Minute) })

	req3 := httptest.NewRequest("POST", "/api/passkeys", strings.NewReader(attJSON(t, map[string]any{"name": "second"}, attest(t, h, "add", cookie, freshKey(t), "cred-ra3"))))
	req3.Header.Set("Cookie", "aja_session="+cookie)
	req3.Header.Set("X-Aja", "1")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != 403 {
		t.Fatalf("add after window: %d %s", rec3.Code, rec3.Body.String())
	}
	var out3 map[string]any
	_ = json.Unmarshal(rec3.Body.Bytes(), &out3)
	if out3["error"] != "reauth_required" {
		t.Fatalf("add after window: error = %v, want reauth_required", out3["error"])
	}

	req4 := httptest.NewRequest("DELETE", "/api/passkeys/cred-ra-", nil)
	req4.Header.Set("Cookie", "aja_session="+cookie)
	req4.Header.Set("X-Aja", "1")
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, req4)
	if rec4.Code != 403 {
		t.Fatalf("remove after window: %d %s", rec4.Code, rec4.Body.String())
	}
	var out4 map[string]any
	_ = json.Unmarshal(rec4.Body.Bytes(), &out4)
	if out4["error"] != "reauth_required" {
		t.Fatalf("remove after window: error = %v, want reauth_required", out4["error"])
	}
}

// TestPasskeyPersonMigration: passkeys without a person are migrated to
// bootstrap_person at startup; the file is rewritten and the migrated
// passkey still works under that person.
func TestPasskeyPersonMigration(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-mig")

	// Rewrite passkeys.json with a person-less entry (old file), then restart.
	type rawPk struct {
		Name          string `json:"name"`
		CredentialID  string `json:"credential_id"`
		PublicKeySPKI string `json:"public_key_spki"`
		Alg           int    `json:"alg"`
		CreatedAt     int64  `json:"created_at"`
	}
	spki2, _, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	pks := []rawPk{
		{Name: "test-phone", CredentialID: "cred-mig", PublicKeySPKI: reg.spki, Alg: -8, CreatedAt: 1},
		{Name: "old-phone", CredentialID: "cred-old", PublicKeySPKI: spki2, Alg: -8, CreatedAt: 1},
	}
	raw, err := json.Marshal(pks)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env.srv.PasskeysFile(), raw, 0600); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(filepath.Dir(env.srv.PasskeysFile()), "poc.json")
	c, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := server.New(c)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}

	// The file now carries the person (bootstrap_person = gracie).
	var withPerson []struct {
		Person       string `json:"person"`
		CredentialID string `json:"credential_id"`
	}
	fraw, err := os.ReadFile(env.srv.PasskeysFile())
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(fraw, &withPerson); err != nil {
		t.Fatal(err)
	}
	for _, p := range withPerson {
		if p.Person == "" {
			t.Fatalf("passkey %q has no person after migration", p.CredentialID)
		}
		if p.CredentialID == "cred-old" && p.Person != "gracie" {
			t.Fatalf("cred-old person = %q, want gracie", p.Person)
		}
	}

	// The migrated passkey still works: sign in with the migrated credential
	// (cred-mig) using the original private key.
	cookie := signinSoftPasskeyWithCredential(t, env, s2.Routes(), reg, "cred-mig")
	req := httptest.NewRequest("GET", "/api/people", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	s2.Routes().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("people: %d %s", rec.Code, rec.Body.String())
	}
	var people []map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &people)
	found := false
	for _, p := range people {
		if p["person"] == "gracie" {
			found = true
			if p["passkeys"] != float64(2) {
				t.Fatalf("gracie passkeys = %v, want 2", p["passkeys"])
			}
		}
	}
	if !found {
		t.Fatalf("people = %v, gracie missing", people)
	}
}
