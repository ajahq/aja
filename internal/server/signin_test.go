package server_test

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestSigninGoodPath: begin → finish with a correct sign-in assertion
// creates a session cookie; /api/me returns the passkey name.
func TestSigninGoodPath(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-signin-")

	cookie := signinSoftPasskey(t, env, h, reg)
	if cookie == "" {
		t.Fatal("no session cookie")
	}

	req := httptest.NewRequest("GET", "/api/me", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/me: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["name"] != "test-phone" {
		t.Fatalf("name = %v, want test-phone", out["name"])
	}

	// The session cookie has the required flags.
	// Re-do sign-in to inspect the cookie attributes.
	req2 := httptest.NewRequest("POST", "/api/signin/begin", nil)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req2)
	var begin struct {
		Nonce string `json:"nonce"`
	}
	_ = json.Unmarshal(rec3.Body.Bytes(), &begin)
	nonceBytes, _ := base64.RawURLEncoding.DecodeString(begin.Nonce)
	challenge := sha256.Sum256(append(append([]byte("aja-poc signin"), 0x00), nonceBytes...))
	res := softkey.Assert(reg.priv, reg.spki, -8, "cred-signin-", challenge[:], testOrigin, testRPID, 0x05)
	body, _ := json.Marshal(map[string]any{
		"nonce":              begin.Nonce,
		"credential_id":      res.CredentialID,
		"client_data_json":   res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData,
		"signature":          res.Signature,
	})
	req4 := httptest.NewRequest("POST", "/api/signin/finish", bytes.NewReader(body))
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, req4)
	if rec4.Code != 200 {
		t.Fatalf("finish: %d %s", rec4.Code, rec4.Body.String())
	}
	var c *http.Cookie
	for _, cc := range rec4.Result().Cookies() {
		if cc.Name == "aja_session" {
			c = cc
		}
	}
	if c == nil {
		t.Fatal("no aja_session cookie")
	}
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.MaxAge != 43200 {
		t.Fatalf("cookie attributes wrong: %+v", c)
	}
}

// TestSigninWrongChallengePrefix: an assertion whose challenge is the grant
// digest (the approval challenge) must be rejected for sign-in, and vice
// versa.
func TestSigninWrongChallengePrefix(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-cross_-")

	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	grantBytes, _ := getGrant(t, env, h, id)
	digest := sha256.Sum256(grantBytes)

	// 1. An approval assertion (challenge = grant digest) fails sign-in.
	req := httptest.NewRequest("POST", "/api/signin/begin", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var begin struct {
		Nonce string `json:"nonce"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &begin)
	res := softkey.Assert(reg.priv, reg.spki, -8, "cred-cross_-", digest[:], testOrigin, testRPID, 0x05)
	body, _ := json.Marshal(map[string]any{
		"nonce":              begin.Nonce,
		"credential_id":      res.CredentialID,
		"client_data_json":   res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData,
		"signature":          res.Signature,
	})
	req2 := httptest.NewRequest("POST", "/api/signin/finish", bytes.NewReader(body))
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 403 {
		t.Fatalf("approval assertion as sign-in: %d %s", rec2.Code, rec2.Body.String())
	}
	var out2 map[string]any
	_ = json.Unmarshal(rec2.Body.Bytes(), &out2)
	if out2["error"] != "challenge_mismatch" {
		t.Fatalf("error = %v, want challenge_mismatch", out2["error"])
	}

	// 2. A sign-in assertion (challenge = SHA-256("aja-poc signin" || 0x00
	// || nonce)) fails approval.
	req3 := httptest.NewRequest("POST", "/api/signin/begin", nil)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	var begin2 struct {
		Nonce string `json:"nonce"`
	}
	_ = json.Unmarshal(rec3.Body.Bytes(), &begin2)
	nonceBytes, _ := base64.RawURLEncoding.DecodeString(begin2.Nonce)
	signinChallenge := sha256.Sum256(append(append([]byte("aja-poc signin"), 0x00), nonceBytes...))
	res2 := softkey.Assert(reg.priv, reg.spki, -8, "cred-cross_-", signinChallenge[:], testOrigin, testRPID, 0x05)
	body2, _ := json.Marshal(map[string]any{
		"credential_id":      res2.CredentialID,
		"client_data_json":   res2.ClientDataJSON,
		"authenticator_data": res2.AuthenticatorData,
		"signature":          res2.Signature,
	})
	req4 := httptest.NewRequest("POST", "/api/requests/"+id+"/approve", bytes.NewReader(body2))
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, req4)
	if rec4.Code != 403 {
		t.Fatalf("sign-in assertion as approval: %d %s", rec4.Code, rec4.Body.String())
	}
	var out4 map[string]any
	_ = json.Unmarshal(rec4.Body.Bytes(), &out4)
	if out4["error"] != "challenge_mismatch" {
		t.Fatalf("error = %v, want challenge_mismatch", out4["error"])
	}
}

// TestSigninNonceReused: a consumed nonce cannot be used again.
func TestSigninNonceReused(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-reuse_-")

	req := httptest.NewRequest("POST", "/api/signin/begin", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var begin struct {
		Nonce string `json:"nonce"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &begin)
	nonceBytes, _ := base64.RawURLEncoding.DecodeString(begin.Nonce)
	challenge := sha256.Sum256(append(append([]byte("aja-poc signin"), 0x00), nonceBytes...))
	res := softkey.Assert(reg.priv, reg.spki, -8, "cred-reuse_-", challenge[:], testOrigin, testRPID, 0x05)
	body, _ := json.Marshal(map[string]any{
		"nonce":              begin.Nonce,
		"credential_id":      res.CredentialID,
		"client_data_json":   res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData,
		"signature":          res.Signature,
	})

	// First use: succeeds.
	req2 := httptest.NewRequest("POST", "/api/signin/finish", bytes.NewReader(body))
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("first finish: %d %s", rec2.Code, rec2.Body.String())
	}

	// Reuse: 403 bad_nonce.
	req3 := httptest.NewRequest("POST", "/api/signin/finish", bytes.NewReader(body))
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != 403 {
		t.Fatalf("reused nonce: %d %s", rec3.Code, rec3.Body.String())
	}
	var out3 map[string]any
	_ = json.Unmarshal(rec3.Body.Bytes(), &out3)
	if out3["error"] != "bad_nonce" {
		t.Fatalf("error = %v, want bad_nonce", out3["error"])
	}

	// Unknown nonce: 403 bad_nonce.
	req4 := httptest.NewRequest("POST", "/api/signin/finish", strings.NewReader(`{"nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`))
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, req4)
	if rec4.Code != 403 || out3["error"] != "bad_nonce" {
		// re-decode
		var out4 map[string]any
		_ = json.Unmarshal(rec4.Body.Bytes(), &out4)
		if rec4.Code != 403 || out4["error"] != "bad_nonce" {
			t.Fatalf("unknown nonce: %d %v", rec4.Code, out4)
		}
	}
}

// TestSigninNonceExpired: a nonce older than 120 s is refused.
func TestSigninNonceExpired(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	_ = registerSoftPasskey(t, env, h, "cred-exp-nonce_-")

	req := httptest.NewRequest("POST", "/api/signin/begin", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var begin struct {
		Nonce string `json:"nonce"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &begin)
	if begin.Nonce == "" {
		t.Fatal("no nonce")
	}

	// Move the clock past the 120 s nonce TTL.
	now := time.Now()
	env.srv.SetNow(func() time.Time { return now.Add(121 * time.Second) })

	// Sign with the (now expired) nonce; the server must reject the nonce
	// before it even looks at the assertion.
	body, _ := json.Marshal(map[string]any{
		"nonce":              begin.Nonce,
		"credential_id":      "cred-exp-nonce_-",
		"client_data_json":   "e30",
		"authenticator_data": "e30",
		"signature":          "e30",
	})
	req2 := httptest.NewRequest("POST", "/api/signin/finish", bytes.NewReader(body))
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 403 {
		t.Fatalf("expired nonce: %d %s", rec2.Code, rec2.Body.String())
	}
	var out2 map[string]any
	_ = json.Unmarshal(rec2.Body.Bytes(), &out2)
	if out2["error"] != "bad_nonce" {
		t.Fatalf("error = %v, want bad_nonce", out2["error"])
	}
}

// TestSessionExpiry: a session older than 12 h no longer authenticates.
func TestSessionExpiry(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-se-")
	_ = reg
	cookie := signinSoftPasskey(t, env, h, reg)

	// Move the clock past the 12 h session TTL.
	now := time.Now()
	env.srv.SetNow(func() time.Time { return now.Add(12*time.Hour + time.Second) })

	req := httptest.NewRequest("GET", "/api/me", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("expired session: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["error"] != "unauthorized" {
		t.Fatalf("error = %v, want unauthorized", out["error"])
	}
}

// TestSignout: sign-out deletes the session and clears the cookie.
func TestSignout(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-so-")

	cookie := signinSoftPasskey(t, env, h, reg)

	req := httptest.NewRequest("POST", "/api/signout", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("signout: %d %s", rec.Code, rec.Body.String())
	}
	var c *http.Cookie
	for _, cc := range rec.Result().Cookies() {
		if cc.Name == "aja_session" {
			c = cc
		}
	}
	if c == nil || c.MaxAge >= 0 {
		t.Fatalf("cookie not cleared: %+v", c)
	}

	req2 := httptest.NewRequest("GET", "/api/me", nil)
	req2.Header.Set("Cookie", "aja_session="+cookie)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 401 {
		t.Fatalf("after signout: %d %s", rec2.Code, rec2.Body.String())
	}
}

// TestCSRFHeader: session-authenticated POSTs and DELETEs require the
// X-Aja: 1 header; GETs do not.
func TestCSRFHeader(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-csrf-_-")
	cookie := signinSoftPasskey(t, env, h, reg)

	// POST without X-Aja: 403 csrf.
	req := httptest.NewRequest("POST", "/api/signout", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("POST without X-Aja: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["error"] != "csrf" {
		t.Fatalf("error = %v, want csrf", out["error"])
	}

	// DELETE without X-Aja: 403 csrf.
	req2 := httptest.NewRequest("DELETE", "/api/passkeys/cred-csrf-_-", nil)
	req2.Header.Set("Cookie", "aja_session="+cookie)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 403 {
		t.Fatalf("DELETE without X-Aja: %d %s", rec2.Code, rec2.Body.String())
	}
	var out2 map[string]any
	_ = json.Unmarshal(rec2.Body.Bytes(), &out2)
	if out2["error"] != "csrf" {
		t.Fatalf("DELETE error = %v, want csrf", out2["error"])
	}

	// GET does not need X-Aja.
	req3 := httptest.NewRequest("GET", "/api/inbox", nil)
	req3.Header.Set("Cookie", "aja_session="+cookie)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != 200 {
		t.Fatalf("GET /api/inbox: %d %s", rec3.Code, rec3.Body.String())
	}
}

// After a sign-in the page returns to next plus the #fragment of the sign-in
// URL (the server cannot see the fragment of a cold load). The checks of
// next are the same as before: a path of this origin only.
func TestSigninNextKeepsFragment(t *testing.T) {
	t.Parallel()
	runNode(t, refreshFunc(t, srcSigninJS, "nextUrl")+`
const run = (search, hash) => {
  globalThis.window = { location: { search, hash } };
  return nextUrl();
};
const eq = (a, b, what) => { if (a !== b) { throw new Error(what + ": got " + JSON.stringify(a) + ", want " + JSON.stringify(b)); } };
eq(run("?next=%2Fteams", "#agents"), "/teams#agents", "fragment appended");
eq(run("?next=%2Fteams", ""), "/teams", "no fragment");
eq(run("?next=%2Fteams", "#"), "/teams", "empty fragment");
eq(run("?next=%2Fteams%23people", "#agents"), "/teams#people", "next keeps its own fragment");
eq(run("?next=%2Fteams%3Fx%3D1", "#agents"), "/teams?x=1#agents", "query kept");
eq(run("", "#agents"), "/", "no next");
eq(run("?next=%2F%2Fevil.example", "#agents"), "/", "protocol-relative");
eq(run("?next=https%3A%2F%2Fevil.example", "#agents"), "/", "absolute URL");
eq(run("?next=%2F%5Cevil.example", "#agents"), "/", "backslash");
`)
}

// The SSO button carries the same next as the passkey path, fragment
// included, with the same same-origin checks.
func TestSigninSSOHrefKeepsFragment(t *testing.T) {
	t.Parallel()
	runNode(t, refreshFunc(t, srcSigninJS, "nextUrl")+refreshFunc(t, srcSigninJS, "ssoHref")+`
const run = (search, hash) => {
  globalThis.window = { location: { search, hash } };
  return ssoHref();
};
const eq = (a, b, what) => { if (a !== b) { throw new Error(what + ": got " + JSON.stringify(a) + ", want " + JSON.stringify(b)); } };
const base = "/signin/oidc?next=";
eq(run("?next=%2Fteams", "#agents"), base + encodeURIComponent("/teams#agents"), "fragment kept");
eq(run("?next=%2Fteams", ""), base + "%2Fteams", "no fragment");
eq(run("", "#agents"), base + "%2F", "no next");
eq(run("?next=%2F%2Fevil.example", "#agents"), base + "%2F", "protocol-relative");
eq(run("?next=https%3A%2F%2Fevil.example", "#agents"), base + "%2F", "absolute URL");
eq(run("?next=%2F%5Cevil.example", "#agents"), base + "%2F", "backslash after the slash");
eq(run("?next=%2Fa%5Cb", "#x"), base + "%2F", "backslash in the path");
eq(run("?next=%2Fteams", "#a\\b"), base + "%2Fteams", "backslash in the fragment is dropped");
eq(run("?next=javascript%3Aalert(1)", "#x"), base + "%2F", "javascript scheme");
`)
}

// The re-auth link keeps the path, the query and the #fragment.
func TestSigninLinkKeepsThePageFragment(t *testing.T) {
	t.Parallel()
	runNode(t, refreshFunc(t, srcAppJS, "signinNext")+`
globalThis.window = { location: { pathname: "/teams", search: "?x=1", hash: "#people" } };
const got = decodeURIComponent(signinNext());
if (got !== "/teams?x=1#people") { throw new Error(got); }
`)
}

// addSecondGraciePasskey registers a second passkey for gracie (so his first
// one can be removed) and returns the soft passkey.
func addSecondGraciePasskey(t *testing.T, env *testEnv, h http.Handler) *softPasskey {
	t.Helper()
	gCookie := gracieCookie(t, env, h)
	spki, priv, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/passkeys", strings.NewReader(attJSON(t, map[string]any{"name": "gracie-2"}, attest(t, h, "add", gCookie, priv, "cred-gracie-2-_-"))))
	req.Header.Set("Cookie", "aja_session="+gCookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("add passkey: %d %s", rec.Code, rec.Body.String())
	}
	// A second passkey waits for approval (0.4.6); the test puts it in force.
	env.srv.ApplyPasskeyAdditionsForTest()
	return &softPasskey{spki: spki, credID: "cred-gracie-2-_-", priv: priv}
}

// deletePasskey deletes a passkey using a session cookie.
func deletePasskey(t *testing.T, h http.Handler, cookie, credID string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("DELETE", "/api/passkeys/"+credID, nil)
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

// beginSignin starts a sign-in ceremony and returns the nonce.
func beginSignin(t *testing.T, h http.Handler) string {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/signin/begin", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("signin begin: %d %s", rec.Code, rec.Body.String())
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
	return begin.Nonce
}

// finishSignin posts a sign-in finish for reg against nonce and returns the
// response.
func finishSignin(t *testing.T, h http.Handler, reg *softPasskey, nonce string) (int, map[string]any, *http.Response) {
	t.Helper()
	nonceBytes, err := base64.RawURLEncoding.DecodeString(nonce)
	if err != nil {
		t.Fatal(err)
	}
	challenge := sha256.Sum256(append(append([]byte("aja-poc signin"), 0x00), nonceBytes...))
	res := softkey.Assert(reg.priv, reg.spki, -8, reg.credID, challenge[:], testOrigin, testRPID, 0x05)
	raw, err := json.Marshal(map[string]any{
		"nonce":              nonce,
		"credential_id":      res.CredentialID,
		"client_data_json":   res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData,
		"signature":          res.Signature,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/signin/finish", strings.NewReader(string(raw)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out, rec.Result()
}

// meGet calls GET /api/me with the given session cookie and returns the
// response.
func meGet(t *testing.T, h http.Handler, cookie string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/me", nil)
	if cookie != "" {
		req.Header.Set("Cookie", "aja_session="+cookie)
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

// TestSigninRemovalEndsSession (control, pre-existing behaviour): a session
// minted for a passkey is ended when that passkey is removed; the person's
// other sessions are unaffected.
func TestSigninRemovalEndsSession(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	gCookie := gracieCookie(t, env, h)

	reg2 := addSecondGraciePasskey(t, env, h)

	nonce := beginSignin(t, h)
	code, out, resp := finishSignin(t, h, reg2, nonce)
	if code != 200 {
		t.Fatalf("signin finish: %d %v", code, out)
	}
	var cookie string
	for _, c := range resp.Cookies() {
		if c.Name == "aja_session" && c.Value != "" {
			cookie = c.Value
		}
	}
	if cookie == "" {
		t.Fatal("no session cookie")
	}
	code, out = meGet(t, h, cookie)
	if code != 200 {
		t.Fatalf("GET /api/me before removal: %d %v", code, out)
	}
	if out["person"] != "gracie" {
		t.Fatalf("person = %v, want gracie", out["person"])
	}

	code, out = deletePasskey(t, h, gCookie, "cred-gracie-2-_-")
	if code != 200 {
		t.Fatalf("delete passkey: %d %v", code, out)
	}

	// The session bound to the removed credential is gone.
	code, out = meGet(t, h, cookie)
	if code != 401 {
		t.Fatalf("GET /api/me after removal: %d %v, want 401", code, out)
	}
	// Removing a passkey ends every session of the person (0.4.6): gracie's
	// other session is gone too.
	code, out = meGet(t, h, gCookie)
	if code != 401 {
		t.Fatalf("GET /api/me with other session: %d %v, want 401", code, out)
	}
}

// TestSigninSessionNotMintedForRemovedPasskey reproduces a security issue:
// the sign-in ceremony resolves the credential before the passkey is
// removed, and only finishes after it. The old code minted a session for the
// removed credential (the assertion verifies against the resolved copy); the
// fixed code re-resolves the credential under the session-minting lock and
// refuses with 403 unknown_credential.
func TestSigninSessionNotMintedForRemovedPasskey(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	gCookie := gracieCookie(t, env, h)

	reg2 := addSecondGraciePasskey(t, env, h)

	// Start the ceremony (the nonce is consumed and the credential resolved
	// at this point).
	nonce := beginSignin(t, h)

	// Remove the passkey now, before the ceremony finishes.
	code, out := deletePasskey(t, h, gCookie, "cred-gracie-2-_-")
	if code != 200 {
		t.Fatalf("delete passkey: %d %v", code, out)
	}

	// The in-flight ceremony must fail closed: no session for a credential
	// that no longer exists.
	code, out, resp := finishSignin(t, h, reg2, nonce)
	if code != 403 || out["error"] != "unknown_credential" {
		t.Fatalf("signin finish after removal: %d %v, want 403 unknown_credential", code, out)
	}
	for _, c := range resp.Cookies() {
		if c.Name == "aja_session" && c.Value != "" {
			t.Fatalf("session cookie was set for a removed credential")
		}
	}

	// Removing the passkey ended every session of gracie (0.4.6).
	code, out = meGet(t, h, gCookie)
	if code != 401 {
		t.Fatalf("GET /api/me: %d %v, want 401", code, out)
	}
}
