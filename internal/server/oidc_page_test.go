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
)

// The UI of the OIDC sign-in. The sign-in page shows the SSO
// button, /api/me says how the session was created and how many passkeys
// the person owns, the Inbox shows the "add your first passkey" card to a
// person who signed in with the provider, and the docs page
// /docs/sign-in-sso says how to set the provider up.

// setupOIDCPageServer starts a server with the OIDC block configured against
// the fake provider, with the given button label.
func setupOIDCPageServer(t *testing.T, prov *fakeProvider, label string) *oidcEnv {
	t.Helper()
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "oidc-secret")
	if err := os.WriteFile(secretFile, []byte(oidcTestSecret), 0600); err != nil {
		t.Fatal(err)
	}
	env := setupServerInDir(t, dir, func(cfg map[string]any) {
		cfg["oidc"] = map[string]any{
			"issuer":             prov.issuer(),
			"client_id":          oidcTestClientID,
			"client_secret_file": secretFile,
			"button_label":       label,
			"subjects":           map[string]string{oidcTestSubject: oidcTestPerson},
		}
	})
	// The fake provider serves HTTPS with its own certificate: the client
	// that trusts it is the one the server uses for the provider's calls.
	env.srv.SetOIDCClient(prov.srv.Client())
	return &oidcEnv{env: env, h: env.srv.Routes(), prov: prov}
}

// TestOIDCSigninPageWithoutTheBlock: without the "oidc" block the sign-in
// page is exactly as it was: no SSO button, no link to the SSO sign-in.
func TestOIDCSigninPageWithoutTheBlock(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	registerSoftPasskey(t, env, h, "cred-sso-none-_-")

	code, page := getPage(t, h, "/signin")
	if code != http.StatusOK {
		t.Fatalf("GET /signin: status = %d, want 200", code)
	}
	if strings.Contains(page, "oidc-signin") {
		t.Error("GET /signin: the page has an SSO button without the oidc block")
	}
	if strings.Contains(page, "/signin/oidc") {
		t.Error("GET /signin: the page links to the SSO sign-in without the oidc block")
	}
	// Nothing of the SSO sign-in is on the page: the page is the one it
	// was before the feature existed.
	if strings.Contains(strings.ToLower(page), "oidc") {
		t.Error("GET /signin: the page mentions the SSO sign-in without the oidc block")
	}
	// The passkey sign-in is untouched.
	if !strings.Contains(page, `id="signin-btn"`) {
		t.Error("GET /signin: the page has no passkey button")
	}
}

// TestOIDCSigninPageWithTheBlock: with the "oidc" block the sign-in page
// shows the SSO button under the passkey button, with the configured
// label, and it carries the page the sign-in returns to.
func TestOIDCSigninPageWithTheBlock(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := setupOIDCPageServer(t, prov, "Sign in with Authentik")
	registerSoftPasskey(t, env.env, env.h, "cred-sso-btn")

	code, page := getPage(t, env.h, "/signin?next=/r/abc")
	if code != http.StatusOK {
		t.Fatalf("GET /signin: status = %d, want 200", code)
	}
	if !strings.Contains(page, `id="oidc-signin"`) {
		t.Fatalf("GET /signin: the page has no SSO button")
	}
	if !strings.Contains(page, `href="/signin/oidc?next=%2Fr%2Fabc"`) {
		t.Errorf("GET /signin: the SSO button does not carry the next page")
	}
	if !strings.Contains(page, ">Sign in with Authentik</a>") {
		t.Errorf("GET /signin: the SSO button does not show the configured label")
	}
	// The button row has the main action (the passkey) last, so the SSO
	// button comes before it.
	passkeyAt := strings.Index(page, `id="signin-btn"`)
	oidcAt := strings.Index(page, `id="oidc-signin"`)
	if passkeyAt < 0 || oidcAt < 0 || oidcAt > passkeyAt {
		t.Errorf("GET /signin: the SSO button is not before the passkey button")
	}
}

// TestOIDCSigninPageWithoutANext: the SSO button is shown without a next
// page too; the link then carries no next.
func TestOIDCSigninPageWithoutANext(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := setupOIDCPageServer(t, prov, "Sign in with Authentik")
	registerSoftPasskey(t, env.env, env.h, "cred-sso-nonext-")

	code, page := getPage(t, env.h, "/signin")
	if code != http.StatusOK {
		t.Fatalf("GET /signin: status = %d, want 200", code)
	}
	if !strings.Contains(page, `id="oidc-signin"`) {
		t.Fatal("GET /signin: the page has no SSO button")
	}
	if !strings.Contains(page, `href="/signin/oidc?next="`) {
		t.Errorf("GET /signin: the SSO button does not carry an empty next")
	}
}

// meFields reads /api/me for the session of the given cookie.
func meFields(t *testing.T, h http.Handler, cookie string) map[string]any {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/me", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/me: status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	var me map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil {
		t.Fatalf("GET /api/me: bad JSON: %v", err)
	}
	return me
}

// TestOIDCMePasskeySession: /api/me says that a passkey session signed in
// with a passkey, and how many passkeys the person owns.
func TestOIDCMePasskeySession(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-sso-me-")
	cookie := signinSoftPasskey(t, env, h, reg)
	if cookie == "" {
		t.Fatal("no session cookie")
	}

	me := meFields(t, h, cookie)
	if got := me["signed_in_via"]; got != "passkey" {
		t.Errorf("signed_in_via = %v, want %q", got, "passkey")
	}
	count, ok := me["passkey_count"].(float64)
	if !ok {
		t.Fatalf("passkey_count = %v (%T), want a number", me["passkey_count"], me["passkey_count"])
	}
	if count < 1 {
		t.Errorf("passkey_count = %v, want at least 1", count)
	}
	// The other fields of the answer are untouched.
	if me["person"] != oidcTestPerson {
		t.Errorf("person = %v, want %q", me["person"], oidcTestPerson)
	}
}

// TestOIDCMeOIDCSession: /api/me says that an SSO session signed in with
// the provider, and that the person owns no passkey yet.
func TestOIDCMeOIDCSession(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := setupOIDCPageServer(t, prov, "Sign in with Authentik")

	token := signInOIDC(t, env, time.Now())
	if token == "" {
		t.Fatal("no session cookie")
	}

	me := meFields(t, env.h, token)
	if got := me["signed_in_via"]; got != "oidc" {
		t.Errorf("signed_in_via = %v, want %q", got, "oidc")
	}
	count, ok := me["passkey_count"].(float64)
	if !ok {
		t.Fatalf("passkey_count = %v (%T), want a number", me["passkey_count"], me["passkey_count"])
	}
	if count != 0 {
		t.Errorf("passkey_count = %v, want 0", count)
	}
}

// TestOIDCMeWithoutASession: /api/me still refuses a request without a
// session, and the answer carries no SSO fields.
func TestOIDCMeWithoutASession(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	req := httptest.NewRequest("GET", "/api/me", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/me: status = %d, want 401", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "signed_in_via") {
		t.Errorf("GET /api/me: the error answer carries the SSO fields: %s", rec.Body.String())
	}
}

// TestOIDCInboxCard: the Inbox script shows the "add your first passkey"
// card for a person who signed in with the provider and owns no passkey
// yet, and only then.
func TestOIDCInboxCard(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	js := fetchStaticBody(t, h, "/static/inbox.js")
	for _, want := range []string{
		// The heading, the sentence and the button of the card.
		"Add a passkey to approve things",
		"You signed in with {provider}. To approve or deny anything you need a passkey on this device. You have 10 minutes from sign-in to add your first one.",
		"Add a passkey",
		"/settings#passkeys",
		// The condition: an SSO session with no passkey.
		`me.signed_in_via === "oidc"`,
		"me.passkey_count === 0",
		// The name of the provider: the label without "Sign in with ".
		`"Sign in with "`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("inbox.js does not contain %q", want)
		}
	}
}

// TestOIDCInboxPageNamesTheProvider: the Inbox page carries the label of
// the SSO button, so the card can name the provider. Without the "oidc"
// block the page carries no such label.
func TestOIDCInboxPageNamesTheProvider(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := setupOIDCPageServer(t, prov, "Sign in with Authentik")
	reg := registerSoftPasskey(t, env.env, env.h, "cred-sso-inbox_-")
	cookie := signinSoftPasskey(t, env.env, env.h, reg)
	if cookie == "" {
		t.Fatal("no session cookie")
	}

	// The page is read with the session of the registered passkey.
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /: status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `<meta name="aja-oidc_label" content="Sign in with Authentik">`) {
		t.Errorf("GET /: the page does not carry the label of the SSO button")
	}

	// Without the "oidc" block the page carries no label at all.
	plain := setupServer(t)
	plainReg := registerSoftPasskey(t, plain, plain.srv.Routes(), "cred-sso-plain_-")
	plainCookie := signinSoftPasskey(t, plain, plain.srv.Routes(), plainReg)
	plainReq := httptest.NewRequest("GET", "/", nil)
	plainReq.AddCookie(&http.Cookie{Name: "aja_session", Value: plainCookie})
	plainRec := httptest.NewRecorder()
	plain.srv.Routes().ServeHTTP(plainRec, plainReq)
	if plainRec.Code != http.StatusOK {
		t.Fatalf("GET / (no oidc block): status = %d, want 200", plainRec.Code)
	}
	if strings.Contains(plainRec.Body.String(), "aja-oidc_label") {
		t.Errorf("GET / (no oidc block): the page carries the label of the SSO button")
	}
}
