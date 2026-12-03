package server_test

// Tests for the first-run fixes: server-rendered setup/invite
// states, no sign-in on a fresh install, and sign-in on successful
// bootstrap registration / invite redemption.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ajahq/aja/internal/passkey/softkey"
)

const notSetUpText = "This aja server isn't set up yet. Open the setup link printed by the installer to create the first passkey."

func jsonUnmarshal(t *testing.T, data []byte, v any) error {
	t.Helper()
	return json.Unmarshal(data, v)
}

func jsonMarshal(v any) (string, error) {
	raw, err := json.Marshal(v)
	return string(raw), err
}

func getPage(t *testing.T, h http.Handler, path string) (int, string) {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body, _ := io.ReadAll(rec.Body)
	return rec.Code, string(body)
}

// TestFreshInstallLandingShowsNotSetUp: on a fresh install (no passkeys at
// all), GET / shows the not-set-up text with no sign-in button instead of
// redirecting to a sign-in that cannot work.
func TestFreshInstallLandingShowsNotSetUp(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	code, body := getPage(t, h, "/")
	if code != 200 {
		t.Fatalf("GET /: status = %d, want 200", code)
	}
	if !strings.Contains(body, notSetUpText) {
		t.Errorf("GET /: page does not contain the not-set-up text")
	}
	if strings.Contains(body, "Sign in with passkey") || strings.Contains(body, `id="signin-btn"`) {
		t.Errorf("GET /: page still offers a sign-in on a fresh install")
	}
}

// TestFreshInstallSigninShowsNotSetUp: GET /signin on a fresh install shows
// the not-set-up text with no sign-in button.
func TestFreshInstallSigninShowsNotSetUp(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	code, body := getPage(t, h, "/signin")
	if code != 200 {
		t.Fatalf("GET /signin: status = %d, want 200", code)
	}
	if !strings.Contains(body, notSetUpText) {
		t.Errorf("GET /signin: page does not contain the not-set-up text")
	}
	if strings.Contains(body, `id="signin-btn"`) {
		t.Errorf("GET /signin: page still shows a sign-in button on a fresh install")
	}
}

// TestSetupPageAlreadySetUp: with passkeys present, /setup?token=<valid>
// says "This server is already set up." with a link to /signin and no form.
func TestSetupPageAlreadySetUp(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	registerSoftPasskey(t, env, h, "cred-already")

	code, body := getPage(t, h, "/setup?token="+env.regToken)
	if code != 200 {
		t.Fatalf("GET /setup: status = %d, want 200", code)
	}
	if !strings.Contains(body, "This server is already set up.") {
		t.Errorf("GET /setup: page does not say the server is already set up")
	}
	if !strings.Contains(body, `href="/signin"`) {
		t.Errorf("GET /setup: page does not link to /signin")
	}
	if strings.Contains(body, `id="setup-btn"`) || strings.Contains(body, `id="name"`) {
		t.Errorf("GET /setup: page still shows a form")
	}
}

// TestSetupPageBadToken: /setup?token=<wrong> (fresh install) says "This
// setup link is not valid." with no form.
func TestSetupPageBadToken(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	code, body := getPage(t, h, "/setup?token=wrong-token")
	if code != 200 {
		t.Fatalf("GET /setup: status = %d, want 200", code)
	}
	if !strings.Contains(body, "This setup link is not valid.") {
		t.Errorf("GET /setup: page does not say the link is not valid")
	}
	if strings.Contains(body, `id="setup-btn"`) || strings.Contains(body, `id="name"`) {
		t.Errorf("GET /setup: page still shows a form")
	}
}

// TestInvitePageUsedToken: /invite?token=<used> says "This invite link is
// not valid or was already used." with no form.
func TestInvitePageUsedToken(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	_, _, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	// Create an invite for "carol".
	req := httptest.NewRequest("POST", "/api/invites", strings.NewReader(`{"person":"carol"}`))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("invite: %d %s", rec.Code, rec.Body.String())
	}
	var inv struct {
		URL string `json:"url"`
	}
	_ = jsonUnmarshal(t, rec.Body.Bytes(), &inv)
	token := inviteToken(inv.URL)
	if token == "" {
		t.Fatal("no invite token")
	}

	// Redeem the invite so it is used.
	req2 := httptest.NewRequest("POST", "/api/invites/redeem", strings.NewReader(attJSON(t, map[string]any{"token": token, "name": "carol-phone"}, attest(t, h, "invite", token, freshKey(t), "cred-carol_-"))))
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("redeem: %d %s", rec2.Code, rec2.Body.String())
	}

	// The used invite page shows the not-valid text with no form.
	code, body := getPage(t, h, "/invite?token="+token)
	if code != 200 {
		t.Fatalf("GET /invite: status = %d, want 200", code)
	}
	if !strings.Contains(body, "This invite link is not valid or was already used.") {
		t.Errorf("GET /invite: page does not say the link is not valid or used")
	}
	if strings.Contains(body, `id="setup-btn"`) || strings.Contains(body, `id="name"`) {
		t.Errorf("GET /invite: page still shows a form")
	}
}

// TestInvitePageShowsPerson: a valid invite shows "You were invited as
// <person>. Create a passkey on this device to sign in as <person>."
func TestInvitePageShowsPerson(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	req := httptest.NewRequest("POST", "/api/invites", strings.NewReader(`{"person":"carol"}`))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("invite: %d %s", rec.Code, rec.Body.String())
	}
	var inv struct {
		URL string `json:"url"`
	}
	_ = jsonUnmarshal(t, rec.Body.Bytes(), &inv)
	token := inviteToken(inv.URL)
	if token == "" {
		t.Fatal("no invite token")
	}

	code, body := getPage(t, h, "/invite?token="+token)
	if code != 200 {
		t.Fatalf("GET /invite: status = %d, want 200", code)
	}
	want := "You were invited as carol. Create a passkey on this device to sign in as carol."
	if !strings.Contains(body, want) {
		t.Errorf("GET /invite: page does not say %q", want)
	}
	if !strings.Contains(body, `id="setup-btn"`) {
		t.Errorf("GET /invite: valid invite page does not show the form")
	}
}

// TestRegisterSetsSession: a successful bootstrap /api/register sets the
// aja_session cookie (response also carries "next": "/") and the session
// works on /api/me.
func TestRegisterSetsSession(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	raw, err := jsonMarshal(withAtt(map[string]any{
		"token": env.regToken,
		"name":  "work-laptop",
	}, attest(t, h, "bootstrap", env.regToken, freshKey(t), "cred-reg-session")))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/register", strings.NewReader(raw))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("register: status %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = jsonUnmarshal(t, rec.Body.Bytes(), &out)
	if out["state"] != "registered" {
		t.Fatalf("register state = %v, want registered", out["state"])
	}
	if out["next"] != "/" {
		t.Fatalf("register next = %v, want /", out["next"])
	}
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "aja_session" {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("register: no aja_session cookie set")
	}

	// The session works on /api/me.
	reqMe := httptest.NewRequest("GET", "/api/me", nil)
	reqMe.Header.Set("Cookie", "aja_session="+cookie.Value)
	recMe := httptest.NewRecorder()
	h.ServeHTTP(recMe, reqMe)
	if recMe.Code != 200 {
		t.Fatalf("/api/me: status %d %s, want 200", recMe.Code, recMe.Body.String())
	}
	var me map[string]any
	if err := jsonUnmarshal(t, recMe.Body.Bytes(), &me); err != nil {
		t.Fatal(err)
	}
	if me["name"] != "work-laptop" {
		t.Fatalf("/api/me name = %v, want work-laptop", me["name"])
	}
}

// TestInviteRedemptionSetsSession: a successful invite redemption sets the
// aja_session cookie and the session works on /api/me (for the invitee).
func TestInviteRedemptionSetsSession(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	_, _, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/invites", strings.NewReader(`{"person":"carol"}`))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("invite: %d %s", rec.Code, rec.Body.String())
	}
	var inv struct {
		URL string `json:"url"`
	}
	_ = jsonUnmarshal(t, rec.Body.Bytes(), &inv)
	token := inviteToken(inv.URL)
	if token == "" {
		t.Fatal("no invite token")
	}

	raw, err := jsonMarshal(withAtt(map[string]any{
		"token": token,
		"name":  "carol-phone",
	}, attest(t, h, "invite", token, freshKey(t), "cred-carol-session_-")))
	if err != nil {
		t.Fatal(err)
	}
	req2 := httptest.NewRequest("POST", "/api/invites/redeem", strings.NewReader(raw))
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("redeem: %d %s", rec2.Code, rec2.Body.String())
	}
	var out2 map[string]any
	_ = jsonUnmarshal(t, rec2.Body.Bytes(), &out2)
	if out2["state"] != "registered" {
		t.Fatalf("redeem state = %v, want registered", out2["state"])
	}
	if out2["next"] != "/" {
		t.Fatalf("redeem next = %v, want /", out2["next"])
	}

	var sess *http.Cookie
	for _, c := range rec2.Result().Cookies() {
		if c.Name == "aja_session" {
			sess = c
		}
	}
	if sess == nil {
		t.Fatal("redeem: no aja_session cookie set")
	}

	reqMe := httptest.NewRequest("GET", "/api/me", nil)
	reqMe.Header.Set("Cookie", "aja_session="+sess.Value)
	recMe := httptest.NewRecorder()
	h.ServeHTTP(recMe, reqMe)
	if recMe.Code != 200 {
		t.Fatalf("/api/me: status %d %s, want 200", recMe.Code, recMe.Body.String())
	}
	var me map[string]any
	if err := jsonUnmarshal(t, recMe.Body.Bytes(), &me); err != nil {
		t.Fatal(err)
	}
	if me["name"] != "carol-phone" {
		t.Fatalf("/api/me name = %v, want carol-phone", me["name"])
	}
}

// TestRegisterBlankNameDefaulted: a bootstrap registration with a blank name
// succeeds and defaults the name to "Passkey <today>" rather than blocking.
func TestRegisterBlankNameDefaulted(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	raw, err := jsonMarshal(withAtt(map[string]any{
		"token": env.regToken,
		"name":  "  ",
	}, attest(t, h, "bootstrap", env.regToken, freshKey(t), "cred-blank-name-")))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/register", strings.NewReader(raw))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("register blank name: status %d %s", rec.Code, rec.Body.String())
	}
	var sess *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "aja_session" {
			sess = c
		}
	}
	if sess == nil {
		t.Fatal("register blank name: no session cookie")
	}

	req2 := httptest.NewRequest("GET", "/api/passkeys", nil)
	req2.Header.Set("Cookie", "aja_session="+sess.Value)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("/api/passkeys: %d %s", rec2.Code, rec2.Body.String())
	}
	var pks []map[string]any
	if err := jsonUnmarshal(t, rec2.Body.Bytes(), &pks); err != nil {
		t.Fatal(err)
	}
	if len(pks) != 1 {
		t.Fatalf("passkeys = %v, want 1", pks)
	}
	want := "Passkey " + env.srv.Now().Format("2006-01-02")
	if pks[0]["name"] != want {
		t.Fatalf("passkey name = %v, want %q", pks[0]["name"], want)
	}
}
