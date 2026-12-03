package server_test

import (
	"crypto"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"github.com/ajahq/aja/internal/server"
)

// The OIDC sign-in. The tests drive a fake provider over
// httptest: a discovery document, a JWKS and a token endpoint, signing the
// ID tokens with a test key.

const (
	oidcTestClientID = "aja-client"
	oidcTestSecret   = "the-client-secret"
	oidcTestSubject  = "00u1abcd"
	oidcTestPerson   = "gracie"
	// oidcTestCookie is the name of the flow cookie that binds a login
	// attempt to the browser that started it.
	oidcTestCookie = "__Host-aja_oidc"
)

// fakeProvider is a stand-in for the company sign-in provider (Okta in the
// task, any OIDC provider in general). It serves the discovery document,
// the JWKS and the token endpoint, and signs the ID tokens with a test RSA
// key.
//
// The provider is the test double here: it signs its own tokens with the
// standard library (the server checks them with the OIDC library).
type fakeProvider struct {
	t   *testing.T
	srv *httptest.Server
	key *rsa.PrivateKey
	kid string
	// issuerPath is the path the issuer is served under ("" for the root
	// of the test server). The issuer is the URL of the server plus this
	// path: a provider may advertise an issuer that ends with a slash.
	issuerPath string

	mu sync.Mutex
	// claims are the claims of the next ID token the token endpoint
	// returns; the test sets them before the callback.
	claims map[string]any
	// alg is the algorithm the next ID token is signed with.
	alg string
	// verifier is the PKCE code_verifier of the last token request.
	verifier string
	// discovery counts the discovery requests (the document is fetched
	// once and cached).
	discovery int
}

// newFakeProvider starts the fake provider.
func newFakeProvider(t *testing.T) *fakeProvider {
	return newFakeProviderAt(t, "")
}

// newFakeProviderAt starts a fake provider whose issuer is served under the
// given path (the path ends with a slash, the way an issuer often does).
func newFakeProviderAt(t *testing.T, issuerPath string) *fakeProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeProvider{t: t, key: key, kid: "test-key", issuerPath: issuerPath}
	mux := http.NewServeMux()
	mux.HandleFunc(strings.TrimSuffix(issuerPath, "/")+"/.well-known/openid-configuration", p.handleDiscovery)
	mux.HandleFunc("/jwks", p.handleJWKS)
	mux.HandleFunc("/token", p.handleToken)
	p.srv = httptest.NewTLSServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

// issuer returns the provider's issuer URL: the URL of the test server plus
// the path the provider serves the issuer under.
func (p *fakeProvider) issuer() string { return p.srv.URL + p.issuerPath }

// discoveryCount returns the number of discovery requests served.
func (p *fakeProvider) discoveryCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.discovery
}

// setToken sets the claims of the next ID token and the algorithm it is
// signed with.
func (p *fakeProvider) setToken(claims map[string]any, alg string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.claims = claims
	p.alg = alg
}

// claimsFor returns the claims of an ID token: the issuer, the audience,
// the subject, the nonce and the expiry of a fresh sign-in.
func (p *fakeProvider) claimsFor(sub, nonce string) map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	return map[string]any{
		"iss":   p.issuer(),
		"aud":   oidcTestClientID,
		"sub":   sub,
		"nonce": nonce,
		"exp":   time.Now().Add(time.Hour).Unix(),
		"iat":   time.Now().Unix(),
	}
}

// handleDiscovery serves the discovery document.
func (p *fakeProvider) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.discovery++
	p.mu.Unlock()
	doc := map[string]any{
		"issuer":                                p.issuer(),
		"authorization_endpoint":                p.srv.URL + "/authorize",
		"token_endpoint":                        p.srv.URL + "/token",
		"jwks_uri":                              p.srv.URL + "/jwks",
		"id_token_signing_alg_values_supported": []string{"RS256"},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(doc)
}

// handleJWKS serves the public key of the test key as a JSON web key set.
func (p *fakeProvider) handleJWKS(w http.ResponseWriter, r *http.Request) {
	pub := p.key.PublicKey
	set := map[string]any{
		"keys": []any{map[string]any{
			"kty": "RSA",
			"use": "sig",
			"alg": "RS256",
			"kid": p.kid,
			"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(set)
}

// lastVerifier returns the PKCE code_verifier of the last token request.
func (p *fakeProvider) lastVerifier() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.verifier
}

// handleToken serves the token endpoint: it returns the ID token the test
// configured.
func (p *fakeProvider) handleToken(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	p.mu.Lock()
	claims := p.claims
	alg := p.alg
	p.verifier = r.PostForm.Get("code_verifier")
	p.mu.Unlock()
	if claims == nil {
		http.Error(w, "no token configured", http.StatusInternalServerError)
		return
	}
	var idToken string
	switch alg {
	case "none":
		idToken = unsignedToken(claims)
	case "HS256":
		// A 32-byte key: HS256 needs one. The point of the test is the
		// algorithm, not the key.
		idToken = signHS256(p.t, claims, []byte("0123456789abcdef0123456789abcdef"))
	default:
		idToken = p.signToken(claims)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": "an-access-token",
		"token_type":   "Bearer",
		"expires_in":   3600,
		"id_token":     idToken,
	})
}

// signToken signs the claims as a compact JWT with RS256 and the test key.
func (p *fakeProvider) signToken(claims map[string]any) string {
	p.t.Helper()
	signing := jwtParts(p.t, map[string]any{"alg": "RS256", "typ": "JWT", "kid": p.kid}, claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, sum[:])
	if err != nil {
		p.t.Fatal(err)
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// signHS256 signs the claims as a compact JWT with HS256 and the given key.
// The server must refuse such a token: its algorithm allowlist is RS256
// and ES256.
func signHS256(t *testing.T, claims map[string]any, key []byte) string {
	t.Helper()
	signing := jwtParts(t, map[string]any{"alg": "HS256", "typ": "JWT"}, claims)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(signing))
	return signing + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// jwtParts returns the two first parts of a compact JWT: the base64url
// encoded header and the base64url encoded claims.
func jwtParts(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
}

// unsignedToken builds a JWT with the "none" algorithm: the header, the
// claims and an empty signature.
func unsignedToken(claims map[string]any) string {
	header, _ := json.Marshal(map[string]any{"alg": "none", "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	return base64.RawURLEncoding.EncodeToString(header) + "." +
		base64.RawURLEncoding.EncodeToString(payload) + "."
}

// oidcEnv is a server with the OIDC sign-in configured.
type oidcEnv struct {
	env  *testEnv
	h    http.Handler
	prov *fakeProvider
}

// setupOIDCServer starts a server with the OIDC block configured against the
// fake provider. The subjects map the provider's "sub" claim to an aja
// person.
func setupOIDCServer(t *testing.T, prov *fakeProvider, subjects map[string]string) *oidcEnv {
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
			"subjects":           subjects,
		}
	})
	// The fake provider serves HTTPS with its own certificate: the client
	// that trusts it is the one the server uses for the provider's calls.
	env.srv.SetOIDCClient(prov.srv.Client())
	return &oidcEnv{env: env, h: env.srv.Routes(), prov: prov}
}

// oidcStart is what the start route answered: the state and the nonce of
// the login attempt, the PKCE challenge the browser was given and the flow
// cookie the browser must send back with the callback.
type oidcStart struct {
	state     string
	nonce     string
	challenge string
	cookie    string
}

// startOIDC performs the start request and returns what the browser got.
func startOIDC(t *testing.T, h http.Handler, next string) oidcStart {
	t.Helper()
	return startOIDCFrom(t, h, next, "192.0.2.1:1234")
}

// startOIDCFrom performs the start request from the given client address
// and returns what the browser got. The address matters: the start route
// is rate limited per client IP.
func startOIDCFrom(t *testing.T, h http.Handler, next, remoteAddr string) oidcStart {
	t.Helper()
	target := "/signin/oidc"
	if next != "" {
		target += "?next=" + url.QueryEscape(next)
	}
	req := httptest.NewRequest("GET", target, nil)
	req.RemoteAddr = remoteAddr
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("start: status %d, want 302 (%s)", rec.Code, rec.Body.String())
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("start: bad Location %q: %v", rec.Header().Get("Location"), err)
	}
	q := loc.Query()
	if q.Get("code_challenge") == "" {
		t.Fatalf("start: no PKCE challenge in %q", loc.String())
	}
	if q.Get("code_challenge_method") != "S256" {
		t.Fatalf("start: code_challenge_method = %q, want S256", q.Get("code_challenge_method"))
	}
	if q.Get("nonce") == "" {
		t.Fatalf("start: no nonce in %q", loc.String())
	}
	return oidcStart{
		state:     q.Get("state"),
		nonce:     q.Get("nonce"),
		challenge: q.Get("code_challenge"),
		cookie:    flowCookie(rec),
	}
}

// callbackOIDC performs the callback request with the flow cookie of the
// start.
func callbackOIDC(t *testing.T, h http.Handler, st oidcStart, code string) *httptest.ResponseRecorder {
	t.Helper()
	return callbackOIDCWithCookie(t, h, st.state, code, st.cookie)
}

// callbackOIDCWithCookie performs the callback request with the given flow
// cookie value (an empty value sends no cookie at all).
func callbackOIDCWithCookie(t *testing.T, h http.Handler, state, code, cookie string) *httptest.ResponseRecorder {
	t.Helper()
	target := "/signin/oidc/callback?state=" + url.QueryEscape(state) + "&code=" + url.QueryEscape(code)
	req := httptest.NewRequest("GET", target, nil)
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: oidcTestCookie, Value: cookie})
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// flowCookie returns the value of the flow cookie of a response ("" when
// there is none).
func flowCookie(rec *httptest.ResponseRecorder) string {
	c := findCookie(rec, oidcTestCookie)
	if c == nil {
		return ""
	}
	return c.Value
}

// findCookie returns the cookie with the given name of a response (nil when
// there is none).
func findCookie(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// sessionCookie returns the value of the aja_session cookie of a response
// ("" when there is none).
func sessionCookie(rec *httptest.ResponseRecorder) string {
	c := findCookie(rec, "aja_session")
	if c == nil {
		return ""
	}
	return c.Value
}

// errorCode returns the machine-readable code of an OIDC error page ("" when
// the response carries none).
func errorCode(rec *httptest.ResponseRecorder) string {
	return rec.Header().Get("X-Aja-Error")
}

// auditLines returns the raw lines of the audit file.
func auditLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) != "" {
			out = append(out, line)
		}
	}
	return out
}

// TestOIDCHappyPath: the sign-in creates a session and audits it.
func TestOIDCHappyPath(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := setupOIDCServer(t, prov, map[string]string{oidcTestSubject: oidcTestPerson})

	st := startOIDC(t, env.h, "")
	prov.setToken(prov.claimsFor(oidcTestSubject, st.nonce), "RS256")
	rec := callbackOIDC(t, env.h, st, "the-code")
	if rec.Code != http.StatusFound {
		t.Fatalf("callback: status %d, want 302 (%s)", rec.Code, rec.Body.String())
	}
	// The token exchange carries the PKCE verifier: its SHA-256 is the
	// challenge the browser was given.
	verifier := prov.lastVerifier()
	if verifier == "" {
		t.Fatal("the token request carried no PKCE verifier")
	}
	sum := sha256.Sum256([]byte(verifier))
	if got := base64.RawURLEncoding.EncodeToString(sum[:]); got != st.challenge {
		t.Fatalf("the PKCE verifier does not match the challenge: %q != %q", got, st.challenge)
	}
	if got := rec.Header().Get("Location"); got != "/" {
		t.Fatalf("callback: Location = %q, want %q", got, "/")
	}
	token := sessionCookie(rec)
	if token == "" {
		t.Fatal("callback: no session cookie")
	}
	// The session is marked as an OIDC session (it has no passkey behind
	// it: every approval still needs the person's own passkey).
	if got := env.env.srv.SessionViaForTest(token); got != "oidc" {
		t.Fatalf("the session was created by %q, want %q", got, "oidc")
	}
	// The session works: /api/me names the person the subject maps to.
	req := httptest.NewRequest("GET", "/api/me", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: token})
	meRec := httptest.NewRecorder()
	env.h.ServeHTTP(meRec, req)
	var me map[string]any
	if err := json.Unmarshal(meRec.Body.Bytes(), &me); err != nil {
		t.Fatal(err)
	}
	if me["person"] != oidcTestPerson {
		t.Fatalf("me: person = %v, want %q", me["person"], oidcTestPerson)
	}
	// The audit log records the sign-in with its method and its subject.
	lines := auditLines(t, env.env.auditFile)
	found := false
	for _, line := range lines {
		if !strings.Contains(line, `"event":"signed_in"`) {
			continue
		}
		found = true
		if !strings.Contains(line, `"method":"oidc"`) {
			t.Fatalf("signed_in line has no method: %s", line)
		}
		if !strings.Contains(line, `"sub":"`+oidcTestSubject+`"`) {
			t.Fatalf("signed_in line has no subject: %s", line)
		}
	}
	if !found {
		t.Fatalf("no signed_in event in the audit log: %v", lines)
	}
}

// TestOIDCFlowCookie: the start sets the flow cookie that binds the login
// attempt to the browser, and the callback clears it.
func TestOIDCFlowCookie(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := setupOIDCServer(t, prov, map[string]string{oidcTestSubject: oidcTestPerson})

	req := httptest.NewRequest("GET", "/signin/oidc", nil)
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("start: status %d, want 302", rec.Code)
	}
	c := findCookie(rec, oidcTestCookie)
	if c == nil {
		t.Fatal("start: no flow cookie")
	}
	if c.Value == "" {
		t.Fatal("start: the flow cookie is empty")
	}
	if !c.HttpOnly {
		t.Fatal("start: the flow cookie is not HttpOnly")
	}
	if !c.Secure {
		t.Fatal("start: the flow cookie is not Secure")
	}
	if c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("start: the flow cookie SameSite = %v, want Lax", c.SameSite)
	}
	if c.Path != "/" {
		t.Fatalf("start: the flow cookie path = %q, want %q", c.Path, "/")
	}
	if c.MaxAge != 600 {
		t.Fatalf("start: the flow cookie Max-Age = %d, want 600", c.MaxAge)
	}

	// The callback clears the cookie: it is single use.
	st := startOIDC(t, env.h, "")
	prov.setToken(prov.claimsFor(oidcTestSubject, st.nonce), "RS256")
	cbRec := callbackOIDC(t, env.h, st, "the-code")
	cleared := findCookie(cbRec, oidcTestCookie)
	if cleared == nil {
		t.Fatal("callback: the flow cookie was not cleared")
	}
	if cleared.Value != "" || cleared.MaxAge >= 0 {
		t.Fatalf("callback: the flow cookie was not cleared: value %q, Max-Age %d", cleared.Value, cleared.MaxAge)
	}
}

// TestOIDCCallbackNeedsTheFlowCookie: the answer belongs to the browser
// that started the sign-in. A callback URL that was captured and opened
// somewhere else opens nothing.
func TestOIDCCallbackNeedsTheFlowCookie(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := setupOIDCServer(t, prov, map[string]string{oidcTestSubject: oidcTestPerson})

	// No cookie at all: the answer opens nothing.
	st := startOIDC(t, env.h, "")
	prov.setToken(prov.claimsFor(oidcTestSubject, st.nonce), "RS256")
	rec := callbackOIDCWithCookie(t, env.h, st.state, "the-code", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("callback without the cookie: status %d, want 400", rec.Code)
	}
	if got := errorCode(rec); got != "oidc_state_invalid" {
		t.Fatalf("callback without the cookie: error code = %q, want %q", got, "oidc_state_invalid")
	}
	if sessionCookie(rec) != "" {
		t.Fatal("callback without the cookie: a session cookie was set")
	}

	// Another browser's cookie: the answer opens nothing either.
	st = startOIDC(t, env.h, "")
	rec = callbackOIDCWithCookie(t, env.h, st.state, "the-code", "another-browser-cookie")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("callback with another cookie: status %d, want 400", rec.Code)
	}
	if got := errorCode(rec); got != "oidc_state_invalid" {
		t.Fatalf("callback with another cookie: error code = %q, want %q", got, "oidc_state_invalid")
	}
	if sessionCookie(rec) != "" {
		t.Fatal("callback with another cookie: a session cookie was set")
	}
}

// TestOIDCRateLimited: the sign-in start is rate limited per client IP: at
// most ten starts a minute, the next one is refused.
func TestOIDCRateLimited(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := setupOIDCServer(t, prov, map[string]string{oidcTestSubject: oidcTestPerson})

	for i := 0; i < 10; i++ {
		startOIDC(t, env.h, "")
	}
	req := httptest.NewRequest("GET", "/signin/oidc", nil)
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("the eleventh start: status %d, want 429", rec.Code)
	}
	if got := errorCode(rec); got != "rate_limited" {
		t.Fatalf("the eleventh start: error code = %q, want %q", got, "rate_limited")
	}
	// Another client IP is not refused: the limit is per IP.
	startOIDCFrom(t, env.h, "", "198.51.100.7:4321")
}

// TestOIDCTrailingSlashIssuer: a provider whose issuer ends with a slash
// works. The configured issuer is used exactly as it is written, so the
// discovery document and the ID token carry the same issuer.
func TestOIDCTrailingSlashIssuer(t *testing.T) {
	t.Parallel()
	prov := newFakeProviderAt(t, "/application/o/aja/")
	env := setupOIDCServer(t, prov, map[string]string{oidcTestSubject: oidcTestPerson})

	st := startOIDC(t, env.h, "")
	prov.setToken(prov.claimsFor(oidcTestSubject, st.nonce), "RS256")
	rec := callbackOIDC(t, env.h, st, "the-code")
	if rec.Code != http.StatusFound {
		t.Fatalf("callback: status %d, want 302 (%s)", rec.Code, rec.Body.String())
	}
	if sessionCookie(rec) == "" {
		t.Fatal("callback: no session cookie")
	}
}

// TestOIDCDiscoveryIsCached: the discovery document is fetched once, not
// once per sign-in.
func TestOIDCDiscoveryIsCached(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := setupOIDCServer(t, prov, map[string]string{oidcTestSubject: oidcTestPerson})

	startOIDC(t, env.h, "")
	startOIDC(t, env.h, "")
	if got := prov.discoveryCount(); got != 1 {
		t.Fatalf("discovery requests = %d, want 1", got)
	}
}

// TestOIDCReplayedState: a state is single use.
func TestOIDCReplayedState(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := setupOIDCServer(t, prov, map[string]string{oidcTestSubject: oidcTestPerson})

	st := startOIDC(t, env.h, "")
	prov.setToken(prov.claimsFor(oidcTestSubject, st.nonce), "RS256")
	first := callbackOIDC(t, env.h, st, "the-code")
	if first.Code != http.StatusFound {
		t.Fatalf("first callback: status %d, want 302", first.Code)
	}
	second := callbackOIDC(t, env.h, st, "the-code")
	if second.Code != http.StatusBadRequest {
		t.Fatalf("replayed state: status %d, want 400", second.Code)
	}
	if !strings.Contains(second.Body.String(), "This sign-in link has expired. Start again.") {
		t.Fatalf("replayed state: body = %q", second.Body.String())
	}
	if sessionCookie(second) != "" {
		t.Fatal("replayed state: a session cookie was set")
	}
}

// TestOIDCBadIDTokenRefused: an ID token that is not exactly the one this
// client asked for is refused with the documented oidc_token_invalid
// (docs/identity.md: the error catalogue does not grow) and no session cookie:
// a nonce other than the attempt's, another audience or issuer, an unsigned
// token (alg none) and one signed with the client secret (HS256; the
// algorithm allowlist is RS256 and ES256).
func TestOIDCBadIDTokenRefused(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		claims func(claims map[string]any)
		alg    string
	}{
		{"wrong nonce", func(c map[string]any) { c["nonce"] = "another-nonce" }, "RS256"},
		{"wrong aud", func(c map[string]any) { c["aud"] = "another-client" }, "RS256"},
		{"wrong iss", func(c map[string]any) { c["iss"] = "https://evil.example.com" }, "RS256"},
		{"alg none", func(map[string]any) {}, "none"},
		{"HS256", func(map[string]any) {}, "HS256"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			prov := newFakeProvider(t)
			env := setupOIDCServer(t, prov, map[string]string{oidcTestSubject: oidcTestPerson})

			st := startOIDC(t, env.h, "")
			claims := prov.claimsFor(oidcTestSubject, st.nonce)
			tc.claims(claims)
			prov.setToken(claims, tc.alg)
			rec := callbackOIDC(t, env.h, st, "the-code")
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s: status %d, want 401", tc.name, rec.Code)
			}
			if got := errorCode(rec); got != "oidc_token_invalid" {
				t.Fatalf("%s: error code = %q, want %q", tc.name, got, "oidc_token_invalid")
			}
			if sessionCookie(rec) != "" {
				t.Fatalf("%s: a session cookie was set", tc.name)
			}
		})
	}
}

// TestOIDCUnknownSubject: a subject the installation does not know is
// refused with a page and an audit event naming the subject.
func TestOIDCUnknownSubject(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := setupOIDCServer(t, prov, map[string]string{oidcTestSubject: oidcTestPerson})

	st := startOIDC(t, env.h, "")
	prov.setToken(prov.claimsFor("00u-unknown", st.nonce), "RS256")
	rec := callbackOIDC(t, env.h, st, "the-code")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unknown subject: status %d, want 403", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Your Okta account isn't linked to aja yet. Ask an admin to add it.") {
		t.Fatalf("unknown subject: body = %q", rec.Body.String())
	}
	if got := errorCode(rec); got != "unknown_entity" {
		t.Fatalf("unknown subject: error code = %q, want %q", got, "unknown_entity")
	}
	if sessionCookie(rec) != "" {
		t.Fatal("unknown subject: a session cookie was set")
	}
	// The audit event carries the subject: it is what the operator adds
	// to the configuration.
	lines := auditLines(t, env.env.auditFile)
	found := false
	for _, line := range lines {
		if !strings.Contains(line, `"event":"oidc_link_missing"`) {
			continue
		}
		found = true
		if !strings.Contains(line, `"sub":"00u-unknown"`) {
			t.Fatalf("oidc_link_missing line has no subject: %s", line)
		}
	}
	if !found {
		t.Fatalf("no oidc_link_missing event in the audit log: %v", lines)
	}
}

// TestOIDCMissingSubject: an ID token without a subject names nobody: it is
// refused with oidc_token_invalid (docs/identity.md,
// callback) and it is not an unlinked account. The same holds for a
// token whose subject is empty.
func TestOIDCMissingSubject(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		empty bool
	}{
		{"missing", false},
		{"empty", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prov := newFakeProvider(t)
			env := setupOIDCServer(t, prov, map[string]string{oidcTestSubject: oidcTestPerson})

			st := startOIDC(t, env.h, "")
			claims := prov.claimsFor(oidcTestSubject, st.nonce)
			if tc.empty {
				claims["sub"] = ""
			} else {
				delete(claims, "sub")
			}
			prov.setToken(claims, "RS256")
			rec := callbackOIDC(t, env.h, st, "the-code")
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s subject: status %d, want 401", tc.name, rec.Code)
			}
			if got := errorCode(rec); got != "oidc_token_invalid" {
				t.Fatalf("%s subject: error code = %q, want %q", tc.name, got, "oidc_token_invalid")
			}
			if sessionCookie(rec) != "" {
				t.Fatalf("%s subject: a session cookie was set", tc.name)
			}
			// A token without a subject is not an account that needs
			// linking: no link event is written.
			for _, line := range auditLines(t, env.env.auditFile) {
				if strings.Contains(line, `"event":"oidc_link_missing"`) {
					t.Fatalf("%s subject: the audit log has a link event: %s", tc.name, line)
				}
			}
		})
	}
}

// TestOIDCStateIsHashed: the login attempt is keyed by the SHA-256 of the
// state (docs/identity.md, start step 2), so the
// bearer token the browser carries is never kept in the clear.
func TestOIDCStateIsHashed(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := setupOIDCServer(t, prov, map[string]string{oidcTestSubject: oidcTestPerson})

	st := startOIDC(t, env.h, "")
	keys := env.env.srv.OIDCAttemptKeysForTest()
	sum := sha256.Sum256([]byte(st.state))
	want := hex.EncodeToString(sum[:])
	found := false
	for _, k := range keys {
		if k == st.state {
			t.Fatalf("the login attempt is keyed by the state itself: %v", keys)
		}
		if k == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("the login attempt is not keyed by the SHA-256 of the state: %v", keys)
	}
}

// TestOIDCNextIsIgnored: a next that is not a page of this server is
// ignored: the sign-in ends at the inbox.
func TestOIDCNextIsIgnored(t *testing.T) {
	t.Parallel()
	for _, next := range []string{"//evil.com", "https://evil.com", "evil.com", "/\\evil.com"} {
		t.Run(next, func(t *testing.T) {
			prov := newFakeProvider(t)
			env := setupOIDCServer(t, prov, map[string]string{oidcTestSubject: oidcTestPerson})

			st := startOIDC(t, env.h, next)
			prov.setToken(prov.claimsFor(oidcTestSubject, st.nonce), "RS256")
			rec := callbackOIDC(t, env.h, st, "the-code")
			if rec.Code != http.StatusFound {
				t.Fatalf("callback: status %d, want 302", rec.Code)
			}
			if got := rec.Header().Get("Location"); got != "/" {
				t.Fatalf("callback: Location = %q, want %q", got, "/")
			}
		})
	}
}

// TestOIDCNextIsKept: a same-site next is the page the sign-in returns to.
func TestOIDCNextIsKept(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := setupOIDCServer(t, prov, map[string]string{oidcTestSubject: oidcTestPerson})

	st := startOIDC(t, env.h, "/teams")
	prov.setToken(prov.claimsFor(oidcTestSubject, st.nonce), "RS256")
	rec := callbackOIDC(t, env.h, st, "the-code")
	if rec.Code != http.StatusFound {
		t.Fatalf("callback: status %d, want 302", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "/teams" {
		t.Fatalf("callback: Location = %q, want %q", got, "/teams")
	}
}

// TestSafeNext: the page a sign-in may return to is a same-site path. A
// control character or a backslash anywhere in the value is refused (a
// browser normalises "/\evil.example" to "//evil.example").
func TestSafeNext(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{
		"//evil.com",
		"https://evil.com",
		"evil.com",
		"/%09/evil.com",
		"/%0d/evil.com",
		"/%0a/evil.com",
		"/%5Cevil",
		"/\\evil",
		"/\t/evil.com",
	} {
		if got := server.SafeNextForTest(bad); got != "" {
			t.Errorf("safeNext(%q) = %q, want %q", bad, got, "")
		}
	}
	for _, good := range []string{"/", "/inbox", "/inbox?x=1", "/teams/aja"} {
		if got := server.SafeNextForTest(good); got != good {
			t.Errorf("safeNext(%q) = %q, want %q", good, got, good)
		}
	}
}

// TestOIDCFirstPasskey: an OIDC session for a person with no passkey may
// register their first one within 10 minutes of the sign-in; once the
// person owns a passkey the unchanged rule applies again.
func TestOIDCFirstPasskey(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := setupOIDCServer(t, prov, map[string]string{oidcTestSubject: oidcTestPerson})

	base := time.Now()
	env.env.srv.SetNow(func() time.Time { return base })

	// The person owns no passkey yet: the first one may be registered
	// seven minutes after the OIDC sign-in (the ten-minute window).
	token := signInOIDC(t, env, base)
	env.env.srv.SetNow(func() time.Time { return base.Add(7 * time.Minute) })
	if code := addPasskey(t, env, token, "first-passkey").Code; code != http.StatusOK {
		t.Fatalf("add passkey: status %d, want 200", code)
	}

	// The person owns a passkey now: an OIDC session never counts as a
	// recent passkey sign-in, so the same request is refused.
	token = signInOIDC(t, env, base)
	env.env.srv.SetNow(func() time.Time { return base.Add(7 * time.Minute) })
	rec := addPasskey(t, env, token, "second-passkey")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("add passkey with a passkey: status %d, want 403", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "reauth_required") {
		t.Fatalf("add passkey with a passkey: body = %q, want the reauth_required error", rec.Body.String())
	}
}

// TestOIDCFirstPasskeyWindowEnds: the window of the first passkey is ten
// minutes: an OIDC session of a person with no passkey is refused after
// it.
func TestOIDCFirstPasskeyWindowEnds(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := setupOIDCServer(t, prov, map[string]string{oidcTestSubject: oidcTestPerson})

	base := time.Now()
	env.env.srv.SetNow(func() time.Time { return base })
	token := signInOIDC(t, env, base)

	// Eleven minutes after the sign-in the window is closed.
	env.env.srv.SetNow(func() time.Time { return base.Add(11 * time.Minute) })
	rec := addPasskey(t, env, token, "too-late-passkey")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("add passkey after the window: status %d, want 403", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "reauth_required") {
		t.Fatalf("add passkey after the window: body = %q, want the reauth_required error", rec.Body.String())
	}
}

// TestOIDCIsNotARecentSignin: an OIDC session never counts as a recent
// passkey sign-in: every route that wants one refuses it.
func TestOIDCIsNotARecentSignin(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := setupOIDCServer(t, prov, map[string]string{oidcTestSubject: oidcTestPerson})

	base := time.Now()
	env.env.srv.SetNow(func() time.Time { return base })

	// The person owns a passkey (the first one, registered with the OIDC
	// session itself).
	token := signInOIDC(t, env, base)
	if code := addPasskey(t, env, token, "the-first-passkey").Code; code != http.StatusOK {
		t.Fatalf("add passkey: status %d, want 200", code)
	}

	// A fresh OIDC session of a person who owns a passkey: it is refused
	// everywhere a recent sign-in is needed.
	token = signInOIDC(t, env, base)
	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"add a passkey", "POST", "/api/passkeys", `{"name":"another","credential_id":"cred-another","public_key_spki":"","alg":-8}`},
		{"remove a passkey", "DELETE", "/api/passkeys/cred-the-first-passkey_-", ""},
		{"send an invite", "POST", "/api/invites", `{"name":"newcomer"}`},
		{"change the notification prefs", "PUT", "/api/me/notifications", `{"server":"","topic":"","token":""}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			req.Header.Set("X-Aja", "1")
			req.AddCookie(&http.Cookie{Name: "aja_session", Value: token})
			rec := httptest.NewRecorder()
			env.h.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403 (%s)", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "reauth_required") {
				t.Fatalf("body = %q, want the reauth_required error", rec.Body.String())
			}
		})
	}
}

// signInOIDC signs in over OIDC at the given time and returns the session
// cookie value.
func signInOIDC(t *testing.T, env *oidcEnv, now time.Time) string {
	t.Helper()
	env.env.srv.SetNow(func() time.Time { return now })
	st := startOIDC(t, env.h, "")
	env.prov.setToken(env.prov.claimsFor(oidcTestSubject, st.nonce), "RS256")
	rec := callbackOIDC(t, env.h, st, "the-code")
	if rec.Code != http.StatusFound {
		t.Fatalf("callback: status %d, want 302 (%s)", rec.Code, rec.Body.String())
	}
	token := sessionCookie(rec)
	if token == "" {
		t.Fatal("callback: no session cookie")
	}
	return token
}

// addPasskey registers a passkey with the given session cookie.
func addPasskey(t *testing.T, env *oidcEnv, token, name string) *httptest.ResponseRecorder {
	t.Helper()
	h := env.h
	body, _ := json.Marshal(withAtt(map[string]any{
		"name": name,
	}, attest(t, h, "add", token, freshKey(t), canonID("cred-"+name))))
	req := httptest.NewRequest("POST", "/api/passkeys", strings.NewReader(string(body)))
	req.Header.Set("X-Aja", "1")
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: token})
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	return rec
}

// TestOIDCAttemptExpires: a login attempt lives for ten minutes.
func TestOIDCAttemptExpires(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := setupOIDCServer(t, prov, map[string]string{oidcTestSubject: oidcTestPerson})

	base := time.Now()
	env.env.srv.SetNow(func() time.Time { return base })
	st := startOIDC(t, env.h, "")
	prov.setToken(prov.claimsFor(oidcTestSubject, st.nonce), "RS256")

	// Eleven minutes later the attempt is gone.
	env.env.srv.SetNow(func() time.Time { return base.Add(11 * time.Minute) })
	rec := callbackOIDC(t, env.h, st, "the-code")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expired attempt: status %d, want 400", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "This sign-in link has expired. Start again.") {
		t.Fatalf("expired attempt: body = %q", rec.Body.String())
	}
	if sessionCookie(rec) != "" {
		t.Fatal("expired attempt: a session cookie was set")
	}
}

// TestOIDCAttemptCap: at most a thousand login attempts are kept; the
// oldest one is dropped when the cap is reached. The starts come from
// different client addresses: the start route is rate limited per IP.
func TestOIDCAttemptCap(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := setupOIDCServer(t, prov, map[string]string{oidcTestSubject: oidcTestPerson})

	// The clock moves on with every start, so the attempts have a strict
	// order and the oldest one is the first.
	now := time.Now()
	env.env.srv.SetNow(func() time.Time { return now })
	first := startOIDCFrom(t, env.h, "", "10.1.0.1:1234")
	for i := 1; i <= 1000; i++ {
		now = now.Add(10 * time.Millisecond)
		startOIDCFrom(t, env.h, "", fmt.Sprintf("10.0.%d.%d:1234", i/256, i%256))
	}
	// A thousand attempts are kept and the first one was dropped.
	keys := env.env.srv.OIDCAttemptKeysForTest()
	if len(keys) != 1000 {
		t.Fatalf("kept login attempts = %d, want 1000", len(keys))
	}
	sum := sha256.Sum256([]byte(first.state))
	firstKey := hex.EncodeToString(sum[:])
	for _, k := range keys {
		if k == firstKey {
			t.Fatal("the oldest login attempt was not dropped")
		}
	}
	// The dropped attempt is refused.
	rec := callbackOIDC(t, env.h, first, "the-code")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("dropped attempt: status %d, want 400", rec.Code)
	}
}

// TestOIDCcannotApprove: an OIDC session cannot approve a request: the
// approval needs the person's own passkey signature.
func TestOIDCcannotApprove(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := setupOIDCServer(t, prov, map[string]string{oidcTestSubject: oidcTestPerson})

	st := startOIDC(t, env.h, "")
	prov.setToken(prov.claimsFor(oidcTestSubject, st.nonce), "RS256")
	rec := callbackOIDC(t, env.h, st, "the-code")
	if rec.Code != http.StatusFound {
		t.Fatalf("callback: status %d, want 302", rec.Code)
	}
	token := sessionCookie(rec)
	if token == "" {
		t.Fatal("callback: no session cookie")
	}

	// A request the OIDC session's person may approve (the person is in
	// the approvers group of the test policy).
	code, out := env.env.post(t, env.h, "POST", "/api/requests", env.env.token, map[string]any{
		"host":        "web1",
		"login":       "deploy",
		"public_key":  env.env.agentPub,
		"ttl_seconds": 600,
		"command":     "echo hello",
		"reason":      "testing",
	})
	if code != http.StatusCreated {
		t.Fatalf("create request: status %d body %v", code, out)
	}
	id, _ := out["id"].(string)

	// The session alone is not enough: the approval endpoint wants a
	// passkey assertion and there is none.
	body := strings.NewReader(`{"credential_id":"nope","client_data_json":"","authenticator_data":"","signature":""}`)
	req := httptest.NewRequest("POST", "/api/requests/"+id+"/approve", body)
	req.Header.Set("X-Aja", "1")
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: token})
	approveRec := httptest.NewRecorder()
	env.h.ServeHTTP(approveRec, req)
	if approveRec.Code < 400 {
		t.Fatalf("approve with a session only: status %d, want an error", approveRec.Code)
	}

	// The request is still pending: nothing was approved.
	getRec := httptest.NewRecorder()
	getReq := httptest.NewRequest("GET", "/api/requests/"+id, nil)
	getReq.Header.Set("Authorization", "Bearer "+env.env.token)
	env.h.ServeHTTP(getRec, getReq)
	var got map[string]any
	if err := json.Unmarshal(getRec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["state"] != "pending" {
		t.Fatalf("request state = %v, want pending", got["state"])
	}
}

// TestOIDCProviderUnavailable: a provider that cannot be reached shows the
// sign-in page's message and creates no session. The passkey sign-in does
// not depend on the provider, so the server keeps running.
func TestOIDCProviderUnavailable(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "oidc-secret")
	if err := os.WriteFile(secretFile, []byte(oidcTestSecret), 0600); err != nil {
		t.Fatal(err)
	}
	// Nothing listens on this port: the discovery fails.
	env := setupServerInDir(t, dir, func(cfg map[string]any) {
		cfg["oidc"] = map[string]any{
			"issuer":             "https://127.0.0.1:1/oauth2/default",
			"client_id":          oidcTestClientID,
			"client_secret_file": secretFile,
			"subjects":           map[string]string{oidcTestSubject: oidcTestPerson},
		}
	})
	h := env.srv.Routes()
	req := httptest.NewRequest("GET", "/signin/oidc", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable provider: status %d, want 503", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Sign in with Okta is not available right now.") {
		t.Fatalf("unavailable provider: body = %q", rec.Body.String())
	}
	if sessionCookie(rec) != "" {
		t.Fatal("unavailable provider: a session cookie was set")
	}
}

// TestOIDCWithoutTheBlock: without the "oidc" block the feature is off and
// the sign-in does not start.
func TestOIDCWithoutTheBlock(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	req := httptest.NewRequest("GET", "/signin/oidc", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusFound && strings.Contains(rec.Header().Get("Location"), "/authorize") {
		t.Fatalf("the OIDC sign-in started without the oidc block: %s", rec.Header().Get("Location"))
	}
}

// TestOIDCStartupRefusesAnUnknownPerson: a subject that names a person the
// installation does not know stops the server at startup.
func TestOIDCStartupRefusesAnUnknownPerson(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "oidc-secret")
	if err := os.WriteFile(secretFile, []byte(oidcTestSecret), 0600); err != nil {
		t.Fatal(err)
	}
	// The policy of the test names "gracie"; "nosuchperson" is in neither
	// the policy nor the passkeys.
	cfgPath := writeOIDCConfig(t, dir, secretFile, prov.issuer(), map[string]string{
		oidcTestSubject: "nosuchperson",
	})
	err := loadServer(cfgPath)
	if err == nil {
		t.Fatal("the server started with a subject naming an unknown person")
	}
	if !strings.Contains(err.Error(), oidcTestSubject) {
		t.Fatalf("the startup error does not name the subject: %v", err)
	}
}

// TestOIDCStartupRefusesAnApproverGroup: a subject that names an approver
// group is refused at startup: the approver lists of the settings block and
// of the rules hold group names, not people.
func TestOIDCStartupRefusesAnApproverGroup(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "oidc-secret")
	if err := os.WriteFile(secretFile, []byte(oidcTestSecret), 0600); err != nil {
		t.Fatal(err)
	}
	// The policy of the test has the group "ops" as an approver group;
	// nobody is called "ops".
	cfgPath := writeOIDCConfig(t, dir, secretFile, prov.issuer(), map[string]string{
		oidcTestSubject: "ops",
	})
	err := loadServer(cfgPath)
	if err == nil {
		t.Fatal("the server started with a subject naming an approver group")
	}
	if !strings.Contains(err.Error(), oidcTestSubject) {
		t.Fatalf("the startup error does not name the subject: %v", err)
	}
}

// TestOIDCStartupAcceptsAKnownPerson: the startup check accepts the people
// the installation knows: a member of a team, an owner or an admin of the
// roles block, and a person who owns a passkey.
func TestOIDCStartupAcceptsAKnownPerson(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	root := t.TempDir()
	secretFile := filepath.Join(root, "oidc-secret")
	if err := os.WriteFile(secretFile, []byte(oidcTestSecret), 0600); err != nil {
		t.Fatal(err)
	}
	// The policy names a team member ("gracie"), an owner ("theowner") and
	// an admin ("theadmin"); the approver lists hold the team "ops".
	const policyText = `group "ops" {
  members = ["gracie"]
}

roles {
  owners = ["theowner"]
  admins = ["theadmin"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`
	for _, tc := range []struct {
		name     string
		person   string
		passkeys bool
	}{
		{"a team member", "gracie", false},
		{"an owner of the roles block", "theowner", false},
		{"an admin of the roles block", "theadmin", false},
		{"a person with a passkey", "passkeyperson", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(root, strings.ReplaceAll(tc.name, " ", "-"))
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			cfgPath := writeOIDCConfig(t, dir, secretFile, prov.issuer(), map[string]string{
				oidcTestSubject: tc.person,
			}, policyText)
			if tc.passkeys {
				// The person owns a passkey and is in no team and in no
				// role: the passkey is what makes them a person.
				spki, _, err := softkey.NewEd25519()
				if err != nil {
					t.Fatal(err)
				}
				raw, err := json.Marshal([]map[string]any{{
					"name":            "passkeyperson",
					"person":          tc.person,
					"credential_id":   "cred-passkeyperson_-",
					"public_key_spki": spki,
					"alg":             -8,
				}})
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "passkeys.json"), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := loadServer(cfgPath); err != nil {
				t.Fatalf("the server refused a person it knows: %v", err)
			}
		})
	}
}

// writeOIDCConfig writes a configuration with the OIDC block (and a CA
// key, a policy and the rest of the required fields) and returns its path.
// An optional policy text replaces the policy of the test.
func writeOIDCConfig(t *testing.T, dir, secretFile, issuer string, subjects map[string]string, policyText ...string) string {
	t.Helper()
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeOpenSSHKey(caPriv, filepath.Join(dir, "ca_ed25519")); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{
		"listen":        "127.0.0.1:0",
		"public_url":    testOrigin,
		"rp_id":         testRPID,
		"ca_key_file":   filepath.Join(dir, "ca_ed25519"),
		"passkeys_file": filepath.Join(dir, "passkeys.json"),
		"audit_file":    filepath.Join(dir, "audit.jsonl"),
		"state_file":    filepath.Join(dir, "state.json"),
		"agents": map[string]any{
			"assistant": map[string]any{"token_sha256": sha256Hex("agent-token-123")},
		},
		"hosts": map[string]any{
			"web1": map[string]any{
				"address":   "192.0.2.10:22",
				"host_keys": []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample"},
				"logins":    []string{"deploy"},
			},
		},
		"policy": map[string]any{
			"max_ttl_seconds":                   3600,
			"max_open_requests_per_agent":       0,
			"max_requests_per_minute_per_agent": 0,
			"approval_window_seconds":           600,
			"k8s_max_ttl_seconds":               3600,
		},
		"oidc": map[string]any{
			"issuer":             issuer,
			"client_id":          oidcTestClientID,
			"client_secret_file": secretFile,
			"subjects":           subjects,
		},
	}
	text := ""
	if len(policyText) > 0 {
		text = policyText[0]
	}
	addPolicyConfig(t, cfg, dir, "", text)
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "poc.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// loadServer loads the configuration and starts the server, returning the
// error of the load (the startup error).
func loadServer(cfgPath string) error {
	c, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	_, err = server.New(c)
	return err
}
