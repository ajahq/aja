package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/passkey"
	"github.com/ajahq/aja/internal/policy"
)

const (
	// oidcAttemptTTL is how long a login attempt (the nonce and the PKCE
	// verifier) stays valid.
	oidcAttemptTTL = 10 * time.Minute
	// maxOIDCAttempts is the number of outstanding login attempts kept at
	// once; the oldest one is dropped when the cap is reached.
	maxOIDCAttempts = 1000
	// oidcHTTPTimeout is the timeout of one call to the provider
	// (discovery, JWKS, token exchange).
	oidcHTTPTimeout = 30 * time.Second
	// oidcSessionVia marks a session created by an OIDC sign-in.
	oidcSessionVia = "oidc"
	// oidcAuditMethod is the sign-in method written to the audit log.
	oidcAuditMethod = "oidc"
	// oidcCookieName is the name of the flow cookie that binds a login
	// attempt to the browser that started it. The "__Host-" prefix is
	// required by the browser rules: the cookie is Secure, its path is
	// "/" and it carries no domain.
	oidcCookieName = "__Host-aja_oidc"
	// oidcRateLimit is the number of sign-in starts one client IP may
	// make per minute.
	oidcRateLimit = 10
)

// The messages the browser is shown when the sign-in does not complete.
const (
	oidcMsgExpired = "This sign-in link has expired. Start again."
	oidcMsgFailed  = "Sign-in could not be completed. Start again."
	oidcMsgNoLink  = "Your Okta account isn't linked to aja yet. Ask an admin to add it."
)

// oidcMsgNoServer is the message the browser is shown when the provider
// cannot be reached. It names the sign-in the person tried, with the
// configured button label.
func oidcMsgNoServer(label string) string {
	return label + " is not available right now. Try again later."
}

// oidcAttempt is one outstanding OIDC login attempt: the nonce and the
// PKCE verifier the server keeps, and the page to return to. It is single
// use: the callback looks it up and deletes it.
//
// The attempt does not hold the state: the state is the browser's bearer
// token and the attempt is keyed by its SHA-256 (docs/identity.md, start step 2: "keyed by the hash of `state` (SHA-256)"), so the
// state itself is never kept in the server's memory.
type oidcAttempt struct {
	nonce    string
	verifier string
	next     string
	// cookieHash is the hex-encoded SHA-256 of the flow cookie the
	// browser was given: the callback refuses an answer that comes
	// without that cookie (a captured callback URL opened in another
	// browser). The cookie itself is never kept.
	cookieHash string
	expires    time.Time
}

// oidcConnector holds what the OIDC sign-in needs: the configuration, the
// client secret, the discovered provider and its OAuth2 configuration
// (both cached after the first discovery) and the outstanding login
// attempts.
type oidcConnector struct {
	cfg    *config.OIDC
	secret string

	// provider and oauth are the cached discovery results. They are set
	// together, under the server's mutex, by oidcDiscovery.
	provider *oidc.Provider
	oauth    *oauth2.Config

	// attempts holds the outstanding login attempts, keyed by the
	// SHA-256 of their state.
	attempts map[string]*oidcAttempt
}

// newOIDCConnector builds the OIDC connector from the configuration. The
// issuer must be https, the client id must be set and the client secret
// must be readable from a secret file: a misconfiguration stops the
// server at startup. The provider itself is not contacted here: an
// outage of the provider must not keep the server (and the passkey
// sign-in) down, so the discovery happens on the first sign-in
// (docs/identity.md).
func newOIDCConnector(c *config.Config) (*oidcConnector, error) {
	o := c.OIDC
	if o == nil {
		return nil, nil
	}
	if o.Issuer == "" {
		return nil, errors.New("oidc.issuer: required")
	}
	if !strings.HasPrefix(o.Issuer, "https://") {
		return nil, fmt.Errorf("oidc.issuer: must be an https URL, got %q", o.Issuer)
	}
	if o.ClientID == "" {
		return nil, errors.New("oidc.client_id: required")
	}
	if o.ClientSecretFile == "" {
		return nil, errors.New("oidc.client_secret_file: required")
	}
	if err := config.CheckSecretFile("oidc.client_secret_file", o.ClientSecretFile); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(o.ClientSecretFile)
	if err != nil {
		return nil, fmt.Errorf("oidc.client_secret_file: %w", err)
	}
	secret := strings.TrimSpace(string(raw))
	if secret == "" {
		return nil, errors.New("oidc.client_secret_file: the client secret is empty")
	}
	if o.ButtonLabel == "" {
		o.ButtonLabel = config.DefaultOIDCButtonLabel
	}
	return &oidcConnector{
		cfg:      o,
		secret:   secret,
		attempts: make(map[string]*oidcAttempt),
	}, nil
}

// checkOIDCSubjects refuses to start when a subject maps to a person the
// installation does not know: the person would be able to sign in, but the
// policy and the passkeys do not name them. The error names the subject,
// so the operator knows which link to add.
func checkOIDCSubjects(c *config.Config, people *policy.PeopleDoc, model *policy.Policy, pf passkey.PasskeyFile) error {
	if c.OIDC == nil || people == nil {
		return nil
	}
	for _, e := range people.SSO {
		if !oidcPersonExists(c, model, pf, e.Person) {
			return fmt.Errorf("people text: sso %q: person %q does not exist in the policy or in the passkeys", e.Subject, e.Person)
		}
	}
	return nil
}

// oidcPersonExists reports whether the installation knows the person: the
// policy names them (a member of a group, an owner or an admin) or a
// passkey belongs to them.
//
// Only the places where the policy names a *person* are looked at. The
// approver lists of the settings block and of the rules hold team names,
// not people (the policy resolves them to the members of the named groups,
// internal/policy/schema.go), so a name that happens to be an approver
// team is not a person and must not make the check pass.
func oidcPersonExists(c *config.Config, model *policy.Policy, pf passkey.PasskeyFile, person string) bool {
	for _, pk := range pf {
		if personOfPasskey(c, pk) == person {
			return true
		}
	}
	if model == nil {
		return false
	}
	for _, g := range model.Groups {
		for _, m := range g.Members {
			if m == person {
				return true
			}
		}
	}
	if model.Roles != nil {
		for _, o := range model.Roles.Owners {
			if o == person {
				return true
			}
		}
		for _, a := range model.Roles.Admins {
			if a == person {
				return true
			}
		}
	}
	return false
}

// oidcEnabled reports whether the OIDC sign-in is configured. Without the
// "oidc" block the feature is off and the routes do not exist.
func (s *Server) oidcEnabled() bool { return s.oidc != nil }

// oidcButtonLabel returns the label of the sign-in button: the configured
// one, or the default when the configuration does not set it.
func (s *Server) oidcButtonLabel() string {
	if s.oidc == nil || s.oidc.cfg.ButtonLabel == "" {
		return config.DefaultOIDCButtonLabel
	}
	return s.oidc.cfg.ButtonLabel
}

// oidcContext returns the request context with the HTTP client the
// provider's calls use and with the timeout of one call to the provider.
// The caller must call the returned cancel function.
func (s *Server) oidcContext(r *http.Request) (context.Context, context.CancelFunc) {
	ctx := r.Context()
	if s.oidcClient != nil {
		ctx = oidc.ClientContext(ctx, s.oidcClient)
	}
	return context.WithTimeout(ctx, oidcHTTPTimeout)
}

// oidcDiscovery returns the discovered provider and its OAuth2
// configuration. The discovery happens once: the result is cached, so the
// provider is asked for its metadata only once.
func (s *Server) oidcDiscovery(ctx context.Context) (*oidc.Provider, *oauth2.Config, error) {
	s.mu.Lock()
	cached := s.oidc.oauth
	s.mu.Unlock()
	if cached != nil {
		s.mu.Lock()
		prov := s.oidc.provider
		s.mu.Unlock()
		return prov, cached, nil
	}
	prov, err := oidc.NewProvider(ctx, s.oidc.cfg.Issuer)
	if err != nil {
		return nil, nil, err
	}
	oauthCfg := &oauth2.Config{
		ClientID:     s.oidc.cfg.ClientID,
		ClientSecret: s.oidc.secret,
		RedirectURL:  s.origin + "/signin/oidc/callback",
		Scopes:       []string{"openid"},
		Endpoint:     prov.Endpoint(),
	}
	s.mu.Lock()
	if s.oidc.oauth == nil {
		s.oidc.provider = prov
		s.oidc.oauth = oauthCfg
	}
	outProv, outCfg := s.oidc.provider, s.oidc.oauth
	s.mu.Unlock()
	return outProv, outCfg, nil
}

// oidcAttemptKey returns the key a login attempt is stored under: the
// SHA-256 of the state, hex-encoded. The state is the browser's bearer
// token; it is hashed before it is stored, so the server never keeps it in
// the clear.
func oidcAttemptKey(state string) string {
	sum := sha256.Sum256([]byte(state))
	return hex.EncodeToString(sum[:])
}

// storeOIDCAttempt stores a login attempt under the hash of its state. The
// expired attempts are dropped first; when the cap is reached the oldest
// attempt is dropped.
func (s *Server) storeOIDCAttempt(state string, a *oidcAttempt) {
	key := oidcAttemptKey(state)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	for k, at := range s.oidc.attempts {
		if now.After(at.expires) {
			delete(s.oidc.attempts, k)
		}
	}
	for len(s.oidc.attempts) >= maxOIDCAttempts {
		s.dropOldestOIDCAttemptLocked()
	}
	s.oidc.attempts[key] = a
}

// takeOIDCAttempt looks the attempt up by state and deletes it: an attempt
// is single use. It returns nil when the state is unknown or the attempt
// has expired.
func (s *Server) takeOIDCAttempt(state string) *oidcAttempt {
	if state == "" {
		return nil
	}
	key := oidcAttemptKey(state)
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.oidc.attempts[key]
	delete(s.oidc.attempts, key)
	if !ok || s.Now().After(a.expires) {
		return nil
	}
	return a
}

// dropOldestOIDCAttemptLocked drops the attempt that expires first.
// Caller holds s.mu.
func (s *Server) dropOldestOIDCAttemptLocked() {
	oldest := ""
	var oldestExp time.Time
	first := true
	for key, at := range s.oidc.attempts {
		if first || at.expires.Before(oldestExp) {
			oldest, oldestExp, first = key, at.expires, false
		}
	}
	if oldest != "" {
		delete(s.oidc.attempts, oldest)
	}
}

// handleOIDCStart: GET /signin/oidc. It starts the authorization code
// flow: the provider is discovered, a login attempt (the hash of the
// state, the nonce, the PKCE verifier and the hash of the flow cookie) is
// stored and the browser is redirected to the provider.
func (s *Server) handleOIDCStart(w http.ResponseWriter, r *http.Request) {
	if !s.oidcEnabled() {
		http.NotFound(w, r)
		return
	}
	// The rate limit comes first: a flood of starts never reaches the
	// provider (the same pattern as the enrolment limiter).
	if !s.allowOIDCStart(s.clientIP(r)) {
		w.Header().Set("Retry-After", "60")
		s.oidcError(w, http.StatusTooManyRequests, "rate_limited", plainErrorMessages["rate_limited"])
		return
	}
	ctx, cancel := s.oidcContext(r)
	defer cancel()
	_, oauthCfg, err := s.oidcDiscovery(ctx)
	if err != nil {
		s.oidcError(w, http.StatusServiceUnavailable, "unavailable", oidcMsgNoServer(s.oidcButtonLabel()))
		return
	}

	state, nonce := randomToken(), randomToken()
	// The flow cookie binds the login attempt to this browser: the
	// callback refuses an answer that arrives without it.
	cookieValue := randomToken()
	verifier := oauth2.GenerateVerifier()
	s.storeOIDCAttempt(state, &oidcAttempt{
		nonce:      nonce,
		verifier:   verifier,
		next:       safeNext(r.URL.Query().Get("next")),
		cookieHash: oidcCookieHash(cookieValue),
		expires:    s.Now().Add(oidcAttemptTTL),
	})
	setOIDCCookie(w, cookieValue)

	authURL := oauthCfg.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce))
	http.Redirect(w, r, authURL, http.StatusFound)
}

// handleOIDCCallback: GET /signin/oidc/callback. It exchanges the code,
// verifies the ID token, maps the provider's subject to an aja person and
// creates the session.
func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if !s.oidcEnabled() {
		http.NotFound(w, r)
		return
	}
	// The flow cookie is single use: it is cleared whatever the answer
	// turns out to be. The header is written before the response, so it
	// travels with it.
	clearOIDCCookie(w)
	// The attempt is looked up and deleted: it is single use, so a
	// replayed state finds nothing.
	attempt := s.takeOIDCAttempt(r.URL.Query().Get("state"))
	if attempt == nil {
		s.oidcError(w, http.StatusBadRequest, "oidc_state_invalid", oidcMsgExpired)
		return
	}
	// The answer belongs to the browser that started the sign-in: the
	// cookie's hash must be the one stored with the attempt. A callback
	// URL that was captured and opened in another browser finds no
	// cookie (or another one) and opens nothing.
	c, err := r.Cookie(oidcCookieName)
	if err != nil || c.Value == "" {
		s.oidcError(w, http.StatusBadRequest, "oidc_state_invalid", oidcMsgExpired)
		return
	}
	if subtle.ConstantTimeCompare([]byte(oidcCookieHash(c.Value)), []byte(attempt.cookieHash)) != 1 {
		s.oidcError(w, http.StatusBadRequest, "oidc_state_invalid", oidcMsgExpired)
		return
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		s.oidcError(w, http.StatusBadRequest, "bad_request", oidcMsgFailed)
		return
	}

	ctx, cancel := s.oidcContext(r)
	defer cancel()
	prov, oauthCfg, err := s.oidcDiscovery(ctx)
	if err != nil {
		s.oidcError(w, http.StatusServiceUnavailable, "unavailable", oidcMsgNoServer(s.oidcButtonLabel()))
		return
	}
	// The token exchange carries the PKCE verifier: the challenge the
	// browser sent is the only thing the provider can check.
	tok, err := oauthCfg.Exchange(ctx, code, oauth2.VerifierOption(attempt.verifier))
	if err != nil {
		s.oidcError(w, http.StatusUnauthorized, "oidc_token_invalid", oidcMsgFailed)
		return
	}
	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		s.oidcError(w, http.StatusUnauthorized, "oidc_token_invalid", oidcMsgFailed)
		return
	}
	// The ID token's signature, issuer, audience and expiry are checked by
	// the library; the algorithm allowlist is ours (RS256 and ES256 only,
	// so "none" and HS256 are refused).
	verifier := prov.Verifier(&oidc.Config{
		ClientID:             s.oidc.cfg.ClientID,
		SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256},
		Now:                  s.Now,
	})
	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		s.oidcError(w, http.StatusUnauthorized, "oidc_token_invalid", oidcMsgFailed)
		return
	}
	// The nonce is ours: the library does not check it. A nonce that is
	// not the stored one is an invalid token (docs/identity.md). The comparison is constant time.
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(attempt.nonce)) != 1 {
		s.oidcError(w, http.StatusUnauthorized, "oidc_token_invalid", oidcMsgFailed)
		return
	}

	// The link is by subject only: an email claim is not proof of
	// identity.
	sub := idToken.Subject
	if sub == "" {
		// A token without a subject names nobody (docs/identity.md, callback step 4).
		s.oidcError(w, http.StatusUnauthorized, "oidc_token_invalid", oidcMsgFailed)
		return
	}
	person, ok := s.oidcPersonFor(sub)
	if !ok {
		// The audit event carries the subject: it is what the operator
		// pastes into the configuration to link the account.
		s.appendOIDCAudit(oidcAuditEvent{
			AuditEvent: AuditEvent{
				Event: "oidc_link_missing",
				ID:    sub,
			},
			Subject: sub,
		})
		s.oidcError(w, http.StatusForbidden, "unknown_entity", oidcMsgNoLink)
		return
	}

	s.mu.Lock()
	// The link was checked at startup: the person may be gone from the
	// policy and the passkeys since.
	// A retired name is never a person again, even when the policy still
	// names it (retirednames.go).
	if !oidcPersonExists(s.cfg, s.ps.model, s.passkeys, person) || s.retiredNameLocked(person) {
		s.mu.Unlock()
		s.oidcError(w, http.StatusForbidden, "unknown_entity", oidcMsgNoLink)
		return
	}
	token := s.startOIDCSessionLocked(person)
	s.mu.Unlock()
	if token == "" {
		s.oidcError(w, http.StatusInternalServerError, "internal", oidcMsgFailed)
		return
	}
	s.appendOIDCAudit(oidcAuditEvent{
		AuditEvent: AuditEvent{
			Event:  "signed_in",
			ID:     sub,
			Person: strPtr(person),
		},
		Method:  oidcAuditMethod,
		Subject: sub,
	})

	setSessionCookie(w, token)
	target := attempt.next
	if target == "" {
		target = "/"
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// oidcPersonFor returns the aja person the provider's subject is linked
// to ("" when the subject is not linked).
func (s *Server) oidcPersonFor(sub string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ssoPersonLocked(sub)
}

// oidcError writes the OIDC sign-in error page: the message the browser
// shows, the machine-readable code in a header and the status code.
func (s *Server) oidcError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Aja-Error", code)
	w.WriteHeader(status)
	fmt.Fprintf(w, `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="x-aja-error" content="%s"><title>Sign in</title></head>
<body>
<h1>Sign in</h1>
<p>%s</p>
</body>
</html>
`, escapeHTMLText(code), escapeHTMLText(message))
}

// escapeHTMLText escapes the three characters that could break out of the
// text of the page. The apostrophe and the quotation mark are left alone:
// the messages are the fixed sentences above, and the page must show them
// exactly as they are written.
func escapeHTMLText(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// oidcCookieHash returns the hex-encoded SHA-256 of the flow cookie: the
// login attempt stores the hash, never the cookie itself.
func oidcCookieHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// setOIDCCookie sets the flow cookie that binds the login attempt to the
// browser that started it. It lives as long as the attempt (ten minutes).
func setOIDCCookie(w http.ResponseWriter, value string) {
	http.SetCookie(w, &http.Cookie{
		Name:     oidcCookieName,
		Value:    value,
		Path:     "/",
		MaxAge:   int(oidcAttemptTTL / time.Second),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

// clearOIDCCookie clears the flow cookie: it is single use.
func clearOIDCCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     oidcCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

// oidcRateStore holds the sign-in start limiters, one map per *Server: the
// enrolment limiter's code (allowRateIn) with a map of its own, so the
// sign-in starts have their own cap of remembered client IPs.
var oidcRateStore sync.Map // *Server -> *enrollRateMap

// allowOIDCStart applies the per-IP rate limit of the sign-in start: at
// most oidcRateLimit starts per minute per client IP. It reports whether the
// request may proceed (and records it when it may).
func (s *Server) allowOIDCStart(ip string) bool {
	return s.allowRateIn(rateMapOf(&oidcRateStore, s), ip, oidcRateLimit)
}

// oidcAuditEvent is an audit line with the two fields the shared
// AuditEvent has no slot for: the sign-in method and the provider's
// subject.
type oidcAuditEvent struct {
	AuditEvent
	Method  string `json:"method,omitempty"`
	Subject string `json:"sub,omitempty"`
}

// appendOIDCAudit appends one OIDC audit line to the audit file.
func (s *Server) appendOIDCAudit(ev oidcAuditEvent) {
	_ = s.audit.AppendOIDC(ev)
}

// AppendOIDC appends one OIDC audit line: the shared audit fields plus
// "method" and "sub". The line is written exactly like every other audit
// line (one JSON object per line, mode 0600) and the webhook publisher
// sees the shared fields.
func (a *Audit) AppendOIDC(ev oidcAuditEvent) error {
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	a.mu.Lock()
	f, err := os.OpenFile(a.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0600)
	if err != nil {
		a.mu.Unlock()
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	a.mu.Unlock()
	if err == nil && a.publisher != nil {
		a.publisher(ev.AuditEvent)
	}
	return err
}
