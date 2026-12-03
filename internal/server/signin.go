package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ajahq/aja/internal/passkey"
)

const (
	// Nonce lifetime for sign-in begins.
	nonceTTL = 120 * time.Second
	// Maximum number of outstanding sign-in nonces; the oldest is dropped.
	maxNonces = 100
	// Outstanding nonces one client IP may hold; its oldest is dropped
	// first, so one client cannot push the nonces of the others out.
	maxNoncesPerIP = 20
	// Sign-in begins one client IP may make in a minute.
	signinBeginRateLimit = 60
	// Session lifetime: 8 hours from sign-in, whatever happens, and it also
	// ends after an hour with no request (sessionIdleTTL).
	sessionTTL = 8 * time.Hour
	// A session with no request for this long has ended.
	sessionIdleTTL = time.Hour
	// A request refreshes the idle clock in memory at once; the sessions
	// file is rewritten for it at most this often.
	sessionTouchPersist = 10 * time.Minute
	// Session cookie name.
	sessionCookieName = "aja_session"
	// Sign-in challenge prefix.
	signinChallengePrefix = "aja-poc signin"
)

type nonceEntry struct {
	expires time.Time
	ip      string
}

type session struct {
	name         string
	person       string
	credentialID string
	// via is how the session was created: "" for a passkey sign-in and
	// "oidc" for an OIDC sign-in.
	via        string
	signedInAt time.Time
	expires    time.Time
	// lastSeen is the time of the session's last request (the idle clock);
	// zero reads as signedInAt.
	lastSeen time.Time
}

// sessionLiveLocked reports whether the session is still in force: within
// its 8 hours and not idle for an hour. Caller holds s.mu.
func (s *Server) sessionLiveLocked(se session) bool {
	now := s.Now()
	if now.After(se.expires) {
		return false
	}
	last := se.lastSeen
	if last.IsZero() {
		last = se.signedInAt
	}
	return !now.After(last.Add(s.sessionIdle))
}

// csrfCheckedMethod reports whether a request with this method must carry
// the X-Aja header: every method that is not GET, HEAD or OPTIONS.
func csrfCheckedMethod(m string) bool {
	return m != http.MethodGet && m != http.MethodHead && m != http.MethodOptions
}

// Sign-in endpoints.

type signinBeginResponse struct {
	Nonce string `json:"nonce"`
}

type signinFinishBody struct {
	Nonce             string `json:"nonce"`
	CredentialID      string `json:"credential_id"`
	ClientDataJSON    string `json:"client_data_json"`
	AuthenticatorData string `json:"authenticator_data"`
	Signature         string `json:"signature"`
}

type signinFinishResponse struct {
	Name string `json:"name"`
}

// Post /api/signin/begin (no auth).
func (s *Server) handleSigninBegin(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	// The rate limit comes first (the enrolment and OIDC pattern).
	if !s.allowRate("signin:"+ip, signinBeginRateLimit) {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	nonce := randomToken()

	s.mu.Lock()
	for s.noncesOfIP(ip) >= maxNoncesPerIP {
		s.dropOldestNonce(ip)
	}
	for len(s.nonces) >= maxNonces {
		s.dropOldestNonce("")
	}
	s.nonces[nonce] = nonceEntry{expires: s.Now().Add(nonceTTL), ip: ip}
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, signinBeginResponse{Nonce: nonce})
}

// Post /api/signin/finish (no auth; produces a session cookie).
func (s *Server) handleSigninFinish(w http.ResponseWriter, r *http.Request) {
	var sf signinFinishBody
	if !readJSONBody(w, r, &sf) {
		return
	}
	nonceBytes, err := base64.RawURLEncoding.DecodeString(sf.Nonce)
	if err != nil || len(nonceBytes) != 32 {
		writeError(w, http.StatusForbidden, "bad_nonce")
		return
	}

	// Consume the nonce (single use); unknown or expired → 403 bad_nonce.
	s.mu.Lock()
	n, ok := s.nonces[sf.Nonce]
	delete(s.nonces, sf.Nonce)
	if !ok || s.Now().After(n.expires) {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "bad_nonce")
		return
	}
	pk := s.passkeys.CredentialID(sf.CredentialID)
	if pk != nil {
		c := *pk
		pk = &c
	}
	s.mu.Unlock()

	if pk == nil {
		writeError(w, http.StatusForbidden, "unknown_credential")
		return
	}

	// Compute the sign-in challenge exactly as the page does:
	// SHA-256( UTF-8("aja-poc signin") || 0x00 || nonce_bytes ).
	challenge := sha256.Sum256(append(append([]byte(signinChallengePrefix), 0x00), nonceBytes...))

	a := &passkey.Assertion{
		CredentialID:      sf.CredentialID,
		ClientDataJSON:    sf.ClientDataJSON,
		AuthenticatorData: sf.AuthenticatorData,
		Signature:         sf.Signature,
	}
	// Run the existing passkey verification against the
	// computed challenge.
	counter, err := passkey.VerifyCounter(pk, a, challenge[:], s.origin, s.cfg.RPID)
	if err != nil {
		code := passkey.Code(err)
		if code == "" {
			code = "bad_request"
		}
		writeError(w, http.StatusForbidden, code)
		return
	}

	if h := s.verifyTestHook; h != nil {
		h()
	}
	s.mu.Lock()
	// Re-resolve the credential under the lock that mints the session: it may
	// have been removed while the assertion was verified (the removal and
	// this ceremony are not ordered by the same critical section), so a
	// revoked authenticator must not obtain a session.
	verified := pk
	pk = s.passkeys.CredentialID(sf.CredentialID)
	if pk == nil || pk.Person != verified.Person || pk.PublicKeySPKI != verified.PublicKeySPKI {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "unknown_credential")
		return
	}
	if s.acceptCounterLocked(pk.CredentialID, counter) != "" {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, errPasskeyCounterSuspect)
		return
	}
	token := s.startSessionLocked(pk.Person, pk.CredentialID)
	s.mu.Unlock()
	if token == "" {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}

	// Audit the successful sign-in (security event; the ID is the
	// credential ID).
	_ = s.audit.Append(AuditEvent{
		Event:          "signed_in",
		ID:             pk.CredentialID,
		Person:         strPtr(pk.Person),
		CredentialName: strPtr(pk.Name),
	})

	setSessionCookie(w, token)
	writeJSON(w, http.StatusOK, signinFinishResponse{Name: pk.Name})
}

// startSessionLocked creates a session for the person and passkey, exactly
// as sign-in does: a fresh random token stored keyed by its SHA-256, the
// passkey's LastUsedAt bumped and persisted. Caller holds s.mu; the session
// is not written to the response (the caller sets the cookie).
func (s *Server) startSessionLocked(person, credentialID string) string {
	token := randomToken()
	sum := sha256.Sum256([]byte(token))
	now := s.Now()
	s.sessions[hex.EncodeToString(sum[:])] = session{
		name:         s.passkeyNameLocked(credentialID),
		person:       person,
		credentialID: credentialID,
		signedInAt:   now,
		lastSeen:     now,
		expires:      now.Add(sessionTTL),
	}
	for i := range s.passkeys {
		if s.passkeys[i].CredentialID == credentialID {
			s.passkeys[i].LastUsedAt = now.Unix()
			break
		}
	}
	// A failed passkeys write is fatal: memory and disk must not diverge.
	s.mustWritePasskeysLocked("passkey last-used time not stored")
	s.persistSessionsLocked()
	return token
}

// startOIDCSessionLocked creates the session of an OIDC sign-in: the same
// token, the same cookie and the same lifetime as a passkey sign-in, but
// with no passkey behind it (via "oidc"). The session says who is calling
// and nothing else: every approval still needs that person's own passkey
// signature. Caller holds s.mu; the session is not written to the
// response (the caller sets the cookie).
func (s *Server) startOIDCSessionLocked(person string) string {
	token := randomToken()
	sum := sha256.Sum256([]byte(token))
	now := s.Now()
	s.sessions[hex.EncodeToString(sum[:])] = session{
		name:       person,
		person:     person,
		via:        oidcSessionVia,
		signedInAt: now,
		lastSeen:   now,
		expires:    now.Add(sessionTTL),
	}
	s.persistSessionsLocked()
	return token
}

// passkeyNameLocked returns the stored name of a passkey ("" when absent).
// Caller holds s.mu.
func (s *Server) passkeyNameLocked(credentialID string) string {
	if pk := s.passkeys.CredentialID(credentialID); pk != nil {
		return pk.Name
	}
	return ""
}

// Post /api/signout (session auth).
func (s *Server) handleSignout(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireSession(w, r); !ok {
		return
	}
	token := s.sessionToken(r)

	s.mu.Lock()
	if token != "" {
		delete(s.sessions, s.sessionKey(token))
		s.persistSessionsLocked()
	}
	s.mu.Unlock()

	// Clear the cookie.
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// Get /api/me (session auth). It returns the person, their teams and their
// role ("owner", "admin" or "member"; the recovery
// owner is an owner too).
func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	token := s.sessionToken(r)
	sum := sha256.Sum256([]byte(token))
	key := hex.EncodeToString(sum[:])
	s.mu.Lock()
	var name string
	var canChangePolicy bool
	var teams []string
	role := "member"
	policyApproverCount := 0
	var canManageAgents, canApproveAgents bool
	if se, ok := s.sessions[key]; ok && s.sessionLiveLocked(se) {
		person = se.person
		canChangePolicy = s.anyTextApprover(person)
		role = s.roleOf(person)
		// The agent actions follow the server's rules, which include the
		// bootstrap person while the policy has no roles block.
		canManageAgents = s.canManageEnrollmentsLocked(person)
		canApproveAgents = s.enrollmentOwnerLocked(person)
		for _, g := range s.ps.model.Groups {
			for _, m := range g.Members {
				if m == person {
					teams = append(teams, g.Name)
				}
			}
		}
		// The distinct people in the policy_approvers groups, computed the
		// same way as the bootstrap two-person check (distinctPolicyApprover
		// Count): the page uses it instead of parsing the policy text.
		policyApproverCount = s.distinctPolicyApproverCount()
	}
	// name is the passkey name (not the person).
	if se, ok := s.sessions[key]; ok && s.sessionLiveLocked(se) {
		name = se.name
	}
	s.mu.Unlock()
	if teams == nil {
		teams = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"name":                  name,
		"person":                person,
		"teams":                 teams,
		"can_change_policy":     canChangePolicy,
		"role":                  role,
		"is_owner":              role == "owner",
		"is_admin":              role == "owner" || role == "admin",
		"can_manage_agents":     canManageAgents,
		"can_approve_agents":    canApproveAgents,
		"policy_approver_count": policyApproverCount,
	})
}

// requireSession authenticates the request with the session cookie and
// applies the X-Aja CSRF check for POST/DELETE. It returns the person of
// the signed-in passkey (policy approver checks run against the person, not
// the passkey name), or false (having written the error response).
func (s *Server) requireSession(w http.ResponseWriter, r *http.Request) (string, bool) {
	token := s.sessionToken(r)
	s.mu.Lock()
	var se session
	ok := false
	if token != "" {
		se, ok = s.sessions[s.sessionKey(token)]
	}
	valid := ok && s.sessionLiveLocked(se)
	person := ""
	if valid {
		person = se.person
	}
	s.mu.Unlock()
	if !valid {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return "", false
	}
	csrfChecked := csrfCheckedMethod(r.Method)
	if csrfChecked && r.Header.Get("X-Aja") != "1" {
		writeError(w, http.StatusForbidden, "csrf")
		return "", false
	}
	// Only what a person does restarts the idle clock: a full page load or a
	// request that is not a GET and passed the CSRF check. A GET from a
	// timer (the pause banner poll) never does. The file is rewritten for it
	// only now and then.
	if csrfChecked || r.Header.Get("Sec-Fetch-Mode") == "navigate" {
		s.mu.Lock()
		if se, ok := s.sessions[s.sessionKey(token)]; ok && s.sessionLiveLocked(se) {
			now := s.Now()
			prev := se.lastSeen
			if prev.IsZero() {
				prev = se.signedInAt
			}
			se.lastSeen = now
			s.sessions[s.sessionKey(token)] = se
			if now.Sub(prev) >= sessionTouchPersist {
				s.persistSessionsLocked()
			}
		}
		s.mu.Unlock()
	}
	if h := s.sessionTestHook; h != nil {
		h()
	}
	return person, true
}

// sessionValidLocked reports whether the request's session cookie still
// names a live session of the person. Handlers that read the body (or verify
// a signature) after requireSession call it again under the lock that acts,
// so a session ended meanwhile (sign-out, expiry, passkey removed) cannot
// complete the action. Caller holds s.mu.
func (s *Server) sessionValidLocked(r *http.Request, person string) bool {
	token := s.sessionToken(r)
	if token == "" || person == "" {
		return false
	}
	se, ok := s.sessions[s.sessionKey(token)]
	return ok && s.sessionLiveLocked(se) && se.person == person
}

// sessionValid reports whether the request carries a valid session cookie.
// It writes nothing (requireSession writes the error response), so a
// handler that accepts more than one kind of credential can choose the one
// to use before it writes anything: each path then writes exactly one
// response.
func (s *Server) sessionValid(r *http.Request) bool {
	token := s.sessionToken(r)
	if token == "" {
		return false
	}
	s.mu.Lock()
	se, ok := s.sessions[s.sessionKey(token)]
	live := ok && s.sessionLiveLocked(se)
	s.mu.Unlock()
	return live
}

// sessionKey returns the SHA-256 hex key under which a session token is
// stored.
func (s *Server) sessionKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// sessionToken returns the raw session cookie value ("" if absent).
func (s *Server) sessionToken(r *http.Request) string {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return ""
	}
	return c.Value
}

// safeNext returns the page a sign-in may return to: a same-site path
// (starting with "/" and not "//"). Every other value ("https://evil.com",
// "//evil.com", a relative path) is not a page of this server and is
// dropped, so the caller falls back to its own default.
//
// A control character (below 0x20 or 0x7f) or a backslash anywhere in the
// value is refused as well: a browser normalises "/\evil.example" to
// "//evil.example" and a
// control character can hide the rest of the value. The percent-encoded
// form counts too: "/%5Cevil" is a backslash once the browser decodes it,
// and "/%09/evil.com" carries a tab.
func safeNext(n string) string {
	if n == "" || !strings.HasPrefix(n, "/") || strings.HasPrefix(n, "//") {
		return ""
	}
	if unsafeNextValue(n) {
		return ""
	}
	if decoded, err := url.PathUnescape(n); err == nil {
		if unsafeNextValue(decoded) || strings.HasPrefix(decoded, "//") {
			return ""
		}
	}
	return n
}

// unsafeNextValue reports whether the value carries a control character
// (below 0x20 or 0x7f) or a backslash.
func unsafeNextValue(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' || c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

// sessionPerson returns the person of the caller's valid session ("" if
// none). The person (not the passkey name) is what approvals and policy
// teams refer to.
func (s *Server) sessionPerson(r *http.Request) string {
	token := s.sessionToken(r)
	if token == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(token))
	key := hex.EncodeToString(sum[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	se, ok := s.sessions[key]
	if !ok || !s.sessionLiveLocked(se) {
		return ""
	}
	return se.person
}

// noncesOfIP counts the outstanding nonces of one client IP. Caller holds
// s.mu.
func (s *Server) noncesOfIP(ip string) int {
	n := 0
	for _, v := range s.nonces {
		if v.ip == ip {
			n++
		}
	}
	return n
}

// dropOldestNonce drops the nonce that expires first: of the given client
// IP, or of any IP when ip is "". Caller holds s.mu.
func (s *Server) dropOldestNonce(ip string) {
	var oldest string
	var oldestExp time.Time
	first := true
	for k, v := range s.nonces {
		if ip != "" && v.ip != ip {
			continue
		}
		if first || v.expires.Before(oldestExp) {
			oldest, oldestExp, first = k, v.expires, false
		}
	}
	if oldest != "" {
		delete(s.nonces, oldest)
	}
}

// setSessionCookie sets the aja_session cookie.
func setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   43200,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
}
