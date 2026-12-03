package server

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"time"

	"github.com/ajahq/aja/internal/passkey"
)

// Registration challenges. Every way of registering a passkey (first-run
// setup, invite redeem, adding a passkey while signed in) is two steps: a
// begin call that returns a random challenge, then the registration with the
// attestation the browser made over that challenge. The challenge is single
// use, short-lived, and bound to what the begin call authorised, so one
// flow's challenge cannot finish another. They live in their own bounded
// map, apart from the sign-in nonces.
const (
	regChallengeTTL  = 5 * time.Minute
	maxRegChallenges = 200
)

type regChallengeEntry struct {
	scope   string
	expires time.Time
}

// Scopes: what a challenge was issued for.
func regScopeBootstrap() string          { return "bootstrap" }
func regScopeInvite(token string) string { return "invite:" + token }
func regScopeAdd(sessionKey, person string) string {
	return "add:" + sessionKey + ":" + person
}

// newRegChallengeLocked issues a challenge for the scope and returns it
// base64url encoded. A scope holds one challenge: a new begin replaces the
// previous one, so the map grows with the number of people registering, not
// with how often one of them asks, and nobody can push another person's
// challenge out by asking many times. At the bound the entries that expire
// first go. Caller holds s.mu.
func (s *Server) newRegChallengeLocked(scope string) (string, bool) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", false
	}
	now := s.Now()
	for k, v := range s.regChallenges {
		if now.After(v.expires) || v.scope == scope {
			delete(s.regChallenges, k)
		}
	}
	for len(s.regChallenges) >= maxRegChallenges {
		oldest, first := "", true
		var at time.Time
		for k, v := range s.regChallenges {
			if first || v.expires.Before(at) {
				oldest, at, first = k, v.expires, false
			}
		}
		delete(s.regChallenges, oldest)
	}
	c := base64.RawURLEncoding.EncodeToString(raw[:])
	s.regChallenges[c] = regChallengeEntry{scope: scope, expires: now.Add(regChallengeTTL)}
	return c, true
}

// verifyRegistrationLocked spends the challenge the registration names (it
// is gone whatever happens next), then verifies the registration against it.
// On failure it returns the HTTP status and error code to answer with. The
// status is 403 bad_challenge for an unknown, spent, expired or foreign
// challenge. Caller holds s.mu.
func (s *Server) verifyRegistrationLocked(reg *passkey.Registration, scope string) (*passkey.Credential, int, string) {
	c, err := passkey.ClientChallenge(reg.ClientDataJSON)
	if err != nil {
		return nil, http.StatusBadRequest, passkey.Code(err)
	}
	e, ok := s.regChallenges[c]
	delete(s.regChallenges, c)
	if !ok || s.Now().After(e.expires) || e.scope != scope {
		return nil, http.StatusForbidden, "bad_challenge"
	}
	raw, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return nil, http.StatusForbidden, "bad_challenge"
	}
	cred, err := passkey.VerifyRegistration(reg, raw, s.origin, s.cfg.RPID)
	if err != nil {
		return nil, http.StatusBadRequest, passkey.Code(err)
	}
	return cred, 0, ""
}

type regBeginResponse struct {
	Challenge string `json:"challenge"`
}

func (s *Server) writeRegChallenge(w http.ResponseWriter, scope string) {
	s.mu.Lock()
	c, ok := s.newRegChallengeLocked(scope)
	s.mu.Unlock()
	if !ok {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	writeJSON(w, http.StatusOK, regBeginResponse{Challenge: c})
}

// Post /api/register/begin (setup token, only while no passkeys exist).
func (s *Server) handleRegisterBegin(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Token string `json:"token"`
	}
	if !readJSONBody(w, r, &b) {
		return
	}
	// Closed first, as the setup page does, so once setup is over the answer
	// no longer says whether a token was right.
	s.mu.Lock()
	closed := len(s.passkeys) > 0
	s.mu.Unlock()
	if closed {
		writeError(w, http.StatusForbidden, "bootstrap_closed")
		return
	}
	if !constantTimeEqual(b.Token, s.regToken) {
		writeError(w, http.StatusForbidden, "bad_token")
		return
	}
	s.writeRegChallenge(w, regScopeBootstrap())
}

// Post /api/invites/redeem/begin (invite token, no session).
func (s *Server) handleRedeemInviteBegin(w http.ResponseWriter, r *http.Request) {
	// Its own budget, apart from the redeem calls.
	if !s.allowRate("invitebegin:"+s.clientIP(r), inviteRateLimit) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	var b struct {
		Token string `json:"token"`
	}
	if !readJSONBody(w, r, &b) {
		return
	}
	s.mu.Lock()
	inv, ok := s.invites[b.Token]
	valid := ok && !s.Now().After(time.Unix(inv.expires, 0))
	s.mu.Unlock()
	if !valid {
		writeError(w, http.StatusForbidden, "bad_invite")
		return
	}
	s.writeRegChallenge(w, regScopeInvite(b.Token))
}

// Post /api/passkeys/begin (session auth + X-Aja): the same re-authentication
// rule as POST /api/passkeys, then a challenge bound to this session.
func (s *Server) handlePasskeyBegin(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if !s.requirePasskeyAddAllowed(w, r, person) {
		return
	}
	s.writeRegChallenge(w, regScopeAdd(s.sessionKey(s.sessionToken(r)), person))
}
