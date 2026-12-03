package server

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"

	"github.com/ajahq/aja/internal/passkey"
)

// ---------------------------------------------------------------------------
// shared helpers

// agentForToken resolves a bearer token to the agent it authenticates. The
// third return value reports a refused token of a suspended agent:
// the agent exists and the token is its token, but the suspension refuses
// it everywhere agent tokens are accepted — the callers answer 401
// agent_suspended for it.
func (s *Server) agentForToken(token string) (string, bool, bool) {
	sum := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(sum[:])
	names, ok := s.agentTOK[hash]
	if ok {
		// A suspended config agent's token is refused: the config
		// is not edited, so the refusal is kept in suspendedConfigAgents.
		// If ANY agent in the name set is suspended the token is refused:
		// the presenting agent cannot be distinguished from the suspended
		// one, so the only safe answer is a refusal.
		s.mu.Lock()
		suspendedAny := false
		var name string
		for n := range names {
			if name == "" {
				name = n
			}
			if s.suspendedConfigAgents[n] != nil {
				suspendedAny = true
			}
		}
		s.mu.Unlock()
		if suspendedAny {
			return "", false, true
		}
		return name, true, false
	}
	// An enrolled agent authenticates with its token exactly like
	// a configured agent: the SHA-256 of the token is the key. A suspended
	// agent's token is refused — the token map is not mutated, so
	// the suspension is lifted again by resume.
	s.mu.Lock()
	for name, agent := range s.enrolledAgents {
		if constantTimeEqual(agent.TokenSHA256, hash) {
			// A pool agent past its lifetime is removed here and now, with
			// everything removing an agent does (standing approvals, pending
			// requests and charters end), not only refused: nothing it held
			// outlives its lifetime until the sweep.
			if agent.ExpiresAt > 0 && s.Now().Unix() >= agent.ExpiresAt {
				s.removePoolAgentsLocked(agent.Pool, inactivePerson, poolReasonLifetime,
					func(ea *enrolledAgent) bool { return ea == agent })
				s.mu.Unlock()
				s.flushRevokeCleanup()
				return "", false, false
			}
			suspended := agent.Suspended != nil
			s.mu.Unlock()
			return name, !suspended, suspended
		}
	}
	s.mu.Unlock()
	// Delegated worker token: valid only while the charter
	// is active and not past its expiry; it resolves to "<supervisor>/<name>".
	name, ok := s.workerForToken(token)
	return name, ok, false
}

// ---------------------------------------------------------------------------
// POST /api/register (bootstrap, only while no passkeys exist)

type registerBody struct {
	Token string `json:"token"`
	Name  string `json:"name"`
	passkey.Registration
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var rb registerBody
	if !readJSONBody(w, r, &rb) {
		return
	}

	if !constantTimeEqual(rb.Token, s.regToken) {
		writeError(w, http.StatusForbidden, "bad_token")
		return
	}
	// A blank name is fine: default to "Passkey <date>" rather than
	// blocking first run.
	if strings.TrimSpace(rb.Name) == "" {
		rb.Name = defaultPasskeyName(s.Now())
	}
	if err := validatePasskeyName(rb.Name); err != nil {
		writeError(w, http.StatusBadRequest, "bad_name")
		return
	}

	// registerBootstrapPasskeyLocked stores the bootstrap passkey (caller
	// holds s.mu) and returns the new credential's record on success.
	var cred *passkey.Credential
	var failStatus int
	var failCode string
	registerLocked := func() (*passkey.Passkey, error) {
		if len(s.passkeys) > 0 {
			return nil, errors.New("bootstrap_closed")
		}
		// The person made here is always the bootstrap person, an anchor
		// name that is never retired (retirednames.go); the guard keeps the
		// rule local should the name ever come from elsewhere.
		if !anchorName(s.cfg, s.cfg.BootstrapPerson) && s.retiredNameLocked(s.cfg.BootstrapPerson) {
			return nil, errors.New("name_retired")
		}
		// The key and id come from the attestation only.
		if cred, failStatus, failCode = s.verifyRegistrationLocked(&rb.Registration, regScopeBootstrap()); cred == nil {
			return nil, errors.New("registration_refused")
		}
		for i := range s.passkeys {
			if s.passkeys[i].CredentialID == cred.CredentialID {
				return nil, errors.New("duplicate_credential")
			}
			if passkeyNameTaken(s.passkeys[i], s.cfg.BootstrapPerson, rb.Name) {
				return nil, errors.New("duplicate_name")
			}
		}
		newPk := make(passkey.PasskeyFile, 0, len(s.passkeys)+1)
		newPk = append(newPk, s.passkeys...)
		newPk = append(newPk, passkey.Passkey{
			Person:        s.cfg.BootstrapPerson,
			Name:          rb.Name,
			CredentialID:  cred.CredentialID,
			PublicKeySPKI: cred.PublicKeySPKI,
			Alg:           cred.Alg,
			CreatedAt:     s.Now().Unix(),
			SignCount:     cred.SignCount,
		})
		if err := s.writePasskeysLocked(newPk); err != nil {
			return nil, err
		}
		return &newPk[len(newPk)-1], nil
	}

	s.mu.Lock()
	_, regErr := registerLocked()
	if regErr != nil {
		s.mu.Unlock()
		switch regErr.Error() {
		case "bootstrap_closed":
			writeError(w, http.StatusForbidden, "bootstrap_closed")
		case "registration_refused":
			writeError(w, failStatus, failCode)
		case "duplicate_credential":
			writeError(w, http.StatusConflict, "duplicate_credential")
		case "duplicate_name":
			writeError(w, http.StatusConflict, "duplicate_name")
		case "name_retired":
			writeErrorMsg(w, http.StatusConflict, "name_retired", retiredNameMessage)
		default:
			writeError(w, http.StatusInternalServerError, "internal")
		}
		return
	}
	// Audit the successful bootstrap registration (security event; the ID
	// is the credential ID).
	_ = s.audit.Append(AuditEvent{
		Event:          "passkey_registered",
		ID:             cred.CredentialID,
		Person:         strPtr(s.cfg.BootstrapPerson),
		CredentialName: strPtr(rb.Name),
	})

	// Sign in on success: create the session for the new passkey exactly as
	// sign-in does (startSessionLocked) and set the cookie, so the user is
	// already in.
	token := s.startSessionLocked(s.cfg.BootstrapPerson, cred.CredentialID)
	person := s.cfg.BootstrapPerson
	name := rb.Name
	s.mu.Unlock()
	if token == "" {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	setSessionCookie(w, token)
	// Audit the automatic sign-in (security event; the ID is the credential
	// ID).
	_ = s.audit.Append(AuditEvent{
		Event:          "signed_in",
		ID:             cred.CredentialID,
		Person:         strPtr(person),
		CredentialName: strPtr(name),
	})
	writeJSON(w, http.StatusOK, map[string]string{"state": "registered", "next": "/"})
}

// authenticate checks the bearer token.
// The third return value reports a refused token of a suspended agent:
// the callers answer 401 agent_suspended for it.
func (s *Server) authenticate(r *http.Request) (string, bool, bool) {
	auth := r.Header.Get("Authorization")
	if len(auth) < 8 || auth[:7] != "Bearer " {
		return "", false, false
	}
	agent, ok, suspended := s.agentForToken(auth[7:])
	if !ok {
		// A token that is not valid, or one of a suspended agent, is
		// audited (L2), coalesced by client address. The token is never
		// written.
		code := "unauthorized"
		if suspended {
			code = agentSuspended
		}
		ci := s.callerOf(r)
		ev := AuditEvent{Event: AuditEventAuthFailed, IP: ci.ipPtr(), Peer: ci.peerPtr(), Client: ci.Client, Error: strPtr(code)}
		if ev.IP == nil {
			ev.IP = strPtr("")
		}
		s.auditRefusal(ev, code)
	}
	if ok {
		// The last-seen time is the time of the agent's most recent
		// authenticated call: keep it in memory and in the state
		// file. Worker tokens ("sup/worker") do not name a base agent, so
		// only whole agent names are recorded here.
		// The state file is written at most once a minute per agent (the
		// time is only read by the 90-day inactivity sweep); memory is
		// always current and goes to the file with the next write.
		s.mu.Lock()
		if !strings.Contains(agent, "/") {
			prev, had := s.lastSeen[agent]
			s.recordAgentSeenLocked(agent)
			if !had || s.Now().Sub(prev) >= lastSeenPersistInterval {
				s.mustWriteState("agent last-seen time not stored")
			}
		}
		s.mu.Unlock()
	}
	return agent, ok, suspended
}
