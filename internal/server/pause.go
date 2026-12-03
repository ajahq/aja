// Emergency pause: one site-wide switch that stops aja accepting anything
// new. While it is on, no agent can ask for access, ask to join or mint a
// helper agent, and nobody can approve what is already waiting. Access that
// was already given keeps its normal life and ends when it ends: a pause
// does not cut it (suspend the agent to do that).
//
// Pausing fails safe, so any signed-in person may do it, with their passkey.
// Resuming lets access flow again, so it takes an admin and their passkey.

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"unicode/utf8"
)

const (
	// pausedCode is the error code of every refusal caused by the pause.
	pausedCode = "paused"
	// pausedMessage is what an agent reads: it stops and tells its person.
	pausedMessage = "aja is paused by a person. No new requests are accepted. Do not retry until a person resumes it."
	// pauseReasonMax is the longest reason a person may give.
	pauseReasonMax = 200
)

// copyPause returns a copy of p (nil stays nil), so the stored pause and the
// one in memory never share a pointer.
func copyPause(p *statePause) *statePause {
	if p == nil {
		return nil
	}
	c := *p
	return &c
}

// refuseIfPaused answers 409 paused and returns true when aja is paused. It
// is the early check of every path that creates something new: it comes
// right after the caller is known, before any work. The refusal is audited
// for the agent (at most once a minute per agent, like any refusal) so a
// person can see who is waiting. Caller does not hold s.mu.
func (s *Server) refuseIfPaused(w http.ResponseWriter, agent, kind string, caller callerInfo) bool {
	s.mu.Lock()
	paused := s.pause != nil
	inst := s.agentIdentityLocked(agent)
	s.mu.Unlock()
	if !paused {
		return false
	}
	s.auditRefusal(AuditEvent{
		Event:     AuditEventRefused,
		Agent:     agent,
		AgentInst: inst,
		Kind:      kind,
		Error:     strPtr(pausedCode),
		IP:        caller.ipPtr(),
		Peer:      caller.peerPtr(),
		Client:    caller.Client,
	}, pausedCode)
	writeError(w, http.StatusConflict, pausedCode)
	return true
}

// refusePausedLocked is the same check under s.mu, at the point where the
// new thing is stored or approved: a pause that began after the early check
// still refuses it. It writes the 409 and returns true when aja is paused;
// the caller then releases s.mu and returns. Caller holds s.mu.
func (s *Server) refusePausedLocked(w http.ResponseWriter) bool {
	if s.pause == nil {
		return false
	}
	writeError(w, http.StatusConflict, pausedCode)
	return true
}

// pauseDocument returns the canonical document the person's passkey signs
// for the pause and resume actions: compact JSON, keys in this order, no
// trailing newline. rev is the number of pauses and resumes so far, so a
// signature is good for one transition only: after the next one the server
// builds a different document and an old assertion no longer verifies.
// The pause document has the reason; the resume document has since, the
// start of the pause it ends.
func pauseDocument(action string, rev int, reason string, since int64) []byte {
	a, _ := json.Marshal(action)
	doc := `{"action":` + string(a) + `,"rev":` + strconv.Itoa(rev)
	if action == "pause" {
		r, _ := json.Marshal(reason)
		doc += `,"reason":` + string(r)
	} else {
		doc += `,"since":` + strconv.FormatInt(since, 10)
	}
	return []byte(doc + `}`)
}

// validPauseReason reports whether reason is 1 to 200 characters (runes)
// with no control character and no bidirectional override or isolate, which
// could make the reason read as something else in the banner.
func validPauseReason(reason string) bool {
	if n := utf8.RuneCountInString(reason); n < 1 || n > pauseReasonMax {
		return false
	}
	for _, r := range reason {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) ||
			(r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return false
		}
	}
	return utf8.ValidString(reason)
}

// pauseBody is the body of POST /api/pause: the reason and the passkey
// assertion over the pause document.
type pauseBody struct {
	Reason            string `json:"reason"`
	CredentialID      string `json:"credential_id"`
	ClientDataJSON    string `json:"client_data_json"`
	AuthenticatorData string `json:"authenticator_data"`
	Signature         string `json:"signature"`
}

// handleGetPause: GET /api/pause (any session) → {paused, since, by, reason,
// can_resume}. since, by and reason are absent while aja is not paused.
func (s *Server) handleGetPause(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	out := map[string]any{
		"paused":     s.pause != nil,
		"can_resume": s.canManageEnrollmentsLocked(person),
		"can_pause":  s.memberMayPauseLocked(person),
		"rev":        s.pauseRev,
	}
	if p := s.pause; p != nil {
		out["since"] = p.Since
		out["by"] = p.By
		out["reason"] = p.Reason
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

// handlePauseDocument: GET /api/pause/decision-document?action=pause&reason=...
// or ?action=resume (session). Serves the exact bytes the person's passkey
// signs the SHA-256 of: {"action":"pause","rev":N,"reason":...} for anybody
// signed in, {"action":"resume","rev":N,"since":T} for an admin while aja is
// paused (409 not_paused otherwise).
func (s *Server) handlePauseDocument(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	action := q.Get("action")
	switch action {
	case "pause":
		if !validPauseReason(q.Get("reason")) {
			writeError(w, http.StatusBadRequest, "reason")
			return
		}
	case "resume":
	default:
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var doc []byte
	if action == "pause" {
		if !s.memberMayPauseLocked(person) {
			writeError(w, http.StatusForbidden, "pause_used")
			return
		}
		doc = pauseDocument(action, s.pauseRev, q.Get("reason"), 0)
	} else {
		if !s.canManageEnrollmentsLocked(person) {
			writeError(w, http.StatusForbidden, "not_an_admin")
			return
		}
		if s.pause == nil {
			writeError(w, http.StatusConflict, "not_paused")
			return
		}
		doc = pauseDocument(action, s.pauseRev, "", s.pause.Since)
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(doc)
}

// handlePause: POST /api/pause (session, X-Aja, any person, passkey over the
// pause document) → {paused, since, by, reason}. Already paused → 409
// already_paused.
func (s *Server) handlePause(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var pb pauseBody
	if !readJSONBody(w, r, &pb) {
		return
	}
	if !validPauseReason(pb.Reason) {
		writeError(w, http.StatusBadRequest, "reason")
		return
	}
	a := &stateAssertion{
		CredentialID:      pb.CredentialID,
		ClientDataJSON:    pb.ClientDataJSON,
		AuthenticatorData: pb.AuthenticatorData,
		Signature:         pb.Signature,
	}

	s.mu.Lock()
	if !s.sessionValidLocked(r, person) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if s.pause != nil {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "already_paused")
		return
	}
	// A member pulls the brake once; after that an owner or admin must clear
	// the flag. The refusal is audited.
	if !s.memberMayPauseLocked(person) {
		_ = s.audit.Append(AuditEvent{Event: "site_pause_refused", Person: strPtr(person), Reason: strPtr("this member has already used their one pause")})
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "pause_used")
		return
	}
	decider, code := s.verifyPasskeyDocLocked(person, pauseDocument("pause", s.pauseRev, pb.Reason, 0), a)
	if code != "" {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, code)
		return
	}
	s.pause = &statePause{By: decider, Since: s.Now().Unix(), Reason: pb.Reason}
	if !s.canManageEnrollmentsLocked(decider) {
		s.pauseUsed[decider] = s.Now().Unix()
	}
	rev := s.pauseRev
	s.pauseRev++
	// A pause is a safety brake: it takes effect even when the state file
	// cannot be written, so the refusals start at once. The sweep writes the
	// state again; until then a restart would lift the pause, and the answer
	// says so (persisted: false).
	persisted := true
	var ev AuditEvent
	if err := s.writeState(); err != nil {
		persisted = false
		s.stateDirty = true
		s.logger().Error("pause in force but not saved to the state file: the audit log holds it and a restart starts paused", "by", decider, "err", err)
	}
	// The audit line is written under the lock, so it is ordered with the
	// resume that follows.
	ev = AuditEvent{
		Event:  "site_paused",
		Person: strPtr(decider),
		Reason: strPtr(pb.Reason),
		Rev:    intPtr(rev),
	}
	if !persisted {
		ev.Error = strPtr("state_not_saved")
	}
	_ = s.audit.Append(ev)
	p := *s.pause
	s.mu.Unlock()

	s.notifyPauseChange(true, p.By, p.Reason)
	writeJSON(w, http.StatusOK, map[string]any{"paused": true, "since": p.Since, "by": p.By, "reason": p.Reason, "persisted": persisted})
}

// handleResume: POST /api/pause/resume (session, X-Aja, admin and above,
// passkey over {"action":"resume"}) → {paused:false}. Not paused → 409
// not_paused.
func (s *Server) handleResume(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var rb decisionBody
	if !readJSONBody(w, r, &rb) {
		return
	}
	a := &stateAssertion{
		CredentialID:      rb.CredentialID,
		ClientDataJSON:    rb.ClientDataJSON,
		AuthenticatorData: rb.AuthenticatorData,
		Signature:         rb.Signature,
	}

	s.mu.Lock()
	if !s.sessionValidLocked(r, person) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	// Resuming lets access flow again: an admin (an owner is an admin too),
	// or the bootstrap person while the policy has no roles block.
	if !s.canManageEnrollmentsLocked(person) {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "not_an_admin")
		return
	}
	if s.pause == nil {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "not_paused")
		return
	}
	decider, code := s.verifyPasskeyDocLocked(person, pauseDocument("resume", s.pauseRev, "", s.pause.Since), a)
	if code != "" {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, code)
		return
	}
	prev := s.pause
	s.pause = nil
	s.pauseRev++
	if err := s.writeState(); err != nil {
		// Nothing changed: aja stays paused.
		s.pause = prev
		s.pauseRev--
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	_ = s.audit.Append(AuditEvent{
		Event:    "site_resumed",
		Person:   strPtr(decider),
		Reason:   strPtr(prev.Reason),
		PausedBy: strPtr(prev.By),
		Rev:      intPtr(s.pauseRev - 1),
	})
	s.mu.Unlock()

	s.notifyPauseChange(false, decider, prev.Reason)
	writeJSON(w, http.StatusOK, map[string]any{"paused": false})
}

// notifyPauseChange sends the ntfy push for a pause or a resume to the
// personal channel of every owner: both change what every approver and every
// agent can do, and an owner is who can undo them. The webhooks get the
// audit event.
func (s *Server) notifyPauseChange(paused bool, person, reason string) {
	s.mu.Lock()
	kind := "paused"
	if !paused {
		kind = "resumed"
	}
	targets := s.ntfyRecipients(kind, s.ownerPersonsLocked())
	s.mu.Unlock()
	if len(targets) == 0 {
		return
	}
	title, body := "aja: paused", fmt.Sprintf("%s paused all new requests: %s", person, reason)
	if !paused {
		title, body = "aja: resumed", fmt.Sprintf("%s resumed aja (it was paused: %s)", person, reason)
	}
	go s.ntfyPost(targets, title, s.cfg.PublicURL+"/teams", "high", body)
}
