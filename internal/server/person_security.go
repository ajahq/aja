// Person security (0.4.6): what happens when a person's device or passkey is
// in the wrong hands. Owners can see and remove every person's passkeys and
// end every person's sessions; a new passkey for a person who already has
// one is a pending addition (an owner other than that person approves it, or
// it applies after 24 hours when that person is the only owner); an owner
// can re-key a person; a member may pause once. Each of these is audited and
// pushed to the person and to the owners.
//
// The rules are blunt on purpose: a refusal that cannot go wrong beats a
// clever mechanism.

package server

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/ajahq/aja/internal/passkey"
	"github.com/ajahq/aja/internal/policy"
)

const (
	// passkeyAddAutoAfter is how long a passkey addition waits before it
	// applies when the person is the only owner (nobody else can approve).
	passkeyAddAutoAfter = 24 * time.Hour
	// passkeyAddMaxAge is how long any pending addition lives: after that it
	// is dropped.
	passkeyAddMaxAge = 7 * 24 * time.Hour
)

func copyInt64Map(m map[string]int64) map[string]int64 {
	out := make(map[string]int64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// passkeyAddition is a passkey that was registered for a person who already
// has one and that is not in force yet.
type passkeyAddition struct {
	id        string
	person    string
	name      string
	ip        string
	cred      passkey.Passkey
	requested int64 // unix seconds
}

// clearCookie ends the browser's session cookie.
func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
}

// endSessionsOfLocked deletes every session of the person and writes the
// sessions file. It returns how many it ended. Caller holds s.mu.
func (s *Server) endSessionsOfLocked(person string) int {
	n := 0
	for k, se := range s.sessions {
		if se.person == person {
			delete(s.sessions, k)
			n++
		}
	}
	if n > 0 {
		s.persistSessionsLocked()
	}
	return n
}

// ownCredentialsLocked returns the person's passkeys (sorted by credential
// id). Caller holds s.mu.
func (s *Server) ownCredentialsLocked(person string) []passkey.Passkey {
	var out []passkey.Passkey
	for _, pk := range s.passkeys {
		if personOfPasskey(s.cfg, pk) == person {
			out = append(out, pk)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CredentialID < out[j].CredentialID })
	return out
}

// otherOwnerExistsLocked reports whether an owner other than the person has
// a passkey (so can approve). Caller holds s.mu.
func (s *Server) otherOwnerExistsLocked(person string) bool {
	for _, o := range s.ownerPersonsLocked() {
		if o != person && len(s.ownCredentialsLocked(o)) > 0 {
			return true
		}
	}
	return false
}

// credPrefix is the start of a credential id, enough to tell passkeys apart
// on a page.
func credPrefix(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// ---------------------------------------------------------------------------
// Pushes.

// notifyPerson sends a push to the person and to every owner (the personal
// ntfy channel of each; nobody twice). Caller does not hold s.mu. The text
// never carries a secret: a person, a key name and the source address.
func (s *Server) notifyPerson(kind, person, title, body string) {
	s.mu.Lock()
	persons := append([]string{person}, s.ownerPersonsLocked()...)
	targets := s.ntfyRecipients(kind, persons)
	s.mu.Unlock()
	if len(targets) == 0 {
		return
	}
	go s.ntfyPost(targets, title, s.cfg.PublicURL+"/passkeys", "high", body)
}

// ---------------------------------------------------------------------------
// Sessions.

// handleSignoutAll: POST /api/me/signout-all (session, X-Aja). Ends every
// session of the caller, this one too.
func (s *Server) handleSignoutAll(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	n := s.endSessionsOfLocked(person)
	_ = s.audit.Append(AuditEvent{Event: "sessions_ended", Person: strPtr(person), CredentialName: strPtr(person), Count: intPtr(n)})
	s.mu.Unlock()
	clearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ended": n})
}

// personActionDocument is what an owner's or admin's passkey signs to end a
// person's sessions ("end_sessions") or clear their pause flag
// ("clear_pause_flag").
func personActionDocument(action, person, nonce string) []byte {
	b, _ := json.Marshal(struct {
		Action string `json:"action"`
		Person string `json:"person"`
		Nonce  string `json:"nonce"`
	}{action, person, nonce})
	return b
}

// actionNonce is the one-shot nonce of a signed owner action: the document
// call makes it, the action spends it, so a captured assertion (even from a
// passkey whose counter never moves) works once at most.
type actionNonce struct {
	nonce   string
	expires int64
}

const actionNonceTTL = 5 * 60

func actionNonceKey(action, person, who string) string { return action + "|" + person + "|" + who }

// newActionNonceLocked makes (and remembers) a nonce for the caller's next
// signed action. Caller holds s.mu.
func (s *Server) newActionNonceLocked(action, person, who string) string {
	now := s.Now().Unix()
	if len(s.actionNonces) > 200 {
		for k, v := range s.actionNonces {
			if v.expires < now {
				delete(s.actionNonces, k)
			}
		}
		for k := range s.actionNonces {
			if len(s.actionNonces) <= 200 {
				break
			}
			delete(s.actionNonces, k)
		}
	}
	n := randomHex(16)
	s.actionNonces[actionNonceKey(action, person, who)] = actionNonce{nonce: n, expires: now + actionNonceTTL}
	return n
}

// spendActionNonceLocked removes and returns the caller's nonce ("" when
// there is none or it ran out). Caller holds s.mu.
func (s *Server) spendActionNonceLocked(action, person, who string) string {
	k := actionNonceKey(action, person, who)
	v, ok := s.actionNonces[k]
	delete(s.actionNonces, k)
	if !ok || v.expires < s.Now().Unix() {
		return ""
	}
	return v.nonce
}

// handlePersonActionDocument serves GET /api/people/{person}/signout/
// decision-document (owner) and .../pause-flag/decision-document (admin).
func (s *Server) handlePersonActionDocument(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		who, ok := s.requireSession(w, r)
		if !ok {
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if action == "end_sessions" && !s.enrollmentOwnerLocked(who) {
			writeError(w, http.StatusForbidden, "not_an_owner")
			return
		}
		if action == "clear_pause_flag" && !s.canManageEnrollmentsLocked(who) {
			writeError(w, http.StatusForbidden, "not_an_admin")
			return
		}
		person := r.PathValue("person")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(personActionDocument(action, person, s.newActionNonceLocked(action, person, who)))
	}
}

// handleEndPersonSessions: POST /api/people/{person}/signout (session,
// X-Aja, owner, passkey over the document). Ends every session of that
// person.
func (s *Server) handleEndPersonSessions(w http.ResponseWriter, r *http.Request) {
	owner, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	target := r.PathValue("person")
	var rb decisionBody
	if !readJSONBody(w, r, &rb) {
		return
	}
	s.mu.Lock()
	if !s.sessionValidLocked(r, owner) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if !s.enrollmentOwnerLocked(owner) {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "not_an_owner")
		return
	}
	if _, code := s.verifyPasskeyDocLocked(owner, personActionDocument("end_sessions", target, s.spendActionNonceLocked("end_sessions", target, owner)), &stateAssertion{
		CredentialID: rb.CredentialID, ClientDataJSON: rb.ClientDataJSON,
		AuthenticatorData: rb.AuthenticatorData, Signature: rb.Signature,
	}); code != "" {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, code)
		return
	}
	n := s.endSessionsOfLocked(target)
	_ = s.audit.Append(AuditEvent{Event: "sessions_ended", Person: strPtr(target), CredentialName: strPtr(owner), Count: intPtr(n)})
	s.mu.Unlock()
	s.notifyPerson("sessions_ended", target, "aja: sessions ended", fmt.Sprintf("%s ended all sessions of %s", owner, target))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ended": n})
}

// hasAuthorityLocked reports whether the person holds a role or is in a team
// of the policy in force.
func (s *Server) hasAuthorityLocked(person string) bool {
	if s.roleOf(person) != "member" {
		return true
	}
	for _, g := range s.currentPolicy().Groups {
		for _, m := range g.Members {
			if m == person {
				return true
			}
		}
	}
	return false
}

// authoritySnapshotLocked records, for every person who has a session,
// whether they hold a role or a team now.
func (s *Server) authoritySnapshotLocked() map[string]bool {
	out := map[string]bool{}
	for _, se := range s.sessions {
		if _, seen := out[se.person]; !seen {
			out[se.person] = s.hasAuthorityLocked(se.person)
		}
	}
	return out
}

// endSessionsOfDemotedLocked ends the sessions of everyone who held a role
// or a team in before and holds none now. Caller holds s.mu, after the new
// model is in force.
func (s *Server) endSessionsOfDemotedLocked(before map[string]bool) {
	for person, had := range before {
		if had && !s.hasAuthorityLocked(person) {
			n := s.endSessionsOfLocked(person)
			_ = s.audit.Append(AuditEvent{Event: "sessions_ended", Person: strPtr(person), Reason: strPtr("no role and no team any more"), Count: intPtr(n)})
		}
	}
}

// ---------------------------------------------------------------------------
// Passkey additions.

// passkeyAddDocument is what an owner's passkey signs to approve an addition.
func passkeyAddDocument(a *passkeyAddition) []byte {
	b, _ := json.Marshal(struct {
		Action       string `json:"action"`
		ID           string `json:"id"`
		Person       string `json:"person"`
		CredentialID string `json:"credential_id"`
		Name         string `json:"name"`
	}{"passkey_add", a.id, a.person, a.cred.CredentialID, a.name})
	return b
}

// passkeyRemoveDocument is what an owner's passkey signs to remove a passkey.
func passkeyRemoveDocument(person, credID string) []byte {
	b, _ := json.Marshal(struct {
		Action       string `json:"action"`
		Person       string `json:"person"`
		CredentialID string `json:"credential_id"`
	}{"passkey_remove", person, credID})
	return b
}

// rekeyDocument is what an owner's passkey signs to re-key a person: it names
// every passkey being removed.
func rekeyDocument(person string, creds []string) []byte {
	if creds == nil {
		creds = []string{}
	}
	b, _ := json.Marshal(struct {
		Action      string   `json:"action"`
		Person      string   `json:"person"`
		Credentials []string `json:"credentials"`
	}{"rekey", person, creds})
	return b
}

// applyPasskeyAdditionLocked puts the pending passkey in force and removes
// the addition. how says why ("approved by X" or "after 24 hours"). Caller
// holds s.mu. It returns false when the passkey cannot be stored (a
// duplicate, or the person has no passkey any more).
func (s *Server) applyPasskeyAdditionLocked(a *passkeyAddition, how string) bool {
	delete(s.passkeyAdds, a.id)
	if len(s.ownCredentialsLocked(a.person)) == 0 {
		return false
	}
	for _, pk := range s.passkeys {
		if pk.CredentialID == a.cred.CredentialID || passkeyNameTaken(pk, a.person, a.name) {
			return false
		}
	}
	newPk := make(passkey.PasskeyFile, 0, len(s.passkeys)+1)
	newPk = append(newPk, s.passkeys...)
	c := a.cred
	c.CreatedAt = s.Now().Unix()
	newPk = append(newPk, c)
	if err := s.writePasskeysLocked(newPk); err != nil {
		return false
	}
	_ = s.audit.Append(AuditEvent{
		Event:          "passkey_added",
		ID:             a.cred.CredentialID,
		Person:         strPtr(a.person),
		CredentialName: strPtr(a.name),
		Reason:         strPtr(how),
	})
	return true
}

// sweepPasskeyAdditions applies the additions whose 24 hours are over (when
// the person is the only owner) and drops the ones past their lifetime. It
// runs from the sweeper and before every read of the list. Caller does not
// hold s.mu.
func (s *Server) sweepPasskeyAdditions() {
	type note struct{ kind, person, title, body string }
	var notes []note
	s.mu.Lock()
	now := s.Now().Unix()
	ids := make([]string, 0, len(s.passkeyAdds))
	for id := range s.passkeyAdds {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		a := s.passkeyAdds[id]
		switch {
		case now >= a.requested+int64(passkeyAddAutoAfter/time.Second) && s.enrollmentOwnerLocked(a.person) && !s.otherOwnerExistsLocked(a.person):
			if s.applyPasskeyAdditionLocked(a, "after 24 hours, nobody cancelled it") {
				notes = append(notes, note{"passkey_applied", a.person, "aja: passkey added", fmt.Sprintf("The passkey %q was added to %s after 24 hours", a.name, a.person)})
			} else {
				_ = s.audit.Append(AuditEvent{Event: "passkey_addition_cancelled", ID: a.cred.CredentialID, Person: strPtr(a.person), CredentialName: strPtr(a.name), Reason: strPtr("could not be applied")})
			}
		case now >= a.requested+int64(passkeyAddMaxAge/time.Second):
			delete(s.passkeyAdds, id)
			_ = s.audit.Append(AuditEvent{Event: "passkey_addition_cancelled", ID: a.cred.CredentialID, Person: strPtr(a.person), CredentialName: strPtr(a.name), Reason: strPtr("expired after 7 days")})
		}
	}
	s.mu.Unlock()
	for _, n := range notes {
		s.notifyPerson(n.kind, n.person, n.title, n.body)
	}
	s.sweepRekeys()
}

// cancelPasskeyAdditionsOfLocked drops every pending addition of the person
// (a passkey was removed, or the person is re-keyed). Caller holds s.mu.
func (s *Server) cancelPasskeyAdditionsOfLocked(person, why string) {
	for id, a := range s.passkeyAdds {
		if a.person == person {
			delete(s.passkeyAdds, id)
			_ = s.audit.Append(AuditEvent{Event: "passkey_addition_cancelled", ID: a.cred.CredentialID, Person: strPtr(person), CredentialName: strPtr(a.name), Reason: strPtr(why)})
		}
	}
}

type passkeyAdditionOut struct {
	ID           string `json:"id"`
	Person       string `json:"person"`
	Name         string `json:"name"`
	CredentialID string `json:"credential_prefix"`
	RequestedAt  int64  `json:"requested_at"`
	// ApplyAt is when it applies by itself (the person is the only owner);
	// 0 when an owner must approve it.
	ApplyAt    int64 `json:"apply_at"`
	ExpiresAt  int64 `json:"expires_at"`
	CanApprove bool  `json:"can_approve"`
	CanCancel  bool  `json:"can_cancel"`
}

// handleListPasskeyAdditions: GET /api/passkey-additions (session). The
// caller's own pending additions; an owner sees everybody's.
func (s *Server) handleListPasskeyAdditions(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.sweepPasskeyAdditions()
	s.mu.Lock()
	owner := s.enrollmentOwnerLocked(person)
	out := []passkeyAdditionOut{}
	for _, a := range s.passkeyAdds {
		if a.person != person && !owner {
			continue
		}
		o := passkeyAdditionOut{
			ID: a.id, Person: a.person, Name: a.name, CredentialID: credPrefix(a.cred.CredentialID),
			RequestedAt: a.requested, ExpiresAt: a.requested + int64(passkeyAddMaxAge/time.Second),
			CanApprove: owner && a.person != person,
			CanCancel:  owner || a.person == person,
		}
		if s.enrollmentOwnerLocked(a.person) && !s.otherOwnerExistsLocked(a.person) {
			o.ApplyAt = a.requested + int64(passkeyAddAutoAfter/time.Second)
		}
		out = append(out, o)
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].RequestedAt < out[j].RequestedAt || (out[i].RequestedAt == out[j].RequestedAt && out[i].ID < out[j].ID)
	})
	writeJSON(w, http.StatusOK, out)
}

// approverOfAdditionLocked checks that the person may approve the addition:
// an owner other than the person it is for. It returns the error code ("" =
// yes). Caller holds s.mu.
func (s *Server) approverOfAdditionLocked(a *passkeyAddition, approver string) string {
	if !s.enrollmentOwnerLocked(approver) {
		return "not_an_owner"
	}
	if approver == a.person {
		return "own_passkey"
	}
	return ""
}

// handlePasskeyAdditionDocument: GET /api/passkey-additions/{id}/decision-document.
func (s *Server) handlePasskeyAdditionDocument(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.sweepPasskeyAdditions()
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.passkeyAdds[r.PathValue("id")]
	if a == nil {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if code := s.approverOfAdditionLocked(a, person); code != "" {
		writeError(w, http.StatusForbidden, code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(passkeyAddDocument(a))
}

// handleApprovePasskeyAddition: POST /api/passkey-additions/{id}/approve
// (session, X-Aja, owner other than the person, passkey over the document).
func (s *Server) handleApprovePasskeyAddition(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var rb decisionBody
	if !readJSONBody(w, r, &rb) {
		return
	}
	s.sweepPasskeyAdditions()
	s.mu.Lock()
	if !s.sessionValidLocked(r, person) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	a := s.passkeyAdds[r.PathValue("id")]
	if a == nil {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if code := s.approverOfAdditionLocked(a, person); code != "" {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, code)
		return
	}
	decider, code := s.verifyPasskeyDocLocked(person, passkeyAddDocument(a), &stateAssertion{
		CredentialID: rb.CredentialID, ClientDataJSON: rb.ClientDataJSON,
		AuthenticatorData: rb.AuthenticatorData, Signature: rb.Signature,
	})
	if code != "" {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, code)
		return
	}
	applied := s.applyPasskeyAdditionLocked(a, "approved by "+decider)
	s.mu.Unlock()
	if !applied {
		writeError(w, http.StatusConflict, "cannot_apply")
		return
	}
	s.notifyPerson("passkey_applied", a.person, "aja: passkey added", fmt.Sprintf("%s approved the passkey %q for %s", decider, a.name, a.person))
	writeJSON(w, http.StatusOK, map[string]string{"state": "applied"})
}

// handleCancelPasskeyAddition: DELETE /api/passkey-additions/{id} (session,
// X-Aja): the person it is for, or any owner.
func (s *Server) handleCancelPasskeyAddition(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	if !s.sessionValidLocked(r, person) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	a := s.passkeyAdds[r.PathValue("id")]
	if a == nil || (a.person != person && !s.enrollmentOwnerLocked(person)) {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	delete(s.passkeyAdds, a.id)
	// After a cancel nothing new is accepted for the person for 24 hours: a
	// thief and the owner cannot race each other's requests.
	s.additionCooldown[a.person] = s.Now().Unix() + int64(passkeyAddAutoAfter/time.Second)
	_ = s.audit.Append(AuditEvent{Event: "passkey_addition_cancelled", ID: a.cred.CredentialID, Person: strPtr(a.person), CredentialName: strPtr(a.name), Reason: strPtr("cancelled by " + person)})
	s.mu.Unlock()
	s.notifyPerson("passkey_cancelled", a.person, "aja: passkey addition cancelled", fmt.Sprintf("%s cancelled the passkey %q for %s", person, a.name, a.person))
	writeJSON(w, http.StatusOK, map[string]string{"state": "cancelled"})
}

// ---------------------------------------------------------------------------
// Owners: every person's passkeys.

type ownerPasskeyOut struct {
	Name         string `json:"name"`
	CredentialID string `json:"credential_id"`
	Prefix       string `json:"credential_prefix"`
	CreatedAt    int64  `json:"created_at"`
	LastUsedAt   int64  `json:"last_used_at"`
}

// handleListPersonPasskeys: GET /api/people/{person}/passkeys (owner).
func (s *Server) handleListPersonPasskeys(w http.ResponseWriter, r *http.Request) {
	owner, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	target := r.PathValue("person")
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enrollmentOwnerLocked(owner) {
		writeError(w, http.StatusForbidden, "not_an_owner")
		return
	}
	out := []ownerPasskeyOut{}
	for _, pk := range s.ownCredentialsLocked(target) {
		out = append(out, ownerPasskeyOut{Name: pk.Name, CredentialID: pk.CredentialID, Prefix: credPrefix(pk.CredentialID), CreatedAt: pk.CreatedAt, LastUsedAt: pk.LastUsedAt})
	}
	writeJSON(w, http.StatusOK, out)
}

// removalCheckLocked is the common checks of an owner's removal of a passkey:
// the caller is an owner, not the person themselves (they use their own
// page), the passkey is the person's, and it is not their last one (re-key
// does that). It returns the passkey and an HTTP status and code.
func (s *Server) removalCheckLocked(owner, target, credID string) (*passkey.Passkey, int, string) {
	if !s.enrollmentOwnerLocked(owner) {
		return nil, http.StatusForbidden, "not_an_owner"
	}
	if owner == target {
		return nil, http.StatusConflict, "own_passkey"
	}
	var found *passkey.Passkey
	n := 0
	for _, pk := range s.ownCredentialsLocked(target) {
		n++
		if pk.CredentialID == credID {
			c := pk
			found = &c
		}
	}
	if found == nil {
		return nil, http.StatusNotFound, "not_found"
	}
	if n <= 1 {
		return nil, http.StatusConflict, "last_passkey"
	}
	return found, 0, ""
}

// handlePersonPasskeyDocument: GET /api/people/{person}/passkeys/{id}/decision-document.
func (s *Server) handlePersonPasskeyDocument(w http.ResponseWriter, r *http.Request) {
	owner, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	target, id := r.PathValue("person"), r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, status, code := s.removalCheckLocked(owner, target, id); code != "" {
		writeError(w, status, code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(passkeyRemoveDocument(target, id))
}

// handleRemovePersonPasskey: POST /api/people/{person}/passkeys/{id}/remove
// (session, X-Aja, owner, passkey over the document). Removes the passkey,
// ends every session of the person and cancels their pending additions.
func (s *Server) handleRemovePersonPasskey(w http.ResponseWriter, r *http.Request) {
	owner, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	target, id := r.PathValue("person"), r.PathValue("id")
	var rb decisionBody
	if !readJSONBody(w, r, &rb) {
		return
	}
	s.mu.Lock()
	if !s.sessionValidLocked(r, owner) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	pk, status, code := s.removalCheckLocked(owner, target, id)
	if code != "" {
		s.mu.Unlock()
		writeError(w, status, code)
		return
	}
	decider, code := s.verifyPasskeyDocLocked(owner, passkeyRemoveDocument(target, id), &stateAssertion{
		CredentialID: rb.CredentialID, ClientDataJSON: rb.ClientDataJSON,
		AuthenticatorData: rb.AuthenticatorData, Signature: rb.Signature,
	})
	if code != "" {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, code)
		return
	}
	var kept passkey.PasskeyFile
	for _, p := range s.passkeys {
		if p.CredentialID != id {
			kept = append(kept, p)
		}
	}
	if err := s.writePasskeysLocked(kept); err != nil {
		s.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	s.endSessionsOfLocked(target)
	s.cancelPasskeyAdditionsOfLocked(target, "a passkey was removed")
	_ = s.audit.Append(AuditEvent{
		Event:          "passkey_removed",
		ID:             id,
		Person:         strPtr(target),
		CredentialName: strPtr(pk.Name),
		Reason:         strPtr("removed by owner " + decider),
	})
	s.mu.Unlock()
	s.notifyPerson("passkey_removed", target, "aja: passkey removed", fmt.Sprintf("%s removed the passkey %q of %s (from %s)", decider, pk.Name, target, s.clientIP(r)))
	writeJSON(w, http.StatusOK, map[string]string{"state": "removed"})
}

// ---------------------------------------------------------------------------
// Re-key.

func credIDs(pks []passkey.Passkey) []string {
	out := make([]string, 0, len(pks))
	for _, p := range pks {
		out = append(out, p.CredentialID)
	}
	return out
}

// rekeyCheckLocked: the caller is an owner and not the person (an owner
// cannot lock themselves out), and the person exists with a passkey or is
// already waiting for a re-key.
func (s *Server) rekeyCheckLocked(owner, target string) (int, string) {
	if !s.enrollmentOwnerLocked(owner) {
		return http.StatusForbidden, "not_an_owner"
	}
	if owner == target {
		return http.StatusConflict, "own_passkey"
	}
	if len(s.ownCredentialsLocked(target)) == 0 {
		if _, waiting := s.rekey[target]; !waiting {
			return http.StatusNotFound, "not_found"
		}
	}
	return 0, ""
}

// handleRekeyDocument: GET /api/people/{person}/rekey/decision-document.
func (s *Server) handleRekeyDocument(w http.ResponseWriter, r *http.Request) {
	owner, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	target := r.PathValue("person")
	s.mu.Lock()
	defer s.mu.Unlock()
	if status, code := s.rekeyCheckLocked(owner, target); code != "" {
		writeError(w, status, code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(rekeyDocument(target, credIDs(s.ownCredentialsLocked(target))))
}

type rekeyBody struct {
	decisionBody
	TTLHours int `json:"ttl_hours"`
}

// pendingRekey is a re-key that waits for a second owner (or for 24 hours
// when no second owner exists). Nothing happens to the person until it
// applies.
type pendingRekey struct {
	id        string
	target    string
	by        string
	ttlHours  int
	requested int64
}

// rekeyResult is a re-key that applied. The invite URL exists in one answer
// only: to the approving owner (never the asker, never the person), or, when
// the person approved or the timer applied it, in a push to the person's own
// ntfy channel. It is stored nowhere.
type rekeyResult struct {
	id, target, by, approver string
	url                      string
	expires                  int64
	removed                  int
}

// rekeySoloLocked reports whether no owner other than the one who asked and
// the target can approve (they have a passkey). Caller holds s.mu.
func (s *Server) rekeySoloLocked(pr *pendingRekey) bool {
	for _, o := range s.ownerPersonsLocked() {
		if o != pr.by && o != pr.target && len(s.ownCredentialsLocked(o)) > 0 {
			return false
		}
	}
	return true
}

func rekeyApproveDocument(id, person string, creds []string) []byte {
	if creds == nil {
		creds = []string{}
	}
	b, _ := json.Marshal(struct {
		Action      string   `json:"action"`
		ID          string   `json:"id"`
		Person      string   `json:"person"`
		Credentials []string `json:"credentials"`
	}{"rekey_approve", id, person, creds})
	return b
}

// handleRekey: POST /api/people/{person}/rekey (session, X-Aja, owner,
// passkey over the document naming every passkey it would remove). It does
// not change the person: it stores a pending re-key that an owner other
// than the caller and the person approves with a passkey, or that applies
// after 24 hours when there is no such owner. Nothing is returned that
// lets the caller redeem an invite.
func (s *Server) handleRekey(w http.ResponseWriter, r *http.Request) {
	owner, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	target := r.PathValue("person")
	var rb rekeyBody
	if !readJSONBody(w, r, &rb) {
		return
	}
	if _, ttlOK := s.inviteTTLFor(rb.TTLHours); !ttlOK {
		writeError(w, http.StatusBadRequest, "bad_ttl")
		return
	}
	s.mu.Lock()
	if !s.sessionValidLocked(r, owner) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if status, code := s.rekeyCheckLocked(owner, target); code != "" {
		s.mu.Unlock()
		writeError(w, status, code)
		return
	}
	for _, p := range s.rekeyPending {
		if p.target == target {
			s.mu.Unlock()
			writeError(w, http.StatusConflict, "rekey_pending")
			return
		}
	}
	if until := s.rekeyCooldown[target]; until > s.Now().Unix() {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "rekey_cooldown")
		return
	}
	// No second owner: it would apply by itself after 24 hours and the link
	// can go nowhere but the person's own channel. Without one, refuse.
	if solo := (&pendingRekey{by: owner, target: target}); s.rekeySoloLocked(solo) && !s.hasOwnChannelLocked(target) {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "needs_second_owner")
		return
	}
	creds := s.ownCredentialsLocked(target)
	decider, code := s.verifyPasskeyDocLocked(owner, rekeyDocument(target, credIDs(creds)), &stateAssertion{
		CredentialID: rb.CredentialID, ClientDataJSON: rb.ClientDataJSON,
		AuthenticatorData: rb.AuthenticatorData, Signature: rb.Signature,
	})
	if code != "" {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, code)
		return
	}
	pr := &pendingRekey{id: randomHex(16), target: target, by: decider, ttlHours: rb.TTLHours, requested: s.Now().Unix()}
	s.rekeyPending[pr.id] = pr
	_ = s.audit.Append(AuditEvent{Event: "rekey_requested", ID: pr.id, Person: strPtr(target), CredentialName: strPtr(decider)})
	out := map[string]any{"state": "pending", "id": pr.id, "needs": "owner"}
	if s.rekeySoloLocked(pr) {
		out["needs"] = "24_hours"
		out["apply_at"] = pr.requested + int64(passkeyAddAutoAfter/time.Second)
	}
	ip := s.clientIP(r)
	s.mu.Unlock()
	s.notifyPerson("rekey_requested", target, "aja: re-key requested", fmt.Sprintf("%s asked to remove all passkeys of %s and make a new invite (from %s). Nothing changes until another owner approves it, or after 24 hours when no other owner exists.", decider, target, ip))
	writeJSON(w, http.StatusOK, out)
}

// applyRekeyLocked does the re-key: it removes every passkey of the person,
// ends their sessions, cancels their additions and makes an invite for the
// same name. Caller holds s.mu; it returns false when nothing could be done.
func (s *Server) applyRekeyLocked(pr *pendingRekey, approver string) (*rekeyResult, bool) {
	delete(s.rekeyPending, pr.id)
	target := pr.target
	creds := s.ownCredentialsLocked(target)
	if len(creds) == 0 {
		if _, waiting := s.rekey[target]; !waiting {
			return nil, false
		}
	}
	ttl, ok := s.inviteTTLFor(pr.ttlHours)
	if !ok {
		ttl = inviteTTL
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, false
	}
	var kept passkey.PasskeyFile
	for _, p := range s.passkeys {
		if personOfPasskey(s.cfg, p) != target {
			kept = append(kept, p)
		}
	}
	s.rekey[target] = s.Now().Unix()
	if err := s.writePasskeysLocked(kept); err != nil {
		delete(s.rekey, target)
		return nil, false
	}
	if err := s.writeState(); err != nil {
		s.stateDirty = true
		s.logger().Error("re-key not saved to the state file yet", "err", err)
	}
	s.endSessionsOfLocked(target)
	s.cancelPasskeyAdditionsOfLocked(target, "the person was re-keyed")
	for tok, inv := range s.invites {
		if strings.EqualFold(inv.person, target) {
			delete(s.invites, tok)
		}
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	now := s.Now()
	expires := now.Add(ttl).Unix()
	s.invites[token] = inviteEntry{person: target, createdBy: pr.by, created: now.Unix(), expires: expires}
	res := &rekeyResult{id: pr.id, target: target, by: pr.by, approver: approver, url: s.cfg.PublicURL + "/invite?token=" + token, expires: expires, removed: len(creds)}
	_ = s.audit.Append(AuditEvent{Event: "person_rekeyed", ID: pr.id, Person: strPtr(target), CredentialName: strPtr(pr.by), Reason: strPtr(approver), Count: intPtr(len(creds))})
	_ = s.audit.Append(AuditEvent{Event: "invite_created", Person: strPtr(target), CredentialName: strPtr(pr.by), Reason: strPtr("re-key")})
	return res, true
}

// pendingRekeyApproverLocked checks that the person may approve the re-key:
// an owner other than the one who asked and the person re-keyed.
func (s *Server) pendingRekeyApproverLocked(pr *pendingRekey, who string) string {
	// The person may consent to their own re-key (with a passkey they still
	// hold): the second signature. The link then goes to their own channel.
	if who == pr.target {
		return ""
	}
	if !s.enrollmentOwnerLocked(who) {
		return "not_an_owner"
	}
	if who == pr.by {
		return "own_passkey"
	}
	return ""
}

// hasOwnChannelLocked reports whether the person has a personal ntfy channel
// that can be posted to. Caller holds s.mu.
func (s *Server) hasOwnChannelLocked(person string) bool {
	targets, _, _ := s.ntfyTargetsCounted([]string{person})
	for _, t := range targets {
		if t.URL != "" {
			return true
		}
	}
	return false
}

// pushLinkToPerson sends the invite link of a re-key to the person's own
// ntfy channel and to nobody else. Caller does not hold s.mu.
func (s *Server) pushLinkToPerson(person, url string) {
	s.mu.Lock()
	var targets []ntfyTarget
	// The one-time link goes to ntfy only, never to a Slack message.
	for _, t := range s.ntfyRecipients("rekey_link", []string{person}) {
		if t.URL != "" {
			t.Slack = false
			targets = append(targets, t)
		}
	}
	s.mu.Unlock()
	if len(targets) == 0 {
		return
	}
	go s.ntfyPost(targets, "aja: your new passkey link", url, "high", "Open this one-time link to register a new passkey for "+person+": "+url)
}

type rekeyOut struct {
	ID          string `json:"id"`
	Person      string `json:"person"`
	By          string `json:"by"`
	State       string `json:"state"` // pending
	RequestedAt int64  `json:"requested_at"`
	ApplyAt     int64  `json:"apply_at"`
	CanApprove  bool   `json:"can_approve"`
	CanCancel   bool   `json:"can_cancel"`
}

// handleListRekeys: GET /api/rekeys (session). Owners see every pending
// re-key; the person being re-keyed sees their own pending one. It never has
// an invite link.
func (s *Server) handleListRekeys(w http.ResponseWriter, r *http.Request) {
	who, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.sweepPasskeyAdditions()
	s.mu.Lock()
	defer s.mu.Unlock()
	owner := s.enrollmentOwnerLocked(who)
	out := []rekeyOut{}
	for _, pr := range s.rekeyPending {
		if !owner && pr.target != who {
			continue
		}
		o := rekeyOut{ID: pr.id, Person: pr.target, By: pr.by, State: "pending", RequestedAt: pr.requested,
			CanApprove: s.pendingRekeyApproverLocked(pr, who) == "", CanCancel: owner || pr.target == who}
		if s.rekeySoloLocked(pr) {
			o.ApplyAt = pr.requested + int64(passkeyAddAutoAfter/time.Second)
		}
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].RequestedAt < out[j].RequestedAt || (out[i].RequestedAt == out[j].RequestedAt && out[i].ID < out[j].ID)
	})
	writeJSON(w, http.StatusOK, out)
}

// handleRekeyApproveDocument: GET /api/rekeys/{id}/decision-document.
func (s *Server) handleRekeyApproveDocument(w http.ResponseWriter, r *http.Request) {
	who, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.sweepPasskeyAdditions()
	s.mu.Lock()
	defer s.mu.Unlock()
	pr := s.rekeyPending[r.PathValue("id")]
	if pr == nil {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if code := s.pendingRekeyApproverLocked(pr, who); code != "" {
		writeError(w, http.StatusForbidden, code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(rekeyApproveDocument(pr.id, pr.target, credIDs(s.ownCredentialsLocked(pr.target))))
}

// handleRekeyApprove: POST /api/rekeys/{id}/approve (session, X-Aja, an
// owner other than the caller of the re-key and the person, passkey over the
// document). It applies the re-key and answers the invite link.
func (s *Server) handleRekeyApprove(w http.ResponseWriter, r *http.Request) {
	who, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var rb decisionBody
	if !readJSONBody(w, r, &rb) {
		return
	}
	s.sweepPasskeyAdditions()
	s.mu.Lock()
	if !s.sessionValidLocked(r, who) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	pr := s.rekeyPending[r.PathValue("id")]
	if pr == nil {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if code := s.pendingRekeyApproverLocked(pr, who); code != "" {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, code)
		return
	}
	decider, code := s.verifyPasskeyDocLocked(who, rekeyApproveDocument(pr.id, pr.target, credIDs(s.ownCredentialsLocked(pr.target))), &stateAssertion{
		CredentialID: rb.CredentialID, ClientDataJSON: rb.ClientDataJSON,
		AuthenticatorData: rb.AuthenticatorData, Signature: rb.Signature,
	})
	if code != "" {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, code)
		return
	}
	byPerson := who == pr.target
	if byPerson && !s.hasOwnChannelLocked(pr.target) {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "needs_channel")
		return
	}
	res, applied := s.applyRekeyLocked(pr, decider)
	ip := s.clientIP(r)
	s.mu.Unlock()
	if !applied {
		writeError(w, http.StatusConflict, "cannot_apply")
		return
	}
	if byPerson {
		// The person consented: the link goes to their own channel only.
		s.pushLinkToPerson(res.target, res.url)
		s.notifyPerson("person_rekeyed", res.target, "aja: person re-keyed", fmt.Sprintf("%s agreed to the re-key: all passkeys of %s were removed and an invite for the same name was made (from %s)", decider, res.target, ip))
		writeJSON(w, http.StatusOK, map[string]any{"state": "applied", "removed": res.removed, "link": "sent_to_the_person"})
		return
	}
	s.notifyPerson("person_rekeyed", res.target, "aja: person re-keyed", fmt.Sprintf("%s approved: all passkeys of %s were removed and an invite for the same name was made (from %s)", decider, res.target, ip))
	s.notifyPerson("invite_created", res.target, "aja: invite created", fmt.Sprintf("An invite for %s was made by the re-key asked by %s (from %s)", res.target, res.by, ip))
	writeJSON(w, http.StatusOK, map[string]any{"state": "applied", "url": res.url, "expires_at": res.expires, "removed": res.removed})
}

// handleCancelRekey: DELETE /api/rekeys/{id} (session, X-Aja): the owner who
// asked, the person, or any owner.
func (s *Server) handleCancelRekey(w http.ResponseWriter, r *http.Request) {
	who, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	if !s.sessionValidLocked(r, who) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	pr := s.rekeyPending[r.PathValue("id")]
	if pr == nil || (pr.target != who && !s.enrollmentOwnerLocked(who)) {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	delete(s.rekeyPending, pr.id)
	// After a cancel the person is not asked again for 24 hours.
	s.rekeyCooldown[pr.target] = s.Now().Unix() + int64(passkeyAddAutoAfter/time.Second)
	_ = s.audit.Append(AuditEvent{Event: "rekey_cancelled", ID: pr.id, Person: strPtr(pr.target), CredentialName: strPtr(who)})
	s.mu.Unlock()
	s.notifyPerson("rekey_cancelled", pr.target, "aja: re-key cancelled", fmt.Sprintf("%s cancelled the re-key of %s", who, pr.target))
	writeJSON(w, http.StatusOK, map[string]string{"state": "cancelled"})
}

// sweepRekeys applies the re-keys whose 24 hours are over when no other
// owner can approve, and drops the ones past 7 days. Caller does not hold
// s.mu.
func (s *Server) sweepRekeys() {
	type note struct{ person, text string }
	var notes, links []note
	s.mu.Lock()
	now := s.Now().Unix()
	ids := make([]string, 0, len(s.rekeyPending))
	for id := range s.rekeyPending {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		pr := s.rekeyPending[id]
		switch {
		case now >= pr.requested+int64(passkeyAddAutoAfter/time.Second) && s.rekeySoloLocked(pr):
			if !s.hasOwnChannelLocked(pr.target) {
				// The link could go nowhere safe: drop the re-key.
				delete(s.rekeyPending, id)
				_ = s.audit.Append(AuditEvent{Event: "rekey_cancelled", ID: pr.id, Person: strPtr(pr.target), Reason: strPtr("the person has no notification channel")})
				continue
			}
			if res, ok := s.applyRekeyLocked(pr, "after 24 hours"); ok {
				notes = append(notes, note{res.target, fmt.Sprintf("The re-key of %s asked by %s applied after 24 hours: all passkeys were removed and an invite was made", res.target, res.by)})
				links = append(links, note{res.target, res.url})
			}
		case now >= pr.requested+int64(passkeyAddMaxAge/time.Second):
			delete(s.rekeyPending, id)
			_ = s.audit.Append(AuditEvent{Event: "rekey_cancelled", ID: pr.id, Person: strPtr(pr.target), Reason: strPtr("expired after 7 days")})
		}
	}
	s.mu.Unlock()
	for _, l := range links {
		s.pushLinkToPerson(l.person, l.text)
	}
	for _, n := range notes {
		s.notifyPerson("person_rekeyed", n.person, "aja: person re-keyed", n.text)
		s.notifyPerson("invite_created", n.person, "aja: invite created", "An invite for "+n.person+" was made by the re-key that applied after 24 hours")
	}
}

// ---------------------------------------------------------------------------
// Pause: a member's one pause.

// memberMayPauseLocked reports whether the person may pause now: an owner or
// an admin always; a member until they have used their one pause. Caller
// holds s.mu.
func (s *Server) memberMayPauseLocked(person string) bool {
	if s.canManageEnrollmentsLocked(person) {
		return true
	}
	_, used := s.pauseUsed[person]
	return !used
}

// handleClearPauseFlag: POST /api/people/{person}/pause-flag/clear (session,
// X-Aja, admin or owner). The member may pause once more.
func (s *Server) handleClearPauseFlag(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	target := r.PathValue("person")
	var rb decisionBody
	if !readJSONBody(w, r, &rb) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.sessionValidLocked(r, admin) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if !s.canManageEnrollmentsLocked(admin) {
		writeError(w, http.StatusForbidden, "not_an_admin")
		return
	}
	if _, code := s.verifyPasskeyDocLocked(admin, personActionDocument("clear_pause_flag", target, s.spendActionNonceLocked("clear_pause_flag", target, admin)), &stateAssertion{
		CredentialID: rb.CredentialID, ClientDataJSON: rb.ClientDataJSON,
		AuthenticatorData: rb.AuthenticatorData, Signature: rb.Signature,
	}); code != "" {
		writeError(w, http.StatusForbidden, code)
		return
	}
	if _, set := s.pauseUsed[target]; !set {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	prev := s.pauseUsed[target]
	delete(s.pauseUsed, target)
	if err := s.writeState(); err != nil {
		s.pauseUsed[target] = prev
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	_ = s.audit.Append(AuditEvent{Event: "pause_flag_cleared", Person: strPtr(target), CredentialName: strPtr(admin)})
	writeJSON(w, http.StatusOK, map[string]string{"state": "cleared"})
}

// ---------------------------------------------------------------------------
// What a member may read (0.4.6).

// catalogTargetFilterLocked returns the test of whether the person may see a
// host ("ssh"), cluster ("k8s") or AWS account ("aws") in the catalog: an
// owner or admin sees all; a member only the targets named by a rule whose
// approver teams they belong to. Caller holds s.mu.
func (s *Server) catalogTargetFilterLocked(person string) func(kind, name string) bool {
	if s.mayListEveryoneLocked(person) {
		return func(string, string) bool { return true }
	}
	var hostGlobs []string
	clusters := map[string]bool{}
	accounts := map[string]bool{}
	for _, rule := range s.currentPolicy().Rules {
		if !s.personInGroups(person, rule.Approvers) {
			continue
		}
		if rule.SSH != nil {
			hostGlobs = append(hostGlobs, rule.SSH.Hosts...)
		}
		if rule.K8s != nil && rule.K8s.Cluster != "" {
			clusters[rule.K8s.Cluster] = true
		}
		if rule.AWS != nil && rule.AWS.Account != "" {
			accounts[rule.AWS.Account] = true
		}
	}
	return func(kind, name string) bool {
		switch kind {
		case "ssh":
			for _, g := range hostGlobs {
				if policy.MatchName(g, name) {
					return true
				}
			}
			return false
		case "k8s":
			return clusters[name]
		default:
			return accounts[name]
		}
	}
}

// auditScopeFor returns nil for an owner or admin (they read everything) and,
// for a member, the test of which events they may read: the ones about a
// request or a policy proposal they approved, denied or may decide. It reads
// the audit log once to learn which ids the member decided.
func (s *Server) auditScopeFor(person string, events []auditEventOut) func(AuditEvent) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.canManageEnrollmentsLocked(person) {
		return nil
	}
	ids := map[string]bool{}
	for id, rec := range s.requests {
		if s.eligibleApprover(rec, person) {
			ids[id] = true
		}
	}
	for id, rec := range s.proposals {
		if s.textApprover(rec.textName(), person) {
			ids[id] = true
		}
	}
	for _, ev := range events {
		if ev.Person == nil || *ev.Person != person || ev.ID == "" {
			continue
		}
		switch ev.Event {
		case "approval_recorded", "approved", "denied", "proposal_approval_recorded", "proposal_denied":
			ids[ev.ID] = true
		}
	}
	return func(ev AuditEvent) bool { return ev.ID != "" && ids[ev.ID] && memberAuditEvent(ev.Event) }
}

// memberAuditEvent is true for the events about a request or a proposal; the
// ones that carry a passkey, invite or pool id in ID never are.
func memberAuditEvent(event string) bool {
	switch event {
	case "passkey_registered", "passkey_added", "passkey_removed", "passkey_addition_requested", "passkey_addition_cancelled",
		"invite_created", "invite_cancelled", "invite_redeemed", "signed_in":
		return false
	}
	return true
}

// mayListEveryoneLocked reports whether the person reads the whole people
// list and the whole catalog: an owner or admin, and whoever may already
// read the People and Targets texts (the approvers of a text: those texts
// hold the same names, hosts, clusters and accounts, and the policy editor
// offers them). Every other member sees themselves and the targets of the
// rules they approve. Caller holds s.mu.
func (s *Server) mayListEveryoneLocked(person string) bool {
	return s.canManageEnrollmentsLocked(person) || s.canSeeModelTexts(person)
}

// requestVisibleToMemberLocked is the audit scope rule for the inbox: a
// member sees the requests they are eligible to decide and the ones they
// approved or denied. Caller holds s.mu.
func (s *Server) requestVisibleToMemberLocked(rec *request, person string) bool {
	if s.eligibleApprover(rec, person) {
		return true
	}
	for _, a := range rec.approvals {
		if a.Person == person {
			return true
		}
	}
	return rec.decidedBy != nil && *rec.decidedBy == person
}

// redactedModelFor returns the compiled policy as the person may read it:
// the whole model for whoever may list everyone, else a copy with the team
// members and the owners and admins blanked (names and agents of a team
// stay). Caller holds s.mu.
func (s *Server) redactedModelFor(person string, m *policy.Policy) *policy.Policy {
	if m == nil || s.mayListEveryoneLocked(person) {
		return m
	}
	return redactPolicyPeople(m)
}

func redactPolicyPeople(m *policy.Policy) *policy.Policy {
	c := *m
	c.Roles = nil
	c.Groups = make([]policy.Group, len(m.Groups))
	for i, g := range m.Groups {
		g.Members = nil
		c.Groups[i] = g
	}
	return &c
}
