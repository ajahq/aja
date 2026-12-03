package server

import (
	"time"

	"github.com/ajahq/aja/internal/passkey"
)

// errPasskeyCounter is the 403 code of an assertion whose signature counter
// did not rise. The pages show it as "Your passkey was used for another
// approval at the same moment. Try again." A retry signs with a higher counter.
const errPasskeyCounter = "passkey_counter"

// errPasskeyCounterSuspect is the 403 code of every other counter refusal:
// an exact replay, a regression that is not recent, and any refusal at
// sign-in. The pages say the counter went backwards, which can mean the
// passkey was copied.
const errPasskeyCounterSuspect = "passkey_counter_suspect"

// counterRecentWindow is how long after a counter was raised a refusal is
// marked "recent" in the audit event.
const counterRecentWindow = 30 * time.Second

// acceptCounterLocked is the WebAuthn clone-detection check of a live
// decision or sign-in. seen is the signature counter of the verified
// assertion. When it is greater than 0 or the stored one is, it must be
// strictly greater than the stored one (never "stored+1": some keys share one
// counter between credentials); when both are 0 (synced passkeys) the check
// is skipped. On success the new value is stored and persisted, in the same
// critical section as the decision or sign-in that follows.
//
// A refusal is audited and returned as its 403 code: "passkey_counter" (a
// recent regression) or "passkey_counter_suspect" (the rest); the caller
// answers it and applies nothing. "" means accepted. The code is a return
// value, not server state, so it can only come from this call. seen == stored is
// "passkey_counter_replayed". seen < stored is "passkey_counter_regressed",
// with recent=true when the stored value was accepted in the last 30 s: two
// approvals in flight from one key can arrive out of order, and the later
// arrival is refused; a retry fixes it. A credential that is gone is also
// refused. Caller holds s.mu.
func (s *Server) acceptCounterLocked(credentialID string, seen uint32) string {
	for i := range s.passkeys {
		pk := &s.passkeys[i]
		if pk.CredentialID != credentialID {
			continue
		}
		stored := pk.SignCount
		if !passkey.CounterAcceptable(stored, seen) {
			code := errPasskeyCounterSuspect
			ev := AuditEvent{
				Event:          "passkey_counter_replayed",
				ID:             pk.CredentialID,
				Person:         strPtr(pk.Person),
				CredentialName: strPtr(pk.Name),
				StoredCounter:  &stored,
				SeenCounter:    &seen,
			}
			if seen < stored {
				ev.Event = "passkey_counter_regressed"
				if at, ok := s.counterAt[credentialID]; ok && s.Now().Sub(at) <= counterRecentWindow {
					recent := true
					ev.Recent = &recent
					code = errPasskeyCounter
				}
			}
			_ = s.audit.Append(ev)
			return code
		}
		if seen != stored {
			pk.SignCount = seen
			if s.counterAt == nil {
				s.counterAt = make(map[string]time.Time)
			}
			s.counterAt[credentialID] = s.Now()
			if err := s.writePasskeysLocked(s.passkeys); err != nil {
				s.fatalState("passkey sign counter not stored", "credential", pk.Name, "err", err)
			}
		}
		return ""
	}
	return errPasskeyCounterSuspect
}
