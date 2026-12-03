// SSH CA rotation (0.5.0): a new CA key comes in without an outage.
//
// The phases, kept in the state file (stateDoc.CARotation; absent = steady):
//
//	steady   one CA key signs, and /ca.pub lists it.
//	staged   a next key exists. /ca.pub lists both keys (current first). The
//	         current key still signs everything. Hosts have time to fetch the
//	         new /ca.pub.
//	switched the next key signs everything. The old key stays in /ca.pub as
//	         retiring until every certificate it signed has expired (the SSH
//	         TTL ceiling at the switch plus a margin), then the rotation
//	         completes: the old key leaves /ca.pub and, when aja made it, the
//	         file is deleted.
//
// Stage, switch and cancel are owner actions: a passkey signs a document with
// a one-shot nonce (like the end-sessions document of 0.4.6). Completion is
// automatic. The pins are a set: the key in use, plus the next key while
// staged or the old key while switched. A start with any other key is refused.
//
// Where the keys are:
//
//	generated CA  keys/ssh_ca is the first key. Staging makes keys/ssh_ca_next.
//	              After the switch, keys/ssh_ca_next signs and keys/ssh_ca is
//	              the retiring key. Completion moves ssh_ca_next over ssh_ca.
//	configured CA the deployer sets ca_next_key_file before staging. After the
//	              switch the deployer sets ca_key_file to the new key and
//	              removes ca_next_key_file. The rotation completes only when
//	              the running config has done that.
//
// The retiring key needs no private file: its public line is in the state.

package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/keystore"

	"golang.org/x/crypto/ssh"
)

// The phases of a CA rotation.
const (
	caPhaseSteady   = "steady"
	caPhaseStaged   = "staged"
	caPhaseSwitched = "switched"
)

// caRetireMargin is added to the SSH TTL ceiling to get the time the old key
// stays in /ca.pub after the switch.
const caRetireMargin = time.Hour

// stateCARotation is the stored rotation (see the file comment).
type stateCARotation struct {
	Phase string `json:"phase"`
	// Next and NextPub: the fingerprint and the authorized_keys line of the
	// next key (staged only).
	Next    string `json:"next,omitempty"`
	NextPub string `json:"next_pub,omitempty"`
	// Prev and PrevPub: the same for the retiring key (switched only).
	Prev    string `json:"previous,omitempty"`
	PrevPub string `json:"previous_pub,omitempty"`
	// StagedAt, SwitchedAt and RetireAt are unix seconds. RetireAt is when the
	// retiring key may leave /ca.pub.
	StagedAt   int64  `json:"staged_at,omitempty"`
	StagedBy   string `json:"staged_by,omitempty"`
	SwitchedAt int64  `json:"switched_at,omitempty"`
	SwitchedBy string `json:"switched_by,omitempty"`
	RetireAt   int64  `json:"retire_at,omitempty"`
	// Generated says that aja made the next key (a generated CA).
	Generated bool `json:"generated,omitempty"`
}

// phase is the one place that says which phase a rotation is in: nil is
// steady. A nil receiver is fine.
func (r *stateCARotation) phase() string {
	if r == nil {
		return caPhaseSteady
	}
	return r.Phase
}

// copyCARotation returns a copy of r (nil stays nil).
func copyCARotation(r *stateCARotation) *stateCARotation {
	if r == nil {
		return nil
	}
	c := *r
	return &c
}

// caPubLine is the authorized_keys line of a public key, with no newline.
func caPubLine(pub ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

// caPubMatches reports whether line is the public key with fingerprint fp.
func caPubMatches(line, fp string) bool {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	return err == nil && ssh.FingerprintSHA256(pub) == fp
}

// caKeys is what the start found: the signer, and the next signer while
// staged. onCAKeyFile says that the signer is the key of ca_key_file (not of
// ca_next_key_file or of ssh_ca_next).
type caKeys struct {
	current     ssh.Signer
	next        ssh.Signer
	onCAKeyFile bool
}

// loadCAKeys reads the CA key files and checks them against the pins of the
// state file. With no pin (the first start) the key of ca_key_file is the
// current key. With a pin, every key file that is there must be in the pinned
// set, and the key in use must be among them; anything else is refused with a
// message that says what to do.
func loadCAKeys(c *config.Config, stored *stateDoc, logger *slog.Logger) (*caKeys, error) {
	source := "configured"
	if c.CAKeyFromState() {
		source = "state directory (generated)"
	}
	main, err := loadCASignerAs("ca_key_file", c.CAKeyFile)
	if err != nil {
		return nil, err
	}
	mainFP := ssh.FingerprintSHA256(main.PublicKey())
	logger.Info("ssh ca key", "path", c.CAKeyFile, "source", source, "fingerprint", mainFP)

	rot := stored.CARotation
	pinned := stored.CAFingerprint
	if pinned == "" {
		if rot != nil {
			return nil, errors.New("the state file has an SSH CA rotation but no pinned CA: the state file is damaged. Restore it from a backup, or accept the key in use with `aja keys repin --config FILE --kind ssh_ca`")
		}
		return &caKeys{current: main, onCAKeyFile: true}, nil
	}

	// The next key file, when there is one.
	var other ssh.Signer
	otherFP := ""
	nextPath := c.NextCAKeyPath()
	nextName := "ca_next_key_file"
	if c.CAKeyFromState() {
		nextName = "the next generated key"
	}
	if nextPath != "" {
		if _, serr := os.Lstat(nextPath); serr == nil {
			if c.CAKeyFromState() {
				if kerr := keystore.CheckKeyFile(nextPath); kerr != nil {
					return nil, fmt.Errorf("the next SSH CA key: %w", kerr)
				}
			}
			other, err = loadCASignerAs(nextName, nextPath)
			if err != nil {
				return nil, err
			}
			otherFP = ssh.FingerprintSHA256(other.PublicKey())
		} else if !errors.Is(serr, os.ErrNotExist) {
			return nil, fmt.Errorf("the next SSH CA key %s: %w", nextPath, serr)
		}
	}

	mismatch := func(extra string) error {
		return fmt.Errorf("the SSH CA key (%s, %s) has fingerprint %s, but this installation pinned %s: a missing secret mount or a changed key.%s Restore the old key, or rotate deliberately with `aja keys repin --config FILE --kind ssh_ca` while the server is stopped", c.CAKeyFile, source, mainFP, pinned, extra)
	}

	phase := rot.phase()
	switch phase {
	case caPhaseSteady:
		if mainFP != pinned {
			if other != nil && otherFP == pinned {
				return nil, fmt.Errorf("ca_key_file (%s) holds %s, but the pinned SSH CA is %s, and %s holds that key: a rotation switched to it and finished. Set ca_key_file to the new key file and remove ca_next_key_file, then start again", c.CAKeyFile, mainFP, pinned, nextName)
			}
			return nil, mismatch("")
		}
		if other != nil && otherFP == pinned {
			logger.Warn("ca_next_key_file holds the key in use: the rotation is finished, so remove ca_next_key_file", "path", nextPath)
		} else if other != nil {
			logger.Info("a next CA key file is present but no rotation is staged: it is not used until an owner stages a rotation", "path", nextPath, "fingerprint", otherFP)
		}
		return &caKeys{current: main, onCAKeyFile: true}, nil

	case caPhaseStaged:
		if mainFP != pinned {
			return nil, mismatch(" A rotation is staged, so ca_key_file must still hold the current key.")
		}
		if other == nil || otherFP != rot.Next {
			return nil, fmt.Errorf("an SSH CA rotation is staged for the next key %s, but %s %s", rot.Next, nextName, caNextProblem(nextPath, other != nil, otherFP))
		}
		if !caPubMatches(rot.NextPub, rot.Next) {
			return nil, errors.New("the state file has a staged SSH CA rotation whose public key does not match its fingerprint: the state file is damaged")
		}
		return &caKeys{current: main, next: other, onCAKeyFile: true}, nil

	case caPhaseSwitched:
		if !caPubMatches(rot.PrevPub, rot.Prev) {
			return nil, errors.New("the state file has a switched SSH CA rotation whose retiring public key does not match its fingerprint: the state file is damaged")
		}
		inSet := func(fp string) bool { return fp == pinned || fp == rot.Prev }
		if !inSet(mainFP) {
			return nil, mismatch(fmt.Sprintf(" The rotation switched to %s and is retiring %s.", pinned, rot.Prev))
		}
		if other != nil && !inSet(otherFP) {
			return nil, fmt.Errorf("%s (%s) has fingerprint %s, which is neither the key in use (%s) nor the retiring key (%s). Remove it or restore the right file", nextName, nextPath, otherFP, pinned, rot.Prev)
		}
		switch {
		case mainFP == pinned:
			return &caKeys{current: main, onCAKeyFile: true}, nil
		case other != nil && otherFP == pinned:
			return &caKeys{current: other}, nil
		}
		return nil, fmt.Errorf("the SSH CA rotation switched to the key %s, but no key file holds it. Set ca_next_key_file (or ca_key_file) to the new key file", pinned)
	}
	return nil, fmt.Errorf("the state file has an unknown SSH CA rotation phase %q: the state file is damaged", phase)
}

// caNextProblem says what is wrong with the next key file.
func caNextProblem(path string, present bool, fp string) string {
	if path == "" {
		return "is not set. Set ca_next_key_file to the next key file, or run `aja keys repin --config FILE --kind ssh_ca` to drop the rotation"
	}
	if !present {
		return "(" + path + ") is missing. Restore it, or run `aja keys repin --config FILE --kind ssh_ca` to drop the rotation"
	}
	return "(" + path + ") holds " + fp + ". Restore the right file, or run `aja keys repin --config FILE --kind ssh_ca` to drop the rotation"
}

// caPubLinesLocked is the body of /ca.pub: the key in use first, then the next
// key (staged) or the retiring key (switched). Caller holds s.mu.
func (s *Server) caPubLinesLocked() []string {
	var lines []string
	if s.caKey != nil {
		lines = append(lines, caPubLine(s.caKey.PublicKey()))
	}
	switch r := s.caRot; r.phase() {
	case caPhaseStaged:
		lines = append(lines, r.NextPub)
	case caPhaseSwitched:
		lines = append(lines, r.PrevPub)
	}
	return lines
}

// handleCAPub implements GET /ca.pub: the public keys of the SSH CA, one
// authorized_keys line each, for the hosts' TrustedUserCAKeys. The key that
// signs is first. During a rotation the next key (staged) or the retiring key
// (switched) is the second line. It is public and has public keys only.
func (s *Server) handleCAPub(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	s.mu.Lock()
	lines := s.caPubLinesLocked()
	s.mu.Unlock()
	if len(lines) > 0 {
		_, _ = w.Write([]byte(strings.Join(lines, "\n") + "\n"))
	}
}

// caRotationDocument is what an owner's passkey signs for one step: the
// action ("ca_stage", "ca_switch" or "ca_cancel"), the fingerprint of the key
// in use, the fingerprint of the next key ("new" when staging will make it)
// and the one-shot nonce.
func caRotationDocument(action, current, next, nonce string) []byte {
	b, _ := json.Marshal(struct {
		Action  string `json:"action"`
		Current string `json:"current"`
		Next    string `json:"next"`
		Nonce   string `json:"nonce"`
	}{action, current, next, nonce})
	return b
}

// caRefusal is why a step cannot run now.
type caRefusal struct {
	status  int
	code    string
	message string
	readyAt int64
}

func (r *caRefusal) write(w http.ResponseWriter) {
	out := map[string]any{"error": r.code, "message": r.message}
	if r.readyAt != 0 {
		out["ready_at"] = r.readyAt
	}
	writeJSON(w, r.status, out)
}

// caStep is a step that may run: the fingerprints its document carries, and
// for a staging of a configured CA the signer read from ca_next_key_file.
type caStep struct {
	current, next string
	nextSigner    ssh.Signer
}

// caCheckStepLocked says whether the step (stage, switch, cancel) may run in
// the phase now. Caller holds s.mu.
func (s *Server) caCheckStepLocked(action string) (*caStep, *caRefusal) {
	cur := ssh.FingerprintSHA256(s.caKey.PublicKey())
	rot := s.caRot
	switch action {
	case "stage":
		if rot != nil {
			return nil, &caRefusal{status: http.StatusConflict, code: "not_steady", message: "A rotation is already under way. Finish or cancel it first."}
		}
		if s.cfg.CAKeyFromState() {
			return &caStep{current: cur, next: "new"}, nil
		}
		path := s.cfg.CANextKeyFile
		if path == "" {
			return nil, &caRefusal{status: http.StatusConflict, code: "no_next_key", message: "ca_next_key_file is not set in the server config. Make the next key file, set ca_next_key_file, restart the server, and stage again."}
		}
		if err := keystore.CheckKeyFile(path); err != nil {
			return nil, &caRefusal{status: http.StatusConflict, code: "next_key_unusable", message: "The next key file cannot be used: " + err.Error()}
		}
		sg, err := loadCASignerAs("ca_next_key_file", path)
		if err != nil {
			return nil, &caRefusal{status: http.StatusConflict, code: "next_key_unusable", message: "The next key file cannot be used: " + err.Error()}
		}
		fp := ssh.FingerprintSHA256(sg.PublicKey())
		if fp == cur {
			return nil, &caRefusal{status: http.StatusConflict, code: "next_key_is_current", message: "ca_next_key_file holds the key that signs now. Make a different key."}
		}
		return &caStep{current: cur, next: fp, nextSigner: sg}, nil
	case "switch", "cancel":
		if rot.phase() != caPhaseStaged {
			return nil, &caRefusal{status: http.StatusConflict, code: "not_staged", message: "No rotation is staged."}
		}
		if action == "switch" {
			readyAt := rot.StagedAt + int64(s.cfg.CAMinStaged()/time.Second)
			if s.Now().Unix() < readyAt {
				return nil, &caRefusal{status: http.StatusConflict, code: "too_early", message: "The rotation has not been staged long enough. Hosts need time to fetch the new /ca.pub.", readyAt: readyAt}
			}
		}
		return &caStep{current: cur, next: rot.Next}, nil
	}
	return nil, &caRefusal{status: http.StatusBadRequest, code: "bad_request", message: "Unknown action."}
}

// handleCADocument: GET /api/ca/decision-document?action=stage|switch|cancel
// (owner). Serves the exact bytes the passkey signs the SHA-256 of, with a
// one-shot nonce in it. A step that cannot run now is refused here too.
func (s *Server) handleCADocument(w http.ResponseWriter, r *http.Request) {
	who, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	// The GET makes a nonce and replaces the owner's pending one, so it
	// carries the same header as the writes: a cross-site page cannot send it.
	if r.Header.Get("X-Aja") != "1" {
		writeError(w, http.StatusForbidden, "csrf")
		return
	}
	action := r.URL.Query().Get("action")
	if action != "stage" && action != "switch" && action != "cancel" {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enrollmentOwnerLocked(who) {
		writeError(w, http.StatusForbidden, "not_an_owner")
		return
	}
	step, ref := s.caCheckStepLocked(action)
	if ref != nil {
		ref.write(w)
		return
	}
	nonceAction := "ca_" + action
	nonce := s.newActionNonceLocked(nonceAction, "ssh_ca", who)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(caRotationDocument(nonceAction, step.current, step.next, nonce))
}

// handleCAStep: POST /api/ca/stage, /api/ca/switch and /api/ca/cancel (owner,
// session, X-Aja, a passkey over the decision document).
func (s *Server) handleCAStep(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		owner, ok := s.requireSession(w, r)
		if !ok {
			return
		}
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
		step, ref := s.caCheckStepLocked(action)
		if ref != nil {
			s.mu.Unlock()
			ref.write(w)
			return
		}
		nonceAction := "ca_" + action
		nonce := s.spendActionNonceLocked(nonceAction, "ssh_ca", owner)
		if _, code := s.verifyPasskeyDocLocked(owner, caRotationDocument(nonceAction, step.current, step.next, nonce), &stateAssertion{
			CredentialID: rb.CredentialID, ClientDataJSON: rb.ClientDataJSON,
			AuthenticatorData: rb.AuthenticatorData, Signature: rb.Signature,
		}); code != "" {
			s.mu.Unlock()
			writeError(w, http.StatusForbidden, code)
			return
		}
		var (
			ev    AuditEvent
			title string
			body  string
			err   *caRefusal
		)
		switch action {
		case "stage":
			ev, title, body, err = s.caStageLocked(owner, step)
		case "switch":
			ev, title, body, err = s.caSwitchLocked(owner)
		default:
			ev, title, body, err = s.caCancelLocked(owner)
		}
		if err != nil {
			s.mu.Unlock()
			err.write(w)
			return
		}
		_ = s.audit.Append(ev)
		out := s.caStatusLocked(owner)
		s.mu.Unlock()
		s.notifyCARotation(ev.Event, title, body)
		writeJSON(w, http.StatusOK, out)
	}
}

var caInternal = &caRefusal{status: http.StatusInternalServerError, code: "internal", message: "aja could not save the change. Nothing changed."}

// noteCertExpiryLocked records the expiry of a certificate that the key in use
// has just signed. Caller holds s.mu.
func (s *Server) noteCertExpiryLocked(t time.Time) {
	s.caMaxExpiry = max(s.caMaxExpiry, t.Unix())
}

// caStageLocked makes the next key (a generated CA) or takes the configured
// one, and records the staged phase. Caller holds s.mu.
func (s *Server) caStageLocked(owner string, step *caStep) (AuditEvent, string, string, *caRefusal) {
	next := step.nextSigner
	nextFP := step.next
	generated := s.cfg.CAKeyFromState()
	path := s.cfg.NextCAKeyPath()
	if generated {
		// A file here is the leftover of a stage that did not finish: it was
		// never pinned or served, so nobody trusts it. A fresh key replaces it.
		if st, err := os.Lstat(path); err == nil {
			if !st.Mode().IsRegular() {
				s.logger().Error("ca rotation: the next key path is not a regular file", "path", path)
				return AuditEvent{}, "", "", caInternal
			}
			if err := os.Remove(path); err != nil {
				s.logger().Error("ca rotation: cannot remove the leftover next key", "err", err)
				return AuditEvent{}, "", "", caInternal
			}
		}
		g, err := keystore.CreateSSHCA(path)
		if err != nil {
			s.logger().Error("ca rotation: cannot make the next key", "err", err)
			return AuditEvent{}, "", "", caInternal
		}
		sg, err := loadCASignerAs("the next generated key", path)
		if err != nil {
			_ = os.Remove(path)
			s.logger().Error("ca rotation: cannot read the next key", "err", err)
			return AuditEvent{}, "", "", caInternal
		}
		next, nextFP = sg, g.Fingerprint
	}
	prevRot, prevNext := s.caRot, s.caNext
	s.caRot = &stateCARotation{
		Phase: caPhaseStaged, Next: nextFP, NextPub: caPubLine(next.PublicKey()),
		StagedAt: s.Now().Unix(), StagedBy: owner, Generated: generated,
	}
	s.caNext = next
	if err := s.writeState(); err != nil {
		s.caRot, s.caNext = prevRot, prevNext
		if generated {
			_ = os.Remove(path)
		}
		s.logger().Error("ca rotation: state not saved", "err", err)
		return AuditEvent{}, "", "", caInternal
	}
	ev := AuditEvent{Event: "ca_rotation_staged", Person: strPtr(owner), Fingerprint: nextFP, OldFingerprint: step.current}
	return ev, "aja: SSH CA rotation staged",
		fmt.Sprintf("%s staged a new SSH CA key %s. /ca.pub now lists it next to %s. Hosts must trust both before the switch.", owner, nextFP, step.current), nil
}

// caSwitchLocked makes the next key the signing key. Caller holds s.mu.
func (s *Server) caSwitchLocked(owner string) (AuditEvent, string, string, *caRefusal) {
	rot := s.caRot
	if s.caNext == nil {
		s.logger().Error("ca rotation: staged but the next key is not loaded")
		return AuditEvent{}, "", "", caInternal
	}
	maxTTL := s.tv().MaxTTLSeconds
	if maxTTL <= 0 {
		maxTTL = 3600
	}
	now := s.Now().Unix()
	oldKey, oldNext, oldFP, oldOnFile := s.caKey, s.caNext, s.caFingerprint, s.caOnConfigKey
	prevFP := ssh.FingerprintSHA256(oldKey.PublicKey())
	nr := copyCARotation(rot)
	nr.Phase = caPhaseSwitched
	nr.Prev, nr.PrevPub = prevFP, caPubLine(oldKey.PublicKey())
	nr.Next, nr.NextPub = "", ""
	nr.SwitchedAt, nr.SwitchedBy = now, owner
	// The old key stays listed until its last certificate has expired: the
	// latest expiry of any certificate it signed, or the switch plus the TTL
	// ceiling (a floor, for state that has no record), whichever is later.
	latest := max(now+int64(maxTTL), s.caMaxExpiry)
	nr.RetireAt = latest + int64(caRetireMargin/time.Second)
	oldMax := s.caMaxExpiry
	newFP := ssh.FingerprintSHA256(oldNext.PublicKey())
	s.caKey, s.caNext, s.caFingerprint, s.caRot, s.caOnConfigKey = oldNext, nil, newFP, nr, false
	s.caMaxExpiry = 0 // the new key has signed nothing yet
	if err := s.writeState(); err != nil {
		s.caKey, s.caNext, s.caFingerprint, s.caRot, s.caOnConfigKey = oldKey, oldNext, oldFP, rot, oldOnFile
		s.caMaxExpiry = oldMax
		s.logger().Error("ca rotation: state not saved", "err", err)
		return AuditEvent{}, "", "", caInternal
	}
	ev := AuditEvent{Event: "ca_rotation_switched", Person: strPtr(owner), Fingerprint: newFP, OldFingerprint: prevFP}
	return ev, "aja: SSH CA switched",
		fmt.Sprintf("%s switched the SSH CA. %s signs now. %s stays in /ca.pub until its certificates have expired.", owner, newFP, prevFP), nil
}

// caCancelLocked drops a staged rotation. A generated next key is deleted
// after the state is saved. Caller holds s.mu.
func (s *Server) caCancelLocked(owner string) (AuditEvent, string, string, *caRefusal) {
	rot, prevNext := s.caRot, s.caNext
	s.caRot, s.caNext = nil, nil
	if err := s.writeState(); err != nil {
		s.caRot, s.caNext = rot, prevNext
		s.logger().Error("ca rotation: state not saved", "err", err)
		return AuditEvent{}, "", "", caInternal
	}
	if rot.Generated {
		if err := os.Remove(s.cfg.NextCAKeyPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.logger().Warn("ca rotation: the cancelled next key file could not be deleted", "err", err)
		}
	}
	cur := ssh.FingerprintSHA256(s.caKey.PublicKey())
	ev := AuditEvent{Event: "ca_rotation_cancelled", Person: strPtr(owner), Fingerprint: rot.Next, OldFingerprint: cur}
	return ev, "aja: SSH CA rotation cancelled",
		fmt.Sprintf("%s cancelled the staged SSH CA rotation. %s is not in /ca.pub any more. %s still signs.", owner, rot.Next, cur), nil
}

// sweepCARotation completes a switched rotation when the retiring key's last
// certificate has expired. It runs in the background sweep.
func (s *Server) sweepCARotation() {
	s.mu.Lock()
	ev, ok := s.completeCARotationLocked()
	if ok {
		_ = s.audit.Append(ev)
	}
	s.mu.Unlock()
	if ok {
		s.notifyCARotation(ev.Event, "aja: SSH CA rotation completed",
			fmt.Sprintf("The SSH CA rotation is complete. %s is the only key in /ca.pub. %s is dropped.", ev.Fingerprint, ev.OldFingerprint))
	}
}

// completeCARotationLocked ends a switched rotation after RetireAt. With a
// configured CA it waits until the running config names the new key as
// ca_key_file: a restart with the old config would be refused after the old
// key leaves the pins. Caller holds s.mu.
func (s *Server) completeCARotationLocked() (AuditEvent, bool) {
	r := s.caRot
	if r.phase() != caPhaseSwitched || s.Now().Unix() < r.RetireAt {
		return AuditEvent{}, false
	}
	generated := s.cfg.CAKeyFromState()
	if !generated && !s.caOnConfigKey {
		return AuditEvent{}, false
	}
	if generated {
		// The new key moves over the old key's file. A crash after the move
		// and before the state write is safe: the start finds the new key in
		// ssh_ca, and the next sweep finishes.
		np := s.cfg.NextCAKeyPath()
		if _, err := os.Lstat(np); err == nil {
			if err := keystore.Promote(np, s.cfg.CAKeyFile); err != nil {
				s.logger().Error("ca rotation: cannot move the new key into place", "err", err)
				return AuditEvent{}, false
			}
		}
	}
	s.caRot = nil
	if err := s.writeState(); err != nil {
		s.caRot = r
		s.logger().Error("ca rotation: state not saved", "err", err)
		return AuditEvent{}, false
	}
	cur := ssh.FingerprintSHA256(s.caKey.PublicKey())
	return AuditEvent{Event: "ca_rotation_completed", Fingerprint: cur, OldFingerprint: r.Prev}, true
}

// notifyCARotation sends the ntfy push of a rotation step to the personal
// channel of every owner.
func (s *Server) notifyCARotation(kind, title, body string) {
	s.mu.Lock()
	targets := s.ntfyRecipients(kind, s.ownerPersonsLocked())
	s.mu.Unlock()
	if len(targets) == 0 {
		return
	}
	go s.ntfyPost(targets, title, s.cfg.PublicURL+"/site", "high", body)
}

// caStatusLocked is the body of GET /api/ca (and the answer of a step).
// Caller holds s.mu.
func (s *Server) caStatusLocked(person string) map[string]any {
	source := "configured"
	if s.cfg.CAKeyFromState() {
		source = "generated"
	}
	out := map[string]any{
		"phase":              s.caRot.phase(),
		"source":             source,
		"current":            ssh.FingerprintSHA256(s.caKey.PublicKey()),
		"min_staged_seconds": int64(s.cfg.CAMinStaged() / time.Second),
		"can_change":         s.enrollmentOwnerLocked(person),
		"now":                s.Now().Unix(),
	}
	if r := s.caRot; r != nil {
		out["staged_at"] = r.StagedAt
		switch r.Phase {
		case caPhaseStaged:
			out["next"] = r.Next
			out["switch_after"] = r.StagedAt + int64(s.cfg.CAMinStaged()/time.Second)
		case caPhaseSwitched:
			out["retiring"] = r.Prev
			out["switched_at"] = r.SwitchedAt
			out["retire_at"] = r.RetireAt
			out["config_swap_needed"] = !s.cfg.CAKeyFromState() && !s.caOnConfigKey
		}
	} else if source == "configured" {
		out["next_key_configured"] = s.cfg.CANextKeyFile != ""
	}
	return out
}

// handleCAStatus: GET /api/ca (owner or admin): the phase, the fingerprints
// and the times. It has public information only.
func (s *Server) handleCAStatus(w http.ResponseWriter, r *http.Request) {
	person, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	if !s.canSiteLocked(person) {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "not_an_admin")
		return
	}
	out := s.caStatusLocked(person)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}
