package server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ajahq/aja/internal/keystore"
)

// Web sessions survive a restart (0.4.0). They are kept in memory as
// before; every change is also written to <state dir>/sessions.json, an
// AES-GCM sealed file. The file holds the hash key of each session (never
// the cookie token, so a copy of the file cannot sign in), the person and the
// times. The seal (keys/session.key, made on the first start) keeps the person
// names and times out of readable backups.

const sessionsMagic = "AJAS2"

// sessionsAAD binds the sealed file to this installation and to the file
// version, so a sessions.json from another installation does not open.
func (s *Server) sessionsAAD() []byte { return []byte(sessionsMagic + ":" + s.installID) }

type sessionRecord struct {
	Key          string    `json:"key"`
	Name         string    `json:"name"`
	Person       string    `json:"person"`
	CredentialID string    `json:"credential_id,omitempty"`
	Via          string    `json:"via,omitempty"`
	SignedInAt   time.Time `json:"signed_in_at"`
	Expires      time.Time `json:"expires"`
	LastSeen     time.Time `json:"last_seen,omitempty"`
}

type sessionsDoc struct {
	Sessions []sessionRecord `json:"sessions"`
}

func (s *Server) sessionsPath() string {
	return filepath.Join(filepath.Dir(s.cfg.StateFile), "sessions.json")
}

// initKeysAndSessions logs and audits the keys that Load made, makes or reads
// the session key and loads the stored sessions. A damaged session file drops
// the sessions with a log line; it never stops the server.
func (s *Server) initKeysAndSessions() error {
	for _, ev := range s.newPins {
		s.logger().Info("key pinned", "kind", ev.Kind, "fingerprint", ev.Fingerprint)
		_ = s.audit.Append(ev)
	}
	for _, g := range s.cfg.Generated {
		s.logger().Info("key generated", "kind", g.Kind, "path", g.Path, "fingerprint", g.Fingerprint)
		_ = s.audit.Append(AuditEvent{Event: "key_generated", Kind: g.Kind, Fingerprint: g.Fingerprint})
	}
	s.checkFence()
	key, gen, err := keystore.EnsureSessionKey(filepath.Join(keystore.Dir(filepath.Dir(s.cfg.StateFile)), "session.key"))
	if err != nil {
		return err
	}
	if gen != nil {
		s.logger().Info("key generated", "kind", gen.Kind, "path", gen.Path)
		_ = s.audit.Append(AuditEvent{Event: "key_generated", Kind: gen.Kind})
	}
	s.sessionSeal = key
	s.loadSessions()
	if n := len(s.sessions); n > 0 {
		persons := map[string]bool{}
		var names []string
		for _, se := range s.sessions {
			if !persons[se.person] {
				persons[se.person] = true
				names = append(names, se.person)
			}
		}
		sort.Strings(names)
		_ = s.audit.Append(AuditEvent{Event: "sessions_restored", Count: &n, Reason: strPtr(strings.Join(names, ","))})
	}
	return nil
}

func (s *Server) sessionAEAD() (cipher.AEAD, error) {
	b, err := aes.NewCipher(s.sessionSeal)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// loadSessions reads sessions.json into s.sessions, dropping expired ones.
func (s *Server) loadSessions() {
	raw, err := os.ReadFile(s.sessionsPath())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.logger().Warn("sessions file unreadable; sessions dropped", "error", err.Error())
		}
		return
	}
	recs, err := s.openSessions(raw)
	if err != nil {
		s.logger().Warn("sessions file damaged or sealed with another key; sessions dropped", "error", err.Error())
		_ = s.audit.Append(AuditEvent{Event: "sessions_dropped", Reason: strPtr("sessions file damaged or sealed with another key")})
		return
	}
	now := s.Now()
	for _, r := range recs {
		if r.Key == "" || !now.Before(r.Expires) {
			continue
		}
		// A session idle for an hour is over, restart or not.
		last := r.LastSeen
		if last.IsZero() {
			last = r.SignedInAt
		}
		if now.After(last.Add(s.sessionIdle)) {
			continue
		}
		// Access that ended while aja was down: a passkey session needs its
		// passkey, and a retired person has no session.
		if r.Via != oidcSessionVia && s.passkeys.CredentialID(r.CredentialID) == nil {
			continue
		}
		if s.retiredNameLocked(r.Person) {
			continue
		}
		s.sessions[r.Key] = session{name: r.Name, person: r.Person, credentialID: r.CredentialID, via: r.Via, signedInAt: r.SignedInAt, expires: r.Expires, lastSeen: r.LastSeen}
	}
}

func (s *Server) openSessions(raw []byte) ([]sessionRecord, error) {
	aead, err := s.sessionAEAD()
	if err != nil {
		return nil, err
	}
	n := len(sessionsMagic) + aead.NonceSize()
	if len(raw) < n+aead.Overhead() || string(raw[:len(sessionsMagic)]) != sessionsMagic {
		return nil, errors.New("not a sessions file")
	}
	plain, err := aead.Open(nil, raw[len(sessionsMagic):n], raw[n:], s.sessionsAAD())
	if err != nil {
		return nil, errors.New("authentication failed")
	}
	var doc sessionsDoc
	if err := json.Unmarshal(plain, &doc); err != nil {
		return nil, errors.New("bad contents")
	}
	return doc.Sessions, nil
}

// persistSessionsLocked drops the expired sessions and writes the rest.
// Caller holds s.mu. A write error is logged; the sessions stay in memory.
func (s *Server) persistSessionsLocked() {
	if s.sessionSeal == nil {
		return
	}
	s.checkFence()
	now := s.Now()
	doc := sessionsDoc{Sessions: []sessionRecord{}}
	for k, se := range s.sessions {
		if !now.Before(se.expires) || !s.sessionLiveLocked(se) {
			delete(s.sessions, k)
			continue
		}
		doc.Sessions = append(doc.Sessions, sessionRecord{Key: k, Name: se.name, Person: se.person, CredentialID: se.credentialID, Via: se.via, SignedInAt: se.signedInAt, Expires: se.expires, LastSeen: se.lastSeen})
	}
	plain, err := json.Marshal(doc)
	if err != nil {
		return
	}
	aead, err := s.sessionAEAD()
	if err != nil {
		s.fatalState("sessions not stored", "err", err)
		return
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return
	}
	out := append([]byte(sessionsMagic), nonce...)
	out = aead.Seal(out, nonce, plain, s.sessionsAAD())
	// A failed write is fatal like any state write: memory and disk must
	// not diverge, or a restart would bring back ended sessions.
	if err := keystore.WriteAtomic(s.sessionsPath(), out); err != nil {
		s.fatalState("sessions not stored", "err", err)
	}
}

// sweepExpiredSessions drops the expired sessions and rewrites the file.
func (s *Server) sweepExpiredSessions() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	for _, se := range s.sessions {
		if !now.Before(se.expires) || !s.sessionLiveLocked(se) {
			s.persistSessionsLocked()
			return
		}
	}
}
