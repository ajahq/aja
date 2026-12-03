package aws

import (
	"sync"
	"time"
)

// redactor remembers the secrets of every issued session, for redaction of
// log and error text. aja holds no other AWS secret.
type redactor struct {
	mu     sync.Mutex
	issued []issuedSecrets // session secrets returned by STS, until they expire
}

// issuedSecrets are the secrets of one STS session and the time after which
// they need no redaction any more.
type issuedSecrets struct {
	values []string
	until  time.Time
}

const (
	// issuedGrace is how long after a session ends its secrets stay in the
	// redaction list: a late log line or error text may still quote them.
	issuedGrace = time.Hour
	// issuedMaxKeep is how long the secrets of a session with no usable
	// expiry stay in the list.
	issuedMaxKeep = 13 * time.Hour
)

// addIssued remembers the secrets of one issued session and drops the
// sessions that ended more than issuedGrace ago. expires is the end of the
// session (zero: unknown).
func (s *redactor) addIssued(now, expires time.Time, values ...string) {
	until := expires.Add(issuedGrace)
	if expires.IsZero() {
		until = now.Add(issuedMaxKeep)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := s.issued[:0]
	for _, e := range s.issued {
		if e.until.After(now) {
			keep = append(keep, e)
		}
	}
	s.issued = append(keep, issuedSecrets{values: values, until: until})
}

func (s *redactor) values() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, e := range s.issued {
		out = append(out, e.values...)
	}
	return out
}
