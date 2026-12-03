package server

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/config"
)

// Revoking the access of a suspended agent does not hold s.mu while the
// Kubernetes API answers. With an API server that does not answer, the
// suspension returns after the grace time, another call that needs s.mu is
// not blocked, "revoked" is audited at once and "cleaned" is not. When the
// API answers, the objects are deleted, the request is marked cleaned and
// "cleaned" is audited.
func TestSuspendDoesNotHoldTheLockWhileTheAPIIsDown(t *testing.T) {
	old := revokeCleanupGrace
	revokeCleanupGrace = 100 * time.Millisecond
	t.Cleanup(func() { revokeCleanupGrace = old })

	fake := newCleanupFakeAPI()
	fake.hang = make(chan struct{})
	hung := true
	release := func() {
		if hung {
			hung = false
			close(fake.hang)
		}
	}
	s := cleanupK8sServer(t, fake)
	s.cfg = &config.Config{StateFile: filepath.Join(t.TempDir(), "state.json")}
	rec := crashRequest("req_susp", stateApproved, false, time.Now().Add(time.Hour))
	rec.agentName = "agent-a"
	rec.k8sToken = "secret"
	s.requests["req_susp"] = rec
	t.Cleanup(func() {
		release()
		s.revokeWG.Wait()
	})

	start := time.Now()
	s.mu.Lock()
	s.suspendAgentLocked("agent-a", "test", "gracie")
	s.mu.Unlock()
	s.flushRevokeCleanup()
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("the suspension took %s with the API down", d)
	}

	// Another call is not blocked.
	locked := make(chan struct{})
	go func() {
		s.mu.Lock()
		close(locked)
		s.mu.Unlock()
	}()
	select {
	case <-locked:
	case <-time.After(2 * time.Second):
		t.Fatal("s.mu is held while the API does not answer")
	}

	// The access is revoked in aja's state; nothing is cleaned yet.
	s.mu.Lock()
	state, cleaned := rec.state, rec.k8sCleaned
	fail := ""
	if rec.failError != nil {
		fail = *rec.failError
	}
	s.mu.Unlock()
	if state != stateFailed || fail != "agent_suspended" || cleaned {
		t.Fatalf("state=%s failError=%q cleaned=%v, want failed, agent_suspended, not cleaned", state, fail, cleaned)
	}
	evs, err := s.audit.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var revoked, cleanedEv int
	for _, ev := range evs {
		switch ev.Event {
		case "revoked":
			revoked++
		case "cleaned":
			cleanedEv++
		}
	}
	if revoked != 1 || cleanedEv != 0 {
		t.Fatalf("audit while the API is down: revoked=%d cleaned=%d, want 1 and 0", revoked, cleanedEv)
	}

	// The API answers: the objects go and the request is cleaned.
	release()
	deadline := time.Now().Add(10 * time.Second)
	for {
		s.mu.Lock()
		cleaned = rec.k8sCleaned
		s.mu.Unlock()
		if cleaned {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the objects were not cleaned after the API answered")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := len(fake.deleted()); got != 3 {
		t.Fatalf("deleted %d objects, want 3: %v", got, fake.deleted())
	}
	// The flush audits "cleaned" just after it sets k8sCleaned, so wait for it.
	for {
		got := cleanedAudits(t, s)["req_susp"]
		if len(got) == 1 {
			break
		}
		if len(got) > 1 || time.Now().After(deadline) {
			t.Fatalf("cleaned audits = %v, want one", got)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
