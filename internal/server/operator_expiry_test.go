package server_test

import (
	"strings"
	"testing"
	"time"
)

// opAuditEvents returns the audit lines of one request id.
func opAuditEvents(t *testing.T, env *k8sTestEnv, id string) []string {
	t.Helper()
	var out []string
	for _, line := range strings.Split(auditRaw(t, env), "\n") {
		if strings.Contains(line, id) {
			out = append(out, line)
		}
	}
	return out
}

// issueAndExpireOperator drives an operator request through issue, the
// agent's collection of the sealed token and the expiry cleanup, and then
// removes the AccessGrant from the fake cluster as the operator does.
func issueAndExpireOperator(t *testing.T, env *k8sTestEnv) (id string, base time.Time) {
	t.Helper()
	id, _ = approveOperator(t, env)
	base = time.Now()
	env.fake.mu.Lock()
	env.fake.agRaw = `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":` + opStatusJSON("Issued", base.Add(1800*time.Second).Unix(), opSealedToken) + `}`
	env.fake.mu.Unlock()
	env.srv.PeriodicK8sCleanupForTest()
	if _, status := env.getK8sStatus(t, id, env.token); status["sealed_token"] == nil {
		t.Fatalf("agent could not collect the sealed token: %v", status)
	}
	// valid_before passes: cleanup deletes the AccessGrant and marks cleaned.
	env.srv.SetNow(func() time.Time { return base.Add(1801 * time.Second) })
	env.srv.PeriodicK8sCleanupForTest()
	if !env.srv.RequestForTest(id).K8sCleanedForTest() {
		t.Fatal("request not cleaned at expiry")
	}
	// The operator's AccessGrant is gone: GET is 404.
	env.fake.mu.Lock()
	env.fake.agRaw = ""
	env.fake.mu.Unlock()
	return id, base
}

func checkOperatorExpiredCleanly(t *testing.T, env *k8sTestEnv, id string) {
	t.Helper()
	for i := 0; i < 4; i++ {
		env.srv.PeriodicK8sCleanupForTest()
		env.srv.SweepOperatorGrantsForTest()
	}
	_, status := env.getK8sStatus(t, id, env.token)
	if status["state"] != "expired" {
		t.Fatalf("state = %v, want expired: %v", status["state"], status)
	}
	if status["error"] != nil {
		t.Fatalf("error = %v, want none", status["error"])
	}
	for _, l := range opAuditEvents(t, env, id) {
		if strings.Contains(l, "operator_timeout") || strings.Contains(l, "issue_failed") {
			t.Fatalf("misleading audit entry: %s", l)
		}
	}
}

// TestOperatorExpiredGrantNotFailed: an issued, used and expired operator
// grant whose AccessGrant the operator deleted stays a normal expired grant.
func TestOperatorExpiredGrantNotFailed(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, "")
	id, _ := issueAndExpireOperator(t, env)
	checkOperatorExpiredCleanly(t, env, id)
	if env.srv.RequestForTest(id).StateForTest() != "approved" {
		t.Fatalf("stored state = %v, want approved", env.srv.RequestForTest(id).StateForTest())
	}
}

// TestOperatorExpiredGrantNotFailedAfterRestart is the same across a restart
// over the state file.
func TestOperatorExpiredGrantNotFailedAfterRestart(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, "")
	id, base := issueAndExpireOperator(t, env)
	s2, _ := restartK8sServer(t, env)
	s2.SetNow(func() time.Time { return base.Add(1801 * time.Second) })
	for i := 0; i < 4; i++ {
		s2.PeriodicK8sCleanupForTest()
		s2.SweepOperatorGrantsForTest()
	}
	rec := s2.RequestForTest(id)
	if rec == nil || rec.StateForTest() != "approved" {
		t.Fatalf("after restart: request = %v, want approved", rec)
	}
	for _, l := range opAuditEvents(t, env, id) {
		if strings.Contains(l, "operator_timeout") || strings.Contains(l, "issue_failed") {
			t.Fatalf("misleading audit entry: %s", l)
		}
	}
}
