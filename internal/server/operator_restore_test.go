package server_test

// Restart behaviour of operator-mode requests: a request approved but not
// yet issued must still be polled, and must still time out, after a restart;
// the create call must not hold the server lock.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// restartedEnv returns a copy of env served by a restarted server.
func restartedEnv(t *testing.T, env *k8sTestEnv) *k8sTestEnv {
	t.Helper()
	s2, h2 := restartK8sServer(t, env)
	e2 := *env
	e2.srv, e2.h = s2, h2
	return &e2
}

// TestOperatorRestartBetweenApprovalAndIssue: the provisional valid_before
// the approval stores is not proof of an issue, so the sweep still polls
// the grant after a restart and collects the sealed token.
func TestOperatorRestartBetweenApprovalAndIssue(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, "")
	id, _ := approveOperator(t, env)
	e2 := restartedEnv(t, env)

	e2.fake.mu.Lock()
	e2.fake.agRaw = `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":` + opStatusJSON("Issued", time.Now().Add(1800*time.Second).Unix(), opSealedToken) + `}`
	e2.fake.mu.Unlock()
	e2.srv.SweepOperatorGrantsForTest()

	_, status := e2.getK8sStatus(t, id, e2.token)
	if status["state"] != "approved" || status["sealed_token"] != opSealedToken {
		t.Fatalf("after restart and sweep: %v, want approved with the sealed token", status)
	}
}

// TestOperatorRestartNoAnswerTimesOut: the creation time is persisted, so
// the operator timeout still fires after a restart.
func TestOperatorRestartNoAnswerTimesOut(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, "")
	id, _ := approveOperator(t, env)
	if !strings.Contains(string(stateFileRaw(t, env)), "op_grant_created_at") {
		t.Fatal("op_grant_created_at not persisted")
	}
	e2 := restartedEnv(t, env)
	e2.fake.mu.Lock()
	e2.fake.agRaw = `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant"}`
	e2.fake.mu.Unlock()
	base := time.Now()
	e2.srv.SetNow(func() time.Time { return base.Add(2*time.Minute + 5*time.Second) })
	e2.srv.SweepOperatorGrantsForTest()

	_, status := e2.getK8sStatus(t, id, e2.token)
	if status["state"] != "failed" || status["error"] != "operator_timeout" {
		t.Fatalf("after restart: %v, want failed operator_timeout", status)
	}
}

// TestOperatorRestartOldFileTimesOutFromRestore: a state file without the
// creation time counts the timeout from the first poll after the restore.
func TestOperatorRestartOldFileTimesOutFromRestore(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, "")
	id, _ := approveOperator(t, env)
	var doc map[string]any
	if err := json.Unmarshal(stateFileRaw(t, env), &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc["requests"].(map[string]any)[id].(map[string]any), "op_grant_created_at")
	raw, _ := json.Marshal(doc)
	if err := os.WriteFile(env.srv.StateFile(), raw, 0600); err != nil {
		t.Fatal(err)
	}
	e2 := restartedEnv(t, env)
	e2.fake.mu.Lock()
	e2.fake.agRaw = `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant"}`
	e2.fake.mu.Unlock()
	base := time.Now()
	e2.srv.SetNow(func() time.Time { return base })
	e2.srv.SweepOperatorGrantsForTest()
	if _, status := e2.getK8sStatus(t, id, e2.token); status["state"] == "failed" {
		t.Fatalf("failed at the first poll: %v", status)
	}
	e2.srv.SetNow(func() time.Time { return base.Add(2*time.Minute + 5*time.Second) })
	e2.srv.SweepOperatorGrantsForTest()
	if _, status := e2.getK8sStatus(t, id, e2.token); status["error"] != "operator_timeout" {
		t.Fatalf("after the timeout: %v, want operator_timeout", status)
	}
}

// TestOperatorExpiredNotFailedAfterCleaned: the operator_expired rule uses
// the same guard as the other failure paths and leaves a cleaned request.
func TestOperatorExpiredNotFailedAfterCleaned(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, "")
	id, base := issueAndExpireOperator(t, env)
	env.fake.mu.Lock()
	env.fake.agRaw = `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":` + opStatusJSON("Expired", 0, "") + `}`
	env.fake.mu.Unlock()
	env.srv.SetNow(func() time.Time { return base.Add(1801 * time.Second) })
	env.srv.SweepOperatorGrantsForTest()
	if rec := env.srv.RequestForTest(id); rec.StateForTest() != "approved" {
		t.Fatalf("state = %v, want approved", rec.StateForTest())
	}
}

// TestOperatorCreateDoesNotHoldLock: a slow AccessGrant create does not
// block other requests of the server.
func TestOperatorCreateDoesNotHoldLock(t *testing.T) {
	env := setupOperatorK8sServer(t, "")
	code, out := env.k8sRequest(t, opBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	other := out["id"].(string)
	code, out = env.k8sRequest(t, opBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create 2: %d %v", code, out)
	}
	slow := out["id"].(string)

	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	env.fake.mu.Lock()
	env.fake.hook = func(method, path string) {
		if method == http.MethodPost && strings.Contains(path, "/accessgrants") {
			once.Do(func() { close(entered) })
			<-release
		}
	}
	env.fake.mu.Unlock()
	done := make(chan struct{})
	go func() {
		env.approveK8s(t, slow)
		close(done)
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("create never reached the fake API")
	}
	got := make(chan int, 1)
	go func() {
		req := httptest.NewRequest("GET", "/api/requests/"+other, nil)
		req.Header.Set("Authorization", "Bearer "+env.token)
		rec := httptest.NewRecorder()
		env.h.ServeHTTP(rec, req)
		got <- rec.Code
	}()
	select {
	case c := <-got:
		if c != http.StatusOK {
			t.Fatalf("status = %d", c)
		}
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("request handler blocked while the AccessGrant create was in flight")
	}
	close(release)
	<-done
	if st := env.srv.RequestForTest(slow).StateForTest(); st != "approved" {
		t.Fatalf("state = %v, want approved", st)
	}
}
