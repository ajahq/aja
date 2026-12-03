package server_test

import (
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// A direct-mode allow-rule create keeps allowMu only until its record is
// stored: another create does not wait for the cluster calls.
func TestK8sAllowCreateDoesNotHoldAllowMu(t *testing.T) {
	env := setupK8sServerWithPolicy(t, t.TempDir(), k8sAllowPolicy)
	env.fake.tokenResp = tokenBody("SECRET-TOKEN-allow", time.Now().Add(660*time.Second))
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	env.fake.mu.Lock()
	env.fake.hook = func(method, path string) {
		if method == http.MethodPost && strings.Contains(path, "serviceaccounts") {
			once.Do(func() { close(entered) })
			<-release
		}
	}
	env.fake.mu.Unlock()
	done := make(chan struct{})
	go func() {
		env.k8sRequest(t, k8sBody(map[string]any{
			"rules":       []map[string]any{{"resource": "pods", "verbs": []string{"watch"}, "names": []string{"web-7d9f"}}},
			"ttl_seconds": 600,
			"reason":      "allow rule test",
		}), env.token)
		close(done)
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the issue never reached the cluster")
	}
	got := make(chan int, 1)
	go func() {
		code, _ := env.sshRequest(t, env.token, nil)
		got <- code
	}()
	select {
	case c := <-got:
		if c != http.StatusCreated {
			t.Fatalf("ssh create = %d", c)
		}
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("an SSH create waited for the cluster calls of a K8s create")
	}
	close(release)
	<-done
}

// breakStateFile makes every later state write fail: a directory sits where
// the file was.
func breakStateFile(t *testing.T, env *k8sTestEnv) {
	t.Helper()
	p := env.srv.StateFile()
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(p+"/x", 0700); err != nil {
		t.Fatal(err)
	}
}

// A create whose state write fails answers 500 and leaves no record behind
// (it would stay approvable for a client that was told it failed).
func TestCreateWriteFailureLeavesNoRecord(t *testing.T) {
	t.Parallel()
	env := setupK8sServer(t)
	breakStateFile(t, env)
	code, _ := env.sshRequest(t, env.token, nil)
	if code != http.StatusInternalServerError {
		t.Fatalf("ssh create = %d, want 500", code)
	}
	code, _ = env.k8sRequest(t, k8sBody(nil), env.token)
	if code != http.StatusInternalServerError {
		t.Fatalf("k8s create = %d, want 500", code)
	}
	if n := len(env.srv.RequestsSnapshotForTest()); n != 0 {
		t.Fatalf("%d records left after failed creates", n)
	}
}

// An allow-rule K8s create whose state write fails stores nothing either.
func TestK8sAllowCreateWriteFailureLeavesNoRecord(t *testing.T) {
	t.Parallel()
	env := setupK8sServerWithPolicy(t, t.TempDir(), k8sAllowPolicy)
	env.fake.tokenResp = tokenBody("SECRET-TOKEN-allow", time.Now().Add(660*time.Second))
	breakStateFile(t, env)
	code, _ := env.k8sRequest(t, k8sBody(map[string]any{
		"rules":       []map[string]any{{"resource": "pods", "verbs": []string{"watch"}, "names": []string{"web-7d9f"}}},
		"ttl_seconds": 600,
		"reason":      "allow rule test",
	}), env.token)
	if code != http.StatusInternalServerError {
		t.Fatalf("create = %d, want 500", code)
	}
	if n := len(env.srv.RequestsSnapshotForTest()); n != 0 {
		t.Fatalf("%d records left", n)
	}
}

// A recompiled model (no version bump) makes the create re-check fail.
func TestRecompileMovesPolicyForPendingCreates(t *testing.T) {
	t.Parallel()
	env := setupK8sServer(t)
	_, out := env.sshRequest(t, env.token, nil)
	rec := env.srv.RequestForTest(out["id"].(string))
	if env.srv.PolicyMovedForTest(rec) {
		t.Fatal("moved before any change")
	}
	if err := env.srv.RecompilePolicyForTest(); err != nil {
		t.Fatal(err)
	}
	if !env.srv.PolicyMovedForTest(rec) {
		t.Fatal("a recompile did not move the policy generation")
	}
}

// An operator request whose status poll keeps failing is failed once its
// access end has passed, instead of staying approved for ever.
func TestOperatorStatusErrorsFailPastValidBefore(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, "")
	id, _ := approveOperator(t, env)
	env.fake.mu.Lock()
	env.fake.agGetFail = http.StatusInternalServerError
	env.fake.mu.Unlock()
	base := time.Now()
	env.srv.SetNow(func() time.Time { return base.Add(10 * time.Second) })
	env.srv.SweepOperatorGrantsForTest()
	if st := env.srv.RequestForTest(id).StateForTest(); st != "approved" {
		t.Fatalf("state = %s, want approved while errors are recent", st)
	}
	env.srv.SetNow(func() time.Time { return base.Add(1801 * time.Second) })
	env.srv.SweepOperatorGrantsForTest()
	rec := env.srv.RequestForTest(id)
	if rec.StateForTest() != "failed" || rec.FailErrorForTest() == nil || *rec.FailErrorForTest() != "operator_timeout" {
		t.Fatalf("state = %s, want failed operator_timeout", rec.StateForTest())
	}
}

// Revoke work started after Stop is refused, not added to the wait group
// Stop is waiting on (run with -race).
func TestRevokeAfterStopDoesNotRace(t *testing.T) {
	t.Parallel()
	env := setupK8sServer(t)
	env.fake.tokenResp = tokenBody("SECRET-TOKEN", time.Now().Add(1800*time.Second))
	_, out := env.k8sRequest(t, k8sBody(nil), env.token)
	env.approveK8s(t, out["id"].(string))
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); env.srv.Stop() }()
	go func() { defer wg.Done(); env.srv.SuspendAgentForTest("assistant", "test", "gracie") }()
	wg.Wait()
	env.srv.Stop()
}
