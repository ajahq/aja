package server_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// In operator mode the agent is told "approved" only once the
// sealed token has been stored. Until then the agent-facing status is
// "issuing" (without the kubeconfig fields), and the sweep stores the token
// and appends the "issued" audit event exactly once.

// TestOperatorIssuingStatus covers the server requirement: an
// operator-mode request that is approved but whose sealed token has not been
// stored yet is reported to the agent as "issuing" without valid_before,
// api_server, ca, namespace or sealed_token; the stored state stays approved.
// Once the token is stored the agent sees "approved" with sealed_token.
func TestOperatorIssuingStatus(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, "")
	id, _ := approveOperator(t, env)

	// The operator has not issued yet: the fake API has no AccessGrant
	// status, so no sealed token is stored. The agent sees issuing, not
	// approved, and none of the kubeconfig fields.
	_, status := env.getK8sStatus(t, id, env.token)
	if status["state"] != "issuing" {
		t.Fatalf("agent status = %v, want issuing", status["state"])
	}
	for _, field := range []string{"valid_before", "api_server", "ca", "namespace", "sealed_token", "cluster", "token"} {
		if v, ok := status[field]; ok {
			t.Fatalf("issuing status carries %s: %v (%v)", field, v, status)
		}
	}

	// The stored state stays approved (the sweep and the web UI are driven
	// by it and are unchanged); only the agent-facing status is masked.
	if rec := env.srv.RequestForTest(id); rec == nil || rec.StateForTest() != "approved" {
		t.Fatalf("stored state = %v, want approved", rec)
	}

	// The operator issues: the sweeper stores the sealed token.
	env.fake.mu.Lock()
	env.fake.agRaw = `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":` + opStatusJSON("Issued", time.Now().Add(1800*time.Second).Unix(), opSealedToken) + `}`
	env.fake.mu.Unlock()

	// One sweep is enough for the status to flip; use the test hook so the
	// test does not depend on the ticker goroutine.
	env.srv.SweepOperatorGrantsForTest()

	_, status = env.getK8sStatus(t, id, env.token)
	if status["state"] != "approved" {
		t.Fatalf("agent status after issue = %v, want approved", status["state"])
	}
	if status["sealed_token"] != opSealedToken {
		t.Fatalf("sealed_token = %v, want %s", status["sealed_token"], opSealedToken)
	}
	for _, field := range []string{"valid_before", "api_server", "namespace"} {
		if _, ok := status[field]; !ok {
			t.Fatalf("approved status missing %s: %v", field, status)
		}
	}
}

// TestOperatorSweepIssuedOnce covers the duplicate-audit requirement:
// sweepOperatorGrants processes an Issued status only while the sealed token
// is not stored. Against a grant whose status stays Issued it appends the
// "issued" audit event exactly once across three sweeps (and stores the
// token once), leaving the state approved so the expiry and cleanup paths
// still apply.
func TestOperatorSweepIssuedOnce(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, "")
	id, _ := approveOperator(t, env)

	env.fake.mu.Lock()
	env.fake.agRaw = `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":` + opStatusJSON("Issued", time.Now().Add(1800*time.Second).Unix(), opSealedToken) + `}`
	env.fake.mu.Unlock()

	for i := 0; i < 3; i++ {
		env.srv.SweepOperatorGrantsForTest()
	}

	if got := issuedAuditCount(t, env, id); got != 1 {
		t.Fatalf("issued audit events = %d, want exactly 1 after 3 sweeps", got)
	}
	rec := env.srv.RequestForTest(id)
	if rec == nil {
		t.Fatal("request gone after sweeps")
	}
	if rec.StateForTest() != "approved" {
		t.Fatalf("state = %v, want approved (later sweeps must not touch an issued request)", rec.StateForTest())
	}
	if rec.SealedTokenForTest() != opSealedToken {
		t.Fatalf("sealed token = %q, want the stored one", rec.SealedTokenForTest())
	}
}

// issuedAuditCount counts the audit lines with Event "issued" for one
// request id in the audit file.
func issuedAuditCount(t *testing.T, env *k8sTestEnv, id string) int {
	t.Helper()
	raw := auditRaw(t, env)
	n := 0
	for _, line := range strings.Split(raw, "\n") {
		if line == "" {
			continue
		}
		var ev struct {
			Event string `json:"event"`
			ID    string `json:"id"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		if ev.Event == "issued" && ev.ID == id {
			n++
		}
	}
	return n
}

// The issuer token is read without s.mu: while the read blocks (a FIFO with
// no writer), the server still answers other requests.
func TestIssuerTokenReadWithoutLock(t *testing.T) {
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	tokenFile := filepath.Join(env.dir, "secrets", "targets", "issuer-token") // the fixture puts the issuer token here
	if err := os.Remove(tokenFile); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(tokenFile, 0600); err != nil {
		t.Skipf("no FIFO: %v", err)
	}
	approved := make(chan map[string]any, 1)
	go func() {
		_, aout := env.approveK8s(t, id)
		approved <- aout
	}()
	// The approval is now blocked on the FIFO. Another call needs s.mu.
	time.Sleep(300 * time.Millisecond)
	done := make(chan struct{})
	go func() {
		env.getK8sStatus(t, id, env.token)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the server is blocked while the issuer token is read: s.mu is held")
	}
	// Let the read finish. Other readers (the health probe, the sweeps) may
	// open the FIFO too, so a writer keeps offering the token until the
	// approval is back; the state is not the point here, the lock is.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			fd, err := syscall.Open(tokenFile, syscall.O_WRONLY|syscall.O_NONBLOCK, 0)
			if err != nil {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			_, _ = syscall.Write(fd, []byte(k8sIssuerTok+"\n"))
			_ = syscall.Close(fd)
			time.Sleep(10 * time.Millisecond)
		}
	}()
	select {
	case <-approved:
	case <-time.After(15 * time.Second):
		t.Fatal("the approval did not finish")
	}
}

// While issueK8s reads the issuer token of an operator-mode request (with
// s.mu released), a sweep must not take the missing AccessGrant for an
// operator that never issued: the request is not failed and ends issued.
func TestOperatorSweepDuringTokenRead(t *testing.T) {
	env := setupOperatorK8sServer(t, "")
	code, out := env.k8sRequest(t, opBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	tokenFile := filepath.Join(env.dir, "secrets", "targets", "issuer-token") // the fixture puts the issuer token here
	if err := os.Remove(tokenFile); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(tokenFile, 0600); err != nil {
		t.Skipf("no FIFO: %v", err)
	}
	approved := make(chan struct{})
	go func() {
		env.approveK8s(t, id)
		close(approved)
	}()
	time.Sleep(300 * time.Millisecond)

	// The approval is blocked reading the token; the fake API has no
	// AccessGrant (404). Sweep now.
	swept := make(chan struct{})
	go func() {
		env.srv.SweepOperatorGrantsForTest()
		close(swept)
	}()
	select {
	case <-swept:
	case <-time.After(5 * time.Second):
		t.Fatal("the sweep is blocked while the issuer token is read")
	}
	if rec := env.srv.RequestForTest(id); rec == nil || rec.StateForTest() == "failed" {
		t.Fatalf("the sweep failed the request during the token read: %v", rec)
	}

	stop := make(chan struct{})
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for {
			select {
			case <-stop:
				return
			default:
			}
			fd, err := syscall.Open(tokenFile, syscall.O_WRONLY|syscall.O_NONBLOCK, 0)
			if err == nil {
				_, _ = syscall.Write(fd, []byte(k8sIssuerTok+"\n"))
				_ = syscall.Close(fd)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	select {
	case <-approved:
	case <-time.After(15 * time.Second):
		t.Fatal("the approval did not finish")
	}
	// Stop the writer, then restore a plain token file for the sweep.
	close(stop)
	<-writerDone
	_ = os.Remove(tokenFile)
	if err := os.WriteFile(tokenFile, []byte(k8sIssuerTok+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	env.fake.mu.Lock()
	env.fake.agRaw = `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":` + opStatusJSON("Issued", time.Now().Add(1800*time.Second).Unix(), opSealedToken) + `}`
	env.fake.mu.Unlock()
	env.srv.SweepOperatorGrantsForTest()
	rec := env.srv.RequestForTest(id)
	if rec == nil || rec.StateForTest() != "approved" || rec.SealedTokenForTest() != opSealedToken {
		t.Fatalf("request did not end issued: %v", rec)
	}
}

// failOperatorGrant itself refuses a request whose AccessGrant is being
// created: a 404 during the create call proves nothing. The create is held
// in the fake API; a failure asked for meanwhile changes nothing, and the
// request still ends issued.
func TestFailOperatorGrantDuringCreate(t *testing.T) {
	env := setupOperatorK8sServer(t, "")
	code, out := env.k8sRequest(t, opBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	inCreate := make(chan struct{})
	release := make(chan struct{})
	var once, relOnce sync.Once
	releaseCreate := func() { relOnce.Do(func() { close(release) }) }
	defer releaseCreate() // a failed assertion must not leave the create call blocked
	env.fake.mu.Lock()
	env.fake.hook = func(method, path string) {
		if method == "POST" && strings.Contains(path, "accessgrants") {
			once.Do(func() { close(inCreate) })
			<-release
		}
	}
	env.fake.mu.Unlock()
	approved := make(chan struct{})
	go func() {
		env.approveK8s(t, id)
		close(approved)
	}()
	select {
	case <-inCreate:
	case <-time.After(10 * time.Second):
		t.Fatal("the AccessGrant create call never started")
	}
	env.srv.FailOperatorGrantForTest(id, "operator_timeout")
	if rec := env.srv.RequestForTest(id); rec == nil || rec.StateForTest() != "approved" {
		t.Fatalf("failOperatorGrant failed a request that is being created: %v", rec)
	}
	if strings.Contains(auditRaw(t, env), "operator_timeout") {
		t.Fatal("operator_timeout was audited during the create call")
	}
	releaseCreate()
	select {
	case <-approved:
	case <-time.After(15 * time.Second):
		t.Fatal("the approval did not finish")
	}
	env.fake.mu.Lock()
	env.fake.agRaw = `{"apiVersion":"aja.dev/v1alpha1","kind":"AccessGrant","status":` + opStatusJSON("Issued", time.Now().Add(1800*time.Second).Unix(), opSealedToken) + `}`
	env.fake.mu.Unlock()
	env.srv.SweepOperatorGrantsForTest()
	rec := env.srv.RequestForTest(id)
	if rec == nil || rec.StateForTest() != "approved" || rec.SealedTokenForTest() != opSealedToken {
		t.Fatalf("request did not end issued: %v", rec)
	}
}
