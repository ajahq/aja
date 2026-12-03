package server_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"github.com/ajahq/aja/internal/grant"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// A decision is stored before it is announced or acted on. The
// decided state is on disk before the "approved" audit entry and before any
// credential or cluster call; a failed issue leaves a failed (stored)
// request with no "approved" entry; a request whose approvals are satisfied
// cannot be denied.

// failingSigner is an SSH CA signer whose signature always fails.
type failingSigner struct{ ssh.Signer }

func (failingSigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	return nil, errors.New("signer stub: no")
}

// storedStateOf reads the state file and returns the stored state of id.
func storedStateOf(t *testing.T, dir, id string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		return "(no state file)"
	}
	var doc struct {
		Requests map[string]struct {
			State string `json:"state"`
		} `json:"requests"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("state file: %v", err)
	}
	return doc.Requests[id].State
}

func auditEventNames(t *testing.T, path string) []string {
	t.Helper()
	raw, _ := os.ReadFile(path)
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var ev struct {
			Event string `json:"event"`
		}
		if json.Unmarshal([]byte(line), &ev) == nil && ev.Event != "" {
			out = append(out, ev.Event)
		}
	}
	return out
}

func containsStr(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// stateAtApprovedAudit records, for every "approved" audit entry, the stored
// state of id at the moment the entry is written.
type stateAtApprovedAudit struct {
	mu     sync.Mutex
	states []string
}

func (r *stateAtApprovedAudit) observe(t *testing.T, dir string, idFn func() string) func(string) {
	return func(event string) {
		if event != "approved" {
			return
		}
		st := storedStateOf(t, dir, idFn())
		r.mu.Lock()
		r.states = append(r.states, st)
		r.mu.Unlock()
	}
}

func (r *stateAtApprovedAudit) get() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.states...)
}

// A signer that fails: the request ends failed, the state file says failed
// and no "approved" audit entry is written.
func TestCrashSSHSignerFailureFailsRequest(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-crash2-sign")
	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	grantBytes, _ := getGrant(t, env, h, id)

	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromSigner(caKey)
	if err != nil {
		t.Fatal(err)
	}
	env.srv.SetCASignerForTest(failingSigner{signer})

	code, out = postAssertion(t, env, h, id, "/approve", buildAssertion(t, reg, "cred-crash2-sign", grantBytes))
	if code != 500 {
		t.Fatalf("approve with a failing signer: %d %v, want 500", code, out)
	}
	if got := env.srv.RequestForTest(id).StateForTest(); got != "failed" {
		t.Fatalf("in-memory state = %q, want failed", got)
	}
	if got := storedStateOf(t, dir, id); got != "failed" {
		t.Fatalf("stored state = %q, want failed", got)
	}
	if names := auditEventNames(t, env.auditFile); containsStr(names, "approved") {
		t.Fatalf("audit has an approved entry for a failed issue: %v", names)
	}
}

// The state file already says approved when the "approved" audit entry is
// written (SSH).
func TestCrashSSHStateStoredBeforeApprovedAudit(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-crash2-ssh-")
	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	grantBytes, _ := getGrant(t, env, h, id)

	rec := &stateAtApprovedAudit{}
	env.srv.SetAuditObserverForTest(rec.observe(t, dir, func() string { return id }))

	code, out = postAssertion(t, env, h, id, "/approve", buildAssertion(t, reg, "cred-crash2-ssh-", grantBytes))
	if code != 200 || out["state"] != "approved" {
		t.Fatalf("approve: %d %v", code, out)
	}
	if got := rec.get(); len(got) != 1 || got[0] != "approved" {
		t.Fatalf("stored state at the approved audit entry = %v, want [approved]", got)
	}
}

// Direct mode: the state file says issuing at every cluster call and
// approved when the "approved" entry is written (after the token exists).
func TestCrashK8sDirectStateStoredBeforeClusterCall(t *testing.T) {
	t.Parallel()
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	env.fake.tokenResp = tokenBody("TOK", time.Now().Add(10*time.Minute))

	var mu sync.Mutex
	var atCall []string
	env.fake.hook = func(method, path string) {
		mu.Lock()
		defer mu.Unlock()
		atCall = append(atCall, method+" "+storedStateOf(t, env.dir, id))
	}
	rec := &stateAtApprovedAudit{}
	env.srv.SetAuditObserverForTest(rec.observe(t, env.dir, func() string { return id }))

	if c, o := env.approveK8s(t, id); c != 200 {
		t.Fatalf("approve: %d %v", c, o)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(atCall) == 0 {
		t.Fatal("no cluster call")
	}
	for _, s := range atCall {
		if !strings.HasSuffix(s, " issuing") {
			t.Fatalf("stored state at a cluster call: %q, want issuing (%v)", s, atCall)
		}
	}
	if got := rec.get(); len(got) != 1 || got[0] != "approved" {
		t.Fatalf("stored state at the approved audit entry = %v, want [approved]", got)
	}
}

// Operator mode: the state file says approved when the AccessGrant is
// created.
func TestCrashK8sOperatorStateStoredBeforeAccessGrant(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, "")
	code, out := env.k8sRequest(t, opBody(nil), env.token)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)

	var mu sync.Mutex
	var atCall []string
	env.fake.hook = func(method, path string) {
		mu.Lock()
		defer mu.Unlock()
		if method == "POST" && strings.Contains(path, "/accessgrants") {
			atCall = append(atCall, storedStateOf(t, env.dir, id))
		}
	}
	rec := &stateAtApprovedAudit{}
	env.srv.SetAuditObserverForTest(rec.observe(t, env.dir, func() string { return id }))

	if c, o := env.approveK8s(t, id); c != 200 {
		t.Fatalf("approve: %d %v", c, o)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(atCall) != 1 || atCall[0] != "approved" {
		t.Fatalf("stored state at the AccessGrant create = %v, want [approved]", atCall)
	}
	if got := rec.get(); len(got) != 1 || got[0] != "approved" {
		t.Fatalf("stored state at the approved audit entry = %v, want [approved]", got)
	}
}

// AWS: the state file says approved before the STS call; a failed STS call
// leaves a stored failed request and no "approved" entry.
func TestCrashAWSStateStoredBeforeSTS(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	id := env.create(t)

	var mu sync.Mutex
	var atSTS []string
	env.fake.hook = func() {
		mu.Lock()
		defer mu.Unlock()
		atSTS = append(atSTS, storedStateOf(t, env.dir, id))
	}
	rec := &stateAtApprovedAudit{}
	env.srv.SetAuditObserverForTest(rec.observe(t, env.dir, func() string { return id }))

	if c, o := env.approve(t, id); c != 200 || o["state"] != "approved" {
		t.Fatalf("approve: %d %v", c, o)
	}
	mu.Lock()
	if len(atSTS) == 0 || atSTS[0] != "issuing" {
		t.Fatalf("stored state at the STS call = %v, want issuing", atSTS)
	}
	mu.Unlock()
	if got := rec.get(); len(got) != 1 || got[0] != "approved" {
		t.Fatalf("stored state at the approved audit entry = %v, want [approved]", got)
	}
}

func TestCrashAWSFailureStoredAndNotAnnounced(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	id := env.create(t)
	env.fake.mu.Lock()
	env.fake.status = 403
	env.fake.mu.Unlock()
	code, out := env.approve(t, id)
	if code != 200 || out["state"] != "failed" {
		t.Fatalf("approve = %d %v", code, out)
	}
	if got := storedStateOf(t, env.dir, id); got != "failed" {
		t.Fatalf("stored state = %q, want failed", got)
	}
	names := auditEventNames(t, env.audit)
	if containsStr(names, "approved") || !containsStr(names, "issue_failed") {
		t.Fatalf("audit = %v, want issue_failed and no approved", names)
	}
}

// A request whose approvals are already satisfied (what a crash leaves) can
// not be denied: the existing code, the state unchanged.
func TestCrashSatisfiedRequestCannotBeDenied(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-crash2-deny")
	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	grantBytes, _ := getGrant(t, env, h, id)
	env.srv.AddApprovalForTest(id, "gracie")

	d := sha256.Sum256(grantBytes)
	code, out = postAssertion(t, env, h, id, "/deny", buildAssertionChallenge(t, reg, "cred-crash2-deny", grant.DenyChallenge(d[:])))
	if code != 409 || out["error"] != "already_approved" {
		t.Fatalf("deny = %d %v, want 409 already_approved", code, out)
	}
	if got := env.srv.RequestForTest(id).StateForTest(); got != "pending" {
		t.Fatalf("state = %q, want pending", got)
	}
	if names := auditEventNames(t, env.auditFile); containsStr(names, "denied") {
		t.Fatalf("audit has a denied entry: %v", names)
	}
}

// An approved SSH request with no certificate (a crash between the stored
// decision and the signing) becomes failed at startup, is audited as
// issue_failed once, and a second restart does not audit it again.
func TestCrashSSHApprovedWithoutCertificateAuditedOnce(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	h := env.srv.Routes()
	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)

	// Rewrite the stored request as a crash leaves it: approved, no certificate.
	path := filepath.Join(dir, "state.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	reqs := doc["requests"].(map[string]any)
	stored := reqs[id].(map[string]any)
	stored["state"] = "approved"
	delete(stored, "certificate")
	raw, _ = json.Marshal(doc)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	count := func() int {
		n := 0
		for _, e := range auditEventNames(t, env.auditFile) {
			if e == "issue_failed" {
				n++
			}
		}
		return n
	}
	for restart := 1; restart <= 2; restart++ {
		s2 := mustServer(t, filepath.Join(dir, "poc.json"))
		if got := s2.RequestForTest(id).StateForTest(); got != "failed" {
			t.Fatalf("restart %d: state = %q, want failed", restart, got)
		}
		if got := storedStateOf(t, dir, id); got != "failed" {
			t.Fatalf("restart %d: stored state = %q, want failed", restart, got)
		}
		if n := count(); n != 1 {
			t.Fatalf("restart %d: issue_failed entries = %d, want 1", restart, n)
		}
	}
	raw, _ = os.ReadFile(env.auditFile)
	if !strings.Contains(string(raw), "interrupted before the certificate was issued; not re-issued") {
		t.Fatalf("audit lacks the reason:\n%s", raw)
	}
}
