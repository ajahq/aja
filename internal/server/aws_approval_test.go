package server_test

import (
	"crypto/sha256"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/server"
)

// auditSeqFor returns the audit event names for request id, in order.
func (env *awsEnv) auditSeqFor(t *testing.T, id string) []string {
	t.Helper()
	raw, _ := os.ReadFile(env.audit)
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var ev struct {
			Event string `json:"event"`
			ID    string `json:"id"`
		}
		if json.Unmarshal([]byte(line), &ev) == nil && ev.ID == id {
			out = append(out, ev.Event)
		}
	}
	return out
}

// editStoredRequest rewrites one request object in state.json.
func (env *awsEnv) editStoredRequest(t *testing.T, id string, edit func(map[string]any)) {
	t.Helper()
	p := filepath.Join(env.dir, "state.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var st map[string]any
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	req := st["requests"].(map[string]any)[id].(map[string]any)
	edit(req)
	out, _ := json.Marshal(st)
	if err := os.WriteFile(p, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The whole AWS path: the success audit sequence has exactly one approved,
// directly followed by issued; an STS failure has none.
func TestAWSApprovalAuditSequence(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	id := env.create(t)
	if code, out := env.approve(t, id); code != 200 || out["state"] != "approved" {
		t.Fatalf("approve = %d %v", code, out)
	}
	seq := env.auditSeqFor(t, id)
	n := len(seq)
	if n < 2 || seq[n-2] != "approved" || seq[n-1] != "issued" {
		t.Fatalf("success audit = %v, want ... approved, issued", seq)
	}
	cnt := 0
	for _, e := range seq {
		if e == "approved" {
			cnt++
		}
	}
	if cnt != 1 {
		t.Fatalf("approved entries = %d in %v", cnt, seq)
	}
	if got := storedStateOf(t, env.dir, id); got != "approved" {
		t.Fatalf("stored state = %q", got)
	}

	env2 := setupAWSServer(t)
	id2 := env2.create(t)
	env2.fake.mu.Lock()
	env2.fake.status = 403
	env2.fake.mu.Unlock()
	if code, out := env2.approve(t, id2); code != 200 || out["state"] != "failed" {
		t.Fatalf("approve = %d %v", code, out)
	}
	seq = env2.auditSeqFor(t, id2)
	if containsStr(seq, "approved") || containsStr(seq, "issued") || seq[len(seq)-1] != "issue_failed" {
		t.Fatalf("failure audit = %v, want no approved/issued, ending issue_failed", seq)
	}
	if got := storedStateOf(t, env2.dir, id2); got != "failed" {
		t.Fatalf("stored state = %q", got)
	}
}

// Startup: an approved AWS request with no credentials and no expiry (a
// crash between the decision and the issuing state) fails once; an expired
// one that keeps its expiry is left approved.
func TestAWSStartupRules(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	id := env.create(t)
	if code, out := env.approve(t, id); code != 200 || out["state"] != "approved" {
		t.Fatalf("approve = %d %v", code, out)
	}
	// Expired: credentials cleared, valid_before kept.
	env.editStoredRequest(t, id, func(r map[string]any) { delete(r, "sealed_credentials") })
	s2, err := server.New(env.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := s2.RequestForTest(id).StateForTest(); got != "approved" {
		t.Fatalf("expired request after restart = %q, want approved", got)
	}
	// Crash leftover: approved, nothing issued.
	env.editStoredRequest(t, id, func(r map[string]any) {
		delete(r, "sealed_credentials")
		delete(r, "valid_before")
	})
	s3, err := server.New(env.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := s3.RequestForTest(id).StateForTest(); got != "failed" {
		t.Fatalf("leftover after restart = %q, want failed", got)
	}
	if got := storedStateOf(t, env.dir, id); got != "failed" {
		t.Fatalf("stored = %q", got)
	}
	if _, err := server.New(env.cfg); err != nil {
		t.Fatal(err)
	}
	want := 0
	for _, e := range env.auditSeqFor(t, id) {
		if e == "issue_failed" {
			want++
		}
	}
	if want != 1 {
		t.Fatalf("issue_failed entries = %d, want exactly 1 (%v)", want, env.auditSeqFor(t, id))
	}
}

// An issuing request cannot be denied or approved again (409), and the
// held STS call still completes into approved.
func TestAWSIssuingCannotBeDecidedAgain(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	id := env.create(t)
	entered, release := env.holdSTS(t)
	defer release()
	res := env.approveAsync(t, id)
	waitSTS(t, entered)

	d := sha256.Sum256(env.grant(t, id))
	if code, out := env.approveOver(t, id, d[:], nil); code != 409 {
		t.Errorf("approve while issuing = %d %v, want 409", code, out)
	}
	body := buildAssertionChallenge(t, env.reg, env.reg.credID, grant.DenyChallenge(d[:]))
	raw, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/requests/"+id+"/deny", strings.NewReader(string(raw))))
	if rec.Code != 409 {
		t.Errorf("deny while issuing = %d %s, want 409", rec.Code, rec.Body.String())
	}
	release()
	<-res
	if got := env.srv.RequestForTest(id).StateForTest(); got != "approved" {
		t.Fatalf("final state = %q, want approved", got)
	}
}
