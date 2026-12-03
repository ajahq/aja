package server_test

import (
	"encoding/json"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/server"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Direct-mode Kubernetes issue (a real end-to-end run found these): the
// request is held in "issuing" while the cluster is called, the approval is
// audited only once the token exists, a restart in the middle fails the
// request and deletes its objects, a suspension revokes with an audit
// entry, and a restart that loses the token says so.

// holdCluster makes the fake cluster block every create call until release
// is called (the issue sends its first two creates together; a delete, such
// as the restart's, is not held). entered closes when the first call
// arrives.
func (env *k8sTestEnv) holdCluster() (entered <-chan struct{}, release func()) {
	ent := make(chan struct{})
	rel := make(chan struct{})
	var once, relOnce sync.Once
	env.fake.hook = func(method, path string) {
		if method != http.MethodPost {
			return
		}
		once.Do(func() { close(ent) })
		<-rel
	}
	return ent, func() { relOnce.Do(func() { close(rel) }) }
}

// approveAsync approves in the background and returns a channel with the
// response.
func (env *k8sTestEnv) approveAsync(t *testing.T, id string) <-chan map[string]any {
	t.Helper()
	res := make(chan map[string]any, 1)
	go func() {
		code, out := env.approveK8s(t, id)
		if out == nil {
			out = map[string]any{}
		}
		out["_code"] = code
		res <- out
	}()
	return res
}

func waitEntered(t *testing.T, entered <-chan struct{}) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the cluster was never called")
	}
}

func waitResult(t *testing.T, res <-chan map[string]any) map[string]any {
	t.Helper()
	select {
	case out := <-res:
		return out
	case <-time.After(10 * time.Second):
		t.Fatal("the approval never returned")
		return nil
	}
}

// auditEventsOf returns the audit entries (decoded) of request id, in order.
func auditEventsOf(t *testing.T, env *k8sTestEnv, id string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(auditRaw(t, env)), "\n") {
		if line == "" {
			continue
		}
		var e map[string]any
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("audit line %q: %v", line, err)
		}
		if e["id"] == id {
			out = append(out, e)
		}
	}
	return out
}

func eventNames(evs []map[string]any) []string {
	var names []string
	for _, e := range evs {
		names = append(names, e["event"].(string))
	}
	return names
}

func (env *k8sTestEnv) deletesOf(name string) []string {
	var out []string
	for _, c := range env.fake.callList() {
		if strings.HasPrefix(c, "DELETE ") && strings.HasSuffix(c, "/"+name) {
			out = append(out, c)
		}
	}
	return out
}

func (env *k8sTestEnv) postCalls() int {
	n := 0
	for _, c := range env.fake.callList() {
		if strings.HasPrefix(c, "POST ") {
			n++
		}
	}
	return n
}

// While the cluster is called the request reads "issuing", the server stays
// responsive, a second decision is refused and the state file says
// "issuing". The "approved" entry comes after the token exists.
func TestK8sDirectIssuingHoldsRequestAndAuditsApprovalLast(t *testing.T) {
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	env.fake.tokenResp = tokenBody("TOK-ISSUING", time.Now().Add(10*time.Minute))
	entered, release := env.holdCluster()
	defer release()
	res := env.approveAsync(t, id)
	waitEntered(t, entered)

	done := make(chan struct{})
	go func() {
		defer close(done)
		c, st := env.getK8sStatus(t, id, env.token)
		if c != 200 || st["state"] != "issuing" || st["token"] != nil {
			t.Errorf("status while issuing = %d %v", c, st)
		}
		if c, o := env.approveK8s(t, id); c != http.StatusConflict {
			t.Errorf("second approve = %d %v, want 409", c, o)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("API calls blocked while the cluster is called")
	}
	if got := storedStateOf(t, env.dir, id); got != "issuing" {
		t.Errorf("stored state = %q, want issuing", got)
	}
	for _, e := range auditEventsOf(t, env, id) {
		if e["event"] == "approved" {
			t.Fatal("approved audited before the token exists")
		}
	}
	release()
	got := waitResult(t, res)
	if got["_code"] != 200 || got["state"] != "approved" {
		t.Fatalf("approve result = %v", got)
	}
	_, st := env.getK8sStatus(t, id, env.token)
	if st["state"] != "approved" || st["token"] != "TOK-ISSUING" {
		t.Fatalf("status = %v", st)
	}
	names := eventNames(auditEventsOf(t, env, id))
	if len(names) < 2 || names[len(names)-1] != "approved" {
		t.Fatalf("audit = %v, want approved last", names)
	}
}

// A failed issue is rolled back, stored as failed and has no "approved"
// entry (only issue_failed).
func TestK8sDirectFailedIssueIsStoredFailedWithoutApprovedEntry(t *testing.T) {
	t.Parallel()
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	env.fake.tokenErr = true
	if c, o := env.approveK8s(t, id); c != 200 || o["state"] != "failed" || o["error"] != "k8s_error" {
		t.Fatalf("approve = %d %v", c, o)
	}
	if got := storedStateOf(t, env.dir, id); got != "failed" {
		t.Fatalf("stored state = %q, want failed", got)
	}
	names := eventNames(auditEventsOf(t, env, id))
	for _, n := range names {
		if n == "approved" {
			t.Fatalf("audit = %v: approved for an access that was never issued", names)
		}
	}
	if len(names) < 1 || names[len(names)-1] != "issue_failed" {
		t.Fatalf("audit = %v, want issue_failed last", names)
	}
	if n := len(env.deletesOf(objName(id))); n != 3 {
		t.Fatalf("rollback deletes = %d, want 3", n)
	}
}

// The agent is suspended while the cluster is called: the new objects are
// deleted, the token is never delivered, the request is failed with the
// reason and the discard is audited.
func TestK8sSuspendDuringIssuingDiscards(t *testing.T) {
	t.Parallel()
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	env.fake.tokenResp = tokenBody("TOK-DISCARD", time.Now().Add(10*time.Minute))
	entered, release := env.holdCluster()
	defer release()
	res := env.approveAsync(t, id)
	waitEntered(t, entered)
	env.srv.SuspendAgentForTest("assistant", "test", "gracie")
	release()
	got := waitResult(t, res)
	if got["_code"] != 200 || got["state"] != "failed" || got["error"] != "agent_suspended" {
		t.Fatalf("approve result = %v", got)
	}
	if n := len(env.deletesOf(objName(id))); n != 3 {
		t.Fatalf("deletes = %d, want 3 (the objects of the discarded issue)", n)
	}
	names := eventNames(auditEventsOf(t, env, id))
	has := map[string]bool{}
	for _, n := range names {
		has[n] = true
	}
	if !has["issue_discarded"] || has["approved"] {
		t.Fatalf("audit = %v, want issue_discarded and no approved", names)
	}
	for _, e := range auditEventsOf(t, env, id) {
		if e["event"] == "issue_discarded" && e["reason"] != "agent_suspended" {
			t.Fatalf("issue_discarded reason = %v, want agent_suspended", e["reason"])
		}
	}
	if rec := env.srv.RequestForTest(id); rec.StateForTest() != "failed" {
		t.Fatalf("state = %s", rec.StateForTest())
	}
	if got := storedStateOf(t, env.dir, id); got != "failed" {
		t.Fatalf("stored state = %q", got)
	}
}

// A restart that finds a direct-mode request in "issuing" deletes its
// objects, fails it with one audit entry and never issues it again.
func TestK8sIssuingAtRestartDeletesObjectsAndFails(t *testing.T) {
	t.Parallel()
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	env.fake.tokenResp = tokenBody("TOK-CRASH", time.Now().Add(10*time.Minute))
	entered, release := env.holdCluster()
	defer release()
	res := env.approveAsync(t, id)
	waitEntered(t, entered)
	if got := storedStateOf(t, env.dir, id); got != "issuing" {
		t.Fatalf("stored state = %q, want issuing", got)
	}

	s2, err := server.New(env.k8sCfg)
	if err != nil {
		t.Fatal(err)
	}
	rec := s2.RequestForTest(id)
	if rec.StateForTest() != "failed" {
		t.Fatalf("after restart: state = %s, want failed", rec.StateForTest())
	}
	if fe := rec.FailErrorForTest(); fe == nil || *fe != "k8s_error" {
		t.Fatalf("fail error = %v", fe)
	}
	if got := storedStateOf(t, env.dir, id); got != "failed" {
		t.Fatalf("stored state after restart = %q", got)
	}
	if n := len(env.deletesOf(objName(id))); n != 3 {
		t.Fatalf("deletes = %d, want the RoleBinding, Role and ServiceAccount", n)
	}
	// The startup sweep runs too: it finds nothing left and adds no entry.
	s2.StartK8sCleanup()
	s2.Stop()
	var failed, other []string
	for _, e := range auditEventsOf(t, env, id) {
		switch e["event"] {
		case "requested":
		case "issue_failed":
			failed = append(failed, e["error"].(string))
		default:
			other = append(other, e["event"].(string))
		}
	}
	if len(failed) != 1 || !strings.Contains(failed[0], "interrupted by a restart") || len(other) != 0 {
		t.Fatalf("audit: issue_failed=%v other=%v, want one issue_failed and nothing else", failed, other)
	}
	if n := env.postCalls(); n != 0 {
		t.Fatalf("POST calls = %d after the restart, want 0 (no re-issue)", n)
	}
	release()
	waitResult(t, res)
}

// A normal restart loses the token of a live direct grant: the API and the
// request page say so instead of showing a usable approved state.
func TestK8sTokenNotAvailableAfterRestart(t *testing.T) {
	t.Parallel()
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	env.fake.tokenResp = tokenBody("TOK-LOST", time.Now().Add(10*time.Minute))
	if c, o := env.approveK8s(t, id); c != 200 || o["state"] != "approved" {
		t.Fatalf("approve = %d %v", c, o)
	}
	if _, st := env.getK8sStatus(t, id, env.token); st["token"] != "TOK-LOST" {
		t.Fatalf("status before the restart = %v", st)
	}

	s2, err := server.New(env.k8sCfg)
	if err != nil {
		t.Fatal(err)
	}
	env2 := *env
	env2.srv, env2.h = s2, s2.Routes()
	c, st := env2.getK8sStatus(t, id, env.token)
	if c != 200 || st["state"] != "approved" || st["error"] != "token_not_available" {
		t.Fatalf("status after the restart = %d %v", c, st)
	}
	if note, _ := st["note"].(string); !strings.Contains(note, "Request the access again") {
		t.Fatalf("note = %q", note)
	}
	for _, f := range []string{"token", "api_server", "ca", "cluster"} {
		if _, ok := st[f]; ok {
			t.Fatalf("field %s present although the token is gone: %v", f, st)
		}
	}
	raw, _ := json.Marshal(s2.SummaryForTest(s2.RequestForTest(id)))
	if !strings.Contains(string(raw), `"token_lost":true`) {
		t.Fatalf("summary does not say the token is lost: %s", raw)
	}
}

// Suspending the agent revokes a live direct grant: the objects are deleted,
// the request reads failed with the reason, and "revoked" is audited.
func TestK8sSuspendRevokesDirectGrantWithAudit(t *testing.T) {
	t.Parallel()
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	env.fake.tokenResp = tokenBody("TOK-REVOKE", time.Now().Add(10*time.Minute))
	if c, o := env.approveK8s(t, id); c != 200 || o["state"] != "approved" {
		t.Fatalf("approve = %d %v", c, o)
	}
	env.srv.SuspendAgentForTest("assistant", "test", "gracie")

	rec := env.srv.RequestForTest(id)
	if rec.StateForTest() != "failed" {
		t.Fatalf("state = %s, want failed", rec.StateForTest())
	}
	if fe := rec.FailErrorForTest(); fe == nil || *fe != "agent_suspended" {
		t.Fatalf("fail error = %v", fe)
	}
	if n := len(env.deletesOf(objName(id))); n != 3 {
		t.Fatalf("deletes = %d, want 3", n)
	}
	var revoked []map[string]any
	for _, e := range auditEventsOf(t, env, id) {
		if e["event"] == "revoked" {
			revoked = append(revoked, e)
		}
	}
	if len(revoked) != 1 || revoked[0]["error"] != "agent_suspended" {
		t.Fatalf("revoked entries = %v", revoked)
	}
	if got := storedStateOf(t, env.dir, id); got != "failed" {
		t.Fatalf("stored state = %q", got)
	}
}

// Once valid_before has passed GET /api/requests/{id} says expired, for
// Kubernetes (here), SSH and AWS alike.
func TestK8sStatusExpiredAfterValidBefore(t *testing.T) {
	t.Parallel()
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(map[string]any{"ttl_seconds": 600}), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	base := time.Now()
	env.fake.tokenResp = tokenBody("TOK-EXP", base.Add(600*time.Second))
	if c, o := env.approveK8s(t, id); c != 200 || o["state"] != "approved" {
		t.Fatalf("approve = %d %v", c, o)
	}
	if _, st := env.getK8sStatus(t, id, env.token); st["state"] != "approved" {
		t.Fatalf("status before expiry = %v", st)
	}
	env.srv.SetNow(func() time.Time { return base.Add(601 * time.Second) })
	_, st := env.getK8sStatus(t, id, env.token)
	if st["state"] != "expired" || st["token"] != nil {
		t.Fatalf("status after expiry = %v", st)
	}
}

// "approved" is never on disk before the token exists: the first stored
// decided state is "issuing", for a human approval and for an allow rule.
func TestK8sDirectNeverStoredApprovedBeforeToken(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"human", "allow"} {
		t.Run(mode, func(t *testing.T) {
			policy := ""
			if mode == "allow" {
				policy = k8sAllowPolicy
			}
			env := setupK8sServerWithPolicy(t, t.TempDir(), policy)
			env.fake.tokenResp = tokenBody("TOK-ORDER", time.Now().Add(10*time.Minute))
			body := k8sBody(nil)
			if mode == "allow" {
				body = k8sBody(map[string]any{
					"rules":       []map[string]any{{"resource": "pods", "verbs": []string{"watch"}, "names": []string{"web-7d9f"}}},
					"ttl_seconds": 600,
				})
			}
			code, out := env.k8sRequest(t, body, env.token)
			if code != http.StatusCreated {
				t.Fatalf("create: %d %v", code, out)
			}
			id := out["id"].(string)
			tokenCalls := func() int {
				n := 0
				for _, c := range env.fake.callList() {
					if strings.HasSuffix(c, "/token") {
						n++
					}
				}
				return n
			}
			var mu sync.Mutex
			var seen []string
			env.srv.SetStateWriteObserverForTest(func() {
				st := storedStateOf(t, env.dir, id)
				mu.Lock()
				defer mu.Unlock()
				if st == "approved" && tokenCalls() == 0 {
					seen = append(seen, "approved before the token")
				}
			})
			if mode == "human" {
				if c, o := env.approveK8s(t, id); c != 200 || o["state"] != "approved" {
					t.Fatalf("approve = %d %v", c, o)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if len(seen) != 0 {
				t.Fatalf("%v", seen)
			}
			if mode == "allow" && out["state"] != "approved" {
				t.Fatalf("allow state = %v", out["state"])
			}
		})
	}
}

// The pre-approved notice is sent when the access was issued, and not when
// the issue failed.
func TestK8sPreApprovedNoticeOnlyOnSuccess(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "issued"
		if fail {
			name = "failed"
		}
		t.Run(name, func(t *testing.T) {
			env := setupK8sServerWithPolicy(t, t.TempDir(), k8sAllowPolicy)
			bodies := make(chan string, 4)
			ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				bodies <- string(b)
			}))
			defer ntfy.Close()
			env.k8sCfg.NTFY = &config.NTFY{AllowedHosts: []string{ntfyHostOf(t, ntfy.URL)}}
			env.srv.SetNotifyPrefForTest("gracie", ntfy.URL, "gracie-topic", "")
			env.fake.tokenResp = tokenBody("TOK-NOTE", time.Now().Add(10*time.Minute))
			env.fake.tokenErr = fail
			code, out := env.k8sRequest(t, k8sBody(map[string]any{
				"rules":       []map[string]any{{"resource": "pods", "verbs": []string{"watch"}, "names": []string{"web-7d9f"}}},
				"ttl_seconds": 600,
			}), env.token)
			if code != http.StatusCreated {
				t.Fatalf("create: %d %v", code, out)
			}
			if fail != (out["state"] == "failed") {
				t.Fatalf("state = %v, fail = %v", out["state"], fail)
			}
			select {
			case b := <-bodies:
				if fail {
					t.Fatalf("notice sent although the issue failed: %q", b)
				}
			case <-time.After(1500 * time.Millisecond):
				if !fail {
					t.Fatal("no notice for an issued pre-approval")
				}
			}
		})
	}
}

// A suspension that races the AccessGrant create: its delete sees a 404
// (the grant is not there yet), then the create lands and the discard
// delete fails. The record must not stay marked cleaned, and the sweep must
// delete the grant.
func TestOperatorRevokeRacingCreateDoesNotOrphanGrant(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, "")
	code, out := env.k8sRequest(t, opBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	env.fake.mu.Lock()
	env.fake.agDelStatus = []int{http.StatusNotFound, http.StatusInternalServerError}
	env.fake.mu.Unlock()
	entered := make(chan struct{})
	rel := make(chan struct{})
	var once sync.Once
	env.fake.mu.Lock()
	env.fake.hook = func(method, path string) {
		if method == http.MethodPost && strings.Contains(path, "/accessgrants") {
			once.Do(func() {
				close(entered)
				<-rel
			})
		}
	}
	env.fake.mu.Unlock()
	res := env.approveAsync(t, id)
	waitEntered(t, entered)
	env.srv.SuspendAgentForTest("assistant", "test", "gracie")
	close(rel)
	waitResult(t, res)

	rec := env.srv.RequestForTest(id)
	if rec.StateForTest() != "failed" {
		t.Fatalf("state = %s, want failed", rec.StateForTest())
	}
	if rec.K8sCleanedForTest() {
		t.Fatal("marked cleaned although the create landed after the 404 and the discard delete failed")
	}
	env.srv.SweepFailedOperatorGrantsForTest()
	if !rec.K8sCleanedForTest() {
		t.Fatal("the sweep did not clean the grant")
	}
	if n := len(env.deletesOf(strings.ReplaceAll(id, "_", "-"))); n < 3 {
		t.Fatalf("deletes = %d, want at least 3 (404, failed, retry)", n)
	}
}

// The direct-mode issue sends the ServiceAccount and the Role together, then
// the RoleBinding and the token together. Each test holds the calls of a
// group until the whole group is in flight, so a sequential issue cannot
// pass it.

func issueBarrier(n int, match func(method, path string) bool) (hook func(method, path string), together func() bool) {
	var mu sync.Mutex
	arrived := 0
	timedOut := false
	released := make(chan struct{})
	hook = func(method, path string) {
		if !match(method, path) {
			return
		}
		mu.Lock()
		arrived++
		if arrived == n {
			close(released)
		}
		mu.Unlock()
		select {
		case <-released:
		case <-time.After(5 * time.Second):
			mu.Lock()
			timedOut = true
			mu.Unlock()
		}
	}
	together = func() bool {
		mu.Lock()
		defer mu.Unlock()
		return arrived == n && !timedOut
	}
	return hook, together
}

func approveWithHook(t *testing.T, env *k8sTestEnv, hook func(method, path string)) map[string]any {
	t.Helper()
	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	env.fake.tokenResp = tokenBody("SECRET-TOKEN-123", time.Now().Add(1800*time.Second))
	env.fake.hook = hook
	acode, aout := env.approveK8s(t, id)
	if acode != http.StatusOK {
		t.Fatalf("approve: %d %v", acode, aout)
	}
	return aout
}

func TestK8sIssueSendsTheServiceAccountAndTheRoleTogether(t *testing.T) {
	t.Parallel()
	env := setupK8sServer(t)
	hook, together := issueBarrier(2, func(method, path string) bool {
		return method == http.MethodPost && (strings.HasSuffix(path, "/serviceaccounts") || strings.HasSuffix(path, "/roles"))
	})
	if out := approveWithHook(t, env, hook); out["state"] != "approved" {
		t.Fatalf("state = %v", out["state"])
	}
	if !together() {
		t.Fatal("the ServiceAccount and the Role were not in flight together")
	}
}

// The token is minted only after the RoleBinding exists: when the RoleBinding
// fails no token is requested, the issue is reported failed at the
// RoleBinding, and the Role and the ServiceAccount are deleted.
func TestK8sIssueMintsNoTokenWhenTheRoleBindingFails(t *testing.T) {
	t.Parallel()
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	name := objName(id)
	env.fake.fail["/apis/rbac.authorization.k8s.io/v1/namespaces/"+k8sTargetNS+"/rolebindings"] = 403
	acode, aout := env.approveK8s(t, id)
	if acode != http.StatusOK || aout["state"] != "failed" {
		t.Fatalf("approve: %d %v", acode, aout)
	}
	if raw := auditRaw(t, env); !strings.Contains(raw, "rolebinding 403") {
		t.Fatalf("the audit does not name the RoleBinding step: %s", raw)
	}
	for _, c := range env.fake.callList() {
		if strings.HasSuffix(c, "/token") {
			t.Fatalf("a token was requested although the RoleBinding failed: %v", env.fake.callList())
		}
	}
	deletes := env.deletesOf(name)
	if len(deletes) != 2 {
		t.Fatalf("deletes = %v, want the Role and the ServiceAccount", deletes)
	}
	if !strings.Contains(deletes[0], "/roles/") || !strings.Contains(deletes[1], "/serviceaccounts/") {
		t.Fatalf("deletes = %v, want the Role then the ServiceAccount (reverse order)", deletes)
	}
}
