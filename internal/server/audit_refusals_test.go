package server_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/ajahq/aja/internal/server"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 0.4.5 hardening: refusal audit coalescing with counts, audited probes,
// the charter cap and pruning, the enrol answers and the token proof.

// auditLines decodes the JSON lines of an audit file.
func decodeAuditLines(t *testing.T, raw []byte) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("audit line %q: %v", line, err)
		}
		out = append(out, ev)
	}
	return out
}

func eventsNamed(evs []map[string]any, name string) []map[string]any {
	var out []map[string]any
	for _, ev := range evs {
		if ev["event"] == name {
			out = append(out, ev)
		}
	}
	return out
}

// M1: the key is agent, incarnation, code and target, and what a minute
// leaves out is counted in one summary, so nothing vanishes.
func TestRefusalCoalescingKeepsTargetsAndCounts(t *testing.T) {
	t.Parallel()
	env := refusalServer(t, refusalPolicyNoRule)
	h := env.srv.Routes()
	now := time.Now()
	env.srv.SetNow(func() time.Time { return now })

	// Three different commands: three targets, three events.
	for _, c := range []string{"echo one", "echo two", "echo three"} {
		if code, _ := createRequest(t, env, h, map[string]any{"command": c}); code != http.StatusForbidden {
			t.Fatalf("status %d, want 403", code)
		}
	}
	if got := len(refusalRefusals(t, env.auditFile)); got != 3 {
		t.Fatalf("refusal events = %d, want 3 (one per target)", got)
	}
	// The same target twice more: left out, but counted.
	for i := 0; i < 2; i++ {
		createRequest(t, env, h, map[string]any{"command": "echo one"})
	}
	if got := len(refusalRefusals(t, env.auditFile)); got != 3 {
		t.Fatalf("refusal events = %d after repeats, want 3", got)
	}
	env.srv.SetNow(func() time.Time { return now.Add(2 * time.Minute) })
	env.srv.FlushRefusalWindowsForTest()
	raw, _ := os.ReadFile(env.auditFile)
	evs := decodeAuditLines(t, raw)
	sum := eventsNamed(evs, "refusals_coalesced")
	if len(sum) != 1 {
		t.Fatalf("summaries = %d, want 1: %v", len(sum), sum)
	}
	if sum[0]["count"] != float64(2) || sum[0]["error"] != "no_matching_rule" || sum[0]["command"] != "echo one" || sum[0]["agent"] != "assistant" {
		t.Errorf("summary = %v, want count 2, no_matching_rule, echo one, assistant", sum[0])
	}
	// A second flush writes nothing more.
	env.srv.FlushRefusalWindowsForTest()
	raw, _ = os.ReadFile(env.auditFile)
	if n := len(eventsNamed(decodeAuditLines(t, raw), "refusals_coalesced")); n != 1 {
		t.Errorf("summaries after a second flush = %d, want 1", n)
	}
}

// L1: an unknown host is audited (it was an unaudited oracle).
func TestUnknownHostRefusalAudited(t *testing.T) {
	t.Parallel()
	env := refusalServer(t, refusalPolicyNoRule)
	h := env.srv.Routes()
	code, out := createRequest(t, env, h, map[string]any{"host": "nohost"})
	if code != http.StatusBadRequest || out["error"] != "unknown_host" {
		t.Fatalf("%d %v, want 400 unknown_host", code, out)
	}
	evs := refusalRefusals(t, env.auditFile)
	if len(evs) != 1 || evs[0]["error"] != "unknown_host" || evs[0]["host"] != "nohost" || evs[0]["agent"] != "assistant" {
		t.Fatalf("events = %v, want one unknown_host for nohost", evs)
	}
}

// L2: a failed agent token is audited with the client address, coalesced,
// and the token is never written.
func TestFailedBearerAuditedAndCounted(t *testing.T) {
	t.Parallel()
	env := refusalServer(t, refusalPolicyNoRule)
	h := env.srv.Routes()
	now := time.Now()
	env.srv.SetNow(func() time.Time { return now })
	const secret = "not-a-real-token-4711"
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest("POST", "/api/requests", strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer "+secret)
		req.RemoteAddr = "192.0.2.77:4000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 401 {
			t.Fatalf("status %d, want 401", rec.Code)
		}
	}
	env.srv.SetNow(func() time.Time { return now.Add(2 * time.Minute) })
	env.srv.FlushRefusalWindowsForTest()
	raw, _ := os.ReadFile(env.auditFile)
	if strings.Contains(string(raw), secret) {
		t.Fatal("the token is in the audit file")
	}
	evs := decodeAuditLines(t, raw)
	failed := eventsNamed(evs, "auth_failed")
	if len(failed) != 1 || failed[0]["ip"] != "192.0.2.77" {
		t.Fatalf("auth_failed = %v, want one event with the address", failed)
	}
	sum := eventsNamed(evs, "refusals_coalesced")
	if len(sum) != 1 || sum[0]["count"] != float64(2) || sum[0]["reason"] != "auth_failed" {
		t.Fatalf("summary = %v, want count 2 for auth_failed", sum)
	}
}

// L2: a refused agent decision is audited.
func TestAgentDecisionRefusalAudited(t *testing.T) {
	env := newAgentDecisionEnv(t, "")
	id, grantBytes := env.createRequest(t, "assistant-token", "deploy")
	digest := sha256.Sum256(grantBytes)
	sig := signDecision(t, env.edPriv, "approve", digest[:])
	if code, out := env.postDecision(t, "assistant-token", id, "approve", sig); code != 403 || out["error"] != "self_approval" {
		t.Fatalf("%d %v, want 403 self_approval", code, out)
	}
	if code, out := env.postDecision(t, "stranger-token", id, "approve", sig); code != 403 || out["error"] != "not_an_approver" {
		t.Fatalf("%d %v, want 403 not_an_approver", code, out)
	}
	got := map[string]string{}
	for _, ev := range eventsNamed(env.auditEvents(t), "agent_decision_refused") {
		got[ev["agent"].(string)] = ev["error"].(string)
		if ev["id"] != id {
			t.Errorf("event id = %v, want %s", ev["id"], id)
		}
	}
	if got["assistant"] != "self_approval" || got["stranger"] != "not_an_approver" {
		t.Fatalf("refusals = %v, want assistant self_approval and stranger not_an_approver", got)
	}
}

const legacyHardenedPolicy = `group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "no-rm" {
  decision = "deny"
  agents   = ["*"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["rm *"]
  }
}

rule "star" {
  decision = "allow"
  agents   = ["*"]
  ssh {
    hosts    = ["web1"]
    logins   = ["readonly"]
    commands = ["*"]
  }
  max_ttl = "10m"
}
`

// M3 and L1: a request with "*" in a verb or a resource is refused
// bad_request (and audited), and an unknown cluster is audited.
func TestK8sStarAndUnknownClusterRefusedAndAudited(t *testing.T) {
	t.Parallel()
	env := setupK8sServerWithPolicy(t, t.TempDir(), refusalPolicyNoRule)
	h := env.h
	for _, rules := range [][]map[string]any{
		{{"resource": "pods", "verbs": []string{"*"}, "names": []string{"web-7d9f"}}},
		{{"resource": "*", "verbs": []string{"get"}}},
	} {
		code, out := refusalPost(t, h, env.token, "/api/k8s/requests", k8sBody(map[string]any{"rules": rules}))
		if code != http.StatusBadRequest || out["error"] != "bad_request" {
			t.Fatalf("%v: %d %v, want 400 bad_request", rules, code, out)
		}
	}
	code, out := refusalPost(t, h, env.token, "/api/k8s/requests", k8sBody(map[string]any{"cluster": "nowhere"}))
	if code != http.StatusBadRequest && code != http.StatusNotFound || out["error"] != "unknown_cluster" {
		t.Fatalf("unknown cluster: %d %v", code, out)
	}
	got := map[string]bool{}
	for _, ev := range refusalRefusals(t, filepath.Join(env.dir, "audit.jsonl")) {
		got[ev["error"].(string)] = true
	}
	if !got["bad_request"] || !got["unknown_cluster"] {
		t.Fatalf("audited codes = %v, want bad_request and unknown_cluster", got)
	}
}

func badBearer(h http.Handler, remote string) int {
	req := httptest.NewRequest("POST", "/api/requests", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer not-a-token")
	req.RemoteAddr = remote
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

// N1: a failed token is keyed by the IPv6 /64, so rotating inside one /64
// opens one window; the rest is counted.
func TestAuthFailedKeyedByIPv6Prefix(t *testing.T) {
	t.Parallel()
	env := refusalServer(t, refusalPolicyNoRule)
	h := env.srv.Routes()
	now := time.Now()
	env.srv.SetNow(func() time.Time { return now })
	for i := 0; i < 5; i++ {
		badBearer(h, fmt.Sprintf("[2001:db8:7:7::%x]:4000", i+1))
	}
	badBearer(h, "[2001:db8:7:8::1]:4000") // another /64
	env.srv.SetNow(func() time.Time { return now.Add(2 * time.Minute) })
	env.srv.FlushRefusalWindowsForTest()
	raw, _ := os.ReadFile(env.auditFile)
	evs := decodeAuditLines(t, raw)
	if n := len(eventsNamed(evs, "auth_failed")); n != 2 {
		t.Errorf("auth_failed events = %d, want 2 (one per /64)", n)
	}
	sum := eventsNamed(evs, "refusals_coalesced")
	if len(sum) != 1 || sum[0]["count"] != float64(4) {
		t.Errorf("summary = %v, want one with count 4", sum)
	}
}

// N1: at most 60 new auth_failed windows a minute; the rest go into one
// global bucket whose summary has the right count and no address.
func TestAuthFailedGlobalCap(t *testing.T) {
	t.Parallel()
	env := refusalServer(t, refusalPolicyNoRule)
	h := env.srv.Routes()
	now := time.Now()
	env.srv.SetNow(func() time.Time { return now })
	for i := 0; i < 75; i++ {
		badBearer(h, fmt.Sprintf("10.20.%d.%d:4000", i/200, i%200+1))
	}
	env.srv.SetNow(func() time.Time { return now.Add(2 * time.Minute) })
	env.srv.FlushRefusalWindowsForTest()
	raw, _ := os.ReadFile(env.auditFile)
	evs := decodeAuditLines(t, raw)
	if n := len(eventsNamed(evs, "auth_failed")); n != 60 {
		t.Errorf("auth_failed events = %d, want 60", n)
	}
	sum := eventsNamed(evs, "refusals_coalesced")
	if len(sum) != 1 || sum[0]["count"] != float64(15) || sum[0]["ip"] != nil {
		t.Errorf("summary = %v, want one global summary with count 15 and no ip", sum)
	}
}

// N6: over the cap of live keys, an agent's refusals go into one overflow
// bucket: nothing is dropped, and the summary carries no target of its own.
func TestRefusalOverflowBucketIsCountedAndHasNoTarget(t *testing.T) {
	t.Parallel()
	env := refusalServer(t, refusalPolicyNoRule)
	now := time.Now()
	env.srv.SetNow(func() time.Time { return now })
	env.srv.SetRefusalCapForTest(5)
	for i := 0; i < 12; i++ {
		env.srv.AuditRefusalForTest(server.AuditEvent{
			Event: server.AuditEventRefused, Agent: "assistant", AgentInst: "inst1", Kind: "ssh",
			Host: "web1", Login: "deploy", Command: fmt.Sprintf("echo %d", i), Error: ptrString("no_matching_rule"),
		}, "no_matching_rule")
	}
	if n := len(refusalRefusals(t, env.auditFile)); n != 5 {
		t.Fatalf("refusal events = %d, want 5 (the cap)", n)
	}
	env.srv.SetNow(func() time.Time { return now.Add(2 * time.Minute) })
	env.srv.FlushRefusalWindowsForTest()
	raw, _ := os.ReadFile(env.auditFile)
	sum := eventsNamed(decodeAuditLines(t, raw), "refusals_coalesced")
	if len(sum) != 1 {
		t.Fatalf("summaries = %v, want the overflow bucket's one", sum)
	}
	if sum[0]["count"] != float64(7) || sum[0]["agent"] != "assistant" || sum[0]["error"] != "no_matching_rule" {
		t.Errorf("summary = %v, want count 7 for assistant", sum[0])
	}
	if sum[0]["command"] != "" || sum[0]["host"] != "" {
		t.Errorf("summary = %v: an overflow bucket must not carry the first refusal's target", sum[0])
	}
}

func ptrString(s string) *string { return &s }

// N1: a failed token goes to a webhook only when its events list names it.
func TestAuthFailedNotInDefaultWebhookEvents(t *testing.T) {
	env := setupHookEnv(t, hookOpts{hooks: []hookHook{{name: "all"}, {name: "opt", events: []string{"auth_failed"}}}})
	if code := badBearer(env.h, "192.0.2.50:4000"); code != 401 {
		t.Fatalf("status %d", code)
	}
	env.receivers["opt"].waitEvent(t, "auth_failed")
	// Something that every hook gets, to be sure the "all" queue has been served.
	if code, out := env.sshRequest(t, "assistant", nil); code != 201 && code != 403 {
		t.Fatalf("request: %d %v", code, out)
	}
	env.receivers["all"].waitEvent(t, "requested")
	for _, n := range env.receivers["all"].eventNames(t) {
		if n == "auth_failed" {
			t.Fatal("the default webhook got auth_failed")
		}
	}
}
