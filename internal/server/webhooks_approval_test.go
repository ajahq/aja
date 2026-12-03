package server_test

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"github.com/ajahq/aja/internal/server"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// The approval summary of a pending request in the "requested"
// webhook, the X-Aja-Event-Id header and the approver_agents filter of a
// hook.
//
// The webhook is only a nudge: it tells an approver agent which request
// needs a decision, who may decide it and where to load it. The decision
// itself is signed over aja's digest (the existing HTTP flow), so a forged
// or replayed webhook can never cause an approval.

// ---------------------------------------------------------------------------
// The webhook receiver.

// hookDelivery is one delivery the receiver saw.
type hookDelivery struct {
	headers http.Header
	body    []byte
}

// hookReceiver is a webhook receiver that records every delivery. It
// answers 500 for the first failFirst deliveries of each event and 200
// afterwards, so the retry path (which must carry the same event id) can be
// tested.
type hookReceiver struct {
	mu         sync.Mutex
	deliveries []hookDelivery
	seen       map[string]int // the event id -> the number of deliveries
	failFirst  int
}

// handler returns the HTTP handler of the receiver.
func (r *hookReceiver) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		id := req.Header.Get("X-Aja-Event-Id")
		r.mu.Lock()
		r.seen[id]++
		n := r.seen[id]
		r.deliveries = append(r.deliveries, hookDelivery{headers: req.Header.Clone(), body: body})
		r.mu.Unlock()
		if n <= r.failFirst {
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(200)
	}
}

// count returns the number of deliveries so far.
func (r *hookReceiver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.deliveries)
}

// all returns the deliveries so far.
func (r *hookReceiver) all() []hookDelivery {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]hookDelivery, len(r.deliveries))
	copy(out, r.deliveries)
	return out
}

// waitEvent waits for the delivery of an event with the given name and
// returns it.
func (r *hookReceiver) waitEvent(t *testing.T, name string) hookDelivery {
	t.Helper()
	return r.waitEventN(t, name, 1)
}

// waitEventN waits for the n-th delivery of an event with the given name
// (n = 1: the first one) and returns it.
func (r *hookReceiver) waitEventN(t *testing.T, name string, n int) hookDelivery {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		count := 0
		for _, d := range r.all() {
			var ev map[string]any
			if err := json.Unmarshal(d.body, &ev); err != nil {
				t.Fatalf("bad webhook body %q: %v", d.body, err)
			}
			if ev["event"] != name {
				continue
			}
			count++
			if count == n {
				return d
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %q event (number %d) delivered within 20s", name, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// eventNames returns the names of the events delivered so far.
func (r *hookReceiver) eventNames(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, d := range r.all() {
		var ev map[string]any
		if err := json.Unmarshal(d.body, &ev); err != nil {
			t.Fatalf("bad webhook body %q: %v", d.body, err)
		}
		name, _ := ev["event"].(string)
		if name == "key_generated" || name == "ca_pinned" || name == "saml_pinned" {
			continue // start-up event, not part of the flow under test
		}
		out = append(out, name)
	}
	return out
}

// decodeEvent decodes a delivery body into an audit event map.
func decodeEvent(t *testing.T, d hookDelivery) map[string]any {
	t.Helper()
	var ev map[string]any
	if err := json.Unmarshal(d.body, &ev); err != nil {
		t.Fatalf("bad webhook body %q: %v", d.body, err)
	}
	return ev
}

// ---------------------------------------------------------------------------
// The test server.

// hookHook is one webhook of the test server.
type hookHook struct {
	name           string
	approverAgents []string
	failFirst      int
	events         []string // the events list of the hook (empty: the default events)
}

// hookOpts are the options of the test server.
type hookOpts struct {
	// policyText is the policy file contents (empty: the default
	// hookPolicy).
	policyText string
	// hooks are the webhooks of the server.
	hooks []hookHook
	// clusterMode is the mode of the K8s cluster ("direct" or "operator");
	// empty: no cluster at all.
	clusterMode string
}

// hookEnv is the test environment: the server, the agent tokens and
// the webhook receivers.
type hookEnv struct {
	srv       *server.Server
	h         http.Handler
	tokens    map[string]string // the agent name -> its bearer token
	agentPub  string            // the authorized-key line of the requesting agent
	receivers map[string]*hookReceiver
}

// hookPolicy is the policy of the tests: the group "reviewers" holds
// the two agents that may decide the requests (the requesting agent is one of
// them: it may never decide its own request) and the group "ops" holds the
// people.
const hookPolicy = `group "reviewers" {
  members = ["gracie"]
  agents  = ["assistant", "reviewer"]
}

group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy", "readonly"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["reviewers"]
  approvals = 1
}
`

// hookPolicyAllowDeny is the policy of the auto-approval and refusal tests:
// it adds a pre-approved rule (a narrow allow rule) and a deny rule.
const hookPolicyAllowDeny = hookPolicy + `
rule "web-status" {
  decision = "allow"
  agents   = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["readonly"]
    commands = ["echo hello"]
  }
  max_ttl = "15m"
}

rule "never-rm" {
  decision = "deny"
  agents   = ["*"]
  ssh {
    hosts  = ["web2"]
    logins = ["deploy"]
  }
}
`

// hookK8sPolicy is the policy of the K8s tests: the group "reviewers" holds
// the agent "reviewer", so a direct-mode request would name it as an approver.
const hookK8sPolicy = `group "reviewers" {
  members = ["gracie"]
  agents  = ["assistant", "reviewer"]
}

group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "lab-pods" {
  agents = ["*"]
  k8s {
    cluster    = "prod"
    namespaces = ["aja-lab"]
    resources  = ["pods", "pods/log"]
    verbs      = ["get", "list", "delete"]
  }
  max_ttl   = "1h"
  approvers = ["reviewers"]
  approvals = 1
}
`

// setupHookEnv builds the test server: three agents (all with an
// approver key), a policy and the given webhooks.
func setupHookEnv(t *testing.T, opts hookOpts) *hookEnv {
	t.Helper()
	dir := t.TempDir()

	// The CA key.
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeOpenSSHKey(caPriv, filepath.Join(dir, "ca_ed25519")); err != nil {
		t.Fatal(err)
	}

	// The public key of the requesting agent.
	agentPubLine, _ := newAgentKey(t)

	// The host key.
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromSigner(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	hostKeyLine := string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))

	// An approver key for every agent.
	approverKey := func() string {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromSigner(priv)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	}

	tokens := map[string]string{
		"assistant": "assistant-token",
		"reviewer":  "reviewer-token",
		"bystander": "bystander-token",
	}
	agents := map[string]any{}
	for name, tok := range tokens {
		agents[name] = map[string]any{
			"token_sha256": sha256Hex(tok),
			"approver_key": approverKey(),
		}
	}

	cfg := map[string]any{
		"listen":        "127.0.0.1:0",
		"public_url":    testOrigin,
		"rp_id":         testRPID,
		"ca_key_file":   filepath.Join(dir, "ca_ed25519"),
		"passkeys_file": filepath.Join(dir, "passkeys.json"),
		"audit_file":    filepath.Join(dir, "audit.jsonl"),
		"state_file":    filepath.Join(dir, "state.json"),
		"agents":        agents,
		"hosts": map[string]any{
			"web1": map[string]any{
				"address":   "192.0.2.10:22",
				"host_keys": []string{hostKeyLine},
				"logins":    []string{"deploy", "readonly"},
			},
			"web2": map[string]any{
				"address":   "192.0.2.11:22",
				"host_keys": []string{hostKeyLine},
				"logins":    []string{"deploy", "readonly"},
			},
		},
		"policy": map[string]any{
			"max_ttl_seconds":                   3600,
			"max_open_requests_per_agent":       0,
			"max_requests_per_minute_per_agent": 0,
			"approval_window_seconds":           600,
			"k8s_max_ttl_seconds":               3600,
		},
	}

	// The policy file.
	histDir := filepath.Join(dir, "policy-history")
	if err := os.MkdirAll(histDir, 0700); err != nil {
		t.Fatal(err)
	}
	policyText := opts.policyText
	if policyText == "" {
		policyText = hookPolicy
	}
	policyPath := filepath.Join(dir, "policy.aja")
	if err := os.WriteFile(policyPath, []byte(policyText), 0600); err != nil {
		t.Fatal(err)
	}
	cfg["policy_file"] = policyPath
	cfg["policy_history_dir"] = histDir
	cfg["bootstrap_person"] = "gracie"

	// The webhooks.
	receivers := map[string]*hookReceiver{}
	var hooks []any
	for _, hk := range opts.hooks {
		recv := &hookReceiver{seen: map[string]int{}, failFirst: hk.failFirst}
		srv := httptest.NewServer(recv.handler())
		t.Cleanup(srv.Close)
		secret := filepath.Join(dir, "secret-"+hk.name)
		if err := os.WriteFile(secret, []byte("s3cr3t-"+hk.name+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		hook := map[string]any{
			"name":        hk.name,
			"url":         srv.URL,
			"format":      "json",
			"secret_file": secret,
			"insecure":    true,
		}
		if len(hk.approverAgents) > 0 {
			hook["approver_agents"] = hk.approverAgents
		}
		if len(hk.events) > 0 {
			hook["events"] = hk.events
		}
		hooks = append(hooks, hook)
		receivers[hk.name] = recv
	}
	if len(hooks) > 0 {
		cfg["webhooks"] = hooks
	}

	// The K8s cluster.
	if opts.clusterMode != "" {
		https := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		t.Cleanup(https.Close)
		caPath := filepath.Join(dir, "cluster-ca.crt")
		if err := os.WriteFile(caPath, pemEncodeCert(https.Certificate().Raw), 0600); err != nil {
			t.Fatal(err)
		}
		tokenFile := filepath.Join(dir, "secrets", "targets", "issuer-token") // a token is a file of the targets directory
		_ = os.MkdirAll(filepath.Dir(tokenFile), 0700)
		if err := os.WriteFile(tokenFile, []byte("issuer-token-secret\n"), 0600); err != nil {
			t.Fatal(err)
		}
		cfg["clusters"] = map[string]any{
			"prod": map[string]any{
				"api_server":         "https://127.0.0.1:6443",
				"ca_file":            caPath,
				"token_file":         tokenFile,
				"identity_namespace": "aja-identities",
				"mode":               opts.clusterMode,
				"namespaces": map[string]any{
					"aja-lab": map[string]any{
						"resources": map[string]any{
							"pods":     []string{"get", "list", "delete", "watch", "patch"},
							"pods/log": []string{"get", "list", "delete", "watch", "patch"},
						},
					},
				},
			},
		}
	}

	cfgRaw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "poc.json")
	if err := os.WriteFile(cfgPath, cfgRaw, 0600); err != nil {
		t.Fatal(err)
	}
	s := mustServer(t, cfgPath)
	// Stop the server (and with it the webhook dispatcher) before the
	// receivers are closed, so no delivery is in flight when the test ends.
	t.Cleanup(s.Stop)
	return &hookEnv{
		srv:       s,
		h:         s.Routes(),
		tokens:    tokens,
		agentPub:  agentPubLine,
		receivers: receivers,
	}
}

// post posts a JSON body with the bearer token of the agent and returns the
// status code and the decoded body.
func (e *hookEnv) post(t *testing.T, method, path, agent string, body any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
	if agent != "" {
		req.Header.Set("Authorization", "Bearer "+e.tokens[agent])
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// sshRequest posts an SSH request as the given agent and returns the status
// code and the decoded body.
func (e *hookEnv) sshRequest(t *testing.T, agent string, opts map[string]any) (int, map[string]any) {
	t.Helper()
	body := map[string]any{
		"host":        "web1",
		"login":       "deploy",
		"public_key":  e.agentPub,
		"ttl_seconds": 600,
		"command":     "echo hello",
		"reason":      "testing",
	}
	for k, v := range opts {
		body[k] = v
	}
	return e.post(t, "POST", "/api/requests", agent, body)
}

// k8sRequest posts a K8s request as the given agent and returns the status
// code and the decoded body.
func (e *hookEnv) k8sRequest(t *testing.T, agent string, opts map[string]any) (int, map[string]any) {
	t.Helper()
	body := map[string]any{
		"cluster":   "prod",
		"namespace": "aja-lab",
		"rules": []map[string]any{
			{"resource": "pods", "verbs": []string{"delete"}, "names": []string{"web-7d9f"}},
		},
		"ttl_seconds":   1800,
		"reason":        "delete one pod",
		"recipient_key": base64.StdEncoding.EncodeToString(make([]byte, 32)),
	}
	for k, v := range opts {
		body[k] = v
	}
	return e.post(t, "POST", "/api/k8s/requests", agent, body)
}

// grantExpiry returns the approval expiry of the request, as the unix
// seconds the stored grant carries.
func (e *hookEnv) grantExpiry(t *testing.T, id string) int64 {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	var g map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &g); err != nil {
		t.Fatalf("bad grant %q: %v", rec.Body.String(), err)
	}
	exp, ok := g["approval_expires_at"].(float64)
	if !ok {
		t.Fatalf("grant has no approval_expires_at: %v", g)
	}
	return int64(exp)
}

// approvalOf returns the approval summary of a delivery.
func approvalOf(t *testing.T, d hookDelivery) map[string]any {
	t.Helper()
	ev := decodeEvent(t, d)
	ap, ok := ev["approval"].(map[string]any)
	if !ok {
		t.Fatalf("the webhook body has no approval summary: %v", ev)
	}
	return ap
}

// stringList reads a JSON array of strings.
func stringList(t *testing.T, v any) []string {
	t.Helper()
	raw, ok := v.([]any)
	if !ok {
		t.Fatalf("%v is not a JSON array", v)
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		s, ok := item.(string)
		if !ok {
			t.Fatalf("%v is not a JSON array of strings", v)
		}
		out = append(out, s)
	}
	return out
}

// ---------------------------------------------------------------------------
// The tests.

// TestWebhookRequestedWebhookCarriesApproval: the "requested"
// webhook of a pending SSH request carries the approval summary: the request
// id, the kind, the expiry, the approver groups, the agents that may decide
// it and the four absolute links.
func TestWebhookRequestedWebhookCarriesApproval(t *testing.T) {
	env := setupHookEnv(t, hookOpts{hooks: []hookHook{{name: "all"}}})
	code, out := env.sshRequest(t, "assistant", nil)
	if code != 201 {
		t.Fatalf("request: status = %d, want 201 (%v)", code, out)
	}
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatalf("request: no id in %v", out)
	}

	d := env.receivers["all"].waitEvent(t, "requested")
	ap := approvalOf(t, d)

	if ap["request_id"] != id {
		t.Errorf("approval.request_id = %v, want %q", ap["request_id"], id)
	}
	if ap["kind"] != "ssh" {
		t.Errorf("approval.kind = %v, want ssh", ap["kind"])
	}
	// The expiry is the approval expiry of the stored grant, in RFC 3339.
	wantExpiry := time.Unix(env.grantExpiry(t, id), 0).UTC().Format(time.RFC3339)
	if ap["expires_at"] != wantExpiry {
		t.Errorf("approval.expires_at = %v, want %q", ap["expires_at"], wantExpiry)
	}
	if _, err := time.Parse(time.RFC3339, ap["expires_at"].(string)); err != nil {
		t.Errorf("approval.expires_at %q is not RFC 3339: %v", ap["expires_at"], err)
	}
	groups := stringList(t, ap["approver_groups"])
	if len(groups) != 1 || groups[0] != "reviewers" {
		t.Errorf("approval.approver_groups = %v, want [reviewers]", groups)
	}
	// Only the agent that may decide the request is named: "assistant" is
	// the requesting agent and "bystander" is in no group.
	agents := stringList(t, ap["approver_agents"])
	if len(agents) != 1 || agents[0] != "reviewer" {
		t.Errorf("approval.approver_agents = %v, want [reviewer]", agents)
	}
	links, ok := ap["links"].(map[string]any)
	if !ok {
		t.Fatalf("approval has no links: %v", ap)
	}
	wantLinks := map[string]string{
		"request": testOrigin + "/api/requests/" + id,
		"pending": testOrigin + "/api/agent/pending",
		"decide":  testOrigin + "/api/requests/" + id + "/agent-decision",
		"page":    testOrigin + "/r/" + id,
	}
	for k, want := range wantLinks {
		if links[k] != want {
			t.Errorf("approval.links.%s = %v, want %q", k, links[k], want)
		}
	}
}

// TestWebhookRequestingAgentIsNeverAnApprover: the requesting
// agent never appears in the approver agents of its own request, even when it
// is in the approver group and has an approver key.
func TestWebhookRequestingAgentIsNeverAnApprover(t *testing.T) {
	env := setupHookEnv(t, hookOpts{hooks: []hookHook{{name: "all"}}})

	// The request of "assistant": the other agent of the group may decide
	// it, the requesting agent may not.
	code, out := env.sshRequest(t, "assistant", nil)
	if code != 201 {
		t.Fatalf("request: status = %d, want 201 (%v)", code, out)
	}
	ap := approvalOf(t, env.receivers["all"].waitEvent(t, "requested"))
	agents := stringList(t, ap["approver_agents"])
	for _, a := range agents {
		if a == "assistant" {
			t.Fatalf("the requesting agent is in its own approver_agents: %v", agents)
		}
	}
	if len(agents) != 1 || agents[0] != "reviewer" {
		t.Errorf("approval.approver_agents = %v, want [reviewer]", agents)
	}

	// The request of "reviewer": now "assistant" may decide it and
	// "reviewer" may not.
	code, out = env.sshRequest(t, "reviewer", nil)
	if code != 201 {
		t.Fatalf("second request: status = %d, want 201 (%v)", code, out)
	}
	ap = approvalOf(t, env.receivers["all"].waitEventN(t, "requested", 2))
	agents = stringList(t, ap["approver_agents"])
	for _, a := range agents {
		if a == "reviewer" {
			t.Fatalf("the requesting agent is in its own approver_agents: %v", agents)
		}
	}
	if len(agents) != 1 || agents[0] != "assistant" {
		t.Errorf("approval.approver_agents = %v, want [assistant]", agents)
	}
}

// TestWebhookOperatorModeK8sHasNoApproverAgents: an
// operator-mode K8s request carries the approval summary, but no agent may
// decide it (the server answers operator_needs_passkey), so the list of the
// approver agents is empty.
func TestWebhookOperatorModeK8sHasNoApproverAgents(t *testing.T) {
	env := setupHookEnv(t, hookOpts{
		policyText:  hookK8sPolicy,
		hooks:       []hookHook{{name: "all"}},
		clusterMode: "operator",
	})
	code, out := env.k8sRequest(t, "assistant", nil)
	if code != 201 {
		t.Fatalf("k8s request: status = %d, want 201 (%v)", code, out)
	}
	id, _ := out["id"].(string)

	d := env.receivers["all"].waitEvent(t, "requested")
	ap := approvalOf(t, d)
	if ap["kind"] != "k8s" {
		t.Errorf("approval.kind = %v, want k8s", ap["kind"])
	}
	if ap["request_id"] != id {
		t.Errorf("approval.request_id = %v, want %q", ap["request_id"], id)
	}
	agents := stringList(t, ap["approver_agents"])
	if len(agents) != 0 {
		t.Errorf("approval.approver_agents = %v, want empty (an operator-mode request is passkey-only)", agents)
	}
	// The groups and the links are still there.
	groups := stringList(t, ap["approver_groups"])
	if len(groups) != 1 || groups[0] != "reviewers" {
		t.Errorf("approval.approver_groups = %v, want [reviewers]", groups)
	}
	links, ok := ap["links"].(map[string]any)
	if !ok {
		t.Fatalf("approval has no links: %v", ap)
	}
	if links["decide"] != testOrigin+"/api/requests/"+id+"/agent-decision" {
		t.Errorf("approval.links.decide = %v, want the agent decision endpoint", links["decide"])
	}
}

// TestWebhookDirectModeK8sNamesItsApproverAgents: the agents
// that may decide a direct-mode K8s request are named in its approval
// summary (the same policy and the same group as the operator-mode test, so
// the empty list there is the operator mode and nothing else).
func TestWebhookDirectModeK8sNamesItsApproverAgents(t *testing.T) {
	env := setupHookEnv(t, hookOpts{
		policyText:  hookK8sPolicy,
		hooks:       []hookHook{{name: "all"}},
		clusterMode: "direct",
	})
	code, out := env.k8sRequest(t, "assistant", nil)
	if code != 201 {
		t.Fatalf("k8s request: status = %d, want 201 (%v)", code, out)
	}
	ap := approvalOf(t, env.receivers["all"].waitEvent(t, "requested"))
	agents := stringList(t, ap["approver_agents"])
	if len(agents) != 1 || agents[0] != "reviewer" {
		t.Errorf("approval.approver_agents = %v, want [reviewer]", agents)
	}
}

// TestWebhookAutoApprovedAndRefusedHaveNoApproval: a request
// that needs no approval (pre-approved by an allow rule) and a request the
// policy refused carry no approval summary.
func TestWebhookAutoApprovedAndRefusedHaveNoApproval(t *testing.T) {
	env := setupHookEnv(t, hookOpts{
		policyText: hookPolicyAllowDeny,
		hooks:      []hookHook{{name: "all"}},
	})

	// Pre-approved by the allow rule "web-status": the event is
	// "auto_approved" and carries no approval.
	code, out := env.sshRequest(t, "assistant", map[string]any{"login": "readonly"})
	if code != 201 {
		t.Fatalf("allowed request: status = %d, want 201 (%v)", code, out)
	}
	if out["state"] != "approved" {
		t.Fatalf("allowed request: state = %v, want approved", out["state"])
	}
	d := env.receivers["all"].waitEvent(t, "auto_approved")
	ev := decodeEvent(t, d)
	if _, ok := ev["approval"]; ok {
		t.Errorf("the auto_approved event carries an approval summary: %v", ev["approval"])
	}

	// Refused by the deny rule "never-rm": the event is "request_refused"
	// and carries no approval.
	code, out = env.sshRequest(t, "assistant", map[string]any{"host": "web2", "command": "rm -rf /"})
	if code != http.StatusForbidden {
		t.Fatalf("denied request: status = %d, want 403 (%v)", code, out)
	}
	d = env.receivers["all"].waitEvent(t, "request_refused")
	ev = decodeEvent(t, d)
	if _, ok := ev["approval"]; ok {
		t.Errorf("the request_refused event carries an approval summary: %v", ev["approval"])
	}
}

// TestWebhookEventIdIsUniqueAndStable: the X-Aja-Event-Id header
// is present on every delivery, it differs between two events and it is
// identical on every retry of the same delivery (the receiver answers 500
// once, then 200).
func TestWebhookEventIdIsUniqueAndStable(t *testing.T) {
	server.FastWebhookBackoffs(t)
	env := setupHookEnv(t, hookOpts{hooks: []hookHook{{name: "all", failFirst: 1}}})
	recv := env.receivers["all"]

	code, out := env.sshRequest(t, "assistant", nil)
	if code != 201 {
		t.Fatalf("request: status = %d, want 201 (%v)", code, out)
	}
	// The first delivery of the event is refused with a 500: the event is
	// retried, and the retry carries the same event id.
	deadline := time.Now().Add(20 * time.Second)
	var ids []string
	seen := 0
	for len(ids) < 2 {
		all := recv.all()
		for ; seen < len(all); seen++ {
			id := all[seen].headers.Get("X-Aja-Event-Id")
			if id == "" {
				t.Fatal("the delivery has no X-Aja-Event-Id header")
			}
			ids = append(ids, id)
		}
		if len(ids) < 2 {
			if time.Now().After(deadline) {
				t.Fatalf("no retry within 20s (deliveries: %d)", recv.count())
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	if ids[0] != ids[1] {
		t.Errorf("the retry of the same event has another id: %q then %q", ids[0], ids[1])
	}

	// A second event has another id.
	code, out = env.sshRequest(t, "reviewer", nil)
	if code != 201 {
		t.Fatalf("second request: status = %d, want 201 (%v)", code, out)
	}
	other := ""
	deadline = time.Now().Add(20 * time.Second)
	for other == "" {
		for _, d := range recv.all() {
			id := d.headers.Get("X-Aja-Event-Id")
			if id != "" && id != ids[0] {
				other = id
				break
			}
		}
		if other == "" {
			if time.Now().After(deadline) {
				t.Fatalf("no second event id within 15s")
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	if other == ids[0] {
		t.Errorf("two events have the same id: %q", other)
	}
}

// TestWebhookSignatureStillVerifies: the signature of the json
// format is unchanged: HMAC-SHA256 over the timestamp and the body with the
// secret of the hook.
func TestWebhookSignatureStillVerifies(t *testing.T) {
	env := setupHookEnv(t, hookOpts{hooks: []hookHook{{name: "all"}}})
	code, out := env.sshRequest(t, "assistant", nil)
	if code != 201 {
		t.Fatalf("request: status = %d, want 201 (%v)", code, out)
	}
	d := env.receivers["all"].waitEvent(t, "requested")
	ts := d.headers.Get("X-Aja-Timestamp")
	if ts == "" {
		t.Fatal("the delivery has no X-Aja-Timestamp header")
	}
	sig := d.headers.Get("X-Aja-Signature")
	if !strings.HasPrefix(sig, "sha256=") {
		t.Fatalf("X-Aja-Signature %q does not start with sha256=", sig)
	}
	mac := hmac.New(sha256.New, []byte("s3cr3t-all"))
	mac.Write([]byte(ts + "." + string(d.body)))
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if sig != want {
		t.Errorf("X-Aja-Signature = %q, want %q", sig, want)
	}
}

// TestWebhookApproverAgentsFilter: a hook with approver_agents
// gets the "requested" event only when one of its agents may decide the
// request; the other event types are not affected by the filter.
func TestWebhookApproverAgentsFilter(t *testing.T) {
	env := setupHookEnv(t, hookOpts{
		policyText: hookPolicyAllowDeny,
		hooks: []hookHook{
			{name: "reviewer-hook", approverAgents: []string{"reviewer"}},
			{name: "bystander-hook", approverAgents: []string{"bystander"}},
		},
	})
	reviewerHook := env.receivers["reviewer-hook"]
	bystanderHook := env.receivers["bystander-hook"]

	// The request of "assistant": only "reviewer" may decide it.
	code, out := env.sshRequest(t, "assistant", nil)
	if code != 201 {
		t.Fatalf("request: status = %d, want 201 (%v)", code, out)
	}
	reviewerHook.waitEvent(t, "requested")

	// A refused request (another event type): both hooks get it.
	code, out = env.sshRequest(t, "assistant", map[string]any{"host": "web2", "command": "rm -rf /"})
	if code != http.StatusForbidden {
		t.Fatalf("denied request: status = %d, want 403 (%v)", code, out)
	}
	reviewerHook.waitEvent(t, "request_refused")
	bystanderHook.waitEvent(t, "request_refused")

	// The hook of the agent that may not decide the request never got the
	// "requested" event (it would have been delivered before the refusal).
	for _, name := range bystanderHook.eventNames(t) {
		if name == "requested" {
			t.Fatalf("the hook of the agent that may not decide the request got the requested event: %v",
				bystanderHook.eventNames(t))
		}
	}
	// The hook of the agent that may decide the request got both events.
	names := reviewerHook.eventNames(t)
	if len(names) != 2 || names[0] != "requested" || names[1] != "request_refused" {
		t.Errorf("the reviewer hook got %v, want [requested request_refused]", names)
	}
}
