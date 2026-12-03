package server_test

// Operator-mode cluster tests: grant format 3, recipient_key
// handling, pre-approval/standing approvals off, agent decisions refused,
// stored assertions surviving a restart.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/passkey/softkey"

	"golang.org/x/crypto/ssh"
)

// opRecipientKey is the standard-base64 encoding of 32 zero bytes (a valid
// X25519 public key for the tests).
const opRecipientKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

// setupOperatorK8sServer builds a K8s test server where the configured
// cluster is in operator mode, with policyText (empty: the default test
// policy). It returns the env, the soft passkey and the raw request body
// of a valid operator-mode request.
func setupOperatorK8sServer(t *testing.T, policyText string) *k8sTestEnv {
	t.Helper()
	dir := t.TempDir()

	fake := newFakeAPI()
	https := httptest.NewTLSServer(http.HandlerFunc(fake.handler))
	t.Cleanup(https.Close)
	pemBytes := pemEncodeCert(https.Certificate().Raw)
	caPath := filepath.Join(dir, "cluster-ca.crt")
	if err := os.WriteFile(caPath, pemBytes, 0600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "secrets", "targets", "issuer-token") // a token is a file of the targets directory
	_ = os.MkdirAll(filepath.Dir(tokenFile), 0700)
	if err := os.WriteFile(tokenFile, []byte(k8sIssuerTok+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	caPubRaw, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ssh.NewPublicKey(caPubRaw); err != nil {
		t.Fatal(err)
	}
	if err := writeOpenSSHKey(caPriv, filepath.Join(dir, "ca_ed25519")); err != nil {
		t.Fatal(err)
	}
	agentPubLine, _ := newAgentKey(t)

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromSigner(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	hostKeyLine := string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))

	token := "agent-token-k8s"
	cfg := map[string]any{
		"listen":        "127.0.0.1:0",
		"public_url":    testOrigin,
		"rp_id":         testRPID,
		"ca_key_file":   filepath.Join(dir, "ca_ed25519"),
		"passkeys_file": filepath.Join(dir, "passkeys.json"),
		"audit_file":    filepath.Join(dir, "audit.jsonl"),
		"state_file":    filepath.Join(dir, "state.json"),
		"agents": map[string]any{
			"assistant": map[string]any{"token_sha256": sha256Hex(token)},
			"worker":    map[string]any{"token_sha256": sha256Hex("other-k8s")},
		},
		"hosts": map[string]any{
			"web1": map[string]any{
				"address":   "192.0.2.10:22",
				"host_keys": []string{hostKeyLine},
				"logins":    []string{"deploy"},
			},
		},
		"clusters": map[string]any{
			k8sCluster: map[string]any{
				"api_server":         https.URL,
				"ca_file":            caPath,
				"token_file":         tokenFile,
				"identity_namespace": k8sIdentityNS,
				"mode":               "operator",
				"namespaces": map[string]any{
					k8sTargetNS: map[string]any{
						"resources": map[string]any{
							"pods":             []string{"get", "list", "delete", "watch", "patch"},
							"pods/log":         []string{"get", "list", "delete", "watch", "patch"},
							"deployments.apps": []string{"get", "list", "delete", "watch", "patch"},
						},
					},
				},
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
	addPolicyConfig(t, cfg, dir, k8sCluster, policyText)
	cfgRaw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "poc.json")
	if err := os.WriteFile(cfgPath, cfgRaw, 0600); err != nil {
		t.Fatal(err)
	}
	s := mustServer(t, cfgPath)
	h := s.Routes()

	env := &k8sTestEnv{
		srv:       s,
		fake:      fake,
		dir:       dir,
		apiServer: https.URL,
		caPEM:     pemBytes,
		h:         h,
		token:     token,
		sshPub:    agentPubLine,
	}
	te := &testEnv{srv: s, regToken: s.RegistrationToken(), token: token, agentPub: agentPubLine}
	env.reg = registerSoftPasskey(t, te, h, "op-cred-1-_-")
	return env
}

// opBody is a valid operator-mode K8s request body.
func opBody(overrides map[string]any) map[string]any {
	body := map[string]any{
		"cluster":       k8sCluster,
		"namespace":     k8sTargetNS,
		"rules":         []map[string]any{{"resource": "pods", "verbs": []string{"delete"}, "names": []string{"web-7d9f"}}},
		"ttl_seconds":   1800,
		"reason":        "delete one pod",
		"recipient_key": opRecipientKey,
	}
	for k, v := range overrides {
		body[k] = v
	}
	return body
}

// TestOperatorRecipientKeyErrors: for an
// operator-mode cluster recipient_key is required (missing or bad → 400
// bad_recipient_key). Direct-mode cluster: recipient_key is optional and
// ignored.
func TestOperatorRecipientKeyErrors(t *testing.T) {
	t.Parallel()
	// Operator-mode cluster.
	env := setupOperatorK8sServer(t, "")

	// Missing recipient_key → bad_recipient_key.
	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != 400 {
		t.Fatalf("missing key: status = %d, want 400 (%v)", code, out)
	}
	if out["error"] != "bad_recipient_key" {
		t.Fatalf("missing key: error = %v, want bad_recipient_key", out["error"])
	}

	// Bad recipient_key (16 zero bytes, not 32) → bad_recipient_key.
	short := base64.StdEncoding.EncodeToString(make([]byte, 16))
	code, out = env.k8sRequest(t, opBody(map[string]any{"recipient_key": short}), env.token)
	if code != 400 {
		t.Fatalf("short key: status = %d, want 400 (%v)", code, out)
	}
	if out["error"] != "bad_recipient_key" {
		t.Fatalf("short key: error = %v, want bad_recipient_key", out["error"])
	}

	// Bad recipient_key (non-base64 characters) → bad_recipient_key.
	code, out = env.k8sRequest(t, opBody(map[string]any{"recipient_key": "!!!not base64!!!"}), env.token)
	if code != 400 {
		t.Fatalf("bad b64: status = %d, want 400 (%v)", code, out)
	}
	if out["error"] != "bad_recipient_key" {
		t.Fatalf("bad b64: error = %v, want bad_recipient_key", out["error"])
	}

	// Valid 32-byte key: accepted (201, pending).
	code, out = env.k8sRequest(t, opBody(nil), env.token)
	if code != 201 {
		t.Fatalf("valid key: status = %d, want 201 (%v)", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("valid key: state = %v, want pending", out["state"])
	}

	// Direct-mode cluster: recipient_key is optional and ignored — a valid
	// 32-byte key is accepted (201, pending) and the stored grant carries no
	// recipient_key.
	env2 := setupK8sServer(t)
	code, out = env2.k8sRequest(t, opBody(nil), env2.token)
	if code != 201 {
		t.Fatalf("direct+key: status = %d, want 201 (%v)", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("direct+key: state = %v, want pending", out["state"])
	}
	directID, _ := out["id"].(string)
	gb := k8sGrantBytes(t, env2, env2.h, directID)
	var g map[string]any
	if err := json.Unmarshal(gb, &g); err != nil {
		t.Fatal(err)
	}
	if _, ok := g["recipient_key"]; ok {
		t.Fatalf("direct+key: stored grant has recipient_key: %v", g)
	}
	// Direct-mode cluster: an invalid key → 400 bad_recipient_key.
	code, out = env2.k8sRequest(t, opBody(map[string]any{"recipient_key": "not-base64!"}), env2.token)
	if code != 400 {
		t.Fatalf("direct+badkey: status = %d, want 400 (%v)", code, out)
	}
	if out["error"] != "bad_recipient_key" {
		t.Fatalf("direct+badkey: error = %v, want bad_recipient_key", out["error"])
	}
	// Without the key, the direct request works as before.
	code, out = env2.k8sRequest(t, k8sBody(nil), env2.token)
	if code != 201 {
		t.Fatalf("direct no key: status = %d, want 201 (%v)", code, out)
	}
}

// TestOperatorGrantV3 (now v4): the grant document of an
// operator-mode request has version "aja/k8s-grant/4" and carries
// recipient_key, while a direct request keeps v2 exactly.
func TestOperatorGrantV3(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, "")
	h := env.h
	code, out := env.k8sRequest(t, opBody(nil), env.token)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	gb := k8sGrantBytes(t, env, h, id)
	var g map[string]any
	if err := json.Unmarshal(gb, &g); err != nil {
		t.Fatal(err)
	}
	if g["version"] != "aja/k8s-grant/4" {
		t.Fatalf("version = %v, want aja/k8s-grant/4", g["version"])
	}
	if g["recipient_key"] != opRecipientKey {
		t.Fatalf("recipient_key = %v, want %s", g["recipient_key"], opRecipientKey)
	}

	// Direct-mode request: v2, no recipient_key.
	env2 := setupK8sServer(t)
	code, out = env2.k8sRequest(t, k8sBody(nil), env2.token)
	if code != 201 {
		t.Fatalf("direct create: %d %v", code, out)
	}
	id2, _ := out["id"].(string)
	gb2 := k8sGrantBytes(t, env2, env2.h, id2)
	var g2 map[string]any
	if err := json.Unmarshal(gb2, &g2); err != nil {
		t.Fatal(err)
	}
	if g2["version"] != "aja-poc/k8s/2" {
		t.Fatalf("direct version = %v, want aja-poc/k8s/2", g2["version"])
	}
	if _, ok := g2["recipient_key"]; ok {
		t.Fatalf("direct grant has recipient_key: %v", g2)
	}
}

// TestOperatorModeInRequestJSON: the JSON the
// server returns for one request (GET /api/requests/{id}, loaded by
// request.js) carries "operator_mode": true for an operator-mode request
// and no operator_mode key for a direct-mode k8s request.
func TestOperatorModeInRequestJSON(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, "")
	code, out := env.k8sRequest(t, opBody(nil), env.token)
	if code != 201 {
		t.Fatalf("operator create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	code, out = env.getK8sStatus(t, id, env.token)
	if code != 200 {
		t.Fatalf("operator status: %d %v", code, out)
	}
	if _, ok := out["operator_mode"]; !ok {
		t.Fatalf("operator request JSON has no operator_mode key: %v", out)
	}
	if out["operator_mode"] != true {
		t.Fatalf("operator request JSON operator_mode = %v, want true", out["operator_mode"])
	}

	// Direct-mode k8s request: no operator_mode key at all.
	env2 := setupK8sServer(t)
	code, out = env2.k8sRequest(t, k8sBody(nil), env2.token)
	if code != 201 {
		t.Fatalf("direct create: %d %v", code, out)
	}
	id2, _ := out["id"].(string)
	code, out = env2.getK8sStatus(t, id2, env2.token)
	if code != 200 {
		t.Fatalf("direct status: %d %v", code, out)
	}
	if _, ok := out["operator_mode"]; ok {
		t.Fatalf("direct request JSON carries operator_mode: %v", out)
	}
}

// TestOperatorNoPreApproval: an allow rule and
// a standing approval do not apply on an operator-mode cluster. A request
// that an allow rule matches is refused; a standing approval is not created.
func TestOperatorNoPreApproval(t *testing.T) {
	t.Parallel()
	// 1. An allow rule that would pre-approve this exact request.
	env := setupOperatorK8sServer(t, k8sAllowPolicy)
	code, out := env.k8sRequest(t, opBody(map[string]any{
		"rules":       []map[string]any{{"resource": "pods", "verbs": []string{"watch"}, "names": []string{"web-7d9f"}}},
		"ttl_seconds": 600,
	}), env.token)
	// The request is refused at creation: a pending request with no
	// requirement could never be approved.
	if code != 403 || out["error"] != "allow_not_supported_in_operator_mode" {
		t.Fatalf("allow-rule request: %d %v, want 403 allow_not_supported_in_operator_mode", code, out)
	}
	if _, ok := out["id"]; ok {
		t.Fatalf("allow-rule request: a request was created: %v", out)
	}

	// 2. Operator-mode requests never create a standing approval:
	// approving with standing_seconds set is refused up front with
	// standing_not_supported, and the plain approval issues
	// normally with no standing stored, so an identical request is not
	// auto-approved.
	env2 := setupOperatorK8sServer(t, "")
	code, out = env2.k8sRequest(t, opBody(nil), env2.token)
	if code != 201 {
		t.Fatalf("standing base: %d %v", code, out)
	}
	baseID, _ := out["id"].(string)
	gb2 := k8sGrantBytes(t, env2, env2.h, baseID)
	d := sha256.Sum256(gb2)
	res := softkey.Assert(env2.reg.priv, env2.reg.spki, -8, env2.reg.credID,
		standingChallenge(t, d[:], 3600), testOrigin, testRPID, 0x05)
	body := map[string]any{
		"credential_id":      res.CredentialID,
		"client_data_json":   res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData,
		"signature":          res.Signature,
		"standing_seconds":   3600,
	}
	code, out = postJSON(t, env2.h, "POST", "/api/requests/"+baseID+"/approve", body)
	if code != 400 {
		t.Fatalf("standing approve: status = %d, want 400 (%v)", code, out)
	}
	if out["error"] != "standing_not_supported" {
		t.Fatalf("standing approve: error = %v, want standing_not_supported", out["error"])
	}
	// The plain approval (standing_seconds 0) then issues normally.
	body["standing_seconds"] = 0
	resPlain := softkey.Assert(env2.reg.priv, env2.reg.spki, -8, env2.reg.credID,
		d[:], testOrigin, testRPID, 0x05)
	body["credential_id"] = resPlain.CredentialID
	body["client_data_json"] = resPlain.ClientDataJSON
	body["authenticator_data"] = resPlain.AuthenticatorData
	body["signature"] = resPlain.Signature
	code, out = postJSON(t, env2.h, "POST", "/api/requests/"+baseID+"/approve", body)
	if code != 200 {
		t.Fatalf("plain approve: %d %v", code, out)
	}
	if _, ok := out["standing_id"]; ok {
		t.Fatalf("standing approve: standing_id present on an operator request: %v", out)
	}
	if _, ok := out["standing_limit"]; ok {
		t.Fatalf("standing approve: standing_limit present on an operator request: %v", out)
	}
	// An identical operator-mode request must NOT be auto-approved.
	code, out = env2.k8sRequest(t, opBody(nil), env2.token)
	if code != 201 {
		t.Fatalf("identical request: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("identical request: state = %v, want pending (standing approvals are off in operator mode)", out["state"])
	}
	if _, ok := out["standing_id"]; ok {
		t.Fatalf("identical request: response carries standing_id: %v", out)
	}
}

// opStateFileAssertions returns the stored assertions of the request with the
// given id in the server's state file.
func opStateFileAssertions(t *testing.T, stateFile, id string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Requests map[string]struct {
			Assertions []map[string]any `json:"assertions"`
		} `json:"requests"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	rec, ok := doc.Requests[id]
	if !ok {
		t.Fatalf("request %s not in state file", id)
	}
	return rec.Assertions
}

// TestOperatorRefusedApprovalStoresNoAssertion covers the review fix: an
// operator-mode approval that is refused (403 not_an_approver) must not store
// its assertion, and a second approval by the same person (409
// already_approved) must not store a second one.
func TestOperatorRefusedApprovalStoresNoAssertion(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, "")
	env.fake.tokenResp = tokenBody("OPERATOR-REFUSED-TOKEN", time.Now().Add(1800*time.Second))
	h := env.h
	code, out := env.k8sRequest(t, opBody(nil), env.token)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	gb := k8sGrantBytes(t, env, h, id)
	digest := sha256.Sum256(gb)
	e := &testEnv{srv: env.srv, regToken: env.srv.RegistrationToken(), token: env.token, agentPub: env.sshPub, bootstrapPasskey: env.reg}

	// (a) A person who is not an approver approves → 403, no assertion stored.
	eve := registerSoftPasskeyAs(t, e, h, "op-cred-eve-", "eve")
	eveCookie := signinSoftPasskey(t, e, h, eve)
	code, out = postJSONWithCookie(t, h, "POST", "/api/requests/"+id+"/approve", eveCookie, buildAssertionChallenge(t, eve, eve.credID, digest[:]))
	if code != 403 {
		t.Fatalf("non-approver approve: status = %d, want 403 (%v)", code, out)
	}
	if out["error"] != "not_an_approver" {
		t.Fatalf("non-approver approve: error = %v, want not_an_approver", out["error"])
	}
	if a := opStateFileAssertions(t, env.srv.StateFile(), id); len(a) != 0 {
		t.Fatalf("refused approval stored assertions: %v", a)
	}

	// (b) Approve twice: the first approval completes the request (issued),
	// the second is refused 409, and exactly one assertion is stored.
	gracieCookie := signinSoftPasskey(t, e, h, env.reg)
	code, out = postJSONWithCookie(t, h, "POST", "/api/requests/"+id+"/approve", gracieCookie, buildAssertionChallenge(t, env.reg, env.reg.credID, digest[:]))
	if code != 200 {
		t.Fatalf("first approve: %d %v", code, out)
	}
	// The request is fully approved now; a second decision is not pending
	// (the duplicate-person 409 only applies while the request is still
	// pending, e.g. with multiple requirements).
	if out["state"] != "approved" {
		t.Fatalf("first approve: state = %v, want approved", out["state"])
	}
	a := opStateFileAssertions(t, env.srv.StateFile(), id)
	if len(a) != 1 {
		t.Fatalf("assertions = %d, want exactly 1: %v", len(a), a)
	}

	// (c) A multi-requirement request, where the same person's second
	// approval while still pending is refused 409 already_approved: exactly
	// one assertion is stored.
	multiPolicy := `group "ops" {
  members = ["gracie", "alice"]
}

group "security" {
  members = ["gracie", "bob"]
}

settings {
  policy_approvers = ["ops", "security"]
  policy_approvals = 2
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts      = ["web1"]
    logins     = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops", "security"]
  approvals = 2
}

rule "lab-pods" {
  agents = ["*"]
  k8s {
    cluster    = "` + k8sCluster + `"
    namespaces = ["` + k8sTargetNS + `"]
    resources  = ["pods", "pods/log", "deployments.apps"]
    verbs      = ["get", "list", "delete", "watch", "patch"]
  }
  max_ttl   = "1h"
  approvers = ["ops", "security"]
  approvals = 2
}
`
	env2 := setupOperatorK8sServer(t, multiPolicy)
	code, out = env2.k8sRequest(t, opBody(nil), env2.token)
	if code != 201 {
		t.Fatalf("multi create: %d %v", code, out)
	}
	mid, _ := out["id"].(string)
	if out["state"] != "pending" {
		t.Fatalf("multi create: state = %v, want pending", out["state"])
	}
	gb2 := k8sGrantBytes(t, env2, env2.h, mid)
	digest2 := sha256.Sum256(gb2)
	e2 := &testEnv{srv: env2.srv, regToken: env2.srv.RegistrationToken(), token: env2.token, agentPub: env2.sshPub, bootstrapPasskey: env2.reg}
	gracieCookie2 := signinSoftPasskey(t, e2, env2.h, env2.reg)
	code, out = postJSONWithCookie(t, env2.h, "POST", "/api/requests/"+mid+"/approve", gracieCookie2, buildAssertionChallenge(t, env2.reg, env2.reg.credID, digest2[:]))
	if code != 200 || out["state"] != "pending" {
		t.Fatalf("multi first approve: %d %v, want 200 pending", code, out)
	}
	code, out = postJSONWithCookie(t, env2.h, "POST", "/api/requests/"+mid+"/approve", gracieCookie2, buildAssertionChallenge(t, env2.reg, env2.reg.credID, digest2[:]))
	if code != 409 {
		t.Fatalf("multi second approve: status = %d, want 409 (%v)", code, out)
	}
	if out["error"] != "already_approved" {
		t.Fatalf("multi second approve: error = %v, want already_approved", out["error"])
	}
	a = opStateFileAssertions(t, env2.srv.StateFile(), mid)
	if len(a) != 1 {
		t.Fatalf("multi assertions = %d, want exactly 1: %v", len(a), a)
	}
}

// TestOperatorNoStandingApproval: an operator-mode request is
// never approved with standing_seconds set — the server refuses up front
// with 400 standing_not_supported, records nothing, and the request stays
// pending; the same request then approved with standing_seconds 0 issues
// normally with no standing approval afterwards.
func TestOperatorNoStandingApproval(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, "")
	env.fake.tokenResp = tokenBody("OPERATOR-STANDING-TOKEN", time.Now().Add(1800*time.Second))
	h := env.h
	code, out := env.k8sRequest(t, opBody(nil), env.token)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	gb := k8sGrantBytes(t, env, h, id)
	digest := sha256.Sum256(gb)
	// 1. Approve with standing_seconds: 3600 and a valid standing
	// assertion: refused up front.
	body := buildAssertionChallenge(t, env.reg, env.reg.credID, standingChallenge(t, digest[:], 3600))
	body["standing_seconds"] = 3600
	code, out = postJSON(t, h, "POST", "/api/requests/"+id+"/approve", body)
	if code != 400 {
		t.Fatalf("standing approve: status = %d, want 400 (%v)", code, out)
	}
	if out["error"] != "standing_not_supported" {
		t.Fatalf("standing approve: error = %v, want standing_not_supported", out["error"])
	}
	// Nothing is recorded: no approval, no stored assertion, no audit
	// event; the request is still pending.
	a := opStateFileAssertions(t, env.srv.StateFile(), id)
	if len(a) != 0 {
		t.Fatalf("standing approve: stored assertions = %d, want 0: %v", len(a), a)
	}
	audit := auditRaw(t, env)
	for _, ev := range []string{"\"approved\"", "\"approval_recorded\""} {
		if strings.Contains(audit, ev) {
			t.Fatalf("standing approve: audit contains %s: %s", ev, audit)
		}
	}
	code, out = env.getK8sStatus(t, id, env.token)
	if code != 200 {
		t.Fatalf("status: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("standing approve: state = %v, want pending", out["state"])
	}
	// 2. The same request then approved with standing_seconds 0: approved
	// as today, issued normally, no standing fields.
	body = buildAssertionChallenge(t, env.reg, env.reg.credID, digest[:])
	code, out = postJSON(t, h, "POST", "/api/requests/"+id+"/approve", body)
	if code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}
	// Issued normally (approved, not k8s_error).
	if out["state"] != "approved" {
		t.Fatalf("approve: state = %v, want approved (%v)", out["state"], out)
	}
	// No standing approval was created: the response carries no standing
	// fields, and the state file has no standing approvals at all.
	if _, ok := out["standing_id"]; ok {
		t.Fatalf("approve: standing_id present on an operator request: %v", out)
	}
	if _, ok := out["standing_limit"]; ok {
		t.Fatalf("approve: standing_limit present on an operator request: %v", out)
	}
	raw, err := os.ReadFile(env.srv.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Standing []any `json:"standing"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Standing) != 0 {
		t.Fatalf("state file carries standing approvals after an operator approval: %v", doc.Standing)
	}
	// An identical operator-mode request is not auto-approved.
	code, out = env.k8sRequest(t, opBody(nil), env.token)
	if code != 201 {
		t.Fatalf("identical request: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("identical request: state = %v, want pending", out["state"])
	}
}

// TestOperatorAgentDecisionRefused: an agent
// decision on an operator-mode request is refused with 403
// operator_needs_passkey.
func TestOperatorAgentDecisionRefused(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, "")
	h := env.h
	code, out := env.k8sRequest(t, opBody(nil), env.token)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	if out["state"] != "pending" {
		t.Fatalf("state = %v, want pending", out["state"])
	}

	// A second agent (worker) tries to approve it via agent-decision with a
	// well-formed (but wrong) signature: it must be refused with
	// operator_needs_passkey before the signature is even verified.
	// The request is created by "assistant", so "worker" is a different
	// agent (not self-approval).
	_, sigPub, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromSigner(sigPub)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Sign(rand.Reader, []byte("unrelated"))
	if err != nil {
		t.Fatal(err)
	}
	sigRaw := ssh.Marshal(sig)
	body := map[string]any{"decision": "approve", "signature": base64.StdEncoding.EncodeToString(sigRaw)}
	code, out = postJSONWithToken(t, h, "POST", "/api/requests/"+id+"/agent-decision", "other-k8s", body)
	if code != 403 {
		t.Fatalf("agent decision: status = %d, want 403 (%v)", code, out)
	}
	if out["error"] != "operator_needs_passkey" {
		t.Fatalf("agent decision: error = %v, want operator_needs_passkey", out["error"])
	}

	// The request is still pending and can be approved by a human.
	code, out = env.getK8sStatus(t, id, env.token)
	if code != 200 || out["state"] != "pending" {
		t.Fatalf("after agent refusal: %d %v, want 200 pending", code, out)
	}
}

// TestOperatorAssertionStoredAndRestored: the
// exact assertion of the person who approved an operator-mode request is
// stored on the approval record and survives a restart; direct clusters
// store nothing new.
func TestOperatorAssertionStoredAndRestored(t *testing.T) {
	t.Parallel()
	env := setupOperatorK8sServer(t, "")
	h := env.h
	code, out := env.k8sRequest(t, opBody(nil), env.token)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	gb := k8sGrantBytes(t, env, h, id)
	d := sha256.Sum256(gb)
	res := softkey.Assert(env.reg.priv, env.reg.spki, -8, env.reg.credID, d[:], testOrigin, testRPID, 0x05)

	// Approve the request with the passkey.
	body := map[string]any{
		"credential_id":      res.CredentialID,
		"client_data_json":   res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData,
		"signature":          res.Signature,
	}
	code, out = postJSON(t, h, "POST", "/api/requests/"+id+"/approve", body)
	if code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}

	// The state file carries the exact assertion.
	raw, err := os.ReadFile(env.srv.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Requests map[string]struct {
			Assertions []struct {
				CredentialID      string `json:"credential_id"`
				ClientDataJSON    string `json:"client_data_json"`
				AuthenticatorData string `json:"authenticator_data"`
				Signature         string `json:"signature"`
			} `json:"assertions"`
		} `json:"requests"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	rec, ok := doc.Requests[id]
	if !ok {
		t.Fatalf("request %s not in state file", id)
	}
	if len(rec.Assertions) != 1 {
		t.Fatalf("assertions = %d, want 1", len(rec.Assertions))
	}
	a := rec.Assertions[0]
	if a.CredentialID != res.CredentialID {
		t.Errorf("credential_id = %q, want %q", a.CredentialID, res.CredentialID)
	}
	if a.ClientDataJSON != res.ClientDataJSON {
		t.Errorf("client_data_json = %q, want %q", a.ClientDataJSON, res.ClientDataJSON)
	}
	if a.AuthenticatorData != res.AuthenticatorData {
		t.Errorf("authenticator_data = %q, want %q", a.AuthenticatorData, res.AuthenticatorData)
	}
	if a.Signature != res.Signature {
		t.Errorf("signature = %q, want %q", a.Signature, res.Signature)
	}

	// Restart the server from the same files.
	cfgPath := filepath.Join(env.dir, "poc.json")
	s2 := mustServer(t, cfgPath)
	h2 := s2.Routes()

	// The request is still approved and its grant is the v3 document (the
	// non-pending grant needs the agent's bearer token).
	req := httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	req.Header.Set("Authorization", "Bearer "+env.token)
	rec2 := httptest.NewRecorder()
	h2.ServeHTTP(rec2, req)
	if rec2.Code != 200 {
		t.Fatalf("grant after restart: %d %s", rec2.Code, rec2.Body.String())
	}
	var g map[string]any
	_ = json.Unmarshal(rec2.Body.Bytes(), &g)
	if g["version"] != "aja/k8s-grant/4" {
		t.Fatalf("grant version after restart = %v, want aja/k8s-grant/4", g["version"])
	}

	// The state file still carries the exact assertion after the restart.
	raw2, err := os.ReadFile(s2.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw2), "credential_id") {
		t.Fatal("state file lost the assertion on restart")
	}
	var doc2 struct {
		Requests map[string]struct {
			Assertions []struct {
				CredentialID      string `json:"credential_id"`
				ClientDataJSON    string `json:"client_data_json"`
				AuthenticatorData string `json:"authenticator_data"`
				Signature         string `json:"signature"`
			} `json:"assertions"`
		} `json:"requests"`
	}
	if err := json.Unmarshal(raw2, &doc2); err != nil {
		t.Fatal(err)
	}
	rec2r, ok := doc2.Requests[id]
	if !ok {
		t.Fatalf("request %s not in restarted state file", id)
	}
	if len(rec2r.Assertions) != 1 {
		t.Fatalf("assertions after restart = %d, want 1", len(rec2r.Assertions))
	}
	if rec2r.Assertions[0].Signature != res.Signature || rec2r.Assertions[0].CredentialID != res.CredentialID {
		t.Fatalf("assertion changed on restart: %+v", rec2r.Assertions[0])
	}

	// Direct cluster: approving stores no assertion.
	env3 := setupK8sServer(t)
	code, out = env3.k8sRequest(t, k8sBody(nil), env3.token)
	if code != 201 {
		t.Fatalf("direct create: %d %v", code, out)
	}
	did, _ := out["id"].(string)
	if code, out = env3.approveK8s(t, did); code != 200 {
		t.Fatalf("direct approve: %d %v", code, out)
	}
	raw3, err := os.ReadFile(env3.srv.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	var doc3 struct {
		Requests map[string]struct {
			Assertions []any `json:"assertions"`
		} `json:"requests"`
	}
	if err := json.Unmarshal(raw3, &doc3); err != nil {
		t.Fatal(err)
	}
	if r, ok := doc3.Requests[did]; ok && r.Assertions != nil {
		t.Fatalf("direct cluster stored assertions: %v", r.Assertions)
	}
}

// postJSONWithToken posts a JSON body to path on h with a bearer token and
// returns the status and decoded body.
func postJSONWithToken(t *testing.T, h http.Handler, method, path, token string, body map[string]any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// TestOperatorConfigRejectsBadMode at the config
// level: clusters.<name>.mode must be "direct" (default) or "operator";
// anything else is a config error.
func TestOperatorConfigRejectsBadMode(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	caPubRaw, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ssh.NewPublicKey(caPubRaw); err != nil {
		t.Fatal(err)
	}
	if err := writeOpenSSHKey(caPriv, filepath.Join(dir, "ca_ed25519")); err != nil {
		t.Fatal(err)
	}
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromSigner(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	hostKeyLine := string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))
	tokenFile := filepath.Join(dir, "secrets", "targets", "issuer-token") // a token is a file of the targets directory
	_ = os.MkdirAll(filepath.Dir(tokenFile), 0700)
	if err := os.WriteFile(tokenFile, []byte("tok\n"), 0600); err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caPath, []byte("pem"), 0600); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(dir, "policy.aja")
	if err := os.WriteFile(policyPath, []byte("settings {\n  policy_approvers = [\"ops\"]\n  policy_approvals = 1\n}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "policy-history"), 0700); err != nil {
		t.Fatal(err)
	}
	token := "agent-token"
	cfg := map[string]any{
		"listen":             "127.0.0.1:0",
		"public_url":         testOrigin,
		"rp_id":              testRPID,
		"ca_key_file":        filepath.Join(dir, "ca_ed25519"),
		"passkeys_file":      filepath.Join(dir, "passkeys.json"),
		"audit_file":         filepath.Join(dir, "audit.jsonl"),
		"state_file":         filepath.Join(dir, "state.json"),
		"policy_file":        policyPath,
		"policy_history_dir": filepath.Join(dir, "policy-history"),
		"bootstrap_person":   "gracie",
		"agents": map[string]any{
			"assistant": map[string]any{"token_sha256": sha256Hex(token)},
		},
		"hosts": map[string]any{
			"web1": map[string]any{
				"address":   "192.0.2.10:22",
				"host_keys": []string{hostKeyLine},
				"logins":    []string{"deploy"},
			},
		},
		"clusters": map[string]any{
			"prod": map[string]any{
				"api_server":         "https://api.example.com:6443",
				"ca_file":            caPath,
				"token_file":         tokenFile,
				"identity_namespace": "aja-identities",
				"mode":               "bogus",
				"namespaces": map[string]any{
					"aja-lab": map[string]any{
						"resources": map[string]any{
							"pods": []string{"get"},
						},
					},
				},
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
	cfgRaw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "poc.json")
	if err := os.WriteFile(cfgPath, cfgRaw, 0600); err != nil {
		t.Fatal(err)
	}
	_, err = config.Load(cfgPath)
	if err == nil {
		t.Fatal("config with mode \"bogus\" accepted, want error")
	}
}
