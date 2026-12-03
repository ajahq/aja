// Tests for the Kubernetes connector: validation, the issue sequence with
// rollback, the token-secrecy guarantees, status fields and cleanup.

package server_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"github.com/ajahq/aja/internal/server"

	"golang.org/x/crypto/ssh"
)

// ---------------------------------------------------------------------------
// Fake Kubernetes API server.

// fakeAPI records the calls made to the fake API server and can force
// failures on specific paths.
type fakeAPI struct {
	mu        sync.Mutex
	calls     []string                  // "METHOD path"
	bodies    map[string]map[string]any // path -> last POST body
	fail      map[string]int            // exact path -> forced status
	failBody  map[string]map[string]any // exact path -> body for a forced failure (optional)
	tokenResp map[string]any            // body for .../serviceaccounts/<name>/token
	tokenErr  bool                      // make the token endpoint fail (500)
	// agResp is the body returned by GET on an accessgrants path;
	// agFail is a forced status for the POST create (0: no forcing).
	agResp map[string]any
	agRaw  string // when non-empty, GET returns this literal JSON body (the operator's status JSON)
	agFail int
	// agGetFail forces a status for the GET of an accessgrant (0: none).
	agGetFail int
	// agDelStatus is a queue of forced statuses for successive accessgrant
	// DELETEs (0: the default 200); it is consumed from the front.
	agDelStatus []int
	// hook, when set, is called with the method and path of every call
	// before it is answered (what the state file says when the
	// cluster is called).
	hook func(method, path string)
}

func newFakeAPI() *fakeAPI {
	return &fakeAPI{bodies: map[string]map[string]any{}, fail: map[string]int{}, failBody: map[string]map[string]any{}}
}

func (f *fakeAPI) handler(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	f.mu.Lock()
	hook := f.hook
	f.mu.Unlock()
	if hook != nil {
		hook(r.Method, path)
	}
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+path)
	forced := f.fail[path]
	forcedBody := f.failBody[path]
	resp := f.tokenResp
	tokenErr := f.tokenErr
	agResp := f.agResp
	agRaw := f.agRaw
	agFail := f.agFail
	agGetFail := f.agGetFail
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if strings.Contains(path, "/accessgrants") {
		// Operator-mode AccessGrant: POST create (agFail forces a
		// status, else 201), GET returns agResp (or 404 when unset), DELETE
		// is 200.
		switch r.Method {
		case http.MethodPost:
			if agFail != 0 {
				w.WriteHeader(agFail)
				_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "message": "forced"})
				return
			}
			var obj map[string]any
			_ = json.NewDecoder(r.Body).Decode(&obj)
			f.mu.Lock()
			f.bodies[path] = obj
			f.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(obj)
		case http.MethodGet:
			if agGetFail != 0 {
				w.WriteHeader(agGetFail)
				return
			}
			if agRaw != "" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(agRaw))
				return
			}
			if agResp == nil {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "message": "not found"})
				return
			}
			_ = json.NewEncoder(w).Encode(agResp)
		case http.MethodDelete:
			f.mu.Lock()
			st := http.StatusOK
			if len(f.agDelStatus) > 0 {
				if q := f.agDelStatus[0]; q != 0 {
					st = q
				}
				f.agDelStatus = f.agDelStatus[1:]
			}
			f.mu.Unlock()
			w.WriteHeader(st)
			_ = json.NewEncoder(w).Encode(map[string]any{})
		}
		return
	}
	if forced != 0 {
		w.WriteHeader(forced)
		if forcedBody != nil {
			_ = json.NewEncoder(w).Encode(forcedBody)
		}
		return
	}
	switch {
	case r.Method == "POST" && strings.HasSuffix(path, "/token"):
		if tokenErr {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(resp)
	case r.Method == "POST":
		var obj map[string]any
		_ = json.NewDecoder(r.Body).Decode(&obj)
		f.mu.Lock()
		f.bodies[path] = obj
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(obj)
	case r.Method == "DELETE":
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{})
	case r.Method == "GET":
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{}})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (f *fakeAPI) callList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeAPI) bodyAt(prefix string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	for p, b := range f.bodies {
		if strings.HasPrefix(p, prefix) {
			return b
		}
	}
	return nil
}

// tokenBody returns a TokenRequest status response body with the given token
// and expiry.
func tokenBody(token string, exp time.Time) map[string]any {
	return map[string]any{
		"apiVersion": "authentication.k8s.io/v1",
		"kind":       "TokenRequest",
		"status": map[string]any{
			"token":               token,
			"expirationTimestamp": exp.UTC().Format(time.RFC3339),
		},
	}
}

// ---------------------------------------------------------------------------
// Environment.

const (
	k8sCluster    = "prod"
	k8sIdentityNS = "aja-identities"
	k8sTargetNS   = "aja-lab"
	k8sIssuerTok  = "issuer-token-secret"
)

type k8sTestEnv struct {
	srv       *server.Server
	fake      *fakeAPI
	dir       string
	apiServer string
	caPEM     []byte
	h         http.Handler
	reg       *softPasskey
	token     string
	sshPub    string // authorized-key line of the agent, for SSH requests
	k8sCfg    *config.Config
}

// setupK8sServer builds a server with one configured cluster pointing at a
// fake API server (httptest TLS) and registers a soft passkey.
func setupK8sServer(t *testing.T) *k8sTestEnv {
	t.Helper()
	return setupK8sServerWithPolicy(t, t.TempDir(), "")
}

// setupK8sServerWithPolicy builds the K8s test server; policyText overrides
// the policy file contents (empty: the default test policy, which matches
// the k8sBody requests).
func setupK8sServerWithPolicy(t *testing.T, dir, policyText string) *k8sTestEnv {
	t.Helper()
	return setupK8sServerWithPolicyInDir(t, dir, policyText, "")
}

// setupK8sServerInDir builds the K8s test server with its config in dir, a
// second cluster "stale" (same fake API) and the default policy extended to
// allow requests for it (used by the cluster-binding tests).
func setupK8sServerInDir(t *testing.T, dir, staleCluster string) *k8sTestEnv {
	t.Helper()
	stalePolicy := `group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "stale-pods" {
  agents    = ["assistant"]
  k8s {
    cluster    = "` + staleCluster + `"
    namespaces = ["` + k8sTargetNS + `"]
    resources  = ["pods"]
    verbs      = ["get", "list", "delete", "watch", "patch"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`
	return setupK8sServerWithPolicyInDir(t, dir, stalePolicy, staleCluster)
}

// setupK8sServerWithPolicyInDir is setupK8sServerWithPolicy with the config
// placed in a caller-chosen dir and an extra cluster named extraCluster
// (pointing at the same fake API) when non-empty.
func setupK8sServerWithPolicyInDir(t *testing.T, dir, policyText, extraCluster string) *k8sTestEnv {
	t.Helper()
	if policyText == "" {
		policyText = testPolicy(k8sCluster)
	}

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
	clusters := map[string]any{
		k8sCluster: map[string]any{
			"api_server":         https.URL,
			"ca_file":            caPath,
			"token_file":         tokenFile,
			"identity_namespace": k8sIdentityNS,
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
	}
	if extraCluster != "" {
		clusters[extraCluster] = map[string]any{
			"api_server":         https.URL,
			"ca_file":            caPath,
			"token_file":         tokenFile,
			"identity_namespace": k8sIdentityNS,
			"namespaces": map[string]any{
				k8sTargetNS: map[string]any{
					"resources": map[string]any{
						"pods": []string{"get", "list", "delete", "watch", "patch"},
					},
				},
			},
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
		"clusters": clusters,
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
	c, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s, err := server.New(c)
	if err != nil {
		t.Fatal(err)
	}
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
		k8sCfg:    c,
	}
	te := &testEnv{srv: s, regToken: s.RegistrationToken(), token: token, agentPub: agentPubLine}
	env.reg = registerSoftPasskey(t, te, h, "k8s-cred-1_-")
	return env
}

// TestK8sDirectValidRecipientKeyIgnored: the
// agent always sends recipient_key. For a direct-mode cluster a valid key is
// accepted (201) but ignored: the stored grant stays the v2 document without
// recipient_key (byte-identical to a keyless request), and the key is not
// stored.
func TestK8sDirectValidRecipientKeyIgnored(t *testing.T) {
	env := setupK8sServer(t)
	keyB64 := base64.StdEncoding.EncodeToString(make([]byte, 32))

	code, out := env.k8sRequest(t, k8sBody(map[string]any{"recipient_key": keyB64}), env.token)
	if code != 201 {
		t.Fatalf("direct+valid key: status = %d, want 201 (%v)", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("direct+valid key: state = %v, want pending", out["state"])
	}
	id, _ := out["id"].(string)
	gb := k8sGrantBytes(t, env, env.h, id)
	var g map[string]any
	if err := json.Unmarshal(gb, &g); err != nil {
		t.Fatal(err)
	}
	if g["version"] != "aja-poc/k8s/2" {
		t.Fatalf("direct grant version = %v, want aja-poc/k8s/2", g["version"])
	}
	if _, ok := g["recipient_key"]; ok {
		t.Fatalf("direct grant has recipient_key: %v", g)
	}
}

// TestK8sDirectInvalidRecipientKey: for a
// direct-mode cluster a present but invalid recipient_key (not standard
// base64 of 32 bytes) is 400 bad_recipient_key.
func TestK8sDirectInvalidRecipientKey(t *testing.T) {
	env := setupK8sServer(t)

	for name, key := range map[string]string{
		"short":   base64.StdEncoding.EncodeToString(make([]byte, 16)),
		"not b64": "!!!not base64!!!",
		"empty":   "",
	} {
		code, out := env.k8sRequest(t, k8sBody(map[string]any{"recipient_key": key}), env.token)
		if code != 400 {
			t.Fatalf("%s: status = %d, want 400 (%v)", name, code, out)
		}
		if out["error"] != "bad_recipient_key" {
			t.Fatalf("%s: error = %v, want bad_recipient_key", name, out["error"])
		}
	}
}

// objName returns "aja-<id without req_>".
func objName(id string) string {
	return "aja-" + id[len("req_"):]
}

// k8sRequest posts a K8s request body.
func (env *k8sTestEnv) k8sRequest(t *testing.T, body map[string]any, token string) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/k8s/requests", strings.NewReader(string(raw)))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// k8sBody returns a valid K8s request body.
func k8sBody(overrides map[string]any) map[string]any {
	body := map[string]any{
		"cluster":   k8sCluster,
		"namespace": k8sTargetNS,
		"rules": []map[string]any{
			{"resource": "pods", "verbs": []string{"delete"}, "names": []string{"web-7d9f"}},
		},
		"ttl_seconds": 1800,
		"reason":      "delete one pod",
	}
	for k, v := range overrides {
		body[k] = v
	}
	return body
}

// approveK8s fetches the grant bytes, builds a soft-passkey assertion over
// their SHA-256 digest and posts the approval.
func (env *k8sTestEnv) approveK8s(t *testing.T, id string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	digest := sha256.Sum256(rec.Body.Bytes())
	res := softkey.Assert(env.reg.priv, env.reg.spki, -8, env.reg.credID, digest[:], testOrigin, testRPID, 0x05)
	body := map[string]any{
		"credential_id":      res.CredentialID,
		"client_data_json":   res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData,
		"signature":          res.Signature,
	}
	raw, _ := json.Marshal(body)
	req2 := httptest.NewRequest("POST", "/api/requests/"+id+"/approve", strings.NewReader(string(raw)))
	rec2 := httptest.NewRecorder()
	env.h.ServeHTTP(rec2, req2)
	var out map[string]any
	_ = json.Unmarshal(rec2.Body.Bytes(), &out)
	return rec2.Code, out
}

// getK8sStatus fetches GET /api/requests/{id} with the given token.
func (env *k8sTestEnv) getK8sStatus(t *testing.T, id, token string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/requests/"+id, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// sshRequest posts an SSH request body as the given agent.
func (env *k8sTestEnv) sshRequest(t *testing.T, token string, overrides map[string]any) (int, map[string]any) {
	t.Helper()
	body := map[string]any{
		"host":        "web1",
		"login":       "deploy",
		"public_key":  env.sshPub,
		"ttl_seconds": 900,
		"command":     "systemctl status nginx",
		"reason":      "allow rule test",
	}
	for k, v := range overrides {
		body[k] = v
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/requests", strings.NewReader(string(raw)))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

func stateFileRaw(t *testing.T, env *k8sTestEnv) []byte {
	t.Helper()
	b, err := os.ReadFile(env.srv.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func auditRaw(t *testing.T, env *k8sTestEnv) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(env.dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// pemEncodeCert PEM-encodes a raw certificate (the test CA of the fake
// API server).
func pemEncodeCert(der []byte) []byte {
	block := &pem.Block{Type: "CERTIFICATE", Bytes: der}
	return pem.EncodeToMemory(block)
}

// ---------------------------------------------------------------------------
// Validation.

// TestK8sValidationCodes covers every validation code with first-failure-wins.
func TestK8sValidationCodes(t *testing.T) {
	env := setupK8sServer(t)

	cases := []struct {
		name string
		body map[string]any
		code string
	}{
		{"unknown_cluster", k8sBody(map[string]any{"cluster": "nope"}), "unknown_cluster"},
		{"namespace_not_allowed", k8sBody(map[string]any{"namespace": "kube-system"}), "namespace_not_allowed"},
		{"resource_not_allowed", k8sBody(map[string]any{
			"rules": []map[string]any{{"resource": "secrets", "verbs": []string{"get"}, "names": []string{"a"}}},
		}), "resource_not_allowed"},
		{"verb_not_allowed", k8sBody(map[string]any{
			"rules": []map[string]any{{"resource": "pods", "verbs": []string{"create"}, "names": []string{"a"}}},
		}), "verb_not_allowed"},
		{"deletecollection_refused", k8sBody(map[string]any{
			"rules": []map[string]any{{"resource": "pods", "verbs": []string{"deletecollection"}, "names": []string{"a"}}},
		}), "verb_not_allowed"},
		{"bad_names", k8sBody(map[string]any{
			"rules": []map[string]any{{"resource": "pods", "verbs": []string{"get"}, "names": []string{"Bad_Name"}}},
		}), "bad_names"},
		{"names_required", k8sBody(map[string]any{
			"rules": []map[string]any{{"resource": "pods", "verbs": []string{"delete"}}},
		}), "names_required"},
		{"bad_ttl_low", k8sBody(map[string]any{"ttl_seconds": 300}), "bad_ttl"},
		{"bad_ttl_high", k8sBody(map[string]any{"ttl_seconds": 7200}), "bad_ttl"},
		{"bad_reason", k8sBody(map[string]any{"reason": ""}), "bad_reason"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, out := env.k8sRequest(t, tc.body, env.token)
			if code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body %v", code, out)
			}
			if got := out["error"]; got != tc.code {
				t.Fatalf("error = %v, want %q", got, tc.code)
			}
		})
	}
}

// TestK8sValidationNoToken: a missing/invalid bearer token is 401, before
// any other check.
func TestK8sValidationNoToken(t *testing.T) {
	env := setupK8sServer(t)
	for _, tok := range []string{"", "wrong"} {
		code, _ := env.k8sRequest(t, k8sBody(nil), tok)
		if code != http.StatusUnauthorized {
			t.Fatalf("token %q: status = %d, want 401", tok, code)
		}
	}
}

// TestInboxSummaryK8s: the request summary S of a K8s request carries kind
// "k8s" and the cluster, namespace and rules,
// and omits the SSH-only command field.
func TestInboxSummaryK8s(t *testing.T) {
	env := setupK8sServer(t)
	te := &testEnv{srv: env.srv, regToken: env.srv.RegistrationToken(), token: env.token, agentPub: ""}
	cookie := signinSoftPasskey(t, te, env.h, env.reg)

	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}

	req := httptest.NewRequest("GET", "/api/inbox", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("inbox: %d %s", rec.Code, rec.Body.String())
	}
	var inbox struct {
		Pending []map[string]any `json:"pending"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &inbox); err != nil {
		t.Fatal(err)
	}
	if len(inbox.Pending) != 1 {
		t.Fatalf("pending = %d, want 1", len(inbox.Pending))
	}
	s := inbox.Pending[0]
	// (id is a pre-existing K8s summary quirk and is not asserted here.)
	if s["kind"] != "k8s" {
		t.Fatalf("kind = %v, want k8s", s["kind"])
	}
	if s["cluster"] != k8sCluster {
		t.Fatalf("cluster = %v, want %s", s["cluster"], k8sCluster)
	}
	if s["namespace"] != k8sTargetNS {
		t.Fatalf("namespace = %v, want %s", s["namespace"], k8sTargetNS)
	}
	// The single rule: delete pods/web-7d9f (core, so api_group is "").
	rules, ok := s["rules"].([]any)
	if !ok || len(rules) != 1 {
		t.Fatalf("rules = %v, want one rule", s["rules"])
	}
	r0 := rules[0].(map[string]any)
	if r0["api_group"] != "" {
		t.Fatalf("api_group = %v, want empty (core)", r0["api_group"])
	}
	if r0["resource"] != "pods" {
		t.Fatalf("resource = %v, want pods", r0["resource"])
	}
	verbs, _ := r0["verbs"].([]any)
	if len(verbs) != 1 || verbs[0] != "delete" {
		t.Fatalf("verbs = %v, want [delete]", r0["verbs"])
	}
	names, _ := r0["names"].([]any)
	if len(names) != 1 || names[0] != "web-7d9f" {
		t.Fatalf("names = %v, want [web-7d9f]", r0["names"])
	}
	// The SSH-only command field must be absent from a K8s summary.
	if _, ok := s["command"]; ok {
		t.Fatalf("K8s summary has command = %v", s["command"])
	}
}

// TestK8sValidationOrder: an unknown cluster is reported before a bad
// namespace; a bad resource before a bad verb.
func TestK8sValidationOrder(t *testing.T) {
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(map[string]any{
		"cluster":   "nope",
		"namespace": "kube-system",
	}), env.token)
	if code != 400 || out["error"] != "unknown_cluster" {
		t.Fatalf("got %d %v, want 400 unknown_cluster", code, out)
	}
	code, out = env.k8sRequest(t, k8sBody(map[string]any{
		"rules": []map[string]any{{"resource": "secrets", "verbs": []string{"exec"}, "names": []string{"a"}}},
	}), env.token)
	if code != 400 || out["error"] != "resource_not_allowed" {
		t.Fatalf("got %d %v, want 400 resource_not_allowed", code, out)
	}
}

// TestK8sWriteVerbWithoutNames: every write verb without names is refused
// with names_required.
func TestK8sWriteVerbWithoutNames(t *testing.T) {
	env := setupK8sServer(t)
	for _, verb := range []string{"delete", "patch"} {
		code, out := env.k8sRequest(t, k8sBody(map[string]any{
			"rules": []map[string]any{{"resource": "pods", "verbs": []string{verb}}},
		}), env.token)
		if code != 400 || out["error"] != "names_required" {
			t.Fatalf("%s: got %d %v, want 400 names_required", verb, code, out)
		}
	}
}

// TestK8sReadVerbWithoutNames: read verbs without names are accepted (201).
func TestK8sReadVerbWithoutNames(t *testing.T) {
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(map[string]any{
		"rules": []map[string]any{{"resource": "pods", "verbs": []string{"get", "list", "watch"}}},
	}), env.token)
	if code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body %v", code, out)
	}
	for _, k := range []string{"id", "approve_url", "state"} {
		if out[k] == nil {
			t.Fatalf("missing %q in response %v", k, out)
		}
	}
	if out["state"] != "pending" {
		t.Fatalf("state = %v", out["state"])
	}
}

// ---------------------------------------------------------------------------
// Issue sequence.

// TestK8sIssueSequence: approval creates ServiceAccount (identity ns), Role
// and RoleBinding (target ns) in order and issues the token; the Role is
// built exactly from the grant; the SA is created in the identity namespace;
// the status for the agent carries api_server, ca, namespace, token and
// valid_before.
func TestK8sIssueSequence(t *testing.T) {
	env := setupK8sServer(t)

	code, out := env.k8sRequest(t, k8sBody(map[string]any{
		"rules": []map[string]any{
			{"resource": "pods", "verbs": []string{"delete", "get"}, "names": []string{"web-7d9f"}},
			{"resource": "pods/log", "verbs": []string{"get"}},
			{"resource": "deployments.apps", "verbs": []string{"patch"}, "names": []string{"api"}},
		},
	}), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	name := objName(id)

	env.fake.tokenResp = tokenBody("SECRET-TOKEN-123", time.Now().Add(1800*time.Second))

	acode, aout := env.approveK8s(t, id)
	if acode != http.StatusOK {
		t.Fatalf("approve: %d %v", acode, aout)
	}
	if aout["state"] != "approved" {
		t.Fatalf("state = %v, want approved", aout["state"])
	}

	// The ServiceAccount and the Role come first (together), then the
	// RoleBinding, then the token.
	pos := map[string]int{}
	for i, c := range env.fake.callList() {
		switch c {
		case "POST /api/v1/namespaces/" + k8sIdentityNS + "/serviceaccounts":
			pos["sa"] = i
		case "POST /apis/rbac.authorization.k8s.io/v1/namespaces/" + k8sTargetNS + "/roles":
			pos["role"] = i
		case "POST /apis/rbac.authorization.k8s.io/v1/namespaces/" + k8sTargetNS + "/rolebindings":
			pos["rb"] = i
		case "POST /api/v1/namespaces/" + k8sIdentityNS + "/serviceaccounts/" + name + "/token":
			pos["token"] = i
		}
	}
	for _, k := range []string{"sa", "role", "rb", "token"} {
		if _, ok := pos[k]; !ok {
			t.Fatalf("missing issue call %q in %v", k, env.fake.callList())
		}
	}
	if !(pos["sa"] < pos["rb"] && pos["role"] < pos["rb"] && pos["rb"] < pos["token"]) {
		t.Fatalf("wrong issue order: %v", pos)
	}

	// The ServiceAccount is created in the identity namespace (never in a
	// target namespace) with automountServiceAccountToken false.
	sa := env.fake.bodyAt("/api/v1/namespaces/" + k8sIdentityNS + "/serviceaccounts")
	if sa == nil {
		t.Fatal("no ServiceAccount created")
	}
	if sa["kind"] != "ServiceAccount" {
		t.Fatalf("kind = %v", sa["kind"])
	}
	md := sa["metadata"].(map[string]any)
	if md["namespace"] != k8sIdentityNS {
		t.Fatalf("SA namespace = %v, want %s", md["namespace"], k8sIdentityNS)
	}
	if md["name"] != name {
		t.Fatalf("SA name = %v, want %s", md["name"], name)
	}
	if am, ok := sa["automountServiceAccountToken"].(bool); !ok || am {
		t.Fatalf("automountServiceAccountToken = %v, want false", sa["automountServiceAccountToken"])
	}
	labels := md["labels"].(map[string]any)
	if labels["aja.dev/request"] != id {
		t.Fatalf("label aja.dev/request = %v", labels["aja.dev/request"])
	}
	if _, ok := labels["aja.dev/expires"]; !ok {
		t.Fatal("label aja.dev/expires missing")
	}

	// The Role is built from the stored grant only: exactly the three
	// requested rules, apiGroup "" for core, resourceNames only where names
	// were given, and nothing else.
	role := env.fake.bodyAt("/apis/rbac.authorization.k8s.io/v1/namespaces/" + k8sTargetNS + "/roles")
	if role == nil {
		t.Fatal("no Role created")
	}
	if role["kind"] != "Role" {
		t.Fatalf("kind = %v", role["kind"])
	}
	rmd := role["metadata"].(map[string]any)
	if rmd["namespace"] != k8sTargetNS || rmd["name"] != name {
		t.Fatalf("Role metadata = %v", rmd)
	}
	rules := role["rules"].([]any)
	if len(rules) != 3 {
		t.Fatalf("role rules = %d, want 3: %v", len(rules), rules)
	}
	byResource := map[string]map[string]any{}
	for _, r := range rules {
		rr := r.(map[string]any)
		byResource[rr["resources"].([]any)[0].(string)] = rr
	}
	check := func(res, group, names string, verbs ...string) {
		rr, ok := byResource[res]
		if !ok {
			t.Fatalf("rule %s missing: %v", res, rules)
		}
		if got := rr["apiGroups"].([]any)[0].(string); got != group {
			t.Fatalf("%s apiGroups = %v, want %q", res, got, group)
		}
		wantNames := names == ""
		if wantNames {
			if _, present := rr["resourceNames"]; present {
				t.Fatalf("%s: resourceNames should be absent: %v", res, rr)
			}
		} else {
			if rn := rr["resourceNames"].([]any); len(rn) != 1 || rn[0].(string) != names {
				t.Fatalf("%s resourceNames = %v", res, rn)
			}
		}
		gotVerbs := make(map[string]bool)
		for _, v := range rr["verbs"].([]any) {
			gotVerbs[v.(string)] = true
		}
		for _, v := range verbs {
			if !gotVerbs[v] {
				t.Fatalf("%s verbs %v missing %q", res, rr["verbs"], v)
			}
		}
		if len(gotVerbs) != len(verbs) {
			t.Fatalf("%s verbs = %v, want exactly %v", res, rr["verbs"], verbs)
		}
	}
	check("pods", "", "web-7d9f", "delete", "get")
	check("pods/log", "", "", "get")
	check("deployments", "apps", "api", "patch")

	// The RoleBinding binds the Role to the ServiceAccount in the identity
	// namespace.
	rb := env.fake.bodyAt("/apis/rbac.authorization.k8s.io/v1/namespaces/" + k8sTargetNS + "/rolebindings")
	if rb == nil {
		t.Fatal("no RoleBinding created")
	}
	rrRef := rb["roleRef"].(map[string]any)
	if rrRef["kind"] != "Role" || rrRef["name"] != name {
		t.Fatalf("roleRef = %v", rrRef)
	}
	subjects := rb["subjects"].([]any)
	if len(subjects) != 1 {
		t.Fatalf("subjects = %v", subjects)
	}
	sub := subjects[0].(map[string]any)
	if sub["kind"] != "ServiceAccount" || sub["name"] != name || sub["namespace"] != k8sIdentityNS {
		t.Fatalf("subject = %v", sub)
	}

	// The status for the requesting agent carries api_server, ca, namespace,
	// token and valid_before.
	st, status := env.getK8sStatus(t, id, env.token)
	if st != http.StatusOK {
		t.Fatalf("status: %d %v", st, status)
	}
	if status["state"] != "approved" {
		t.Fatalf("state = %v", status["state"])
	}
	if status["api_server"] != env.apiServer {
		t.Fatalf("api_server = %v", status["api_server"])
	}
	if status["namespace"] != k8sTargetNS {
		t.Fatalf("namespace = %v", status["namespace"])
	}
	ca, _ := status["ca"].(string)
	if ca == "" {
		t.Fatal("ca missing")
	}
	if status["token"] != "SECRET-TOKEN-123" {
		t.Fatalf("token = %v", status["token"])
	}
	if status["valid_before"] == nil {
		t.Fatal("valid_before missing")
	}
}

// ---------------------------------------------------------------------------
// Token secrecy.

// TestK8sTokenNotLeaked: the token never appears in the state file, in
// GET /api/inbox, in GET /api/requests/{id}/grant, in audit entries, or in
// the status for a different agent.
func TestK8sTokenNotLeaked(t *testing.T) {
	env := setupK8sServer(t)
	const secret = "SUPER-SECRET-TOKEN-999"

	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	env.fake.tokenResp = tokenBody(secret, time.Now().Add(1800*time.Second))
	if acode, aout := env.approveK8s(t, id); acode != http.StatusOK {
		t.Fatalf("approve: %d %v", acode, aout)
	}

	// 1. State file.
	if raw := string(stateFileRaw(t, env)); strings.Contains(raw, secret) {
		t.Fatal("token found in state file")
	}

	// 2. GET /api/inbox (session API).
	te := &testEnv{srv: env.srv, regToken: env.srv.RegistrationToken(), token: env.token}
	cookie := signinSoftPasskey(t, te, env.h, env.reg)
	req := httptest.NewRequest("GET", "/api/inbox", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), secret) {
		t.Fatal("token found in GET /api/inbox")
	}

	// 3. GET /api/requests/{id}/grant (the raw grant bytes).
	req = httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	rec = httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), secret) {
		t.Fatal("token found in GET /api/requests/{id}/grant")
	}

	// 4. Audit entries.
	if raw := auditRaw(t, env); strings.Contains(raw, secret) {
		t.Fatal("token found in audit")
	}

	// 5. Status for a different agent: 404, no token.
	st, status := env.getK8sStatus(t, id, "other-k8s")
	if st != http.StatusNotFound {
		t.Fatalf("other agent status = %d, want 404", st)
	}
	if strings.Contains(mustJSON(status), secret) {
		t.Fatal("token found in other agent's status")
	}
}

// ---------------------------------------------------------------------------
// Token expiry check.

// TestK8sTokenExpiryTooLong: a token whose expiry exceeds now+ttl+60s is
// refused (the cluster may shorten, never lengthen).
func TestK8sTokenExpiryTooLong(t *testing.T) {
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(map[string]any{"ttl_seconds": 600}), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	base := time.Now()
	env.fake.tokenResp = tokenBody("TOO-LONG", base.Add(10*time.Hour))
	acode, aout := env.approveK8s(t, id)
	if acode != http.StatusOK {
		t.Fatalf("approve: %d %v", acode, aout)
	}
	if aout["state"] != "failed" {
		t.Fatalf("state = %v, want failed", aout["state"])
	}
	st, status := env.getK8sStatus(t, id, env.token)
	if st != http.StatusOK || status["state"] != "failed" || status["error"] != "k8s_error" {
		t.Fatalf("status = %d %v", st, status)
	}
}

// TestK8sTokenExpiryInPast: a token whose expiry is not after now is
// refused.
func TestK8sTokenExpiryInPast(t *testing.T) {
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(map[string]any{"ttl_seconds": 600}), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	env.fake.tokenResp = tokenBody("PAST", time.Now().Add(-1*time.Hour))
	acode, aout := env.approveK8s(t, id)
	if acode != http.StatusOK {
		t.Fatalf("approve: %d %v", acode, aout)
	}
	if aout["state"] != "failed" {
		t.Fatalf("state = %v, want failed", aout["state"])
	}
	st, status := env.getK8sStatus(t, id, env.token)
	if st != http.StatusOK || status["state"] != "failed" || status["error"] != "k8s_error" {
		t.Fatalf("status = %d %v", st, status)
	}
}

// TestK8sAuditOrderOnIssueFailure: when a K8s approval is verified but the
// issue fails, the audit order is requested, issue_failed (no "approved"
// entry: nothing was issued), and the response is {"state":"failed","error":"k8s_error"}.
func TestK8sAuditOrderOnIssueFailure(t *testing.T) {
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	env.fake.tokenErr = true // fail the TokenRequest
	acode, aout := env.approveK8s(t, id)
	if acode != http.StatusOK {
		t.Fatalf("approve: %d %v", acode, aout)
	}
	if aout["state"] != "failed" || aout["error"] != "k8s_error" {
		t.Fatalf("response = %v, want {state failed error k8s_error}", aout)
	}

	events := []string{}
	for _, line := range strings.Split(strings.TrimSpace(auditRaw(t, env)), "\n") {
		var e struct{ Event string }
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("audit line %q: %v", line, err)
		}
		events = append(events, e.Event)
	}
	events = lifecycleEvents(events)
	want := []string{"requested", "issue_failed"}
	if len(events) != len(want) {
		t.Fatalf("audit events = %v, want %v", events, want)
	}
	for i, w := range want {
		if events[i] != w {
			t.Fatalf("audit events = %v, want %v", events, want)
		}
	}
}

// TestK8sIssueFailedAuditKeepsStatusMessage: when the Kubernetes API returns
// an error status, the issue_failed audit error keeps the Status object's
// message field, as "<step> <status>: <message>".
func TestK8sIssueFailedAuditKeepsStatusMessage(t *testing.T) {
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	// Make the token endpoint return a 400 with a Status body message.
	env.fake.fail["/api/v1/namespaces/"+k8sIdentityNS+"/serviceaccounts/"+objName(id)+"/token"] = 400
	env.fake.failBody["/api/v1/namespaces/"+k8sIdentityNS+"/serviceaccounts/"+objName(id)+"/token"] = map[string]any{
		"kind":    "Status",
		"code":    400,
		"message": "bad thing",
	}
	acode, aout := env.approveK8s(t, id)
	if acode != http.StatusOK {
		t.Fatalf("approve: %d %v", acode, aout)
	}
	if aout["state"] != "failed" || aout["error"] != "k8s_error" {
		t.Fatalf("response = %v, want {state failed error k8s_error}", aout)
	}
	raw := auditRaw(t, env)
	if !strings.Contains(raw, "token 400: bad thing") {
		t.Fatalf("audit missing \"token 400: bad thing\": %s", raw)
	}
}

// TestK8sTokenEmptyRefused: an empty token in the response is refused.
func TestK8sTokenEmptyRefused(t *testing.T) {
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	env.fake.tokenResp = tokenBody("", time.Now().Add(1800*time.Second))
	acode, aout := env.approveK8s(t, id)
	if acode != http.StatusOK {
		t.Fatalf("approve: %d %v", acode, aout)
	}
	if aout["state"] != "failed" {
		t.Fatalf("state = %v, want failed", aout["state"])
	}
}

// TestK8sTokenDroppedAtExpiry: after valid_before passes, the token is no
// longer returned.
func TestK8sTokenDroppedAtExpiry(t *testing.T) {
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(map[string]any{"ttl_seconds": 600}), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	base := time.Now()
	env.fake.tokenResp = tokenBody("DROP-ME", base.Add(600*time.Second))
	if acode, aout := env.approveK8s(t, id); acode != http.StatusOK {
		t.Fatalf("approve: %d %v", acode, aout)
	}
	_, status := env.getK8sStatus(t, id, env.token)
	if status["token"] != "DROP-ME" {
		t.Fatalf("token = %v, want DROP-ME", status["token"])
	}
	env.srv.SetNow(func() time.Time { return base.Add(601 * time.Second) })
	_, status = env.getK8sStatus(t, id, env.token)
	if _, ok := status["token"]; ok {
		t.Fatalf("token still present after expiry: %v", status)
	}
}

// ---------------------------------------------------------------------------
// Rollback.

// TestK8sIssueRollback: a failure at each step marks the request failed,
// deletes whatever was created (reverse order), and audits issue_failed.
func TestK8sIssueRollback(t *testing.T) {
	steps := []struct {
		name       string
		failSuffix string // appended to the create endpoint path
		wantDel    []string
	}{
		// The Role is created beside the failing ServiceAccount, so it is
		// rolled back.
		{"serviceaccount", "", []string{
			"DELETE /apis/rbac.authorization.k8s.io/v1/namespaces/" + k8sTargetNS + "/roles/NAME",
		}},
		{"role", "", []string{
			"DELETE /api/v1/namespaces/" + k8sIdentityNS + "/serviceaccounts/NAME",
		}},
		{"rolebinding", "", []string{
			"DELETE /apis/rbac.authorization.k8s.io/v1/namespaces/" + k8sTargetNS + "/roles/NAME",
			"DELETE /api/v1/namespaces/" + k8sIdentityNS + "/serviceaccounts/NAME",
		}},
		{"token", "", []string{
			"DELETE /apis/rbac.authorization.k8s.io/v1/namespaces/" + k8sTargetNS + "/rolebindings/NAME",
			"DELETE /apis/rbac.authorization.k8s.io/v1/namespaces/" + k8sTargetNS + "/roles/NAME",
			"DELETE /api/v1/namespaces/" + k8sIdentityNS + "/serviceaccounts/NAME",
		}},
	}
	for _, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			env := setupK8sServer(t)
			code, out := env.k8sRequest(t, k8sBody(nil), env.token)
			if code != http.StatusCreated {
				t.Fatalf("create: %d %v", code, out)
			}
			id := out["id"].(string)
			name := objName(id)
			// Fail the step with a 500.
			switch step.name {
			case "serviceaccount":
				env.fake.fail["/api/v1/namespaces/"+k8sIdentityNS+"/serviceaccounts"] = 500
			case "role":
				env.fake.fail["/apis/rbac.authorization.k8s.io/v1/namespaces/"+k8sTargetNS+"/roles"] = 500
			case "rolebinding":
				env.fake.fail["/apis/rbac.authorization.k8s.io/v1/namespaces/"+k8sTargetNS+"/rolebindings"] = 500
			case "token":
				env.fake.tokenErr = true
			}

			acode, aout := env.approveK8s(t, id)
			if acode != http.StatusOK {
				t.Fatalf("approve: %d %v", acode, aout)
			}
			if aout["state"] != "failed" {
				t.Fatalf("state = %v, want failed", aout["state"])
			}

			st, status := env.getK8sStatus(t, id, env.token)
			if st != http.StatusOK || status["state"] != "failed" || status["error"] != "k8s_error" {
				t.Fatalf("status = %d %v", st, status)
			}

			deletes := []string{}
			for _, c := range env.fake.callList() {
				if strings.HasPrefix(c, "DELETE ") {
					d := strings.ReplaceAll(c, "NAME", name)
					deletes = append(deletes, d)
				}
			}
			want := make([]string, len(step.wantDel))
			for i, d := range step.wantDel {
				want[i] = strings.ReplaceAll(d, "NAME", name)
			}
			if len(deletes) != len(want) {
				t.Fatalf("deletes = %v, want %v", deletes, want)
			}
			for i, d := range want {
				if deletes[i] != d {
					t.Fatalf("delete[%d] = %q, want %q", i, deletes[i], d)
				}
			}

			if raw := auditRaw(t, env); !strings.Contains(raw, "issue_failed") {
				t.Fatal("issue_failed not in audit")
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Cleanup.

// TestK8sPeriodicCleanup: an approved request whose valid_before has passed
// is cleaned up (RoleBinding, Role, ServiceAccount deleted) and audited.
func TestK8sPeriodicCleanup(t *testing.T) {
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(map[string]any{"ttl_seconds": 600}), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	name := objName(id)
	base := time.Now()
	env.fake.tokenResp = tokenBody("CLEAN-ME", base.Add(600*time.Second))
	if acode, aout := env.approveK8s(t, id); acode != http.StatusOK {
		t.Fatalf("approve: %d %v", acode, aout)
	}

	env.srv.SetNow(func() time.Time { return base.Add(601 * time.Second) })
	env.srv.SetK8sCleanupInterval(10 * time.Millisecond)
	env.srv.StartK8sCleanup()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if raw := auditRaw(t, env); strings.Contains(raw, "cleaned") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	env.srv.Stop()

	deletes := []string{}
	for _, c := range env.fake.callList() {
		if strings.HasPrefix(c, "DELETE ") {
			deletes = append(deletes, c)
		}
	}
	want := []string{
		"DELETE /apis/rbac.authorization.k8s.io/v1/namespaces/" + k8sTargetNS + "/rolebindings/" + name,
		"DELETE /apis/rbac.authorization.k8s.io/v1/namespaces/" + k8sTargetNS + "/roles/" + name,
		"DELETE /api/v1/namespaces/" + k8sIdentityNS + "/serviceaccounts/" + name,
	}
	// The three deletes go out together, so their order is not fixed.
	sort.Strings(deletes)
	sort.Strings(want)
	if len(deletes) != len(want) {
		t.Fatalf("deletes = %v, want %v", deletes, want)
	}
	for i, d := range want {
		if deletes[i] != d {
			t.Fatalf("delete[%d] = %q, want %q", i, deletes[i], d)
		}
	}
	if raw := auditRaw(t, env); !strings.Contains(raw, "cleaned") {
		t.Fatal("cleaned not in audit")
	}
	// The token is dropped from memory once cleaned, and the access has
	// ended: the state reads expired.
	_, status := env.getK8sStatus(t, id, env.token)
	if status["state"] != "expired" {
		t.Fatalf("state = %v", status["state"])
	}
	if _, ok := status["token"]; ok {
		t.Fatalf("token present after cleanup: %v", status)
	}
}

// ---------------------------------------------------------------------------
// Config startup checks.

// TestK8sConfigIdentityNamespaceMustNotBeTarget: the config load fails when
// identity_namespace is also a target namespace.
func TestK8sConfigIdentityNamespaceMustNotBeTarget(t *testing.T) {
	env := setupK8sServer(t)
	_ = env // env only to reuse dir setup? no; build config inline.
	dir := t.TempDir()
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeOpenSSHKey(caPriv, filepath.Join(dir, "ca_ed25519")); err != nil {
		t.Fatal(err)
	}
	https := httptest.NewTLSServer(http.HandlerFunc(newFakeAPI().handler))
	defer https.Close()
	caPath := filepath.Join(dir, "cluster-ca.crt")
	if err := os.WriteFile(caPath, pemEncodeCert(https.Certificate().Raw), 0600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "secrets", "targets", "issuer-token") // a token is a file of the targets directory
	_ = os.MkdirAll(filepath.Dir(tokenFile), 0700)
	if err := os.WriteFile(tokenFile, []byte("tok\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{
		"listen":        "127.0.0.1:0",
		"public_url":    testOrigin,
		"rp_id":         testRPID,
		"ca_key_file":   filepath.Join(dir, "ca_ed25519"),
		"passkeys_file": filepath.Join(dir, "passkeys.json"),
		"audit_file":    filepath.Join(dir, "audit.jsonl"),
		"state_file":    filepath.Join(dir, "state.json"),
		"agents":        map[string]any{"assistant": map[string]any{"token_sha256": sha256Hex("x")}},
		"hosts": map[string]any{
			"web1": map[string]any{"address": "192.0.2.10:22", "host_keys": []string{"ssh-ed25519 AAAA web1"}, "logins": []string{"deploy"}},
		},
		"clusters": map[string]any{
			k8sCluster: map[string]any{
				"api_server":         https.URL,
				"ca_file":            caPath,
				"token_file":         tokenFile,
				"identity_namespace": k8sTargetNS, // same as a target namespace
				"namespaces": map[string]any{
					k8sTargetNS: map[string]any{"resources": map[string]any{"pods": []string{"get"}}},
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
	addPolicyConfig(t, cfg, dir, k8sCluster, "")
	cfgRaw, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(dir, "poc.json")
	if err := os.WriteFile(cfgPath, cfgRaw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(cfgPath); err == nil {
		t.Fatal("config.Load succeeded, want an error when identity_namespace is a target namespace")
	}
}

// TestK8sPolicyDenyRejectsRequestAtSubmission: a K8s request matched by a
// deny rule is rejected at submission with 403 denied_by_policy and the rule
// name, and is never stored.
func TestK8sPolicyDenyRejectsRequestAtSubmission(t *testing.T) {
	denyPolicy := `group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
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
  approvers = ["ops"]
}

rule "never-delete" {
  decision = "deny"
  k8s {
    cluster    = "` + k8sCluster + `"
    namespaces = ["` + k8sTargetNS + `"]
    resources  = ["pods"]
    verbs      = ["delete"]
  }
}
`
	env := setupK8sServerWithPolicy(t, t.TempDir(), denyPolicy)

	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body %v", code, out)
	}
	if out["error"] != "denied_by_policy" {
		t.Fatalf("error = %v, want denied_by_policy", out["error"])
	}
	if out["rule"] != "never-delete" {
		t.Fatalf("rule = %v, want never-delete", out["rule"])
	}
	if _, ok := out["id"]; ok {
		t.Fatalf("rejected request has an id: %v", out)
	}
}

// TestK8sGrantStoresPolicyFields: the K8s grant document gains the two final
// fields policy_version and rules (the requirement rule names, in file
// order), as the SSH grant does.
func TestK8sGrantStoresPolicyFields(t *testing.T) {
	env := setupK8sServer(t)

	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)

	req := httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("grant: %d %s", rec.Code, rec.Body.String())
	}
	var g struct {
		PolicyVersion int      `json:"policy_version"`
		Rules         []string `json:"rules"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &g); err != nil {
		t.Fatal(err)
	}
	if g.PolicyVersion != 1 {
		t.Fatalf("policy_version = %d, want 1", g.PolicyVersion)
	}
	if len(g.Rules) != 1 || g.Rules[0] != "lab-pods" {
		t.Fatalf("rules = %v, want [lab-pods]", g.Rules)
	}

	// The fields are stored at the end of the document, after
	// approval_expires_at ("two final fields"), followed
	// by decision and allow_rule.
	raw := rec.Body.String()
	iPV := strings.LastIndex(raw, `"policy_version"`)
	iRules := strings.LastIndex(raw, `"rules"`)
	iDecision := strings.LastIndex(raw, `"decision"`)
	if iPV < 0 || iRules < 0 || iDecision < 0 {
		t.Fatalf("grant missing fields: %s", raw)
	}
	if !(iPV < iRules && iRules < iDecision && strings.Contains(raw, `"rules":["lab-pods"],"decision":"approve"`)) {
		t.Fatalf("policy fields are not in the final positions: %s", raw)
	}
}

// allowPolicy is a policy with an allow rule that pre-approves SSH status
// requests (commands) from agent assistant, plus the standard approve rules
// for everything else.
const allowPolicy = `group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-status" {
  decision = "allow"
  agents   = ["assistant", "worker"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["systemctl status *"]
  }
  max_ttl = "30m"
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts      = ["web1"]
    logins     = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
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
  approvers = ["ops"]
}
`

// TestSSHAllowPreApproved: an SSH request matched by an allow rule is
// created already approved, issued with a certificate (no passkey involved),
// the audit has auto_approved with the rule and policy_version, and the grant
// has decision "allow" and allow_rule.
func TestSSHAllowPreApproved(t *testing.T) {
	env := setupK8sServerWithPolicy(t, t.TempDir(), allowPolicy)

	code, out := env.sshRequest(t, env.token, nil)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatal("no id")
	}
	if out["state"] != "approved" {
		t.Fatalf("create state = %v, want approved", out["state"])
	}

	// The agent's GET returns an approved state with a certificate, and no
	// passkey was involved (no approvals, no decided_by person).
	gcode, st := env.getK8sStatus(t, id, env.token)
	if gcode != http.StatusOK {
		t.Fatalf("get: %d %v", gcode, st)
	}
	if st["state"] != "approved" {
		t.Fatalf("state = %v, want approved", st["state"])
	}
	cert, _ := st["certificate"].(string)
	if cert == "" {
		t.Fatal("no certificate issued")
	}
	if _, ok := st["decided_by"]; ok {
		t.Fatalf("decided_by present on a pre-approved request: %v", st)
	}

	// The grant has decision "allow" and the rule name (fetched with the
	// agent's bearer token: only the agent may read a
	// non-pending grant).
	req := httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	req.Header.Set("Authorization", "Bearer "+env.token)
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("grant: %d %s", rec.Code, rec.Body.String())
	}
	var g struct {
		Decision  string  `json:"decision"`
		AllowRule *string `json:"allow_rule"`
		Approvals []any   `json:"approvals"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &g); err != nil {
		t.Fatal(err)
	}
	if g.Decision != "allow" {
		t.Fatalf("grant decision = %q, want allow", g.Decision)
	}
	if g.AllowRule == nil || *g.AllowRule != "web-status" {
		t.Fatalf("grant allow_rule = %v, want web-status", g.AllowRule)
	}
	if len(g.Approvals) != 0 {
		t.Fatalf("grant approvals = %v, want empty (no passkey)", g.Approvals)
	}

	// The in-memory grant on the record is the same grant that was stored
	// (decision "allow", the allow rule name), not a pre-SetAllow copy.
	stRec := env.srv.RequestForTest(id)
	if stRec == nil {
		t.Fatal("request not found on the server")
	}
	if stRec.GrantDecisionForTest() != "allow" {
		t.Fatalf("record grant decision = %q, want allow", stRec.GrantDecisionForTest())
	}
	ra := stRec.AllowRuleForTest()
	if ra == nil || *ra != "web-status" {
		t.Fatalf("record allow_rule = %v, want web-status", ra)
	}

	// The audit has an auto_approved event with the rule and policy_version.
	raw := auditRaw(t, env)
	found := false
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		var ev struct {
			Event         string `json:"event"`
			Rule          string `json:"rule"`
			PolicyVersion int    `json:"policy_version"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		if ev.Event == "auto_approved" {
			found = true
			if ev.Rule != "web-status" {
				t.Fatalf("auto_approved rule = %q, want web-status", ev.Rule)
			}
			if ev.PolicyVersion != 1 {
				t.Fatalf("auto_approved policy_version = %d, want 1", ev.PolicyVersion)
			}
		}
	}
	if !found {
		t.Fatalf("no auto_approved audit event: %s", raw)
	}
}

// TestSSHNoAllowRuleGoesPending: an SSH request matched by no allow rule
// (full shell, not the status command) still goes pending and needs a passkey
// approval (Server).
func TestSSHNoAllowRuleGoesPending(t *testing.T) {
	env := setupK8sServerWithPolicy(t, t.TempDir(), allowPolicy)

	code, out := env.sshRequest(t, env.token, map[string]any{"command": "rm -rf /var/tmp"})
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	if out["state"] != "pending" {
		t.Fatalf("create state = %v, want pending", out["state"])
	}

	// No certificate yet; it is still pending.
	_, st := env.getK8sStatus(t, id, env.token)
	if st["state"] != "pending" {
		t.Fatalf("state = %v, want pending", st["state"])
	}
	if _, ok := st["certificate"]; ok {
		t.Fatalf("pending request has a certificate: %v", st)
	}

	// Approving with a passkey works as usual.
	acode, aout := env.approveK8s(t, id)
	if acode != http.StatusOK {
		t.Fatalf("approve: %d %v", acode, aout)
	}
	if aout["state"] != "approved" {
		t.Fatalf("approve state = %v, want approved", aout["state"])
	}
}

// TestSSHAllowUseCountLimit: an agent that has been pre-approved 20 times by
// one allow rule within the last hour is no longer pre-approved by it (the
// request falls through to the approve rule and goes pending); after the
// clock moves forward 61 minutes the rule applies again, and a different
// agent is not affected by the first agent's count (the limit is 20 per
// hour per agent per rule).
func TestSSHAllowUseCountLimit(t *testing.T) {
	env := setupK8sServerWithPolicy(t, t.TempDir(), allowPolicy)
	now := time.Now().Truncate(time.Second)
	env.srv.SetNow(func() time.Time { return now })
	defer env.srv.SetNow(func() time.Time { return time.Now() })

	// 20 pre-approved requests under the allow rule within one hour.
	for i := 0; i < 20; i++ {
		code, out := env.sshRequest(t, env.token, nil)
		if code != http.StatusCreated {
			t.Fatalf("create %d: %d %v", i, code, out)
		}
		if out["state"] != "approved" {
			t.Fatalf("create %d: state = %v, want approved", i, out["state"])
		}
	}

	// The 21st request, matched by the web-access approve rule too, is
	// pending (not pre-approved).
	code, out := env.sshRequest(t, env.token, nil)
	if code != http.StatusCreated {
		t.Fatalf("create 21: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("create 21: state = %v, want pending (20/hour limit)", out["state"])
	}

	// A different agent, whose own usage count is under 20, is not affected
	// by the first agent's count.
	wcode, wout := env.sshRequest(t, "other-k8s", nil)
	if wcode != http.StatusCreated {
		t.Fatalf("worker create: %d %v", wcode, wout)
	}
	if wout["state"] != "approved" {
		t.Fatalf("worker: state = %v, want approved (per-agent count)", wout["state"])
	}

	// 21 requests (20 approved + this one) → the count has aged out of the
	// hour, so the next request is pre-approved again.
	env.srv.SetNow(func() time.Time { return now.Add(61 * time.Minute) })
	code, out = env.sshRequest(t, env.token, nil)
	if code != http.StatusCreated {
		t.Fatalf("create after 61 min: %d %v", code, out)
	}
	if out["state"] != "approved" {
		t.Fatalf("create after 61 min: state = %v, want approved (count aged out)", out["state"])
	}
}

// k8sAllowPolicy is a policy with an allow rule for agent assistant that
// pre-approves pods:watch requests (plus the standard approve rules).
const k8sAllowPolicy = `group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "lab-watch" {
  decision = "allow"
  agents   = ["assistant"]
  k8s {
    cluster    = "` + k8sCluster + `"
    namespaces = ["` + k8sTargetNS + `"]
    resources  = ["pods"]
    verbs      = ["watch"]
  }
  max_ttl = "15m"
}

rule "web-status" {
  decision = "allow"
  agents   = ["assistant", "worker"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["systemctl status *"]
  }
  max_ttl = "30m"
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts      = ["web1"]
    logins     = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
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
  approvers = ["ops"]
}
`

// TestK8sAllowPreApproved: a K8s request matched by an allow rule is
// created already approved, issued with a token exactly as after a human
// approval (no passkey involved), the 201 response carries allow_rule (so
// the MCP client can say "Pre-approved by rule lab-watch"), the grant has
// decision "allow" and allow_rule, and the audit has auto_approved with the
// rule (Server).
func TestK8sAllowPreApproved(t *testing.T) {
	env := setupK8sServerWithPolicy(t, t.TempDir(), k8sAllowPolicy)
	// The fake API server's TokenRequest endpoint needs a body.
	env.fake.tokenResp = tokenBody("SECRET-TOKEN-allow", time.Now().Add(660*time.Second))

	// Probe the issue pipeline directly: create a pending request and approve it
	// through the normal flow, to see whether issueK8s succeeds at all.
	code, out := env.k8sRequest(t, k8sBody(map[string]any{
		"rules":       []map[string]any{{"resource": "pods", "verbs": []string{"watch"}, "names": []string{"web-7d9f"}}},
		"ttl_seconds": 600,
		"reason":      "allow rule test",
	}), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatal("no id")
	}
	if out["state"] != "approved" {
		b, _ := os.ReadFile(filepath.Join(env.dir, "audit.jsonl"))
		t.Fatalf("create state = %v, want approved\naudit:\n%s", out["state"], b)
	}
	// The 201 response carries the rule name so the MCP client can say
	// "Pre-approved by rule lab-watch".
	if out["allow_rule"] != "lab-watch" {
		t.Fatalf("create allow_rule = %v, want lab-watch", out["allow_rule"])
	}

	// The agent's GET returns an approved state with a token, and no
	// passkey was involved (no decided_by person).
	gcode, st := env.getK8sStatus(t, id, env.token)
	if gcode != http.StatusOK {
		t.Fatalf("get: %d %v", gcode, st)
	}
	if st["state"] != "approved" {
		t.Fatalf("state = %v, want approved", st["state"])
	}
	tok, _ := st["token"].(string)
	if tok == "" {
		t.Fatal("no token issued")
	}
	if _, ok := st["decided_by"]; ok {
		t.Fatalf("decided_by present on a pre-approved request: %v", st)
	}

	// The grant has decision "allow" and the rule name, and no approvals
	// (fetched with the agent's bearer token: only the agent may read a
	// non-pending grant).
	req := httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	req.Header.Set("Authorization", "Bearer "+env.token)
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("grant: %d %s", rec.Code, rec.Body.String())
	}
	var g struct {
		Decision  string  `json:"decision"`
		AllowRule *string `json:"allow_rule"`
		Approvals []any   `json:"approvals"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &g); err != nil {
		t.Fatal(err)
	}
	if g.Decision != "allow" {
		t.Fatalf("grant decision = %q, want allow", g.Decision)
	}
	if g.AllowRule == nil || *g.AllowRule != "lab-watch" {
		t.Fatalf("grant allow_rule = %v, want lab-watch", g.AllowRule)
	}
	if len(g.Approvals) != 0 {
		t.Fatalf("grant approvals = %v, want empty (no passkey)", g.Approvals)
	}

	// The in-memory grant on the record is the stored one (decision
	// "allow", the allow rule name).
	stRec := env.srv.RequestForTest(id)
	if stRec == nil {
		t.Fatal("request not found on the server")
	}
	if stRec.GrantDecisionForTest() != "allow" {
		t.Fatalf("record grant decision = %q, want allow", stRec.GrantDecisionForTest())
	}
	ra := stRec.AllowRuleForTest()
	if ra == nil || *ra != "lab-watch" {
		t.Fatalf("record allow_rule = %v, want lab-watch", ra)
	}

	// The audit has an auto_approved event with the rule and
	// policy_version.
	raw := auditRaw(t, env)
	found := false
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		var ev struct {
			Event         string `json:"event"`
			Rule          string `json:"rule"`
			PolicyVersion int    `json:"policy_version"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		if ev.Event == "auto_approved" {
			found = true
			if ev.Rule != "lab-watch" {
				t.Fatalf("auto_approved rule = %q, want lab-watch", ev.Rule)
			}
			if ev.PolicyVersion != 1 {
				t.Fatalf("auto_approved policy_version = %d, want 1", ev.PolicyVersion)
			}
		}
	}
	if !found {
		t.Fatalf("no auto_approved audit event: %s", raw)
	}
}

// TestSSHCreateResponseAllowRule: an SSH request pre-approved by an allow
// rule returns 201 with allow_rule in the body; a request matched by no allow rule returns no allow_rule.
func TestSSHCreateResponseAllowRule(t *testing.T) {
	env := setupK8sServerWithPolicy(t, t.TempDir(), allowPolicy)

	code, out := env.sshRequest(t, env.token, nil)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	if out["state"] != "approved" {
		t.Fatalf("create state = %v, want approved", out["state"])
	}
	if out["allow_rule"] != "web-status" {
		t.Fatalf("create allow_rule = %v, want web-status", out["allow_rule"])
	}

	// No allow rule applies to this one: pending, no allow_rule.
	code, out = env.sshRequest(t, env.token, map[string]any{"command": "rm -rf /var/tmp"})
	if code != http.StatusCreated {
		t.Fatalf("create 2: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("create 2 state = %v, want pending", out["state"])
	}
	if _, ok := out["allow_rule"]; ok {
		t.Fatalf("pending create carries allow_rule: %v", out)
	}
}
