// Tests for the MCP K8s tools:
// aja_k8s_request and aja_k8s_wait against the in-process server with a fake
// Kubernetes API server. Covers approved (kubeconfig written, token never in
// the result), denied, expired and wait-timeout (state: pending).

package mcp_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/client"
	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/k8sclient"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"github.com/ajahq/aja/internal/server"
)

// ---------------------------------------------------------------------------
// Fake Kubernetes API server (minimal: ServiceAccount/Role/RoleBinding
// creates and the TokenRequest endpoint).

type fakeK8sAPI struct {
	mu     sync.Mutex
	token  string
	expiry time.Time
	// calls records "METHOD path" for every request.
	calls []string
	// bodies records the JSON body of every POST request (tests
	// inspect the posted recipient_key and the AccessGrant spec).
	bodies map[string]map[string]any
	// agStatus, when non-empty, is the operator status the fake returns on
	// GET /apis/aja.dev/v1alpha1/accessgrants/<name> (the
	// operator seals the token to the agent's recipient key).
	agStatus map[string]any
}

func newFakeK8sAPI() *fakeK8sAPI {
	return &fakeK8sAPI{token: "k8s-bearer-secret", expiry: time.Now().Add(30 * time.Minute).UTC(), bodies: map[string]map[string]any{}}
}

// bodyAt returns the recorded JSON body of the first POST whose path has
// the given prefix.
func (f *fakeK8sAPI) bodyAt(prefix string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	for p, b := range f.bodies {
		if strings.HasPrefix(p, prefix) {
			return b
		}
	}
	return nil
}

// callList returns the recorded "METHOD path" lines.
func (f *fakeK8sAPI) callList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// mcpAccessGrantStatus builds the AccessGrant status exactly in the
// operator's shape (the raw JSON the operator writes, not a marshal of
// aja's own struct). Issued carries the given base64 sealed token and
// expires 1800 s from now.
func mcpAccessGrantStatus(phase, sealedToken string) map[string]any {
	if phase != "Issued" {
		return map[string]any{"phase": phase}
	}
	return map[string]any{
		"phase":          "Issued",
		"grantDigest":    "ab..",
		"namespace":      "aja-lab",
		"serviceAccount": "aja-identities/aja-x",
		"issuedAt":       time.Now().Unix(),
		"expiresAt":      time.Now().Add(1800 * time.Second).Unix(),
		"sealedToken":    sealedToken,
	}
}

func (f *fakeK8sAPI) handler(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	w.Header().Set("Content-Type", "application/json")
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+path)
	agStatus := f.agStatus
	f.mu.Unlock()
	switch {
	case r.Method == "POST" && strings.HasSuffix(path, "/token"):
		f.mu.Lock()
		tok, exp := f.token, f.expiry
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"apiVersion": "authentication.k8s.io/v1",
			"kind":       "TokenRequest",
			"status": map[string]any{
				"token":               tok,
				"expirationTimestamp": exp.Format(time.RFC3339),
			},
		})
	case strings.HasPrefix(path, "/apis/aja.dev/v1alpha1/accessgrants/"):
		if r.Method == "POST" {
			var obj map[string]any
			_ = json.NewDecoder(r.Body).Decode(&obj)
			f.mu.Lock()
			f.bodies[path] = obj
			f.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(obj)
			return
		}
		// GET: the object exists; status is whatever the operator wrote.
		if agStatus == nil {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"apiVersion": "aja.dev/v1alpha1",
				"kind":       "AccessGrant",
				"metadata":   map[string]any{"name": strings.TrimPrefix(path, "/apis/aja.dev/v1alpha1/accessgrants/")},
			})
			return
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"apiVersion": "aja.dev/v1alpha1",
			"kind":       "AccessGrant",
			"status":     agStatus,
		})
	case r.Method == "GET":
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{}})
	case r.Method == "POST":
		var obj map[string]any
		_ = json.NewDecoder(r.Body).Decode(&obj)
		f.mu.Lock()
		f.bodies[path] = obj
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(obj)
	default:
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{})
	}
}

// ---------------------------------------------------------------------------
// Environment: in-process server + fake API + registered soft passkey.

const (
	k8sCluster    = "prod"
	k8sIdentityNS = "aja-identities"
	k8sTargetNS   = "aja-lab"
)

type k8sMCPEnv struct {
	base   string
	token  string
	fake   *fakeK8sAPI
	h      http.Handler
	srv    *server.Server
	reg    string // spki b64
	priv   ed25519.PrivateKey
	credID string
}

// setupK8sMCPEnv is setupK8sMCPEnvWithMode for a direct-mode cluster.
func setupK8sMCPEnv(t *testing.T) *k8sMCPEnv {
	return setupK8sMCPEnvWithMode(t, "direct")
}

// newK8sMCPSession points HOME at a fresh directory (returned) and the agent
// token at env's, and connects an MCP session with the ssh and k8s tools.
func newK8sMCPSession(t *testing.T, env *k8sMCPEnv) (*mcpSession, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("AJA_TOKEN", env.token)
	cli, err := client.New(env.base, env.token)
	if err != nil {
		t.Fatal(err)
	}
	k8sCli, err := k8sclient.New(env.base, env.token)
	if err != nil {
		t.Fatal(err)
	}
	return newMCPSession(t, cli, k8sCli), home
}

// decide fetches the grant bytes and posts a soft-passkey approval or denial.
func (e *k8sMCPEnv) decide(t *testing.T, id, action string) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	req.Header.Set("Authorization", "Bearer "+e.token)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	digest := sha256.Sum256(rec.Body.Bytes())
	challenge := digest[:]
	if action == "deny" {
		challenge = grant.DenyChallenge(digest[:])
	}
	a := softkey.Assert(e.priv, e.reg, -8, e.credID, challenge, "https://aja.example.com", testRPID, 0x05)
	body := map[string]any{
		"credential_id":      a.CredentialID,
		"client_data_json":   a.ClientDataJSON,
		"authenticator_data": a.AuthenticatorData,
		"signature":          a.Signature,
	}
	raw, _ := json.Marshal(body)
	req2 := httptest.NewRequest("POST", "/api/requests/"+id+"/"+action, strings.NewReader(string(raw)))
	rec2 := httptest.NewRecorder()
	e.h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("%s: HTTP %d %s", action, rec2.Code, rec2.Body.String())
	}
}

// ---------------------------------------------------------------------------
// MCP plumbing.

// The MCP session (mcpSession) is defined in session_test.go: it starts
// the MCP server and connects a client to it over the SDK's in-memory
// transport.

// assertNoToken fails if the result contains the bearer token.
func assertNoToken(t *testing.T, res map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(res)
	if strings.Contains(string(raw), "k8s-bearer-secret") {
		t.Fatalf("result contains the token: %s", raw)
	}
}

// requestK8s calls aja_k8s_request and returns the request id.
func (s *mcpSession) requestK8s() string {
	s.t.Helper()
	text := s.callToolText("aja_k8s_request", map[string]any{
		"cluster":     k8sCluster,
		"namespace":   k8sTargetNS,
		"rules":       []string{`pods:delete:web-7d9f`},
		"ttl_minutes": 30,
		"reason":      "mcp k8s test",
	})
	var reqID string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "Request ") {
			reqID = strings.Fields(line)[1]
		}
	}
	if !strings.HasPrefix(reqID, "req_") {
		s.t.Fatalf("no request id in %q", text)
	}
	if !strings.Contains(text, "/r/"+reqID) {
		s.t.Fatalf("missing approve URL in %q", text)
	}
	return reqID
}

// ---------------------------------------------------------------------------
// Tests.

func TestMCPK8sApproved(t *testing.T) {
	env := setupK8sMCPEnv(t)
	sess, home := newK8sMCPSession(t, env)

	// tools/list shows the K8s tools.
	names := map[string]bool{}
	for _, tool := range sess.listTools() {
		names[tool.Name] = true
	}
	if !names["aja_k8s_request"] || !names["aja_k8s_wait"] {
		t.Fatalf("K8s tools not registered: %v", names)
	}

	id := sess.requestK8s()
	env.decide(t, id, "approve")

	res := sess.callTool("aja_k8s_wait", map[string]any{"id": id, "timeout_seconds": 10, "cluster": k8sCluster})
	assertNoToken(t, res)
	text := resultText(t, res)
	if !strings.Contains(text, "state: approved") {
		t.Fatalf("wait result not approved: %q", text)
	}
	if !strings.Contains(text, "valid_before:") {
		t.Fatalf("wait result missing valid_before: %q", text)
	}
	var kcPath string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "KUBECONFIG=") {
			kcPath = strings.TrimPrefix(line, "KUBECONFIG=")
		}
	}
	if kcPath == "" {
		t.Fatalf("no KUBECONFIG path in %q", text)
	}
	wantPath := filepath.Join(home, ".aja-poc", "requests", id, "kubeconfig")
	if kcPath != wantPath {
		t.Fatalf("KUBECONFIG path = %q, want %q", kcPath, wantPath)
	}

	// The kubeconfig file: dir 0700, file 0600, correct contents, token
	// present in the file.
	ide, err := os.Stat(filepath.Dir(kcPath))
	if err != nil {
		t.Fatal(err)
	}
	if m := ide.Mode().Perm(); m != 0700 {
		t.Fatalf("dir mode = %o, want 0700", m)
	}
	fi, err := os.Stat(kcPath)
	if err != nil {
		t.Fatal(err)
	}
	if m := fi.Mode().Perm(); m != 0600 {
		t.Fatalf("file mode = %o, want 0600", m)
	}
	raw, err := os.ReadFile(kcPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		CurrentContext string `json:"current-context"`
		Clusters       []struct {
			Cluster struct {
				Server                   string `json:"server"`
				CertificateAuthorityData string `json:"certificate-authority-data"`
			} `json:"cluster"`
		} `json:"clusters"`
		Contexts []struct {
			Context struct {
				Namespace string `json:"namespace"`
			} `json:"context"`
		} `json:"contexts"`
		Users []struct {
			User struct {
				Token string `json:"token"`
			} `json:"user"`
		} `json:"users"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.CurrentContext != "cluster:prod" {
		t.Fatalf("current-context = %q", doc.CurrentContext)
	}
	if len(doc.Clusters) != 1 || doc.Clusters[0].Cluster.Server == "" {
		t.Fatalf("clusters = %+v", doc.Clusters)
	}
	gotCA, err := base64.StdEncoding.DecodeString(doc.Clusters[0].Cluster.CertificateAuthorityData)
	if err != nil {
		t.Fatalf("CA not base64: %v", err)
	}
	if len(gotCA) == 0 {
		t.Fatal("CA empty")
	}
	if len(doc.Contexts) != 1 || doc.Contexts[0].Context.Namespace != k8sTargetNS {
		t.Fatalf("contexts = %+v", doc.Contexts)
	}
	if len(doc.Users) != 1 || doc.Users[0].User.Token != "k8s-bearer-secret" {
		t.Fatalf("users = %+v", doc.Users)
	}
}

// TestMCPK8sWaitNotApproved: a wait on a request that is denied, still pending
// (the wait times out) or expired (the clock is past the 600 s approval
// window) says its state, never carries a token or a KUBECONFIG, and writes no
// kubeconfig.
func TestMCPK8sWaitNotApproved(t *testing.T) {
	for _, tc := range []struct {
		state   string
		timeout int
		arrange func(t *testing.T, env *k8sMCPEnv, id string)
	}{
		{"denied", 10, func(t *testing.T, env *k8sMCPEnv, id string) { env.decide(t, id, "deny") }},
		{"pending", 2, func(*testing.T, *k8sMCPEnv, string) {}}, // not approved: stays pending
		{"expired", 10, func(t *testing.T, env *k8sMCPEnv, id string) {
			now := time.Now()
			env.srv.SetNow(func() time.Time { return now.Add(601 * time.Second) })
		}},
	} {
		t.Run(tc.state, func(t *testing.T) {
			env := setupK8sMCPEnv(t)
			sess, home := newK8sMCPSession(t, env)
			id := sess.requestK8s()
			tc.arrange(t, env, id)

			res := sess.callTool("aja_k8s_wait", map[string]any{"id": id, "timeout_seconds": tc.timeout})
			assertNoToken(t, res)
			text := resultText(t, res)
			if !strings.Contains(text, "state: "+tc.state) {
				t.Fatalf("wait result not %s: %q", tc.state, text)
			}
			if strings.Contains(text, "KUBECONFIG") {
				t.Fatalf("%s result must not have KUBECONFIG: %q", tc.state, text)
			}
			if _, err := os.Stat(filepath.Join(home, ".aja-poc", "requests", id, "kubeconfig")); !os.IsNotExist(err) {
				t.Fatalf("kubeconfig must not exist for a %s request", tc.state)
			}
		})
	}
}

func TestMCPK8sWaitNoID(t *testing.T) {
	env := setupK8sMCPEnv(t)
	sess, _ := newK8sMCPSession(t, env)

	text := sess.callToolText("aja_k8s_wait", map[string]any{})
	if text != "bad_arguments" {
		t.Fatalf("wait with no id = %q, want bad_arguments", text)
	}
}

func TestMCPK8sWaitNoCluster(t *testing.T) {
	env := setupK8sMCPEnv(t)
	sess, home := newK8sMCPSession(t, env)

	id := sess.requestK8s()
	env.decide(t, id, "approve")

	res := sess.callTool("aja_k8s_wait", map[string]any{"id": id, "timeout_seconds": 10})
	assertNoToken(t, res)
	text := resultText(t, res)
	if text == "bad_arguments" {
		t.Fatalf("wait without cluster returned bad_arguments: %q", text)
	}
	if !strings.Contains(text, "state: approved") {
		t.Fatalf("wait result not approved: %q", text)
	}
	var kcPath string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "KUBECONFIG=") {
			kcPath = strings.TrimPrefix(line, "KUBECONFIG=")
		}
	}
	wantPath := filepath.Join(home, ".aja-poc", "requests", id, "kubeconfig")
	if kcPath != wantPath {
		t.Fatalf("KUBECONFIG path = %q, want %q", kcPath, wantPath)
	}
}

func TestMCPK8sRequestBadRule(t *testing.T) {
	env := setupK8sMCPEnv(t)
	sess, _ := newK8sMCPSession(t, env)

	text := sess.callToolText("aja_k8s_request", map[string]any{
		"cluster":     k8sCluster,
		"namespace":   k8sTargetNS,
		"rules":       []string{`pods`},
		"ttl_minutes": 30,
		"reason":      "bad rule test",
	})
	if text != "bad_rule" {
		t.Fatalf("request with bad rule = %q, want bad_rule", text)
	}
}
