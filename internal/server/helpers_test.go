package server_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"github.com/ajahq/aja/internal/policy"
	"github.com/ajahq/aja/internal/server"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

const (
	testOrigin = "https://aja.example.com"
	testRPID   = "aja.example.com"
)

// testPolicy returns a valid test policy for the given cluster name. The
// policy allows the test requests (agent assistant, host web1 with logins
// deploy/readonly, the given cluster with namespace aja-lab) with approval
// by the bootstrap person, so that the pre-policy tests keep working:
// policy evaluation at submission succeeds and the request becomes pending.
func testPolicy(cluster string, extraLogins ...string) string {
	loginList := "[\"deploy\""
	for _, l := range extraLogins {
		loginList += ", \"" + l + "\""
	}
	loginList += "]"
	k8sRule := ""
	if cluster != "" {
		k8sRule = `
rule "lab-pods" {
  agents = ["*"]
  k8s {
    cluster    = "` + cluster + `"
    namespaces = ["aja-lab"]
    resources  = ["pods", "pods/log", "deployments.apps"]
    verbs      = ["get", "list", "delete", "watch", "patch"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
}
`
	}
	return `group "ops" {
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
    logins = ` + loginList + `
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
` + k8sRule
}

// addPolicyConfig adds the required policy config fields to a test config: policy_file, policy_history_dir, bootstrap_person
// (and drops the removed full_shell_logins, which is now policy-driven). The
// policy allows the SSH and K8s requests of the tests; cluster is the name
// of the cluster in the config ("" for none). policyText overrides the
// policy file contents (empty: the default test policy).
func addPolicyConfig(t *testing.T, cfg map[string]any, dir, cluster, policyText string, extraLogins ...string) (string, error) {
	t.Helper()
	if _, ok := cfg["policy_file"]; !ok {
		histDir := filepath.Join(dir, "policy-history")
		if err := os.MkdirAll(histDir, 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "policy.aja")
		text := policyText
		if text == "" {
			text = testPolicy(cluster, extraLogins...)
		}
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		cfg["policy_file"] = path
		cfg["policy_history_dir"] = histDir
	}
	if _, ok := cfg["bootstrap_person"]; !ok {
		cfg["bootstrap_person"] = "gracie"
	}
	if pl, ok := cfg["policy"].(map[string]any); ok {
		delete(pl, "full_shell_logins")
		if _, ok := pl["k8s_max_ttl_seconds"]; !ok {
			pl["k8s_max_ttl_seconds"] = 3600
		}
		offRequestLimits(pl)
	}
	return cfg["policy_file"].(string), nil
}

type testEnv struct {
	srv        *server.Server
	regToken   string
	token      string // raw bearer token of agent "assistant"
	otherToken string // raw bearer token of agent "worker"
	agentPub   string // authorized-key line of the agent
	agentPriv  ed25519.PrivateKey
	caPub      ssh.PublicKey
	policyPath string // path to the policy file

	// auditFile is the audit file of this env's server (defaults to
	// <dir>/audit.jsonl; tests that build their own config set it).
	auditFile string

	// bootstrapPasskey is the first (bootstrap) passkey registered by
	// setupCharterServer; it belongs to the bootstrap person (a policy
	// approver) and is used to create invites for other people.
	bootstrapPasskey *softPasskey
}

// stripMovedKeysIfMigrated removes the keys that moved out of the config in
// 0.4 (agents, hosts, clusters, the TTL limits, aws.accounts, oidc.subjects)
// from a config map when the state directory already holds the three texts: a
// restart on a migrated directory is refused with them, the way a real
// config file has them removed by the migration.
func stripMovedKeysIfMigrated(cfg map[string]any, dir string) {
	if _, err := os.Stat(filepath.Join(dir, "rules.aja")); err != nil {
		return
	}
	delete(cfg, "agents")
	delete(cfg, "hosts")
	delete(cfg, "clusters")
	if p, ok := cfg["policy"].(map[string]any); ok {
		delete(p, "max_ttl_seconds")
		delete(p, "k8s_max_ttl_seconds")
	}
	if a, ok := cfg["aws"].(map[string]any); ok {
		delete(a, "accounts")
	}
	if o, ok := cfg["oidc"].(map[string]any); ok {
		delete(o, "subjects")
	}
	if _, ok := cfg["secrets_dir"]; !ok {
		cfg["secrets_dir"] = filepath.Join(dir, "secrets")
	}
}

// rulesPath is the path of the Rules text file rules.aja: the policy file
// (policyPath) is the 0.3 file the first start migrates and removes, so a
// test that reads or writes the policy after the start uses this path.
func (e *testEnv) rulesPath() string {
	return filepath.Join(filepath.Dir(e.policyPath), "rules.aja")
}

type softPasskey struct {
	spki   string
	credID string
	priv   ed25519.PrivateKey
}

// setupServerInDir is setupServer with the config placed in a caller-chosen
// dir (so a test can restart the server from the same state dir) and an
// optional mutator for the config map (nil: default config).
func setupServerInDir(t *testing.T, dir string, mutate func(cfg map[string]any)) *testEnv {
	t.Helper()

	// CA key. A restart in the same dir keeps the CA: the key is pinned.
	var caPubKey ssh.PublicKey
	if raw, rerr := os.ReadFile(filepath.Join(dir, "ca_ed25519")); rerr == nil {
		rk, perr := ssh.ParseRawPrivateKey(raw)
		if perr != nil {
			t.Fatal(perr)
		}
		sg, perr := ssh.NewSignerFromKey(rk)
		if perr != nil {
			t.Fatal(perr)
		}
		caPubKey = sg.PublicKey()
	} else {
		caPubRaw, caPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		caPubKey, err = ssh.NewPublicKey(caPubRaw)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeOpenSSHKey(caPriv, filepath.Join(dir, "ca_ed25519")); err != nil {
			t.Fatal(err)
		}
	}

	// Agent key.
	agentPubLine, agentPriv := newAgentKey(t)

	// Host key.
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromSigner(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	hostKeyLine := string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))

	// Config.
	token := "agent-token-123"
	otherToken := "agent-token-456"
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
			"worker":    map[string]any{"token_sha256": sha256Hex(otherToken)},
		},
		"hosts": map[string]any{
			"web1": map[string]any{
				"address":   "192.0.2.10:22",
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
	if mutate != nil {
		mutate(cfg)
	}
	policyPath, _ := addPolicyConfig(t, cfg, dir, "", "")
	stripMovedKeysIfMigrated(cfg, dir)
	cfgRaw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "poc.json")
	if err := os.WriteFile(cfgPath, cfgRaw, 0600); err != nil {
		t.Fatal(err)
	}

	s := mustServer(t, cfgPath)
	// Stop the background loops (the sweepers) and wait for them before the
	// temp dir is removed: a sweeper that still writes state.json would make
	// the RemoveAll fail with "directory not empty". Cleanups run last in,
	// first out, so this runs before the t.TempDir cleanup.
	t.Cleanup(s.Stop)

	return &testEnv{
		srv:        s,
		regToken:   s.RegistrationToken(),
		token:      token,
		otherToken: otherToken,
		agentPub:   agentPubLine,
		agentPriv:  agentPriv,
		caPub:      caPubKey,
		policyPath: policyPath,
		auditFile:  filepath.Join(dir, "audit.jsonl"),
	}
}

// setupServer builds a server on a temp config.
func setupServer(t *testing.T) *testEnv {
	t.Helper()
	return setupServerInDir(t, t.TempDir(), nil)
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// lifecycleEvents returns the names with request-lifecycle events dropped
// (passkey_registered, passkey_added, passkey_removed, signed_in,
// invite_redeemed, invite_created), which tests that compare a full list of
// audit event names do not care about.
func lifecycleEvents(names []string) []string {
	skip := map[string]bool{
		"passkey_registered": true,
		"passkey_added":      true,
		"passkey_removed":    true,
		"signed_in":          true,
		"invite_redeemed":    true,
		"invite_created":     true,
		"key_generated":      true,
		"ca_pinned":          true,
		"saml_pinned":        true,
		"sessions_restored":  true,
		"model_migrated":     true, // the first start of a 0.3-shaped fixture migrates it
		"agent_migrated":     true, // ... and enrolls its config agents
	}
	var out []string
	for _, n := range names {
		if !skip[n] {
			out = append(out, n)
		}
	}
	return out
}

// writeOpenSSHKey writes an OpenSSH private key (as ssh-keygen -t ed25519
// would) to path with mode 0600. ssh.MarshalPrivateKey only accepts the raw
// key, not an ssh.Signer, so the raw key is passed directly.
func writeOpenSSHKey(priv ed25519.PrivateKey, path string) error {
	block, err := ssh.MarshalPrivateKey(ed25519.PrivateKey(priv), "")
	if err != nil {
		return err
	}
	return os.WriteFile(path, pem.EncodeToMemory(block), 0600)
}

// post posts a JSON body and returns the status code and decoded object.
func (env *testEnv) post(t *testing.T, h http.Handler, method, path, token string, body any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// createRequest posts a valid request as the env's agent.
func createRequest(t *testing.T, env *testEnv, h http.Handler, opts map[string]any) (int, map[string]any) {
	t.Helper()
	body := map[string]any{
		"host":        "web1",
		"login":       "deploy",
		"public_key":  env.agentPub,
		"ttl_seconds": 600,
		"command":     "echo hello",
		"reason":      "testing",
	}
	for k, v := range opts {
		body[k] = v
	}
	return env.post(t, h, "POST", "/api/requests", env.token, body)
}

// getGrant fetches the raw grant bytes and the X-Aja-State header.
func getGrant(t *testing.T, env *testEnv, h http.Handler, id string) ([]byte, string) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Body.Bytes(), rec.Result().Header.Get("X-Aja-State")
}

// registerSoftPasskey registers a fresh soft passkey via /api/register.
func registerSoftPasskey(t *testing.T, env *testEnv, h http.Handler, credID string) *softPasskey {
	t.Helper()
	spki, priv, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	code, out := env.post(t, h, "POST", "/api/register", "", withAtt(map[string]any{
		"token": env.regToken,
		"name":  "test-phone",
	}, attest(t, h, "bootstrap", env.regToken, priv, credID)))
	if code != 200 {
		t.Fatalf("register: status %d body %v", code, out)
	}
	return &softPasskey{spki: spki, credID: credID, priv: priv}
}

// buildAssertion builds a soft-passkey assertion over SHA-256 of the grant
// bytes.
func buildAssertion(t *testing.T, reg *softPasskey, credID string, grantBytes []byte) map[string]any {
	t.Helper()
	digest := sha256.Sum256(grantBytes)
	return buildAssertionChallenge(t, reg, credID, digest[:])
}

// buildAssertionChallenge signs the given challenge with the passkey.
func buildAssertionChallenge(t *testing.T, reg *softPasskey, credID string, challenge []byte) map[string]any {
	t.Helper()
	res := softkey.Assert(reg.priv, reg.spki, -8, credID, challenge, testOrigin, testRPID, 0x05)
	return map[string]any{
		"credential_id":      res.CredentialID,
		"client_data_json":   res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData,
		"signature":          res.Signature,
	}
}

// postAssertion posts an assertion to /approve or /deny.
func postAssertion(t *testing.T, env *testEnv, h http.Handler, id, path string, assertion map[string]any) (int, map[string]any) {
	t.Helper()
	return env.post(t, h, "POST", "/api/requests/"+id+path, "", assertion)
}

// signinSoftPasskey signs in with an already-registered soft passkey and
// returns the session cookie value. reg must be the passkey registered
// earlier (via registerSoftPasskey).
func signinSoftPasskey(t *testing.T, env *testEnv, h http.Handler, reg *softPasskey) string {
	t.Helper()
	return signinSoftPasskeyWithCredential(t, env, h, reg, "")
}

// signinSoftPasskeyWithCredential signs in with the given registered passkey
// (credentialID must match reg's registered id). Returns the session cookie.
func signinSoftPasskeyWithCredential(t *testing.T, env *testEnv, h http.Handler, reg *softPasskey, credID string) string {
	t.Helper()
	if credID == "" {
		credID = reg.credID
	}
	// Begin sign-in to get a nonce.
	req := httptest.NewRequest("POST", "/api/signin/begin", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("signin begin: %d", rec.Code)
	}
	var begin struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &begin); err != nil {
		t.Fatal(err)
	}
	if begin.Nonce == "" {
		t.Fatal("no nonce")
	}
	nonceBytes, err := base64.RawURLEncoding.DecodeString(begin.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	// Compute the sign-in challenge exactly as the page does:
	// SHA-256( UTF-8("aja-poc signin") || 0x00 || nonce_bytes ).
	challenge := sha256.Sum256(append(append([]byte("aja-poc signin"), 0x00), nonceBytes...))

	res := softkey.Assert(reg.priv, reg.spki, -8, credID, challenge[:], testOrigin, testRPID, 0x05)
	body := map[string]any{
		"nonce":              begin.Nonce,
		"credential_id":      res.CredentialID,
		"client_data_json":   res.ClientDataJSON,
		"authenticator_data": res.AuthenticatorData,
		"signature":          res.Signature,
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req2 := httptest.NewRequest("POST", "/api/signin/finish", strings.NewReader(string(raw)))
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("signin finish: %d %s", rec2.Code, rec2.Body.String())
	}
	cookies := rec2.Result().Cookies()
	for _, c := range cookies {
		if c.Name == "aja_session" {
			return c.Value
		}
	}
	t.Fatal("no session cookie set")
	return ""
}

// get posts a GET with the agent token and decodes the response.
func (env *testEnv) get(t *testing.T, h http.Handler, id string) map[string]any {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/requests/"+id, nil)
	req.Header.Set("Authorization", "Bearer "+env.token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("GET /api/requests/%s: bad JSON: %v", id, err)
	}
	return out
}

// sshAgentSigner returns an ssh.Signer for the env's agent private key.
func (env *testEnv) sshAgentSigner(t *testing.T) ssh.Signer {
	t.Helper()
	signer, err := ssh.NewSignerFromSigner(env.agentPriv)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// certSigner presents a certificate, signing with the agent's private key.
type certSigner struct {
	cert   *ssh.Certificate
	signer ssh.Signer
}

func (c *certSigner) PublicKey() ssh.PublicKey { return c.cert }
func (c *certSigner) Sign(rand2 io.Reader, data []byte) (*ssh.Signature, error) {
	return c.signer.Sign(rand2, data)
}

// startSSHServer starts an in-process ssh server trusting the given checker.
func startSSHServer(t *testing.T, checker *ssh.CertChecker) net.Listener {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromSigner(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: checker.Authenticate,
	}
	cfg.AddHostKey(hostSigner)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				sconn, ch, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				defer sconn.Close()
				go func() {
					for range ch {
					}
				}()
				for range reqs {
				}
			}()
		}
	}()
	return ln
}

// offRequestLimits turns the per-agent request cap and rate limit off in a
// test config's policy block (a value already there stays), so the tests that
// make many requests as one agent are not throttled. The tests of the limits
// set their own values.
func offRequestLimits(pl map[string]any) {
	for _, k := range []string{"max_open_requests_per_agent", "max_requests_per_minute_per_agent"} {
		if _, ok := pl[k]; !ok {
			pl[k] = 0
		}
	}
}

// writeStateKeepingAgents writes a hand-made state document to the state file
// at path. The agents of the 0.3 fixtures (config agents) were enrolled at the
// first start and live in the state file, so the document keeps the
// enrolled_agents of the file it replaces when it has none of its own.
func writeStateKeepingAgents(t *testing.T, path string, raw []byte) error {
	t.Helper()
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if _, has := doc["enrolled_agents"]; !has {
		if old, err := os.ReadFile(path); err == nil {
			var o map[string]json.RawMessage
			if json.Unmarshal(old, &o) == nil && o["enrolled_agents"] != nil {
				doc["enrolled_agents"] = o["enrolled_agents"]
			}
		}
	}
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return os.WriteFile(path, out, 0600)
}

// fetchStaticBody GETs path and returns the body, failing the test on a non-200.
func fetchStaticBody(t *testing.T, h http.Handler, path string) string {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: status = %d, want 200", path, rec.Code)
	}
	body, err := io.ReadAll(rec.Body)
	if err != nil {
		t.Fatalf("GET %s: read body: %v", path, err)
	}
	return string(body)
}

// Helpers for the tests of change control. The tests of
// 0.3 write their policy as one text with teams (group), roles, approver
// settings and rules. In 0.4 that text is three texts, and a proposal changes
// one of them. These helpers split such a text the way the migration does, so
// a test keeps its readable fixture and says which text a proposal changes.

// legacySplit splits a policy text of the 0.3 single-file form into the People
// text and the Rules text the migration writes for it.
func legacySplit(t *testing.T, text string) (people, rules string) {
	t.Helper()
	f, perr := policy.Parse([]byte(text))
	if perr != nil {
		t.Fatalf("legacySplit: %v", perr)
	}
	texts := policy.SplitLegacy(policy.PolicyFromAST(f), nil, &policy.TargetsDoc{})
	return texts.People, texts.Rules
}

// getText returns the canonical text of one text in force, and the model
// version.
func getText(t *testing.T, h http.Handler, cookie, name string) (string, int) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/policy?text="+name, nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("get %s text: %d %s", name, rec.Code, rec.Body.String())
	}
	var out struct {
		Canonical string `json:"canonical"`
		Version   int    `json:"version"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.Canonical, out.Version
}

// rulesOfLegacy returns the Rules text of a policy text of the 0.3 form for a
// Rules proposal. It fails the test when the text also changes the People
// text in force (teams, roles, approver settings): such a test proposes the
// People text instead (peopleOfLegacy), so a Rules proposal never drops a
// change silently.
func rulesOfLegacy(t *testing.T, h http.Handler, cookie, legacy string) string {
	t.Helper()
	people, rules := legacySplit(t, legacy)
	inForce, _ := getText(t, h, cookie, policy.TextPeople)
	if strings.TrimSpace(inForce) != strings.TrimSpace(people) && !samePeopleIgnoringSSO(inForce, people) {
		t.Fatalf("this test changes the People text in a Rules proposal: use a People proposal.\nin force:\n%s\nproposed:\n%s", inForce, people)
	}
	return rules
}

// samePeopleIgnoringSSO compares two People texts without their sso blocks
// (the 0.3 text had none; the migration adds them from the config).
func samePeopleIgnoringSSO(a, b string) bool {
	strip := func(s string) string {
		var out []string
		skip := false
		for _, line := range strings.Split(s, "\n") {
			if strings.HasPrefix(line, "sso ") {
				skip = true
			}
			if !skip {
				out = append(out, line)
			}
			if skip && line == "}" {
				skip = false
			}
		}
		return strings.TrimSpace(strings.Join(out, "\n"))
	}
	return strip(a) == strip(b)
}

// proposeText posts a proposal for one text (at the model version in force)
// and returns the status code and the body.
func proposeText(t *testing.T, h http.Handler, cookie, name, text, summary string) (int, map[string]any) {
	t.Helper()
	_, version := getText(t, h, cookie, name)
	return proposeTextAt(t, h, cookie, name, text, summary, version)
}

// proposeTextAt is proposeText for a given base version.
func proposeTextAt(t *testing.T, h http.Handler, cookie, name, text, summary string, version int) (int, map[string]any) {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"text_name":    name,
		"text":         text,
		"base_version": version,
		"summary":      summary,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/policy/proposals", strings.NewReader(string(body)))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// proposePeopleOfLegacy proposes the People text of a policy text of the 0.3
// form.
func proposePeopleOfLegacy(t *testing.T, h http.Handler, cookie, legacy, summary string) (int, map[string]any) {
	t.Helper()
	people, _ := legacySplit(t, legacy)
	return proposeText(t, h, cookie, policy.TextPeople, people, summary)
}

// A home page that explains itself. The inbox's side column shows a
// "How aja works" sequence and a "Getting started" checklist ticked from
// real data.

// srcUtilJS is util.js. The node harnesses run a page script on top of a
// fake DOM; in the browser util.js is loaded before the page script, so the
// harnesses get the same prefix here and the scripts find the global aja.
// util.js touches no DOM at load time, so it can come before the fake DOM.

// writeOpenSSHKeyToDir writes a fresh CA key into dir/ca_ed25519.
func writeOpenSSHKeyToDir(t *testing.T, dir string) error {
	t.Helper()
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	return writeOpenSSHKey(caPriv, filepath.Join(dir, "ca_ed25519"))
}

// newHostKeyLine returns a fresh host key authorized-key line.
func newHostKeyLine(t *testing.T) string {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromSigner(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	return string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))
}

// newAgentPubLine returns a fresh agent public key authorized-key line.
func newAgentPubLine(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(ssh.MarshalAuthorizedKey(pk))
}

// testPolicyTwoTeams returns a policy with two approver teams. The SSH rule
// "web-access" needs two approvals (from the ops and security teams);
// "solo-rule" needs one approval from ops. policy_approvers is ["ops"], so
// only gracie and alice can propose/approve/deny policy proposals.
func testPolicyTwoTeams() string {
	return `group "ops" {
  members = ["gracie", "alice"]
}

group "security" {
  members = ["bob"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops", "security"]
  approvals = 2
}

rule "solo-rule" {
  ssh {
    hosts  = ["web1"]
    logins = ["readonly"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}

rule "never-shell" {
  decision = "deny"
  ssh {
    hosts  = ["web2"]
    logins = ["deploy"]
  }
}
`
}

// testPolicyNoMatch is a policy with no SSH rule, so any SSH request
// matches no rule (the only rule is a k8s deny rule for an unconfigured
// cluster; deny rules are exempt from the connector checks, and it can
// never match an SSH request).
func testPolicyNoMatch() string {
	return `group "ops" {
  members = ["gracie", "alice"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "never-absent" {
  decision = "deny"
  k8s {
    cluster = "absent"
  }
}
`
}

func setupTwoPersonServer(t *testing.T, policyOverride ...string) (*testEnv, *softPasskey, *softPasskey) {
	t.Helper()
	dir := t.TempDir()

	caPubRaw, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ssh.NewPublicKey(caPubRaw)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeOpenSSHKey(caPriv, filepath.Join(dir, "ca_ed25519")); err != nil {
		t.Fatal(err)
	}

	agentPubLine, agentPriv := newAgentKey(t)

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromSigner(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	hostKeyLine := string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))

	spkiA, privA, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	spkiB, privB, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	// Keep gracie's key material next to the passkeys file so tests can
	// build assertions for his credential.
	if err := os.WriteFile(filepath.Join(dir, "gracie-key.bin"), privA, 0600); err != nil {
		t.Fatal(err)
	}
	// Pre-seed passkeys.json with passkeys belonging to gracie and alice.
	type seedPk struct {
		Person        string `json:"person"`
		Name          string `json:"name"`
		CredentialID  string `json:"credential_id"`
		PublicKeySPKI string `json:"public_key_spki"`
		Alg           int    `json:"alg"`
		CreatedAt     int64  `json:"created_at"`
	}
	pks := []seedPk{
		{Person: "gracie", Name: "gracie-phone", CredentialID: "cred-gracie-", PublicKeySPKI: spkiA, Alg: -8, CreatedAt: 1},
		{Person: "alice", Name: "alice-phone", CredentialID: "cred-alice_-", PublicKeySPKI: spkiB, Alg: -8, CreatedAt: 1},
	}
	pkRaw, err := json.Marshal(pks)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "passkeys.json"), pkRaw, 0600); err != nil {
		t.Fatal(err)
	}

	histDir := filepath.Join(dir, "policy-history")
	if err := os.MkdirAll(histDir, 0700); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(dir, "policy.aja")
	polText := policyFor(t)
	if len(policyOverride) > 0 && policyOverride[0] != "" {
		polText = policyOverride[0]
	}
	if err := os.WriteFile(policyPath, []byte(polText), 0600); err != nil {
		t.Fatal(err)
	}

	token := "agent-token-123"
	cfg := map[string]any{
		"listen":             "127.0.0.1:0",
		"public_url":         testOrigin,
		"rp_id":              testRPID,
		"ca_key_file":        filepath.Join(dir, "ca_ed25519"),
		"passkeys_file":      filepath.Join(dir, "passkeys.json"),
		"audit_file":         filepath.Join(dir, "audit.jsonl"),
		"state_file":         filepath.Join(dir, "state.json"),
		"policy_file":        policyPath,
		"policy_history_dir": histDir,
		"bootstrap_person":   "gracie",
		"agents": map[string]any{
			"assistant": map[string]any{"token_sha256": sha256Hex(token)},
		},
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
	cfgRaw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "poc.json")
	if err := os.WriteFile(cfgPath, cfgRaw, 0600); err != nil {
		t.Fatal(err)
	}
	s := mustServer(t, cfgPath)

	env := &testEnv{
		srv:        s,
		regToken:   s.RegistrationToken(),
		token:      token,
		agentPub:   agentPubLine,
		agentPriv:  agentPriv,
		policyPath: policyPath,
		auditFile:  filepath.Join(dir, "audit.jsonl"),
	}
	gracie := &softPasskey{spki: spkiA, credID: "cred-gracie-", priv: privA}
	alice := &softPasskey{spki: spkiB, credID: "cred-alice_-", priv: privB}
	return env, gracie, alice
}

// gracieCookie signs in with gracie's pre-seeded passkey.
func gracieCookie(t *testing.T, env *testEnv, h http.Handler) string {
	t.Helper()
	return signinSoftPasskeyWithCredential(t, env, h, gracieKey(t, env), "cred-gracie-")
}

// jsonQuote returns a JSON string literal for s.
func jsonQuote(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// marshalJSON is a tiny helper for json.Marshal of map values.
func marshalJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// createInvite creates an invite for person with gracie's session and
// returns the token.
func createInvite(t *testing.T, env *testEnv, h http.Handler, person string) string {
	t.Helper()
	cookie := gracieCookie(t, env, h)
	req := httptest.NewRequest("POST", "/api/invites", strings.NewReader(`{"person":"`+person+`"}`))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("invite: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return inviteToken(out.URL)
}

// policyFileOf locates the policy file (it lives next to the passkeys file).
func policyFileOf(t *testing.T, env *testEnv) string {
	t.Helper()
	return filepath.Join(filepath.Dir(env.srv.PasskeysFile()), "rules.aja")
}

// canonicalPolicyText fetches the current policy's canonical text via
// GET /api/policy.
func canonicalPolicyText(t *testing.T, h http.Handler, cookie string) string {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/policy", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("get policy: %d %s", rec.Code, rec.Body.String())
	}
	var pol struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pol); err != nil {
		t.Fatal(err)
	}
	return pol.Text
}

// makeProposalText returns the current canonical policy text with a
// deterministic semantic change (a description on the web-access rule) applied.
// The description survives canonicalization, so the diff contains a + line
// with the tag.
func makeProposalText(t *testing.T, h http.Handler, cookie, tag string) string {
	t.Helper()
	canon := canonicalPolicyText(t, h, cookie)
	// Replace an existing description on the ops group (idempotent), or add
	// one if absent.
	if i := strings.Index(canon, `rule "web-access" {`); i >= 0 {
		nextNewline := strings.Index(canon[i:], "\n")
		if nextNewline >= 0 {
			start := i + nextNewline + 1
			// Check if the next line is a description.
			if strings.HasPrefix(strings.TrimSpace(canon[start:]), "description = ") {
				// Replace the existing description value.
				lineEnd := strings.Index(canon[start:], "\n")
				if lineEnd >= 0 {
					oldLine := canon[start : start+lineEnd]
					newLine := strings.Replace(oldLine, oldLine, `  description = "`+tag+`"`, -1)
					if newLine == oldLine {
						t.Fatal("description line was not replaced")
					}
					canon = canon[:start] + newLine + canon[start+lineEnd:]
					return canon
				}
			}
		}
		// No existing description: insert one after the opening brace.
		canon = canon[:i+len(`rule "web-access" {`)] + "\n  description = \"" + tag + `"` + canon[i+len(`rule "web-access" {`):]
		return canon
	}
	return canon
}

// createProposal creates a policy proposal (base_version = current) and
// returns its id.
func createProposal(t *testing.T, env *testEnv, h http.Handler, cookie string, tag string) string {
	t.Helper()
	var pol struct {
		Version int `json:"version"`
	}
	req := httptest.NewRequest("GET", "/api/policy", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("get policy: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pol); err != nil {
		t.Fatal(err)
	}
	baseVersion := pol.Version

	text := makeProposalText(t, h, cookie, tag)
	req2 := httptest.NewRequest("POST", "/api/policy/proposals", strings.NewReader(`{"text":`+jsonQuote(text)+`,"base_version":`+itoa(baseVersion)+`,"summary":"`+tag+`"}`))
	req2.Header.Set("Cookie", "aja_session="+cookie)
	req2.Header.Set("X-Aja", "1")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 201 {
		t.Fatalf("create proposal: %d %s", rec2.Code, rec2.Body.String())
	}
	var pr struct {
		ID   string `json:"id"`
		Diff []struct {
			Op   string `json:"op"`
			Text string `json:"text"`
		} `json:"diff"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &pr); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pr.ID, "pol_") {
		t.Fatalf("proposal id = %q", pr.ID)
	}
	// The response carries the deterministic LCS line diff of the change:
	// the ops group line is unchanged (=) and the new description line is +.
	var hasPlus, hasEq bool
	for _, d := range pr.Diff {
		if d.Op == "+" && strings.Contains(d.Text, tag) {
			hasPlus = true
		}
		if d.Op == "=" && strings.Contains(d.Text, "rule \"web-access\" {") {
			hasEq = true
		}
	}
	if !hasPlus || !hasEq {
		t.Fatalf("diff missing changed lines: %+v", pr.Diff)
	}
	return pr.ID
}

// approveProposal approves a proposal with gracie's passkey over the stored
// proposal grant bytes.
func approveProposal(t *testing.T, env *testEnv, h http.Handler, cookie, id string) (int, map[string]any) {
	t.Helper()
	return proposalDecision(t, env, h, cookie, id, "/approve", gracieKey(t, env))
}

// proposalDecision POSTs a passkey assertion over the proposal grant bytes to
// /api/policy/proposals/{id}{/approve|/deny}. Approve signs the plain grant
// digest; deny signs the deny challenge over the same digest.
func proposalDecision(t *testing.T, env *testEnv, h http.Handler, cookie, id, path string, reg *softPasskey) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/policy/proposals/"+id+"/grant", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("proposal grant: %d %s", rec.Code, rec.Body.String())
	}
	digest := sha256.Sum256(rec.Body.Bytes())
	challenge := digest[:]
	if path == "/deny" {
		challenge = grant.DenyChallenge(digest[:])
	}
	assertion := buildAssertionChallenge(t, reg, reg.credID, challenge)
	raw, err := json.Marshal(assertion)
	if err != nil {
		t.Fatal(err)
	}
	req2 := httptest.NewRequest("POST", "/api/policy/proposals/"+id+path, strings.NewReader(string(raw)))
	req2.Header.Set("Cookie", "aja_session="+cookie)
	req2.Header.Set("X-Aja", "1")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	var out map[string]any
	_ = json.Unmarshal(rec2.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec2.Code, out
}

// gracieSPKI recovers gracie's pre-seeded public key from the passkeys file
// so assertions can be built for his credential.
func gracieSPKI(env *testEnv) string {
	raw, err := os.ReadFile(env.srv.PasskeysFile())
	if err != nil {
		panic(err)
	}
	var pks []struct {
		Person        string `json:"person"`
		CredentialID  string `json:"credential_id"`
		PublicKeySPKI string `json:"public_key_spki"`
	}
	if err := json.Unmarshal(raw, &pks); err != nil {
		panic(err)
	}
	for _, p := range pks {
		if p.CredentialID == "cred-gracie-" {
			return p.PublicKeySPKI
		}
	}
	panic("cred-gracie not found in passkeys file")
}

// gracieKey builds a soft passkey for gracie's credential from the pre-
// seeded key material (kept in a side file by setupTwoPersonServer).
func gracieKey(t *testing.T, env *testEnv) *softPasskey {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(env.srv.PasskeysFile()), "gracie-key.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != ed25519.PrivateKeySize {
		t.Fatalf("gracie-key.bin: bad length %d", len(raw))
	}
	key := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
	copy(key, raw)
	return &softPasskey{spki: gracieSPKI(env), credID: "cred-gracie-", priv: key}
}

// inviteToken extracts the token from an invite URL.
func inviteToken(url string) string {
	i := strings.LastIndex(url, "token=")
	if i < 0 {
		return ""
	}
	return url[i+len("token="):]
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// mustJSONString renders s as a JSON string literal.
func mustJSONString(t *testing.T, s string) string {
	t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// testPolicyTwoRules has two rules both matching login "deploy" on web1 so a
// single request produces two requirements (one per rule).
func testPolicyTwoRules() string {
	return `group "ops" {
  members = ["gracie", "alice"]
}

group "security" {
  members = ["bob"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}

rule "extra-check" {
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["security"]
  approvals = 1
}
`
}

// testPolicyOneRule is testPolicyTwoRules with the extra-check rule removed.
func testPolicyOneRule() string {
	return `group "ops" {
  members = ["gracie", "alice"]
}

group "security" {
  members = ["bob"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`
}

// applyPolicyText applies a new policy text via a proposal (create + approve),
// so the in-memory policy version is bumped.
func applyPolicyText(t *testing.T, env *testEnv, h http.Handler, cookie, newText string) {
	t.Helper()
	var pol struct {
		Version int `json:"version"`
	}
	req := httptest.NewRequest("GET", "/api/policy", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("get policy: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pol); err != nil {
		t.Fatal(err)
	}

	newText = rulesOfLegacy(t, h, cookie, newText)
	body := `{"text":` + jsonQuote(newText) + `,"base_version":` + itoa(pol.Version) + `,"summary":"test change"}`
	req2 := httptest.NewRequest("POST", "/api/policy/proposals", strings.NewReader(body))
	req2.Header.Set("Cookie", "aja_session="+cookie)
	req2.Header.Set("X-Aja", "1")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 201 {
		t.Fatalf("create proposal: %d %s", rec2.Code, rec2.Body.String())
	}
	var pr struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &pr); err != nil {
		t.Fatal(err)
	}
	approveProposal(t, env, h, cookie, pr.ID)
}

// mustServer loads the config at cfgPath and builds the server from it.
func mustServer(t *testing.T, cfgPath string) *server.Server {
	t.Helper()
	c, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s, err := server.New(c)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// newAgentKey returns a fresh Ed25519 agent key: its authorized-key line and
// the private key.
func newAgentKey(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(ssh.MarshalAuthorizedKey(pk)), priv
}
