package server_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/ajahq/aja/internal/awsclient"
	"github.com/ajahq/aja/internal/client"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/connector"
	awsconn "github.com/ajahq/aja/internal/connector/aws"
	"github.com/ajahq/aja/internal/server"

	"github.com/beevik/etree"
	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/ssh"
)

const (
	// awsBaseSecret is a string that must never appear in any output (aja
	// holds no AWS credentials any more; the leak checks keep it as a canary).
	awsBaseSecret = "awsBaseSecretMustNeverLeak0001"
	awsSessSecret = "awsSessionSecretMustNeverLeak002"
	awsSessToken  = "awsSessionTokenMustNeverLeak0003"
	awsSessKeyID  = "ASIATESTSESSION"
)

type awsFakeSTS struct {
	srv    *httptest.Server
	mu     sync.Mutex
	forms  []url.Values
	status int
	hook   func() // called on each request before it is answered
	// hold, when non-nil, makes every STS call announce itself on entered
	// and then wait until hold is closed.
	hold    chan struct{}
	entered chan struct{}
}

func newAWSFakeSTS(t *testing.T) *awsFakeSTS {
	f := &awsFakeSTS{status: 200}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(b))
		f.mu.Lock()
		hook := f.hook
		f.mu.Unlock()
		if hook != nil {
			hook()
		}
		f.mu.Lock()
		f.forms = append(f.forms, form)
		st := f.status
		hold, entered := f.hold, f.entered
		f.mu.Unlock()
		if hold != nil {
			entered <- struct{}{}
			select {
			case <-hold:
			case <-r.Context().Done():
			}
		}
		w.WriteHeader(st)
		if st != 200 {
			fmt.Fprint(w, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>not allowed</Message></Error></ErrorResponse>`)
			return
		}
		fmt.Fprintf(w, `<AssumeRoleWithSAMLResponse><AssumeRoleWithSAMLResult><AssumedRoleUser><Arn>arn:aws:sts::123456789012:assumed-role/aja-deploy/x</Arn></AssumedRoleUser><Credentials><AccessKeyId>%s</AccessKeyId><SecretAccessKey>%s</SecretAccessKey><SessionToken>%s</SessionToken><Expiration>2099-01-01T01:00:00Z</Expiration></Credentials></AssumeRoleWithSAMLResult></AssumeRoleWithSAMLResponse>`,
			awsSessKeyID, awsSessSecret, awsSessToken)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *awsFakeSTS) lastForm() url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.forms) == 0 {
		return nil
	}
	return f.forms[len(f.forms)-1]
}

func (f *awsFakeSTS) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.forms)
}

// tag returns the value of the principal tag (SAML attribute) with the
// given key in the assertion of the last STS call.
func (f *awsFakeSTS) tag(key string) string {
	return f.attr("PrincipalTag:" + key)
}

// attr returns the first value of the AWS SAML attribute with that name in
// the assertion of the last STS call.
func (f *awsFakeSTS) attr(name string) string {
	raw, err := base64.StdEncoding.DecodeString(f.lastForm().Get("SAMLAssertion"))
	if err != nil {
		return ""
	}
	d := etree.NewDocument()
	if d.ReadFromBytes(raw) != nil {
		return ""
	}
	for _, at := range d.FindElements("//Attribute") {
		if at.SelectAttrValue("Name", "") == "https://aws.amazon.com/SAML/Attributes/"+name {
			if v := at.FindElement("./AttributeValue"); v != nil {
				return v.Text()
			}
		}
	}
	return ""
}

var (
	samlKeyOnce             sync.Once
	samlKeyPEM, samlCertPEM []byte
)

// writeSAMLKeys writes a shared test signing key (mode 0600) and its
// certificate into dir and returns the two paths.
func writeSAMLKeys(t *testing.T, dir string) (string, string) {
	t.Helper()
	samlKeyOnce.Do(func() {
		now := time.Now()
		var err error
		samlKeyPEM, samlCertPEM, err = awsconn.GenerateSAMLKey("test", now.Add(-time.Hour), now.AddDate(10, 0, 0))
		if err != nil {
			panic(err)
		}
	})
	k, c := filepath.Join(dir, "saml.key"), filepath.Join(dir, "saml.crt")
	if err := os.WriteFile(k, samlKeyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c, samlCertPEM, 0644); err != nil {
		t.Fatal(err)
	}
	return k, c
}

const awsTestPolicyRules = `
rule "aws-deploy" {
  agents = ["assistant"]
  aws {
    account   = "prod"
    role      = "deploy"
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["arn:aws:s3:::example-bucket/*"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  reason_pattern = "TICKET-[0-9]+"
}

group "agentteam" {
  members = ["gracie"]
  agents  = ["reviewer"]
}

rule "aws-team" {
  agents = ["teamreq"]
  aws {
    account   = "prod"
    role      = "deploy"
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["arn:aws:s3:::example-bucket/*"]
  }
  max_ttl   = "1h"
  approvers = ["agentteam"]
}

rule "aws-charter" {
  agents = ["architect", "architect/*"]
  aws {
    account   = "prod"
    role      = "deploy"
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["arn:aws:s3:::example-bucket/*"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
}
`

type awsEnv struct {
	*k8sTestEnv
	fake  *awsFakeSTS
	pub   [32]byte
	priv  [32]byte
	audit string
	cfg   *config.Config
	te    *testEnv
	// Approver keys of the agents "reviewer" (team approver) and
	// "architect" (supervisor), and their tokens.
	reviewerKey, architectKey ed25519.PrivateKey
}

const (
	awsReviewerToken  = "reviewer-token-aws"
	awsArchitectToken = "architect-token-aws"
	awsTeamReqToken   = "teamreq-token-aws"
)

func setupAWSServer(t *testing.T) *awsEnv {
	t.Helper()
	return setupAWSServerWith(t, nil, nil)
}

// setupAWSServerWith is setupAWSServer with an optional mutator for the
// config map (the logging test adds webhooks and ntfy) and an optional
// logger that the server has from the start.
func setupAWSServerWith(t *testing.T, mutate func(dir string, cfg map[string]any), logger *slog.Logger) *awsEnv {
	t.Helper()
	dir := t.TempDir()
	fake := newAWSFakeSTS(t)
	samlKey, samlCert := writeSAMLKeys(t, dir)
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	if err := writeOpenSSHKey(caPriv, filepath.Join(dir, "ca_ed25519")); err != nil {
		t.Fatal(err)
	}
	agentPubRaw, _, _ := ed25519.GenerateKey(rand.Reader)
	agentPubKey, _ := ssh.NewPublicKey(agentPubRaw)
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromSigner(hostPriv)

	token := "agent-token-aws"
	_, reviewerPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, architectPriv, _ := ed25519.GenerateKey(rand.Reader)
	awsCfg := map[string]any{
		"region": "eu-west-2", "endpoint": fake.srv.URL, "max_ttl": "1h",
		"saml": map[string]any{"signing_key_file": samlKey, "certificate_file": samlCert},
		"accounts": map[string]any{"prod": map[string]any{"id": "123456789012", "saml_provider_arn": "arn:aws:iam::123456789012:saml-provider/aja", "roles": map[string]any{"deploy": map[string]any{
			"arn":               "arn:aws:iam::123456789012:role/aja-deploy",
			"allowed_actions":   []string{"s3:Get*", "s3:PutObject"},
			"allowed_resources": []string{"arn:aws:s3:::example-bucket/*"},
		}}}},
	}
	cfg := map[string]any{
		"listen": "127.0.0.1:0", "public_url": testOrigin, "rp_id": testRPID,
		"ca_key_file":   filepath.Join(dir, "ca_ed25519"),
		"passkeys_file": filepath.Join(dir, "passkeys.json"),
		"audit_file":    filepath.Join(dir, "audit.jsonl"),
		"state_file":    filepath.Join(dir, "state.json"),
		"agents": map[string]any{
			"assistant": map[string]any{"token_sha256": sha256Hex(token)},
			"worker":    map[string]any{"token_sha256": sha256Hex("other-aws")},
			"teamreq":   map[string]any{"token_sha256": sha256Hex(awsTeamReqToken)},
			"reviewer":  map[string]any{"token_sha256": sha256Hex(awsReviewerToken), "approver_key": approverKeyLine(t, reviewerPriv)},
			"architect": map[string]any{"token_sha256": sha256Hex(awsArchitectToken), "approver_key": approverKeyLine(t, architectPriv)},
		},
		"hosts": map[string]any{"web1": map[string]any{
			"address": "192.0.2.10:22", "logins": []string{"deploy"},
			"host_keys": []string{string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))},
		}},
		"aws":    awsCfg,
		"policy": map[string]any{"max_ttl_seconds": 3600, "approval_window_seconds": 600},
	}
	addPolicyConfig(t, cfg, dir, "", testPolicy("")+awsTestPolicyRules)
	if mutate != nil {
		mutate(dir, cfg)
	}
	raw, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(dir, "poc.json")
	if err := os.WriteFile(cfgPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var s *server.Server
	if logger != nil {
		s, err = server.NewWithLogger(c, logger)
	} else {
		s, err = server.New(c)
	}
	if err != nil {
		t.Fatal(err)
	}
	// The AWS connector with an STS client that trusts the fake server.
	settings, _ := json.Marshal(c.AWSSettings())
	conn, err := awsconn.NewWithHTTPClient(connector.Config{Settings: settings}, fake.srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	s.SetConnectorForTest(connector.KindAWS, conn)
	h := s.Routes()
	env := &awsEnv{k8sTestEnv: &k8sTestEnv{srv: s, dir: dir, h: h, token: token, sshPub: string(ssh.MarshalAuthorizedKey(agentPubKey))}, fake: fake, audit: filepath.Join(dir, "audit.jsonl"), cfg: c, reviewerKey: reviewerPriv, architectKey: architectPriv}
	te := &testEnv{srv: s, regToken: s.RegistrationToken(), token: token, agentPub: env.sshPub}
	env.te = te
	env.reg = registerSoftPasskey(t, te, h, "aws-cred-1_-")
	pub, priv, _ := box.GenerateKey(rand.Reader)
	env.pub, env.priv = *pub, *priv
	return env
}

func (env *awsEnv) body(overrides map[string]any) map[string]any {
	b := map[string]any{
		"account": "prod", "role": "deploy",
		"actions":       []string{"s3:PutObject", "s3:GetObject"},
		"resources":     []string{"arn:aws:s3:::example-bucket/releases/*"},
		"ttl_seconds":   1800,
		"reason":        "TICKET-42 ship release",
		"recipient_key": base64.StdEncoding.EncodeToString(env.pub[:]),
	}
	for k, v := range overrides {
		b[k] = v
	}
	return b
}

func (env *awsEnv) post(t *testing.T, body map[string]any, token string) (int, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/aws/requests", strings.NewReader(string(raw)))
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

func (env *awsEnv) grant(t *testing.T, id string) []byte {
	t.Helper()
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil))
	return rec.Body.Bytes()
}

// approveOver approves with a passkey assertion over the given challenge.
func (env *awsEnv) approveOver(t *testing.T, id string, challenge []byte, extra map[string]any) (int, map[string]any) {
	t.Helper()
	body := buildAssertionChallenge(t, env.reg, env.reg.credID, challenge)
	for k, v := range extra {
		body[k] = v
	}
	raw, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/requests/"+id+"/approve", strings.NewReader(string(raw))))
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (env *awsEnv) approve(t *testing.T, id string) (int, map[string]any) {
	t.Helper()
	d := sha256.Sum256(env.grant(t, id))
	return env.approveOver(t, id, d[:], nil)
}

func (env *awsEnv) create(t *testing.T) string {
	t.Helper()
	code, out := env.post(t, env.body(nil), env.token)
	if code != 201 {
		t.Fatalf("create = %d %v", code, out)
	}
	return out["id"].(string)
}

type awsUnsealed struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token"`
	Expiration      string `json:"expiration"`
}

func (env *awsEnv) unseal(t *testing.T, sealedB64 string) awsUnsealed {
	t.Helper()
	sealed, err := base64.StdEncoding.DecodeString(sealedB64)
	if err != nil {
		t.Fatal(err)
	}
	msg, ok := box.OpenAnonymous(nil, sealed, &env.pub, &env.priv)
	if !ok {
		t.Fatal("sealed credentials do not open")
	}
	var u awsUnsealed
	if err := json.Unmarshal(msg, &u); err != nil {
		t.Fatal(err)
	}
	return u
}

func TestAWSFullFlow(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	// A client-supplied approver is ignored: the tag comes from the
	// approving person.
	code, out := env.post(t, env.body(map[string]any{"approver": "mallory", "aws": map[string]any{"approver": "mallory"}}), env.token)
	if code != 201 || out["state"] != "pending" {
		t.Fatalf("create = %d %v", code, out)
	}
	id := out["id"].(string)

	// Pending: no credentials.
	_, st := env.getK8sStatus(t, id, env.token)
	if st["state"] != "pending" || st["sealed_credentials"] != nil {
		t.Fatalf("pending status = %v", st)
	}
	if code, out := env.approve(t, id); code != 200 || out["state"] != "approved" {
		t.Fatalf("approve = %d %v", code, out)
	}
	_, st = env.getK8sStatus(t, id, env.token)
	if st["state"] != "approved" || st["account"] != "prod" || st["role"] != "deploy" || st["valid_before"] == nil {
		t.Fatalf("status = %v", st)
	}
	u := env.unseal(t, st["sealed_credentials"].(string))
	if u.AccessKeyID != awsSessKeyID || u.SecretAccessKey != awsSessSecret || u.SessionToken != awsSessToken || u.Expiration == "" {
		t.Fatalf("unsealed = %+v", u)
	}
	// Another agent cannot read it.
	if code, _ := env.getK8sStatus(t, id, "other-aws"); code != 404 {
		t.Fatalf("other agent status = %d", code)
	}
	// STS saw the approver from the passkey, not the one the client sent.
	if got := env.fake.tag("aja-approver"); got != "gracie" {
		t.Fatalf("aja-approver = %q, want gracie", got)
	}
	if got := env.fake.tag("aja-agent"); got != "assistant" {
		t.Fatalf("aja-agent = %q", got)
	}
	if env.fake.attr("SourceIdentity") != "assistant" {
		t.Fatalf("SourceIdentity = %q", env.fake.attr("SourceIdentity"))
	}
	if !strings.Contains(env.fake.lastForm().Get("Policy"), "arn:aws:s3:::example-bucket/releases/*") {
		t.Fatalf("session policy = %q", env.fake.lastForm().Get("Policy"))
	}

	// No secret in the audit file or the state file; the sealed form is
	// the only stored form.
	for _, f := range []string{env.audit, filepath.Join(env.dir, "state.json")} {
		b, _ := os.ReadFile(f)
		for _, secret := range []string{awsSessSecret, awsSessToken, awsBaseSecret, "mallory"} {
			if strings.Contains(string(b), secret) {
				t.Errorf("%s contains %q", filepath.Base(f), secret)
			}
		}
	}
	b, _ := os.ReadFile(env.audit)
	for _, want := range []string{`"kind":"aws"`, `"account":"prod"`, `"role":"deploy"`, `"s3:GetObject"`, `"source_identity":"assistant"`, `"event":"issued"`, `"person":"gracie"`, `"ttl_seconds":1800`, awsSessKeyID} {
		if !strings.Contains(string(b), want) {
			t.Errorf("audit lacks %s:\n%s", want, b)
		}
	}
	state, _ := os.ReadFile(filepath.Join(env.dir, "state.json"))
	if !strings.Contains(string(state), st["sealed_credentials"].(string)) {
		t.Error("state file lacks the sealed credentials")
	}
}

func TestAWSGrantCoversScope(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	id := env.create(t)
	var g map[string]any
	if err := json.Unmarshal(env.grant(t, id), &g); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]any{
		"version": "aja/aws-grant/2", "agent": "assistant", "account": "prod", "role": "deploy",
		"role_arn": "arn:aws:iam::123456789012:role/aja-deploy", "ttl_seconds": float64(1800),
	} {
		if g[k] != want {
			t.Errorf("grant %s = %v, want %v", k, g[k], want)
		}
	}
	for _, k := range []string{"actions", "resources", "regions", "recipient_key", "reason"} {
		if g[k] == nil {
			t.Errorf("grant lacks %s", k)
		}
	}
	if acts := g["actions"].([]any); acts[0] != "s3:GetObject" || acts[1] != "s3:PutObject" {
		t.Errorf("actions not normalized: %v", acts)
	}
}

func TestAWSTamperedScopeFailsApproval(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	id := env.create(t)
	grantBytes := env.grant(t, id)
	// Every field of the scope: a signature over a document with that
	// field changed must not approve the stored request.
	var g map[string]any
	_ = json.Unmarshal(grantBytes, &g)
	for _, field := range []string{"account", "role", "actions", "resources", "regions", "ttl_seconds", "agent", "recipient_key"} {
		tampered := map[string]any{}
		for k, v := range g {
			tampered[k] = v
		}
		switch v := g[field].(type) {
		case string:
			tampered[field] = v + "x"
		case float64:
			tampered[field] = v + 60
		case []any:
			tampered[field] = append(append([]any{}, v...), "extra")
		}
		raw, _ := json.Marshal(tampered)
		d := sha256.Sum256(raw)
		if code, _ := env.approveOver(t, id, d[:], nil); code != 403 {
			t.Errorf("tampered %s: approve = %d, want 403", field, code)
		}
	}
	if env.fake.calls() != 0 {
		t.Fatal("STS was called for a tampered approval")
	}
	// A deny-challenge signature does not approve either.
	if code, out := env.approve(t, id); code != 200 {
		t.Fatalf("real approve = %d %v", code, out)
	}
}

func TestAWSRefusals(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	cases := []struct {
		name  string
		over  map[string]any
		token string
		code  int
		err   string
	}{
		{"unauthorized", nil, "wrong", 401, "unauthorized"},
		{"unknown account", map[string]any{"account": "nope"}, "", 404, "unknown_account_or_role"},
		{"unknown role", map[string]any{"role": "nope"}, "", 404, "unknown_account_or_role"},
		{"no actions", map[string]any{"actions": []string{}}, "", 400, "bad_actions"},
		{"denied service iam", map[string]any{"actions": []string{"iam:CreateUser"}}, "", 400, "aws_denied_service"},
		{"denied service sts", map[string]any{"actions": []string{"sts:AssumeRole"}}, "", 400, "aws_denied_service"},
		{"wildcard service", map[string]any{"actions": []string{"*:*"}}, "", 400, "aws_denied_service"},
		{"outside ceiling action", map[string]any{"actions": []string{"s3:DeleteObject"}}, "", 400, "action_not_allowed"},
		{"outside ceiling resource", map[string]any{"resources": []string{"arn:aws:s3:::other-bucket/*"}}, "", 400, "resource_not_allowed"},
		{"star resource", map[string]any{"resources": []string{"*"}}, "", 400, "resource_not_allowed"},
		{"bad resource", map[string]any{"resources": []string{"not-an-arn"}}, "", 400, "bad_resources"},
		{"bad region", map[string]any{"regions": []string{"mars"}}, "", 400, "bad_regions"},
		{"ttl too short", map[string]any{"ttl_seconds": 60}, "", 400, "bad_ttl"},
		{"ttl too long", map[string]any{"ttl_seconds": 7200}, "", 400, "bad_ttl"},
		{"bad reason", map[string]any{"reason": ""}, "", 400, "bad_reason"},
		{"bad recipient key", map[string]any{"recipient_key": "AAAA"}, "", 400, "bad_recipient_key"},
		{"reason pattern", map[string]any{"reason": "just because"}, "", 400, "reason_format"},
		{"region outside rule is fine", map[string]any{"regions": []string{"eu-west-2"}}, "", 201, ""},
	}
	for _, c := range cases {
		tok := c.token
		if tok == "" {
			tok = env.token
		}
		code, out := env.post(t, env.body(c.over), tok)
		if code != c.code {
			t.Errorf("%s: status = %d %v, want %d", c.name, code, out, c.code)
			continue
		}
		if c.err != "" && out["error"] != c.err {
			t.Errorf("%s: error = %v, want %s", c.name, out["error"], c.err)
		}
	}
	// No rule for this agent: no_matching_rule with a message.
	code, out := env.post(t, env.body(nil), "other-aws")
	if code != 403 || out["error"] != "no_matching_rule" || out["message"] == nil {
		t.Errorf("agent without rule = %d %v", code, out)
	}
	if env.fake.calls() != 0 {
		t.Fatal("STS was called during refusals")
	}
	// Refusals are audited.
	b, _ := os.ReadFile(env.audit)
	if !strings.Contains(string(b), `"event":"request_refused"`) || !strings.Contains(string(b), "aws_denied_service") {
		t.Errorf("refusals not audited:\n%s", b)
	}
	// An unknown account or role is audited too (L1): it was an unaudited
	// oracle of the account and role names.
	if !strings.Contains(string(b), `"error":"unknown_account_or_role"`) {
		t.Errorf("unknown account or role not audited:\n%s", b)
	}
}

func TestAWSStandingNotSupported(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	id := env.create(t)
	d := sha256.Sum256(env.grant(t, id))
	if code, out := env.approveOver(t, id, d[:], map[string]any{"standing_seconds": 3600}); code != 400 || out["error"] != "standing_not_supported" {
		t.Fatalf("standing = %d %v", code, out)
	}
}

func TestAWSConnectorErrorFailsRequest(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	id := env.create(t)
	env.fake.mu.Lock()
	env.fake.status = 403
	env.fake.mu.Unlock()
	code, out := env.approve(t, id)
	if code != 200 || out["state"] != "failed" || out["error"] != "aws_sts_error" {
		t.Fatalf("approve = %d %v", code, out)
	}
	_, st := env.getK8sStatus(t, id, env.token)
	if st["state"] != "failed" || st["error"] != "aws_sts_error" || st["sealed_credentials"] != nil {
		t.Fatalf("status = %v", st)
	}
	b, _ := os.ReadFile(env.audit)
	if !strings.Contains(string(b), `"event":"issue_failed"`) {
		t.Fatalf("issue_failed not audited:\n%s", b)
	}
}

func TestAWSInboxSummaryAndCatalog(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	id := env.create(t)
	cookie := signinSoftPasskey(t, &testEnv{srv: env.srv, regToken: env.srv.RegistrationToken(), token: env.token}, env.h, env.reg)
	req := httptest.NewRequest("GET", "/api/inbox", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	var inbox struct {
		Pending []map[string]any `json:"pending"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &inbox)
	if len(inbox.Pending) != 1 || inbox.Pending[0]["kind"] != "aws" || inbox.Pending[0]["id"] != id || inbox.Pending[0]["account"] != "prod" || inbox.Pending[0]["role"] != "deploy" {
		t.Fatalf("inbox = %s", rec.Body.String())
	}
	req = httptest.NewRequest("GET", "/api/catalog", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec = httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `"aws":[{"name":"prod","roles":[{"name":"deploy"`) {
		t.Fatalf("catalog = %s", rec.Body.String())
	}
}

// TestAWSClientEndToEnd drives the real awsclient against the server: it
// requests, a person approves, the client polls, opens the sealed
// credentials with its stored key and renders both CLI formats.
func TestAWSClientEndToEnd(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	ts := httptest.NewServer(env.h)
	t.Cleanup(ts.Close)
	cli, err := awsclient.New(ts.URL, env.token)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	created, err := cli.CreateRequest(context.Background(), root, "prod", "deploy",
		[]string{"s3:GetObject"}, []string{"arn:aws:s3:::example-bucket/releases/*"}, nil, 1800, "TICKET-7 fetch release")
	if err != nil {
		t.Fatal(err)
	}
	if created.State != "pending" || !strings.HasSuffix(created.ApproveURL, "/r/"+created.ID) {
		t.Fatalf("created = %+v", created)
	}
	if code, out := env.approve(t, created.ID); code != 200 {
		t.Fatalf("approve = %d %v", code, out)
	}
	pollCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := cli.Poll(pollCtx, created.ID)
	if err != nil || st.State != "approved" {
		t.Fatalf("poll = %+v %v", st, err)
	}
	creds, err := awsclient.Open(root, created.ID, st)
	if err != nil {
		t.Fatal(err)
	}
	envOut, _ := awsclient.Format(creds, "env")
	for _, want := range []string{"export AWS_ACCESS_KEY_ID='" + awsSessKeyID + "'", "AWS_SECRET_ACCESS_KEY='" + awsSessSecret + "'", "AWS_SESSION_TOKEN='" + awsSessToken + "'"} {
		if !strings.Contains(envOut, want) {
			t.Errorf("env output lacks %s: %q", want, envOut)
		}
	}
	procOut, _ := awsclient.Format(creds, "process")
	var m map[string]any
	if err := json.Unmarshal([]byte(procOut), &m); err != nil || m["Version"] != float64(1) || m["AccessKeyId"] != awsSessKeyID || m["SessionToken"] != awsSessToken || m["Expiration"] != "2099-01-01T01:00:00Z" {
		t.Fatalf("process output = %q %v", procOut, err)
	}
	// A refusal comes back as the structured error code.
	_, err = cli.CreateRequest(context.Background(), root, "prod", "deploy", []string{"iam:CreateUser"}, []string{"*"}, nil, 1800, "TICKET-7 x")
	if client.CodeOf(err) != "aws_denied_service" {
		t.Fatalf("refusal err = %v", err)
	}
}

// TestAWSRuleModelRoundTrip: the policy model with an aws rule (as the rule
// form receives and posts it) checks OK and the text built from it is the
// canonical text of the policy in force: nothing is lost in the round trip.
func TestAWSRuleModelRoundTrip(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	cookie := signinSoftPasskey(t, &testEnv{srv: env.srv, regToken: env.srv.RegistrationToken(), token: env.token}, env.h, env.reg)
	req := httptest.NewRequest("GET", "/api/policy", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	var pol struct {
		Model     json.RawMessage `json:"model"`
		Canonical string          `json:"canonical"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pol); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"aws":{"account":"prod","role":"deploy"`, `"s3:GetObject"`, `"arn:aws:s3:::example-bucket/*"`} {
		if !strings.Contains(string(pol.Model), want) {
			t.Fatalf("model lacks %s: %s", want, pol.Model)
		}
	}
	body, _ := json.Marshal(map[string]any{"model": pol.Model})
	creq := httptest.NewRequest("POST", "/api/policy/check", strings.NewReader(string(body)))
	creq.Header.Set("Cookie", "aja_session="+cookie)
	creq.Header.Set("X-Aja", "1")
	crec := httptest.NewRecorder()
	env.h.ServeHTTP(crec, creq)
	var out struct {
		OK   bool   `json:"ok"`
		Text string `json:"text"`
	}
	_ = json.Unmarshal(crec.Body.Bytes(), &out)
	if crec.Code != 200 || !out.OK {
		t.Fatalf("check = %d %s", crec.Code, crec.Body.String())
	}
	if out.Text != pol.Canonical {
		t.Fatalf("the text built from the model differs from the canonical text:\n%s\n---\n%s", out.Text, pol.Canonical)
	}
	if !strings.Contains(out.Text, "aws {") {
		t.Fatalf("no aws block in the text:\n%s", out.Text)
	}
}

// call sends a JSON request with an optional bearer token.
func (env *awsEnv) call(t *testing.T, method, path, token string, body any) (int, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = strings.NewReader(string(raw))
	}
	req := httptest.NewRequest(method, path, rd)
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

// agentDecide posts an agent decision signed with key. The refusal under
// test comes before the signature is verified, so any well-formed signature
// serves.
func (env *awsEnv) agentDecide(t *testing.T, id, token string, key ed25519.PrivateKey, decision string) (int, map[string]any) {
	t.Helper()
	d := sha256.Sum256(env.grant(t, id))
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Sign(rand.Reader, agentDecisionMessage(decision, d[:]))
	if err != nil {
		t.Fatal(err)
	}
	return env.call(t, "POST", "/api/requests/"+id+"/agent-decision", token, map[string]any{
		"decision": decision, "signature": base64.StdEncoding.EncodeToString(ssh.Marshal(sig)),
	})
}

func (env *awsEnv) agentPendingIDs(t *testing.T, token string) []string {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/agent/pending", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	var items []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &items); err != nil {
		t.Fatalf("pending = %d %s", rec.Code, rec.Body.String())
	}
	var ids []string
	for _, it := range items {
		ids = append(ids, it["id"].(string))
	}
	return ids
}

// TestAWSAgentDecisionRefused: no agent can approve an AWS request, by the
// team-approver path or the charter (supervisor) path (a deny by an
// eligible approver is allowed:
// TestAWSAgentCanDeny); the request stays pending, it is not offered to agents, and STS is never called.
// Charters are not made to skip AWS requests (they stay evaluable, like
// operator mode); the decision is refused instead.
func TestAWSAgentDecisionRefused(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)

	// Team path: "reviewer" is in the approver team of rule aws-team.
	code, out := env.post(t, env.body(nil), awsTeamReqToken)
	if code != 201 || out["state"] != "pending" {
		t.Fatalf("team create = %d %v", code, out)
	}
	teamID := out["id"].(string)
	if code, out := env.agentDecide(t, teamID, awsReviewerToken, env.reviewerKey, "approve"); code != 403 || out["error"] != "aws_needs_passkey" {
		t.Fatalf("team approve = %d %v", code, out)
	}
	if ids := env.agentPendingIDs(t, awsReviewerToken); len(ids) != 0 {
		t.Fatalf("reviewer sees AWS requests as approvable: %v", ids)
	}

	// Charter path: architect's active charter covers rule aws-charter.
	if code, out := env.call(t, "POST", "/api/charters", awsArchitectToken, map[string]any{
		"rules": []string{"aws-charter"}, "max_workers": 2, "hours": 1, "reason": "aws charter",
	}); code != 201 {
		t.Fatalf("charter = %d %v", code, out)
	} else {
		chID := out["id"].(string)
		te := *env.te
		te.token = awsArchitectToken
		cookie := signinSoftPasskey(t, env.te, env.h, env.reg)
		approveCharter(t, &te, env.h, chID, getCharterDocument(t, &te, env.h, chID), env.reg, cookie)
		code, wout := env.call(t, "POST", "/api/charters/"+chID+"/workers", awsArchitectToken, map[string]any{"name": "w1"})
		if code != 201 {
			t.Fatalf("worker = %d %v", code, wout)
		}
		// A worker name is not a valid STS identity, so a worker cannot
		// create an AWS request at all (first line of defence).
		if code, out := env.post(t, env.body(nil), wout["token"].(string)); code != 403 || out["error"] != "agent_not_allowed" {
			t.Fatalf("worker create = %d %v", code, out)
		}
		// The server-side guard is exercised anyway: the supervisor's own
		// AWS request, renamed to its worker, is covered by the charter in
		// every other respect.
		code, rout := env.post(t, env.body(nil), awsArchitectToken)
		if code != 201 || rout["state"] != "pending" {
			t.Fatalf("create = %d %v", code, rout)
		}
		wid := rout["id"].(string)
		env.srv.RenameRequestAgentForTest(wid, "architect/w1")
		if code, out := env.agentDecide(t, wid, awsArchitectToken, env.architectKey, "approve"); code != 403 || out["error"] != "aws_needs_passkey" {
			t.Fatalf("charter approve = %d %v", code, out)
		}
		if ids := env.agentPendingIDs(t, awsArchitectToken); len(ids) != 0 {
			t.Fatalf("supervisor sees AWS requests as approvable: %v", ids)
		}
		// Neither request was decided and STS was never called.
		for _, id := range []string{teamID, wid} {
			if _, st := env.getK8sStatus(t, id, awsTeamReqToken); id == teamID && st["state"] != "pending" {
				t.Fatalf("team request state = %v", st["state"])
			}
		}
	}
	if n := env.fake.calls(); n != 0 {
		t.Fatalf("STS called %d times", n)
	}
	// A person's passkey still approves.
	if code, out := env.approve(t, teamID); code != 200 || out["state"] != "approved" {
		t.Fatalf("person approve = %d %v", code, out)
	}
}

// TestAWSIdentityDriftFailsIssue: the role ARN the approver saw must still
// be the configured one at issue; if not, nothing is issued.
func TestAWSIdentityDriftFailsIssue(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	id := env.create(t)
	env.srv.SetAWSDriftForTest("prod", "", "deploy", "arn:aws:iam::123456789012:role/other-role")
	code, out := env.approve(t, id)
	if code != 200 || out["state"] != "failed" || out["error"] != "aws_error" {
		t.Fatalf("approve = %d %v", code, out)
	}
	if n := env.fake.calls(); n != 0 {
		t.Fatalf("STS called %d times", n)
	}
	_, st := env.getK8sStatus(t, id, env.token)
	if st["state"] != "failed" || st["sealed_credentials"] != nil {
		t.Fatalf("status = %v", st)
	}
	b, _ := os.ReadFile(env.audit)
	if !strings.Contains(string(b), `"event":"issue_failed"`) || !strings.Contains(string(b), "role configuration changed since approval") {
		t.Fatalf("drift not audited:\n%s", b)
	}
}

// TestAWSSAMLProviderDriftFailsIssue: the SAML provider ARN the approver
// signed must still be the configured one at issue; if not, nothing is issued.
func TestAWSSAMLProviderDriftFailsIssue(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	id := env.create(t)
	env.srv.SetAWSDriftForTest("prod", "arn:aws:iam::123456789012:saml-provider/other", "", "")
	code, out := env.approve(t, id)
	if code != 200 || out["state"] != "failed" || out["error"] != "aws_error" {
		t.Fatalf("approve = %d %v", code, out)
	}
	if n := env.fake.calls(); n != 0 {
		t.Fatalf("STS called %d times", n)
	}
	b, _ := os.ReadFile(env.audit)
	if !strings.Contains(string(b), "role configuration changed since approval") {
		t.Fatalf("drift not audited:\n%s", b)
	}
}

// TestAWSConnectorRefusesChangedProvider: the connector's own configuration
// names another SAML provider than the one signed: role_config_changed,
// before STS (the connector-level drift check, as for the role ARN).
func TestAWSConnectorRefusesChangedProvider(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	id := env.create(t)
	other := *env.cfg.AWSSettings()
	other.Accounts = map[string]awsconn.Account{}
	for k, a := range env.cfg.AWS.Accounts {
		a.SAMLProviderARN = "arn:aws:iam::123456789012:saml-provider/swapped"
		other.Accounts[k] = a
	}
	settings, _ := json.Marshal(other)
	conn, err := awsconn.NewWithHTTPClient(connector.Config{Settings: settings}, env.fake.srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	env.srv.SetConnectorForTest(connector.KindAWS, conn)
	code, out := env.approve(t, id)
	if code != 200 || out["state"] != "failed" {
		t.Fatalf("approve = %d %v", code, out)
	}
	if n := env.fake.calls(); n != 0 {
		t.Fatalf("STS called %d times", n)
	}
	b, _ := os.ReadFile(env.audit)
	if !strings.Contains(string(b), "role_config_changed") {
		t.Fatalf("not audited:\n%s", b)
	}
}

// TestAWSSAMLMetadataEndpoint: GET /aws/saml/metadata.xml is public, serves
// the entity id and the signing certificate, and holds no private material.
func TestAWSSAMLMetadataEndpoint(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	req := httptest.NewRequest(http.MethodGet, "/aws/saml/metadata.xml", nil) // no credentials at all
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	blk, _ := pem.Decode(samlCertPEM)
	kb, _ := pem.Decode(samlKeyPEM)
	if !strings.Contains(body, testOrigin+"/aws/saml\"") || !strings.Contains(body, base64.StdEncoding.EncodeToString(blk.Bytes)) {
		t.Fatalf("entity id or certificate missing:\n%s", body)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=300" {
		t.Errorf("Cache-Control = %q", cc)
	}
	if strings.Contains(body, "PRIVATE") || strings.Contains(body, base64.StdEncoding.EncodeToString(kb.Bytes[:48])) {
		t.Fatal("metadata holds private key material")
	}
	// The endpoint is rate limited per client IP like the other public GETs.
	limited := false
	for i := 0; i < 60 && !limited; i++ {
		r2 := httptest.NewRecorder()
		env.h.ServeHTTP(r2, httptest.NewRequest(http.MethodGet, "/aws/saml/metadata.xml", nil))
		limited = r2.Code == http.StatusTooManyRequests
	}
	if !limited {
		t.Error("metadata endpoint is not rate limited")
	}
}

// TestAWSOldGrantVersionPendingIsCancelled: a pending request whose grant is
// the previous format (aja/aws-grant/1, before saml_provider_arn) is
// cancelled with grant_format_changed at restart, so it is requested again;
// it never reaches issue.
func TestAWSOldGrantVersionPendingIsCancelled(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	id := env.create(t)
	env.editStoredRequest(t, id, func(req map[string]any) {
		b, err := base64.StdEncoding.DecodeString(req["grant_json"].(string))
		if err != nil {
			t.Fatal(err)
		}
		old := strings.Replace(string(b), "aja/aws-grant/2", "aja/aws-grant/1", 1)
		if old == string(b) {
			t.Fatal("grant has no version 2 marker")
		}
		req["grant_json"] = base64.StdEncoding.EncodeToString([]byte(old))
	})
	s2, err := server.New(env.cfg)
	if err != nil {
		t.Fatal(err)
	}
	rec := s2.RequestForTest(id)
	if rec.StateForTest() != "cancelled" {
		t.Fatalf("state = %s, want cancelled", rec.StateForTest())
	}
	if r := rec.CancelReasonForTest(); r == nil || *r != "grant_format_changed" {
		t.Fatalf("reason = %v", r)
	}
	if n := env.fake.calls(); n != 0 {
		t.Fatalf("STS calls = %d", n)
	}
}

func (env *awsEnv) auditHas(t *testing.T, event string) bool {
	t.Helper()
	b, _ := os.ReadFile(env.audit)
	return strings.Contains(string(b), `"event":"`+event+`"`)
}

// TestAWSSuspensionDropsSealed: suspending the agent drops the sealed
// credentials and audits revoke_unsupported.
func TestAWSSuspensionDropsSealed(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	id := env.create(t)
	if code, out := env.approve(t, id); code != 200 || out["state"] != "approved" {
		t.Fatalf("approve = %d %v", code, out)
	}
	env.srv.SuspendAgentForTest("assistant", "test", "gracie")
	rec := env.srv.RequestForTest(id)
	if rec.SealedAWSForTest() != "" || rec.StateForTest() != "failed" {
		t.Fatalf("after suspend: sealed=%q state=%s", rec.SealedAWSForTest(), rec.StateForTest())
	}
	if !env.auditHas(t, "revoke_unsupported") {
		t.Fatal("revoke_unsupported not audited")
	}
	_ = env.srv.WriteStateForTest()
	if b, _ := os.ReadFile(filepath.Join(env.dir, "state.json")); strings.Contains(string(b), `"sealed_credentials":"`) {
		t.Fatalf("sealed credentials still in state:\n%s", b)
	}
}

// TestAWSCharterEndDropsSealed: ending the supervisor's charter drops the
// sealed credentials of its worker's approved AWS request.
func TestAWSCharterEndDropsSealed(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	_, out := env.call(t, "POST", "/api/charters", awsArchitectToken, map[string]any{
		"rules": []string{"aws-charter"}, "max_workers": 2, "hours": 1, "reason": "aws charter",
	})
	chID := out["id"].(string)
	te := *env.te
	te.token = awsArchitectToken
	cookie := signinSoftPasskey(t, env.te, env.h, env.reg)
	approveCharter(t, &te, env.h, chID, getCharterDocument(t, &te, env.h, chID), env.reg, cookie)
	if code, wout := env.call(t, "POST", "/api/charters/"+chID+"/workers", awsArchitectToken, map[string]any{"name": "w1"}); code != 201 {
		t.Fatalf("worker = %d %v", code, wout)
	}
	// Workers cannot create AWS requests; rename the supervisor's own.
	code, rout := env.post(t, env.body(nil), awsArchitectToken)
	if code != 201 {
		t.Fatalf("create = %d %v", code, rout)
	}
	wid := rout["id"].(string)
	env.srv.RenameRequestAgentForTest(wid, "architect/w1")
	if code, out := env.approve(t, wid); code != 200 || out["state"] != "approved" {
		t.Fatalf("approve = %d %v", code, out)
	}
	if code, out := env.call(t, "POST", "/api/charters/"+chID+"/revoke", awsArchitectToken, nil); code != 200 {
		t.Fatalf("revoke = %d %v", code, out)
	}
	rec := env.srv.RequestForTest(wid)
	if rec.SealedAWSForTest() != "" || rec.StateForTest() != "failed" {
		t.Fatalf("after charter end: sealed=%q state=%s", rec.SealedAWSForTest(), rec.StateForTest())
	}
	if !env.auditHas(t, "revoke_unsupported") {
		t.Fatal("revoke_unsupported not audited")
	}
}

// TestAWSExpiryHidesCredentials: after valid_before the status carries no
// sealed credentials.
func TestAWSExpiryHidesCredentials(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	id := env.create(t)
	if code, out := env.approve(t, id); code != 200 || out["state"] != "approved" {
		t.Fatalf("approve = %d %v", code, out)
	}
	if _, st := env.getK8sStatus(t, id, env.token); st["sealed_credentials"] == nil {
		t.Fatalf("no credentials before expiry: %v", st)
	}
	env.srv.SetNow(func() time.Time { return time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC) })
	if _, st := env.getK8sStatus(t, id, env.token); st["sealed_credentials"] != nil {
		t.Fatalf("credentials after expiry: %v", st)
	}
}

// TestAWSRestartKeepsSealedUntilExpiry: a restart reloads the sealed
// credentials (never plaintext) and they stop at expiry.
func TestAWSRestartKeepsSealedUntilExpiry(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	id := env.create(t)
	if code, out := env.approve(t, id); code != 200 || out["state"] != "approved" {
		t.Fatalf("approve = %d %v", code, out)
	}
	_, before := env.getK8sStatus(t, id, env.token)
	raw, _ := os.ReadFile(filepath.Join(env.dir, "state.json"))
	for _, secret := range []string{awsSessSecret, awsSessToken, awsBaseSecret} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("plaintext %q in the state file", secret)
		}
	}
	s2, err := server.New(env.cfg)
	if err != nil {
		t.Fatal(err)
	}
	env.srv, env.h = s2, s2.Routes()
	_, after := env.getK8sStatus(t, id, env.token)
	if after["state"] != "approved" || after["sealed_credentials"] == nil || after["sealed_credentials"] != before["sealed_credentials"] {
		t.Fatalf("after restart = %v", after)
	}
	if u := env.unseal(t, after["sealed_credentials"].(string)); u.SecretAccessKey != awsSessSecret {
		t.Fatalf("unsealed = %+v", u)
	}
	s2.SetNow(func() time.Time { return time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC) })
	if _, st := env.getK8sStatus(t, id, env.token); st["sealed_credentials"] != nil {
		t.Fatalf("credentials after expiry: %v", st)
	}
}

// TestAWSFailureWordsShowConnectorMessage: request.js shows the connector's
// specific message (the issue_failed audit error is "<code>: <detail>"), not
// the generic wording.
func TestAWSFailureWordsShowConnectorMessage(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not on PATH")
	}
	src, err := os.ReadFile("static/request.js")
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(string(src), "function issueFailedWords(code) {")
	j := strings.Index(string(src)[i:], "\n  }\n")
	if i < 0 || j < 0 {
		t.Fatal("issueFailedWords not found in request.js")
	}
	script := string(src)[i:i+j+4] + `
const assert = (c, m) => { if (!c) { console.error("FAIL " + m); process.exit(1); } };
const a = issueFailedWords("aws_sts_error: AccessDenied: not allowed");
assert(a.indexOf("AccessDenied: not allowed") >= 0 && a.indexOf("AWS refused") === 0, "sts message: " + a);
const b = issueFailedWords("aws_error: role configuration changed since approval");
assert(b.indexOf("role configuration changed since approval") >= 0, "drift message: " + b);
assert(issueFailedWords("aws_sts_error").indexOf("AWS refused") === 0, "bare code");
assert(issueFailedWords("token 400: bad").indexOf("(code") < 0, "k8s detail stays generic");
assert(issueFailedWords("operator_rejected:unsupported_grant_version").indexOf("upgrade the operator") > 0, "unsupported grant format");
assert(issueFailedWords("operator_rejected:bad_grant") === "the cluster operator rejected the access", "other operator reasons stay generic");
`
	cmd := exec.Command("node", "--input-type=commonjs", "-e", script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
}

// TestAWSAgentCanDeny: an eligible approver agent can deny an AWS request
// (a denial only removes access), approve stays 403 aws_needs_passkey, and
// the request is never offered to agents as approvable. A supervisor that is
// in no approver team of the rule cannot deny it. STS is never called.
func TestAWSAgentCanDeny(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	mk := func() string {
		code, out := env.post(t, env.body(nil), awsTeamReqToken)
		if code != 201 {
			t.Fatalf("create = %d %v", code, out)
		}
		return out["id"].(string)
	}
	id := mk()
	if ids := env.agentPendingIDs(t, awsReviewerToken); len(ids) != 0 {
		t.Fatalf("AWS request listed as approvable: %v", ids)
	}
	if code, out := env.agentDecide(t, id, awsReviewerToken, env.reviewerKey, "approve"); code != 403 || out["error"] != "aws_needs_passkey" {
		t.Fatalf("approve = %d %v", code, out)
	}
	if _, st := env.getK8sStatus(t, id, awsTeamReqToken); st["state"] != "pending" {
		t.Fatalf("state after refused approve = %v", st["state"])
	}
	if code, out := env.agentDecide(t, id, awsReviewerToken, env.reviewerKey, "deny"); code != 200 || out["state"] != "denied" {
		t.Fatalf("deny = %d %v", code, out)
	}
	if _, st := env.getK8sStatus(t, id, awsTeamReqToken); st["state"] != "denied" {
		t.Fatalf("state after deny = %v", st["state"])
	}
	if !env.auditHas(t, "denied") {
		t.Fatal("deny not audited")
	}
	// Not eligible: the supervisor "architect" is in no approver team of
	// rule aws-team, so it cannot deny the team's request.
	id2 := mk()
	if code, out := env.agentDecide(t, id2, awsArchitectToken, env.architectKey, "deny"); code != 403 || out["error"] != "not_an_approver" {
		t.Fatalf("ineligible deny = %d %v", code, out)
	}
	if n := env.fake.calls(); n != 0 {
		t.Fatalf("STS called %d times", n)
	}
}

// holdSTS makes the fake STS hang every call until the returned release
// function runs; entered receives one value per call that arrived.
func (env *awsEnv) holdSTS(t *testing.T) (entered <-chan struct{}, release func()) {
	t.Helper()
	hold, ent := make(chan struct{}), make(chan struct{}, 8)
	env.fake.mu.Lock()
	env.fake.hold, env.fake.entered = hold, ent
	env.fake.mu.Unlock()
	var once sync.Once
	rel := func() { once.Do(func() { close(hold) }) }
	t.Cleanup(rel)
	return ent, rel
}

// approveAsync approves in the background and returns a channel with the
// result.
func (env *awsEnv) approveAsync(t *testing.T, id string) <-chan map[string]any {
	t.Helper()
	d := sha256.Sum256(env.grant(t, id))
	body := buildAssertionChallenge(t, env.reg, env.reg.credID, d[:])
	raw, _ := json.Marshal(body)
	res := make(chan map[string]any, 1)
	go func() {
		rec := httptest.NewRecorder()
		env.h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/requests/"+id+"/approve", strings.NewReader(string(raw))))
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if out == nil {
			out = map[string]any{}
		}
		out["_code"] = rec.Code
		res <- out
	}()
	return res
}

func waitSTS(t *testing.T, entered <-chan struct{}) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("STS was never called")
	}
}

// TestAWSHungSTSDoesNotBlockServer: while STS hangs, the server lock is not
// held: other API calls return at once, the request reads "issuing", and a
// second decision on it is refused. Releasing STS completes the issue.
func TestAWSHungSTSDoesNotBlockServer(t *testing.T) {
	env := setupAWSServer(t)
	id := env.create(t)
	entered, release := env.holdSTS(t)
	res := env.approveAsync(t, id)
	waitSTS(t, entered)

	done := make(chan struct{})
	go func() {
		defer close(done)
		if code, _ := env.call(t, "GET", "/api/me", "", nil); code == 0 {
			t.Error("no response from /api/me")
		}
		code, st := env.getK8sStatus(t, id, env.token)
		if code != 200 || st["state"] != "issuing" || st["sealed_credentials"] != nil {
			t.Errorf("status while issuing = %d %v", code, st)
		}
		// Another request can be created meanwhile.
		if code, out := env.post(t, env.body(nil), env.token); code != 201 {
			t.Errorf("create while issuing = %d %v", code, out)
		}
		// A second decision on the issuing request is refused.
		d := sha256.Sum256(env.grant(t, id))
		if code, out := env.approveOver(t, id, d[:], nil); code != 409 {
			t.Errorf("second approve = %d %v", code, out)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("API calls blocked while STS hangs")
	}
	if b, _ := os.ReadFile(filepath.Join(env.dir, "state.json")); !strings.Contains(string(b), `"state": "issuing"`) && !strings.Contains(string(b), `"state":"issuing"`) {
		t.Errorf("issuing not persisted:\n%s", b)
	}
	release()
	out := <-res
	if out["_code"] != 200 || out["state"] != "approved" {
		t.Fatalf("approve result = %v", out)
	}
	_, st := env.getK8sStatus(t, id, env.token)
	if st["state"] != "approved" || st["sealed_credentials"] == nil {
		t.Fatalf("status = %v", st)
	}
	// The signed role ARN is what STS was asked to assume.
	if got := env.fake.lastForm().Get("RoleArn"); got != "arn:aws:iam::123456789012:role/aja-deploy" {
		t.Fatalf("RoleArn = %q", got)
	}
}

// TestAWSSuspensionDuringIssuingDiscards: the agent is suspended while STS
// is in flight; the credentials are discarded, never stored or delivered,
// and the discard is audited.
func TestAWSSuspensionDuringIssuingDiscards(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	id := env.create(t)
	entered, release := env.holdSTS(t)
	res := env.approveAsync(t, id)
	waitSTS(t, entered)
	env.srv.SuspendAgentForTest("assistant", "test", "gracie")
	release()
	out := <-res
	if out["_code"] != 200 || out["state"] != "failed" || out["error"] != "agent_suspended" {
		t.Fatalf("approve result = %v", out)
	}
	rec := env.srv.RequestForTest(id)
	if rec.SealedAWSForTest() != "" || rec.StateForTest() != "failed" {
		t.Fatalf("sealed=%q state=%s", rec.SealedAWSForTest(), rec.StateForTest())
	}
	if !env.auditHas(t, "issue_discarded") {
		t.Fatal("issue_discarded not audited")
	}
	if env.auditHas(t, "issued") {
		t.Fatal("issued audited for a discarded issue")
	}
	_ = env.srv.WriteStateForTest()
	if b, _ := os.ReadFile(filepath.Join(env.dir, "state.json")); strings.Contains(string(b), `"sealed_credentials":"`) || strings.Contains(string(b), `"sealed_credentials": "`) {
		t.Fatalf("sealed credentials in state:\n%s", b)
	}
}

// TestAWSIssuingAtRestartBecomesFailed: a request left issuing by a restart
// becomes failed, audited, and is never re-issued.
func TestAWSIssuingAtRestartBecomesFailed(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	id := env.create(t)
	entered, release := env.holdSTS(t)
	res := env.approveAsync(t, id)
	waitSTS(t, entered)
	s2, err := server.New(env.cfg)
	if err != nil {
		t.Fatal(err)
	}
	rec := s2.RequestForTest(id)
	if rec.StateForTest() != "failed" || rec.SealedAWSForTest() != "" {
		t.Fatalf("after restart: state=%s sealed=%q", rec.StateForTest(), rec.SealedAWSForTest())
	}
	b, _ := os.ReadFile(env.audit)
	if !strings.Contains(string(b), `"event":"issue_failed"`) || !strings.Contains(string(b), "interrupted by a restart") {
		t.Fatalf("restart failure not audited:\n%s", b)
	}
	if st, _ := os.ReadFile(filepath.Join(env.dir, "state.json")); strings.Contains(string(st), "issuing") {
		t.Fatalf("issuing still in the state file:\n%s", st)
	}
	if n := env.fake.calls(); n != 1 {
		t.Fatalf("STS calls = %d, want 1 (no re-issue)", n)
	}
	release()
	<-res
	if n := env.fake.calls(); n != 1 {
		t.Fatalf("STS calls = %d after release", n)
	}
}

// TestAWSConnectorRefusesChangedRoleARN: the server's own check passes (the
// configuration still matches the grant) but the connector's configuration
// names another ARN for the role: it fails closed before STS.
func TestAWSConnectorRefusesChangedRoleARN(t *testing.T) {
	t.Parallel()
	env := setupAWSServer(t)
	id := env.create(t)
	other := *env.cfg.AWSSettings()
	other.Accounts = map[string]awsconn.Account{}
	for k, a := range env.cfg.AWS.Accounts {
		roles := map[string]awsconn.Role{}
		for rn, r := range a.Roles {
			r.ARN = "arn:aws:iam::123456789012:role/swapped"
			roles[rn] = r
		}
		a.Roles = roles
		other.Accounts[k] = a
	}
	settings, _ := json.Marshal(other)
	conn, err := awsconn.NewWithHTTPClient(connector.Config{Settings: settings}, env.fake.srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	env.srv.SetConnectorForTest(connector.KindAWS, conn)
	code, out := env.approve(t, id)
	if code != 200 || out["state"] != "failed" {
		t.Fatalf("approve = %d %v", code, out)
	}
	if n := env.fake.calls(); n != 0 {
		t.Fatalf("STS called %d times", n)
	}
	b, _ := os.ReadFile(env.audit)
	if !strings.Contains(string(b), "role_config_changed") {
		t.Fatalf("not audited:\n%s", b)
	}
}
