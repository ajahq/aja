package server_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/policy"
	"github.com/ajahq/aja/internal/server"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// The migration of the first start of 0.4: a state directory and a config
// as 0.3.24 wrote them (one policy file; hosts, clusters, aws accounts, oidc
// subjects and agents in the config) become the three texts and the enrolled
// agents, once, and the keys that moved are refused after that.

// migrationPolicy is a 0.3.24 policy of the production-like shape: teams, roles,
// settings, an ssh rule that names a label, a Kubernetes rule on the operator
// cluster and an AWS rule on the sandbox account.
const migrationPolicy = `# the 0.3 file, with a comment
group "ops" {
  description = "Operators"
  members     = ["gracie", "alice"]
}

group "bots" {
  members = ["bob"]
  agents  = ["reviewer"]
}

roles {
  owners = ["gracie"]
  admins = ["alice"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
  approval_window  = "15m"
  reason_pattern   = "^[A-Z]+-[0-9]+ "
}

rule "web-ci" {
  agents = ["label:ci"]
  ssh {
    hosts      = ["web*"]
    logins     = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
}

rule "prod-pods" {
  agents = ["assistant"]
  k8s {
    cluster    = "prod"
    namespaces = ["apps"]
    resources  = ["pods"]
    verbs      = ["get", "list"]
  }
  max_ttl   = "30m"
  approvers = ["ops", "bots"]
  approvals = 2
}

rule "sandbox-s3" {
  agents = ["assistant"]
  aws {
    account   = "sandbox"
    role      = "reader"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::sandbox-bucket/*"]
  }
  max_ttl   = "30m"
  approvers = ["ops"]
}

rule "never-root" {
  decision = "deny"
  ssh {
    logins = ["root"]
  }
}
`

// migrationEnv is a 0.3.24 installation on disk.
type migrationEnv struct {
	dir     string
	cfgPath string
	cfg     map[string]any
	token   string
}

// newMigrationEnv writes the files of a 0.3.24 installation, without starting a
// server.
func newMigrationEnv(t *testing.T, policyText string) *migrationEnv {
	t.Helper()
	dir := t.TempDir()
	secrets := filepath.Join(dir, "secrets")
	if err := os.MkdirAll(secrets, 0700); err != nil {
		t.Fatal(err)
	}
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	if err := writeOpenSSHKey(caPriv, filepath.Join(secrets, "ca_key")); err != nil {
		t.Fatal(err)
	}
	cluster := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(cluster.Close)
	if err := os.WriteFile(filepath.Join(secrets, "prod-ca.crt"), pemEncodeCert(cluster.Certificate().Raw), 0644); err != nil {
		t.Fatal(err)
	}
	// A token is never copied by the migration: it is a file of the targets
	// directory already (the chart mounts it there).
	if err := os.MkdirAll(filepath.Join(secrets, "targets"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secrets, "targets", "prod-issuer.token"), []byte("issuer-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	samlKey, samlCert := writeSAMLKeys(t, secrets)
	if err := os.WriteFile(filepath.Join(secrets, "oidc-secret"), []byte("s3cret-value-for-test"), 0600); err != nil {
		t.Fatal(err)
	}
	_, reviewerPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostPub, _, _ := ed25519.GenerateKey(rand.Reader)
	hostKey, _ := ssh.NewPublicKey(hostPub)

	e := &migrationEnv{dir: dir, token: "assistant-token-mig", cfgPath: filepath.Join(dir, "config.json")}
	e.cfg = map[string]any{
		"listen": "127.0.0.1:0", "public_url": testOrigin, "rp_id": testRPID,
		"ca_key_file":        filepath.Join(secrets, "ca_key"),
		"passkeys_file":      filepath.Join(dir, "passkeys.json"),
		"audit_file":         filepath.Join(dir, "audit.jsonl"),
		"state_file":         filepath.Join(dir, "state.json"),
		"policy_file":        filepath.Join(dir, "policy.aja"),
		"policy_history_dir": filepath.Join(dir, "policy-history"),
		"bootstrap_person":   "gracie",
		"agents": map[string]any{
			"assistant": map[string]any{"token_sha256": sha256Hex(e.token), "labels": []string{"ci", "prod"}},
			"reviewer":  map[string]any{"token_sha256": sha256Hex("reviewer-token"), "approver_key": approverKeyLine(t, reviewerPriv)},
			"plain":     map[string]any{"token_sha256": sha256Hex("plain-token")},
		},
		"hosts": map[string]any{"web1": map[string]any{
			"address": "192.0.2.10:22", "logins": []string{"deploy", "readonly"},
			"host_keys": []string{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostKey)))},
		}},
		"clusters": map[string]any{"prod": map[string]any{
			"api_server": cluster.URL, "ca_file": filepath.Join(secrets, "prod-ca.crt"),
			"token_file": filepath.Join(secrets, "targets", "prod-issuer.token"), "identity_namespace": "aja-identities",
			"mode": "operator", "insecure": false,
			"namespaces": map[string]any{"apps": map[string]any{"resources": map[string]any{"pods": []string{"get", "list", "watch"}}}},
		}},
		"aws": map[string]any{
			"region": "eu-west-2", "max_ttl": "1h",
			"saml": map[string]any{"signing_key_file": samlKey, "certificate_file": samlCert},
			"accounts": map[string]any{"sandbox": map[string]any{
				"id": "123456789012", "saml_provider_arn": "arn:aws:iam::123456789012:saml-provider/aja",
				"roles": map[string]any{"reader": map[string]any{
					"arn": "arn:aws:iam::123456789012:role/aja-reader", "max_ttl": "45m",
					"allowed_actions": []string{"s3:Get*"}, "allowed_resources": []string{"arn:aws:s3:::sandbox-bucket/*"},
				}},
			}},
		},
		"oidc": map[string]any{
			"issuer": "https://idp.example", "client_id": "aja", "client_secret_file": filepath.Join(secrets, "oidc-secret"),
			"subjects": map[string]string{"00u1gracie": "gracie", "00u2alice": "alice"},
		},
		"policy": map[string]any{
			"max_ttl_seconds": 7200, "k8s_max_ttl_seconds": 1800, "approval_window_seconds": 600,
			"max_open_requests_per_agent": 0, "max_requests_per_minute_per_agent": 0,
		},
	}
	e.writeConfig(t)
	if err := os.WriteFile(filepath.Join(dir, "policy.aja"), []byte(policyText), 0600); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *migrationEnv) writeConfig(t *testing.T) {
	t.Helper()
	raw, err := json.MarshalIndent(e.cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.cfgPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

// start loads the config file and starts a server on it.
func (e *migrationEnv) start(t *testing.T) (*server.Server, error) {
	t.Helper()
	c, err := config.Load(e.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	s, err := server.New(c)
	if err == nil {
		t.Cleanup(s.Stop)
	}
	return s, err
}

func (e *migrationEnv) read(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(e.dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func (e *migrationEnv) exists(name string) bool {
	_, err := os.Stat(filepath.Join(e.dir, name))
	return err == nil
}

// enrolledNames returns the names in the enrolled_agents of the state file.
func (e *migrationEnv) enrolled(t *testing.T) map[string]map[string]any {
	t.Helper()
	var doc struct {
		Enrolled []map[string]any `json:"enrolled_agents"`
	}
	if err := json.Unmarshal([]byte(e.read(t, "state.json")), &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]any{}
	for _, a := range doc.Enrolled {
		out[a["name"].(string)] = a
	}
	return out
}

func (e *migrationEnv) auditCount(t *testing.T, event string) int {
	t.Helper()
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(e.read(t, "audit.jsonl")), "\n") {
		var ev struct{ Event string }
		if json.Unmarshal([]byte(line), &ev) == nil && ev.Event == event {
			n++
		}
	}
	return n
}

func TestMigrationOfAProductionShapedInstallation(t *testing.T) {
	e := newMigrationEnv(t, migrationPolicy)
	if _, err := e.start(t); err != nil {
		t.Fatalf("first start of 0.4: %v", err)
	}

	// The three texts are there, and they compile together to the policy that
	// ran before.
	var texts policy.ModelTexts
	for _, name := range []string{policy.TextPeople, policy.TextTargets, policy.TextRules} {
		texts = texts.With(name, e.read(t, name+".aja"))
	}
	if !strings.Contains(texts.People, `team "bots"`) || strings.Contains(texts.People, "group") {
		t.Errorf("people text:\n%s", texts.People)
	}
	for _, want := range []string{`sso "00u1gracie"`, `person = "alice"`, "rules_approvers", "owners", "admins"} {
		if !strings.Contains(texts.People, want) {
			t.Errorf("people text lacks %q:\n%s", want, texts.People)
		}
	}
	for _, want := range []string{`ssh_host "web1"`, `cluster "prod"`, `mode               = "operator"`, `aws_account "sandbox"`,
		`saml_provider_arn = "arn:aws:iam::123456789012:saml-provider/aja"`, `max_ttl           = "45m"`, `ssh_max_ttl = "2h"`, `k8s_max_ttl = "30m"`,
		`ca_file            = "prod-ca.crt"`, `token_file         = "prod-issuer.token"`} {
		if !strings.Contains(texts.Targets, want) {
			t.Errorf("targets text lacks %q:\n%s", want, texts.Targets)
		}
	}
	// A secret is never in a text, and a text has no path: the files are names.
	for name, text := range map[string]string{"people": texts.People, "targets": texts.Targets, "rules": texts.Rules} {
		if strings.Contains(text, e.dir) || strings.Contains(text, "issuer-token") {
			t.Errorf("the %s text holds a path or a secret:\n%s", name, text)
		}
	}
	if !strings.Contains(texts.Rules, `approval_window = "15m"`) || !strings.Contains(texts.Rules, "reason_pattern") || strings.Contains(texts.Rules, "policy_approvers") {
		t.Errorf("rules text:\n%s", texts.Rules)
	}
	if _, errs := policy.CompileModel(texts, policy.ModelOptions{
		Agents: []string{"assistant", "plain", "reviewer"}, ApproverAgents: []string{"reviewer"}, AWSMaxTTL: 3600,
	}); len(errs) > 0 {
		t.Fatalf("the migrated texts do not compile together: %v", errs)
	}

	// The old files are kept as backups; the old policy file and the moved
	// keys are gone.
	if got := e.read(t, "policy.aja.pre-0.4"); got != migrationPolicy {
		t.Errorf("policy.aja.pre-0.4 is not the old policy file:\n%s", got)
	}
	if e.exists("policy.aja") {
		t.Error("policy.aja is still there: it would be edited by mistake")
	}
	if !strings.Contains(e.read(t, "config.json.pre-0.4"), `"hosts"`) {
		t.Error("config.json.pre-0.4 is not the old config")
	}
	c2, err := config.Load(e.cfgPath)
	if err != nil {
		t.Fatalf("the rewritten config does not load: %v", err)
	}
	if keys := c2.MovedKeys(); len(keys) != 0 {
		t.Errorf("the rewritten config still has moved keys: %v", keys)
	}
	// The cluster files were copied into the targets directory, under plain
	// names, mode 0600; the secrets directory itself is the default one.
	for _, name := range []string{"prod-ca.crt", "prod-issuer.token"} {
		st, err := os.Stat(filepath.Join(e.dir, "secrets", "targets", name))
		if err != nil || st.Mode().Perm() != 0600 {
			t.Errorf("targets/%s: %v %v", name, st, err)
		}
	}
	if raw, _ := os.ReadFile(filepath.Join(e.dir, "secrets", "targets", "prod-issuer.token")); string(raw) != "issuer-token\n" {
		t.Errorf("the copied token = %q", raw)
	}
	if c2.OIDC == nil || c2.AWS == nil || c2.AWS.SAML.SigningKeyFile == "" || c2.Policy.ApprovalWindowSeconds != 600 {
		t.Errorf("the other keys were lost: oidc=%v aws=%v window=%d", c2.OIDC, c2.AWS, c2.Policy.ApprovalWindowSeconds)
	}

	// The config agents are enrolled agents: same name, token hash, approver
	// key and labels.
	got := e.enrolled(t)
	if len(got) != 3 {
		t.Fatalf("enrolled agents = %v, want assistant, reviewer and plain", got)
	}
	a := got["assistant"]
	if a["token_sha256"] != sha256Hex(e.token) || a["approved_by"] != "migration" {
		t.Errorf("assistant = %v", a)
	}
	if l, _ := a["labels"].([]any); len(l) != 2 || l[0] != "ci" || l[1] != "prod" {
		t.Errorf("assistant labels = %v, want ci, prod", a["labels"])
	}
	if got["reviewer"]["approver_key"] == "" || got["plain"]["token_sha256"] != sha256Hex("plain-token") {
		t.Errorf("reviewer = %v, plain = %v", got["reviewer"], got["plain"])
	}

	// The migration is in the audit log, once.
	if n := e.auditCount(t, "model_migrated"); n != 1 {
		t.Errorf("model_migrated events = %d, want 1", n)
	}
}

// The migrated installation gives the old answers: the agent that the old
// config named still has its token, and a request is evaluated by the rules of
// the old policy.
func TestMigrationKeepsAgentsAndAnswers(t *testing.T) {
	e := newMigrationEnv(t, migrationPolicy)
	s, err := e.start(t)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Routes()
	// A request for a host the rules cover: the policy asks for approval (201
	// pending) under the same token as before.
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	body := `{"host":"web1","login":"deploy","ttl_seconds":600,"command":"ls","reason":"TICKET-7 look","public_key":` + jsonQuote(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))) + `}`
	req := httptest.NewRequest("POST", "/api/requests", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+e.token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), "pending") {
		t.Fatalf("request after the migration: %d %s", rec.Code, rec.Body.String())
	}
	// A login that no rule covers is refused as it was.
	body = strings.Replace(body, `"login":"deploy"`, `"login":"readonly"`, 1)
	req = httptest.NewRequest("POST", "/api/requests", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+e.token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("uncovered login after the migration: %d %s, want 403", rec.Code, rec.Body.String())
	}
}

// The migration runs once: a second start changes nothing and audits nothing.
func TestMigrationIsIdempotent(t *testing.T) {
	e := newMigrationEnv(t, migrationPolicy)
	if _, err := e.start(t); err != nil {
		t.Fatal(err)
	}
	before := map[string]string{}
	for _, name := range []string{"people.aja", "targets.aja", "rules.aja", "state.json", "config.json"} {
		before[name] = e.read(t, name)
	}
	if _, err := e.start(t); err != nil {
		t.Fatalf("second start: %v", err)
	}
	for _, name := range []string{"people.aja", "targets.aja", "rules.aja", "config.json"} {
		if e.read(t, name) != before[name] {
			t.Errorf("%s changed at the second start", name)
		}
	}
	if n := e.auditCount(t, "model_migrated"); n != 1 {
		t.Errorf("model_migrated events = %d, want 1", n)
	}
	if len(e.enrolled(t)) != 3 {
		t.Errorf("enrolled agents = %v, want 3", e.enrolled(t))
	}
}

// A crash after the agents were enrolled and before the texts were written
// leaves no text: the next start migrates again and enrolls nobody twice.
func TestMigrationFinishesAfterACrash(t *testing.T) {
	e := newMigrationEnv(t, migrationPolicy)
	oldConfig := e.read(t, "config.json")
	if _, err := e.start(t); err != nil {
		t.Fatal(err)
	}
	// Put the 0.3 files back and remove the texts: the state of a start that
	// died after the state file was saved.
	if err := os.WriteFile(filepath.Join(e.dir, "policy.aja"), []byte(migrationPolicy), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.cfgPath, []byte(oldConfig), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"people.aja", "targets.aja", "rules.aja"} {
		if err := os.Remove(filepath.Join(e.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.start(t); err != nil {
		t.Fatalf("start after the crash: %v", err)
	}
	if !e.exists("rules.aja") || len(e.enrolled(t)) != 3 {
		t.Fatalf("rules.aja = %v, enrolled = %v", e.exists("rules.aja"), e.enrolled(t))
	}
}

// After the migration, each moved key is refused with a message that names it.
func TestMovedConfigKeysAreRefused(t *testing.T) {
	cases := map[string]func(cfg map[string]any){
		"agents": func(cfg map[string]any) {
			cfg["agents"] = map[string]any{"late": map[string]any{"token_sha256": sha256Hex("late")}}
		},
		"hosts": func(cfg map[string]any) {
			cfg["hosts"] = map[string]any{"h": map[string]any{"address": "192.0.2.1:22", "host_keys": []string{"ssh-ed25519 AAAA"}, "logins": []string{"x"}}}
		},
		"policy.max_ttl_seconds":     func(cfg map[string]any) { cfg["policy"].(map[string]any)["max_ttl_seconds"] = 3600 },
		"policy.k8s_max_ttl_seconds": func(cfg map[string]any) { cfg["policy"].(map[string]any)["k8s_max_ttl_seconds"] = 3600 },
		"oidc.subjects": func(cfg map[string]any) {
			cfg["oidc"].(map[string]any)["subjects"] = map[string]string{"sub": "gracie"}
		},
		"aws.accounts": func(cfg map[string]any) {
			cfg["aws"].(map[string]any)["accounts"] = map[string]any{"a": map[string]any{
				"id": "123456789012", "saml_provider_arn": "arn:aws:iam::123456789012:saml-provider/aja",
				"roles": map[string]any{"r": map[string]any{"arn": "arn:aws:iam::123456789012:role/r", "allowed_actions": []string{"s3:Get*"}, "allowed_resources": []string{"*"}}},
			}}
		},
	}
	for key, mutate := range cases {
		t.Run(key, func(t *testing.T) {
			e := newMigrationEnv(t, migrationPolicy)
			if _, err := e.start(t); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(e.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			var cfg map[string]any
			if err := json.Unmarshal(raw, &cfg); err != nil {
				t.Fatal(err)
			}
			mutate(cfg)
			e.cfg = cfg
			e.writeConfig(t)
			_, err = e.start(t)
			if err == nil {
				t.Fatalf("the server started with %s in the config", key)
			}
			if !strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), "moved in 0.4") {
				t.Errorf("error = %v, want it to name %s and say the key moved", err, key)
			}
		})
	}
}

// The migration refuses to write anything when the old policy does not
// compile: nothing changes, so the operator fixes the old file and starts again.
func TestMigrationRefusesABrokenPolicy(t *testing.T) {
	e := newMigrationEnv(t, strings.Replace(migrationPolicy, `hosts      = ["web*"]`, `hosts      = ["nosuchhost*"]`, 1))
	if _, err := e.start(t); err == nil || !strings.Contains(err.Error(), "policy_file") {
		t.Fatalf("start = %v, want a policy_file error", err)
	}
	for _, name := range []string{"people.aja", "targets.aja", "rules.aja", "policy.aja.pre-0.4", "config.json.pre-0.4"} {
		if e.exists(name) {
			t.Errorf("%s was written although the migration was refused", name)
		}
	}
	if !e.exists("policy.aja") || e.exists("state.json") {
		t.Error("the old files changed")
	}
}

// A config agent with the name of an enrolled agent that has another token is
// refused: two agents never share a name.
func TestMigrationRefusesAnAgentNameTaken(t *testing.T) {
	e := newMigrationEnv(t, migrationPolicy)
	state := `{"requests":{},"enrolled_agents":[{"name":"assistant","token_sha256":"` + sha256Hex("another") + `","approved_by":"gracie","approved_at":1,"enrollment_id":"enr_x"}]}`
	if err := os.WriteFile(filepath.Join(e.dir, "state.json"), []byte(state), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.start(t); err == nil || !strings.Contains(err.Error(), "assistant") {
		t.Fatalf("start = %v, want the name collision", err)
	}
}

// A read-only config file does not undo the migration: this start goes on, and
// the next start refuses the config until the keys are removed.
func TestMigrationWithAReadOnlyConfig(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root; read-only dirs are not enforced")
	}
	e := newMigrationEnv(t, migrationPolicy)
	cfgDir := filepath.Join(e.dir, "cfg")
	if err := os.MkdirAll(cfgDir, 0700); err != nil {
		t.Fatal(err)
	}
	e.cfgPath = filepath.Join(cfgDir, "config.json")
	e.writeConfig(t)
	if err := os.Chmod(cfgDir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(cfgDir, 0700) })
	if _, err := e.start(t); err != nil {
		t.Fatalf("first start with a read-only config: %v", err)
	}
	if !e.exists("rules.aja") {
		t.Fatal("the model was not written")
	}
	// The leftover keys hold what was migrated: the next start ignores them
	// (with a warning) and does not crash-loop.
	s2, err := e.start(t)
	if err != nil {
		t.Fatalf("second start with the leftover keys = %v, want it to start", err)
	}
	s2.Stop()
	// A leftover key that was edited is refused: the edit would do nothing.
	e.cfg["hosts"].(map[string]any)["web1"].(map[string]any)["logins"] = []string{"deploy", "root"}
	if err := os.Chmod(cfgDir, 0700); err != nil {
		t.Fatal(err)
	}
	e.writeConfig(t)
	if _, err := e.start(t); err == nil || !strings.Contains(err.Error(), "differs from what was migrated") {
		t.Fatalf("start with an edited leftover key = %v, want it refused", err)
	}
}

// A fresh install has no 0.3 policy file: seed_dir gives it the three texts,
// once, and only when the state has none.
func TestSeedDirSeedsAFreshInstallOnce(t *testing.T) {
	e := newMigrationEnv(t, migrationPolicy)
	for _, k := range []string{"agents", "hosts", "clusters", "aws", "oidc"} {
		delete(e.cfg, k)
	}
	e.cfg["policy"] = map[string]any{"approval_window_seconds": 600}
	if err := os.Remove(filepath.Join(e.dir, "policy.aja")); err != nil {
		t.Fatal(err)
	}
	seed := filepath.Join(e.dir, "seed")
	if err := os.MkdirAll(seed, 0700); err != nil {
		t.Fatal(err)
	}
	people := "roles {\n  owners = [\"gracie\"]\n}\n\nteam \"ops\" {\n  members = [\"gracie\"]\n}\n\ngovernance {\n  rules_approvers = [\"ops\"]\n  two_person = false\n}\n"
	targets := "ssh_host \"web1\" {\n  address   = \"192.0.2.10:22\"\n  host_keys = [\"ssh-ed25519 AAAA\"]\n  logins    = [\"deploy\"]\n}\n"
	rules := "rule \"web\" {\n  ssh {\n    hosts      = [\"web1\"]\n    logins     = [\"deploy\"]\n    full_shell = true\n  }\n  max_ttl   = \"1h\"\n  approvers = [\"ops\"]\n}\n"
	for name, text := range map[string]string{"people.aja": people, "targets.aja": targets, "rules.aja": rules} {
		if err := os.WriteFile(filepath.Join(seed, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	e.cfg["seed_dir"] = seed
	e.writeConfig(t)
	if _, err := e.start(t); err != nil {
		t.Fatalf("seeded start: %v", err)
	}
	if e.read(t, "rules.aja") != rules || e.read(t, "people.aja") != people {
		t.Fatal("the seed texts were not copied")
	}
	// The seed changes later: the state has texts, so nothing is copied.
	if err := os.WriteFile(filepath.Join(seed, "rules.aja"), []byte("# changed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.start(t); err != nil {
		t.Fatalf("second start: %v", err)
	}
	if e.read(t, "rules.aja") != rules {
		t.Error("a later change in seed_dir overwrote the rules text")
	}
	// A seed that does not compile is refused, and nothing is written.
	e2 := newMigrationEnv(t, migrationPolicy)
	for _, k := range []string{"agents", "hosts", "clusters", "aws", "oidc"} {
		delete(e2.cfg, k)
	}
	e2.cfg["policy"] = map[string]any{"approval_window_seconds": 600}
	_ = os.Remove(filepath.Join(e2.dir, "policy.aja"))
	seed2 := filepath.Join(e2.dir, "seed")
	_ = os.MkdirAll(seed2, 0700)
	for name, text := range map[string]string{"people.aja": people, "targets.aja": targets, "rules.aja": strings.Replace(rules, `"ops"`, `"ghost"`, 1)} {
		_ = os.WriteFile(filepath.Join(seed2, name), []byte(text), 0600)
	}
	e2.cfg["seed_dir"] = seed2
	e2.writeConfig(t)
	if _, err := e2.start(t); err == nil || !strings.Contains(err.Error(), "ghost") && !strings.Contains(err.Error(), "unknown_team") {
		t.Fatalf("start with a broken seed = %v", err)
	}
	if e2.exists("rules.aja") {
		t.Error("a broken seed was written")
	}
}

// A state directory with some of the texts is refused, naming the missing one.
func TestIncompleteModelIsRefused(t *testing.T) {
	e := newMigrationEnv(t, migrationPolicy)
	if _, err := e.start(t); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(e.dir, "targets.aja")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.start(t); err == nil || !strings.Contains(err.Error(), "targets.aja") {
		t.Fatalf("start = %v, want the missing targets.aja named", err)
	}
}

// A text with an error stops the start, with the text, the line and the column.
func TestModelErrorNamesTextLineAndColumn(t *testing.T) {
	e := newMigrationEnv(t, migrationPolicy)
	if _, err := e.start(t); err != nil {
		t.Fatal(err)
	}
	rules := e.read(t, "rules.aja")
	if err := os.WriteFile(filepath.Join(e.dir, "rules.aja"), []byte(strings.Replace(rules, `approvers = ["ops"]`, `approvers = ["nobody"]`, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	// The history holds the other text: restore the version file too, so the
	// start gets to the compile.
	if err := os.WriteFile(filepath.Join(e.dir, "policy-history", "000001.aja"), []byte(strings.Replace(rules, `approvers = ["ops"]`, `approvers = ["nobody"]`, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := e.start(t)
	if err == nil || !strings.Contains(err.Error(), "rules.aja:") || !strings.Contains(err.Error(), "unknown_team") {
		t.Fatalf("start = %v, want rules.aja:line:col: unknown_team", err)
	}
}

// Hardening of the migration: names stay permanent across
// the upgrade, the secret files of the targets live in one directory that
// holds nothing else, the owner baseline is kept, and the migration is a
// version of the model with a full audit trail.

// editState rewrites state.json of the environment (it creates it).
func (e *migrationEnv) editState(t *testing.T, edit func(doc map[string]any)) {
	t.Helper()
	doc := map[string]any{"requests": map[string]any{}}
	if raw, err := os.ReadFile(filepath.Join(e.dir, "state.json")); err == nil {
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
	}
	edit(doc)
	raw, _ := json.Marshal(doc)
	if err := os.WriteFile(filepath.Join(e.dir, "state.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func (e *migrationEnv) stateDoc(t *testing.T) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(e.read(t, "state.json")), &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// H1: a config agent whose name is on the retired list stops the migration:
// the upgrade must not give a removed name to a new credential.
func TestMigrationRefusesAConfigAgentWithARetiredName(t *testing.T) {
	e := newMigrationEnv(t, migrationPolicy)
	e.editState(t, func(doc map[string]any) {
		doc["retired_names"] = []any{map[string]any{"name": "plain", "kind": "agent", "at": 1}}
	})
	_, err := e.start(t)
	if err == nil || !strings.Contains(err.Error(), `"plain"`) || !strings.Contains(err.Error(), "never used again") {
		t.Fatalf("start = %v, want the retired name refused", err)
	}
	for _, name := range []string{"people.aja", "targets.aja", "rules.aja"} {
		if e.exists(name) {
			t.Errorf("%s was written although the migration was refused", name)
		}
	}
	if len(e.enrolled(t)) != 0 {
		t.Errorf("an agent was enrolled although the migration was refused: %v", e.enrolled(t))
	}
}

// The tombstone of a removed agent retires its name too (a 0.3 state file that
// never had the retired list): the same refusal.
func TestMigrationRefusesAConfigAgentWithATombstoneName(t *testing.T) {
	e := newMigrationEnv(t, migrationPolicy)
	e.editState(t, func(doc map[string]any) {
		doc["removed_agents"] = []any{map[string]any{"name": "Plain", "agent_inst": "enrolled:x", "removed_at": 1, "removed_by": "gracie"}}
	})
	if _, err := e.start(t); err == nil || !strings.Contains(err.Error(), "never used again") {
		t.Fatalf("start = %v, want the tombstone name refused (in any case)", err)
	}
}

// H1: a config agent that the last 0.3 run saw and the config no longer has
// was removed before the upgrade. Its name is retired, although the migration
// clears the snapshot of the seen names.
func TestMigrationRetiresAConfigAgentRemovedBeforeTheUpgrade(t *testing.T) {
	e := newMigrationEnv(t, migrationPolicy)
	e.editState(t, func(doc map[string]any) {
		doc["seen_names"] = map[string]any{"agents": []any{"assistant", "gone-bot", "plain", "reviewer"}}
		doc["names_seeded"] = true
	})
	if _, err := e.start(t); err != nil {
		t.Fatal(err)
	}
	retired, _ := e.stateDoc(t)["retired_names"].([]any)
	found := false
	for _, r := range retired {
		if m, _ := r.(map[string]any); m["name"] == "gone-bot" && m["kind"] == "agent" {
			found = true
		}
	}
	if !found {
		t.Fatalf("retired_names = %v, want gone-bot on it", retired)
	}
	// It stays retired at the next start, and the live agents are not.
	if _, err := e.start(t); err != nil {
		t.Fatal(err)
	}
	retired, _ = e.stateDoc(t)["retired_names"].([]any)
	for _, r := range retired {
		if m, _ := r.(map[string]any); m["name"] == "assistant" {
			t.Errorf("a live agent was retired: %v", retired)
		}
	}
}

// L1: an enrolled agent with the token of a config agent (under another
// name), or with its name in another case, stops the migration before the
// state is written.
func TestMigrationRefusesATokenOrCaseCollision(t *testing.T) {
	enrolled := func(name, token string) func(doc map[string]any) {
		return func(doc map[string]any) {
			doc["enrolled_agents"] = []any{map[string]any{"name": name, "token_sha256": sha256Hex(token), "approved_by": "gracie", "approved_at": 1, "enrollment_id": "enr_x"}}
		}
	}
	for name, tc := range map[string]struct {
		edit func(doc map[string]any)
		want string
	}{
		"same token":     {enrolled("other", "plain-token"), "same token"},
		"same name case": {enrolled("PLAIN", "another"), "differ only in case"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newMigrationEnv(t, migrationPolicy)
			e.editState(t, tc.edit)
			before := e.read(t, "state.json")
			if _, err := e.start(t); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("start = %v, want %q", err, tc.want)
			}
			if e.read(t, "state.json") != before {
				t.Error("the state file was rewritten although the migration was refused")
			}
		})
	}
}

// The suspension of a config agent is carried to the enrolled agent.
func TestMigrationCarriesASuspendedConfigAgent(t *testing.T) {
	e := newMigrationEnv(t, migrationPolicy)
	e.editState(t, func(doc map[string]any) {
		doc["suspended_config_agents"] = []any{map[string]any{"name": "plain", "by": "gracie", "at": 5, "reason": "looks odd", "id": "sus_1"}}
	})
	if _, err := e.start(t); err != nil {
		t.Fatal(err)
	}
	susp, _ := e.enrolled(t)["plain"]["suspended"].(map[string]any)
	if susp == nil || susp["by"] != "gracie" || susp["reason"] != "looks odd" {
		t.Fatalf("plain = %v, want the suspension carried", e.enrolled(t)["plain"])
	}
	if e.enrolled(t)["assistant"]["suspended"] != nil {
		t.Error("an agent that was not suspended is suspended")
	}
}

// L4: the audit log has one event for the migration (with the hashes that
// link the old files to the new ones, the counts and the secrets directory)
// and one for each migrated agent.
func TestMigrationAuditsTheMigrationAndEachAgent(t *testing.T) {
	e := newMigrationEnv(t, migrationPolicy)
	if _, err := e.start(t); err != nil {
		t.Fatal(err)
	}
	if n := e.auditCount(t, "agent_migrated"); n != 3 {
		t.Errorf("agent_migrated events = %d, want 3", n)
	}
	var mig, agent string
	for _, line := range strings.Split(strings.TrimSpace(e.read(t, "audit.jsonl")), "\n") {
		var ev struct {
			Event          string
			Agent          string
			CredentialName string `json:"credential_name"`
			Reason         string
		}
		if json.Unmarshal([]byte(line), &ev) != nil {
			continue
		}
		if ev.Event == "model_migrated" {
			mig = ev.CredentialName
		}
		if ev.Event == "agent_migrated" && ev.Agent == "reviewer" {
			agent = ev.Reason
		}
	}
	for _, want := range []string{"3 agents enrolled", "1 clusters", "4 rules", "1 secret files copied", "people ", "targets ", "rules ", "policy.aja.pre-0.4 ", "secrets dir " + filepath.Join(e.dir, "secrets"), "owner baseline v"} {
		if !strings.Contains(mig, want) {
			t.Errorf("model_migrated lacks %q: %s", want, mig)
		}
	}
	if !strings.Contains(agent, "approver key sha256: ") || strings.Contains(agent, "approver key sha256: none") {
		t.Errorf("the audit of the reviewer says %q, want the fingerprint of its approver key", agent)
	}
}

// M4: the 0.3 proposals are in memory only, so none survives the upgrade, and
// the migration does not move the model version: the requests, standing
// approvals and charters of the old server stay valid. The history is kept as
// it was (a policy without a change still has no entry) and every version file
// that matters is there as the three texts.
func TestMigrationKeepsTheVersionAndTheHistory(t *testing.T) {
	e := newMigrationEnv(t, migrationPolicy)
	if _, err := e.start(t); err != nil {
		t.Fatal(err)
	}
	if e.exists("policy-history/history.json") && strings.TrimSpace(e.read(t, "policy-history/history.json")) != "[]" && strings.TrimSpace(e.read(t, "policy-history/history.json")) != "null" {
		t.Errorf("history.json = %s, want no entry (the migration is not a change of a rule)", e.read(t, "policy-history/history.json"))
	}
	if v, _ := e.stateDoc(t)["model_version"].(float64); v != 1 {
		t.Errorf("model_version = %v, want 1", v)
	}
	rules := e.read(t, "rules.aja")
	if e.read(t, "policy-history/000001.aja") != rules {
		t.Error("the version file is not the rules text")
	}
	for _, name := range []string{"people", "targets"} {
		if e.read(t, name+"-history/000001.aja") != e.read(t, name+".aja") {
			t.Errorf("%s-history/000001.aja is not the %s text", name, name)
		}
	}
}

// writeBaselineHistory gives the installation a 0.3 history: v1 (signed by an
// owner, the baseline) and v2 (in force). The baseline is the old policy
// with an approve rule that asks for 2 approvals from the team "sec"; the
// policy in force has dropped that rule (a narrowing, no owner needed).
func (e *migrationEnv) writeBaselineHistory(t *testing.T, baselineText string, withBaselineFile bool) {
	t.Helper()
	dir := filepath.Join(e.dir, "policy-history")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	hist := `[{"version":1,"applied_at":1,"applied_by":["gracie"],"proposal_id":"p1","summary":"one","owner_signed":true},` +
		`{"version":2,"applied_at":2,"applied_by":["alice"],"proposal_id":"p2","summary":"two"}]`
	if err := os.WriteFile(filepath.Join(dir, "history.json"), []byte(hist), 0600); err != nil {
		t.Fatal(err)
	}
	if withBaselineFile {
		if err := os.WriteFile(filepath.Join(dir, "000001.aja"), []byte(baselineText), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "000002.aja"), []byte(migrationPolicy), 0600); err != nil {
		t.Fatal(err)
	}
	e.editState(t, func(doc map[string]any) { doc["owner_baseline_version"] = 1 })
}

// M1: the owner baseline survives the upgrade. The version file of the old
// baseline is converted to the three texts, so that a weakening split across
// the upgrade (the owner-signed baseline had a strong rule, a narrowing
// dropped it, a later proposal brings it back weaker) is compared with the
// baseline that an owner signed and not with the migrated version.
func TestMigrationKeepsTheOwnerBaseline(t *testing.T) {
	baseline := strings.Replace(migrationPolicy, `approvers = ["ops", "bots"]
  approvals = 2`, `approvers = ["ops", "bots"]
  approvals = 2`, 1) + `
rule "strong" {
  agents = ["assistant"]
  ssh {
    hosts      = ["web1"]
    logins     = ["readonly"]
    full_shell = true
  }
  max_ttl   = "10m"
  approvers = ["bots"]
  approvals = 2
}
`
	e := newMigrationEnv(t, migrationPolicy)
	e.writeBaselineHistory(t, baseline, true)
	if _, err := e.start(t); err != nil {
		t.Fatal(err)
	}
	if v, _ := e.stateDoc(t)["owner_baseline_version"].(float64); v != 1 {
		t.Fatalf("owner_baseline_version = %v, want 1: the baseline must not restart at the migrated version", v)
	}
	// The old file is kept, and the converted files exist for all three texts
	// and compile together.
	if e.read(t, "policy-history/000001.aja.pre-0.4") != baseline {
		t.Error("the old baseline file was not kept")
	}
	var texts policy.ModelTexts
	texts = texts.With(policy.TextRules, e.read(t, "policy-history/000001.aja"))
	texts = texts.With(policy.TextPeople, e.read(t, "people-history/000001.aja"))
	texts = texts.With(policy.TextTargets, e.read(t, "targets-history/000001.aja"))
	m, errs := policy.CompileModel(texts, policy.ModelOptions{Agents: []string{"assistant", "plain", "reviewer"}, ApproverAgents: []string{"reviewer"}, AWSMaxTTL: 3600})
	if len(errs) > 0 {
		t.Fatalf("the converted baseline does not compile as three texts: %v", errs)
	}
	strong := false
	for _, r := range m.Policy.Rules {
		if r.Name == "strong" && r.Approvals == 2 {
			strong = true
		}
	}
	if !strong {
		t.Error("the converted baseline lost the rule that makes it stronger than the policy in force")
	}
	// The version in force is not the baseline.
	if strings.Contains(e.read(t, "policy-history/000002.aja"), `rule "strong"`) {
		t.Error("the version in force has the rule of the baseline")
	}
}

// When the baseline file cannot be read, the baseline restarts at the
// version in force (and the log says so); the start works.
func TestMigrationFallsBackWhenTheBaselineFileIsMissing(t *testing.T) {
	e := newMigrationEnv(t, migrationPolicy)
	e.writeBaselineHistory(t, "", false)
	if _, err := e.start(t); err != nil {
		t.Fatal(err)
	}
	if v, _ := e.stateDoc(t)["owner_baseline_version"].(float64); v != 2 {
		t.Fatalf("owner_baseline_version = %v, want 2 (the version in force)", v)
	}
}

// L2: a start that died between the writes of the texts leaves some of them,
// and the 0.3 policy file is still there: the next start removes them and
// migrates again.
func TestMigrationRunsAgainAfterAPartialWrite(t *testing.T) {
	e := newMigrationEnv(t, migrationPolicy)
	oldConfig := e.read(t, "config.json")
	if _, err := e.start(t); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.dir, "policy.aja"), []byte(migrationPolicy), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.cfgPath, []byte(oldConfig), 0600); err != nil {
		t.Fatal(err)
	}
	// Only people.aja was written.
	for _, name := range []string{"targets.aja", "rules.aja"} {
		if err := os.Remove(filepath.Join(e.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.start(t); err != nil {
		t.Fatalf("start after a partial write: %v", err)
	}
	for _, name := range []string{"people.aja", "targets.aja", "rules.aja"} {
		if !e.exists(name) {
			t.Errorf("%s is missing", name)
		}
	}
	if e.exists("policy.aja") {
		t.Error("policy.aja is still there")
	}
	if v, _ := e.stateDoc(t)["model_version"].(float64); v != 1 {
		t.Errorf("model_version = %v after the repeated migration, want 1", v)
	}
}

// L3: a seed start with a moved key in the config is refused at once.
func TestSeedStartRefusesMovedKeys(t *testing.T) {
	e := newMigrationEnv(t, migrationPolicy)
	if err := os.Remove(filepath.Join(e.dir, "policy.aja")); err != nil {
		t.Fatal(err)
	}
	seed := filepath.Join(e.dir, "seed")
	if err := os.MkdirAll(seed, 0700); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"people.aja": "", "targets.aja": "", "rules.aja": ""} {
		if err := os.WriteFile(filepath.Join(seed, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	e.cfg["seed_dir"] = seed
	e.writeConfig(t)
	if _, err := e.start(t); err == nil || !strings.Contains(err.Error(), "moved in 0.4") {
		t.Fatalf("start = %v, want the moved keys refused", err)
	}
	if e.exists("rules.aja") {
		t.Error("the seed was written although the config has moved keys")
	}
}

// H2: an http cluster, or insecure, is refused (the config does not load, so
// the migration never sees it).
func TestMigrationRefusesAnHTTPCluster(t *testing.T) {
	for name, mutate := range map[string]func(cl map[string]any){
		"http":     func(cl map[string]any) { cl["api_server"] = "http://10.0.0.1:6443" },
		"insecure": func(cl map[string]any) { cl["insecure"] = true },
	} {
		t.Run(name, func(t *testing.T) {
			e := newMigrationEnv(t, migrationPolicy)
			mutate(e.cfg["clusters"].(map[string]any)["prod"].(map[string]any))
			e.writeConfig(t)
			if _, err := config.Load(e.cfgPath); err == nil {
				t.Fatal("the config with an http or insecure cluster loaded")
			}
		})
	}
}

// H2: after the migration a Targets text may name a plain file of the targets
// directory only. A name that reaches a key of aja, a path, or a link that
// leaves the directory stops the start, with the text and the position.
func TestTargetsTextCannotNameTheKeysOfAja(t *testing.T) {
	e := newMigrationEnv(t, migrationPolicy)
	if _, err := e.start(t); err != nil {
		t.Fatal(err)
	}
	good := e.read(t, "targets.aja")
	for name, from := range map[string]string{
		"a key in the secrets directory": "ca_key",
		"traversal":                      "../ca_key",
		"a path":                         "targets/prod-token",
		"an absolute path":               "/etc/passwd",
		"a hidden name":                  ".prod-token",
	} {
		t.Run(name, func(t *testing.T) {
			bad := strings.Replace(good, `token_file         = "prod-issuer.token"`, `token_file         = "`+from+`"`, 1)
			if bad == good {
				t.Fatal("test text unchanged")
			}
			if err := os.WriteFile(filepath.Join(e.dir, "targets.aja"), []byte(bad), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := e.start(t)
			if err == nil || !strings.Contains(err.Error(), "targets.aja:") {
				t.Fatalf("start = %v, want a targets.aja error", err)
			}
		})
	}
	if err := os.WriteFile(filepath.Join(e.dir, "targets.aja"), []byte(good), 0600); err != nil {
		t.Fatal(err)
	}
	// A link to a key, in the targets directory.
	tok := filepath.Join(e.dir, "secrets", "targets", "prod-issuer.token")
	if err := os.Remove(tok); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(e.dir, "secrets", "ca_key"), tok); err != nil {
		t.Fatal(err)
	}
	if _, err := e.start(t); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("start = %v, want the link to a key refused", err)
	}
}

// A 0.3 in-cluster deployment names the pod's files at their Kubernetes
// paths. The migration maps them to the names the chart projects inside the
// secrets directory, so no manual step is needed.
func TestMigrationMapsInClusterPathsToProjectedNames(t *testing.T) {
	cases := []struct{ ca, token string }{
		{"/etc/kube-ca/ca.crt", "/var/run/secrets/kubernetes.io/serviceaccount/token"},
		{"/var/run/secrets/kubernetes.io/serviceaccount/ca.crt", "/var/run/secrets/kubernetes.io/serviceaccount/token"},
	}
	for _, tc := range cases {
		c := &config.Config{SecretsDir: "/etc/aja-secrets", Clusters: map[string]config.Cluster{
			"prod": {APIServer: "https://kubernetes.default.svc", CAFile: tc.ca, TokenFile: tc.token},
		}}
		doc, dir, copies, err := c.LegacyTargets()
		if err != nil {
			t.Fatalf("%s: %v", tc.ca, err)
		}
		if dir != "/etc/aja-secrets" {
			t.Errorf("secrets dir = %q", dir)
		}
		got := doc.Clusters[0]
		if got.CAFile != "kube-ca.crt" || got.TokenFile != "kube-token" {
			t.Errorf("%s: names = %q, %q", tc.ca, got.CAFile, got.TokenFile)
		}
		if len(copies) != 0 {
			t.Errorf("%s: the in-cluster files were copied: %v (the token rotates)", tc.ca, copies)
		}
	}
}

// A file at another path is copied into the targets directory under a plain
// name; the in-cluster file next to it is not.
func TestMigrationCopiesOtherFilesIntoTheTargetsDirectory(t *testing.T) {
	c := &config.Config{SecretsDir: "/etc/aja-secrets", Clusters: map[string]config.Cluster{
		"prod": {APIServer: "https://x", CAFile: "/somewhere/ca.crt", TokenFile: "/var/run/secrets/kubernetes.io/serviceaccount/token"},
	}}
	doc, _, copies, err := c.LegacyTargets()
	if err != nil {
		t.Fatal(err)
	}
	if got := doc.Clusters[0]; got.CAFile != "prod-ca.crt" || got.TokenFile != "kube-token" {
		t.Errorf("names = %q, %q", got.CAFile, got.TokenFile)
	}
	if len(copies) != 1 || copies[0].Src != "/somewhere/ca.crt" || copies[0].Name != "prod-ca.crt" {
		t.Errorf("copies = %v", copies)
	}
}

// A token is never copied: it rotates, and a copy goes stale. A token file
// that is not a file of the targets directory (and not the pod's own token) is
// a migration error with a message that says what to do.
func TestMigrationNeverCopiesATokenFile(t *testing.T) {
	c := &config.Config{SecretsDir: "/etc/aja-secrets", Clusters: map[string]config.Cluster{
		"prod": {APIServer: "https://x", CAFile: "/somewhere/ca.crt", TokenFile: "/somewhere/else/token"},
	}}
	_, _, copies, err := c.LegacyTargets()
	if err == nil || !strings.Contains(err.Error(), "does not copy a token") || !strings.Contains(err.Error(), "/etc/aja-secrets/targets") {
		t.Fatalf("LegacyTargets = %v, want the refusal to copy a token", err)
	}
	if len(copies) != 0 {
		t.Errorf("copies = %v", copies)
	}
	// A token already in the targets directory keeps its name.
	c.Clusters["prod"] = config.Cluster{APIServer: "https://x", CAFile: "/etc/kube-ca/ca.crt", TokenFile: "/etc/aja-secrets/targets/my-token"}
	doc, _, copies, err := c.LegacyTargets()
	if err != nil || doc.Clusters[0].TokenFile != "my-token" || len(copies) != 0 {
		t.Fatalf("token in targets/: %v %v %v", doc, copies, err)
	}
}

// The first start of 0.4 on a production-shaped 0.3.24 installation (hosts, an
// operator cluster, an AWS sandbox account, sign-in subjects, config agents
// with labels, the CA key in the secrets directory). The order is: state lock,
// keys and pins, migration, serve. The server that results answers requests as
// the 0.3.24 server did.
func TestFirstStartOf04OnAProductionShapedInstallation(t *testing.T) {
	e := newMigrationEnv(t, migrationPolicy)
	s, err := e.start(t)
	if err != nil {
		t.Fatal(err)
	}
	// The lock is ours and its fencing token is written.
	if _, err := os.Stat(filepath.Join(e.dir, ".lock-token")); err != nil {
		t.Errorf("no fencing token after the first start: %v", err)
	}
	// The root of trust is pinned and the model version is in the same state
	// file, with the migrated agents.
	doc := e.stateDoc(t)
	if doc["ca_fingerprint"] == nil || doc["ca_fingerprint"] == "" {
		t.Error("the CA key was not pinned")
	}
	if doc["model_version"] == nil {
		t.Error("the model version is not in the state file")
	}
	if agents, _ := doc["enrolled_agents"].([]any); len(agents) != 3 {
		t.Errorf("enrolled agents = %d, want 3", len(agents))
	}
	// Both the pin and the migration are in the audit log.
	audit := e.read(t, "audit.jsonl")
	for _, ev := range []string{`"ca_pinned"`, `"model_migrated"`, `"agent_migrated"`} {
		if !strings.Contains(audit, ev) {
			t.Errorf("the audit log lacks %s", ev)
		}
	}

	// The running server decides as the 0.3.24 server did.
	h := s.Routes()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	post := func(token, host, login string) (int, map[string]any) {
		body, _ := json.Marshal(map[string]any{"host": host, "login": login, "public_key": string(ssh.MarshalAuthorizedKey(sshPub)), "ttl_seconds": 600, "reason": "AB-1 upgrade"})
		req := httptest.NewRequest("POST", "/api/requests", strings.NewReader(string(body)))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	// The label ci reaches web1 as deploy: it needs approval (201, pending).
	if code, out := post(e.token, "web1", "deploy"); code != 201 {
		t.Errorf("assistant (label ci) web1/deploy: %d %v, want 201", code, out)
	}
	// An agent without the label has no rule.
	if code, out := post("plain-token", "web1", "deploy"); code != 403 || out["error"] != "no_matching_rule" {
		t.Errorf("plain web1/deploy: %d %v, want 403 no_matching_rule", code, out)
	}
	// A login that the host does not allow is refused, as before.
	if code, out := post(e.token, "web1", "root"); code != 400 || out["error"] != "login_not_allowed" {
		t.Errorf("assistant web1/root: %d %v, want 400 login_not_allowed", code, out)
	}
}
