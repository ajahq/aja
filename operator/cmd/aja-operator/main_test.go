package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ajahq/aja/operator/internal/controller"
	"github.com/ajahq/aja/operator/internal/kube"
	"github.com/ajahq/aja/operator/internal/passkey"
	"github.com/ajahq/aja/operator/internal/passkey/softkey"
)

// goodTrustPath writes a minimal valid trust configuration and returns its path.
func goodTrustPath(t *testing.T) string {
	t.Helper()
	cred := base64.RawURLEncoding.EncodeToString([]byte("cred-1"))
	spki, _, err := softkey.NewES256()
	if err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{
		"cluster": "prod", "api_server": "https://api.example.com", "rp_id": "aja.example.com", "origin": "https://aja.example.com",
		"identity_namespace": "aja-identities", "required_approvals": 1, "max_ttl_seconds": 3600,
		"approvers": []any{map[string]any{
			"name": "alice", "credential_id": cred, "public_key_spki": spki, "alg": -7,
		}},
		"namespaces": map[string]any{
			"aja-lab": map[string]any{"pods": []string{"get", "list"}},
		},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "trust.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestReloadKeepsLastGoodConfig covers the trust reload rule:
// an invalid file must not replace the last good config.
func TestReloadKeepsLastGoodConfig(t *testing.T) {
	path := goodTrustPath(t)

	var g goodCfg
	first, err := g.reload(path)
	if err != nil {
		t.Fatalf("initial reload: %v", err)
	}
	if got := g.current(); got != first {
		t.Fatalf("current() = %p, want %p", got, first)
	}

	// Break the file: required_approvals below 1 is a validation failure.
	if err := os.WriteFile(path, []byte(`{"required_approvals":0}`), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := g.reload(path); err == nil {
		t.Fatal("reload of invalid config succeeded")
	}
	if got := g.current(); got != first {
		t.Fatalf("after invalid reload current() = %p, want last good %p", got, first)
	}

	// Restore a valid file (different content); reload must adopt it.
	raw, _ := json.Marshal(map[string]any{
		"cluster": "prod2", "api_server": "https://api.example.com", "rp_id": "aja.example.com", "origin": "https://aja.example.com",
		"identity_namespace": "aja-identities", "required_approvals": 1, "max_ttl_seconds": 3600,
		"approvers": []any{map[string]any{
			"name": "alice", "credential_id": base64.RawURLEncoding.EncodeToString([]byte("cred-1")),
			"public_key_spki": mustSPKI(t), "alg": -7,
		}},
		"namespaces": map[string]any{
			"aja-lab": map[string]any{"pods": []string{"get"}},
		},
	})
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	second, err := g.reload(path)
	if err != nil {
		t.Fatalf("reload of restored config: %v", err)
	}
	if second == first {
		t.Fatal("reload did not adopt the new config")
	}
	if got := g.current(); got != second {
		t.Fatalf("current() = %p, want %p", got, second)
	}
}

// fakeCluster is a no-op controller.Cluster that counts reconcile runs.
var _ controller.Cluster = (*fakeCluster)(nil)

type fakeCluster struct {
	mu     sync.Mutex
	runs   int
	grants []kube.AccessGrant
}

func (f *fakeCluster) ListAccessGrants(ctx context.Context) ([]kube.AccessGrant, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runs++
	out := make([]kube.AccessGrant, len(f.grants))
	copy(out, f.grants)
	return out, nil
}
func (f *fakeCluster) PatchAccessGrantStatus(ctx context.Context, name string, s kube.AccessGrantStatus) error {
	return nil
}
func (f *fakeCluster) CreateServiceAccount(ctx context.Context, sa *kube.ServiceAccount) error {
	return nil
}
func (f *fakeCluster) DeleteServiceAccount(ctx context.Context, ns, name, uid string) error {
	return nil
}
func (f *fakeCluster) CreateRole(ctx context.Context, role *kube.Role) error { return nil }
func (f *fakeCluster) GetRole(ctx context.Context, ns, name string) (*kube.ObjectMeta, error) {
	return nil, &kube.RequestError{Status: 404}
}
func (f *fakeCluster) DeleteRole(ctx context.Context, ns, name, uid string) error { return nil }
func (f *fakeCluster) CreateRoleBinding(ctx context.Context, rb *kube.RoleBinding) error {
	return nil
}
func (f *fakeCluster) GetRoleBinding(ctx context.Context, ns, name string) (*kube.ObjectMeta, error) {
	return nil, &kube.RequestError{Status: 404}
}
func (f *fakeCluster) DeleteRoleBinding(ctx context.Context, ns, name, uid string) error { return nil }
func (f *fakeCluster) CreateToken(ctx context.Context, ns, name string, sec int) (*kube.TokenRequestStatus, error) {
	return nil, nil
}

// TestRunLoopTrustInvalidKeepsLastGood runs the operator loop: with a valid
// trust file, a reconcile runs; breaking the file must produce a
// trust_invalid log line, keep the last good config (the next valid reload
// still reconciles with the stored config) and never crash.
func TestRunLoopTrustInvalidKeepsLastGood(t *testing.T) {
	path := goodTrustPath(t)

	var g goodCfg
	if _, err := g.reload(path); err != nil {
		t.Fatal(err)
	}

	cluster := &fakeCluster{}
	ctx, cancel := context.WithCancel(context.Background())

	var mu sync.Mutex
	var out bytes.Buffer
	prevStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	// The copy goroutine writes under the same mutex the reads below take.
	go func() { io.Copy(&lockedWriter{mu: &mu, w: &out}, r) }()

	done := make(chan struct{})
	go func() {
		runLoop(ctx, &g, path, 20*time.Millisecond, cluster, time.Now, nil)
		close(done)
	}()

	// Wait for the first successful reconcile.
	deadline := time.Now().Add(3 * time.Second)
	for {
		cluster.mu.Lock()
		runs := cluster.runs
		cluster.mu.Unlock()
		if runs >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no reconcile ran")
		}
		time.Sleep(2 * time.Millisecond)
	}

	// Break the trust file (malformed JSON).
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Wait until a trust_invalid event is logged.
	deadline = time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		snap := out.String()
		mu.Unlock()
		if strings.Contains(snap, `"event":"trust_invalid"`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no trust_invalid event; output: %s", snap)
		}
		time.Sleep(2 * time.Millisecond)
	}

	// Restore a valid file; the loop must keep going with a good config.
	if err := os.WriteFile(path, []byte(mustGoodJSON(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for {
		cluster.mu.Lock()
		runs := cluster.runs
		cluster.mu.Unlock()
		if runs >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no reconcile after restoring the trust file")
		}
		time.Sleep(2 * time.Millisecond)
	}

	cancel()
	<-done

	w.Close()
	os.Stdout = prevStdout
	mu.Lock()
	snap := out.String()
	mu.Unlock()

	// Every log line must be valid JSON.
	for _, line := range strings.Split(strings.TrimSpace(snap), "\n") {
		if line == "" {
			continue
		}
		if !json.Valid([]byte(line)) {
			t.Fatalf("non-JSON log line: %s", line)
		}
	}
}

// lockedWriter serialises writes to w with mu.
type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func mustSPKI(t *testing.T) string {
	t.Helper()
	spki, _, err := softkey.NewES256()
	if err != nil {
		t.Fatal(err)
	}
	return spki
}

func mustGoodJSON(t *testing.T) string {
	t.Helper()
	cfg := map[string]any{
		"cluster": "prod", "api_server": "https://api.example.com", "rp_id": "aja.example.com", "origin": "https://aja.example.com",
		"identity_namespace": "aja-identities", "required_approvals": 1, "max_ttl_seconds": 3600,
		"approvers": []any{map[string]any{
			"name": "alice", "credential_id": base64.RawURLEncoding.EncodeToString([]byte("cred-1")),
			"public_key_spki": mustSPKI(t), "alg": -7,
		}},
		"namespaces": map[string]any{
			"aja-lab": map[string]any{"pods": []string{"get", "list"}},
		},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// trustWith writes a trust file with the given approvers (name, key) and
// returns its path.
func trustWith(t *testing.T, approvers ...[2]string) string {
	t.Helper()
	var list []any
	for i, a := range approvers {
		list = append(list, map[string]any{
			"name": a[0], "credential_id": base64.RawURLEncoding.EncodeToString([]byte("cred-" + string(rune('a'+i)))),
			"public_key_spki": a[1], "alg": -7,
		})
	}
	raw, err := json.Marshal(map[string]any{
		"cluster": "prod", "api_server": "https://api.example.com", "rp_id": "aja.example.com", "origin": "https://aja.example.com",
		"identity_namespace": "aja-identities", "required_approvals": 1, "max_ttl_seconds": 3600,
		"approvers":  list,
		"namespaces": map[string]any{"aja-lab": map[string]any{"pods": []string{"get"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "trust.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func fingerprintOf(t *testing.T, spki string) string {
	t.Helper()
	fp, err := passkey.Fingerprint(spki)
	if err != nil {
		t.Fatal(err)
	}
	return fp
}

// TestApproversAreLoggedWithTheirFingerprint: at start the operator logs one
// line for each approver, with the name and the fingerprint of the key, so that
// an approver can compare it with their own page in aja. A reload that changes
// nothing logs nothing; a reload that changes the approvers logs the new set.
func TestApproversAreLoggedWithTheirFingerprint(t *testing.T) {
	aliceKey, _, err := softkey.NewES256()
	if err != nil {
		t.Fatal(err)
	}
	bobKey, _, err := softkey.NewES256()
	if err != nil {
		t.Fatal(err)
	}
	path := trustWith(t, [2]string{"alice", aliceKey}, [2]string{"bob", bobKey})

	var got []map[string]any
	g := goodCfg{log: func(v any) { got = append(got, v.(map[string]any)) }}
	if _, err := g.reload(path); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("logged %d lines at start, want 2: %v", len(got), got)
	}
	for i, want := range []struct{ name, spki string }{{"alice", aliceKey}, {"bob", bobKey}} {
		l := got[i]
		if l["event"] != "approver_loaded" || l["reason"] != "start" || l["name"] != want.name || l["fingerprint"] != fingerprintOf(t, want.spki) {
			t.Errorf("line %d = %v", i, l)
		}
		if !strings.HasPrefix(l["fingerprint"].(string), "SHA256:") {
			t.Errorf("fingerprint %v has no SHA256: prefix", l["fingerprint"])
		}
	}

	// The same file again (the loop reloads it every 10 s): quiet.
	got = nil
	if _, err := g.reload(path); err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("a reload without a change logged %v", got)
	}

	// An approver is removed: the new set is logged, as a reload.
	if err := os.WriteFile(path, mustRead(t, trustWith(t, [2]string{"alice", aliceKey})), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := g.reload(path); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0]["name"] != "alice" || got[0]["reason"] != "reload" {
		t.Fatalf("after the change logged %v, want one line for alice", got)
	}

	// A file that does not load keeps the last set and logs nothing.
	got = nil
	if err := os.WriteFile(path, []byte(`{"required_approvals":0}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := g.reload(path); err == nil {
		t.Fatal("an invalid file loaded")
	}
	if len(got) != 0 {
		t.Fatalf("an invalid file logged %v", got)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// The line goes to stdout as JSON, like every other event, when no test hook is set.
func TestApproverLineIsJSONOnStdout(t *testing.T) {
	key, _, err := softkey.NewES256()
	if err != nil {
		t.Fatal(err)
	}
	path := trustWith(t, [2]string{"alice", key})
	prev := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	var g goodCfg
	_, rerr := g.reload(path)
	w.Close()
	os.Stdout = prev
	if rerr != nil {
		t.Fatal(rerr)
	}
	raw, _ := io.ReadAll(r)
	var line map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(raw), &line); err != nil {
		t.Fatalf("not one JSON line: %q: %v", raw, err)
	}
	if line["event"] != "approver_loaded" || line["name"] != "alice" || line["fingerprint"] != fingerprintOf(t, key) {
		t.Fatalf("line = %v", line)
	}
}
