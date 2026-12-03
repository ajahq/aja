package mcp

// Tests for aja_join_pool (0.3.21): the key file's path is the only input, the
// result holds no secret, the same checks as `aja join` apply, and a server that
// started without a token uses the new one for its next call.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ajahq/aja/internal/client"
	"github.com/ajahq/aja/internal/poolproto"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// fakePoolServer answers the join endpoints and /api/agent/rules, recording
// the Authorization header of the rules calls.
type fakePoolServer struct {
	*httptest.Server
	mu      sync.Mutex
	auth    []string
	revoked bool
	joins   int
}

func newFakePoolServer(t *testing.T) *fakePoolServer {
	f := &fakePoolServer{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/pools/challenge", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"nonce": "n1"})
	})
	mux.HandleFunc("POST /api/pools/join", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.joins++
		f.mu.Unlock()
		if f.revoked {
			w.WriteHeader(403)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "pool_revoked"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"name": "ci-abc123", "agent_inst": "key:1234", "pool": "ci", "labels": []string{"ci"}, "expires_at": 0})
	})
	mux.HandleFunc("GET /api/agent/rules", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.auth = append(f.auth, r.Header.Get("Authorization"))
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"policy_version": 7, "rules": []any{}})
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

// writeFleetKey writes a key file for the fake server and returns its path
// and the private key text (the secret the tests look for).
func writeFleetKey(t *testing.T, url string, mode os.FileMode) (path, secret string) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	secret = poolproto.EncodeKey(priv.Seed())
	raw, _ := json.Marshal(poolproto.KeyFile{Format: poolproto.KeyFileFormat, Pool: "ci", PoolID: "pool_1",
		KeyID: poolproto.KeyID(pub), URL: url, PrivateKey: secret})
	path = filepath.Join(t.TempDir(), "ci.fleetkey")
	if err := os.WriteFile(path, raw, mode); err != nil {
		t.Fatal(err)
	}
	// WriteFile obeys the umask: set the mode that was asked for.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path, secret
}

func tokenlessSession(t *testing.T, f *fakePoolServer) *mcpsdk.ClientSession {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	cli, err := client.New(f.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	pj := &PoolJoiner{Tokenless: true, Server: f.URL, Adopt: func(res *client.PoolJoinResult) error { return AdoptTokenFile(res, cli) }}
	srv := NewServerWithPool(cli, nil, nil, nil, pj)
	return ConnectTestServer(t, srv)
}

func sdkText(r *mcpsdk.CallToolResult) string {
	var b strings.Builder
	for _, c := range r.Content {
		if tc, ok := c.(*mcpsdk.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}

func toolNames(t *testing.T, cs *mcpsdk.ClientSession) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, tool := range listTools(t, cs) {
		out[tool.Name] = true
	}
	return out
}

func TestJoinPoolToolJoinsWithoutLeakingASecretAndTheTokenIsUsedNext(t *testing.T) {
	f := newFakePoolServer(t)
	cs := tokenlessSession(t, f)
	path, secret := writeFleetKey(t, f.URL, 0600)

	// Before the join: only the join tool and the help.
	if got := toolNames(t, cs); len(got) != 2 || !got["aja_join_pool"] || !got["aja_help"] {
		t.Fatalf("tools of a tokenless server: %v, want aja_join_pool and aja_help", got)
	}
	// A tool that needs a token is not offered yet.
	if _, err := callTool(t, cs, "aja_my_rules", nil); err == nil {
		t.Error("aja_my_rules answered before a join")
	}

	res, err := callTool(t, cs, "aja_join_pool", map[string]any{"key_file": path, "labels": []string{"ci"}})
	if err != nil {
		t.Fatal(err)
	}
	text := sdkText(res)
	if res.IsError {
		t.Fatalf("join failed: %s", text)
	}
	home, _ := os.UserHomeDir()
	tokenFile := filepath.Join(home, ".aja-poc", "agents", "ci-abc123", "token")
	for _, want := range []string{"ci-abc123", "pool: ci", "labels: ci", tokenFile, "AJA_TOKEN_FILE"} {
		if !strings.Contains(text, want) {
			t.Errorf("result lacks %q:\n%s", want, text)
		}
	}
	// The token file is private and holds the token; nothing secret is in the result.
	if st, err := os.Stat(tokenFile); err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("token file: %v %v", st, err)
	}
	raw, _ := os.ReadFile(tokenFile)
	token := strings.TrimSpace(string(raw))
	if len(token) < 32 {
		t.Fatalf("token file content: %q", raw)
	}
	for _, secret := range []string{token, secret} {
		if strings.Contains(text, secret) {
			t.Errorf("the result holds a secret (%d bytes)", len(secret))
		}
	}

	// One join per session: the join tool is withdrawn and refused.
	if got := toolNames(t, cs); got["aja_join_pool"] {
		t.Error("aja_join_pool is still offered after a join")
	}
	path2, _ := writeFleetKey(t, f.URL, 0600)
	if r, err := callTool(t, cs, "aja_join_pool", map[string]any{"key_file": path2}); err == nil && !r.IsError {
		t.Error("a second join succeeded")
	}
	f.mu.Lock()
	if f.joins != 1 {
		t.Errorf("the server saw %d joins, want 1", f.joins)
	}
	f.mu.Unlock()

	// The other tools appear, and the next call uses the new token.
	if got := toolNames(t, cs); !got["aja_ssh_request"] || !got["aja_my_rules"] {
		t.Errorf("tools after the join: %v", got)
	}
	r2, err := callTool(t, cs, "aja_my_rules", nil)
	if err != nil || r2.IsError {
		t.Fatalf("aja_my_rules after the join: %v %v", err, r2)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.auth) != 1 || f.auth[0] != "Bearer "+token {
		t.Errorf("the rules call carried %q, want the new token", f.auth)
	}
}

func TestJoinPoolToolRefusesALooseKeyFile(t *testing.T) {
	f := newFakePoolServer(t)
	cs := tokenlessSession(t, f)
	path, secret := writeFleetKey(t, f.URL, 0644)
	res, err := callTool(t, cs, "aja_join_pool", map[string]any{"key_file": path})
	if err != nil {
		t.Fatal(err)
	}
	text := sdkText(res)
	if !res.IsError || !strings.Contains(text, "run chmod 600") || strings.Contains(text, secret) {
		t.Errorf("0644 file: isError=%v %q", res.IsError, text)
	}
	if got := toolNames(t, cs); got["aja_ssh_request"] {
		t.Error("tools appeared after a refused join")
	}
	home, _ := os.UserHomeDir()
	if _, err := os.Stat(filepath.Join(home, ".aja-poc", "agents", "ci-abc123")); err == nil {
		t.Error("a refused join stored a credential")
	}
}

func TestJoinPoolToolRefusedForARevokedPool(t *testing.T) {
	f := newFakePoolServer(t)
	f.revoked = true
	cs := tokenlessSession(t, f)
	path, secret := writeFleetKey(t, f.URL, 0600)
	res, err := callTool(t, cs, "aja_join_pool", map[string]any{"key_file": path})
	if err != nil {
		t.Fatal(err)
	}
	text := sdkText(res)
	if !res.IsError || !strings.Contains(text, "pool_revoked") || strings.Contains(text, secret) {
		t.Errorf("revoked pool: isError=%v %q", res.IsError, text)
	}
	if got := toolNames(t, cs); got["aja_my_rules"] {
		t.Error("tools appeared after a refused join")
	}
}

func TestJoinPoolToolNeedsAPathAndNeverTakesKeyContents(t *testing.T) {
	f := newFakePoolServer(t)
	cs := tokenlessSession(t, f)
	for _, args := range []map[string]any{nil, {"key_file": ""}, {"labels": []string{"ci"}}} {
		res, err := callTool(t, cs, "aja_join_pool", args)
		if err != nil || !res.IsError || !strings.Contains(sdkText(res), "bad_arguments") {
			t.Errorf("args %v: %v %v", args, err, res)
		}
	}
	// The contents of a key file given as the "path" are not a file: refused,
	// and the text is not echoed back.
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_ = pub
	secret := poolproto.EncodeKey(priv.Seed())
	res, _ := callTool(t, cs, "aja_join_pool", map[string]any{"key_file": `{"private_key":"` + secret + `"}`})
	if !res.IsError || strings.Contains(sdkText(res), secret) {
		t.Errorf("key contents as path: %v %q", res.IsError, sdkText(res))
	}
	// A missing file is reported without the path, and a plain path that is a
	// secret-looking string is not echoed either.
	res, _ = callTool(t, cs, "aja_join_pool", map[string]any{"key_file": secret})
	if !res.IsError || strings.Contains(sdkText(res), secret) {
		t.Errorf("secret as a missing path: %v %q", res.IsError, sdkText(res))
	}
	// The schema names one required string input, the path.
	for _, tool := range listTools(t, cs) {
		if tool.Name == "aja_join_pool" {
			raw, _ := json.Marshal(tool.InputSchema)
			if !strings.Contains(string(raw), `"required":["key_file"]`) || strings.Contains(string(raw), "private_key") {
				t.Errorf("schema: %s", raw)
			}
		}
	}
}

func TestHelpToolIsReadOnlyAndMentionsThePathRule(t *testing.T) {
	f := newFakePoolServer(t)
	cs := tokenlessSession(t, f)
	res, err := callTool(t, cs, "aja_help", nil)
	if err != nil || res.IsError || !strings.Contains(sdkText(res), "PATH") {
		t.Errorf("aja_help: %v %v", err, res)
	}
}

// A server started with a token does not offer the join tool: a configured
// agent cannot switch identity.
func TestServerWithATokenDoesNotOfferJoin(t *testing.T) {
	f := newFakePoolServer(t)
	cli, _ := client.New(f.URL, "tok")
	srv := NewServerWithPool(cli, nil, nil, nil, &PoolJoiner{Server: f.URL})
	cs := ConnectTestServer(t, srv)
	got := toolNames(t, cs)
	if !got["aja_ssh_request"] || !got["aja_my_rules"] || got["aja_join_pool"] || got["aja_help"] {
		t.Errorf("tools: %v", got)
	}
	if r, err := callTool(t, cs, "aja_join_pool", map[string]any{"key_file": "/x"}); err == nil && !r.IsError {
		t.Error("join answered on a server with a token")
	}
}

// A key file for another host is refused and nothing is adopted: the server
// is pinned and a key file never chooses it.
func TestJoinPoolToolRefusesAKeyFileForAnotherServer(t *testing.T) {
	f := newFakePoolServer(t)
	cs := tokenlessSession(t, f)
	// The key file names a second server that would accept the join, so
	// only the pin, not a dead address, can keep the join away from it.
	attacker := newFakePoolServer(t)
	path, secret := writeFleetKey(t, attacker.URL, 0600)
	res, err := callTool(t, cs, "aja_join_pool", map[string]any{"key_file": path})
	if err != nil {
		t.Fatal(err)
	}
	text := sdkText(res)
	if !res.IsError || strings.Contains(text, secret) {
		t.Errorf("other server: isError=%v %q", res.IsError, text)
	}
	attacker.mu.Lock()
	if attacker.joins != 0 {
		t.Errorf("the key file's server got %d join(s); the MCP server is pinned to another", attacker.joins)
	}
	attacker.mu.Unlock()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.joins != 0 {
		t.Errorf("a join reached the pinned server for a foreign key file")
	}
	if got := toolNames(t, cs); got["aja_my_rules"] || !got["aja_join_pool"] {
		t.Errorf("tools after a refused join: %v", got)
	}
}

// A store failure after the server accepted the join says so, and does not
// invite a second join.
func TestJoinPoolToolReportsAStoreFailureAfterTheJoin(t *testing.T) {
	f := newFakePoolServer(t)
	cs := tokenlessSession(t, f)
	home, _ := os.UserHomeDir()
	if err := os.MkdirAll(filepath.Join(home, ".aja-poc", "agents", "ci-abc123", "x"), 0700); err != nil {
		t.Fatal(err)
	}
	path, secret := writeFleetKey(t, f.URL, 0600)
	res, err := callTool(t, cs, "aja_join_pool", map[string]any{"key_file": path})
	if err != nil {
		t.Fatal(err)
	}
	text := sdkText(res)
	if !res.IsError || !strings.Contains(text, "joined as ci-abc123") || !strings.Contains(text, "Do not join again") ||
		strings.Contains(text, "could not be read") || strings.Contains(text, secret) {
		t.Errorf("store failure: isError=%v %q", res.IsError, text)
	}
	if r, err := callTool(t, cs, "aja_join_pool", map[string]any{"key_file": path}); err != nil || !r.IsError || !strings.Contains(sdkText(r), "already_joined") {
		t.Errorf("second try after a store failure: %v %v", err, r)
	}
}
