package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ajahq/aja/internal/poolproto"
)

// fakePool is a server that checks a join the way the real one does: both
// signatures over the rebuilt document.
func fakePool(t *testing.T, fleetPub ed25519.PublicKey, keyID string, seen *map[string]any) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/pools/challenge":
			_ = json.NewEncoder(w).Encode(map[string]any{"nonce": "n0nce"})
		case "/api/pools/join":
			var b struct {
				Pool, Nonce, URL, Description string
				FleetKeyID                    string   `json:"fleet_key_id"`
				AgentKey                      string   `json:"agent_key"`
				TokenSHA256                   string   `json:"token_sha256"`
				Labels                        []string `json:"labels"`
				FleetSig                      string   `json:"fleet_sig"`
				AgentSig                      string   `json:"agent_sig"`
			}
			_ = json.NewDecoder(r.Body).Decode(&b)
			if r.Header.Get("Authorization") != "" {
				t.Error("the join carries an Authorization header")
			}
			agentPub, err := poolproto.DecodePublic(b.AgentKey)
			doc := poolproto.JoinDoc{URL: b.URL, Pool: b.Pool, FleetKeyID: b.FleetKeyID, Nonce: b.Nonce, AgentKey: b.AgentKey,
				TokenSHA256: b.TokenSHA256, Description: b.Description, Labels: b.Labels}.Bytes()
			if err != nil || !poolproto.Verify(fleetPub, poolproto.RoleFleet, doc, b.FleetSig) ||
				!poolproto.Verify(agentPub, poolproto.RoleAgent, doc, b.AgentSig) || b.FleetKeyID != keyID {
				w.WriteHeader(403)
				_, _ = w.Write([]byte(`{"error":"bad_signature"}`))
				return
			}
			*seen = map[string]any{"token_sha256": b.TokenSHA256, "labels": b.Labels}
			_ = json.NewEncoder(w).Encode(map[string]any{"name": b.Pool + "-abc234", "agent_inst": poolproto.AgentInst(agentPub), "pool": b.Pool, "labels": b.Labels})
		default:
			http.NotFound(w, r)
		}
	}))
}

func writeKeyFile(t *testing.T, dir, url string, mode os.FileMode) (string, ed25519.PublicKey, string) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	kf := poolproto.KeyFile{Format: poolproto.KeyFileFormat, Pool: "ci", PoolID: "pool_x", KeyID: poolproto.KeyID(pub), URL: url,
		PrivateKey: poolproto.EncodeKey(priv.Seed())}
	raw, _ := json.Marshal(kf)
	p := filepath.Join(dir, "ci.key.json")
	if err := os.WriteFile(p, raw, mode); err != nil {
		t.Fatal(err)
	}
	return p, pub, kf.KeyID
}

func TestPoolJoinSignsTwiceAndStoresTheCredential(t *testing.T) {
	dir := t.TempDir()
	var seen map[string]any
	kfPath, fpub, keyID := writeKeyFile(t, dir, "http://placeholder", 0600)
	srv := fakePool(t, fpub, keyID, &seen)
	defer srv.Close()
	res, err := PoolJoin(t.Context(), nil, PoolJoinOptions{KeyFile: kfPath, Server: srv.URL, AllowServerMismatch: true, Description: "d", Labels: []string{"b", "a"}, Root: filepath.Join(dir, "agents")})
	if err != nil {
		t.Fatal(err)
	}
	if res.Name != "ci-abc234" || !strings.HasPrefix(res.Inst, "key:") {
		t.Errorf("result %+v", res)
	}
	tok, err := os.ReadFile(res.TokenFile)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(string(tok))))
	if seen["token_sha256"] != hex.EncodeToString(sum[:]) {
		t.Error("the server was not sent the hash of the stored token")
	}
	// Modes: directory 0700, files 0600.
	if st, _ := os.Stat(res.Dir); st.Mode().Perm() != 0700 {
		t.Errorf("dir mode %v", st.Mode().Perm())
	}
	for _, f := range []string{"token", "agent.json"} {
		if st, err := os.Stat(filepath.Join(res.Dir, f)); err != nil || st.Mode().Perm() != 0600 {
			t.Errorf("%s: %v %v", f, st, err)
		}
	}
	// The fleet key is stored nowhere in the agent's directory.
	raw, _ := os.ReadFile(kfPath)
	var kf poolproto.KeyFile
	_ = json.Unmarshal(raw, &kf)
	entries, _ := os.ReadDir(res.Dir)
	for _, en := range entries {
		b, _ := os.ReadFile(filepath.Join(res.Dir, en.Name()))
		if strings.Contains(string(b), kf.PrivateKey) {
			t.Errorf("the fleet key is in %s", en.Name())
		}
	}
	// No pending directory is left behind.
	left, _ := filepath.Glob(filepath.Join(dir, "agents", ".pending-*"))
	if len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestPoolJoinRefusalLeavesNothingBehind(t *testing.T) {
	dir := t.TempDir()
	var seen map[string]any
	kfPath, _, keyID := writeKeyFile(t, dir, "http://placeholder", 0600)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	srv := fakePool(t, other, keyID, &seen) // the server knows another key
	defer srv.Close()
	_, err := PoolJoin(t.Context(), nil, PoolJoinOptions{KeyFile: kfPath, Server: srv.URL, AllowServerMismatch: true, Root: filepath.Join(dir, "agents")})
	if CodeOf(err) != "bad_signature" {
		t.Fatalf("err %v, want bad_signature", err)
	}
	if left, _ := os.ReadDir(filepath.Join(dir, "agents")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestPoolJoinWithTheDefaultClientRefusesARedirect(t *testing.T) {
	dir := t.TempDir()
	kfPath, _, _ := writeKeyFile(t, dir, "http://placeholder", 0600)
	hits := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer other.Close()
	pinned := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
	}))
	defer pinned.Close()
	_, err := PoolJoin(t.Context(), nil, PoolJoinOptions{KeyFile: kfPath, Server: pinned.URL, AllowServerMismatch: true, Root: filepath.Join(dir, "agents")})
	if err == nil {
		t.Fatal("the join followed a redirect")
	}
	if hits != 0 {
		t.Errorf("the redirect target got %d requests", hits)
	}
}

func TestReadFleetKeyRefusesUnsafeFiles(t *testing.T) {
	dir := t.TempDir()
	p, _, _ := writeKeyFile(t, dir, "http://x", 0644)
	if _, _, err := ReadFleetKey(p); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("a 0644 key file: %v", err)
	}
	if err := os.Chmod(p, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadFleetKey(p); err != nil {
		t.Errorf("a 0600 key file: %v", err)
	}
	if err := os.WriteFile(p, []byte(`{"format":"other"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadFleetKey(p); err == nil {
		t.Error("a file of another format was accepted")
	}
	// A symlinked key file and a group-readable one are refused too.
	dir = t.TempDir()
	p, _, _ = writeKeyFile(t, dir, "http://x", 0600)
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadFleetKey(link); err == nil {
		t.Error("a symlinked key file was accepted")
	}
	if err := os.Chmod(p, 0640); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadFleetKey(p); err == nil {
		t.Error("a group-readable key file was accepted")
	}
}

func TestTokenFromEnv(t *testing.T) {
	t.Setenv("AJA_TOKEN", "")
	t.Setenv("AJA_TOKEN_FILE", "")
	if _, err := TokenFromEnv(); err == nil || err.Error() != "AJA_TOKEN is not set" {
		t.Errorf("neither set: %v", err)
	}
	f := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(f, []byte("filetok\n"), 0600)
	t.Setenv("AJA_TOKEN_FILE", f)
	if tok, err := TokenFromEnv(); err != nil || tok != "filetok" {
		t.Errorf("file: %q %v", tok, err)
	}
	t.Setenv("AJA_TOKEN", "envtok")
	if tok, err := TokenFromEnv(); tok != "" || err == nil || !strings.Contains(err.Error(), "both set") || strings.Contains(err.Error(), "envtok") || strings.Contains(err.Error(), f) {
		t.Errorf("both set: %q %v", tok, err)
	}
	t.Setenv("AJA_TOKEN_FILE", "")
	if tok, err := TokenFromEnv(); err != nil || tok != "envtok" {
		t.Errorf("env only: %q %v", tok, err)
	}
	t.Setenv("AJA_TOKEN", "")
	t.Setenv("AJA_TOKEN_FILE", f)
	if tok, err := TokenFromEnv(); err != nil || tok != "filetok" {
		t.Errorf("empty AJA_TOKEN with a file: %q %v", tok, err)
	}
}

func TestAgentPrivateKeyIsNotStored(t *testing.T) {
	dir := t.TempDir()
	var seen map[string]any
	kfPath, fpub, keyID := writeKeyFile(t, dir, "http://placeholder", 0600)
	srv := fakePool(t, fpub, keyID, &seen)
	defer srv.Close()
	res, err := PoolJoin(t.Context(), nil, PoolJoinOptions{KeyFile: kfPath, Server: srv.URL, AllowServerMismatch: true, Root: filepath.Join(dir, "agents")})
	if err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(res.Dir)
	for _, e := range entries {
		if e.Name() != "token" && e.Name() != "agent.json" {
			t.Errorf("unexpected file %s in the agent's directory", e.Name())
		}
	}
}

// The key file names the server it was exported for; another host is refused
// unless the person says so, and then the join is signed for that URL.
func TestPoolJoinRefusesAnotherServerUnlessAllowed(t *testing.T) {
	dir := t.TempDir()
	var seen map[string]any
	kfPath, fpub, keyID := writeKeyFile(t, dir, "https://aja.example.com", 0600)
	srv := fakePool(t, fpub, keyID, &seen)
	defer srv.Close()
	_, err := PoolJoin(t.Context(), nil, PoolJoinOptions{KeyFile: kfPath, Server: srv.URL, Root: filepath.Join(dir, "agents")})
	if err == nil || !strings.Contains(err.Error(), "allow-server-mismatch") {
		t.Fatalf("another host: %v", err)
	}
	if seen != nil {
		t.Error("the join was sent to the other host")
	}
	// The same host (default port spelled out or not) is fine without the flag.
	if _, err := PoolJoin(t.Context(), nil, PoolJoinOptions{KeyFile: kfPath, Server: "https://AJA.example.com/", Root: filepath.Join(dir, "agents")}); err != nil && strings.Contains(err.Error(), "allow-server-mismatch") {
		t.Errorf("the same host was refused: %v", err)
	}
	// With the flag the document carries the URL of the server asked.
	if _, err := PoolJoin(t.Context(), nil, PoolJoinOptions{KeyFile: kfPath, Server: srv.URL, AllowServerMismatch: true, Root: filepath.Join(dir, "agents")}); err != nil {
		t.Fatalf("with the override: %v", err)
	}
}

func TestTokenFromEnvTakesTheFirstLineAndWarnsAboutAReadableFile(t *testing.T) {
	t.Setenv("AJA_TOKEN", "")
	f := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(f, []byte("first\nsecond\n"), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AJA_TOKEN_FILE", f)
	r, w, _ := os.Pipe()
	old := os.Stderr
	os.Stderr = w
	tok, err := TokenFromEnv()
	w.Close()
	os.Stderr = old
	out, _ := io.ReadAll(r)
	if err != nil || tok != "first" {
		t.Errorf("token %q err %v, want the first line", tok, err)
	}
	if !strings.Contains(string(out), "readable by other users") {
		t.Errorf("no warning for a 0644 token file: %q", out)
	}
}

func TestServerFromTokenFile(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte("t\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AJA_TOKEN", "")
	t.Setenv("AJA_TOKEN_FILE", tok)
	if got, _ := ServerFromTokenFile(); got != "" {
		t.Errorf("no agent.json: %q", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "agent.json"), []byte(`{"name":"ci-abc234","server":"https://aja.example.com"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := ServerFromTokenFile(); err != nil || got != "https://aja.example.com" {
		t.Errorf("server = %q %v", got, err)
	}
	t.Setenv("AJA_TOKEN", "other")
	if got, err := ServerFromTokenFile(); got != "" || err == nil {
		t.Errorf("both set: %q %v", got, err)
	}
	t.Setenv("AJA_TOKEN", "")
	t.Setenv("AJA_TOKEN_FILE", "")
	if got, err := ServerFromTokenFile(); got != "" || err != nil {
		t.Errorf("no token file: %q %v", got, err)
	}
}
