package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ajahq/aja/internal/poolproto"
)

// joinFixture writes a fleet key file for the pool "ci" at url and starts a
// server that answers the two join calls. It returns the path of the file and
// the number of joins the server saw.
func joinFixture(t *testing.T, mode os.FileMode) (keyFile string, srv *httptest.Server, joins *int) {
	t.Helper()
	n := 0
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/pools/challenge":
			if r.URL.Query().Get("pool") != "ci" {
				t.Errorf("challenge for pool %q", r.URL.Query().Get("pool"))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"nonce": "n0nce"})
		case "/api/pools/join":
			n++
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "ci-abc234", "agent_inst": "key:abcd", "pool": "ci", "labels": []string{}, "expires_at": 0})
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	kf := poolproto.KeyFile{Format: poolproto.KeyFileFormat, Pool: "ci", PoolID: "pool_x", KeyID: poolproto.KeyID(pub), URL: srv.URL,
		PrivateKey: poolproto.EncodeKey(priv.Seed())}
	raw, _ := json.Marshal(kf)
	keyFile = filepath.Join(t.TempDir(), "ci.aja-fleet-key.json")
	if err := os.WriteFile(keyFile, raw, mode); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", t.TempDir())
	return keyFile, srv, &n
}

// captureConsole sends stdout and stderr of the command to two buffers and
// returns the one for stdout.
func captureConsole(t *testing.T) *bytes.Buffer {
	t.Helper()
	var out, errs bytes.Buffer
	oldC, oldO := console, stdout
	console, stdout = &errs, &out
	t.Cleanup(func() {
		console, stdout = oldC, oldO
		if errs.Len() != 0 {
			t.Errorf("a successful or refused join wrote to stderr: %q", errs.String())
		}
	})
	return &out
}

// The key file alone is enough: the pool and the server come from it.
func TestJoinNeedsOnlyTheKeyFile(t *testing.T) {
	keyFile, _, joins := joinFixture(t, 0600)
	out := captureConsole(t)
	if err := runJoin([]string{"--fleet-key", keyFile}); err != nil {
		t.Fatal(err)
	}
	if *joins != 1 {
		t.Fatalf("joins = %d, want 1", *joins)
	}
	for _, want := range []string{"joined pool ci as ci-abc234", "AJA_TOKEN_FILE=", "agent: ci-abc234", "pool: ci", "token file: ", "AJA_TOKEN_FILE=", "aja mcp\n", "do not use the fleet key file again"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

// TestJoinRefusals: a pool or a server that is not the key file's (unless
// allowed) and a readable key file are refused before any join is sent. The
// matching pool and the same server, spelled out, are fine.
func TestJoinRefusals(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mode    os.FileMode
		extra   func(srvURL string) []string // refused flags
		want    string
		control func(srvURL string) []string // accepted flags, nil: none
	}{
		{"pool", 0600, func(string) []string { return []string{"--pool", "other"} }, `"ci"`,
			func(string) []string { return []string{"--pool", "ci"} }},
		{"server", 0600, func(string) []string { return []string{"--server", "https://elsewhere.example.com"} }, "allow-server-mismatch",
			func(u string) []string { return []string{"--server", u} }},
		{"readable key file", 0644, func(string) []string { return nil }, "chmod 600", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keyFile, srv, joins := joinFixture(t, tc.mode)
			captureConsole(t)
			err := runJoin(append([]string{"--fleet-key", keyFile}, tc.extra(srv.URL)...))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v", err)
			}
			if *joins != 0 {
				t.Error("a join was sent")
			}
			if tc.control != nil {
				if err := runJoin(append([]string{"--fleet-key", keyFile}, tc.control(srv.URL)...)); err != nil {
					t.Fatalf("control: %v", err)
				}
			}
		})
	}
}

func TestJoinWithoutAKeyFileSaysWhatIsNeeded(t *testing.T) {
	err := runJoin([]string{"--pool", "ci"})
	if err == nil || !strings.Contains(err.Error(), "--fleet-key FILE") {
		t.Fatalf("err = %v", err)
	}
}
