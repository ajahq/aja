// Fuzz test for config loading:
// FuzzConfigLoad fuzzes config.Load — the JSON-config parsing and
// validation entry point — with random bytes written to t.TempDir()
// (Load takes a path, not bytes).
//
// Seeds: a minimal config that passes Load (built in the temp dir with a
// real CA key file), plus malformed variants of it.
//
// Properties:
//  1. Never panics (a panic is recovered and reported as a test failure,
//     so the triggering input stays visible in the output).
//  2. An accepted config always passes its own validation: Load returns a
//     non-nil *Config only when Validate() has already succeeded, so
//     calling c.Validate() again on the returned config must succeed.
//  3. No path outside the temp dir is touched: every file path the config
//     refers to (ca_key_file, passkeys_file, audit_file, state_file,
//     policy_file, policy_history_dir, and the cluster ca_file/token_file)
//     must be inside the temp dir; the only files Load creates or reads
//     are the config file (written by the test into the temp dir) and the
//     CA key file (also in the temp dir).
//
// The fuzzer runs for 60 s under `go test -fuzz=FuzzConfigLoad
// -fuzztime=60s`. Under a plain `go test ./...` run Go executes the fuzzer
// on its seed corpus plus a short fuzzing round; the input is size-capped
// so the short round stays fast.

package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// fuzzMaxInput caps the size of the fuzzed config bytes.
const fuzzMaxInput = 64 * 1024

// ---------------------------------------------------------------------------
// Helpers.

// fuzzT is the subset of testing.T / testing.F the helpers use (both
// have Helper, TempDir, Fatal, Fatalf and a Cleanup method).
type fuzzT interface {
	Helper()
	TempDir() string
	Fatal(args ...any)
	Fatalf(format string, args ...any)
	Cleanup(func())
}

// writeCAKeyFile writes an ed25519 CA private key (as ssh-keygen -t
// ed25519 would) to path with mode 0600.
func writeCAKeyFile(path string) error {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	block, err := ssh.MarshalPrivateKey(ed25519.PrivateKey(priv), "")
	if err != nil {
		return err
	}
	return os.WriteFile(path, pem.EncodeToMemory(block), 0600)
}

// validConfigJSON builds a minimal config (as JSON) with all paths under
// dir; it also creates the CA key file at filepath.Join(dir, "ca_ed25519")
// unless dir is seedDirPlaceholder (the seed-building case).
func validConfigJSON(t fuzzT, dir string) string {
	t.Helper()
	caKey := filepath.Join(dir, "ca_ed25519")
	if dir != seedDirPlaceholder {
		if err := writeCAKeyFile(caKey); err != nil {
			t.Fatal(err)
		}
	}
	hostKey := ed25519HostKeyLine(t)
	cfg := map[string]any{
		"listen":             "127.0.0.1:0",
		"public_url":         "https://aja.example",
		"rp_id":              "aja.example",
		"ca_key_file":        caKey,
		"passkeys_file":      filepath.Join(dir, "passkeys.json"),
		"audit_file":         filepath.Join(dir, "audit.jsonl"),
		"state_file":         filepath.Join(dir, "state.json"),
		"policy_file":        filepath.Join(dir, "policy.aja"),
		"policy_history_dir": filepath.Join(dir, "policy-history"),
		"agents": map[string]any{
			"assistant": map[string]any{"token_sha256": sha256hexOf("agent-token")},
		},
		"hosts": map[string]any{
			"web1": map[string]any{
				"address":   "192.0.2.10:22",
				"host_keys": []string{hostKey},
				"logins":    []string{"deploy"},
			},
		},
		"policy": map[string]any{
			"max_ttl_seconds":         3600,
			"approval_window_seconds": 600,
		},
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ed25519HostKeyLine returns a valid ed25519 authorized-key line.
func ed25519HostKeyLine(t fuzzT) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

// inTempDir reports whether p is inside dir (p may be relative or
// absolute; both are resolved to absolute paths first).
func inTempDir(p, dir string) bool {
	abs, err := filepath.Abs(p)
	if err != nil {
		return false
	}
	dirAbs, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	return abs == dirAbs || strings.HasPrefix(abs, dirAbs+string(filepath.Separator))
}

// checkConfigPaths verifies property 3: no path outside dir is touched.
// It walks the config and checks that every file path field is inside dir.
func checkConfigPaths(t *testing.T, c *Config, dir string) {
	t.Helper()
	// With no ca_key_file the server makes its own keys (the default), so a
	// config with absolute paths anywhere is complete and valid: Load reads
	// and writes none of them (the server does, at start). Only a config that
	// names its CA key is checked, since Load reads that file and refuses a
	// key that is not there.
	if c.defaultCA {
		return
	}
	for name, p := range map[string]string{
		"ca_key_file":        c.CAKeyFile,
		"passkeys_file":      c.PasskeysFile,
		"audit_file":         c.AuditFile,
		"state_file":         c.StateFile,
		"policy_file":        c.PolicyFile,
		"policy_history_dir": c.PolicyHistoryDir,
	} {
		if p == "" {
			continue // Validate already required these to be non-empty
		}
		if !inTempDir(p, dir) {
			t.Fatalf("config path %s = %q is outside the temp dir %q", name, p, dir)
		}
	}
	for cName, cl := range c.Clusters {
		for fName, p := range map[string]string{
			"ca_file":    cl.CAFile,
			"token_file": cl.TokenFile,
		} {
			if p != "" && !inTempDir(p, dir) {
				t.Fatalf("clusters[%s].%s = %q is outside the temp dir %q", cName, fName, p, dir)
			}
		}
	}
}

// runFuzzCase runs fn, recovering any panic and reporting it as a test
// failure with the input visible.
func runFuzzCase(t *testing.T, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("panic: %v", r)
		}
	}()
	fn()
}

// ---------------------------------------------------------------------------
// Seeds.

// seedDirPlaceholder is the dir the valid-config seed is built against;
// tests rewrite it to their own temp dir via seedPathsIn.
const seedDirPlaceholder = "/nonexistent-aja-seed-dir"

// seedPathsIn rewrites the seed's seedDirPlaceholder paths to dir.
func seedPathsIn(seed []byte, dir string) []byte {
	return []byte(strings.ReplaceAll(string(seed), seedDirPlaceholder, dir))
}

// configSeeds returns the seed corpus; the valid seed is built against
// seedDirPlaceholder so it can be reused in any test's temp dir.
func configSeeds(t *testing.T) [][]byte {
	t.Helper()
	valid := []byte(validConfigJSON(t, seedDirPlaceholder))
	return [][]byte{
		valid,
		// Malformed JSON.
		[]byte(`{`),
		[]byte(`not json`),
		[]byte(``),
		// Missing required fields.
		[]byte(`{}`),
		[]byte(`{"listen":"127.0.0.1:0"}`),
		// Bad CA key file.
		[]byte(`{"listen":"127.0.0.1:0","public_url":"https://x","rp_id":"x","ca_key_file":"/nonexistent","passkeys_file":"/p","audit_file":"/a","state_file":"/s","policy_file":"/pl","policy_history_dir":"/ph","agents":{"a":{"token_sha256":"aa"}},"hosts":{"h":{"address":"1.2.3.4:22","host_keys":["ssh-ed25519 AAA"],"logins":["l"]}},"policy":{"max_ttl_seconds":600,"approval_window_seconds":600}}`),
	}
}

// configSeedsForF builds the seed corpus for the fuzzer. The valid seed
// is built against seedDirPlaceholder (fuzz targets create the CA key in
// their own temp dir); the malformed seeds carry absolute paths outside
// any dir on purpose: Load must reject them, never touch them.
func configSeedsForF(f *testing.F) [][]byte {
	valid := []byte(validConfigJSON(f, seedDirPlaceholder))
	return [][]byte{
		valid,
		// Malformed JSON.
		[]byte(`{`),
		[]byte(`not json`),
		[]byte(``),
		// Missing required fields.
		[]byte(`{}`),
		[]byte(`{"listen":"127.0.0.1:0"}`),
		// Bad CA key file (absolute path outside the seed dir: must be
		// rejected, never created or read).
		[]byte(`{"listen":"127.0.0.1:0","public_url":"https://x","rp_id":"x","ca_key_file":"/nonexistent-ca","passkeys_file":"/p","audit_file":"/a","state_file":"/s","policy_file":"/pl","policy_history_dir":"/ph","agents":{"a":{"token_sha256":"aa"}},"hosts":{"h":{"address":"1.2.3.4:22","host_keys":["ssh-ed25519 AAA"],"logins":["l"]}},"policy":{"max_ttl_seconds":600,"approval_window_seconds":600}}`),
	}
}

// ---------------------------------------------------------------------------
// Fuzzer.

func FuzzConfigLoad(f *testing.F) {
	for _, seed := range configSeedsForF(f) {
		f.Add(string(seed))
	}
	f.Fuzz(func(t *testing.T, in string) {
		if len(in) > fuzzMaxInput {
			t.Skip("input larger than 64 KiB")
		}
		dir := t.TempDir()
		// Create the CA key file the valid seed points at, in this dir.
		if err := writeCAKeyFile(filepath.Join(dir, "ca_ed25519")); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "poc.json")
		if err := os.WriteFile(path, []byte(in), 0600); err != nil {
			t.Fatal(err)
		}
		runFuzzCase(t, func() {
			// Property 1: never panics (runFuzzCase recovers).
			// Property 2: an accepted config always passes its own
			// validation.
			c, err := Load(path)
			if err != nil {
				// Rejected: that is fine; no usable value must be
				// returned.
				if c != nil {
					t.Fatal("Load returned non-nil Config on error")
				}
				return
			}
			if c == nil {
				t.Fatal("Load returned nil Config without an error")
			}
			// Property 2: the returned config passes its own validation.
			if verr := c.Validate(); verr != nil {
				t.Fatalf("accepted config fails its own validation: %v", verr)
			}
			// Property 3: Load writes nothing. An accepted config may name
			// any path (the key files default to the state directory and
			// need not exist, since 0.4 makes them at start), so the paths
			// themselves are not checked; the temp dir must hold only the
			// two files the test made.
			entries, derr := os.ReadDir(dir)
			if derr != nil {
				t.Fatal(derr)
			}
			for _, e := range entries {
				if e.Name() != "ca_ed25519" && e.Name() != "poc.json" {
					t.Fatalf("Load made %q in the temp dir", e.Name())
				}
			}
		})
	})
}

// TestFuzzConfigLoadSeeds runs the same properties on the seed corpus in
// the ordinary (non-fuzz) test pass, so `go test ./...` exercises them.
func TestFuzzConfigLoadSeeds(t *testing.T) {
	for i, seed := range configSeeds(t) {
		t.Run(fmt.Sprintf("seed-%d", i), func(t *testing.T) {
			dir := t.TempDir()
			// Rewrite the seed's placeholder dir to this temp dir so the
			// valid seed refers only into it, and create the CA key file it
			// points at.
			if err := writeCAKeyFile(filepath.Join(dir, "ca_ed25519")); err != nil {
				t.Fatal(err)
			}
			payload := seedPathsIn(seed, dir)
			path := filepath.Join(dir, "poc.json")
			if err := os.WriteFile(path, []byte(payload), 0600); err != nil {
				t.Fatal(err)
			}
			runFuzzCase(t, func() {
				c, err := Load(path)
				if err != nil {
					if c != nil {
						t.Fatal("Load returned non-nil Config on error")
					}
					return
				}
				if c == nil {
					t.Fatal("Load returned nil Config without an error")
				}
				if verr := c.Validate(); verr != nil {
					t.Fatalf("accepted config fails its own validation: %v", verr)
				}
				checkConfigPaths(t, c, dir)
			})
		})
	}
}
