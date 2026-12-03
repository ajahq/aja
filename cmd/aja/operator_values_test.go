package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ajahq/aja/internal/passkey"
	"github.com/ajahq/aja/internal/passkey/softkey"
)

const opvPeople = `roles {
  owners = ["gracie"]
}

team "ops" {
  members = ["gracie", "alice"]
}

team "sec" {
  members = ["alice", "bob"]
}

governance {
  rules_approvers   = ["ops"]
  targets_approvers = ["ops"]
  people_approvers  = ["ops"]
}
`

const opvTargets = `limits {
  k8s_max_ttl = "1h"
}

cluster "prod" {
  api                = "https://prod.example.com:6443"
  mode               = "operator"
  ca_file            = "prod-ca.crt"
  token_file         = "prod-token"
  identity_namespace = "aja-identities"
  namespace "apps" {
    resource "pods" {
      verbs = ["get"]
    }
  }
}

cluster "lab" {
  api                = "https://lab.example.com:6443"
  ca_file            = "prod-ca.crt"
  token_file         = "prod-token"
  identity_namespace = "aja-lab-identities"
  namespace "apps" {
    resource "pods" {
      verbs = ["get"]
    }
  }
}
`

const opvRules = `rule "prod-pods" {
  agents = ["label:ci"]
  k8s {
    cluster    = "prod"
    namespaces = ["apps"]
    resources  = ["pods"]
    verbs      = ["get"]
  }
  max_ttl   = "30m"
  approvers = ["ops", "sec"]
  approvals = 2
}
`

// opvInstall writes a state directory and a config for it, with a passkey for
// gracie, alice (two) and bob, and returns the config path and the passkeys.
func opvInstall(t *testing.T) (string, []passkey.Passkey) {
	t.Helper()
	dir := t.TempDir()
	secrets := filepath.Join(dir, "secrets")
	if err := os.MkdirAll(filepath.Join(secrets, "targets"), 0o700); err != nil {
		t.Fatal(err)
	}
	putFile(t, filepath.Join(secrets, "targets"), "prod-ca.crt", "x")
	putFile(t, filepath.Join(secrets, "targets"), "prod-token", "x")
	putFile(t, dir, "people.aja", opvPeople)
	putFile(t, dir, "targets.aja", opvTargets)
	putFile(t, dir, "rules.aja", opvRules)
	putFile(t, dir, "state.json", `{"requests":{}}`)
	var pks []passkey.Passkey
	for _, p := range []struct{ person, cred string }{{"gracie", "c-gracie"}, {"alice", "c-alice-1"}, {"alice", "c-alice-2"}, {"bob", "c-bob"}} {
		spki, _, err := softkey.NewEd25519()
		if err != nil {
			t.Fatal(err)
		}
		pks = append(pks, passkey.Passkey{Person: p.person, Name: p.person + " key", CredentialID: p.cred, PublicKeySPKI: spki, Alg: -8})
	}
	raw, _ := json.Marshal(pks)
	putFile(t, dir, "passkeys.json", string(raw))
	cfg, _ := json.Marshal(map[string]any{
		"listen":           "127.0.0.1:0",
		"public_url":       "https://aja.example.com",
		"rp_id":            "aja.example.com",
		"passkeys_file":    filepath.Join(dir, "passkeys.json"),
		"audit_file":       filepath.Join(dir, "audit.jsonl"),
		"state_file":       filepath.Join(dir, "state.json"),
		"secrets_dir":      secrets,
		"bootstrap_person": "gracie",
		"policy":           map[string]any{"approval_window_seconds": 600},
	})
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	return p, pks
}

// `aja operator-values` prints the trust values of an operator-mode cluster
// from the state directory: the people who can approve, one entry per passkey,
// with the fingerprint of each key.
func TestOperatorValuesCommand(t *testing.T) {
	cfg, pks := opvInstall(t)
	out := captureConsole(t)
	if err := run([]string{"operator-values", "--config", cfg, "--cluster", "prod"}); err != nil {
		t.Fatalf("operator-values: %v", err)
	}
	text := out.String()
	for _, want := range []string{
		"trust:", `cluster: "prod"`, `api_server: "https://prod.example.com:6443"`, `rp_id: "aja.example.com"`,
		`origin: "https://aja.example.com"`, "required_approvals: 2",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output lacks %q:\n%s", want, text)
		}
	}
	// gracie, alice (two keys) and bob: four entries, each with its fingerprint.
	if n := strings.Count(text, "    - name: "); n != 4 {
		t.Errorf("%d approvers, want 4:\n%s", n, text)
	}
	for _, pk := range pks {
		fp, err := passkey.Fingerprint(pk.PublicKeySPKI)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(text, pk.CredentialID) || !strings.Contains(text, fp) || !strings.Contains(text, pk.PublicKeySPKI) {
			t.Errorf("the entry of %s is not complete:\n%s", pk.CredentialID, text)
		}
	}
}

func TestOperatorValuesCommandRefusals(t *testing.T) {
	cfg, _ := opvInstall(t)
	for name, args := range map[string][]string{
		"no arguments":        {"operator-values"},
		"no cluster":          {"operator-values", "--config", cfg},
		"unknown cluster":     {"operator-values", "--config", cfg, "--cluster", "nope"},
		"direct-mode cluster": {"operator-values", "--config", cfg, "--cluster", "lab"},
	} {
		out := captureConsole(t)
		if err := run(args); err == nil {
			t.Errorf("%s: succeeded:\n%s", name, out)
		}
		if out.Len() != 0 {
			t.Errorf("%s: wrote text to stdout:\n%s", name, out)
		}
	}
	out := captureConsole(t)
	if err := run([]string{"operator-values", "--help"}); err != nil || !strings.Contains(out.String(), "aja operator-values") {
		t.Errorf("--help: %v %q", err, out)
	}
}

// Rules for one cluster that ask for different numbers of approvals: the
// command prints the warning on stderr, so that it is seen when the text goes to
// a file, and the text has it too.
func TestOperatorValuesCommandWarnsOnStderr(t *testing.T) {
	cfg, _ := opvInstall(t)
	dir := filepath.Dir(func() string {
		var c struct {
			StateFile string `json:"state_file"`
		}
		raw, _ := os.ReadFile(cfg)
		_ = json.Unmarshal(raw, &c)
		return c.StateFile
	}())
	putFile(t, dir, "rules.aja", opvRules+`
rule "prod-single" {
  agents = ["label:ci"]
  k8s {
    cluster    = "prod"
    namespaces = ["apps"]
    resources  = ["pods"]
    verbs      = ["get"]
  }
  max_ttl   = "30m"
  approvers = ["ops"]
}
`)
	var out, errs bytes.Buffer
	oldC, oldO := console, stdout
	console, stdout = &errs, &out
	t.Cleanup(func() { console, stdout = oldC, oldO })
	if err := run([]string{"operator-values", "--config", cfg, "--cluster", "prod"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errs.String(), "aja: WARNING:") || !strings.Contains(errs.String(), `"prod-single" (1)`) {
		t.Errorf("stderr = %q", errs.String())
	}
	if !strings.Contains(out.String(), "required_approvals: 2") || !strings.Contains(out.String(), "# WARNING:") {
		t.Errorf("stdout:\n%s", out.String())
	}
}
