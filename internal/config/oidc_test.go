package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The OIDC block: the issuer is https, the client id is required,
// the client secret file is a secret file, the button label has a default
// and every subject maps to a person name.

// oidcSecretFile writes a 0600 client secret file under dir and returns its
// path.
func oidcSecretFile(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "oidc-secret")
	if err := os.WriteFile(path, []byte("the-client-secret"), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestOIDCAbsentBlock: without the "oidc" block the feature is off and the
// configuration is the one it was before.
func TestOIDCAbsentBlock(t *testing.T) {
	dir := t.TempDir()
	c, err := loadConfig(t, dir, baseConfig(t, dir, "token", nil))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.OIDC != nil {
		t.Fatalf("OIDC = %+v, want nil", c.OIDC)
	}
}

// oidcLoad loads a config whose oidc block is the given overrides on top of a
// valid block (a nil value deletes a key).
func oidcLoad(t *testing.T, secret string, over map[string]any) (*Config, error) {
	t.Helper()
	dir := t.TempDir()
	if secret == "" {
		secret = oidcSecretFile(t, dir)
	}
	return loadConfig(t, dir, baseConfig(t, dir, "token", func(cfg map[string]any) {
		blk := map[string]any{
			"issuer":             "https://acme.okta.com/oauth2/default",
			"client_id":          "0oa1example",
			"client_secret_file": secret,
		}
		for k, v := range over {
			if v == nil {
				delete(blk, k)
			} else {
				blk[k] = v
			}
		}
		cfg["oidc"] = blk
	}))
}

// TestOIDCValidBlock: a valid block is accepted and the button label
// defaults to "Sign in with Okta".
func TestOIDCValidBlock(t *testing.T) {
	c, err := oidcLoad(t, "", map[string]any{"subjects": map[string]string{"00u1abcd": "gracie"}})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.OIDC == nil {
		t.Fatal("OIDC = nil, want the block")
	}
	if c.OIDC.Issuer != "https://acme.okta.com/oauth2/default" {
		t.Fatalf("issuer = %q", c.OIDC.Issuer)
	}
	if c.OIDC.ButtonLabel != DefaultOIDCButtonLabel {
		t.Fatalf("button_label = %q, want %q", c.OIDC.ButtonLabel, DefaultOIDCButtonLabel)
	}
	if c.OIDC.Subjects["00u1abcd"] != "gracie" {
		t.Fatalf("subjects = %v", c.OIDC.Subjects)
	}
}

// TestOIDCIssuerIsKeptAsWritten: the issuer is used exactly as the
// operator wrote it. The provider compares the configured issuer with the
// issuer of its discovery document byte for byte, so a trailing slash (or
// anything else) must not be rewritten: an issuer that is not the one the
// provider advertises is a configuration error the operator must see.
// An explicit button label is kept too.
func TestOIDCIssuerIsKeptAsWritten(t *testing.T) {
	const issuer = "https://id.example.com/application/o/aja/"
	c, err := oidcLoad(t, "", map[string]any{"issuer": issuer, "button_label": "Sign in with the company account"})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.OIDC == nil {
		t.Fatal("OIDC = nil, want the block")
	}
	if c.OIDC.Issuer != issuer {
		t.Fatalf("issuer = %q, want %q", c.OIDC.Issuer, issuer)
	}
	if c.OIDC.ButtonLabel != "Sign in with the company account" {
		t.Fatalf("button_label = %q", c.OIDC.ButtonLabel)
	}
}

// TestOIDCRefusedBlocks: the issuer is the only URL in the block and it must
// be https, the client id and client secret file are required, the client
// secret file is checked like every other secret file (mode 0600 or
// stricter), and every subject maps to an aja person name.
func TestOIDCRefusedBlocks(t *testing.T) {
	loose := filepath.Join(t.TempDir(), "oidc-secret")
	writeFileWithMode(t, loose, []byte("the-client-secret"), 0644)
	for _, tc := range []struct {
		name   string
		secret string
		over   map[string]any
		want   string
	}{
		{"issuer must be https", "", map[string]any{"issuer": "http://acme.okta.com/oauth2/default"}, "oidc.issuer"},
		{"client id required", "", map[string]any{"client_id": nil}, "oidc.client_id"},
		{"client secret file must be secret", loose, nil, "oidc.client_secret_file"},
		{"client secret file required", "", map[string]any{"client_secret_file": nil}, "oidc.client_secret_file"},
		{"subjects must be person names", "", map[string]any{"subjects": map[string]string{"00u1abcd": "Gracie Smith"}}, "oidc.subjects"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := oidcLoad(t, tc.secret, tc.over)
			if err == nil {
				t.Fatal("Load accepted the block")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want one about %s", err, tc.want)
			}
		})
	}
}
