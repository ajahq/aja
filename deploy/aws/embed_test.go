package awsiac

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestIaCKeepsTheSecurityConditions: the target role trust policy is SAML only,
// pins the audience, and requires the source identity and both aja tags, in
// Terraform and CloudFormation.
func TestIaCKeepsTheSecurityConditions(t *testing.T) {
	for _, p := range []string{"terraform/modules/aja-target-role/main.tf", "cloudformation/aja-target-role.yaml"} {
		b := File(p)
		for _, want := range []string{
			"sts:AssumeRoleWithSAML", "sts:TagSession", "sts:SetSourceIdentity", "Federated", "SAML:aud",
			"https://signin.aws.amazon.com/saml", "sts:SourceIdentity", "aws:RequestTag/aja-request", "aws:RequestTag/aja-agent", "aws:TagKeys",
		} {
			if !strings.Contains(b, want) {
				t.Errorf("%s lacks %s", p, want)
			}
		}
		if strings.Contains(b, "sts:AssumeRole\"") || strings.Contains(b, "sts:AssumeRole,") || strings.Contains(b, "sts:AssumeRole]") {
			t.Errorf("%s still allows plain sts:AssumeRole", p)
		}
	}
	for _, p := range []string{"terraform/modules/aja-saml-provider/main.tf", "cloudformation/aja-saml-provider.yaml"} {
		if b := File(p); !strings.Contains(b, "SAML") && !strings.Contains(b, "saml") {
			t.Errorf("%s is not a SAML provider", p)
		}
	}
}

// TestNoStateOrSecretsEmbedded: no state, variable or provider-cache file is
// embedded, and none sits in the source tree to be picked up by mistake.
func TestNoStateOrSecretsEmbedded(t *testing.T) {
	bad := func(p string) bool {
		b := filepath.Base(p)
		return strings.Contains(b, ".tfstate") || strings.HasSuffix(b, ".tfvars") || strings.HasSuffix(b, ".tfvars.json") ||
			strings.HasPrefix(b, ".terraform") || strings.Contains(p, "/.terraform/")
	}
	_ = fs.WalkDir(Files, ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && bad(p) {
			t.Errorf("%s is embedded", p)
		}
		return nil
	})
	_ = filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && bad(filepath.ToSlash(p)) {
			t.Errorf("%s is in the source tree; delete it", p)
		}
		return nil
	})
	if _, err := os.Stat(".gitignore"); err != nil {
		t.Error("no .gitignore")
	}
}
