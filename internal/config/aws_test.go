package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	awsconn "github.com/ajahq/aja/internal/connector/aws"
)

// awsMap is a valid aws section whose SAML files are in dir.
func awsMap(t *testing.T, dir string, keyMode os.FileMode) map[string]any {
	t.Helper()
	now := time.Now()
	kp, cp, err := awsconn.GenerateSAMLKey("test", now.Add(-time.Hour), now.AddDate(1, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	k, c := filepath.Join(dir, "saml.key"), filepath.Join(dir, "saml.crt")
	writeFileWithMode(t, k, kp, keyMode)
	if err := os.Chmod(k, keyMode); err != nil {
		t.Fatal(err)
	}
	writeFileWithMode(t, c, cp, 0644)
	return map[string]any{
		"region": "eu-west-2", "max_ttl": "1h",
		"saml": map[string]any{"signing_key_file": k, "certificate_file": c},
		"accounts": map[string]any{"prod": map[string]any{
			"id": "123456789012", "saml_provider_arn": "arn:aws:iam::123456789012:saml-provider/aja",
			"roles": map[string]any{"deploy": map[string]any{
				"arn":             "arn:aws:iam::123456789012:role/aja-deploy",
				"allowed_actions": []string{"s3:Get*"}, "allowed_resources": []string{"arn:aws:s3:::b/*"},
			}},
		}},
	}
}

func loadWithAWS(t *testing.T, mutate func(aws map[string]any), keyMode os.FileMode) (*Config, error) {
	t.Helper()
	dir := t.TempDir()
	aws := awsMap(t, dir, keyMode)
	if mutate != nil {
		mutate(aws)
	}
	return loadConfig(t, dir, baseConfig(t, dir, "tok", func(c map[string]any) { c["aws"] = aws }))
}

// TestAWSSectionLoads: a valid aws section loads and the SAML entity id
// defaults to public_url + /aws/saml.
func TestAWSSectionLoads(t *testing.T) {
	c, err := loadWithAWS(t, nil, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.AWSSettings().SAML.EntityID; got != "https://aja.example/aws/saml" {
		t.Errorf("entity id = %q", got)
	}
	if c.AWS.SAML.EntityID != "" {
		t.Error("AWSSettings changed the loaded section")
	}
	c, err = loadWithAWS(t, func(a map[string]any) { a["saml"].(map[string]any)["entity_id"] = "https://idp.example/x" }, 0600)
	if err != nil || c.AWSSettings().SAML.EntityID != "https://idp.example/x" {
		t.Errorf("entity id override: %v", err)
	}
}

// TestAWSRemovedKeysFailWithMigrationMessage: each removed key fails the
// load and the message names the replacement.
func TestAWSRemovedKeysFailWithMigrationMessage(t *testing.T) {
	for key, val := range map[string]any{"credentials_file": "/etc/aja/aws", "profile": "default", "health_check_sts": true} {
		_, err := loadWithAWS(t, func(a map[string]any) { a[key] = val }, 0600)
		if err == nil || !strings.Contains(err.Error(), "aws."+key) || !strings.Contains(err.Error(), "aws.saml.signing_key_file") ||
			!strings.Contains(err.Error(), "saml_provider_arn") {
			t.Errorf("%s: err = %v", key, err)
		}
	}
}

func TestAWSProviderARNChecks(t *testing.T) {
	for name, arn := range map[string]string{
		"other account":  "arn:aws:iam::999999999999:saml-provider/aja",
		"missing":        "",
		"not a provider": "arn:aws:iam::123456789012:role/aja",
	} {
		_, err := loadWithAWS(t, func(a map[string]any) {
			a["accounts"].(map[string]any)["prod"].(map[string]any)["saml_provider_arn"] = arn
		}, 0600)
		if err == nil || !strings.Contains(err.Error(), "saml_provider_arn") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// TestAWSKeyFileModeRefused: a key readable by group or others stops the
// load, like ca_key_file.
func TestAWSKeyFileModeRefused(t *testing.T) {
	if _, err := loadWithAWS(t, nil, 0400); err != nil {
		t.Errorf("0400 refused: %v", err)
	}
	for _, mode := range []os.FileMode{0640, 0604, 0644} {
		_, err := loadWithAWS(t, nil, mode)
		if err == nil || !strings.Contains(err.Error(), "aws.saml.signing_key_file") || !strings.Contains(err.Error(), "readable by group or others") {
			t.Errorf("mode %o: err = %v", mode, err)
		}
	}
}

// TestAWSExplicitMissingSAMLFileRefused: a SAML key or certificate path that
// is set but does not exist stops the load; aja never generates in its place.
func TestAWSExplicitMissingSAMLFileRefused(t *testing.T) {
	for _, key := range []string{"signing_key_file", "certificate_file"} {
		missing := filepath.Join(t.TempDir(), "gone")
		c, err := loadWithAWS(t, func(a map[string]any) { a["saml"].(map[string]any)[key] = missing }, 0600)
		if err == nil || !strings.Contains(err.Error(), "aws.saml."+key) || !strings.Contains(err.Error(), missing) ||
			!strings.Contains(err.Error(), "remove the setting to let aja generate a key") {
			t.Errorf("%s: err = %v", key, err)
		}
		if c != nil {
			t.Errorf("%s: a config was returned", key)
		}
	}
}

// TestAWSServerStartChecksKeyAndCertificate: a certificate of another key
// is refused when the connector is built (the load only checks the key file
// mode); an expired certificate is not.
func TestAWSKeyCertChecksAtConnector(t *testing.T) {
	dir := t.TempDir()
	aws := awsMap(t, dir, 0600)
	s := aws["saml"].(map[string]any)
	now := time.Now()
	_, otherCert, _ := awsconn.GenerateSAMLKey("other", now.Add(-time.Hour), now.AddDate(1, 0, 0))
	expKey, expCert, _ := awsconn.GenerateSAMLKey("old", now.AddDate(-2, 0, 0), now.AddDate(-1, 0, 0))
	if err := os.WriteFile(s["certificate_file"].(string), otherCert, 0644); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(t, dir, baseConfig(t, dir, "tok", func(c map[string]any) { c["aws"] = aws }))
	if err != nil {
		t.Fatal(err) // the load itself does not read the certificate
	}
	if err := c.AWSSettings().Validate(); err == nil || !strings.Contains(err.Error(), "does not belong") {
		t.Errorf("mismatch: %v", err)
	}
	writeFileWithMode(t, s["signing_key_file"].(string), expKey, 0600)
	writeFileWithMode(t, s["certificate_file"].(string), expCert, 0644)
	// An expired certificate does not stop the server: it is reported by
	// health and refused when an assertion is signed.
	if err := c.AWSSettings().Validate(); err != nil {
		t.Errorf("expired certificate must not fail startup: %v", err)
	}
}
