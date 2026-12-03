package server_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	awsconn "github.com/ajahq/aja/internal/connector/aws"
	"github.com/ajahq/aja/internal/policy"
)

// jsonBlocksAfter returns the content of the n-th <pre tabindex="0"><code> block (from 0)
// after marker.
func docBlockAfter(t *testing.T, body, marker string, n int) string {
	t.Helper()
	i := strings.Index(body, marker)
	if i < 0 {
		t.Fatalf("no %s", marker)
	}
	rest := body[i:]
	for k := 0; ; k++ {
		s := strings.Index(rest, "<pre tabindex=\"0\"><code>")
		if s < 0 {
			t.Fatalf("no block %d after %s", n, marker)
		}
		rest = rest[s+len("<pre tabindex=\"0\"><code>"):]
		e := strings.Index(rest, "</code></pre>")
		if k == n {
			return extractPreAfter(t, "X<pre tabindex=\"0\"><code>"+rest[:e]+"</code></pre>", "X")
		}
		rest = rest[e:]
	}
}

// TestDocsAWSPageExamples: the AWS page's IAM policies are JSON, its aws
// config block validates, and its rule compiles against the ceilings that
// block produces.
func TestDocsAWSPageExamples(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	code, body := getPage(t, h, "/docs/aws")
	if code != http.StatusOK {
		t.Fatalf("GET /docs/aws: status = %d", code)
	}

	// Section 3: the create-saml-provider command, then two IAM policies, both JSON.
	if cmd := docBlockAfter(t, body, "3. The IAM side</h2>", 0); !strings.Contains(cmd, "aws iam create-saml-provider") {
		t.Errorf("section 3 does not start with create-saml-provider: %s", cmd)
	}
	for n := 1; n < 3; n++ {
		var v map[string]any
		if err := json.Unmarshal([]byte(docBlockAfter(t, body, "3. The IAM side</h2>", n)), &v); err != nil {
			t.Errorf("IAM policy %d is not JSON: %v", n, err)
		}
	}
	trust := docBlockAfter(t, body, "3. The IAM side</h2>", 1)
	for _, want := range []string{"sts:AssumeRoleWithSAML", "SAML:aud", "https://signin.aws.amazon.com/saml", "Federated", "sts:SourceIdentity", "aws:RequestTag/aja-request", "aws:RequestTag/aja-agent", "aws:TagKeys", "sts:TagSession", "sts:SetSourceIdentity"} {
		if !strings.Contains(trust, want) {
			t.Errorf("trust policy lacks %s", want)
		}
	}

	// Section 4: the aws block validates (statically) and gives ceilings.
	var s awsconn.Settings
	if err := json.Unmarshal([]byte("{"+docBlockAfter(t, body, "4. Say what may be granted</h2>", 0)+"}"), &struct {
		AWS *awsconn.Settings `json:"aws"`
	}{&s}); err != nil {
		t.Fatalf("aws block: %v", err)
	}
	s.SAML.EntityID = "https://aja.example.com/aws/saml" // the default, filled in by the config
	if err := s.ValidateBase(); err != nil {
		t.Fatalf("aws block does not validate: %v", err)
	}
	// The accounts are in the Targets text: the second block of section 4.
	targetsText := docBlockAfter(t, body, "4. Say what may be granted</h2>", 1)
	tf, perr := policy.Parse([]byte(targetsText))
	if perr != nil {
		t.Fatalf("aws_account block does not parse: %v", perr)
	}
	targets, terrs := policy.CompileTargets(tf, policy.TargetsOptions{AWSMaxTTL: s.ConnectorMaxTTLSeconds()})
	if len(terrs) > 0 {
		t.Fatalf("aws_account block does not compile: %+v", terrs)
	}
	// The page no longer says AWS cannot cancel a session, and says how to
	// end all sessions of a role.
	if strings.Contains(body, "cannot cancel a session") || !strings.Contains(body, "aws:TokenIssueTime") {
		t.Error("revocation text is wrong")
	}
	for _, gone := range []string{"Roles Anywhere", "Pod Identity", "credentials_file</code>: the credentials"} {
		if strings.Contains(body, gone) {
			t.Errorf("page still mentions %q", gone)
		}
	}

	// Section 5: the rule compiles against those ceilings.
	rule := docBlockAfter(t, body, "5. Add a rule</h2>", 0)
	src := "group \"ops\" {\n  members = [\"gracie\"]\n}\n" + rule
	f, perr := policy.Parse([]byte(src))
	if perr != nil {
		t.Fatalf("rule does not parse: %v", perr)
	}
	if _, errs := policy.Compile(f, policy.Ceilings{Agents: []string{"assistant"}, AWSAccounts: targets.Ceilings(s.ConnectorMaxTTLSeconds()).AWSAccounts}); len(errs) > 0 {
		t.Fatalf("rule does not compile: %+v", errs)
	}

	// "Narrower, not wider": the same rule with a longer max_ttl is refused.
	f2, perr := policy.Parse([]byte(strings.Replace(src, `max_ttl   = "30m"`, `max_ttl   = "2h"`, 1)))
	if perr != nil {
		t.Fatal(perr)
	}
	if _, errs := policy.Compile(f2, policy.Ceilings{Agents: []string{"assistant"}, AWSAccounts: targets.Ceilings(s.ConnectorMaxTTLSeconds()).AWSAccounts}); len(errs) == 0 {
		t.Error("a rule max_ttl above the role's was accepted")
	}

	// The refusal codes of section 8 are the ones the server uses.
	for _, c := range []string{"unknown_account_or_role", "aws_denied_service", "action_not_allowed", "resource_not_allowed", "bad_ttl", "aws_needs_passkey", "aws_error"} {
		if !strings.Contains(body, "<code>"+c+"</code>") {
			t.Errorf("page does not mention %s", c)
		}
	}
}
