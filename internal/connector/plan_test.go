package connector

import (
	"encoding/json"
	"strings"
	"testing"
)

func awsTestScope() Scope {
	return Scope{
		Kind:          KindAWS,
		TTLSeconds:    1800,
		RuleNames:     []string{"aws-prod", "aws-team-a"},
		PolicyVersion: 3,
		AWS: &AWSScope{
			Account:   "prod",
			Role:      "reader",
			AccountID: "123456789012",
			RoleARN:   "arn:aws:iam::123456789012:role/reader",
			Actions:   []string{"s3:GetObject", "s3:ListBucket"},
			Resources: []string{"arn:aws:s3:::logs", "arn:aws:s3:::logs/*"},
			Regions:   []string{"eu-west-2"},
			Agent:     "assistant",
		},
	}
}

// TestPlanDigestIsDeterministic checks that the same scope always digests
// to the same bytes (docs/connectors.md).
func TestPlanDigestIsDeterministic(t *testing.T) {
	first := PlanDigest(awsTestScope())
	for i := 0; i < 100; i++ {
		if got := PlanDigest(awsTestScope()); got != first {
			t.Fatalf("run %d: the digest is %x, want %x", i, got, first)
		}
	}
}

// TestCanonicalPlanBytes pins the canonical plan of an AWS scope byte for
// byte: the plan digest an approval covers must not change across releases.
func TestCanonicalPlanBytes(t *testing.T) {
	scope := awsTestScope()
	scope.AWS.Approver = "gracie"
	want := `{"kind":"aws","ttl_seconds":1800,"rule_names":["aws-prod","aws-team-a"],"policy_version":3,` +
		`"aws":{"account":"prod","role":"reader","account_id":"123456789012","role_arn":"arn:aws:iam::123456789012:role/reader",` +
		`"actions":["s3:GetObject","s3:ListBucket"],"resources":["arn:aws:s3:::logs","arn:aws:s3:::logs/*"],` +
		`"regions":["eu-west-2"],"agent":"assistant"}}`
	if got := string(canonicalPlanBytes(scope)); got != want {
		t.Fatalf("canonical plan:\n got %s\nwant %s", got, want)
	}
}

// TestPlanDigestDoesNotDependOnTheFieldOrder checks that the canonical
// plan is canonical: the same scope written with its fields in another
// order digests to the same bytes.
func TestPlanDigestDoesNotDependOnTheFieldOrder(t *testing.T) {
	first := []byte(`{"kind":"aws","ttl_seconds":1800,"rule_names":["aws-prod"],` +
		`"policy_version":3,"aws":{"account":"prod","role":"reader","actions":["s3:GetObject"],` +
		`"resources":["*"],"agent":"assistant"}}`)
	second := []byte(`{"aws":{"agent":"assistant","resources":["*"],"actions":["s3:GetObject"],` +
		`"role":"reader","account":"prod"},` +
		`"policy_version":3,"rule_names":["aws-prod"],"ttl_seconds":1800,"kind":"aws"}`)
	var a, b Scope
	if err := json.Unmarshal(first, &a); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if err := json.Unmarshal(second, &b); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if PlanDigest(a) != PlanDigest(b) {
		t.Fatalf("the digests differ: %x and %x", PlanDigest(a), PlanDigest(b))
	}
}

// TestPlanDigestIgnoresTheGrantIdentity checks that filling in the grant's
// id and digest, and the approver, does not change the digest
// (docs/connectors.md).
func TestPlanDigestIgnoresTheGrantIdentity(t *testing.T) {
	scope := awsTestScope()
	before := PlanDigest(scope)

	filled := awsTestScope()
	filled.GrantID = "grant-1"
	filled.GrantDigest = []byte{1, 2, 3, 4}
	filled.AWS.Approver = "gracie"
	if got := PlanDigest(filled); got != before {
		t.Fatalf("the digest with the grant identity is %x, want %x", got, before)
	}

	// The canonical plan itself leaves the fields out.
	canonical := string(canonicalPlanBytes(filled))
	for _, s := range []string{"grant_id", "grant_digest", "grant-1", "approver", "gracie"} {
		if strings.Contains(canonical, s) {
			t.Fatalf("the canonical plan carries %q: %s", s, canonical)
		}
	}
}

// TestPlanDigestChangesWithTheScope checks that a change to any field the
// canonical plan covers changes the digest
// (docs/connectors.md).
func TestPlanDigestChangesWithTheScope(t *testing.T) {
	baseDigest := PlanDigest(awsTestScope())
	for name, change := range map[string]func(*Scope){
		"ttl":            func(s *Scope) { s.TTLSeconds = 3600 },
		"rule names":     func(s *Scope) { s.RuleNames = []string{"aws-prod"} },
		"policy version": func(s *Scope) { s.PolicyVersion = 4 },
		"account":        func(s *Scope) { s.AWS.Account = "staging" },
		"role arn":       func(s *Scope) { s.AWS.RoleARN = "arn:aws:iam::123456789012:role/writer" },
		"actions":        func(s *Scope) { s.AWS.Actions = []string{"s3:GetObject", "s3:PutObject"} },
		"resources":      func(s *Scope) { s.AWS.Resources = []string{"*"} },
		"regions":        func(s *Scope) { s.AWS.Regions = nil },
		"agent":          func(s *Scope) { s.AWS.Agent = "worker" },
	} {
		s := awsTestScope()
		change(&s)
		if PlanDigest(s) == baseDigest {
			t.Errorf("the %s does not change the digest", name)
		}
	}
}
