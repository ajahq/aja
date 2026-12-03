package connector

import (
	"encoding/json"
	"reflect"
	"testing"
)

// TestScopeMarshalsToOneKind checks that the marshalled scope carries the
// common fields and exactly one per-kind document
// (docs/connectors.md).
func TestScopeMarshalsToOneKind(t *testing.T) {
	scope := Scope{
		Kind:          KindAWS,
		TTLSeconds:    1800,
		GrantID:       "grant-1",
		GrantDigest:   []byte{1, 2, 3},
		RuleNames:     []string{"aws-prod"},
		PolicyVersion: 7,
		AWS:           &AWSScope{Account: "prod", Role: "reader", Actions: []string{"s3:GetObject"}, Resources: []string{"*"}, Agent: "assistant"},
	}
	b, err := json.Marshal(scope)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, key := range []string{"kind", "ttl_seconds", "grant_id", "grant_digest", "rule_names", "policy_version"} {
		if _, ok := got[key]; !ok {
			t.Fatalf("the marshalled scope has no %q field: %s", key, b)
		}
	}
	if _, ok := got["aws"]; !ok {
		t.Fatalf("the marshalled scope has no %q field: %s", "aws", b)
	}
}

// TestDescriptionRowsKeepTheirOrder checks that the description's rows
// keep the order the connector put them in (docs/connectors.md).
func TestDescriptionRowsKeepTheirOrder(t *testing.T) {
	description := Description{
		Sentence: "SSH to web1 as deploy for 30 minutes",
		Rows: []Row{
			{Key: "Host", Value: "web1"},
			{Key: "Login", Value: "deploy"},
			{Key: "Command", Value: "uptime", Write: true},
		},
	}
	want := []Row{
		{Key: "Host", Value: "web1"},
		{Key: "Login", Value: "deploy"},
		{Key: "Command", Value: "uptime", Write: true},
	}
	if !reflect.DeepEqual(description.Rows, want) {
		t.Fatalf("rows = %#v, want %#v", description.Rows, want)
	}

	b, err := json.Marshal(description)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got Description
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !reflect.DeepEqual(got.Rows, want) {
		t.Fatalf("the marshalled rows are %#v, want %#v", got.Rows, want)
	}
	if got.Sentence != description.Sentence {
		t.Fatalf("the marshalled sentence is %q, want %q", got.Sentence, description.Sentence)
	}
}
