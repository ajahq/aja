package config

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestRecoveryOwnerValidation: recovery_owner is optional and must be a person name:
// the same rule the policy uses for the members of a team.
func TestRecoveryOwnerValidation(t *testing.T) {
	cases := []struct {
		name    string
		owner   string
		wantErr bool
	}{
		{"unset", "", false},
		{"a name", "bob", false},
		{"a name with a dash", "bob-ops", false},
		{"a name with digits", "bob2", false},
		{"too long", strings.Repeat("a", 33), true},
		{"upper case", "Bob", true},
		{"a leading digit", "2bob", true},
		{"a space", "bob smith", true},
		{"an underscore", "bob_ops", true},
		{"an agent name is not a person", "assistant!", true},
	}
	for _, tc := range cases {
		c := &Config{RecoveryOwner: tc.owner}
		err := validateRecoveryOwner(c)
		if tc.wantErr && err == nil {
			t.Errorf("%s: expected an error, got none", tc.name)
		}
		if tc.wantErr && err != nil && !strings.Contains(err.Error(), "recovery_owner") {
			t.Errorf("%s: error %q does not mention recovery_owner", tc.name, err)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("%s: unexpected error: %v", tc.name, err)
		}
	}
}

// TestRecoveryOwnerIsReadFromTheConfig: the field is read from the config
// file like every other field.
func TestRecoveryOwnerIsReadFromTheConfig(t *testing.T) {
	var c Config
	if err := json.Unmarshal([]byte(`{"recovery_owner":"carol"}`), &c); err != nil {
		t.Fatal(err)
	}
	if c.RecoveryOwner != "carol" {
		t.Errorf("recovery_owner = %q, want carol", c.RecoveryOwner)
	}
}
