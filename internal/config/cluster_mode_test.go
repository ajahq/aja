package config

import (
	"strings"
	"testing"
)

// clusterModeConfig builds a minimal JSON cluster config for mode
// validation tests: only the mode and the fields validateCluster requires
// are set, but file-based checks (ca_file, token_file, api_server content)
// cannot be satisfied without real files, so the tests exercise
// validateCluster's mode check directly (it runs before the file checks).
func TestClusterModeValidation(t *testing.T) {
	cases := []struct {
		mode    string
		wantErr bool
	}{
		{"direct", false},
		{"operator", false},
		{"", true}, // the default is applied in UnmarshalJSON, so an empty
		// mode should never reach validateCluster; fail closed anyway.
		{"Operator", true},
		{"DIRECT", true},
		{"manual", true},
		{"op", true},
	}
	for _, tc := range cases {
		cl := Cluster{Mode: tc.mode}
		err := ValidateCluster("prod", cl)
		if tc.wantErr && err == nil {
			t.Errorf("mode %q: expected error, got none", tc.mode)
		}
		if tc.wantErr && err != nil && !strings.Contains(err.Error(), "mode") {
			t.Errorf("mode %q: error %q does not mention mode", tc.mode, err)
		}
		if !tc.wantErr && err != nil && strings.Contains(err.Error(), "mode") {
			t.Errorf("mode %q: unexpected mode error: %v", tc.mode, err)
		}
	}
}

// TestClusterModeDefaultDirect checks that an unset mode defaults to
// "direct" after unmarshalling (direct is today's behaviour).
func TestClusterModeDefaultDirect(t *testing.T) {
	var c Cluster
	if err := c.UnmarshalJSON([]byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if c.Mode != "direct" {
		t.Errorf("default mode = %q, want direct", c.Mode)
	}
	var c2 Cluster
	if err := c2.UnmarshalJSON([]byte(`{"mode":"operator"}`)); err != nil {
		t.Fatal(err)
	}
	if c2.Mode != "operator" {
		t.Errorf("mode = %q, want operator", c2.Mode)
	}
}
