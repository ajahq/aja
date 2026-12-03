package config

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// TestNTFYAllowedHosts covers NTFYAllowedHosts: the allowed_hosts,
// lower-cased, or nil.
func TestNTFYAllowedHosts(t *testing.T) {
	c := &Config{NTFY: &NTFY{
		AllowedHosts: []string{"Ntfy.One.Example.COM", "ntfy.two.example.com:2357"},
	}}
	got := c.NTFYAllowedHosts()
	want := []string{"ntfy.one.example.com", "ntfy.two.example.com:2357"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("NTFYAllowedHosts() = %v, want %v", got, want)
	}
	if got := (&Config{NTFY: &NTFY{}}).NTFYAllowedHosts(); got != nil {
		t.Fatalf("empty ntfy block: got %v, want nil", got)
	}
	if got := (&Config{}).NTFYAllowedHosts(); got != nil {
		t.Fatalf("no ntfy block: got %v, want nil", got)
	}
}

// TestNTFYSharedChannelRefused: a config that still sets ntfy.url or
// ntfy.token_file fails to load with the 0.3.24 message.
func TestNTFYSharedChannelRefused(t *testing.T) {
	for _, in := range []string{
		`{"url":"https://ntfy.example/aja"}`,
		`{"token_file":"/x/token"}`,
		`{"url":"https://ntfy.example/aja","allowed_hosts":["ntfy.example"]}`,
	} {
		var n NTFY
		err := json.Unmarshal([]byte(in), &n)
		if err == nil || !strings.Contains(err.Error(), "the shared ntfy channel was removed in 0.3.24") ||
			!strings.Contains(err.Error(), "remove ntfy.url and ntfy.token_file") {
			t.Fatalf("%s: err = %v", in, err)
		}
	}
	var c Config
	err := json.Unmarshal([]byte(`{"ntfy":{"url":"https://ntfy.example/aja"}}`), &c)
	if err == nil || !strings.Contains(err.Error(), "removed in 0.3.24") {
		t.Fatalf("config with ntfy.url: err = %v", err)
	}
	var ok NTFY
	if err := json.Unmarshal([]byte(`{"allowed_hosts":["ntfy.example"]}`), &ok); err != nil || len(ok.AllowedHosts) != 1 {
		t.Fatalf("valid block: %+v, %v", ok, err)
	}
}

// TestNTFYSharedChannelErrorNamesAllowedHosts: the refusal of a 0.3 config
// names the allowed_hosts line to add, with the host of the old ntfy.url.
// In 0.3 that host was allowed without a line; without it in 0.4 every
// personal channel is ignored (production incident, 2026-11-11).
func TestNTFYSharedChannelErrorNamesAllowedHosts(t *testing.T) {
	var n NTFY
	err := json.Unmarshal([]byte(`{"url":"https://Ntfy.Example:8443/aja","token_file":"/x"}`), &n)
	if err == nil || !strings.Contains(err.Error(), `"allowed_hosts": ["ntfy.example:8443"]`) ||
		!strings.Contains(err.Error(), "ntfy.allowed_hosts") {
		t.Fatalf("err = %v, want the allowed_hosts line with the old host", err)
	}
	// token_file alone: still refused, no host to carry.
	err = json.Unmarshal([]byte(`{"token_file":"/x"}`), &n)
	if err == nil || !strings.Contains(err.Error(), "remove ntfy.url and ntfy.token_file") {
		t.Fatalf("token_file only: err = %v", err)
	}
}
