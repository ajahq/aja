package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateMetrics(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	open := filepath.Join(dir, "open")
	empty := filepath.Join(dir, "empty")
	for path, mode := range map[string]os.FileMode{good: 0600, open: 0644, empty: 0600} {
		body := "token\n"
		if path == empty {
			body = "\n"
		}
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name    string
		m       *Metrics
		wantErr string
	}{
		{"absent", nil, ""},
		{"off with junk", &Metrics{AllowFrom: []string{"nonsense"}}, ""},
		{"on, no control", &Metrics{Enabled: true}, "never public"},
		{"on, bad cidr", &Metrics{Enabled: true, AllowFrom: []string{"nonsense"}}, "allow_from"},
		{"on, cidr", &Metrics{Enabled: true, AllowFrom: []string{"10.0.0.0/8", "192.0.2.1"}}, ""},
		{"on, token", &Metrics{Enabled: true, TokenFile: good}, ""},
		{"on, open token file", &Metrics{Enabled: true, TokenFile: open}, "readable by group or others"},
		{"on, empty token file", &Metrics{Enabled: true, TokenFile: empty}, "empty"},
		{"on, missing token file", &Metrics{Enabled: true, TokenFile: filepath.Join(dir, "none")}, "token_file"},
	}
	for _, c := range cases {
		err := validateMetrics(c.m)
		switch {
		case c.wantErr == "" && err != nil:
			t.Errorf("%s: unexpected error %v", c.name, err)
		case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
			t.Errorf("%s: error %v, want it to contain %q", c.name, err, c.wantErr)
		}
	}
}
