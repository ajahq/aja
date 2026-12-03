package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const rulesAnswer = `{"policy_version":7,"rules":[
 {"name":"web-read","decision":"allow","kind":"ssh","ssh":{"hosts":["web1"],"logins":["deploy"],"commands":["uptime"],"full_shell":false},"max_ttl_seconds":1800,"min_ttl_seconds":60,"allow_uses_per_hour":20},
 {"name":"lab","decision":"approve","kind":"k8s","k8s":{"cluster":"prod","namespaces":["lab"],"resources":["pods"],"verbs":["get"]},"max_ttl_seconds":3600,"min_ttl_seconds":600,"approvals":2,"reason_pattern":"[A-Z]+-[0-9]+","reason_hint":"ticket"}]}`

func rulesServer(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/rules" || r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		_, _ = w.Write([]byte(rulesAnswer))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("AJA_TOKEN", "tok")
	return srv.URL
}

// `aja rules` prints the rules in words; --json prints them raw.
func TestRulesCommand(t *testing.T) {
	url := rulesServer(t)
	out := captureConsole(t)
	if err := run([]string{"rules", "--server", url}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"policy version 7", "web-read: allowed at once, no approval needed (20 uses an hour, then a person approves), ssh", "hosts: web1", "commands: uptime",
		"lab: a person approves (2 approvals), k8s", "duration: 10m to 1h", "reason must match: [A-Z]+-[0-9]+ (ticket)"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	out.Reset()
	if err := run([]string{"rules", "--server", url, "--json"}); err != nil {
		t.Fatal(err)
	}
	var got struct {
		PolicyVersion int `json:"policy_version"`
		Rules         []struct {
			Name string `json:"name"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.PolicyVersion != 7 || len(got.Rules) != 2 {
		t.Fatalf("--json output: %v %+v\n%s", err, got, out)
	}
}

// --help, help and <command> --help print usage and succeed; k8s shows
// --server as optional.
func TestHelpPrintsUsageAndSucceeds(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"-h"}, {"help"}, {"request", "--help"}, {"k8s", "--help"}, {"aws", "-h"}, {"rules", "--help"}, {"help", "k8s"}, {"policy", "--help"}} {
		out := captureConsole(t)
		if err := run(args); err != nil {
			t.Errorf("aja %v: %v", args, err)
		}
		if !strings.Contains(out.String(), "usage") {
			t.Errorf("aja %v printed no usage: %q", args, out)
		}
	}
	captureConsole(t)
	if err := run([]string{"help", "nosuch"}); err == nil {
		t.Error("help for an unknown command succeeded")
	}
}

// aja k8s --help explains the rule format and that write verbs need a name.
func TestK8sHelpExplainsRuleFormat(t *testing.T) {
	out := captureConsole(t)
	if err := run([]string{"k8s", "--help"}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"aja k8s [--server URL]", "resource:verb[,verb][:name[,name]]", "names_required", "delete"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("k8s help lacks %q:\n%s", want, out.String())
		}
	}
}
