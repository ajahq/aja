package client_test

import (
	"strings"
	"testing"

	"github.com/ajahq/aja/internal/awsclient"
	"github.com/ajahq/aja/internal/client"
	"github.com/ajahq/aja/internal/k8sclient"
)

func sp(s string) *string { return &s }

// A request that did not end approved says its state and the reason the
// server gave, so a person does not need the server log to learn why.
func TestNotApprovedNamesStateAndReason(t *testing.T) {
	for _, c := range []struct {
		state     string
		code, msg *string
		want      string
	}{
		{"failed", sp("k8s_error"), nil, "request req_1 failed: k8s_error"},
		{"failed", sp("agent_suspended"), sp("The agent was suspended."), "request req_1 failed: agent_suspended: The agent was suspended."},
		{"denied", nil, nil, "request req_1 denied"},
	} {
		got := client.NotApproved("req_1", c.state, c.code, c.msg).Error()
		if got != c.want {
			t.Errorf("NotApproved = %q, want %q", got, c.want)
		}
		if strings.Contains(got, " was failed") {
			t.Errorf("message %q still has the bare form", got)
		}
	}
}

// Every command path that stops on a request that is not approved gives the
// same text: ssh, Kubernetes and AWS.
func TestNotApprovedInAllClients(t *testing.T) {
	want := "request req_2 failed: agent_suspended"
	if _, err := client.SSHCommand(t.TempDir(), &client.Status{ID: "req_2", State: "failed", Error: sp("agent_suspended")}); err == nil || err.Error() != want {
		t.Errorf("ssh: %v, want %q", err, want)
	}
	if _, err := k8sclient.WriteKubeconfig(t.TempDir(), "req_2", &k8sclient.Status{ID: "req_2", State: "failed", Error: sp("agent_suspended")}); err == nil || err.Error() != want {
		t.Errorf("k8s: %v, want %q", err, want)
	}
	if _, err := awsclient.Open(t.TempDir(), "req_2", &awsclient.Status{ID: "req_2", State: "failed", Error: sp("agent_suspended")}); err == nil || err.Error() != want {
		t.Errorf("aws: %v, want %q", err, want)
	}
}
