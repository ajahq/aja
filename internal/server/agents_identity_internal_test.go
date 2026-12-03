package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/passkey"
	"github.com/ajahq/aja/internal/policy"
	"testing"

	"golang.org/x/crypto/ssh"
)

// TestNameTakenIgnoresCase: a name that differs from an agent's, a person's
// or a pending enrollment's only in case is taken; the enrollment being
// approved does not take its own name.
func TestNameTakenIgnoresCase(t *testing.T) {
	s := &Server{
		cfg: &config.Config{
			Agents:          config.AgentConfig{"Cfg": {}},
			BootstrapPerson: "Boss",
			RecoveryOwner:   "Rescue",
		},
		ps:             &policyState{model: &policy.Policy{}},
		passkeys:       passkey.PasskeyFile{{Person: "Zed"}},
		enrolledAgents: map[string]*enrolledAgent{"Bob": {Name: "Bob"}},
		enrollments: map[string]*enrollment{
			"enr_1": {ID: "enr_1", Name: "Pend", State: enrollPending, ExpiresAt: 1 << 60},
		},
	}
	for _, name := range []string{"cfg", "boss", "rescue", "bob", "pend", "zed"} {
		if !s.nameTaken(name) {
			t.Errorf("nameTaken(%q) = false, want true", name)
		}
	}
	if s.nameTaken("free") {
		t.Error("nameTaken(free) = true")
	}
	if s.nameTakenExcept("pend", "enr_1") {
		t.Error("the enrollment being approved takes its own name")
	}
}

// TestApprovalCountsBoundToAgentInstance: an agent approval counts only for
// the agent instance that gave it. A removed agent's approval never counts
// for a new agent enrolled under the same name; an approval stored without
// an instance counts for a config agent, and for an enrolled agent only when
// the agent was enrolled no later than the approval.
func TestApprovalCountsBoundToAgentInstance(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	key := string(ssh.MarshalAuthorizedKey(sshPub))

	s := &Server{
		cfg: &config.Config{Agents: config.AgentConfig{"cfg": {TokenSHA256: "aa", ApproverKey: key}}},
		enrolledAgents: map[string]*enrolledAgent{
			"bob": {Name: "bob", EnrollmentID: "enr_new", ApprovedAt: 200},
		},
		suspendedConfigAgents: map[string]*stateSuspension{},
	}
	cfgInst := s.agentApprovalInstLocked("cfg")
	if cfgInst == "" || cfgInst == "config:" {
		t.Fatalf("config agent instance = %q, want the key fingerprint", cfgInst)
	}

	cases := []struct {
		name string
		a    requestApproval
		want bool
	}{
		{"a person", requestApproval{Person: "gracie", At: 1}, true},
		{"enrolled, same instance", requestApproval{Person: "agent:bob", At: 300, AgentInst: "enrolled:enr_new"}, true},
		{"enrolled, replaced instance", requestApproval{Person: "agent:bob", At: 300, AgentInst: "enrolled:enr_old"}, false},
		{"enrolled, old record after the enrollment", requestApproval{Person: "agent:bob", At: 300}, true},
		{"enrolled, old record before the enrollment", requestApproval{Person: "agent:bob", At: 100}, false},
		{"config, same key", requestApproval{Person: "agent:cfg", At: 1, AgentInst: cfgInst}, true},
		{"config, another key", requestApproval{Person: "agent:cfg", At: 1, AgentInst: "config:SHA256:other"}, false},
		{"config, old record", requestApproval{Person: "agent:cfg", At: 1}, true},
		{"unknown agent", requestApproval{Person: "agent:gone", At: 1, AgentInst: "enrolled:enr_old"}, false},
		{"worker", requestApproval{Person: "agent:sup/w1", At: 1}, true},
	}
	for _, tc := range cases {
		if got := s.approvalCountsLocked(tc.a); got != tc.want {
			t.Errorf("%s: counts = %v, want %v", tc.name, got, tc.want)
		}
	}

	s.suspendedConfigAgents["cfg"] = &stateSuspension{}
	if s.approvalCountsLocked(requestApproval{Person: "agent:cfg", At: 1, AgentInst: cfgInst}) {
		t.Error("a suspended config agent's approval counts")
	}
}
