package server_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Tests for the config-agent suspension persistence: the suspension
// of a config agent is stored in the state file (it survives a restart), and
// a suspended config agent can be resumed by the owner (passkey over the
// canonical resume document).

// agentsCfgFile writes the test config (agents "assistant" and "sup")
// with the state file at dir/state.json and returns the path.
func agentsCfgFile(t *testing.T, dir string) string {
	t.Helper()

	if err := writeOpenSSHKeyToDir(t, dir); err != nil {
		t.Fatal(err)
	}
	supKeyPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	supKeyLine := string(ssh.MarshalAuthorizedKey(sshPubKey(t, supKeyPub)))

	hostKeyLine := newHostKeyLine(t)

	cfg := podCfg(dir, map[string]any{
		"assistant": map[string]any{"token_sha256": sha256Hex("assistant-6")},
		"sup": map[string]any{
			"token_sha256": sha256Hex("sup-6"),
			"approver_key": supKeyLine,
		},
	}, []string{hostKeyLine}, []string{"deploy"})
	addPolicyConfig(t, cfg, dir, "", agentsPolicyText)
	cfgRaw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "poc.json")
	if err := os.WriteFile(cfgPath, cfgRaw, 0600); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

// TestAgentConfigSuspendSurvivesRestart: a config agent's suspension stored
// in the state file is still in force after a restart: its token is refused
// with 401 agent_suspended again.
func TestAgentConfigSuspendSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	cfgPath := agentsCfgFile(t, dir)
	s := mustServer(t, cfgPath)
	h := s.Routes()

	te := &testEnv{srv: s, regToken: s.RegistrationToken()}
	owner := registerSoftPasskey(t, te, h, "agt6-restart-owner_-")
	ownerCookie := signinSoftPasskey(t, te, h, owner)

	code, out, _ := enrollSessionReq(t, h, ownerCookie, "POST", "/api/agents/assistant/suspend", map[string]any{"reason": "test"})
	if code != 200 {
		t.Fatalf("suspend: %d %v", code, out)
	}

	// Restart the server from the same config and state file (sessions are
	// in memory, so the owner signs in again).
	s2 := mustServer(t, cfgPath)
	h2 := s2.Routes()
	// The passkey file is shared, so the owner signs in with the same
	// credential (the registration endpoint is closed once a passkey
	// exists).
	te2 := &testEnv{srv: s2, regToken: s2.RegistrationToken()}
	ownerCookie2 := signinSoftPasskey(t, te2, h2, owner)
	code, out = agentCallSimple(t, h2, "POST", "/api/requests", "assistant-6")
	if code != 401 || out["error"] != "agent_suspended" {
		t.Fatalf("after restart, suspended token: %d %v, want 401 agent_suspended", code, out)
	}
	// The detail shows the suspension (reason, by, at).
	code, out, _ = enrollSessionReq(t, h2, ownerCookie2, "GET", "/api/agents/assistant", nil)
	if code != 200 {
		t.Fatalf("detail: %d %v", code, out)
	}
	st, _ := out["status"].(map[string]any)
	if st == nil || st["state"] != "suspended" || st["reason"] != "test" || st["by"] != "gracie" {
		t.Errorf("detail status = %v, want suspended/test/gracie", st)
	}
}

// TestAgentResumeConfigAgent: a suspended config agent can be resumed by the
// owner (passkey over the canonical resume document), like an enrolled
// agent; afterwards its token works again.
func TestAgentResumeConfigAgent(t *testing.T) {
	e := setupAgentsServer(t)
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/assistant/suspend", map[string]any{"reason": "test"})
	if code != 200 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	code, out = e.agentCall(t, "POST", "/api/requests", "assistant-6")
	if code != 401 || out["error"] != "agent_suspended" {
		t.Fatalf("suspended token: %d %v", code, out)
	}

	// The document endpoint serves the canonical bytes for a config agent
	// too.
	code, doc := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name=assistant&action=resume")
	if code != 200 {
		t.Fatalf("resume document: %d", code)
	}
	var d map[string]any
	if err := json.Unmarshal(doc, &d); err != nil {
		t.Fatalf("resume document: %v", err)
	}
	if d["action"] != "resume_agent" || d["name"] != "assistant" {
		t.Errorf("resume document = %v", d)
	}
	if d["suspended_at"] == nil {
		t.Error("resume document has no suspended_at")
	}

	// The owner signs the document's SHA-256 and resumes.
	assertion := signDoc(t, e.owner, doc)
	code, out, _ = e.sessionPost(t, e.ownerCookie, "/api/agents/assistant/resume", assertion)
	if code != 200 || out["status"] != "active" {
		t.Fatalf("resume: %d %v, want 200 active", code, out)
	}

	// The token works again.
	code, out = e.agentCall(t, "GET", "/api/agent/pending", "assistant-6")
	if code != 200 {
		t.Fatalf("token after resume: %d %v", code, out)
	}

	// The suspension is gone from the state file.
	for _, sc := range e.stateDoc(t).SuspendedConfigAgents {
		if sc.Name == "assistant" {
			t.Error("suspension still in the state file after resume")
		}
	}

	// The audit: agent_resumed.
	found := false
	for _, ev := range e.agentAuditEvents(t, "assistant") {
		if ev.Event == "agent_resumed" {
			found = true
			if strv(ev.Person) != "gracie" {
				t.Errorf("audit person = %q, want gracie", strv(ev.Person))
			}
		}
	}
	if !found {
		t.Error("no agent_resumed audit event for assistant")
	}
}

// TestAgentResumeConfigAgentPasskeyOwnership: a passkey that belongs to a
// different person (the member's passkey, in the owner's session) is
// refused for a config agent's resume too.
func TestAgentResumeConfigAgentPasskeyOwnership(t *testing.T) {
	e := setupAgentsServer(t)
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/assistant/suspend", map[string]any{"reason": "test"})
	if code != 200 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	code, doc := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name=assistant&action=resume")
	if code != 200 {
		t.Fatalf("resume document: %d", code)
	}
	assertion := signDoc(t, e.member, doc)
	code, out, _ = e.sessionPost(t, e.ownerCookie, "/api/agents/assistant/resume", assertion)
	if code != 403 {
		t.Errorf("wrong-person passkey: %d %v, want 403", code, out)
	}
	// Still suspended.
	code, out = e.agentCall(t, "POST", "/api/requests", "assistant-6")
	if code != 401 || out["error"] != "agent_suspended" {
		t.Errorf("still suspended: %d %v", code, out)
	}
}
