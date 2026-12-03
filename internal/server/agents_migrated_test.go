package server_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The tests of the old config-file agents, which were deleted, and what
// became of them. A config agent is migrated into
// an enrolled agent at the first start of 0.4 (same name, same token, same
// labels), and the config key `agents` is refused afterwards.
//
//	old test                                          new test, or why it no longer applies
//	TestLabelsChangeGateAndDocument                   TestLabelsChangeGateAndDocument (here; the 409 line for a
//	                                                  config agent is now "no_change" for a migrated agent)
//	TestLabelsAPIVisibility                           TestLabelsAPIVisibility (here; the migrated agent is editable)
//	TestAgentCancelOnlyBySameIncarnation              TestMigratedAgentCancelOnlyByItself (here; the half about a
//	                                                  new token for the same name no longer applies: an enrolled
//	                                                  agent has no token rotation and a removed name is never reused)
//	TestAgentConfigSuspendStateFile                    TestMigratedAgentSuspensionIsInTheStateFile (here)
//	TestAgentRemoveConfigAgent                         TestMigratedAgentCanBeRemovedAndRenamed (here; the 409
//	                                                  config_agent refusal is gone: the owner removes a migrated agent)
//	TestAgentDisplayNameConfigAgent                    TestMigratedAgentCanBeRemovedAndRenamed (here)
//	TestIdentityApproveRechecksTokenAndName           covered by the enrolled-vs-enrolled token_taken/name_taken
//	                                                  tests of identity_test.go; the config half no longer applies
//	TestIdentityStartupRefusesSharedIdentity          TestEnrolledAgentsSharingATokenStopTheStart (here); the
//	                                                  config-vs-enrolled halves no longer apply (config agents are
//	                                                  refused; the migration refuses a token or a name collision)
//	TestIdentityAgentDecisionApproverKeyChanged       no longer applies: the approver key of an enrolled agent
//	                                                  cannot change (it was a config edit)
//	TestInactiveConfigAgentNeverSeenStartsItsClock        TestMigratedAgentNeverSeenStartsItsClock (here)
//	TestConfigAgentIncarnationFollowsTheCredential    no longer applies: no token rotation for enrolled agents;
//	                                                  the migrated incarnation config:<fp> is kept (migration tests)
//	TestLegacyConfigIncarnationIsMigratedAtStart      no longer applies: the migration writes config:<fp> itself
//	                                                  (model_migration_test.go)
//	TestStandingApprovalDoesNotSurviveATokenChange    no longer applies: no token change; a removed name is retired
//	TestCharterDoesNotSurviveATokenChange             no longer applies: same reason
//	TestLegacyCharterOfAGoneSupervisorIsRevoked       no longer applies: removal revokes charters at once and the
//	                                                  name is retired (agents_test.go TestAgentRemove*, retired names)
//	TestLegacyStandingIsBoundAtStart                  TestMigratedAgentLegacyStandingIsBoundAtStart (here; first half)
//	TestLegacyStandingOfAGoneAgentIsRevoked           no longer applies: same reason as the charter one
//	TestConfigAgentSkipsEnrolledRequests      no longer applies: no config agent that shares a name with an
//	                                                  enrolled one exists
//	TestSuspensionIDLoadedFromOldState                TestSuspensionIDLoadedFromOldState (here; the
//	                                                  suspended_config_agents half is gone)
//	TestConfigAgentRemovedAndReaddedStopsTheServer    done by the retired-names lane (migration path)
//	TestConfigAgentAddedAndRemovedBetweenWritesIsRetired  done by the retired-names lane (migration path)
//	(TestExamplePolicyCompiles moved to model tests.)

func TestLabelsChangeGateAndDocument(t *testing.T) {
	e := labelsEnv(t)
	e.join(t, "worker-a", "worker-a-8", []string{"web"}, false)

	// The document binds the enrollment id, the revision and the new set.
	code, doc := e.fetchDocument(t, e.ownerCookie, "/api/agents/labels-document?name=worker-a&labels=db,ci")
	if code != 200 {
		t.Fatalf("document: %d", code)
	}
	var d map[string]any
	_ = json.Unmarshal(doc, &d)
	if d["action"] != "set_agent_labels" || d["name"] != "worker-a" || d["rev"] != float64(0) ||
		!reflect.DeepEqual(strList(d["labels"]), []string{"ci", "db"}) || !strings.HasPrefix(d["enrollment_id"].(string), "enr_") {
		t.Fatalf("document = %s", doc)
	}

	// An admin and a member are refused (document and change).
	for who, c := range map[string]string{"admin": e.adminCookie, "member": e.memberCookie} {
		code, _ := e.fetchDocument(t, c, "/api/agents/labels-document?name=worker-a&labels=ci")
		if code != 403 {
			t.Errorf("%s document: %d, want 403", who, code)
		}
		key := e.admin
		if who == "member" {
			key = e.member
		}
		if code, out := e.setLabels(t, e.ownerCookie, key, "worker-a", []string{"ci"}); code != 403 {
			t.Errorf("%s passkey over the owner's session: %d %v, want 403", who, code, out)
		}
		code, out, _ := e.sessionPost(t, c, "/api/agents/worker-a/labels", map[string]any{"labels": []string{"ci"}})
		if code != 403 {
			t.Errorf("%s change: %d %v, want 403", who, code, out)
		}
	}
	if got := e.srv.AgentLabelsForTest("worker-a"); !reflect.DeepEqual(got, []string{"web"}) {
		t.Fatalf("labels changed by a refused call: %v", got)
	}

	// A migrated config agent is an enrolled agent now: the owner may change
	// its labels (they came from the config, and are the owner's from now on).
	code, out := e.setLabels(t, e.ownerCookie, e.owner, "assistant", []string{"ci", "web"})
	if code != 409 || out["error"] != "no_change" {
		t.Errorf("migrated agent, same set: %d %v, want 409 no_change", code, out)
	}
	// Unknown agent, bad labels, no change.
	if code, _ := e.setLabels(t, e.ownerCookie, e.owner, "ghost", []string{"x"}); code != 404 {
		t.Errorf("unknown agent: %d, want 404", code)
	}
	if code, _, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/worker-a/labels", map[string]any{"labels": []string{"Bad"}}); code != 400 {
		t.Errorf("bad label: %d, want 400", code)
	}
	if code, out := e.setLabels(t, e.ownerCookie, e.owner, "worker-a", []string{"web"}); code != 409 || out["error"] != "no_change" {
		t.Errorf("same set: %d %v, want 409 no_change", code, out)
	}

	// The owner changes them: audited with the old and the new set.
	code, out = e.setLabels(t, e.ownerCookie, e.owner, "worker-a", []string{"db", "ci"})
	if code != 200 {
		t.Fatalf("owner change: %d %v", code, out)
	}
	det := e.agentDetail(t, "worker-a")
	if !reflect.DeepEqual(strList(det["labels"]), []string{"ci", "db"}) || det["labels_rev"] != float64(1) || det["labels_source"] != "owner" || det["can_edit_labels"] != true {
		t.Fatalf("detail after change: %v", det)
	}
	ev := e.lastAudit(t, "agent_labels_changed", "worker-a")
	if ev == nil || !reflect.DeepEqual(strList(ev["labels"]), []string{"ci", "db"}) || !reflect.DeepEqual(strList(ev["labels_old"]), []string{"web"}) || ev["person"] != "gracie" {
		t.Fatalf("audit = %v", ev)
	}
	// Clearing the labels is written as [] (not left out).
	if code, out := e.setLabels(t, e.ownerCookie, e.owner, "worker-a", nil); code != 200 {
		t.Fatalf("clear: %d %v", code, out)
	}
	ev = e.lastAudit(t, "agent_labels_changed", "worker-a")
	if l, ok := ev["labels"].([]any); !ok || len(l) != 0 {
		t.Fatalf("clear audit labels = %v, want []", ev["labels"])
	}
}

func TestLabelsAPIVisibility(t *testing.T) {
	e := labelsEnv(t)
	_, _, raw := enrollSessionReq(t, e.h, e.ownerCookie, "GET", "/api/agents", nil)
	if !strings.Contains(string(raw), `"labels":["ci","web"]`) {
		t.Fatalf("agent list for an admin lacks the labels: %s", raw)
	}
	_, _, mraw := enrollSessionReq(t, e.h, e.memberCookie, "GET", "/api/agents", nil)
	if strings.Contains(string(mraw), "labels") {
		t.Fatalf("agent list for a member shows labels: %s", mraw)
	}
	det := e.agentDetail(t, "assistant")
	if det["can_edit_labels"] != true {
		t.Fatalf("migrated agent detail: %v", det)
	}
	rules, _ := det["rules"].([]any)
	if len(rules) != 1 || rules[0].(map[string]any)["label"] != "ci" {
		t.Fatalf("rules naming the agent by label: %v", det["rules"])
	}
}

// TestMigratedAgentCancelOnlyByItself: a request is cancelled by the agent
// that made it and by nobody else.
func TestMigratedAgentCancelOnlyByItself(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	e.enrollAgent(t, "helper", "helper-1")
	code, id := e.sshReq(t, "assistant-9")
	if code != 201 {
		t.Fatalf("request: %d", code)
	}
	if code, out := agentCancel(t, e.agentsEnv, "helper-1", id); code != 404 || out["error"] != "not_found" {
		t.Errorf("another agent: %d %v", code, out)
	}
	if code, _ := agentCancel(t, e.agentsEnv, "", id); code != 401 {
		t.Errorf("no token: %d", code)
	}
	if code, _ := agentCancel(t, e.agentsEnv, "assistant-9", "no-such-id"); code != 404 {
		t.Errorf("unknown id: %d", code)
	}
	if s := inboxState(t, e.agentsEnv, id); s["state"] != "pending" {
		t.Fatalf("state after refused cancels: %v", s["state"])
	}
	if n := len(cancelledEvents(t, e.agentsEnv, id)); n != 0 {
		t.Errorf("%d cancelled events for refused cancels", n)
	}
	if code, _ := agentCancel(t, e.agentsEnv, "assistant-9", id); code != 200 {
		t.Errorf("the agent cancels its own request: %d", code)
	}
}

// TestMigratedAgentSuspensionIsInTheStateFile: the suspension of a migrated
// agent is a record of its enrolled entry in the state file.
func TestMigratedAgentSuspensionIsInTheStateFile(t *testing.T) {
	e := setupAgentsServer(t)
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/assistant/suspend", map[string]any{"reason": "test"})
	if code != 200 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	found := false
	for _, ea := range e.stateDoc(t).EnrolledAgents {
		if ea.Name == "assistant" {
			found = true
			if ea.Suspended == nil || ea.Suspended.By != "gracie" || ea.Suspended.Reason != "test" || ea.Suspended.At == 0 {
				t.Errorf("suspension = %+v", ea.Suspended)
			}
		}
	}
	if !found {
		t.Error("the migrated agent is not in the enrolled list of the state file")
	}
}

// TestMigratedAgentCanBeRemovedAndRenamed: a migrated agent is an enrolled
// agent: its display name can be set, and the owner removes it with a
// signature (no config_agent refusal).
func TestMigratedAgentCanBeRemovedAndRenamed(t *testing.T) {
	e := setupAgentsServer(t)
	code, out, _ := e.sessionPut(t, e.ownerCookie, "/api/agents/assistant/display-name", map[string]any{"display_name": "x"})
	if code != 200 || out["display_name"] != "x" {
		t.Errorf("rename a migrated agent: %d %v, want 200", code, out)
	}
	code, doc := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name=assistant&action=remove")
	if code != 200 {
		t.Fatalf("remove document for a migrated agent: %d %s, want 200", code, doc)
	}
	// A member may not remove it.
	if code, _ := e.fetchDocument(t, e.memberCookie, "/api/agents/decision-document?name=assistant&action=remove"); code != 403 {
		t.Errorf("member fetch remove document: %d, want 403", code)
	}
	assertion := signDoc(t, e.owner, doc)
	code, out, _ = e.sessionPost(t, e.ownerCookie, "/api/agents/assistant/remove", assertion)
	if code != 200 || out["status"] != "removed" {
		t.Fatalf("remove: %d %v, want 200 removed", code, out)
	}
	for _, ea := range e.stateDoc(t).EnrolledAgents {
		if ea.Name == "assistant" {
			t.Error("the removed agent is still in the state file")
		}
	}
}

// TestEnrolledAgentsSharingATokenStopTheStart: two enrolled agents with one
// token hash (a state file edited by hand) stop the start.
func TestEnrolledAgentsSharingATokenStopTheStart(t *testing.T) {
	e := setupAgentsServer(t)
	dir := filepath.Dir(e.srv.StateFile())
	e.enrollAgent(t, "helper", "helper-token")
	if _, err := identityRestart(t, dir, nil); err != nil {
		t.Fatalf("restart with a clean state: %v", err)
	}
	st := identityStateMap(t, e.srv)
	list := st["enrolled_agents"].([]any)
	dup := map[string]any{}
	for k, v := range list[len(list)-1].(map[string]any) {
		dup[k] = v
	}
	dup["name"] = "helper2"
	st["enrolled_agents"] = append(list, dup)
	raw, _ := json.Marshal(st)
	if err := os.WriteFile(e.srv.StateFile(), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := identityRestart(t, dir, nil); err == nil || !strings.Contains(err.Error(), "same token") {
		t.Errorf("two enrolled agents share a token: err = %v, want a same-token error", err)
	}
}

// TestMigratedAgentNeverSeenStartsItsClock: a migrated agent that was never
// seen has the migration as its approval time, and that is where its
// inactivity clock starts: the first sweep does not suspend it, and an agent
// unused for 91 days is suspended.
func TestMigratedAgentNeverSeenStartsItsClock(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	base := time.Now().Truncate(time.Second)
	e.srv.SetNow(func() time.Time { return base })
	e.srv.SweepInactiveAgentsForTest()
	if inactiveSuspended(t, e, "assistant") {
		t.Error("the migrated agent was suspended by the first sweep")
	}
	e.srv.SetNow(func() time.Time { return base.Add(91 * inactiveDay) })
	e.srv.SweepInactiveAgentsForTest()
	if !inactiveSuspended(t, e, "assistant") {
		t.Error("the unused migrated agent was not suspended after 91 days")
	}
	code, out := e.agentCall(t, "GET", "/api/agent/pending", "assistant-9")
	if code != 401 || out["error"] != "agent_suspended" {
		t.Errorf("the token of the suspended agent: %d %v, want 401 agent_suspended", code, out)
	}
}

// TestMigratedAgentLegacyStandingIsBoundAtStart: a state file from before
// 0.3.12 has a standing approval without an agent_inst; at start it is bound
// to the incarnation of the agent, so the same agent still has it.
func TestMigratedAgentLegacyStandingIsBoundAtStart(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	code, id := e.sshReq(t, "assistant-9")
	if code != 201 {
		t.Fatalf("request: %d", code)
	}
	incApproveStanding(t, e, id)
	raw, err := os.ReadFile(e.srv.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	i := bytes.Index(raw, []byte(`"standing":[`))
	if i < 0 {
		t.Fatalf("no standing list in the state file: %s", raw)
	}
	re := regexp.MustCompile(`,?"agent_inst":"[^"]*"`)
	first := re.FindIndex(raw[i:])
	if first == nil {
		t.Fatal("the standing has no agent_inst to strip")
	}
	raw = append(append([]byte{}, raw[:i]...), append(append([]byte{}, raw[i:i+first[0]]...), raw[i+first[1]:]...)...)
	if err := os.WriteFile(e.srv.StateFile(), raw, 0600); err != nil {
		t.Fatal(err)
	}
	e2 := navRestart(t, e)
	_, id2 := e2.sshReq(t, "assistant-9")
	if _, out := e2.agentCall(t, "GET", "/api/requests/"+id2, "assistant-9"); out["state"] != "approved" {
		t.Fatalf("the same agent after the migration: %v, want approved by the standing", out["state"])
	}
}

// TestSuspensionIDLoadedFromOldState: suspension records of an old state file
// have no id; the ids are generated at load and written at startup.
func TestSuspensionIDLoadedFromOldState(t *testing.T) {
	e := setupAgentsServer(t)
	e.enrollAgent(t, "helper", "helper-6")
	e.suspend(t, "helper")
	e.suspend(t, "assistant")

	statePath := filepath.Join(e.dir(), "state.json")
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	stripped := 0
	for _, a := range doc["enrolled_agents"].([]any) {
		if s, ok := a.(map[string]any)["suspended"].(map[string]any); ok {
			delete(s, "id")
			stripped++
		}
	}
	if stripped != 2 {
		t.Fatalf("stripped %d ids, want 2 (state: %s)", stripped, raw)
	}
	out, _ := json.Marshal(doc)
	if err := os.WriteFile(statePath, out, 0600); err != nil {
		t.Fatal(err)
	}
	s2 := mustServer(t, filepath.Join(e.dir(), "poc.json"))
	h2 := s2.Routes()
	raw, _ = os.ReadFile(statePath)
	if n := strings.Count(string(raw), `"id":"sus_`); n != 2 {
		t.Fatalf("state file holds %d suspension ids right after startup, want 2: %s", n, raw)
	}
	cookie := signinSoftPasskey(t, &testEnv{srv: s2}, h2, e.owner)
	for _, name := range []string{"helper", "assistant"} {
		code, _, body := enrollSessionReq(t, h2, cookie, "GET", "/api/agents/decision-document?name="+name+"&action=resume", nil)
		if code != 200 || !strings.Contains(string(body), `"suspension_id":"sus_`) {
			t.Fatalf("%s resume document: %d %s", name, code, body)
		}
	}
}

var _ = reflect.DeepEqual
var _ = strings.Contains
