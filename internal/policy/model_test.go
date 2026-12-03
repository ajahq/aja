package policy

import (
	"errors"
	"strings"
	"testing"
)

const mPeople = `roles {
  owners = ["gracie"]
  admins = ["alice"]
}

team "bots" {
  members = ["bob"]
  agents  = ["approver-bot"]
}

team "ops" {
  description = "Operators"
  members     = ["gracie", "alice"]
}

sso "00u1abcd" {
  person = "gracie"
}

governance {
  rules_approvers   = ["ops"]
  targets_approvers = ["ops"]
  people_approvers  = ["ops"]
}
`

const mTargets = `limits {
  ssh_max_ttl = "2h"
  k8s_max_ttl = "1h"
}

ssh_host "web1" {
  address   = "10.0.0.5:22"
  host_keys = ["ssh-ed25519 AAAA"]
  logins    = ["deploy", "readonly"]
}

cluster "prod" {
  api                = "https://10.0.0.1:6443"
  mode               = "operator"
  ca_file            = "prod-ca.crt"
  token_file         = "prod-issuer.token"
  identity_namespace = "aja-system"
  namespace "aja-lab" {
    resource "pods" {
      verbs = ["get", "list"]
    }
  }
}

aws_account "sandbox" {
  id                = "123456789012"
  saml_provider_arn = "arn:aws:iam::123456789012:saml-provider/aja"
  role "deploy" {
    arn               = "arn:aws:iam::123456789012:role/aja-deploy"
    max_ttl           = "30m"
    allowed_actions   = ["s3:*"]
    allowed_resources = ["arn:aws:s3:::site/*"]
  }
}
`

const mRules = `settings {
  reason_pattern = "^[A-Z]+-[0-9]+ "
}

rule "web" {
  agents = ["assistant", "label:ci"]
  ssh {
    hosts      = ["web*"]
    logins     = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops", "role:owner"]
}

rule "pods" {
  k8s {
    cluster    = "prod"
    namespaces = ["aja-lab"]
    resources  = ["pods"]
    verbs      = ["get"]
  }
  max_ttl   = "30m"
  approvers = ["role:admin"]
}
`

func mOpts() ModelOptions {
	return ModelOptions{Agents: []string{"assistant", "approver-bot"}, ApproverAgents: []string{"approver-bot"}, AWSMaxTTL: 3600}
}

func mTexts() ModelTexts { return ModelTexts{People: mPeople, Targets: mTargets, Rules: mRules} }

func mCompile(t *testing.T, tx ModelTexts) (*Model, []TextError) {
	t.Helper()
	return CompileModel(tx, mOpts())
}

func mWant(t *testing.T, tx ModelTexts, text, code string) TextError {
	t.Helper()
	_, errs := mCompile(t, tx)
	for _, e := range errs {
		if e.Text == text && e.Code == code {
			return e
		}
	}
	t.Fatalf("want %s error %q, got %v", text, code, errs)
	return TextError{}
}

func TestModelCompilesTheThreeTexts(t *testing.T) {
	m, errs := mCompile(t, mTexts())
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if len(m.Policy.Groups) != 2 || m.Policy.Roles == nil || len(m.Policy.Rules) != 2 {
		t.Fatalf("policy = %+v", m.Policy)
	}
	if m.Policy.Settings == nil || m.Policy.Settings.PolicyApprovers[0] != "ops" || m.Policy.Settings.ReasonPattern == "" {
		t.Fatalf("settings = %+v", m.Policy.Settings)
	}
	if len(m.People.SSO) != 1 || m.People.SSO[0].Person != "gracie" {
		t.Fatalf("sso = %+v", m.People.SSO)
	}
	if m.Targets.Limits.SSHMaxTTL != 7200 || m.Targets.Limits.K8sMaxTTL != DefaultK8sMaxTTL {
		t.Fatalf("limits = %+v", m.Targets.Limits)
	}
	if m.Ceilings.MaxTTL != 7200 || len(m.Ceilings.AWSAccounts) != 1 || m.Ceilings.AWSAccounts[0].Roles[0].MaxTTL != 1800 {
		t.Fatalf("ceilings = %+v", m.Ceilings)
	}
	// An approve rule asks the owners: the evaluator hands the requirement on.
	res, err := Evaluate(m.Policy, Request{Agent: "assistant", Kind: "ssh", Host: "web1", Login: "deploy", TTLSeconds: 60, Reason: "OPS-1 x"})
	if err != nil || res.Requirements[0].Approvers[1] != "role:owner" {
		t.Fatalf("res = %+v err = %v", res, err)
	}
}

func TestModelTextsFormatRoundTrip(t *testing.T) {
	m, _ := mCompile(t, mTexts())
	p1, t1, r1 := FormatPeople(m.People), FormatTargets(m.Targets), FormatRules(m.Policy)
	m2, errs := mCompile(t, ModelTexts{People: string(p1), Targets: string(t1), Rules: string(r1)})
	if len(errs) > 0 {
		t.Fatalf("%v\n%s\n%s\n%s", errs, p1, t1, r1)
	}
	if string(FormatPeople(m2.People)) != string(p1) || string(FormatTargets(m2.Targets)) != string(t1) || string(FormatRules(m2.Policy)) != string(r1) {
		t.Fatal("format is not a fixed point")
	}
	// The canonical text of the examples above is the text itself.
	if string(p1) != mPeople || string(t1) != mTargets {
		t.Fatalf("example texts are not canonical:\n%s\n%s", p1, t1)
	}
}

func TestModelErrorsNameTextLineAndColumn(t *testing.T) {
	tx := mTexts().With(TextRules, strings.Replace(mRules, `["ops", "role:owner"]`, `["ops", "ghost"]`, 1))
	e := mWant(t, tx, TextRules, "unknown_team")
	if e.Line != 13 || e.Col != 3 {
		t.Fatalf("position = %d:%d, want 13:3 (the approvers attribute)", e.Line, e.Col)
	}
	if got := e.Error(); !strings.HasPrefix(got, "rules:13:3: unknown_team") {
		t.Fatalf("Error() = %q", got)
	}
	// A parse error names its text too.
	_, errs := mCompile(t, mTexts().With(TextTargets, "ssh_host {"))
	if len(errs) != 1 || errs[0].Text != TextTargets || errs[0].Line == 0 {
		t.Fatalf("errs = %v", errs)
	}
}

func TestModelMissingRole(t *testing.T) {
	noRoles := strings.Replace(mPeople, "roles {\n  owners = [\"gracie\"]\n  admins = [\"alice\"]\n}\n\n", "", 1)
	if noRoles == mPeople {
		t.Fatal("test text unchanged")
	}
	mWant(t, mTexts().With(TextPeople, noRoles), TextRules, "unknown_role")
	bad := mTexts().With(TextRules, strings.Replace(mRules, "role:admin", "role:boss", 1))
	mWant(t, bad, TextRules, "unknown_role")
}

func TestModelRuleWiderThanTargets(t *testing.T) {
	cases := []struct {
		name, from, to, code string
	}{
		{"ttl above the ssh limit", `max_ttl   = "1h"`, `max_ttl   = "3h"`, "exceeds_connector"},
		{"host that is not a target", `hosts      = ["web*"]`, `hosts      = ["db1"]`, "exceeds_connector"},
		{"pattern that matches no target", `hosts      = ["web*"]`, `hosts      = ["db*"]`, "matches_nothing"},
		{"login the host does not have", `logins     = ["deploy"]`, `logins     = ["root"]`, "exceeds_connector"},
		{"namespace not in the cluster", `namespaces = ["aja-lab"]`, `namespaces = ["other"]`, "exceeds_connector"},
		{"verb above the ceiling", `verbs      = ["get"]`, `verbs      = ["delete"]`, "exceeds_connector"},
		{"cluster that is not a target", `cluster    = "prod"`, `cluster    = "lab"`, "exceeds_connector"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rules := strings.Replace(mRules, c.from, c.to, 1)
			if rules == mRules {
				t.Fatal("test text unchanged")
			}
			mWant(t, mTexts().With(TextRules, rules), TextRules, c.code)
		})
	}
	// The same rule is fine against a wider Targets text: the check is real.
	wide := strings.Replace(mTargets, `ssh_max_ttl = "2h"`, `ssh_max_ttl = "4h"`, 1)
	rules := strings.Replace(mRules, `max_ttl   = "1h"`, `max_ttl   = "3h"`, 1)
	if _, errs := mCompile(t, ModelTexts{People: mPeople, Targets: wide, Rules: rules}); len(errs) > 0 {
		t.Fatal(errs)
	}
}

func TestModelAWSRuleAgainstRoleCeiling(t *testing.T) {
	aws := `
rule "s3" {
  agents = ["assistant"]
  aws {
    account   = "sandbox"
    role      = "deploy"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::site/*"]
  }
  max_ttl   = "%s"
  approvers = ["ops"]
}
`
	ok := mTexts().With(TextRules, mRules+strings.Replace(aws, "%s", "30m", 1))
	if _, errs := mCompile(t, ok); len(errs) > 0 {
		t.Fatal(errs)
	}
	mWant(t, mTexts().With(TextRules, mRules+strings.Replace(aws, "%s", "45m", 1)), TextRules, "exceeds_connector")
}

func TestModelGroupKeywordIsRefused(t *testing.T) {
	e := mWant(t, mTexts().With(TextPeople, strings.Replace(mPeople, `team "bots"`, `group "bots"`, 1)), TextPeople, "group_renamed")
	if !strings.Contains(e.Msg, "team") || e.Line == 0 {
		t.Fatalf("e = %+v", e)
	}
}

func TestModelGraphDirectionIsSyntax(t *testing.T) {
	// Targets cannot name a person or a team.
	for _, attr := range []string{`approvers = ["ops"]`, `members = ["bob"]`, `owners = ["gracie"]`} {
		tg := strings.Replace(mTargets, `address   = "10.0.0.5:22"`, `address   = "10.0.0.5:22"`+"\n  "+attr, 1)
		mWant(t, mTexts().With(TextTargets, tg), TextTargets, "unknown_item")
	}
	mWant(t, mTexts().With(TextTargets, mTargets+"\nteam \"x\" {\n  members = [\"a\"]\n}\n"), TextTargets, "unknown_item")
	// People cannot name a target or a rule.
	for _, attr := range []string{`hosts = ["web1"]`, `max_ttl = "1h"`, `cluster = "prod"`} {
		pp := strings.Replace(mPeople, `description = "Operators"`, `description = "Operators"`+"\n  "+attr, 1)
		mWant(t, mTexts().With(TextPeople, pp), TextPeople, "unknown_item")
	}
	mWant(t, mTexts().With(TextPeople, mPeople+mTargets[strings.Index(mTargets, "ssh_host"):strings.Index(mTargets, "cluster")]), TextPeople, "unknown_item")
	// Rules cannot define a team or a target.
	mWant(t, mTexts().With(TextRules, mRules+"\nteam \"x\" {\n  members = [\"a\"]\n}\n"), TextRules, "unknown_item")
	mWant(t, mTexts().With(TextRules, mRules+"\nssh_host \"x\" {\n}\n"), TextRules, "unknown_item")
	mWant(t, mTexts().With(TextRules, mRules+"\nroles {\n  owners = [\"a\"]\n}\n"), TextRules, "unknown_item")
}

func TestModelGovernanceChecks(t *testing.T) {
	gov := func(from, to string) ModelTexts {
		s := strings.Replace(mPeople, from, to, 1)
		if s == mPeople {
			t.Fatal("test text unchanged")
		}
		return mTexts().With(TextPeople, s)
	}
	mWant(t, gov(`rules_approvers   = ["ops"]`, `rules_approvers   = ["ghost"]`), TextPeople, "unknown_team")
	mWant(t, gov(`people_approvers  = ["ops"]`, `people_approvers  = ["bots"]`), TextPeople, "agents_cannot_approve_policy")
	mWant(t, gov(`rules_approvers   = ["ops"]`, "rules_approvers   = [\"ops\"]\n  rules_approvals = 3"), TextPeople, "unsatisfiable")
	mWant(t, gov(`targets_approvers = ["ops"]`, "targets_approvers = [\"ops\"]\n  targets_approvals = 0"), TextPeople, "bad_type")
	mWant(t, gov(`people_approvers  = ["ops"]`, "people_approvers  = [\"ops\"]\n  hosts = [\"x\"]"), TextPeople, "unknown_item")
	// rules_approvers is required when the block is there.
	mWant(t, gov(`rules_approvers   = ["ops"]`, ""), TextPeople, "missing")
}

func TestModelGovernanceDefaultsFollowRules(t *testing.T) {
	p := strings.Replace(mPeople, "  targets_approvers = [\"ops\"]\n  people_approvers  = [\"ops\"]\n", "  rules_approvals = 2\n", 1)
	m, errs := mCompile(t, mTexts().With(TextPeople, p))
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	g := m.People.Governance
	if g.TargetsApprovals != 2 || g.PeopleApprovals != 2 || g.TargetsApprovers[0] != "ops" {
		t.Fatalf("governance = %+v", g)
	}
}

func TestModelRoleApproverSatisfiable(t *testing.T) {
	// One owner cannot give 2 approvals.
	r := strings.Replace(mRules, `approvers = ["ops", "role:owner"]`, "approvers = [\"role:owner\"]\n  approvals = 2", 1)
	mWant(t, mTexts().With(TextRules, r), TextRules, "unsatisfiable")
	// role:admin is the admins and the owners: two people.
	r = strings.Replace(mRules, `approvers = ["role:admin"]`, "approvers = [\"role:admin\"]\n  approvals = 2", 1)
	if _, errs := mCompile(t, mTexts().With(TextRules, r)); len(errs) > 0 {
		t.Fatal(errs)
	}
}

func TestModelSSOAndTeamChecks(t *testing.T) {
	mWant(t, mTexts().With(TextPeople, mPeople+"\nsso \"00u1abcd\" {\n  person = \"alice\"\n}\n"), TextPeople, "duplicate_name")
	mWant(t, mTexts().With(TextPeople, mPeople+"\nsso \"x\" {\n  person = \"Alice Smith\"\n}\n"), TextPeople, "bad_name")
	mWant(t, mTexts().With(TextPeople, mPeople+"\nsso \"x\" {\n}\n"), TextPeople, "missing")
	// A team may list agents with an approver key only.
	mWant(t, mTexts().With(TextPeople, strings.Replace(mPeople, `agents  = ["approver-bot"]`, `agents  = ["assistant"]`, 1)), TextPeople, "agent_cannot_approve")
	// An agent never holds a role.
	mWant(t, mTexts().With(TextPeople, strings.Replace(mPeople, `admins = ["alice"]`, `admins = ["assistant"]`, 1)), TextPeople, "agent_cannot_be_admin")
}

func TestModelTargetsChecks(t *testing.T) {
	bad := func(from, to, code string) {
		t.Helper()
		s := strings.Replace(mTargets, from, to, 1)
		if s == mTargets {
			t.Fatal("test text unchanged: " + from)
		}
		mWant(t, mTexts().With(TextTargets, s), TextTargets, code)
	}
	bad(`ca_file            = "prod-ca.crt"`, `ca_file            = "/etc/aja/prod-ca.crt"`, "bad_secret_name")
	bad(`ca_file            = "prod-ca.crt"`, `ca_file            = "../prod-ca.crt"`, "bad_secret_name")
	bad(`ca_file            = "prod-ca.crt"`, `ca_file            = "sub/prod-ca.crt"`, "bad_secret_name")
	bad(`ca_file            = "prod-ca.crt"`, `ca_file            = ".hidden"`, "bad_secret_name")
	bad(`ca_file            = "prod-ca.crt"`, `ca_file            = "a..b"`, "bad_secret_name")
	bad(`ca_file            = "prod-ca.crt"`, `ca_file            = "ca_key/../x"`, "bad_secret_name")
	bad(`ca_file            = "prod-ca.crt"`, `ca_file            = "`+strings.Repeat("a", 65)+`"`, "bad_secret_name")
	bad(`ca_file            = "prod-ca.crt"`, `ca_file            = "back\\slash"`, "bad_secret_name")
	bad(`mode               = "operator"`, `mode               = "magic"`, "bad_type")
	// The insecure option is gone: an http cluster is refused whatever else is written.
	bad(`api                = "https://10.0.0.1:6443"`, "api                = \"http://10.0.0.1:6443\"\n  insecure           = true", "bad_type")
	bad(`api                = "https://10.0.0.1:6443"`, `api                = "ftp://10.0.0.1:6443"`, "bad_type")
	bad(`identity_namespace = "aja-system"`, "identity_namespace = \"aja-system\"\n  insecure = true", "unknown_item")
	bad(`api                = "https://10.0.0.1:6443"`, `api                = "http://10.0.0.1:6443"`, "bad_type")
	bad(`id                = "123456789012"`, `id                = "12"`, "bad_type")
	bad(`max_ttl           = "30m"`, `max_ttl           = "5h"`, "exceeds_connector")
	bad(`allowed_actions   = ["s3:*"]`, ``, "missing")
	bad(`logins    = ["deploy", "readonly"]`, `logins    = []`, "missing")
	bad(`identity_namespace = "aja-system"`, `identity_namespace = "aja-lab"`, "bad_name")
	bad(`ssh_max_ttl = "2h"`, `ssh_max_ttl = "soon"`, "bad_type")
	if _, errs := mCompile(t, mTexts().With(TextTargets, mTargets+"\n"+mTargets[strings.Index(mTargets, "ssh_host"):strings.Index(mTargets, "cluster")])); len(errs) == 0 {
		t.Fatal("a duplicate ssh_host was accepted")
	}
}

func TestModelSecretFileCheckIsPositioned(t *testing.T) {
	o := mOpts()
	o.CheckSecretFile = func(name string) error {
		if name == "prod-issuer.token" {
			return errors.New("secret file prod-issuer.token: no such file")
		}
		return nil
	}
	_, errs := CompileModel(mTexts(), o)
	if len(errs) != 1 || errs[0].Text != TextTargets || errs[0].Code != "secret_file" || errs[0].Line != 16 {
		t.Fatalf("errs = %v", errs)
	}
	// Without a checker the compile is pure.
	if _, errs := CompileModel(mTexts(), mOpts()); len(errs) != 0 {
		t.Fatal(errs)
	}
}

func TestModelRulesNotCheckedWhilePeopleHasErrors(t *testing.T) {
	// Both texts are wrong: only the People error is reported, because the
	// Rules error follows from it.
	tx := mTexts().With(TextPeople, strings.Replace(mPeople, `members     = ["gracie", "alice"]`, `members     = ["Gracie"]`, 1)).
		With(TextRules, strings.Replace(mRules, `"ops", "role:owner"`, `"ghost"`, 1))
	_, errs := mCompile(t, tx)
	if len(errs) == 0 {
		t.Fatal("no errors")
	}
	for _, e := range errs {
		if e.Text == TextRules {
			t.Fatalf("a rules error while people has errors: %v", errs)
		}
	}
}

func TestModelRulesTextCarriesNoSettingsOfPeople(t *testing.T) {
	// two_person lives in governance, not in the Rules settings.
	r := strings.Replace(mRules, `reason_pattern = "^[A-Z]+-[0-9]+ "`, `reason_pattern = "^[A-Z]+-[0-9]+ "`+"\n  two_person = true", 1)
	mWant(t, mTexts().With(TextRules, r), TextRules, "unknown_item")
	r = strings.Replace(mRules, `reason_pattern = "^[A-Z]+-[0-9]+ "`, `policy_approvers = ["ops"]`, 1)
	mWant(t, mTexts().With(TextRules, r), TextRules, "unknown_item")
}

func TestModelTwoPersonFollowsGovernance(t *testing.T) {
	m, _ := mCompile(t, mTexts())
	if !m.Policy.TwoPerson() {
		t.Fatal("two_person defaults to on when there is a roles block")
	}
	off := strings.Replace(mPeople, `people_approvers  = ["ops"]`, "people_approvers  = [\"ops\"]\n  two_person = false", 1)
	m, errs := mCompile(t, mTexts().With(TextPeople, off))
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if m.Policy.TwoPerson() {
		t.Fatal("two_person = false in governance did not reach the policy")
	}
}

func TestApproverSetRoles(t *testing.T) {
	p := &Policy{Roles: &Roles{Owners: []string{"o"}, Admins: []string{"a"}}, Groups: []Group{{Name: "t", Members: []string{"m"}, Agents: []string{"bot"}}}}
	set, ok := ApproverSet(p, []string{"role:admin", "t"})
	if !ok || len(set) != 4 || !set["o"] || !set["a"] || !set["m"] || !set["agent:bot"] {
		t.Fatalf("set = %v ok = %v", set, ok)
	}
	if _, ok := ApproverSet(p, []string{"role:boss"}); ok {
		t.Fatal("an unknown role was accepted")
	}
	if _, ok := ApproverSet(&Policy{}, []string{"role:owner"}); ok {
		t.Fatal("role:owner without roles was accepted")
	}
}
