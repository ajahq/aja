package policy

import (
	"fmt"
	"strings"
	"testing"
)

// The equivalence test of 0.4: the policy of one 0.3.24 file plus the
// ceilings of the 0.3.24 config, and the three 0.4 texts the migration
// writes for them, must give the same answer to every request.

// equivLegacyPolicy is a 0.3.24 policy with every kind of rule.
const equivLegacyPolicy = `group "ops" {
  description = "Operators"
  members     = ["gracie", "alice"]
}

group "bots" {
  members = ["bob"]
  agents  = ["approver-bot"]
}

roles {
  owners = ["gracie"]
  admins = ["alice"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
  approval_window  = "15m"
  reason_pattern   = "^[A-Z]+-[0-9]+ "
  reason_hint      = "Start the reason with a ticket, like OPS-12 restart."
}

rule "no-root" {
  decision = "deny"
  agents   = ["*"]
  ssh {
    logins = ["root"]
  }
}

rule "no-kube-system" {
  decision = "deny"
  k8s {
    cluster    = "prod"
    namespaces = ["kube-system"]
    resources  = ["secrets"]
    verbs      = ["get"]
  }
}

rule "web-read" {
  decision = "allow"
  agents   = ["label:ci"]
  ssh {
    hosts    = ["web*"]
    logins   = ["readonly"]
    commands = ["uptime", "df -h"]
  }
  max_ttl = "10m"
  notify  = false
}

rule "web-deploy" {
  agents = ["assistant", "assistant/*"]
  ssh {
    hosts      = ["web*"]
    logins     = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}

rule "db-admin" {
  agents      = ["label:prod", "worker"]
  description = "Database work"
  reason_pattern = "^DB-[0-9]+"
  ssh {
    hosts  = ["db1"]
    logins = ["deploy", "readonly"]
  }
  max_ttl   = "30m"
  approvers = ["ops", "bots"]
  approvals = 2
}

rule "lab-pods" {
  agents = ["*"]
  k8s {
    cluster    = "prod"
    namespaces = ["aja-lab"]
    resources  = ["pods"]
    verbs      = ["get", "list", "delete", "watch"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
}

rule "lab-read" {
  decision = "allow"
  agents   = ["ci-1"]
  k8s {
    cluster    = "prod"
    namespaces = ["aja-lab"]
    resources  = ["pods"]
    verbs      = ["get", "list"]
  }
  max_ttl = "15m"
}

rule "sandbox-s3" {
  agents = ["assistant"]
  aws {
    account   = "sandbox"
    role      = "deploy"
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["arn:aws:s3:::example-site/*"]
    regions   = ["eu-west-2"]
  }
  max_ttl   = "30m"
  approvers = ["ops"]
}
`

func equivCeilings() Ceilings {
	return Ceilings{
		Agents:         []string{"approver-bot", "assistant", "ci-1", "worker"},
		ApproverAgents: []string{"approver-bot"},
		Hosts: []HostCeiling{
			{Name: "db1", Logins: []string{"deploy", "readonly"}},
			{Name: "web1", Logins: []string{"deploy", "readonly", "root"}},
			{Name: "web2", Logins: []string{"deploy", "readonly"}},
		},
		Clusters: []ClusterCeiling{{Name: "prod", Namespaces: []NSCeiling{
			{Name: "aja-lab", Resources: map[string][]string{
				"pods":             {"get", "list", "delete", "watch"},
				"pods/log":         {"get"},
				"deployments.apps": {"get", "list", "patch"},
			}},
			{Name: "kube-system", Resources: map[string][]string{"secrets": {"get", "list"}}},
		}}},
		AWSAccounts: []AWSAccountCeiling{{Name: "sandbox", Roles: []AWSRoleCeiling{
			{Name: "deploy", Actions: []string{"s3:*"}, Resources: []string{"arn:aws:s3:::example-site/*"}, MaxTTL: 3600},
		}}},
		MaxTTL:    7200,
		K8sMaxTTL: 3600,
	}
}

// equivTargets is the Targets document of the same config.
func equivTargets() *TargetsDoc {
	return &TargetsDoc{
		Hosts: []SSHHostTarget{
			{Name: "db1", Address: "10.0.0.9:22", HostKeys: []string{"ssh-ed25519 AAAAdb1"}, Logins: []string{"readonly", "deploy"}},
			{Name: "web1", Address: "10.0.0.5:22", HostKeys: []string{"ssh-ed25519 AAAAweb1"}, Logins: []string{"deploy", "readonly", "root"}},
			{Name: "web2", Address: "10.0.0.6:22", HostKeys: []string{"ssh-ed25519 AAAAweb2"}, Logins: []string{"deploy", "readonly"}},
		},
		Clusters: []K8sClusterTarget{{
			Name: "prod", API: "https://10.0.0.1:6443", Mode: "operator", CAFile: "prod-ca.crt", TokenFile: "prod-issuer.token",
			IdentityNamespace: "aja-system",
			Namespaces: []K8sNamespaceTarget{
				{Name: "aja-lab", Resources: []K8sResourceTarget{
					{Name: "pods", Verbs: []string{"get", "list", "delete", "watch"}},
					{Name: "pods/log", Verbs: []string{"get"}},
					{Name: "deployments.apps", Verbs: []string{"get", "list", "patch"}},
				}},
				{Name: "kube-system", Resources: []K8sResourceTarget{{Name: "secrets", Verbs: []string{"get", "list"}}}},
			},
		}},
		Accounts: []AWSAccountTarget{{
			Name: "sandbox", ID: "123456789012", SAMLProviderARN: "arn:aws:iam::123456789012:saml-provider/aja",
			Roles: []AWSRoleTarget{{
				Name: "deploy", ARN: "arn:aws:iam::123456789012:role/aja-deploy",
				AllowedActions: []string{"s3:*"}, AllowedResources: []string{"arn:aws:s3:::example-site/*"},
			}},
		}},
		Limits: Limits{SSHMaxTTL: 7200, K8sMaxTTL: 3600},
	}
}

func equivOptions() ModelOptions {
	return ModelOptions{
		Agents:         []string{"approver-bot", "assistant", "ci-1", "worker"},
		ApproverAgents: []string{"approver-bot"},
		AWSMaxTTL:      3600,
	}
}

func equivBoth(t *testing.T) (old *Policy, oldCeil Ceilings, m *Model, texts ModelTexts) {
	t.Helper()
	oldCeil = equivCeilings()
	f, perr := Parse([]byte(equivLegacyPolicy))
	if perr != nil {
		t.Fatal(perr)
	}
	var errs []Error
	old, errs = Compile(f, oldCeil)
	if len(errs) > 0 {
		t.Fatalf("legacy compile: %v", errs)
	}
	texts = SplitLegacy(old, nil, equivTargets())
	var merrs []TextError
	m, merrs = CompileModel(texts, equivOptions())
	if len(merrs) > 0 {
		t.Fatalf("model compile: %v\n--people--\n%s\n--targets--\n%s\n--rules--\n%s", merrs, texts.People, texts.Targets, texts.Rules)
	}
	return
}

func TestModelEquivalentPolicyAndCeilings(t *testing.T) {
	old, oldCeil, m, _ := equivBoth(t)
	if err := EquivalentPolicies(old, m.Policy); err != nil {
		t.Fatal(err)
	}
	if !EquivalentCeilings(oldCeil, m.Ceilings) {
		t.Fatalf("ceilings differ:\n old %+v\n new %+v", oldCeil, m.Ceilings)
	}
}

// evalLine renders the answer of Evaluate on one request, so two policies
// compare with a string.
func evalLine(p *Policy, req Request) string {
	res, err := Evaluate(p, req)
	if err != nil {
		return "error " + err.Error()
	}
	var reqs []string
	for _, r := range res.Requirements {
		reqs = append(reqs, fmt.Sprintf("%s:%v:%d", r.Rule, r.Approvers, r.Approvals))
	}
	return fmt.Sprintf("%s rule=%s %s", res.Decision, res.Rule, strings.Join(reqs, ","))
}

func TestModelEvaluatesLikeTheSingleFile(t *testing.T) {
	old, _, m, _ := equivBoth(t)

	agents := []struct {
		name   string
		labels []string
	}{
		{"assistant", nil}, {"assistant", []string{"ci"}}, {"assistant/w1", []string{"ci"}},
		{"worker", []string{"prod"}}, {"ci-1", []string{"ci", "prod"}}, {"ci-1", nil},
		{"approver-bot", nil}, {"stranger", []string{"prod"}},
	}
	reasons := []string{"", "OPS-12 restart nginx", "DB-4 vacuum", "no ticket here"}
	ttls := []int{60, 600, 900, 1800, 3600, 7200}
	n, kinds := 0, map[string]int{}

	check := func(req Request) {
		t.Helper()
		a, b := evalLine(old, req), evalLine(m.Policy, req)
		if a != b {
			t.Fatalf("request %+v\n old: %s\n new: %s", req, a, b)
		}
		n++
		kinds[strings.SplitN(a, " ", 2)[0]]++
	}

	for _, ag := range agents {
		for _, reason := range reasons {
			for _, ttl := range ttls {
				for _, host := range []string{"web1", "web2", "db1", "nope"} {
					for _, login := range []string{"deploy", "readonly", "root", "x"} {
						for _, cmd := range []string{"", "uptime", "df -h", "sudo ls"} {
							check(Request{Agent: ag.name, Labels: ag.labels, Kind: "ssh", Host: host, Login: login,
								Command: cmd, HasCommand: cmd != "", TTLSeconds: ttl, Reason: reason})
						}
					}
				}
				for _, cluster := range []string{"prod", "lab"} {
					for _, ns := range []string{"aja-lab", "kube-system", "default"} {
						for _, rules := range [][]K8sRule{
							{{Resource: "pods", Verbs: []string{"get", "list"}}},
							{{Resource: "pods", Verbs: []string{"delete"}}, {Resource: "pods/log", Verbs: []string{"get"}}},
							{{Resource: "secrets", Verbs: []string{"get"}}},
							{{Resource: "deployments.apps", Verbs: []string{"patch"}, Names: []string{"web"}}},
						} {
							check(Request{Agent: ag.name, Labels: ag.labels, Kind: "k8s", Cluster: cluster, Namespace: ns,
								Rules: rules, TTLSeconds: ttl, Reason: reason})
						}
					}
				}
				for _, acct := range []string{"sandbox", "prod"} {
					for _, role := range []string{"deploy", "other"} {
						for _, act := range [][]string{{"s3:GetObject"}, {"s3:GetObject", "s3:PutObject"}, {"iam:ListUsers"}} {
							check(Request{Agent: ag.name, Labels: ag.labels, Kind: "aws", Account: acct, Role: role,
								Actions: act, Resources: []string{"arn:aws:s3:::example-site/index.html"},
								Regions: []string{"eu-west-2"}, TTLSeconds: ttl, Reason: reason})
						}
					}
				}
			}
		}
	}
	t.Logf("%d requests compared; decisions: %v", n, kinds)
	// The matrix has to reach every kind of answer, or it proves little.
	for _, want := range []string{"approve", "allow", "error"} {
		if kinds[want] == 0 {
			t.Fatalf("the matrix never produced %q: %v", want, kinds)
		}
	}
	if kinds["error"] == n {
		t.Fatal("every request was an error")
	}
}

// The equivalence test has to fail when the model changes a decision: a
// migrated Rules text with one rule altered gives another answer.
func TestModelEquivalenceDetectsADifference(t *testing.T) {
	old, _, _, texts := equivBoth(t)
	altered := texts.With(TextRules, strings.Replace(texts.Rules, `["readonly"]`, `["deploy"]`, 1))
	if altered.Rules == texts.Rules {
		t.Fatal("the test text did not change")
	}
	m2, errs := CompileModel(altered, equivOptions())
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if EquivalentPolicies(old, m2.Policy) == nil {
		t.Fatal("EquivalentPolicies did not see the changed rule")
	}
	req := Request{Agent: "ci-1", Labels: []string{"ci"}, Kind: "ssh", Host: "web1", Login: "readonly", Command: "uptime", HasCommand: true, TTLSeconds: 300}
	if evalLine(old, req) == evalLine(m2.Policy, req) {
		t.Fatal("the changed rule gave the same answer")
	}
}

func TestMigratedTextsAreCanonical(t *testing.T) {
	_, _, m, texts := equivBoth(t)
	// Format(Parse(Format(x))) is the same bytes for all three texts.
	if got := string(FormatPeople(m.People)); got != texts.People {
		t.Fatalf("people not canonical:\n%s\n---\n%s", texts.People, got)
	}
	if got := string(FormatTargets(m.Targets)); got != texts.Targets {
		t.Fatalf("targets not canonical:\n%s\n---\n%s", texts.Targets, got)
	}
	if got := string(FormatRules(m.Policy)); got != texts.Rules {
		t.Fatalf("rules not canonical:\n%s\n---\n%s", texts.Rules, got)
	}
}
