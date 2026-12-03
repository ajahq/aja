package policy

import (
	"strings"
	"testing"
)

var awsCeil = Ceilings{
	Agents: []string{"deployer", "other"},
	AWSAccounts: []AWSAccountCeiling{
		{Name: "prod", Roles: []AWSRoleCeiling{
			{
				Name:      "deploy",
				Actions:   []string{"s3:*", "cloudfront:CreateInvalidation"},
				Resources: []string{"arn:aws:s3:::example-site/*", "arn:aws:cloudfront::123456789012:distribution/*"},
				MaxTTL:    3600,
			},
			{
				Name:      "regional",
				Actions:   []string{"ec2:Describe*"},
				Resources: []string{"*"},
				Regions:   []string{"eu-west-2", "eu-west-1"},
				MaxTTL:    1800,
			},
		}},
	},
}

const awsHeader = `group "admins" {
  members = ["gracie"]
}
`

const awsRuleText = awsHeader + `
rule "s3-deploy" {
  description = "Deploy static site assets"
  agents      = ["deployer"]
  aws {
    account   = "prod"
    role      = "deploy"
    actions   = ["s3:PutObject", "s3:GetObject", "cloudfront:CreateInvalidation"]
    resources = ["arn:aws:s3:::example-site/*", "arn:aws:cloudfront::123456789012:distribution/*"]
    regions   = ["eu-west-2"]
  }
  max_ttl     = "30m"
  approvers   = ["admins"]
}
`

func awsCompile(t *testing.T, text string, ceil Ceilings) (*Policy, []Error) {
	t.Helper()
	f, perr := Parse([]byte(text))
	if perr != nil {
		t.Fatalf("parse: %v\n%s", perr, text)
	}
	return Compile(f, ceil)
}

func awsRule(body string) string {
	return awsHeader + `
rule "r" {
  agents    = ["deployer"]
  aws {
` + body + `
  }
  max_ttl   = "30m"
  approvers = ["admins"]
}
`
}

func hasCode(errs []Error, code string) bool {
	for _, e := range errs {
		if e.Code == code {
			return true
		}
	}
	return false
}

func TestAWSCompileFormatRoundTrip(t *testing.T) {
	p, errs := awsCompile(t, awsRuleText, awsCeil)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	w := p.Rules[0].AWS
	if w == nil || w.Account != "prod" || w.Role != "deploy" || len(w.Actions) != 3 ||
		len(w.Resources) != 2 || len(w.Regions) != 1 {
		t.Fatalf("AWS = %+v", w)
	}
	out1 := Format(p)
	p2, errs := awsCompile(t, string(out1), awsCeil)
	if len(errs) > 0 {
		t.Fatalf("re-compile: %v\n%s", errs, out1)
	}
	if string(Format(p2)) != string(out1) {
		t.Fatalf("not idempotent:\n%s\n%s", out1, Format(p2))
	}
	if !strings.Contains(string(out1), "aws {") {
		t.Fatalf("no aws block:\n%s", out1)
	}
	// The JSON model path.
	text, merrs := FormatModel(p)
	if len(merrs) > 0 || string(text) != string(out1) {
		t.Fatalf("FormatModel: %v\n%s", merrs, text)
	}
}

func TestAWSRegionsOptional(t *testing.T) {
	_, errs := awsCompile(t, awsRule(`    account = "prod"
    role = "deploy"
    actions = ["s3:GetObject"]
    resources = ["arn:aws:s3:::example-site/*"]`), awsCeil)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
}

func TestAWSDeniedServices(t *testing.T) {
	for _, a := range []string{"sts:AssumeRole", "iam:*", "organizations:ListAccounts", "IAM:CreateUser", "Sts:GetCallerIdentity", "ORGANIZATIONS:*"} {
		_, errs := awsCompile(t, awsRule(`    account = "prod"
    role = "deploy"
    actions = ["`+a+`"]
    resources = ["*"]`), awsCeil)
		if !hasCode(errs, "aws_denied_service") {
			t.Errorf("%s: errs = %v, want aws_denied_service", a, errs)
		}
	}
	// Even with a ceiling that would allow it.
	c := awsCeil
	c.AWSAccounts = []AWSAccountCeiling{{Name: "prod", Roles: []AWSRoleCeiling{{Name: "deploy", Actions: []string{"*"}, Resources: []string{"*"}, MaxTTL: 3600}}}}
	_, errs := awsCompile(t, awsRule(`    account = "prod"
    role = "deploy"
    actions = ["iam:CreateUser"]
    resources = ["*"]`), c)
	if !hasCode(errs, "aws_denied_service") {
		t.Errorf("errs = %v", errs)
	}
}

func TestAWSBadActions(t *testing.T) {
	cases := map[string]string{
		"*:*":           "aws_wildcard_service",
		"s*:Get":        "aws_wildcard_service",
		"*":             "aws_bad_action",
		"s3":            "aws_bad_action",
		"s3:":           "aws_bad_action",
		"S3:GetObject":  "aws_bad_action",
		"s3:Get Object": "aws_bad_action",
		"s3:Get:Object": "aws_bad_action",
	}
	for a, code := range cases {
		_, errs := awsCompile(t, awsRule(`    account = "prod"
    role = "deploy"
    actions = ["`+a+`"]
    resources = ["*"]`), awsCeil)
		if !hasCode(errs, code) {
			t.Errorf("%q: errs = %v, want %s", a, errs, code)
		}
	}
}

func TestAWSBadResourcesAndRegions(t *testing.T) {
	for _, r := range []string{"not-an-arn", "arn:aws:s3", "arn:aws:s3:::", "arn:azure:s3:::x", "arn:aws:S3:::x", "arn:aws:s3:eu:123:x", ""} {
		_, errs := awsCompile(t, awsRule(`    account = "prod"
    role = "deploy"
    actions = ["s3:GetObject"]
    resources = ["`+r+`"]`), awsCeil)
		if !hasCode(errs, "aws_bad_resource") {
			t.Errorf("%q: errs = %v", r, errs)
		}
	}
	for _, r := range []string{"eu_west_2", "europe", "EU-WEST-2", "*"} {
		_, errs := awsCompile(t, awsRule(`    account = "prod"
    role = "deploy"
    actions = ["s3:GetObject"]
    resources = ["*"]
    regions = ["`+r+`"]`), awsCeil)
		if !hasCode(errs, "aws_bad_region") {
			t.Errorf("%q: errs = %v", r, errs)
		}
	}
}

func TestAWSRequiredFields(t *testing.T) {
	_, errs := awsCompile(t, awsRule(`    regions = ["eu-west-2"]`), awsCeil)
	n := 0
	for _, e := range errs {
		if e.Code == "missing" {
			n++
		}
	}
	if n != 4 {
		t.Errorf("missing errors = %d (%v), want 4", n, errs)
	}
	_, errs = awsCompile(t, awsRule(`    account = "Prod X"
    role = "deploy"
    actions = ["s3:Get*"]
    resources = ["*"]`), awsCeil)
	if !hasCode(errs, "bad_name") {
		t.Errorf("errs = %v", errs)
	}
	_, errs = awsCompile(t, awsRule(`    account = "prod"
    role = "deploy"
    actions = ["s3:Get*"]
    resources = ["*"]
    bogus = "x"`), awsCeil)
	if !hasCode(errs, "unknown_item") {
		t.Errorf("errs = %v", errs)
	}
}

func TestAWSExactlyOneConnector(t *testing.T) {
	for _, other := range []string{
		`ssh { hosts = ["web1"]
 logins = ["deploy"] }`,
		`k8s { cluster = "prod"
 namespaces = ["a"]
 resources = ["pods"]
 verbs = ["get"] }`,
	} {
		text := awsHeader + `
rule "r" {
  agents = ["deployer"]
  aws {
    account = "prod"
    role = "deploy"
    actions = ["s3:Get*"]
    resources = ["*"]
  }
  ` + other + `
  max_ttl = "10m"
  approvers = ["admins"]
}
`
		_, errs := awsCompile(t, text, awsCeil)
		if !hasCode(errs, "duplicate") {
			t.Errorf("errs = %v", errs)
		}
	}
	_, errs := awsCompile(t, awsHeader+`
rule "r" {
  max_ttl = "10m"
  approvers = ["admins"]
}
`, awsCeil)
	if !hasCode(errs, "missing") {
		t.Errorf("errs = %v", errs)
	}
	m := formModelFixture()
	m.Rules[0].AWS = &AWSPolicy{Account: "prod"}
	if _, errs := FormatModel(m); len(errs) != 1 || errs[0].Code != "duplicate" {
		t.Errorf("FormatModel: %v", errs)
	}
}

func TestAWSCeilings(t *testing.T) {
	good := `    account = "prod"
    role = "deploy"
    actions = ["s3:GetObject"]
    resources = ["arn:aws:s3:::example-site/*"]`
	if _, errs := awsCompile(t, awsRule(good), awsCeil); len(errs) > 0 {
		t.Fatal(errs)
	}
	// No AWS config: the rule does not compile.
	if _, errs := awsCompile(t, awsRule(good), Ceilings{Agents: []string{"deployer"}}); !hasCode(errs, "exceeds_connector") {
		t.Errorf("no config: %v", errs)
	}
	cases := map[string]string{
		"unknown account": strings.Replace(good, `"prod"`, `"staging"`, 1),
		"unknown role":    strings.Replace(good, `"deploy"`, `"admin"`, 1),
		"action":          strings.Replace(good, `s3:GetObject`, `ec2:RunInstances`, 1),
		"resource":        strings.Replace(good, `arn:aws:s3:::example-site/*`, `arn:aws:s3:::other/*`, 1),
		"broader action":  strings.Replace(good, `s3:GetObject`, `*`, 1),
		"star resource":   strings.Replace(good, `"arn:aws:s3:::example-site/*"`, `"*"`, 1),
	}
	for name, body := range cases {
		if _, errs := awsCompile(t, awsRule(body), awsCeil); !hasCode(errs, "exceeds_connector") && !hasCode(errs, "aws_bad_action") {
			t.Errorf("%s: errs = %v", name, errs)
		}
	}
	// Narrower than the ceiling pattern is fine.
	if _, errs := awsCompile(t, awsRule(strings.Replace(good, `arn:aws:s3:::example-site/*`, `arn:aws:s3:::example-site/assets/*`, 1)), awsCeil); len(errs) > 0 {
		t.Error(errs)
	}
	// Regions: the ceiling lists regions, so the rule must too.
	reg := `    account = "prod"
    role = "regional"
    actions = ["ec2:DescribeInstances"]
    resources = ["*"]`
	if _, errs := awsCompile(t, awsRule(reg), awsCeil); !hasCode(errs, "exceeds_connector") {
		t.Errorf("regions required: %v", errs)
	}
	if _, errs := awsCompile(t, awsRule(reg+"\n    regions = [\"us-east-1\"]"), awsCeil); !hasCode(errs, "exceeds_connector") {
		t.Errorf("region outside: %v", errs)
	}
	if _, errs := awsCompile(t, awsRule(reg+"\n    regions = [\"eu-west-1\"]"), awsCeil); len(errs) > 0 {
		t.Errorf("region inside: %v", errs)
	}
	// max_ttl is checked against the role's ceiling (1800s here).
	long := strings.Replace(awsRule(reg+"\n    regions = [\"eu-west-1\"]"), `"30m"`, `"1h"`, 1)
	if _, errs := awsCompile(t, long, awsCeil); !hasCode(errs, "exceeds_connector") {
		t.Errorf("ttl: %v", errs)
	}
}

func TestAWSNoAllowRules(t *testing.T) {
	text := awsHeader + `
rule "r" {
  decision = "allow"
  agents = ["deployer"]
  aws {
    account = "prod"
    role = "deploy"
    actions = ["s3:GetObject"]
    resources = ["*"]
  }
  max_ttl = "10m"
}
`
	if _, errs := awsCompile(t, text, awsCeil); !hasCode(errs, "too_broad") {
		t.Errorf("errs = %v", errs)
	}
}

func TestAWSDenyRuleCompilesWithoutCeilings(t *testing.T) {
	text := awsHeader + `
rule "no-iam" {
  decision = "deny"
  aws {
    actions = ["iam:*", "s3:DeleteBucket"]
  }
}
`
	p, errs := awsCompile(t, text, Ceilings{})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	out := Format(p)
	p2, errs := awsCompile(t, string(out), Ceilings{})
	if len(errs) > 0 || string(Format(p2)) != string(out) {
		t.Fatalf("%v\n%s", errs, out)
	}
}

func awsPolicy(t *testing.T) *Policy {
	t.Helper()
	p, errs := awsCompile(t, awsRuleText+`
rule "no-delete" {
  decision = "deny"
  agents = ["deployer"]
  aws {
    account = "prod"
    actions = ["s3:Delete*"]
    resources = ["arn:aws:s3:::example-site/*"]
  }
}
`, awsCeil)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	return p
}

func awsReq() Request {
	return Request{
		Agent: "deployer", Kind: "aws", Account: "prod", Role: "deploy",
		Actions:    []string{"s3:PutObject", "s3:GetObject"},
		Resources:  []string{"arn:aws:s3:::example-site/index.html"},
		Regions:    []string{"eu-west-2"},
		TTLSeconds: 600,
	}
}

func TestAWSEvaluate(t *testing.T) {
	p := awsPolicy(t)
	if res, err := Evaluate(p, awsReq()); err != nil || res.Decision != "approve" || len(res.Requirements) != 1 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	cases := []struct {
		name string
		mod  func(*Request)
		code string
	}{
		{"partial action coverage", func(r *Request) { r.Actions = append(r.Actions, "s3:ListBucket") }, ErrNoMatch},
		{"wildcard request wider than rule", func(r *Request) { r.Actions = []string{"s3:Get*"} }, ErrNoMatch},
		{"partial resource coverage", func(r *Request) { r.Resources = append(r.Resources, "arn:aws:s3:::other/x") }, ErrNoMatch},
		{"resource wildcard wider", func(r *Request) { r.Resources = []string{"*"} }, ErrNoMatch},
		{"resource wildcard narrower ok", func(r *Request) { r.Resources = []string{"arn:aws:s3:::example-site/a/*"} }, ""},
		{"region outside", func(r *Request) { r.Regions = []string{"us-east-1"} }, ErrNoMatch},
		{"regions subset", func(r *Request) { r.Regions = []string{"eu-west-2", "eu-west-2"} }, ""},
		{"no region named", func(r *Request) { r.Regions = nil }, ErrNoMatch},
		{"wrong account", func(r *Request) { r.Account = "dev" }, ErrNoMatch},
		{"wrong role", func(r *Request) { r.Role = "admin" }, ErrNoMatch},
		{"wrong agent", func(r *Request) { r.Agent = "other" }, ErrNoMatch},
		{"ttl too long", func(r *Request) { r.TTLSeconds = 3600 }, ErrBadTTL},
		{"ttl at limit", func(r *Request) { r.TTLSeconds = 1800 }, ""},
		{"case-insensitive action", func(r *Request) { r.Actions = []string{"S3:putobject"} }, ""},
		{"denied service", func(r *Request) { r.Actions = []string{"iam:CreateUser"} }, ErrBadRequest},
		{"sts", func(r *Request) { r.Actions = []string{"STS:AssumeRole"} }, ErrBadRequest},
		{"no actions", func(r *Request) { r.Actions = nil }, ErrBadRequest},
		{"no resources", func(r *Request) { r.Resources = nil }, ErrBadRequest},
		{"no account", func(r *Request) { r.Account = "" }, ErrBadRequest},
		{"deny rule overlap", func(r *Request) { r.Actions = []string{"s3:DeleteObject"} }, ErrDenied},
		{"deny rule overlap via wildcard", func(r *Request) { r.Actions = []string{"s3:*"} }, ErrDenied},
		{"deny other resource", func(r *Request) {
			r.Actions = []string{"s3:DeleteObject"}
			r.Resources = []string{"arn:aws:s3:::other/x"}
		}, ErrNoMatch},
	}
	for _, c := range cases {
		req := awsReq()
		c.mod(&req)
		_, err := Evaluate(p, req)
		got := ""
		if err != nil {
			got = err.(*EvaluationError).Code
		}
		if got != c.code {
			t.Errorf("%s: got %q, want %q", c.name, got, c.code)
		}
	}
}

func TestAWSExplain(t *testing.T) {
	p := awsPolicy(t)
	e := ExplainAWS(p, awsReq())
	if !e.Matched || e.Denied || e.MaxTTLSeconds != 1800 {
		t.Errorf("%+v", e)
	}
	req := awsReq()
	req.Actions = []string{"s3:DeleteObject"}
	if e := ExplainAWS(p, req); !e.Denied {
		t.Errorf("%+v", e)
	}
	sum := Summary(p)
	want := "deployer may request AWS access to prod/deploy for s3:PutObject, s3:GetObject, cloudfront:CreateInvalidation on arn:aws:s3:::example-site/*, arn:aws:cloudfront::123456789012:distribution/* in eu-west-2, for up to 30 min. Needs 1 approval from admins."
	found := false
	for _, s := range sum {
		if s == want {
			found = true
		}
	}
	if !found {
		t.Errorf("summary = %q\nwant %q", sum, want)
	}
	last := sum[len(sum)-1]
	if !strings.HasPrefix(last, "Never allowed: AWS on prod actions s3:Delete*") {
		t.Errorf("deny sentence = %q", last)
	}
}

func TestAWSOverlapAndCover(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"s3:Get*", "s3:*Object", true},
		{"s3:Get*", "s3:Put*", false},
		{"*", "x", true},
		{"a*c", "ab*", true},
		{"a*c", "b*", false},
		{"abc", "abc", true},
		{"abc", "abd", false},
	} {
		if got := awsOverlap(c.a, c.b, false); got != c.want {
			t.Errorf("overlap(%q,%q) = %v", c.a, c.b, got)
		}
	}
}

func TestAWSOwnerSameRule(t *testing.T) {
	a := Rule{Name: "r", AWS: &AWSPolicy{Account: "prod", Actions: []string{"s3:Get*"}}}
	b := Rule{Name: "r", AWS: &AWSPolicy{Account: "prod", Actions: []string{"s3:Get*", "s3:Put*"}}}
	if sameRule(a, b) || sameScope(a, b) {
		t.Error("rules with different aws actions compare equal")
	}
	if sameRule(a, Rule{Name: "r"}) || sameScope(a, Rule{}) {
		t.Error("aws rule equals a rule without one")
	}
	if !sameRule(a, a) {
		t.Error("a rule differs from itself")
	}
}
