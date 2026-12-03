package aws

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/connector"
)

const (
	sessSecret = "sessionSecretReturnedBySTS4321"
	sessToken  = "sessionTokenReturnedBySTS8765"
)

type fakeSTS struct {
	t      *testing.T
	srv    *httptest.Server
	mu     sync.Mutex
	reqs   []*capture
	status int
	body   string // override body; "" means the success body
}

type capture struct {
	header http.Header
	form   url.Values
	raw    string
	host   string
}

const successBody = `<AssumeRoleWithSAMLResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithSAMLResult>
<AssumedRoleUser><AssumedRoleId>AROAX:lease_1</AssumedRoleId><Arn>arn:aws:sts::123456789012:assumed-role/aja-deploy/lease_1</Arn></AssumedRoleUser>
<Credentials><AccessKeyId>ASIASESSION</AccessKeyId><SecretAccessKey>` + sessSecret + `</SecretAccessKey><SessionToken>` + sessToken + `</SessionToken><Expiration>2030-01-01T01:00:00Z</Expiration></Credentials>
</AssumeRoleWithSAMLResult><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></AssumeRoleWithSAMLResponse>`

func newFake(t *testing.T) *fakeSTS {
	f := &fakeSTS{t: t, status: 200}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := new(strings.Builder)
		buf := make([]byte, 4096)
		for {
			n, err := r.Body.Read(buf)
			b.Write(buf[:n])
			if err != nil {
				break
			}
		}
		form, _ := url.ParseQuery(b.String())
		f.mu.Lock()
		f.reqs = append(f.reqs, &capture{header: r.Header.Clone(), form: form, raw: b.String(), host: r.Host})
		status, body := f.status, f.body
		f.mu.Unlock()
		if body == "" {
			body = successBody
		}
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeSTS) last() *capture {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reqs[len(f.reqs)-1]
}

const (
	testEntityID = "https://aja.example.com/aws/saml"
	testProvider = "arn:aws:iam::123456789012:saml-provider/aja"
)

var (
	keysOnce          sync.Once
	keyPEM1, certPEM1 []byte
	keyPEM2, certPEM2 []byte
)

// testKeyPairs generates two RSA keys once per test run (generation is slow).
func testKeyPairs(t *testing.T) {
	t.Helper()
	keysOnce.Do(func() {
		var err error
		now := time.Now()
		if keyPEM1, certPEM1, err = GenerateSAMLKey(testEntityID, now.Add(-time.Hour), now.AddDate(10, 0, 0)); err != nil {
			panic(err)
		}
		if keyPEM2, certPEM2, err = GenerateSAMLKey("other", now.Add(-time.Hour), now.AddDate(10, 0, 0)); err != nil {
			panic(err)
		}
	})
}

// writeKeys writes the PEMs into a fresh directory and returns the paths.
func writeKeys(t *testing.T, keyPEM, certPEM []byte, keyMode os.FileMode) (string, string) {
	t.Helper()
	dir := t.TempDir()
	k, c := filepath.Join(dir, "saml.key"), filepath.Join(dir, "saml.crt")
	if err := os.WriteFile(k, keyPEM, keyMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(k, keyMode); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	return k, c
}

func testSettings(keyPath, certPath, endpoint string) Settings {
	return Settings{
		Region: "eu-west-2", Endpoint: endpoint, MaxTTL: "2h",
		SAML: SAMLSettings{SigningKeyFile: keyPath, CertificateFile: certPath, EntityID: testEntityID},
		Accounts: map[string]Account{"prod": {ID: "123456789012", SAMLProviderARN: testProvider, Roles: map[string]Role{
			"deploy": {
				ARN: "arn:aws:iam::123456789012:role/aja-deploy", MaxTTL: "1h",
				AllowedActions:   []string{"s3:Get*", "s3:PutObject", "ec2:Describe*"},
				AllowedResources: []string{"arn:aws:s3:::example-bucket", "arn:aws:s3:::example-bucket/*"},
			},
			"wild": {
				ARN:              "arn:aws:iam::123456789012:role/aja-wild",
				AllowedActions:   []string{"ec2:Describe*"},
				AllowedResources: []string{"*"},
			},
		}}},
	}
}

func build(t *testing.T, f *fakeSTS, mutate func(*Settings)) (*Connector, string) {
	t.Helper()
	testKeyPairs(t)
	k, cp := writeKeys(t, keyPEM1, certPEM1, 0o600)
	s := testSettings(k, cp, f.srv.URL)
	if mutate != nil {
		mutate(&s)
	}
	raw, _ := json.Marshal(s)
	c, err := NewWithHTTPClient(connector.Config{Settings: raw}, f.srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	return c.(*Connector), k
}

func scope(actions, resources []string, ttl int) connector.Scope {
	return connector.Scope{Kind: connector.KindAWS, TTLSeconds: ttl, AWS: &connector.AWSScope{
		Account: "prod", AccountID: "123456789012", RoleARN: "arn:aws:iam::123456789012:role/aja-deploy", SAMLProviderARN: testProvider,
		Role: "deploy", Actions: actions, Resources: resources, Agent: "assistant",
	}}
}

func okScope() connector.Scope {
	return scope([]string{"s3:PutObject", "s3:GetObject"}, []string{"arn:aws:s3:::example-bucket/releases/*"}, 900)
}

func issue(t *testing.T, c *Connector, sc connector.Scope) (connector.Issued, error) {
	t.Helper()
	p, err := c.Prepare(context.Background(), sc, time.Now())
	if err != nil {
		return connector.Issued{}, err
	}
	return c.Issue(context.Background(), sc, p, connector.Delivery{}, connector.Lease{ID: "lease_1"}, time.Now())
}

func TestIssueEndToEnd(t *testing.T) {
	f := newFake(t)
	c, _ := build(t, f, func(s *Settings) { s.SourceIP = []string{"203.0.113.4/32"} })
	sc := okScope()
	sc.AWS.Regions = []string{"eu-west-2"}
	sc.AWS.Approver = "gracie"
	got, err := issue(t, c, sc)
	if err != nil {
		t.Fatal(err)
	}
	req := f.last()
	// The STS request form: exactly these parameters.
	for k, want := range map[string]string{
		"Action": "AssumeRoleWithSAML", "Version": "2011-06-15",
		"RoleArn": "arn:aws:iam::123456789012:role/aja-deploy", "PrincipalArn": testProvider,
		"DurationSeconds": "900",
	} {
		if req.form.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, req.form.Get(k), want)
		}
	}
	if len(req.form) != 7 {
		t.Errorf("form has %d parameters: %v", len(req.form), req.form)
	}
	wantPolicy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":["arn:aws:s3:::example-bucket/releases/*"],"Condition":{"IpAddress":{"aws:SourceIp":["203.0.113.4/32"]},"StringEquals":{"aws:RequestedRegion":["eu-west-2"]}}}]}`
	if req.form.Get("Policy") != wantPolicy {
		t.Errorf("policy = %s", req.form.Get("Policy"))
	}
	// Unsigned: no Authorization header, no security token, no AWS secret.
	for _, h := range []string{"Authorization", "X-Amz-Security-Token", "X-Amz-Date"} {
		if req.header.Get(h) != "" {
			t.Errorf("header %s is set on an unsigned request", h)
		}
	}
	if req.form.Get("SAMLAssertion") == "" {
		t.Error("no SAMLAssertion")
	}
	// Result.
	if got.Public["access_key_id"] != "ASIASESSION" || got.Public["region"] != "eu-west-2" ||
		got.Public["expiration"] != "2030-01-01T01:00:00Z" ||
		got.Public["assumed_role_arn"] != "arn:aws:sts::123456789012:assumed-role/aja-deploy/lease_1" {
		t.Errorf("public = %v", got.Public)
	}
	var sec map[string]string
	if err := json.Unmarshal(got.Secret, &sec); err != nil || sec["secret_access_key"] != sessSecret || sec["session_token"] != sessToken {
		t.Errorf("secret = %s", got.Secret)
	}
	if !got.NotAfter.Equal(time.Date(2030, 1, 1, 1, 0, 0, 0, time.UTC)) {
		t.Errorf("not after = %v", got.NotAfter)
	}
	vals := strings.Join(c.SecretValues(), "|")
	for _, s := range []string{sessSecret, sessToken} {
		if !strings.Contains(vals, s) {
			t.Errorf("SecretValues lacks %s", s)
		}
	}
	af := c.AuditFields(connector.Lease{Scope: sc, ConnectorData: got.ConnectorData})
	for k, v := range af {
		for _, s := range []string{sessSecret, sessToken} {
			if strings.Contains(v, s) {
				t.Errorf("audit field %s leaks a secret", k)
			}
		}
	}
}

func TestPlanMismatch(t *testing.T) {
	f := newFake(t)
	c, _ := build(t, f, nil)
	sc := okScope()
	p, _ := c.Prepare(context.Background(), sc, time.Now())
	sc.AWS.Actions = []string{"s3:GetObject"}
	_, err := c.Issue(context.Background(), sc, p, connector.Delivery{}, connector.Lease{ID: "lease_1"}, time.Now())
	if Code(err) != CodePlanMismatch {
		t.Fatalf("err = %v", err)
	}
	if len(f.reqs) != 0 {
		t.Fatal("STS was called")
	}
}

func TestApproverNotInPlanDigest(t *testing.T) {
	a, b := okScope(), okScope()
	b.AWS.Approver = "gracie"
	if connector.PlanDigest(a) != connector.PlanDigest(b) {
		t.Fatal("approver changes the plan digest")
	}
	b.AWS.Agent = "other"
	if connector.PlanDigest(a) == connector.PlanDigest(b) {
		t.Fatal("agent must change the plan digest")
	}
}

func TestDenyList(t *testing.T) {
	f := newFake(t)
	c, _ := build(t, f, func(s *Settings) {})
	for _, a := range []string{"iam:CreateUser", "sts:AssumeRole", "*", "iam:*", "*:*", "i*:*", "s*:GetObject", "IAM:CreateUser", "Sts:*", "organizations:ListAccounts", "organizations:*", "*:Get*", "iam*:x"} {
		t.Run(a, func(t *testing.T) {
			sc := scope([]string{"s3:GetObject", a}, []string{"arn:aws:s3:::example-bucket/*"}, 900)
			err := c.Validate(sc)
			if Code(err) != CodeForbidden {
				t.Fatalf("Validate = %v", err)
			}
			if _, err := issue(t, c, sc); Code(err) != CodeForbidden {
				t.Fatalf("issue = %v", err)
			}
		})
	}
	if len(f.reqs) != 0 {
		t.Fatal("STS was called for a denied action")
	}
}

func TestDenyListAlsoRejectedInConfigCeiling(t *testing.T) {
	for _, a := range []string{"iam:*", "*", "s*:Get*", "sts:AssumeRole"} {
		s := testSettings("/x", "/y", "")
		r := s.Accounts["prod"].Roles["deploy"]
		r.AllowedActions = []string{a}
		s.Accounts["prod"].Roles["deploy"] = r
		if err := s.ValidateStatic(); err == nil {
			t.Errorf("ceiling action %q accepted", a)
		}
	}
}

func TestCeiling(t *testing.T) {
	f := newFake(t)
	c, _ := build(t, f, nil)
	res := []string{"arn:aws:s3:::example-bucket/x"}
	cases := []struct {
		name string
		sc   connector.Scope
		ok   bool
	}{
		{"in ceiling", scope([]string{"s3:GetObject", "s3:PutObject"}, res, 900), true},
		{"wildcard inside ceiling pattern", scope([]string{"s3:GetObj*"}, res, 900), true},
		{"wildcard covering ceiling", scope([]string{"s3:*"}, res, 900), false},
		{"action outside", scope([]string{"s3:DeleteObject"}, res, 900), false},
		{"service outside", scope([]string{"ec2:RunInstances"}, res, 900), false},
		{"case-insensitive action", scope([]string{"S3:getobject"}, res, 900), true},
		{"resource outside", scope([]string{"s3:GetObject"}, []string{"arn:aws:s3:::other/*"}, 900), false},
		{"resource star not allowed", scope([]string{"s3:GetObject"}, []string{"*"}, 900), false},
		{"resource wildcard wider than ceiling", scope([]string{"s3:GetObject"}, []string{"arn:aws:s3:::*"}, 900), false},
		{"bad action syntax", scope([]string{"GetObject"}, res, 900), false},
		{"bad resource syntax", scope([]string{"s3:GetObject"}, []string{`arn:aws:s3:::a"b`}, 900), false},
		{"no actions", scope(nil, res, 900), false},
		{"unknown role", func() connector.Scope { s := scope([]string{"s3:GetObject"}, res, 900); s.AWS.Role = "nope"; return s }(), false},
		{"unknown account", func() connector.Scope {
			s := scope([]string{"s3:GetObject"}, res, 900)
			s.AWS.Account = "nope"
			return s
		}(), false},
		{"agent too short", func() connector.Scope { s := scope([]string{"s3:GetObject"}, res, 900); s.AWS.Agent = "a"; return s }(), false},
		{"bad region", func() connector.Scope {
			s := scope([]string{"s3:GetObject"}, res, 900)
			s.AWS.Regions = []string{"*"}
			return s
		}(), false},
	}
	for _, tc := range cases {
		err := c.Validate(tc.sc)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v", tc.name, err)
		}
	}
	// "*" resource where the ceiling allows it.
	sc := scope([]string{"ec2:DescribeInstances"}, []string{"*"}, 900)
	sc.AWS.Role, sc.AWS.RoleARN = "wild", "arn:aws:iam::123456789012:role/aja-wild"
	if err := c.Validate(sc); err != nil {
		t.Errorf("wild role: %v", err)
	}
	if Code(c.Validate(scope(nil, nil, 900))) == "" {
		t.Error("empty scope accepted")
	}
}

func TestCeilingInterface(t *testing.T) {
	f := newFake(t)
	c, _ := build(t, f, nil)
	ce := c.Ceiling()
	if ce.MaxTTLSeconds() != 7200 {
		t.Errorf("max ttl = %d", ce.MaxTTLSeconds())
	}
	tg, ok := ce.Target("prod/deploy")
	if !ok {
		t.Fatal("no target")
	}
	if !ce.Allowed(tg, OpAction, "s3:GetObject") || ce.Allowed(tg, OpAction, "iam:*") || ce.Allowed(tg, OpAction, "s3:*") ||
		!ce.Allowed(tg, OpResource, "arn:aws:s3:::example-bucket/a") || ce.Allowed(tg, OpResource, "*") {
		t.Error("Allowed answers wrong")
	}
	if _, ok := ce.Target("prod/none"); ok {
		t.Error("unknown target")
	}
}

func TestDuration(t *testing.T) {
	f := newFake(t)
	c, _ := build(t, f, nil)
	for _, tc := range []struct {
		ttl int
		ok  bool
	}{{899, false}, {900, true}, {3600, true}, {3601, false}, {0, false}, {-5, false}, {43200, false}} {
		sc := okScope()
		sc.TTLSeconds = tc.ttl
		err := c.Validate(sc)
		if (err == nil) != tc.ok {
			t.Errorf("ttl %d: %v", tc.ttl, err)
		}
		if err != nil && Code(err) != CodeInvalidParams {
			t.Errorf("ttl %d code %s", tc.ttl, Code(err))
		}
	}
	// Role without its own max uses the connector's.
	sc := scope([]string{"ec2:DescribeInstances"}, []string{"*"}, 7200)
	sc.AWS.Role, sc.AWS.RoleARN = "wild", "arn:aws:iam::123456789012:role/aja-wild"
	if err := c.Validate(sc); err != nil {
		t.Error(err)
	}
	sc.TTLSeconds = 7201
	if c.Validate(sc) == nil {
		t.Error("over connector max accepted")
	}
}

func TestPolicySizeLimit(t *testing.T) {
	var acts []string
	for i := 0; i < 32; i++ {
		acts = append(acts, fmt.Sprintf("s3:Get%s%d", strings.Repeat("A", 60), i))
	}
	_, err := BuildSessionPolicy(PolicyInput{Actions: acts, Resources: []string{"*"}})
	if Code(err) != CodeInvalidParams || !strings.Contains(err.Error(), "2048") {
		t.Fatalf("err = %v", err)
	}
	if _, err := BuildSessionPolicy(PolicyInput{Actions: acts[:2], Resources: []string{"*"}}); err != nil {
		t.Fatal(err)
	}
	many := make([]string, 33)
	for i := range many {
		many[i] = fmt.Sprintf("s3:A%d", i)
	}
	if _, err := BuildSessionPolicy(PolicyInput{Actions: many, Resources: []string{"*"}}); err == nil {
		t.Fatal("33 actions accepted")
	}
}

func TestPolicyVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../testdata/vectors/sigv4.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		SessionPolicies []struct {
			Actions, Resources, SourceIP []string `json:"-"`
			A                            []string `json:"actions"`
			R                            []string `json:"resources"`
			S                            []string `json:"source_ip"`
			Policy                       string   `json:"policy"`
		} `json:"session_policies"`
	}
	if err := json.Unmarshal(raw, &v); err != nil || len(v.SessionPolicies) == 0 {
		t.Fatal(err)
	}
	for i, sp := range v.SessionPolicies {
		got, err := BuildSessionPolicy(PolicyInput{Actions: sp.A, Resources: sp.R, SourceIPs: sp.S})
		if err != nil || got != sp.Policy {
			t.Errorf("vector %d: %v\n got %s\nwant %s", i, err, got, sp.Policy)
		}
	}
}

func TestPolicyDeterministic(t *testing.T) {
	p1, err := BuildSessionPolicy(PolicyInput{Actions: []string{"s3:PutObject", "s3:GetObject"}, Resources: []string{"arn:aws:s3:::b", "arn:aws:s3:::a"}, Regions: []string{"us-east-1", "eu-west-2"}})
	if err != nil {
		t.Fatal(err)
	}
	p2, _ := BuildSessionPolicy(PolicyInput{Actions: []string{"s3:GetObject", "s3:PutObject", "s3:GetObject"}, Resources: []string{"arn:aws:s3:::a", "arn:aws:s3:::b"}, Regions: []string{"eu-west-2", "us-east-1"}})
	if p1 != p2 || !json.Valid([]byte(p1)) {
		t.Fatalf("not deterministic or invalid: %s / %s", p1, p2)
	}
}

func TestSTSErrorsAndParsing(t *testing.T) {
	f := newFake(t)
	c, _ := build(t, f, nil)
	set := func(status int, body string) { f.mu.Lock(); f.status, f.body = status, body; f.mu.Unlock() }

	set(403, `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>Not authorized to perform sts:AssumeRoleWithSAML; token `+sessToken+` secret `+sessSecret+`</Message></Error><RequestId>x</RequestId></ErrorResponse>`)
	_, err := issue(t, c, okScope())
	if Code(err) != CodeSTS || !strings.Contains(err.Error(), "AccessDenied") {
		t.Fatalf("err = %v", err)
	}
	// Session secrets seen earlier are redacted from error text.
	c.redact.addIssued(time.Now(), time.Now().Add(time.Hour), sessToken, sessSecret)
	_, err = issue(t, c, okScope())
	for _, s := range []string{sessSecret, sessToken} {
		if strings.Contains(err.Error(), s) {
			t.Fatalf("error leaks secret: %v", err)
		}
	}

	set(500, `<html>boom `+sessSecret+`</html>`)
	_, err = issue(t, c, okScope())
	if Code(err) != CodeSTS || !strings.Contains(err.Error(), "unparseable STS error response") || strings.Contains(err.Error(), sessSecret) {
		t.Fatalf("err = %v", err)
	}

	for _, tc := range []struct{ name, strip, want string }{
		{"AccessKeyId", "<AccessKeyId>ASIASESSION</AccessKeyId>", "missing AccessKeyId"},
		{"SecretAccessKey", "<SecretAccessKey>" + sessSecret + "</SecretAccessKey>", "missing SecretAccessKey"},
		{"SessionToken", "<SessionToken>" + sessToken + "</SessionToken>", "missing SessionToken"},
		{"Expiration", "<Expiration>2030-01-01T01:00:00Z</Expiration>", "missing Expiration"},
		{"AssumedRoleUser", "<Arn>arn:aws:sts::123456789012:assumed-role/aja-deploy/lease_1</Arn>", "missing AssumedRoleUser"},
	} {
		set(200, strings.Replace(successBody, tc.strip, "", 1))
		_, err = issue(t, c, okScope())
		if Code(err) != CodeSTS || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v", tc.name, err)
		}
	}
	set(200, strings.Replace(successBody, "2030-01-01T01:00:00Z", "tomorrow "+sessSecret, 1))
	_, err = issue(t, c, okScope())
	if err == nil || !strings.Contains(err.Error(), "unparseable Expiration") || strings.Contains(err.Error(), sessSecret) {
		t.Errorf("err = %v", err)
	}
	set(200, "not xml")
	if _, err = issue(t, c, okScope()); Code(err) != CodeSTS {
		t.Errorf("err = %v", err)
	}
	set(200, "")
	if _, err = issue(t, c, okScope()); err != nil {
		t.Errorf("recovery: %v", err)
	}
}

func TestNoRedirectAndSizeLimit(t *testing.T) {
	f := newFake(t)
	c, _ := build(t, f, nil)
	f.mu.Lock()
	f.body = strings.Repeat("x", 70<<10)
	f.mu.Unlock()
	if _, err := issue(t, c, okScope()); Code(err) != CodeSTS {
		t.Errorf("oversize: %v", err)
	}
	redir := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.invalid/", http.StatusFound)
	}))
	defer redir.Close()
	cl, _ := NewSTSClient("eu-west-2", redir.URL, redir.Client())
	_, err := cl.AssumeRoleWithSAML(context.Background(), AssumeRoleWithSAMLInput{RoleARN: "r", PrincipalARN: "p", Assertion: "a", DurationSeconds: 900})
	if Code(err) != CodeSTS {
		t.Errorf("redirect: %v", err)
	}
}

func TestSettingsValidation(t *testing.T) {
	testKeyPairs(t)
	k, cp := writeKeys(t, keyPEM1, certPEM1, 0o600)
	good := func() Settings { return testSettings(k, cp, "") }
	if err := (func() error { s := good(); return s.Validate() })(); err != nil {
		t.Fatal(err)
	}
	mut := map[string]func(*Settings){
		"bad region":      func(s *Settings) { s.Region = "mars" },
		"http endpoint":   func(s *Settings) { s.Endpoint = "http://sts.example.com" },
		"endpoint path":   func(s *Settings) { s.Endpoint = "https://sts.example.com/x" },
		"no key file":     func(s *Settings) { s.SAML.SigningKeyFile = "" },
		"no cert file":    func(s *Settings) { s.SAML.CertificateFile = "" },
		"missing key":     func(s *Settings) { s.SAML.SigningKeyFile = k + ".nope" },
		"missing cert":    func(s *Settings) { s.SAML.CertificateFile = cp + ".nope" },
		"no entity id":    func(s *Settings) { s.SAML.EntityID = "" },
		"entity id space": func(s *Settings) { s.SAML.EntityID = "https://a b" },
		"ttl too small":   func(s *Settings) { s.MaxTTL = "10m" },
		"ttl too big":     func(s *Settings) { s.MaxTTL = "13h" },
		"ttl junk":        func(s *Settings) { s.MaxTTL = "soon" },
		"bad cidr":        func(s *Settings) { s.SourceIP = []string{"203.0.113.4"} },
		"no accounts":     func(s *Settings) { s.Accounts = nil },
		"bad account id": func(s *Settings) {
			a := s.Accounts["prod"]
			a.ID = "123"
			s.Accounts["prod"] = a
		},
		"no provider arn": func(s *Settings) {
			a := s.Accounts["prod"]
			a.SAMLProviderARN = ""
			s.Accounts["prod"] = a
		},
		"provider arn in another account": func(s *Settings) {
			a := s.Accounts["prod"]
			a.SAMLProviderARN = "arn:aws:iam::999999999999:saml-provider/aja"
			s.Accounts["prod"] = a
		},
		"provider arn is a role": func(s *Settings) {
			a := s.Accounts["prod"]
			a.SAMLProviderARN = "arn:aws:iam::123456789012:role/aja"
			s.Accounts["prod"] = a
		},
		"arn other account": func(s *Settings) {
			r := s.Accounts["prod"].Roles["deploy"]
			r.ARN = "arn:aws:iam::999999999999:role/x"
			s.Accounts["prod"].Roles["deploy"] = r
		},
		"arn not a role": func(s *Settings) {
			r := s.Accounts["prod"].Roles["deploy"]
			r.ARN = "arn:aws:iam::123456789012:user/x"
			s.Accounts["prod"].Roles["deploy"] = r
		},
		"role ttl above connector": func(s *Settings) {
			r := s.Accounts["prod"].Roles["deploy"]
			r.MaxTTL = "3h"
			s.Accounts["prod"].Roles["deploy"] = r
		},
		"no ceiling actions": func(s *Settings) {
			r := s.Accounts["prod"].Roles["deploy"]
			r.AllowedActions = nil
			s.Accounts["prod"].Roles["deploy"] = r
		},
		"no ceiling resources": func(s *Settings) {
			r := s.Accounts["prod"].Roles["deploy"]
			r.AllowedResources = nil
			s.Accounts["prod"].Roles["deploy"] = r
		},
		"bad ceiling resource": func(s *Settings) {
			r := s.Accounts["prod"].Roles["deploy"]
			r.AllowedResources = []string{"bucket"}
			s.Accounts["prod"].Roles["deploy"] = r
		},
	}
	for name, m := range mut {
		s := good()
		m(&s)
		if err := s.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := New(connector.Config{Settings: json.RawMessage(`{"region":"x"}`)}); err == nil {
		t.Error("New accepted bad settings")
	}
}

// TestRemovedKeysRefusedWithMigrationMessage: a configuration that still
// has a key of the old IAM-credentials broker fails and names the
// replacement.
func TestRemovedKeysRefusedWithMigrationMessage(t *testing.T) {
	testKeyPairs(t)
	k, cp := writeKeys(t, keyPEM1, certPEM1, 0o600)
	for _, key := range []string{"credentials_file", "profile", "health_check_sts"} {
		raw, _ := json.Marshal(testSettings(k, cp, ""))
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		m[key] = "x"
		if key == "health_check_sts" {
			m[key] = true
		}
		raw, _ = json.Marshal(m)
		_, err := New(connector.Config{Settings: raw})
		if err == nil || !strings.Contains(err.Error(), "aws."+key) || !strings.Contains(err.Error(), "aws.saml.signing_key_file") ||
			!strings.Contains(err.Error(), "saml_provider_arn") {
			t.Errorf("%s: err = %v", key, err)
		}
		var s Settings
		if json.Unmarshal(raw, &s) != nil || s.ValidateStatic() == nil {
			t.Errorf("%s: ValidateStatic accepted it", key)
		}
	}
}

func TestRegisteredKind(t *testing.T) {
	found := false
	for _, k := range connector.Types() {
		found = found || k == connector.KindAWS
	}
	if !found {
		t.Fatal("aws kind not registered")
	}
}

func TestPrepareDescription(t *testing.T) {
	f := newFake(t)
	c, _ := build(t, f, nil)
	p, err := c.Prepare(context.Background(), okScope(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if p.TTLSeconds != 900 || !strings.Contains(p.Description.Sentence, "prod/deploy") {
		t.Errorf("%+v", p)
	}
	var sawWrite bool
	for _, r := range p.Description.Rows {
		if r.Key == "Action" && r.Value == "s3:PutObject" && r.Write {
			sawWrite = true
		}
		if r.Key == "Action" && r.Value == "s3:GetObject" && r.Write {
			t.Error("Get marked write")
		}
	}
	if !sawWrite {
		t.Error("PutObject not marked write")
	}
}

func FuzzSessionPolicy(f *testing.F) {
	f.Add("s3:GetObject", "arn:aws:s3:::b/*", "eu-west-2", "10.0.0.0/8")
	f.Add("iam:*", "*", "", "")
	f.Add("*", "*", "", "")
	f.Add("i*:*", "*", "", "")
	f.Add("S3:get*", "arn:aws:s3:::b", "us-east-1", "")
	f.Add("sts:AssumeRole", "arn:x", "", "")
	f.Add("\"s3\":x", "a", "", "")
	f.Fuzz(func(t *testing.T, action, resource, region, cidr string) {
		var regions, cidrs []string
		if region != "" {
			regions = []string{region}
		}
		if cidr != "" {
			cidrs = []string{cidr}
		}
		pol, err := BuildSessionPolicy(PolicyInput{
			Actions: []string{"s3:GetObject", action}, Resources: []string{resource},
			Regions: regions, SourceIPs: cidrs,
		})
		if err != nil {
			return
		}
		if len(pol) > MaxPolicyBytes {
			t.Fatalf("oversize policy accepted")
		}
		var doc struct {
			Version   string
			Statement []struct {
				Effect    string
				Action    []string
				Resource  []string
				Condition map[string]map[string][]string
			}
		}
		if err := json.Unmarshal([]byte(pol), &doc); err != nil {
			t.Fatalf("policy is not valid JSON: %v: %q", err, pol)
		}
		if len(doc.Statement) != 1 || doc.Statement[0].Effect != "Allow" {
			t.Fatalf("unexpected statement: %q", pol)
		}
		for _, a := range doc.Statement[0].Action {
			svc, name, ok := strings.Cut(a, ":")
			if !ok || svc == "" || name == "" || strings.Contains(svc, "*") {
				t.Fatalf("policy grants a malformed or wildcard-service action %q", a)
			}
			switch strings.ToLower(svc) {
			case "sts", "iam", "organizations":
				t.Fatalf("policy grants denied service: %q", a)
			}
		}
	})
}

func TestIssueUsesSignedARNAndFailsClosedOnDrift(t *testing.T) {
	f := newFake(t)
	c, _ := build(t, f, nil)
	if _, err := issue(t, c, okScope()); err != nil {
		t.Fatal(err)
	}
	if len(f.reqs) != 1 {
		t.Fatalf("sts calls = %d", len(f.reqs))
	}
	for name, mut := range map[string]func(*connector.AWSScope){
		"arn":         func(a *connector.AWSScope) { a.RoleARN = "arn:aws:iam::123456789012:role/other" },
		"account id":  func(a *connector.AWSScope) { a.AccountID = "999999999999" },
		"no arn":      func(a *connector.AWSScope) { a.RoleARN = "" },
		"provider":    func(a *connector.AWSScope) { a.SAMLProviderARN = "arn:aws:iam::123456789012:saml-provider/other" },
		"no provider": func(a *connector.AWSScope) { a.SAMLProviderARN = "" },
	} {
		sc := okScope()
		mut(sc.AWS)
		before := len(f.reqs)
		p, err := c.Prepare(context.Background(), sc, time.Now())
		if err == nil {
			_, err = c.Issue(context.Background(), sc, p, connector.Delivery{}, connector.Lease{ID: "lease_2"}, time.Now())
		}
		if Code(err) != CodeConfigChanged {
			t.Errorf("%s: err = %v", name, err)
		}
		if len(f.reqs) != before {
			t.Errorf("%s: STS was called", name)
		}
	}
	// The ARN is inside the plan digest.
	a, b := okScope(), okScope()
	b.AWS.RoleARN = "arn:aws:iam::123456789012:role/other"
	if connector.PlanDigest(a) == connector.PlanDigest(b) {
		t.Fatal("role ARN must change the plan digest")
	}
	b = okScope()
	b.AWS.SAMLProviderARN = "arn:aws:iam::123456789012:saml-provider/other"
	if connector.PlanDigest(a) == connector.PlanDigest(b) {
		t.Fatal("SAML provider ARN must change the plan digest")
	}
}
