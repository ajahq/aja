package aws

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/ajahq/aja/internal/connector"
)

func testSigner(t *testing.T) *samlSigner {
	t.Helper()
	testKeyPairs(t)
	k, c := writeKeys(t, keyPEM1, certPEM1, 0o600)
	s, err := LoadSAMLSigner(k, c)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func testInput(now time.Time) samlInput {
	return samlInput{
		Issuer: testEntityID, NameID: "assistant",
		RoleARN: "arn:aws:iam::123456789012:role/aja-deploy", ProviderARN: testProvider,
		SessionName: "req_abc", SessionIndex: "req_abc", SourceIdentity: "assistant", Duration: 900,
		Tags: []Tag{{"aja-request", "req_abc"}, {"aja-agent", "assistant"}, {"aja-approver", "gracie"}},
		Now:  now,
	}
}

// verify checks the Assertion of a Response document with goxmldsig using
// only the certificate, and returns the validated assertion.
func verify(doc []byte, cert *x509.Certificate) (*etree.Element, error) {
	d := etree.NewDocument()
	if err := d.ReadFromBytes(doc); err != nil {
		return nil, err
	}
	a := d.FindElement("//Assertion")
	if a == nil {
		return nil, os.ErrNotExist
	}
	vc := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
	return vc.Validate(a)
}

// TestAssertionSignatureVerifies: the assertion verifies against the
// certificate alone, and does not against another certificate.
func TestAssertionSignatureVerifies(t *testing.T) {
	s := testSigner(t)
	doc, err := s.response(testInput(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verify(doc, s.cert); err != nil {
		t.Fatalf("verify: %v", err)
	}
	blk, _ := pem.Decode(certPEM2)
	other, _ := x509.ParseCertificate(blk.Bytes)
	if _, err := verify(doc, other); err == nil {
		t.Fatal("verified against a certificate that did not sign it")
	}
}

// TestAssertionTamperingDetected: changing any single byte of the signed
// Assertion (outside the Signature element itself) breaks verification.
func TestAssertionTamperingDetected(t *testing.T) {
	s := testSigner(t)
	doc, err := s.response(testInput(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	start := bytes.Index(doc, []byte("<saml:Assertion"))
	end := bytes.Index(doc, []byte("</saml:Assertion>")) + len("</saml:Assertion>")
	sigStart := bytes.Index(doc, []byte("<ds:Signature"))
	sigEnd := bytes.Index(doc, []byte("</ds:Signature>")) + len("</ds:Signature>")
	if start < 0 || end < start || sigStart < start || sigEnd > end {
		t.Fatalf("unexpected layout: %d %d %d %d", start, end, sigStart, sigEnd)
	}
	checked := 0
	for i := start; i < end; i++ {
		if i >= sigStart && i < sigEnd {
			continue
		}
		m := append([]byte(nil), doc...)
		m[i] ^= 0x01
		if _, err := verify(m, s.cert); err == nil {
			t.Fatalf("byte %d (%q) changed and the signature still verifies", i, doc[i])
		}
		checked++
	}
	if checked < 1000 {
		t.Fatalf("only %d bytes checked", checked)
	}
	// The Signature comes right after the Issuer, as SAML requires.
	d := etree.NewDocument()
	_ = d.ReadFromBytes(doc)
	kids := d.FindElement("//Assertion").ChildElements()
	if kids[0].Tag != "Issuer" || kids[1].Tag != "Signature" {
		t.Errorf("assertion children start %s, %s", kids[0].Tag, kids[1].Tag)
	}
}

func attrs(a *etree.Element) map[string][]string {
	out := map[string][]string{}
	for _, at := range a.FindElements("./AttributeStatement/Attribute") {
		n := at.SelectAttrValue("Name", "")
		for _, v := range at.FindElements("./AttributeValue") {
			out[n] = append(out[n], v.Text())
		}
	}
	return out
}

// TestAssertionContent: exactly the elements and attribute values AWS needs.
func TestAssertionContent(t *testing.T) {
	s := testSigner(t)
	now := time.Date(2030, 5, 6, 7, 8, 9, 0, time.UTC)
	doc, err := s.response(testInput(now))
	if err != nil {
		t.Fatal(err)
	}
	a, err := verify(doc, s.cert)
	if err != nil {
		t.Fatal(err)
	}
	eq := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s = %q, want %q", what, got, want)
		}
	}
	eq("version", a.SelectAttrValue("Version", ""), "2.0")
	eq("issue instant", a.SelectAttrValue("IssueInstant", ""), "2030-05-06T07:08:09Z")
	eq("issuer", a.FindElement("./Issuer").Text(), testEntityID)
	nid := a.FindElement("./Subject/NameID")
	eq("name id", nid.Text(), "assistant")
	eq("name id format", nid.SelectAttrValue("Format", ""), "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent")
	if n := len(a.FindElements("./Subject/SubjectConfirmation")); n != 1 {
		t.Fatalf("%d SubjectConfirmation", n)
	}
	sc := a.FindElement("./Subject/SubjectConfirmation")
	eq("method", sc.SelectAttrValue("Method", ""), "urn:oasis:names:tc:SAML:2.0:cm:bearer")
	scd := sc.FindElement("./SubjectConfirmationData")
	eq("recipient", scd.SelectAttrValue("Recipient", ""), "https://signin.aws.amazon.com/saml")
	eq("confirmation not on or after", scd.SelectAttrValue("NotOnOrAfter", ""), "2030-05-06T07:10:09Z")
	cond := a.FindElement("./Conditions")
	eq("not before", cond.SelectAttrValue("NotBefore", ""), "2030-05-06T07:07:09Z")
	eq("conditions not on or after", cond.SelectAttrValue("NotOnOrAfter", ""), "2030-05-06T07:10:09Z")
	eq("audience", cond.FindElement("./AudienceRestriction/Audience").Text(), "https://signin.aws.amazon.com/saml")
	an := a.FindElement("./AuthnStatement")
	eq("authn instant", an.SelectAttrValue("AuthnInstant", ""), "2030-05-06T07:08:09Z")
	eq("session index", an.SelectAttrValue("SessionIndex", ""), "req_abc")

	want := map[string]string{
		"https://aws.amazon.com/SAML/Attributes/Role":                      "arn:aws:iam::123456789012:role/aja-deploy," + testProvider,
		"https://aws.amazon.com/SAML/Attributes/RoleSessionName":           "req_abc",
		"https://aws.amazon.com/SAML/Attributes/SourceIdentity":            "assistant",
		"https://aws.amazon.com/SAML/Attributes/SessionDuration":           "900",
		"https://aws.amazon.com/SAML/Attributes/PrincipalTag:aja-request":  "req_abc",
		"https://aws.amazon.com/SAML/Attributes/PrincipalTag:aja-agent":    "assistant",
		"https://aws.amazon.com/SAML/Attributes/PrincipalTag:aja-approver": "gracie",
	}
	got := attrs(a)
	if len(got) != len(want) {
		t.Errorf("%d attributes, want %d: %v", len(got), len(want), got)
	}
	for k, v := range want {
		if len(got[k]) != 1 || got[k][0] != v {
			t.Errorf("attribute %s = %v, want %q", k, got[k], v)
		}
	}
	// The signature algorithms and the certificate in KeyInfo.
	d := etree.NewDocument()
	_ = d.ReadFromBytes(doc)
	if m := d.FindElement("//SignatureMethod").SelectAttrValue("Algorithm", ""); m != dsig.RSASHA256SignatureMethod {
		t.Errorf("signature method %s", m)
	}
	if m := d.FindElement("//CanonicalizationMethod").SelectAttrValue("Algorithm", ""); m != string(dsig.CanonicalXML10ExclusiveAlgorithmId) {
		t.Errorf("canonicalization %s", m)
	}
	if c := d.FindElement("//X509Certificate").Text(); c != base64.StdEncoding.EncodeToString(s.cert.Raw) {
		t.Error("certificate not in KeyInfo")
	}
	if d.FindElement("//Status/StatusCode").SelectAttrValue("Value", "") != "urn:oasis:names:tc:SAML:2.0:status:Success" {
		t.Error("response status")
	}
}

// TestIssuedAssertionOnTheWire: the assertion in the STS request is the
// signed one for this request: it verifies and carries the request's ids.
func TestIssuedAssertionOnTheWire(t *testing.T) {
	f := newFake(t)
	c, _ := build(t, f, nil)
	sc := okScope()
	sc.AWS.Approver = "gracie"
	if _, err := issue(t, c, sc); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(f.last().form.Get("SAMLAssertion"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := verify(raw, c.signer.cert)
	if err != nil {
		t.Fatal(err)
	}
	got := attrs(a)
	if got[attrNS+"RoleSessionName"][0] != "lease_1" || got[attrNS+"SourceIdentity"][0] != "assistant" ||
		got[attrNS+"Role"][0] != "arn:aws:iam::123456789012:role/aja-deploy,"+testProvider ||
		got[attrNS+"SessionDuration"][0] != "900" || got[attrNS+"PrincipalTag:aja-approver"][0] != "gracie" {
		t.Errorf("attributes = %v", got)
	}
	if a.FindElement("./Issuer").Text() != testEntityID {
		t.Error("issuer")
	}
}

func TestSAMLKeyChecks(t *testing.T) {
	testKeyPairs(t)
	now := time.Now()
	k, c := writeKeys(t, keyPEM1, certPEM1, 0o600)
	if _, err := LoadSAMLSigner(k, c); err != nil {
		t.Fatal(err)
	}
	// 0400 is fine, anything readable by group or others is refused.
	_ = os.Chmod(k, 0o400)
	if _, err := LoadSAMLSigner(k, c); err != nil {
		t.Errorf("0400 refused: %v", err)
	}
	for _, mode := range []os.FileMode{0o640, 0o604, 0o644} {
		k2, c2 := writeKeys(t, keyPEM1, certPEM1, mode)
		_, err := LoadSAMLSigner(k2, c2)
		if err == nil || !strings.Contains(err.Error(), "readable by group or others") {
			t.Errorf("mode %o: %v", mode, err)
		}
		if err != nil && strings.Contains(err.Error(), "PRIVATE KEY") {
			t.Error("error leaks key text")
		}
	}
	// Certificate of another key.
	k3, c3 := writeKeys(t, keyPEM1, certPEM2, 0o600)
	if _, err := LoadSAMLSigner(k3, c3); err == nil || !strings.Contains(err.Error(), "does not belong") {
		t.Errorf("mismatch: %v", err)
	}
	// Expired and not yet valid certificates.
	kp, cp, err := GenerateSAMLKey("x", now.AddDate(-2, 0, 0), now.AddDate(-1, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	k4, c4 := writeKeys(t, kp, cp, 0o600)
	// An expired certificate still loads (the server must start); it
	// cannot sign.
	s4, err := LoadSAMLSigner(k4, c4)
	if err != nil {
		t.Fatalf("expired certificate must load: %v", err)
	}
	if err := s4.validAt(now); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("expired: %v", err)
	}
	if err := s4.validAt(now.AddDate(-3, 0, 0)); err == nil || !strings.Contains(err.Error(), "not valid yet") {
		t.Errorf("not yet valid: %v", err)
	}
	if err := s4.validAt(now.AddDate(-1, -6, 0)); err != nil {
		t.Errorf("valid inside the period: %v", err)
	}
	// Garbage and a missing key.
	k5, c5 := writeKeys(t, []byte("not pem"), certPEM1, 0o600)
	if _, err := LoadSAMLSigner(k5, c5); err == nil {
		t.Error("garbage key accepted")
	}
	if _, err := LoadSAMLSigner(filepath.Join(t.TempDir(), "none"), c); err == nil {
		t.Error("missing key accepted")
	}
	// The connector refuses to start on each of these.
	f := newFake(t)
	for name, mut := range map[string]func(*Settings){
		"mode":     func(s *Settings) { s.SAML.SigningKeyFile = writeKeysPath(t, keyPEM1, certPEM1, 0o644) },
		"mismatch": func(s *Settings) { s.SAML.CertificateFile = writeCertPath(t, certPEM2) },
	} {
		func() {
			defer func() {
				if recover() != nil {
					t.Errorf("%s: panic", name)
				}
			}()
			s := testSettings(k, c, f.srv.URL)
			mut(&s)
			if err := s.Validate(); err == nil {
				t.Errorf("%s: Validate accepted", name)
			}
		}()
	}
}

// TestExpiredCertificateDisablesIssuanceNotStart: an expired certificate
// does not stop the connector from being built; health is not OK and Issue
// fails with a clear aws_error-class message without calling STS.
func TestExpiredCertificateDisablesIssuanceNotStart(t *testing.T) {
	testKeyPairs(t)
	now := time.Now()
	kp, cp, err := GenerateSAMLKey("x", now.AddDate(-2, 0, 0), now.AddDate(-1, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	k, c := writeKeys(t, kp, cp, 0o600)
	f := newFake(t)
	cn, _ := build(t, f, func(s *Settings) { s.SAML.SigningKeyFile, s.SAML.CertificateFile = k, c })
	if h := cn.Health(context.Background()); h.OK || !strings.Contains(h.Detail, "expired") {
		t.Errorf("health = %+v", h)
	}
	_, err = issue(t, cn, okScope())
	if Code(err) != CodeSTS || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("issue = %v", err)
	}
	if len(f.reqs) != 0 {
		t.Error("STS was called with an expired certificate")
	}
	// A key with a bad mode still refuses to build.
	bk, bc := writeKeys(t, kp, cp, 0o644)
	raw, _ := json.Marshal(testSettings(bk, bc, f.srv.URL))
	if _, err := NewWithHTTPClient(connector.Config{Settings: raw}, f.srv.Client()); err == nil {
		t.Error("0644 key accepted")
	}
}

// TestAssertionIDsUniqueAndTimes: two assertions never share an ID, and the
// validity window is now-1m .. now+2m.
func TestAssertionIDsUniqueAndTimes(t *testing.T) {
	s := testSigner(t)
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	ids := map[string]bool{}
	var last *etree.Element
	for i := 0; i < 20; i++ {
		x, err := s.response(testInput(now))
		if err != nil {
			t.Fatal(err)
		}
		d := etree.NewDocument()
		if err := d.ReadFromBytes(x); err != nil {
			t.Fatal(err)
		}
		for _, e := range []*etree.Element{d.Root(), d.FindElement("//Assertion")} {
			id := e.SelectAttrValue("ID", "")
			if id == "" || ids[id] {
				t.Fatalf("duplicate or empty ID %q", id)
			}
			ids[id] = true
		}
		last = d.FindElement("//Assertion/Conditions")
	}
	if nb, na := last.SelectAttrValue("NotBefore", ""), last.SelectAttrValue("NotOnOrAfter", ""); nb != "2026-11-01T11:59:00Z" || na != "2026-11-01T12:02:00Z" {
		t.Errorf("window %s .. %s", nb, na)
	}
	later := now.Add(10 * time.Minute)
	x, _ := s.response(testInput(later))
	if !strings.Contains(string(x), "2026-11-01T12:12:00Z") {
		t.Error("times do not follow now")
	}
}

// TestHostileStrings: values with markup, quotes, commas and newlines come
// out as well-formed XML, escaped, with no extra elements or attributes.
func TestHostileStrings(t *testing.T) {
	s := testSigner(t)
	now := time.Now()
	hostile := []string{
		`a<b`, `a>b`, `a&b`, `a"b`, "a'b", `a,b`, "a\nb", "a\r\nb", `</saml:AttributeValue><x a="1"/>`,
		`"><evil/>`, `]]>`, `&lt;`, "tab\tx", `<!-- c -->`,
	}
	for _, h := range hostile {
		in := testInput(now)
		in.NameID, in.SourceIdentity, in.SessionName, in.SessionIndex, in.Issuer = h, h, h, h, h
		in.Tags = []Tag{{"aja-request", h}, {"aja-agent", h}, {"aja-approver", h}}
		x, err := s.response(in)
		if strings.ContainsAny(h, "\r\n\t") {
			// Control characters would not survive XML parsing unchanged
			// and so would break the signature: they are refused.
			if err == nil {
				t.Errorf("%q: signed", h)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%q: %v", h, err)
		}
		d := etree.NewDocument()
		if err := d.ReadFromBytes(x); err != nil {
			t.Fatalf("%q: not well-formed: %v", h, err)
		}
		if _, err := verify(x, s.cert); err != nil {
			t.Fatalf("%q: signature: %v", h, err)
		}
		if strings.Contains(string(x), "<evil") || strings.Contains(string(x), `<x a="1"`) || strings.Contains(string(x), "<!-- c -->") {
			t.Errorf("%q: raw markup in output", h)
		}
		a := d.FindElement("//Assertion")
		if n := len(a.FindElements("./AttributeStatement/Attribute")); n != 7 {
			t.Errorf("%q: %d attributes, want 7", h, n)
		}
		for _, at := range a.FindElements("./AttributeStatement/Attribute") {
			if len(at.Attr) != 2 || len(at.ChildElements()) != 1 {
				t.Errorf("%q: attribute has extra attributes or children", h)
			}
		}
		if got := a.FindElement("./Issuer").Text(); got != h {
			t.Errorf("%q: issuer round-trips as %q", h, got)
		}
		if got := a.FindElement("./AuthnStatement").SelectAttrValue("SessionIndex", ""); got != h {
			t.Errorf("%q: SessionIndex round-trips as %q", h, got)
		}
		if len(a.FindElement("./AuthnStatement").Attr) != 2 {
			t.Errorf("%q: AuthnStatement attributes changed", h)
		}
	}
}

// TestRoleARNSeparatorRejected: a comma or whitespace in either ARN is
// refused when signing, and at configuration load.
func TestRoleARNSeparatorRejected(t *testing.T) {
	s := testSigner(t)
	for _, bad := range []string{"arn:aws:iam::123456789012:role/a,b", "arn:aws:iam::123456789012:role/a b", "arn:aws:iam::123456789012:role/a\nb"} {
		in := testInput(time.Now())
		in.RoleARN = bad
		if _, err := s.response(in); err == nil {
			t.Errorf("role %q signed", bad)
		}
		in = testInput(time.Now())
		in.ProviderARN = strings.Replace(bad, ":role/", ":saml-provider/", 1)
		if _, err := s.response(in); err == nil {
			t.Errorf("provider %q signed", bad)
		}
	}
	testKeyPairs(t)
	k, cp := writeKeys(t, keyPEM1, certPEM1, 0o600)
	s1 := testSettings(k, cp, "")
	a := s1.Accounts["prod"]
	r := a.Roles["deploy"]
	r.ARN = "arn:aws:iam::123456789012:role/a,b"
	a.Roles["deploy"] = r
	s1.Accounts["prod"] = a
	if err := s1.ValidateStatic(); err == nil || !strings.Contains(err.Error(), "comma") {
		t.Errorf("role with comma: %v", err)
	}
	s2 := testSettings(k, cp, "")
	a = s2.Accounts["prod"]
	a.SAMLProviderARN = "arn:aws:iam::123456789012:saml-provider/a,b"
	s2.Accounts["prod"] = a
	if err := s2.ValidateStatic(); err == nil || !strings.Contains(err.Error(), "comma") {
		t.Errorf("provider with comma: %v", err)
	}
	// Other partitions.
	s3 := testSettings(k, cp, "")
	a = s3.Accounts["prod"]
	a.SAMLProviderARN = "arn:aws-cn:iam::123456789012:saml-provider/aja"
	s3.Accounts["prod"] = a
	if err := s3.ValidateStatic(); err == nil || !strings.Contains(err.Error(), "commercial partition") {
		t.Errorf("aws-cn provider: %v", err)
	}
	s4 := testSettings(k, cp, "")
	a = s4.Accounts["prod"]
	r = a.Roles["deploy"]
	r.ARN = "arn:aws-us-gov:iam::123456789012:role/aja-deploy"
	a.Roles["deploy"] = r
	s4.Accounts["prod"] = a
	if err := s4.ValidateStatic(); err == nil || !strings.Contains(err.Error(), "commercial partition") {
		t.Errorf("gov role: %v", err)
	}
}

// TestEndpointRestricted: only AWS STS hosts (and loopback for tests).
func TestEndpointRestricted(t *testing.T) {
	for _, ok := range []string{"https://sts.amazonaws.com", "https://sts.amazonaws.com/", "https://sts.eu-west-2.amazonaws.com",
		"http://127.0.0.1:8080", "https://localhost:9", "http://[::1]:80"} {
		if err := checkEndpoint(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"https://sts.example.com", "https://proxy.internal", "http://sts.amazonaws.com", "https://sts.amazonaws.com:8443",
		"https://sts.amazonaws.com.evil.com", "https://evilsts.amazonaws.com", "https://sts.eu-west-2.amazonaws.com.cn", "https://sts.cn-north-1.amazonaws.com.cn",
		"https://user@sts.amazonaws.com", "https://sts.amazonaws.com/x", "https://sts.amazonaws.com?x=1", "ftp://127.0.0.1", "https://127.0.0.2", "https://10.0.0.1"} {
		if err := checkEndpoint(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if _, err := NewSTSClient("eu-west-2", "https://sts.example.com", nil); err == nil {
		t.Error("client accepted a foreign endpoint")
	}
}

// TestSTSErrorNeverContainsAssertion: even when STS echoes the assertion, or
// a piece of it, the error text has none of it.
func TestSTSErrorNeverContainsAssertion(t *testing.T) {
	f := newFake(t)
	c, _ := build(t, f, nil)
	// First call to learn the assertion that is sent.
	_, _ = issue(t, c, okScope())
	asrt := f.last().form.Get("SAMLAssertion")
	if len(asrt) < 100 {
		t.Fatalf("no assertion on the wire")
	}
	for name, msg := range map[string]string{
		"whole":   asrt,
		"part":    asrt[40:140],
		"prefix":  asrt[:30],
		"escaped": url.QueryEscape(asrt[200:300]),
	} {
		f.mu.Lock()
		f.status = 400
		f.body = `<ErrorResponse><Error><Type>Sender</Type><Code>InvalidIdentityToken</Code><Message>bad: ` + msg + `</Message></Error></ErrorResponse>`
		f.mu.Unlock()
		_, err := issue(t, c, okScope())
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
		for i := 0; i+16 <= len(asrt); i += 4 {
			if strings.Contains(err.Error(), asrt[i:i+16]) {
				t.Fatalf("%s: error contains part of the assertion: %v", name, err)
			}
		}
		if !strings.Contains(err.Error(), "InvalidIdentityToken") {
			t.Errorf("%s: code lost: %v", name, err)
		}
	}
}

func writeKeysPath(t *testing.T, keyPEM, certPEM []byte, mode os.FileMode) string {
	k, _ := writeKeys(t, keyPEM, certPEM, mode)
	return k
}

func writeCertPath(t *testing.T, certPEM []byte) string {
	_, c := writeKeys(t, keyPEM1, certPEM, 0o600)
	return c
}

func TestHealthSAML(t *testing.T) {
	f := newFake(t)
	c, _ := build(t, f, nil)
	h := c.Health(context.Background())
	if !h.OK || !strings.Contains(h.Detail, "SAML") || !strings.Contains(h.Detail, testEntityID) ||
		!strings.Contains(h.Detail, "expires "+c.signer.cert.NotAfter.UTC().Format("2006-01-02")) || strings.Contains(h.Detail, "warning") {
		t.Errorf("health = %+v", h)
	}
	if len(f.reqs) != 0 {
		t.Error("Health called STS")
	}
	na := c.signer.cert.NotAfter
	c.clock = func() time.Time { return na.Add(-29 * 24 * time.Hour) }
	if h := c.Health(context.Background()); !h.OK || !strings.Contains(h.Detail, "warning") {
		t.Errorf("29 days before expiry: %+v", h)
	}
	c.clock = func() time.Time { return na.Add(-31 * 24 * time.Hour) }
	if h := c.Health(context.Background()); !h.OK || strings.Contains(h.Detail, "warning") {
		t.Errorf("31 days before expiry: %+v", h)
	}
	c.clock = func() time.Time { return na.Add(time.Hour) }
	if h := c.Health(context.Background()); h.OK || !strings.Contains(h.Detail, "expired") {
		t.Errorf("after expiry: %+v", h)
	}
}

func TestMetadata(t *testing.T) {
	f := newFake(t)
	c, k := build(t, f, nil)
	doc, err := c.SAMLMetadata()
	if err != nil {
		t.Fatal(err)
	}
	d := etree.NewDocument()
	if err := d.ReadFromBytes(doc); err != nil {
		t.Fatal(err)
	}
	ed := d.FindElement("/EntityDescriptor")
	if ed == nil || ed.SelectAttrValue("entityID", "") != testEntityID {
		t.Fatalf("entity descriptor: %s", doc)
	}
	if d.FindElement("//IDPSSODescriptor") == nil {
		t.Error("no IDPSSODescriptor")
	}
	kd := d.FindElement("//KeyDescriptor")
	if kd == nil || kd.SelectAttrValue("use", "") != "signing" ||
		d.FindElement("//X509Certificate").Text() != base64.StdEncoding.EncodeToString(c.signer.cert.Raw) {
		t.Error("signing certificate missing")
	}
	if d.FindElement("//NameIDFormat").Text() != "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" {
		t.Error("NameIDFormat")
	}
	// Only public data: nothing of the private key.
	keyBytes, _ := os.ReadFile(k)
	blk, _ := pem.Decode(keyBytes)
	for _, secret := range [][]byte{[]byte("PRIVATE KEY"), []byte(base64.StdEncoding.EncodeToString(blk.Bytes[:64])), blk.Bytes[:32]} {
		if bytes.Contains(doc, secret) {
			t.Error("metadata holds private key material")
		}
	}
	// The CLI path (certificate file only) prints the same document.
	cli, err := MetadataFromCertFile(testEntityID, c.s.SAML.CertificateFile)
	if err != nil || !bytes.Equal(cli, doc) {
		t.Errorf("MetadataFromCertFile differs: %v", err)
	}
}

func TestGenerateSAMLKey(t *testing.T) {
	now := time.Now()
	kp, cp, err := GenerateSAMLKey(testEntityID, now.Add(-time.Hour), now.AddDate(10, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	k, c := writeKeys(t, kp, cp, 0o600)
	s, err := LoadSAMLSigner(k, c)
	if err != nil {
		t.Fatal(err)
	}
	if s.key.N.BitLen() < 2048 || s.cert.Subject.CommonName != testEntityID || s.cert.NotAfter.Before(now.AddDate(9, 11, 0)) {
		t.Errorf("key bits %d, cn %q, not after %v", s.key.N.BitLen(), s.cert.Subject.CommonName, s.cert.NotAfter)
	}
}

// TestSmallKeyRefused: an RSA key below 2048 bits is not accepted.
func TestSmallKeyRefused(t *testing.T) {
	testKeyPairs(t)
	k, c := writeKeys(t, smallKeyPEM(t), certPEM1, 0o600)
	if _, err := LoadSAMLSigner(k, c); err == nil || !strings.Contains(err.Error(), "2048") {
		t.Errorf("err = %v", err)
	}
}

func smallKeyPEM(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

// TestAssertionXMLSec verifies a generated assertion with xmlsec1, an
// independent XML-DSig implementation, through scripts/verify-saml-xmlsec.sh,
// and checks that a tampered copy is refused. It runs when AJA_XMLSEC=1 (the
// CI test job installs xmlsec1); without it the test is skipped.
func TestAssertionXMLSec(t *testing.T) {
	if os.Getenv("AJA_XMLSEC") == "" {
		t.Skip("AJA_XMLSEC is not set")
	}
	s := testSigner(t)
	x, err := s.response(testInput(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.cert.Raw}))
	write("good.xml", x)
	bad := bytes.Replace(x, []byte(`SessionIndex="req_abc"`), []byte(`SessionIndex="req_abd"`), 1)
	if bytes.Equal(bad, x) {
		t.Fatal("tamper did not change the document")
	}
	write("bad.xml", bad)
	out, err := exec.Command("sh", "../../../scripts/verify-saml-xmlsec.sh", dir).CombinedOutput()
	if err != nil {
		t.Fatalf("xmlsec1 check failed: %v\n%s", err, out)
	}
	t.Log(strings.TrimSpace(string(out)))
	// The script itself must catch a broken signature: break the good one.
	write("good.xml", bad)
	if out, err := exec.Command("sh", "../../../scripts/verify-saml-xmlsec.sh", dir).CombinedOutput(); err == nil {
		t.Fatalf("the check passed a broken signature:\n%s", out)
	}
}
