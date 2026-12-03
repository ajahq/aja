package aws

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// aja is a SAML 2.0 identity provider for AWS. After a person's passkey
// approval it signs one assertion and sends it to STS AssumeRoleWithSAML;
// the account's IAM SAML provider was created from aja's metadata, so STS
// validates the assertion against the certificate uploaded there. aja holds
// no AWS credentials and the assertion never leaves aja.

const (
	// SAMLAudience is the audience and recipient AWS requires for the
	// global sign-in endpoint.
	SAMLAudience = "https://signin.aws.amazon.com/saml"

	samlNS  = "urn:oasis:names:tc:SAML:2.0:assertion"
	samlpNS = "urn:oasis:names:tc:SAML:2.0:protocol"
	mdNS    = "urn:oasis:names:tc:SAML:2.0:metadata"
	attrNS  = "https://aws.amazon.com/SAML/Attributes/"

	nameIDPersistent = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"

	// samlCertWarn is how long before expiry the health line warns.
	samlCertWarn = 30 * 24 * time.Hour
	// minRSABits is the smallest signing key accepted.
	minRSABits = 2048

	samlSkew     = time.Minute
	samlValidity = 2 * time.Minute
)

// samlSigner holds the signing key and its certificate.
type samlSigner struct {
	key  *rsa.PrivateKey
	cert *x509.Certificate
	ctx  *dsig.SigningContext
}

// LoadSAMLSigner reads the SAML signing key and certificate. The key file
// must be a regular file with mode 0600 or stricter (checked on the open
// file). It refuses a key that is not RSA 2048+, a certificate that does
// not belong to the key. The certificate's validity period is NOT checked
// here: an expired certificate must not stop the server, so it is checked
// when an assertion is signed (validAt) and reported by Health. Errors never
// contain key material.
func LoadSAMLSigner(keyFile, certFile string) (*samlSigner, error) {
	f, err := os.Open(keyFile)
	if err != nil {
		return nil, fmt.Errorf("aws.saml.signing_key_file: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("aws.saml.signing_key_file: %w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("aws.saml.signing_key_file %s is not a regular file", keyFile)
	}
	if st.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("aws.saml.signing_key_file %s is readable by group or others (mode %o)", keyFile, st.Mode().Perm())
	}
	raw := make([]byte, 0, 8192)
	buf := make([]byte, 4096)
	for {
		n, rerr := f.Read(buf)
		raw = append(raw, buf[:n]...)
		if len(raw) > 64<<10 {
			return nil, errors.New("aws.saml.signing_key_file is too large")
		}
		if rerr != nil {
			break
		}
	}
	key, err := parseRSAKey(raw)
	if err != nil {
		return nil, err
	}
	cert, err := readSAMLCert(certFile)
	if err != nil {
		return nil, err
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("aws.saml.certificate_file does not belong to aws.saml.signing_key_file")
	}
	sc, err := dsig.NewSigningContext(key, [][]byte{cert.Raw})
	if err != nil {
		return nil, errors.New("aws.saml: cannot build the signing context")
	}
	sc.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if err := sc.SetSignatureMethod(dsig.RSASHA256SignatureMethod); err != nil {
		return nil, errors.New("aws.saml: cannot select RSA-SHA256")
	}
	return &samlSigner{key: key, cert: cert, ctx: sc}, nil
}

// validAt is nil when the signing certificate is valid at now.
func (s *samlSigner) validAt(now time.Time) error {
	if now.Before(s.cert.NotBefore) {
		return errors.New("the SAML signing certificate is not valid yet (aws.saml.certificate_file); make a new key and certificate")
	}
	if !now.Before(s.cert.NotAfter) {
		return fmt.Errorf("the SAML signing certificate expired on %s (aws.saml.certificate_file); make a new key and certificate, update the SAML provider in every account and restart aja", s.cert.NotAfter.UTC().Format("2006-01-02"))
	}
	return nil
}

func parseRSAKey(raw []byte) (*rsa.PrivateKey, error) {
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return nil, errors.New("aws.saml.signing_key_file: no PEM block")
	}
	var key *rsa.PrivateKey
	switch blk.Type {
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
		if err != nil {
			return nil, errors.New("aws.saml.signing_key_file: not a valid PKCS#1 RSA key")
		}
		key = k
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, errors.New("aws.saml.signing_key_file: not a valid PKCS#8 key")
		}
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("aws.saml.signing_key_file: the key is not RSA")
		}
		key = rk
	default:
		return nil, errors.New("aws.saml.signing_key_file: unsupported PEM type " + strconv.Quote(blk.Type))
	}
	if key.N.BitLen() < minRSABits {
		return nil, fmt.Errorf("aws.saml.signing_key_file: the RSA key must be at least %d bits", minRSABits)
	}
	return key, nil
}

func readSAMLCert(path string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("aws.saml.certificate_file: %w", err)
	}
	blk, _ := pem.Decode(raw)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("aws.saml.certificate_file: no PEM CERTIFICATE block")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, errors.New("aws.saml.certificate_file: not a valid certificate")
	}
	return cert, nil
}

// GenerateSAMLKey makes an RSA-3072 key and a self-signed certificate for
// it with the given common name and validity. Both are returned as PEM.
func GenerateSAMLKey(commonName string, notBefore, notAfter time.Time) (keyPEM, certPEM []byte, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// ---------------------------------------------------------------------------
// Assertion

// samlInput is what one assertion says.
type samlInput struct {
	Issuer         string // aja's entity id
	NameID         string // the agent name
	RoleARN        string
	ProviderARN    string
	SessionName    string
	SessionIndex   string // the request id
	SourceIdentity string
	Duration       int // seconds
	Tags           []Tag
	Now            time.Time
}

func samlTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

func newSAMLID() (string, error) {
	var b [20]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "_" + hex.EncodeToString(b[:]), nil
}

func textElem(parent *etree.Element, tag, text string) *etree.Element {
	e := parent.CreateElement(tag)
	e.SetText(text)
	return e
}

func attribute(parent *etree.Element, name string, values ...string) {
	a := parent.CreateElement("saml:Attribute")
	a.CreateAttr("Name", attrNS+name)
	a.CreateAttr("NameFormat", "urn:oasis:names:tc:SAML:2.0:attrname-format:uri")
	for _, v := range values {
		textElem(a, "saml:AttributeValue", v)
	}
}

// response builds and signs the SAML Response for in and returns its XML.
// The Assertion is signed (enveloped, exclusive c14n, RSA-SHA256, the
// certificate in KeyInfo); the Signature follows the Issuer as SAML wants.
func (s *samlSigner) response(in samlInput) ([]byte, error) {
	// The Role attribute is "role,provider": a separator or whitespace in
	// either ARN would change what the pair means.
	// Control characters would be changed by XML parsing and break the
	// signature, so they are refused everywhere.
	for _, v := range []string{in.Issuer, in.NameID, in.RoleARN, in.ProviderARN, in.SessionName, in.SessionIndex, in.SourceIdentity} {
		if strings.IndexFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return nil, errors.New("assertion values must not contain control characters")
		}
	}
	for _, t := range in.Tags {
		if strings.IndexFunc(t.Value, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return nil, errors.New("assertion values must not contain control characters")
		}
	}
	for _, v := range []string{in.RoleARN, in.ProviderARN} {
		if strings.ContainsAny(v, ", \t\r\n") {
			return nil, errors.New("role and provider ARNs must not contain a comma or whitespace")
		}
	}
	respID, err := newSAMLID()
	if err != nil {
		return nil, err
	}
	asrtID, err := newSAMLID()
	if err != nil {
		return nil, err
	}
	now := in.Now.UTC()
	notAfter := samlTime(now.Add(samlValidity))

	doc := etree.NewDocument()
	resp := doc.CreateElement("samlp:Response")
	resp.CreateAttr("xmlns:samlp", samlpNS)
	resp.CreateAttr("xmlns:saml", samlNS)
	resp.CreateAttr("ID", respID)
	resp.CreateAttr("Version", "2.0")
	resp.CreateAttr("IssueInstant", samlTime(now))
	textElem(resp, "saml:Issuer", in.Issuer)
	st := resp.CreateElement("samlp:Status")
	st.CreateElement("samlp:StatusCode").CreateAttr("Value", "urn:oasis:names:tc:SAML:2.0:status:Success")

	a := resp.CreateElement("saml:Assertion")
	a.CreateAttr("xmlns:saml", samlNS) // declared here too: the signed element is self-contained
	a.CreateAttr("ID", asrtID)
	a.CreateAttr("Version", "2.0")
	a.CreateAttr("IssueInstant", samlTime(now))
	textElem(a, "saml:Issuer", in.Issuer)
	sub := a.CreateElement("saml:Subject")
	nid := textElem(sub, "saml:NameID", in.NameID)
	nid.CreateAttr("Format", nameIDPersistent)
	sc := sub.CreateElement("saml:SubjectConfirmation")
	sc.CreateAttr("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer")
	scd := sc.CreateElement("saml:SubjectConfirmationData")
	scd.CreateAttr("NotOnOrAfter", notAfter)
	scd.CreateAttr("Recipient", SAMLAudience)
	cond := a.CreateElement("saml:Conditions")
	cond.CreateAttr("NotBefore", samlTime(now.Add(-samlSkew)))
	cond.CreateAttr("NotOnOrAfter", notAfter)
	textElem(cond.CreateElement("saml:AudienceRestriction"), "saml:Audience", SAMLAudience)
	an := a.CreateElement("saml:AuthnStatement")
	an.CreateAttr("AuthnInstant", samlTime(now))
	an.CreateAttr("SessionIndex", in.SessionIndex)
	textElem(an.CreateElement("saml:AuthnContext"), "saml:AuthnContextClassRef", "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified")
	as := a.CreateElement("saml:AttributeStatement")
	attribute(as, "Role", in.RoleARN+","+in.ProviderARN)
	attribute(as, "RoleSessionName", in.SessionName)
	attribute(as, "SourceIdentity", in.SourceIdentity)
	attribute(as, "SessionDuration", strconv.Itoa(in.Duration))
	for _, t := range in.Tags {
		attribute(as, "PrincipalTag:"+t.Key, t.Value)
	}

	// The signature covers the Assertion without its Signature (enveloped),
	// so it is built from the finished element and then placed right after
	// the Issuer, where SAML wants it.
	sig, err := s.ctx.ConstructSignature(a, true)
	if err != nil {
		return nil, errors.New("cannot sign the SAML assertion")
	}
	a.InsertChildAt(1, sig)
	doc.SetRoot(resp)
	out, err := doc.WriteToBytes()
	if err != nil {
		return nil, errors.New("cannot serialise the SAML response")
	}
	return out, nil
}

// assertionB64 is the value of the STS SAMLAssertion parameter.
func (s *samlSigner) assertionB64(in samlInput) (string, error) {
	x, err := s.response(in)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(x), nil
}

// ---------------------------------------------------------------------------
// Metadata

// buildMetadata is the IdP metadata document: the entity id, the signing
// certificate and the NameID format. Only public data. It is deterministic
// (validUntil is the certificate's expiry).
func buildMetadata(entityID string, cert *x509.Certificate) ([]byte, error) {
	doc := etree.NewDocument()
	doc.CreateProcInst("xml", `version="1.0" encoding="UTF-8"`)
	ed := doc.CreateElement("md:EntityDescriptor")
	ed.CreateAttr("xmlns:md", mdNS)
	ed.CreateAttr("entityID", entityID)
	ed.CreateAttr("validUntil", samlTime(cert.NotAfter))
	idp := ed.CreateElement("md:IDPSSODescriptor")
	idp.CreateAttr("WantAuthnRequestsSigned", "false")
	idp.CreateAttr("protocolSupportEnumeration", samlpNS)
	kd := idp.CreateElement("md:KeyDescriptor")
	kd.CreateAttr("use", "signing")
	ki := kd.CreateElement("ds:KeyInfo")
	ki.CreateAttr("xmlns:ds", "http://www.w3.org/2000/09/xmldsig#")
	textElem(ki.CreateElement("ds:X509Data"), "ds:X509Certificate", base64.StdEncoding.EncodeToString(cert.Raw))
	textElem(idp, "md:NameIDFormat", nameIDPersistent)
	// The schema requires a SingleSignOnService. aja serves none: it only
	// pushes assertions to STS, so this location is a placeholder.
	sso := idp.CreateElement("md:SingleSignOnService")
	sso.CreateAttr("Binding", "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect")
	sso.CreateAttr("Location", entityID)
	doc.Indent(2)
	return doc.WriteToBytes()
}

// MetadataFromCertFile builds the metadata document from the certificate
// file alone (no private key is read). It is `aja aws saml-metadata`.
func MetadataFromCertFile(entityID, certFile string) ([]byte, error) {
	cert, err := readSAMLCert(certFile)
	if err != nil {
		return nil, err
	}
	return buildMetadata(entityID, cert)
}

// SAMLMetadata is the metadata document of this connector.
func (c *Connector) SAMLMetadata() ([]byte, error) {
	return buildMetadata(c.s.SAML.EntityID, c.signer.cert)
}

func describeCertExpiry(cert *x509.Certificate, now time.Time) (string, bool) {
	left := cert.NotAfter.Sub(now)
	d := "signing certificate expires " + cert.NotAfter.UTC().Format("2006-01-02")
	switch {
	case now.Before(cert.NotBefore):
		return "signing certificate is not valid until " + cert.NotBefore.UTC().Format("2006-01-02"), false
	case left <= 0:
		return "signing certificate expired on " + cert.NotAfter.UTC().Format("2006-01-02"), false
	case left < samlCertWarn:
		return d + "; warning: that is within 30 days, make a new key and certificate and update the SAML provider in every account", true
	}
	return d, true
}
