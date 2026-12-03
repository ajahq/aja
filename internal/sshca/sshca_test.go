package sshca

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// certSigner presents a certificate as the auth key, signing with the
// agent's private key.
type certSigner struct {
	cert   *ssh.Certificate
	signer ssh.Signer
}

func (c *certSigner) PublicKey() ssh.PublicKey { return c.cert }
func (c *certSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	return c.signer.Sign(r, data)
}

func testCA(t *testing.T) (ssh.Signer, ssh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubKey, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return signer, pubKey
}

func testAgent(t *testing.T) (ssh.PublicKey, ssh.Signer) {
	t.Helper()
	signer, pub := testCA(t)
	return pub, signer
}

// buildCert signs a certificate for the grant and parses it back out of the
// authorized-keys line.
func buildCert(t *testing.T, caSigner ssh.Signer, agentPub ssh.PublicKey, g *Grant, now time.Time) *ssh.Certificate {
	t.Helper()
	res, err := Build(caSigner, agentPub, g, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(res.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	return pub.(*ssh.Certificate)
}

// dialWithCert connects to ln as user, authenticating with the certificate.
func dialWithCert(t *testing.T, ln net.Listener, cert *ssh.Certificate, signer ssh.Signer, user string) error {
	t.Helper()
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(&certSigner{cert: cert, signer: signer})},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}
	conn, err := ssh.Dial("tcp", ln.Addr().String(), cfg)
	if err == nil {
		conn.Close()
	}
	return err
}

func newTestGrant(command, principal, address string, agentPub ssh.PublicKey) *Grant {
	digest := make([]byte, 32)
	for i := range digest {
		digest[i] = byte(i + 1)
	}
	return &Grant{
		ID:        "req_test123",
		Principal: principal,
		Address:   address,
		Command:   command,
		TTL:       600,
		KeyFP:     ssh.FingerprintSHA256(agentPub),
		Digest:    digest,
	}
}

// caCertChecker builds a CertChecker that trusts only our CA. The principal
// check is the one sshd makes: the connecting user must be in the
// certificate's ValidPrincipals.
func caCertChecker(caPub ssh.PublicKey) *ssh.CertChecker {
	return &ssh.CertChecker{
		SupportedCriticalOptions: []string{"force-command"},
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			return string(auth.Marshal()) == string(caPub.Marshal()) && auth.Type() == caPub.Type()
		},
	}
}

func startServer(t *testing.T, checker *ssh.CertChecker) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: checker.Authenticate,
	}
	hostKey, _ := testCA(t)
	cfg.AddHostKey(hostKey)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				sconn, ch, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				defer sconn.Close()
				go func() {
					for range ch {
					}
				}()
				for range reqs {
				}
			}()
		}
	}()
	return l
}

// TestBuildCertificate: the certificate is built and signed as docs/connectors.md
// describes, and an in-process ssh server whose
// CertChecker trusts the CA accepts the approved principal.
func TestBuildCertificate(t *testing.T) {
	caSigner, caPub := testCA(t)
	agentPub, agentSigner := testAgent(t)

	g := newTestGrant("echo hello", "deploy@web1", "192.0.2.10:2222", agentPub)
	now := time.Unix(1700000000, 0)
	res, err := Build(caSigner, agentPub, g, now, []string{"ssh-ed25519 AAAA...host"})
	if err != nil {
		t.Fatal(err)
	}

	// Parse the certificate back out of the authorized-keys line.
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(res.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		t.Fatal("expected *ssh.Certificate, got", pub.Type())
	}
	if cert.CertType != ssh.UserCert {
		t.Errorf("cert type = %d, want UserCert", cert.CertType)
	}
	if cert.KeyId != "req_test123" {
		t.Errorf("key id = %q", cert.KeyId)
	}
	if len(cert.ValidPrincipals) != 1 || cert.ValidPrincipals[0] != "deploy@web1" {
		t.Errorf("principals = %v", cert.ValidPrincipals)
	}
	expectedSerial := uint64(0)
	for i := 0; i < 8; i++ {
		expectedSerial = expectedSerial<<8 | uint64(g.Digest[i])
	}
	if cert.Serial != expectedSerial {
		t.Errorf("serial = %d, want %d", cert.Serial, expectedSerial)
	}
	if cert.ValidAfter != uint64(now.Add(-60*time.Second).Unix()) {
		t.Errorf("valid after = %d, want %d", cert.ValidAfter, now.Add(-60*time.Second).Unix())
	}
	if cert.ValidBefore != uint64(now.Add(600*time.Second).Unix()) {
		t.Errorf("valid before = %d, want %d", cert.ValidBefore, now.Add(600*time.Second).Unix())
	}
	if cert.CriticalOptions["force-command"] != "echo hello" {
		t.Errorf("force-command = %q", cert.CriticalOptions["force-command"])
	}
	if _, present := cert.Extensions["permit-pty"]; present {
		t.Error("permit-pty present when command was given")
	}

	// In-process SSH server: the approved principal can authenticate.
	checker := caCertChecker(caPub)
	checker.Clock = func() time.Time { return now }
	ln := startServer(t, checker)

	if err := dialWithCert(t, ln, cert, agentSigner, "deploy@web1"); err != nil {
		t.Fatalf("approved principal could not authenticate: %v", err)
	}
}

// TestCertificateRejected: a certificate for another principal cannot
// authenticate, and neither can one checked after its ValidBefore (the
// CertChecker clock is set past it).
func TestCertificateRejected(t *testing.T) {
	now := time.Unix(1700000000, 0)
	for _, tc := range []struct {
		name      string
		principal string // principal the certificate is issued for
		user      string // user the client connects as
		clock     func(cert *ssh.Certificate) time.Time
	}{
		{"wrong principal", "other@web1", "deploy@web1",
			func(*ssh.Certificate) time.Time { return now }},
		{"after ValidBefore", "deploy@web1", "deploy@web1",
			func(c *ssh.Certificate) time.Time { return time.Unix(int64(c.ValidBefore)+1, 0) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caSigner, caPub := testCA(t)
			agentPub, agentSigner := testAgent(t)
			g := newTestGrant("echo hi", tc.principal, "192.0.2.10:22", agentPub)
			cert := buildCert(t, caSigner, agentPub, g, now)
			checker := caCertChecker(caPub)
			checker.Clock = func() time.Time { return tc.clock(cert) }
			ln := startServer(t, checker)
			if err := dialWithCert(t, ln, cert, agentSigner, tc.user); err == nil {
				t.Error("certificate was accepted")
			}
		})
	}
}

// TestForceCommand: force-command is present when a command was given and
// permit-pty is present only when it was not.
func TestForceCommand(t *testing.T) {
	caSigner, _ := testCA(t)
	agentPub, _ := testAgent(t)

	now := time.Unix(1700000000, 0)
	cert := buildCert(t, caSigner, agentPub, newTestGrant("whoami", "deploy@web1", "192.0.2.10:22", agentPub), now)
	if cert.CriticalOptions["force-command"] != "whoami" {
		t.Errorf("force-command = %q, want %q", cert.CriticalOptions["force-command"], "whoami")
	}
	if _, present := cert.Extensions["permit-pty"]; present {
		t.Error("permit-pty present when command was given")
	}

	cert2 := buildCert(t, caSigner, agentPub, newTestGrant("", "deploy@web1", "192.0.2.10:22", agentPub), now)
	if _, present := cert2.CriticalOptions["force-command"]; present {
		t.Error("force-command present when no command given")
	}
	if _, present := cert2.Extensions["permit-pty"]; !present {
		t.Error("permit-pty absent when no command given")
	}
}

// TestBuildWrongKey: a grant bound to key A refuses to sign a certificate
// for key B, and returns no certificate.
func TestBuildWrongKey(t *testing.T) {
	caSigner, _ := testCA(t)
	keyA, _ := testAgent(t)
	keyB, _ := testAgent(t)

	g := newTestGrant("echo hi", "deploy@web1", "192.0.2.10:22", keyA)
	res, err := Build(caSigner, keyB, g, time.Unix(1700000000, 0), nil)
	if err == nil {
		t.Fatal("Build with a key that does not match the grant succeeded")
	}
	if res != nil {
		t.Error("Build returned a result despite the key mismatch")
	}
}

// TestKnownHosts: port 22 gives a bare host; any other port gives [host]:port.
func TestKnownHosts(t *testing.T) {
	caSigner, _ := testCA(t)
	agentPub, _ := testAgent(t)

	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBAR"

	g22 := newTestGrant("ls", "deploy@web1", "web1.example:22", agentPub)
	res22, err := Build(caSigner, agentPub, g22, time.Unix(1700000000, 0), []string{key})
	if err != nil {
		t.Fatal(err)
	}
	if len(res22.KnownHosts) != 1 {
		t.Fatalf("known_hosts lines = %d", len(res22.KnownHosts))
	}
	if want := "web1.example " + key; res22.KnownHosts[0] != want {
		t.Errorf("known_hosts = %q, want %q", res22.KnownHosts[0], want)
	}

	g2222 := newTestGrant("ls", "deploy@web1", "web1.example:2222", agentPub)
	res2222, err := Build(caSigner, agentPub, g2222, time.Unix(1700000000, 0), []string{key})
	if err != nil {
		t.Fatal(err)
	}
	if want := "[web1.example]:2222 " + key; res2222.KnownHosts[0] != want {
		t.Errorf("known_hosts = %q, want %q", res2222.KnownHosts[0], want)
	}
}
