// Package sshca builds and signs OpenSSH user certificates from a grant and
// builds the known_hosts lines for a host.
package sshca

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
)

// Grant is the minimal grant data needed to build a certificate.
type Grant struct {
	ID        string
	Principal string
	Address   string
	Command   string
	TTL       int
	// KeyFP is the grant's key_fingerprint (ssh.FingerprintSHA256 of the
	// agent's public key).
	KeyFP string
	// Digest is the 32-byte SHA-256 digest of the grant bytes.
	Digest []byte
}

// Result holds the pieces the server returns after approval.
type Result struct {
	// Certificate is the authorized-keys line from ssh.MarshalAuthorizedKey.
	Certificate string
	// KnownHosts is one line per host key.
	KnownHosts []string
	// Address is the host address (host:port) from the grant.
	Address string
	// Principal is login@host from the grant.
	Principal string
	// ValidBefore is when the certificate stops being valid.
	ValidBefore time.Time
}

// Build constructs and signs the certificate (the fields are listed in
// docs/connectors.md, "Certificate") and builds the known_hosts lines.
//
// caKey is the CA private key (already parsed); agentPub is the agent's
// public key (already parsed); grant is the stored grant; now is the
// approval time; hostKeys are the host keys (authorized-keys lines) for the
// grant's host.
func Build(caKey ssh.Signer, agentPub ssh.PublicKey, grant *Grant, now time.Time, hostKeys []string) (*Result, error) {
	// The certificate is bound to the approved key: the agent's key must be a
	// plain ssh-ed25519 key whose fingerprint matches the grant.
	if _, isCert := agentPub.(*ssh.Certificate); isCert {
		return nil, fmt.Errorf("agent key is a certificate, not a plain key")
	}
	if agentPub.Type() != "ssh-ed25519" {
		return nil, fmt.Errorf("agent key type %q, want ssh-ed25519", agentPub.Type())
	}
	if ssh.FingerprintSHA256(agentPub) != grant.KeyFP {
		return nil, fmt.Errorf("agent key fingerprint does not match grant")
	}

	serial := binary.BigEndian.Uint64(grant.digest8())

	cert := &ssh.Certificate{
		CertType:        ssh.UserCert,
		Key:             agentPub,
		Serial:          serial,
		KeyId:           grant.ID,
		ValidPrincipals: []string{grant.Principal},
		ValidAfter:      uint64(now.Add(-60 * time.Second).Unix()),
		ValidBefore:     uint64(now.Add(time.Duration(grant.TTL) * time.Second).Unix()),
	}

	if grant.Command != "" {
		cert.CriticalOptions = map[string]string{"force-command": grant.Command}
		cert.Extensions = map[string]string{}
	} else {
		cert.CriticalOptions = map[string]string{}
		cert.Extensions = map[string]string{"permit-pty": ""}
	}

	if err := cert.SignCert(rand.Reader, caKey); err != nil {
		return nil, err
	}

	certLine := string(ssh.MarshalAuthorizedKey(cert))

	khHost, err := knownHostsName(grant.Address)
	if err != nil {
		return nil, err
	}
	kh := make([]string, 0, len(hostKeys))
	for _, hk := range hostKeys {
		kh = append(kh, khHost+" "+hk)
	}

	return &Result{
		Certificate: certLine,
		KnownHosts:  kh,
		Address:     grant.Address,
		Principal:   grant.Principal,
		ValidBefore: now.Add(time.Duration(grant.TTL) * time.Second),
	}, nil
}

func (g *Grant) digest8() []byte {
	if len(g.Digest) < 8 {
		panic(fmt.Sprintf("grant digest too short: %d bytes", len(g.Digest)))
	}
	return g.Digest[:8]
}

// knownHostsName returns the host part of a known_hosts line:
// the bare host if port 22, otherwise [host]:port.
func knownHostsName(address string) (string, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", err
	}
	p, err := strconv.Atoi(port)
	if err != nil {
		return "", err
	}
	if p == 22 {
		return host, nil
	}
	return "[" + host + "]:" + port, nil
}
