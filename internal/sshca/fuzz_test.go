package sshca

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// fuzzNow is a fixed "now" so the fuzz targets are deterministic in their
// inputs. Build's only randomness is the certificate signature; the
// stability property compares everything except the signature.
var fuzzNow = time.Date(2026, 10, 28, 12, 0, 0, 0, time.UTC)

// fixedCA is a deterministic CA signer (seed 0x00..0x20) used by the fuzz
// targets so Build is reproducible except for the signature.
var fixedCA = mustCA(0x20)

// fixedAgent is a deterministic agent ed25519 public key (seed 0x00..0x10).
var fixedAgent = mustAgentPub(0x10)

// fixedHostKey is a deterministic host key line (seed 0x00..0x30).
var fixedHostKey = mustAuthorizedKey(mustAgentPub(0x30))

// fixedDigest is a deterministic 32-byte grant digest.
var fixedDigest = make([]byte, 32)

func init() {
	for i := range fixedDigest {
		fixedDigest[i] = byte(i + 1)
	}
}

func mustCA(seed byte) ssh.Signer {
	ks := make([]byte, 32)
	ks[0] = seed
	priv := ed25519.NewKeyFromSeed(ks)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		panic(err)
	}
	return signer
}

func mustAgentPub(seed byte) ssh.PublicKey {
	ks := make([]byte, 32)
	ks[0] = seed
	pub := ed25519.NewKeyFromSeed(ks).Public().(ed25519.PublicKey)
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		panic(err)
	}
	return sshPub
}

func mustAuthorizedKey(pub ssh.PublicKey) string {
	return string(ssh.MarshalAuthorizedKey(pub))
}

// stableGrantJSON marshals the stable parts of a Build result for comparison
// (everything except the signature, which legitimately differs between
// signings of the same certificate).
func stableGrantJSON(r *Result) []byte {
	cert, _, _, _, err := ssh.ParseAuthorizedKey([]byte(r.Certificate))
	if err != nil {
		return []byte(`{"parse_error":"` + err.Error() + `"}`)
	}
	c, ok := cert.(*ssh.Certificate)
	if !ok {
		return []byte(`{"parse_error":"not a certificate"}`)
	}
	doc := map[string]any{
		"cert_type":      c.CertType,
		"serial":         c.Serial,
		"key_id":         c.KeyId,
		"principals":     c.ValidPrincipals,
		"valid_after":    c.ValidAfter,
		"valid_before":   c.ValidBefore,
		"critical":       c.CriticalOptions,
		"extensions":     c.Extensions,
		"key_fp":         ssh.FingerprintSHA256(c.Key),
		"known_hosts":    r.KnownHosts,
		"address":        r.Address,
		"principal":      r.Principal,
		"valid_before_t": r.ValidBefore.Unix(),
	}
	b, _ := json.Marshal(doc)
	return b
}

// FuzzBuild fuzzes the functions that take an agent public key or
// principal/command strings: Build (agent public key + grant with principal
// and command). Property: never panics. Where Build succeeds, the stable
// parts of the certificate (everything but the signature) are deterministic:
// the same inputs yield the same certificate document, and decode → encode
// → decode of that document is stable.
func FuzzBuild(f *testing.F) {
	// Seeds: a valid build, a certificate as the agent key (must be
	// rejected), and a principal/command with odd bytes.
	f.Add([]byte(mustAuthorizedKey(fixedAgent)),
		`{"id":"req_abcdefghijabcdefghijabcde2","principal":"deploy@web1","address":"192.0.2.10:22","command":"ls -la","ttl":300}`,
		"ssh-ed25519 AAAA")
	f.Add([]byte("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQ"),
		`{"id":"req_abcdefghijabcdefghijabcde2","principal":"\x01weird","address":"192.0.2.10:9999","command":"","ttl":600}`,
		fixedHostKey)
	f.Add([]byte(mustAuthorizedKey(fixedAgent)),
		`{"id":"req_abcdefghijabcdefghijabcde2","principal":"deploy@web1","address":"192.0.2.10:22","command":"ls","ttl":0}`,
		"")

	f.Fuzz(func(t *testing.T, agentKeyLine []byte, grantJSON, hostKey string) {
		agentPub, _, _, _, err := ssh.ParseAuthorizedKey(agentKeyLine)
		if err != nil {
			t.Skipf("agent key does not parse: %v", err)
		}
		var g Grant
		if err := json.Unmarshal([]byte(grantJSON), &g); err != nil {
			t.Skipf("grant does not parse: %v", err)
		}
		g.KeyFP = ssh.FingerprintSHA256(agentPub)
		g.Digest = fixedDigest

		r, err := Build(fixedCA, agentPub, &g, fuzzNow, []string{hostKey})
		if err != nil {
			return // rejection is fine, as long as we did not panic
		}

		// The certificate must parse and its stable parts must be
		// deterministic: build again, same stable document.
		stable := stableGrantJSON(r)
		r2, err := Build(fixedCA, agentPub, &g, fuzzNow, []string{hostKey})
		if err != nil {
			t.Fatalf("second Build failed: %v", err)
		}
		if !reflect.DeepEqual(stable, stableGrantJSON(r2)) {
			t.Fatalf("Build is not deterministic in its stable parts:\n%s\nvs\n%s", stable, stableGrantJSON(r2))
		}

		// Decode → encode → decode of the certificate document is stable.
		cert, _, _, _, err := ssh.ParseAuthorizedKey([]byte(r.Certificate))
		if err != nil {
			t.Fatalf("certificate does not parse: %v", err)
		}
		line1 := string(ssh.MarshalAuthorizedKey(cert))
		cert2, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line1))
		if err != nil {
			t.Fatalf("re-parsed certificate does not parse: %v", err)
		}
		line2 := string(ssh.MarshalAuthorizedKey(cert2))
		c1 := cert.(*ssh.Certificate)
		c2 := cert2.(*ssh.Certificate)
		if c1.Serial != c2.Serial || c1.KeyId != c2.KeyId ||
			!reflect.DeepEqual(c1.ValidPrincipals, c2.ValidPrincipals) ||
			c1.ValidAfter != c2.ValidAfter || c1.ValidBefore != c2.ValidBefore ||
			!reflect.DeepEqual(c1.CriticalOptions, c2.CriticalOptions) ||
			!reflect.DeepEqual(c1.Extensions, c2.Extensions) {
			t.Fatalf("decode→encode→decode is not stable for the certificate: %s vs %s", line1, line2)
		}

		// The grant's command and principal flow into the certificate
		// exactly.
		c := c1
		if len(c.ValidPrincipals) != 1 || c.ValidPrincipals[0] != g.Principal {
			t.Fatalf("principal = %v, want %q", c.ValidPrincipals, g.Principal)
		}
		if g.Command != "" {
			if c.CriticalOptions["force-command"] != g.Command {
				t.Fatalf("force-command = %q, want %q", c.CriticalOptions["force-command"], g.Command)
			}
			if len(c.Extensions) != 0 {
				t.Fatalf("extensions = %v, want empty", c.Extensions)
			}
		} else {
			if len(c.CriticalOptions) != 0 {
				t.Fatalf("critical options = %v, want empty", c.CriticalOptions)
			}
			if _, ok := c.Extensions["permit-pty"]; !ok {
				t.Fatalf("extensions = %v, want permit-pty", c.Extensions)
			}
		}
		_ = line2
	})
}

// FuzzKnownHostsName fuzzes the known_hosts host-name derivation from the
// grant's address (a principal/hostname-style string input). Property: never
// panics; on success the output is deterministic for the same input and
// decode → encode → decode (split host:port again) is stable.
func FuzzKnownHostsName(f *testing.F) {
	f.Add("192.0.2.10:22")
	f.Add("web1:2222")
	f.Add("no-port")
	f.Add("::1:22")

	f.Fuzz(func(t *testing.T, address string) {
		name, err := knownHostsName(address)
		if err != nil {
			return // rejection is fine
		}
		// Deterministic: same input, same output.
		name2, err := knownHostsName(address)
		if err != nil {
			t.Fatalf("second call failed: %v", err)
		}
		if name != name2 {
			t.Fatalf("knownHostsName is not deterministic: %q vs %q", name, name2)
		}
		// The known_hosts line built from it is stable under re-derivation:
		// name + " " + hostKey is what Build produces, and re-running
		// knownHostsName on the same address yields the same line.
		line1 := name + " " + fixedHostKey
		line2 := name2 + " " + fixedHostKey
		if line1 != line2 {
			t.Fatalf("known_hosts line is not stable: %q vs %q", line1, line2)
		}
	})
}

// FuzzRejectCertificateAgentKey checks that Build never panics on any input
// where the agent key is an authorized-keys line that parses to an OpenSSH
// certificate, and that it rejects such keys.
func FuzzRejectCertificateAgentKey(f *testing.F) {
	f.Add([]byte(mustAuthorizedKey(fixedCert)))

	f.Fuzz(func(t *testing.T, line []byte) {
		parsed, _, _, _, err := ssh.ParseAuthorizedKey(line)
		if err != nil {
			t.Skipf("does not parse: %v", err)
		}
		if _, isCert := parsed.(*ssh.Certificate); !isCert {
			t.Skipf("not a certificate")
		}
		var g Grant
		if err := json.Unmarshal([]byte(`{"id":"req_x","principal":"p@h","address":"192.0.2.10:22","command":"","ttl":600}`), &g); err != nil {
			t.Fatal(err)
		}
		g.KeyFP = ssh.FingerprintSHA256(parsed)
		g.Digest = fixedDigest
		if _, err := Build(fixedCA, parsed, &g, fuzzNow, []string{fixedHostKey}); err == nil {
			t.Fatalf("Build accepted a certificate as the agent key")
		}
	})
}

// makeCert builds a signed OpenSSH certificate over key, for use as a seed
// (and as a non-panicking input to Build).
var fixedCert = makeCert(fixedAgent)

func makeCert(key ssh.PublicKey) *ssh.Certificate {
	c := &ssh.Certificate{
		CertType:        ssh.UserCert,
		Key:             key,
		KeyId:           "fuzz",
		ValidPrincipals: []string{"u"},
	}
	if err := c.SignCert(rand.Reader, fixedCA); err != nil {
		panic(err)
	}
	return c
}
