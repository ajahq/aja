package server

import (
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/keystore"

	"golang.org/x/crypto/ssh"
)

// The root of trust is pinned. The first start records the public
// fingerprint of the SSH CA key and of the SAML certificate in the state file
// (audit events "ca_pinned" and "saml_pinned"). Every later start refuses to
// run with a different key, so a missing secret mount or a changed Secret can
// never put a new CA or a new SAML identity in place without an operator
// decision. `aja keys repin` is that decision.

type keyPins struct {
	ca, saml, installID string
	events              []AuditEvent
	changed             bool
}

func checkPins(c *config.Config, stored *stateDoc, ca *caKeys, logger *slog.Logger) (*keyPins, error) {
	p := &keyPins{ca: stored.CAFingerprint, saml: stored.SAMLFingerprint, installID: stored.InstallID}
	caFP := ssh.FingerprintSHA256(ca.current.PublicKey())
	// loadCAKeys has checked the key files against the pinned set (the key in
	// use, and the next or retiring key of a rotation): the signer is the
	// pinned key, or there is no pin yet.
	if p.ca != "" && p.ca != caFP {
		return nil, fmt.Errorf("the SSH CA key in use has fingerprint %s, but this installation pinned %s: a missing secret mount or a changed key. Restore the old key, or rotate deliberately with `aja keys repin --config FILE --kind ssh_ca` while the server is stopped", caFP, p.ca)
	}
	if p.ca == "" {
		p.ca, p.changed = caFP, true
		p.events = append(p.events, AuditEvent{Event: "ca_pinned", Kind: keystore.KindSSHCA, Fingerprint: caFP})
	}
	if c.AWS != nil {
		samlSource := "configured"
		if c.SAMLKeyFromState() {
			samlSource = "state directory (generated)"
		}
		fp, err := keystore.CertFingerprint(c.AWS.SAML.CertificateFile)
		if err == nil {
			logger.Info("saml certificate", "path", c.AWS.SAML.CertificateFile, "source", samlSource, "fingerprint", fp)
			if p.saml != "" && p.saml != fp {
				return nil, fmt.Errorf("the SAML certificate (%s, %s) has fingerprint %s, but this installation pinned %s: a missing secret mount or a changed key. Restore the old key, or rotate deliberately with `aja keys repin --config FILE --kind saml` while the server is stopped", c.AWS.SAML.CertificateFile, samlSource, fp, p.saml)
			}
			if p.saml == "" {
				p.saml, p.changed = fp, true
				p.events = append(p.events, AuditEvent{Event: "saml_pinned", Kind: keystore.KindSAML, Fingerprint: fp})
			}
		}
	}
	if p.installID == "" {
		p.installID, p.changed = randomHex(16), true
	}
	return p, nil
}

// RepinKey is `aja keys repin --kind ssh_ca|saml`: the operator decides that
// the key now in use is the root of trust. It must run while the server is
// stopped. A default key that does not exist is made (a deliberate new key).
// The pin is written to the state file and audited as "key_repinned".
func RepinKey(c *config.Config, kind string) (string, error) {
	if kind != keystore.KindSSHCA && kind != keystore.KindSAML {
		return "", fmt.Errorf("--kind must be %s or %s", keystore.KindSSHCA, keystore.KindSAML)
	}
	if kind == keystore.KindSAML && c.AWS == nil {
		return "", errors.New("the AWS connector is not configured")
	}
	// The state lock: a running server holds it, and the repin must not race it.
	closed := make(chan struct{})
	close(closed)
	lock, err := acquireStateLock(filepath.Dir(c.StateFile), func(string, ...any) {}, closed, lockRetry)
	if err != nil {
		if errors.Is(err, ErrStoppedWaitingForLock) {
			return "", errors.New("another aja instance holds the state lock: stop the server first")
		}
		return "", err
	}
	defer lock.release()
	stored, err := loadStateDoc(c.StateFile)
	if err != nil {
		return "", fmt.Errorf("state_file: %w", err)
	}
	if err := keystore.EnsureDir(keystore.Dir(filepath.Dir(c.StateFile))); err != nil {
		return "", fmt.Errorf("keys directory: %w", err)
	}
	// With no pin, a missing default key is made; the pin is replaced below.
	if err := c.EnsureKeys(time.Now(), "", ""); err != nil {
		return "", err
	}
	var fp string
	if kind == keystore.KindSSHCA {
		if err := c.CheckCAKey(); err != nil {
			return "", err
		}
		sg, err := loadCASigner(c.CAKeyFile)
		if err != nil {
			return "", err
		}
		fp = ssh.FingerprintSHA256(sg.PublicKey())
		if r := stored.CARotation; r != nil && r.Phase == caPhaseSwitched && fp == r.Prev {
			return "", fmt.Errorf("the SSH CA rotation switched to %s, but %s holds the retiring key %s: repin would roll back. For a generated CA, move keys/ssh_ca_next over keys/ssh_ca first, or let the rotation complete. For a configured CA, set ca_key_file to the new key", stored.CAFingerprint, c.CAKeyFile, fp)
		}
		stored.CAFingerprint = fp
		// A repin is a new root of trust: a rotation in progress is dropped.
		stored.CARotation = nil
	} else {
		fp, err = keystore.CertFingerprint(c.AWS.SAML.CertificateFile)
		if err != nil {
			return "", err
		}
		stored.SAMLFingerprint = fp
	}
	if err := saveStateDoc(c.StateFile, stored); err != nil {
		return "", fmt.Errorf("state_file: %w", err)
	}
	a, err := NewAudit(c.AuditFile)
	if err != nil {
		return "", fmt.Errorf("audit_file: %w", err)
	}
	if err := a.Append(AuditEvent{Event: "key_repinned", Kind: kind, Fingerprint: fp}); err != nil {
		return "", err
	}
	return fp, nil
}

// loadCASigner reads and parses the SSH CA private key.
func loadCASigner(path string) (ssh.Signer, error) {
	return loadCASignerAs("ca_key_file", path)
}

// loadCASignerAs is loadCASigner with the name of the setting the path came
// from, for the message.
func loadCASignerAs(name, path string) (ssh.Signer, error) {
	// One open for the mode check and the bytes (see keystore.ReadCAKey).
	raw, err := keystore.ReadCAKey(name, path)
	if err != nil {
		return nil, err
	}
	rk, err := ssh.ParseRawPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	sg, err := ssh.NewSignerFromKey(rk)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return sg, nil
}
