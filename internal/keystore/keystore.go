// Package keystore makes aja's own keys on the first start: the SSH CA, the
// SAML signing key with its certificate, and the key that encrypts the
// session file. Every file is written atomically (temp file, fsync, rename,
// fsync of the directory) with mode 0600 in a directory of mode 0700. Nothing
// here ever logs or returns key bytes: a Generated record carries the path
// and the public fingerprint only.
package keystore

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	awsconn "github.com/ajahq/aja/internal/connector/aws"
)

// Kinds of generated key, as written to the audit log.
const (
	KindSSHCA      = "ssh_ca"
	KindSAML       = "saml"
	KindSessionKey = "session_key"
)

// SAMLValidity is the lifetime of a generated SAML certificate.
const SAMLValidity = 730 * 24 * time.Hour

// Generated says that a key was made: what kind, where, and the public
// fingerprint ("" for the session key, which has no public half).
type Generated struct {
	Kind        string
	Path        string
	Fingerprint string
}

// Dir returns the keys directory of a state directory.
func Dir(stateDir string) string { return filepath.Join(stateDir, "keys") }

// ensureDir makes the keys directory (mode 0700) when it is missing. An
// existing directory must be a real directory (not a link), owned by this
// user, with no group or other access: aja never loosens or trusts a
// directory that someone else may write.
func ensureDir(dir string) error {
	st, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		return os.Chmod(dir, 0o700)
	}
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is accessible by group or others (mode %o); set it to 0700", dir, st.Mode().Perm())
	}
	if !ownedByMe(st) {
		return fmt.Errorf("%s is not owned by the user running aja", dir)
	}
	return nil
}

// EnsureDir makes or checks the keys directory (see ensureDir).
func EnsureDir(dir string) error { return ensureDir(dir) }

// CheckKeyFile checks a key file that aja made or reads from its keys
// directory: a regular file (not a link), owned by this user, mode 0600 or
// stricter.
func CheckKeyFile(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file (a link is refused)", path)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is readable by group or others (mode %o)", path, st.Mode().Perm())
	}
	if !ownedByMe(st) {
		return fmt.Errorf("%s is not owned by the user running aja", path)
	}
	return nil
}

// ReadCAKey opens a configured CA key file once and checks that same open
// file (regular, mode 0600 or stricter) before reading it, so the check and
// the bytes returned are of one file even if the path is swapped meanwhile.
// name is the config key, for the message.
func ReadCAKey(name, path string) ([]byte, error) {
	// O_NONBLOCK: opening a FIFO must not wait for a writer; it is refused
	// below as not a regular file.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s %s is not a regular file", name, path)
	}
	if st.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("%s %s is readable by group or others (mode %o)", name, path, st.Mode().Perm())
	}
	raw, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return raw, nil
}

// WriteNew writes data to path only when no file is there: a temp file is
// written and synced, then linked into place (link fails when the path
// exists). It returns created=false when someone else made the file first;
// the caller then uses and re-checks that file. A file system without hard
// links falls back to O_EXCL on the final path.
func WriteNew(path string, data []byte) (created bool, err error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return false, err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return false, err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := os.Link(name, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return false, nil
		}
		// No hard links here: create the final path with O_EXCL.
		f, oerr := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if oerr != nil {
			if errors.Is(oerr, os.ErrExist) {
				return false, nil
			}
			return false, oerr
		}
		if _, werr := f.Write(data); werr != nil {
			f.Close()
			os.Remove(path)
			return false, werr
		}
		if werr := f.Sync(); werr != nil {
			f.Close()
			os.Remove(path)
			return false, werr
		}
		if werr := f.Close(); werr != nil {
			os.Remove(path)
			return false, werr
		}
	}
	return true, syncDir(dir)
}

// WriteAtomic writes data to path: a temp file in the same directory, fsync,
// rename, then fsync of the directory. Mode 0600.
func WriteAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func exists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// EnsureSSHCA makes an ed25519 SSH CA key at path (OpenSSH format) when no
// file is there. It returns nil when the file exists, also when another
// process made it first; the file is then checked by CheckKeyFile. pinned is
// the fingerprint this installation pinned ("" when none): with a pin, a
// missing key is an error and aja never makes a new one.
func EnsureSSHCA(path, pinned string) (*Generated, error) {
	ok, err := exists(path)
	if err != nil {
		return nil, err
	}
	if ok {
		return nil, CheckKeyFile(path)
	}
	if pinned != "" {
		return nil, fmt.Errorf("the SSH CA key %s is missing, but this installation pinned the CA %s: a missing secret mount or a removed key. Restore the old key, or rotate deliberately with `aja keys repin --kind ssh_ca`", path, pinned)
	}
	g, err := CreateSSHCA(path)
	if errors.Is(err, ErrKeyExists) {
		return nil, CheckKeyFile(path) // lost a race: use the winner's key
	}
	return g, err
}

// ErrKeyExists is what CreateSSHCA returns when a file is already at the path.
var ErrKeyExists = errors.New("ca key: the file already exists")

// NextCAName is the file name of the next SSH CA key that aja generates for a
// rotation, in the keys directory next to ssh_ca.
const NextCAName = "ssh_ca_next"

// CreateSSHCA makes an ed25519 SSH CA key at path (OpenSSH format, mode 0600)
// and fails when a file is already there: the create is exclusive, and the
// keys directory gets the same checks as for the first key.
func CreateSSHCA(path string) (*Generated, error) {
	if err := ensureDir(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("ca key: %w", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	blk, err := ssh.MarshalPrivateKey(priv, "aja-ca")
	if err != nil {
		return nil, err
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	created, err := WriteNew(path, pem.EncodeToMemory(blk))
	if err != nil {
		return nil, fmt.Errorf("ca key: %w", err)
	}
	if !created {
		return nil, ErrKeyExists
	}
	return &Generated{Kind: KindSSHCA, Path: path, Fingerprint: ssh.FingerprintSHA256(sp)}, nil
}

// Promote moves the key file from over to (an atomic rename, then a sync of
// the directory). The file that was at to is gone. A rotation uses it to put
// the new generated key in the place of the old one.
func Promote(from, to string) error {
	if err := os.Rename(from, to); err != nil {
		return err
	}
	return syncDir(filepath.Dir(to))
}

// EnsureSAML makes an RSA key of 3072 bits and a self-signed certificate (730 days)
// when the key file is missing. The key is created only when absent; the
// certificate follows. pinned is the pinned certificate fingerprint ("" when
// none): with a pin, a missing key is an error and aja never makes a new one.
func EnsureSAML(keyPath, certPath, commonName string, now time.Time, pinned string) (*Generated, error) {
	ok, err := exists(keyPath)
	if err != nil {
		return nil, err
	}
	if ok {
		return nil, CheckKeyFile(keyPath)
	}
	if pinned != "" {
		return nil, fmt.Errorf("the SAML key %s is missing, but this installation pinned the certificate %s: a missing secret mount or a removed key. Restore the old key, or rotate deliberately with `aja keys repin --kind saml`", keyPath, pinned)
	}
	for _, p := range []string{keyPath, certPath} {
		if err := ensureDir(filepath.Dir(p)); err != nil {
			return nil, fmt.Errorf("saml key: %w", err)
		}
	}
	keyPEM, certPEM, err := awsconn.GenerateSAMLKey(commonName, now.Add(-time.Minute), now.Add(SAMLValidity))
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(certPEM)
	if blk == nil {
		return nil, errors.New("saml key: bad certificate")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, err
	}
	created, err := WriteNew(keyPath, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("saml key: %w", err)
	}
	if !created {
		return nil, CheckKeyFile(keyPath)
	}
	if err := WriteAtomic(certPath, certPEM); err != nil {
		return nil, fmt.Errorf("saml cert: %w", err)
	}
	return &Generated{Kind: KindSAML, Path: keyPath, Fingerprint: CertFingerprintDER(cert.Raw)}, nil
}

// CertFingerprintDER returns the hash fingerprint of a binary certificate.
func CertFingerprintDER(der []byte) string {
	sum := sha256.Sum256(der)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// CertFingerprint reads a PEM certificate file and returns its fingerprint.
func CertFingerprint(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	blk, _ := pem.Decode(raw)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return "", fmt.Errorf("%s: no PEM certificate", path)
	}
	if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
		return "", fmt.Errorf("%s: not a valid certificate", path)
	}
	return CertFingerprintDER(blk.Bytes), nil
}

// EnsureSessionKey returns the 32-byte session file key at path, making it
// when the file is missing. gen is non-nil only when it was made.
func EnsureSessionKey(path string) (key []byte, gen *Generated, err error) {
	ok, err := exists(path)
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		if err := ensureDir(filepath.Dir(path)); err != nil {
			return nil, nil, fmt.Errorf("session key: %w", err)
		}
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, nil, err
		}
		created, err := WriteNew(path, key)
		if err != nil {
			return nil, nil, fmt.Errorf("session key: %w", err)
		}
		if created {
			return key, &Generated{Kind: KindSessionKey, Path: path}, nil
		}
	}
	if err := CheckKeyFile(path); err != nil {
		return nil, nil, fmt.Errorf("session key: %w", err)
	}
	key, err = os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	if len(key) != 32 {
		return nil, nil, fmt.Errorf("session key %s: want 32 bytes (delete the file to reset the web sessions)", path)
	}
	return key, nil, nil
}
