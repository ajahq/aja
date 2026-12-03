package passkey

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

// FingerprintPrefix starts every fingerprint. The format is the one OpenSSH
// prints for a public key: "SHA256:" and the unpadded standard base64 of the
// SHA-256 hash. The hash is taken over the DER bytes of the SPKI public key,
// which is the form aja stores (as unpadded base64url) and the operator
// trusts. A person can recompute it outside aja with
//
//	echo -n SPKI | tr '_-' '/+' | base64 -d | openssl dgst -sha256 -binary | base64 | tr -d =
const FingerprintPrefix = "SHA256:"

// Fingerprint returns the fingerprint of a public key given as the unpadded
// base64url SPKI of a stored passkey. It fails when the text is not base64url
// or is empty: a fingerprint of nothing would look like a real one.
func Fingerprint(spkiB64 string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(spkiB64)
	if err != nil {
		return "", fmt.Errorf("public key is not base64url: %w", err)
	}
	if len(raw) == 0 {
		return "", fmt.Errorf("public key is empty")
	}
	sum := sha256.Sum256(raw)
	return FingerprintPrefix + base64.RawStdEncoding.EncodeToString(sum[:]), nil
}
