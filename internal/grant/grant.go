// Package grant defines the grant document and request validation.
package grant

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"

	"golang.org/x/crypto/ssh"
)

// Version is the grant format version.
const Version = "aja-poc/2"

// StandingChallenge computes the standing-approval challenge:
// SHA-256("aja-poc standing v1" || 0x00 || grant_digest_bytes ||
// uint64_be(standing_seconds)). It is domain-separated, so it can never
// equal a plain approval (SHA-256 of the grant bytes) or a sign-in
// challenge.
func StandingChallenge(digest []byte, standingSeconds uint64) []byte {
	var secs [8]byte
	for i := 0; i < 8; i++ {
		secs[i] = byte(standingSeconds >> (56 - 8*i))
	}
	msg := make([]byte, 0, len("aja-poc standing v1")+1+len(digest)+8)
	msg = append(msg, "aja-poc standing v1"...)
	msg = append(msg, 0x00)
	msg = append(msg, digest...)
	msg = append(msg, secs[:]...)
	d := sha256.Sum256(msg)
	return d[:]
}

// CharterChallenge computes the charter-approval challenge:
// SHA-256("aja-poc charter v1" || 0x00 || charter_digest_bytes), where
// charter_digest_bytes is the SHA-256 of the exact charter JSON bytes.
// It is domain-separated, so it can never equal a plain grant digest, a
// standing challenge or a sign-in challenge.
func CharterChallenge(charterDigest []byte) []byte {
	msg := make([]byte, 0, len("aja-poc charter v1")+1+len(charterDigest))
	msg = append(msg, "aja-poc charter v1"...)
	msg = append(msg, 0x00)
	msg = append(msg, charterDigest...)
	d := sha256.Sum256(msg)
	return d[:]
}

// DenyChallenge computes the deny-approval challenge:
// SHA-256("aja-poc deny v1" || 0x00 || digest), where digest is the digest
// the approve path signs for the same item (the grant digest for requests
// and policy proposals, the charter digest for charters). It is
// domain-separated, so a deny assertion can never verify as an approval and
// an approval can never verify as a deny.
func DenyChallenge(digest []byte) []byte {
	msg := make([]byte, 0, len("aja-poc deny v1")+1+len(digest))
	msg = append(msg, "aja-poc deny v1"...)
	msg = append(msg, 0x00)
	msg = append(msg, digest...)
	d := sha256.Sum256(msg)
	return d[:]
}

// MinTTLSeconds is the minimum allowed TTL.
const MinTTLSeconds = 60

// Grant is the exact document that is marshalled once and whose
// SHA-256 digest is used as the WebAuthn challenge.
type Grant struct {
	Version       string   `json:"version"`
	ID            string   `json:"id"`
	Agent         string   `json:"agent"`
	Host          string   `json:"host"`
	Address       string   `json:"address"`
	Login         string   `json:"login"`
	Principal     string   `json:"principal"` // login + "@" + host
	Command       string   `json:"command"`   // "" means full shell
	KeyFP         string   `json:"key_fingerprint"`
	TTL           int      `json:"ttl_seconds"`
	Reason        string   `json:"reason"`
	Created       int64    `json:"created_at"`
	Expires       int64    `json:"approval_expires_at"` // created + approval_window_seconds
	PolicyVersion int      `json:"policy_version"`      // policy version evaluated at submission
	Rules         []string `json:"rules"`               // the requirement rule names, in file order
	// Decision is "approve" (the default, a human approval), "allow" (an
	// allow rule pre-approved it) or "standing" (a
	// standing approval auto-approved it). AllowRule is
	// the name of the allow rule that pre-approved the request (allow only);
	// StandingID is the standing approval that did it (standing only).
	Decision   string  `json:"decision,omitempty"`
	AllowRule  *string `json:"allow_rule,omitempty"`
	StandingID *string `json:"standing_id,omitempty"`
}

// idEncoding is the alphabet of every aja id: lowercase base32, no padding.
var idEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// NewID returns prefix + 26 lowercase base32 characters of 16 random bytes
// (128 bits): the form of every aja id (req_, enr_, sus_, chr_, pol_, std_).
func NewID(prefix string) string {
	var raw [16]byte
	_, _ = rand.Read(raw[:]) // never fails (crypto/rand, Go 1.24+)
	return prefix + idEncoding.EncodeToString(raw[:])
}

// New creates a new grant with a fresh random ID. It returns the grant, its
// marshalled bytes (json.Marshal, never re-marshalled) and the SHA-256 digest
// of those bytes. policyVersion and requirements come from the policy
// evaluation at submission.
func New(agent, host, address, login, command, keyFP string, ttl int, reason string, created int64, approvalWindowSeconds int, policyVersion int, ruleNames []string) (Grant, []byte, []byte, error) {
	id := NewID("req_")
	g := Grant{
		Version:       Version,
		ID:            id,
		Agent:         agent,
		Host:          host,
		Address:       address,
		Login:         login,
		Principal:     login + "@" + host,
		Command:       command,
		KeyFP:         keyFP,
		TTL:           ttl,
		Reason:        reason,
		Created:       created,
		Expires:       created + int64(approvalWindowSeconds),
		PolicyVersion: policyVersion,
		Rules:         ruleNames,
		Decision:      "approve", // the server overrides it to "allow"/"standing"
	}
	if g.Rules == nil {
		g.Rules = []string{}
	}
	b, err := json.Marshal(g)
	if err != nil {
		return Grant{}, nil, nil, err
	}
	d := sha256.Sum256(b)
	return g, b, d[:], nil
}

// SetAllow marks the grant as pre-approved by an allow rule and returns the
// re-marshalled bytes and digest. decision/allow_rule are the last two
// fields, so the marshalled bytes differ from the original only by those two
// keys; the stored grant bytes are what the agent is shown.
func (g *Grant) SetAllow(rule string) []byte {
	g.Decision = "allow"
	r := rule
	g.AllowRule = &r
	b, _ := json.Marshal(g)
	return b
}

// SetStanding marks the grant as auto-approved by a standing approval and
// returns the re-marshalled bytes. StandingID is the ID of the standing
// approval that approved it (standing only).
func (g *Grant) SetStanding(standingID string) []byte {
	g.Decision = "standing"
	s := standingID
	g.StandingID = &s
	b, _ := json.Marshal(g)
	return b
}

// Error codes for SSH request validation, in the order Validate checks them
// (see docs/api.md).
const (
	ErrUnknownHost     = "unknown_host"
	ErrLoginNotAllowed = "login_not_allowed"
	ErrBadPublicKey    = "bad_public_key"
	ErrBadTTL          = "bad_ttl"
	ErrBadCommand      = "bad_command"
	ErrBadReason       = "bad_reason"
)

// Err is a validation error carrying one of the error codes above.
type Err struct {
	Code string
}

func (e *Err) Error() string { return "request rejected: " + e.Code }

// Code extracts the error code from an error returned by Validate.
func Code(err error) string {
	if e, ok := err.(*Err); ok {
		return e.Code
	}
	return ""
}

// Request holds the untrusted request fields validated by Validate.
// The bearer token is checked by the server, not here.
type Request struct {
	Host      string
	Login     string
	PublicKey string
	TTL       int
	TTLSet    bool
	Command   string
	Reason    string
}

// HostInfo holds the host configuration needed for validation.
type HostInfo struct {
	Address string
	Logins  map[string]bool
}

// HostMap is a map of host name to host config.
type HostMap map[string]HostInfo

// Validator validates SSH requests against the configured hosts and logins.
type Validator struct {
	Hosts         HostMap
	MaxTTLSeconds int
}

// Options configures a Validator.
type Options struct {
	Hosts         HostMap
	MaxTTLSeconds int
}

// NewValidator builds a Validator from Options.
func NewValidator(o Options) *Validator {
	return &Validator{Hosts: o.Hosts, MaxTTLSeconds: o.MaxTTLSeconds}
}

// Validate runs the request checks in order (host, login, public key, TTL,
// command, reason); the first failure wins.
func (v *Validator) Validate(r *Request) error {
	// 1. host is configured.
	host, ok := v.Hosts[r.Host]
	if !ok {
		return &Err{Code: ErrUnknownHost}
	}

	// 2. login is in that host's logins.
	if !host.Logins[r.Login] {
		return &Err{Code: ErrLoginNotAllowed}
	}

	// 3. public_key parses with ssh.ParseAuthorizedKey, is not a
	// certificate, and its type is ssh-ed25519.
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(r.PublicKey))
	if err != nil || pub == nil {
		return &Err{Code: ErrBadPublicKey}
	}
	if _, isCert := pub.(*ssh.Certificate); isCert {
		return &Err{Code: ErrBadPublicKey}
	}
	if pub.Type() != "ssh-ed25519" {
		return &Err{Code: ErrBadPublicKey}
	}

	// 4. ttl_seconds is an integer, 60 <= ttl <= max_ttl_seconds.
	if !r.TTLSet {
		return &Err{Code: ErrBadTTL}
	}
	if r.TTL < MinTTLSeconds || r.TTL > v.MaxTTLSeconds {
		return &Err{Code: ErrBadTTL}
	}

	// 5. command: empty means full shell, which the policy engine decides
	// (full shell is allowed only where an applying rule
	// sets full_shell; full_shell_logins is no longer config). If
	// non-empty, 1–1024 bytes, every byte 0x20–0x7E.
	if r.Command != "" && !validPrintable(r.Command, 1024) {
		return &Err{Code: ErrBadCommand}
	}

	// 6. reason: 1–500 bytes, every byte 0x20–0x7E.
	if !validPrintable(r.Reason, 500) {
		return &Err{Code: ErrBadReason}
	}

	return nil
}

// validPrintable reports whether s is 1–max bytes and every byte is 0x20–0x7E.
func validPrintable(s string, max int) bool {
	if len(s) < 1 || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7E {
			return false
		}
	}
	return true
}
