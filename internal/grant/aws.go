// AWS grant document: the exact bytes a passkey signs for an AWS request.
// The digest of these bytes is the WebAuthn challenge, so the approver
// signs the account, role, actions, resources, regions, TTL and agent that
// the approval page shows, and nothing the page does not show.

package grant

import (
	"crypto/sha256"
	"encoding/json"
	"sort"
)

// AWSVersion is the AWS grant format version.
// Version 2 added saml_provider_arn; version 1 documents are not accepted.
const AWSVersion = "aja/aws-grant/2"

// AWSGrant is the exact document that is marshalled once and whose SHA-256
// digest is used as the WebAuthn challenge. Actions, Resources and Regions
// are sorted and distinct (AWSNormalize), so the bytes depend only on the
// scope, not on the order the agent listed it in.
type AWSGrant struct {
	Version   string `json:"version"`
	ID        string `json:"id"`
	Agent     string `json:"agent"`
	Account   string `json:"account"`    // account name from the configuration
	AccountID string `json:"account_id"` // 12-digit AWS account id
	Role      string `json:"role"`       // role name within the account
	RoleARN   string `json:"role_arn"`   // the IAM role aja assumes
	// SAMLProviderARN is the IAM SAML provider aja names as PrincipalArn in
	// the STS call; signing it means the approver also signs which trust
	// relationship the credentials come through.
	SAMLProviderARN string   `json:"saml_provider_arn"`
	Actions         []string `json:"actions"`
	Resources       []string `json:"resources"`
	Regions         []string `json:"regions"` // [] means any region
	TTL             int      `json:"ttl_seconds"`
	Reason          string   `json:"reason"`
	Created         int64    `json:"created_at"`
	Expires         int64    `json:"approval_expires_at"`
	// RecipientKey is the agent's X25519 public key (standard base64) the
	// credentials are sealed to; signing it means the approver also signs
	// who receives the credentials.
	RecipientKey  string   `json:"recipient_key"`
	PolicyVersion int      `json:"policy_version"`
	PolicyRules   []string `json:"rules"`
	// Decision is always "approve": an AWS request is never pre-approved
	// (the policy compiler refuses allow rules) and never auto-approved.
	Decision string `json:"decision"`
}

// AWSNormalize returns the list sorted and without duplicates (never nil).
func AWSNormalize(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, v := range in {
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// NewAWS creates a new AWS grant with a fresh random ID. It returns the
// grant, its marshalled bytes (json.Marshal, never re-marshalled) and the
// SHA-256 digest of those bytes. The scope must already be validated.
func NewAWS(g AWSGrant) (AWSGrant, []byte, []byte, error) {
	g.Version = AWSVersion
	g.ID = NewID("req_")
	g.Actions = AWSNormalize(g.Actions)
	g.Resources = AWSNormalize(g.Resources)
	g.Regions = AWSNormalize(g.Regions)
	if g.PolicyRules == nil {
		g.PolicyRules = []string{}
	}
	g.Decision = "approve"
	b, err := json.Marshal(g)
	if err != nil {
		return AWSGrant{}, nil, nil, err
	}
	d := sha256.Sum256(b)
	return g, b, d[:], nil
}

// ValidPrintable reports whether s is 1-max bytes, every byte 0x20-0x7E
// (the reason and other free-text rule shared by all request kinds).
func ValidPrintable(s string, max int) bool { return validPrintable(s, max) }
