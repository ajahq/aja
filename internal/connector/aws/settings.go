package aws

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Settings is the AWS connector's configuration block (the `aws` section of
// the server configuration, a JSON object like `clusters`).
//
//	{
//	  "region": "eu-west-2",
//	  "saml": {"signing_key_file": "/etc/aja-secrets/saml_key",
//	           "certificate_file": "/etc/aja-secrets/saml_cert"},
//	  "max_ttl": "1h",
//	  "source_ip": ["203.0.113.4/32"],
//	  "accounts": {"prod": {"id": "123456789012",
//	    "saml_provider_arn": "arn:aws:iam::123456789012:saml-provider/aja",
//	    "roles": {"deploy": {
//	      "arn": "arn:aws:iam::123456789012:role/aja-deploy",
//	      "max_ttl": "1h",
//	      "allowed_actions": ["s3:GetObject", "s3:PutObject"],
//	      "allowed_resources": ["arn:aws:s3:::example-bucket/*"]}}}}
//	}
type Settings struct {
	// Region is the STS region; also the SigV4 signing region.
	Region string `json:"region"`
	// Endpoint optionally overrides https://sts.<region>.amazonaws.com/
	// (https only; for tests and non-standard partitions).
	Endpoint string `json:"endpoint,omitempty"`
	// SAML holds aja's SAML identity: aja signs the assertion that STS
	// AssumeRoleWithSAML validates. aja holds no AWS credentials.
	SAML SAMLSettings `json:"saml"`
	// MaxTTL is the connector's TTL ceiling as a Go duration ("1h"),
	// 15m to 12h. Default 1h.
	MaxTTL string `json:"max_ttl,omitempty"`
	// SourceIP optionally adds an aws:SourceIp condition (CIDRs) to every
	// session policy.
	SourceIP []string `json:"source_ip,omitempty"`
	// Accounts maps an account name to its roles.
	Accounts map[string]Account `json:"accounts"`

	// Removed keys. They are decoded only to refuse them with a message
	// that names the replacement (see removedKeyError).
	RemovedCredentialsFile json.RawMessage `json:"credentials_file,omitempty"`
	RemovedProfile         json.RawMessage `json:"profile,omitempty"`
	RemovedHealthCheckSTS  json.RawMessage `json:"health_check_sts,omitempty"`
}

// SAMLSettings is the `aws.saml` block.
type SAMLSettings struct {
	// SigningKeyFile is a PEM RSA private key (2048 bits or more), mode
	// 0600 or stricter. `aja aws saml-keygen` makes one.
	SigningKeyFile string `json:"signing_key_file"`
	// CertificateFile is the PEM self-signed certificate for that key: the
	// certificate uploaded to AWS in the SAML provider's metadata.
	CertificateFile string `json:"certificate_file"`
	// EntityID is aja's SAML entity id and the assertion Issuer. Default
	// public_url + "/aws/saml" (filled in by the server configuration).
	EntityID string `json:"entity_id,omitempty"`
}

// Account is one AWS account and the roles aja may assume in it.
type Account struct {
	ID string `json:"id"` // 12 digits
	// SAMLProviderARN is the IAM SAML provider in this account that was
	// created from aja's metadata: arn:aws:iam::<id>:saml-provider/<name>.
	SAMLProviderARN string          `json:"saml_provider_arn"`
	Roles           map[string]Role `json:"roles"`
}

// Role is one pre-created target role and its ceiling: the most any request
// for this role may ask for.
type Role struct {
	ARN    string `json:"arn"`
	MaxTTL string `json:"max_ttl,omitempty"` // <= the connector's MaxTTL
	// AllowedActions are the ceiling patterns for requested actions
	// ("s3:Get*"). Required. A requested action must be covered by one.
	AllowedActions []string `json:"allowed_actions"`
	// AllowedResources are the ceiling patterns for requested resources
	// (ARNs with optional "*"). Required. "*" here is what allows a request
	// for Resource "*".
	AllowedResources []string `json:"allowed_resources"`
}

const (
	// MinTTLSeconds is the STS minimum session duration.
	MinTTLSeconds = 900
	// MaxTTLSecondsLimit is the STS maximum session duration for any role.
	MaxTTLSecondsLimit = 43200
	// DefaultMaxTTLSeconds is the connector TTL ceiling when none is set.
	DefaultMaxTTLSeconds = 3600
)

var (
	regionRE  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)
	roleARNRE = regexp.MustCompile(`^arn:aws:iam::([0-9]{12}):role/[A-Za-z0-9+=.@_/-]{1,512}$`)
	accountRE = regexp.MustCompile(`^[0-9]{12}$`)
	nameRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	// providerARNRE: IAM allows "," in names too, but "," separates the role and
	// provider in the SAML Role attribute, so it is not accepted. Only the
	// commercial partition (arn:aws:) is supported.
	providerARNRE = regexp.MustCompile(`^arn:aws:iam::([0-9]{12}):saml-provider/[A-Za-z0-9+=.@_-]{1,128}$`)
)

// removedKeyError is the message for a configuration that still has a key
// of the old IAM-credentials broker.
func (s *Settings) removedKeyError() error {
	var keys []string
	if s.RemovedCredentialsFile != nil {
		keys = append(keys, "credentials_file")
	}
	if s.RemovedProfile != nil {
		keys = append(keys, "profile")
	}
	if s.RemovedHealthCheckSTS != nil {
		keys = append(keys, "health_check_sts")
	}
	if len(keys) == 0 {
		return nil
	}
	return fmt.Errorf("aws.%s: removed: aja no longer holds AWS credentials. It signs a SAML assertion and calls sts:AssumeRoleWithSAML. "+
		"Delete the key and set aws.saml.signing_key_file, aws.saml.certificate_file (see `aja aws saml-keygen`) and accounts.<name>.saml_provider_arn (see the AWS page in the docs)",
		strings.Join(keys, ", aws."))
}

// Validate checks the settings strictly and fully, including that the SAML
// key file has mode 0600 or stricter and that the certificate belongs to the
// key. An expired certificate does not fail it (see LoadSAMLSigner).
func (s *Settings) Validate() error {
	if err := s.ValidateStatic(); err != nil {
		return err
	}
	_, err := LoadSAMLSigner(s.SAML.SigningKeyFile, s.SAML.CertificateFile)
	return err
}

var stsHostRE = regexp.MustCompile(`^sts(\.[a-z]{2}(-[a-z]+)+-[0-9])?\.amazonaws\.com$`)

// checkEndpoint accepts https://sts.amazonaws.com and
// https://sts.<region>.amazonaws.com (commercial partition), and http(s) on a
// loopback host for tests. The SAML assertion is a bearer credential, so it
// must only ever be posted to AWS's own STS.
func checkEndpoint(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("must be a bare URL like https://sts.us-east-1.amazonaws.com")
	}
	h := u.Hostname()
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		if u.Scheme == "http" || u.Scheme == "https" {
			return nil
		}
	}
	if u.Scheme == "https" && u.Port() == "" && stsHostRE.MatchString(h) {
		return nil
	}
	return errors.New("must be https://sts.amazonaws.com or https://sts.<region>.amazonaws.com: the SAML assertion is a bearer credential and is only sent to AWS STS (loopback is allowed for tests)")
}

// arnProblem explains why s is not usable as an ARN in the SAML Role
// attribute, for the cases worth a clear message.
func arnProblem(s string) string {
	switch {
	case strings.ContainsAny(s, ", \t\r\n"):
		return "commas and whitespace are not allowed (the comma separates role and provider in the SAML Role attribute)"
	case strings.HasPrefix(s, "arn:aws-"):
		return "only the commercial partition (arn:aws:) is supported"
	}
	return ""
}

// ValidateStatic is Validate without any file access.
func (s *Settings) ValidateStatic() error {
	if err := s.validateBase(); err != nil {
		return err
	}
	return s.validateAccounts()
}

func (s *Settings) validateBase() error {
	if err := s.removedKeyError(); err != nil {
		return err
	}
	if !regionRE.MatchString(s.Region) {
		return fmt.Errorf("aws.region: %q is not a valid region", s.Region)
	}
	if s.Endpoint != "" {
		if err := checkEndpoint(s.Endpoint); err != nil {
			return fmt.Errorf("aws.endpoint: %w", err)
		}
	}
	if s.SAML.SigningKeyFile == "" {
		return fmt.Errorf("aws.saml.signing_key_file: required")
	}
	if s.SAML.CertificateFile == "" {
		return fmt.Errorf("aws.saml.certificate_file: required")
	}
	if e := s.SAML.EntityID; e == "" || len(e) > 1024 || strings.ContainsAny(e, " \t\r\n<>\"&") {
		return fmt.Errorf("aws.saml.entity_id: required (default public_url + \"/aws/saml\") and must be a URI without spaces or markup")
	}
	if _, err := s.maxTTLSeconds(); err != nil {
		return err
	}
	for i, c := range s.SourceIP {
		if _, err := netip.ParsePrefix(c); err != nil {
			return fmt.Errorf("aws.source_ip[%d]: %q is not a CIDR", i, c)
		}
	}
	return nil
}

// ValidateBase is ValidateStatic without the accounts: in 0.4 the accounts
// are in the Targets text, not in the config, so the config alone has none.
func (s *Settings) ValidateBase() error {
	if len(s.Accounts) > 0 {
		return s.ValidateStatic()
	}
	return s.validateBase()
}

func (s *Settings) validateAccounts() error {
	maxTTL, err := s.maxTTLSeconds()
	if err != nil {
		return err
	}
	if len(s.Accounts) == 0 {
		return fmt.Errorf("aws.accounts: at least one account is required")
	}
	for _, an := range sortedKeys(s.Accounts) {
		acct := s.Accounts[an]
		if !nameRE.MatchString(an) {
			return fmt.Errorf("aws.accounts[%q]: invalid name", an)
		}
		if !accountRE.MatchString(acct.ID) {
			return fmt.Errorf("aws.accounts[%s].id: must be 12 digits", an)
		}
		pm := providerARNRE.FindStringSubmatch(acct.SAMLProviderARN)
		if pm == nil {
			why := arnProblem(acct.SAMLProviderARN)
			if why != "" {
				why = ": " + why
			}
			return fmt.Errorf("aws.accounts[%s].saml_provider_arn: required, like arn:aws:iam::%s:saml-provider/aja%s", an, acct.ID, why)
		}
		if pm[1] != acct.ID {
			return fmt.Errorf("aws.accounts[%s].saml_provider_arn: names account %s, not %s", an, pm[1], acct.ID)
		}
		if len(acct.Roles) == 0 {
			return fmt.Errorf("aws.accounts[%s].roles: at least one role is required", an)
		}
		for _, rn := range sortedKeys(acct.Roles) {
			role := acct.Roles[rn]
			f := fmt.Sprintf("aws.accounts[%s].roles[%s]", an, rn)
			if !nameRE.MatchString(rn) {
				return fmt.Errorf("%s: invalid name", f)
			}
			m := roleARNRE.FindStringSubmatch(role.ARN)
			if m == nil {
				if why := arnProblem(role.ARN); why != "" {
					return fmt.Errorf("%s.arn: not a valid IAM role ARN: %s", f, why)
				}
				return fmt.Errorf("%s.arn: not a valid IAM role ARN", f)
			}
			if m[1] != acct.ID {
				return fmt.Errorf("%s.arn: names account %s, not %s", f, m[1], acct.ID)
			}
			if role.MaxTTL != "" {
				rt, err := parseTTL(role.MaxTTL)
				if err != nil {
					return fmt.Errorf("%s.max_ttl: %w", f, err)
				}
				if rt > maxTTL {
					return fmt.Errorf("%s.max_ttl: %s exceeds the connector max_ttl", f, role.MaxTTL)
				}
			}
			if len(role.AllowedActions) == 0 || len(role.AllowedResources) == 0 {
				return fmt.Errorf("%s: allowed_actions and allowed_resources are required", f)
			}
			for _, a := range role.AllowedActions {
				if err := ValidateAction(a); err != nil {
					return fmt.Errorf("%s.allowed_actions: %w", f, err)
				}
			}
			for _, r := range role.AllowedResources {
				if err := validateResource(r); err != nil {
					return fmt.Errorf("%s.allowed_resources: %w", f, err)
				}
			}
		}
	}
	return nil
}

func parseTTL(v string) (int, error) {
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%q is not a duration", v)
	}
	sec := int(d / time.Second)
	if d%time.Second != 0 || sec < MinTTLSeconds || sec > MaxTTLSecondsLimit {
		return 0, fmt.Errorf("%q must be a whole number of seconds between 15m and 12h", v)
	}
	return sec, nil
}

// ConnectorMaxTTLSeconds is the connector's TTL ceiling in seconds (the
// default when none is set or the value is not valid: Validate refuses the
// latter). A nil Settings gives the default.
func (s *Settings) ConnectorMaxTTLSeconds() int {
	if s == nil {
		return DefaultMaxTTLSeconds
	}
	n, err := s.maxTTLSeconds()
	if err != nil {
		return DefaultMaxTTLSeconds
	}
	return n
}

func (s *Settings) maxTTLSeconds() (int, error) {
	if s.MaxTTL == "" {
		return DefaultMaxTTLSeconds, nil
	}
	n, err := parseTTL(s.MaxTTL)
	if err != nil {
		return 0, fmt.Errorf("aws.max_ttl: %w", err)
	}
	return n, nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
